# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.5+20261211
"""Tests for VSB2 encrypted metadata privacy, dual-path crypto, format conversion, and smart locators."""

from __future__ import annotations

import http.server
import json
import os
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

from vsrig_bin.api import BinActionBus
from vsrig_bin.core.config import config_check, config_get, config_set, config_unset, load_bin_config
from vsrig_bin.core.models import BinError
from vsrig_bin.core.swap import apply_swap, pack_binary, unpack_binary, verify_asset


class SourcesAndCryptoTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="vsrig-bin-sc-")
        self.root = Path(self._tmp.name)
        self.repo_root = Path(__file__).resolve().parents[1]
        self.main_bin = str(self.repo_root.parents[1] / "bin" / "vsrig")
        self._orig_env = dict(os.environ)
        os.environ["XDG_CONFIG_HOME"] = str(self.root / "cfg")
        os.environ["XDG_DATA_HOME"] = str(self.root / "data")
        os.environ["XDG_CACHE_HOME"] = str(self.root / "cache")
        os.environ["XDG_STATE_HOME"] = str(self.root / "state")
        os.environ.pop("VSRIG_BIN_CONFIG", None)
        os.environ.pop("VSRIG_BIN_PASSPHRASE", None)

        self.payload = b"\x7fELF" + (b"BINARY_PAYLOAD_" * 2048) + bytes(range(256)) * 32
        self.src_bin = self.root / "SecretRunner"
        self.src_bin.write_bytes(self.payload)
        os.chmod(self.src_bin, 0o755)

        self.passphrase = "correct-horse-battery-staple"
        self.bad_pw_file = self.root / "wrong.pass"
        self.bad_pw_file.write_text("wrong-passphrase\n", encoding="ascii")
        os.chmod(self.bad_pw_file, 0o600)

        self.target_dir = self.root / "game_current"
        self.target_dir.mkdir()
        (self.target_dir / "Vintagestory").write_bytes(b"#!/bin/sh\necho OFFICIAL\n")
        self.launcher = self.root / "launch-vintagestory.sh"
        self.launcher.write_text('#!/bin/sh\nMAIN_EXE="Vintagestory"\n', encoding="ascii")
        os.chmod(self.launcher, 0o755)

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._orig_env)
        self._tmp.cleanup()

    def test_01_encrypt_hides_metadata_yields_keyfile_and_decrypts_via_either(self) -> None:
        cfg = load_bin_config(repo_root=self.repo_root)
        out_vsb = self.root / "secret.vsb"
        key_out = self.root / "cfg" / "vsrig" / "extensions" / "bin" / "secret.vsk1.key"

        pr = pack_binary(
            cfg, self.src_bin, fmt="bin", encrypt=True,
            passphrase=self.passphrase, key_out=key_out, out_path=out_vsb,
        )
        self.assertTrue(pr.encrypted and pr.carrier == "bin")
        self.assertEqual(pr.key_file, key_out)
        self.assertEqual(key_out.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(self.passphrase, key_out.read_text(encoding="ascii"))
        # Encrypted VSB2 MUST NOT leak embedded exe_name or plaintext payload
        raw_blob = out_vsb.read_bytes()
        self.assertNotIn(b"SecretRunner", raw_blob)
        self.assertNotIn(bytes.fromhex(pr.raw_sha256), raw_blob)

        cfg = load_bin_config(repo_root=self.repo_root)
        v_key = verify_asset(cfg, key_file=str(key_out))
        self.assertEqual((v_key.auth_method, v_key.exe_name, v_key.raw_sha256), ("key-file", "SecretRunner", pr.raw_sha256))

        v_pw = verify_asset(cfg, passphrase=self.passphrase)
        self.assertEqual((v_pw.auth_method, v_pw.exe_name, v_pw.raw_sha256), ("passphrase", "SecretRunner", pr.raw_sha256))

        with self.assertRaises(BinError):
            verify_asset(cfg, passphrase_file=str(self.bad_pw_file))

        os.chmod(key_out, 0o644)
        try:
            with self.assertRaises(BinError):
                verify_asset(cfg, key_file=str(key_out))
        finally:
            os.chmod(key_out, 0o600)

    def test_02_lossless_conversion_chain_and_gen_passphrase(self) -> None:
        # CLI --gen-passphrase produces encrypted .vsb + key file + generated passphrase
        out_vsb = self.root / "gen.vsb"
        key_out = self.root / "gen.vsk1.key"
        proc = subprocess.run(
            [self.main_bin, "bin", "pack", "-j", "--gen-passphrase", "--out", str(out_vsb), "--key-out", str(key_out), str(self.src_bin)],
            capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        doc = json.loads(proc.stdout)
        gen_pw = doc["generated_passphrase"]
        self.assertGreaterEqual(len(gen_pw), 20)

        # Convert encrypted .vsb -> unencrypted .txt -> encrypted square .png -> unpack
        cfg = load_bin_config(repo_root=self.repo_root)
        plain_txt = self.root / "plain.txt"
        p2 = pack_binary(cfg, out_vsb, fmt="txt", encrypt=False, passphrase=gen_pw, out_path=plain_txt)
        self.assertEqual((p2.input_carrier, p2.carrier, p2.encrypted), ("bin", "txt", False))

        # Unencrypted txt auto-detects with zero credentials
        v_plain = verify_asset(cfg, source=str(plain_txt))
        self.assertEqual((v_plain.encrypted, v_plain.auth_method, v_plain.exe_name), (False, "none", "SecretRunner"))

        enc_png = self.root / "final.png"
        k2 = self.root / "k2.vsk1.key"
        p3 = pack_binary(cfg, plain_txt, fmt="png", layout="square", encrypt=True, passphrase="second-pass", key_out=k2, out_path=enc_png)
        self.assertEqual((p3.input_carrier, p3.carrier, p3.image_width), ("txt", "png", p3.image_height))

        out_bin = self.root / "restored_runner"
        u = unpack_binary(cfg, out_bin, source=str(enc_png), key_file=str(k2))
        self.assertEqual((u.auth_method, u.exe_name), ("key-file", "SecretRunner"))
        self.assertEqual(out_bin.read_bytes(), self.payload)

    def test_03_smart_locators_url_gist_git_and_8_key_config(self) -> None:
        bus = BinActionBus(repo_root=self.repo_root)
        out_txt = self.root / "vault" / "asset.txt"
        k_cfg = self.root / "cfg" / "vsrig" / "extensions" / "bin" / "cfg.vsk1.key"

        bus.dispatch("bin.config.set", {"key": "asset.format", "value": "txt"})
        bus.dispatch("bin.config.set", {"key": "crypto.encrypt", "value": "true"})
        bus.dispatch("bin.config.set", {"key": "crypto.key_file", "value": str(k_cfg)})

        os.environ["VSRIG_BIN_PASSPHRASE"] = self.passphrase
        pr = bus.dispatch("bin.pack", {"src": str(self.src_bin), "out": str(out_txt)}).data
        os.environ.pop("VSRIG_BIN_PASSPHRASE", None)
        self.assertEqual(pr.asset_path, out_txt)
        self.assertEqual(pr.key_file, k_cfg)

        txt_bytes = out_txt.read_bytes()

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args: object) -> None:
                return None

            def do_GET(self) -> None:
                base = f"http://127.0.0.1:{self.server.server_address[1]}"
                if self.path == "/raw/asset.txt":
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(txt_bytes)))
                    self.end_headers()
                    self.wfile.write(txt_bytes)
                    return
                if self.path == "/gists/abc123def":
                    body = json.dumps({"files": {"asset.txt": {"raw_url": f"{base}/raw/asset.txt"}}}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = httpd.server_address[1]
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        try:
            cfg = load_bin_config(repo_root=self.repo_root)
            config_set(cfg, "source.gist_api_base", f"http://127.0.0.1:{port}/gists")
            cfg = load_bin_config(repo_root=self.repo_root)

            # Apply over URL using embedded exe_name ('SecretRunner') and yielded key file alone
            a_url = apply_swap(
                cfg,
                source=f"http://127.0.0.1:{port}/raw/asset.txt",
                target_dir=self.target_dir,
                launcher_path=self.launcher,
                desktop_path=self.root / "vs.desktop",
            )
            self.assertEqual(a_url.exe_name, "SecretRunner")
            self.assertEqual((self.target_dir / "SecretRunner").read_bytes(), self.payload)

            # Verify via smart gist:<id>/<file> locator
            v_g = verify_asset(cfg, source="gist:abc123def/asset.txt")
            self.assertEqual((v_g.source_kind, v_g.auth_method), ("gist", "key-file"))
        finally:
            httpd.shutdown()
            httpd.server_close()

        # Verify smart git:<repo>#<file>@<ref> locator with unencrypted raw binary
        git_repo = self.root / "asset_repo"
        git_repo.mkdir()
        subprocess.run(["git", "init", "-b", "main", str(git_repo)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(git_repo), "config", "user.email", "test@example.com"], check=True)
        subprocess.run(["git", "-C", str(git_repo), "config", "user.name", "Tester"], check=True)
        (git_repo / "raw_host").write_bytes(self.payload)
        subprocess.run(["git", "-C", str(git_repo), "add", "raw_host"], check=True)
        subprocess.run(["git", "-C", str(git_repo), "commit", "-m", "add raw"], check=True, capture_output=True)

        cfg = load_bin_config(repo_root=self.repo_root)
        config_set(cfg, "asset.source", f"git:{git_repo}#raw_host@main")
        cfg = load_bin_config(repo_root=self.repo_root)
        self.assertTrue(config_check(cfg)["strict_0600"])
        self.assertEqual(config_get(cfg, "asset.source")["value"], f"git:{git_repo}#raw_host@main")

        out_git = self.root / "from_git_raw"
        ug = unpack_binary(cfg, out_git)
        self.assertEqual((ug.source_kind, ug.encrypted, ug.auth_method), ("git", False, "none"))
        self.assertEqual(out_git.read_bytes(), self.payload)
        self.assertTrue(config_unset(cfg, "asset.source")["reverted"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
