# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.2+20261211
"""XDG-isolated tests for core (client x86_64, server x86_64, server aarch64 overlay)."""

from __future__ import annotations

import hashlib
import http.server
import io
import json
import os
import subprocess
import tarfile
import tempfile
import threading
import tomllib
import unittest
from pathlib import Path

from vsrig.core.config import load_config
from vsrig.core.install import extract_archive_safe, remove_version, sync
from vsrig.core.models import RunMetrics, VsRigError
from vsrig.core.probe import has_exact_dotnet_major


def _make_tar_gz(dest: Path, entries: dict[str, bytes]) -> tuple[str, int]:
    with tarfile.open(dest, "w:gz") as tf:
        for name, data in entries.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            ti.mode = 0o755 if not name.endswith(".dll") and not name.endswith(".json") else 0o644
            tf.addfile(ti, io.BytesIO(data))
    raw = dest.read_bytes()
    return (hashlib.md5(raw).hexdigest(), len(raw))


class CoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="vsrig-p1-test-")
        self.root = Path(self._tmp.name)
        self.srv_dir = self.root / "srv"
        self.srv_dir.mkdir()
        self.repo_root = Path(__file__).resolve().parents[1]

        self._orig_env = dict(os.environ)
        os.environ["XDG_CONFIG_HOME"] = str(self.root / "cfg")
        os.environ["XDG_DATA_HOME"] = str(self.root / "data")
        os.environ["XDG_CACHE_HOME"] = str(self.root / "cache")
        os.environ["XDG_STATE_HOME"] = str(self.root / "state")
        os.environ.pop("VSRIG_CONFIG", None)

        # Seed isolated fake .NET 10.0 runtime
        dn_dir = Path(os.environ["XDG_DATA_HOME"]) / "vsrig" / "dotnet"
        dn_dir.mkdir(parents=True)
        dn = dn_dir / "dotnet"
        dn.write_text("#!/bin/sh\necho 'Microsoft.NETCore.App 10.0.99 [/tmp/fake]'\n", encoding="ascii")
        os.chmod(dn, 0o755)

        # Build synthetic client, flat server, and ARM64 overlay archives
        c27_md5, c27_sz = _make_tar_gz(
            self.srv_dir / "vs_client_linux-x64_1.22.7.tar.gz",
            {"vintagestory/Vintagestory": b"#!/bin/sh\necho CLIENT_1.22.7\n", "vintagestory/assets/a.bin": b"A" * 4096},
        )
        c26_md5, c26_sz = _make_tar_gz(
            self.srv_dir / "vs_client_linux-x64_1.22.6.tar.gz",
            {"vintagestory/Vintagestory": b"#!/bin/sh\necho CLIENT_1.22.6\n", "vintagestory/assets/a.bin": b"B" * 4096},
        )
        s27_md5, s27_sz = _make_tar_gz(
            self.srv_dir / "vs_server_linux-x64_1.22.7.tar.gz",
            {
                "VintagestoryServer": b"X64_NATIVE_STUB",
                "VintagestoryServer.dll": b"X64_DLL",
                "VintagestoryServer.deps.json": b"{}",
                "VintagestoryServer.pdb": b"PDB",
                "VintagestoryServer.runtimeconfig.json": b"{}",
                "Lib/0Harmony.dll": b"X64_HARM",
                "assets/world.json": b"{}",
            },
        )
        _make_tar_gz(
            self.srv_dir / "vs_arm64_overlay_1.22.7.tar.gz",
            {
                "server/VintagestoryServer": b"ARM64_NATIVE_BIN",
                "server/VintagestoryServer.dll": b"ARM64_DLL",
                "server/Lib/0Harmony.dll": b"ARM64_HARM_240",
            },
        )

        self.meta = {
            "c27": (c27_md5, c27_sz),
            "c26": (c26_md5, c26_sz),
            "s27": (s27_md5, s27_sz),
        }

        srv_dir = self.srv_dir
        meta = self.meta

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args: object) -> None:
                return None

            def do_GET(self) -> None:
                base = f"http://127.0.0.1:{self.server.server_address[1]}"
                if self.path == "/stable.json":
                    etag = '"vs-p1-etag-1"'
                    if self.headers.get("If-None-Match") == etag:
                        self.send_response(304)
                        self.send_header("ETag", etag)
                        self.end_headers()
                        return
                    feed = {
                        "1.22.7": {
                            "linux": {
                                "filename": "vs_client_linux-x64_1.22.7.tar.gz",
                                "filesize": f"{meta['c27'][1]} B",
                                "md5": meta["c27"][0],
                                "urls": {"cdn": f"{base}/vs_client_linux-x64_1.22.7.tar.gz"},
                            },
                            "linuxserver": {
                                "filename": "vs_server_linux-x64_1.22.7.tar.gz",
                                "filesize": f"{meta['s27'][1]} B",
                                "md5": meta["s27"][0],
                                "urls": {"cdn": f"{base}/vs_server_linux-x64_1.22.7.tar.gz"},
                            },
                        },
                        "1.22.6": {
                            "linux": {
                                "filename": "vs_client_linux-x64_1.22.6.tar.gz",
                                "filesize": f"{meta['c26'][1]} B",
                                "md5": meta["c26"][0],
                                "urls": {"cdn": f"{base}/vs_client_linux-x64_1.22.6.tar.gz"},
                            }
                        },
                    }
                    body = json.dumps(feed).encode("utf-8")
                    self.send_response(200)
                    self.send_header("ETag", etag)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if self.path == "/arm64-releases":
                    rels = [
                        {
                            "tag_name": "v1.22.7",
                            "assets": [
                                {
                                    "name": "vs_arm64_overlay_1.22.7.tar.gz",
                                    "browser_download_url": f"{base}/vs_arm64_overlay_1.22.7.tar.gz",
                                }
                            ],
                        }
                    ]
                    body = json.dumps(rels).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                fp = srv_dir / self.path.lstrip("/")
                if not fp.is_file():
                    self.send_response(404)
                    self.end_headers()
                    return
                data = fp.read_bytes()
                rng = self.headers.get("Range")
                if rng and rng.startswith("bytes="):
                    start = int(rng.split("=", 1)[1].split("-", 1)[0])
                    if start >= len(data):
                        self.send_response(416)
                        self.end_headers()
                        return
                    chunk = data[start:]
                    self.send_response(206)
                    self.send_header("Content-Range", f"bytes {start}-{len(data) - 1}/{len(data)}")
                    self.send_header("Content-Length", str(len(chunk)))
                    self.end_headers()
                    self.wfile.write(chunk)
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self._srv_thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._srv_thread.start()

        cfg_dir = Path(os.environ["XDG_CONFIG_HOME"]) / "vsrig"
        cfg_dir.mkdir(parents=True)
        (cfg_dir / "config.toml").write_text(
            f'[release]\nstable_api_url = "http://127.0.0.1:{self.port}/stable.json"\n'
            f'arm64_overlay_api_url = "http://127.0.0.1:{self.port}/arm64-releases"\n',
            encoding="ascii",
        )

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        os.environ.clear()
        os.environ.update(self._orig_env)
        self._tmp.cleanup()

    def test_01_exact_dotnet_major_matching(self) -> None:
        self.assertFalse(has_exact_dotnet_major(("11.0.0", "8.0.11"), "10.0"))
        self.assertTrue(has_exact_dotnet_major(("10.0.15",), "10.0"))

    def test_02_client_416_304_206_and_offline(self) -> None:
        cfg = load_config(role_override="client", repo_root=self.repo_root)
        # Seed oversized stale .part -> triggers HTTP 416 reset
        cfg.downloads_dir.mkdir(parents=True, exist_ok=True)
        (cfg.downloads_dir / "vs_client_linux-x64_1.22.7.tar.gz.part").write_bytes(b"X" * 65536)

        res1 = sync(cfg)
        self.assertEqual(res1.target_version, "1.22.7")
        self.assertTrue((cfg.current_link / "Vintagestory").is_file())

        # Second sync hits ETag 304 -> 0B downloaded, >0B saved, 0 mutated
        res2 = sync(cfg)
        self.assertEqual(res2.metrics.http_304_hits, 1)
        self.assertEqual(res2.metrics.downloaded_bytes, 0)
        self.assertGreater(res2.metrics.saved_bytes, 0)
        self.assertEqual(res2.metrics.files_mutated, 0)
        proof_doc = tomllib.loads(res2.proof_path.read_text(encoding="ascii"))
        self.assertEqual(proof_doc["verdict"], "OPTIMAL_VERIFIED")
        self.assertEqual(res2.proof_path.stat().st_mode & 0o777, 0o600)

        # Seed 128-byte valid prefix for v1.22.6 -> HTTP 206 Range resume
        src26 = (self.srv_dir / "vs_client_linux-x64_1.22.6.tar.gz").read_bytes()
        (cfg.downloads_dir / "vs_client_linux-x64_1.22.6.tar.gz.part").write_bytes(src26[:128])
        res3 = sync(cfg, version="1.22.6")
        self.assertEqual(res3.metrics.range_resumed_bytes, 128)
        self.assertEqual(cfg.current_link.resolve().name, "1.22.6")

        # Offline switch back to 1.22.7 + active removal guard
        res4 = sync(cfg, version="1.22.7", offline=True)
        self.assertEqual(res4.target_version, "1.22.7")
        self.assertEqual(res4.metrics.downloaded_bytes, 0)
        with self.assertRaises(VsRigError):
            remove_version(cfg, "1.22.7", RunMetrics())
        remove_version(cfg, "1.22.6", RunMetrics())

    def test_03_server_x64_and_systemd(self) -> None:
        cfg = load_config(role_override="server", repo_root=self.repo_root)
        res = sync(cfg, arch_override="x86_64")
        self.assertEqual(res.role, "server")
        self.assertEqual(res.target_version, "1.22.7")
        self.assertFalse(res.metrics.arm64_overlay_applied)
        self.assertEqual((res.install_dir / "VintagestoryServer").read_bytes(), b"X64_NATIVE_STUB")
        self.assertTrue(res.launcher_path.is_file())
        self.assertIsNotNone(res.systemd_unit_path)
        assert res.systemd_unit_path is not None
        self.assertIn("--dataPath", res.launcher_path.read_text(encoding="ascii"))
        self.assertTrue(res.systemd_unit_path.is_file())

    def test_04_oracle_server_aarch64_overlay(self) -> None:
        cfg = load_config(role_override="server", repo_root=self.repo_root)
        res = sync(cfg, arch_override="aarch64")
        self.assertTrue(res.metrics.arm64_overlay_applied)
        self.assertEqual((res.install_dir / "VintagestoryServer").read_bytes(), b"ARM64_NATIVE_BIN")
        self.assertEqual((res.install_dir / "Lib" / "0Harmony.dll").read_bytes(), b"ARM64_HARM_240")
        self.assertFalse((res.install_dir / "VintagestoryServer.pdb").exists())
        self.assertTrue((res.install_dir / "assets" / "world.json").is_file())

    def test_05_path_traversal_rejected(self) -> None:
        evil = self.root / "evil.tar.gz"
        _make_tar_gz(evil, {"../escape.txt": b"EVIL"})
        with self.assertRaises(VsRigError):
            extract_archive_safe(evil, self.root / "evil_out")

    def test_06_ssh_nontty_json_cli(self) -> None:
        proc = subprocess.run(
            [str(self.repo_root / "bin" / "vsrig"), "status", "--json"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("\r", proc.stdout + proc.stderr)
        doc = json.loads(proc.stdout)
        self.assertEqual(doc["witness"]["role"], "client")


if __name__ == "__main__":
    unittest.main(verbosity=2)
