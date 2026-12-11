# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.5+20261211
"""Tests for VSB2 carriers (bin/png/txt/raw), ELF-BCJ codecs, tamper checks, and CLI grammar."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from vsrig_bin.addon import get_addon
from vsrig_bin.core.codecs import available_codecs, pack_frame_with_key, race_compress, unpack_frame_detailed
from vsrig_bin.core.config import load_bin_config
from vsrig_bin.core.models import BinError
from vsrig_bin.core.png_io import BLOCK_ALIGN, decode_rgb_png, encode_rgb_png
from vsrig_bin.core.swap import apply_swap, pack_binary, restore_default, unpack_binary, verify_asset


class BinTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="vsrig-bin-test-")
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

        # Synthetic x86-like ELF payload with repeating CALL opcodes to exercise BCJ + LZMA2
        self.payload = b"\x7fELF" + (b"\xe8\x04\x00\x00\x00\x90\x55\x48\x89\xe5" * 4096) + bytes(range(256)) * 32
        self.src_bin = self.root / "CustomHost"
        self.src_bin.write_bytes(self.payload)
        os.chmod(self.src_bin, 0o755)

        self.target_dir = self.root / "game_current"
        self.target_dir.mkdir()
        (self.target_dir / "Vintagestory").write_bytes(b"#!/bin/sh\necho OFFICIAL\n")
        self.launcher = self.root / "launch-vintagestory.sh"
        self.launcher.write_text('#!/bin/sh\nMAIN_EXE="Vintagestory"\nexec "$MAIN_EXE"\n', encoding="ascii")
        os.chmod(self.launcher, 0o755)

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._orig_env)
        self._tmp.cleanup()

    def test_01_elf_bcj_codecs_and_square_gist_png_roundtrip(self) -> None:
        codecs = available_codecs()
        self.assertIn("zlib", codecs)
        self.assertIn("lzma-x86", codecs)
        impl, comp, cands = race_compress(self.payload, codec="auto")
        self.assertGreaterEqual(len(cands), 5)
        frame, km = pack_frame_with_key(self.payload, impl, comp, exe_name="CustomHost")
        self.assertIsNone(km)

        png_sq, w_sq, h_sq = encode_rgb_png(frame, layout="square")
        self.assertEqual(w_sq, h_sq)
        self.assertEqual(w_sq % BLOCK_ALIGN, 0)
        buf_sq, dw_sq, dh_sq = decode_rgb_png(png_sq)
        self.assertEqual((dw_sq, dh_sq), (w_sq, h_sq))
        raw_sq, exe_sq, _, _, _, _ = unpack_frame_detailed(buf_sq)
        self.assertEqual(raw_sq, self.payload)
        self.assertEqual(exe_sq, "CustomHost")

        png_g, w_g, h_g = encode_rgb_png(frame, layout="gist", width=890)
        self.assertEqual(w_g, 896)
        self.assertEqual(h_g % BLOCK_ALIGN, 0)
        buf_g, _, _ = decode_rgb_png(png_g)
        raw_g, _, _, _, _, _ = unpack_frame_detailed(buf_g)
        self.assertEqual(raw_g, self.payload)

    def test_02_bin_carrier_smallest_footprint_and_tamper_detection(self) -> None:
        cfg = load_bin_config(repo_root=self.repo_root)
        r_bin = pack_binary(cfg, self.src_bin, fmt="bin", exe_name="CustomHost", out_path=self.root / "p.vsb")
        r_png = pack_binary(cfg, self.src_bin, fmt="png", layout="gist", exe_name="CustomHost", out_path=self.root / "p.png")
        r_txt = pack_binary(cfg, self.src_bin, fmt="txt", exe_name="CustomHost", out_path=self.root / "p.txt")
        self.assertLessEqual(r_bin.stored_size, r_png.stored_size)
        self.assertLess(r_bin.stored_size, r_txt.stored_size)

        cfg = load_bin_config(repo_root=self.repo_root)
        self.assertEqual(verify_asset(cfg, source=str(r_bin.asset_path)).raw_sha256, r_bin.raw_sha256)
        self.assertEqual(verify_asset(cfg, source=str(r_png.asset_path)).raw_sha256, r_png.raw_sha256)

        corrupt = bytearray(r_png.asset_path.read_bytes())
        corrupt[len(corrupt) // 2] ^= 0x01
        r_png.asset_path.write_bytes(bytes(corrupt))
        with self.assertRaises(BinError):
            verify_asset(cfg, source=str(r_png.asset_path))

    def test_03_self_describing_apply_idempotent_and_restore(self) -> None:
        cfg = load_bin_config(repo_root=self.repo_root)
        pres = pack_binary(
            cfg, self.src_bin, fmt="bin", exe_name="CustomHost",
            target_dir=self.target_dir, launcher_path=self.launcher,
        )
        # Zero sidecars created
        self.assertFalse(pres.asset_path.with_suffix(".codec.toml").exists())

        cfg = load_bin_config(repo_root=self.repo_root)
        desk = self.root / "apps" / "vintagestory-vsrig.desktop"
        a1 = apply_swap(cfg, desktop_path=desk)
        self.assertEqual(a1.exe_name, "CustomHost")
        self.assertEqual(a1.installed_path.read_bytes(), self.payload)
        self.assertEqual(a1.installed_path.stat().st_mode & 0o777, 0o755)
        self.assertIn('MAIN_EXE="CustomHost"', self.launcher.read_text(encoding="ascii"))
        self.assertTrue(a1.desktop_updated and desk.is_file())

        a2 = apply_swap(cfg, desktop_path=desk)
        self.assertEqual(a2.metrics.files_mutated, 0)

        restore_default(cfg, desktop_path=desk, remove_installed=True)
        self.assertIn('MAIN_EXE="Vintagestory"', self.launcher.read_text(encoding="ascii"))
        self.assertFalse((self.target_dir / "CustomHost").exists())

    def test_04_raw_storage_and_unpack(self) -> None:
        cfg = load_bin_config(repo_root=self.repo_root)
        pres = pack_binary(cfg, self.src_bin, fmt="raw", exe_name="CustomHost")
        cfg = load_bin_config(repo_root=self.repo_root)
        self.assertEqual(verify_asset(cfg).raw_sha256, pres.raw_sha256)
        out1 = self.root / "unpacked_bin"
        u = unpack_binary(cfg, out1, executable=False)
        self.assertEqual(out1.read_bytes(), self.payload)
        self.assertEqual(out1.stat().st_mode & 0o777, 0o600)
        self.assertEqual(u.carrier, "raw")

    def test_05_cli_grammar_redaction_and_addon_contract(self) -> None:
        cfg = load_bin_config(repo_root=self.repo_root)
        for bad in ("../evil", "a/b", "..", ""):
            with self.assertRaises(BinError):
                pack_binary(cfg, self.src_bin, fmt="raw", exe_name=bad)

        p_bad = subprocess.run([self.main_bin, "bin", "pack", str(self.src_bin), "--name", "CustomHost"], capture_output=True, text=True, timeout=15, check=False)
        self.assertEqual(p_bad.returncode, 2)
        self.assertIn("Options must precede operands", p_bad.stderr)

        r1 = subprocess.run(
            [self.main_bin, "bin", "pack", "-j", "--fmt", "png", "--layout", "gist", "--width", "896", "--name", "CustomHost", str(self.src_bin)],
            capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(r1.returncode, 0, r1.stderr)
        self.assertNotIn("CustomHost", r1.stdout)
        doc = json.loads(r1.stdout)
        self.assertEqual((doc["carrier"], doc["layout"], doc["image_width"]), ("png", "gist", 896))

        r2 = subprocess.run([self.main_bin, "bin", "status", "-j", "--reveal"], capture_output=True, text=True, timeout=15, check=False)
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertEqual(json.loads(r2.stdout)["exe_name"], "CustomHost")

        desc = get_addon()
        self.assertEqual(desc.namespace, "bin")
        self.assertFalse(desc.suspend_for_priv)


if __name__ == "__main__":
    unittest.main(verbosity=2)
