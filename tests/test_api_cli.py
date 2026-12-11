# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.1+20261211
"""Tests for POSIX 12.2 CLI grammar, ActionBus parity, cache-first repair, and safe clean."""

from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

from vsrig.api import ActionBus, load_actions
from vsrig.core.install import clean, extract_archive_safe, repair
from vsrig.core.models import VsRigError


def _make_tgz(dest: Path, files: dict[str, bytes]) -> str:
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(dest, "w:gz") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            ti.mode = 0o755 if name.endswith("Vintagestory") else 0o644
            tf.addfile(ti, io.BytesIO(data))
    return hashlib.md5(dest.read_bytes()).hexdigest()


class VsRigApiCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="vsrig-p4a2-p1-")
        self.root = Path(self._tmp.name)
        self.repo = Path(__file__).resolve().parents[1]
        self._orig_env = dict(os.environ)
        os.environ["XDG_CONFIG_HOME"] = str(self.root / "cfg")
        os.environ["XDG_DATA_HOME"] = str(self.root / "data")
        os.environ["XDG_CACHE_HOME"] = str(self.root / "cache")
        os.environ["XDG_STATE_HOME"] = str(self.root / "state")
        os.environ.pop("VSRIG_CONFIG", None)

        dn_dir = Path(os.environ["XDG_DATA_HOME"]) / "vsrig" / "dotnet"
        dn_dir.mkdir(parents=True)
        dn = dn_dir / "dotnet"
        dn.write_text("#!/bin/sh\necho 'Microsoft.NETCore.App 10.0.99 [/tmp/fake]'\n", encoding="ascii")
        os.chmod(dn, 0o755)

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._orig_env)
        self._tmp.cleanup()

    def test_01_registry_bus_exact_parity(self) -> None:
        bus = ActionBus(repo_root=self.repo)
        spec_ids = {s.id for s in load_actions(self.repo)}
        self.assertEqual(spec_ids, set(bus.supported_actions()))

    def test_02_posix_12_2_strict_options_before_operands(self) -> None:
        bin_p = str(self.repo / "bin" / "vsrig")
        p_bad = subprocess.run([bin_p, "config", "set", "release.channel", "unstable", "--json"], capture_output=True, text=True, timeout=15, check=False)
        self.assertEqual(p_bad.returncode, 2)
        self.assertIn("Options must precede operands", p_bad.stderr)

        p_ok = subprocess.run([bin_p, "config", "set", "-j", "release.channel", "unstable"], capture_output=True, text=True, timeout=15, check=False)
        self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
        self.assertEqual(json.loads(p_ok.stdout)["value"], "unstable")

        p_hlp = subprocess.run([bin_p, "repair", "--help"], capture_output=True, text=True, timeout=15, check=False)
        self.assertEqual(p_hlp.returncode, 0)
        self.assertIn("Usage: vsrig", p_hlp.stdout)

    def test_03_cache_first_repair_preserves_custom_binary_and_user_data(self) -> None:
        bus = ActionBus(repo_root=self.repo)
        cfg = bus.config()
        arc = cfg.downloads_dir / "vs_client_linux-x64_1.22.7.tar.gz"
        _make_tgz(arc, {"vintagestory/Vintagestory": b"#!/bin/sh\necho GOOD\n", "vintagestory/assets/core.txt": b"OFFICIAL"})

        vdir = cfg.versions_dir / "1.22.7"
        extract_archive_safe(arc, vdir)
        cfg.current_link.symlink_to(vdir)

        (vdir / "assets" / "core.txt").write_bytes(b"CORRUPTED")
        custom_bin = vdir / "CustomLauncherBin"
        custom_bin.write_bytes(b"USER_CUSTOM_BINARY")
        os.chmod(custom_bin, 0o755)
        user_save = Path(os.environ["XDG_CONFIG_HOME"]) / "VintagestoryData" / "Saves" / "world.vcdbs"
        user_save.parent.mkdir(parents=True)
        user_save.write_bytes(b"WORLD_DATA")

        res = repair(cfg, offline=True)
        self.assertTrue(res["used_cached_archive"])
        self.assertEqual(res["downloaded_bytes"], 0)
        self.assertGreater(res["saved_bytes"], 0)
        self.assertEqual((vdir / "assets" / "core.txt").read_bytes(), b"OFFICIAL")
        self.assertTrue(custom_bin.is_file())
        self.assertEqual(custom_bin.read_bytes(), b"USER_CUSTOM_BINARY")
        self.assertEqual(user_save.read_bytes(), b"WORLD_DATA")

    def test_04_safe_clean_preserves_user_data_custom_binary_and_launcher(self) -> None:
        bus = ActionBus(repo_root=self.repo)
        cfg = bus.config()
        arc = cfg.downloads_dir / "vs_client_linux-x64_1.22.7.tar.gz"
        _make_tgz(arc, {"vintagestory/Vintagestory": b"#!/bin/sh\necho OFFICIAL\n", "vintagestory/assets/core.txt": b"OFFICIAL"})
        vdir = cfg.versions_dir / "1.22.7"
        extract_archive_safe(arc, vdir)
        cfg.current_link.symlink_to(vdir)

        custom_bin = vdir / "CustomHost"
        custom_bin.write_bytes(b"KEEP_ME")
        cfg.bin_dir.mkdir(parents=True, exist_ok=True)
        launcher = cfg.bin_dir / "launch-vintagestory.sh"
        launcher.write_text('#!/bin/sh\nMAIN_EXE="CustomHost"\n', encoding="ascii")
        user_save = Path(os.environ["XDG_CONFIG_HOME"]) / "VintagestoryData" / "clientsettings.json"
        user_save.parent.mkdir(parents=True)
        user_save.write_text("{}", encoding="ascii")

        with self.assertRaises(VsRigError) as ctx:
            clean(cfg, versions=True, confirm=False)
        self.assertEqual(ctx.exception.exit_code, 2)

        out = clean(cfg, cache=True, versions=True, confirm=True)
        self.assertGreater(out["freed_bytes"], 0)
        self.assertFalse((vdir / "Vintagestory").exists())
        self.assertFalse((vdir / "assets" / "core.txt").exists())
        self.assertFalse(cfg.cache_dir.exists())
        self.assertTrue(custom_bin.is_file())
        self.assertTrue(launcher.is_file())
        self.assertTrue(user_save.is_file())


if __name__ == "__main__":
    unittest.main(verbosity=2)
