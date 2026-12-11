# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.4+20261211
"""Tests for relocatable in-tree extensions/*, ACE guard, and physical removal safety."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from vsrig.addons import discover_addons
from vsrig.api import ActionBus
from vsrig.tui.app import build_menu_tree, collect_menu_action_ids


class AddonProtocolTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="vsrig-ext-test-")
        self.root = Path(self._tmp.name)
        self.repo = Path(__file__).resolve().parents[1]
        self._orig_env = dict(os.environ)
        os.environ["XDG_CONFIG_HOME"] = str(self.root / "cfg")
        os.environ["XDG_DATA_HOME"] = str(self.root / "data")
        os.environ["XDG_CACHE_HOME"] = str(self.root / "cache")
        os.environ["XDG_STATE_HOME"] = str(self.root / "state")
        os.environ.pop("VSRIG_CONFIG", None)

        self.pkg_dir = self.root / "demo_pkg"
        self.pkg_dir.mkdir(mode=0o700)
        os.chmod(self.pkg_dir, 0o700)
        (self.pkg_dir / "demo_addon_mod.py").write_text(
            'import json, sys\n'
            'from dataclasses import dataclass\n'
            '@dataclass(frozen=True)\n'
            'class Spec:\n'
            '    id: str\n'
            '    cli: str\n'
            '    summary: str\n'
            '    mutates: bool = False\n'
            '    needs_root: str = "never"\n'
            '    params: tuple = ()\n'
            'class Bus:\n'
            '    def actions(self): return (Spec("demo.ping", "ping", "Demo ping"),)\n'
            '    def dispatch(self, aid, params=None, sink=None): return type("R", (), {"data": {"pong": True}})()\n'
            '@dataclass(frozen=True)\n'
            'class Desc:\n'
            '    namespace: str = "demo"\n'
            '    title: str = "Demo"\n'
            '    summary: str = "Manage demo operations"\n'
            '    version: str = "1.0.0"\n'
            '    bus_factory: object = lambda _c=None: Bus()\n'
            '    cli_main: object = lambda argv: (sys.stdout.write(json.dumps({"argv": argv}) + "\\n") and 0) or 0\n'
            '    suspend_for_priv: bool = False\n'
            '    usage_hint: str = "<command>"\n'
            'def get_addon(): return Desc()\n',
            encoding="ascii",
        )

        self.user_ext_dir = Path(os.environ["XDG_DATA_HOME"]) / "vsrig" / "extensions"
        self.user_ext_dir.mkdir(parents=True, mode=0o700)
        os.chmod(self.user_ext_dir, 0o700)
        self.manifest = self.user_ext_dir / "demo.toml"
        self.manifest.write_text(
            f'package_path = "{self.pkg_dir}"\nmodule = "demo_addon_mod"\nfactory = "get_addon"\n',
            encoding="ascii",
        )
        os.chmod(self.manifest, 0o600)

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._orig_env)
        self._tmp.cleanup()

    def test_01_intree_and_user_extensions_mount_seamlessly(self) -> None:
        bus = ActionBus(repo_root=self.repo)
        exts = discover_addons(bus.config())
        self.assertIn("demo", exts)

        ext_root = self.repo / "extensions"
        intree_names = sorted(p.parent.name for p in ext_root.glob("*/extension.toml")) if ext_root.is_dir() else []
        for nm in intree_names:
            self.assertIn(nm, exts)

        bin_p = str(self.repo / "bin" / "vsrig")
        p_h = subprocess.run([bin_p, "--help"], capture_output=True, text=True, timeout=10, check=False)
        self.assertEqual(p_h.returncode, 0, p_h.stderr)
        self.assertNotIn("Add-on", p_h.stdout)
        self.assertIn("demo", p_h.stdout)
        for nm in intree_names:
            self.assertIn(f"  {nm} ", p_h.stdout)

        p_run = subprocess.run([bin_p, "demo", "ping", "-j"], capture_output=True, text=True, timeout=10, check=False)
        self.assertEqual(p_run.returncode, 0, p_run.stderr)
        self.assertEqual(json.loads(p_run.stdout)["argv"], ["ping", "-j"])

        tree = build_menu_tree(bus.actions(), active_role="client", extensions=exts)
        labels = [n.label for n in tree]
        self.assertIn("Demo", labels)
        for nm in intree_names:
            self.assertIn(exts[nm].title, labels)
        self.assertFalse(any("add-on" in lb.lower() for lb in labels))
        self.assertIn("demo.ping", collect_menu_action_ids(tree))

    def test_02_reject_world_writable_user_extension_directory(self) -> None:
        os.chmod(self.user_ext_dir, 0o777)
        try:
            bus = ActionBus(repo_root=self.repo)
            self.assertNotIn("demo", discover_addons(bus.config()))
        finally:
            os.chmod(self.user_ext_dir, 0o700)

    def test_03_physical_extensions_removal_keeps_core_clean(self) -> None:
        self.manifest.unlink()
        bus = ActionBus(repo_root=self.repo)
        pre_namespaces = sorted(discover_addons(bus.config()).keys())

        with tempfile.TemporaryDirectory(prefix="vsrig-strip-ext-") as td:
            stripped = Path(td) / "vsrig"
            shutil.copytree(self.repo, stripped, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
            if (stripped / "extensions").is_dir():
                shutil.rmtree(stripped / "extensions")
            env = dict(os.environ)
            env.pop("PYTHONPATH", None)
            bin_p = str(stripped / "bin" / "vsrig")

            p_st = subprocess.run([bin_p, "status", "-j"], env=env, capture_output=True, text=True, timeout=15, check=False)
            self.assertEqual(p_st.returncode, 0, p_st.stderr)
            self.assertEqual(json.loads(p_st.stdout)["witness"]["role"], "client")

            p_h = subprocess.run([bin_p, "--help"], env=env, capture_output=True, text=True, timeout=10, check=False)
            self.assertEqual(p_h.returncode, 0, p_h.stderr)
            for ns in pre_namespaces:
                self.assertNotIn(f"  {ns} ", p_h.stdout)
            self.assertNotIn("Traceback", p_h.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
