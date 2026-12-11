# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.8+20261211
"""Tests for menu TUI, POSIX 12.2 grammar, and TUI-first/CLI-fallback rules."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from vsrig.api import ActionBus
from vsrig.tui.app import (
    build_about_lines,
    build_menu_tree,
    build_readonly_context,
    collect_menu_action_ids,
    compute_scrollbar,
    format_backtitle,
    format_menu_row,
    format_result_lines,
    format_toggle_row,
    format_viewport_badge,
    resolve_theme,
    tui_toggle_params,
    wrap_dialog_lines,
)


class VsRigTuiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.repo = Path(__file__).resolve().parents[1]

    def test_01_themes_and_no_color(self) -> None:
        self.assertEqual(resolve_theme("auto", has_color=True, env={}), "cua")
        self.assertEqual(resolve_theme("auto", has_color=True, env={"NO_COLOR": "1"}), "mono-dark")
        self.assertEqual(resolve_theme("auto", has_color=True, env={"COLORFGBG": "0;15"}), "light")
        self.assertEqual(resolve_theme("dark", has_color=False, env={}), "mono-dark")
        self.assertEqual(resolve_theme("light", has_color=False, env={}), "mono-light")

    def test_02_concise_backtitle_and_zero_leak_about(self) -> None:
        bus = ActionBus(repo_root=self.repo)
        meta = bus.dispatch("core.version").data
        bt = format_backtitle(meta["title"], meta["version"], meta["copyright"], 100, role_tag="CLIENT")
        self.assertIn("VSRig", bt)
        self.assertIn("Copyright (c)", bt)

        about_lines = build_about_lines(meta)
        self.assertEqual(len(about_lines), 4)
        about_txt = "\n".join(about_lines).lower()
        self.assertIn("sandeepan sengupta", about_txt)
        for leak in ("curses", "actionbus", "add-on", "addon", "ibm", "nmtui", "stdlib"):
            self.assertNotIn(leak, about_txt)

    def test_03_readonly_config_and_pickers(self) -> None:
        bus = ActionBus(repo_root=self.repo)
        c_nodes = build_menu_tree(bus.actions(), active_role="client")
        s_nodes = build_menu_tree(bus.actions(), active_role="server")
        all_tui = collect_menu_action_ids(c_nodes) | collect_menu_action_ids(s_nodes)

        self.assertNotIn("config.set", all_tui)
        self.assertNotIn("config.unset", all_tui)
        self.assertIn("config.ls", all_tui)
        self.assertIn("config.check", all_tui)

        for act in bus.actions():
            for p in tui_toggle_params(act):
                self.assertEqual(p.kind, "bool")

        rel_sub = next(n for n in c_nodes if n.label == "Releases")
        use_node = next(k for k in rel_sub.children if k.label == "Use")
        rm_node = next(k for k in rel_sub.children if k.label == "Remove")
        self.assertEqual(use_node.picker_kind, "installed_all")
        self.assertEqual(rm_node.picker_kind, "installed_inactive")

        spec_hs = next(a for a in bus.actions() if a.id == "harmony.status")
        self.assertEqual([x.name for x in tui_toggle_params(spec_hs)], ["offline"])
        hs_lines = format_result_lines(
            "harmony.status",
            {
                "vs_version": "1.22.7",
                "required_major_line": 2,
                "preferred_tfms": ["net10.0"],
                "installed_harmony_version": "stock",
                "local_version": "2.4.2.0",
                "local_source": "stock",
                "remote_version": "2.4.3",
                "remote_source": "network",
                "comparison": "update-available",
                "configured_policy": "stock",
                "configured_flavor": "fat",
                "stock_backup_present": False,
            },
        )
        self.assertTrue(any("Local   : 2.4.2.0 (stock)" in ln for ln in hs_lines))
        self.assertTrue(any("Remote  : 2.4.3 (update-available, network)" in ln for ln in hs_lines))

        ro_lines = format_result_lines("config.ls", {"core.role": "client"})
        self.assertTrue(all(ln == "" or ln.startswith("[RO]") for ln in ro_lines))
        ctx = build_readonly_context(bus.config())
        self.assertTrue(ctx and all(ln.startswith("[RO]") for ln in ctx))

    def test_04_scrollbars_toggles_and_cli_grammar(self) -> None:
        self.assertEqual(compute_scrollbar(5, 8, 0), [])
        sb_mid = compute_scrollbar(14, 6, 4)
        self.assertEqual((sb_mid[0], sb_mid[-1]), ("^", "v"))
        self.assertEqual(format_viewport_badge(4, 6, 14), "[5-10/14]")

        bus = ActionBus(repo_root=self.repo)
        spec_sync = next(a for a in bus.actions() if a.id == "core.sync")
        togs = tui_toggle_params(spec_sync)
        self.assertTrue(togs)
        self.assertIn("[TOGGLE]", format_toggle_row(togs[0], True, width=60))
        self.assertIn("[X]", format_toggle_row(togs[0], True, width=60))

        rel_node = next(n for n in build_menu_tree(bus.actions(), active_role="client") if n.label == "Releases")
        self.assertIn("[>]", format_menu_row(rel_node, selected=True, width=60))

        with tempfile.TemporaryDirectory(prefix="vsrig-posix-") as td:
            root = Path(td)
            env = dict(os.environ)
            env["XDG_CONFIG_HOME"] = str(root / "cfg")
            env["XDG_DATA_HOME"] = str(root / "data")
            env["XDG_CACHE_HOME"] = str(root / "cache")
            env["XDG_STATE_HOME"] = str(root / "state")
            env.pop("VSRIG_CONFIG", None)
            bin_p = str(self.repo / "bin" / "vsrig")

            p1 = subprocess.run([bin_p, "--role=server", "--", "status", "-j"], env=env, capture_output=True, text=True, timeout=15, check=False)
            self.assertEqual(p1.returncode, 0, p1.stderr)
            self.assertEqual(json.loads(p1.stdout)["witness"]["role"], "server")

            p2 = subprocess.run([bin_p, "-rserver", "clean", "-nj", "--cache"], env=env, capture_output=True, text=True, timeout=15, check=False)
            self.assertEqual(p2.returncode, 0, p2.stderr)
            self.assertTrue(json.loads(p2.stdout)["dry_run"])

            p3 = subprocess.run([bin_p, "--tui"], env=env, capture_output=True, text=True, timeout=10, check=False)
            self.assertEqual(p3.returncode, 2)
            self.assertIn("ssh -t", p3.stderr)

    def test_05_default_tui_first_cli_opt_out_and_physical_removal_fallback(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vsrig-strip-tui-") as td:
            root = Path(td)
            env = dict(os.environ)
            env["XDG_CONFIG_HOME"] = str(root / "cfg")
            env["XDG_DATA_HOME"] = str(root / "data")
            env["XDG_CACHE_HOME"] = str(root / "cache")
            env["XDG_STATE_HOME"] = str(root / "state")
            env.pop("VSRIG_CONFIG", None)
            env.pop("PYTHONPATH", None)

            full_bin = str(self.repo / "bin" / "vsrig")
            r_def = subprocess.run([full_bin, "config", "get", "ui.default_mode"], env=env, capture_output=True, text=True, timeout=10, check=False)
            self.assertEqual(r_def.returncode, 0, r_def.stderr)
            self.assertEqual(r_def.stdout.strip(), "auto")

            r_opt = subprocess.run([full_bin, "config", "set", "ui.default_mode", "cli"], env=env, capture_output=True, text=True, timeout=10, check=False)
            self.assertEqual(r_opt.returncode, 0, r_opt.stderr)
            r_bare_cli = subprocess.run([full_bin], env=env, capture_output=True, text=True, timeout=10, check=False)
            self.assertEqual(r_bare_cli.returncode, 2)
            self.assertNotIn("falling back", r_bare_cli.stderr)
            self.assertIn("Usage:", r_bare_cli.stderr)

            subprocess.run([full_bin, "config", "unset", "ui.default_mode"], env=env, check=True, capture_output=True)
            stripped = root / "vsrig"
            shutil.copytree(self.repo, stripped, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
            shutil.rmtree(stripped / "src" / "vsrig" / "tui")
            bin_p = str(stripped / "bin" / "vsrig")

            r_st = subprocess.run([bin_p, "status", "-j"], env=env, capture_output=True, text=True, timeout=15, check=False)
            self.assertEqual(r_st.returncode, 0, r_st.stderr)
            self.assertEqual(json.loads(r_st.stdout)["witness"]["role"], "client")

            r_bare = subprocess.run([bin_p], env=env, capture_output=True, text=True, timeout=10, check=False)
            self.assertEqual(r_bare.returncode, 2)
            self.assertIn("falling back to CLI", r_bare.stderr)
            self.assertNotIn("Traceback", r_bare.stderr)

            r_tui = subprocess.run([bin_p, "--tui"], env=env, capture_output=True, text=True, timeout=10, check=False)
            self.assertEqual(r_tui.returncode, 1)
            self.assertIn("Interactive UI is not available", r_tui.stderr)
            self.assertNotIn("Traceback", r_tui.stderr)

    def test_06_discovered_extensions_and_duck_typed_formatters(self) -> None:
        from vsrig.addons import discover_addons

        wrapped = wrap_dialog_lines(["[RO] asset.source = " + ("a" * 90)], 40)
        self.assertGreater(len(wrapped), 2)
        self.assertTrue(all(len(x) <= 40 and x.startswith("[RO]") for x in wrapped))

        # Duck-typed witness & action result formatting (decoupled from extension internals)
        fake_w = SimpleNamespace(
            cli_installed=True,
            daemon_active=True,
            joined_networks=("0123456789abcdef",),
            firewall_backend="ufw",
            port=42420,
            interface_glob="zt+",
            advisories=(),
        )
        w_lines = format_result_lines("net.status", {"witness": fake_w})
        self.assertTrue(any("0123********cdef" in ln for ln in w_lines))
        self.assertFalse(any("0123456789abcdef" in ln for ln in w_lines))

        fake_act = SimpleNamespace(
            action="up",
            dry_run=True,
            daemon_started=False,
            networks_changed=(),
            firewall_rules_applied=2,
        )
        a_lines = format_result_lines("net.up", fake_act)
        self.assertTrue(any("Action   : up (dry-run)" in ln for ln in a_lines))
        self.assertTrue(any("Firewall : 2 rule(s)" in ln for ln in a_lines))

        # Exercise every discovered extension's read-only status & context generically
        with tempfile.TemporaryDirectory(prefix="vsrig-tui-ext-") as td:
            r = Path(td)
            orig = dict(os.environ)
            try:
                os.environ["XDG_CONFIG_HOME"] = str(r / "cfg")
                os.environ["XDG_DATA_HOME"] = str(r / "data")
                os.environ["XDG_CACHE_HOME"] = str(r / "cache")
                os.environ["XDG_STATE_HOME"] = str(r / "state")

                bus = ActionBus(role="client", repo_root=self.repo)
                addons = discover_addons(bus.config())
                tree = build_menu_tree(bus.actions(), active_role="client", extensions=addons)
                labels = {n.label for n in tree}
                for ns, desc in addons.items():
                    self.assertIn(desc.title, labels)
                    ebus = desc.bus_factory(None)
                    ro_ctx = build_readonly_context(ebus.config())
                    self.assertTrue(all(ln.startswith("[RO]") for ln in ro_ctx))
                    st_id = f"{ns}.status"
                    if st_id in ebus.supported_actions():
                        lines = format_result_lines(st_id, ebus.dispatch(st_id).data)
                        self.assertTrue(lines)
                        self.assertFalse(any("object at 0x" in ln for ln in lines))
            finally:
                os.environ.clear()
                os.environ.update(orig)


if __name__ == "__main__":
    unittest.main(verbosity=2)
