# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.5+20261211
"""Tests for streamlined zero-config ZeroTier status, up, down, and firewall rules."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vsrig_net.addon import get_addon
from vsrig_net.api import NetActionBus
from vsrig_net.core.config import load_net_config, mask_zt_id, validate_zt_id
from vsrig_net.core.manager import down_network, up_network
from vsrig_net.core.models import NetError
from vsrig_net.core.probe import probe_network


class StreamlinedNetTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="vsrig-net-slim-")
        self.root = Path(self._tmp.name)
        self.repo_root = Path(__file__).resolve().parents[1]
        self.main_bin = str(self.repo_root.parents[1] / "bin" / "vsrig")
        self._orig_env = dict(os.environ)
        os.environ["XDG_CONFIG_HOME"] = str(self.root / "cfg")
        os.environ["XDG_DATA_HOME"] = str(self.root / "data")
        os.environ["XDG_CACHE_HOME"] = str(self.root / "cache")
        os.environ["XDG_STATE_HOME"] = str(self.root / "state")
        self.ndir = self.root / "networks.d"
        self.ndir.mkdir(mode=0o755)
        os.environ["VSRIG_NET_NETWORKS_DIR"] = str(self.ndir)

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._orig_env)
        self._tmp.cleanup()

    def test_01_hex_validation_and_masking(self) -> None:
        self.assertEqual(validate_zt_id("0123456789ABCDEF"), "0123456789abcdef")
        self.assertEqual(mask_zt_id("0123456789abcdef", reveal=False), "0123********cdef")
        self.assertEqual(mask_zt_id("0123456789abcdef", reveal=True), "0123456789abcdef")
        with self.assertRaises(NetError):
            validate_zt_id("not-hex")

    def test_02_unprivileged_status_reads_native_networks_d(self) -> None:
        (self.ndir / "0123456789abcdef.conf").write_text("# zt conf\n", encoding="ascii")
        p_mask = subprocess.run([self.main_bin, "net", "status"], capture_output=True, text=True, timeout=10, check=False)
        self.assertEqual(p_mask.returncode, 0, p_mask.stderr)
        self.assertIn("0123********cdef", p_mask.stdout)
        self.assertNotIn("0123456789abcdef", p_mask.stdout)

        p_rev = subprocess.run([self.main_bin, "net", "status", "--reveal"], capture_output=True, text=True, timeout=10, check=False)
        self.assertEqual(p_rev.returncode, 0, p_rev.stderr)
        self.assertIn("0123456789abcdef", p_rev.stdout)

    def test_03_up_idempotent_and_separate_tcp_udp_firewall(self) -> None:
        (self.ndir / "0123456789abcdef.conf").write_text("# already joined\n", encoding="ascii")
        calls: list[list[str]] = []

        def fake_exec(argv: list[str], _priv: bool) -> subprocess.CompletedProcess[str]:
            calls.append(argv)
            if argv[:2] == ["ufw", "status"]:
                return subprocess.CompletedProcess(argv, 0, "Status: active\n", "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        cfg = load_net_config(repo_root=self.repo_root)
        with patch("shutil.which", return_value="/usr/sbin/zerotier-cli"), \
             patch("vsrig_net.core.probe.is_daemon_active", return_value=True):
            res = up_network(
                cfg,
                ids=["0123456789abcdef", "fedcba9876543210"],
                exec_fn=fake_exec,
                fw_override="ufw",
            )
        self.assertFalse(res.daemon_started)
        self.assertEqual(res.networks_changed, ("fedcba9876543210",))
        self.assertEqual(res.firewall_rules_applied, 2)
        self.assertIn(["zerotier-cli", "join", "fedcba9876543210"], calls)
        self.assertNotIn(["zerotier-cli", "join", "0123456789abcdef"], calls)
        self.assertIn(["ufw", "allow", "in", "on", "zt+", "to", "any", "port", "42420", "proto", "tcp"], calls)
        self.assertIn(["ufw", "allow", "in", "on", "zt+", "to", "any", "port", "42420", "proto", "udp"], calls)

    def test_04_down_leaves_joined_network(self) -> None:
        (self.ndir / "0123456789abcdef.conf").write_text("# joined\n", encoding="ascii")
        calls: list[list[str]] = []

        def fake_exec(argv: list[str], _priv: bool) -> subprocess.CompletedProcess[str]:
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, "", "")

        cfg = load_net_config(repo_root=self.repo_root)
        with patch("shutil.which", return_value="/usr/sbin/zerotier-cli"), \
             patch("vsrig_net.core.probe.is_daemon_active", return_value=True):
            res = down_network(cfg, "0123456789abcdef", exec_fn=fake_exec)
        self.assertEqual(res.networks_changed, ("0123456789abcdef",))
        self.assertIn(["zerotier-cli", "leave", "0123456789abcdef"], calls)

    def test_05_addon_contract_and_posix_12_2_grammar(self) -> None:
        desc = get_addon()
        self.assertEqual(desc.namespace, "net")
        self.assertTrue(desc.suspend_for_priv)
        bus = NetActionBus(repo_root=self.repo_root)
        self.assertEqual({a.id for a in bus.actions()}, {"net.version", "net.status", "net.up", "net.down", "net.proof"})

        p_bad = subprocess.run([self.main_bin, "net", "down", "0123456789abcdef", "-n"], capture_output=True, text=True, timeout=10, check=False)
        self.assertEqual(p_bad.returncode, 2)

        p_json = subprocess.run([self.main_bin, "net", "status", "-j"], capture_output=True, text=True, timeout=10, check=False)
        self.assertEqual(p_json.returncode, 0, p_json.stderr)
        self.assertIn("witness", json.loads(p_json.stdout))


if __name__ == "__main__":
    unittest.main(verbosity=2)
