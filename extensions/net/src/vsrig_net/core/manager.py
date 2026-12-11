# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.5+20261211
"""Streamlined idempotent ZeroTier service, network join/leave, and TCP/UDP 42420 firewall sync."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from typing import Callable

from vsrig_net.core.config import NetConfig, validate_zt_id
from vsrig_net.core.models import (
    EventSink,
    NetActionResult,
    NetError,
    NetMetrics,
    NullEventSink,
    StageEvent,
)
from vsrig_net.core.probe import probe_network
from vsrig_net.core.proof import emit_net_proof

ExecFn = Callable[[list[str], bool], subprocess.CompletedProcess[str]]


def _default_exec(argv: list[str], privileged: bool) -> subprocess.CompletedProcess[str]:
    cmd = argv
    if privileged and os.geteuid() != 0:
        sudo_bin = shutil.which("sudo")
        if not sudo_bin:
            raise NetError("sudo is required for privileged ZeroTier/firewall changes.", exit_code=1)
        cmd = [sudo_bin, "-n", *argv]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=False)


def _prepare_sudo(exec_fn: ExecFn | None) -> None:
    if exec_fn is not None or os.geteuid() == 0:
        return
    sudo_bin = shutil.which("sudo")
    if not sudo_bin:
        raise NetError("sudo is required for privileged ZeroTier/firewall changes.", exit_code=1)
    chk = subprocess.run([sudo_bin, "-n", "true"], capture_output=True, timeout=5, check=False)
    if chk.returncode == 0:
        return
    if not sys.stdin.isatty():
        raise NetError(
            "Privileged sync requires an interactive TTY for sudo (run with 'ssh -t' or passwordless sudo).",
            exit_code=1,
        )
    auth = subprocess.run([sudo_bin, "-v"], check=False)
    if auth.returncode != 0:
        raise NetError("Sudo authentication failed or cancelled.", exit_code=1)


def _apply_firewall_rules(
    cfg: NetConfig,
    backend: str,
    run: ExecFn,
    *,
    dry_run: bool,
) -> tuple[int, int]:
    """Ensure separate TCP and UDP port rules on ZeroTier interface glob. Returns (applied, skipped)."""
    port = cfg.port
    iglob = cfg.interface_glob
    nglob = cfg.nft_interface_glob
    applied = 0
    skipped = 0

    if backend == "ufw":
        st = run(["ufw", "status"], True)
        status_txt = st.stdout.lower() if st.returncode == 0 else ""
        for proto in ("tcp", "udp"):
            rule = ["ufw", "allow", "in", "on", iglob, "to", "any", "port", str(port), "proto", proto]
            if f"{port}/{proto}" in status_txt and iglob.lower() in status_txt:
                skipped += 1
                continue
            if not dry_run:
                res = run(rule, True)
                if res.returncode != 0:
                    raise NetError(f"ufw failed for {port}/{proto}: {res.stderr.strip()}", exit_code=1)
            applied += 1
        return (applied, skipped)

    if backend == "firewalld":
        zones = run(["firewall-cmd", "--zone=trusted", "--list-all"], True)
        ztxt = zones.stdout if zones.returncode == 0 else ""
        if iglob not in ztxt:
            if not dry_run:
                r_if = run(["firewall-cmd", "--permanent", "--zone=trusted", f"--add-interface={iglob}"], True)
                if r_if.returncode != 0:
                    raise NetError(f"firewall-cmd interface rule failed: {r_if.stderr.strip()}", exit_code=1)
            applied += 1
        else:
            skipped += 1
        for proto in ("tcp", "udp"):
            spec = f"{port}/{proto}"
            if spec in ztxt:
                skipped += 1
                continue
            if not dry_run:
                r_p = run(["firewall-cmd", "--permanent", "--zone=trusted", f"--add-port={spec}"], True)
                if r_p.returncode != 0:
                    raise NetError(f"firewall-cmd port rule failed: {r_p.stderr.strip()}", exit_code=1)
            applied += 1
        if applied > 0 and not dry_run:
            run(["firewall-cmd", "--reload"], True)
        return (applied, skipped)

    if backend == "nftables":
        if not dry_run:
            run(["nft", "add", "table", "inet", "vsrig_net"], True)
            run(["nft", "add", "chain", "inet", "vsrig_net", "input", "{ type filter hook input priority 0 ; }"], True)
        cur = run(["nft", "list", "chain", "inet", "vsrig_net", "input"], True)
        ctext = cur.stdout if cur.returncode == 0 else ""
        for proto in ("tcp", "udp"):
            if f"{proto} dport {port}" in ctext:
                skipped += 1
                continue
            if not dry_run:
                r_n = run(
                    ["nft", "add", "rule", "inet", "vsrig_net", "input", "iifname", nglob, proto, "dport", str(port), "accept"],
                    True,
                )
                if r_n.returncode != 0:
                    raise NetError(f"nft rule failed for {port}/{proto}: {r_n.stderr.strip()}", exit_code=1)
            applied += 1
        return (applied, skipped)

    if backend == "iptables":
        for proto in ("tcp", "udp"):
            chk = run(["iptables", "-C", "INPUT", "-i", iglob, "-p", proto, "--dport", str(port), "-j", "ACCEPT"], True)
            if chk.returncode == 0:
                skipped += 1
                continue
            if not dry_run:
                r_i = run(["iptables", "-I", "INPUT", "1", "-i", iglob, "-p", proto, "--dport", str(port), "-j", "ACCEPT"], True)
                if r_i.returncode != 0:
                    raise NetError(f"iptables rule failed for {port}/{proto}: {r_i.stderr.strip()}", exit_code=1)
            applied += 1
        return (applied, skipped)

    return (0, 0)


def up_network(
    cfg: NetConfig,
    *,
    ids: list[str] | tuple[str, ...] = (),
    dry_run: bool = False,
    sink: EventSink | None = None,
    exec_fn: ExecFn | None = None,
    fw_override: str | None = None,
) -> NetActionResult:
    """Start zerotier-one, join optional 16-hex IDs, and ensure TCP/UDP 42420 firewall rules."""
    ev = sink or NullEventSink()
    t0 = time.monotonic()
    metrics = NetMetrics()
    run = exec_fn or _default_exec

    clean_ids: list[str] = []
    for raw in ids:
        nid = validate_zt_id(str(raw))
        if nid not in clean_ids:
            clean_ids.append(nid)

    w = probe_network(cfg, fw_override=fw_override)
    if not w.cli_installed:
        raise NetError(f"ZeroTier CLI '{cfg.cli_bin}' is not installed.", exit_code=1)

    if not dry_run:
        _prepare_sudo(exec_fn)

    daemon_started = False
    ev.emit(StageEvent(1, 3, "START", "net:service", f"Checking {cfg.service_name}"))
    if w.daemon_active:
        metrics.idempotent_skips += 1
        ev.emit(StageEvent(1, 3, "SKIP", "net:service", f"{cfg.service_name} already running"))
    else:
        if not dry_run:
            r_svc = run(["systemctl", "enable", "--now", cfg.service_name], True)
            if r_svc.returncode != 0:
                raise NetError(f"Failed to start {cfg.service_name}: {r_svc.stderr.strip()}", exit_code=1)
        daemon_started = True
        metrics.actions_applied += 1
        ev.emit(StageEvent(1, 3, "DONE", "net:service", f"Started {cfg.service_name}"))

    joined_now: list[str] = []
    ev.emit(StageEvent(2, 3, "START", "net:join", "Checking ZeroTier network membership"))
    for nid in clean_ids:
        if nid in w.joined_networks:
            metrics.idempotent_skips += 1
            continue
        if not dry_run:
            r_j = run([cfg.cli_bin, "join", nid], True)
            if r_j.returncode != 0:
                raise NetError(f"Failed to join {nid}: {r_j.stderr.strip()}", exit_code=1)
        joined_now.append(nid)
        metrics.actions_applied += 1
    ev.emit(StageEvent(2, 3, "DONE", "net:join", f"Joined {len(joined_now)} new network(s)"))

    ev.emit(StageEvent(3, 3, "START", "net:firewall", f"Checking {w.firewall_backend} port {cfg.port} TCP/UDP"))
    fw_applied, fw_skipped = _apply_firewall_rules(cfg, w.firewall_backend, run, dry_run=dry_run)
    metrics.actions_applied += fw_applied
    metrics.idempotent_skips += fw_skipped
    ev.emit(StageEvent(3, 3, "DONE", "net:firewall", f"Applied {fw_applied} rule(s), skipped {fw_skipped}"))

    after = probe_network(cfg, fw_override=fw_override)
    proof = emit_net_proof(cfg, "up", after, metrics, t0)
    return NetActionResult("up", dry_run, daemon_started, tuple(joined_now), fw_applied, metrics, proof)


def down_network(
    cfg: NetConfig,
    net_id: str,
    *,
    dry_run: bool = False,
    sink: EventSink | None = None,
    exec_fn: ExecFn | None = None,
) -> NetActionResult:
    """Leave a 16-hex ZeroTier network cleanly."""
    ev = sink or NullEventSink()
    t0 = time.monotonic()
    metrics = NetMetrics()
    run = exec_fn or _default_exec
    nid = validate_zt_id(net_id)

    w = probe_network(cfg)
    if not w.cli_installed:
        raise NetError(f"ZeroTier CLI '{cfg.cli_bin}' is not installed.", exit_code=1)

    if nid not in w.joined_networks:
        metrics.idempotent_skips += 1
        ev.emit(StageEvent(1, 1, "SKIP", "net:leave", "Network not currently joined"))
        proof = emit_net_proof(cfg, "down", w, metrics, t0)
        return NetActionResult("down", dry_run, False, (), 0, metrics, proof)

    if not dry_run:
        _prepare_sudo(exec_fn)
        r_l = run([cfg.cli_bin, "leave", nid], True)
        if r_l.returncode != 0:
            raise NetError(f"Failed to leave {nid}: {r_l.stderr.strip()}", exit_code=1)

    metrics.actions_applied += 1
    ev.emit(StageEvent(1, 1, "DONE", "net:leave", "Left ZeroTier network"))
    after = probe_network(cfg)
    proof = emit_net_proof(cfg, "down", after, metrics, t0)
    return NetActionResult("down", dry_run, False, (nid,), 0, metrics, proof)
