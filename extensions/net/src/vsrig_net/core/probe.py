# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.6+20261211
"""Unprivileged ZeroTier and host firewall probing (reads networks.d/*.conf directly)."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

from vsrig_net.core.config import NetConfig
from vsrig_net.core.models import NetWitness

_CONF_RE = re.compile(r"^([0-9a-fA-F]{16})\.conf$")


def detect_firewall() -> str:
    if shutil.which("ufw"):
        return "ufw"
    if shutil.which("firewall-cmd"):
        return "firewalld"
    if shutil.which("nft"):
        return "nftables"
    if shutil.which("iptables"):
        return "iptables"
    return "none"


def detect_oci() -> bool:
    for p in (Path("/sys/class/dmi/id/chassis_asset_tag"), Path("/sys/class/dmi/id/sys_vendor")):
        try:
            if p.is_file() and "oracle" in p.read_text(encoding="utf-8", errors="ignore").lower():
                return True
        except OSError:
            continue
    return False


def is_daemon_active(service_name: str) -> bool:
    systemctl = shutil.which("systemctl")
    if systemctl and Path("/run/systemd/system").is_dir():
        p = subprocess.run([systemctl, "is-active", "--quiet", service_name], capture_output=True, timeout=5, check=False)
        if p.returncode == 0:
            return True
    pgrep = shutil.which("pgrep")
    if pgrep:
        p2 = subprocess.run([pgrep, "-x", service_name], capture_output=True, timeout=5, check=False)
        if p2.returncode == 0:
            return True
    return False


def read_native_networks(networks_dir: Path) -> tuple[str, ...]:
    """Read joined 16-hex ZeroTier network IDs from /var/lib/zerotier-one/networks.d/*.conf."""
    if not networks_dir.is_dir():
        return ()
    found: list[str] = []
    try:
        entries = sorted(networks_dir.iterdir())
    except OSError:
        return ()
    for item in entries:
        m = _CONF_RE.match(item.name)
        if m:
            nid = m.group(1).lower()
            if nid not in found:
                found.append(nid)
    return tuple(found)


def probe_network(
    cfg: NetConfig,
    *,
    fw_override: str | None = None,
    oci_override: bool | None = None,
) -> NetWitness:
    """Measure ZeroTier service, native networks.d state, and firewall without sudo."""
    cli_ok = bool(shutil.which(cfg.cli_bin))
    daemon_ok = is_daemon_active(cfg.service_name) if cli_ok else False
    joined = read_native_networks(cfg.networks_dir)
    fw = fw_override or detect_firewall()
    oci = detect_oci() if oci_override is None else oci_override

    advisories: list[str] = []
    if not cli_ok:
        advisories.append("zerotier-cli not found.")
    elif not daemon_ok:
        advisories.append("zerotier-one stopped (run 'vsrig net up').")
    if not joined:
        advisories.append("No networks joined (run 'vsrig net up <16HEX>').")
    if oci:
        advisories.append(
            f"OCI detected: allow TCP/UDP {cfg.port} and UDP {cfg.transport_port} in VCN."
        )

    return NetWitness(
        cli_installed=cli_ok,
        daemon_active=daemon_ok,
        joined_networks=joined,
        firewall_backend=fw,
        port=cfg.port,
        interface_glob=cfg.interface_glob,
        oci_detected=oci,
        advisories=tuple(advisories),
    )
