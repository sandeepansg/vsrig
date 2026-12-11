# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.1+20261211
"""Concurrent Linux host eligibility, exact .NET major, and OCI environment probe."""

from __future__ import annotations

import os
import platform
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from vsrig.core.config import RuntimeConfig, ver_ge
from vsrig.core.models import HostWitness

_DOTNET_RT_RE = re.compile(r"^Microsoft\.NETCore\.App\s+(\d+\.\d+\.\d+)")


def has_role_binary(version_dir: Path, role: str) -> bool:
    """Return True if version_dir contains the expected Vintage Story binary."""
    if role == "server":
        return (version_dir / "VintagestoryServer.dll").is_file() or (
            version_dir / "VintagestoryServer"
        ).is_file()
    return (version_dir / "Vintagestory").is_file() or (version_dir / "vintagestory").is_file()


def list_installed_versions(cfg: RuntimeConfig) -> tuple[str, ...]:
    """List verified installed versions for the active role."""
    if not cfg.versions_dir.is_dir():
        return ()
    found = [
        p.name
        for p in sorted(cfg.versions_dir.iterdir())
        if p.is_dir() and has_role_binary(p, cfg.role)
    ]
    return tuple(found)


def active_version(cfg: RuntimeConfig) -> str:
    """Resolve currently active version symlink name or 'none'."""
    if cfg.current_link.is_symlink() and cfg.current_link.is_dir():
        return cfg.current_link.resolve().name
    return "none"


def parse_dotnet_runtimes(dotnet_bin: Path) -> tuple[str, ...]:
    """Query Microsoft.NETCore.App exact runtime versions from a dotnet binary."""
    if not (dotnet_bin.is_file() and os.access(dotnet_bin, os.X_OK)):
        return ()
    try:
        proc = subprocess.run(
            [str(dotnet_bin), "--list-runtimes"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except OSError:
        return ()
    vers: list[str] = []
    for line in proc.stdout.splitlines():
        m = _DOTNET_RT_RE.match(line.strip())
        if m:
            vers.append(m.group(1))
    return tuple(vers)


def has_exact_dotnet_major(runtimes: tuple[str, ...], channel: str) -> bool:
    """Enforce exact .NET major match (e.g., 11.0 does NOT satisfy 10.0)."""
    req_major = channel.split(".", 1)[0]
    return any(rt.split(".", 1)[0] == req_major for rt in runtimes)


def _detect_glibc() -> str:
    try:
        ver = os.confstr("CS_GNU_LIBC_VERSION")
        if ver:
            parts = ver.split()
            if len(parts) >= 2:
                return parts[1]
    except (OSError, ValueError):
        pass
    ldd = shutil.which("ldd")
    if ldd:
        proc = subprocess.run([ldd, "--version"], capture_output=True, text=True, timeout=5, check=False)
        m = re.search(r"(\d+\.\d+)", (proc.stdout + proc.stderr).splitlines()[0] if (proc.stdout + proc.stderr) else "")
        if m:
            return m.group(1)
    return "unknown"


def _detect_sonames(required: list[str]) -> tuple[str, ...]:
    ldconfig = shutil.which("ldconfig") or ("/sbin/ldconfig" if Path("/sbin/ldconfig").is_file() else "")
    cache = ""
    if ldconfig:
        proc = subprocess.run([ldconfig, "-p"], capture_output=True, text=True, timeout=10, check=False)
        cache = proc.stdout
    missing = [so for so in required if so not in cache]
    return tuple(missing)


def _detect_firewall() -> str:
    if shutil.which("firewall-cmd"):
        proc = subprocess.run(["firewall-cmd", "--state"], capture_output=True, text=True, timeout=5, check=False)
        if proc.returncode == 0:
            return "firewalld"
    if shutil.which("ufw"):
        return "ufw"
    if shutil.which("nft"):
        return "nftables"
    if shutil.which("iptables"):
        return "iptables"
    return "none"


def _detect_oci() -> bool:
    for p in (Path("/sys/class/dmi/id/chassis_asset_tag"), Path("/sys/class/dmi/id/sys_vendor")):
        try:
            txt = p.read_text(encoding="utf-8", errors="ignore")
            if "OracleCloud" in txt or "Oracle Corporation" in txt:
                return True
        except OSError:
            pass
    return False


def _detect_dotnet(cfg: RuntimeConfig) -> tuple[str, tuple[str, ...]]:
    iso_bin = cfg.dotnet_dir / "dotnet"
    iso_rts = parse_dotnet_runtimes(iso_bin)
    if iso_rts:
        return ("isolated", iso_rts)
    sys_dn = shutil.which("dotnet")
    if sys_dn:
        sys_rts = parse_dotnet_runtimes(Path(sys_dn))
        if sys_rts:
            return ("system", sys_rts)
    return ("absent", ())


def _detect_free_mib(path: Path) -> int:
    cur = path
    while not cur.exists() and cur != cur.parent:
        cur = cur.parent
    st = os.statvfs(cur)
    return int((st.f_bavail * st.f_frsize) // (1024 * 1024))


def _detect_sudo() -> tuple[bool, bool]:
    if os.geteuid() == 0:
        return (True, True)
    sudo = shutil.which("sudo")
    if not sudo:
        return (False, False)
    proc = subprocess.run([sudo, "-n", "true"], capture_output=True, timeout=5, check=False)
    return (True, proc.returncode == 0)


def probe_host(
    cfg: RuntimeConfig,
    *,
    arch_override: str | None = None,
    os_override: str | None = None,
) -> HostWitness:
    """Concurrently probe host eligibility, minimal SONAMEs, .NET, disk floor, and OCI advisories."""
    host_cfg = cfg.data["host"]
    req_os = str(host_cfg["required_os"])
    allowed_arches = [
        str(a)
        for a in (host_cfg["server_arches"] if cfg.role == "server" else host_cfg["client_arches"])
    ]
    min_glibc = str(host_cfg["min_glibc"])
    min_maps = int(host_cfg["min_vm_max_map_count"])
    min_free_mib = int(host_cfg["server_min_free_mib"]) if cfg.role == "server" else 0
    req_sonames = [
        str(s)
        for s in (host_cfg["server_sonames"] if cfg.role == "server" else host_cfg["client_sonames"])
    ]

    os_name = os_override or platform.system()
    arch = arch_override or platform.machine()

    with ThreadPoolExecutor(max_workers=6) as pool:
        f_glibc = pool.submit(_detect_glibc)
        f_sonames = pool.submit(_detect_sonames, req_sonames)
        f_fw = pool.submit(_detect_firewall)
        f_oci = pool.submit(_detect_oci)
        f_dn = pool.submit(_detect_dotnet, cfg)
        f_sudo = pool.submit(_detect_sudo)

        glibc = f_glibc.result()
        missing_so = f_sonames.result()
        fw = f_fw.result()
        oci = f_oci.result()
        dn_src, dn_rts = f_dn.result()
        sudo_avail, sudo_nopass = f_sudo.result()

    vm_maps = 0
    try:
        vm_maps = int(Path("/proc/sys/vm/max_map_count").read_text(encoding="ascii").strip())
    except (OSError, ValueError):
        pass

    free_mib = _detect_free_mib(cfg.role_data_dir)
    display_present = bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
    installed = list_installed_versions(cfg)
    active = active_version(cfg)

    blockers: list[str] = []
    advisories: list[str] = []

    if os_name != req_os:
        blockers.append(f"os={os_name} (requires {req_os})")
    if arch not in allowed_arches:
        blockers.append(f"arch={arch} unsupported for role={cfg.role} (allowed: {','.join(allowed_arches)})")
    if cfg.role == "client" and (glibc == "unknown" or not ver_ge(glibc, min_glibc)):
        blockers.append(f"glibc={glibc} < {min_glibc}")
    if cfg.role == "server" and free_mib < min_free_mib:
        blockers.append(f"free_disk={free_mib}MiB < {min_free_mib}MiB server shutdown floor")

    if vm_maps and vm_maps < min_maps:
        advisories.append(f"vm.max_map_count={vm_maps} < recommended {min_maps}")
    if cfg.role == "client" and not display_present:
        advisories.append("No DISPLAY/WAYLAND_DISPLAY set (client requires X11/Xwayland to launch)")
    if cfg.role == "server":
        port = int(cfg.data["server"]["port"])
        advisories.append(f"Open separate TCP {port} and UDP {port} rules in host firewall ({fw})")
        if oci:
            advisories.append(f"Oracle Cloud detected: add separate TCP {port} and UDP {port} ingress rules in OCI VCN Security List")
        if os.geteuid() == 0:
            advisories.append("Running as root is discouraged for Vintage Story server; use a dedicated non-root user")

    return HostWitness(
        role=cfg.role,
        os_name=os_name,
        arch=arch,
        glibc=glibc,
        min_glibc=min_glibc,
        vm_max_map_count=vm_maps,
        min_vm_max_map_count=min_maps,
        free_mib=free_mib,
        min_free_mib=min_free_mib,
        display_present=display_present,
        missing_sonames=missing_so,
        firewall_backend=fw,
        oci_detected=oci,
        active_version=active,
        installed_versions=installed,
        dotnet_runtimes=dn_rts,
        dotnet_source=dn_src,
        euid=os.geteuid(),
        sudo_available=sudo_avail,
        sudo_passwordless=sudo_nopass,
        eligible=(len(blockers) == 0),
        blockers=tuple(blockers),
        advisories=tuple(advisories),
    )
