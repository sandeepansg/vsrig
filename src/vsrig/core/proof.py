# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.1+20261211
"""Before/After (t0->t1) storage, inode, network, and privilege VSP1 proof writer."""

from __future__ import annotations

import os
import time
from datetime import datetime, timezone
from pathlib import Path

from vsrig.core.config import RuntimeConfig
from vsrig.core.models import HostWitness, MountSnapshot, RunMetrics


def _toml_str(s: str) -> str:
    esc = s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ").replace("\r", " ")
    return f'"{esc}"'


def _find_mountpoint(path: Path) -> Path:
    cur = path
    while not cur.exists() and cur != cur.parent:
        cur = cur.parent
    cur = cur.resolve()
    while cur != cur.parent and not cur.is_mount():
        cur = cur.parent
    return cur


def snapshot_mounts(paths: tuple[Path, ...]) -> tuple[float, dict[str, MountSnapshot]]:
    """Capture monotonic timestamp and per-mountpoint free KiB and inodes."""
    snaps: dict[str, MountSnapshot] = {}
    for p in paths:
        mnt = _find_mountpoint(p)
        key = str(mnt)
        if key in snaps:
            continue
        st = os.statvfs(mnt)
        free_kib = int((st.f_bavail * st.f_frsize) // 1024)
        free_ino = str(st.f_favail) if st.f_files > 0 and st.f_favail > 0 else "dynamic"
        snaps[key] = MountSnapshot(mountpoint=key, free_kib=free_kib, free_inodes=free_ino)
    return (time.monotonic(), snaps)


def dir_kib_and_inodes(root: Path) -> tuple[int, int]:
    """Measure steady-state KiB and entry count under a directory."""
    if not root.is_dir():
        return (0, 0)
    total_bytes = 0
    inodes = 1
    for dirpath, dirnames, filenames in os.walk(root):
        inodes += len(dirnames) + len(filenames)
        for fn in filenames:
            try:
                st = os.lstat(os.path.join(dirpath, fn))
                total_bytes += st.st_size
            except OSError:
                pass
    return (total_bytes // 1024, inodes)


def emit_vsp1_proof(
    cfg: RuntimeConfig,
    command: str,
    witness: HostWitness,
    metrics: RunMetrics,
    t0_mono: float,
    mounts_before: dict[str, MountSnapshot],
    *,
    target_version: str,
    channel: str,
) -> Path:
    """Write strict printable-ASCII TOML 1.0 VSP1 proof (mode 0600) atomically."""
    t1_mono, mounts_after = snapshot_mounts(
        (cfg.repo_root, cfg.config_dir, cfg.data_dir, cfg.cache_dir, cfg.state_dir)
    )
    wall_ms = max(0, int((t1_mono - t0_mono) * 1000))

    now = datetime.now(timezone.utc)
    ts_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    ts_slug = now.strftime("%Y%m%d-%H%M%SZ")

    cfg.reports_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(cfg.state_dir, 0o700)
    os.chmod(cfg.reports_dir, 0o700)
    proof_path = cfg.reports_dir / f"{ts_slug}_{cfg.role}_{command}.vsp1.toml"

    tool_kib, tool_ino = dir_kib_and_inodes(cfg.repo_root)
    game_kib, game_ino = dir_kib_and_inodes(cfg.data_dir)
    cache_kib, cache_ino = dir_kib_and_inodes(cfg.cache_dir)
    verdict = "OPTIMAL_VERIFIED" if witness.eligible else "BLOCKED_HOST"

    lines = [
        f"# SPDX-License-Identifier: {cfg.license_id}",
        f"# {cfg.copyright_notice()}",
        f"spec = {_toml_str(cfg.proof_spec)}",
        f"schema_version = {_toml_str(cfg.version)}",
        f"role = {_toml_str(cfg.role)}",
        f"command = {_toml_str(command)}",
        f"timestamp_utc = {_toml_str(ts_iso)}",
        f"wall_ms = {wall_ms}",
        f"verdict = {_toml_str(verdict)}",
        "",
        "[host]",
        f"os = {_toml_str(witness.os_name)}",
        f"arch = {_toml_str(witness.arch)}",
        f"glibc = {_toml_str(witness.glibc)}",
        f"vm_max_map_count = {witness.vm_max_map_count}",
        f"free_mib = {witness.free_mib}",
        f"firewall = {_toml_str(witness.firewall_backend)}",
        f"oci_detected = {'true' if witness.oci_detected else 'false'}",
        f"eligible = {'true' if witness.eligible else 'false'}",
        f"missing_sonames_count = {len(witness.missing_sonames)}",
        f"missing_sonames = {_toml_str(', '.join(witness.missing_sonames))}",
        "",
        "[local_state]",
        f"active_version = {_toml_str(witness.active_version)}",
        f"target_version = {_toml_str(target_version)}",
        f"channel = {_toml_str(channel)}",
        f"dotnet_source = {_toml_str(witness.dotnet_source)}",
        f"dotnet_runtimes = {_toml_str(','.join(witness.dotnet_runtimes))}",
        f"arm64_overlay_applied = {'true' if metrics.arm64_overlay_applied else 'false'}",
        "",
        "[usage.storage]",
        f"tooling_kib = {tool_kib}",
        f"tooling_inodes = {tool_ino}",
        f"game_and_runtime_kib = {game_kib}",
        f"game_and_runtime_inodes = {game_ino}",
        f"cache_kib = {cache_kib}",
        f"cache_inodes = {cache_ino}",
        "",
        "[usage.network]",
        f"feed_http_status = {metrics.feed_http_status}",
        f"http_304_hits = {metrics.http_304_hits}",
        f"downloaded_bytes = {metrics.downloaded_bytes}",
        f"range_resumed_bytes = {metrics.range_resumed_bytes}",
        f"saved_bytes = {metrics.saved_bytes}",
        "",
        "[usage.privileges]",
        f"euid = {witness.euid}",
        f"sudo_available = {'true' if witness.sudo_available else 'false'}",
        f"sudo_passwordless = {'true' if witness.sudo_passwordless else 'false'}",
        f"root_commands_run = {metrics.root_commands_run}",
        f"files_mutated = {metrics.files_mutated}",
        f"idempotent_skips = {metrics.idempotent_skips}",
        "",
    ]

    for mnt, after in sorted(mounts_after.items()):
        before = mounts_before.get(mnt, after)
        delta = before.free_kib - after.free_kib
        lines.extend(
            [
                f"[usage.mounts.{_toml_str(mnt)}]",
                f"free_kib_before = {before.free_kib}",
                f"free_kib_after = {after.free_kib}",
                f"used_delta_kib = {delta}",
                f"free_inodes_after = {_toml_str(after.free_inodes)}",
                "",
            ]
        )

    payload = ("\n".join(lines)).encode("ascii")
    tmp = proof_path.with_suffix(proof_path.suffix + f".tmp.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise
    os.replace(tmp, proof_path)

    latest = cfg.state_dir / "latest.vsp1.toml"
    tmp_ln = cfg.state_dir / f".latest.tmp.{os.getpid()}"
    tmp_ln.unlink(missing_ok=True)
    tmp_ln.symlink_to(proof_path)
    os.replace(tmp_ln, latest)
    return proof_path
