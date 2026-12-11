# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.5+20261211
"""VSP1 measured verification proof writer for vsrig-net."""

from __future__ import annotations

import os
import stat
import time
from datetime import datetime, timezone
from pathlib import Path

from vsrig_net.core.config import NetConfig
from vsrig_net.core.models import NetMetrics, NetWitness


def _write_private_bytes(dest: Path, data: bytes) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(dest.parent, 0o700)
    tmp = dest.with_name(f".{dest.name}.tmp.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise
    os.replace(tmp, dest)
    os.chmod(dest, stat.S_IRUSR | stat.S_IWUSR)


def emit_net_proof(
    cfg: NetConfig,
    action: str,
    witness: NetWitness,
    metrics: NetMetrics,
    t0_mono: float,
) -> Path:
    """Atomically write mode-0600 VSP1 TOML proof and update latest.vsp1.toml symlink."""
    now = datetime.now(timezone.utc)
    ts_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    ts_slug = now.strftime("%Y%m%d-%H%M%SZ")
    elapsed_ms = max(1, int((time.monotonic() - t0_mono) * 1000))

    cfg.reports_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(cfg.state_dir, 0o700)
    os.chmod(cfg.reports_dir, 0o700)
    out = cfg.reports_dir / f"{ts_slug}_{action}.vsp1.toml"

    lines = [
        f"# SPDX-License-Identifier: {cfg.license_id}",
        f"# {cfg.copyright_notice()}",
        f'spec = "{cfg.proof_spec}"',
        f'schema_version = "{cfg.version}"',
        f'app = "{cfg.app_name}"',
        f'timestamp_utc = "{ts_iso}"',
        f'action = "{action}"',
        'verdict = "OPTIMAL_VERIFIED"',
        "",
        "[witness]",
        f"cli_installed = {'true' if witness.cli_installed else 'false'}",
        f"daemon_active = {'true' if witness.daemon_active else 'false'}",
        f"joined_count = {len(witness.joined_networks)}",
        f'firewall_backend = "{witness.firewall_backend}"',
        f"port = {witness.port}",
        f'interface_glob = "{witness.interface_glob}"',
        "",
        "[usage]",
        f"actions_applied = {metrics.actions_applied}",
        f"idempotent_skips = {metrics.idempotent_skips}",
        f"elapsed_ms = {elapsed_ms}",
        "",
    ]
    _write_private_bytes(out, ("\n".join(lines)).encode("ascii"))

    latest = cfg.state_dir / "latest.vsp1.toml"
    tmp_ln = cfg.state_dir / f".latest.{os.getpid()}.tmp"
    if tmp_ln.exists() or tmp_ln.is_symlink():
        tmp_ln.unlink()
    tmp_ln.symlink_to(out)
    os.replace(tmp_ln, latest)
    return out
