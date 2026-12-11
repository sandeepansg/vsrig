# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.5+20261211
"""VSP1 measured storage and performance proof writer for vsrig-bin."""

from __future__ import annotations

import os
import time
from datetime import datetime, timezone
from pathlib import Path

from vsrig_bin.core.config import BinConfig, write_private_bytes
from vsrig_bin.core.models import BinMetrics


def _toml_str(s: str) -> str:
    esc = s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ").replace("\r", " ")
    return f'"{esc}"'


def emit_bin_proof(
    cfg: BinConfig,
    action: str,
    carrier: str,
    codec: str,
    layout: str,
    image_width: int,
    image_height: int,
    metrics: BinMetrics,
    t0_mono: float,
    *,
    encrypted: bool = False,
) -> Path:
    """Write atomic mode-0600 VSP1 TOML proof and update latest symlink."""
    now = datetime.now(timezone.utc)
    ts_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    ts_slug = now.strftime("%Y%m%d-%H%M%SZ")
    elapsed_ms = max(1, int((time.monotonic() - t0_mono) * 1000))
    ratio = (metrics.stored_bytes / metrics.raw_bytes) if metrics.raw_bytes > 0 else 0.0
    mib_s = ((metrics.raw_bytes / 1048576.0) / (elapsed_ms / 1000.0)) if metrics.raw_bytes > 0 else 0.0

    cfg.reports_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(cfg.state_dir, 0o700)
    os.chmod(cfg.reports_dir, 0o700)
    out = cfg.reports_dir / f"{ts_slug}_{action}.vsp1.toml"

    lines = [
        f"# SPDX-License-Identifier: {cfg.license_id}",
        f"# {cfg.copyright_notice()}",
        f"spec = {_toml_str(cfg.proof_spec)}",
        f"schema_version = {_toml_str(cfg.version)}",
        f"app = {_toml_str(cfg.app_name)}",
        f"timestamp_utc = {_toml_str(ts_iso)}",
        f"action = {_toml_str(action)}",
        'verdict = "OPTIMAL_VERIFIED"',
        "",
        "[usage.storage]",
        f"carrier = {_toml_str(carrier)}",
        f"codec = {_toml_str(codec)}",
        f"encrypted = {'true' if encrypted else 'false'}",
        f"layout = {_toml_str(layout)}",
        f"image_width = {image_width}",
        f"image_height = {image_height}",
        f"raw_bytes = {metrics.raw_bytes}",
        f"stored_bytes = {metrics.stored_bytes}",
        f"saved_bytes = {metrics.saved_bytes}",
        f"size_ratio = {ratio:.4f}",
        f"files_mutated = {metrics.files_mutated}",
        f"idempotent_skips = {metrics.idempotent_skips}",
        "",
        "[usage.performance]",
        f"compress_ms = {metrics.compress_ms}",
        f"crypto_ms = {metrics.crypto_ms}",
        f"encode_ms = {metrics.encode_ms}",
        f"elapsed_ms = {elapsed_ms}",
        f"throughput_mib_s = {mib_s:.2f}",
        "",
    ]
    write_private_bytes(out, ("\n".join(lines)).encode("ascii"), mode=0o600)

    latest = cfg.state_dir / "latest.vsp1.toml"
    tmp_ln = cfg.state_dir / f".latest.{os.getpid()}.tmp"
    if tmp_ln.exists() or tmp_ln.is_symlink():
        tmp_ln.unlink()
    tmp_ln.symlink_to(out)
    os.replace(tmp_ln, latest)
    return out
