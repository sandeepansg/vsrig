# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.5+20261211
"""Typed data models, performance telemetry, EventSink port, and errors for vsrig-bin."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Protocol

CarrierFormat = Literal["none", "bin", "png", "txt", "raw"]


class BinError(Exception):
    """Typed core error carrying a POSIX exit code."""

    def __init__(self, message: str, exit_code: int = 1) -> None:
        super().__init__(message)
        self.message = message
        self.exit_code = exit_code


@dataclass(frozen=True)
class StageEvent:
    """Structured progress event emitted by core stages."""

    step: int
    total: int
    state: Literal["START", "DONE", "SKIP", "WARN"]
    stage_id: str
    detail: str


class EventSink(Protocol):
    """Output port implemented by CLI or TUI adapters."""

    def emit(self, event: StageEvent) -> None: ...


class NullEventSink:
    """No-op sink for unit tests and silent callers."""

    def emit(self, event: StageEvent) -> None:
        return None


@dataclass(frozen=True)
class CodecCandidate:
    """Measured result of compressing a payload with one lossless codec."""

    name: str
    codec_id: int
    compressed_size: int
    elapsed_ms: int


@dataclass(frozen=True)
class PerfMetrics:
    """Measured wall-clock timing and throughput for compression, crypto, and carrier I/O."""

    compress_ms: int = 0
    crypto_ms: int = 0
    encode_ms: int = 0
    total_ms: int = 0
    throughput_mib_s: float = 0.0


@dataclass(frozen=True)
class PackResult:
    """Outcome of packing or converting a binary into bin, png, txt, or raw."""

    carrier: CarrierFormat
    input_carrier: CarrierFormat
    exe_name: str
    asset_path: Path
    key_file: Path | None
    key_fingerprint: str
    codec: str
    encrypted: bool
    raw_size: int
    compressed_size: int
    stored_size: int
    layout: str
    image_width: int
    image_height: int
    raw_sha256: str
    stored_sha256: str
    candidates: tuple[CodecCandidate, ...]
    perf: PerfMetrics
    proof_path: Path


@dataclass(frozen=True)
class VerifyResult:
    """Outcome of verifying a local or remote bin, png, txt, or raw asset."""

    ok: bool
    carrier: CarrierFormat
    source_kind: str
    asset_path: Path
    exe_name: str
    codec: str
    encrypted: bool
    auth_method: str
    raw_size: int
    layout: str
    image_width: int
    image_height: int
    raw_sha256: str
    perf: PerfMetrics


@dataclass(frozen=True)
class BinStatus:
    """Measured read-only status of configured asset, key, and install target."""

    mode: str
    source_kind: str
    source: str
    carrier: CarrierFormat
    encrypted: bool
    asset_present: bool
    asset_size: int
    key_file: str
    key_present: bool
    exe_name: str
    expected_sha256: str
    target_dir: Path
    installed_path: Path
    installed_present: bool
    installed_matches: bool
    available_codecs: tuple[str, ...]


@dataclass
class BinMetrics:
    """Observed telemetry counters for VSP1 proof output."""

    raw_bytes: int = 0
    stored_bytes: int = 0
    saved_bytes: int = 0
    files_mutated: int = 0
    idempotent_skips: int = 0
    compress_ms: int = 0
    crypto_ms: int = 0
    encode_ms: int = 0


@dataclass(frozen=True)
class ApplyResult:
    """Structured outcome of applying or restoring an executable."""

    action: Literal["apply", "restore"]
    dry_run: bool
    exe_name: str
    installed_path: Path
    launcher_updated: bool
    desktop_updated: bool
    sha256: str
    metrics: BinMetrics
    proof_path: Path


@dataclass(frozen=True)
class UnpackResult:
    """Structured outcome of standalone asset extraction."""

    src_path: Path
    dest_path: Path
    carrier: CarrierFormat
    source_kind: str
    exe_name: str
    codec: str
    encrypted: bool
    auth_method: str
    layout: str
    image_width: int
    image_height: int
    raw_size: int
    raw_sha256: str
    executable: bool
    perf: PerfMetrics
    proof_path: Path
