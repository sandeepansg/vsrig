# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.2+20261211
"""Typed immutable data models, ports, and structured error hierarchy."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, Protocol

Role = Literal["client", "server"]


class VsRigError(Exception):
    """Typed core error carrying a POSIX exit code."""

    def __init__(self, message: str, exit_code: int = 1) -> None:
        super().__init__(message)
        self.message = message
        self.exit_code = exit_code


@dataclass(frozen=True)
class StageEvent:
    """Structured progress event emitted by core stages to any adapter."""

    step: int
    total: int
    state: Literal["START", "PROGRESS", "DONE", "SKIP", "WARN"]
    stage_id: str
    detail: str
    completed_bytes: int | None = None
    total_bytes: int | None = None


class EventSink(Protocol):
    """Abstract output port implemented by CLI or TUI adapters."""

    def emit(self, event: StageEvent) -> None: ...


class NullEventSink:
    """No-op sink for silent library calls and unit tests."""

    def emit(self, event: StageEvent) -> None:
        return None


@dataclass(frozen=True)
class ReleaseAsset:
    """Normalized Vintage Story release entry from official JSON feed."""

    version: str
    filename: str
    filesize_label: str
    filesize_bytes: int
    md5: str
    urls: tuple[str, ...]


@dataclass(frozen=True)
class HostWitness:
    """Measured Linux host eligibility and environment witness."""

    role: Role
    os_name: str
    arch: str
    glibc: str
    min_glibc: str
    vm_max_map_count: int
    min_vm_max_map_count: int
    free_mib: int
    min_free_mib: int
    display_present: bool
    missing_sonames: tuple[str, ...]
    firewall_backend: str
    oci_detected: bool
    active_version: str
    installed_versions: tuple[str, ...]
    dotnet_runtimes: tuple[str, ...]
    dotnet_source: str
    euid: int
    sudo_available: bool
    sudo_passwordless: bool
    eligible: bool
    blockers: tuple[str, ...]
    advisories: tuple[str, ...]


@dataclass
class RunMetrics:
    """Mutable telemetry counters accumulated during a single operation."""

    feed_http_status: int = 0
    http_304_hits: int = 0
    downloaded_bytes: int = 0
    range_resumed_bytes: int = 0
    saved_bytes: int = 0
    files_mutated: int = 0
    idempotent_skips: int = 0
    root_commands_run: int = 0
    arm64_overlay_applied: bool = False


@dataclass(frozen=True)
class MountSnapshot:
    """Per-mountpoint free KiB and inode reading via os.statvfs."""

    mountpoint: str
    free_kib: int
    free_inodes: str


@dataclass(frozen=True)
class SyncResult:
    """Structured return envelope from core sync."""

    role: Role
    channel: str
    target_version: str
    dry_run: bool
    install_dir: Path
    dotnet_channel: str
    dotnet_root: Path | None
    launcher_path: Path
    systemd_unit_path: Path | None
    witness: HostWitness
    metrics: RunMetrics
    proof_path: Path
    advisories: tuple[str, ...] = field(default_factory=tuple)
