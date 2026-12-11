# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.5+20261211
"""Typed immutable data models, EventSink port, and errors for vsrig-net."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Protocol


class NetError(Exception):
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
    """Abstract output port implemented by CLI or JSON adapters."""

    def emit(self, event: StageEvent) -> None: ...


class NullEventSink:
    """No-op sink for unit tests and silent callers."""

    def emit(self, event: StageEvent) -> None:
        return None


@dataclass(frozen=True)
class NetWitness:
    """Measured unprivileged host ZeroTier and firewall state."""

    cli_installed: bool
    daemon_active: bool
    joined_networks: tuple[str, ...]
    firewall_backend: str
    port: int
    interface_glob: str
    oci_detected: bool
    advisories: tuple[str, ...]


@dataclass
class NetMetrics:
    """Observed telemetry counters for VSP1 proof output."""

    actions_applied: int = 0
    idempotent_skips: int = 0


@dataclass(frozen=True)
class NetActionResult:
    """Structured outcome of 'vsrig net up' or 'vsrig net down'."""

    action: Literal["up", "down"]
    dry_run: bool
    daemon_started: bool
    networks_changed: tuple[str, ...]
    firewall_rules_applied: int
    metrics: NetMetrics
    proof_path: Path
