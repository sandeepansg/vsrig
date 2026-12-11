# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.9+20261211
"""Generic Extension descriptor for vsrig-net."""

from __future__ import annotations

import importlib
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from vsrig_net.api import NetActionBus


def _run_cli(argv: list[str]) -> int:
    mod = importlib.import_module("vsrig_net.term.cli")
    return int(mod.main(argv))


@dataclass(frozen=True)
class _Descriptor:
    namespace: str
    title: str
    summary: str
    version: str
    bus_factory: Callable[[Path | None], NetActionBus]
    cli_main: Callable[[list[str]], int]
    suspend_for_priv: bool = True
    usage_hint: str = "<status|up|down|proof>"


def get_addon() -> _Descriptor:
    bus = NetActionBus()
    cfg = bus.config()
    return _Descriptor(
        namespace="net",
        title="Network",
        summary="ZeroTier and port 42420",
        version=cfg.version,
        bus_factory=lambda c=None: NetActionBus(config_path=c),
        cli_main=_run_cli,
        suspend_for_priv=True,
        usage_hint="<status|up|down|proof>",
    )
