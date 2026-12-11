# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.5+20261211
"""Extension descriptor exposing binary packing and swap under namespace 'bin'."""

from __future__ import annotations

import importlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from vsrig_bin.api import BinActionBus


@dataclass(frozen=True)
class BinAddonDescriptor:
    namespace: str
    title: str
    summary: str
    version: str
    bus_factory: Callable[[Path | None], Any]
    cli_main: Callable[[list[str]], int]
    suspend_for_priv: bool = False
    usage_hint: str = "<command>"


def _run_cli(argv: list[str]) -> int:
    cli_mod = importlib.import_module("vsrig_bin.term.cli")
    return int(cli_mod.main(argv))


def get_addon() -> BinAddonDescriptor:
    cfg = BinActionBus().config()
    return BinAddonDescriptor(
        namespace="bin",
        title="Binary",
        summary="Binary packing and swap",
        version=cfg.version,
        bus_factory=lambda cfg_p=None: BinActionBus(config_path=cfg_p),
        cli_main=_run_cli,
        suspend_for_priv=False,
        usage_hint="<command>",
    )
