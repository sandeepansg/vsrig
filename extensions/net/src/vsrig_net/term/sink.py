# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.5+20261211
"""TTY-aware terminal EventSink for vsrig-net."""

from __future__ import annotations

import json
import sys

from vsrig_net.core.models import StageEvent


class TerminalEventSink:
    """Renders compact progress lines on interactive TTYs or NDJSON over non-TTY pipes."""

    def __init__(self, *, as_json: bool = False, quiet: bool = False) -> None:
        self._as_json = as_json
        self._quiet = quiet
        self._is_tty = sys.stderr.isatty()

    def emit(self, event: StageEvent) -> None:
        if self._quiet:
            return
        if self._as_json or not self._is_tty:
            payload = {
                "step": event.step,
                "total": event.total,
                "state": event.state,
                "stage": event.stage_id,
                "detail": event.detail,
            }
            sys.stderr.write(json.dumps(payload) + "\n")
            sys.stderr.flush()
            return
        sys.stderr.write(f"[{event.step}/{event.total}] {event.state:<5} {event.detail}\n")
        sys.stderr.flush()
