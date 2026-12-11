# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.5+20261211
"""TTY-aware EventSink for vsrig-bin."""

from __future__ import annotations

import json
import sys

from vsrig_bin.core.models import StageEvent


def _fmt_bar(step: int, total: int, width: int = 16) -> str:
    pct = min(100, int((step * 100) / max(1, total)))
    fill = int((pct * width) / 100)
    return "[" + ("#" * fill) + ("-" * (width - fill)) + f"] {pct:3d}%"


class TerminalEventSink:
    """Render progress cleanly across TTYs and non-TTY pipelines."""

    def __init__(self, *, as_json: bool = False, quiet: bool = False) -> None:
        self._json = as_json
        self._quiet = quiet
        self._is_tty = bool(sys.stderr.isatty())

    def emit(self, event: StageEvent) -> None:
        if self._quiet:
            return
        if self._json:
            rec = {
                "event": "stage",
                "step": event.step,
                "total": event.total,
                "state": event.state,
                "stage_id": event.stage_id,
                "detail": event.detail,
            }
            sys.stderr.write(json.dumps(rec) + "\n")
            sys.stderr.flush()
            return
        bar = _fmt_bar(event.step, event.total)
        line = f"{bar} {event.state:<5} {event.stage_id:<15} {event.detail}"
        if self._is_tty and event.state == "START":
            sys.stderr.write("\r" + line)
        else:
            sys.stderr.write(("\r" if self._is_tty else "") + line + "\n")
        sys.stderr.flush()
