# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.1+20261211
"""Thin SSH-safe terminal EventSink (TTY progress bar, non-TTY plain lines, or JSON)."""

from __future__ import annotations

import json
import sys

from vsrig.core.models import StageEvent


def _fmt_bar(step: int, total: int, width: int = 16) -> str:
    pct = min(100, int((step * 100) / max(1, total)))
    fill = int((pct * width) / 100)
    return "[" + ("#" * fill) + ("-" * (width - fill)) + f"] {pct:3d}%"


class TerminalEventSink:
    """Render StageEvents cleanly on both local TTYs and non-TTY SSH pipelines."""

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
            if event.completed_bytes is not None:
                rec["completed_bytes"] = event.completed_bytes
            if event.total_bytes is not None:
                rec["total_bytes"] = event.total_bytes
            sys.stderr.write(json.dumps(rec) + "\n")
            sys.stderr.flush()
            return

        if event.state == "PROGRESS" and not self._is_tty:
            return

        bar = _fmt_bar(event.step, event.total)
        extra = ""
        if event.completed_bytes is not None and event.total_bytes:
            pct = (event.completed_bytes / event.total_bytes) * 100.0
            extra = f" ({event.completed_bytes // 1024}KiB/{event.total_bytes // 1024}KiB, {pct:.0f}%)"
        line = f"{bar} {event.state:<8} {event.stage_id:<16} {event.detail}{extra}"
        if self._is_tty and event.state in {"START", "PROGRESS"}:
            sys.stderr.write("\r" + line)
        else:
            sys.stderr.write(("\r" if self._is_tty else "") + line + "\n")
        sys.stderr.flush()
