# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.5+20261211
"""76-column printable US-ASCII Base85 text armor for VSB2 containers."""

from __future__ import annotations

import base64

from vsrig_bin.core.models import BinError

TEXT_BEGIN = "-----BEGIN VSB2-----"
TEXT_END = "-----END VSB2-----"
_WRAP_WIDTH = 76


def is_text_armored(data: bytes) -> bool:
    """Return True if data begins with the VSB2 ASCII text armor header."""
    head = data.lstrip()[: len(TEXT_BEGIN) + 4]
    return head.startswith(TEXT_BEGIN.encode("ascii"))


def encode_text_armor(frame: bytes, *, wrap: int = _WRAP_WIDTH) -> bytes:
    """Encode VSB2 frame into 76-column printable ASCII Base85 text."""
    b85 = base64.b85encode(frame).decode("ascii")
    chunks = [b85[i : i + wrap] for i in range(0, len(b85), wrap)]
    return ("\n".join([TEXT_BEGIN, *chunks, TEXT_END, ""])).encode("ascii")


def decode_text_armor(raw_text: bytes) -> bytes:
    """Decode printable ASCII VSB2 text armor back into frame bytes."""
    try:
        txt = raw_text.decode("ascii")
    except UnicodeDecodeError as exc:
        raise BinError("Text asset contains non-ASCII bytes.", exit_code=1) from exc

    lines = [ln.strip() for ln in txt.splitlines() if ln.strip()]
    try:
        i0 = lines.index(TEXT_BEGIN)
        i1 = lines.index(TEXT_END, i0 + 1)
    except ValueError as exc:
        raise BinError("Malformed VSB2 text armor (missing BEGIN/END markers).", exit_code=1) from exc

    body = "".join(lines[i0 + 1 : i1])
    if not body:
        raise BinError("Empty VSB2 text armor body.", exit_code=1)
    try:
        return base64.b85decode(body.encode("ascii"))
    except ValueError as exc:
        raise BinError(f"Corrupt Base85 text armor: {exc}", exit_code=1) from exc
