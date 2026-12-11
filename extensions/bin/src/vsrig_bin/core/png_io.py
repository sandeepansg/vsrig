# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.5+20261211
"""Pure-stdlib lossless 16px-aligned RGB PNG carrier with square and gist layouts."""

from __future__ import annotations

import math
import struct
import zlib

from vsrig_bin.core.models import BinError

PNG_SIG = b"\x89PNG\r\n\x1a\n"
BLOCK_ALIGN = 16


def _ceil_align(value: int, align: int = BLOCK_ALIGN) -> int:
    v = max(1, int(value))
    return ((v + align - 1) // align) * align


def _pack_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(data, zlib.crc32(chunk_type)) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def compute_dimensions(
    byte_count: int,
    *,
    layout: str = "gist",
    width: int | None = None,
    gist_width: int = 896,
    align: int = BLOCK_ALIGN,
) -> tuple[int, int]:
    """Compute multiple-of-16 (width, height) for 'square' or 'gist' PNG layout."""
    min_pixels = max(1, (max(0, byte_count) + 2) // 3)
    if layout == "square":
        raw_side = math.isqrt(min_pixels)
        if raw_side * raw_side < min_pixels:
            raw_side += 1
        side = _ceil_align(raw_side, align)
        return (side, side)
    if layout == "gist":
        req_w = gist_width if width is None else int(width)
        if req_w <= 0:
            raise BinError(f"Image width must be positive (got {req_w}).", exit_code=2)
        w = _ceil_align(req_w, align)
        raw_h = (min_pixels + w - 1) // w
        return (w, _ceil_align(raw_h, align))
    raise BinError(f"Unsupported layout '{layout}' (expected 'square' or 'gist').", exit_code=2)


def encode_rgb_png(
    payload: bytes,
    *,
    layout: str = "gist",
    width: int | None = None,
    gist_width: int = 896,
    zlib_level: int | str = "auto",
) -> tuple[bytes, int, int]:
    """Encode arbitrary bytes into a lossless multiple-of-16 8-bit RGB PNG."""
    w, h = compute_dimensions(len(payload), layout=layout, width=width, gist_width=gist_width)
    stride = w * 3
    padded = payload + (b"\x00" * (h * stride - len(payload)))
    mv = memoryview(padded)

    dst_stride = stride + 1
    scanlines = bytearray(h * dst_stride)
    for row in range(h):
        d0 = row * dst_stride
        scanlines[d0] = 0
        s0 = row * stride
        scanlines[d0 + 1 : d0 + dst_stride] = mv[s0 : s0 + stride]

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    raw_sl = bytes(scanlines)
    if zlib_level == "auto":
        c0 = zlib.compress(raw_sl, level=0)
        c6 = zlib.compress(raw_sl, level=6)
        idat = c0 if len(c0) <= len(c6) else c6
    else:
        idat = zlib.compress(raw_sl, level=int(zlib_level))
    png_bytes = PNG_SIG + _pack_chunk(b"IHDR", ihdr) + _pack_chunk(b"IDAT", idat) + _pack_chunk(b"IEND", b"")
    return (png_bytes, w, h)


def decode_rgb_png(png_bytes: bytes) -> tuple[bytes, int, int]:
    """Decode lossless 16px-aligned RGB PNG with strict CRC-32 verification."""
    if len(png_bytes) < 8 or png_bytes[:8] != PNG_SIG:
        raise BinError("Invalid PNG signature.", exit_code=1)

    pos = 8
    width = 0
    height = 0
    idat_parts: list[bytes] = []
    seen_ihdr = False
    seen_iend = False

    while pos < len(png_bytes):
        if pos + 12 > len(png_bytes):
            raise BinError("Truncated PNG chunk header.", exit_code=1)
        length = struct.unpack(">I", png_bytes[pos : pos + 4])[0]
        ctype = png_bytes[pos + 4 : pos + 8]
        data_end = pos + 8 + length
        crc_end = data_end + 4
        if crc_end > len(png_bytes):
            raise BinError("Truncated PNG chunk.", exit_code=1)
        data = png_bytes[pos + 8 : data_end]
        expected_crc = struct.unpack(">I", png_bytes[data_end:crc_end])[0]
        actual_crc = zlib.crc32(data, zlib.crc32(ctype)) & 0xFFFFFFFF
        if actual_crc != expected_crc:
            raise BinError(f"PNG CRC-32 mismatch in chunk {ctype!r} (corrupt or tampered).", exit_code=1)

        if ctype == b"IHDR":
            if length != 13:
                raise BinError("Malformed PNG IHDR chunk.", exit_code=1)
            width, height, bit_depth, color_type, comp, filt, interlace = struct.unpack(">IIBBBBB", data)
            if width <= 0 or height <= 0 or (width % BLOCK_ALIGN) != 0 or (height % BLOCK_ALIGN) != 0:
                raise BinError(f"PNG size {width}x{height} is not aligned to {BLOCK_ALIGN}px.", exit_code=1)
            if (bit_depth, color_type, comp, filt, interlace) != (8, 2, 0, 0, 0):
                raise BinError("Unsupported PNG format (expected 8-bit non-interlaced RGB).", exit_code=1)
            seen_ihdr = True
        elif ctype == b"IDAT":
            idat_parts.append(data)
        elif ctype == b"IEND":
            seen_iend = True
            break
        pos = crc_end

    if not (seen_ihdr and seen_iend and idat_parts):
        raise BinError("Incomplete PNG structure (missing IHDR/IDAT/IEND).", exit_code=1)

    try:
        raw_scanlines = zlib.decompress(b"".join(idat_parts))
    except zlib.error as exc:
        raise BinError(f"Corrupt PNG IDAT stream: {exc}", exit_code=1) from exc

    stride = width * 3
    src_stride = stride + 1
    if len(raw_scanlines) != height * src_stride:
        raise BinError("Decoded PNG scanline size mismatch.", exit_code=1)

    out = bytearray(height * stride)
    mv = memoryview(raw_scanlines)
    for row in range(height):
        s0 = row * src_stride
        if raw_scanlines[s0] != 0:
            raise BinError(f"Unsupported PNG filter {raw_scanlines[s0]} on row {row}.", exit_code=1)
        d0 = row * stride
        out[d0 : d0 + stride] = mv[s0 + 1 : s0 + src_stride]
    return (bytes(out), width, height)
