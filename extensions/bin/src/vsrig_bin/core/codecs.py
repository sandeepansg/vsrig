# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.5+20261211
"""Parallel ELF-aware lossless codec race (BCJ+LZMA2, zstd, stdlib) and self-describing VSB2 container."""

from __future__ import annotations

import bz2
import hashlib
import importlib
import lzma
import shutil
import struct
import subprocess
import time
import zlib
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from vsrig_bin.core.crypto import KeyMaterial, decrypt_bytes, encrypt_bytes
from vsrig_bin.core.models import BinError, CodecCandidate

# VSB2 outer header (16 B): 4s magic | B flags | 3x pad | Q body_len
_OUTER_FMT = ">4sB3xQ"
_OUTER_SIZE = struct.calcsize(_OUTER_FMT)
FLAG_ENCRYPTED = 0x01

# VSB2 inner header (44 B + name_len): B codec_id | B name_len | H reserved | Q raw_size | 32s sha256
_INNER_FMT = ">BBHQ32s"
_INNER_SIZE = struct.calcsize(_INNER_FMT)


@dataclass(frozen=True)
class CodecImpl:
    name: str
    codec_id: int
    compress: Callable[[bytes], bytes]
    decompress: Callable[[bytes], bytes]


def _cli_codec(name: str, codec_id: int, comp_argv: list[str], decomp_argv: list[str]) -> CodecImpl | None:
    if not shutil.which(comp_argv[0]):
        return None

    def _run(argv: list[str], data: bytes) -> bytes:
        proc = subprocess.run(argv, input=data, capture_output=True, timeout=60, check=False)
        if proc.returncode != 0:
            raise BinError(f"CLI codec '{name}' failed: {proc.stderr.decode('utf-8', errors='ignore').strip()}", exit_code=1)
        return proc.stdout

    try:
        probe = b"VSRIG_CODEC_PROBE" * 4
        if _run(decomp_argv, _run(comp_argv, probe)) != probe:
            return None
    except Exception:
        return None
    return CodecImpl(name, codec_id, lambda b, a=comp_argv: _run(a, b), lambda b, a=decomp_argv: _run(a, b))


def _bcj_codec(name: str, codec_id: int, filter_attr: str) -> CodecImpl | None:
    flt_id = getattr(lzma, filter_attr, None)
    if flt_id is None:
        return None
    filters = [{"id": flt_id}, {"id": lzma.FILTER_LZMA2, "preset": 6}]

    def _comp(data: bytes, flts: list[dict[str, int]] = filters) -> bytes:
        return lzma.compress(data, format=lzma.FORMAT_XZ, filters=flts)

    try:
        probe = b"\x7fELF" + (b"\xe8\x00\x00\x00\x00\x90" * 32)
        if lzma.decompress(_comp(probe)) != probe:
            return None
    except Exception:
        return None
    return CodecImpl(name, codec_id, _comp, lzma.decompress)


def _load_codecs() -> dict[str, CodecImpl]:
    reg: dict[str, CodecImpl] = {
        "raw": CodecImpl("raw", 0, lambda b: b, lambda b: b),
        "zlib": CodecImpl("zlib", 1, lambda b: zlib.compress(b, 9), zlib.decompress),
        "bz2": CodecImpl("bz2", 2, lambda b: bz2.compress(b, 9), bz2.decompress),
        "lzma": CodecImpl("lzma", 3, lambda b: lzma.compress(b, preset=6), lzma.decompress),
    }

    for cname, cid, fattr in (("lzma-x86", 8, "FILTER_X86"), ("lzma-arm64", 9, "FILTER_ARM64")):
        c = _bcj_codec(cname, cid, fattr)
        if c:
            reg[cname] = c

    try:
        cz = importlib.import_module("compression.zstd")
        reg["zstd"] = CodecImpl(
            "zstd",
            4,
            lambda b, m=cz: m.compress(b, level=19),
            lambda b, m=cz: m.decompress(b),
        )
    except Exception:
        try:
            zs = importlib.import_module("zstandard")
            reg["zstd"] = CodecImpl(
                "zstd",
                4,
                lambda b, m=zs: m.ZstdCompressor(level=19).compress(b),
                lambda b, m=zs: m.ZstdDecompressor().decompress(b),
            )
        except Exception:
            pass

    try:
        br = importlib.import_module("brotli")
        reg["brotli"] = CodecImpl("brotli", 5, lambda b, m=br: m.compress(b, quality=9), lambda b, m=br: m.decompress(b))
    except Exception:
        pass

    try:
        lz4f = importlib.import_module("lz4.frame")
        reg["lz4"] = CodecImpl("lz4", 6, lambda b, m=lz4f: m.compress(b, compression_level=12), lambda b, m=lz4f: m.decompress(b))
    except Exception:
        pass

    if "zstd" not in reg:
        c = _cli_codec("zstd", 4, ["zstd", "-19", "-q", "-c"], ["zstd", "-d", "-q", "-c"])
        if c:
            reg["zstd"] = c
    if "brotli" not in reg:
        c = _cli_codec("brotli", 5, ["brotli", "-9", "-c"], ["brotli", "-d", "-c"])
        if c:
            reg["brotli"] = c
    if "lz4" not in reg:
        c = _cli_codec("lz4", 6, ["lz4", "-9", "-c", "-q"], ["lz4", "-d", "-c", "-q"])
        if c:
            reg["lz4"] = c
    if "lzip" not in reg:
        c = _cli_codec("lzip", 7, ["lzip", "-9", "-c"], ["lzip", "-d", "-c"])
        if c:
            reg["lzip"] = c

    return reg


_CODECS = _load_codecs()
_CODECS_BY_ID = {c.codec_id: c for c in _CODECS.values()}


def available_codecs(preferred_order: list[str] | None = None) -> tuple[str, ...]:
    """Return names of all lossless codecs available on this host."""
    if not preferred_order:
        return tuple(_CODECS.keys())
    ordered = [c for c in preferred_order if c in _CODECS]
    for c in _CODECS:
        if c not in ordered:
            ordered.append(c)
    return tuple(ordered)


def race_compress(
    raw: bytes,
    *,
    codec: str = "auto",
    preferred_order: list[str] | None = None,
) -> tuple[CodecImpl, bytes, tuple[CodecCandidate, ...]]:
    """Compress raw bytes with one codec or race all available codecs in parallel."""
    if codec != "auto":
        if codec not in _CODECS:
            raise BinError(
                f"Codec '{codec}' unavailable (available: {', '.join(available_codecs(preferred_order))}).",
                exit_code=2,
            )
        impl = _CODECS[codec]
        t0 = time.monotonic()
        comp = impl.compress(raw)
        ms = max(0, int((time.monotonic() - t0) * 1000))
        return (impl, comp, (CodecCandidate(impl.name, impl.codec_id, len(comp), ms),))

    names = available_codecs(preferred_order)

    def _run_one(name: str) -> tuple[CodecImpl, bytes, CodecCandidate]:
        impl = _CODECS[name]
        t0 = time.monotonic()
        comp = impl.compress(raw)
        ms = max(0, int((time.monotonic() - t0) * 1000))
        return (impl, comp, CodecCandidate(impl.name, impl.codec_id, len(comp), ms))

    with ThreadPoolExecutor(max_workers=min(8, len(names))) as pool:
        results = list(pool.map(_run_one, names))

    winner_impl, winner_bytes, _ = min(results, key=lambda r: (len(r[1]), r[2].elapsed_ms))
    cands = tuple(sorted((r[2] for r in results), key=lambda c: c.compressed_size))
    return (winner_impl, winner_bytes, cands)


def is_vsb2_frame(buf: bytes, *, expected_magic: bytes = b"VSB2") -> bool:
    return len(buf) >= _OUTER_SIZE and buf[:4] == expected_magic


def frame_is_encrypted(buf: bytes, *, expected_magic: bytes = b"VSB2") -> bool:
    """Inspect outer VSB2 flag byte to detect encryption without decrypting."""
    if not is_vsb2_frame(buf, expected_magic=expected_magic):
        return False
    _magic, flags, _blen = struct.unpack(_OUTER_FMT, buf[:_OUTER_SIZE])
    return bool(flags & FLAG_ENCRYPTED)


def peek_plain_header(buf: bytes, *, expected_magic: bytes = b"VSB2") -> tuple[str, str, int] | None:
    """Peek (exe_name, sha256_hex, raw_size) from an unencrypted VSB2 frame; None if encrypted."""
    if not is_vsb2_frame(buf, expected_magic=expected_magic):
        return None
    _magic, flags, blen = struct.unpack(_OUTER_FMT, buf[:_OUTER_SIZE])
    if flags & FLAG_ENCRYPTED:
        return None
    if _OUTER_SIZE + blen > len(buf) or blen < _INNER_SIZE:
        return None
    inner = buf[_OUTER_SIZE : _OUTER_SIZE + blen]
    _cid, nlen, _res, raw_size, digest = struct.unpack(_INNER_FMT, inner[:_INNER_SIZE])
    if _INNER_SIZE + nlen > len(inner):
        return None
    name = inner[_INNER_SIZE : _INNER_SIZE + nlen].decode("ascii", errors="ignore")
    return (name, digest.hex().lower(), raw_size)


def pack_frame_with_key(
    raw: bytes,
    impl: CodecImpl,
    compressed: bytes,
    *,
    exe_name: str = "",
    magic: bytes = b"VSB2",
    passphrase: bytes | None = None,
) -> tuple[bytes, KeyMaterial | None]:
    """Build self-describing VSB2 frame (encrypting inner metadata + data when passphrase given)."""
    name_bytes = exe_name.encode("ascii")
    if len(name_bytes) > 255:
        raise BinError("Executable filename exceeds 255 ASCII bytes.", exit_code=2)
    digest = hashlib.sha256(raw).digest()
    inner = struct.pack(_INNER_FMT, impl.codec_id, len(name_bytes), 0, len(raw), digest) + name_bytes + compressed

    flags = 0
    body = inner
    km: KeyMaterial | None = None
    if passphrase is not None:
        flags |= FLAG_ENCRYPTED
        body, km = encrypt_bytes(inner, passphrase)

    outer = struct.pack(_OUTER_FMT, magic, flags, len(body)) + body
    return (outer, km)


def unpack_frame_detailed(
    buf: bytes,
    *,
    expected_magic: bytes = b"VSB2",
    passphrase: bytes | None = None,
    key_material: KeyMaterial | None = None,
) -> tuple[bytes, str, str, str, bool, str]:
    """Unpack VSB2 frame; return (raw, exe_name, codec, sha256, encrypted, auth_method)."""
    if len(buf) < _OUTER_SIZE:
        raise BinError("Buffer shorter than VSB2 outer header.", exit_code=1)
    magic, flags, body_len = struct.unpack(_OUTER_FMT, buf[:_OUTER_SIZE])
    if magic != expected_magic:
        raise BinError(f"Invalid container magic {magic!r} (expected {expected_magic!r}).", exit_code=1)
    if _OUTER_SIZE + body_len > len(buf):
        raise BinError("Truncated VSB2 container payload.", exit_code=1)

    body = buf[_OUTER_SIZE : _OUTER_SIZE + body_len]
    encrypted = bool(flags & FLAG_ENCRYPTED)
    auth_method = "none"
    if encrypted:
        inner, auth_method = decrypt_bytes(body, passphrase=passphrase, key_material=key_material)
    else:
        inner = body

    if len(inner) < _INNER_SIZE:
        raise BinError("Truncated VSB2 inner header.", exit_code=1)
    codec_id, name_len, _res, raw_size, expected_digest = struct.unpack(_INNER_FMT, inner[:_INNER_SIZE])
    if _INNER_SIZE + name_len > len(inner):
        raise BinError("Truncated VSB2 embedded filename.", exit_code=1)
    if codec_id not in _CODECS_BY_ID:
        raise BinError(f"Unsupported codec_id={codec_id} on this host.", exit_code=1)

    exe_name = inner[_INNER_SIZE : _INNER_SIZE + name_len].decode("ascii", errors="strict")
    comp_slice = inner[_INNER_SIZE + name_len :]
    impl = _CODECS_BY_ID[codec_id]

    try:
        raw = impl.decompress(comp_slice)
    except Exception as exc:
        raise BinError(f"Decompression failed ({impl.name}): {exc}", exit_code=1) from exc

    if len(raw) != raw_size:
        raise BinError(f"Decoded size mismatch ({len(raw)} != {raw_size}).", exit_code=1)
    actual_digest = hashlib.sha256(raw).digest()
    if actual_digest != expected_digest:
        raise BinError("SHA-256 integrity check failed (tampered or corrupt asset).", exit_code=1)

    return (raw, exe_name, impl.name, actual_digest.hex().lower(), encrypted, auth_method)
