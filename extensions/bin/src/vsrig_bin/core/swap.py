# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.5+20261211
"""Self-describing VSB2 packing, dual-path crypto, verification, extraction, and executable swap."""

from __future__ import annotations

import hashlib
import os
import re
import time
from pathlib import Path

from vsrig_bin.core.codecs import (
    available_codecs,
    frame_is_encrypted,
    is_vsb2_frame,
    pack_frame_with_key,
    peek_plain_header,
    race_compress,
    unpack_frame_detailed,
)
from vsrig_bin.core.config import (
    BinConfig,
    save_pack_state,
    validate_exe_name,
    write_private_bytes,
)
from vsrig_bin.core.crypto import (
    KeyMaterial,
    load_key_file,
    resolve_passphrase,
    write_key_file,
)
from vsrig_bin.core.models import (
    ApplyResult,
    BinError,
    BinMetrics,
    BinStatus,
    CarrierFormat,
    EventSink,
    NullEventSink,
    PackResult,
    PerfMetrics,
    StageEvent,
    UnpackResult,
    VerifyResult,
)
from vsrig_bin.core.png_io import PNG_SIG, decode_rgb_png, encode_rgb_png
from vsrig_bin.core.proof import emit_bin_proof
from vsrig_bin.core.sources import fetch_source, parse_locator
from vsrig_bin.core.text_io import decode_text_armor, encode_text_armor, is_text_armored

_MAIN_EXE_RE = re.compile(r"^(MAIN_EXE=).*$", re.MULTILINE)
_DEFAULT_EXT = {"bin": "payload.vsb", "png": "payload.png", "txt": "payload.txt", "raw": "payload.raw"}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(524288), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def _make_perf(raw_bytes: int, compress_ms: int, crypto_ms: int, encode_ms: int, t0_mono: float) -> PerfMetrics:
    total_ms = max(1, int((time.monotonic() - t0_mono) * 1000))
    mib_s = round((raw_bytes / 1048576.0) / (total_ms / 1000.0), 2) if raw_bytes > 0 else 0.0
    return PerfMetrics(
        compress_ms=compress_ms,
        crypto_ms=crypto_ms,
        encode_ms=encode_ms,
        total_ms=total_ms,
        throughput_mib_s=mib_s,
    )


def _resolve_decrypt_creds(
    cfg: BinConfig,
    *,
    key_file: str = "",
    passphrase_file: str = "",
    passphrase_env: str = "",
    passphrase: str | None = None,
) -> tuple[bytes | None, KeyMaterial | None]:
    """Resolve EITHER VSK1 key file OR passphrase (explicit CLI flags override config.toml)."""
    if key_file:
        return (None, load_key_file(Path(key_file)))
    if passphrase is not None or passphrase_file or passphrase_env:
        pw = resolve_passphrase(
            passphrase_file=passphrase_file,
            passphrase_env=passphrase_env,
            explicit_passphrase=passphrase,
        )
        if pw is not None:
            return (pw, None)

    if cfg.key_file and Path(cfg.key_file).expanduser().is_file():
        return (None, load_key_file(Path(cfg.key_file)))

    pw = resolve_passphrase(passphrase_env="VSRIG_BIN_PASSPHRASE")
    if pw is not None:
        return (pw, None)

    raise BinError(
        "Encrypted asset requires --key-file or passphrase (--prompt-passphrase / --passphrase-env / --passphrase-file).",
        exit_code=2,
    )


def _inspect_carrier_header(blob: bytes, magic: bytes) -> tuple[CarrierFormat, bool, str, str]:
    """Quick header-only inspection returning (carrier, encrypted, peek_exe_name, peek_sha256)."""
    if blob[:8] == PNG_SIG:
        try:
            frame, _w, _h = decode_rgb_png(blob)
            enc = frame_is_encrypted(frame, expected_magic=magic)
            peek = peek_plain_header(frame, expected_magic=magic)
            return ("png", enc, peek[0] if peek else "", peek[1] if peek else "")
        except BinError:
            return ("png", False, "", "")
    if is_text_armored(blob):
        try:
            frame = decode_text_armor(blob)
            enc = frame_is_encrypted(frame, expected_magic=magic)
            peek = peek_plain_header(frame, expected_magic=magic)
            return ("txt", enc, peek[0] if peek else "", peek[1] if peek else "")
        except BinError:
            return ("txt", False, "", "")
    if is_vsb2_frame(blob, expected_magic=magic):
        enc = frame_is_encrypted(blob, expected_magic=magic)
        peek = peek_plain_header(blob, expected_magic=magic)
        return ("bin", enc, peek[0] if peek else "", peek[1] if peek else "")
    return ("raw", False, "", hashlib.sha256(blob).hexdigest().lower())


def _decode_bytes(
    cfg: BinConfig,
    blob: bytes,
    *,
    source_kind: str,
    local_path: Path,
    key_file: str = "",
    passphrase_file: str = "",
    passphrase_env: str = "",
    passphrase: str | None = None,
) -> tuple[bytes, VerifyResult]:
    """Auto-detect bin (VSB2), png, txt, or raw; decrypt only when VSB2 encrypted flag is set."""
    t0 = time.monotonic()
    carrier: CarrierFormat
    w = 0
    h = 0
    layout = "bin"
    dec_ms = 0

    if blob[:8] == PNG_SIG:
        t_d0 = time.monotonic()
        frame_buf, w, h = decode_rgb_png(blob)
        dec_ms = int((time.monotonic() - t_d0) * 1000)
        carrier = "png"
        layout = "square" if w == h else "gist"
    elif is_text_armored(blob):
        t_d0 = time.monotonic()
        frame_buf = decode_text_armor(blob)
        dec_ms = int((time.monotonic() - t_d0) * 1000)
        carrier = "txt"
        layout = "txt"
    elif is_vsb2_frame(blob, expected_magic=cfg.frame_magic):
        frame_buf = blob
        carrier = "bin"
        layout = "bin"
    else:
        got_sha = hashlib.sha256(blob).hexdigest().lower()
        perf = _make_perf(len(blob), 0, 0, 0, t0)
        return (
            blob,
            VerifyResult(True, "raw", source_kind, local_path, "", "raw", False, "none", len(blob), "raw", 0, 0, got_sha, perf),
        )

    t_c0 = time.monotonic()
    if frame_is_encrypted(frame_buf, expected_magic=cfg.frame_magic):
        pw, km = _resolve_decrypt_creds(
            cfg,
            key_file=key_file,
            passphrase_file=passphrase_file,
            passphrase_env=passphrase_env,
            passphrase=passphrase,
        )
    else:
        pw, km = (None, None)

    raw, emb_exe, codec_name, got_sha, enc, auth_method = unpack_frame_detailed(
        frame_buf, expected_magic=cfg.frame_magic, passphrase=pw, key_material=km
    )
    cr_ms = int((time.monotonic() - t_c0) * 1000) if enc else 0
    perf = _make_perf(len(raw), 0, cr_ms, dec_ms, t0)
    return (
        raw,
        VerifyResult(True, carrier, source_kind, local_path, emb_exe, codec_name, enc, auth_method, len(raw), layout, w, h, got_sha, perf),
    )


def pack_binary(
    cfg: BinConfig,
    src_path: Path,
    *,
    fmt: CarrierFormat | None = None,
    layout: str | None = None,
    width: int | None = None,
    exe_name: str | None = None,
    codec: str = "auto",
    encrypt: bool | None = None,
    key_out: Path | None = None,
    in_key_file: str = "",
    passphrase_file: str = "",
    passphrase_env: str = "",
    passphrase: str | None = None,
    out_path: Path | None = None,
    target_dir: Path | None = None,
    launcher_path: Path | None = None,
    sink: EventSink | None = None,
) -> PackResult:
    """Pack or convert raw/bin/png/txt input into smallest VSB2 carrier with perf measurements."""
    ev = sink or NullEventSink()
    t0 = time.monotonic()
    metrics = BinMetrics()

    src_p = src_path.expanduser()
    if not src_p.is_file():
        raise BinError(f"Source file not found: {src_p}", exit_code=1)
    src_bytes = src_p.read_bytes()
    if not src_bytes:
        raise BinError(f"Source file is empty: {src_p}", exit_code=1)

    eff_fmt_raw = (fmt if fmt is not None else cfg.asset_format).strip().lower()
    if eff_fmt_raw not in {"bin", "png", "txt", "raw"}:
        raise BinError(f"Invalid format '{eff_fmt_raw}' (expected bin, png, txt, or raw).", exit_code=2)
    eff_fmt: CarrierFormat = eff_fmt_raw  # type: ignore[assignment]

    do_enc = cfg.encrypt_default if encrypt is None else bool(encrypt)
    if do_enc and eff_fmt == "raw":
        raise BinError("Encryption requires format bin, png, or txt (not raw).", exit_code=2)

    ev.emit(StageEvent(1, 4, "START", "bin:read", f"Inspecting {src_p.name} ({len(src_bytes)} B)"))
    raw, in_vres = _decode_bytes(
        cfg,
        src_bytes,
        source_kind="local",
        local_path=src_p,
        key_file=in_key_file,
        passphrase_file=passphrase_file,
        passphrase_env=passphrase_env,
        passphrase=passphrase,
    )
    ev.emit(StageEvent(1, 4, "DONE", "bin:read", f"Input {in_vres.carrier} -> {len(raw)} B raw"))

    pw_bytes: bytes | None = None
    if do_enc:
        pw_bytes = resolve_passphrase(
            passphrase_file=passphrase_file,
            passphrase_env=passphrase_env or "VSRIG_BIN_PASSPHRASE",
            explicit_passphrase=passphrase,
        )
        if pw_bytes is None:
            raise BinError(
                "Encryption requires a passphrase (--prompt-passphrase, --gen-passphrase, --passphrase-env, or --passphrase-file).",
                exit_code=2,
            )

    picked_name = exe_name if exe_name is not None else (cfg.asset_exe_name or in_vres.exe_name or src_p.name)
    final_name = validate_exe_name(picked_name)
    raw_sha = hashlib.sha256(raw).hexdigest().lower()

    cfg.assets_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(cfg.assets_dir, 0o700)
    asset_path = out_path.expanduser() if out_path is not None else (cfg.assets_dir / _DEFAULT_EXT[eff_fmt])

    eff_layout = (layout or cfg.asset_layout).strip().lower()
    gist_w = int(cfg.data["codecs"].get("gist_width", 896))

    compress_ms = 0
    crypto_ms = 0
    encode_ms = 0
    yielded_key_file: Path | None = None
    key_fp = ""

    if eff_fmt == "raw":
        write_private_bytes(asset_path, raw, mode=0o600)
        stored_size = len(raw)
        stored_sha = raw_sha
        chosen_codec = "raw"
        comp_size = len(raw)
        img_w = 0
        img_h = 0
        eff_layout = "raw"
        cands = ()
        ev.emit(StageEvent(2, 4, "DONE", "bin:store", f"Stored raw ({stored_size} B)"))
        ev.emit(StageEvent(3, 4, "SKIP", "bin:crypto", "Unencrypted raw"))
    else:
        pref = [str(x) for x in cfg.data["codecs"]["preferred_order"]]
        ev.emit(StageEvent(2, 4, "START", "bin:compress", f"Racing FOSS codecs ({codec})"))
        t_c0 = time.monotonic()
        impl, comp_bytes, cands = race_compress(raw, codec=codec, preferred_order=pref)
        compress_ms = max(1, int((time.monotonic() - t_c0) * 1000))
        chosen_codec = impl.name
        comp_size = len(comp_bytes)
        ev.emit(StageEvent(2, 4, "DONE", "bin:compress", f"Winner {chosen_codec} ({comp_size} B in {compress_ms} ms)"))

        t_k0 = time.monotonic()
        frame, km = pack_frame_with_key(
            raw, impl, comp_bytes, exe_name=final_name, magic=cfg.frame_magic, passphrase=pw_bytes
        )
        crypto_ms = max(1, int((time.monotonic() - t_k0) * 1000)) if do_enc else 0
        if do_enc and km is not None:
            kdest = key_out.expanduser() if key_out is not None else cfg.default_key_file_path
            yielded_key_file = write_key_file(kdest, km, payload_sha256=raw_sha, copyright_notice=cfg.copyright_notice())
            key_fp = km.fingerprint_sha256
            ev.emit(StageEvent(3, 4, "DONE", "bin:crypto", f"Encrypted ({crypto_ms} ms) -> {yielded_key_file.name}"))
        else:
            ev.emit(StageEvent(3, 4, "SKIP", "bin:crypto", "Unencrypted"))

        t_e0 = time.monotonic()
        if eff_fmt == "bin":
            write_private_bytes(asset_path, frame, mode=0o600)
            stored_size = len(frame)
            stored_sha = hashlib.sha256(frame).hexdigest().lower()
            img_w = 0
            img_h = 0
            eff_layout = "bin"
        elif eff_fmt == "txt":
            encoded = encode_text_armor(frame)
            write_private_bytes(asset_path, encoded, mode=0o600)
            stored_size = len(encoded)
            stored_sha = hashlib.sha256(encoded).hexdigest().lower()
            img_w = 0
            img_h = 0
            eff_layout = "txt"
        else:
            zlib_lvl = cfg.data["codecs"]["png_zlib_level"]
            png_bytes, img_w, img_h = encode_rgb_png(
                frame, layout=eff_layout, width=width, gist_width=gist_w, zlib_level=zlib_lvl
            )
            write_private_bytes(asset_path, png_bytes, mode=0o600)
            stored_size = len(png_bytes)
            stored_sha = hashlib.sha256(png_bytes).hexdigest().lower()
        encode_ms = max(1, int((time.monotonic() - t_e0) * 1000))

    perf = _make_perf(len(raw), compress_ms, crypto_ms, encode_ms, t0)

    save_pack_state(
        cfg,
        source=str(asset_path),
        fmt=eff_fmt,
        layout=eff_layout,
        encrypt=do_enc,
        key_file=str(yielded_key_file) if yielded_key_file else "",
        target_dir=str(target_dir) if target_dir else "",
        launcher=str(launcher_path) if launcher_path else "",
    )

    metrics.raw_bytes = len(raw)
    metrics.stored_bytes = stored_size
    metrics.saved_bytes = max(0, len(raw) - stored_size)
    metrics.files_mutated = 3 if yielded_key_file else 2
    metrics.compress_ms = compress_ms
    metrics.crypto_ms = crypto_ms
    metrics.encode_ms = encode_ms
    proof_path = emit_bin_proof(
        cfg, "pack", eff_fmt, chosen_codec, eff_layout, img_w, img_h, metrics, t0, encrypted=do_enc
    )
    ev.emit(StageEvent(4, 4, "DONE", "bin:proof", f"Done ({perf.total_ms} ms, {perf.throughput_mib_s:.2f} MiB/s)"))

    return PackResult(
        carrier=eff_fmt,
        input_carrier=in_vres.carrier,
        exe_name=final_name,
        asset_path=asset_path,
        key_file=yielded_key_file,
        key_fingerprint=key_fp,
        codec=chosen_codec,
        encrypted=do_enc,
        raw_size=len(raw),
        compressed_size=comp_size,
        stored_size=stored_size,
        layout=eff_layout,
        image_width=img_w,
        image_height=img_h,
        raw_sha256=raw_sha,
        stored_sha256=stored_sha,
        candidates=cands,
        perf=perf,
        proof_path=proof_path,
    )


def verify_asset(
    cfg: BinConfig,
    *,
    source: str | None = None,
    key_file: str = "",
    passphrase_file: str = "",
    passphrase_env: str = "",
    passphrase: str | None = None,
    offline: bool = False,
) -> VerifyResult:
    fetched = fetch_source(cfg, locator=source, offline=offline)
    _, res = _decode_bytes(
        cfg,
        fetched.data,
        source_kind=fetched.kind,
        local_path=fetched.local_path,
        key_file=key_file,
        passphrase_file=passphrase_file,
        passphrase_env=passphrase_env,
        passphrase=passphrase,
    )
    return res


def get_status(cfg: BinConfig, *, target_dir: Path | None = None) -> BinStatus:
    src = cfg.asset_source
    kind, uri, _sub, _ref = parse_locator(src)
    carrier: CarrierFormat = "none"
    enc = cfg.encrypt_default
    asset_present = False
    asset_size = 0
    peek_exe = ""
    expected_sha = ""

    if src and kind == "local":
        lp = Path(uri).expanduser()
        if lp.is_file():
            asset_present = True
            asset_size = lp.stat().st_size
            carrier, enc, peek_exe, expected_sha = _inspect_carrier_header(lp.read_bytes(), cfg.frame_magic)
    elif src:
        asset_present = True
        carrier = cfg.asset_format  # type: ignore[assignment]

    kf = cfg.key_file
    key_present = bool(kf and Path(kf).expanduser().is_file())
    if not expected_sha and key_present:
        try:
            expected_sha = load_key_file(Path(kf)).payload_sha256
        except BinError:
            expected_sha = ""

    exe_name = cfg.asset_exe_name or peek_exe or cfg.default_exe
    mode = "custom" if (asset_present or cfg.asset_exe_name) else "default"
    tdir = cfg.resolved_target_dir(target_dir)
    inst_path = tdir / exe_name
    inst_present = inst_path.is_file()
    inst_matches = bool(inst_present and expected_sha and sha256_file(inst_path) == expected_sha)
    pref = [str(x) for x in cfg.data["codecs"]["preferred_order"]]

    return BinStatus(
        mode=mode,
        source_kind=kind,
        source=src,
        carrier=carrier,
        encrypted=enc,
        asset_present=asset_present,
        asset_size=asset_size,
        key_file=kf,
        key_present=key_present,
        exe_name=exe_name,
        expected_sha256=expected_sha,
        target_dir=tdir,
        installed_path=inst_path,
        installed_present=inst_present,
        installed_matches=inst_matches,
        available_codecs=available_codecs(pref),
    )


def _update_launcher_exe(launcher: Path, new_exe: str, *, dry_run: bool) -> bool:
    if not launcher.is_file():
        return False
    txt = launcher.read_text(encoding="utf-8")
    if not _MAIN_EXE_RE.search(txt):
        return False
    updated = _MAIN_EXE_RE.sub(lambda m: f'{m.group(1)}"{new_exe}"', txt, count=1)
    if updated == txt:
        return False
    if dry_run:
        return True
    orig = launcher.with_suffix(".sh.orig")
    if not orig.is_file():
        orig.write_text(txt, encoding="utf-8")
    write_private_bytes(launcher, updated.encode("utf-8"), mode=0o755)
    return True


def _sync_desktop_entry(
    cfg: BinConfig,
    desktop_path: Path,
    launcher: Path,
    target_dir: Path,
    *,
    dry_run: bool,
) -> bool:
    if not launcher.is_file():
        return False
    desk_name = str(cfg.data["target"].get("desktop_name") or "Vintage Story")
    icon_val = "vintagestory"
    for cand in (
        target_dir / "assets" / "gameicon.xpm",
        target_dir / "vintagestory.xpm",
        target_dir / "assets" / "vintagestory.png",
    ):
        if cand.is_file():
            icon_val = str(cand)
            break
    desired = "\n".join(
        [
            "[Desktop Entry]",
            "Type=Application",
            "Version=1.0",
            f"Name={desk_name}",
            "Comment=Wilderness survival sandbox voxel game",
            f"Exec={launcher}",
            f"Icon={icon_val}",
            "Terminal=false",
            "Categories=Game;",
            "StartupWMClass=Vintagestory",
            "",
        ]
    )
    if desktop_path.is_file() and desktop_path.read_text(encoding="utf-8", errors="ignore") == desired:
        return False
    if dry_run:
        return True
    write_private_bytes(desktop_path, desired.encode("ascii"), mode=0o644)
    return True


def unpack_binary(
    cfg: BinConfig,
    dest_path: Path,
    *,
    source: str | None = None,
    key_file: str = "",
    passphrase_file: str = "",
    passphrase_env: str = "",
    passphrase: str | None = None,
    offline: bool = False,
    executable: bool = True,
    sink: EventSink | None = None,
) -> UnpackResult:
    """Fetch, verify, and extract binary directly to dest_path."""
    ev = sink or NullEventSink()
    t0 = time.monotonic()
    metrics = BinMetrics()

    ev.emit(StageEvent(1, 3, "START", "bin:unpack", "Fetching and decoding asset"))
    fetched = fetch_source(cfg, locator=source, offline=offline)
    raw, vres = _decode_bytes(
        cfg,
        fetched.data,
        source_kind=fetched.kind,
        local_path=fetched.local_path,
        key_file=key_file,
        passphrase_file=passphrase_file,
        passphrase_env=passphrase_env,
        passphrase=passphrase,
    )

    ev.emit(StageEvent(2, 3, "START", "bin:write", f"Writing {dest_path.name}"))
    mode = 0o755 if executable else 0o600
    dest_p = dest_path.expanduser()
    write_private_bytes(dest_p, raw, mode=mode)
    if sha256_file(dest_p) != vres.raw_sha256:
        raise BinError("Post-unpack SHA-256 verification failed.", exit_code=1)

    metrics.raw_bytes = len(raw)
    metrics.stored_bytes = len(fetched.data)
    metrics.saved_bytes = max(0, metrics.raw_bytes - metrics.stored_bytes)
    metrics.files_mutated = 1
    metrics.crypto_ms = vres.perf.crypto_ms
    metrics.encode_ms = vres.perf.encode_ms
    perf = _make_perf(len(raw), 0, vres.perf.crypto_ms, vres.perf.encode_ms, t0)
    proof_path = emit_bin_proof(
        cfg, "unpack", vres.carrier, vres.codec, vres.layout, vres.image_width, vres.image_height, metrics, t0, encrypted=vres.encrypted
    )
    ev.emit(StageEvent(3, 3, "DONE", "bin:unpack", f"Unpacked {len(raw)} B ({perf.total_ms} ms)"))
    return UnpackResult(
        src_path=vres.asset_path,
        dest_path=dest_p,
        carrier=vres.carrier,
        source_kind=vres.source_kind,
        exe_name=vres.exe_name,
        codec=vres.codec,
        encrypted=vres.encrypted,
        auth_method=vres.auth_method,
        layout=vres.layout,
        image_width=vres.image_width,
        image_height=vres.image_height,
        raw_size=len(raw),
        raw_sha256=vres.raw_sha256,
        executable=executable,
        perf=perf,
        proof_path=proof_path,
    )


def apply_swap(
    cfg: BinConfig,
    *,
    source: str | None = None,
    exe_name: str | None = None,
    target_dir: Path | None = None,
    launcher_path: Path | None = None,
    desktop_path: Path | None = None,
    key_file: str = "",
    passphrase_file: str = "",
    passphrase_env: str = "",
    passphrase: str | None = None,
    offline: bool = False,
    dry_run: bool = False,
    sink: EventSink | None = None,
) -> ApplyResult:
    """Fetch, verify, materialize executable (0755) using embedded/configured name, and sync launcher."""
    ev = sink or NullEventSink()
    t0 = time.monotonic()
    metrics = BinMetrics()
    tdir = cfg.resolved_target_dir(target_dir)
    lpath = cfg.resolved_launcher_path(launcher_path)

    ev.emit(StageEvent(1, 3, "START", "bin:verify", "Verifying asset"))
    fetched = fetch_source(cfg, locator=source, offline=offline)
    raw, vres = _decode_bytes(
        cfg,
        fetched.data,
        source_kind=fetched.kind,
        local_path=fetched.local_path,
        key_file=key_file,
        passphrase_file=passphrase_file,
        passphrase_env=passphrase_env,
        passphrase=passphrase,
    )
    final_exe = validate_exe_name(exe_name or cfg.asset_exe_name or vres.exe_name or cfg.default_exe)
    dest = tdir / final_exe

    metrics.raw_bytes = vres.raw_size
    metrics.stored_bytes = len(fetched.data)
    metrics.saved_bytes = max(0, metrics.raw_bytes - metrics.stored_bytes)
    metrics.crypto_ms = vres.perf.crypto_ms
    metrics.encode_ms = vres.perf.encode_ms
    ev.emit(StageEvent(1, 3, "DONE", "bin:verify", f"{vres.carrier} ({vres.codec}, auth={vres.auth_method}) OK"))

    if not tdir.is_dir():
        raise BinError(f"Target directory does not exist: {tdir}", exit_code=1)

    if dest.is_file() and sha256_file(dest) == vres.raw_sha256:
        if not dry_run and (dest.stat().st_mode & 0o777) != 0o755:
            os.chmod(dest, 0o755)
            metrics.files_mutated += 1
        else:
            metrics.idempotent_skips += 1
        ev.emit(StageEvent(2, 3, "SKIP", "bin:materialize", "Executable already matches SHA-256"))
    elif dry_run:
        ev.emit(StageEvent(2, 3, "SKIP", "bin:materialize", f"DRY-RUN would write {dest.name}"))
    else:
        ev.emit(StageEvent(2, 3, "START", "bin:materialize", f"Writing {dest.name} (0755)"))
        write_private_bytes(dest, raw, mode=0o755)
        if sha256_file(dest) != vres.raw_sha256:
            raise BinError("Post-write SHA-256 verification failed.", exit_code=1)
        metrics.files_mutated += 1
        ev.emit(StageEvent(2, 3, "DONE", "bin:materialize", "Verified (0755)"))

    launcher_changed = _update_launcher_exe(lpath, final_exe, dry_run=dry_run)
    if launcher_changed and not dry_run:
        metrics.files_mutated += 1
    elif not launcher_changed:
        metrics.idempotent_skips += 1

    dpath = cfg.resolved_desktop_path(desktop_path)
    desktop_changed = _sync_desktop_entry(cfg, dpath, lpath, tdir, dry_run=dry_run)
    if desktop_changed and not dry_run:
        metrics.files_mutated += 1
    elif not desktop_changed:
        metrics.idempotent_skips += 1

    proof_path = emit_bin_proof(
        cfg, "apply", vres.carrier, vres.codec, vres.layout, vres.image_width, vres.image_height, metrics, t0, encrypted=vres.encrypted
    )
    ev.emit(StageEvent(3, 3, "DONE", "bin:apply", "Swap complete"))
    return ApplyResult("apply", dry_run, final_exe, dest, launcher_changed, desktop_changed, vres.raw_sha256, metrics, proof_path)


def restore_default(
    cfg: BinConfig,
    *,
    target_dir: Path | None = None,
    launcher_path: Path | None = None,
    desktop_path: Path | None = None,
    remove_installed: bool = False,
    dry_run: bool = False,
) -> ApplyResult:
    t0 = time.monotonic()
    metrics = BinMetrics()
    default_exe = cfg.default_exe
    tdir = cfg.resolved_target_dir(target_dir)
    lpath = cfg.resolved_launcher_path(launcher_path)

    prev_exe = cfg.asset_exe_name
    if not prev_exe and lpath.is_file():
        m = re.search(r'^MAIN_EXE="?([^"\n]+)"?$', lpath.read_text(encoding="utf-8", errors="ignore"), re.MULTILINE)
        if m:
            prev_exe = m.group(1).strip()

    launcher_changed = _update_launcher_exe(lpath, default_exe, dry_run=dry_run)
    if launcher_changed and not dry_run:
        metrics.files_mutated += 1

    if remove_installed and prev_exe and prev_exe != default_exe:
        prev_path = tdir / prev_exe
        if prev_path.is_file():
            if not dry_run:
                prev_path.unlink()
                metrics.files_mutated += 1

    dpath = cfg.resolved_desktop_path(desktop_path)
    desktop_changed = _sync_desktop_entry(cfg, dpath, lpath, tdir, dry_run=dry_run)
    if desktop_changed and not dry_run:
        metrics.files_mutated += 1

    proof_path = emit_bin_proof(cfg, "restore", "none", "none", "none", 0, 0, metrics, t0, encrypted=False)
    return ApplyResult("restore", dry_run, default_exe, tdir / default_exe, launcher_changed, desktop_changed, "", metrics, proof_path)
