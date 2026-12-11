# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.3+20261211
"""Pure-core 0Harmony.dll lifecycle manager (GitHub releases, flavor & VS TFM conformance)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import struct
import tomllib
import zipfile
from pathlib import Path

from vsrig.core.config import RuntimeConfig, parse_semver_key
from vsrig.core.models import EventSink, NullEventSink, RunMetrics, StageEvent, VsRigError
from vsrig.core.net import download_resumable, fetch_cached_json
from vsrig.core.probe import active_version, probe_host
from vsrig.core.proof import emit_vsp1_proof, snapshot_mounts

HARMONY_META_FILE = ".vsrig-harmony.toml"
HARMONY_DLL_NAME = "0Harmony.dll"
HARMONY_STOCK_BAK = "0Harmony.dll.stock"
_TAG_VER_RE = re.compile(r"^v?(\d+\.\d+\.\d+(?:\.\d+)?)$")


def _norm_ver_quad(ver: str) -> tuple[int, int, int, int] | None:
    """Normalize 3- or 4-part Harmony numeric versions (e.g. 2.4.3 == 2.4.3.0)."""
    s = ver.strip().lstrip("vV")
    parts = s.split(".")
    if len(parts) not in {3, 4} or not all(x.isdigit() for x in parts):
        return None
    nums = [int(x) for x in parts]
    if len(nums) == 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2], nums[3])


_VS_FFI_SIG = b"\xbd\x04\xef\xfe\x00\x00\x01\x00"
_UTF16_FILEVER = "FileVersion\x00".encode("utf-16-le")
_VER_STR_RE = re.compile(r"^\d+\.\d+\.\d+(?:\.\d+)?")


def read_pe_dll_version(path: Path) -> str:
    """Read embedded Win32/CLR FileVersion from a PE .NET DLL using stdlib only."""
    if not path.is_file():
        return ""
    try:
        blob = path.read_bytes()
    except OSError:
        return ""

    pos = 0
    while True:
        idx = blob.find(_VS_FFI_SIG, pos)
        if idx < 0 or idx + 24 > len(blob):
            break
        fv_ms, fv_ls, pv_ms, pv_ls = struct.unpack_from("<IIII", blob, idx + 8)
        for ms, ls in ((fv_ms, fv_ls), (pv_ms, pv_ls)):
            if (ms | ls) != 0:
                maj, min_v = (ms >> 16), (ms & 0xFFFF)
                bld, rev = (ls >> 16), (ls & 0xFFFF)
                if maj < 1000 and min_v < 10000:
                    return f"{maj}.{min_v}.{bld}.{rev}"
        pos = idx + 4

    idx2 = blob.find(_UTF16_FILEVER)
    if idx2 >= 0:
        cur = idx2 + len(_UTF16_FILEVER)
        while cur + 2 <= len(blob) and blob[cur : cur + 2] == b"\x00\x00":
            cur += 2
        end = cur
        while end + 2 <= len(blob) and (end - cur) < 128:
            if blob[end : end + 2] == b"\x00\x00":
                break
            end += 2
        if end > cur:
            cand = blob[cur:end].decode("utf-16-le", errors="ignore").strip()
            m = _VER_STR_RE.match(cand)
            if m:
                return m.group(0)
    return ""


def _compare_versions(local_ver: str, remote_ver: str) -> str:
    q_loc = _norm_ver_quad(local_ver) if local_ver else None
    q_rem = _norm_ver_quad(remote_ver) if remote_ver else None
    if q_loc is None or q_rem is None:
        return "unknown"
    if q_loc == q_rem:
        return "up-to-date"
    return "update-available" if q_loc < q_rem else "ahead"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(524288), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def _write_atomic(path: Path, data: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise
    os.replace(tmp, path)


def _resolve_target_version_dir(cfg: RuntimeConfig, version: str | None = None) -> tuple[str, Path]:
    ver = (version or "").strip() or active_version(cfg)
    if not ver or ver == "none":
        raise VsRigError(
            f"No active {cfg.role} Vintage Story installation found; run 'vsrig sync' first.",
            exit_code=1,
        )
    vdir = cfg.versions_dir / ver
    if not vdir.is_dir():
        raise VsRigError(f"Installed {cfg.role} version directory missing: {vdir}", exit_code=1)
    return (ver, vdir)


def _select_github_release(
    releases: list[object],
    *,
    major_line: int,
    flavor_prefix: str,
    policy: str,
    pinned_version: str,
) -> tuple[str, str, str]:
    """Select (norm_version, asset_name, download_url) conforming strictly to major_line & flavor."""
    cands: list[tuple[tuple[int, int, int, int, str], str, str, str]] = []
    want_pin = pinned_version.lstrip("v").strip()

    if policy == "pinned":
        if not want_pin:
            raise VsRigError("harmony.policy='pinned' requires a version (--ver or harmony.version).", exit_code=2)
        pin_maj = int(want_pin.split(".", 1)[0]) if want_pin.split(".", 1)[0].isdigit() else -1
        if pin_maj != major_line:
            raise VsRigError(
                f"Pinned Harmony v{want_pin} violates compatible major line {major_line}.x for installed Vintage Story.",
                exit_code=2,
            )

    for rel in releases:
        if not isinstance(rel, dict):
            continue
        if rel.get("draft"):
            continue
        raw_tag = str(rel.get("tag_name") or "").strip()
        norm = raw_tag.lstrip("v")
        is_pre = bool(rel.get("prerelease")) or ("-" in norm)
        if policy != "pinned" and is_pre:
            continue
        if not norm.split(".", 1)[0].isdigit():
            continue
        if int(norm.split(".", 1)[0]) != major_line:
            continue
        if policy == "pinned":
            q_rel = _norm_ver_quad(norm)
            q_pin = _norm_ver_quad(want_pin)
            if (q_rel is None or q_pin is None or q_rel != q_pin) and norm != want_pin:
                continue
        if policy != "pinned" and not _TAG_VER_RE.match(raw_tag):
            continue

        chosen_asset: tuple[str, str] | None = None
        for a in rel.get("assets") or []:
            if not isinstance(a, dict):
                continue
            aname = str(a.get("name") or "")
            dl = str(a.get("browser_download_url") or "")
            if dl and aname.startswith(flavor_prefix) and aname.endswith(".zip"):
                chosen_asset = (aname, dl)
                break
        if chosen_asset is None:
            continue
        cands.append((parse_semver_key(norm), norm, chosen_asset[0], chosen_asset[1]))

    if not cands:
        raise VsRigError(
            f"No Harmony {major_line}.x ({flavor_prefix}*.zip) release matched policy={policy} version='{want_pin}'.",
            exit_code=1,
        )
    cands.sort(key=lambda item: item[0], reverse=True)
    _, best_ver, best_name, best_url = cands[0]
    return (best_ver, best_name, best_url)


def _extract_harmony_payload(
    zip_path: Path,
    preferred_tfms: tuple[str, ...],
    *,
    flavor: str,
) -> tuple[str, dict[str, bytes]]:
    """Safely extract 0Harmony.dll (plus thin dependencies) for the highest-priority compatible TFM."""
    with zipfile.ZipFile(zip_path, "r") as zf:
        entries: list[zipfile.ZipInfo] = []
        for info in zf.infolist():
            p = Path(info.filename)
            if p.is_absolute() or ".." in p.parts:
                raise VsRigError(f"Unsafe zip path rejected in {zip_path.name}: {info.filename}", exit_code=1)
            if not info.is_dir():
                entries.append(info)

        chosen_tfm = ""
        chosen_dir: str | None = None
        chosen_dll_info: zipfile.ZipInfo | None = None

        for tfm in preferred_tfms:
            tfm_low = tfm.lower()
            for info in entries:
                parts = Path(info.filename).parts
                if len(parts) >= 2 and parts[-1] == HARMONY_DLL_NAME and parts[-2].lower() == tfm_low:
                    chosen_tfm = tfm
                    chosen_dir = "/".join(parts[:-1])
                    chosen_dll_info = info
                    break
            if chosen_dll_info is not None:
                break

        if chosen_dll_info is None or chosen_dir is None:
            raise VsRigError(
                f"No compatible TFM ({', '.join(preferred_tfms)}) containing {HARMONY_DLL_NAME} found in {zip_path.name}.",
                exit_code=1,
            )

        out: dict[str, bytes] = {HARMONY_DLL_NAME: zf.read(chosen_dll_info)}
        if flavor == "thin":
            for info in entries:
                parts = Path(info.filename).parts
                parent_str = "/".join(parts[:-1])
                if parent_str == chosen_dir and parts[-1].lower().endswith(".dll"):
                    out[parts[-1]] = zf.read(info)
        return (chosen_tfm, out)


def harmony_status(
    cfg: RuntimeConfig,
    *,
    version: str | None = None,
    offline: bool = False,
) -> dict[str, object]:
    """Inspect local embedded 0Harmony.dll version and compare against remote GitHub release."""
    vs_ver, vdir = _resolve_target_version_dir(cfg, version)
    lib_dir = vdir / "Lib"
    dll_path = lib_dir / HARMONY_DLL_NAME
    bak_path = lib_dir / HARMONY_STOCK_BAK
    meta_path = lib_dir / HARMONY_META_FILE
    h_cfg = cfg.data["harmony"]
    major_line, tfms = cfg.harmony_compat_rule(vs_ver)

    meta: dict[str, object] = {}
    if meta_path.is_file():
        meta = tomllib.loads(meta_path.read_text(encoding="ascii"))

    dll_present = dll_path.is_file()
    dll_sha = _sha256_file(dll_path) if dll_present else ""
    dll_embedded_ver = read_pe_dll_version(dll_path) if dll_present else ""
    meta_sha = str(meta.get("sha256") or "").lower()
    managed_ok = bool(meta and dll_sha and (not meta_sha or meta_sha == dll_sha))

    if meta and not managed_ok:
        inst_ver = "stock (drift)"
        inst_flv = "stock"
        inst_tfm = "stock"
        local_source = "stock (drift)"
        local_version = dll_embedded_ver or "unknown"
    elif managed_ok:
        inst_ver = str(meta.get("version") or "stock")
        inst_flv = str(meta.get("flavor") or "stock")
        inst_tfm = str(meta.get("tfm") or "stock")
        local_source = f"managed/{inst_flv}"
        local_version = dll_embedded_ver or inst_ver
    elif dll_present:
        inst_ver = "stock"
        inst_flv = "stock"
        inst_tfm = "stock"
        local_source = "stock"
        local_version = dll_embedded_ver or "unknown"
    else:
        inst_ver = "missing"
        inst_flv = "missing"
        inst_tfm = "missing"
        local_source = "missing"
        local_version = "missing"

    cfg_flavor = str(h_cfg["flavor"]).strip().lower()
    cfg_policy = str(h_cfg["policy"]).strip().lower()
    cfg_pin = str(h_cfg["version"]).strip()
    prefix = str(h_cfg["fat_prefix"] if cfg_flavor == "fat" else h_cfg["thin_prefix"])
    remote_policy = "pinned" if (cfg_policy == "pinned" and cfg_pin) else "minor-latest"
    remote_pin = cfg_pin if remote_policy == "pinned" else ""

    remote_version = ""
    remote_asset = ""
    remote_source = "offline (no cache)" if offline else "unavailable"
    remote_error = ""
    metrics = RunMetrics()

    try:
        feed_path = fetch_cached_json(
            cfg, "harmony_releases", str(h_cfg["releases_api_url"]), metrics, offline=offline
        )
        releases = json.loads(feed_path.read_text(encoding="utf-8"))
        if isinstance(releases, list):
            remote_version, remote_asset, _dl_url = _select_github_release(
                releases,
                major_line=major_line,
                flavor_prefix=prefix,
                policy=remote_policy,
                pinned_version=remote_pin,
            )
            if offline:
                remote_source = "cache (offline)"
            elif metrics.http_304_hits > 0:
                remote_source = "cache (304)"
            elif metrics.idempotent_skips > 0 and metrics.downloaded_bytes == 0:
                remote_source = "cache"
            else:
                remote_source = "network"
        else:
            remote_error = "Invalid GitHub releases payload."
    except (VsRigError, OSError, ValueError) as exc:
        remote_error = getattr(exc, "message", str(exc))

    comparison = _compare_versions(local_version, remote_version)

    return {
        "role": cfg.role,
        "vs_version": vs_ver,
        "required_major_line": major_line,
        "preferred_tfms": list(tfms),
        "configured_flavor": cfg_flavor,
        "configured_policy": cfg_policy,
        "configured_version": cfg_pin,
        "dll_path": str(dll_path),
        "dll_present": dll_present,
        "dll_sha256": dll_sha,
        "local_dll_version": dll_embedded_ver,
        "local_version": local_version,
        "local_source": local_source,
        "stock_backup_present": bak_path.is_file(),
        "managed_active": managed_ok,
        "installed_harmony_version": inst_ver,
        "installed_flavor": inst_flv,
        "installed_tfm": inst_tfm,
        "remote_version": remote_version,
        "remote_asset": remote_asset,
        "remote_source": remote_source,
        "remote_error": remote_error,
        "comparison": comparison,
        "offline": offline,
    }


def harmony_restore(
    cfg: RuntimeConfig,
    *,
    version: str | None = None,
    dry_run: bool = False,
    sink: EventSink | None = None,
) -> dict[str, object]:
    """Restore stock Lib/0Harmony.dll from Lib/0Harmony.dll.stock and clean any thin companion DLLs."""
    ev = sink or NullEventSink()
    metrics = RunMetrics()
    t0_mono, mounts_t0 = snapshot_mounts(
        (cfg.repo_root, cfg.config_dir, cfg.data_dir, cfg.cache_dir, cfg.state_dir)
    )
    vs_ver, vdir = _resolve_target_version_dir(cfg, version)
    lib_dir = vdir / "Lib"
    dll_path = lib_dir / HARMONY_DLL_NAME
    bak_path = lib_dir / HARMONY_STOCK_BAK
    meta_path = lib_dir / HARMONY_META_FILE

    ev.emit(StageEvent(1, 3, "START", "harmony:restore", f"Checking stock backup for v{vs_ver}"))
    if not bak_path.is_file():
        metrics.idempotent_skips += 1
        ev.emit(StageEvent(2, 3, "SKIP", "harmony:restore", "Already using stock 0Harmony.dll"))
        post_w = probe_host(cfg)
        proof_path = emit_vsp1_proof(cfg, "harmony-restore", post_w, metrics, t0_mono, mounts_t0, target_version=vs_ver, channel=str(cfg.data["release"]["channel"]))
        ev.emit(StageEvent(3, 3, "DONE", "harmony:restore", f"Verified stock (proof: {proof_path.name})"))
        return {
            "role": cfg.role,
            "vs_version": vs_ver,
            "dry_run": dry_run,
            "restored": False,
            "removed_companions": [],
            "proof_path": str(proof_path),
        }

    companions: list[str] = []
    if meta_path.is_file():
        meta = tomllib.loads(meta_path.read_text(encoding="ascii"))
        companions = [str(x) for x in meta.get("companion_files", [])]

    if not dry_run:
        shutil.copy2(bak_path, dll_path)
        bak_path.unlink()
        metrics.files_mutated += 1
        for comp in companions:
            cp = lib_dir / comp
            if cp.is_file():
                cp.unlink()
                metrics.files_mutated += 1
        if meta_path.is_file():
            meta_path.unlink()
            metrics.files_mutated += 1
        ev.emit(StageEvent(2, 3, "DONE", "harmony:restore", f"Restored stock 0Harmony.dll (removed {len(companions)} companion DLL(s))"))
    else:
        ev.emit(StageEvent(2, 3, "SKIP", "harmony:restore", "DRY-RUN would restore stock 0Harmony.dll"))

    post_w = probe_host(cfg)
    proof_path = emit_vsp1_proof(cfg, "harmony-restore", post_w, metrics, t0_mono, mounts_t0, target_version=vs_ver, channel=str(cfg.data["release"]["channel"]))
    ev.emit(StageEvent(3, 3, "DONE", "harmony:restore", f"Proof recorded ({proof_path.name})"))
    return {
        "role": cfg.role,
        "vs_version": vs_ver,
        "dry_run": dry_run,
        "restored": True,
        "removed_companions": companions,
        "proof_path": str(proof_path),
    }


def harmony_sync(
    cfg: RuntimeConfig,
    *,
    vs_version: str | None = None,
    flavor: str | None = None,
    policy: str | None = None,
    harmony_version: str | None = None,
    dry_run: bool = False,
    offline: bool = False,
    sink: EventSink | None = None,
) -> dict[str, object]:
    """Sync Lib/0Harmony.dll with pardeike/Harmony GitHub releases conforming to installed VS version."""
    ev = sink or NullEventSink()
    metrics = RunMetrics()
    t0_mono, mounts_t0 = snapshot_mounts(
        (cfg.repo_root, cfg.config_dir, cfg.data_dir, cfg.cache_dir, cfg.state_dir)
    )
    vs_ver, vdir = _resolve_target_version_dir(cfg, vs_version)
    h_cfg = cfg.data["harmony"]

    eff_flavor = (flavor or str(h_cfg["flavor"])).strip().lower()
    if eff_flavor not in {"fat", "thin"}:
        raise VsRigError(f"Invalid Harmony flavor '{eff_flavor}' (expected 'fat' or 'thin').", exit_code=2)

    eff_pin = (harmony_version or "").strip() or str(h_cfg["version"]).strip()
    if policy:
        eff_policy = policy.strip().lower()
    elif harmony_version:
        eff_policy = "pinned"
    else:
        eff_policy = str(h_cfg["policy"]).strip().lower()
    if eff_policy not in {"stock", "minor-latest", "pinned"}:
        raise VsRigError(f"Invalid Harmony policy '{eff_policy}' (expected stock, minor-latest, or pinned).", exit_code=2)

    if eff_policy == "stock":
        return harmony_restore(cfg, version=vs_ver, dry_run=dry_run, sink=ev)

    major_line, pref_tfms = cfg.harmony_compat_rule(vs_ver)
    prefix = str(h_cfg["fat_prefix"] if eff_flavor == "fat" else h_cfg["thin_prefix"])

    ev.emit(StageEvent(1, 4, "START", "harmony:resolve", f"Resolving Harmony {major_line}.x ({eff_flavor}, {eff_policy}) for VS v{vs_ver}"))
    feed_path = fetch_cached_json(
        cfg, "harmony_releases", str(h_cfg["releases_api_url"]), metrics, offline=offline
    )
    releases = json.loads(feed_path.read_text(encoding="utf-8"))
    if not isinstance(releases, list):
        raise VsRigError("Invalid GitHub releases payload for Harmony.", exit_code=1)
    h_ver, asset_name, dl_url = _select_github_release(
        releases, major_line=major_line, flavor_prefix=prefix, policy=eff_policy, pinned_version=eff_pin
    )
    ev.emit(StageEvent(1, 4, "DONE", "harmony:resolve", f"Selected Harmony v{h_ver} ({asset_name})"))

    arc_path = cfg.downloads_dir / asset_name
    if arc_path.is_file() and arc_path.stat().st_size > 0:
        metrics.saved_bytes += arc_path.stat().st_size
        metrics.idempotent_skips += 1
        ev.emit(StageEvent(2, 4, "SKIP", "harmony:fetch", f"Reusing cached {asset_name} (0B downloaded)"))
    elif dry_run:
        ev.emit(StageEvent(2, 4, "SKIP", "harmony:fetch", f"DRY-RUN would download {asset_name}"))
        post_w = probe_host(cfg)
        proof_path = emit_vsp1_proof(cfg, "harmony-sync", post_w, metrics, t0_mono, mounts_t0, target_version=vs_ver, channel=str(cfg.data["release"]["channel"]))
        return {
            "role": cfg.role,
            "vs_version": vs_ver,
            "harmony_version": h_ver,
            "flavor": eff_flavor,
            "policy": eff_policy,
            "tfm": pref_tfms[0],
            "dry_run": True,
            "downloaded_bytes": metrics.downloaded_bytes,
            "saved_bytes": metrics.saved_bytes,
            "files_mutated": 0,
            "proof_path": str(proof_path),
        }
    elif offline:
        raise VsRigError(f"Cached Harmony archive {asset_name} missing and --offline is set.", exit_code=1)
    else:
        ev.emit(StageEvent(2, 4, "START", "harmony:fetch", f"Downloading {asset_name}"))
        download_resumable(cfg, arc_path, (dl_url,), metrics, ev, stage_id="harmony:fetch", step=2, total_steps=4)
        ev.emit(StageEvent(2, 4, "DONE", "harmony:fetch", f"Fetched {asset_name}"))

    tfm, dll_map = _extract_harmony_payload(arc_path, pref_tfms, flavor=eff_flavor)
    if eff_flavor == "thin":
        has_mm = any(k.lower() == "monomod.core.dll" for k in dll_map) or (vdir / "Lib" / "MonoMod.Core.dll").is_file()
        if not has_mm:
            raise VsRigError(
                "Harmony thin flavor omits MonoMod.Core.dll; use --flavor fat or place MonoMod.Core.dll in Lib/.",
                exit_code=1,
            )
    new_sha = hashlib.sha256(dll_map[HARMONY_DLL_NAME]).hexdigest().lower()

    lib_dir = vdir / "Lib"
    dll_path = lib_dir / HARMONY_DLL_NAME
    bak_path = lib_dir / HARMONY_STOCK_BAK
    meta_path = lib_dir / HARMONY_META_FILE
    companions = sorted(k for k in dll_map if k != HARMONY_DLL_NAME)

    already_match = (
        dll_path.is_file()
        and _sha256_file(dll_path) == new_sha
        and all((lib_dir / c).is_file() for c in companions)
    )

    if already_match:
        metrics.idempotent_skips += 1
        ev.emit(StageEvent(3, 4, "SKIP", "harmony:apply", f"Lib/0Harmony.dll already at v{h_ver} ({eff_flavor}/{tfm})"))
    elif dry_run:
        ev.emit(StageEvent(3, 4, "SKIP", "harmony:apply", f"DRY-RUN would install v{h_ver} ({eff_flavor}/{tfm})"))
    else:
        ev.emit(StageEvent(3, 4, "START", "harmony:apply", f"Installing Harmony v{h_ver} ({eff_flavor}/{tfm})"))
        lib_dir.mkdir(parents=True, exist_ok=True)
        # Clean previous thin companions if switching flavor/version
        if meta_path.is_file():
            old_meta = tomllib.loads(meta_path.read_text(encoding="ascii"))
            for old_c in old_meta.get("companion_files", []):
                if str(old_c) not in companions:
                    (lib_dir / str(old_c)).unlink(missing_ok=True)
        if dll_path.is_file() and not bak_path.is_file():
            shutil.copy2(dll_path, bak_path)
            metrics.files_mutated += 1
        for fname, content in dll_map.items():
            _write_atomic(lib_dir / fname, content, mode=0o644)
            metrics.files_mutated += 1
        comp_arr = ", ".join(f'"{c}"' for c in companions)
        meta_lines = [
            f"# SPDX-License-Identifier: {cfg.license_id}",
            f"# {cfg.copyright_notice()}",
            f'version = "{h_ver}"',
            f'flavor = "{eff_flavor}"',
            f'policy = "{eff_policy}"',
            f'tfm = "{tfm}"',
            f'vs_version = "{vs_ver}"',
            f'sha256 = "{new_sha}"',
            f"companion_files = [{comp_arr}]",
            "",
        ]
        _write_atomic(meta_path, ("\n".join(meta_lines)).encode("ascii"), mode=0o600)
        metrics.files_mutated += 1
        ev.emit(StageEvent(3, 4, "DONE", "harmony:apply", f"Installed Harmony v{h_ver} ({eff_flavor}/{tfm})"))

    post_w = probe_host(cfg)
    proof_path = emit_vsp1_proof(
        cfg, "harmony-sync", post_w, metrics, t0_mono, mounts_t0, target_version=vs_ver, channel=str(cfg.data["release"]["channel"])
    )
    ev.emit(StageEvent(4, 4, "DONE", "harmony:sync", f"Proof recorded ({proof_path.name})"))
    return {
        "role": cfg.role,
        "vs_version": vs_ver,
        "harmony_version": h_ver,
        "flavor": eff_flavor,
        "policy": eff_policy,
        "tfm": tfm,
        "sha256": new_sha,
        "companions": companions,
        "dry_run": dry_run,
        "http_304_hits": metrics.http_304_hits,
        "downloaded_bytes": metrics.downloaded_bytes,
        "saved_bytes": metrics.saved_bytes,
        "files_mutated": metrics.files_mutated,
        "proof_path": str(proof_path),
    }
