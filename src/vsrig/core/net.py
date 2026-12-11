# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.1+20261211
"""Stdlib data-saving HTTP engine: ETag/304 caching, Range 206/416 resume, and hashing."""

from __future__ import annotations

import hashlib
import json
import os
import urllib.error
import urllib.request
from pathlib import Path

from vsrig.core.config import RuntimeConfig, parse_semver_key, size_label_to_bytes
from vsrig.core.models import EventSink, ReleaseAsset, RunMetrics, StageEvent, VsRigError


def hash_file(path: Path, algo: str = "md5") -> str:
    """Stream-hash a file with md5 or sha256 without loading into memory."""
    h = hashlib.new(algo)
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(524288), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def _write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + f".tmp.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise
    os.replace(tmp, path)


def fetch_cached_json(
    cfg: RuntimeConfig,
    cache_key: str,
    url: str,
    metrics: RunMetrics,
    *,
    offline: bool = False,
) -> Path:
    """Conditional GET with persistent ETag/304 cache (RFC 9110 / RFC 9111)."""
    cfg.http_cache_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(cfg.http_cache_dir, 0o700)
    body_path = cfg.http_cache_dir / f"{cache_key}.body"
    etag_path = cfg.http_cache_dir / f"{cache_key}.etag"

    if offline:
        if body_path.is_file():
            metrics.feed_http_status = 304
            metrics.idempotent_skips += 1
            return body_path
        raise VsRigError(f"Offline mode enabled and no cached feed for '{cache_key}'.", exit_code=1)

    req = urllib.request.Request(url, headers={"User-Agent": f"{cfg.app_name}/{cfg.version}"})
    if etag_path.is_file() and body_path.is_file():
        etag = etag_path.read_text(encoding="ascii", errors="ignore").strip()
        if etag:
            req.add_header("If-None-Match", etag)

    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            payload = resp.read()
            metrics.feed_http_status = int(resp.status)
            metrics.downloaded_bytes += len(payload)
            _write_private(body_path, payload)
            new_etag = resp.headers.get("ETag")
            if new_etag:
                _write_private(etag_path, (new_etag.strip() + "\n").encode("ascii", errors="ignore"))
            return body_path
    except urllib.error.HTTPError as exc:
        code = int(exc.code)
        exc.close()
        metrics.feed_http_status = code
        if exc.code == 304 and body_path.is_file():
            metrics.http_304_hits += 1
            metrics.saved_bytes += body_path.stat().st_size
            metrics.idempotent_skips += 1
            return body_path
        if body_path.is_file():
            return body_path
        raise VsRigError(f"HTTP {exc.code} fetching {url}", exit_code=1) from exc
    except OSError as exc:
        if body_path.is_file():
            return body_path
        raise VsRigError(f"Network error fetching {url}: {exc}", exit_code=1) from exc


def parse_official_releases(feed_path: Path, asset_key: str) -> list[ReleaseAsset]:
    """Parse official Vintage Story feed JSON newest-first by SemVer."""
    raw = json.loads(feed_path.read_text(encoding="utf-8"))
    pfx = "vs_server_linux-x64_" if asset_key == "linuxserver" else "vs_client_linux-x64_"
    out: list[ReleaseAsset] = []
    for ver, entry in raw.items():
        if not isinstance(entry, dict) or not isinstance(entry.get(asset_key), dict):
            continue
        blk = entry[asset_key]
        urls_d = blk.get("urls") or {}
        urls = tuple(u for u in (str(urls_d.get("cdn") or "").strip(), str(urls_d.get("local") or "").strip()) if u)
        if not urls:
            continue
        fn = str(blk.get("filename") or f"{pfx}{ver}.tar.gz")
        fs_lbl = str(blk.get("filesize") or "0")
        md5 = str(blk.get("md5") or "").strip().lower()
        out.append(
            ReleaseAsset(
                version=str(ver),
                filename=fn,
                filesize_label=fs_lbl,
                filesize_bytes=size_label_to_bytes(fs_lbl),
                md5=md5,
                urls=urls,
            )
        )
    out.sort(key=lambda r: parse_semver_key(r.version), reverse=True)
    return out


def resolve_arm64_overlay_asset(
    cfg: RuntimeConfig,
    target_version: str,
    metrics: RunMetrics,
    *,
    offline: bool = False,
) -> tuple[str, str]:
    """Resolve matching (asset_name, download_url) from anegostudios/VintagestoryServerArm64."""
    url = str(cfg.data["release"]["arm64_overlay_api_url"])
    feed = fetch_cached_json(cfg, "arm64_overlay_releases", url, metrics, offline=offline)
    releases = json.loads(feed.read_text(encoding="utf-8"))
    if not isinstance(releases, list):
        raise VsRigError("Invalid ARM64 overlay release metadata.", exit_code=1)

    # Prefer exact version tag match (e.g., v1.22.7 or 1.22.7), then major.minor prefix match
    major_minor = ".".join(target_version.lstrip("v").split(".")[:2])
    exact_cand: tuple[str, str] | None = None
    minor_cand: tuple[str, str] | None = None
    for rel in releases:
        if not isinstance(rel, dict):
            continue
        tag = str(rel.get("tag_name") or "").lstrip("v")
        assets = rel.get("assets") or []
        chosen = None
        for a in assets:
            nm = str(a.get("name") or "")
            dl = str(a.get("browser_download_url") or "")
            if dl and (nm.endswith(".tar.gz") or nm.endswith(".tgz") or nm.endswith(".zip")):
                chosen = (nm, dl)
                break
        if not chosen:
            continue
        if tag == target_version.lstrip("v"):
            exact_cand = chosen
            break
        if minor_cand is None and tag.startswith(major_minor):
            minor_cand = chosen

    pick = exact_cand or minor_cand
    if pick is None:
        raise VsRigError(
            f"No matching VintagestoryServerArm64 overlay release found for v{target_version}.",
            exit_code=1,
        )
    return pick


def download_resumable(
    cfg: RuntimeConfig,
    dest: Path,
    urls: tuple[str, ...],
    metrics: RunMetrics,
    sink: EventSink,
    *,
    stage_id: str = "release:download",
    step: int = 3,
    total_steps: int = 5,
) -> Path:
    """Download file with HTTP Range 206 resume and automatic HTTP 416 stale-part recovery."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_name(dest.name + ".part")
    last_err = "no mirrors provided"

    for url in urls:
        for _attempt in range(2):
            existing = part.stat().st_size if part.is_file() else 0
            req = urllib.request.Request(url, headers={"User-Agent": f"{cfg.app_name}/{cfg.version}"})
            if existing > 0:
                req.add_header("Range", f"bytes={existing}-")
            try:
                with urllib.request.urlopen(req, timeout=120) as resp:
                    code = int(resp.status)
                    resumed = existing if (code == 206 and existing > 0) else 0
                    mode = "ab" if resumed > 0 else "wb"
                    cl = resp.headers.get("Content-Length")
                    total_bytes = (int(cl) + resumed) if (cl and cl.isdigit()) else None
                    got = 0
                    with part.open(mode) as fh:
                        while True:
                            chunk = resp.read(262144)
                            if not chunk:
                                break
                            fh.write(chunk)
                            got += len(chunk)
                            sink.emit(
                                StageEvent(
                                    step=step,
                                    total=total_steps,
                                    state="PROGRESS",
                                    stage_id=stage_id,
                                    detail=f"Fetching {dest.name}",
                                    completed_bytes=resumed + got,
                                    total_bytes=total_bytes,
                                )
                            )
                    metrics.range_resumed_bytes += resumed
                    metrics.downloaded_bytes += got
                    os.replace(part, dest)
                    metrics.files_mutated += 1
                    return dest
            except urllib.error.HTTPError as exc:
                code = int(exc.code)
                exc.close()
                last_err = f"HTTP {code} ({url})"
                if code == 416 and part.is_file():
                    part.unlink(missing_ok=True)
                    continue
                break
            except OSError as exc:
                last_err = f"{exc} ({url})"
                break

    raise VsRigError(f"All mirrors failed for {dest.name}: {last_err}", exit_code=1)
