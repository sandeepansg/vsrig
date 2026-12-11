# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.5+20261211
"""Smart single-string asset locator (local path, HTTP/S URL, gist:<id>[/<file>], git:<repo>#<file>[@<ref>])."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from vsrig_bin.core.config import BinConfig, write_private_bytes
from vsrig_bin.core.models import BinError


@dataclass(frozen=True)
class FetchedSource:
    """Resolved bytes and local cache path for any supported locator."""

    kind: str
    locator: str
    local_path: Path
    data: bytes
    http_304: bool = False


def parse_locator(locator: str) -> tuple[str, str, str, str]:
    """Parse smart locator string into (kind, uri, sub_file, ref)."""
    s = locator.strip()
    if not s:
        return ("local", "", "", "")
    low = s.lower()
    if low.startswith("gist:"):
        body = s[5:].strip().strip("/")
        if not body:
            raise BinError("Gist locator requires 'gist:<id>[/<file>]'.", exit_code=2)
        if "/" in body:
            gid, fname = body.split("/", 1)
            return ("gist", gid.strip(), fname.strip(), "")
        return ("gist", body, "", "")
    if low.startswith("git:"):
        body = s[4:].strip()
        if "#" not in body:
            raise BinError("Git locator requires 'git:<repo>#<file>[@<ref>]'.", exit_code=2)
        repo_uri, tail = body.split("#", 1)
        if "@" in tail:
            rel_file, ref = tail.rsplit("@", 1)
        else:
            rel_file, ref = tail, ""
        return ("git", repo_uri.strip(), rel_file.strip(), ref.strip())
    if low.startswith(("http://", "https://")):
        return ("url", s, "", "")
    return ("local", s, "", "")


def _cache_key(tag: str) -> str:
    return hashlib.sha256(tag.encode("utf-8")).hexdigest()[:24]


def _http_fetch_cached(cfg: BinConfig, url: str, *, offline: bool = False) -> tuple[Path, bytes, bool]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise BinError(f"Invalid URL: '{url}'", exit_code=2)

    cache_dir = cfg.cache_dir / "http"
    cache_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(cache_dir, 0o700)
    key = _cache_key(url)
    body_path = cache_dir / f"{key}.body"
    etag_path = cache_dir / f"{key}.etag"

    if offline:
        if body_path.is_file():
            return (body_path, body_path.read_bytes(), True)
        raise BinError(f"Offline mode enabled and URL is not cached: {url}", exit_code=1)

    req = urllib.request.Request(url, headers={"User-Agent": f"{cfg.app_name}/{cfg.version}"})
    if etag_path.is_file() and body_path.is_file():
        etag = etag_path.read_text(encoding="ascii", errors="ignore").strip()
        if etag:
            req.add_header("If-None-Match", etag)

    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            payload = resp.read()
            write_private_bytes(body_path, payload, mode=0o600)
            new_etag = resp.headers.get("ETag")
            if new_etag:
                write_private_bytes(etag_path, (new_etag.strip() + "\n").encode("ascii", errors="ignore"), mode=0o600)
            return (body_path, payload, False)
    except urllib.error.HTTPError as exc:
        code = int(exc.code)
        exc.close()
        if body_path.is_file() and (code == 304 or code >= 500):
            return (body_path, body_path.read_bytes(), True)
        raise BinError(f"HTTP {code} fetching {url}", exit_code=1) from exc
    except OSError as exc:
        if body_path.is_file():
            return (body_path, body_path.read_bytes(), True)
        raise BinError(f"Network error fetching {url}: {exc}", exit_code=1) from exc


def _fetch_gist(cfg: BinConfig, gist_id: str, filename: str, *, offline: bool = False) -> FetchedSource:
    api_base = str(cfg.data.get("source", {}).get("gist_api_base", "")).rstrip("/")
    if not api_base:
        raise BinError("Missing source.gist_api_base in defaults.toml.", exit_code=1)
    meta_url = f"{api_base}/{gist_id}"
    _mp, meta_raw, meta_304 = _http_fetch_cached(cfg, meta_url, offline=offline)
    try:
        doc = json.loads(meta_raw.decode("utf-8"))
    except Exception as exc:
        raise BinError(f"Invalid Gist metadata JSON for '{gist_id}': {exc}", exit_code=1) from exc

    files = doc.get("files") if isinstance(doc, dict) else None
    if not isinstance(files, dict) or not files:
        raise BinError(f"No files found in Gist '{gist_id}'.", exit_code=1)

    chosen = None
    if filename:
        chosen = files.get(filename)
        if not isinstance(chosen, dict):
            raise BinError(f"File '{filename}' not found in Gist '{gist_id}'.", exit_code=1)
    else:
        for fn in sorted(files.keys()):
            if isinstance(files[fn], dict):
                chosen = files[fn]
                break
    assert isinstance(chosen, dict)

    raw_url = str(chosen.get("raw_url") or "").strip()
    if raw_url:
        p, data, hit304 = _http_fetch_cached(cfg, raw_url, offline=offline)
        return FetchedSource("gist", f"gist:{gist_id}/{filename}" if filename else f"gist:{gist_id}", p, data, meta_304 and hit304)

    content = str(chosen.get("content") or "").encode("utf-8")
    out_p = cfg.cache_dir / "http" / f"{_cache_key(gist_id + ':' + filename)}.gist"
    write_private_bytes(out_p, content, mode=0o600)
    return FetchedSource("gist", f"gist:{gist_id}", out_p, content, meta_304)


def _fetch_git(cfg: BinConfig, repo_uri: str, rel_file: str, ref: str, *, offline: bool = False) -> FetchedSource:
    if not rel_file:
        raise BinError("Git locator requires a relative file path ('git:<repo>#<file>[@<ref>]').", exit_code=2)
    rel_p = Path(rel_file)
    if rel_p.is_absolute() or ".." in rel_p.parts:
        raise BinError(f"Unsafe relative path in Git locator: '{rel_file}'", exit_code=2)

    cache_dir = cfg.cache_dir / "git"
    cached = cache_dir / f"{_cache_key(repo_uri + ':' + ref + ':' + rel_file)}.blob"
    if offline:
        if cached.is_file():
            return FetchedSource("git", f"git:{repo_uri}#{rel_file}", cached, cached.read_bytes(), True)
        raise BinError(f"Offline mode enabled and Git asset is not cached: {repo_uri}#{rel_file}", exit_code=1)

    git_bin = shutil.which("git")
    if not git_bin:
        raise BinError("git binary is required for 'git:' sources.", exit_code=1)

    with tempfile.TemporaryDirectory(prefix="vsrig-git-src-") as td:
        clone_dir = Path(td) / "repo"
        argv = [git_bin, "clone", "--depth", "1"]
        if ref:
            argv.extend(["--branch", ref])
        argv.extend(["--", repo_uri, str(clone_dir)])
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=120, check=False)
        if proc.returncode != 0:
            raise BinError(f"git clone failed for '{repo_uri}': {proc.stderr.strip()}", exit_code=1)

        src_file = (clone_dir / rel_p).resolve()
        if not src_file.is_file() or not str(src_file).startswith(str(clone_dir.resolve())):
            raise BinError(f"File '{rel_file}' not found in Git repo '{repo_uri}'.", exit_code=1)
        data = src_file.read_bytes()

    cache_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(cache_dir, 0o700)
    write_private_bytes(cached, data, mode=0o600)
    return FetchedSource("git", f"git:{repo_uri}#{rel_file}", cached, data, False)


def fetch_source(cfg: BinConfig, locator: str | None = None, *, offline: bool = False) -> FetchedSource:
    """Resolve asset bytes from local path, URL, gist:<id>[/<file>], or git:<repo>#<file>[@<ref>]."""
    eff = (locator if locator is not None else cfg.asset_source).strip()
    if not eff:
        raise BinError("No asset source configured (run 'pack <src>' or 'config set asset.source <loc>').", exit_code=1)

    kind, uri, sub_file, ref = parse_locator(eff)
    if kind == "local":
        lp = Path(uri).expanduser()
        if not lp.is_file():
            raise BinError(f"Local asset not found: {lp}", exit_code=1)
        return FetchedSource("local", str(lp), lp, lp.read_bytes(), False)
    if kind == "url":
        p, data, hit304 = _http_fetch_cached(cfg, uri, offline=offline)
        return FetchedSource("url", uri, p, data, hit304)
    if kind == "gist":
        return _fetch_gist(cfg, uri, sub_file, offline=offline)
    return _fetch_git(cfg, uri, sub_file, ref, offline=offline)
