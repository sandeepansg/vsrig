# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.4+20261211
"""Generic Extension discovery."""

from __future__ import annotations

import grp
import importlib
import importlib.metadata
import os
import pwd
import re
import stat
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from vsrig.core.config import RuntimeConfig

_NS_RE = re.compile(r"^[a-z][a-z0-9_-]{1,23}$")
_RESERVED_NS = frozenset(
    {
        "version",
        "status",
        "proof",
        "list",
        "sync",
        "repair",
        "clean",
        "use",
        "remove",
        "launch",
        "start",
        "stop",
        "restart",
        "console",
        "unit",
        "config",
        "harmony",
        "help",
    }
)


@dataclass(frozen=True)
class AddonDescriptor:
    """Uniform Extension descriptor contract."""

    namespace: str
    title: str
    summary: str
    version: str
    bus_factory: Callable[[Path | None], Any]
    cli_main: Callable[[list[str]], int]
    suspend_for_priv: bool = False
    usage_hint: str = "<command>"


def _is_safe_user_path(path: Path) -> bool:
    """Reject world-writable, untrusted-owner, or shared-group writable paths."""
    try:
        st = path.stat()
    except OSError:
        return False
    euid = os.geteuid() if hasattr(os, "geteuid") else st.st_uid
    if st.st_uid not in {euid, 0}:
        return False
    if (st.st_mode & stat.S_IWOTH) != 0:
        return False
    if (st.st_mode & stat.S_IWGRP) != 0:
        if hasattr(os, "getegid") and st.st_gid != os.getegid():
            return False
        try:
            ginfo = grp.getgrgid(st.st_gid)
            me = pwd.getpwuid(euid).pw_name
            others = [u for u in ginfo.gr_mem if u != me]
            if others:
                return False
        except KeyError:
            return False
    return True


def _validate_descriptor(obj: Any) -> AddonDescriptor | None:
    ns = str(getattr(obj, "namespace", "")).strip().lower()
    if not _NS_RE.match(ns) or ns in _RESERVED_NS:
        return None
    bf = getattr(obj, "bus_factory", None)
    cm = getattr(obj, "cli_main", None)
    if not (callable(bf) and callable(cm)):
        return None
    hint = str(getattr(obj, "usage_hint", "") or "<command>").strip()
    return AddonDescriptor(
        namespace=ns,
        title=str(getattr(obj, "title", ns)),
        summary=str(getattr(obj, "summary", "")),
        version=str(getattr(obj, "version", "0.0.0")),
        bus_factory=bf,
        cli_main=cm,
        suspend_for_priv=bool(getattr(obj, "suspend_for_priv", False)),
        usage_hint=hint,
    )


def _load_manifest(mf: Path, found: dict[str, AddonDescriptor]) -> None:
    if not _is_safe_user_path(mf):
        return
    try:
        doc = tomllib.loads(mf.read_text(encoding="ascii"))
        raw_src = str(doc.get("src_path") or "").strip()
        raw_pkg = str(doc.get("package_path") or "").strip()
        if raw_src:
            pkg_path = (mf.parent / raw_src).resolve()
        elif raw_pkg:
            pkg_path = Path(raw_pkg).expanduser().resolve()
        else:
            return
        mod_name = str(doc.get("module") or "").strip()
        factory_name = str(doc.get("factory") or "get_addon").strip()
        if not (pkg_path.is_dir() and _is_safe_user_path(pkg_path) and mod_name):
            return
        if str(pkg_path) not in sys.path:
            sys.path.insert(0, str(pkg_path))
        mod = importlib.import_module(mod_name)
        fn = getattr(mod, factory_name, None)
        if not callable(fn):
            return
        desc = _validate_descriptor(fn())
        if desc is not None and desc.namespace not in found:
            found[desc.namespace] = desc
    except Exception:
        return


def discover_addons(cfg: RuntimeConfig) -> dict[str, AddonDescriptor]:
    """Discover in-tree extensions/*, private user XDG manifests, and Python entry points."""
    found: dict[str, AddonDescriptor] = {}

    ext_root = cfg.repo_root / "extensions"
    if ext_root.is_dir() and _is_safe_user_path(ext_root):
        for mf in sorted(ext_root.glob("*/extension.toml")):
            _load_manifest(mf, found)

    for sub in ("extensions", "addons"):
        user_dir = cfg.data_dir / sub
        if user_dir.is_dir() and _is_safe_user_path(user_dir):
            for mf in sorted(user_dir.glob("*.toml")):
                _load_manifest(mf, found)

    try:
        eps = importlib.metadata.entry_points(group="vsrig.addons")
        for ep in eps:
            try:
                fn = ep.load()
                desc = _validate_descriptor(fn() if callable(fn) else fn)
                if desc is not None and desc.namespace not in found:
                    found[desc.namespace] = desc
            except Exception:
                continue
    except Exception:
        pass

    return found
