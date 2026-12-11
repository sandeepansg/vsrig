# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.5+20261211
"""Minimal 8-key TOML config loader, validation, and atomic mode-0600 persistence."""

from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vsrig_bin.core.models import BinError

_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_VALID_FORMATS = frozenset({"bin", "png", "txt", "raw"})
_VALID_LAYOUTS = frozenset({"square", "gist"})
_EDITABLE_KEYS = frozenset(
    {
        "asset.source",
        "asset.format",
        "asset.layout",
        "asset.exe_name",
        "crypto.encrypt",
        "crypto.key_file",
        "target.dir",
        "target.launcher",
        "target.desktop_path",
        "source.gist_api_base",
        "codecs.gist_width",
    }
)


def validate_exe_name(name: str) -> str:
    """Enforce bare executable filename with zero path separators or traversal."""
    s = name.strip()
    if not s or s in {".", ".."} or not _SAFE_NAME_RE.match(s):
        raise BinError(f"Invalid executable filename: '{name}'", exit_code=2)
    return s


def mask_exe_name(name: str, mode: str, *, reveal: bool = False) -> str:
    """Redact custom executable name unless explicitly revealed."""
    if mode == "custom" and not reveal:
        return "<REDACTED_EXE>"
    return name


def _deep_merge(base: dict[str, Any], over: dict[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def _xdg_dir(env_name: str, fallback_rel: str, home: Path) -> Path:
    raw = os.environ.get(env_name, "").strip()
    if raw.startswith("/"):
        return Path(raw)
    return home / fallback_rel


def write_private_bytes(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    """Atomically write bytes with strict POSIX permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + f".tmp.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise
    os.replace(tmp, path)


@dataclass(frozen=True)
class BinConfig:
    """Resolved XDG paths and merged 8-key configuration for vsrig-bin."""

    repo_root: Path
    data: dict[str, Any]
    config_dir: Path
    config_file: Path
    assets_dir: Path
    data_base: Path
    cache_dir: Path
    state_dir: Path
    reports_dir: Path

    @property
    def version(self) -> str:
        return str(self.data["schema_version"])

    @property
    def app_name(self) -> str:
        return str(self.data["meta"]["app_name"])

    @property
    def title(self) -> str:
        return str(self.data["meta"]["project_title"])

    @property
    def author(self) -> str:
        return str(self.data["meta"]["author"])

    @property
    def license_id(self) -> str:
        return str(self.data["meta"]["license"])

    @property
    def proof_spec(self) -> str:
        return str(self.data["meta"]["proof_spec"])

    @property
    def frame_magic(self) -> bytes:
        return str(self.data["meta"]["frame_magic"]).encode("ascii")

    @property
    def asset_source(self) -> str:
        return str(self.data["asset"].get("source") or "").strip()

    @property
    def asset_format(self) -> str:
        val = str(self.data["asset"].get("format") or "bin").strip().lower()
        return val if val in _VALID_FORMATS else "bin"

    @property
    def asset_layout(self) -> str:
        val = str(self.data["asset"].get("layout") or "gist").strip().lower()
        return val if val in _VALID_LAYOUTS else "gist"

    @property
    def asset_exe_name(self) -> str:
        return str(self.data["asset"].get("exe_name") or "").strip()

    @property
    def encrypt_default(self) -> bool:
        return bool(self.data["crypto"].get("encrypt", False))

    @property
    def key_file(self) -> str:
        return str(self.data["crypto"].get("key_file") or "").strip()

    @property
    def default_key_file_path(self) -> Path:
        raw = self.key_file
        return Path(raw).expanduser() if raw else (self.config_dir / "payload.vsk1.key")

    @property
    def default_exe(self) -> str:
        return str(self.data["target"].get("default_exe") or "Vintagestory").strip()

    def resolved_target_dir(self, override: Path | None = None) -> Path:
        if override is not None:
            return override.expanduser()
        raw = str(self.data["target"].get("dir") or "").strip()
        return Path(raw).expanduser() if raw else (self.data_base / "vsrig" / "current")

    def resolved_launcher_path(self, override: Path | None = None) -> Path:
        if override is not None:
            return override.expanduser()
        raw = str(self.data["target"].get("launcher") or "").strip()
        return Path(raw).expanduser() if raw else (self.data_base / "vsrig" / "bin" / "launch-vintagestory.sh")

    def resolved_desktop_path(self, override: Path | None = None) -> Path:
        if override is not None:
            return override.expanduser()
        raw = str(self.data["target"].get("desktop_path") or "").strip()
        if raw:
            return Path(raw).expanduser()
        desk_id = str(self.data["target"].get("desktop_id") or "vintagestory-vsrig.desktop")
        return self.data_base / "applications" / desk_id

    def copyright_notice(self) -> str:
        start = int(self.data["meta"]["copyright_start_year"])
        now_y = datetime.now(timezone.utc).year
        yrs = f"{start}" if now_y <= start else f"{start}-{now_y}"
        return f"Copyright (c) {yrs} {self.author}"


def load_bin_config(
    *,
    config_override: Path | None = None,
    repo_root: Path | None = None,
) -> BinConfig:
    """Load data/defaults.toml merged with private mode-0600 config.toml."""
    root = repo_root or Path(os.environ.get("VSRIG_BIN_ROOT", Path(__file__).resolve().parents[3]))
    defaults_path = root / "data" / "defaults.toml"
    if not defaults_path.is_file():
        raise BinError(f"Missing defaults file: {defaults_path}", exit_code=1)

    with defaults_path.open("rb") as fh:
        merged = tomllib.load(fh)

    home = Path.home()
    cfg_base = _xdg_dir("XDG_CONFIG_HOME", ".config", home)
    data_base = _xdg_dir("XDG_DATA_HOME", ".local/share", home)
    cache_base = _xdg_dir("XDG_CACHE_HOME", ".cache", home)
    state_base = _xdg_dir("XDG_STATE_HOME", ".local/state", home)

    if config_override is not None:
        cfg_file = config_override.expanduser()
        cfg_dir = cfg_file.parent
    elif os.environ.get("VSRIG_BIN_CONFIG", "").startswith("/"):
        cfg_file = Path(os.environ["VSRIG_BIN_CONFIG"])
        cfg_dir = cfg_file.parent
    else:
        cfg_dir = cfg_base / "vsrig" / "extensions" / "bin"
        cfg_file = cfg_dir / "config.toml"

    if cfg_file.is_file():
        with cfg_file.open("rb") as fh:
            user_doc = tomllib.load(fh)
        user_doc.pop("schema_version", None)
        merged = _deep_merge(merged, user_doc)

    return BinConfig(
        repo_root=root,
        data=merged,
        config_dir=cfg_dir,
        config_file=cfg_file,
        assets_dir=cfg_dir / "assets",
        data_base=data_base,
        cache_dir=cache_base / "vsrig" / "extensions" / "bin",
        state_dir=state_base / "vsrig" / "extensions" / "bin",
        reports_dir=state_base / "vsrig" / "extensions" / "bin" / "reports",
    )


def _fmt_toml_val(val: Any) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        return str(val)
    if isinstance(val, list):
        return "[" + ", ".join(_fmt_toml_val(x) for x in val) + "]"
    s = str(val).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ").replace("\r", " ")
    return f'"{s}"'


def _read_user_toml(cfg: BinConfig) -> dict[str, Any]:
    if not cfg.config_file.is_file():
        return {}
    with cfg.config_file.open("rb") as fh:
        doc = tomllib.load(fh)
    doc.pop("schema_version", None)
    return doc


def _write_user_toml(cfg: BinConfig, doc: dict[str, Any]) -> None:
    cfg.config_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(cfg.config_dir, 0o700)
    lines = [
        f"# Private local configuration for {cfg.title} (mode 0600)",
        f"# {cfg.copyright_notice()}",
        "",
    ]
    for sec in sorted(doc.keys()):
        val = doc[sec]
        if isinstance(val, dict) and val:
            lines.append(f"[{sec}]")
            for k in sorted(val.keys()):
                lines.append(f"{k} = {_fmt_toml_val(val[k])}")
            lines.append("")
    write_private_bytes(cfg.config_file, ("\n".join(lines)).encode("ascii"), mode=0o600)


def save_pack_state(
    cfg: BinConfig,
    *,
    source: str,
    fmt: str,
    layout: str,
    encrypt: bool,
    key_file: str = "",
    target_dir: str = "",
    launcher: str = "",
) -> None:
    """Persist clean minimal state after packing or restoring."""
    doc = _read_user_toml(cfg)
    for legacy in ("swap", "pack", "image", "ui"):
        doc.pop(legacy, None)
    asset = dict(doc.get("asset") or {})
    asset["source"] = source
    asset["format"] = fmt
    if layout in _VALID_LAYOUTS:
        asset["layout"] = layout
    doc["asset"] = asset

    crypto = dict(doc.get("crypto") or {})
    crypto["encrypt"] = bool(encrypt)
    if key_file:
        crypto["key_file"] = key_file
    elif not encrypt:
        crypto.pop("key_file", None)
    doc["crypto"] = crypto

    if target_dir or launcher:
        tgt = dict(doc.get("target") or {})
        if target_dir:
            tgt["dir"] = target_dir
        if launcher:
            tgt["launcher"] = launcher
        doc["target"] = tgt

    _write_user_toml(cfg, doc)


def _split_cfg_key(dot_key: str) -> tuple[str, str]:
    parts = dot_key.strip().split(".")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise BinError(f"Expected 'section.key' syntax, got '{dot_key}'.", exit_code=2)
    return (parts[0], parts[1])


def _load_defaults_raw(cfg: BinConfig) -> dict[str, Any]:
    with (cfg.repo_root / "data" / "defaults.toml").open("rb") as fh:
        return tomllib.load(fh)


def config_get(cfg: BinConfig, dot_key: str = "") -> dict[str, Any]:
    """Return one effective setting or the clean 8-key overview."""
    if not dot_key:
        return {
            "config_file": str(cfg.config_file),
            "asset.source": cfg.asset_source,
            "asset.format": cfg.asset_format,
            "asset.layout": cfg.asset_layout,
            "asset.exe_name": cfg.asset_exe_name or "(auto)",
            "crypto.encrypt": cfg.encrypt_default,
            "crypto.key_file": cfg.key_file,
            "target.dir": str(cfg.resolved_target_dir()),
            "target.launcher": str(cfg.resolved_launcher_path()),
        }
    sec, key = _split_cfg_key(dot_key)
    if sec not in cfg.data or not isinstance(cfg.data[sec], dict) or key not in cfg.data[sec]:
        raise BinError(f"Unknown config key '{dot_key}'.", exit_code=2)
    return {"key": dot_key, "value": cfg.data[sec][key]}


def config_set(cfg: BinConfig, dot_key: str, raw_val: str) -> dict[str, Any]:
    """Validate and atomically persist a scalar setting with mode 0600."""
    if dot_key not in _EDITABLE_KEYS:
        raise BinError(f"Unknown or read-only config key '{dot_key}'.", exit_code=2)
    sec, key = _split_cfg_key(dot_key)
    defs = _load_defaults_raw(cfg)
    tmpl = defs[sec][key]
    val: Any
    if isinstance(tmpl, bool):
        low = raw_val.strip().lower()
        if low not in {"true", "false"}:
            raise BinError(f"Expected boolean ('true' or 'false') for '{dot_key}'.", exit_code=2)
        val = low == "true"
    elif isinstance(tmpl, int):
        try:
            val = int(raw_val.strip())
        except ValueError as exc:
            raise BinError(f"Expected integer for '{dot_key}'.", exit_code=2) from exc
        if val <= 0:
            raise BinError(f"Expected positive integer for '{dot_key}'.", exit_code=2)
    else:
        val = raw_val.strip()
        if dot_key == "asset.format" and val not in _VALID_FORMATS:
            raise BinError("asset.format must be bin, png, txt, or raw.", exit_code=2)
        if dot_key == "asset.layout" and val not in _VALID_LAYOUTS:
            raise BinError("asset.layout must be square or gist.", exit_code=2)
        if dot_key == "asset.exe_name" and val:
            val = validate_exe_name(val)

    doc = _read_user_toml(cfg)
    doc.setdefault(sec, {})
    if not isinstance(doc[sec], dict):
        doc[sec] = {}
    doc[sec][key] = val
    _write_user_toml(cfg, doc)
    return {"key": dot_key, "value": val, "config_file": str(cfg.config_file)}


def config_unset(cfg: BinConfig, dot_key: str) -> dict[str, Any]:
    """Revert setting in config.toml back to defaults.toml."""
    sec, key = _split_cfg_key(dot_key)
    if not cfg.config_file.is_file():
        return {"key": dot_key, "reverted": False}
    doc = _read_user_toml(cfg)
    removed = False
    if isinstance(doc.get(sec), dict) and key in doc[sec]:
        del doc[sec][key]
        if not doc[sec]:
            del doc[sec]
        _write_user_toml(cfg, doc)
        removed = True
    return {"key": dot_key, "reverted": removed}


def config_check(cfg: BinConfig) -> dict[str, Any]:
    """Validate config.toml syntax and strict mode 0600."""
    exists = cfg.config_file.is_file()
    mode_oct = "absent"
    if exists:
        mode_oct = oct(cfg.config_file.stat().st_mode & 0o777)[2:]
        try:
            with cfg.config_file.open("rb") as fh:
                tomllib.load(fh)
        except Exception as exc:
            raise BinError(f"Invalid TOML in {cfg.config_file}: {exc}", exit_code=1) from exc
    return {
        "config_file": str(cfg.config_file),
        "exists": exists,
        "mode": mode_oct,
        "strict_0600": (not exists) or (mode_oct == "600"),
        "valid": True,
    }
