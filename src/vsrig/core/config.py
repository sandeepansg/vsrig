# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.3+20261211
"""Pure-data TOML loader, SemVer helpers, and XDG Base Directory 0.8 layout."""

from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vsrig.core.models import Role, VsRigError

_SEMVER_RE = re.compile(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:[-+].*)?$")


def parse_semver_key(ver: str) -> tuple[int, int, int, int, str]:
    """Return sortable tuple where stable releases sort ahead of pre-releases."""
    m = _SEMVER_RE.match(ver.strip())
    if not m:
        return (0, 0, 0, 0, ver)
    maj = int(m.group(1) or 0)
    mn = int(m.group(2) or 0)
    pat = int(m.group(3) or 0)
    is_stable = 0 if "-" in ver else 1
    return (maj, mn, pat, is_stable, ver)


def ver_ge(a: str, b: str) -> bool:
    """Compare major.minor.patch numeric versions (a >= b)."""
    ka = parse_semver_key(a)[:3]
    kb = parse_semver_key(b)[:3]
    return ka >= kb


def size_label_to_bytes(label: str) -> int:
    """Convert feed filesize string (e.g. '590.6 MB') to integer bytes."""
    s = label.strip().upper()
    m = re.match(r"^([0-9]+(?:\.[0-9]+)?)\s*([A-Z]*)$", s)
    if not m:
        return 0
    val = float(m.group(1))
    unit = m.group(2)
    if unit in {"GB", "GIB"}:
        return int(val * 1073741824)
    if unit in {"MB", "MIB"}:
        return int(val * 1048576)
    if unit in {"KB", "KIB"}:
        return int(val * 1024)
    return int(val)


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


@dataclass(frozen=True)
class RuntimeConfig:
    """Resolved role-aware XDG paths and merged TOML configuration."""

    repo_root: Path
    role: Role
    data: dict[str, Any]
    config_dir: Path
    config_file: Path
    data_base: Path
    data_dir: Path
    role_data_dir: Path
    versions_dir: Path
    current_link: Path
    bin_dir: Path
    dotnet_dir: Path
    server_data_dir: Path
    cache_dir: Path
    downloads_dir: Path
    http_cache_dir: Path
    state_dir: Path
    reports_dir: Path
    apps_dir: Path
    systemd_user_dir: Path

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
    def default_ui_mode(self) -> str:
        return str(self.data.get("ui", {}).get("default_mode", "auto")).strip().lower()

    @property
    def ui_theme(self) -> str:
        return str(self.data.get("ui", {}).get("theme", "auto")).strip().lower()

    def copyright_notice(self) -> str:
        start = int(self.data["meta"]["copyright_start_year"])
        now_y = datetime.now(timezone.utc).year
        yrs = f"{start}" if now_y <= start else f"{start}-{now_y}"
        return f"Copyright (c) {yrs} {self.author}"

    def asset_key(self) -> str:
        rel = self.data["release"]
        return str(rel["server_asset_key"] if self.role == "server" else rel["client_asset_key"])

    def feed_url(self, channel: str) -> str:
        rel = self.data["release"]
        return str(rel["unstable_api_url"] if channel == "unstable" else rel["stable_api_url"])

    def harmony_compat_rule(self, game_version: str) -> tuple[int, tuple[str, ...]]:
        rules = self.data.get("harmony", {}).get("compat_rules", [])
        last_maj = 2
        last_tfms: tuple[str, ...] = ("net8.0", "netstandard2.0")
        for rule in rules:
            last_maj = int(rule["major_line"])
            last_tfms = tuple(str(x) for x in rule["tfms"])
            if ver_ge(game_version, str(rule["min_vs"])):
                return (last_maj, last_tfms)
        return (last_maj, last_tfms)

    def required_dotnet_channel(self, game_version: str) -> str:
        rules = self.data["runtime"]["channel_rules"]
        last_ch = "10.0"
        for rule in rules:
            last_ch = str(rule["channel"])
            if ver_ge(game_version, str(rule["min_version"])):
                return last_ch
        return last_ch


def load_config(
    *,
    role_override: str | None = None,
    config_override: Path | None = None,
    repo_root: Path | None = None,
) -> RuntimeConfig:
    """Load data/defaults.toml merged with optional user config.toml."""
    root = repo_root or Path(os.environ.get("VSRIG_ROOT", Path(__file__).resolve().parents[3]))
    defaults_path = root / "data" / "defaults.toml"
    if not defaults_path.is_file():
        raise VsRigError(f"Missing baseline defaults file: {defaults_path}", exit_code=1)

    with defaults_path.open("rb") as fh:
        merged = tomllib.load(fh)

    app = str(merged["meta"]["app_name"])
    home = Path.home()
    cfg_base = _xdg_dir("XDG_CONFIG_HOME", ".config", home)
    data_base = _xdg_dir("XDG_DATA_HOME", ".local/share", home)
    cache_base = _xdg_dir("XDG_CACHE_HOME", ".cache", home)
    state_base = _xdg_dir("XDG_STATE_HOME", ".local/state", home)

    if config_override is not None:
        cfg_file = config_override
        cfg_dir = cfg_file.parent
    elif os.environ.get("VSRIG_CONFIG", "").startswith("/"):
        cfg_file = Path(os.environ["VSRIG_CONFIG"])
        cfg_dir = cfg_file.parent
    else:
        cfg_dir = cfg_base / app
        cfg_file = cfg_dir / "config.toml"

    if cfg_file.is_file():
        with cfg_file.open("rb") as fh:
            user_doc = tomllib.load(fh)
            user_doc.pop("schema_version", None)
            merged = _deep_merge(merged, user_doc)

    raw_role = (role_override or str(merged["core"]["role"])).strip().lower()
    if raw_role not in {"client", "server"}:
        raise VsRigError(f"Invalid role '{raw_role}' (expected client or server).", exit_code=2)
    role: Role = "server" if raw_role == "server" else "client"

    data_dir = data_base / app
    if role == "server":
        role_data_dir = data_dir / "server"
        custom_srv = str(merged.get("server", {}).get("data_path", "")).strip()
        srv_data_dir = Path(custom_srv) if custom_srv else (role_data_dir / "data")
    else:
        role_data_dir = data_dir
        srv_data_dir = data_dir / "server" / "data"

    return RuntimeConfig(
        repo_root=root,
        role=role,
        data=merged,
        config_dir=cfg_dir,
        config_file=cfg_file,
        data_base=data_base,
        data_dir=data_dir,
        role_data_dir=role_data_dir,
        versions_dir=role_data_dir / "versions",
        current_link=role_data_dir / "current",
        bin_dir=role_data_dir / "bin",
        dotnet_dir=data_dir / "dotnet",
        server_data_dir=srv_data_dir,
        cache_dir=cache_base / app,
        downloads_dir=cache_base / app / "downloads",
        http_cache_dir=cache_base / app / "http",
        state_dir=state_base / app,
        reports_dir=state_base / app / "reports",
        apps_dir=data_base / "applications",
        systemd_user_dir=cfg_base / "systemd" / "user",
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


def _write_user_toml(cfg: RuntimeConfig, doc: dict[str, Any]) -> None:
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
    payload = ("\n".join(lines)).encode("ascii")
    tmp = cfg.config_file.with_suffix(f".toml.tmp.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise
    os.replace(tmp, cfg.config_file)


def _split_cfg_key(dot_key: str) -> tuple[str, str]:
    parts = dot_key.strip().split(".")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise VsRigError(f"Expected 'section.key' syntax, got '{dot_key}'.", exit_code=2)
    return (parts[0], parts[1])


def _load_defaults_raw(cfg: RuntimeConfig) -> dict[str, Any]:
    with (cfg.repo_root / "data" / "defaults.toml").open("rb") as fh:
        return tomllib.load(fh)


def config_get(cfg: RuntimeConfig, dot_key: str = "") -> dict[str, Any]:
    """Return one resolved key or a concise summary of effective settings."""
    if not dot_key:
        return {
            "config_file": str(cfg.config_file),
            "core.role": cfg.role,
            "release.channel": cfg.data["release"]["channel"],
            "release.version": cfg.data["release"]["version"],
            "release.keep_versions": cfg.data["release"]["keep_versions"],
            "runtime.dotnet_mode": cfg.data["runtime"]["dotnet_mode"],
            "launcher.filename": cfg.data["launcher"]["filename"],
            "server.port": cfg.data["server"]["port"],
            "server.service_name": cfg.data["server"]["service_name"],
            "ui.default_mode": cfg.default_ui_mode,
            "ui.theme": cfg.ui_theme,
            "harmony.flavor": cfg.data["harmony"]["flavor"],
            "harmony.policy": cfg.data["harmony"]["policy"],
            "harmony.version": cfg.data["harmony"]["version"],
        }
    sec, key = _split_cfg_key(dot_key)
    if sec not in cfg.data or not isinstance(cfg.data[sec], dict) or key not in cfg.data[sec]:
        raise VsRigError(f"Unknown config key '{dot_key}'.", exit_code=2)
    return {"key": dot_key, "value": cfg.data[sec][key]}


def config_set(cfg: RuntimeConfig, dot_key: str, raw_val: str) -> dict[str, Any]:
    """Validate type against defaults.toml and persist atomically with mode 0600."""
    sec, key = _split_cfg_key(dot_key)
    defs = _load_defaults_raw(cfg)
    if sec not in defs or not isinstance(defs[sec], dict) or key not in defs[sec]:
        raise VsRigError(f"Unknown config key '{dot_key}'.", exit_code=2)
    tmpl = defs[sec][key]
    val: Any
    if isinstance(tmpl, bool):
        low = raw_val.strip().lower()
        if low not in {"true", "false"}:
            raise VsRigError(f"Expected boolean ('true' or 'false') for '{dot_key}'.", exit_code=2)
        val = low == "true"
    elif isinstance(tmpl, int):
        try:
            val = int(raw_val.strip())
        except ValueError as exc:
            raise VsRigError(f"Expected integer for '{dot_key}'.", exit_code=2) from exc
    elif isinstance(tmpl, str):
        val = raw_val.strip()
        if dot_key == "core.role" and val not in {"client", "server"}:
            raise VsRigError("core.role must be 'client' or 'server'.", exit_code=2)
        if dot_key == "release.channel" and val not in {"stable", "unstable"}:
            raise VsRigError("release.channel must be 'stable' or 'unstable'.", exit_code=2)
        if dot_key == "ui.default_mode" and val not in {"auto", "cli", "tui"}:
            raise VsRigError("ui.default_mode must be 'auto', 'cli', or 'tui'.", exit_code=2)
        if dot_key == "ui.theme" and val not in {"auto", "cua", "dark", "light", "mono-dark", "mono-light"}:
            raise VsRigError("ui.theme must be auto, cua, dark, light, mono-dark, or mono-light.", exit_code=2)
        if dot_key == "harmony.flavor" and val not in {"fat", "thin"}:
            raise VsRigError("harmony.flavor must be 'fat' or 'thin'.", exit_code=2)
        if dot_key == "harmony.policy" and val not in {"stock", "minor-latest", "pinned"}:
            raise VsRigError("harmony.policy must be 'stock', 'minor-latest', or 'pinned'.", exit_code=2)
    else:
        raise VsRigError(f"Key '{dot_key}' is not scalar-editable via CLI.", exit_code=2)

    user_doc: dict[str, Any] = {}
    if cfg.config_file.is_file():
        with cfg.config_file.open("rb") as fh:
            user_doc = tomllib.load(fh)
        user_doc.pop("schema_version", None)
    user_doc.setdefault(sec, {})
    if not isinstance(user_doc[sec], dict):
        user_doc[sec] = {}
    user_doc[sec][key] = val
    _write_user_toml(cfg, user_doc)
    return {"key": dot_key, "value": val, "config_file": str(cfg.config_file)}


def config_unset(cfg: RuntimeConfig, dot_key: str) -> dict[str, Any]:
    """Remove override from user config.toml so defaults.toml takes effect."""
    sec, key = _split_cfg_key(dot_key)
    if not cfg.config_file.is_file():
        return {"key": dot_key, "reverted": False}
    with cfg.config_file.open("rb") as fh:
        user_doc = tomllib.load(fh)
    user_doc.pop("schema_version", None)
    removed = False
    if isinstance(user_doc.get(sec), dict) and key in user_doc[sec]:
        del user_doc[sec][key]
        if not user_doc[sec]:
            del user_doc[sec]
        _write_user_toml(cfg, user_doc)
        removed = True
    return {"key": dot_key, "reverted": removed}


def config_check(cfg: RuntimeConfig) -> dict[str, Any]:
    """Validate config.toml readability, TOML 1.0 syntax, and mode 0600."""
    exists = cfg.config_file.is_file()
    mode_oct = "absent"
    valid = True
    if exists:
        mode_oct = oct(cfg.config_file.stat().st_mode & 0o777)[2:]
        try:
            with cfg.config_file.open("rb") as fh:
                tomllib.load(fh)
        except Exception as exc:
            raise VsRigError(f"Invalid TOML in {cfg.config_file}: {exc}", exit_code=1) from exc
    return {
        "config_file": str(cfg.config_file),
        "exists": exists,
        "mode": mode_oct,
        "strict_0600": (not exists) or (mode_oct == "600"),
        "valid": valid,
        "role": cfg.role,
    }
