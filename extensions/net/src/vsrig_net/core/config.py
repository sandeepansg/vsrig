# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.5+20261211
"""Pure-data defaults, 16-hex validation, masking, and XDG state paths for vsrig-net."""

from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vsrig_net.core.models import NetError

_HEX16_RE = re.compile(r"^[0-9a-fA-F]{16}$")


def validate_zt_id(raw: str) -> str:
    """Validate and normalize a 16-hexadecimal ZeroTier network ID."""
    val = raw.strip()
    if not _HEX16_RE.match(val):
        raise NetError(f"Invalid ZeroTier network ID '{raw}' (expected exactly 16 hex digits).", exit_code=2)
    return val.lower()


def mask_zt_id(net_id: str, *, reveal: bool = False) -> str:
    """Mask middle 8 hex digits unless reveal=True."""
    if reveal or len(net_id) != 16:
        return net_id
    return f"{net_id[:4]}********{net_id[-4:]}"


def _xdg_dir(env_name: str, fallback_rel: str, home: Path) -> Path:
    raw = os.environ.get(env_name, "").strip()
    if raw:
        p = Path(raw).expanduser()
        if p.is_absolute():
            return p
    return home / fallback_rel


@dataclass(frozen=True)
class NetConfig:
    """Resolved immutable settings for vsrig-net (single source of truth is ZeroTier networks.d)."""

    repo_root: Path
    state_dir: Path
    reports_dir: Path
    defaults: dict[str, Any]
    networks_dir: Path

    @property
    def version(self) -> str:
        return str(self.defaults["schema_version"])

    @property
    def app_name(self) -> str:
        return str(self.defaults["meta"]["app_name"])

    @property
    def title(self) -> str:
        return str(self.defaults["meta"]["project_title"])

    @property
    def author(self) -> str:
        return str(self.defaults["meta"]["author"])

    @property
    def license_id(self) -> str:
        return str(self.defaults["meta"]["license"])

    @property
    def proof_spec(self) -> str:
        return str(self.defaults["meta"]["proof_spec"])

    @property
    def service_name(self) -> str:
        return str(self.defaults["zerotier"]["service_name"])

    @property
    def cli_bin(self) -> str:
        return str(self.defaults["zerotier"]["cli_bin"])

    @property
    def port(self) -> int:
        return int(self.defaults["zerotier"]["port"])

    @property
    def transport_port(self) -> int:
        return int(self.defaults["zerotier"]["transport_port"])

    @property
    def interface_glob(self) -> str:
        return str(self.defaults["zerotier"]["interface_glob"])

    @property
    def nft_interface_glob(self) -> str:
        return str(self.defaults["zerotier"]["nft_interface_glob"])

    def copyright_notice(self) -> str:
        yr = int(self.defaults["meta"]["copyright_start_year"])
        return f"Copyright (c) {yr} {self.author}"


def load_net_config(
    *,
    config_override: Path | None = None,
    repo_root: Path | None = None,
    networks_dir_override: Path | None = None,
) -> NetConfig:
    """Load pure-data defaults and resolve XDG state paths."""
    _ = config_override
    root = repo_root or Path(__file__).resolve().parents[3]
    defaults = tomllib.loads((root / "data" / "defaults.toml").read_text(encoding="ascii"))
    state_base = _xdg_dir("XDG_STATE_HOME", ".local/state", Path.home())
    st_dir = state_base / "vsrig" / "extensions" / "net"
    env_ndir = os.environ.get("VSRIG_NET_NETWORKS_DIR", "").strip()
    if networks_dir_override is not None:
        ndir = networks_dir_override
    elif env_ndir:
        ndir = Path(env_ndir).expanduser()
    else:
        ndir = Path(str(defaults["zerotier"]["networks_dir"]))
    return NetConfig(
        repo_root=root,
        state_dir=st_dir,
        reports_dir=st_dir / "reports",
        defaults=defaults,
        networks_dir=ndir,
    )
