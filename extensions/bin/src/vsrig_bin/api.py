# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.5+20261211
"""Action registry and BinActionBus facade."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from vsrig_bin.core.config import (
    BinConfig,
    config_check,
    config_get,
    config_set,
    config_unset,
    load_bin_config,
)
from vsrig_bin.core.models import BinError, CarrierFormat, EventSink, NullEventSink
from vsrig_bin.core.swap import apply_swap, get_status, pack_binary, restore_default, unpack_binary, verify_asset


@dataclass(frozen=True)
class ParamSpec:
    name: str
    kind: str
    required: bool = False
    default: Any = None
    choices: tuple[str, ...] = ()


@dataclass(frozen=True)
class ActionSpec:
    id: str
    cli: str
    category: str
    summary: str
    roles: tuple[str, ...]
    mutates: bool
    needs_root: str
    params: tuple[ParamSpec, ...]
    cli_only: bool = False


@dataclass(frozen=True)
class ActionResult:
    ok: bool
    exit_code: int
    action_id: str
    data: Any
    proof_path: Path | None = None


def load_actions(repo_root: Path) -> tuple[ActionSpec, ...]:
    doc = tomllib.loads((repo_root / "data" / "actions.toml").read_text(encoding="ascii"))
    specs: list[ActionSpec] = []
    for a in doc.get("actions", []):
        ps = tuple(
            ParamSpec(
                name=str(p["name"]),
                kind=str(p["kind"]),
                required=bool(p.get("required", False)),
                default=p.get("default"),
                choices=tuple(str(c) for c in p.get("choices", [])),
            )
            for p in a.get("params", [])
        )
        specs.append(
            ActionSpec(
                id=str(a["id"]),
                cli=str(a["cli"]),
                category=str(a.get("category", "lifecycle")),
                summary=str(a["summary"]),
                roles=("default",),
                mutates=bool(a.get("mutates", False)),
                needs_root=str(a.get("needs_root", "never")),
                params=ps,
                cli_only=bool(a.get("cli_only", False)),
            )
        )
    return tuple(specs)


class BinActionBus:
    def __init__(self, *, config_path: Path | None = None, repo_root: Path | None = None) -> None:
        self._config_path = config_path
        self._repo_root = repo_root
        cfg = self.config()
        self._specs = load_actions(cfg.repo_root)
        self._handlers: dict[str, Callable[[BinConfig, dict[str, Any], EventSink], ActionResult]] = {
            "bin.version": self._h_version,
            "bin.status": self._h_status,
            "bin.proof": self._h_proof,
            "bin.verify": self._h_verify,
            "bin.pack": self._h_pack,
            "bin.unpack": self._h_unpack,
            "bin.apply": self._h_apply,
            "bin.restore": self._h_restore,
            "bin.config.ls": self._h_cfg_ls,
            "bin.config.get": self._h_cfg_get,
            "bin.config.set": self._h_cfg_set,
            "bin.config.unset": self._h_cfg_unset,
            "bin.config.check": self._h_cfg_check,
        }

    def config(self) -> BinConfig:
        return load_bin_config(config_override=self._config_path, repo_root=self._repo_root)

    def actions(self) -> tuple[ActionSpec, ...]:
        return self._specs

    def supported_actions(self) -> frozenset[str]:
        return frozenset(self._handlers.keys())

    def dispatch(self, action_id: str, params: dict[str, Any] | None = None, *, sink: EventSink | None = None) -> ActionResult:
        if action_id not in self._handlers:
            raise BinError(f"Unknown action '{action_id}'.", exit_code=2)
        return self._handlers[action_id](self.config(), dict(params or {}), sink or NullEventSink())

    def _h_version(self, cfg: BinConfig, _p: dict[str, Any], _s: EventSink) -> ActionResult:
        return ActionResult(
            True,
            0,
            "bin.version",
            {
                "app": cfg.app_name,
                "title": cfg.title,
                "version": cfg.version,
                "author": cfg.author,
                "copyright": cfg.copyright_notice(),
                "license": cfg.license_id,
            },
        )

    def _h_status(self, cfg: BinConfig, p: dict[str, Any], _s: EventSink) -> ActionResult:
        td = Path(p["target_dir"]) if p.get("target_dir") else None
        return ActionResult(True, 0, "bin.status", get_status(cfg, target_dir=td))

    def _h_proof(self, cfg: BinConfig, _p: dict[str, Any], _s: EventSink) -> ActionResult:
        latest = cfg.state_dir / "latest.vsp1.toml"
        if not latest.is_file():
            raise BinError("No VSP1 proof recorded yet; run 'pack' or 'apply'.", exit_code=1)
        return ActionResult(True, 0, "bin.proof", {"proof_path": str(latest.resolve()), "proof_toml": latest.read_text(encoding="ascii")}, latest)

    def _h_verify(self, cfg: BinConfig, p: dict[str, Any], _s: EventSink) -> ActionResult:
        res = verify_asset(
            cfg,
            source=p.get("source"),
            key_file=str(p.get("key_file") or ""),
            passphrase_file=str(p.get("passphrase_file") or ""),
            passphrase_env=str(p.get("passphrase_env") or ""),
            passphrase=p.get("passphrase"),
            offline=bool(p.get("offline", False)),
        )
        return ActionResult(True, 0, "bin.verify", res)

    def _h_pack(self, cfg: BinConfig, p: dict[str, Any], s: EventSink) -> ActionResult:
        src = Path(p["src"])
        raw_fmt = str(p.get("fmt") or "").strip().lower()
        fmt: CarrierFormat | None = raw_fmt if raw_fmt in {"bin", "png", "txt", "raw"} else None  # type: ignore[assignment]
        raw_w = p.get("width")
        width = int(raw_w) if raw_w not in {None, "", 0, "0"} else None
        td = Path(p["target_dir"]) if p.get("target_dir") else None
        lp = Path(p["launcher"]) if p.get("launcher") else None
        op = Path(p["out"]) if p.get("out") else None
        ko = Path(p["key_out"]) if p.get("key_out") else None
        enc_flag = bool(p["encrypt"]) if "encrypt" in p and p["encrypt"] is not None else None
        res = pack_binary(
            cfg,
            src,
            fmt=fmt,
            layout=p.get("layout") or None,
            width=width,
            exe_name=p.get("name"),
            codec=str(p.get("codec") or "auto"),
            encrypt=enc_flag,
            key_out=ko,
            in_key_file=str(p.get("in_key_file") or p.get("key_file") or ""),
            passphrase_file=str(p.get("passphrase_file") or ""),
            passphrase_env=str(p.get("passphrase_env") or ""),
            passphrase=p.get("passphrase"),
            out_path=op,
            target_dir=td,
            launcher_path=lp,
            sink=s,
        )
        return ActionResult(True, 0, "bin.pack", res, res.proof_path)

    def _h_unpack(self, cfg: BinConfig, p: dict[str, Any], s: EventSink) -> ActionResult:
        dest = Path(p["dest"])
        res = unpack_binary(
            cfg,
            dest,
            source=p.get("source"),
            key_file=str(p.get("key_file") or ""),
            passphrase_file=str(p.get("passphrase_file") or ""),
            passphrase_env=str(p.get("passphrase_env") or ""),
            passphrase=p.get("passphrase"),
            offline=bool(p.get("offline", False)),
            executable=(not bool(p.get("no_exec", False))),
            sink=s,
        )
        return ActionResult(True, 0, "bin.unpack", res, res.proof_path)

    def _h_apply(self, cfg: BinConfig, p: dict[str, Any], s: EventSink) -> ActionResult:
        td = Path(p["target_dir"]) if p.get("target_dir") else None
        lp = Path(p["launcher"]) if p.get("launcher") else None
        dp = Path(p["desktop"]) if p.get("desktop") else None
        res = apply_swap(
            cfg,
            source=p.get("source"),
            exe_name=p.get("name"),
            target_dir=td,
            launcher_path=lp,
            desktop_path=dp,
            key_file=str(p.get("key_file") or ""),
            passphrase_file=str(p.get("passphrase_file") or ""),
            passphrase_env=str(p.get("passphrase_env") or ""),
            passphrase=p.get("passphrase"),
            offline=bool(p.get("offline", False)),
            dry_run=bool(p.get("dry_run", False)),
            sink=s,
        )
        return ActionResult(True, 0, "bin.apply", res, res.proof_path)

    def _h_restore(self, cfg: BinConfig, p: dict[str, Any], _s: EventSink) -> ActionResult:
        td = Path(p["target_dir"]) if p.get("target_dir") else None
        lp = Path(p["launcher"]) if p.get("launcher") else None
        dp = Path(p["desktop"]) if p.get("desktop") else None
        res = restore_default(
            cfg,
            target_dir=td,
            launcher_path=lp,
            desktop_path=dp,
            remove_installed=bool(p.get("prune_installed", False)),
            dry_run=bool(p.get("dry_run", False)),
        )
        return ActionResult(True, 0, "bin.restore", res, res.proof_path)

    def _h_cfg_ls(self, cfg: BinConfig, _p: dict[str, Any], _s: EventSink) -> ActionResult:
        return ActionResult(True, 0, "bin.config.ls", config_get(cfg, ""))

    def _h_cfg_get(self, cfg: BinConfig, p: dict[str, Any], _s: EventSink) -> ActionResult:
        key = str(p.get("key") or "").strip()
        if not key:
            raise BinError("Missing required operand <section.key>.", exit_code=2)
        return ActionResult(True, 0, "bin.config.get", config_get(cfg, key))

    def _h_cfg_set(self, cfg: BinConfig, p: dict[str, Any], _s: EventSink) -> ActionResult:
        key = str(p.get("key") or "").strip()
        val = str(p.get("value") if p.get("value") is not None else "")
        if not key:
            raise BinError("Missing required operand <section.key>.", exit_code=2)
        return ActionResult(True, 0, "bin.config.set", config_set(cfg, key, val))

    def _h_cfg_unset(self, cfg: BinConfig, p: dict[str, Any], _s: EventSink) -> ActionResult:
        key = str(p.get("key") or "").strip()
        if not key:
            raise BinError("Missing required operand <section.key>.", exit_code=2)
        return ActionResult(True, 0, "bin.config.unset", config_unset(cfg, key))

    def _h_cfg_check(self, cfg: BinConfig, _p: dict[str, Any], _s: EventSink) -> ActionResult:
        data = config_check(cfg)
        return ActionResult(bool(data["valid"]), 0 if data["valid"] else 1, "bin.config.check", data)
