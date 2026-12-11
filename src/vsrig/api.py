# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.4+20261211
"""Action registry and ActionBus facade ."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from vsrig.core.config import (
    RuntimeConfig,
    config_check,
    config_get,
    config_set,
    config_unset,
    load_config,
)
from vsrig.core.harmony import harmony_restore, harmony_status, harmony_sync
from vsrig.core.install import (
    clean,
    execute_run_action,
    list_releases,
    remove_version,
    repair,
    switch_version,
    sync,
)
from vsrig.core.models import EventSink, NullEventSink, RunMetrics, VsRigError
from vsrig.core.probe import probe_host
from vsrig.core.proof import emit_vsp1_proof, snapshot_mounts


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
    meta: dict[str, Any] = field(default_factory=dict)


def load_actions(repo_root: Path) -> tuple[ActionSpec, ...]:
    doc = tomllib.loads((repo_root / "data" / "actions.toml").read_text(encoding="ascii"))
    specs: list[ActionSpec] = []
    for raw in doc.get("actions", []):
        ps = tuple(
            ParamSpec(
                name=str(p["name"]),
                kind=str(p["kind"]),
                required=bool(p.get("required", False)),
                default=p.get("default"),
                choices=tuple(str(c) for c in p.get("choices", [])),
            )
            for p in raw.get("params", [])
        )
        specs.append(
            ActionSpec(
                id=str(raw["id"]),
                cli=str(raw["cli"]),
                category=str(raw.get("category", "lifecycle")),
                summary=str(raw["summary"]),
                roles=tuple(str(r) for r in raw.get("roles", ["client", "server"])),
                mutates=bool(raw.get("mutates", False)),
                needs_root=str(raw.get("needs_root", "never")),
                params=ps,
                cli_only=bool(raw.get("cli_only", False)),
            )
        )
    return tuple(specs)


class ActionBus:
    """Unified Core action dispatcher."""

    def __init__(
        self,
        *,
        role: str | None = None,
        config_path: Path | None = None,
        repo_root: Path | None = None,
    ) -> None:
        self._role = role
        self._config_path = config_path
        self._repo_root = repo_root
        cfg = self.config()
        self._specs = load_actions(cfg.repo_root)
        self._spec_map = {s.id: s for s in self._specs}
        self._handlers: dict[str, Callable[[RuntimeConfig, dict[str, Any], EventSink], ActionResult]] = {
            "core.version": self._h_version,
            "core.status": self._h_status,
            "core.proof": self._h_proof,
            "release.list": self._h_list,
            "core.sync": self._h_sync,
            "core.repair": self._h_repair,
            "core.clean": self._h_clean,
            "release.use": self._h_use,
            "release.remove": self._h_remove,
            "client.launch": self._h_launch,
            "server.start": self._h_srv("start"),
            "server.stop": self._h_srv("stop"),
            "server.restart": self._h_srv("restart"),
            "server.console": self._h_srv("console"),
            "server.unit": self._h_srv("unit"),
            "config.ls": self._h_cfg_ls,
            "config.get": self._h_cfg_get,
            "config.set": self._h_cfg_set,
            "config.unset": self._h_cfg_unset,
            "config.check": self._h_cfg_check,
            "harmony.status": self._h_harm_status,
            "harmony.sync": self._h_harm_sync,
            "harmony.restore": self._h_harm_restore,
        }

    def config(self) -> RuntimeConfig:
        return load_config(role_override=self._role, config_override=self._config_path, repo_root=self._repo_root)

    def actions(self) -> tuple[ActionSpec, ...]:
        return self._specs

    def supported_actions(self) -> frozenset[str]:
        return frozenset(self._handlers.keys())

    def dispatch(
        self,
        action_id: str,
        params: dict[str, Any] | None = None,
        *,
        sink: EventSink | None = None,
    ) -> ActionResult:
        if action_id not in self._handlers or action_id not in self._spec_map:
            raise VsRigError(f"Unknown action '{action_id}'.", exit_code=2)
        cfg = self.config()
        spec = self._spec_map[action_id]
        if cfg.role not in spec.roles:
            raise VsRigError(
                f"Action '{spec.cli}' is valid for role(s) {','.join(spec.roles)} only (active role: {cfg.role}).",
                exit_code=2,
            )
        return self._handlers[action_id](cfg, dict(params or {}), sink or NullEventSink())

    def _h_version(self, cfg: RuntimeConfig, _p: dict[str, Any], _s: EventSink) -> ActionResult:
        return ActionResult(
            True,
            0,
            "core.version",
            {"app": cfg.app_name, "title": cfg.title, "version": cfg.version, "author": cfg.author, "copyright": cfg.copyright_notice(), "license": cfg.license_id},
        )

    def _h_status(self, cfg: RuntimeConfig, _p: dict[str, Any], _s: EventSink) -> ActionResult:
        t0, m0 = snapshot_mounts((cfg.repo_root, cfg.config_dir, cfg.data_dir, cfg.cache_dir, cfg.state_dir))
        w = probe_host(cfg)
        proof = emit_vsp1_proof(
            cfg, "status", w, RunMetrics(), t0, m0, target_version=w.active_version, channel=str(cfg.data["release"]["channel"])
        )
        return ActionResult(w.eligible, 0 if w.eligible else 1, "core.status", {"witness": w, "proof": str(proof)}, proof)

    def _h_proof(self, cfg: RuntimeConfig, _p: dict[str, Any], _s: EventSink) -> ActionResult:
        latest = cfg.state_dir / "latest.vsp1.toml"
        if not latest.is_file():
            raise VsRigError("No VSP1 proof recorded yet; run 'vsrig status' or 'vsrig sync'.", exit_code=1)
        return ActionResult(True, 0, "core.proof", {"proof_path": str(latest.resolve()), "proof_toml": latest.read_text(encoding="ascii")}, latest)

    def _h_list(self, cfg: RuntimeConfig, p: dict[str, Any], _s: EventSink) -> ActionResult:
        data = list_releases(
            cfg,
            remote=bool(p.get("remote", False)),
            channel=p.get("channel") or None,
            limit=int(p.get("limit", 10)),
            offline=bool(p.get("offline", False)),
        )
        return ActionResult(True, 0, "release.list", data)

    def _h_sync(self, cfg: RuntimeConfig, p: dict[str, Any], s: EventSink) -> ActionResult:
        res = sync(
            cfg,
            version=p.get("ver") or None,
            channel=p.get("channel") or None,
            dry_run=bool(p.get("dry_run", False)),
            offline=bool(p.get("offline", False)),
            refresh_launcher=bool(p.get("refresh_launcher", False)),
            sink=s,
        )
        return ActionResult(True, 0, "core.sync", res, res.proof_path)

    def _h_repair(self, cfg: RuntimeConfig, p: dict[str, Any], s: EventSink) -> ActionResult:
        data = repair(
            cfg,
            version=p.get("ver") or None,
            channel=p.get("channel") or None,
            dry_run=bool(p.get("dry_run", False)),
            offline=bool(p.get("offline", False)),
            sink=s,
        )
        return ActionResult(True, 0, "core.repair", data, Path(str(data["proof_path"])))

    def _h_clean(self, cfg: RuntimeConfig, p: dict[str, Any], s: EventSink) -> ActionResult:
        data = clean(
            cfg,
            cache=bool(p.get("cache", False)),
            versions=bool(p.get("versions", False)),
            dotnet=bool(p.get("dotnet", False)),
            proofs=bool(p.get("proofs", False)),
            all_scopes=bool(p.get("all_scopes", False)),
            confirm=bool(p.get("confirm", False)),
            dry_run=bool(p.get("dry_run", False)),
            sink=s,
        )
        return ActionResult(True, 0, "core.clean", data, Path(str(data["proof_path"])))

    def _h_use(self, cfg: RuntimeConfig, p: dict[str, Any], _s: EventSink) -> ActionResult:
        ver = str(p.get("ver") or "").strip()
        if not ver:
            raise VsRigError("Missing required operand <ver>.", exit_code=2)
        target = switch_version(cfg, ver, RunMetrics())
        return ActionResult(True, 0, "release.use", {"role": cfg.role, "active_version": ver, "path": str(target)})

    def _h_remove(self, cfg: RuntimeConfig, p: dict[str, Any], _s: EventSink) -> ActionResult:
        if not p.get("confirm"):
            raise VsRigError("remove requires --confirm.", exit_code=2)
        ver = str(p.get("ver") or "").strip()
        if not ver:
            raise VsRigError("Missing required operand <ver>.", exit_code=2)
        remove_version(cfg, ver, RunMetrics())
        return ActionResult(True, 0, "release.remove", {"role": cfg.role, "removed_version": ver})

    def _h_launch(self, cfg: RuntimeConfig, p: dict[str, Any], _s: EventSink) -> ActionResult:
        data = execute_run_action(cfg, action="start", ver=p.get("ver") or None)
        return ActionResult(True, 0, "client.launch", data)

    def _h_srv(self, action_name: str) -> Callable[[RuntimeConfig, dict[str, Any], EventSink], ActionResult]:
        def _fn(cfg: RuntimeConfig, _p: dict[str, Any], _s: EventSink) -> ActionResult:
            data = execute_run_action(cfg, action=action_name)
            return ActionResult(True, 0, f"server.{action_name}", data)
        return _fn

    def _h_cfg_ls(self, cfg: RuntimeConfig, _p: dict[str, Any], _s: EventSink) -> ActionResult:
        return ActionResult(True, 0, "config.ls", config_get(cfg, ""))

    def _h_cfg_get(self, cfg: RuntimeConfig, p: dict[str, Any], _s: EventSink) -> ActionResult:
        key = str(p.get("key") or "").strip()
        if not key:
            raise VsRigError("Missing required operand <section.key>.", exit_code=2)
        return ActionResult(True, 0, "config.get", config_get(cfg, key))

    def _h_cfg_set(self, cfg: RuntimeConfig, p: dict[str, Any], _s: EventSink) -> ActionResult:
        key = str(p.get("key") or "").strip()
        val = str(p.get("value") if p.get("value") is not None else "")
        if not key:
            raise VsRigError("Missing required operand <section.key>.", exit_code=2)
        return ActionResult(True, 0, "config.set", config_set(cfg, key, val))

    def _h_cfg_unset(self, cfg: RuntimeConfig, p: dict[str, Any], _s: EventSink) -> ActionResult:
        key = str(p.get("key") or "").strip()
        if not key:
            raise VsRigError("Missing required operand <section.key>.", exit_code=2)
        return ActionResult(True, 0, "config.unset", config_unset(cfg, key))

    def _h_cfg_check(self, cfg: RuntimeConfig, _p: dict[str, Any], _s: EventSink) -> ActionResult:
        data = config_check(cfg)
        return ActionResult(bool(data["valid"]), 0 if data["valid"] else 1, "config.check", data)

    def _h_harm_status(self, cfg: RuntimeConfig, p: dict[str, Any], _s: EventSink) -> ActionResult:
        return ActionResult(True, 0, "harmony.status", harmony_status(cfg, version=p.get("ver") or None, offline=bool(p.get("offline", False))))

    def _h_harm_sync(self, cfg: RuntimeConfig, p: dict[str, Any], s: EventSink) -> ActionResult:
        data = harmony_sync(
            cfg,
            vs_version=p.get("ver") or None,
            flavor=p.get("flavor") or None,
            policy=p.get("policy") or None,
            harmony_version=p.get("harmony_ver") or None,
            dry_run=bool(p.get("dry_run", False)),
            offline=bool(p.get("offline", False)),
            sink=s,
        )
        return ActionResult(True, 0, "harmony.sync", data, Path(str(data["proof_path"])))

    def _h_harm_restore(self, cfg: RuntimeConfig, p: dict[str, Any], s: EventSink) -> ActionResult:
        data = harmony_restore(
            cfg,
            version=p.get("ver") or None,
            dry_run=bool(p.get("dry_run", False)),
            sink=s,
        )
        return ActionResult(True, 0, "harmony.restore", data, Path(str(data["proof_path"])))
