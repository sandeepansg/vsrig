# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.6+20261211
"""Action registry and NetActionBus facade."""

from __future__ import annotations

import time
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from vsrig_net.core.config import NetConfig, load_net_config
from vsrig_net.core.manager import down_network, up_network
from vsrig_net.core.models import EventSink, NetError, NetMetrics, NullEventSink
from vsrig_net.core.probe import probe_network
from vsrig_net.core.proof import emit_net_proof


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


class NetActionBus:
    def __init__(self, *, config_path: Path | None = None, repo_root: Path | None = None) -> None:
        self._config_path = config_path
        self._repo_root = repo_root
        cfg = self.config()
        self._specs = load_actions(cfg.repo_root)
        self._handlers: dict[str, Callable[[NetConfig, dict[str, Any], EventSink], ActionResult]] = {
            "net.version": self._h_version,
            "net.status": self._h_status,
            "net.up": self._h_up,
            "net.down": self._h_down,
            "net.proof": self._h_proof,
        }

    def config(self) -> NetConfig:
        return load_net_config(config_override=self._config_path, repo_root=self._repo_root)

    def actions(self) -> tuple[ActionSpec, ...]:
        return self._specs

    def supported_actions(self) -> frozenset[str]:
        return frozenset(self._handlers.keys())

    def dispatch(self, action_id: str, params: dict[str, Any] | None = None, *, sink: EventSink | None = None) -> ActionResult:
        if action_id not in self._handlers:
            raise NetError(f"Unknown action '{action_id}'.", exit_code=2)
        return self._handlers[action_id](self.config(), dict(params or {}), sink or NullEventSink())

    def _h_version(self, cfg: NetConfig, _p: dict[str, Any], _s: EventSink) -> ActionResult:
        return ActionResult(
            True,
            0,
            "net.version",
            {
                "app": cfg.app_name,
                "title": cfg.title,
                "version": cfg.version,
                "author": cfg.author,
                "copyright": cfg.copyright_notice(),
                "license": cfg.license_id,
            },
        )

    def _h_status(self, cfg: NetConfig, _p: dict[str, Any], _s: EventSink) -> ActionResult:
        t0 = time.monotonic()
        w = probe_network(cfg)
        proof = emit_net_proof(cfg, "status", w, NetMetrics(), t0)
        return ActionResult(True, 0, "net.status", {"witness": w, "proof": str(proof)}, proof)

    def _h_up(self, cfg: NetConfig, p: dict[str, Any], s: EventSink) -> ActionResult:
        ids = [str(x) for x in p.get("ids", [])]
        res = up_network(cfg, ids=ids, dry_run=bool(p.get("dry_run", False)), sink=s)
        return ActionResult(True, 0, "net.up", res, res.proof_path)

    def _h_down(self, cfg: NetConfig, p: dict[str, Any], s: EventSink) -> ActionResult:
        res = down_network(cfg, str(p.get("id") or ""), dry_run=bool(p.get("dry_run", False)), sink=s)
        return ActionResult(True, 0, "net.down", res, res.proof_path)

    def _h_proof(self, cfg: NetConfig, _p: dict[str, Any], _s: EventSink) -> ActionResult:
        latest = cfg.state_dir / "latest.vsp1.toml"
        if not latest.is_file():
            raise NetError("No VSP1 proof recorded yet; run 'vsrig net status' or 'vsrig net up'.", exit_code=1)
        return ActionResult(True, 0, "net.proof", {"proof_path": str(latest.resolve()), "proof_toml": latest.read_text(encoding="ascii")}, latest)
