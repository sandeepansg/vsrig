# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.7+20261211
"""CLI adapter for streamlined ZeroTier management."""

from __future__ import annotations

import dataclasses
import json
import sys
from pathlib import Path
from typing import Any

from vsrig_net.api import NetActionBus
from vsrig_net.core.config import mask_zt_id
from vsrig_net.core.models import NetError
from vsrig_net.term.sink import TerminalEventSink

_TOP_HELP = """Usage:
  vsrig net [-h|-V] <command> [options] [operand...]

Commands:
  status   [--reveal]          Daemon, networks, and firewall status
  up       [-n] [-q] [16HEX..] Start daemon, join IDs, open port 42420
  down     [-n] [-q] <16HEX>   Leave network
  proof                        Latest report

Exit codes: 0 ok, 1 error, 2 usage. Run 'vsrig net <command> --help' for options.
"""

_VERB_HELP = {
    "version": "Usage: vsrig net version [-j|--json]\n",
    "status": "Usage: vsrig net status [-j|--json] [--reveal]\n",
    "up": "Usage: vsrig net up [-j|--json] [-q|--quiet] [-n|--dry-run] [--] [16HEX...]\n",
    "down": "Usage: vsrig net down [-j|--json] [-q|--quiet] [-n|--dry-run] [--] <16HEX>\n",
    "proof": "Usage: vsrig net proof [-j|--json]\n",
}


def _to_jsonable(obj: Any, *, reveal: bool = False) -> Any:
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return _to_jsonable(dataclasses.asdict(obj), reveal=reveal)
    if isinstance(obj, Path):
        return str(obj)
    if isinstance(obj, (list, tuple)):
        return [_to_jsonable(x, reveal=reveal) for x in obj]
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            if ks in {"joined_networks", "networks_changed"} and isinstance(v, (list, tuple)):
                out[ks] = [mask_zt_id(str(x), reveal=reveal) for x in v]
            else:
                out[ks] = _to_jsonable(v, reveal=reveal)
        return out
    return obj


def _parse_posix(
    verb: str,
    tokens: list[str],
    *,
    bool_flags: dict[str, str],
    val_flags: dict[str, str],
    min_operands: int = 0,
    max_operands: int | None = 0,
) -> tuple[dict[str, Any], list[str], bool]:
    opts: dict[str, Any] = {k: False for k in set(bool_flags.values())}
    operands: list[str] = []
    parsing_opts = True
    seen_delim = False
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if parsing_opts:
            if tok in {"-h", "--help"}:
                return (opts, operands, True)
            if tok == "--":
                parsing_opts = False
                seen_delim = True
                i += 1
                continue
            if tok.startswith("--"):
                if "=" in tok:
                    opt_name, opt_val = tok.split("=", 1)
                    if opt_name in val_flags:
                        opts[val_flags[opt_name]] = opt_val
                        i += 1
                        continue
                    if opt_name in bool_flags:
                        raise NetError(f"Option '{opt_name}' does not take a value for '{verb}'.", exit_code=2)
                    raise NetError(f"Unknown option '{opt_name}' for '{verb}'.", exit_code=2)
                if tok in bool_flags:
                    opts[bool_flags[tok]] = True
                    i += 1
                    continue
                if tok in val_flags:
                    if i + 1 >= len(tokens):
                        raise NetError(f"Option '{tok}' requires a value for '{verb}'.", exit_code=2)
                    opts[val_flags[tok]] = tokens[i + 1]
                    i += 2
                    continue
                raise NetError(f"Unknown option '{tok}' for '{verb}'.", exit_code=2)
            if tok.startswith("-") and tok != "-":
                chars = tok[1:]
                j = 0
                while j < len(chars):
                    sf = "-" + chars[j]
                    if sf == "-h":
                        return (opts, operands, True)
                    if sf in bool_flags:
                        opts[bool_flags[sf]] = True
                        j += 1
                        continue
                    if sf in val_flags:
                        rest_arg = chars[j + 1 :]
                        if rest_arg:
                            opts[val_flags[sf]] = rest_arg
                        else:
                            if i + 1 >= len(tokens):
                                raise NetError(f"Option '{sf}' requires a value for '{verb}'.", exit_code=2)
                            i += 1
                            opts[val_flags[sf]] = tokens[i]
                        break
                    raise NetError(f"Unknown option '{sf}' for '{verb}'.", exit_code=2)
                i += 1
                continue
            parsing_opts = False
        elif not seen_delim and tok.startswith("-") and tok != "-":
            raise NetError(f"Options must precede operands: '{tok}'.", exit_code=2)
        operands.append(tok)
        i += 1

    if len(operands) < min_operands or (max_operands is not None and len(operands) > max_operands):
        if max_operands == 0:
            raise NetError(f"'{verb}' takes no positional operands (got {len(operands)}).", exit_code=2)
        raise NetError(f"Invalid operand count for '{verb}' (got {len(operands)}).", exit_code=2)
    return (opts, operands, False)


def _short_usage() -> str:
    return "Usage: vsrig net [-h|--help] [-V|--version] [-c <path>] <command> [options] [operand...]\n"


def main(argv: list[str] | None = None) -> int:
    tokens = list(sys.argv[1:] if argv is None else argv)
    cfg_path: Path | None = None
    as_json = False
    try:
        i = 0
        while i < len(tokens):
            tok = tokens[i]
            if tok == "--":
                i += 1
                break
            if tok.startswith("--config="):
                cfg_path = Path(tok.split("=", 1)[1]); i += 1; continue
            if tok.startswith("-c") and len(tok) > 2:
                cfg_path = Path(tok[2:]); i += 1; continue
            if tok in {"-h", "--help"}:
                sys.stdout.write(_TOP_HELP)
                return 0
            if tok in {"-V", "--version"}:
                d = NetActionBus(config_path=cfg_path).dispatch("net.version").data
                sys.stdout.write(f"{d['app']} {d['version']}\n{d['copyright']} ({d['license']} License)\n")
                return 0
            if tok in {"-c", "--config"}:
                if i + 1 >= len(tokens):
                    raise NetError("Option '--config' requires a file path.", exit_code=2)
                cfg_path = Path(tokens[i + 1]); i += 2; continue
            if tok.startswith("-"):
                raise NetError(f"Unknown global option '{tok}'.", exit_code=2)
            break

        bus = NetActionBus(config_path=cfg_path)
        if i >= len(tokens):
            sys.stderr.write(_short_usage())
            return 2

        verb = tokens[i]
        rest = tokens[i + 1 :]
        if verb not in _VERB_HELP:
            raise NetError(f"Unknown command '{verb}'. Run 'vsrig net --help'.", exit_code=2)

        if verb == "version":
            o, _, h = _parse_posix(verb, rest, bool_flags={"-j": "json", "--json": "json"}, val_flags={})
            if h:
                sys.stdout.write(_VERB_HELP[verb]); return 0
            as_json = bool(o["json"])
            res = bus.dispatch("net.version")
            if as_json:
                sys.stdout.write(json.dumps(res.data, indent=2) + "\n")
            else:
                d = res.data
                sys.stdout.write(f"{d['app']} {d['version']}\n{d['copyright']} ({d['license']} License)\n")
            return res.exit_code

        if verb == "status":
            o, _, h = _parse_posix(verb, rest, bool_flags={"-j": "json", "--json": "json", "--reveal": "reveal"}, val_flags={})
            if h:
                sys.stdout.write(_VERB_HELP[verb]); return 0
            as_json = bool(o["json"])
            rev = bool(o["reveal"])
            res = bus.dispatch("net.status", {"reveal": rev})
            if as_json:
                sys.stdout.write(json.dumps(_to_jsonable(res.data, reveal=rev), indent=2) + "\n")
            else:
                w = res.data["witness"]
                st = "running" if w.daemon_active else ("stopped" if w.cli_installed else "missing")
                j_ids = [mask_zt_id(x, reveal=rev) for x in w.joined_networks]
                j_lbl = f" [{', '.join(j_ids)}]" if j_ids else ""
                sys.stdout.write(
                    f"ZeroTier : {st} ({len(j_ids)} joined{j_lbl})\n"
                    f"Firewall : {w.firewall_backend} (port {w.port} TCP/UDP on {w.interface_glob})\n"
                )
                for adv in w.advisories:
                    sys.stdout.write(f"Note     : {adv}\n")
            return res.exit_code

        if verb == "up":
            o, ops, h = _parse_posix(
                verb, rest,
                bool_flags={"-j": "json", "--json": "json", "-q": "quiet", "--quiet": "quiet", "-n": "dry_run", "--dry-run": "dry_run"},
                val_flags={},
                min_operands=0, max_operands=None,
            )
            if h:
                sys.stdout.write(_VERB_HELP[verb]); return 0
            as_json = bool(o["json"])
            sink = TerminalEventSink(as_json=as_json, quiet=bool(o["quiet"]))
            res = bus.dispatch("net.up", {"ids": ops, "dry_run": bool(o["dry_run"])}, sink=sink)
            if as_json:
                sys.stdout.write(json.dumps(_to_jsonable(res.data, reveal=False), indent=2) + "\n")
            else:
                r = res.data
                tag = " (dry-run)" if r.dry_run else ""
                sys.stdout.write(
                    f"ZeroTier up{tag}: daemon_started={r.daemon_started}, networks_joined={len(r.networks_changed)}, firewall_rules={r.firewall_rules_applied}\n"
                )
            return res.exit_code

        if verb == "down":
            o, ops, h = _parse_posix(
                verb, rest,
                bool_flags={"-j": "json", "--json": "json", "-q": "quiet", "--quiet": "quiet", "-n": "dry_run", "--dry-run": "dry_run"},
                val_flags={},
                min_operands=1, max_operands=1,
            )
            if h:
                sys.stdout.write(_VERB_HELP[verb]); return 0
            as_json = bool(o["json"])
            sink = TerminalEventSink(as_json=as_json, quiet=bool(o["quiet"]))
            res = bus.dispatch("net.down", {"id": ops[0], "dry_run": bool(o["dry_run"])}, sink=sink)
            if as_json:
                sys.stdout.write(json.dumps(_to_jsonable(res.data, reveal=False), indent=2) + "\n")
            else:
                r = res.data
                tag = " (dry-run)" if r.dry_run else ""
                sys.stdout.write(f"ZeroTier down{tag}: left={len(r.networks_changed)}\n")
            return res.exit_code

        if verb == "proof":
            o, _, h = _parse_posix(verb, rest, bool_flags={"-j": "json", "--json": "json"}, val_flags={})
            if h:
                sys.stdout.write(_VERB_HELP[verb]); return 0
            as_json = bool(o["json"])
            res = bus.dispatch("net.proof")
            if as_json:
                sys.stdout.write(json.dumps(res.data, indent=2) + "\n")
            else:
                sys.stdout.write(res.data["proof_toml"])
            return res.exit_code

        return 2
    except NetError as exc:
        if as_json:
            sys.stderr.write(json.dumps({"error": exc.message, "exit_code": exc.exit_code}) + "\n")
        else:
            sys.stderr.write(f"ERROR: {exc.message}\n")
        return exc.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
