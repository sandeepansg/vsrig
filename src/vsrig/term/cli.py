# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.5+20261211
"""CLI adapter delegating through ActionBus."""

from __future__ import annotations

import dataclasses
import importlib
import json
import os
import sys
from pathlib import Path
from typing import Any

from vsrig.addons import discover_addons
from vsrig.api import ActionBus
from vsrig.core.models import VsRigError
from vsrig.term.sink import TerminalEventSink

_TOP_HELP_HEAD = """Usage:
  vsrig [-h|--help] [-V|--version]
  vsrig [-r|--role client|server] [-c|--config <path>] [--tui [--theme <name>] | --cli]
  vsrig [-r|--role client|server] [-c|--config <path>] <command> [options] [operand...]

Global options:
  -r, --role <client|server>   Select deployment role
  -c, --config <path>          Explicit config file
  --tui                        Open interactive terminal UI
  --cli                        Use non-interactive CLI mode
  --theme <name>               UI theme (auto|cua|dark|light|mono-dark|mono-light)
  -h, --help                   Show help and exit
  -V, --version                Show version and exit

Commands:
  status                       Host and game status
  sync                         Install or update
  repair                       Reinstall from cache
  clean                        Clean managed files
  list                         List local or remote releases
  use      <ver>               Switch active installed version
  remove   --confirm <ver>     Remove an inactive version
  launch                       Launch desktop client (client role)
  start|stop|restart|console   Control headless server (server role)
  unit                         Write systemd --user unit (server role)
  proof                        Print latest verification report

Management:
  harmony  <command>           Manage 0Harmony.dll
  config   <command>           Manage configuration
"""

_TOP_HELP_FOOT = """
Exit codes: 0 ok, 1 error, 2 usage.
Run 'vsrig <command> --help' for options.
"""

_VERB_HELP = {
    "version": "Usage: vsrig version [-j|--json]\n",
    "status": "Usage: vsrig [-r client|server] status [-j|--json]\n",
    "proof": "Usage: vsrig [-r client|server] proof [-j|--json]\n",
    "list": "Usage: vsrig [-r client|server] list [-j|--json] [--remote] [--channel stable|unstable] [-l|--limit <n>] [--offline]\n",
    "sync": "Usage: vsrig [-r client|server] sync [-j|--json] [-q|--quiet] [-n|--dry-run] [--ver <ver>] [--channel stable|unstable] [--offline] [--refresh-launcher]\n",
    "repair": "Usage: vsrig [-r client|server] repair [-j|--json] [-q|--quiet] [-n|--dry-run] [--ver <ver>] [--offline]\n",
    "clean": "Usage: vsrig [-r client|server] clean [-j|--json] [-n|--dry-run] [--confirm] [--cache] [--versions] [--dotnet] [--proofs] [--all]\n",
    "use": "Usage: vsrig [-r client|server] use [-j|--json] [--] <ver>\n",
    "remove": "Usage: vsrig [-r client|server] remove [-j|--json] --confirm [--] <ver>\n",
    "launch": "Usage: vsrig launch [-j|--json] [--ver <ver>]\n",
    "start": "Usage: vsrig -r server start [-j|--json]\n",
    "stop": "Usage: vsrig -r server stop [-j|--json]\n",
    "restart": "Usage: vsrig -r server restart [-j|--json]\n",
    "console": "Usage: vsrig -r server console [-j|--json]\n",
    "unit": "Usage: vsrig -r server unit [-j|--json]\n",
    "harmony": (
        "Usage:\n"
        "  vsrig [-r client|server] harmony status [-j|--json] [--offline] [--ver <vs-ver>]\n"
        "  vsrig [-r client|server] harmony sync [-j|--json] [-q|--quiet] [-n|--dry-run] "
        "[--flavor fat|thin] [--policy stock|minor-latest|pinned] [--harmony-ver <v>] [--ver <vs-ver>] [--offline]\n"
        "  vsrig [-r client|server] harmony restore [-j|--json] [-n|--dry-run] [--ver <vs-ver>]\n"
    ),
    "config": (
        "Usage:\n"
        "  vsrig config ls [-j|--json]\n"
        "  vsrig config get [-j|--json] [--] <section.key>\n"
        "  vsrig config set [-j|--json] [--] <section.key> <value>\n"
        "  vsrig config unset [-j|--json] [--] <section.key>\n"
        "  vsrig config check [-j|--json]\n"
    ),
}

CLI_VERBS = frozenset(_VERB_HELP.keys())


def _to_jsonable(obj: Any) -> Any:
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {k: _to_jsonable(v) for k, v in dataclasses.asdict(obj).items()}
    if isinstance(obj, Path):
        return str(obj)
    if isinstance(obj, (list, tuple)):
        return [_to_jsonable(x) for x in obj]
    if isinstance(obj, dict):
        return {str(k): _to_jsonable(v) for k, v in obj.items()}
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
    """IEEE Std 1003.1-2024 Sec 12.2 parser: clusters (-qn), --k=v, -kVal, --, options-before-operands."""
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
                        raise VsRigError(f"Option '{opt_name}' does not take a value for '{verb}'.", exit_code=2)
                    raise VsRigError(f"Unknown option '{opt_name}' for '{verb}'.", exit_code=2)
                if tok in bool_flags:
                    opts[bool_flags[tok]] = True
                    i += 1
                    continue
                if tok in val_flags:
                    if i + 1 >= len(tokens):
                        raise VsRigError(f"Option '{tok}' requires a value for '{verb}'.", exit_code=2)
                    opts[val_flags[tok]] = tokens[i + 1]
                    i += 2
                    continue
                raise VsRigError(f"Unknown option '{tok}' for '{verb}'.", exit_code=2)
            if tok.startswith("-") and tok != "-":
                # POSIX Guidelines 5 & 6: clustered short flags (-qn) and attached short args (-l5)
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
                                raise VsRigError(f"Option '{sf}' requires a value for '{verb}'.", exit_code=2)
                            i += 1
                            opts[val_flags[sf]] = tokens[i]
                        break
                    raise VsRigError(f"Unknown option '{sf}' for '{verb}'.", exit_code=2)
                i += 1
                continue
            parsing_opts = False
        elif not seen_delim and tok.startswith("-") and tok != "-":
            raise VsRigError(f"Options must precede operands: '{tok}'.", exit_code=2)
        operands.append(tok)
        i += 1

    if len(operands) < min_operands or (max_operands is not None and len(operands) > max_operands):
        if max_operands == 0:
            raise VsRigError(f"'{verb}' takes no positional operands (got {len(operands)}).", exit_code=2)
        raise VsRigError(f"Invalid operand count for '{verb}' (got {len(operands)}).", exit_code=2)
    return (opts, operands, False)

_parse_verb_args = _parse_posix


def _load_tui() -> Any | None:
    try:
        return importlib.import_module("vsrig.tui.app")
    except ImportError:
        return None


def _short_usage() -> str:
    return "Usage: vsrig [-h|--help] [-V|--version] [-r client|server] [--tui|--cli] <command> [options] [operand...]\n"


def _render_top_help(cfg: Any) -> str:
    extra_lines: list[str] = []
    for ns, desc in sorted(discover_addons(cfg).items()):
        extra_lines.append(f"  {ns:<8} {desc.usage_hint:<19} {desc.summary}")
    extra = ("\n".join(extra_lines) + "\n") if extra_lines else ""
    return _TOP_HELP_HEAD + extra + _TOP_HELP_FOOT


def main(argv: list[str] | None = None) -> int:
    tokens = list(sys.argv[1:] if argv is None else argv)
    role: str | None = None
    cfg_path: Path | None = None
    want_tui = False
    force_cli = False
    theme_opt: str | None = None
    as_json = False

    try:
        i = 0
        while i < len(tokens):
            tok = tokens[i]
            if tok == "--":
                i += 1
                break
            if tok.startswith("--role="):
                role = tok.split("=", 1)[1]
                i += 1
                continue
            if tok.startswith("-r") and len(tok) > 2:
                role = tok[2:]
                i += 1
                continue
            if tok.startswith("--config="):
                cfg_path = Path(tok.split("=", 1)[1])
                i += 1
                continue
            if tok.startswith("-c") and len(tok) > 2:
                cfg_path = Path(tok[2:])
                i += 1
                continue
            if tok.startswith("--theme="):
                theme_opt = tok.split("=", 1)[1]
                i += 1
                continue
            if tok in {"-h", "--help"}:
                cfg = ActionBus(role=role, config_path=cfg_path).config()
                sys.stdout.write(_render_top_help(cfg))
                return 0
            if tok in {"-V", "--version"}:
                d = ActionBus(role=role, config_path=cfg_path).dispatch("core.version").data
                sys.stdout.write(f"{d['app']} {d['version']}\n{d['copyright']} ({d['license']} License)\n")
                return 0
            if tok in {"-r", "--role"}:
                if i + 1 >= len(tokens):
                    raise VsRigError("Option '--role' requires 'client' or 'server'.", exit_code=2)
                role = tokens[i + 1]
                i += 2
                continue
            if tok in {"-c", "--config"}:
                if i + 1 >= len(tokens):
                    raise VsRigError("Option '--config' requires a file path.", exit_code=2)
                cfg_path = Path(tokens[i + 1])
                i += 2
                continue
            if tok == "--tui":
                want_tui = True
                i += 1
                continue
            if tok == "--cli":
                force_cli = True
                i += 1
                continue
            if tok == "--theme":
                if i + 1 >= len(tokens):
                    raise VsRigError("Option '--theme' requires a theme name.", exit_code=2)
                theme_opt = tokens[i + 1]
                i += 2
                continue
            if tok.startswith("-"):
                raise VsRigError(f"Unknown global option '{tok}'. Place command options after <command>.", exit_code=2)
            break

        if want_tui and force_cli:
            raise VsRigError("Options '--tui' and '--cli' are mutually exclusive.", exit_code=2)

        bus = ActionBus(role=role, config_path=cfg_path)

        if i >= len(tokens):
            if want_tui:
                tui_mod = _load_tui()
                if tui_mod is None:
                    raise VsRigError("Interactive UI is not available; use CLI commands (run 'vsrig --help').", exit_code=1)
                return int(
                    tui_mod.run_tui(
                        lambda r: ActionBus(role=r, config_path=cfg_path),
                        initial_role=role,
                        theme=theme_opt or bus.config().ui_theme,
                        supports_role_toggle=True,
                        suspend_for_priv=False,
                    )
                )
            if force_cli:
                sys.stdout.write(_render_top_help(bus.config()))
                return 0
            cfg = bus.config()
            if cfg.default_ui_mode != "cli":
                tui_mod = _load_tui()
                if tui_mod is not None and sys.stdin.isatty() and sys.stdout.isatty():
                    return int(
                        tui_mod.run_tui(
                            lambda r: ActionBus(role=r, config_path=cfg_path),
                            initial_role=role,
                            theme=theme_opt or cfg.ui_theme,
                            supports_role_toggle=True,
                            suspend_for_priv=False,
                        )
                    )
                sys.stderr.write("INFO: Interactive UI unavailable; falling back to CLI.\n" + _short_usage())
                return 2
            sys.stderr.write(_short_usage())
            return 2

        if want_tui or theme_opt is not None:
            raise VsRigError("Options '--tui' and '--theme' cannot be combined with a command.", exit_code=2)

        verb = tokens[i]
        rest = tokens[i + 1 :]
        if verb not in CLI_VERBS:
            mods = discover_addons(bus.config())
            if verb in mods:
                return int(mods[verb].cli_main(rest))
            raise VsRigError(f"Unknown command '{verb}'. Run 'vsrig --help'.", exit_code=2)

        if verb == "version":
            o, _ops, h = _parse_verb_args(verb, rest, bool_flags={"-j": "json", "--json": "json"}, val_flags={})
            if h:
                sys.stdout.write(_VERB_HELP[verb]); return 0
            as_json = bool(o["json"])
            res = bus.dispatch("core.version")
            if as_json:
                sys.stdout.write(json.dumps(res.data, indent=2) + "\n")
            else:
                d = res.data
                sys.stdout.write(f"{d['app']} {d['version']}\n{d['copyright']} ({d['license']} License)\n")
            return res.exit_code

        if verb == "status":
            o, _ops, h = _parse_verb_args(verb, rest, bool_flags={"-j": "json", "--json": "json"}, val_flags={})
            if h:
                sys.stdout.write(_VERB_HELP[verb]); return 0
            as_json = bool(o["json"])
            res = bus.dispatch("core.status")
            if as_json:
                sys.stdout.write(json.dumps(_to_jsonable(res.data), indent=2) + "\n")
            else:
                w = res.data["witness"]
                state = "OK" if w.eligible else "BLOCKED"
                rt = ",".join(w.dotnet_runtimes) or "none"
                inst = ",".join(w.installed_versions) or "none"
                sys.stdout.write(
                    f"Role    : {w.role} ({w.os_name} {w.arch})\n"
                    f"Game    : {w.active_version} (installed: {inst})\n"
                    f"Runtime : .NET {rt} ({w.dotnet_source})\n"
                    f"Host    : {state} ({w.free_mib} MiB free, firewall: {w.firewall_backend})\n"
                )
                if w.missing_sonames:
                    sys.stdout.write(f"Missing : {', '.join(w.missing_sonames)}\n")
                for adv in w.advisories:
                    sys.stdout.write(f"Note    : {adv}\n")
            return res.exit_code

        if verb == "proof":
            o, _ops, h = _parse_verb_args(verb, rest, bool_flags={"-j": "json", "--json": "json"}, val_flags={})
            if h:
                sys.stdout.write(_VERB_HELP[verb]); return 0
            as_json = bool(o["json"])
            res = bus.dispatch("core.proof")
            if as_json:
                sys.stdout.write(json.dumps(res.data, indent=2) + "\n")
            else:
                sys.stdout.write(res.data["proof_toml"])
            return res.exit_code

        if verb == "list":
            o, _ops, h = _parse_verb_args(
                verb,
                rest,
                bool_flags={"-j": "json", "--json": "json", "--remote": "remote", "--offline": "offline"},
                val_flags={"--channel": "channel", "-l": "limit", "--limit": "limit"},
            )
            if h:
                sys.stdout.write(_VERB_HELP[verb]); return 0
            as_json = bool(o["json"])
            lim_raw = o.get("limit", "10")
            try:
                lim = int(lim_raw)
            except ValueError as exc:
                raise VsRigError(f"Invalid --limit integer '{lim_raw}'.", exit_code=2) from exc
            res = bus.dispatch("release.list", {"remote": o["remote"], "channel": o.get("channel", ""), "limit": lim, "offline": o["offline"]})
            if as_json:
                sys.stdout.write(json.dumps(_to_jsonable(res.data), indent=2) + "\n")
            elif res.data["source"] == "local":
                act = res.data["active"]
                if not res.data["versions"]:
                    sys.stdout.write("none\n")
                for v in res.data["versions"]:
                    sys.stdout.write(f"{v}{' (active)' if v == act else ''}\n")
            else:
                for it in res.data["releases"]:
                    st = " (active)" if it["active"] else ""
                    sys.stdout.write(f"{it['version']:<12} {it['filesize']:<10}{st}\n")
            return res.exit_code

        if verb == "sync":
            o, _ops, h = _parse_verb_args(
                verb,
                rest,
                bool_flags={
                    "-j": "json", "--json": "json",
                    "-q": "quiet", "--quiet": "quiet",
                    "-n": "dry_run", "--dry-run": "dry_run",
                    "--offline": "offline",
                    "--refresh-launcher": "refresh_launcher",
                    "--no-color": "no_color",
                },
                val_flags={"--ver": "ver", "--channel": "channel"},
            )
            if h:
                sys.stdout.write(_VERB_HELP[verb]); return 0
            as_json = bool(o["json"])
            sink = TerminalEventSink(as_json=as_json, quiet=bool(o["quiet"]))
            res = bus.dispatch("core.sync", o, sink=sink)
            if as_json:
                sys.stdout.write(json.dumps(_to_jsonable(res.data), indent=2) + "\n")
            else:
                r = res.data
                m = r.metrics
                tag = " (dry-run)" if r.dry_run else ""
                sys.stdout.write(
                    f"{r.role} v{r.target_version}{tag}: downloaded {m.downloaded_bytes} B, saved {m.saved_bytes} B\n"
                )
            return res.exit_code

        if verb == "repair":
            o, _ops, h = _parse_verb_args(
                verb,
                rest,
                bool_flags={
                    "-j": "json", "--json": "json",
                    "-q": "quiet", "--quiet": "quiet",
                    "-n": "dry_run", "--dry-run": "dry_run",
                    "--offline": "offline",
                },
                val_flags={"--ver": "ver", "--channel": "channel"},
            )
            if h:
                sys.stdout.write(_VERB_HELP[verb]); return 0
            as_json = bool(o["json"])
            sink = TerminalEventSink(as_json=as_json, quiet=bool(o["quiet"]))
            res = bus.dispatch("core.repair", o, sink=sink)
            if as_json:
                sys.stdout.write(json.dumps(res.data, indent=2) + "\n")
            else:
                d = res.data
                tag = " (dry-run)" if d["dry_run"] else ""
                src = "cache" if d["used_cached_archive"] else "network"
                sys.stdout.write(
                    f"{d['role']} v{d['version']} repaired{tag} (source: {src}, preserved: {len(d['preserved_user_files'])})\n"
                )
            return res.exit_code

        if verb == "clean":
            o, _ops, h = _parse_verb_args(
                verb,
                rest,
                bool_flags={
                    "-j": "json", "--json": "json",
                    "-n": "dry_run", "--dry-run": "dry_run",
                    "--confirm": "confirm",
                    "--cache": "cache",
                    "--versions": "versions",
                    "--dotnet": "dotnet",
                    "--proofs": "proofs",
                    "--all": "all_scopes",
                },
                val_flags={},
            )
            if h:
                sys.stdout.write(_VERB_HELP[verb]); return 0
            as_json = bool(o["json"])
            sink = TerminalEventSink(as_json=as_json, quiet=True)
            res = bus.dispatch("core.clean", o, sink=sink)
            if as_json:
                sys.stdout.write(json.dumps(res.data, indent=2) + "\n")
            else:
                d = res.data
                tag = " (dry-run)" if d["dry_run"] else ""
                sys.stdout.write(
                    f"{d['role']} clean{tag}: {d['freed_bytes']} B across {d['removed_entries']} item(s), preserved {len(d['preserved'])}\n"
                )
            return res.exit_code

        if verb == "use":
            o, ops, h = _parse_verb_args(verb, rest, bool_flags={"-j": "json", "--json": "json"}, val_flags={}, min_operands=1, max_operands=1)
            if h:
                sys.stdout.write(_VERB_HELP[verb]); return 0
            as_json = bool(o["json"])
            res = bus.dispatch("release.use", {"ver": ops[0]})
            if as_json:
                sys.stdout.write(json.dumps(res.data, indent=2) + "\n")
            else:
                sys.stdout.write(f"Active {res.data['role']} version: {res.data['active_version']}\n")
            return res.exit_code

        if verb == "remove":
            o, ops, h = _parse_verb_args(
                verb, rest, bool_flags={"-j": "json", "--json": "json", "--confirm": "confirm"}, val_flags={}, min_operands=1, max_operands=1
            )
            if h:
                sys.stdout.write(_VERB_HELP[verb]); return 0
            as_json = bool(o["json"])
            res = bus.dispatch("release.remove", {"ver": ops[0], "confirm": o["confirm"]})
            if as_json:
                sys.stdout.write(json.dumps(res.data, indent=2) + "\n")
            else:
                sys.stdout.write(f"Removed {res.data['role']} v{res.data['removed_version']}\n")
            return res.exit_code

        if verb == "launch":
            o, _ops, h = _parse_verb_args(verb, rest, bool_flags={"-j": "json", "--json": "json"}, val_flags={"--ver": "ver"})
            if h:
                sys.stdout.write(_VERB_HELP[verb]); return 0
            as_json = bool(o["json"])
            res = bus.dispatch("client.launch", {"ver": o.get("ver", "")})
            if not as_json and res.data.get("mode") == "exec":
                argv_exec = [str(x) for x in res.data["exec_argv"]]
                os.execv(argv_exec[0], argv_exec)
            sys.stdout.write(json.dumps(res.data, indent=2) + "\n")
            return res.exit_code

        if verb in {"start", "stop", "restart", "console", "unit"}:
            o, _ops, h = _parse_verb_args(verb, rest, bool_flags={"-j": "json", "--json": "json"}, val_flags={})
            if h:
                sys.stdout.write(_VERB_HELP[verb]); return 0
            as_json = bool(o["json"])
            res = bus.dispatch(f"server.{verb}")
            if not as_json and res.data.get("mode") == "exec":
                argv_exec = [str(x) for x in res.data["exec_argv"]]
                os.execv(argv_exec[0], argv_exec)
            if as_json:
                sys.stdout.write(json.dumps(res.data, indent=2) + "\n")
            else:
                d = res.data
                sys.stdout.write(f"server {verb}: {d.get('mode', 'ok')}\n")
            return res.exit_code

        if verb == "harmony":
            if not rest or rest[0] in {"-h", "--help"}:
                sys.stdout.write(_VERB_HELP["harmony"])
                return 0 if (rest and rest[0] in {"-h", "--help"}) else 2
            sub_v = rest[0]
            sub_rest = rest[1:]
            if sub_v == "status":
                o, _ops, h = _parse_verb_args(
                    "harmony status",
                    sub_rest,
                    bool_flags={"-j": "json", "--json": "json", "--offline": "offline"},
                    val_flags={"--ver": "ver"},
                )
                if h:
                    sys.stdout.write(_VERB_HELP["harmony"]); return 0
                as_json = bool(o["json"])
                res = bus.dispatch("harmony.status", {"ver": o.get("ver", ""), "offline": o["offline"]})
                d = res.data
                if as_json:
                    sys.stdout.write(json.dumps(d, indent=2) + "\n")
                else:
                    bak = "present" if d["stock_backup_present"] else "absent"
                    rem_v = str(d.get("remote_version") or "")
                    rem_src = str(d.get("remote_source") or "unavailable")
                    comp = str(d.get("comparison") or "unknown")
                    rem_str = f"{rem_v} ({comp}, {rem_src})" if rem_v else f"unavailable ({rem_src})"
                    sys.stdout.write(
                        f"Game    : {d['vs_version']} (Harmony {d['required_major_line']}.x, {d['preferred_tfms'][0]})\n"
                        f"Local   : {d['local_version']} ({d['local_source']})\n"
                        f"Remote  : {rem_str}\n"
                        f"Policy  : {d['configured_policy']} (flavor: {d['configured_flavor']}, backup: {bak})\n"
                    )
                return res.exit_code
            if sub_v == "sync":
                o, _ops, h = _parse_verb_args(
                    "harmony sync",
                    sub_rest,
                    bool_flags={"-j": "json", "--json": "json", "-q": "quiet", "--quiet": "quiet", "-n": "dry_run", "--dry-run": "dry_run", "--offline": "offline"},
                    val_flags={"--flavor": "flavor", "--policy": "policy", "--harmony-ver": "harmony_ver", "--ver": "ver"},
                )
                if h:
                    sys.stdout.write(_VERB_HELP["harmony"]); return 0
                as_json = bool(o["json"])
                sink = TerminalEventSink(as_json=as_json, quiet=bool(o["quiet"]))
                res = bus.dispatch("harmony.sync", o, sink=sink)
                d = res.data
                if as_json:
                    sys.stdout.write(json.dumps(d, indent=2) + "\n")
                else:
                    tag = " (dry-run)" if d.get("dry_run") else ""
                    hv = d.get("harmony_version", "stock")
                    sys.stdout.write(f"Harmony {hv}{tag} for VS v{d['vs_version']} (downloaded {d.get('downloaded_bytes', 0)} B)\n")
                return res.exit_code
            if sub_v == "restore":
                o, _ops, h = _parse_verb_args(
                    "harmony restore",
                    sub_rest,
                    bool_flags={"-j": "json", "--json": "json", "-n": "dry_run", "--dry-run": "dry_run"},
                    val_flags={"--ver": "ver"},
                )
                if h:
                    sys.stdout.write(_VERB_HELP["harmony"]); return 0
                as_json = bool(o["json"])
                sink = TerminalEventSink(as_json=as_json, quiet=True)
                res = bus.dispatch("harmony.restore", o, sink=sink)
                d = res.data
                if as_json:
                    sys.stdout.write(json.dumps(d, indent=2) + "\n")
                else:
                    msg = "restored stock 0Harmony.dll" if d["restored"] else "already stock"
                    sys.stdout.write(f"Harmony ({d['vs_version']}): {msg}\n")
                return res.exit_code
            raise VsRigError(f"Unknown harmony subcommand '{sub_v}'. Run 'vsrig harmony --help'.", exit_code=2)

        if verb == "config":
            if not rest or rest[0] in {"-h", "--help"}:
                sys.stdout.write(_VERB_HELP["config"])
                return 0 if (rest and rest[0] in {"-h", "--help"}) else 2
            sub_v = rest[0]
            sub_rest = rest[1:]
            if sub_v == "ls":
                o, _ops, h = _parse_verb_args("config ls", sub_rest, bool_flags={"-j": "json", "--json": "json"}, val_flags={})
                if h:
                    sys.stdout.write(_VERB_HELP["config"]); return 0
                as_json = bool(o["json"])
                res = bus.dispatch("config.ls")
                if as_json:
                    sys.stdout.write(json.dumps(res.data, indent=2) + "\n")
                else:
                    for k, v in res.data.items():
                        sys.stdout.write(f"{k} = {v}\n")
                return res.exit_code
            if sub_v == "get":
                o, ops, h = _parse_verb_args("config get", sub_rest, bool_flags={"-j": "json", "--json": "json"}, val_flags={}, min_operands=1, max_operands=1)
                if h:
                    sys.stdout.write(_VERB_HELP["config"]); return 0
                as_json = bool(o["json"])
                res = bus.dispatch("config.get", {"key": ops[0]})
                if as_json:
                    sys.stdout.write(json.dumps(res.data, indent=2) + "\n")
                else:
                    sys.stdout.write(f"{res.data['value']}\n")
                return res.exit_code
            if sub_v == "set":
                o, ops, h = _parse_verb_args("config set", sub_rest, bool_flags={"-j": "json", "--json": "json"}, val_flags={}, min_operands=2, max_operands=2)
                if h:
                    sys.stdout.write(_VERB_HELP["config"]); return 0
                as_json = bool(o["json"])
                res = bus.dispatch("config.set", {"key": ops[0], "value": ops[1]})
                if as_json:
                    sys.stdout.write(json.dumps(res.data, indent=2) + "\n")
                else:
                    sys.stdout.write(f"Saved {res.data['key']} = {res.data['value']}\n")
                return res.exit_code
            if sub_v == "unset":
                o, ops, h = _parse_verb_args("config unset", sub_rest, bool_flags={"-j": "json", "--json": "json"}, val_flags={}, min_operands=1, max_operands=1)
                if h:
                    sys.stdout.write(_VERB_HELP["config"]); return 0
                as_json = bool(o["json"])
                res = bus.dispatch("config.unset", {"key": ops[0]})
                if as_json:
                    sys.stdout.write(json.dumps(res.data, indent=2) + "\n")
                else:
                    sys.stdout.write(f"Reverted {res.data['key']}\n")
                return res.exit_code
            if sub_v == "check":
                o, _ops, h = _parse_verb_args("config check", sub_rest, bool_flags={"-j": "json", "--json": "json"}, val_flags={})
                if h:
                    sys.stdout.write(_VERB_HELP["config"]); return 0
                as_json = bool(o["json"])
                res = bus.dispatch("config.check")
                if as_json:
                    sys.stdout.write(json.dumps(res.data, indent=2) + "\n")
                else:
                    d = res.data
                    sys.stdout.write(f"Config OK ({d['config_file']}, mode {d['mode']})\n")
                return res.exit_code
            raise VsRigError(f"Unknown config subcommand '{sub_v}'. Run 'vsrig config --help'.", exit_code=2)

        return 2
    except VsRigError as exc:
        if as_json:
            sys.stderr.write(json.dumps({"error": exc.message, "exit_code": exc.exit_code}) + "\n")
        else:
            sys.stderr.write(f"ERROR: {exc.message}\n")
        return exc.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
