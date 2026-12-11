# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.5+20261211
"""CLI adapter for VSB2 binary compression, dual-path encryption, and swap."""

from __future__ import annotations

import dataclasses
import getpass
import json
import os
import sys
from pathlib import Path
from typing import Any

from vsrig_bin.api import BinActionBus
from vsrig_bin.core.config import mask_exe_name
from vsrig_bin.core.crypto import generate_passphrase
from vsrig_bin.core.models import BinError
from vsrig_bin.term.sink import TerminalEventSink

_TOP_HELP = """Usage:
  vsrig bin [-h|-V] [-c <path>] <command> [options] [operand...]

Commands:
  status   [--reveal]          Asset, key, and target status
  verify   [options]           Verify asset integrity
  pack     [options] <src>     Pack or convert binary (bin|png|txt|raw)
  unpack   [options] <dest>    Extract asset to path
  apply    [options]           Install binary and update launchers
  restore  [-n]                Restore default binary
  config   <ls|get|set|unset|check>  Manage 8-key settings
  proof                        Latest report

Source locators: <local-path> | URL | gist:<id>[/<file>] | git:<repo>#<file>[@<ref>]
Exit codes: 0 ok, 1 error, 2 usage. Run 'vsrig bin <command> --help' for options.
"""

_VERB_HELP = {
    "version": "Usage: vsrig bin version [-j|--json]\n",
    "status": "Usage: vsrig bin status [-j|--json] [--target-dir <dir>] [--reveal]\n",
    "proof": "Usage: vsrig bin proof [-j|--json]\n",
    "verify": (
        "Usage: vsrig bin verify [-j|--json] [--offline] [--source <loc>] "
        "[--key-file <path>] [--prompt-passphrase] [--passphrase-file <path>] [--passphrase-env <var>]\n"
    ),
    "pack": (
        "Usage: vsrig bin pack [-j|--json] [-q|--quiet] [--bench] [--fmt bin|png|txt|raw] "
        "[--layout square|gist] [--width <px>] [--encrypt] [--no-encrypt] [--gen-passphrase] "
        "[--key-out <path>] [--in-key-file <path>] [--prompt-passphrase] [--passphrase-file <path>] "
        "[--passphrase-env <var>] [--out <path>] [--name <exe>] [--codec <name>] "
        "[--target-dir <dir>] [--launcher <path>] [--reveal] [--] <src>\n"
    ),
    "unpack": (
        "Usage: vsrig bin unpack [-j|--json] [-q|--quiet] [--offline] [--source <loc>] "
        "[--key-file <path>] [--prompt-passphrase] [--passphrase-file <path>] [--passphrase-env <var>] "
        "[--no-exec] [--] <dest>\n"
    ),
    "apply": (
        "Usage: vsrig bin apply [-j|--json] [-q|--quiet] [-n|--dry-run] [--offline] [--source <loc>] "
        "[--key-file <path>] [--prompt-passphrase] [--passphrase-file <path>] [--passphrase-env <var>] "
        "[--name <exe>] [--target-dir <dir>] [--launcher <path>] [--desktop <path>] [--reveal]\n"
    ),
    "restore": "Usage: vsrig bin restore [-j|--json] [-n|--dry-run] [--prune-installed] [--target-dir <dir>] [--launcher <path>] [--desktop <path>]\n",
    "config": (
        "Usage:\n"
        "  vsrig bin config ls [-j|--json]\n"
        "  vsrig bin config get [-j|--json] [--] <section.key>\n"
        "  vsrig bin config set [-j|--json] [--] <section.key> <value>\n"
        "  vsrig bin config unset [-j|--json] [--] <section.key>\n"
        "  vsrig bin config check [-j|--json]\n"
    ),
}


def _to_jsonable(obj: Any, *, mode: str = "default", reveal: bool = False) -> Any:
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        out = {}
        for k, v in dataclasses.asdict(obj).items():
            if k == "exe_name":
                out[k] = mask_exe_name(str(v), mode, reveal=reveal)
            elif k == "installed_path" and mode == "custom" and not reveal:
                p = Path(v)
                out[k] = str(p.parent / "<REDACTED_EXE>")
            else:
                out[k] = _to_jsonable(v, mode=mode, reveal=reveal)
        return out
    if isinstance(obj, Path):
        return str(obj)
    if isinstance(obj, (list, tuple)):
        return [_to_jsonable(x, mode=mode, reveal=reveal) for x in obj]
    if isinstance(obj, dict):
        return {str(k): _to_jsonable(v, mode=mode, reveal=reveal) for k, v in obj.items()}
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
                        raise BinError(f"Option '{opt_name}' does not take a value for '{verb}'.", exit_code=2)
                    raise BinError(f"Unknown option '{opt_name}' for '{verb}'.", exit_code=2)
                if tok in bool_flags:
                    opts[bool_flags[tok]] = True
                    i += 1
                    continue
                if tok in val_flags:
                    if i + 1 >= len(tokens):
                        raise BinError(f"Option '{tok}' requires a value for '{verb}'.", exit_code=2)
                    opts[val_flags[tok]] = tokens[i + 1]
                    i += 2
                    continue
                raise BinError(f"Unknown option '{tok}' for '{verb}'.", exit_code=2)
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
                                raise BinError(f"Option '{sf}' requires a value for '{verb}'.", exit_code=2)
                            i += 1
                            opts[val_flags[sf]] = tokens[i]
                        break
                    raise BinError(f"Unknown option '{sf}' for '{verb}'.", exit_code=2)
                i += 1
                continue
            parsing_opts = False
        elif not seen_delim and tok.startswith("-") and tok != "-":
            raise BinError(f"Options must precede operands: '{tok}'.", exit_code=2)
        operands.append(tok)
        i += 1

    if len(operands) < min_operands or (max_operands is not None and len(operands) > max_operands):
        if max_operands == 0:
            raise BinError(f"'{verb}' takes no positional operands (got {len(operands)}).", exit_code=2)
        raise BinError(f"Invalid operand count for '{verb}' (got {len(operands)}).", exit_code=2)
    return (opts, operands, False)


def _prompt_hidden_passphrase(*, confirm: bool) -> str:
    if not sys.stdin.isatty():
        raise BinError(
            "Cannot prompt for passphrase on non-TTY; use --gen-passphrase, --passphrase-env, --passphrase-file, or --key-file.",
            exit_code=2,
        )
    pw1 = getpass.getpass("Enter passphrase: ")
    if not pw1:
        raise BinError("Passphrase cannot be empty.", exit_code=2)
    if confirm:
        pw2 = getpass.getpass("Confirm passphrase: ")
        if pw1 != pw2:
            raise BinError("Passphrases do not match.", exit_code=2)
    return pw1


def _has_env_or_file_passphrase(opts: dict[str, Any]) -> bool:
    if opts.get("passphrase_file"):
        return True
    env_name = str(opts.get("passphrase_env") or "VSRIG_BIN_PASSPHRASE").strip()
    return bool(env_name and os.environ.get(env_name))


def _short_usage() -> str:
    return "Usage: vsrig bin [-h|-V] [-c <path>] <command> [options] [operand...]\n"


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
                d = BinActionBus(config_path=cfg_path).dispatch("bin.version").data
                sys.stdout.write(f"{d['app']} {d['version']}\n{d['copyright']} ({d['license']} License)\n")
                return 0
            if tok in {"-c", "--config"}:
                if i + 1 >= len(tokens):
                    raise BinError("Option '--config' requires a file path.", exit_code=2)
                cfg_path = Path(tokens[i + 1]); i += 2; continue
            if tok.startswith("-"):
                raise BinError(f"Unknown global option '{tok}'.", exit_code=2)
            break

        bus = BinActionBus(config_path=cfg_path)
        if i >= len(tokens):
            sys.stderr.write(_short_usage())
            return 2

        verb = tokens[i]
        rest = tokens[i + 1 :]
        if verb not in _VERB_HELP:
            raise BinError(f"Unknown command '{verb}'. Run 'vsrig bin --help'.", exit_code=2)

        if verb == "version":
            o, _, h = _parse_posix(verb, rest, bool_flags={"-j": "json", "--json": "json"}, val_flags={})
            if h:
                sys.stdout.write(_VERB_HELP[verb]); return 0
            as_json = bool(o["json"])
            res = bus.dispatch("bin.version")
            if as_json:
                sys.stdout.write(json.dumps(res.data, indent=2) + "\n")
            else:
                d = res.data
                sys.stdout.write(f"{d['app']} {d['version']}\n{d['copyright']} ({d['license']} License)\n")
            return res.exit_code

        if verb == "status":
            o, _, h = _parse_posix(
                verb, rest,
                bool_flags={"-j": "json", "--json": "json", "--reveal": "reveal"},
                val_flags={"--target-dir": "target_dir"},
            )
            if h:
                sys.stdout.write(_VERB_HELP[verb]); return 0
            as_json = bool(o["json"])
            res = bus.dispatch("bin.status", {"target_dir": o.get("target_dir")})
            st = res.data
            if as_json:
                sys.stdout.write(json.dumps(_to_jsonable(st, mode=st.mode, reveal=bool(o["reveal"])), indent=2) + "\n")
            else:
                disp = mask_exe_name(st.exe_name, st.mode, reveal=bool(o["reveal"]))
                enc_lbl = ", encrypted" if st.encrypted else ", plain"
                size_lbl = f", {st.asset_size} B" if st.asset_size else ""
                asset_lbl = f"{st.carrier}{enc_lbl}{size_lbl}" if st.asset_present else "none"
                key_lbl = f"{st.key_file} ({'present' if st.key_present else 'missing'})" if st.key_file else "none"
                match_lbl = "yes" if st.installed_matches else "no"
                sys.stdout.write(
                    f"Source : {st.source_kind} ({st.source or 'none'})\n"
                    f"Asset  : {asset_lbl}\n"
                    f"Key    : {key_lbl}\n"
                    f"Target : {st.target_dir} ({disp}, matches: {match_lbl})\n"
                    f"Codecs : {', '.join(st.available_codecs)}\n"
                )
            return res.exit_code

        if verb == "proof":
            o, _, h = _parse_posix(verb, rest, bool_flags={"-j": "json", "--json": "json"}, val_flags={})
            if h:
                sys.stdout.write(_VERB_HELP[verb]); return 0
            as_json = bool(o["json"])
            res = bus.dispatch("bin.proof")
            if as_json:
                sys.stdout.write(json.dumps(res.data, indent=2) + "\n")
            else:
                sys.stdout.write(res.data["proof_toml"])
            return res.exit_code

        cred_val_flags = {
            "--source": "source",
            "--key-file": "key_file",
            "--passphrase-file": "passphrase_file",
            "--passphrase-env": "passphrase_env",
        }

        if verb == "verify":
            o, _, h = _parse_posix(
                verb, rest,
                bool_flags={"-j": "json", "--json": "json", "--offline": "offline", "--prompt-passphrase": "prompt_passphrase"},
                val_flags=cred_val_flags,
            )
            if h:
                sys.stdout.write(_VERB_HELP[verb]); return 0
            as_json = bool(o["json"])
            params = dict(o)
            if o["prompt_passphrase"]:
                params["passphrase"] = _prompt_hidden_passphrase(confirm=False)
            res = bus.dispatch("bin.verify", params)
            r = res.data
            if as_json:
                sys.stdout.write(json.dumps(_to_jsonable(r), indent=2) + "\n")
            else:
                dim = f", {r.image_width}x{r.image_height}" if r.image_width else ""
                enc_lbl = f", encrypted/{r.auth_method}" if r.encrypted else ", plain"
                sys.stdout.write(
                    f"OK ({r.source_kind}, {r.carrier}, {r.codec}{enc_lbl}{dim}, {r.raw_size} B, sha256 {r.raw_sha256[:12]})\n"
                    f"Perf: decode {r.perf.encode_ms} ms, decrypt {r.perf.crypto_ms} ms, total {r.perf.total_ms} ms ({r.perf.throughput_mib_s:.2f} MiB/s)\n"
                )
            return res.exit_code

        if verb == "pack":
            o, ops, h = _parse_posix(
                verb, rest,
                bool_flags={
                    "-j": "json", "--json": "json", "-q": "quiet", "--quiet": "quiet",
                    "--reveal": "reveal", "--encrypt": "encrypt", "--no-encrypt": "no_encrypt",
                    "--gen-passphrase": "gen_passphrase", "--prompt-passphrase": "prompt_passphrase",
                    "--bench": "bench",
                },
                val_flags={
                    "--fmt": "fmt", "--layout": "layout", "--width": "width",
                    "--name": "name", "--codec": "codec", "--out": "out", "--key-out": "key_out",
                    "--in-key-file": "in_key_file", "--target-dir": "target_dir", "--launcher": "launcher",
                    "--passphrase-file": "passphrase_file", "--passphrase-env": "passphrase_env",
                },
                min_operands=1, max_operands=1,
            )
            if h:
                sys.stdout.write(_VERB_HELP[verb]); return 0
            as_json = bool(o["json"])
            if o["encrypt"] and o["no_encrypt"]:
                raise BinError("Options '--encrypt' and '--no-encrypt' are mutually exclusive.", exit_code=2)
            w_val = None
            if "width" in o:
                try:
                    w_val = int(o["width"])
                except ValueError as exc:
                    raise BinError(f"Invalid --width integer '{o['width']}'.", exit_code=2) from exc

            cfg = bus.config()
            eff_enc = True if (o["encrypt"] or o["gen_passphrase"]) else (False if o["no_encrypt"] else cfg.encrypt_default)
            gen_pw: str | None = None
            pw_prompted: str | None = None
            if o["gen_passphrase"]:
                gen_pw = generate_passphrase()
                pw_prompted = gen_pw
            elif o["prompt_passphrase"] or (eff_enc and not _has_env_or_file_passphrase(o) and sys.stdin.isatty()):
                pw_prompted = _prompt_hidden_passphrase(confirm=eff_enc)

            sink = TerminalEventSink(as_json=as_json, quiet=bool(o["quiet"]))
            res = bus.dispatch(
                "bin.pack",
                {
                    "src": ops[0],
                    "fmt": o.get("fmt"),
                    "layout": o.get("layout"),
                    "width": w_val,
                    "encrypt": True if (o["encrypt"] or o["gen_passphrase"]) else (False if o["no_encrypt"] else None),
                    "key_out": o.get("key_out"),
                    "in_key_file": o.get("in_key_file", ""),
                    "passphrase_file": o.get("passphrase_file", ""),
                    "passphrase_env": o.get("passphrase_env", ""),
                    "passphrase": pw_prompted,
                    "out": o.get("out"),
                    "name": o.get("name"),
                    "codec": o.get("codec", "auto"),
                    "target_dir": o.get("target_dir"),
                    "launcher": o.get("launcher"),
                },
                sink=sink,
            )
            r = res.data
            if as_json:
                out_doc = _to_jsonable(r, mode="custom", reveal=bool(o["reveal"]))
                if gen_pw is not None:
                    out_doc["generated_passphrase"] = gen_pw
                sys.stdout.write(json.dumps(out_doc, indent=2) + "\n")
            else:
                ratio = (r.stored_size / r.raw_size) * 100.0 if r.raw_size else 0.0
                dim = f", {r.image_width}x{r.image_height}" if r.image_width else ""
                enc_lbl = ", encrypted" if r.encrypted else ", plain"
                sys.stdout.write(
                    f"Packed ({r.input_carrier}->{r.carrier}, {r.codec}{enc_lbl}{dim}): "
                    f"{r.raw_size} B -> {r.stored_size} B ({ratio:.1f}%)\n"
                    f"Asset : {r.asset_path}\n"
                )
                if r.key_file is not None:
                    sys.stdout.write(f"Key   : {r.key_file} (mode 600, sha256 {r.key_fingerprint[:16]})\n")
                if gen_pw is not None:
                    sys.stdout.write(f"Pass  : {gen_pw} (save this once; not stored on disk)\n")
                sys.stdout.write(
                    f"Perf  : compress {r.perf.compress_ms} ms ({len(r.candidates)} codec(s)), "
                    f"encrypt {r.perf.crypto_ms} ms, carrier {r.perf.encode_ms} ms, "
                    f"total {r.perf.total_ms} ms ({r.perf.throughput_mib_s:.2f} MiB/s)\n"
                )
                if o["bench"] and r.candidates:
                    sys.stdout.write("Codecs:\n")
                    for c in r.candidates:
                        cr = (c.compressed_size / r.raw_size) * 100.0 if r.raw_size else 0.0
                        mark = "*" if c.name == r.codec else " "
                        sys.stdout.write(f"  {mark} {c.name:<11} {c.compressed_size:>10} B ({cr:5.1f}%)  {c.elapsed_ms:>5} ms\n")
            return res.exit_code

        if verb == "unpack":
            o, ops, h = _parse_posix(
                verb, rest,
                bool_flags={"-j": "json", "--json": "json", "-q": "quiet", "--quiet": "quiet", "--no-exec": "no_exec", "--offline": "offline", "--prompt-passphrase": "prompt_passphrase"},
                val_flags=cred_val_flags,
                min_operands=1, max_operands=1,
            )
            if h:
                sys.stdout.write(_VERB_HELP[verb]); return 0
            as_json = bool(o["json"])
            params = dict(o)
            params["dest"] = ops[0]
            if o["prompt_passphrase"]:
                params["passphrase"] = _prompt_hidden_passphrase(confirm=False)
            sink = TerminalEventSink(as_json=as_json, quiet=bool(o["quiet"]))
            res = bus.dispatch("bin.unpack", params, sink=sink)
            r = res.data
            if as_json:
                sys.stdout.write(json.dumps(_to_jsonable(r), indent=2) + "\n")
            else:
                enc_lbl = f", encrypted/{r.auth_method}" if r.encrypted else ", plain"
                sys.stdout.write(
                    f"Unpacked {r.raw_size} B ({r.source_kind}, {r.carrier}, {r.codec}{enc_lbl}) -> {r.dest_path}\n"
                    f"Perf: decode {r.perf.encode_ms} ms, decrypt {r.perf.crypto_ms} ms, total {r.perf.total_ms} ms ({r.perf.throughput_mib_s:.2f} MiB/s)\n"
                )
            return res.exit_code

        if verb == "apply":
            o, _, h = _parse_posix(
                verb, rest,
                bool_flags={"-j": "json", "--json": "json", "-q": "quiet", "--quiet": "quiet", "-n": "dry_run", "--dry-run": "dry_run", "--reveal": "reveal", "--offline": "offline", "--prompt-passphrase": "prompt_passphrase"},
                val_flags={"--target-dir": "target_dir", "--launcher": "launcher", "--desktop": "desktop", "--name": "name", **cred_val_flags},
            )
            if h:
                sys.stdout.write(_VERB_HELP[verb]); return 0
            as_json = bool(o["json"])
            params = dict(o)
            if o["prompt_passphrase"]:
                params["passphrase"] = _prompt_hidden_passphrase(confirm=False)
            sink = TerminalEventSink(as_json=as_json, quiet=bool(o["quiet"]))
            res = bus.dispatch("bin.apply", params, sink=sink)
            r = res.data
            if as_json:
                sys.stdout.write(json.dumps(_to_jsonable(r, mode="custom", reveal=bool(o["reveal"])), indent=2) + "\n")
            else:
                tag = " (dry-run)" if r.dry_run else ""
                disp = mask_exe_name(r.exe_name, "custom", reveal=bool(o["reveal"]))
                sys.stdout.write(f"Applied{tag}: {disp} (launcher={r.launcher_updated}, desktop={r.desktop_updated})\n")
            return res.exit_code

        if verb == "restore":
            o, _, h = _parse_posix(
                verb, rest,
                bool_flags={"-j": "json", "--json": "json", "-n": "dry_run", "--dry-run": "dry_run", "--prune-installed": "prune_installed"},
                val_flags={"--target-dir": "target_dir", "--launcher": "launcher", "--desktop": "desktop"},
            )
            if h:
                sys.stdout.write(_VERB_HELP[verb]); return 0
            as_json = bool(o["json"])
            res = bus.dispatch("bin.restore", o)
            r = res.data
            if as_json:
                sys.stdout.write(json.dumps(_to_jsonable(r), indent=2) + "\n")
            else:
                tag = " (dry-run)" if r.dry_run else ""
                sys.stdout.write(f"Restored{tag}: {r.exe_name} (launcher={r.launcher_updated}, desktop={r.desktop_updated})\n")
            return res.exit_code

        if verb == "config":
            if not rest or rest[0] in {"-h", "--help"}:
                sys.stdout.write(_VERB_HELP["config"])
                return 0 if (rest and rest[0] in {"-h", "--help"}) else 2
            sub_v = rest[0]
            sub_rest = rest[1:]
            if sub_v == "ls":
                o, _, h = _parse_posix("config ls", sub_rest, bool_flags={"-j": "json", "--json": "json"}, val_flags={})
                if h:
                    sys.stdout.write(_VERB_HELP["config"]); return 0
                as_json = bool(o["json"])
                res = bus.dispatch("bin.config.ls")
                if as_json:
                    sys.stdout.write(json.dumps(res.data, indent=2) + "\n")
                else:
                    for k, v in res.data.items():
                        sys.stdout.write(f"{k} = {v}\n")
                return res.exit_code
            if sub_v == "get":
                o, ops, h = _parse_posix("config get", sub_rest, bool_flags={"-j": "json", "--json": "json"}, val_flags={}, min_operands=1, max_operands=1)
                if h:
                    sys.stdout.write(_VERB_HELP["config"]); return 0
                as_json = bool(o["json"])
                res = bus.dispatch("bin.config.get", {"key": ops[0]})
                if as_json:
                    sys.stdout.write(json.dumps(res.data, indent=2) + "\n")
                else:
                    sys.stdout.write(f"{res.data['value']}\n")
                return res.exit_code
            if sub_v == "set":
                o, ops, h = _parse_posix("config set", sub_rest, bool_flags={"-j": "json", "--json": "json"}, val_flags={}, min_operands=2, max_operands=2)
                if h:
                    sys.stdout.write(_VERB_HELP["config"]); return 0
                as_json = bool(o["json"])
                res = bus.dispatch("bin.config.set", {"key": ops[0], "value": ops[1]})
                if as_json:
                    sys.stdout.write(json.dumps(res.data, indent=2) + "\n")
                else:
                    sys.stdout.write(f"Saved {res.data['key']} = {res.data['value']}\n")
                return res.exit_code
            if sub_v == "unset":
                o, ops, h = _parse_posix("config unset", sub_rest, bool_flags={"-j": "json", "--json": "json"}, val_flags={}, min_operands=1, max_operands=1)
                if h:
                    sys.stdout.write(_VERB_HELP["config"]); return 0
                as_json = bool(o["json"])
                res = bus.dispatch("bin.config.unset", {"key": ops[0]})
                if as_json:
                    sys.stdout.write(json.dumps(res.data, indent=2) + "\n")
                else:
                    sys.stdout.write(f"Reverted {res.data['key']}\n")
                return res.exit_code
            if sub_v == "check":
                o, _, h = _parse_posix("config check", sub_rest, bool_flags={"-j": "json", "--json": "json"}, val_flags={})
                if h:
                    sys.stdout.write(_VERB_HELP["config"]); return 0
                as_json = bool(o["json"])
                res = bus.dispatch("bin.config.check")
                if as_json:
                    sys.stdout.write(json.dumps(res.data, indent=2) + "\n")
                else:
                    d = res.data
                    sys.stdout.write(f"Config OK ({d['config_file']}, mode {d['mode']})\n")
                return res.exit_code
            raise BinError(f"Unknown config subcommand '{sub_v}'. Run 'vsrig bin config --help'.", exit_code=2)

        return 2
    except BinError as exc:
        if as_json:
            sys.stderr.write(json.dumps({"error": exc.message, "exit_code": exc.exit_code}) + "\n")
        else:
            sys.stderr.write(f"ERROR: {exc.message}\n")
        return exc.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
