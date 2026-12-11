# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.10+20261211
"""Terminal curses menu interface."""

from __future__ import annotations

import curses
import dataclasses
import os
import queue
import sys
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from vsrig.addons import discover_addons
from vsrig.core.models import VsRigError, StageEvent

THEME_CYCLE = ("cua", "dark", "light", "mono-dark", "mono-light")
VALID_THEMES = ("auto",) + THEME_CYCLE


@dataclass(frozen=True)
class MenuNode:
    """Single item or nested submenu inside the CUA menu tree."""

    label: str
    summary: str
    spec: Any | None = None
    children: tuple["MenuNode", ...] = ()
    ext: Any | None = None
    readonly_view: bool = False
    picker_kind: str = ""

    @property
    def is_submenu(self) -> bool:
        return bool(self.children)


def resolve_theme(requested: str, *, has_color: bool, env: dict[str, str] | None = None) -> str:
    """Resolve theme honoring NO_COLOR, COLORFGBG, and terminal color support."""
    e = os.environ if env is None else env
    req = (requested or "auto").strip().lower()
    if req not in VALID_THEMES:
        raise VsRigError(
            f"Unknown theme '{requested}' (expected: {', '.join(VALID_THEMES)}).",
            exit_code=2,
        )
    if e.get("NO_COLOR"):
        return "mono-light" if req == "mono-light" else "mono-dark"
    if not has_color:
        return "mono-light" if req in {"light", "mono-light"} else "mono-dark"
    if req != "auto":
        return req
    fgbg = e.get("COLORFGBG", "")
    parts = fgbg.split(";")
    if len(parts) >= 2 and parts[-1].isdigit() and int(parts[-1]) in {7, 15}:
        return "light"
    return "cua"


def format_backtitle(title: str, version: str, copyright_notice: str, width: int, role_tag: str = "") -> str:
    """Format top bar with project/version left and copyright right."""
    left = f" {title} {version}"
    if role_tag:
        left += f" [{role_tag}]"
    right = f"{copyright_notice} "
    if width <= len(left) + 2:
        return left[: max(1, width - 1)]
    gap = width - len(left) - len(right)
    if gap >= 2:
        return left + (" " * gap) + right
    return left.ljust(width - 1)[: width - 1]


def build_about_lines(meta: dict[str, Any]) -> list[str]:
    """Build concise 4-line About dialog."""
    title = str(meta.get("title") or meta.get("app") or "")
    ver = str(meta.get("version") or "")
    author = str(meta.get("author") or "")
    cpy = str(meta.get("copyright") or "")
    lic = str(meta.get("license") or "MIT")
    return [
        f"{title} {ver}",
        f"Author  : {author}",
        f"{cpy}",
        f"License : {lic}",
    ]


def compute_scrollbar(total: int, visible: int, scroll: int) -> list[str]:
    """Return vertical ASCII scrollbar characters ('^', '#', '|', 'v', '.') when total > visible."""
    if visible <= 0 or total <= visible:
        return []
    top_ch = "^" if scroll > 0 else "."
    bot_ch = "v" if (scroll + visible) < total else "."
    if visible == 1:
        return [top_ch if scroll > 0 else bot_ch]
    if visible == 2:
        return [top_ch, bot_ch]
    inner = visible - 2
    thumb_h = max(1, (visible * inner) // total)
    max_scroll = max(1, total - visible)
    clamped = max(0, min(scroll, max_scroll))
    thumb_pos = (clamped * max(0, inner - thumb_h)) // max_scroll
    track = ["#" if thumb_pos <= r < thumb_pos + thumb_h else "|" for r in range(inner)]
    return [top_ch, *track, bot_ch]


def format_viewport_badge(scroll: int, visible: int, total: int) -> str:
    """Return compact '[start-end/total]' badge when content overflows viewport."""
    if total <= visible or visible <= 0:
        return ""
    start = max(1, scroll + 1)
    end = min(total, scroll + visible)
    return f"[{start}-{end}/{total}]"


def tui_toggle_params(spec: Any) -> tuple[Any, ...]:
    """Return strictly non-typable boolean toggle parameters allowed in TUI."""
    return tuple(
        p
        for p in getattr(spec, "params", ())
        if p.kind == "bool" and p.name not in {"confirm", "reveal"}
    )


def format_menu_row(node: MenuNode, *, selected: bool, width: int) -> str:
    """Format a menu row with explicit [>], [RO], or [OPT] indicator (never editable)."""
    prefix = "> " if selected else "  "
    if node.is_submenu:
        badge = "[>]"
    elif node.readonly_view:
        badge = "[RO]"
    elif node.picker_kind or (node.spec is not None and tui_toggle_params(node.spec)):
        badge = "[OPT]"
    else:
        badge = "     "
    lbl = f"{node.label:<10}"
    left = f"{prefix}{lbl} {badge:<5} "
    rem = max(0, width - len(left))
    return (left + node.summary[:rem]).ljust(width)[:width]


def format_toggle_row(param: Any, value: bool, *, width: int) -> str:
    """Format a non-typable boolean switch row."""
    ctrl = "[X]" if value else "[ ]"
    line = f" [TOGGLE] {param.name:<18} {ctrl}"
    return line[:width]


def build_readonly_context(cfg: Any) -> list[str]:
    """Build view-only [RO] summary lines from loaded config.toml."""
    lines: list[str] = []
    if hasattr(cfg, "role") and hasattr(cfg, "data"):
        ch = str(cfg.data.get("release", {}).get("channel", "stable"))
        ver = str(cfg.data.get("release", {}).get("version", "latest"))
        h_pol = str(cfg.data.get("harmony", {}).get("policy", "stock"))
        h_flv = str(cfg.data.get("harmony", {}).get("flavor", "fat"))
        lines.append(f"[RO] role={cfg.role}  release={ch}:{ver}  harmony={h_pol}/{h_flv}")
        if hasattr(cfg, "config_file"):
            lines.append(f"[RO] {cfg.config_file}")
    elif hasattr(cfg, "asset_source") and hasattr(cfg, "asset_format"):
        enc = "yes" if bool(getattr(cfg, "encrypt_default", False)) else "no"
        lines.append(f"[RO] src={cfg.asset_source or 'none'}  fmt={cfg.asset_format}")
        lines.append(f"[RO] target={cfg.resolved_target_dir()}  enc={enc}")
    elif hasattr(cfg, "networks_dir") and hasattr(cfg, "port"):
        lines.append(f"[RO] source={cfg.networks_dir}  port={cfg.port}/tcp+udp")
        lines.append(f"[RO] iface={getattr(cfg, 'interface_glob', 'zt+')}")
    return lines


def _short_label(cli_name: str) -> str:
    tok = cli_name.strip().split()[-1].lower()
    if tok == "ls":
        return "View"
    if tok == "proof":
        return "Report"
    return tok.replace("-", " ").title()


def _is_readonly_action(act: Any) -> bool:
    aid = str(getattr(act, "id", ""))
    return aid.endswith(".ls") or aid.endswith(".check") or aid.endswith(".list") or aid.endswith(".proof")


def build_menu_tree(
    actions: tuple[Any, ...],
    *,
    active_role: str | None = None,
    extensions: dict[str, Any] | None = None,
) -> tuple[MenuNode, ...]:
    """Organize interactive actions into compact menus (all cli_only config/path writes excluded)."""
    filtered = [
        a
        for a in actions
        if not a.id.endswith(".version")
        and not bool(getattr(a, "cli_only", False))
        and not a.id.endswith(".config.get")
        and a.id != "config.get"
        and (not active_role or not hasattr(a, "roles") or active_role in a.roles)
    ]
    by_id = {a.id: a for a in filtered}

    group_defs = (
        ("Server", "Server control", ("server.start", "server.stop", "server.restart", "server.console", "server.unit")),
        ("Releases", "Installed & remote versions", ("release.list", "release.use", "release.remove")),
        ("Harmony", "0Harmony.dll runtime", ("harmony.status", "harmony.sync", "harmony.restore")),
        ("Config", "View & check config", ("config.ls", "config.check")),
    )
    grouped_ids = {aid for _, _, aids in group_defs for aid in aids}
    has_groups = any(aid in by_id for aid in grouped_ids)

    def _picker_for(aid: str) -> str:
        if aid == "release.use":
            return "installed_all"
        if aid == "release.remove":
            return "installed_inactive"
        return ""

    nodes: list[MenuNode] = []
    if not has_groups:
        for a in filtered:
            lbl = "Config" if a.id.endswith(".config.ls") else _short_label(a.cli)
            nodes.append(MenuNode(lbl, a.summary, spec=a, readonly_view=_is_readonly_action(a)))
        return tuple(nodes)

    primary_order = ("core.status", "core.sync", "client.launch", "core.repair", "core.clean")
    for aid in primary_order:
        if aid in by_id:
            a = by_id[aid]
            nodes.append(MenuNode(_short_label(a.cli), a.summary, spec=a, readonly_view=_is_readonly_action(a)))

    for title, summary, aids in group_defs:
        kids = tuple(
            MenuNode(
                _short_label(by_id[aid].cli),
                by_id[aid].summary,
                spec=by_id[aid],
                readonly_view=_is_readonly_action(by_id[aid]),
                picker_kind=_picker_for(aid),
            )
            for aid in aids
            if aid in by_id
        )
        if kids:
            nodes.append(MenuNode(title, summary, children=kids))

    for _ns, desc in sorted((extensions or {}).items(), key=lambda kv: str(getattr(kv[1], "title", kv[0])).lower()):
        try:
            ebus = desc.bus_factory(None)
            eacts = [
                a
                for a in ebus.actions()
                if not a.id.endswith(".version")
                and not bool(getattr(a, "cli_only", False))
                and not a.id.endswith(".config.get")
            ]
        except Exception:
            continue
        if not eacts:
            continue
        ekids = tuple(
            MenuNode(
                "Config" if a.id.endswith(".config.ls") else _short_label(a.cli),
                a.summary,
                spec=a,
                ext=desc,
                readonly_view=_is_readonly_action(a),
            )
            for a in eacts
        )
        nodes.append(MenuNode(str(desc.title), str(desc.summary), children=ekids, ext=desc))

    if "core.proof" in by_id:
        a = by_id["core.proof"]
        nodes.append(MenuNode("Report", a.summary, spec=a, readonly_view=True))

    return tuple(nodes)


def collect_menu_action_ids(nodes: tuple[MenuNode, ...]) -> set[str]:
    """Flatten all reachable action IDs across main menu and submenus."""
    out: set[str] = set()
    for n in nodes:
        if n.spec is not None:
            out.add(str(n.spec.id))
        if n.children:
            out.update(collect_menu_action_ids(n.children))
    return out


def format_result_lines(action_id: str, data: Any) -> list[str]:
    """Format action results concisely without exposing raw internal structures."""
    if isinstance(data, dict) and "proof_toml" in data:
        return str(data["proof_toml"]).splitlines()

    if action_id.endswith(".ls") and isinstance(data, dict):
        lines = ["[RO] Read-only. Edit via CLI or config.toml.", ""]
        for k, v in data.items():
            lines.append(f"[RO] {k} = {v}")
        return lines

    if isinstance(data, dict) and "witness" in data:
        w = data["witness"]
        if hasattr(w, "role") and hasattr(w, "os_name"):
            rt = ",".join(w.dotnet_runtimes) or "none"
            inst = ",".join(w.installed_versions) or "none"
            lines = [
                f"Role    : {w.role} ({w.os_name} {w.arch})",
                f"Game    : {w.active_version} (installed: {inst})",
                f"Runtime : .NET {rt} ({w.dotnet_source})",
                f"Host    : {'OK' if w.eligible else 'BLOCKED'} ({w.free_mib} MiB free, firewall: {w.firewall_backend})",
            ]
            if w.missing_sonames:
                lines.append(f"Missing : {', '.join(w.missing_sonames)}")
            for adv in w.advisories:
                lines.append(f"Note    : {adv}")
            return lines
        if hasattr(w, "daemon_active") and hasattr(w, "firewall_backend"):
            st = "running" if w.daemon_active else ("stopped" if w.cli_installed else "not installed")
            masked = [f"{x[:4]}********{x[-4:]}" if len(x) == 16 else str(x) for x in w.joined_networks]
            j_lbl = f" [{', '.join(masked)}]" if masked else ""
            lines = [
                f"Service  : {st} ({len(masked)} joined{j_lbl})",
                f"Firewall : {w.firewall_backend} (port {w.port} TCP/UDP on {w.interface_glob})",
            ]
            for adv in w.advisories:
                lines.append(f"Note     : {adv}")
            return lines

    if hasattr(data, "target_version") and hasattr(data, "metrics"):
        m = data.metrics
        return [
            f"Role       : {data.role}",
            f"Version    : {data.target_version}{' (dry-run)' if data.dry_run else ''}",
            f"Downloaded : {m.downloaded_bytes} B",
            f"Saved      : {m.saved_bytes} B",
            f"Changes    : {m.files_mutated} file(s)",
        ]

    if hasattr(data, "firewall_rules_applied") and hasattr(data, "networks_changed"):
        return [
            f"Action   : {data.action}{' (dry-run)' if data.dry_run else ''}",
            f"Daemon   : {'started' if data.daemon_started else 'unchanged'}",
            f"Joined   : {len(data.networks_changed)} network(s)",
            f"Firewall : {data.firewall_rules_applied} rule(s)",
        ]

    if hasattr(data, "available_codecs") and hasattr(data, "installed_matches"):
        exe = "<REDACTED_EXE>" if data.mode == "custom" else data.exe_name
        enc = ", encrypted" if getattr(data, "encrypted", False) else ", plain"
        sz = f", {data.asset_size} B" if getattr(data, "asset_size", 0) else ""
        asset = f"{data.carrier}{enc}{sz}" if data.asset_present else "none"
        key_lbl = f"{data.key_file} ({'present' if data.key_present else 'missing'})" if data.key_file else "none"
        return [
            f"Source : {data.source_kind} ({data.source or 'none'})",
            f"Asset  : {asset}",
            f"Key    : {key_lbl}",
            f"Target : {data.target_dir} ({exe}, matches: {'yes' if data.installed_matches else 'no'})",
            f"Codecs : {', '.join(data.available_codecs)}",
        ]

    if hasattr(data, "raw_sha256") and hasattr(data, "carrier"):
        dim = f", {data.image_width}x{data.image_height}" if getattr(data, "image_width", 0) else ""
        auth = f"/{data.auth_method}" if getattr(data, "auth_method", "none") != "none" else ""
        enc = f", encrypted{auth}" if getattr(data, "encrypted", False) else ", plain"
        lines = [
            f"Carrier : {data.carrier} ({data.codec}{enc}{dim})",
            f"Size    : {data.raw_size} B",
            f"SHA-256 : {data.raw_sha256[:16]}",
        ]
        if hasattr(data, "perf"):
            lines.append(f"Perf    : {data.perf.total_ms} ms ({data.perf.throughput_mib_s:.2f} MiB/s)")
        return lines

    if hasattr(data, "launcher_updated") and hasattr(data, "action"):
        exe = "<REDACTED_EXE>" if data.action == "apply" else data.exe_name
        return [
            f"Action   : {data.action}{' (dry-run)' if data.dry_run else ''}",
            f"Binary   : {exe}",
            f"Launcher : {'updated' if data.launcher_updated else 'unchanged'}",
            f"Desktop  : {'updated' if getattr(data, 'desktop_updated', False) else 'unchanged'}",
        ]

    if dataclasses.is_dataclass(data) and not isinstance(data, type):
        data = dataclasses.asdict(data)

    if isinstance(data, dict):
        if "vs_version" in data and "installed_harmony_version" in data:
            bak = "present" if data.get("stock_backup_present") else "absent"
            tfms = data.get("preferred_tfms") or [""]
            loc_v = str(data.get("local_version") or data.get("installed_harmony_version") or "unknown")
            loc_src = str(data.get("local_source") or "stock")
            rem_v = str(data.get("remote_version") or "")
            rem_src = str(data.get("remote_source") or "unavailable")
            comp = str(data.get("comparison") or "unknown")
            rem_str = f"{rem_v} ({comp}, {rem_src})" if rem_v else f"unavailable ({rem_src})"
            return [
                f"Game    : {data['vs_version']} (Harmony {data['required_major_line']}.x, {tfms[0]})",
                f"Local   : {loc_v} ({loc_src})",
                f"Remote  : {rem_str}",
                f"Policy  : {data['configured_policy']} (flavor: {data['configured_flavor']}, backup: {bak})",
            ]
        if "releases" in data and isinstance(data["releases"], list):
            return [
                f"{r['version']:<12} {r['filesize']:<10}{' (active)' if r.get('active') else ''}"
                for r in data["releases"]
            ] or ["none"]
        if "versions" in data and isinstance(data["versions"], list):
            act = data.get("active", "")
            return [f"{v}{' (active)' if v == act else ''}" for v in data["versions"]] or ["none"]
        if "freed_bytes" in data and "removed_entries" in data:
            return [
                f"Mode      : {'dry-run' if data.get('dry_run') else 'live'}",
                f"Freed     : {data['freed_bytes']} B",
                f"Removed   : {data['removed_entries']} item(s)",
                f"Preserved : {len(data.get('preserved') or [])} item(s)",
            ]
        if "used_cached_archive" in data and "version" in data:
            src = "cache" if data["used_cached_archive"] else "network"
            return [
                f"Version   : {data['version']}{' (dry-run)' if data.get('dry_run') else ''}",
                f"Source    : {src} ({data.get('downloaded_bytes', 0)} B downloaded)",
                f"Preserved : {len(data.get('preserved_user_files') or [])} user file(s)",
            ]

        lines = []
        skip_keys = {"proof_path", "archive", "install_dir", "dll_path", "dll_sha256", "preferred_tfms"}
        for k, v in data.items():
            if k in skip_keys:
                continue
            lines.append(f"{k} : {v}")
        return lines or ["Done."]
    return [str(data)]


class _QueueSink:
    def __init__(self, q: "queue.Queue[StageEvent]") -> None:
        self._q = q

    def emit(self, event: StageEvent) -> None:
        self._q.put(event)


def _init_palette(theme: str) -> dict[str, int]:
    if theme in {"mono-dark", "mono-light"} or not curses.has_colors():
        return {
            "bg": curses.A_NORMAL,
            "bar": curses.A_REVERSE | curses.A_BOLD,
            "box": curses.A_NORMAL,
            "title": curses.A_BOLD,
            "sel": curses.A_REVERSE | curses.A_BOLD,
            "btn": curses.A_BOLD,
            "btn_sel": curses.A_REVERSE | curses.A_BOLD,
            "ro": curses.A_DIM,
            "scroll": curses.A_BOLD,
            "warn": curses.A_BOLD | curses.A_UNDERLINE,
        }
    curses.start_color()
    try:
        curses.use_default_colors()
    except curses.error:
        pass

    if theme == "cua":
        curses.init_pair(1, curses.COLOR_WHITE, curses.COLOR_BLUE)
        curses.init_pair(2, curses.COLOR_BLACK, curses.COLOR_WHITE)
        curses.init_pair(3, curses.COLOR_WHITE, curses.COLOR_BLUE)
        curses.init_pair(4, curses.COLOR_BLUE, curses.COLOR_WHITE)
        curses.init_pair(5, curses.COLOR_RED, curses.COLOR_WHITE)
    elif theme == "light":
        curses.init_pair(1, curses.COLOR_BLACK, curses.COLOR_WHITE)
        curses.init_pair(2, curses.COLOR_BLACK, curses.COLOR_WHITE)
        curses.init_pair(3, curses.COLOR_WHITE, curses.COLOR_BLUE)
        curses.init_pair(4, curses.COLOR_BLUE, curses.COLOR_WHITE)
        curses.init_pair(5, curses.COLOR_RED, curses.COLOR_WHITE)
    else:
        curses.init_pair(1, curses.COLOR_WHITE, curses.COLOR_BLACK)
        curses.init_pair(2, curses.COLOR_WHITE, curses.COLOR_BLACK)
        curses.init_pair(3, curses.COLOR_BLACK, curses.COLOR_CYAN)
        curses.init_pair(4, curses.COLOR_CYAN, curses.COLOR_BLACK)
        curses.init_pair(5, curses.COLOR_YELLOW, curses.COLOR_BLACK)

    return {
        "bg": curses.color_pair(1),
        "bar": curses.color_pair(1) | curses.A_BOLD,
        "box": curses.color_pair(2),
        "title": curses.color_pair(4) | curses.A_BOLD,
        "sel": curses.color_pair(3) | curses.A_BOLD,
        "btn": curses.color_pair(2) | curses.A_BOLD,
        "btn_sel": curses.color_pair(3) | curses.A_BOLD,
        "ro": curses.color_pair(4),
        "scroll": curses.color_pair(4) | curses.A_BOLD,
        "warn": curses.color_pair(5) | curses.A_BOLD,
    }


def _safe_add(win: Any, y: int, x: int, text: str, attr: int = 0) -> None:
    h, w = win.getmaxyx()
    if y < 0 or y >= h or x >= w:
        return
    avail = w - x - (1 if y == h - 1 else 0)
    if avail <= 0:
        return
    try:
        win.addnstr(y, x, text, avail, attr)
    except curses.error:
        pass


def _draw_chrome(stdscr: Any, pal: dict[str, int], backtitle: str, status_line: str) -> None:
    h, w = stdscr.getmaxyx()
    stdscr.bkgd(" ", pal["bg"])
    stdscr.erase()
    _safe_add(stdscr, 0, 0, backtitle.ljust(max(1, w - 1)), pal["bar"])
    _safe_add(stdscr, 1, 0, "=" * max(1, w - 1), pal["bar"])
    _safe_add(stdscr, h - 1, 0, status_line.ljust(max(1, w - 1)), pal["bar"])


def _draw_box(
    stdscr: Any,
    pal: dict[str, int],
    y0: int,
    x0: int,
    bh: int,
    bw: int,
    title: str,
    *,
    badge: str = "",
    more_up: bool = False,
    more_down: bool = False,
) -> None:
    for r in range(bh):
        _safe_add(stdscr, y0 + r, x0, " " * bw, pal["box"])
    top = "+" + ("-" * (bw - 2)) + "+"
    _safe_add(stdscr, y0, x0, top, pal["box"])
    _safe_add(stdscr, y0 + bh - 1, x0, top, pal["box"])
    for r in range(1, bh - 1):
        _safe_add(stdscr, y0 + r, x0, "|", pal["box"])
        _safe_add(stdscr, y0 + r, x0 + bw - 1, "|", pal["box"])

    t_lbl = f"[ {title} ]"
    _safe_add(stdscr, y0, x0 + 2, t_lbl[: max(1, bw - 4)], pal["title"])
    if badge:
        bx = x0 + bw - len(badge) - 2
        if bx > x0 + len(t_lbl) + 3:
            _safe_add(stdscr, y0, bx, badge, pal["scroll"])
    if more_up:
        up_lbl = "^ more ^"
        ux = x0 + max(2, (bw - len(up_lbl)) // 2)
        if ux > x0 + len(t_lbl) + 2:
            _safe_add(stdscr, y0, ux, up_lbl, pal["scroll"])
    if more_down:
        dn_lbl = "v more v"
        dx = x0 + bw - len(dn_lbl) - 2
        if dx > x0 + 2:
            _safe_add(stdscr, y0 + bh - 1, dx, dn_lbl, pal["scroll"])


def _draw_scrollbar(stdscr: Any, pal: dict[str, int], y_start: int, x_col: int, track: list[str]) -> None:
    for idx, ch in enumerate(track):
        attr = pal["scroll"] if ch in {"^", "#", "v"} else pal["box"]
        _safe_add(stdscr, y_start + idx, x_col, ch, attr)


def wrap_dialog_lines(lines: list[str], width: int) -> list[str]:
    """Wrap lines exceeding dialog width while preserving [RO] styling on continuations."""
    w = max(12, width)
    out: list[str] = []
    for ln in lines:
        if len(ln) <= w:
            out.append(ln)
            continue
        ro = ln.startswith("[RO]")
        cont_prefix = "[RO]   " if ro else "  "
        step = max(8, w - len(cont_prefix))
        out.append(ln[:w])
        rest = ln[w:]
        while rest:
            out.append(cont_prefix + rest[:step])
            rest = rest[step:]
    return out


def _show_text_dialog(stdscr: Any, pal: dict[str, int], backtitle: str, title: str, lines: list[str]) -> None:
    scroll = 0
    while True:
        h, w = stdscr.getmaxyx()
        bw = min(max(48, w - 6), 92)
        wrapped = wrap_dialog_lines(lines, bw - 6)
        bh = min(max(9, len(wrapped) + 6), max(10, h - 5))
        y0 = max(2, (h - bh) // 2)
        x0 = max(0, (w - bw) // 2)
        view_h = max(1, bh - 5)
        max_scroll = max(0, len(wrapped) - view_h)
        scroll = max(0, min(scroll, max_scroll))

        track = compute_scrollbar(len(wrapped), view_h, scroll)
        badge = format_viewport_badge(scroll, view_h, len(wrapped))
        has_sb = bool(track)
        content_w = bw - (6 if has_sb else 4)
        hint = " Up/Down: Scroll | Enter/Esc: Close " if has_sb else " Enter/Esc: Close "

        _draw_chrome(stdscr, pal, backtitle, hint)
        _draw_box(
            stdscr, pal, y0, x0, bh, bw, title,
            badge=badge, more_up=(scroll > 0), more_down=(scroll + view_h < len(wrapped)),
        )
        for idx in range(view_h):
            li = scroll + idx
            if li < len(wrapped):
                ln = wrapped[li]
                attr = pal["ro"] if ln.startswith("[RO]") else pal["box"]
                _safe_add(stdscr, y0 + 2 + idx, x0 + 2, ln[:content_w], attr)
        if has_sb:
            _draw_scrollbar(stdscr, pal, y0 + 2, x0 + bw - 3, track)
        btn = "< OK >"
        _safe_add(stdscr, y0 + bh - 2, x0 + (bw - len(btn)) // 2, btn, pal["btn_sel"])
        stdscr.refresh()

        ch = stdscr.getch()
        if ch in {10, 13, 27, ord("q"), ord("Q")}:
            return
        if ch == curses.KEY_UP:
            scroll -= 1
        elif ch == curses.KEY_DOWN:
            scroll += 1
        elif ch == curses.KEY_PPAGE:
            scroll -= view_h
        elif ch == curses.KEY_NPAGE:
            scroll += view_h
        elif ch == curses.KEY_HOME:
            scroll = 0
        elif ch == curses.KEY_END:
            scroll = max_scroll


def _confirm_dialog(stdscr: Any, pal: dict[str, int], backtitle: str, title: str, message: str) -> bool:
    focus_yes = False
    while True:
        h, w = stdscr.getmaxyx()
        bw = min(max(44, w - 16), 64)
        bh = 8
        y0 = max(2, (h - bh) // 2)
        x0 = max(0, (w - bw) // 2)
        _draw_chrome(stdscr, pal, backtitle, " Tab: Switch | Enter: Select | Esc: Cancel ")
        _draw_box(stdscr, pal, y0, x0, bh, bw, title)
        _safe_add(stdscr, y0 + 2, x0 + 2, message[: bw - 4], pal["warn"])
        b_yes = "< Confirm >"
        b_no = "< Cancel >"
        bx = x0 + max(2, (bw - (len(b_yes) + len(b_no) + 6)) // 2)
        _safe_add(stdscr, y0 + bh - 2, bx, b_yes, pal["btn_sel"] if focus_yes else pal["btn"])
        _safe_add(stdscr, y0 + bh - 2, bx + len(b_yes) + 6, b_no, pal["btn_sel"] if not focus_yes else pal["btn"])
        stdscr.refresh()

        ch = stdscr.getch()
        if ch in {27, ord("q"), ord("Q")}:
            return False
        if ch in {9, curses.KEY_LEFT, curses.KEY_RIGHT}:
            focus_yes = not focus_yes
        elif ch in {10, 13}:
            return focus_yes


def _pick_item_dialog(
    stdscr: Any,
    pal: dict[str, int],
    backtitle: str,
    title: str,
    choices: list[str],
) -> str | None:
    """Non-typable arrow-key picker dialog (strictly pre-validated options only)."""
    sel = 0
    scroll = 0
    focus_cancel = False
    while True:
        h, w = stdscr.getmaxyx()
        bw = min(max(46, w - 14), 68)
        bh = min(max(9, len(choices) + 6), max(10, h - 5))
        y0 = max(2, (h - bh) // 2)
        x0 = max(0, (w - bw) // 2)
        view_h = max(1, bh - 5)

        if sel < scroll:
            scroll = sel
        elif sel >= scroll + view_h:
            scroll = sel - view_h + 1
        max_scroll = max(0, len(choices) - view_h)
        scroll = max(0, min(scroll, max_scroll))

        track = compute_scrollbar(len(choices), view_h, scroll)
        badge = format_viewport_badge(scroll, view_h, len(choices))
        has_sb = bool(track)
        content_w = bw - (6 if has_sb else 4)

        _draw_chrome(stdscr, pal, backtitle, " Up/Down: Move | Enter: Select | Esc: Cancel ")
        _draw_box(
            stdscr, pal, y0, x0, bh, bw, title,
            badge=badge, more_up=(scroll > 0), more_down=(scroll + view_h < len(choices)),
        )
        for v_i in range(view_h):
            ci = scroll + v_i
            if ci >= len(choices):
                break
            is_sel = (not focus_cancel) and (ci == sel)
            line = f"{'> ' if is_sel else '  '}{choices[ci]}"
            _safe_add(stdscr, y0 + 2 + v_i, x0 + 2, line[:content_w].ljust(content_w), pal["sel"] if is_sel else pal["box"])
        if has_sb:
            _draw_scrollbar(stdscr, pal, y0 + 2, x0 + bw - 3, track)

        b_ok = "< Select >"
        b_can = "< Cancel >"
        bx = x0 + max(2, (bw - (len(b_ok) + len(b_can) + 6)) // 2)
        _safe_add(stdscr, y0 + bh - 2, bx, b_ok, pal["btn_sel"] if not focus_cancel else pal["btn"])
        _safe_add(stdscr, y0 + bh - 2, bx + len(b_ok) + 6, b_can, pal["btn_sel"] if focus_cancel else pal["btn"])
        stdscr.refresh()

        ch = stdscr.getch()
        if ch in {27, ord("q"), ord("Q")}:
            return None
        if ch in {9, curses.KEY_LEFT, curses.KEY_RIGHT}:
            focus_cancel = not focus_cancel
        elif ch == curses.KEY_UP:
            focus_cancel = False
            sel = (sel - 1) % len(choices)
        elif ch == curses.KEY_DOWN:
            focus_cancel = False
            sel = (sel + 1) % len(choices)
        elif ch in {10, 13, ord(" ")}:
            return None if focus_cancel else choices[sel]


def _toggle_options_dialog(
    stdscr: Any,
    pal: dict[str, int],
    backtitle: str,
    title: str,
    spec: Any,
    ro_context: list[str],
) -> dict[str, Any] | None:
    """Non-typable [RO] context + [TOGGLE] safety switches dialog (zero text input)."""
    toggles = list(tui_toggle_params(spec))
    if not toggles:
        return {}

    vals: dict[str, bool] = {p.name: bool(p.default) for p in toggles}
    idx = 0
    scroll = 0

    while True:
        h, w = stdscr.getmaxyx()
        bw = min(max(56, w - 8), 80)
        ro_lines = ro_context[:2]
        ro_h = (len(ro_lines) + 1) if ro_lines else 0
        bh = min(max(10, len(toggles) + ro_h + 7), max(12, h - 4))
        y0 = max(2, (h - bh) // 2)
        x0 = max(0, (w - bw) // 2)
        view_h = max(1, bh - ro_h - 6)

        if idx < len(toggles):
            if idx < scroll:
                scroll = idx
            elif idx >= scroll + view_h:
                scroll = idx - view_h + 1
        max_scroll = max(0, len(toggles) - view_h)
        scroll = max(0, min(scroll, max_scroll))

        track = compute_scrollbar(len(toggles), view_h, scroll)
        badge = format_viewport_badge(scroll, view_h, len(toggles))
        has_sb = bool(track)
        content_w = bw - (6 if has_sb else 4)
        hint = (
            " Space: Toggle | Up/Down: Move | Enter: Run | Esc: Cancel "
            if idx < len(toggles)
            else " Enter: Select | Tab: Move | Esc: Cancel "
        )

        _draw_chrome(stdscr, pal, backtitle, hint)
        _draw_box(
            stdscr, pal, y0, x0, bh, bw, title,
            badge=badge, more_up=(scroll > 0), more_down=(scroll + view_h < len(toggles)),
        )

        row_y = y0 + 2
        if ro_lines:
            for rln in ro_lines:
                _safe_add(stdscr, row_y, x0 + 2, rln[:content_w], pal["ro"])
                row_y += 1
            _safe_add(stdscr, row_y, x0 + 2, "-" * min(content_w, bw - 4), pal["ro"])
            row_y += 1

        for v_i in range(view_h):
            p_i = scroll + v_i
            if p_i >= len(toggles):
                break
            p = toggles[p_i]
            sel = idx == p_i
            line = format_toggle_row(p, vals[p.name], width=content_w)
            _safe_add(stdscr, row_y + v_i, x0 + 2, line.ljust(content_w), pal["sel"] if sel else pal["box"])

        if has_sb:
            _draw_scrollbar(stdscr, pal, row_y, x0 + bw - 3, track)

        b_run = "< Run >"
        b_can = "< Cancel >"
        bx = x0 + max(2, (bw - (len(b_run) + len(b_can) + 6)) // 2)
        _safe_add(stdscr, y0 + bh - 2, bx, b_run, pal["btn_sel"] if idx == len(toggles) else pal["btn"])
        _safe_add(stdscr, y0 + bh - 2, bx + len(b_run) + 6, b_can, pal["btn_sel"] if idx == len(toggles) + 1 else pal["btn"])
        stdscr.refresh()

        ch = stdscr.getch()
        if ch in {27, ord("q"), ord("Q")}:
            return None
        if ch == curses.KEY_UP:
            idx = (idx - 1) % (len(toggles) + 2)
        elif ch in {curses.KEY_DOWN, 9}:
            idx = (idx + 1) % (len(toggles) + 2)
        elif idx < len(toggles) and ch in {ord(" "), 10, 13}:
            p = toggles[idx]
            vals[p.name] = not vals[p.name]
        elif idx == len(toggles) and ch in {10, 13, ord(" ")}:
            return dict(vals)
        elif idx == len(toggles) + 1 and ch in {10, 13, ord(" ")}:
            return None


def _run_with_progress(
    stdscr: Any,
    pal: dict[str, int],
    backtitle: str,
    title: str,
    spec: Any,
    bus: Any,
    params: dict[str, Any],
) -> tuple[bool, Any]:
    q: "queue.Queue[StageEvent]" = queue.Queue()
    sink = _QueueSink(q)
    box_res: dict[str, Any] = {}

    def _worker() -> None:
        try:
            box_res["result"] = bus.dispatch(spec.id, params, sink=sink)
        except Exception as exc:
            box_res["error"] = exc

    th = threading.Thread(target=_worker, daemon=True)
    th.start()

    last_detail = f"Running {title}..."
    pct = 0
    stdscr.timeout(80)
    try:
        while th.is_alive() or not q.empty():
            while True:
                try:
                    ev = q.get_nowait()
                except queue.Empty:
                    break
                pct = min(100, int((ev.step * 100) / max(1, ev.total)))
                last_detail = ev.detail

            h, w = stdscr.getmaxyx()
            bw = min(max(46, w - 14), 68)
            bh = 8
            y0 = max(2, (h - bh) // 2)
            x0 = max(0, (w - bw) // 2)
            _draw_chrome(stdscr, pal, backtitle, " Working... ")
            _draw_box(stdscr, pal, y0, x0, bh, bw, title)

            bar_w = max(16, bw - 14)
            fill = int((pct * bar_w) / 100)
            bar = "[" + ("#" * fill) + ("-" * (bar_w - fill)) + f"] {pct:3d}%"
            _safe_add(stdscr, y0 + 2, x0 + 2, bar[: bw - 4], pal["title"])
            _safe_add(stdscr, y0 + 4, x0 + 2, last_detail[: bw - 4], pal["box"])
            stdscr.refresh()
            stdscr.getch()
    finally:
        stdscr.timeout(-1)

    if "error" in box_res:
        return (False, box_res["error"])
    return (True, box_res.get("result"))


def run_tui(
    bus_factory: Callable[[str | None], Any],
    *,
    initial_role: str | None = None,
    theme: str = "auto",
    supports_role_toggle: bool = False,
    suspend_for_priv: bool = False,
) -> int:
    """Launch menu submenu CUA curses TUI."""
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise VsRigError(
            "TTY required (use 'ssh -t' or CLI).",
            exit_code=2,
        )

    exec_handoff: list[str] = []

    def _main(stdscr: Any) -> int:
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        stdscr.keypad(True)

        active_role = initial_role
        bus = bus_factory(active_role)
        ver_meta = bus.dispatch("core.version").data
        active_theme = resolve_theme(theme, has_color=curses.has_colors())
        pal = _init_palette(active_theme)

        stack: list[tuple[str, tuple[MenuNode, ...], int, int]] = []
        root_idx = 0
        root_scroll = 0
        focus_exit = False

        while True:
            cfg = bus.config()
            role_now = getattr(cfg, "role", None) if supports_role_toggle else None
            exts = discover_addons(cfg)
            root_title = str(ver_meta.get("title") or "Menu")
            root_nodes = build_menu_tree(bus.actions(), active_role=role_now, extensions=exts)

            if stack:
                crumb = " > ".join([root_title, *(s[0] for s in stack)])
                cur_title, cur_nodes, sel_idx, scroll = stack[-1]
                in_sub = True
            else:
                crumb = root_title
                cur_title = root_title
                cur_nodes = root_nodes
                sel_idx = min(root_idx, max(0, len(cur_nodes) - 1))
                scroll = root_scroll
                in_sub = False

            h, w = stdscr.getmaxyx()
            role_tag = role_now.upper() if role_now else ""
            backtitle = format_backtitle(
                str(ver_meta.get("title") or ver_meta.get("app")),
                str(ver_meta.get("version")),
                str(ver_meta.get("copyright")),
                w,
                role_tag=role_tag,
            )

            bw = min(max(56, w - 10), 78)
            bh = min(max(10, len(cur_nodes) + 6), max(12, h - 5))
            y0 = max(2, (h - bh) // 2)
            x0 = max(0, (w - bw) // 2)
            list_h = max(1, bh - 5)

            if sel_idx < scroll:
                scroll = sel_idx
            elif sel_idx >= scroll + list_h:
                scroll = sel_idx - list_h + 1
            max_scroll = max(0, len(cur_nodes) - list_h)
            scroll = max(0, min(scroll, max_scroll))
            if in_sub:
                stack[-1] = (cur_title, cur_nodes, sel_idx, scroll)
            else:
                root_scroll = scroll

            track = compute_scrollbar(len(cur_nodes), list_h, scroll)
            badge = format_viewport_badge(scroll, list_h, len(cur_nodes))
            has_sb = bool(track)
            content_w = bw - (6 if has_sb else 4)

            if in_sub:
                status_line = " Up/Down: Move | Enter: Open | Esc: Back | t: Theme | q: Quit "
            else:
                r_part = " r: Role |" if supports_role_toggle else ""
                status_line = f" Up/Down: Move | Enter: Open |{r_part} a: About | t: Theme | q: Quit "

            _draw_chrome(stdscr, pal, backtitle, status_line)
            _draw_box(
                stdscr, pal, y0, x0, bh, bw, crumb,
                badge=badge, more_up=(scroll > 0), more_down=(scroll + list_h < len(cur_nodes)),
            )

            for v_i in range(list_h):
                r_i = scroll + v_i
                if r_i >= len(cur_nodes):
                    break
                node = cur_nodes[r_i]
                is_sel = (not focus_exit) and (r_i == sel_idx)
                row_txt = format_menu_row(node, selected=is_sel, width=content_w)
                attr = pal["sel"] if is_sel else (pal["ro"] if node.readonly_view else pal["box"])
                _safe_add(stdscr, y0 + 2 + v_i, x0 + 2, row_txt, attr)

            if has_sb:
                _draw_scrollbar(stdscr, pal, y0 + 2, x0 + bw - 3, track)

            b_ok = "< Select >"
            b_ex = "< Back >" if in_sub else "< Quit >"
            bx = x0 + max(2, (bw - (len(b_ok) + len(b_ex) + 6)) // 2)
            _safe_add(stdscr, y0 + bh - 2, bx, b_ok, pal["btn_sel"] if not focus_exit else pal["btn"])
            _safe_add(stdscr, y0 + bh - 2, bx + len(b_ok) + 6, b_ex, pal["btn_sel"] if focus_exit else pal["btn"])
            stdscr.refresh()

            ch = stdscr.getch()
            if ch in {ord("q"), ord("Q")}:
                return 0
            if ch == 27:
                if in_sub:
                    stack.pop()
                    focus_exit = False
                    continue
                return 0
            if ch in {ord("a"), ord("A"), curses.KEY_F1}:
                _show_text_dialog(stdscr, pal, backtitle, "About", build_about_lines(ver_meta))
                continue
            if ch in {ord("t"), ord("T")}:
                ti = THEME_CYCLE.index(active_theme) if active_theme in THEME_CYCLE else 0
                active_theme = resolve_theme(THEME_CYCLE[(ti + 1) % len(THEME_CYCLE)], has_color=curses.has_colors())
                pal = _init_palette(active_theme)
                continue
            if supports_role_toggle and not in_sub and ch in {ord("r"), ord("R")}:
                active_role = "server" if role_now == "client" else "client"
                bus = bus_factory(active_role)
                root_idx = 0
                root_scroll = 0
                focus_exit = False
                continue
            if ch in {9, curses.KEY_LEFT, curses.KEY_RIGHT}:
                if ch == curses.KEY_LEFT and in_sub and not focus_exit:
                    stack.pop()
                    continue
                focus_exit = not focus_exit
                continue
            if ch in {curses.KEY_UP, curses.KEY_PPAGE} and cur_nodes:
                focus_exit = False
                step = list_h if ch == curses.KEY_PPAGE else 1
                sel_idx = max(0, sel_idx - step) if ch == curses.KEY_PPAGE else (sel_idx - 1) % len(cur_nodes)
                if in_sub:
                    stack[-1] = (cur_title, cur_nodes, sel_idx, scroll)
                else:
                    root_idx = sel_idx
                continue
            if ch in {curses.KEY_DOWN, curses.KEY_NPAGE} and cur_nodes:
                focus_exit = False
                step = list_h if ch == curses.KEY_NPAGE else 1
                sel_idx = min(len(cur_nodes) - 1, sel_idx + step) if ch == curses.KEY_NPAGE else (sel_idx + 1) % len(cur_nodes)
                if in_sub:
                    stack[-1] = (cur_title, cur_nodes, sel_idx, scroll)
                else:
                    root_idx = sel_idx
                continue
            if ch in {10, 13, ord(" ")}:
                if focus_exit:
                    if in_sub:
                        stack.pop()
                        focus_exit = False
                        continue
                    return 0
                if not cur_nodes:
                    continue
                node = cur_nodes[sel_idx]
                if node.is_submenu:
                    stack.append((node.label, node.children, 0, 0))
                    focus_exit = False
                    continue

                spec = node.spec
                assert spec is not None
                target_bus = node.ext.bus_factory(None) if node.ext is not None else bus
                need_suspend = node.ext.suspend_for_priv if node.ext is not None else suspend_for_priv
                dlg_title = f"{crumb} > {node.label}" if in_sub else node.label

                if node.picker_kind:
                    rel_data = target_bus.dispatch("release.list", {"remote": False}).data
                    vers = list(rel_data.get("versions") or [])
                    act_v = str(rel_data.get("active") or "")
                    cands = [v for v in vers if v != act_v] if node.picker_kind == "installed_inactive" else vers
                    if not cands:
                        _show_text_dialog(stdscr, pal, backtitle, dlg_title, ["No eligible installed versions available."])
                        continue
                    picked = _pick_item_dialog(stdscr, pal, backtitle, dlg_title, cands)
                    if picked is None:
                        continue
                    params: dict[str, Any] = {"ver": picked}
                    if spec.id == "release.remove":
                        params["confirm"] = True
                else:
                    ro_ctx = build_readonly_context(target_bus.config())
                    picked_opts = _toggle_options_dialog(stdscr, pal, backtitle, dlg_title, spec, ro_ctx)
                    if picked_opts is None:
                        continue
                    params = picked_opts
                    if spec.id == "core.clean" and not params.get("dry_run"):
                        params["confirm"] = True

                if spec.mutates and not params.get("dry_run"):
                    if not _confirm_dialog(stdscr, pal, backtitle, dlg_title, f"Proceed with {dlg_title}?"):
                        continue

                if need_suspend and spec.needs_root == "conditional" and not params.get("dry_run"):
                    curses.def_prog_mode()
                    curses.endwin()
                    try:
                        res = target_bus.dispatch(spec.id, params)
                        ok, payload = (True, res)
                    except Exception as exc:
                        ok, payload = (False, exc)
                    curses.reset_prog_mode()
                    stdscr.refresh()
                else:
                    ok, payload = _run_with_progress(stdscr, pal, backtitle, dlg_title, spec, target_bus, params)

                if not ok:
                    msg = getattr(payload, "message", str(payload))
                    _show_text_dialog(stdscr, pal, backtitle, f"{dlg_title} Error", [f"ERROR: {msg}"])
                    continue

                if isinstance(payload.data, dict) and payload.data.get("mode") == "exec":
                    exec_handoff.extend(str(x) for x in payload.data["exec_argv"])
                    return 0

                _show_text_dialog(stdscr, pal, backtitle, dlg_title, format_result_lines(spec.id, payload.data))

    rc = curses.wrapper(_main)
    if exec_handoff:
        os.execv(exec_handoff[0], exec_handoff)
    return rc
