# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.7+20261211
"""Static compliance, decoupling, and leak auditor for VSRig."""

from __future__ import annotations

import ast
import importlib
import inspect
import py_compile
import re
import sys
import tomllib
from pathlib import Path

URL_RE = re.compile(r"https?://[A-Za-z0-9]")
FORBIDDEN_IMPORTS = {"argparse", "getpass", "curses", "rich", "textual", "typer", "click"}
FORBIDDEN_CALLS = {"print", "input", "exit", "quit"}
SPDX_RE = re.compile(r"SPDX-License-Identifier:\s*(MIT|CC0-1\.0|0BSD)")
FILE_VER_RE = re.compile(r"File-Version:\s*0\.1\.0-alpha\.\d+\+\d{8}")
EXPECTED_PROJ_VER = "0.1.0-alpha.1+20260931"
REQUIRED_CFG_VERBS = frozenset({"config ls", "config get", "config set", "config unset", "config check"})
FORBIDDEN_LEAKS = (
    "playvintagestory",
    "project 1",
    "project 2",
    "project 3",
    "project1",
    "project2",
    "project3",
    "layer 2",
    "layer 3",
    "future tui",
    "classic retro",
    "oracle linux 9",
    "bcp 14",
    "nist sp",
    "wcag",
)


def _discover_bus(mod_root: Path) -> tuple[str, str]:
    src = mod_root / "src"
    for api_file in sorted(src.glob("*/api.py")):
        pkg = api_file.parent.name
        mod_name = f"{pkg}.api"
        if str(src) not in sys.path:
            sys.path.insert(0, str(src))
        mod = importlib.import_module(mod_name)
        for name, obj in inspect.getmembers(mod, inspect.isclass):
            if name.endswith("ActionBus") and obj.__module__ == mod_name:
                return (mod_name, name)
    raise AssertionError(f"[DISCOVERY] Missing src/*/api.py *ActionBus in {mod_root}")


def _iter_module_files(mod_root: Path, *, skip_extensions_subdir: bool = False) -> list[Path]:
    out: list[Path] = []
    for f in sorted(mod_root.rglob("*")):
        if not f.is_file():
            continue
        rel_parts = f.relative_to(mod_root).parts
        if "__pycache__" in rel_parts or ".git" in rel_parts:
            continue
        if skip_extensions_subdir and rel_parts and rel_parts[0] == "extensions":
            continue
        out.append(f)
    return out


def audit_module(label: str, mod_root: Path, *, check_docs: bool = False, skip_ext: bool = False) -> tuple[int, list[str]]:
    files = _iter_module_files(mod_root, skip_extensions_subdir=skip_ext)
    for f in files:
        raw = f.read_bytes()
        bad = sorted({hex(b) for b in raw if b != 10 and not (32 <= b <= 126)})
        assert not bad, f"[ASCII] Non-ASCII or control byte in {f}: {bad}"
        txt = f.read_text(encoding="utf-8")

        if f.name != "audit.py":
            low = txt.lower()
            for leak in FORBIDDEN_LEAKS:
                assert leak not in low, f"[LEAK] Forbidden term '{leak}' in {f}"

        rel_parts = f.relative_to(mod_root).parts
        in_licenses = bool(rel_parts and rel_parts[0] == "LICENSES")
        in_github = bool(rel_parts and rel_parts[0] == ".github")
        is_dotfile = f.name in {".gitignore", ".gitattributes", "REUSE.toml"}

        if not (in_licenses or in_github or is_dotfile):
            assert FILE_VER_RE.search(txt), f"[VERSION] Missing File-Version in {f}"
        if (f.suffix in {".py", ".sh", ".toml"} or f.parent.name == "bin") and not is_dotfile:
            assert SPDX_RE.search(txt), f"[SPDX] Missing SPDX-License-Identifier in {f}"

        if f.suffix == ".toml":
            tdoc = tomllib.loads(txt)
            if f.name in {"defaults.toml", "actions.toml"}:
                assert tdoc.get("schema_version") == EXPECTED_PROJ_VER, (
                    f"[VERSION] {f} schema_version={tdoc.get('schema_version')} != {EXPECTED_PROJ_VER}"
                )

        if f.suffix == ".py":
            py_compile.compile(str(f), doraise=True)
            tree = ast.parse(txt, filename=str(f))
            if "src" in f.parts:
                assert not URL_RE.search(txt), f"[DATA] Hardcoded URL in {f}"
            if "tui" in f.parts and f.name == "app.py":
                assert "[EDIT]" not in txt, f"[TUI] Editable text widget forbidden in {f}"
                assert "chr(" not in txt, f"[TUI] Free-text input forbidden in {f}"
            if "term" in f.parts:
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for a in node.names:
                            assert a.name.split(".")[0] != "curses" and ".tui" not in a.name, (
                                f"[DECOUPLE] Static import {a.name} forbidden in {f}"
                            )
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        assert node.module.split(".")[0] != "curses" and ".tui" not in node.module, (
                            f"[DECOUPLE] Static import {node.module} forbidden in {f}"
                        )
            if "core" in f.parts or f.name in {"api.py", "addons.py", "addon.py"}:
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for a in node.names:
                            top = a.name.split(".")[0]
                            assert top not in FORBIDDEN_IMPORTS and ".term" not in a.name, (
                                f"[ISOLATION] Forbidden import {a.name} in {f}"
                            )
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        top = node.module.split(".")[0]
                        assert top not in FORBIDDEN_IMPORTS and ".term" not in node.module, (
                            f"[ISOLATION] Forbidden import {node.module} in {f}"
                        )
                    elif isinstance(node, ast.Call):
                        if isinstance(node.func, ast.Name) and node.func.id in FORBIDDEN_CALLS:
                            raise AssertionError(f"[ISOLATION] Forbidden call {node.func.id}() in {f}")
                        if (
                            isinstance(node.func, ast.Attribute)
                            and node.func.attr == "exit"
                            and isinstance(node.func.value, ast.Name)
                            and node.func.value.id == "sys"
                        ):
                            raise AssertionError(f"[ISOLATION] Forbidden sys.exit() in {f}")

    api_mod, bus_cls = _discover_bus(mod_root)
    mod = importlib.import_module(api_mod)
    bus = getattr(mod, bus_cls)(repo_root=mod_root)
    specs = mod.load_actions(mod_root)
    spec_ids = {s.id for s in specs}
    assert spec_ids == set(bus.supported_actions()), f"[PARITY] {label}: {spec_ids} != {bus.supported_actions()}"

    cli_verbs = [s.cli for s in specs]
    assert len(cli_verbs) == len(set(cli_verbs)), f"[GRAMMAR] Duplicate CLI verb in {label}: {cli_verbs}"
    req_set = {"version", "status", "proof"}
    if any(v.startswith("config ") for v in cli_verbs):
        req_set |= REQUIRED_CFG_VERBS
    for req_v in req_set:
        assert req_v in set(cli_verbs), f"[GRAMMAR] {label} missing verb '{req_v}'"
    for s in specs:
        assert s.needs_root in {"never", "conditional", "auto", "always"}, f"[GRAMMAR] Invalid needs_root on {s.id}"
        if s.cli in {"config set", "config unset"}:
            assert s.cli_only, f"[TUI] {s.id} must be cli_only=true"

    if check_docs:
        for req_file in ("REUSE.toml", "LICENSES/MIT.txt", "LICENSES/CC0-1.0.txt", "README.md", "SECURITY.md", "docs/GUIDE.md"):
            assert (mod_root / req_file).is_file(), f"[DOCS] Missing {req_file}"
        reuse_doc = tomllib.loads((mod_root / "REUSE.toml").read_text(encoding="ascii"))
        assert reuse_doc.get("version") == 1, "[REUSE] REUSE.toml must set version = 1"
        for md_rel in ("README.md", "docs/GUIDE.md"):
            mtxt = (mod_root / md_rel).read_text(encoding="utf-8")
            assert mtxt.count("```") % 2 == 0, f"[DOCS] Unbalanced code fence in {md_rel}"

    print(f"  [PASS] {label:<14}: files={len(files):<2} | actions={len(specs):<2} | OK")
    return (len(files), cli_verbs)


def main() -> int:
    repo = Path(sys.argv[1]).resolve()
    total, core_verbs = audit_module("vsrig (core)", repo, check_docs=True, skip_ext=True)

    core_files = _iter_module_files(repo, skip_extensions_subdir=True)
    for f in core_files:
        if f.name == "audit.py" or f.suffix == ".md":
            continue
        low = f.read_text(encoding="utf-8", errors="ignore").lower()
        for term in ("zerotier", "vsrig_net", "vsrig_bin", "vsb1", "vsb2"):
            assert term not in low, f"[DECOUPLE] Extension term '{term}' leaked into {f}"
    print("  [PASS] Core decoupling verified")

    ext_root = repo / "extensions"
    ext_dirs = sorted(p.parent for p in ext_root.glob("*/extension.toml")) if ext_root.is_dir() else []
    ext_summary: list[str] = []
    for ext_dir in ext_dirs:
        manifest = tomllib.loads((ext_dir / "extension.toml").read_text(encoding="ascii"))
        ext_src = (ext_dir / str(manifest["src_path"])).resolve()
        if str(ext_src) not in sys.path:
            sys.path.insert(0, str(ext_src))
        addon_mod = importlib.import_module(str(manifest["module"]))
        desc = getattr(addon_mod, str(manifest["factory"]))()
        assert desc.namespace == ext_dir.name, f"[EXT] Namespace mismatch: {desc.namespace} != {ext_dir.name}"
        cnt, verbs = audit_module(f"ext/{ext_dir.name}", ext_dir, check_docs=False, skip_ext=False)
        total += cnt
        ext_summary.append(f"{ext_dir.name}({len(verbs)})")
        for other in ext_dirs:
            if other == ext_dir:
                continue
            other_pkg = f"vsrig_{other.name}"
            for ef in _iter_module_files(ext_dir):
                low = ef.read_text(encoding="utf-8", errors="ignore").lower()
                assert other_pkg not in low, f"[DECOUPLE] Cross-extension ref '{other_pkg}' in {ef}"

    print(f"  [PASS] Audited {total} files (core={len(core_verbs)}, ext={', '.join(ext_summary)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
