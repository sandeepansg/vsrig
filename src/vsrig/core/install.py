# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.2+20261211
"""Pure core provisioner for Vintage Story Linux client and x86_64/aarch64 headless server."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import tarfile
import zipfile
from pathlib import Path

from vsrig.core.config import RuntimeConfig, parse_semver_key
from vsrig.core.models import (
    EventSink,
    NullEventSink,
    RunMetrics,
    StageEvent,
    SyncResult,
    VsRigError,
)
from vsrig.core.net import (
    download_resumable,
    fetch_cached_json,
    hash_file,
    parse_official_releases,
    resolve_arm64_overlay_asset,
)
from vsrig.core.probe import (
    active_version,
    has_exact_dotnet_major,
    has_role_binary,
    list_installed_versions,
    parse_dotnet_runtimes,
    probe_host,
)
from vsrig.core.proof import emit_vsp1_proof, snapshot_mounts


def _safe_rel_path(member_name: str) -> Path:
    p = Path(member_name)
    if p.is_absolute() or ".." in p.parts:
        raise VsRigError(f"Unsafe archive path rejected: {member_name}", exit_code=1)
    return p


def extract_archive_safe(archive: Path, dest_dir: Path, *, collapse_single_root: bool = True) -> None:
    """Safely extract .tar.gz or .zip with path-traversal and symlink-escape guards."""
    dest_dir.parent.mkdir(parents=True, exist_ok=True)
    staging = dest_dir.parent / f".extract_{dest_dir.name}_{os.getpid()}"
    shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir(parents=True, exist_ok=True)
    try:
        if archive.suffix == ".zip":
            with zipfile.ZipFile(archive, "r") as zf:
                for info in zf.infolist():
                    _safe_rel_path(info.filename)
                zf.extractall(staging)
        else:
            with tarfile.open(archive, "r|gz") as tf:
                for m in tf:
                    _safe_rel_path(m.name)
                    if m.issym() or m.islnk():
                        _safe_rel_path(m.linkname)
                    tf.extract(m, path=staging, filter="data")

        src_root = staging
        if collapse_single_root:
            entries = list(staging.iterdir())
            if len(entries) == 1 and entries[0].is_dir():
                src_root = entries[0]

        for exe_name in ("Vintagestory", "VintagestoryServer", "run.sh", "server.sh"):
            ep = src_root / exe_name
            if ep.is_file():
                os.chmod(ep, 0o755)

        write_install_manifest(src_root)
        if dest_dir.exists():
            shutil.rmtree(dest_dir)
        os.replace(src_root, dest_dir)
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def apply_arm64_server_overlay(cfg: RuntimeConfig, install_dir: Path, overlay_archive: Path) -> None:
    """Remove x64-only server entries and overlay official VintagestoryServerArm64 release."""
    for entry_name in cfg.data["release"]["arm64_remove_entries"]:
        target = install_dir / str(entry_name)
        if target.is_dir() and not target.is_symlink():
            shutil.rmtree(target)
        elif target.exists() or target.is_symlink():
            target.unlink()

    tmp_ov = install_dir.parent / f".arm64_ov_{os.getpid()}"
    try:
        extract_archive_safe(overlay_archive, tmp_ov, collapse_single_root=True)
        # If overlay archive contains a nested 'server/' directory, descend into it
        if (tmp_ov / "server").is_dir() and has_role_binary(tmp_ov / "server", "server"):
            src = tmp_ov / "server"
        else:
            src = tmp_ov
        for item in src.iterdir():
            dst = install_dir / item.name
            if dst.is_dir() and not dst.is_symlink():
                shutil.rmtree(dst)
            elif dst.exists() or dst.is_symlink():
                dst.unlink()
            shutil.move(str(item), str(dst))
        for exe_name in ("VintagestoryServer", "server.sh"):
            ep = install_dir / exe_name
            if ep.is_file():
                os.chmod(ep, 0o755)
        write_install_manifest(install_dir)
    finally:
        shutil.rmtree(tmp_ov, ignore_errors=True)


def switch_version(cfg: RuntimeConfig, ver: str, metrics: RunMetrics) -> Path:
    """Atomically repoint role 'current' symlink to versions/<ver>."""
    target = cfg.versions_dir / ver
    if not (target.is_dir() and has_role_binary(target, cfg.role)):
        raise VsRigError(f"Installed {cfg.role} version '{ver}' not found in {cfg.versions_dir}", exit_code=2)
    if cfg.current_link.is_symlink() and cfg.current_link.exists():
        if cfg.current_link.resolve() == target.resolve():
            metrics.idempotent_skips += 1
            return target
    cfg.role_data_dir.mkdir(parents=True, exist_ok=True)
    tmp_ln = cfg.role_data_dir / f".current.tmp.{os.getpid()}"
    tmp_ln.unlink(missing_ok=True)
    tmp_ln.symlink_to(target)
    os.replace(tmp_ln, cfg.current_link)
    metrics.files_mutated += 1
    return target


def remove_version(cfg: RuntimeConfig, ver: str, metrics: RunMetrics) -> None:
    """Remove an inactive installed version."""
    target = cfg.versions_dir / ver
    if not target.is_dir():
        raise VsRigError(f"Version '{ver}' is not installed for role={cfg.role}.", exit_code=2)
    if cfg.current_link.is_symlink() and cfg.current_link.exists():
        if cfg.current_link.resolve() == target.resolve():
            raise VsRigError(f"Cannot remove active {cfg.role} version '{ver}'; switch first.", exit_code=2)
    shutil.rmtree(target)
    metrics.files_mutated += 1


def prune_old_versions(cfg: RuntimeConfig, protect_ver: str, metrics: RunMetrics) -> None:
    """Keep newest N SemVer versions plus active protected version."""
    keep = int(cfg.data["release"]["keep_versions"])
    installed = sorted(list_installed_versions(cfg), key=parse_semver_key, reverse=True)
    for idx, ver in enumerate(installed, start=1):
        if idx > keep and ver != protect_ver:
            shutil.rmtree(cfg.versions_dir / ver, ignore_errors=True)
            metrics.files_mutated += 1


def ensure_dotnet(
    cfg: RuntimeConfig,
    game_version: str,
    arch: str,
    metrics: RunMetrics,
    sink: EventSink,
    *,
    dry_run: bool = False,
    offline: bool = False,
) -> tuple[str, Path]:
    """Ensure exact matching .NET major runtime is installed (isolated by default)."""
    channel = cfg.required_dotnet_channel(game_version)
    iso_bin = cfg.dotnet_dir / "dotnet"
    if has_exact_dotnet_major(parse_dotnet_runtimes(iso_bin), channel):
        metrics.idempotent_skips += 1
        return (channel, cfg.dotnet_dir)

    mode = str(cfg.data["runtime"]["dotnet_mode"])
    if mode != "isolated":
        sys_dn = shutil.which("dotnet")
        if sys_dn and has_exact_dotnet_major(parse_dotnet_runtimes(Path(sys_dn)), channel):
            metrics.idempotent_skips += 1
            return (channel, Path(sys_dn).resolve().parent)

    if dry_run:
        return (channel, cfg.dotnet_dir)
    if offline:
        raise VsRigError(f"Exact .NET {channel} runtime missing and --offline is set.", exit_code=1)

    bash = shutil.which("bash")
    if not bash:
        raise VsRigError("bash is required to execute dotnet-install.sh.", exit_code=1)

    dn_url = str(cfg.data["runtime"]["dotnet_install_url"])
    dn_script = cfg.cache_dir / "dotnet-install.sh"
    download_resumable(cfg, dn_script, (dn_url,), metrics, sink, stage_id="runtime:dotnet", step=4, total_steps=5)
    os.chmod(dn_script, 0o755)
    cfg.dotnet_dir.mkdir(parents=True, exist_ok=True)
    dn_arch = "arm64" if arch == "aarch64" else "x64"

    proc = subprocess.run(
        [
            bash,
            str(dn_script),
            "--channel",
            channel,
            "--runtime",
            "dotnet",
            "--architecture",
            dn_arch,
            "--install-dir",
            str(cfg.dotnet_dir),
            "--no-path",
        ],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    if proc.returncode != 0 or not has_exact_dotnet_major(parse_dotnet_runtimes(iso_bin), channel):
        raise VsRigError(f"Failed installing .NET {channel} ({dn_arch}): {proc.stderr.strip()}", exit_code=1)
    metrics.files_mutated += 1
    return (channel, cfg.dotnet_dir)


def ensure_desktop_entry(
    cfg: RuntimeConfig,
    launcher: Path,
    metrics: RunMetrics,
    *,
    dry_run: bool = False,
    refresh_launcher: bool = False,
) -> Path:
    """Create or refresh XDG .desktop entry pointing cleanly at launch-vintagestory.sh."""
    desk_id = str(cfg.data["desktop"]["desktop_id"])
    desk_name = str(cfg.data["desktop"]["desktop_name"])
    desk_path = cfg.apps_dir / desk_id
    if desk_path.is_file() and not refresh_launcher:
        metrics.idempotent_skips += 1
        return desk_path
    if dry_run:
        return desk_path

    icon_val = "vintagestory"
    for cand in (
        cfg.current_link / "assets" / "gameicon.xpm",
        cfg.current_link / "vintagestory.xpm",
        cfg.current_link / "assets" / "vintagestory.png",
    ):
        if cand.is_file():
            icon_val = str(cand)
            break

    cfg.apps_dir.mkdir(parents=True, exist_ok=True)
    body = "\n".join(
        [
            "[Desktop Entry]",
            "Type=Application",
            "Version=1.0",
            f"Name={desk_name}",
            "Comment=Wilderness survival sandbox voxel game",
            f"Exec={launcher}",
            f"Icon={icon_val}",
            "Terminal=false",
            "Categories=Game;",
            "StartupWMClass=Vintagestory",
            "",
        ]
    )
    tmp = desk_path.with_suffix(".desktop.tmp")
    tmp.write_text(body, encoding="ascii")
    os.chmod(tmp, 0o644)
    os.replace(tmp, desk_path)
    metrics.files_mutated += 1
    return desk_path


def ensure_launcher_and_unit(
    cfg: RuntimeConfig,
    dotnet_root: Path,
    metrics: RunMetrics,
    *,
    dry_run: bool = False,
    refresh_launcher: bool = False,
) -> tuple[Path, Path | None]:
    """Create non-destructive client launcher OR headless server wrapper + systemd --user unit."""
    if cfg.role == "server":
        wrapper = cfg.bin_dir / "run-server.sh"
        svc_name = str(cfg.data["server"]["service_name"])
        unit_path = cfg.systemd_user_dir / f"{svc_name}.service"
        if not dry_run:
            cfg.bin_dir.mkdir(parents=True, exist_ok=True)
            cfg.server_data_dir.mkdir(parents=True, exist_ok=True)
            if not (wrapper.is_file() and os.access(wrapper, os.X_OK)) or refresh_launcher:
                script = "\n".join(
                    [
                        "#!/bin/sh",
                        f"# SPDX-License-Identifier: {cfg.license_id}",
                        f"# {cfg.copyright_notice()}",
                        "set -eu",
                        f'APP_DIR="{cfg.current_link}"',
                        f'DATA_DIR="{cfg.server_data_dir}"',
                        f'export DOTNET_ROOT="{dotnet_root}"',
                        f'export PATH="{dotnet_root}:$PATH"',
                        'mkdir -p "$DATA_DIR"',
                        'cd "$APP_DIR"',
                        'if [ -f "$APP_DIR/VintagestoryServer.dll" ]; then',
                        '  exec "$DOTNET_ROOT/dotnet" "$APP_DIR/VintagestoryServer.dll" --dataPath "$DATA_DIR" "$@"',
                        'elif [ -x "$APP_DIR/VintagestoryServer" ]; then',
                        '  exec "$APP_DIR/VintagestoryServer" --dataPath "$DATA_DIR" "$@"',
                        "else",
                        '  echo "Server binary missing under $APP_DIR" >&2',
                        "  exit 1",
                        "fi",
                        "",
                    ]
                )
                tmp = wrapper.with_suffix(".sh.tmp")
                tmp.write_text(script, encoding="ascii")
                os.chmod(tmp, 0o755)
                os.replace(tmp, wrapper)
                metrics.files_mutated += 1
            else:
                metrics.idempotent_skips += 1

            cfg.systemd_user_dir.mkdir(parents=True, exist_ok=True)
            if not unit_path.is_file() or refresh_launcher:
                unit = "\n".join(
                    [
                        "[Unit]",
                        f"Description=Vintage Story Headless Server ({cfg.title})",
                        "After=network-online.target",
                        "Wants=network-online.target",
                        "",
                        "[Service]",
                        "Type=simple",
                        f"ExecStart={wrapper}",
                        "Restart=on-failure",
                        "RestartSec=10",
                        "",
                        "[Install]",
                        "WantedBy=default.target",
                        "",
                    ]
                )
                tmp_u = unit_path.with_suffix(".service.tmp")
                tmp_u.write_text(unit, encoding="ascii")
                os.chmod(tmp_u, 0o644)
                os.replace(tmp_u, unit_path)
                metrics.files_mutated += 1
            else:
                metrics.idempotent_skips += 1
        return (wrapper, unit_path)

    # Client launcher (non-destructive: preserves existing CustomApp launcher unless refreshed)
    launcher = cfg.bin_dir / "launch-vintagestory.sh"
    if launcher.is_file() and os.access(launcher, os.X_OK) and not refresh_launcher:
        metrics.idempotent_skips += 1
        return (launcher, None)
    if dry_run:
        return (launcher, None)

    exe = str(cfg.data["launcher"]["filename"])
    cfg.bin_dir.mkdir(parents=True, exist_ok=True)
    script = "\n".join(
        [
            "#!/bin/sh",
            f"# SPDX-License-Identifier: {cfg.license_id}",
            f"# {cfg.copyright_notice()}",
            "set -eu",
            f'APP_DIR="{cfg.current_link}"',
            f'MAIN_EXE="{exe}"',
            'if [ ! -x "$APP_DIR/$MAIN_EXE" ]; then',
            '  echo "Executable not found: $APP_DIR/$MAIN_EXE" >&2',
            "  exit 1",
            "fi",
            f'export DOTNET_ROOT="{dotnet_root}"',
            f'export PATH="{dotnet_root}:$PATH"',
            'cd "$APP_DIR"',
            'exec "$APP_DIR/$MAIN_EXE" "$@"',
            "",
        ]
    )
    tmp = launcher.with_suffix(".sh.tmp")
    tmp.write_text(script, encoding="ascii")
    os.chmod(tmp, 0o755)
    os.replace(tmp, launcher)
    metrics.files_mutated += 1
    ensure_desktop_entry(cfg, launcher, metrics, dry_run=dry_run, refresh_launcher=refresh_launcher)
    return (launcher, None)


def sync(
    cfg: RuntimeConfig,
    *,
    version: str | None = None,
    channel: str | None = None,
    dry_run: bool = False,
    offline: bool = False,
    refresh_launcher: bool = False,
    sink: EventSink | None = None,
    arch_override: str | None = None,
) -> SyncResult:
    """Execute end-to-end zero-waste sync for client or x86_64/aarch64 server."""
    ev = sink or NullEventSink()
    req_ver = version or str(cfg.data["release"]["version"])
    req_ch = channel or str(cfg.data["release"]["channel"])
    metrics = RunMetrics()
    t0_mono, mounts_t0 = snapshot_mounts(
        (cfg.repo_root, cfg.config_dir, cfg.data_dir, cfg.cache_dir, cfg.state_dir)
    )

    ev.emit(StageEvent(1, 5, "START", "host:probe", f"Probing Linux host for role={cfg.role}"))
    witness = probe_host(cfg, arch_override=arch_override)
    if not witness.eligible:
        emit_vsp1_proof(cfg, "sync", witness, metrics, t0_mono, mounts_t0, target_version=req_ver, channel=req_ch)
        raise VsRigError("Host ineligible: " + "; ".join(witness.blockers), exit_code=1)
    ev.emit(StageEvent(1, 5, "DONE", "host:probe", f"{witness.os_name} {witness.arch} (glibc {witness.glibc})"))

    ev.emit(StageEvent(2, 5, "START", "release:resolve", f"Resolving {cfg.role} {req_ch}:{req_ver}"))
    target_ver = ""
    chosen_asset = None

    # Zero-socket fast path when explicit version is already installed locally
    if req_ver != "latest" and (cfg.versions_dir / req_ver).is_dir() and has_role_binary(cfg.versions_dir / req_ver, cfg.role):
        target_ver = req_ver
        metrics.idempotent_skips += 1
        ev.emit(StageEvent(2, 5, "SKIP", "release:resolve", f"{cfg.role} v{target_ver} installed locally (0 sockets)"))
    elif offline and req_ver == "latest" and not (cfg.http_cache_dir / f"feed_{req_ch}.body").is_file() and witness.installed_versions:
        target_ver = sorted(witness.installed_versions, key=parse_semver_key, reverse=True)[0]
        metrics.idempotent_skips += 1
        ev.emit(StageEvent(2, 5, "SKIP", "release:resolve", f"Offline fallback -> v{target_ver}"))
    else:
        feed = fetch_cached_json(cfg, f"feed_{req_ch}", cfg.feed_url(req_ch), metrics, offline=offline)
        rels = parse_official_releases(feed, cfg.asset_key())
        if not rels:
            raise VsRigError(f"No {cfg.role} ({cfg.asset_key()}) releases in {req_ch} feed.", exit_code=1)
        if req_ver == "latest":
            chosen_asset = rels[0]
        else:
            matches = [r for r in rels if r.version == req_ver]
            if not matches:
                raise VsRigError(f"Version '{req_ver}' not found in {req_ch} feed.", exit_code=2)
            chosen_asset = matches[0]
        target_ver = chosen_asset.version
        ev.emit(StageEvent(2, 5, "DONE", "release:resolve", f"{cfg.role} v{target_ver} ({chosen_asset.filesize_label})"))

    install_dir = cfg.versions_dir / target_ver
    if install_dir.is_dir() and has_role_binary(install_dir, cfg.role):
        if chosen_asset is not None:
            metrics.saved_bytes += chosen_asset.filesize_bytes
        metrics.idempotent_skips += 2
        if not dry_run:
            switch_version(cfg, target_ver, metrics)
        ev.emit(StageEvent(3, 5, "SKIP", "release:install", f"v{target_ver} already installed"))
    else:
        assert chosen_asset is not None
        arc_path = cfg.downloads_dir / chosen_asset.filename
        need_dl = True
        if arc_path.is_file():
            if chosen_asset.md5:
                if hash_file(arc_path, "md5") == chosen_asset.md5:
                    need_dl = False
                    metrics.saved_bytes += arc_path.stat().st_size
                    metrics.idempotent_skips += 1
                else:
                    arc_path.unlink(missing_ok=True)
            elif arc_path.stat().st_size > 0:
                need_dl = False
                metrics.saved_bytes += arc_path.stat().st_size
                metrics.idempotent_skips += 1

        if need_dl:
            if dry_run:
                ev.emit(StageEvent(3, 5, "SKIP", "release:download", f"DRY-RUN would fetch {chosen_asset.filename}"))
            elif offline:
                raise VsRigError(f"Archive {chosen_asset.filename} missing from cache and --offline is set.", exit_code=1)
            else:
                ev.emit(StageEvent(3, 5, "START", "release:download", f"Downloading {chosen_asset.filename}"))
                download_resumable(cfg, arc_path, chosen_asset.urls, metrics, ev)
                if chosen_asset.md5:
                    got = hash_file(arc_path, "md5")
                    if got != chosen_asset.md5:
                        arc_path.unlink(missing_ok=True)
                        raise VsRigError(f"MD5 mismatch for {chosen_asset.filename} ({got} != {chosen_asset.md5})", exit_code=1)

        if not dry_run:
            # Server tarballs omit top-level folder; never collapse single root on server
            extract_archive_safe(arc_path, install_dir, collapse_single_root=(cfg.role == "client"))
            metrics.files_mutated += 1

            # Oracle / ARM64 headless server overlay
            if cfg.role == "server" and witness.arch == "aarch64":
                ov_name, ov_url = resolve_arm64_overlay_asset(cfg, target_ver, metrics, offline=offline)
                ov_arc = cfg.downloads_dir / ov_name
                if not ov_arc.is_file():
                    if offline:
                        raise VsRigError(f"ARM64 overlay {ov_name} missing in cache and --offline is set.", exit_code=1)
                    download_resumable(cfg, ov_arc, (ov_url,), metrics, ev, stage_id="release:arm64", step=3, total_steps=5)
                else:
                    metrics.saved_bytes += ov_arc.stat().st_size
                    metrics.idempotent_skips += 1
                apply_arm64_server_overlay(cfg, install_dir, ov_arc)
                metrics.arm64_overlay_applied = True
                metrics.files_mutated += 1

            switch_version(cfg, target_ver, metrics)
            prune_old_versions(cfg, target_ver, metrics)
            ev.emit(StageEvent(3, 5, "DONE", "release:install", f"Installed {cfg.role} v{target_ver}"))

    ev.emit(StageEvent(4, 5, "START", "runtime:dotnet", f"Checking exact .NET runtime for v{target_ver}"))
    dn_ch, dn_root = ensure_dotnet(cfg, target_ver, witness.arch, metrics, ev, dry_run=dry_run, offline=offline)
    ev.emit(StageEvent(4, 5, "DONE", "runtime:dotnet", f".NET {dn_ch} ready ({dn_root})"))

    launcher, unit_path = ensure_launcher_and_unit(cfg, dn_root, metrics, dry_run=dry_run, refresh_launcher=refresh_launcher)
    post_witness = probe_host(cfg, arch_override=arch_override)
    proof_path = emit_vsp1_proof(
        cfg, "sync", post_witness, metrics, t0_mono, mounts_t0, target_version=target_ver, channel=req_ch
    )
    ev.emit(StageEvent(5, 5, "DONE", "core:sync", f"{cfg.role} v{target_ver} verified (proof: {proof_path.name})"))

    return SyncResult(
        role=cfg.role,
        channel=req_ch,
        target_version=target_ver,
        dry_run=dry_run,
        install_dir=install_dir,
        dotnet_channel=dn_ch,
        dotnet_root=dn_root,
        launcher_path=launcher,
        systemd_unit_path=unit_path,
        witness=post_witness,
        metrics=metrics,
        proof_path=proof_path,
        advisories=post_witness.advisories,
    )


def list_releases(
    cfg: RuntimeConfig,
    *,
    remote: bool = False,
    channel: str | None = None,
    limit: int = 10,
    offline: bool = False,
) -> dict[str, object]:
    """List locally installed versions or remote official releases for active role."""
    act = active_version(cfg)
    if not remote:
        return {
            "role": cfg.role,
            "source": "local",
            "active": act,
            "versions": list(list_installed_versions(cfg)),
        }
    req_ch = channel or str(cfg.data["release"]["channel"])
    metrics = RunMetrics()
    feed = fetch_cached_json(cfg, f"feed_{req_ch}", cfg.feed_url(req_ch), metrics, offline=offline)
    rels = parse_official_releases(feed, cfg.asset_key())[: max(1, int(limit))]
    return {
        "role": cfg.role,
        "source": "remote",
        "channel": req_ch,
        "active": act,
        "http_304_hits": metrics.http_304_hits,
        "releases": [
            {
                "version": r.version,
                "filesize": r.filesize_label,
                "md5": r.md5[:12],
                "active": r.version == act,
            }
            for r in rels
        ],
    }


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def execute_run_action(
    cfg: RuntimeConfig,
    *,
    action: str = "start",
    ver: str | None = None,
) -> dict[str, object]:
    """Resolve client exec argv or manage headless server start/stop/restart/console/unit."""
    if ver:
        switch_version(cfg, ver, RunMetrics())

    if cfg.role == "client":
        launcher = cfg.bin_dir / "launch-vintagestory.sh"
        if not (launcher.is_file() and os.access(launcher, os.X_OK)):
            raise VsRigError(f"Client launcher missing ({launcher}); run '{cfg.app_name} sync' first.", exit_code=1)
        return {"role": "client", "mode": "exec", "exec_argv": [str(launcher)]}

    wrapper = cfg.bin_dir / "run-server.sh"
    pid_file = cfg.state_dir / "server.pid"
    log_file = cfg.state_dir / "server.log"

    if action == "console":
        if not (wrapper.is_file() and os.access(wrapper, os.X_OK)):
            raise VsRigError(f"Server wrapper missing ({wrapper}); run '{cfg.app_name} -r server sync' first.", exit_code=1)
        return {"role": "server", "mode": "exec", "exec_argv": [str(wrapper)]}

    if action == "unit":
        _, unit_path = ensure_launcher_and_unit(cfg, cfg.dotnet_dir, RunMetrics(), dry_run=False, refresh_launcher=True)
        return {"role": "server", "mode": "unit", "unit_path": str(unit_path)}

    if action == "start":
        if not (wrapper.is_file() and os.access(wrapper, os.X_OK)):
            raise VsRigError(f"Server wrapper missing ({wrapper}); run '{cfg.app_name} -r server sync' first.", exit_code=1)
        if pid_file.is_file():
            try:
                old_pid = int(pid_file.read_text(encoding="ascii").strip())
                if _pid_alive(old_pid):
                    return {"role": "server", "mode": "running", "pid": old_pid, "already_running": True}
            except ValueError:
                pass
        cfg.state_dir.mkdir(parents=True, exist_ok=True)
        with log_file.open("ab") as log_fh:
            proc = subprocess.Popen(
                [str(wrapper)],
                stdin=subprocess.DEVNULL,
                stdout=log_fh,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        pid_file.write_text(f"{proc.pid}\n", encoding="ascii")
        return {
            "role": "server",
            "mode": "started",
            "pid": proc.pid,
            "data_path": str(cfg.server_data_dir),
            "log_file": str(log_file),
        }

    if action == "stop":
        if not pid_file.is_file():
            return {"role": "server", "mode": "stopped", "was_running": False}
        try:
            pid = int(pid_file.read_text(encoding="ascii").strip())
        except ValueError:
            pid = 0
        was_running = False
        if _pid_alive(pid):
            os.kill(pid, 15)
            was_running = True
        pid_file.unlink(missing_ok=True)
        return {"role": "server", "mode": "stopped", "pid": pid, "was_running": was_running}

    if action == "restart":
        execute_run_action(cfg, action="stop")
        return execute_run_action(cfg, action="start")

    raise VsRigError(f"Unknown server run action '{action}'.", exit_code=2)


MANIFEST_FILENAME = ".vsrig-manifest.sha256"
_MAIN_EXE_LINE_RE = re.compile(r"^MAIN_EXE=[\x22\x27]?([^\x22\x27\s]+)[\x22\x27]?", re.MULTILINE)
_KNOWN_OFFICIAL_DIRS = ("assets", "Lib", "Mods", "runtimes", "x64", "x86")
_KNOWN_OFFICIAL_EXES = ("Vintagestory", "vintagestory", "VintagestoryServer", "run.sh", "server.sh", "install.sh")


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(524288), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def write_install_manifest(root_dir: Path) -> Path:
    """Record SHA-256 manifest of every file extracted from official release archives."""
    entries: list[str] = []
    for dp, _dns, fns in os.walk(root_dir):
        for fn in sorted(fns):
            if fn == MANIFEST_FILENAME:
                continue
            fp = Path(dp) / fn
            if fp.is_symlink():
                rel = fp.relative_to(root_dir).as_posix()
                entries.append(f"SYMLINK  {rel}")
            elif fp.is_file():
                rel = fp.relative_to(root_dir).as_posix()
                entries.append(f"{_file_sha256(fp)}  {rel}")
    entries.sort()
    mf = root_dir / MANIFEST_FILENAME
    mf.write_text("\n".join(entries) + ("\n" if entries else ""), encoding="ascii")
    return mf


def read_install_manifest(root_dir: Path) -> set[str] | None:
    """Return set of official relative paths recorded in .vsrig-manifest.sha256, or None."""
    mf = root_dir / MANIFEST_FILENAME
    if not mf.is_file():
        return None
    out: set[str] = set()
    for line in mf.read_text(encoding="ascii", errors="ignore").splitlines():
        parts = line.split("  ", 1)
        if len(parts) == 2 and parts[1].strip():
            out.add(parts[1].strip())
    return out


def _custom_launcher_exe(cfg: RuntimeConfig) -> str | None:
    """Detect non-default MAIN_EXE in existing client launcher without hardcoding names."""
    launcher = cfg.bin_dir / "launch-vintagestory.sh"
    if not launcher.is_file():
        return None
    txt = launcher.read_text(encoding="utf-8", errors="ignore")
    m = _MAIN_EXE_LINE_RE.search(txt)
    if not m:
        return None
    exe = m.group(1).strip()
    if exe and exe not in _KNOWN_OFFICIAL_EXES:
        return exe
    return None


def _carry_forward_user_files(old_dir: Path, staged_dir: Path) -> list[str]:
    """Preserve any non-manifest user files (such as modified binaries) during repair."""
    if not old_dir.is_dir():
        return []
    old_manifest = read_install_manifest(old_dir)
    new_manifest = read_install_manifest(staged_dir) or set()
    official_set = old_manifest if old_manifest is not None else new_manifest
    preserved: list[str] = []
    for dp, _dns, fns in os.walk(old_dir):
        for fn in sorted(fns):
            if fn == MANIFEST_FILENAME:
                continue
            src = Path(dp) / fn
            rel = src.relative_to(old_dir).as_posix()
            if rel in official_set:
                continue
            dst = staged_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            if src.is_symlink():
                if dst.exists() or dst.is_symlink():
                    dst.unlink()
                dst.symlink_to(os.readlink(src))
            elif src.is_file():
                shutil.copy2(src, dst)
            preserved.append(rel)
    return preserved


def repair(
    cfg: RuntimeConfig,
    *,
    version: str | None = None,
    channel: str | None = None,
    dry_run: bool = False,
    offline: bool = False,
    sink: EventSink | None = None,
    arch_override: str | None = None,
) -> dict[str, object]:
    """Re-install current or target version from cached archive first, keeping user data and non-manifest files."""
    ev = sink or NullEventSink()
    metrics = RunMetrics()
    t0_mono, mounts_t0 = snapshot_mounts(
        (cfg.repo_root, cfg.config_dir, cfg.data_dir, cfg.cache_dir, cfg.state_dir)
    )
    req_ch = channel or str(cfg.data["release"]["channel"])

    ev.emit(StageEvent(1, 5, "START", "host:probe", f"Probing host for {cfg.role} repair"))
    witness = probe_host(cfg, arch_override=arch_override)
    if not witness.eligible:
        emit_vsp1_proof(cfg, "repair", witness, metrics, t0_mono, mounts_t0, target_version=version or "none", channel=req_ch)
        raise VsRigError("Host ineligible: " + "; ".join(witness.blockers), exit_code=1)
    ev.emit(StageEvent(1, 5, "DONE", "host:probe", f"{witness.os_name} {witness.arch}"))

    target_ver = (version or "").strip() or witness.active_version
    if not target_ver or target_ver == "none":
        raise VsRigError("No active version installed to repair; pass --ver <ver> or run 'vsrig sync'.", exit_code=1)

    ev.emit(StageEvent(2, 5, "START", "repair:locate", f"Checking cached archive for {cfg.role} v{target_ver}"))
    pfx = "vs_server_linux-x64_" if cfg.role == "server" else "vs_client_linux-x64_"
    default_arc = cfg.downloads_dir / f"{pfx}{target_ver}.tar.gz"
    chosen_asset = None

    feed_body = cfg.http_cache_dir / f"feed_{req_ch}.body"
    if not offline or feed_body.is_file():
        try:
            feed = fetch_cached_json(cfg, f"feed_{req_ch}", cfg.feed_url(req_ch), metrics, offline=offline)
            rels = parse_official_releases(feed, cfg.asset_key())
            matches = [r for r in rels if r.version == target_ver]
            if matches:
                chosen_asset = matches[0]
        except VsRigError:
            if not default_arc.is_file():
                raise

    arc_path = (cfg.downloads_dir / chosen_asset.filename) if chosen_asset else default_arc
    used_cache = False
    if arc_path.is_file() and arc_path.stat().st_size > 0:
        if chosen_asset and chosen_asset.md5:
            if hash_file(arc_path, "md5") == chosen_asset.md5:
                used_cache = True
            else:
                arc_path.unlink(missing_ok=True)
        else:
            used_cache = True

    if used_cache:
        metrics.saved_bytes += arc_path.stat().st_size
        metrics.idempotent_skips += 1
        ev.emit(StageEvent(2, 5, "SKIP", "repair:locate", f"Reusing verified cached archive {arc_path.name} (0B downloaded)"))
    else:
        if dry_run:
            ev.emit(StageEvent(2, 5, "SKIP", "repair:locate", f"DRY-RUN would download {arc_path.name}"))
        elif offline:
            raise VsRigError(f"Cached archive {arc_path.name} not found and --offline is set.", exit_code=1)
        elif chosen_asset is None:
            raise VsRigError(f"Version '{target_ver}' not found in {req_ch} feed and no cached archive exists.", exit_code=2)
        else:
            ev.emit(StageEvent(2, 5, "START", "repair:download", f"Downloading {chosen_asset.filename}"))
            download_resumable(cfg, arc_path, chosen_asset.urls, metrics, ev, stage_id="repair:download", step=2, total_steps=5)
            if chosen_asset.md5:
                got = hash_file(arc_path, "md5")
                if got != chosen_asset.md5:
                    arc_path.unlink(missing_ok=True)
                    raise VsRigError(f"MD5 mismatch for {chosen_asset.filename} ({got} != {chosen_asset.md5})", exit_code=1)
            ev.emit(StageEvent(2, 5, "DONE", "repair:download", f"Downloaded {chosen_asset.filename}"))

    install_dir = cfg.versions_dir / target_ver
    preserved_files: list[str] = []
    if dry_run:
        ev.emit(StageEvent(3, 5, "SKIP", "repair:extract", f"DRY-RUN would reinstall {install_dir} preserving user files"))
    else:
        ev.emit(StageEvent(3, 5, "START", "repair:extract", f"Re-extracting {cfg.role} v{target_ver}"))
        staged = cfg.versions_dir / f".repair_{target_ver}_{os.getpid()}"
        try:
            extract_archive_safe(arc_path, staged, collapse_single_root=(cfg.role == "client"))
            if cfg.role == "server" and witness.arch == "aarch64":
                ov_name, ov_url = resolve_arm64_overlay_asset(cfg, target_ver, metrics, offline=offline)
                ov_arc = cfg.downloads_dir / ov_name
                if not ov_arc.is_file():
                    if offline:
                        raise VsRigError(f"ARM64 overlay {ov_name} missing in cache and --offline is set.", exit_code=1)
                    download_resumable(cfg, ov_arc, (ov_url,), metrics, ev, stage_id="repair:arm64", step=3, total_steps=5)
                else:
                    metrics.saved_bytes += ov_arc.stat().st_size
                    metrics.idempotent_skips += 1
                apply_arm64_server_overlay(cfg, staged, ov_arc)
                metrics.arm64_overlay_applied = True
            preserved_files = _carry_forward_user_files(install_dir, staged)
            if install_dir.exists():
                shutil.rmtree(install_dir)
            os.replace(staged, install_dir)
            metrics.files_mutated += 1
        finally:
            shutil.rmtree(staged, ignore_errors=True)
        switch_version(cfg, target_ver, metrics)
        ev.emit(StageEvent(3, 5, "DONE", "repair:extract", f"Repaired v{target_ver} (preserved {len(preserved_files)} user file(s))"))

    ev.emit(StageEvent(4, 5, "START", "runtime:dotnet", f"Verifying exact .NET for v{target_ver}"))
    dn_ch, dn_root = ensure_dotnet(cfg, target_ver, witness.arch, metrics, ev, dry_run=dry_run, offline=offline)
    ensure_launcher_and_unit(cfg, dn_root, metrics, dry_run=dry_run, refresh_launcher=False)
    ev.emit(StageEvent(4, 5, "DONE", "runtime:dotnet", f".NET {dn_ch} verified"))

    post_w = probe_host(cfg, arch_override=arch_override)
    proof_path = emit_vsp1_proof(
        cfg, "repair", post_w, metrics, t0_mono, mounts_t0, target_version=target_ver, channel=req_ch
    )
    ev.emit(StageEvent(5, 5, "DONE", "core:repair", f"Repair verified (proof: {proof_path.name})"))
    return {
        "role": cfg.role,
        "version": target_ver,
        "dry_run": dry_run,
        "used_cached_archive": used_cache,
        "archive": str(arc_path),
        "install_dir": str(install_dir),
        "preserved_user_files": preserved_files,
        "downloaded_bytes": metrics.downloaded_bytes,
        "saved_bytes": metrics.saved_bytes,
        "files_mutated": metrics.files_mutated,
        "proof_path": str(proof_path),
    }


def _dir_size_bytes(path: Path) -> int:
    if path.is_file() or path.is_symlink():
        try:
            return path.lstat().st_size
        except OSError:
            return 0
    total = 0
    for dp, _dns, fns in os.walk(path):
        for fn in fns:
            try:
                total += (Path(dp) / fn).lstat().st_size
            except OSError:
                pass
    return total


def _clean_version_dir(vdir: Path, custom_exe: str | None, *, dry_run: bool) -> tuple[int, int, list[str]]:
    """Remove only official Vintage Story files in vdir; preserve non-manifest/custom binaries."""
    removed_files = 0
    freed_bytes = 0
    preserved: list[str] = []
    manifest = read_install_manifest(vdir)

    if manifest is not None:
        all_files: list[Path] = []
        for dp, _dns, fns in os.walk(vdir):
            for fn in sorted(fns):
                all_files.append(Path(dp) / fn)
        for fp in all_files:
            rel = fp.relative_to(vdir).as_posix()
            if rel == MANIFEST_FILENAME or rel in manifest:
                freed_bytes += _dir_size_bytes(fp)
                removed_files += 1
                if not dry_run:
                    fp.unlink(missing_ok=True)
            else:
                preserved.append(str(fp))
    else:
        for item in sorted(vdir.iterdir()):
            if custom_exe and item.name == custom_exe:
                preserved.append(str(item))
                continue
            is_known = (
                item.name in _KNOWN_OFFICIAL_EXES
                or item.name in _KNOWN_OFFICIAL_DIRS
                or item.suffix.lower() in {".dll", ".pdb", ".so", ".json", ".conf", ".png", ".xpm", ".txt"}
            )
            if not is_known:
                preserved.append(str(item))
                continue
            freed_bytes += _dir_size_bytes(item)
            removed_files += 1
            if not dry_run:
                if item.is_dir() and not item.is_symlink():
                    shutil.rmtree(item)
                else:
                    item.unlink(missing_ok=True)

    if not dry_run and vdir.is_dir():
        for dp, _dns, _fns in os.walk(vdir, topdown=False):
            p_dp = Path(dp)
            try:
                if not any(p_dp.iterdir()):
                    p_dp.rmdir()
            except OSError:
                pass
    return (removed_files, freed_bytes, preserved)


def clean(
    cfg: RuntimeConfig,
    *,
    cache: bool = False,
    versions: bool = False,
    dotnet: bool = False,
    proofs: bool = False,
    all_scopes: bool = False,
    confirm: bool = False,
    dry_run: bool = False,
    sink: EventSink | None = None,
) -> dict[str, object]:
    """Clean managed Vintage Story files while strictly preserving user data, custom binaries, and custom launchers."""
    ev = sink or NullEventSink()
    if all_scopes:
        cache = versions = dotnet = proofs = True
    if not (cache or versions or dotnet or proofs):
        raise VsRigError(
            "Select at least one clean scope: --cache, --versions, --dotnet, --proofs, or --all.",
            exit_code=2,
        )
    if (versions or dotnet) and not confirm and not dry_run:
        raise VsRigError("Removing installed --versions or --dotnet requires --confirm (or use -n/--dry-run).", exit_code=2)

    metrics = RunMetrics()
    t0_mono, mounts_t0 = snapshot_mounts(
        (cfg.repo_root, cfg.config_dir, cfg.data_dir, cfg.cache_dir, cfg.state_dir)
    )
    witness = probe_host(cfg)

    freed_bytes = 0
    removed_entries = 0
    preserved_items: list[str] = []
    custom_exe = _custom_launcher_exe(cfg)
    if custom_exe:
        preserved_items.append(f"launcher:MAIN_EXE={custom_exe}")

    ev.emit(StageEvent(1, 3, "START", "clean:scan", f"Scanning managed paths (dry_run={dry_run})"))

    if cache and cfg.cache_dir.is_dir():
        sz = _dir_size_bytes(cfg.cache_dir)
        freed_bytes += sz
        removed_entries += 1
        if not dry_run:
            shutil.rmtree(cfg.cache_dir)
            metrics.files_mutated += 1

    if versions and cfg.versions_dir.is_dir():
        for vdir in sorted(cfg.versions_dir.iterdir()):
            if not vdir.is_dir():
                continue
            rf, fb, pres = _clean_version_dir(vdir, custom_exe, dry_run=dry_run)
            removed_entries += rf
            freed_bytes += fb
            preserved_items.extend(pres)
            if not dry_run and rf > 0:
                metrics.files_mutated += rf
        if not dry_run:
            if cfg.current_link.is_symlink() and not cfg.current_link.exists():
                cfg.current_link.unlink()
            try:
                if cfg.versions_dir.is_dir() and not any(cfg.versions_dir.iterdir()):
                    cfg.versions_dir.rmdir()
            except OSError:
                pass
            launcher = cfg.bin_dir / ("run-server.sh" if cfg.role == "server" else "launch-vintagestory.sh")
            if launcher.is_file() and custom_exe is None:
                freed_bytes += _dir_size_bytes(launcher)
                launcher.unlink()
                metrics.files_mutated += 1
            elif launcher.is_file() and custom_exe is not None:
                preserved_items.append(str(launcher))

    if dotnet and cfg.dotnet_dir.is_dir():
        sz = _dir_size_bytes(cfg.dotnet_dir)
        freed_bytes += sz
        removed_entries += 1
        if not dry_run:
            shutil.rmtree(cfg.dotnet_dir)
            metrics.files_mutated += 1

    if proofs and cfg.reports_dir.is_dir():
        latest_real = (cfg.state_dir / "latest.vsp1.toml").resolve() if (cfg.state_dir / "latest.vsp1.toml").is_symlink() else None
        for rp in sorted(cfg.reports_dir.glob("*.vsp1.toml")):
            if latest_real and rp.resolve() == latest_real:
                continue
            freed_bytes += _dir_size_bytes(rp)
            removed_entries += 1
            if not dry_run:
                rp.unlink()
                metrics.files_mutated += 1

    ev.emit(StageEvent(2, 3, "DONE", "clean:apply", f"freed={freed_bytes}B entries={removed_entries} preserved={len(preserved_items)}"))
    post_w = probe_host(cfg)
    proof_path = emit_vsp1_proof(
        cfg, "clean", post_w, metrics, t0_mono, mounts_t0, target_version=post_w.active_version, channel=str(cfg.data["release"]["channel"])
    )
    ev.emit(StageEvent(3, 3, "DONE", "core:clean", f"Clean complete (proof: {proof_path.name})"))
    return {
        "role": cfg.role,
        "dry_run": dry_run,
        "scopes": {"cache": cache, "versions": versions, "dotnet": dotnet, "proofs": proofs},
        "freed_bytes": freed_bytes,
        "removed_entries": removed_entries,
        "preserved": preserved_items,
        "proof_path": str(proof_path),
    }
