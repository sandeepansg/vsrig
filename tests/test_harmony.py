# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.3+20261211
"""XDG-isolated tests for 0Harmony.dll GitHub release sync, flavor, TFM, and restore."""

from __future__ import annotations

import http.server
import io
import json
import os
import struct
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path

from vsrig.api import ActionBus
from vsrig.core.harmony import HARMONY_DLL_NAME, HARMONY_STOCK_BAK, harmony_restore, harmony_status, harmony_sync, read_pe_dll_version
from vsrig.core.models import VsRigError


def _make_zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


class HarmonyManagerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="vsrig-harm-test-")
        self.root = Path(self._tmp.name)
        self.repo = Path(__file__).resolve().parents[1]
        self._orig_env = dict(os.environ)
        os.environ["XDG_CONFIG_HOME"] = str(self.root / "cfg")
        os.environ["XDG_DATA_HOME"] = str(self.root / "data")
        os.environ["XDG_CACHE_HOME"] = str(self.root / "cache")
        os.environ["XDG_STATE_HOME"] = str(self.root / "state")
        os.environ.pop("VSRIG_CONFIG", None)

        # Synthetic Fat and Thin Harmony v2.4.3 zips
        self.zips = {
            "/Harmony-Fat.2.4.3.zip": _make_zip(
                {
                    "net10.0/0Harmony.dll": b"FAT_243_NET10",
                    "net8.0/0Harmony.dll": b"FAT_243_NET8",
                    "net7.0/0Harmony.dll": b"FAT_243_NET7",
                }
            ),
            "/Harmony-Thin.2.4.3.zip": _make_zip(
                {
                    "net10.0/0Harmony.dll": b"THIN_243_NET10",
                    "net10.0/MonoMod.Core.dll": b"MONOMOD_CORE_DLL",
                    "net8.0/0Harmony.dll": b"THIN_243_NET8",
                    "net8.0/MonoMod.Core.dll": b"MONOMOD_NET8",
                }
            ),
            "/Harmony-Fat.3.0.0.zip": _make_zip({"net10.0/0Harmony.dll": b"INCOMPAT_V3"}),
        }
        zips = self.zips

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args: object) -> None:
                return None

            def do_GET(self) -> None:
                base = f"http://127.0.0.1:{self.server.server_address[1]}"
                if self.path == "/releases":
                    etag = '"harm-etag-1"'
                    if self.headers.get("If-None-Match") == etag:
                        self.send_response(304)
                        self.send_header("ETag", etag)
                        self.end_headers()
                        return
                    rels = [
                        {
                            "tag_name": "v3.0.0",
                            "draft": False,
                            "prerelease": False,
                            "assets": [{"name": "Harmony-Fat.3.0.0.zip", "browser_download_url": f"{base}/Harmony-Fat.3.0.0.zip"}],
                        },
                        {
                            "tag_name": "v2.4.4-rc.1",
                            "draft": False,
                            "prerelease": True,
                            "assets": [{"name": "Harmony-Fat.2.4.4-rc.1.zip", "browser_download_url": f"{base}/Harmony-Fat.2.4.3.zip"}],
                        },
                        {
                            "tag_name": "v2.4.3",
                            "draft": False,
                            "prerelease": False,
                            "assets": [
                                {"name": "Harmony-Fat.2.4.3.zip", "browser_download_url": f"{base}/Harmony-Fat.2.4.3.zip"},
                                {"name": "Harmony-Thin.2.4.3.zip", "browser_download_url": f"{base}/Harmony-Thin.2.4.3.zip"},
                            ],
                        },
                    ]
                    body = json.dumps(rels).encode("utf-8")
                    self.send_response(200)
                    self.send_header("ETag", etag)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if self.path in zips:
                    raw = zips[self.path]
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                self.send_response(404)
                self.end_headers()

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self._th = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._th.start()

        cfg_dir = Path(os.environ["XDG_CONFIG_HOME"]) / "vsrig"
        cfg_dir.mkdir(parents=True)
        (cfg_dir / "config.toml").write_text(
            f'[harmony]\nreleases_api_url = "http://127.0.0.1:{self.port}/releases"\n',
            encoding="ascii",
        )

        # Seed two installed Vintage Story versions: 1.22.7 (.NET 10) and 1.21.5 (.NET 8)
        data_root = Path(os.environ["XDG_DATA_HOME"]) / "vsrig"
        for ver in ("1.22.7", "1.21.5"):
            vdir = data_root / "versions" / ver
            (vdir / "Lib").mkdir(parents=True)
            (vdir / "Vintagestory").write_bytes(b"#!/bin/sh\n")
            (vdir / "Lib" / HARMONY_DLL_NAME).write_bytes(f"STOCK_{ver}".encode("ascii"))
        (data_root / "current").symlink_to(data_root / "versions" / "1.22.7")

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        os.environ.clear()
        os.environ.update(self._orig_env)
        self._tmp.cleanup()

    def test_01_fat_sync_ignores_v3_and_prerelease_then_304_idempotent(self) -> None:
        bus = ActionBus(repo_root=self.repo)
        cfg = bus.config()
        r1 = harmony_sync(cfg, flavor="fat", policy="minor-latest")
        self.assertEqual(r1["harmony_version"], "2.4.3")
        self.assertEqual(r1["tfm"], "net10.0")
        lib = cfg.versions_dir / "1.22.7" / "Lib"
        self.assertEqual((lib / HARMONY_DLL_NAME).read_bytes(), b"FAT_243_NET10")
        self.assertEqual((lib / HARMONY_STOCK_BAK).read_bytes(), b"STOCK_1.22.7")

        # Second sync hits ETag 304 + cached zip + matching SHA -> 0 downloaded, 0 mutated
        r2 = harmony_sync(cfg, flavor="fat", policy="minor-latest")
        self.assertEqual(r2["http_304_hits"], 1)
        self.assertEqual(r2["downloaded_bytes"], 0)
        self.assertEqual(r2["files_mutated"], 0)

    def test_02_thin_flavor_companions_and_clean_stock_restore(self) -> None:
        bus = ActionBus(repo_root=self.repo)
        cfg = bus.config()
        r = harmony_sync(cfg, flavor="thin", policy="minor-latest")
        self.assertEqual(r["flavor"], "thin")
        self.assertIn("MonoMod.Core.dll", r["companions"])
        lib = cfg.versions_dir / "1.22.7" / "Lib"
        self.assertEqual((lib / HARMONY_DLL_NAME).read_bytes(), b"THIN_243_NET10")
        self.assertEqual((lib / "MonoMod.Core.dll").read_bytes(), b"MONOMOD_CORE_DLL")

        st = harmony_status(cfg)
        self.assertEqual(st["installed_flavor"], "thin")
        self.assertTrue(st["stock_backup_present"])

        rst = harmony_restore(cfg)
        self.assertTrue(rst["restored"])
        self.assertEqual((lib / HARMONY_DLL_NAME).read_bytes(), b"STOCK_1.22.7")
        self.assertFalse((lib / "MonoMod.Core.dll").exists())
        self.assertFalse((lib / HARMONY_STOCK_BAK).exists())

    def test_03_vs_version_tfm_conformance_and_major_line_guard(self) -> None:
        bus = ActionBus(repo_root=self.repo)
        cfg = bus.config()
        # VS 1.21.5 (.NET 8) MUST pick net8.0/0Harmony.dll, NOT net10.0
        r = harmony_sync(cfg, vs_version="1.21.5", flavor="fat", policy="minor-latest")
        self.assertEqual(r["tfm"], "net8.0")
        self.assertEqual((cfg.versions_dir / "1.21.5" / "Lib" / HARMONY_DLL_NAME).read_bytes(), b"FAT_243_NET8")

        # Pinning incompatible major 3.0.0 MUST fail with exit code 2
        with self.assertRaises(VsRigError) as ctx:
            harmony_sync(cfg, policy="pinned", harmony_version="3.0.0")
        self.assertEqual(ctx.exception.exit_code, 2)


    def test_04_pin_quad_match_and_sha_drift(self) -> None:
        bus = ActionBus(repo_root=self.repo)
        cfg = bus.config()
        r = harmony_sync(cfg, flavor="fat", policy="pinned", harmony_version="2.4.3.0")
        self.assertEqual(r["harmony_version"], "2.4.3")
        self.assertTrue(harmony_status(cfg)["managed_active"])
        (cfg.versions_dir / "1.22.7" / "Lib" / HARMONY_DLL_NAME).write_bytes(b"STOCK_1.22.7")
        st2 = harmony_status(cfg)
        self.assertFalse(st2["managed_active"])
        self.assertEqual(st2["installed_harmony_version"], "stock (drift)")

    def test_05_pe_version_parsing_and_local_vs_remote_offline(self) -> None:
        def _fake_pe(maj: int, min_v: int, bld: int, rev: int) -> bytes:
            ms = (maj << 16) | min_v
            ls = (bld << 16) | rev
            return b"MZ" + (b"\x00" * 62) + b"\xbd\x04\xef\xfe\x00\x00\x01\x00" + struct.pack("<IIII", ms, ls, ms, ls) + (b"\x00" * 32)

        bus = ActionBus(repo_root=self.repo)
        cfg = bus.config()
        dll = cfg.versions_dir / "1.22.7" / "Lib" / HARMONY_DLL_NAME
        dll.write_bytes(_fake_pe(2, 4, 2, 0))
        self.assertEqual(read_pe_dll_version(dll), "2.4.2.0")

        # Offline before cache exists: shows local version cleanly, remote unavailable
        s_off0 = harmony_status(cfg, offline=True)
        self.assertEqual(s_off0["local_version"], "2.4.2.0")
        self.assertEqual(s_off0["local_source"], "stock")
        self.assertEqual(s_off0["remote_version"], "")
        self.assertEqual(s_off0["remote_source"], "offline (no cache)")
        self.assertEqual(s_off0["comparison"], "unknown")

        # Online check resolves remote 2.4.3 -> update-available
        s_on = harmony_status(cfg, offline=False)
        self.assertEqual(s_on["local_version"], "2.4.2.0")
        self.assertEqual(s_on["remote_version"], "2.4.3")
        self.assertEqual(s_on["comparison"], "update-available")

        # Offline after cache populated resolves from cache cleanly
        s_off1 = harmony_status(cfg, offline=True)
        self.assertEqual(s_off1["remote_version"], "2.4.3")
        self.assertEqual(s_off1["remote_source"], "cache (offline)")
        self.assertEqual(s_off1["comparison"], "update-available")

        # When local DLL matches 2.4.3.0, online check reports up-to-date via 304 cache
        dll.write_bytes(_fake_pe(2, 4, 3, 0))
        s_cur = harmony_status(cfg, offline=False)
        self.assertEqual(s_cur["local_version"], "2.4.3.0")
        self.assertEqual(s_cur["comparison"], "up-to-date")
        self.assertEqual(s_cur["remote_source"], "cache (304)")

if __name__ == "__main__":
    unittest.main(verbosity=2)
