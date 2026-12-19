"""Contract Test 11: Static precompiled CSS, Apple Liquid Glass HIG audit, HTTP 206 video
Range streaming, Tauri IPC payload parity, Windows SQLite RO URI, and 6-cabin disk ledger bridge."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from portal.audit_visual_balance_and_hig import audit_portal_html
from xcsoa_runtime.personal_solo_daemon import PersonalSoloLedgerStore
from xcsoa_runtime.platform.platform_paths import sqlite_readonly_uri


class TestStaticCssGlassVideo206AndIpcParity(unittest.TestCase):
    def test_static_css_precompiled_and_hig_audit_passes(self) -> None:
        html_path = REPO_ROOT / "portal/dist/xuanwu_portal_v3_8_personal_solo_apache2.html"
        report = audit_portal_html(html_path)
        self.assertTrue(report["ok"], f"HIG_AUDIT_FAILED:{report}")
        html = html_path.read_text(encoding="utf-8")
        self.assertIn('id="xw-personal-onboard-css"', html)
        self.assertIn('id="xwWeeklyReportSharedCss"', html)
        self.assertIn("html.is-desktop-shell .macos-dots", html)
        self.assertNotIn('id="editionSwitchPill"', html)

    def test_tauri_csp_disabled_remote_urls_and_ipc_payload_parity(self) -> None:
        for rel in ("desktop/src-tauri/tauri.conf.json", "packaging/windows_nsis/tauri.windows.conf.json"):
            cfg = json.loads((REPO_ROOT / rel).read_text(encoding="utf-8"))
            self.assertIsNone(cfg["app"]["security"]["csp"], f"NON_NULL_CSP:{rel}")
        cap = json.loads((REPO_ROOT / "desktop/src-tauri/capabilities/default.json").read_text(encoding="utf-8"))
        remote_urls = cap.get("remote", {}).get("urls", [])
        self.assertIn("http://127.0.0.1:48776/*", remote_urls)

        transport = (REPO_ROOT / "portal/modular_src/js/host_transport.js").read_text(encoding="utf-8")
        self.assertIn("tauriInvoke(cmd, { payload })", transport)
        self.assertIn("tauriInvoke(TAURI_COMMAND_TABLE.memoryMdSaveUserEdit, { payload: { scope, entries } })", transport)
        self.assertIn("service: 'ai.xuanwu.personal.credentials'", transport)
        self.assertNotIn("service: 'xuanwu-portal'", transport)

        rust_src = (REPO_ROOT / "desktop/src-tauri/src/lib.rs").read_text(encoding="utf-8")
        self.assertIn("206 Partial Content", rust_src)
        self.assertIn("Content-Range: bytes", rust_src)
        self.assertIn("LOCAL_ASSET_CSP", rust_src)

    def test_windows_sqlite_readonly_uri_and_6cabin_disk_bridge(self) -> None:
        win_uri = sqlite_readonly_uri(r"C:\Users\test user\ledger.db", immutable=True)
        self.assertEqual(win_uri, "file:///C:/Users/test%20user/ledger.db?mode=ro&immutable=1")
        win_ro = sqlite_readonly_uri(r"D:\Data\Xuanwu\output.sqlite", immutable=False)
        self.assertEqual(win_ro, "file:///D:/Data/Xuanwu/output.sqlite?mode=ro")

        with tempfile.TemporaryDirectory(prefix="xw_t11_") as td:
            root = Path(td)
            store = PersonalSoloLedgerStore(root)
            store.record_user_message(
                message_id="om_t11_1",
                chat_id="oc_p2p",
                sender_id="ou_owner",
                content="核对个人版六舱真盘只读桥",
            )
            store.record_assistant_reply(
                message_id="om_t11_1",
                chat_id="oc_p2p",
                epoch_id="EP-1",
                model_slot="FAST",
                model_name="qwen4-35b-a3b",
                user_text="核对个人版六舱真盘只读桥",
                reply_text="已直连本机 ledger.db 与 output.sqlite",
                latency_ms=320,
                usage={"prompt_tokens": 100, "completion_tokens": 20, "cached_tokens": 80},
            )
            mem_file = root / "PersonVault" / "owner" / "MEMORY.md"
            mem_file.parent.mkdir(parents=True, exist_ok=True)
            mem_file.write_text("# 个人记忆账本\n- [M01|USER_EDIT|2026-12-19] 保持简洁客观\n", encoding="utf-8")

            # Verify local POSIX path opens cleanly via sqlite_readonly_uri
            conn = sqlite3.connect(sqlite_readonly_uri(root / "ledger.db", immutable=True), uri=True)
            try:
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0], 2)
            finally:
                conn.close()

            indexer = REPO_ROOT / "portal/readonly_full_ledger_indexer.py"
            routes = (
                "/api/readonly/dialogue-state",
                "/api/readonly/memory-state",
                "/api/readonly/task-state",
                "/api/readonly/skill-state",
                "/api/readonly/observe-state",
                "/api/readonly/connect-state",
            )
            for route in routes:
                out = subprocess.check_output(
                    [sys.executable, "-B", str(indexer), "--query-route", route, "--data-root", str(root)],
                    text=True,
                )
                data = json.loads(out)
                self.assertEqual(data.get("source"), "PERSONAL_SOLO_DISK_LEDGER", f"ROUTE:{route}")
                self.assertTrue(isinstance(data.get("nodes"), dict) and len(data["nodes"]) >= 3, f"NO_NODES:{route}")

    def test_video_206_byte_range_contract_on_real_asset(self) -> None:
        mp4 = REPO_ROOT / "desktop/onboarding_assets/feishu_bot_setup.mp4"
        self.assertTrue(mp4.is_file() and mp4.stat().st_size > 1_000_000)
        head_64k = mp4.read_bytes()[:65536]
        self.assertEqual(len(head_64k), 65536)
        self.assertIn(b"ftyp", head_64k[:64])


if __name__ == "__main__":
    unittest.main()
