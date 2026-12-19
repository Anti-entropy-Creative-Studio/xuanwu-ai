"""Contract Test 16: WP-5.2.1 WIN-FS-04 Feishu 21001 outbound token preflight,
TTL token cache & 99991663 eviction, zero-DDL delivery_receipts.jsonl isolation,
cooldown-guarded duplicate output reuse, and R03 static contract lock."""

from __future__ import annotations

import ast
from contextlib import closing, redirect_stderr
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
import unittest
from typing import Any
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from xcsoa_runtime import personal_solo_daemon as d
from xcsoa_runtime.auth_personal_solo import PersonalSoloAuthAdapter
from xcsoa_runtime.onboarding_config import resolve_dual_model_slots
from xcsoa_runtime.supervision.release_updater import PERSONAL_CURRENT_VERSION

CORE_PERSONA_SHA256 = "c60c623b59820e70fa719c187493b3398b810e6d6816630347de5167c3e8b61f"
EMOJI_RE = re.compile(r"[\U0001F300-\U0001FAFF\U00002600-\U000027BF\U0001F1E0-\U0001F1FF\U0000FE0F\U0000200D]")
WP521_NEW_AND_MODIFIED_FNS: frozenset[str] = frozenset({
    "_sanitize_log_id",
    "_extract_resp_log_id",
    "_parse_json_dict_safe",
    "_http_json_request",
    "record_delivery_receipt",
    "latest_delivery_receipts",
    "latest_delivery_receipt",
    "undelivered_reply_message_ids",
    "load_latest_output_for_message",
    "load_recent_epoch_history",
    "_collect_recall_candidates",
    "_sanitize_feishu_code",
    "_safe_expire_seconds",
    "_build_token_error_hint",
    "_is_timeout_exception",
    "_classify_token_probe_result",
    "probe_feishu_tenant_token",
    "_record_outbound_failure",
    "_fetch_tenant_token",
    "_handle_outbound_http_result",
    "_reply_feishu_text",
    "_reply_feishu_card",
    "_patch_feishu_card",
    "_read_status_file_safe",
    "_sync_outbound_error_to_status_file",
    "_merge_preserved_outbound_fields",
    "_consume_last_outbound_failure",
    "_finalize_delivery_outcome",
    "_safe_deliver_final_response",
    "_handle_duplicate_inbound_recovery",
    "_handle_p2p_message",
    "_dispatch_model_and_reply",
    "_sanitize_token_probe_public",
    "_write_startup_stopped_status",
    "_check_startup_outbound_token_gate",
    "_probe_outbound_token_if_ws_ok",
    "run_personal_solo_daemon",
    "_serve_feishu_long_connection",
    "_monitor_ws_with_heartbeat",
})


def _load_indexer_module() -> Any:
    spec = importlib.util.spec_from_file_location("readonly_full_ledger_indexer_t16", REPO_ROOT / "portal/readonly_full_ledger_indexer.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_runtime_ctx(root: Path) -> dict[str, Any]:
    return {
        "data_root": str(root),
        "feishu_app_id": "cli_test_fixture_21001",
        "feishu_app_secret": "sec_fixture_never_print_secret_99",
        "model_api_key": "sk-test-fixture-demo",
        "dual_slots": resolve_dual_model_slots({"preset": "qwen_dashscope"}, api_key="sk-test-fixture-demo"),
        "embedding_url": "",
    }


def _count_elifs(path: Path) -> int:
    src = path.read_text(encoding="utf-8")
    tree = ast.parse(src)
    lines = src.splitlines()
    return sum(
        1
        for node in ast.walk(tree)
        if isinstance(node, ast.If)
        and len(node.orelse) == 1
        and isinstance(node.orelse[0], ast.If)
        and lines[node.orelse[0].lineno - 1].lstrip().startswith("elif")
    )


class TestFeishuTokenDeliveryAndIsolation(unittest.TestCase):
    def setUp(self) -> None:
        d.FEISHU_TENANT_TOKEN_CACHE.clear()

    def tearDown(self) -> None:
        d.FEISHU_TENANT_TOKEN_CACHE.clear()

    def test_01_token_policy_denied_21001_blocks_all_outbound(self) -> None:
        for status, code in [(200, 21001), (403, "21001")]:
            err_buf = io.StringIO()
            body = {"code": code, "msg": "Access denied due to platform policy SECRET_BODY_NO_LEAK", "log_id": "20261219224430ABCD1234"}
            with patch.object(d, "_http_post_json", return_value=(status, body)) as post, \
                 patch.object(d, "_http_json_request") as send, \
                 redirect_stderr(err_buf):
                self.assertFalse(d._reply_feishu_text("cli_test_fixture_21001", "sec_secret_xyz", "om_1", "hi"))
                self.assertEqual(d._reply_feishu_card("cli_test_fixture_21001", "sec_secret_xyz", "om_1", {}), "")
                self.assertFalse(d._patch_feishu_card("cli_test_fixture_21001", "sec_secret_xyz", "om_1", {}))
                self.assertEqual(post.call_count, 3)
                self.assertTrue(all(c.args[0] == d.FEISHU_TOKEN_URL for c in post.call_args_list))
                send.assert_not_called()
            logged = err_buf.getvalue()
            self.assertIn(f"FEISHU_TENANT_TOKEN_FAILED http={status} code=21001 log_id=20261219224430ABCD1234", logged)
            self.assertNotIn("sec_secret_xyz", logged)
            self.assertNotIn("SECRET_BODY_NO_LEAK", logged)

        with tempfile.TemporaryDirectory(prefix="xw_t16_boot_") as td:
            ctx = _make_runtime_ctx(Path(td))
            err_buf = io.StringIO()
            with patch.dict(os.environ, {"XUANWU_DATA_DIR": td}, clear=False), \
                 patch.object(d, "load_daemon_runtime_context", return_value=ctx), \
                 patch.object(d, "probe_feishu_ws_endpoint", return_value={"ok": True, "ws_url": "wss://demo.invalid"}), \
                 patch.object(d, "_http_post_json", return_value=(200, {"code": 21001, "log_id": "20261219230000LOGID99"})), \
                 redirect_stderr(err_buf):
                rc = d.run_personal_solo_daemon(check_only=False)
                self.assertEqual(rc, 2)
                st = json.loads((Path(td) / "locks/personal_solo_daemon_status.json").read_text(encoding="utf-8"))
                self.assertEqual(st["state"], "STOPPED")
                self.assertFalse(st["outbound_token_ok"])
                self.assertEqual(st["outbound_error_code"], "21001")
                self.assertIn("21001", st["last_error"])
                self.assertIn("团队/企业组织", st["last_error"])

    def test_02_token_ttl_cache_and_auth_eviction(self) -> None:
        token_calls: list[int] = []
        patch_responses = iter([
            (200, {"code": 0}),
            (200, {"code": 0}),
            (200, {"code": 99991663, "msg": "tenant access token invalid"}),
            (200, {"code": 0}),
        ])

        def fake_post(url: str, payload: dict[str, Any], **kwargs: Any) -> tuple[int, dict[str, Any]]:
            _ = (payload, kwargs)
            if url == d.FEISHU_TOKEN_URL:
                token_calls.append(1)
                return 200, {"code": 0, "tenant_access_token": f"t-tok-{len(token_calls)}", "expire": 7200}
            return 200, {"code": 0, "data": {"message_id": "om_card_01"}}

        def fake_req(method: str, url: str, payload: dict[str, Any], **kwargs: Any) -> tuple[int, dict[str, Any]]:
            _ = (method, url, payload, kwargs)
            return next(patch_responses)

        with patch.object(d, "_http_post_json", side_effect=fake_post), \
             patch.object(d, "_http_json_request", side_effect=fake_req):
            cid = d._reply_feishu_card("cli_test_fixture_cache", "sec_cache", "om_in_1", {"schema": "2.0"})
            self.assertEqual(cid, "om_card_01")
            self.assertTrue(d._patch_feishu_card("cli_test_fixture_cache", "sec_cache", cid, {"schema": "2.0"}))
            self.assertTrue(d._patch_feishu_card("cli_test_fixture_cache", "sec_cache", cid, {"schema": "2.0"}))
            self.assertEqual(len(token_calls), 1)
            self.assertFalse(d._patch_feishu_card("cli_test_fixture_cache", "sec_cache", cid, {"schema": "2.0"}))
            self.assertTrue(d._patch_feishu_card("cli_test_fixture_cache", "sec_cache", cid, {"schema": "2.0"}))
            self.assertEqual(len(token_calls), 2)

    def test_03_malformed_non_numeric_code_safety(self) -> None:
        bad_bodies: list[Any] = [
            {},
            {"code": None},
            {"code": "<html>502 Bad Gateway SECRET_RAW</html>"},
            {"code": "NOT_A_NUMBER_999999999999"},
            {"code": True},
            "<html>raw html</html>",
        ]
        for payload in bad_bodies:
            err_buf = io.StringIO()
            with patch.object(d, "_http_post_json", return_value=(502, payload)), redirect_stderr(err_buf):
                tok = d._fetch_tenant_token("cli_test_fixture_bad", "sec_bad_secret")
            self.assertEqual(tok, "")
            out = err_buf.getvalue()
            self.assertIn("FEISHU_TENANT_TOKEN_FAILED http=502 code=UNKNOWN log_id=NONE", out)
            self.assertNotIn("SECRET_RAW", out)
            self.assertNotIn("<html>", out)
            self.assertNotIn("sec_bad_secret", out)

    def test_04_denied_delivery_isolated_from_history_and_recall(self) -> None:
        with tempfile.TemporaryDirectory(prefix="xw_t16_iso_") as td:
            root = Path(td)
            ctx = _make_runtime_ctx(root)
            auth = PersonalSoloAuthAdapter(data_root=root)
            auth.vault.ensure_layout()
            ledger = d.PersonalSoloLedgerStore(root)

            def fake_llm(url: str, payload: dict[str, Any], **kwargs: Any) -> tuple[int, dict[str, Any]]:
                _ = (url, payload, kwargs)
                return 200, {
                    "choices": [{"message": {"content": "未送达隔离暗语ALPHA77已完成整理。"}}],
                    "usage": {"prompt_tokens": 180, "completion_tokens": 18, "cached_tokens": 64},
                }

            with patch.object(d, "_http_post_json", return_value=(200, {"code": 21001, "log_id": "20261219LOGID21001"})):
                res = d._handle_p2p_message(
                    ctx,
                    auth,
                    chat_type="p2p",
                    sender_open_id="ou_test_fixture_owner",
                    message_id="om_iso_01",
                    raw_content=json.dumps({"text": "帮我确认隔离暗语ALPHA77"}),
                    ledger=ledger,
                    post_fn=fake_llm,
                )
            self.assertFalse(res["ok"])
            self.assertEqual(res["delivery_status"], d.DELIVERY_STATUS_DENIED_POLICY)
            with closing(sqlite3.connect(str(root / "output.sqlite"))) as conn:
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM outputs WHERE message_id='om_iso_01'").fetchone()[0], 1)
            self.assertTrue(list((root / "R3/Workspace/Shards/token_bills").glob("shard_*.jsonl")))
            receipt_lines = [json.loads(x) for x in (root / "Workspace/delivery_receipts.jsonl").read_text(encoding="utf-8").splitlines() if x.strip()]
            self.assertEqual([r["status"] for r in receipt_lines], [d.DELIVERY_STATUS_PENDING, d.DELIVERY_STATUS_DENIED_POLICY])
            self.assertEqual(receipt_lines[-1]["error_code"], "21001")

            hist = ledger.load_recent_epoch_history("ou_test_fixture_owner", res["epoch_id"])
            self.assertFalse(any("未送达隔离暗语ALPHA77" in m["content"] for m in hist))
            recalled = ledger.recall_hybrid_memory("未送达隔离暗语ALPHA77", embedding_url="", current_epoch_id="EP-NEXT")
            self.assertFalse(any("未送达隔离暗语ALPHA77" in c for c in recalled))

            st = json.loads((root / "locks/personal_solo_daemon_status.json").read_text(encoding="utf-8"))
            self.assertEqual(st["last_outbound_error"]["code"], "21001")
            indexer = _load_indexer_module()
            conn_view = indexer.query_personal_route("/api/readonly/connect-state", root)
            self.assertEqual(conn_view["last_outbound_error"]["code"], "21001")

    def test_05_duplicate_event_reuses_output_without_rebilling_and_timeout_stays_unknown(self) -> None:
        with tempfile.TemporaryDirectory(prefix="xw_t16_dup_") as td:
            root = Path(td)
            ctx = _make_runtime_ctx(root)
            auth = PersonalSoloAuthAdapter(data_root=root)
            auth.vault.ensure_layout()
            ledger = d.PersonalSoloLedgerStore(root)
            llm_calls: list[int] = []
            t0 = 1_760_000_000_000

            def fake_llm(url: str, payload: dict[str, Any], **kwargs: Any) -> tuple[int, dict[str, Any]]:
                _ = (url, payload, kwargs)
                llm_calls.append(1)
                return 200, {"choices": [{"message": {"content": "复用的已生成回复BETA88"}}], "usage": {"prompt_tokens": 90, "completion_tokens": 12}}

            with patch.object(d, "_http_post_json", return_value=(200, {"code": 21001})):
                r1 = d._handle_p2p_message(
                    ctx, auth, chat_type="p2p", sender_open_id="ou_test_fixture_owner",
                    message_id="om_dup_01", raw_content=json.dumps({"text": "请确认BETA88"}),
                    ledger=ledger, post_fn=fake_llm, now_ms=t0,
                )
            self.assertEqual(r1["delivery_status"], d.DELIVERY_STATUS_DENIED_POLICY)
            self.assertEqual(len(llm_calls), 1)

            sent_payloads: list[str] = []
            r_cool = d._handle_p2p_message(
                ctx, auth, chat_type="p2p", sender_open_id="ou_test_fixture_owner",
                message_id="om_dup_01", raw_content=json.dumps({"text": "请确认BETA88"}),
                ledger=ledger, post_fn=fake_llm, reply_fn=lambda *a: (sent_payloads.append(a[3]) or True),
                now_ms=t0 + 15_000,
            )
            self.assertFalse(r_cool["recovered"])
            self.assertEqual(len(llm_calls), 1)
            self.assertEqual(sent_payloads, [])

            r_rec = d._handle_p2p_message(
                ctx, auth, chat_type="p2p", sender_open_id="ou_test_fixture_owner",
                message_id="om_dup_01", raw_content=json.dumps({"text": "请确认BETA88"}),
                ledger=ledger, post_fn=fake_llm, reply_fn=lambda *a: (sent_payloads.append(a[3]) or True),
                now_ms=t0 + 65_000,
            )
            self.assertTrue(r_rec["ok"] and r_rec["recovered"] and r_rec["reused_output"])
            self.assertEqual(len(llm_calls), 1)
            self.assertEqual(sent_payloads, ["复用的已生成回复BETA88"])
            st = json.loads((root / "locks/personal_solo_daemon_status.json").read_text(encoding="utf-8"))
            self.assertIsNone(st["last_outbound_error"])

            def raise_timeout(*args: Any) -> bool:
                _ = args
                raise TimeoutError("simulated send timeout")

            r_to = d._handle_p2p_message(
                ctx, auth, chat_type="p2p", sender_open_id="ou_test_fixture_owner",
                message_id="om_to_01", raw_content=json.dumps({"text": "测试超时隔离"}),
                ledger=ledger, post_fn=fake_llm, reply_fn=raise_timeout, now_ms=t0 + 70_000,
            )
            self.assertEqual(r_to["delivery_status"], d.DELIVERY_STATUS_UNKNOWN_TIMEOUT)
            r_to_dup = d._handle_p2p_message(
                ctx, auth, chat_type="p2p", sender_open_id="ou_test_fixture_owner",
                message_id="om_to_01", raw_content=json.dumps({"text": "测试超时隔离"}),
                ledger=ledger, post_fn=fake_llm, reply_fn=lambda *a: (sent_payloads.append(a[3]) or True),
                now_ms=t0 + 200_000,
            )
            self.assertFalse(r_to_dup["recovered"])
            self.assertEqual(r_to_dup["delivery_status"], d.DELIVERY_STATUS_UNKNOWN_TIMEOUT)
            self.assertEqual(len(sent_payloads), 1)

    def test_06_r03_static_contract_lock(self) -> None:
        py_targets = [
            REPO_ROOT / "xcsoa_runtime/personal_solo_daemon.py",
            REPO_ROOT / "xcsoa_runtime/supervision/release_updater.py",
            REPO_ROOT / "tests/test_16_feishu_token_delivery.py",
        ]
        for p in py_targets:
            self.assertEqual(_count_elifs(p), 0, f"ELIF_FOUND:{p.name}")
            txt = p.read_text(encoding="utf-8")
            self.assertIsNone(EMOJI_RE.search(txt), f"EMOJI_FOUND:{p.name}")
            self.assertNotIn("\u60a8", txt, f"HONORIFIC_FOUND:{p.name}")

        daemon_src = (REPO_ROOT / "xcsoa_runtime/personal_solo_daemon.py").read_text(encoding="utf-8")
        tree = ast.parse(daemon_src)
        over4 = [
            (n.name, sum(1 for x in ast.walk(n) if isinstance(x, (ast.If, ast.IfExp))))
            for n in ast.walk(tree)
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name in WP521_NEW_AND_MODIFIED_FNS
            and sum(1 for x in ast.walk(n) if isinstance(x, (ast.If, ast.IfExp))) > 4
        ]
        self.assertEqual(over4, [], f"BRANCHES_OVER_4:{over4}")
        self.assertNotIn("ALTER TABLE", daemon_src.upper())
        self.assertEqual(len(re.findall(r"CREATE\s+TABLE", daemon_src, re.I)), 2)

        wiz_src = (REPO_ROOT / "portal/modular_src/js/personal_onboarding_wizard.js").read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"\belse\s+if\b", wiz_src))
        self.assertIsNone(EMOJI_RE.search(wiz_src))
        self.assertNotIn("\u60a8", wiz_src)
        self.assertIn("21001", wiz_src)
        self.assertIn("1.0.2-personal-solo", wiz_src)

        self.assertEqual(PERSONAL_CURRENT_VERSION, "1.0.2-personal-solo")
        self.assertEqual(
            d.PERSONAL_SYSTEM_PREFIX,
            "你是玄武 AI 个人版单主理人助手，优先基于本地记忆与已验证事实简洁、准确作答。",
        )
        persona_sha = hashlib.sha256((REPO_ROOT / "xcsoa_runtime/prompts/00_core_persona_and_output_v2.md").read_bytes()).hexdigest()
        self.assertEqual(persona_sha, CORE_PERSONA_SHA256)


if __name__ == "__main__":
    unittest.main()
