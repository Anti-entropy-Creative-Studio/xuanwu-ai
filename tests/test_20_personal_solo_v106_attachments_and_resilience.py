"""Contract & Regression Suite for Personal Solo v1.0.6 (WIN-FS-08 & Cross-Edition Resilience)."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from xcsoa_runtime.personal_solo_attachments import (
    _OVERSIZE_SENTINEL,
    _extract_file_attachment_text,
    _parse_inbound_content,
    build_missing_attachment_clarification,
    extract_post_embedded_resources,
)
from xcsoa_runtime.personal_solo_cards_v105 import (
    recover_inline_tool_calls_from_content,
    repair_personal_tool_json_args,
    truncate_repeated_prose_clauses,
)
from xcsoa_runtime.personal_solo_daemon import (
    PersonalSoloAuthAdapter,
    PersonalSoloLedgerStore,
    _extract_reply_and_reasoning,
    _handle_p2p_message,
    _safe_heartbeat_tick,
    build_slot_chat_request,
)
from xcsoa_runtime.personal_solo_router_and_cards import (
    _run_default_public_web_probe,
    compute_static_prefix_sha256,
    execute_personal_tool_call,
)
from xcsoa_runtime.personal_solo_security import (
    FEISHU_TENANT_TOKEN_CACHE,
    _feishu_authed_json_with_refresh,
)


def _dummy_runtime_ctx(root: Path) -> dict:
    return {
        "data_root": str(root),
        "config": {},
        "feishu_app_id": "app_test_solo",
        "feishu_app_secret": "sec_test_solo",
        "feishu_domain": "feishu",
        "enable_live_resource_fetch": False,
        "model_api_key": "sk-test",
        "embedding_url": "",
        "dual_slots": {
            "preset": "qwen_dashscope",
            "FAST": {"role": "FAST", "model": "qwen4-35b-a3b", "base_url": "http://127.0.0.1:8000/v1", "enable_thinking": False},
            "DEEP": {"role": "DEEP", "model": "qwen3.8-flash", "base_url": "http://127.0.0.1:8000/v1", "enable_thinking": True},
        },
    }


class TestPersonalSoloV106AttachmentsAndResilience(unittest.TestCase):
    def test_01_octet_stream_header_does_not_short_circuit_extension(self) -> None:
        out_md = _extract_file_attachment_text("notes.md", b"# Heading\nUNIQUE_MARKER_7788", "application/octet-stream")
        self.assertIn("[文件附件已解析: notes.md]", out_md)
        self.assertIn("UNIQUE_MARKER_7788", out_md)
        out_csv = _extract_file_attachment_text("budget.csv", b"item,cost\nserver,120", "binary/octet-stream")
        self.assertIn("[文件附件已解析: budget.csv]", out_csv)
        self.assertIn("server,120", out_csv)

    def test_02_desktop_post_files_zone_and_embedded_download_parsed(self) -> None:
        post_payload = {
            "title": "",
            "content_v2": [[{"tag": "text", "text": "整理附件"}]],
            "files": [{"file_key": "file_v3_demo", "file_name": "plan.md", "is_folder": False}],
        }
        resources = extract_post_embedded_resources(post_payload)
        self.assertEqual(len(resources), 1)
        self.assertEqual(resources[0]["key"], "file_v3_demo")
        parsed_with_bytes = _parse_inbound_content(
            json.dumps(post_payload, ensure_ascii=False),
            msg_type="post",
            attachment_bytes=b"# Project Plan\nALPHA_TOKEN_99",
            mime_type="application/octet-stream",
        )
        self.assertIn("整理附件", parsed_with_bytes)
        self.assertIn("[文件附件已解析: plan.md]", parsed_with_bytes)
        self.assertIn("ALPHA_TOKEN_99", parsed_with_bytes)
        self.assertIsNone(build_missing_attachment_clarification(parsed_with_bytes, None))

    def test_03_missing_attachment_blocks_chat_history_hallucination(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctx = _dummy_runtime_ctx(root)
            store = PersonalSoloLedgerStore(root)
            auth = PersonalSoloAuthAdapter(data_root=root)
            store.record_user_message(message_id="om_hist_1", chat_id="p2p_1", sender_id="ou_owner_01", content="今天中午吃了牛肉面", now_ms=1000)
            store.record_assistant_reply(message_id="om_hist_1", chat_id="p2p_1", epoch_id="EP-1000", model_slot="FAST", model_name="qwen4-35b-a3b", user_text="今天中午吃了牛肉面", reply_text="牛肉面很香", latency_ms=50, usage={})
            model_called = []
            delivered_cards = []

            def _fake_post(*_a, **_kw):
                model_called.append(True)
                return 200, {"choices": [{"message": {"content": "好的，帮你整理一下今天对话的要点：中午吃了牛肉面"}}]}

            res = _handle_p2p_message(
                ctx, auth, chat_type="p2p", sender_open_id="ou_owner_01", message_id="om_req_missing",
                raw_content=json.dumps({"text": "整理附件"}, ensure_ascii=False), chat_id="p2p_1", msg_type="text",
                ledger=store, post_fn=_fake_post, reply_fn=lambda *_a: True,
                card_reply_fn=lambda _a, _s, _m, c: (delivered_cards.append(c) or "om_card_1"),
                card_patch_fn=lambda _a, _s, _m, c: (delivered_cards.append(c) or True),
                now_ms=2000,
            )
            self.assertTrue(res["ok"])
            self.assertEqual(len(model_called), 0, "LLM must NOT be invoked with history when attachment is missing")
            saved = store.load_latest_output_for_message("om_req_missing")
            self.assertIsNotNone(saved)
            self.assertIn("不会拿历史对话代替", saved["reply_text"])
            self.assertNotIn("牛肉面", saved["reply_text"])

    def test_04_two_step_file_then_organize_followup_binds_cached_attachment(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            inbound = root / "inbound_attachments"
            inbound.mkdir(parents=True, exist_ok=True)
            (inbound / "spec.md").write_bytes(b"# Spec\nBETA_ANCHOR_2026")
            ctx = _dummy_runtime_ctx(root)
            store = PersonalSoloLedgerStore(root)
            auth = PersonalSoloAuthAdapter(data_root=root)
            seen_prompts = []

            def _fake_post(_url, payload, **_kw):
                seen_prompts.append(json.dumps(payload["messages"], ensure_ascii=False))
                return 200, {"choices": [{"message": {"content": "已按原件整理：包含 BETA_ANCHOR_2026"}}]}

            _handle_p2p_message(
                ctx, auth, chat_type="p2p", sender_open_id="ou_owner_01", message_id="om_step1_file",
                raw_content=json.dumps({"file_name": "spec.md", "local_path": "spec.md"}), chat_id="p2p_two",
                msg_type="file", ledger=store, post_fn=_fake_post, reply_fn=lambda *_a: True,
                card_reply_fn=lambda *_a: "om_c1", card_patch_fn=lambda *_a: True, now_ms=10_000,
            )
            _handle_p2p_message(
                ctx, auth, chat_type="p2p", sender_open_id="ou_owner_01", message_id="om_step2_cmd",
                raw_content=json.dumps({"text": "整理附件"}, ensure_ascii=False), chat_id="p2p_two",
                msg_type="text", ledger=store, post_fn=_fake_post, reply_fn=lambda *_a: True,
                card_reply_fn=lambda *_a: "om_c2", card_patch_fn=lambda *_a: True, now_ms=12_000,
            )
            self.assertEqual(len(seen_prompts), 2)
            self.assertIn("BETA_ANCHOR_2026", seen_prompts[1])

    def test_05_merge_forward_and_oversize_never_drop_silently(self) -> None:
        mf = _parse_inbound_content(json.dumps({"title": "项目讨论记录"}), msg_type="merge_forward")
        self.assertIn("合并转发记录", mf)
        ov = _extract_file_attachment_text("huge.pdf", _OVERSIZE_SENTINEL, "application/pdf")
        self.assertIn("16MB", ov)

    def test_06_inline_xml_tool_call_and_malformed_json_self_heal(self) -> None:
        resp = {"choices": [{"message": {"content": "先查一下记忆\n<tool_call>{\"name\": \"personal_memory_search\", \"arguments\": {\"keyword\": \"咖啡\",}}</tool_call>"}}]}
        txt, _, calls = _extract_reply_and_reasoning(resp)
        self.assertEqual(txt, "先查一下记忆")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["function"]["name"], "personal_memory_search")
        with tempfile.TemporaryDirectory() as td:
            ok_out = execute_personal_tool_call("personal_memory_search", calls[0]["function"]["arguments"], {"data_root": td})
            self.assertTrue(ok_out["ok"])
            bad_out = execute_personal_tool_call("personal_todo_and_triggers", "{broken_json", {"data_root": td})
            self.assertFalse(bad_out["ok"])
            self.assertEqual(bad_out["error"], "TOOL_ARGS_MALFORMED")

    def test_07_cjk_wikipedia_routing_and_repeat_clause_truncation(self) -> None:
        urls = []

        def _mock_fetch(u: str) -> bytes:
            urls.append(u)
            return json.dumps(["南航", ["南京航空航天大学"], [""], ["https://zh.wikipedia.org/wiki/NUAA"]]).encode("utf-8")

        st, hits = _run_default_public_web_probe("南京航空航天大学", web_fetch_fn=_mock_fetch)
        self.assertEqual(st, "LIVE_OK")
        self.assertTrue(urls[0].startswith("https://zh.wikipedia.org/"))
        self.assertEqual(hits[0]["title"], "南京航空航天大学")

        looped = "这是一段超过二十个汉字的重复测试长句子用来检验熔断。" * 7
        trimmed = truncate_repeated_prose_clauses(looped, min_chars=20, max_repeats=3)
        self.assertLess(len(trimmed), len(looped))

    def test_08_slot0_fast_deep_zero_drift_and_heartbeat_bulkhead(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctx = _dummy_runtime_ctx(Path(td))
            fast_req = build_slot_chat_request(ctx, role="FAST", user_text="你好")
            deep_req = build_slot_chat_request(ctx, role="DEEP", user_text="帮我深度分析架构")
            self.assertEqual(
                compute_static_prefix_sha256(fast_req["payload"]),
                compute_static_prefix_sha256(deep_req["payload"]),
            )
            store = PersonalSoloLedgerStore(Path(td))
            _safe_heartbeat_tick(Path(td) / "locks" / "status.json", {"feishu_app_id": "a"}, None, store)


if __name__ == "__main__":
    unittest.main()
