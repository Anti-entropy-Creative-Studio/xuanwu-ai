"""Contract Test 13: Full 200K-line kernel import wiring (13 auth.py symbols), 0ms AUTO FAST/DEEP
router + 300s AUTO_STICKY + smooth fallback + 0-byte prefix/tools drift, and Feishu Schema 2.0
live status card, composed card 28KB guard, PERSONAL preference card callback, and im:message:update."""

from __future__ import annotations

from contextlib import closing
import importlib
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from xcsoa_runtime.auth_personal_solo import PersonalSoloAuthAdapter
from xcsoa_runtime.onboarding_config import FEISHU_MINIMAL_SCOPES, resolve_dual_model_slots
from xcsoa_runtime.personal_solo_daemon import (
    PersonalSoloLedgerStore,
    _handle_p2p_message,
    build_slot_chat_request,
    handle_card_action,
)
from xcsoa_runtime.personal_solo_router_and_cards import (
    FEISHU_CARD_MAX_UTF8_BYTES,
    GLOBAL_CARD_PROTOCOL_REGISTRY,
    PERSONAL_PREFS_CARD_KIND,
    PersonalAutoStickyCache,
    auto_select_personal_slot_role,
    build_personal_final_card,
    build_personal_solo_preference_card,
    build_personal_status_trace_card,
    compute_static_prefix_sha256,
)


class TestAutoFastDeepRouterAndFullKernelWiring(unittest.TestCase):
    def test_auth_13_symbols_and_full_kernel_modules_import_clean(self) -> None:
        import xcsoa_runtime.auth as auth_mod

        required_symbols = (
            "InboundPolicy",
            "AuthenticatedEventEnvelope",
            "ArchiveCommitAuthority",
            "ArchiveCommitApproval",
            "FeishuCaptureBinding",
            "FeishuIngestAuthority",
            "FeishuReplyBinding",
            "PreAccessDecision",
            "external_io_context",
            "background_outbound_scope",
            "current_outbound_restriction",
            "_with_outbound_restriction",
            "utc_ms",
        )
        for sym in required_symbols:
            self.assertTrue(hasattr(auth_mod, sym), f"MISSING_AUTH_SYMBOL:{sym}")

        kernel_modules = (
            "xcsoa_runtime.workspace.controller",
            "xcsoa_runtime.workspace.runtime_assembly",
            "xcsoa_runtime.workspace.triage_desk_protocol",
            "xcsoa_runtime.workspace.live_pipeline_host",
            "xcsoa_runtime.execution.python_tool",
            "xcsoa_runtime.artifacts.native_document_tools",
            "xcsoa_ext_public_web_kb.host_bridge",
            "xcsoa_ext_state_triggers",
            "xcsoa_runtime.l4.skill_protocol_and_port",
            "xcsoa_runtime.mcp.mcp_host_port",
        )
        for mod_name in kernel_modules:
            loaded = importlib.import_module(mod_name)
            self.assertIsNotNone(loaded)

    def test_auto_fast_deep_router_sticky_and_zero_prefix_drift(self) -> None:
        sticky = PersonalAutoStickyCache(window_ms=300_000)
        t0 = 1_760_000_000_000

        # Short casual chat -> FAST
        d_fast = auto_select_personal_slot_role("早安，今天天气不错", sticky_cache=sticky, topic_key="t1", now_ms=t0)
        self.assertEqual(d_fast["role"], "FAST")
        self.assertEqual(d_fast["route_reason"], "AUTO_FAST_DEFAULT")

        # Architecture/code prompt -> DEEP
        d_deep = auto_select_personal_slot_role("请排查这段 Python 架构代码报错", sticky_cache=sticky, topic_key="t1", now_ms=t0 + 1000)
        self.assertEqual(d_deep["role"], "DEEP")

        # Short follow-up within 300s -> AUTO_STICKY_300S keeps DEEP
        d_sticky = auto_select_personal_slot_role("那第二种呢？", sticky_cache=sticky, topic_key="t1", now_ms=t0 + 120_000)
        self.assertEqual(d_sticky["role"], "DEEP")
        self.assertEqual(d_sticky["route_reason"], "AUTO_STICKY_300S")

        # After 300s window expires -> back to FAST
        d_after = auto_select_personal_slot_role("谢谢", sticky_cache=sticky, topic_key="t1", now_ms=t0 + 400_000)
        self.assertEqual(d_after["role"], "FAST")

        # Explicit /deep & /fast overrides
        d_exp = auto_select_personal_slot_role("/deep 总结", sticky_cache=sticky, topic_key="t2", now_ms=t0)
        self.assertEqual(d_exp["role"], "DEEP")
        d_exp_f = auto_select_personal_slot_role("/fast 继续", sticky_cache=sticky, topic_key="t2", now_ms=t0 + 1000)
        self.assertEqual(d_exp_f["role"], "FAST")

        # Verify FAST (enable_thinking=False) vs DEEP (enable_thinking=True) share byte-exact messages[0] + tools SHA-256
        slots = resolve_dual_model_slots({"preset": "qwen_dashscope"}, api_key="sk-test-key")
        ctx = {"dual_slots": slots, "model_api_key": "sk-test-key"}
        req_fast = build_slot_chat_request(ctx, role="FAST", user_text="你好")
        req_deep = build_slot_chat_request(ctx, role="DEEP", user_text="请分析架构")
        self.assertIs(req_fast["payload"].get("enable_thinking"), False)
        self.assertIs(req_deep["payload"].get("enable_thinking"), True)
        self.assertEqual(
            compute_static_prefix_sha256(req_fast["payload"]),
            compute_static_prefix_sha256(req_deep["payload"]),
        )

    def test_deep_fallback_to_fast_and_schema2_status_and_composed_cards(self) -> None:
        self.assertIn("im:message:update", FEISHU_MINIMAL_SCOPES)
        status_card = build_personal_status_trace_card(
            stage="tool",
            step_no=1,
            current_tool="personal_python_eval",
            completed_steps=[],
            model_role="DEEP",
        )
        self.assertEqual(status_card.get("schema"), "2.0")
        big_answer = "结论摘要：" + ("架构分析与代码对比条目。\n" * 1800)
        final_card = build_personal_final_card(big_answer, model_role="DEEP", route_reason="COMPLEX_REASONING_OR_TOOL")
        self.assertEqual(final_card.get("schema"), "2.0")
        self.assertLessEqual(len(json.dumps(final_card, ensure_ascii=False).encode("utf-8")), FEISHU_CARD_MAX_UTF8_BYTES)

        with tempfile.TemporaryDirectory(prefix="xw_t13_") as td:
            root = Path(td)
            slots = resolve_dual_model_slots({"preset": "qwen_dashscope"}, api_key="sk-test-key")
            ctx = {
                "data_root": str(root),
                "feishu_app_id": "cli_test_fixture_001",
                "feishu_app_secret": "sec_test_fixture",
                "model_api_key": "sk-test-key",
                "dual_slots": slots,
                "embedding_url": "",
            }
            auth = PersonalSoloAuthAdapter(data_root=root)
            auth.vault.ensure_layout()
            ledger = PersonalSoloLedgerStore(root)
            cards_sent: list[dict] = []
            cards_patched: list[dict] = []

            def deep_429_then_fast(url: str, payload: dict, **kwargs: object) -> tuple[int, dict]:
                _ = (url, kwargs)
                if payload.get("enable_thinking") is True:
                    return 429, {"error": "RATE_LIMITED"}
                return 200, {
                    "choices": [{"message": {"content": "已自动回退 FAST 槽并完成架构排查结论。", "reasoning_content": "内部思维链测试"}}],
                    "usage": {"prompt_tokens": 88, "completion_tokens": 22, "cached_tokens": 64},
                }

            res = _handle_p2p_message(
                ctx,
                auth,
                chat_type="p2p",
                sender_open_id="ou_test_fixture_owner",
                message_id="om_t13_fb_1",
                raw_content=json.dumps({"text": "请帮我分析这份系统架构设计方案"}),
                ledger=ledger,
                post_fn=deep_429_then_fast,
                reply_fn=lambda *_: True,
                card_reply_fn=lambda _a, _s, _m, c: (cards_sent.append(dict(c)), "om_status_1")[1],
                card_patch_fn=lambda _a, _s, _m, c: (cards_patched.append(dict(c)), True)[1],
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["role"], "FAST")
            self.assertEqual(res["fallback_from"], "DEEP")
            self.assertGreaterEqual(len(cards_sent), 1)
            self.assertEqual(cards_sent[0].get("schema"), "2.0")
            with closing(sqlite3.connect(str(root / "output.sqlite"))) as conn:
                row = conn.execute("SELECT fallback_from, reasoning_content FROM outputs WHERE message_id='om_t13_fb_1'").fetchone()
                self.assertEqual(row, ("DEEP", "内部思维链测试"))

    def test_personal_preference_card_callback_updates_memory_md_and_greys_out(self) -> None:
        self.assertIn(PERSONAL_PREFS_CARD_KIND, GLOBAL_CARD_PROTOCOL_REGISTRY.registered_kinds())
        with tempfile.TemporaryDirectory(prefix="xw_t13_pref_") as td:
            root = Path(td)
            card = build_personal_solo_preference_card(
                owner_open_id="ou_test_fixture_owner",
                chat_id="oc_test_fixture_p2p",
                data_root=root,
            )
            self.assertEqual(card.get("schema"), "2.0")
            form_elems = card["body"]["elements"][1]["elements"]
            input_names = [e.get("name") for e in form_elems if e.get("tag") == "input"]
            self.assertIn("response_style", input_names)

            submit_btn = next(e for e in form_elems if e.get("name") == "submit_personal_prefs")
            cb_val = submit_btn["behaviors"][0]["value"]
            patched_cards: list[dict] = []
            ctx = {"data_root": str(root), "feishu_app_id": "cli_test_fixture_001", "feishu_app_secret": "sec_test"}
            res = handle_card_action(
                ctx,
                {
                    "open_message_id": "om_pref_card_1",
                    "action": {
                        "value": cb_val,
                        "form_value": {
                            "preferred_address": "主理人",
                            "response_style": "先给直接结论，绝不使用 Emoji",
                            "focus_domains": "系统架构与本地模型",
                        },
                    },
                },
                card_patch_fn=lambda _a, _s, _m, c: (patched_cards.append(dict(c)), True)[1],
            )
            self.assertEqual(res.get("status"), "UPDATED")
            self.assertEqual(len(patched_cards), 1)
            self.assertEqual(patched_cards[0].get("schema"), "2.0")
            mem_txt = (root / "PersonVault/owner/MEMORY.md").read_text(encoding="utf-8")
            self.assertIn("先给直接结论，绝不使用 Emoji", mem_txt)
            self.assertIn("AGENT_CURATED", mem_txt)


if __name__ == "__main__":
    unittest.main()
