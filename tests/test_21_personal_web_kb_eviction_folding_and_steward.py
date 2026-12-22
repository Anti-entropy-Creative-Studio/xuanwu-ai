"""Personal Solo v1.0.6 R2 Regression Suite: WIN-WEB-09 multi-source web + DashScope enable_search,
pinned_sni_transport monotonic IP deadline, DOCxxxx#C1..Ck progressive long-doc section reader,
step>0 exhausted-tool physical eviction, lossless observation folding, meal cadence clues, and Naughty Child FSM.
"""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock

from xcsoa_runtime.channels.feishu.channel_provisioning_saga import DUAL_CABIN_POLICY_TABLE
from xcsoa_runtime.model_provider.pinned_sni_transport import PinnedTransportError, _attempt_failover_ips
from xcsoa_runtime.personal_solo_attachments import _extract_file_attachment_text
from xcsoa_runtime.personal_solo_daemon import (
    PERSONAL_STATIC_TOOLS,
    PERSONAL_SYSTEM_PREFIX,
    _run_model_tool_loop,
    build_slot_chat_request,
    tick_personal_idle_impulse,
)
from xcsoa_runtime.personal_solo_router_and_cards import execute_personal_tool_call
from xcsoa_runtime.steward.proactive_coalescing_basket import ProactiveCoalescingBasket


def _ctx(root: Path) -> dict:
    return {
        "data_root": str(root),
        "feishu_app_id": "app_test",
        "feishu_app_secret": "sec_test",
        "feishu_domain": "feishu",
        "model_api_key": "sk-test-dashscope",
        "dual_slots": {
            "preset": "qwen_dashscope",
            "FAST": {"provider_preset": "qwen_dashscope", "base_url": "https://dashscope.aliyuncs.com/compatible-mode/v1", "model": "qwen3.8-flash", "enable_thinking": False},
            "DEEP": {"provider_preset": "qwen_dashscope", "base_url": "https://dashscope.aliyuncs.com/compatible-mode/v1", "model": "qwen3.8-plus", "enable_thinking": True},
        },
        "config": {"timezone": "Asia/Shanghai"},
    }


class Test21PersonalWebKbEvictionFoldingAndSteward(unittest.TestCase):
    def test_01_pinned_sni_transport_shares_single_monotonic_deadline_across_ips(self) -> None:
        def _slow_hop(*_a: object, **_kw: object) -> object:
            time.sleep(0.18)
            raise TimeoutError("hop timeout")

        t0 = time.monotonic()
        with mock.patch("xcsoa_runtime.model_provider.pinned_sni_transport._send_single_ip_hop", side_effect=_slow_hop):
            with self.assertRaises((TimeoutError, PinnedTransportError)):
                _attempt_failover_ips(
                    ["198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4", "198.51.100.5"],
                    "pypi.org", 443, "https", "/simple/", "GET", {}, None, 0.35, 65536, None,
                )
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 0.65)

    def test_02_win_web_09_multisource_commons_and_dashscope_native_enable_search(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctx = _ctx(Path(td))
            req_exam = build_slot_chat_request(ctx, role="DEEP", user_text="查询一下大英赛报名时间")
            self.assertTrue(req_exam["payload"].get("enable_search"))
            self.assertEqual(req_exam["payload"]["messages"][0]["content"], PERSONAL_SYSTEM_PREFIX)
            self.assertEqual(len(req_exam["payload"]["tools"]), 8)

            req_chat = build_slot_chat_request(ctx, role="FAST", user_text="早安小乌龟")
            self.assertNotIn("enable_search", req_chat["payload"])

            class _FakeResp:
                def __init__(self, status: int, obj: object) -> None:
                    self.status = status
                    self.body = json.dumps(obj, ensure_ascii=False).encode("utf-8")

            def _mock_pinned(url: str, **_kw: object) -> _FakeResp:
                if "wikipedia.org" in url:
                    raise TimeoutError("wikipedia blocked on mainland")
                if "api.openalex.org" in url:
                    return _FakeResp(200, {"results": [{"display_name": "National English Competition Study", "id": "https://openalex.org/W123", "publication_year": 2026}]})
                return _FakeResp(200, {"hits": [{"title": "HN Trend 1", "url": "https://example.org/hn1"}]})

            with mock.patch("xcsoa_runtime.personal_solo_steward_and_tools.execute_pinned_http_request", side_effect=_mock_pinned):
                res = execute_personal_tool_call("personal_public_web_search", {"query": "National English Competition"}, ctx)
                self.assertEqual(res["search_status"], "LIVE_OK")
                self.assertEqual(res["winning_source"], "openalex")
                self.assertIn("wikimedia", res["failed_sources"])

                hot = execute_personal_tool_call("personal_public_web_search", {"query": "今天有什么热搜"}, ctx)
                self.assertEqual(hot["search_status"], "LIVE_OK")
                self.assertEqual(hot["hits"][0]["title"], "HN Trend 1")

    def test_03_progressive_long_doc_sections_and_step_tool_eviction_and_folding(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctx = _ctx(root)
            long_md = "\n\n".join(f"# 第{i}章 核心架构设计\n" + (f"章节{i}关键指标2026-12-2{i % 9}与预算987{i}元。" * 120) for i in range(1, 6))
            formatted = _extract_file_attachment_text("架构白皮书.md", long_md.encode("utf-8"), "text/markdown")
            self.assertIn("渐进分段号牌 DOC", formatted)
            import re as _re
            m_id = _re.search(r"DOC[0-9A-F]{6}", formatted).group(0)

            sec2 = execute_personal_tool_call("personal_memory_search", {"query": f"{m_id}#C2"}, ctx)
            self.assertEqual(sec2["mode"], "DOC_PROGRESSIVE_SECTION")
            self.assertTrue(len(sec2["hits"]) == 1)

            seen_payloads: list[dict] = []

            def _fake_post(_url: str, payload: dict, **_kw: object) -> tuple[int, dict]:
                seen_payloads.append(json.loads(json.dumps(payload, ensure_ascii=False)))
                step_no = len(seen_payloads)
                if step_no == 1:
                    return 200, {"choices": [{"message": {"content": "", "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "personal_public_web_search", "arguments": json.dumps({"query": "offline query"})}}]}}]}
                if step_no == 2:
                    return 200, {"choices": [{"message": {"content": "", "tool_calls": [{"id": "c2", "type": "function", "function": {"name": "personal_memory_search", "arguments": json.dumps({"query": f"{m_id}#C2"})}}]}}]}
                if step_no == 3:
                    return 200, {"choices": [{"message": {"content": "", "tool_calls": [{"id": "c3", "type": "function", "function": {"name": "personal_memory_search", "arguments": json.dumps({"query": f"{m_id}#C3"})}}]}}]}
                return 200, {"choices": [{"message": {"content": "已完成分段精读与汇总。"}}]}

            ctx["public_web_search_fn"] = lambda _q: (_ for _ in ()).throw(OSError("offline"))
            out = _run_model_tool_loop(
                ctx, initial_role="DEEP", user_text="请核查白皮书并查一下外部公告", history=[], recalled_clues=[], post_fn=_fake_post,
            )
            self.assertIn("已完成分段精读", out["reply_text"])
            step0_tool_names = [t["function"]["name"] for t in seen_payloads[0]["tools"]]
            step1_tool_names = [t["function"]["name"] for t in seen_payloads[1]["tools"]]
            self.assertEqual(len(step0_tool_names), len(PERSONAL_STATIC_TOOLS))
            self.assertIn("personal_public_web_search", step0_tool_names)
            self.assertNotIn("personal_public_web_search", step1_tool_names)
            self.assertTrue(seen_payloads[1].get("enable_search"))
            step3_msgs = json.dumps(seen_payloads[3]["messages"], ensure_ascii=False)
            self.assertIn("血缘铰链无损折叠摘要", step3_msgs)

    def test_04_lunch_recommendation_clues_and_naughty_child_probabilistic_impulse(self) -> None:
        self.assertNotIn("CABIN_STUDIO" + "_INTEL", json.dumps(list(DUAL_CABIN_POLICY_TABLE.keys())))
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ws = root / "R3" / "Workspace"
            ws.mkdir(parents=True, exist_ok=True)
            (ws / "MEMORY.md").write_text("# 个人记忆\n- 饮食偏好：不吃辣，喜欢清淡鲜虾汤面与牛腩\n", encoding="utf-8")
            ctx = _ctx(root)

            captured_msgs: list[list[dict]] = []

            def _meal_post(_url: str, payload: dict, **_kw: object) -> tuple[int, dict]:
                captured_msgs.append(payload["messages"])
                return 200, {"choices": [{"message": {"content": "结合你不吃辣的偏好，今天中午推荐鲜虾云吞汤面或清炖番茄牛腩饭。"}}]}

            _run_model_tool_loop(
                ctx, initial_role="FAST", user_text="中午吃什么好？给我推荐午餐", history=[], recalled_clues=[], post_fn=_meal_post,
            )
            flat_prompt = json.dumps(captured_msgs[0], ensure_ascii=False)
            self.assertIn("不吃辣", flat_prompt)
            self.assertIn("三天菜单规程", flat_prompt)

            # Test Naughty Child probabilistic trigger at 12:00 CST (lunch window) with speak_roll=0.01
            # 2026-12-22 12:00:00 CST -> 2026-12-22 04:00:00 UTC = 1797912000000 ms
            lunch_ms = 1_797_912_000_000
            sent_cards: list[dict] = []
            dec, card = tick_personal_idle_impulse(
                ctx, now_wall_ms=lunch_ms, speak_roll=0.01, send_fn=lambda c: (sent_cards.append(c) or True), force_disk_flush=True,
            )
            self.assertTrue(dec.triggered)
            self.assertIsNotNone(card)
            self.assertEqual(len(sent_cards), 1)
            self.assertNotIn("轻食鸡胸沙拉", json.dumps(card, ensure_ascii=False))

            # Verify basket exponential unacked backoff decays after window instead of permanent deadlock
            basket = ProactiveCoalescingBasket(root / "R1" / "basket_decay_test.json")
            v1 = basket.admit_and_drain(source_kind="PLAYFUL_CHILD_IMPULSE", date_key="2026-12-21", local_hm=(10, 0), now_wall_ms=1_000_000_000)
            v2 = basket.admit_and_drain(source_kind="PLAYFUL_CHILD_IMPULSE", date_key="2026-12-21", local_hm=(14, 0), now_wall_ms=1_015_000_000)
            self.assertTrue(v1.allowed and v2.allowed)
            blocked_soon = basket.admit_and_drain(source_kind="PLAYFUL_CHILD_IMPULSE", date_key="2026-12-22", local_hm=(10, 0), now_wall_ms=1_020_000_000)
            self.assertFalse(blocked_soon.allowed)
            unblocked_after_decay = basket.admit_and_drain(source_kind="PLAYFUL_CHILD_IMPULSE", date_key="2026-12-22", local_hm=(16, 0), now_wall_ms=1_060_000_000)
            self.assertTrue(unblocked_after_decay.allowed)

    def test_05_r3_table_driven_web_registry_declarative_cues_and_basket_rollback(self) -> None:
        from ops.apply_readme_acknowledgements_v106 import apply_acknowledgements_to_markdown
        from xcsoa_runtime.personal_solo_steward_and_tools import (
            PUBLIC_WEB_PROBE_ADAPTER_TABLE,
            PUBLIC_WEB_ROUTE_ORDER_TABLE,
        )

        self.assertEqual(PUBLIC_WEB_ROUTE_ORDER_TABLE["HOT_TREND"][0], "local_feed_18790")
        self.assertEqual(PUBLIC_WEB_ROUTE_ORDER_TABLE["GENERAL_WEB"][0], "wikimedia")
        self.assertTrue(all(k in PUBLIC_WEB_PROBE_ADAPTER_TABLE for k in PUBLIC_WEB_ROUTE_ORDER_TABLE["GENERAL_WEB"]))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "PersonVault" / "owner").mkdir(parents=True, exist_ok=True)
            (root / "PersonVault" / "owner" / "MEMORY.md").write_text("- 常吃偏好：清蒸海鲈鱼配时蔬、杂粮排骨汤\n", encoding="utf-8")
            ctx = _ctx(root)
            lunch_ms = 1_797_912_000_000
            dec, card = tick_personal_idle_impulse(
                ctx, now_wall_ms=lunch_ms, speak_roll=0.01, send_fn=lambda _c: False, force_disk_flush=True,
            )
            self.assertTrue(dec.triggered)
            self.assertIsNotNone(card)
            basket = ProactiveCoalescingBasket(root / "R1" / "proactive_coalescing_basket_v1.json")
            st = basket.read_state()
            self.assertEqual(st["daily_sent_count"], 0)
            self.assertNotIn("LUNCH", st["consumed_meal_slots"])

            patched_md = apply_acknowledgements_to_markdown("# Xuanwu AI\n\nIntro.\n")
            self.assertIn("- Thanks to @az342 for", patched_md)
            self.assertIn("- Thanks to @uwenyu for", patched_md)
            self.assertIn("- Thanks to @lyrapetal for", patched_md)
            self.assertEqual(patched_md, apply_acknowledgements_to_markdown(patched_md))

    def test_06_persistent_historical_attachment_file_finder_across_restart(self) -> None:
        from xcsoa_runtime.personal_solo_steward_and_tools import _RECENT_DOC_SECTIONS

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctx = _ctx(root)
            quote_txt = "2026年度供应商设备采购报价单：激光雷达单价 4200 元，交付周期 14 天。"
            out = _extract_file_attachment_text(
                "供应商设备采购报价单_v2.md", quote_txt.encode("utf-8"), "text/markdown", data_root=root,
            )
            self.assertIn("供应商设备采购报价单_v2.md", out)
            idx_fp = root / "R3" / "Workspace" / "personal_attachment_index.json"
            self.assertTrue(idx_fp.is_file())

            # Simulate daemon process restart wiping in-memory _RECENT_DOC_SECTIONS
            _RECENT_DOC_SECTIONS.clear()
            found = execute_personal_tool_call(
                "personal_memory_search", {"query": "帮我找一下之前发的采购报价单文件"}, ctx,
            )
            self.assertTrue(found["ok"])
            self.assertEqual(found["mode"], "DOC_PROGRESSIVE_SECTION")
            self.assertIn("供应商设备采购报价单_v2.md", found["hits"][0]["source"])
            self.assertIn("4200", found["hits"][0]["snippet"])

if __name__ == "__main__":
    unittest.main()
