"""Unified R5 End-to-End Regression Suite for Personal Solo v1.0.6-personal-solo:
1. 02:00 Overnight Dreaming -> 08:30 Multi-Topic Morning Card ("昨晚聊到哪里") -> Clickable Work/Epoch Resumption -> Live Status Card FSM -> Subsequent Chat Turn Continuation -> 09:30 Proactive Greeting.
2. Zero-Hardcoding Dynamic Meal & Full Recipe Sidecar + 3-Day Dish Deduplication + Fail-Closed Hold Silent.
3. On-Demand Historical File Pull via Feishu OpenAPI from L1 Raw (`feishu_raw_file_messages.json` / `im/v1/messages`).
4. Bounded Multi-Retry (`<=2`) Tool JSON Self-Heal + `<think>` Starvation Finalization Recovery.
5. Calendar Reminder Clear + RFC 5545 iPhone `.ics` (`@xuanwu.personal.l3`) Sync.
"""
from __future__ import annotations

import datetime
import json
from pathlib import Path
import tempfile
import unittest

from xcsoa_runtime.personal_solo_cards_v105 import (
    PERSONAL_MORNING_CONTINUITY_KIND,
    dispatch_v105_card_callback,
    maybe_dispatch_morning_continuity_card,
)
from xcsoa_runtime.personal_solo_daemon import (
    PERSONAL_SYSTEM_PREFIX,
    PersonalSoloLedgerStore,
    _run_card_async_followup,
    _run_model_tool_loop,
)
from xcsoa_runtime.personal_solo_router_and_cards import (
    _load_merged_personal_todos,
    _write_personal_todos_atomic_0600,
    cancel_local_personal_reminder,
    compute_static_prefix_sha256,
    execute_personal_tool_call,
)
from xcsoa_runtime.personal_solo_steward_and_tools import (
    _RECENT_DOC_SECTIONS,
    build_foreground_steward_and_cadence_clues,
    maybe_dispatch_personal_morning_greeting,
    prepare_personal_impulse_arms_and_editorial,
    record_personal_meal_selection_0600,
    run_personal_overnight_dream_consolidation,
    synthesize_dynamic_personal_meals_and_recipes,
)


def _make_runtime_ctx(root: Path) -> dict:
    return {
        "data_root": str(root),
        "feishu_app_id": "cli_r5_test",
        "feishu_app_secret": "sec_r5_test",
        "owner_open_id": "ou_owner_01",
        "owner_chat_id": "oc_p2p_owner",
        "chat_id": "oc_p2p_owner",
        "model_api_key": "sk-test",
        "embedding_url": "",
        "dual_slots": {
            "preset": "local_omlx",
            "FAST": {"base_url": "http://127.0.0.1:18000/v1", "model": "qwen-fast", "enable_thinking": False},
            "DEEP": {"base_url": "http://127.0.0.1:18000/v1", "model": "qwen-deep", "enable_thinking": True},
        },
    }


class Test22PersonalR5UnifiedFullstack(unittest.TestCase):
    def test_01_overnight_dream_to_morning_topic_card_live_status_fsm_and_work_resumption(self) -> None:
        cst = datetime.timezone(datetime.timedelta(hours=8))
        y_noon_ms = int(datetime.datetime(2026, 12, 21, 14, 20, tzinfo=cst).timestamp() * 1000)
        y_eve_ms = int(datetime.datetime(2026, 12, 21, 22, 40, tzinfo=cst).timestamp() * 1000)
        morn_0200_ms = int(datetime.datetime(2026, 12, 22, 2, 10, tzinfo=cst).timestamp() * 1000)
        morn_0840_ms = int(datetime.datetime(2026, 12, 22, 8, 40, tzinfo=cst).timestamp() * 1000)
        morn_0915_ms = int(datetime.datetime(2026, 12, 22, 9, 15, tzinfo=cst).timestamp() * 1000)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctx = _make_runtime_ctx(root)
            store = PersonalSoloLedgerStore(root)

            # Yesterday had 2 distinct Work/Epoch conversations (separated by >90m idle gap)
            _, ep1 = store.record_user_message(
                message_id="om_y1", chat_id="oc_p2p_owner", sender_id="ou_owner_01",
                content="帮我梳理飞书情报群与 L1 Raw 历史文件 API 拉取方案", now_ms=y_noon_ms,
            )
            store.record_assistant_reply(
                message_id="om_y1", chat_id="oc_p2p_owner", epoch_id=ep1, model_slot="FAST", model_name="qwen-fast",
                user_text="帮我梳理飞书情报群与 L1 Raw 历史文件 API 拉取方案", reply_text="可以通过 im/v1/messages 拉取 file_key。",
                latency_ms=120, usage={"prompt_tokens": 50, "completion_tokens": 20}, now_ms=y_noon_ms + 50,
            )
            store.record_delivery_receipt(message_id="om_y1", output_id="out_y1", status="DELIVERED", now_ms=y_noon_ms + 100)

            _, ep2 = store.record_user_message(
                message_id="om_y2", chat_id="oc_p2p_owner", sender_id="ou_owner_01",
                content="晚上再对一下 iPhone 日历 ics 订阅和动态食谱去重的状态机", now_ms=y_eve_ms,
            )
            self.assertNotEqual(ep1, ep2)

            # Step A: 02:00 Overnight Dreaming distills both yesterday Work/Epochs into Top-4 + morning_greeting_lead
            dream = run_personal_overnight_dream_consolidation(
                root, store, tz=cst, now_ms=morn_0200_ms,
                dream_llm_fn=lambda _msgs: json.dumps({
                    "ctx_summaries": [
                        {"context_id": ep2, "one_line_summary": "iPhone日历ics同步与动态食谱状态机"},
                        {"context_id": ep1, "one_line_summary": "情报群与L1 Raw历史文件飞书拉取"},
                    ],
                    "morning_greeting_lead": "早呀，昨晚聊到日历同步与情报群文件拉取，今天接着哪个往下推？",
                }, ensure_ascii=False),
            )
            self.assertIsNotNone(dream)
            self.assertEqual(len(dream["topics"]), 2)
            self.assertTrue((root / "R3" / "Workspace" / "habit_cadence.json").is_file())

            # Step B: 08:40 Morning Topic Card ("昨晚聊到哪里") surfaces both yesterday topics
            sent_cards: list[dict] = []
            morn_res = maybe_dispatch_morning_continuity_card(
                ctx, store, tz=cst, now_ms=morn_0840_ms,
                send_card_fn=lambda _rid, _rt, card: (sent_cards.append(card) or True),
            )
            self.assertIsNotNone(morn_res)
            self.assertTrue(morn_res["sent"])
            self.assertEqual(morn_res["topic_count"], 2)
            card_json = json.dumps(sent_cards[0], ensure_ascii=False)
            self.assertIn("iPhone日历ics同步与动态食谱状态机", card_json)
            self.assertIn("情报群与L1 Raw历史文件飞书拉取", card_json)

            # Step C: User clicks topic #2 (`ep1`!) on the Morning Card -> pins `ep1`, runs live status card FSM -> converges!
            btn_ep1_val = sent_cards[0]["body"]["elements"][1]["columns"][1]["elements"][0]["behaviors"][0]["value"]
            self.assertEqual(btn_ep1_val["epoch_id"], ep1)
            cb_out = dispatch_v105_card_callback(
                PERSONAL_MORNING_CONTINUITY_KIND, data_root=root, val={**btn_ep1_val, "open_message_id": "om_morning_card_01"},
                load_todos_fn=_load_merged_personal_todos, write_todos_fn=_write_personal_todos_atomic_0600, tz=cst,
            )
            self.assertEqual(cb_out["status"], "MORNING_CONTINUE")

            status_events: list[tuple[str, dict]] = []
            patched_cards: list[tuple[str, dict]] = []

            def _fake_post(_url, payload, **_kw):
                msgs_dump = json.dumps(payload["messages"], ensure_ascii=False)
                # Confirm yesterday's exact `ep1` history was loaded into the model prompt!
                self.assertIn("im/v1/messages", msgs_dump)
                return 200, {"choices": [{"message": {"content": "已找回昨晚的 L1 Raw 文件拉取话题，我们直接接着细化鉴权与分段缓存。"}}], "usage": {"prompt_tokens": 80, "completion_tokens": 24}}

            f_res = _run_card_async_followup(
                ctx, store, cb_out["async_followup"],
                post_fn=_fake_post,
                reply_fn=lambda *_a: True,
                card_reply_fn=lambda _aid, _asec, mid, c: (status_events.append((mid, c)) or "om_live_status_01"),
                card_patch_fn=lambda _aid, _asec, cid, c: (patched_cards.append((cid, c)) or True),
            )
            self.assertIsNotNone(f_res)
            self.assertTrue(f_res["ok"])
            self.assertEqual(f_res["epoch_id"], ep1)
            self.assertEqual(status_events[0][0], "om_morning_card_01")
            self.assertTrue(any(cid == "om_live_status_01" for cid, _ in patched_cards))

            # Step D: User sends a normal chat message at 09:15 (>18 hours after `ep1` started!) -> STILL binds to `ep1`!
            inserted, bound_ep = store.record_user_message(
                message_id="om_next_turn_01", chat_id="oc_p2p_owner", sender_id="ou_owner_01",
                content="那如果本地索引还没有，怎么用飞书 API 补拉？", now_ms=morn_0915_ms,
            )
            self.assertTrue(inserted)
            self.assertEqual(bound_ep, ep1)

    def test_02_proactive_morning_greeting_fires_on_quiet_morning_without_unfinished_card(self) -> None:
        cst = datetime.timezone(datetime.timedelta(hours=8))
        quiet_0945_ms = int(datetime.datetime(2026, 12, 23, 9, 45, tzinfo=cst).timestamp() * 1000)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "PersonVault" / "owner").mkdir(parents=True, exist_ok=True)
            (root / "PersonVault" / "owner" / "MEMORY.md").write_text("- 近期重点：备战大英赛与玄武 1.0.6 发布\n", encoding="utf-8")
            ctx = _make_runtime_ctx(root)
            store = PersonalSoloLedgerStore(root)
            delivered: list[str] = []
            res = maybe_dispatch_personal_morning_greeting(
                ctx, store, tz=cst, now_ms=quiet_0945_ms,
                send_text_or_card_fn=lambda _rid, _rt, txt: (delivered.append(str(txt)) or True),
            )
            self.assertIsNotNone(res)
            self.assertTrue(res["sent"])
            self.assertIn("早安", delivered[0])
            # Idempotent: second poll on same morning never double-greets
            self.assertIsNone(maybe_dispatch_personal_morning_greeting(ctx, store, tz=cst, now_ms=quiet_0945_ms + 30_000))

    def test_03_zero_hardcoding_dynamic_recipe_sidecar_3day_dedup_and_fail_closed_silent(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # (A) Empty MEMORY.md + no LLM sidecar -> ZERO hardcoded fake dishes (fail-closed empty / ACT_CARE_MEAL_CARD disabled!)
            prep_empty = prepare_personal_impulse_arms_and_editorial(root, now_wall_ms=1_797_912_000_000)
            self.assertNotIn("ACT_CARE_MEAL_CARD", prep_empty["arm_logits"])

            # (B) Dynamic sidecar LLM + 3-day deduplication filters recently eaten dish and surfaces fresh specific dishes
            (root / "PersonVault" / "owner").mkdir(parents=True, exist_ok=True)
            (root / "PersonVault" / "owner" / "MEMORY.md").write_text("- 口味偏好：不吃香菜，偏爱粤式清鲜与高蛋白家常菜\n", encoding="utf-8")
            record_personal_meal_selection_0600(root, "白灼基围虾配芥兰", meal_slot="LUNCH", now_ms=1_797_900_000_000)
            dishes = synthesize_dynamic_personal_meals_and_recipes(
                root, meal_slot="LUNCH", local_time_label="12:10", now_ms=1_797_912_000_000,
                sidecar_llm_fn=lambda _msgs: json.dumps({
                    "decision": "SPEAK",
                    "message": "中午刚忙完一轮架构合流，来份清爽高蛋白午餐换换脑子：",
                    "consumed_meal_slot": "LUNCH",
                    "concrete_suggestions": ["白灼基围虾配芥兰", "虫草花蒸滑鸡配丝苗米饭", "番茄豆腐海鲈鱼汤"],
                }, ensure_ascii=False),
            )
            self.assertEqual(dishes, ("虫草花蒸滑鸡配丝苗米饭", "番茄豆腐海鲈鱼汤"))
            clues = build_foreground_steward_and_cadence_clues("今晚虫草花蒸滑鸡怎么做？给我完整食谱", root)
            self.assertTrue(clues)
            self.assertIn("主辅料克重", clues[0])
            self.assertIn("白灼基围虾配芥兰", clues[0])

    def test_04_feishu_openapi_historical_file_pull_from_l1_raw_and_multi_retry_json_self_heal(self) -> None:
        _RECENT_DOC_SECTIONS.clear()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "R1").mkdir(parents=True, exist_ok=True)
            # L1 Raw stores historical message_id + file_key + credential ref
            (root / "R1" / "feishu_raw_credentials_ref.json").write_text(
                json.dumps({"feishu_app_id": "cli_from_raw", "feishu_app_secret": "sec_from_raw"}), encoding="utf-8",
            )
            (root / "R1" / "feishu_raw_file_messages.json").write_text(
                json.dumps([{"message_id": "om_old_raw_77", "file_key": "file_key_arch_v1", "file_name": "玄武历史架构交接总表.md"}]),
                encoding="utf-8",
            )
            pulled_calls: list[tuple[str, str, str]] = []
            ctx = {
                **_make_runtime_ctx(root),
                "feishu_app_id": "",
                "feishu_app_secret": "",
                "feishu_list_file_refs_fn": lambda *_a, **_kw: [],
                "feishu_resource_download_fn": lambda aid, _sec, mid, fkey, _k: (
                    pulled_calls.append((aid, mid, fkey))
                    or ("历史架构交接核心结论：四路 RRF 融合检索延迟降至 18ms。".encode("utf-8"), "text/markdown")
                ),
            }
            out = execute_personal_tool_call("personal_memory_search", {"query": "帮我找一下以前发的玄武历史架构交接总表文件"}, ctx)
            self.assertTrue(out["ok"])
            self.assertEqual(out["mode"], "DOC_PROGRESSIVE_SECTION")
            self.assertEqual(pulled_calls, [("cli_from_raw", "om_old_raw_77", "file_key_arch_v1")])
            self.assertIn("18ms", out["hits"][0]["snippet"])

            # Bounded multi-retry JSON self-heal (`<=2` retries before eviction) + `<think>` starvation recovery
            step_counter = [0]

            def _post_seq(_url, _payload, **_kw):
                step_counter[0] += 1
                if step_counter[0] == 1:
                    return 200, {"choices": [{"message": {"content": "", "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "personal_python_eval", "arguments": "{bad_unquoted_json["}}]}}]}
                if step_counter[0] == 2:
                    return 200, {"choices": [{"message": {"content": "", "tool_calls": [{"id": "c2", "type": "function", "function": {"name": "personal_python_eval", "arguments": json.dumps({"code": "6 * 7"})}}]}}]}
                if step_counter[0] == 3:
                    # Simulate `<think>` starvation returning empty content with non-empty reasoning_content!
                    return 200, {"choices": [{"message": {"content": "", "reasoning_content": "计算结果已经是 42，准备组织语言..."}}]}
                return 200, {"choices": [{"message": {"content": "演算校验完成，结果是 42。"}}]}

            loop_res = _run_model_tool_loop(
                ctx, initial_role="FAST", user_text="算一下 6 乘 7", history=[], recalled_clues=[], post_fn=_post_seq,
            )
            self.assertIn("42", loop_res["reply_text"])
            self.assertEqual(step_counter[0], 4)

    def test_05_calendar_reminder_clear_syncs_iphone_rfc5545_ics_and_preserves_slot0_hash(self) -> None:
        prefix_sha_before = compute_static_prefix_sha256({"messages": [{"role": "system", "content": PERSONAL_SYSTEM_PREFIX}], "tools": []})
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctx = _make_runtime_ctx(root)
            prop = execute_personal_tool_call(
                "personal_todo_and_triggers",
                {"action": "propose_reminder", "title": "下午四点复盘玄武 1.0.6 发布", "trigger_at_iso": "2026-12-22T16:00:00+08:00"},
                ctx,
            )
            self.assertTrue(prop["ok"])
            ics_fp = root / "R3" / "Workspace" / "exports" / "personal_schedule.ics"
            self.assertTrue(ics_fp.is_file())
            ics_open = ics_fp.read_text(encoding="utf-8")
            self.assertIn("@xuanwu.personal.l3", ics_open)
            self.assertIn("STATUS:CONFIRMED", ics_open)

            items = _load_merged_personal_todos(root)
            self.assertTrue(cancel_local_personal_reminder(root, str(items[0]["id"])))
            ics_cancelled = ics_fp.read_text(encoding="utf-8")
            self.assertIn("STATUS:CANCELLED", ics_cancelled)
        self.assertEqual(prefix_sha_before, compute_static_prefix_sha256({"messages": [{"role": "system", "content": PERSONAL_SYSTEM_PREFIX}], "tools": []}))


if __name__ == "__main__":
    unittest.main()
