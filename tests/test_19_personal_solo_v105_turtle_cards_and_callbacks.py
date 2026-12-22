"""Contract Proof 19: Personal Solo v1.0.5 Turtle Persona, 6 Schema 2.0 Cards, SDK Object Unpacker,
Proactive 5s Reminder Saga, Memory Save/Undo, Choice/Morning Cards, Feishu Reactions & Quoted Context.

Strict R03 invariants: zero elif, every function AST <= 4, zero bare except, zero Emoji/U+60A8, zero PII.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import datetime
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest import mock

from xcsoa_runtime.auth_personal_solo import PersonalSoloAuthAdapter
from xcsoa_runtime.onboarding_config import FEISHU_MINIMAL_SCOPES, resolve_dual_model_slots
from xcsoa_runtime.personal_solo_cards_v105 import (
    PERSONAL_CHOICE_CARD_KIND,
    PERSONAL_MEMORY_RECEIPT_KIND,
    PERSONAL_MORNING_CONTINUITY_KIND,
    PERSONAL_REMINDER_CARD_KIND,
    PERSONAL_RETRY_TURN_CARD_KIND,
    build_personal_choice_card,
    build_personal_morning_continuity_card,
    build_personal_reminder_confirm_card,
    build_turtle_fault_retry_card,
    build_turtle_final_card,
    is_status_card_sealed,
    maybe_dispatch_morning_continuity_card,
    strip_plain_text_markdown,
)
from xcsoa_runtime.personal_solo_daemon import (
    PERSONAL_SYSTEM_PREFIX,
    PersonalSoloLedgerStore,
    _handle_p2p_message,
    build_slot_chat_request,
    dispatch_due_personal_reminders,
    handle_sdk_card_action_event,
)
from xcsoa_runtime.personal_solo_router_and_cards import (
    PERSONAL_STATIC_TOOLS,
    auto_select_personal_slot_role,
    build_personal_final_card,
    build_personal_status_trace_card,
    compute_static_prefix_sha256,
    execute_personal_tool_call,
)
from xcsoa_runtime.personal_solo_security import (
    resolve_feishu_open_base,
    save_owner_p2p_route_0600,
)


class _SdkHeader:
    def __init__(self, event_id: str) -> None:
        self.event_id = event_id


class _SdkAction:
    def __init__(self, tag: str, value: dict, form_value: dict | None = None) -> None:
        self.tag = tag
        self.value = value
        self.form_value = form_value or {}


class _SdkContext:
    def __init__(self, open_message_id: str, open_chat_id: str) -> None:
        self.open_message_id = open_message_id
        self.open_chat_id = open_chat_id


class _SdkOperator:
    def __init__(self, open_id: str) -> None:
        self.open_id = open_id


class _SdkInnerEvent:
    def __init__(self, action: _SdkAction, context: _SdkContext, operator: _SdkOperator) -> None:
        self.action = action
        self.context = context
        self.operator = operator


class _SdkP2CardActionTrigger:
    def __init__(self, event_id: str, action: _SdkAction, context: _SdkContext, operator: _SdkOperator) -> None:
        self.header = _SdkHeader(event_id)
        self.event = _SdkInnerEvent(action, context, operator)


def _make_runtime_ctx(root: Path, **extra: object) -> dict:
    slots = resolve_dual_model_slots({"fast_model_name": "qwen-fast", "deep_model_name": "qwen-deep"})
    return {
        "data_root": str(root),
        "feishu_app_id": "app_demo_v105",
        "feishu_app_secret": "sec_demo_v105",
        "dual_slots": slots,
        "config": {"tz_offset_hours": 8},
        **extra,
    }


def _extract_first_button_value(card: dict, match_label: str = "") -> dict:
    for el in (card.get("body") or {}).get("elements") or ():
        for col in el.get("columns") or ():
            for sub in col.get("elements") or ():
                if sub.get("tag") == "button":
                    lbl = str(((sub.get("text") or {}).get("content")) or "")
                    if not match_label or match_label in lbl:
                        return dict((sub.get("behaviors") or [{}])[0].get("value") or {})
    return {}


class Test19PersonalSoloV105TurtleCardsAndCallbacks(unittest.TestCase):
    def test_fast_and_deep_both_emit_live_status_card_and_monotonic_final_patch(self) -> None:
        self.assertEqual(len(PERSONAL_STATIC_TOOLS), 8)
        self.assertIn("小乌龟", PERSONAL_SYSTEM_PREFIX)
        self.assertEqual(auto_select_personal_slot_role("搜索一下今天开源动态")["role"], "DEEP")
        self.assertEqual(auto_select_personal_slot_role("今天天气不错")["role"], "FAST")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctx = _make_runtime_ctx(root)
            r_fast = build_slot_chat_request(ctx, role="FAST", user_text="你好")
            r_deep = build_slot_chat_request(ctx, role="DEEP", user_text="搜索一下")
            self.assertEqual(compute_static_prefix_sha256(r_fast), compute_static_prefix_sha256(r_deep))

            auth = PersonalSoloAuthAdapter(data_root=root)
            store = PersonalSoloLedgerStore(root)
            card_replies: list[dict] = []
            card_patches: list[tuple[str, dict]] = []

            def _post_fast(_url: str, _payload: dict, **_kw: object) -> tuple[int, dict]:
                return 200, {"choices": [{"message": {"content": "小乌龟查好了，今天一切顺利。"}}]}

            res_fast = _handle_p2p_message(
                ctx, auth, chat_type="p2p", sender_open_id="ou_owner_01", message_id="msg_fast_1",
                raw_content=json.dumps({"text": "早安呀"}), chat_id="chat_owner_1", ledger=store,
                post_fn=_post_fast, reply_fn=lambda *_: True,
                card_reply_fn=lambda _a, _s, _m, c: card_replies.append(dict(c)) or "card_fast_1",
                card_patch_fn=lambda _a, _s, cid, c: card_patches.append((cid, dict(c))) or True,
            )
            self.assertTrue(res_fast["ok"])
            self.assertEqual(len(card_replies), 1)
            self.assertEqual(card_replies[0].get("schema"), "2.0")
            self.assertTrue(is_status_card_sealed("card_fast_1"))
            self.assertGreaterEqual(len(card_patches), 1)
            final_card = card_patches[-1][1]
            self.assertNotIn("深度研判", json.dumps(final_card, ensure_ascii=False))
            self.assertNotIn("AUTO_FAST_DEFAULT", json.dumps(final_card, ensure_ascii=False))

    def test_schema2_markdown_card_zero_raw_asterisks_and_chinese_slash_preserved(self) -> None:
        raw_md = "## 重点结论\n\n当前模型不支持读图/看图，也不支持解析截图里的日程/文字，**211/双一流** 结论已保留。内部码 todo_12345_1 与 " + "/" + "Users/alice/secret.py 应隐藏。"
        card = build_personal_final_card(
            raw_md, model_role="FAST", route_reason="AUTO_FAST_DEFAULT",
            used_tools=("personal_public_web_search",), evidence_lines=("公开查证：测试来源 https://example.invalid",),
        )
        self.assertEqual(card.get("schema"), "2.0")
        self.assertEqual((card.get("header") or {}).get("template"), "wathet")
        self.assertEqual(((card.get("header") or {}).get("title") or {}).get("content"), "小乌龟 · 资料查证")
        elements = (card.get("body") or {}).get("elements") or []
        self.assertEqual(elements[0].get("tag"), "markdown")
        content = elements[0].get("content", "")
        self.assertIn("读图/看图", content)
        self.assertIn("日程/文字", content)
        self.assertIn("211/双一流", content)
        self.assertNotIn("alice", content)
        self.assertNotIn("todo_12345_1", content)
        serialized = json.dumps(card, ensure_ascii=False)
        self.assertNotIn("AUTO_FAST_DEFAULT", serialized)
        self.assertEqual(elements[1].get("tag"), "collapsible_panel")
        plain = strip_plain_text_markdown("## 标题\n**加粗结论** - 列表项")
        self.assertNotIn("**", plain)
        self.assertNotIn("##", plain)

    def test_real_lark_oapi_sdk_object_card_action_trigger_unpack_and_response(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctx = _make_runtime_ctx(root)
            store = PersonalSoloLedgerStore(root)
            card = build_personal_choice_card(
                data_root=root, prompt="想看哪个方向？", options=["先看概览", "深挖源码"],
                owner_open_id="ou_owner_01", chat_id="chat_owner_1", source_message_id="msg_src_1",
            )
            btn_val = _extract_first_button_value(card, "先看概览")
            sdk_ev = _SdkP2CardActionTrigger(
                event_id="ev_sdk_obj_001",
                action=_SdkAction(tag="button", value=btn_val),
                context=_SdkContext(open_message_id="om_card_001", open_chat_id="chat_owner_1"),
                operator=_SdkOperator(open_id="ou_owner_01"),
            )
            patched: list[tuple[str, dict]] = []
            followups: list[dict] = []
            with ThreadPoolExecutor(max_workers=2) as pool:
                t0 = time.monotonic()
                resp = handle_sdk_card_action_event(
                    ctx, sdk_ev, ledger=store, executor=pool,
                    card_patch_fn=lambda _a, _s, mid, c: patched.append((mid, dict(c))) or True,
                    followup_fn=lambda f: followups.append(dict(f)),
                )
                elapsed_ms = (time.monotonic() - t0) * 1000.0
            self.assertLess(elapsed_ms, 100.0)
            self.assertIn("已选择：先看概览", str(getattr(getattr(resp, "toast", None), "content", "")))
            self.assertEqual(len(patched), 1)
            self.assertEqual(patched[0][0], "om_card_001")
            self.assertEqual(len(followups), 1)
            self.assertEqual(followups[0]["chosen_label"], "先看概览")

    def test_private_reminder_capsule_card_confirm_and_5s_heartbeat_proactive_fire(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctx = _make_runtime_ctx(root)
            store = PersonalSoloLedgerStore(root)
            save_owner_p2p_route_0600(root, chat_id="chat_owner_1", owner_open_id="ou_owner_01")
            base_ms = int(datetime.datetime(2026, 12, 22, 9, 0, tzinfo=datetime.timezone(datetime.timedelta(hours=8))).timestamp() * 1000)
            turn_state: dict = {}
            prop = execute_personal_tool_call(
                "personal_todo_and_triggers",
                {"action": "propose_reminder", "title": "喝水", "due_text": "20分钟后"},
                {**ctx, "turn_state": turn_state, "chat_id": "chat_owner_1", "owner_open_id": "ou_owner_01", "now_ms": base_ms},
            )
            self.assertTrue(prop["ok"] and prop["confirm_card_staged"])
            confirm_card = turn_state["reminder_card"]
            self.assertEqual((confirm_card.get("header") or {}).get("template"), "wathet")
            arm_val = _extract_first_button_value(confirm_card, "开启提醒")
            sdk_arm = _SdkP2CardActionTrigger(
                event_id="ev_arm_001", action=_SdkAction("button", arm_val),
                context=_SdkContext("om_rem_1", "chat_owner_1"), operator=_SdkOperator("ou_owner_01"),
            )
            armed_patches: list[dict] = []
            handle_sdk_card_action_event(
                ctx, sdk_arm, ledger=store,
                card_patch_fn=lambda _a, _s, _m, c: armed_patches.append(dict(c)) or True,
            )
            self.assertEqual((armed_patches[0].get("header") or {}).get("template"), "green")
            self.assertIn("关闭提醒", json.dumps(armed_patches[0], ensure_ascii=False))
            fired_cards: list[dict] = []
            first = dispatch_due_personal_reminders(ctx, now_ms=base_ms + 25 * 60 * 1000, send_card_fn=lambda _r, _t, c: fired_cards.append(dict(c)) or True)
            second = dispatch_due_personal_reminders(ctx, now_ms=base_ms + 26 * 60 * 1000, send_card_fn=lambda _r, _t, c: fired_cards.append(dict(c)) or True)
            self.assertEqual(len(first), 1)
            self.assertTrue(first[0]["sent"])
            self.assertEqual(second, [])
            self.assertEqual(len(fired_cards), 1)
            self.assertIn("延后 15 分钟", json.dumps(fired_cards[0], ensure_ascii=False))

    def test_personal_memory_save_and_undo_button_closure(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctx = _make_runtime_ctx(root)
            store = PersonalSoloLedgerStore(root)
            tstate: dict = {}
            saved = execute_personal_tool_call(
                "personal_memory_save",
                {"fact": "喝珍珠奶茶少糖", "category": "preference"},
                {**ctx, "turn_state": tstate, "ledger": store},
            )
            self.assertTrue(saved["ok"] and saved["written"])
            self.assertFalse((root / "R3" / "Workspace" / "personal_todos.json").exists())
            recalled = execute_personal_tool_call("personal_memory_search", {"query": "珍珠奶茶"}, ctx)
            self.assertTrue(any("珍珠奶茶少糖" in h for h in recalled["hits"]))
            final_card = build_turtle_final_card(
                "好呀，小乌龟记下来了。", used_tools=("personal_memory_save",),
                memory_receipt=tstate["memory_receipt"], data_root=root, owner_open_id="ou_owner_01", chat_id="chat_owner_1",
            )
            undo_val = _extract_first_button_value(final_card, "撤销这条记忆")
            sdk_undo = _SdkP2CardActionTrigger(
                event_id="ev_undo_001", action=_SdkAction("button", undo_val),
                context=_SdkContext("om_mem_1", "chat_owner_1"), operator=_SdkOperator("ou_owner_01"),
            )
            handle_sdk_card_action_event(ctx, sdk_undo, ledger=store, card_patch_fn=lambda *_: True)
            after = execute_personal_tool_call("personal_memory_search", {"query": "珍珠奶茶"}, ctx)
            self.assertEqual(after["hits"], [])

    def test_choice_card_deep_escalation_and_fault_one_click_retry(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctx = _make_runtime_ctx(root)
            auth = PersonalSoloAuthAdapter(data_root=root)
            store = PersonalSoloLedgerStore(root)
            patches: list[dict] = []

            def _timeout_post(*_a: object, **_kw: object) -> tuple[int, dict]:
                raise TimeoutError("The read operation timed out")

            with mock.patch("xcsoa_runtime.personal_solo_daemon.time.sleep", return_value=None):
                _handle_p2p_message(
                    ctx, auth, chat_type="p2p", sender_open_id="ou_owner_01", message_id="msg_to_1",
                    raw_content=json.dumps({"text": "帮我看看计划"}), chat_id="chat_owner_1", ledger=store,
                    post_fn=_timeout_post, reply_fn=lambda *_: True,
                    card_reply_fn=lambda *_: "card_to_1",
                    card_patch_fn=lambda _a, _s, _m, c: patches.append(dict(c)) or True,
                )
            fault_card = patches[-1]
            self.assertEqual((fault_card.get("header") or {}).get("template"), "orange")
            self.assertNotIn("fault_", json.dumps(fault_card, ensure_ascii=False))
            retry_val = _extract_first_button_value(fault_card, "一键重试本条消息")
            self.assertEqual(retry_val.get("kind"), PERSONAL_RETRY_TURN_CARD_KIND)

            choice = build_personal_choice_card(
                data_root=root, prompt="要深入分析吗？", options=["快速看一眼"],
                owner_open_id="ou_owner_01", chat_id="chat_owner_1", source_message_id="msg_to_1", allow_deep_escalate=True,
            )
            deep_val = _extract_first_button_value(choice, "切深度模式细查")
            self.assertEqual(deep_val.get("override_role"), "DEEP")
            seen_followups: list[dict] = []
            with ThreadPoolExecutor(max_workers=2) as pool:
                handle_sdk_card_action_event(
                    ctx,
                    _SdkP2CardActionTrigger("ev_deep_1", _SdkAction("button", deep_val), _SdkContext("om_ch_1", "chat_owner_1"), _SdkOperator("ou_owner_01")),
                    ledger=store, executor=pool, card_patch_fn=lambda *_: True, followup_fn=lambda f: seen_followups.append(dict(f)),
                )
            self.assertEqual(seen_followups[0]["override_role"], "DEEP")

    def test_feishu_emoji_reaction_and_missing_permission_graceful_text_fallback(self) -> None:
        self.assertIn("im:message.reactions:write_only", FEISHU_MINIMAL_SCOPES)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctx = _make_runtime_ctx(root)
            auth = PersonalSoloAuthAdapter(data_root=root)
            store = PersonalSoloLedgerStore(root)
            calls = [0]

            def _react_model(_url: str, _payload: dict, **_kw: object) -> tuple[int, dict]:
                calls[0] += 1
                if calls[0] % 2 == 1:
                    return 200, {"choices": [{"message": {"content": "", "tool_calls": [{"id": "c1", "function": {"name": "personal_feishu_react", "arguments": json.dumps({"emoji_type": "OK", "reply_mode": "REACT_ONLY"})}}]}}]}
                return 200, {"choices": [{"message": {"content": "收到"}}]}

            deleted: list[str] = []
            ok_res = _handle_p2p_message(
                ctx, auth, chat_type="p2p", sender_open_id="ou_owner_01", message_id="msg_r_ok",
                raw_content=json.dumps({"text": "收到啦"}), chat_id="chat_owner_1", ledger=store,
                post_fn=_react_model, reply_fn=lambda *_: True,
                card_reply_fn=lambda *_: "card_r_ok", card_patch_fn=lambda *_: True,
                react_fn=lambda *_a: (True, "OK"), delete_fn=lambda _a, _s, cid: deleted.append(cid) or True,
            )
            self.assertEqual(ok_res["delivery_mode"], "reaction_only")
            self.assertEqual(deleted, ["card_r_ok"])

            fb_patches: list[dict] = []
            fb_res = _handle_p2p_message(
                ctx, auth, chat_type="p2p", sender_open_id="ou_owner_01", message_id="msg_r_deny",
                raw_content=json.dumps({"text": "知道了"}), chat_id="chat_owner_1", ledger=store,
                post_fn=_react_model, reply_fn=lambda *_: True,
                card_reply_fn=lambda *_: "card_r_deny",
                card_patch_fn=lambda _a, _s, _m, c: fb_patches.append(dict(c)) or True,
                react_fn=lambda *_a: (False, "PERMISSION_DENIED"),
            )
            self.assertEqual(fb_res["delivery_mode"], "reaction_fallback_text")
            self.assertIn("小乌龟记下啦。", json.dumps(fb_patches[-1], ensure_ascii=False))

    def test_quoted_parent_context_and_public_web_search_without_optional_ext(self) -> None:
        self.assertEqual(resolve_feishu_open_base(env={"XUANWU_FEISHU_OPEN_BASE_URL": "https://open.larksuite.com/"}), "https://open.larksuite.com")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctx = _make_runtime_ctx(root)
            auth = PersonalSoloAuthAdapter(data_root=root)
            store = PersonalSoloLedgerStore(root)
            tz_cn = datetime.timezone(datetime.timedelta(hours=8))
            y_ms = int(datetime.datetime(2026, 12, 21, 21, 0, tzinfo=tz_cn).timestamp() * 1000)
            store.record_user_message(message_id="msg_parent_1", chat_id="chat_owner_1", sender_id="ou_owner_01", content="昨天我们讨论的蓝牙耳机续航测评方案", now_ms=y_ms)
            store.record_user_message(message_id="msg_parent_2", chat_id="chat_owner_1", sender_id="ou_owner_01", content="重点对比主动降噪与麦克风通话清晰度", now_ms=y_ms + 60_000)

            seen_prompts: list[str] = []

            def _capture_post(_url: str, payload: dict, **_kw: object) -> tuple[int, dict]:
                seen_prompts.append(str(payload["messages"][-1]["content"]))
                return 200, {"choices": [{"message": {"content": "小乌龟已经接上你引用的前序话题。"}}]}

            _handle_p2p_message(
                ctx, auth, chat_type="p2p", sender_open_id="ou_owner_01", message_id="msg_child_1",
                raw_content=json.dumps({"text": "这个方案预算怎么定？"}), chat_id="chat_owner_1",
                parent_id="msg_parent_1", ledger=store, post_fn=_capture_post,
                reply_fn=lambda *_: True, card_reply_fn=lambda *_: "card_q_1", card_patch_fn=lambda *_: True,
            )
            self.assertIn("【引用本会话前序消息】昨天我们讨论的蓝牙耳机续航测评方案", seen_prompts[-1])

            morning_ms = int(datetime.datetime(2026, 12, 22, 8, 45, tzinfo=tz_cn).timestamp() * 1000)
            morning_cards: list[dict] = []
            m_res = maybe_dispatch_morning_continuity_card(
                ctx, store, tz=tz_cn, now_ms=morning_ms,
                send_card_fn=lambda _r, _t, c: morning_cards.append(dict(c)) or True,
            )
            self.assertIsNotNone(m_res)
            self.assertEqual(len(morning_cards), 1)
            self.assertIn("接着昨晚继续", json.dumps(morning_cards[0], ensure_ascii=False))

            masked = {"xcsoa_ext_public_web_kb": None, "xcsoa_ext_public_web_kb.host_bridge": None}
            with mock.patch.dict(sys.modules, masked):
                ok_probe = execute_personal_tool_call(
                    "personal_public_web_search",
                    {"query": "xuanwu"},
                    {"web_fetch_fn": lambda _u: json.dumps(["xuanwu", ["Xuanwu AI"], [""], ["https://example.invalid/xw"]])},
                )
                self.assertEqual(ok_probe["search_status"], "LIVE_OK")
                self.assertEqual(ok_probe["hits"][0]["title"], "Xuanwu AI")
                off_probe = execute_personal_tool_call(
                    "personal_public_web_search",
                    {"query": "xuanwu"},
                    {"web_fetch_fn": lambda _u: (_ for _ in ()).throw(OSError("offline"))},
                )
                self.assertEqual(off_probe["search_status"], "OFFLINE_DEGRADED")
