"""Contract Test 14: WP-5.2-9 natural-language batch schedule/reminder clear,
multi-member RosterSlotBinder.bind_all_mentioned, L3Kernel CALENDAR_CANCEL deletion,
and transitional thinking-status-card in-place PATCH convergence (0 PII, 0 elif)."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from typing import Any

from xcsoa_runtime.auth_personal_solo import PersonalSoloAuthAdapter
from xcsoa_runtime.channels.feishu.unified_choice_card import L3_BATCH_CANCEL_CARD_KIND
from xcsoa_runtime.l3.calendar_sync_port import L3CalendarSyncPort
from xcsoa_runtime.l3.kernel import (
    L3Kernel,
    RecordingOutboundPort,
    get_active_l3_kernel,
    register_active_l3_kernel,
)
from xcsoa_runtime.l3.slot_state_machine import RosterSlotBinder, SLOT_AWAITING_TIME_CLARIFY
from xcsoa_runtime.model_provider.dual_track_output_pipeline import (
    _apply_l3_time_clarify_or_merge,
    converge_transitional_status_card,
)
from xcsoa_runtime.onboarding_config import resolve_dual_model_slots
from xcsoa_runtime.personal_solo_daemon import (
    PersonalSoloLedgerStore,
    _deliver_final_response,
    _handle_p2p_message,
    handle_card_action,
)
from xcsoa_runtime.tessera.grammar_manifest import (
    is_cancel_schedule_action,
    is_schedule_cancel_clear_intent,
)
from xcsoa_runtime.workspace.business_task_plugin import (
    NO_ACTIVE_OBLIGATIONS_TO_CLEAR_ANSWER,
    build_staged_l3_slot_payload,
    normalize_task_interaction_draft,
)


SYNTHETIC_ROSTER: list[dict[str, Any]] = [
    {
        "internal_member_id": "mem_test_fixture_owner",
        "open_id": "ou_test_fixture_owner",
        "canonical_name": "StudioOwner",
        "display_name": "StudioOwner",
        "authority_role": "OWNER",
        "p2p_reachable": True,
    },
    {
        "internal_member_id": "mem_test_fixture_a",
        "open_id": "ou_test_fixture_member_a",
        "canonical_name": "Member_A",
        "display_name": "Member_A",
        "authority_role": "MEMBER",
        "p2p_reachable": True,
    },
    {
        "internal_member_id": "mem_test_fixture_b",
        "open_id": "ou_test_fixture_member_b",
        "canonical_name": "Member_B",
        "display_name": "Member_B",
        "authority_role": "MEMBER",
        "p2p_reachable": True,
    },
]


class _FakeCalendarTransport:
    """In-memory Feishu Calendar v4 transport recording CALENDAR_CANCEL DELETE operations."""

    def __init__(self) -> None:
        self.ops: list[dict[str, Any]] = []

    def prepare(self, timeout: float = 5.0) -> None:
        _ = timeout

    def _prepared_request(self, *, operation: str, request: dict[str, Any], admit: Any, timeout: float = 6.0) -> Any:
        _ = (admit, timeout)
        self.ops.append({"operation": operation, "request": dict(request)})
        return SimpleNamespace(status_code=200, json=lambda: {"code": 0, "data": {"deleted": True}})


def _seed_live_obligation(
    kernel: L3Kernel,
    *,
    ob_id: str,
    leader_open_id: str,
    assignee_open_id: str,
    assignee_name: str,
    title: str,
    event_id: str,
    now_ms: int,
) -> None:
    kernel.store.append(
        "obligation_committed",
        {
            "obligation_id": ob_id,
            "leader_open_id": leader_open_id,
            "assignee_open_id": assignee_open_id,
            "assignee_name": assignee_name,
            "playbook_id": "daily_checkin_supervision_v1",
            "playbook_title": title,
            "task_title": title,
            "schedule_mode": "DAILY_RECURRING",
            "schedule_brief": "每日 20:00",
            "calendar_id": "feishu.cn_test_cal_shared",
            "calendar_event_id": event_id,
            "calendar_route": "ROUTE_A_PERSONAL_FREE",
            "state": "ACTIVE_IN_CYCLE",
            "committed_at_ms": now_ms,
        },
        now_ms=now_ms,
    )


class TestBatchScheduleClearAndStatusCardConvergence(unittest.TestCase):
    def test_cancel_intent_grammar_and_multi_member_binder(self) -> None:
        cmd1 = "把指定成员 Member_A 和 Member_B 所有的飞书提醒日程全部清除关闭"
        cmd2 = "清理掉之前安排的日程"
        self.assertTrue(is_schedule_cancel_clear_intent(cmd1))
        self.assertTrue(is_schedule_cancel_clear_intent(cmd2))
        self.assertTrue(is_cancel_schedule_action("CANCEL_TASK"))
        self.assertTrue(is_cancel_schedule_action("CLEAR_OBLIGATIONS"))
        self.assertFalse(is_schedule_cancel_clear_intent("明天下午两点安排架构评审"))

        binder = RosterSlotBinder(SYNTHETIC_ROSTER)
        bound = binder.bind_all_mentioned(cmd1, issuer_open_id="ou_test_fixture_owner")
        self.assertEqual([r.open_id for r in bound], ["ou_test_fixture_member_a", "ou_test_fixture_member_b"])

        solo_binder = RosterSlotBinder([SYNTHETIC_ROSTER[0]])
        solo_bound = solo_binder.bind_all_mentioned(cmd2, issuer_member_id="mem_test_fixture_owner", issuer_open_id="ou_test_fixture_owner")
        self.assertEqual([r.open_id for r in solo_bound], ["ou_test_fixture_owner"])

        staged = build_staged_l3_slot_payload(
            {"action": "PROPOSE", "title": "清理日程"},
            task_ctx={"member_id": "mem_test_fixture_owner", "issuer_open_id": "ou_test_fixture_owner"},
            studio_roster=SYNTHETIC_ROSTER,
            user_text=cmd1,
            work_id="w_t14_1",
            work_revision=1,
        )
        self.assertIsNone(staged)
        norm = normalize_task_interaction_draft({"action": "PROPOSE"}, user_text=cmd2, studio_roster=SYNTHETIC_ROSTER)
        self.assertEqual(norm.get("action"), "CLEAR_OBLIGATIONS")

    def test_full_batch_clear_lifecycle_zero_time_clarify_and_calendar_delete(self) -> None:
        prev_kernel = get_active_l3_kernel()
        try:
            with tempfile.TemporaryDirectory(prefix="xw_t14_l3_") as td:
                root = Path(td)
                cal_transport = _FakeCalendarTransport()
                cal_port = L3CalendarSyncPort(cal_transport, calendar_id="feishu.cn_test_cal_shared")
                now_ms = 1_797_648_000_000
                kernel = L3Kernel(
                    state_dir=root / "l3_store",
                    outbound=RecordingOutboundPort(),
                    calendar_port=cal_port,
                    member_names={
                        "ou_test_fixture_owner": "StudioOwner",
                        "ou_test_fixture_member_a": "Member_A",
                        "ou_test_fixture_member_b": "Member_B",
                    },
                    clock_ms=lambda: now_ms,
                )
                kernel.anchors["leader_work_open_id"] = "ou_test_fixture_owner"
                register_active_l3_kernel(kernel)
                _seed_live_obligation(
                    kernel,
                    ob_id="ob_t14_a1",
                    leader_open_id="ou_test_fixture_owner",
                    assignee_open_id="ou_test_fixture_member_a",
                    assignee_name="Member_A",
                    title="每日英语打卡提醒",
                    event_id="evt_t14_a1",
                    now_ms=now_ms,
                )
                _seed_live_obligation(
                    kernel,
                    ob_id="ob_t14_b1",
                    leader_open_id="ou_test_fixture_owner",
                    assignee_open_id="ou_test_fixture_member_b",
                    assignee_name="Member_B",
                    title="每周架构复盘日程",
                    event_id="evt_t14_b1",
                    now_ms=now_ms + 1,
                )

                live_work: dict[str, Any] = {
                    "id": "w_t14_clear",
                    "revision": 2,
                    "_pending_l3_time_clarify_slot": {"revision": 1, "assignee_name": "Member_A", "task_title": "旧日程"},
                    "_l3_obligation_slots": {
                        "ou_test_fixture_member_a:awaiting_time_v1": {"state": SLOT_AWAITING_TIME_CLARIFY}
                    },
                }
                proj = {
                    "task_interaction_context": {
                        "member_id": "mem_test_fixture_owner",
                        "issuer_open_id": "ou_test_fixture_owner",
                    },
                    "studio_roster": SYNTHETIC_ROSTER,
                }
                dec: dict[str, Any] = {"kind": "final", "answer": ""}
                cmd = "把指定成员 Member_A 和 Member_B 所有的飞书提醒日程全部清除关闭"
                _apply_l3_time_clarify_or_merge(dec, proj, live_work, 2, lambda *_a: cmd)

                self.assertNotIn("还没有收到具体时间", dec["answer"])
                self.assertNotIn("_pending_l3_time_clarify_slot", live_work)
                self.assertEqual(live_work["_l3_obligation_slots"], {})
                confirm_card = dec.get("display_card")
                self.assertIsInstance(confirm_card, dict)
                self.assertEqual(confirm_card.get("schema"), "2.0")
                pending_meta = live_work["_pending_batch_cancel_card"]
                self.assertEqual(sorted(pending_meta["obligation_ids"]), ["ob_t14_a1", "ob_t14_b1"])

                # Click primary button -> executes batch_cancel_obligations -> triggers CALENDAR_CANCEL DELETE.
                card_elems = confirm_card["body"]["elements"]
                confirm_btn = next(e for e in card_elems if e.get("tag") == "button" and e.get("type") == "primary")
                cb_val = confirm_btn["behaviors"][0]["value"]
                self.assertEqual(cb_val.get("kind"), L3_BATCH_CANCEL_CARD_KIND)

                patched: list[dict[str, Any]] = []
                ctx = {"data_root": str(root), "feishu_app_id": "cli_test_fixture_001", "feishu_app_secret": "sec_test"}
                cb_res = handle_card_action(
                    ctx,
                    {"open_message_id": "om_batch_cancel_1", "action": {"value": cb_val}},
                    card_patch_fn=lambda _a, _s, _m, c: (patched.append(dict(c)), True)[1],
                )
                self.assertEqual(cb_res["status"], "BATCH_CANCELLED")
                self.assertEqual(cb_res["cancelled_count"], 2)
                self.assertEqual(cb_res["calendar_cancelled_count"], 2)
                self.assertEqual(len(cal_transport.ops), 2)
                self.assertTrue(all(op["operation"] == "CALENDAR_CANCEL" for op in cal_transport.ops))
                self.assertEqual(len(patched), 1)
                self.assertEqual(patched[0]["header"]["template"], "grey")
                self.assertIn("已全部清除关闭 2 项提醒与飞书日程", patched[0]["header"]["title"]["content"])

                # Follow-up 0-hit turn ("清理掉之前安排的日程") must reply honestly with no card and no time prompt.
                dec_zero: dict[str, Any] = {"kind": "final", "answer": ""}
                _apply_l3_time_clarify_or_merge(dec_zero, proj, live_work, 3, lambda *_a: "清理掉之前安排的日程")
                self.assertEqual(dec_zero["answer"], NO_ACTIVE_OBLIGATIONS_TO_CLEAR_ANSWER)
                self.assertNotIn("display_card", dec_zero)
        finally:
            register_active_l3_kernel(prev_kernel)

    def test_transitional_thinking_status_card_always_converges_inplace(self) -> None:
        patches: list[tuple[str, dict[str, Any]]] = []
        ok_text, mode_text = converge_transitional_status_card(
            status_card_id="om_think_1",
            patch_fn=lambda cid, card: (patches.append((cid, dict(card))), True)[1],
            answer_text=NO_ACTIVE_OBLIGATIONS_TO_CLEAR_ANSWER,
            model_role="DEEP",
            route_reason="SCHEDULE_CLEAR_ZERO_HIT",
        )
        self.assertTrue(ok_text)
        self.assertEqual(mode_text, "patched_text_card")
        self.assertNotIn("思考推理中", json.dumps(patches[0][1], ensure_ascii=False))
        self.assertIn("当前未查到待清除", json.dumps(patches[0][1], ensure_ascii=False))

        ok_sep, mode_sep = converge_transitional_status_card(
            status_card_id="om_think_2",
            patch_fn=lambda cid, card: (patches.append((cid, dict(card))), True)[1],
            answer_text="已定位 2 项待清除日程，请在下方确认卡点击执行。",
            separate_action_card_emitted=True,
        )
        self.assertTrue(ok_sep)
        self.assertEqual(mode_sep, "patched_compact_summary")
        self.assertEqual(patches[1][1]["header"]["template"], "grey")
        self.assertNotEqual(patches[1][1]["header"]["title"]["content"], "思考完成")

        # Verify daemon _deliver_final_response never leaves a thinking card dangling on short FAST fallback reply.
        daemon_patches: list[dict[str, Any]] = []
        sent_ok, delivery_mode = _deliver_final_response(
            {"feishu_app_id": "cli_test_fixture_001", "feishu_app_secret": "sec_test"},
            message_id="om_user_short_1",
            status_card_id="om_think_3",
            reply_text="已收到，当前无待清除提醒。",
            effective_role="FAST",
            route_reason="COMPLEX_REASONING_OR_TOOL",
            used_tools=False,
            reply_fn=lambda *_: False,
            card_reply_fn=lambda *_: "",
            card_patch_fn=lambda _a, _s, _cid, card: (daemon_patches.append(dict(card)), True)[1],
        )
        self.assertTrue(sent_ok)
        self.assertEqual(delivery_mode, "patched_text_card")
        self.assertEqual(len(daemon_patches), 1)
        self.assertIn("已收到，当前无待清除提醒", json.dumps(daemon_patches[0], ensure_ascii=False))

        # Verify Personal Solo daemon natural-language clear path on 0-hit works end-to-end.
        with tempfile.TemporaryDirectory(prefix="xw_t14_solo_") as td:
            root = Path(td)
            slots = resolve_dual_model_slots({"preset": "qwen_dashscope"}, api_key="sk-test-demo")
            ctx = {
                "data_root": str(root),
                "feishu_app_id": "cli_test_fixture_001",
                "feishu_app_secret": "sec_test",
                "model_api_key": "sk-test-demo",
                "dual_slots": slots,
            }
            auth = PersonalSoloAuthAdapter(data_root=root)
            auth.vault.ensure_layout()
            ledger = PersonalSoloLedgerStore(root)
            replies: list[str] = []
            res = _handle_p2p_message(
                ctx,
                auth,
                chat_type="p2p",
                sender_open_id="ou_test_fixture_owner",
                message_id="om_t14_solo_1",
                raw_content=json.dumps({"text": "清理掉之前安排的日程"}),
                ledger=ledger,
                reply_fn=lambda _a, _s, _m, txt: (replies.append(txt), True)[1],
                card_reply_fn=lambda *_: "om_unexpected",
                card_patch_fn=lambda *_: True,
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["matched_count"], 0)
            self.assertEqual(replies, [NO_ACTIVE_OBLIGATIONS_TO_CLEAR_ANSWER])


if __name__ == "__main__":
    unittest.main()
