"""E2E Proof 05: Contextual proactive steward (instant completion + cadence, 0B raw scan, dynamic dishes, 4-way basket)."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from xcsoa_runtime.steward.proactive_coalescing_basket import (
    L4WeeklyChildSignalBridge,
    ProactiveCoalescingBasket,
    is_private_self_ping_signal,
)
from xcsoa_runtime.steward.proactive_steward_fsm import (
    ProactiveContextualSynthesisFSM,
    ProactiveTriggerMux,
    StewardReadPorts,
    synthesize_dynamic_meal_options_via_sidecar,
)


class Test05ProactiveStewardCareAndCoalescing(unittest.TestCase):
    def test_instant_completion_dynamic_sidecar_and_lunch_slot_consumption(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            basket = ProactiveCoalescingBasket(root / "R1" / "proactive_coalescing_basket_v1.json")
            mux = ProactiveTriggerMux()
            ev = mux.on_task_completed(
                actor_id="owner", chat_id="chat_owner", task_title="背完墨墨单词 80 个", now_wall_ms=1766287800000,
            )
            self.assertEqual(ev.trigger_path, "PATH_INSTANT_TASK_COMPLETION")
            dispatched: list[str] = []
            ports = StewardReadPorts(
                read_tasks_and_upcoming_schedule=lambda _a, _t: (),
                read_condensed_f0_and_highlights=lambda _a: ("刚完成背单词与代码重构",),
                read_l4_habits_and_l5_taste_prefs=lambda _a: (("连续 6 天午间打卡",), ("偏爱清淡粤菜与少冰三分糖手打柠檬茶",)),
            )
            def fake_sidecar(_msgs):
                return json.dumps({
                    "decision": "SPEAK",
                    "message": "刚啃完 80 个单词辛苦了，中午顺手点份冬菇蒸肉饼配少冰三分糖手打柠檬茶犒劳自己。",
                    "consumed_meal_slot": "LUNCH",
                    "concrete_suggestions": ["冬菇蒸肉饼", "少冰三分糖手打柠檬茶"],
                }, ensure_ascii=False)
            fsm = ProactiveContextualSynthesisFSM(
                basket=basket, read_ports=ports, sidecar_invoke_fn=fake_sidecar,
                dispatch_and_seal_fn=lambda _e, dec, _c: dispatched.append(dec.message) or True,
            )
            out = fsm.run_trigger(ev)
            self.assertTrue(out.dispatched)
            self.assertEqual(out.raw_messages_scanned_bytes, 0)
            self.assertEqual(out.consumed_meal_slot, "LUNCH")
            self.assertIn("冬菇蒸肉饼", dispatched[0])
            # Same day LUNCH slot is now consumed, preventing double meal pinging
            v_lunch = basket.admit_and_drain(
                source_kind="STEWARD_CARE", date_key=ev.date_key, local_hm=(12, 10),
                now_wall_ms=ev.now_wall_ms + 3600_000, meal_slot="LUNCH",
            )
            self.assertFalse(v_lunch.allowed)

    def test_zero_hardcoded_dishes_private_ping_isolation_and_daemon_line_cap(self) -> None:
        self.assertEqual(synthesize_dynamic_meal_options_via_sidecar({}), ())
        self.assertTrue(is_private_self_ping_signal("记得晚上十点吃药喝水早点睡觉"))
        with tempfile.TemporaryDirectory() as td:
            hab = Path(td) / "habit_cadence.json"
            hab.write_text(json.dumps({"habits": [
                {"status": "PROMOTED", "title": "每日英语阅读", "evidence_type": "STUDY"},
                {"status": "PROMOTED", "title": "睡前吃药喝水", "evidence_type": "EVIDENCE_SELF_PRIVATE_PING"},
            ]}, ensure_ascii=False), encoding="utf-8")
            sig = L4WeeklyChildSignalBridge(habit_cadence_path=hab).build_impulse_signal()
            self.assertEqual(len(sig["sanitized_clues"]), 1)
            self.assertIn("每日英语阅读", sig["sanitized_clues"][0])
        repo = Path(__file__).resolve().parents[1]
        daemon_lines = len((repo / "xcsoa_runtime" / "personal_solo_daemon.py").read_text(encoding="utf-8").splitlines())
        self.assertLess(daemon_lines, 1650)
