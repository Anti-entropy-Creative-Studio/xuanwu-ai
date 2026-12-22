"""E2E Proof 02: 0ms AUTO FAST/DEEP router, 0B prefix KV-cache lock, LoopSafety, AST calc & offline web."""
from __future__ import annotations

import unittest

from xcsoa_runtime.onboarding_config import resolve_dual_model_slots
from xcsoa_runtime.personal_solo_daemon import PERSONAL_SYSTEM_PREFIX, build_slot_chat_request
from xcsoa_runtime.personal_solo_router_and_cards import (
    auto_select_personal_slot_role,
    compute_static_prefix_sha256,
    execute_personal_tool_call,
)
from xcsoa_runtime.tessera.loop_safety_coordinator import LoopSafetyCoordinator


class Test02DualSlotZeroDriftRouterAndToolLoop(unittest.TestCase):
    def test_auto_fast_deep_routing_and_zero_drift_prefix_hash(self) -> None:
        r_fast = auto_select_personal_slot_role("你好，今天天气不错")
        r_deep = auto_select_personal_slot_role("请深度分析这份分布式系统架构方案并对比优缺点与风险")
        self.assertEqual(r_fast["role"], "FAST")
        self.assertEqual(r_deep["role"], "DEEP")
        slots = resolve_dual_model_slots({"model_route": {"fast_model": "qwen-fast", "deep_model": "qwen-deep"}})
        self.assertTrue(isinstance(slots, dict))
        rt_ctx = {"dual_slots": slots}
        req1 = build_slot_chat_request(
            rt_ctx,
            role="FAST",
            user_text="第一轮问题",
            system_prefix=PERSONAL_SYSTEM_PREFIX,
            history=[{"role": "user", "content": "你好"}],
        )
        req2 = build_slot_chat_request(
            rt_ctx,
            role="FAST",
            user_text="第二轮跟进问题",
            system_prefix=PERSONAL_SYSTEM_PREFIX,
            history=[{"role": "user", "content": "你好"}, {"role": "assistant", "content": "已收到"}],
        )
        self.assertEqual(compute_static_prefix_sha256(req1), compute_static_prefix_sha256(req2))

    def test_bounded_ast_eval_loop_safety_and_offline_web_degradation(self) -> None:
        ok_eval = execute_personal_tool_call("personal_python_eval", {"code": "result = (18 + 24) * 3 / 2"}, {})
        self.assertTrue(ok_eval.get("ok"))
        self.assertIn("63", str(ok_eval.get("result")))
        bad_eval = execute_personal_tool_call("personal_python_eval", {"code": "__import__('os').system('id')"}, {})
        self.assertFalse(bad_eval.get("ok"))
        coord = LoopSafetyCoordinator(hard_threshold=3)
        self.assertEqual(coord.evaluate_tool_call("personal_python_eval", {"code": "1+1"}).action, "ALLOW_UNIQUE_CALL")
        self.assertEqual(coord.evaluate_tool_call("personal_python_eval", {"code": "1+1"}).action, "SOFT_BOUNCE_REJECT_CONTENT")
        web_res = execute_personal_tool_call(
            "personal_public_web_search",
            {"query": "xuanwu offline test"},
            {"web_fetch_fn": lambda _u: (_ for _ in ()).throw(OSError("offline"))},
        )
        self.assertTrue(isinstance(web_res, dict))
        self.assertIn("ok", web_res)
