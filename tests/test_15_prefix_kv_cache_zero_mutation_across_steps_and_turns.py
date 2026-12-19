"""Contract Test 15: WP-5.2-10 Prefix KV Cache full-strength lock verification
across multi-step tool unlocking + _force_final_synthesis (tool_choice='none'),
Turn 1 -> Turn 2 eager Session Anchor zero-offset invariance, and cross-topic
unified messages[0] + frozen tools SHA-256 root sharing (0 elif, <= 4 branches/fn)."""

from __future__ import annotations

import hashlib
import json
from types import SimpleNamespace
import unittest
from typing import Any

from xcsoa_runtime.model_provider import omlx
from xcsoa_runtime.model_provider.cloud_route_presets import (
    ResolvedModelRoute,
    build_dashscope_chat_request,
)
from xcsoa_runtime.onboarding_config import resolve_dual_model_slots
from xcsoa_runtime.personal_solo_daemon import _run_model_tool_loop
from xcsoa_runtime.tessera.prompt_facet_compiler import compile_core_frozen_baseline_prompt
from xcsoa_runtime.tessera.session_prefix_cache_compiler import build_or_reuse_session_anchor
from xcsoa_runtime.tessera.tessera_context import expected_text_payload
from xcsoa_runtime.tessera.tessera_wire import validate_qwen_dual_track_payload


def _sha256_canonical(obj: Any) -> str:
    raw = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _fake_dual_track_config(role: str = "FAST") -> Any:
    return SimpleNamespace(
        instance_id="qwen4-35b-a3b",
        temperature=0.3,
        max_output_tokens=2048,
        reasoning="on" if role == "DEEP" else "off",
        omlx_stream=False,
        thinking_budget=None,
        wire_mode="QWEN_NATIVE_DUAL_TRACK_V1",
        sampler_by_stage=None,
        configured_role=role,
        backend="omlx",
    )


def _base_projection(*, work_id: str, user_text: str, revision: int = 1) -> dict[str, Any]:
    return {
        "work_id": work_id,
        "scope_id": "scope_test_fixture_kv",
        "_active_context_id": "CTX1",
        "revision": revision,
        "speaker": {"conversation_type": "p2p", "canonical_name": "StudioOwner"},
        "studio_roster": [{"canonical_name": "StudioOwner", "display_name": "StudioOwner"}],
        "_v1035_personal_memory_tail_delta": "<user_locked_directives>\n- [M01] 先给结论\n</user_locked_directives>",
        "inputs": [{"work_revision": revision, "message_ref": f"om_{work_id}_r{revision}", "text": user_text}],
    }


class TestPrefixKvCacheZeroMutationAcrossStepsAndTurns(unittest.TestCase):
    def test_multistep_tool_unlock_and_force_final_synthesis_keep_tools_frozen_with_tool_choice_none(self) -> None:
        cfg = _fake_dual_track_config("DEEP")
        proj_step1 = _base_projection(work_id="w_kv_steps", user_text="请分析这份技术方案并计算指标")
        p1 = expected_text_payload(cfg, "", proj_step1)

        proj_step2 = dict(proj_step1)
        proj_step2["_frozen_session_tools"] = list(p1["tools"])
        proj_step2["_unlocked_drawers"] = ["DOC_READER", "PYTHON_SANDBOX"]
        proj_step2["_dual_track_turn_steps"] = [
            {
                "work_revision": 1,
                "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": "context.search", "arguments": "{}"}}],
                "tool_results": [{"tool_call_id": "call_1", "content": "{\"ok\":true}"}],
            }
        ]
        p2 = expected_text_payload(cfg, "", proj_step2)

        proj_final = dict(proj_step2)
        proj_final["_force_final_synthesis"] = True
        p3 = expected_text_payload(cfg, "", proj_final)

        self.assertGreater(len(p1["tools"]), 0)
        self.assertEqual(_sha256_canonical(p1["messages"][0]), _sha256_canonical(p2["messages"][0]))
        self.assertEqual(_sha256_canonical(p1["messages"][0]), _sha256_canonical(p3["messages"][0]))
        self.assertEqual(_sha256_canonical(p1["tools"]), _sha256_canonical(p2["tools"]))
        self.assertEqual(_sha256_canonical(p1["tools"]), _sha256_canonical(p3["tools"]))
        self.assertNotIn("tool_choice", p1)
        self.assertEqual(p3.get("tool_choice"), "none")

        view = omlx.dual_track_view(p3)
        self.assertEqual(view.get("tool_choice"), "none")
        ordered = omlx.with_context(p3, p3["messages"][0]["content"], "")
        self.assertEqual(ordered.get("tool_choice"), "none")
        validate_qwen_dual_track_payload(p3)

        route = ResolvedModelRoute(
            route_mode="cloud_primary",
            active_preset_id="qwen_dashscope",
            fallback_preset_id="",
            base_url="https://dashscope.aliyuncs.com/compatible-mode/v1",
            endpoint_url="https://dashscope.aliyuncs.com/compatible-mode/v1/chat/completions",
            model="qwen3.8-flash",
            wire_protocol="openai_chat_completions",
            is_local=False,
            auth_configured=True,
            auth_source="keychain",
            timeout_s=30.0,
        )
        cloud_req = build_dashscope_chat_request(route, p3["messages"], tools=p3["tools"], tool_choice="none")
        self.assertEqual(cloud_req["payload"]["tool_choice"], "none")
        self.assertEqual(_sha256_canonical(cloud_req["payload"]["tools"]), _sha256_canonical(p1["tools"]))

    def test_turn1_to_turn2_eager_session_anchor_has_zero_prefix_offset_drift(self) -> None:
        cfg = _fake_dual_track_config("FAST")
        t1_proj = _base_projection(work_id="w_kv_turns", user_text="你好，帮我看一下今天的架构安排", revision=1)
        anchor = build_or_reuse_session_anchor(t1_proj)
        self.assertIsInstance(anchor, dict)
        t1_proj["_frozen_session_anchor_v1"] = dict(anchor)
        p_t1 = expected_text_payload(cfg, "", t1_proj)

        # Layer A (messages[0]) + Layer B Session Anchor (messages[1], messages[2]) + User_1 (messages[3]).
        self.assertGreaterEqual(len(p_t1["messages"]), 4)
        self.assertIn("[Session Anchor Context", p_t1["messages"][1]["content"])
        self.assertEqual(p_t1["messages"][2]["role"], "assistant")

        t2_proj = _base_projection(work_id="w_kv_turns", user_text="再帮我补充下测试方案", revision=2)
        t2_proj["_frozen_session_anchor_v1"] = dict(anchor)
        t2_proj["dialogue_turns"] = [
            {
                "context_turn": 1,
                "user_text": p_t1["messages"][3]["content"],
                "assistant_text": "已整理今天的架构安排。",
                "user_message_ref": "om_w_kv_turns_r1",
            }
        ]
        p_t2 = expected_text_payload(cfg, "", t2_proj)

        self.assertEqual(_sha256_canonical(p_t1["messages"][0]), _sha256_canonical(p_t2["messages"][0]))
        self.assertEqual(_sha256_canonical(p_t1["messages"][1]), _sha256_canonical(p_t2["messages"][1]))
        self.assertEqual(_sha256_canonical(p_t1["messages"][2]), _sha256_canonical(p_t2["messages"][2]))
        self.assertEqual(_sha256_canonical(p_t1["messages"][3]), _sha256_canonical(p_t2["messages"][3]))

    def test_cross_topic_works_share_exact_messages0_and_tools_root_and_solo_loop_keeps_tools(self) -> None:
        cfg = _fake_dual_track_config("FAST")
        core_sys, _ = compile_core_frozen_baseline_prompt()
        topic_a = _base_projection(work_id="w_topic_a", user_text="请阅读这个文档并整理任务清单")
        topic_a["attachment_occurrences"] = [{"kind": "file", "filename": "spec.pdf"}]
        topic_a["task_interaction_context"] = {"member_id": "mem_test_fixture_owner"}
        topic_b = _base_projection(work_id="w_topic_b", user_text="今天适合推进哪个模块")

        pa = expected_text_payload(cfg, "", topic_a)
        pb = expected_text_payload(cfg, "", topic_b)

        self.assertEqual(pa["messages"][0]["content"], core_sys)
        self.assertEqual(pb["messages"][0]["content"], core_sys)
        self.assertEqual(_sha256_canonical(pa["messages"][0]), _sha256_canonical(pb["messages"][0]))
        self.assertEqual(_sha256_canonical(pa["tools"]), _sha256_canonical(pb["tools"]))

        # Verify personal_solo_daemon bounded tool loop sets tool_choice='none' on final synthesis with frozen tools.
        slots = resolve_dual_model_slots({"preset": "qwen_dashscope"}, api_key="sk-test-demo")
        seen_payloads: list[dict[str, Any]] = []

        def loop_post(_url: str, payload: dict[str, Any], **_kw: Any) -> tuple[int, dict[str, Any]]:
            seen_payloads.append(dict(payload))
            if payload.get("tool_choice") == "none":
                return 200, {"choices": [{"message": {"content": "已完成最终汇总结论。"}}], "usage": {}}
            return 200, {
                "choices": [
                    {
                        "message": {
                            "content": "",
                            "tool_calls": [
                                {"id": f"c_{len(seen_payloads)}", "type": "function", "function": {"name": "todo_manage", "arguments": "{\"action\":\"list\"}"}}
                            ],
                        }
                    }
                ],
                "usage": {},
            }

        out = _run_model_tool_loop(
            {"data_root": ".", "dual_slots": slots, "model_api_key": "sk-test-demo"},
            initial_role="DEEP",
            user_text="帮我盘点所有待办",
            history=[],
            recalled_clues=[],
            post_fn=loop_post,
        )
        self.assertEqual(out["reply_text"], "已完成最终汇总结论。")
        self.assertEqual(len(seen_payloads), 4)
        self.assertEqual(seen_payloads[-1].get("tool_choice"), "none")
        tools_shas = {_sha256_canonical(p["tools"]) for p in seen_payloads}
        sys_shas = {_sha256_canonical(p["messages"][0]) for p in seen_payloads}
        self.assertEqual(len(tools_shas), 1)
        self.assertEqual(len(sys_shas), 1)


if __name__ == "__main__":
    unittest.main()
