"""Contract Proof 10: v1.0.4 Feishu live kernel fixes (web search, memory_write, remind_at, vision, code_card, retry, Lark, env secrets)."""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import struct
import sys
import tempfile
import unittest
from unittest import mock
import zlib

from xcsoa_runtime.channels.feishu.code_card import _safe_text as sanitize_code_paths
from xcsoa_runtime.onboarding_config import (
    InMemoryCredentialStore,
    OnboardingStateManager,
    resolve_dual_model_slots,
    resolve_secret_with_env_fallback,
)
from xcsoa_runtime.personal_solo_attachments import (
    extract_sanitized_image_from_inbound,
    format_user_turn_content_for_slot,
    is_vision_capable_model,
)
from xcsoa_runtime.personal_solo_daemon import (
    PERSONAL_SYSTEM_PREFIX,
    _compose_slot_messages,
    _post_slot_with_fallback,
    build_slot_chat_request,
    load_daemon_runtime_context,
)
from xcsoa_runtime.personal_solo_router_and_cards import (
    PERSONAL_STATIC_TOOLS,
    compute_static_prefix_sha256,
    execute_personal_tool_call,
)
from xcsoa_runtime.personal_solo_security import (
    FEISHU_DIRECT_NO_PROXY_ENTRIES,
    resolve_feishu_open_base,
    save_owner_p2p_route_0600,
    scan_and_dispatch_due_personal_reminders,
)
from xcsoa_runtime.platform.platform_paths import XuanwuPlatformPaths


def _minimal_png_bytes() -> bytes:
    def _chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0)
    raw = b"".join(b"\x00" + b"\x80\x90\xa0" * 2 for _ in range(2))
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", zlib.compress(raw)) + _chunk(b"IEND", b"")


class Test10PersonalSoloFeishuLiveBugsV104(unittest.TestCase):
    def test_01_public_web_search_graceful_without_ext_module(self) -> None:
        masked = {"xcsoa_ext_public_web_kb": None, "xcsoa_ext_public_web_kb.host_bridge": None}
        offline_ctx = {"web_fetch_fn": lambda _u: (_ for _ in ()).throw(OSError("offline"))}
        with mock.patch.dict(sys.modules, masked):
            degraded = execute_personal_tool_call("personal_public_web_search", {"query": "xuanwu cleanroom"}, offline_ctx)
            self.assertTrue(degraded.get("ok"))
            self.assertIs(degraded.get("bridge_loaded"), False)
            self.assertEqual(degraded.get("search_status"), "OFFLINE_DEGRADED")
            self.assertEqual(degraded.get("hits"), [])
            live = execute_personal_tool_call(
                "personal_public_web_search",
                {"query": "xuanwu"},
                {"public_web_search_fn": lambda _q: [{"title": "Demo", "url": "https://example.invalid", "snippet": "ok"}]},
            )
            self.assertEqual(live.get("search_status"), "LIVE_OK")
            self.assertEqual(len(live.get("hits") or ()), 1)

    def test_02_memory_write_curated_section_recall_and_zero_prefix_drift(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mem_path = root / "PersonVault" / "owner" / "MEMORY.md"
            mem_path.parent.mkdir(parents=True, exist_ok=True)
            mem_path.write_text(
                "# 个人记忆账本 (MEMORY.md｜owner)\n\n"
                "## 核心锁定偏好 (USER_EDIT)\n"
                "- [M01|USER_EDIT|2026-12-20] 回答风格：直接简洁\n\n"
                "## 动态习得记忆 (AGENT_CURATED)\n",
                encoding="utf-8",
            )
            w1 = execute_personal_tool_call(
                "personal_memory_write",
                {"content": "喜欢喝珍珠奶茶，少糖", "category": "饮食偏好"},
                {"data_root": str(root)},
            )
            self.assertTrue(w1.get("ok") and w1.get("written"))
            w2 = execute_personal_tool_call(
                "personal_memory_write",
                {"content": "喜欢喝珍珠奶茶，少糖", "category": "饮食偏好"},
                {"data_root": str(root)},
            )
            self.assertTrue(w2.get("ok") and w2.get("deduplicated") and not w2.get("written"))
            text = mem_path.read_text(encoding="utf-8")
            self.assertIn("- [M01|USER_EDIT|2026-12-20] 回答风格：直接简洁", text)
            self.assertIn("珍珠奶茶，少糖", text)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.lstat(mem_path).st_mode), 0o600)
            recalled = execute_personal_tool_call("personal_memory_search", {"query": "珍珠奶茶"}, {"data_root": str(root)})
            self.assertTrue(any("珍珠奶茶，少糖" in h for h in recalled.get("hits") or ()))
        slots = resolve_dual_model_slots({"fast_model_name": "qwen-fast", "deep_model_name": "qwen-deep"})
        rt_ctx = {"dual_slots": slots}
        r_fast = build_slot_chat_request(rt_ctx, role="FAST", user_text="记住偏好")
        r_deep = build_slot_chat_request(rt_ctx, role="DEEP", user_text="分析偏好")
        self.assertEqual(compute_static_prefix_sha256(r_fast), compute_static_prefix_sha256(r_deep))
        self.assertIn("personal_memory_save", [t["function"]["name"] for t in PERSONAL_STATIC_TOOLS])

    def test_03_todo_remind_at_state_first_dispatch_and_no_replay(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            res = execute_personal_tool_call(
                "personal_todo_and_triggers",
                {"action": "add", "title": "喝水", "remind_at": "2026-12-23 10:00"},
                {"data_root": str(root), "config": {"tz_offset_hours": 8}},
            )
            self.assertTrue(res.get("ok"))
            self.assertTrue(res.get("now_local"))
            trig = res.get("steward_trigger") or {}
            self.assertEqual(trig.get("kind"), "SCHEDULED_WALL_CLOCK_REMINDER")
            self.assertEqual(trig.get("status"), "ARMED")
            self.assertEqual(trig.get("remind_at_local"), "2026-12-23 10:00")
            due_ms = int(trig["due_at_ms"])
            self.assertTrue(res["items"][-1].get("created_at_local"))
            save_owner_p2p_route_0600(root, chat_id="chat_owner_demo", owner_open_id="owner_demo")
            sent_log: list[tuple[str, str, str]] = []
            todos_file = root / "R3" / "Workspace" / "personal_todos.json"

            def _fake_send(rid: str, rtype: str, msg: str) -> bool:
                persisted = json.loads(todos_file.read_text(encoding="utf-8"))
                self.assertIsNotNone(persisted[-1].get("reminded_at_ms"))
                sent_log.append((rid, rtype, msg))
                return True

            first = scan_and_dispatch_due_personal_reminders(
                {"data_root": str(root)}, now_ms=due_ms + 1000, send_fn=_fake_send,
            )
            self.assertEqual(len(first), 1)
            self.assertTrue(first[0]["sent"])
            self.assertEqual(sent_log[0][0], "chat_owner_demo")
            self.assertEqual(sent_log[0][1], "chat_id")
            self.assertIn("喝水", sent_log[0][2])
            second = scan_and_dispatch_due_personal_reminders(
                {"data_root": str(root)}, now_ms=due_ms + 5000, send_fn=_fake_send,
            )
            self.assertEqual(second, [])
            self.assertEqual(len(sent_log), 1)

    def test_04_wall_clock_anchor_preserves_system_prefix_and_vision_routing(self) -> None:
        msgs = _compose_slot_messages(PERSONAL_SYSTEM_PREFIX, "今天几号", None, None, None, cfg={"tz_offset_hours": 8})
        self.assertEqual(msgs[0], {"role": "system", "content": PERSONAL_SYSTEM_PREFIX})
        self.assertIn("[当前本地时间:", str(msgs[-1]["content"]))
        self.assertIn("UTC+08:00", str(msgs[-1]["content"]))
        png_bytes = _minimal_png_bytes()
        img_meta = extract_sanitized_image_from_inbound('{"image_key":"img_1"}', "image", png_bytes, None)
        self.assertIsNotNone(img_meta)
        self.assertTrue(is_vision_capable_model("qwen-vl-max"))
        self.assertFalse(is_vision_capable_model("deepseek-v4.1-flash"))
        vis_content = format_user_turn_content_for_slot("看图", img_meta, model_name="qwen-vl-max")
        self.assertIsInstance(vis_content, list)
        self.assertEqual(vis_content[1]["type"], "image_url")
        self.assertTrue(vis_content[1]["image_url"]["url"].startswith("data:image/png;base64,"))
        txt_content = format_user_turn_content_for_slot("看图", img_meta, model_name="deepseek-v4.1-flash")
        self.assertIsInstance(txt_content, str)
        self.assertIn("纯文本接口", txt_content)
        self.assertIn("PNG 2x2", txt_content)

    def test_05_code_card_preserves_chinese_slashes_and_redacts_real_paths(self) -> None:
        clean = sanitize_code_paths("当前模型不支持读图/看图，无法提取截图里的日程/文字，也无法整理日程/截图。")
        self.assertIn("读图/看图", clean)
        self.assertIn("日程/文字", clean)
        self.assertIn("日程/截图", clean)
        self.assertNotIn("[路径已隐藏]", clean)
        posix_sample = "/" + "Users/alice/secret.py"
        redacted_posix = sanitize_code_paths(f"错误位于 {posix_sample} 请排查")
        self.assertIn("[路径已隐藏]", redacted_posix)
        self.assertNotIn("alice", redacted_posix)
        win_sample = "C:\\" + "Users\\alice\\a.py"
        redacted_win = sanitize_code_paths(f"路径 {win_sample} 已拦截")
        self.assertIn("[路径已隐藏]", redacted_win)
        self.assertNotIn("alice", redacted_win)

    def test_06_fast_single_retry_lark_domain_and_linux_env_secret_fallback(self) -> None:
        slots = resolve_dual_model_slots({"fast_model_name": "qwen-fast", "deep_model_name": "qwen-deep"})
        calls = [0]

        def _flaky_post(_url: str, _payload: dict, **_kw: object) -> tuple[int, dict]:
            calls[0] += 1
            if calls[0] == 1:
                raise TimeoutError("cold start read timeout")
            return 200, {"choices": [{"message": {"content": "恢复成功"}}]}

        with mock.patch("xcsoa_runtime.personal_solo_daemon.time.sleep", return_value=None):
            role, fb, status, _body = _post_slot_with_fallback(
                {"dual_slots": slots}, role="FAST", user_text="你好", history=[], recalled_clues=[], extra_messages=[], post_fn=_flaky_post,
            )
        self.assertEqual((role, fb, status, calls[0]), ("FAST", "", 200, 2))
        self.assertEqual(resolve_feishu_open_base(env={"XUANWU_FEISHU_DOMAIN": "lark"}), "https://open.larksuite.com")
        self.assertEqual(resolve_feishu_open_base({"feishu_domain": "open.larksuite.com"}), "https://open.larksuite.com")
        self.assertIn(".larksuite.com", FEISHU_DIRECT_NO_PROXY_ENTRIES)
        empty_store = InMemoryCredentialStore()
        self.assertEqual(
            resolve_secret_with_env_fallback(empty_store, "model_api_key", env={"XUANWU_MODEL_API_KEY": "sk-env-demo"}),
            "sk-env-demo",
        )
        with tempfile.TemporaryDirectory() as td:
            plat = XuanwuPlatformPaths(edition="personal_solo", env={"XUANWU_DATA_DIR": td})
            mgr = OnboardingStateManager(paths=plat, credentials=empty_store)
            mgr.save_config(preset="qwen_dashscope", feishu_app_id="demo_app_1")
            env_patch = {"XUANWU_MODEL_API_KEY": "sk-env-only", "XUANWU_FEISHU_APP_SECRET": "sec-env-only", "XUANWU_FEISHU_DOMAIN": "lark"}
            with mock.patch.dict(os.environ, env_patch, clear=False):
                ctx = load_daemon_runtime_context(paths=plat, credentials=empty_store)
            self.assertEqual(ctx["model_api_key"], "sk-env-only")
            self.assertEqual(ctx["feishu_app_secret"], "sec-env-only")
            self.assertTrue(ctx["enable_live_resource_fetch"])
            self.assertEqual(ctx["feishu_open_base"], "https://open.larksuite.com")
            raw_cfg = mgr.config_path().read_text(encoding="utf-8")
            self.assertNotIn("sk-env-only", raw_cfg)
            self.assertNotIn("sec-env-only", raw_cfg)
