"""WO-R03-CARBON-SOLO-V106_4 (v1.0.6.4-personal-solo) WP-SOLO-07 Positive & Negative Dual-Control Suite.

Covers BETA-01..08 across standard POSIX and simulated Windows (no `os.fchmod` / Win32 CredMan stub):
1. Env-only Lark `XUANWU_FEISHU_APP_ID` image fetch + text-only model CLI OCR / honest fallback / HTTP 403 `im:resource` guide.
2. Inbound plaintext `sk-*` API key redaction before SQLite `ledger.db` write and cloud `post_fn`.
3. Explicit `"记住：..."` memory save co-emitted with `REACT_ONLY` preserves Schema 2.0 undo confirm card while pure chat keeps reaction-only.
4. `im.message.recalled_v1` <=3s silent / >3s `EYES` + `"撤回啦，我当没看见。"` once per epoch + full context/quote/attachment/dream revocation.
5. Adaptive lazy status card: `"早"` emits 0 status cards; FAST 2-step tool chain lazily emits on Step-1 tool and PATCH converges.
6. Empty-shell `post` organize request blocked at host with `post_fn` LLM call count == 0.
7. Undelivered `21001` writes 0 `highlights.jsonl` lines, isolates history, and marks daemon `"DEGRADED_OUTBOUND_BLOCKED"`.
8. Keychain `set_secret -> False` & fingerprint mismatch block false-green selfcheck + `personal_solo_daemon.py < 1,650` LOC & AST/leak gates.
9. `ARMED` local reminder + non-`primary` Feishu calendar orphan E2E clear (1st-try HMAC pass, disarm + `.ics` sync) + HTTP 403 honest warning receipt.

Strict R03 invariants: zero `elif`, every function AST `(If + IfExp + Match) <= 4`, zero SQL DDL, zero Emoji/Dingbats/U+60A8.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import struct
import tempfile
import unittest
from unittest.mock import patch
import zlib

from xcsoa_runtime.auth_personal_solo import PersonalSoloAuthAdapter
from xcsoa_runtime.channels.feishu.schema2_wire_contract_gate import assert_feishu_schema2_wire_contract
from xcsoa_runtime.onboarding_config import OnboardingStateManager
from xcsoa_runtime.platform.platform_paths import XuanwuPlatformPaths
from xcsoa_runtime.personal_solo_attachments import (
    _RECENT_CHAT_ATTACHMENTS,
    _fetch_feishu_message_resource_if_configured,
    _parse_inbound_content,
    format_user_turn_content_for_slot,
    prepare_sanitized_image_attachment,
)
from xcsoa_runtime.personal_solo_daemon import (
    DELIVERY_STATUS_DENIED_POLICY,
    PERSONAL_STATIC_TOOLS,
    PERSONAL_SYSTEM_PREFIX,
    PersonalSoloLedgerStore,
    _dispatch_model_and_reply,
    _handle_p2p_message,
    _handle_recalled_message,
    _record_outbound_failure,
    _safe_heartbeat_tick,
    compute_static_prefix_sha256,
    execute_personal_tool_call,
    load_daemon_runtime_context,
)
from xcsoa_runtime.personal_solo_router_and_cards import load_open_personal_reminders
from xcsoa_runtime.personal_solo_security import (
    _handle_solo_schedule_clear_intent,
    handle_personal_card_action,
)
from xcsoa_runtime.personal_solo_ux_residuals_v1064 import (
    RECALL_LIGHT_REPLY_TEXT,
    RECALLED_QUOTE_PLACEHOLDER,
    _write_temp_ocr_png,
    reset_tracked_recall_epochs,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_valid_png_bytes() -> bytes:
    def _chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", 4, 4, 8, 2, 0, 0, 0)
    raw = b"".join(b"\x00" + b"\x20\x40\x60" * 4 for _ in range(4))
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", zlib.compress(raw)) + _chunk(b"IEND", b"")


def _make_runtime_ctx(root: Path, *, model_name: str = "qwen4-35b-a3b") -> dict:
    return {
        "data_root": str(root),
        "config": {},
        "feishu_app_id": "app_test_solo_64",
        "feishu_app_secret": "sec_test_solo_64",
        "feishu_domain": "feishu",
        "feishu_open_base": "https://open.feishu.cn",
        "enable_live_resource_fetch": True,
        "model_api_key": "test_key_internal",
        "pref_hmac_secret": "hmac_secret_v1064_unit_test",
        "embedding_url": "",
        "dual_slots": {
            "preset": "dashscope_qwen_dual",
            "FAST": {"base_url": "https://dashscope.aliyuncs.com/compatible-mode/v1", "model": model_name},
            "DEEP": {"base_url": "https://dashscope.aliyuncs.com/compatible-mode/v1", "model": "qwen3.8-flash"},
        },
    }


class _StaleRejectingWin32CredStore:
    def __init__(self, stale_secrets: dict[str, str]) -> None:
        self._data = dict(stale_secrets)

    def set_secret(self, account: str, secret: str) -> bool:
        del account, secret
        return False

    def get_secret(self, account: str) -> str:
        return self._data.get(account, "")

    def delete_secret(self, account: str) -> bool:
        self._data.pop(account, None)
        return True


def _extract_first_callback_value(card: dict) -> dict:
    raw = json.dumps(card, ensure_ascii=False)
    for elem in card.get("body", {}).get("elements", ()):
        cols = elem.get("columns", ()) if isinstance(elem, dict) else ()
        for col in cols:
            for btn in (col.get("elements", ()) if isinstance(col, dict) else ()):
                behs = btn.get("behaviors", ()) if isinstance(btn, dict) else ()
                if behs and isinstance(behs[0].get("value"), dict):
                    return dict(behs[0]["value"])
    raise AssertionError(f"No callback button found in card: {raw[:240]}")


def _fake_cal_http_ok(method: str, url: str, **_kw) -> tuple[int, dict]:
    if method == "GET" and url.endswith("/calendars?page_size=50"):
        return 200, {"code": 0, "data": {"calendar_list": [{"calendar_id": "cal_shared_bucket_1", "summary": "小乌龟督学日历", "type": "shared"}]}}
    if method == "GET" and "/calendars/cal_shared_bucket_1/events" in url:
        return 200, {"code": 0, "data": {"items": [{"event_id": "evt_l3_orphan_2000", "summary": "L3 履约｜每日持续打卡督学契约", "status": "confirmed"}]}}
    if method == "GET" and "/calendars/primary/events" in url:
        return 200, {"code": 0, "data": {"items": []}}
    if method == "DELETE" and "/calendars/cal_shared_bucket_1/events/evt_l3_orphan_2000" in url:
        return 200, {"code": 0, "data": {}}
    return 404, {"code": 404}


def _fake_cal_http_403_on_delete(method: str, url: str, **_kw) -> tuple[int, dict]:
    if method == "DELETE":
        return 403, {"code": 99991672, "msg": "permission denied"}
    return _fake_cal_http_ok(method, url)


def _count_func_branches(node: ast.AST) -> int:
    total = 0
    for child in ast.walk(node):
        if isinstance(child, (ast.If, ast.IfExp, ast.Match)):
            total += 1
    return total


class Test25PersonalV1064BetaTestersResidualClosure(unittest.TestCase):
    def test_01_env_only_lark_app_id_enables_image_fetch_and_text_model_ocr_or_honest_guide(self) -> None:
        png_bytes = _make_valid_png_bytes()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            paths = XuanwuPlatformPaths(edition="personal_solo", env={"XUANWU_DATA_DIR": str(root)})
            paths.ensure_dirs()
            (paths.config_root() / "onboarding_config.json").write_text(
                json.dumps({"preset": "cloud_openai_compat", "model_base_url": "https://api.example.com/v1"}),
                encoding="utf-8",
            )
            env_patch = {
                "XUANWU_DATA_DIR": str(root),
                "XUANWU_FEISHU_APP_ID": "app_lark_env_01",
                "XUANWU_FEISHU_APP_SECRET": "sec_lark_env_01",
                "XUANWU_FEISHU_DOMAIN": "lark",
                "XUANWU_MODEL_API_KEY": "key_env_01",
                "XUANWU_MODEL_NAME": "deepseek-v4.1-flash-1214",
            }
            seen_urls: list[str] = []
            with patch.dict(os.environ, env_patch, clear=False):
                ctx = load_daemon_runtime_context(paths=paths)
            self.assertTrue(ctx["enable_live_resource_fetch"])
            self.assertEqual(ctx["feishu_open_base"], "https://open.larksuite.com")
            self.assertEqual(ctx["dual_slots"]["FAST"]["model"], "deepseek-v4.1-flash-1214")

            with patch("xcsoa_runtime.personal_solo_attachments._fetch_tenant_token", return_value="tok_lark"), \
                 patch("xcsoa_runtime.personal_solo_attachments._open_feishu_resource_once", side_effect=lambda u, _t: (seen_urls.append(u) or (200, png_bytes, "image/png"))):
                fetched_b, _ = _fetch_feishu_message_resource_if_configured(ctx, "om_img_1", '{"image_key":"img_k1"}', "image")
            self.assertEqual(fetched_b, png_bytes)
            self.assertTrue(seen_urls and seen_urls[0].startswith("https://open.larksuite.com/open-apis/im/v1/messages/om_img_1/resources/img_k1"))

            meta = prepare_sanitized_image_attachment(png_bytes)
            self.assertIsNotNone(meta)
            with patch.object(os, "fchmod", None):
                tmp_ocr = _write_temp_ocr_png(png_bytes)
                self.assertTrue(tmp_ocr.is_file())
                tmp_ocr.unlink(missing_ok=True)

            with_ocr = format_user_turn_content_for_slot(
                "看看这张报错图", meta, model_name="deepseek-v4.1-flash-1214",
                cfg={"ocr_runner": lambda _b: "OSError: Address already in use 8080"},
            )
            self.assertIn("已通过本地文字识别提取出图中文本", str(with_ocr))
            self.assertIn("Address already in use 8080", str(with_ocr))

            no_ocr = format_user_turn_content_for_slot(
                "看看这张图", meta, model_name="deepseek-v4.1-flash-1214", cfg={"ocr_runner": lambda _b: ""},
            )
            self.assertIn("图片收到了，但当前所接的模型只能读文字看不见画面", str(no_ocr))

            with patch("xcsoa_runtime.personal_solo_attachments._fetch_tenant_token", return_value="tok_lark"), \
                 patch("xcsoa_runtime.personal_solo_attachments._open_feishu_resource_once", return_value=(403, None, "")):
                b403, m403 = _fetch_feishu_message_resource_if_configured(ctx, "om_img_403", '{"image_key":"img_403"}', "image")
                parsed_403 = _parse_inbound_content('{"image_key":"img_403"}', msg_type="image", attachment_bytes=b403, mime_type=m403, data_root=root)
            self.assertIn("im:resource", parsed_403)

    def test_02_accidental_inbound_api_key_redacted_before_sqlite_and_cloud_post(self) -> None:
        raw_secret = "sk-" + "proj1234567890abcdefghijklmno"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctx = _make_runtime_ctx(root)
            store = PersonalSoloLedgerStore(root)
            auth = PersonalSoloAuthAdapter(data_root=root, owner_open_id="owner_u1")
            captured_payloads: list[str] = []

            def _fake_post(_url: str, payload: dict, **_kw):
                captured_payloads.append(json.dumps(payload, ensure_ascii=False))
                return 200, {"choices": [{"message": {"content": "已看到密钥被安全遮蔽，请在向导中重新录入。"}}]}

            res = _handle_p2p_message(
                ctx, auth, chat_type="p2p", sender_open_id="owner_u1", message_id="om_key_leak_1",
                raw_content=json.dumps({"text": f"帮我看看这个 key 为什么报错 {raw_secret}"}, ensure_ascii=False),
                chat_id="chat_owner_1", msg_type="text", ledger=store, post_fn=_fake_post,
                reply_fn=lambda *_a: True, card_reply_fn=lambda *_a: "om_c1", card_patch_fn=lambda *_a: True, now_ms=10_000,
            )
            self.assertTrue(res["ok"])
            self.assertTrue(captured_payloads)
            self.assertNotIn(raw_secret, captured_payloads[0])
            self.assertIn("[已自动遮蔽敏感密钥]", captured_payloads[0])
            with sqlite3.connect(str(store.ledger_path)) as conn:
                rows = conn.execute("SELECT content FROM messages").fetchall()
            joined_db = "\n".join(str(r[0]) for r in rows)
            self.assertNotIn(raw_secret, joined_db)
            self.assertIn("[已自动遮蔽敏感密钥]", joined_db)

    def test_03_explicit_remember_preference_never_swallowed_by_reaction_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctx = _make_runtime_ctx(root)
            store = PersonalSoloLedgerStore(root)
            auth = PersonalSoloAuthAdapter(data_root=root, owner_open_id="owner_u1")
            reactions: list[tuple[str, str]] = []
            deleted_cards: list[str] = []
            patched_cards: list[dict] = []
            step_box = {"n": 0}

            def _mem_and_react_post(_url: str, _payload: dict, **_kw):
                step_box["n"] += 1
                if step_box["n"] == 1:
                    return 200, {"choices": [{"message": {"content": "", "tool_calls": [
                        {"id": "tc_mem", "type": "function", "function": {"name": "personal_memory_save", "arguments": json.dumps({"fact": "我喜欢喝珍珠奶茶，少糖"}, ensure_ascii=False)}},
                        {"id": "tc_rx", "type": "function", "function": {"name": "personal_feishu_react", "arguments": json.dumps({"emoji_type": "THUMBSUP", "reply_mode": "REACT_ONLY"})}},
                    ]}}]}
                return 200, {"choices": [{"message": {"content": "记好啦，以后奶茶都按珍珠奶茶少糖来安排。"}}]}

            res = _handle_p2p_message(
                ctx, auth, chat_type="p2p", sender_open_id="owner_u1", message_id="om_mem_tea",
                raw_content=json.dumps({"text": "记住：我喜欢喝珍珠奶茶，少糖。"}, ensure_ascii=False),
                chat_id="chat_owner_1", msg_type="text", ledger=store, post_fn=_mem_and_react_post,
                reply_fn=lambda *_a: True, card_reply_fn=lambda *_a: "om_status_tea",
                card_patch_fn=lambda _a, _s, _cid, card: (patched_cards.append(dict(card)) or True),
                react_fn=lambda _a, _s, mid, em: (reactions.append((mid, em)) or (True, "rx_1")),
                delete_fn=lambda _a, _s, cid: (deleted_cards.append(cid) or True),
                now_ms=20_000,
            )
            self.assertTrue(res["ok"])
            self.assertIn(("om_mem_tea", "THUMBSUP"), reactions)
            self.assertEqual(deleted_cards, [])
            self.assertTrue(patched_cards)
            final_raw = json.dumps(patched_cards[-1], ensure_ascii=False)
            self.assertIn("记好啦", final_raw)
            self.assertIn("撤销这条记忆", final_raw)

            # Control group: casual status without memory_receipt preserves pure REACT_ONLY zero-disturbance
            ctrl_step = {"n": 0}
            ctrl_replies: list[str] = []

            def _pure_react_post(_url: str, _payload: dict, **_kw):
                ctrl_step["n"] += 1
                if ctrl_step["n"] == 1:
                    return 200, {"choices": [{"message": {"content": "", "tool_calls": [
                        {"id": "tc_ok", "type": "function", "function": {"name": "personal_feishu_react", "arguments": json.dumps({"emoji_type": "OK", "reply_mode": "REACT_ONLY"})}},
                    ]}}]}
                return 200, {"choices": [{"message": {"content": ""}}]}

            res_ctrl = _handle_p2p_message(
                ctx, auth, chat_type="p2p", sender_open_id="owner_u1", message_id="om_eat_1",
                raw_content=json.dumps({"text": "我先去吃饭了"}, ensure_ascii=False),
                chat_id="chat_owner_1", msg_type="text", ledger=store, post_fn=_pure_react_post,
                reply_fn=lambda _a, _s, _m, txt: (ctrl_replies.append(txt) or True),
                card_reply_fn=lambda *_a: "om_status_eat",
                card_patch_fn=lambda *_a: True,
                react_fn=lambda _a, _s, mid, em: (reactions.append((mid, em)) or (True, "rx_2")),
                delete_fn=lambda _a, _s, cid: (deleted_cards.append(cid) or True),
                now_ms=25_000,
            )
            self.assertTrue(res_ctrl["ok"])
            self.assertEqual(res_ctrl["delivery_mode"], "reaction_only")
            self.assertEqual(ctrl_replies, [])

    def test_04_message_recalled_within_3s_silent_over_3s_eyes_and_once_per_epoch_plus_full_revocation(self) -> None:
        reset_tracked_recall_epochs()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctx = _make_runtime_ctx(root)
            store = PersonalSoloLedgerStore(root)
            auth = PersonalSoloAuthAdapter(data_root=root, owner_open_id="owner_u1")
            _, ep_id = store.record_user_message(
                message_id="om_typo_1", chat_id="chat_p2p_1", sender_id="owner_u1",
                content="打错字了秘密口令9988", now_ms=100_000,
            )
            store.record_assistant_reply(
                message_id="om_typo_1", chat_id="chat_p2p_1", epoch_id=ep_id, model_slot="FAST",
                model_name="qwen", user_text="打错字了秘密口令9988", reply_text="收到口令", latency_ms=20, now_ms=100_100,
            )
            store.record_delivery_receipt(message_id="om_typo_1", output_id="out_1", status="DELIVERED", now_ms=100_200)
            _RECENT_CHAT_ATTACHMENTS["chat_p2p_1"] = {"text": "[图片附件已安全清洗: PNG 4x4]", "image_meta": None, "ts_ms": 100_000}

            rx_calls: list[tuple[str, str]] = []
            p2p_texts: list[str] = []
            r1 = _handle_recalled_message(
                ctx, auth, chat_id="chat_p2p_1", recalled_message_id="om_typo_1", recall_time_ms=101_800,
                ledger=store, react_fn=lambda _a, _s, mid, em: (rx_calls.append((mid, em)) or (True, "ok")),
                send_p2p_text_fn=lambda _a, _s, _c, txt: (p2p_texts.append(txt) or True),
            )
            self.assertEqual(r1["action"], "SILENT_WITHIN_3S")
            self.assertEqual(rx_calls, [])
            self.assertEqual(p2p_texts, [])
            self.assertNotIn("chat_p2p_1", _RECENT_CHAT_ATTACHMENTS)
            self.assertEqual(store.load_recent_epoch_history("chat_p2p_1", ep_id), [])
            self.assertEqual(store.lookup_message_content("om_typo_1"), RECALLED_QUOTE_PLACEHOLDER)
            self.assertEqual(store.load_user_turns_between(90_000, 110_000), [])

            # >3s first recall in epoch -> EYES + light reply once
            store.record_user_message(message_id="om_late_1", chat_id="chat_p2p_1", sender_id="owner_u1", content="撤回的图片消息", now_ms=110_000)
            r2 = _handle_recalled_message(
                ctx, auth, chat_id="chat_p2p_1", recalled_message_id="om_late_1", recall_time_ms=115_200,
                ledger=store, react_fn=lambda _a, _s, mid, em: (rx_calls.append((mid, em)) or (True, "ok")),
                send_p2p_text_fn=lambda _a, _s, _c, txt: (p2p_texts.append(txt) or True),
            )
            self.assertEqual(r2["action"], "ACKED_OVER_3S")
            self.assertEqual(rx_calls, [("om_late_1", "EYES")])
            self.assertEqual(p2p_texts, [RECALL_LIGHT_REPLY_TEXT])

            # Second >3s recall in same epoch -> context revoked, zero spam
            store.record_user_message(message_id="om_late_2", chat_id="chat_p2p_1", sender_id="owner_u1", content="同轮第二次撤回", now_ms=120_000)
            r3 = _handle_recalled_message(
                ctx, auth, chat_id="chat_p2p_1", recalled_message_id="om_late_2", recall_time_ms=126_000,
                ledger=store, react_fn=lambda _a, _s, mid, em: (rx_calls.append((mid, em)) or (True, "ok")),
                send_p2p_text_fn=lambda _a, _s, _c, txt: (p2p_texts.append(txt) or True),
            )
            self.assertEqual(r3["action"], "SILENT_EPOCH_ALREADY_ACKED")
            self.assertEqual(len(p2p_texts), 1)
            self.assertEqual(store.lookup_message_content("om_late_2"), RECALLED_QUOTE_PLACEHOLDER)

    def test_05_lazy_escalated_status_card_silent_on_short_greeting_and_visible_on_fast_tool_chain(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctx = _make_runtime_ctx(root)
            store = PersonalSoloLedgerStore(root)
            auth = PersonalSoloAuthAdapter(data_root=root, owner_open_id="owner_u1")
            emitted_cards: list[dict] = []
            patched_cards: list[tuple[str, dict]] = []
            plain_replies: list[str] = []

            res_hi = _handle_p2p_message(
                ctx, auth, chat_type="p2p", sender_open_id="owner_u1", message_id="om_morning_hi",
                raw_content=json.dumps({"text": "早"}, ensure_ascii=False), chat_id="chat_1", msg_type="text",
                ledger=store, post_fn=lambda *_a, **_kw: (200, {"choices": [{"message": {"content": "早安，今天精神不错，有什么想聊的随时说。"}}]}),
                reply_fn=lambda _a, _s, _m, txt: (plain_replies.append(txt) or True),
                card_reply_fn=lambda _a, _s, _m, c: (emitted_cards.append(dict(c)) or "om_unexpected"),
                card_patch_fn=lambda _a, _s, cid, c: (patched_cards.append((cid, dict(c))) or True),
                now_ms=30_000,
            )
            self.assertTrue(res_hi["ok"])
            self.assertEqual(emitted_cards, [])
            self.assertEqual(len(plain_replies), 1)

            # Even when greeting deferred pre-card ("早"), if model unexpectedly chains 2 FAST tools, Step-1 lazily emits status card and terminal PATCH converges
            step_cnt = {"n": 0}

            def _two_tool_post(_url: str, _payload: dict, **_kw):
                step_cnt["n"] += 1
                if step_cnt["n"] == 1:
                    return 200, {"choices": [{"message": {"content": "", "tool_calls": [
                        {"id": "c1", "type": "function", "function": {"name": "personal_python_eval", "arguments": '{"expression":"21*2"}'}},
                    ]}}]}
                if step_cnt["n"] == 2:
                    return 200, {"choices": [{"message": {"content": "", "tool_calls": [
                        {"id": "c2", "type": "function", "function": {"name": "personal_memory_search", "arguments": '{"query":"日程"}'}},
                    ]}}]}
                return 200, {"choices": [{"message": {"content": "演算与检索均已完成，结果是 42。"}}]}

            out_lazy = _dispatch_model_and_reply(
                ctx, store, message_id="om_lazy_chain", chat_id="chat_1", epoch_id="EP-30000", user_text="早",
                post_fn=_two_tool_post, reply_fn=lambda *_a: True,
                card_reply_fn=lambda _a, _s, _m, c: (emitted_cards.append(dict(c)) or "om_lazy_card_1"),
                card_patch_fn=lambda _a, _s, cid, c: (patched_cards.append((cid, dict(c))) or True),
                now_ms=31_000,
            )
            self.assertTrue(out_lazy["ok"])
            self.assertEqual(out_lazy["status_card_id"], "om_lazy_card_1")
            self.assertEqual(len(emitted_cards), 1)
            self.assertTrue(any(cid == "om_lazy_card_1" for cid, _ in patched_cards))

    def test_06_empty_shell_post_organize_blocked_at_host_never_summarizes_chat_history(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctx = _make_runtime_ctx(root)
            store = PersonalSoloLedgerStore(root)
            auth = PersonalSoloAuthAdapter(data_root=root, owner_open_id="owner_u1")
            for idx in range(5):
                _, ep = store.record_user_message(
                    message_id=f"om_chat_{idx}", chat_id="chat_1", sender_id="owner_u1",
                    content=f"日常闲聊第{idx}轮：今晚去吃潮汕牛肉火锅", now_ms=1000 + idx * 100,
                )
                store.record_assistant_reply(
                    message_id=f"om_chat_{idx}", chat_id="chat_1", epoch_id=ep, model_slot="FAST",
                    model_name="qwen", user_text="闲聊", reply_text="火锅不错", latency_ms=10, now_ms=1050 + idx * 100,
                )
                store.record_delivery_receipt(message_id=f"om_chat_{idx}", output_id=f"o_{idx}", status="DELIVERED", now_ms=1060 + idx * 100)

            llm_calls: list[int] = []
            empty_shell_post = json.dumps({"zh_cn": {"title": "", "content": [[{"tag": "text", "text": "帮我整理一下这段内容"}]]}}, ensure_ascii=False)
            res = _handle_p2p_message(
                ctx, auth, chat_type="p2p", sender_open_id="owner_u1", message_id="om_empty_post_1",
                raw_content=empty_shell_post, chat_id="chat_1", msg_type="post", ledger=store,
                post_fn=lambda *_a, **_kw: (llm_calls.append(1) or (200, {"choices": [{"message": {"content": "闲聊总结"}}]})),
                reply_fn=lambda *_a: True, card_reply_fn=lambda *_a: "om_c_post", card_patch_fn=lambda *_a: True, now_ms=5000,
            )
            self.assertTrue(res["ok"])
            self.assertEqual(len(llm_calls), 0)
            saved = store.load_latest_output_for_message("om_empty_post_1")
            self.assertIsNotNone(saved)
            self.assertNotIn("牛肉火锅", saved["reply_text"])

    def test_07_undelivered_21001_writes_zero_highlights_and_marks_daemon_degraded(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctx = _make_runtime_ctx(root)
            store = PersonalSoloLedgerStore(root)
            auth = PersonalSoloAuthAdapter(data_root=root, owner_open_id="owner_u1")

            def _deny_21001_reply(*_a):
                _record_outbound_failure(
                    stage="tenant_token", http_status=400, safe_code="21001", safe_log_id="log_21001",
                    human_hint="平台策略 21001 拒绝出站",
                )
                return False

            res = _handle_p2p_message(
                ctx, auth, chat_type="p2p", sender_open_id="owner_u1", message_id="om_21001_msg",
                raw_content=json.dumps({"text": "早"}, ensure_ascii=False), chat_id="chat_21001", msg_type="text",
                ledger=store, post_fn=lambda *_a, **_kw: (200, {"choices": [{"message": {"content": "这句未送达回复绝不能进高光"}}]}),
                reply_fn=_deny_21001_reply, card_reply_fn=lambda *_a: "", card_patch_fn=lambda *_a: False, now_ms=40_000,
            )
            self.assertFalse(res["ok"])
            self.assertEqual(res["delivery_status"], DELIVERY_STATUS_DENIED_POLICY)
            hl_lines = store.highlights_path.read_text(encoding="utf-8").splitlines() if store.highlights_path.is_file() else []
            self.assertEqual(len(hl_lines), 0)
            hist = store.load_recent_epoch_history("chat_21001", res["epoch_id"])
            self.assertTrue(all("这句未送达回复绝不能进高光" not in m["content"] for m in hist))

            status_fp = root / "locks" / "personal_solo_daemon_status.json"
            doc1 = json.loads(status_fp.read_text(encoding="utf-8"))
            self.assertEqual(doc1["state"], "DEGRADED_OUTBOUND_BLOCKED")
            _safe_heartbeat_tick(status_fp, {"feishu_app_id": "app_test_solo_64", "outbound_token_ok": True}, None, None)
            doc2 = json.loads(status_fp.read_text(encoding="utf-8"))
            self.assertEqual(doc2["state"], "DEGRADED_OUTBOUND_BLOCKED")

    def test_08_keychain_write_failure_and_fingerprint_mismatch_block_false_green_selfcheck_plus_daemon_loc_gate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            paths = XuanwuPlatformPaths(edition="personal_solo", env={"XUANWU_DATA_DIR": str(root)})
            stale_store = _StaleRejectingWin32CredStore({"model_api_key": "old_key_stale", "feishu_app_secret": "old_sec_stale"})
            mgr = OnboardingStateManager(paths=paths, credentials=stale_store)
            with self.assertRaisesRegex(RuntimeError, "KEYCHAIN_WRITE_FAILED"):
                mgr.save_config(
                    preset="dashscope_qwen_dual", model_api_key="new_key_blocked",
                    feishu_app_id="app_new_1", feishu_app_secret="new_sec_blocked",
                )
            paths.ensure_dirs()
            (paths.config_root() / "onboarding_config.json").write_text(
                json.dumps({"preset": "dashscope_qwen_dual", "feishu_app_id": "app_old_stale", "config_fingerprint": "fp_old_stale"}),
                encoding="utf-8",
            )
            chk = mgr.run_four_step_selfcheck(expected_fingerprint="fp_new_unpersisted")
            self.assertFalse(chk["ok"])
            self.assertEqual(chk["error"], "CONFIG_GENERATION_MISMATCH")
            self.assertIn("不一致", chk["human_hint"])

        daemon_src = (REPO_ROOT / "xcsoa_runtime" / "personal_solo_daemon.py").read_text(encoding="utf-8")
        self.assertLess(len(daemon_src.splitlines()), 1650)
        for py_rel in ("xcsoa_runtime/personal_solo_daemon.py", "xcsoa_runtime/personal_solo_ux_residuals_v1064.py"):
            src = (REPO_ROOT / py_rel).read_text(encoding="utf-8")
            tree = ast.parse(src)
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    self.assertLessEqual(_count_func_branches(node), 4, f"{py_rel}:{node.name}")
                if isinstance(node, ast.If) and node.orelse and len(node.orelse) == 1 and isinstance(node.orelse[0], ast.If):
                    self.fail(f"elif detected in {py_rel}:{node.lineno}")
            self.assertIsNone(re.search(r"[\U0001f300-\U0001faff\u2600-\u27bf\u60a8]", src))

        leak_markers = (
            "XUANWU_ENTERPRISE_" + "ONLY",
            "enterprise_" + "governance",
            "studio_intel_" + "bridge",
            "topic_group_" + "provisioning",
        )
        leaks = [
            (str(p.relative_to(REPO_ROOT)), m)
            for p in sorted((REPO_ROOT / "xcsoa_runtime").rglob("*.py"))
            for m in leak_markers
            if m in p.read_text(encoding="utf-8", errors="ignore")
        ]
        self.assertEqual(len(leaks), 0, f"enterpriseLeakCount != 0: {leaks}")
        readme_txt = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("v1.0.6.4", readme_txt)
        for handle in ("@az342", "@uwenyu", "@lyrapetal"):
            self.assertIn(handle, readme_txt)
        prefix_sha = compute_static_prefix_sha256({"messages": [{"role": "system", "content": PERSONAL_SYSTEM_PREFIX}], "tools": PERSONAL_STATIC_TOOLS})
        self.assertEqual(prefix_sha, "a177d337a94ab69d8e3b583930bcf0b1b93bdcf000a09d35aedebbb506635c16")

    def test_09_armed_reminders_and_cloud_orphans_clear_end_to_end_with_honest_cloud_delete_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctx = _make_runtime_ctx(root)
            store = PersonalSoloLedgerStore(root)

            # 1. Create reminder and click "开启提醒" so status transitions OPEN -> ARMED (steward_trigger.armed == True)
            tstate1: dict = {}
            execute_personal_tool_call(
                "personal_todo_and_triggers",
                {"action": "propose_reminder", "title": "每日持续打卡督学", "due_text": "每天 20:00"},
                {**ctx, "owner_open_id": "owner_u1", "turn_state": tstate1, "now_ms": 1_798_180_000_000},
            )
            prop_card = tstate1["reminder_card"]
            arm_val = _extract_first_callback_value(prop_card)
            arm_res = handle_personal_card_action(
                ctx, {"open_message_id": "om_arm_1", "event_id": "ev_arm_1", "operator": {"open_id": "owner_u1"}, "action": {"tag": "button", "value": arm_val}},
                store=store, card_patch_fn=lambda *_a: True,
            )
            self.assertEqual(arm_res["status"], "ARMED")
            active_before = load_open_personal_reminders(root)
            self.assertEqual(len(active_before), 1)
            self.assertEqual(active_before[0]["status"], "ARMED")
            self.assertTrue(active_before[0]["steward_trigger"]["armed"])

            # 2. Simulate non-primary shared calendar bucket holding 1 L3 recurring orphan event
            emitted_confirm: list[dict] = []
            with patch("xcsoa_runtime.personal_solo_security._fetch_tenant_token", return_value="tok_cal_1"), \
                 patch("xcsoa_runtime.personal_solo_security._http_json_request", side_effect=_fake_cal_http_ok):
                clear_out = _handle_solo_schedule_clear_intent(
                    ctx, sender_open_id="owner_u1", message_id="om_clear_req_1", user_text="把我个人的飞书提醒关闭",
                    reply_fn=lambda *_a: True, card_reply_fn=lambda _a, _s, _m, c: (emitted_confirm.append(dict(c)) or "om_confirm_card_1"),
                    card_patch_fn=lambda *_a: True,
                )
                self.assertEqual(clear_out["matched_count"], 2)
                self.assertEqual(len(emitted_confirm), 1)
                confirm_card = emitted_confirm[0]
                self.assertIs(confirm_card.get("config", {}).get("update_multi"), True)
                assert_feishu_schema2_wire_contract(confirm_card)

                confirm_val = _extract_first_callback_value(confirm_card)
                patched_ok: list[dict] = []
                cb_ok = handle_personal_card_action(
                    ctx, {"open_message_id": "om_confirm_card_1", "event_id": "ev_clear_ok_1", "operator": {"open_id": "owner_u1"}, "action": {"tag": "button", "value": confirm_val}},
                    store=store, card_patch_fn=lambda _a, _s, _m, c: (patched_ok.append(dict(c)) or True),
                )

            self.assertEqual(cb_ok["status"], "BATCH_CANCELLED")
            self.assertEqual(cb_ok["cancelled_count"], 1)
            self.assertEqual(cb_ok["calendar_cancelled_count"], 1)
            self.assertEqual(cb_ok["toast"]["type"], "success")
            self.assertEqual(load_open_personal_reminders(root), [])
            todos_after = json.loads((root / "R3" / "Workspace" / "personal_todos.json").read_text(encoding="utf-8"))
            self.assertEqual(todos_after[0]["status"], "CANCELLED")
            self.assertFalse(todos_after[0]["steward_trigger"]["armed"])
            ics_txt = (root / "R3" / "Workspace" / "exports" / "personal_schedule.ics").read_text(encoding="utf-8")
            self.assertIn("STATUS:CANCELLED", ics_txt)

            # 3. Negative control: HTTP 403 on cloud DELETE -> honest warning & orange patch card (never fake "已全部关闭")
            tstate2: dict = {}
            execute_personal_tool_call(
                "personal_todo_and_triggers",
                {"action": "propose_reminder", "title": "晚间英语复盘", "due_text": "每天 21:00"},
                {**ctx, "owner_open_id": "owner_u1", "turn_state": tstate2, "now_ms": 1_798_181_000_000},
            )
            prop_card2 = tstate2["reminder_card"]
            handle_personal_card_action(
                ctx, {"open_message_id": "om_arm_2", "event_id": "ev_arm_2", "operator": {"open_id": "owner_u1"}, "action": {"tag": "button", "value": _extract_first_callback_value(prop_card2)}},
                store=store, card_patch_fn=lambda *_a: True,
            )

            emitted_confirm2: list[dict] = []
            with patch("xcsoa_runtime.personal_solo_security._fetch_tenant_token", return_value="tok_cal_1"), \
                 patch("xcsoa_runtime.personal_solo_security._http_json_request", side_effect=_fake_cal_http_403_on_delete):
                _handle_solo_schedule_clear_intent(
                    ctx, sender_open_id="owner_u1", message_id="om_clear_req_2", user_text="关闭全部提醒",
                    reply_fn=lambda *_a: True, card_reply_fn=lambda _a, _s, _m, c: (emitted_confirm2.append(dict(c)) or "om_confirm_card_2"),
                    card_patch_fn=lambda *_a: True,
                )
                cb_403 = handle_personal_card_action(
                    ctx, {"open_message_id": "om_confirm_card_2", "event_id": "ev_clear_403", "operator": {"open_id": "owner_u1"}, "action": {"tag": "button", "value": _extract_first_callback_value(emitted_confirm2[0])}},
                    store=store, card_patch_fn=lambda *_a: True,
                )

            self.assertEqual(cb_403["status"], "BATCH_PARTIAL_CLOUD_DEGRADED")
            self.assertEqual(cb_403["calendar_cancelled_count"], 0)
            self.assertEqual(cb_403["toast"]["type"], "warning")
            patch_403_raw = json.dumps(cb_403["card_patch"], ensure_ascii=False)
            self.assertIn("0/1", patch_403_raw)
            self.assertIn("calendar:calendar.event:delete", patch_403_raw)
            self.assertNotIn("已全部关闭", patch_403_raw)


if __name__ == "__main__":
    unittest.main()
