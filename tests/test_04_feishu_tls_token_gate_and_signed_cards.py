"""E2E Proof 04: Direct Feishu TLS/token gate, random 0o600 dual-keyring Fail-Closed cards & unified 0o600 todos."""
from __future__ import annotations

import os
from pathlib import Path
import stat
import tempfile
import unittest

from xcsoa_runtime.channels.feishu.card_signing_helper import (
    stamp_outbound_card_actions,
    verify_inbound_card_action_fail_closed,
)
from xcsoa_runtime.personal_solo_daemon import PersonalSoloLedgerStore
from xcsoa_runtime.personal_solo_router_and_cards import (
    build_personal_solo_preference_card,
    execute_personal_tool_call,
    load_open_personal_reminders,
)
from xcsoa_runtime.personal_solo_security import (
    FeishuTenantTokenCache,
    apply_direct_feishu_no_proxy,
    handle_personal_card_action,
    probe_feishu_tenant_token,
)


class Test04FeishuTlsTokenGateAndSignedCards(unittest.TestCase):
    def test_direct_no_proxy_token_cache_and_21001_gate(self) -> None:
        env_map: dict[str, str] = {}
        apply_direct_feishu_no_proxy(env_map)
        self.assertIn("open.feishu.cn", env_map.get("NO_PROXY", ""))
        cache = FeishuTenantTokenCache()
        cache.set("app_demo", "sec_demo", "t_demo_1", expire_s=120)
        self.assertEqual(cache.get("app_demo", "sec_demo"), "t_demo_1")
        cache.invalidate("app_demo")
        self.assertEqual(cache.get("app_demo", "sec_demo"), "")
        res_21001 = probe_feishu_tenant_token(
            "app_demo",
            "sec_demo",
            post_fn=lambda *_a, **_kw: (200, {"code": 21001, "msg": "Access denied due to platform policy"}),
            use_cache=False,
        )
        self.assertFalse(res_21001.get("ok"))
        self.assertEqual(str(res_21001.get("code")), "21001")

    def test_random_dual_keyring_fail_closed_cards_and_unified_todos(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            card = build_personal_solo_preference_card(owner_open_id="owner_1", chat_id="chat_1", data_root=root)
            stamp_outbound_card_actions(card, data_root=root, wid="w_pref_1", card_kind="PERSONAL_PREF", authorized_actors=("owner_1",))
            kr_path = root / "config" / "card_dual_keyring_v1.json"
            self.assertTrue(kr_path.is_file())
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.lstat(kr_path).st_mode), 0o600)
            missing_sig = verify_inbound_card_action_fail_closed({"card_kind": "PERSONAL_PREF"}, data_root=root, actor_id="owner_1")
            self.assertFalse(missing_sig.allowed)
            self.assertTrue(bool(missing_sig.code))

            added = execute_personal_tool_call(
                "personal_todo_and_triggers",
                {"action": "add", "title": "完成 v1.0.3 验收"},
                {"data_root": root},
            )
            self.assertTrue(added.get("ok"))
            todo_path = root / "R3" / "Workspace" / "personal_todos.json"
            self.assertTrue(todo_path.is_file())
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.lstat(todo_path).st_mode), 0o600)
            self.assertEqual(len(load_open_personal_reminders(root)), 1)
            store = PersonalSoloLedgerStore(root)
            rej = handle_personal_card_action(
                {"data_root": root},
                {"operator": {"open_id": "owner_1"}, "action": {"value": {"card_kind": "PERSONAL_BATCH_CANCEL", "action": "confirm_clear"}}},
                store=store,
            )
            self.assertFalse(rej.get("ok"))
