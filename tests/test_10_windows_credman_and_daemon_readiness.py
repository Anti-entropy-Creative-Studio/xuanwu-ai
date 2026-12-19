"""Contract Test 10: Windows CredMan UTF-16LE parity, daemon real CONNECTED heartbeat gate,
zero unguarded fcntl across xcsoa_runtime, and solo L1/output/recall daemon persistence."""

from __future__ import annotations

import ast
import ctypes
import importlib
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from xcsoa_runtime.auth_personal_solo import PersonalSoloAuthAdapter
from xcsoa_runtime.onboarding_config import (
    KEYCHAIN_SERVICE,
    InMemoryCredentialStore,
    WindowsCredentialManagerStore,
    _Win32CredentialW,
    decode_win32_credential_blob,
    default_credential_store,
    encode_win32_credential_blob,
    resolve_dual_model_slots,
)
from xcsoa_runtime.personal_solo_daemon import (
    PERSONAL_SYSTEM_PREFIX,
    PersonalSoloLedgerStore,
    _handle_p2p_message,
    build_slot_chat_request,
    handle_card_action,
    is_daemon_status_healthy,
)


class _MockAdvapi32:
    """In-memory mock of Win32 Advapi32 CredWriteW / CredReadW / CredDeleteW / CredFree."""

    def __init__(self) -> None:
        self._store: dict[str, tuple[str, bytes]] = {}
        self._pinned: list[Any] = []

    def CredWriteW(self, cred_ptr: Any, flags: int) -> int:
        _ = flags
        cred = cred_ptr._obj
        size = int(cred.CredentialBlobSize or 0)
        blob = ctypes.string_at(cred.CredentialBlob, size) if size > 0 else b""
        self._store[str(cred.TargetName)] = (str(cred.UserName or ""), blob)
        return 1

    def CredReadW(self, target: str, cred_type: int, flags: int, out_ptr: Any) -> int:
        _ = (cred_type, flags)
        hit = self._store.get(str(target))
        if hit is None:
            return 0
        user, blob = hit
        buf = (ctypes.c_ubyte * max(1, len(blob))).from_buffer_copy(blob or b"\x00")
        cred = _Win32CredentialW()
        cred.Type = 1
        cred.TargetName = str(target)
        cred.UserName = user
        cred.CredentialBlobSize = len(blob)
        cred.CredentialBlob = ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte))
        self._pinned.extend([buf, cred])
        out_ptr._obj.contents = cred
        return 1

    def CredDeleteW(self, target: str, cred_type: int, flags: int) -> int:
        _ = (cred_type, flags)
        self._store.pop(str(target), None)
        return 1

    def CredFree(self, ptr: Any) -> None:
        _ = ptr


def _scan_unguarded_fcntl_ast(root: Path) -> list[str]:
    bad: list[str] = []
    for py in sorted((root / "xcsoa_runtime").rglob("*.py")):
        if py.name in ("file_lock_compat.py", "ephemeral_cache.py"):
            continue
        tree = ast.parse(py.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import) and any(a.name == "fcntl" for a in node.names):
                bad.append(f"{py.relative_to(root)}:{node.lineno}")
    return bad


def _probe_import_without_fcntl(root: Path) -> list[str]:
    errs: list[str] = []
    for py in sorted((root / "xcsoa_runtime").rglob("*.py")):
        if py.name == "__main__.py":
            continue
        mod = ".".join(py.relative_to(root).with_suffix("").parts).removesuffix(".__init__")
        try:
            importlib.import_module(mod)
        except ModuleNotFoundError as exc:
            if "fcntl" in str(exc):
                errs.append(f"{mod}:{exc}")
        except Exception:
            pass
    return errs


class TestWindowsCredmanAndDaemonReadiness(unittest.TestCase):
    def test_win32_credman_utf16le_roundtrip_and_factory(self) -> None:
        secret = "sk-xuanwu-测试密钥-!@#%^&*()_+"
        encoded = encode_win32_credential_blob(secret)
        self.assertEqual(encoded, secret.encode("utf-16-le"))
        self.assertEqual(decode_win32_credential_blob(encoded), secret)
        self.assertEqual(decode_win32_credential_blob(b"legacy-utf8-key"), "legacy-utf8-key")

        mock_lib = _MockAdvapi32()
        store = WindowsCredentialManagerStore(advapi32=mock_lib)
        self.assertEqual(store.target_name("feishu_app_secret"), f"{KEYCHAIN_SERVICE}:feishu_app_secret")
        self.assertTrue(store.set_secret("feishu_app_secret", secret))
        self.assertEqual(store.get_secret("feishu_app_secret"), secret)
        self.assertTrue(store.delete_secret("feishu_app_secret"))
        self.assertEqual(store.get_secret("feishu_app_secret"), "")
        self.assertIsInstance(default_credential_store("win32"), WindowsCredentialManagerStore)

    def test_daemon_heartbeat_readiness_gate_rejects_fake_green(self) -> None:
        now = 1_760_000_000_000
        good = {"state": "CONNECTED", "feishu_app_id": "cli_test_fixture_001", "pid": 4321, "heartbeat_ts_ms": now - 3000}
        self.assertTrue(is_daemon_status_healthy(good, expected_app_id="cli_test_fixture_001", expected_pid=4321, now_ms=now))
        self.assertFalse(is_daemon_status_healthy({**good, "state": "STARTING"}, expected_app_id="cli_test_fixture_001", now_ms=now))
        self.assertFalse(is_daemon_status_healthy({**good, "state": "STOPPED"}, expected_app_id="cli_test_fixture_001", now_ms=now))
        self.assertFalse(is_daemon_status_healthy({**good, "heartbeat_ts_ms": now - 25_000}, expected_app_id="cli_test_fixture_001", now_ms=now))
        self.assertFalse(is_daemon_status_healthy({**good, "pid": 9999}, expected_app_id="cli_test_fixture_001", expected_pid=4321, now_ms=now))

        rust_src = (REPO_ROOT / "desktop/src-tauri/src/lib.rs").read_text(encoding="utf-8")
        swift_src = (REPO_ROOT / "desktop/macos_native_host/XuanwuPersonalApp.swift").read_text(encoding="utf-8")
        self.assertIn("wait_for_daemon_connected", rust_src)
        self.assertIn("stop_personal_daemon()", rust_src)
        self.assertIn("CREATE_NO_WINDOW", rust_src)
        self.assertNotIn("cmdkey", rust_src)
        self.assertNotIn("Add-Type", rust_src)
        self.assertIn("waitForDaemonConnected", swift_src)
        self.assertIn("daemonSupervisor.stop()", swift_src)

    def test_zero_unguarded_fcntl_across_xcsoa_runtime(self) -> None:
        bad_ast = _scan_unguarded_fcntl_ast(REPO_ROOT)
        self.assertEqual(bad_ast, [], f"UNGUARDED_FCNTL:{bad_ast}")
        prev_fcntl = sys.modules.get("fcntl")
        sys.modules["fcntl"] = None  # type: ignore[assignment]
        try:
            fcntl_errs = _probe_import_without_fcntl(REPO_ROOT)
        finally:
            if prev_fcntl is None:
                sys.modules.pop("fcntl", None)
            if prev_fcntl is not None:
                sys.modules["fcntl"] = prev_fcntl
        self.assertEqual(fcntl_errs, [], f"FCNTL_IMPORT_ERRORS:{fcntl_errs}")

    def test_solo_daemon_persists_l1_output_shards_recall_and_fault_receipt(self) -> None:
        with tempfile.TemporaryDirectory(prefix="xw_t10_") as td:
            root = Path(td)
            mem_file = root / "PersonVault" / "owner" / "MEMORY.md"
            mem_file.parent.mkdir(parents=True, exist_ok=True)
            mem_file.write_text("# 个人记忆账本\n- [M01|USER_EDIT|2026-12-19] 偏好晨间架构评审\n", encoding="utf-8")

            slots = resolve_dual_model_slots({"preset": "qwen_dashscope"}, api_key="sk-test-demo")
            ctx = {
                "data_root": str(root),
                "feishu_app_id": "cli_test_fixture_001",
                "feishu_app_secret": "sec_test_fixture",
                "model_api_key": "sk-test-demo",
                "dual_slots": slots,
                "embedding_url": "",
            }
            auth = PersonalSoloAuthAdapter(data_root=root)
            auth.vault.ensure_layout()
            ledger = PersonalSoloLedgerStore(root)
            seen_requests: list[dict[str, Any]] = []

            def fake_post(url: str, payload: dict[str, Any], **kwargs: Any) -> tuple[int, dict[str, Any]]:
                _ = (url, kwargs)
                seen_requests.append(payload)
                return 200, {
                    "choices": [{"message": {"content": "已记录晨间架构评审安排。"}}],
                    "usage": {"prompt_tokens": 120, "completion_tokens": 24, "cached_tokens": 96},
                }

            post_json = json.dumps({"zh_cn": {"title": "今日计划", "content": [[{"tag": "text", "text": "安排晨间架构评审"}, {"tag": "img", "image_key": "img_v3_demo"}]]}})
            r1 = _handle_p2p_message(
                ctx,
                auth,
                chat_type="p2p",
                sender_open_id="ou_test_fixture_owner",
                message_id="om_test_001",
                raw_content=post_json,
                msg_type="post",
                ledger=ledger,
                post_fn=fake_post,
                reply_fn=lambda *_: True,
                card_reply_fn=lambda *_: "om_card_t10_1",
                card_patch_fn=lambda *_: True,
            )
            self.assertTrue(r1["ok"])
            self.assertEqual(seen_requests[0]["messages"][0]["content"], PERSONAL_SYSTEM_PREFIX)
            self.assertIn("本地记忆线索", seen_requests[0]["messages"][-1]["content"])

            # Duplicate message_id must be idempotent and never invoke model twice.
            r_dup = _handle_p2p_message(
                ctx,
                auth,
                chat_type="p2p",
                sender_open_id="ou_test_fixture_owner",
                message_id="om_test_001",
                raw_content=post_json,
                msg_type="post",
                ledger=ledger,
                post_fn=fake_post,
                reply_fn=lambda *_: True,
                card_reply_fn=lambda *_: "om_card_t10_1",
                card_patch_fn=lambda *_: True,
            )
            self.assertTrue(r_dup.get("duplicate"))
            self.assertEqual(len(seen_requests), 1)

            # Verify L1 ledger.db, output.sqlite, 64-shard lineage & billing, and card callback.
            with closing(sqlite3.connect(str(root / "ledger.db"))) as conn:
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0], 2)
            with closing(sqlite3.connect(str(root / "output.sqlite"))) as conn:
                self.assertEqual(conn.execute("SELECT cached_tokens FROM outputs").fetchone()[0], 96)
            self.assertTrue(list((root / "R3/Workspace/Shards/lineage_index").glob("shard_*.jsonl")))
            self.assertTrue(list((root / "R3/Workspace/Shards/token_bills").glob("shard_*.jsonl")))
            card_res = handle_card_action(ctx, {"action": {"tag": "button", "value": {"op": "ack"}}}, ledger=ledger)
            self.assertEqual(card_res["toast"]["type"], "success")

            # Model error writes XUANWU_FAULT_RECEIPT_V1.
            def failing_post(*args: Any, **kwargs: Any) -> tuple[int, dict[str, Any]]:
                _ = (args, kwargs)
                raise RuntimeError("SIMULATED_UPSTREAM_503")

            r_err = _handle_p2p_message(
                ctx,
                auth,
                chat_type="p2p",
                sender_open_id="ou_test_fixture_owner",
                message_id="om_test_002",
                raw_content=json.dumps({"text": "触发故障回执"}),
                ledger=ledger,
                post_fn=failing_post,
                reply_fn=lambda *_: True,
                card_reply_fn=lambda *_: "om_card_t10_err",
                card_patch_fn=lambda *_: True,
            )
            self.assertTrue(r_err["ok"])
            receipts = list((root / "logs/fault_receipts").glob("fault_*.json"))
            self.assertEqual(len(receipts), 1)
            self.assertEqual(json.loads(receipts[0].read_text(encoding="utf-8"))["schema"], "XUANWU_FAULT_RECEIPT_V1")

            # Explicit static prefix invariance check.
            req = build_slot_chat_request(ctx, role="DEEP", user_text="继续", history=[{"role": "user", "content": "前序"}])
            self.assertEqual(req["payload"]["messages"][0]["content"], PERSONAL_SYSTEM_PREFIX)


if __name__ == "__main__":
    unittest.main()
