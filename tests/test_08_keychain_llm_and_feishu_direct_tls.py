"""Contract Test 08: Keychain secret injection, Qwen 1:1 FAST/DEEP dual-model auto-binding,
messages[0] 0-byte prefix drift, direct *.feishu.cn NO_PROXY, truststore CA, and real handshake guard."""

from __future__ import annotations

import hashlib
import tempfile
import types
import unittest

from xcsoa_runtime.model_provider.cloud_route_presets import (
    CLOUD_PROVIDER_PRESETS,
    DEFAULT_DASHSCOPE_BASE_URL,
    DEFAULT_DASHSCOPE_DEEP_MODEL,
    DEFAULT_DASHSCOPE_FAST_MODEL,
)
from xcsoa_runtime.onboarding_config import (
    MODEL_PRESETS,
    InMemoryCredentialStore,
    OnboardingStateManager,
    resolve_dual_model_slots,
)
from xcsoa_runtime.personal_solo_daemon import (
    FEISHU_DIRECT_NO_PROXY_ENTRIES,
    PERSONAL_SYSTEM_PREFIX,
    apply_direct_feishu_no_proxy,
    build_slot_chat_request,
    inject_system_truststore,
    load_daemon_runtime_context,
    probe_feishu_ws_endpoint,
)
from xcsoa_runtime.platform.platform_paths import XuanwuPlatformPaths


class TestKeychainLlmAndFeishuDirectTls(unittest.TestCase):
    def test_qwen_dashscope_single_keychain_key_binds_fast_and_deep_with_zero_prefix_drift(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            paths = XuanwuPlatformPaths(edition="personal_solo", env={"XUANWU_DATA_DIR": td})
            creds = InMemoryCredentialStore()
            mgr = OnboardingStateManager(paths=paths, credentials=creds)

            saved = mgr.save_config(
                preset="qwen_dashscope",
                model_api_key="sk-dashscope-demo-key-777",
                feishu_app_id="cli_test_fixture_08",
                feishu_app_secret="sec-feishu-demo-888",
            )
            self.assertEqual(saved["model_base_url"], DEFAULT_DASHSCOPE_BASE_URL)
            self.assertEqual(saved["fast_model_name"], "qwen4-35b-a3b")
            self.assertEqual(saved["deep_model_name"], "qwen3.8-flash")
            self.assertIn("qwen4-max", saved["supported_models"])
            self.assertIn("qwen4-max", CLOUD_PROVIDER_PRESETS["qwen_dashscope"].supported_models)
            self.assertEqual(DEFAULT_DASHSCOPE_FAST_MODEL, "qwen4-35b-a3b")
            self.assertEqual(DEFAULT_DASHSCOPE_DEEP_MODEL, "qwen3.8-flash")

            disk_raw = mgr.config_path().read_text(encoding="utf-8")
            self.assertNotIn("sk-dashscope-demo-key-777", disk_raw)
            self.assertNotIn("sec-feishu-demo-888", disk_raw)

            ctx = load_daemon_runtime_context(paths=paths, credentials=creds)
            self.assertEqual(ctx["model_api_key"], "sk-dashscope-demo-key-777")
            self.assertEqual(ctx["feishu_app_secret"], "sec-feishu-demo-888")
            self.assertEqual(ctx["dual_slots"]["FAST"]["model"], "qwen4-35b-a3b")
            self.assertEqual(ctx["dual_slots"]["DEEP"]["model"], "qwen3.8-flash")
            self.assertTrue(ctx["dual_slots"]["shared_api_key_configured"])

            prefix_sha = hashlib.sha256(PERSONAL_SYSTEM_PREFIX.encode("utf-8")).hexdigest()
            fast_req = build_slot_chat_request(ctx, role="FAST", user_text="你好")
            deep_req = build_slot_chat_request(ctx, role="DEEP", user_text="复盘本周进展")

            self.assertEqual(fast_req["payload"]["model"], "qwen4-35b-a3b")
            self.assertEqual(deep_req["payload"]["model"], "qwen3.8-flash")
            self.assertIs(fast_req["payload"]["enable_thinking"], False)
            self.assertIs(deep_req["payload"]["enable_thinking"], True)
            self.assertEqual(fast_req["headers"]["Authorization"], "Bearer sk-dashscope-demo-key-777")
            self.assertEqual(deep_req["headers"]["Authorization"], "Bearer sk-dashscope-demo-key-777")
            self.assertEqual(
                hashlib.sha256(fast_req["payload"]["messages"][0]["content"].encode("utf-8")).hexdigest(),
                prefix_sha,
            )
            self.assertEqual(
                hashlib.sha256(deep_req["payload"]["messages"][0]["content"].encode("utf-8")).hexdigest(),
                prefix_sha,
            )

    def test_local_presets_and_single_model_fallback(self) -> None:
        self.assertEqual(MODEL_PRESETS["local_omlx"]["fast_model"], "Qwen4-35B-A3B-oQ4e-mtp")
        self.assertEqual(MODEL_PRESETS["local_omlx"]["deep_model"], "Qwen3.8-Flash-Next-oQ4e-mtp")
        self.assertEqual(MODEL_PRESETS["local_ollama"]["fast_model"], "qwen3:14b")
        self.assertEqual(MODEL_PRESETS["local_ollama"]["deep_model"], "qwen3:32b")
        fallback_slots = resolve_dual_model_slots(
            {"preset": "cloud_openai_compat", "model_name": "custom-solo-model"},
            api_key="sk-demo",
        )
        self.assertEqual(fallback_slots["FAST"]["model"], "custom-solo-model")
        self.assertEqual(fallback_slots["DEEP"]["model"], "custom-solo-model")

    def test_feishu_direct_no_proxy_and_truststore_injection(self) -> None:
        fake_env = {
            "HTTP_PROXY": "http://127.0.0.1:7890",
            "HTTPS_PROXY": "http://127.0.0.1:7890",
            "NO_PROXY": "corp.internal",
        }
        joined = apply_direct_feishu_no_proxy(fake_env, strip_proxy=True)
        self.assertNotIn("HTTP_PROXY", fake_env)
        self.assertNotIn("HTTPS_PROXY", fake_env)
        for entry in FEISHU_DIRECT_NO_PROXY_ENTRIES:
            self.assertIn(entry, joined)
        self.assertIn("corp.internal", fake_env["no_proxy"])

        called = {"count": 0}
        fake_mod = types.SimpleNamespace(inject_into_ssl=lambda: called.__setitem__("count", called["count"] + 1))
        ok_res = inject_system_truststore(importer=lambda _: fake_mod)
        self.assertTrue(ok_res["ok"])
        self.assertEqual(ok_res["backend"], "truststore")
        self.assertEqual(called["count"], 1)

        def _missing(_: str) -> object:
            raise ImportError("no truststore")

        fb_res = inject_system_truststore(importer=_missing)
        self.assertFalse(fb_res["ok"])
        self.assertEqual(fb_res["backend"], "stdlib_ssl")

    def test_feishu_handshake_rejects_invalid_credentials_and_accepts_real_wss(self) -> None:
        missing = probe_feishu_ws_endpoint("", "")
        self.assertFalse(missing["ok"])
        self.assertNotIn("READY_FOR_" + "FEISHU_CONSOLE", str(missing))

        bad_res = probe_feishu_ws_endpoint(
            "cli_test_fixture_bad",
            "bad-secret",
            post_fn=lambda url, body, headers=None, timeout_s=10.0: (200, {"code": 10003, "msg": "invalid app_secret"}),
        )
        self.assertFalse(bad_res["ok"])
        self.assertEqual(bad_res["code"], 10003)
        self.assertIn("invalid app_secret", bad_res["message"])

        good_res = probe_feishu_ws_endpoint(
            "cli_test_fixture_good",
            "good-secret",
            post_fn=lambda url, body, headers=None, timeout_s=10.0: (
                200,
                {"code": 0, "data": {"URL": "wss://msg-frontier.feishu.cn/ws/v2?ticket=demo"}},
            ),
        )
        self.assertTrue(good_res["ok"])
        self.assertTrue(good_res["ws_url"].startswith("wss://"))


if __name__ == "__main__":
    unittest.main()
