"""Contract Test 06: Onboarding config persistence, Keychain interface, Feishu JSON, and 4-step self-check."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from xcsoa_runtime.onboarding_config import (
    FEISHU_MINIMAL_SCOPES,
    InMemoryCredentialStore,
    OnboardingStateManager,
    build_feishu_minimal_permissions_json,
)
from xcsoa_runtime.platform.platform_paths import XuanwuPlatformPaths


class TestOnboardingConfigAndSelfCheck(unittest.TestCase):
    def test_feishu_minimal_permissions_json(self) -> None:
        raw = build_feishu_minimal_permissions_json()
        parsed = json.loads(raw)
        self.assertEqual(parsed["scopes"]["tenant"], list(FEISHU_MINIMAL_SCOPES))
        self.assertEqual(
            set(parsed["scopes"]["tenant"]),
            {"im:message", "im:message.p2p_msg:readonly", "im:message:send_as_bot", "im:message:update", "im:resource"},
        )

    def test_save_config_masks_secrets_and_runs_selfcheck(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            paths = XuanwuPlatformPaths(edition="personal_solo", env={"XUANWU_DATA_DIR": td})
            creds = InMemoryCredentialStore()
            mgr = OnboardingStateManager(paths=paths, credentials=creds)

            saved = mgr.save_config(
                preset="cloud_openai_compat",
                model_base_url="https://api.example.invalid/v1",
                model_name="demo-model",
                model_api_key="sk-test-secret-value-999",
                feishu_app_id="cli_test_fixture_01",
                feishu_app_secret="sec-feishu-value-888",
                embedding_port=11234,
            )
            disk_text = mgr.config_path().read_text(encoding="utf-8")
            self.assertNotIn("sk-test-secret-value-999", disk_text)
            self.assertNotIn("sec-feishu-value-888", disk_text)
            self.assertEqual(creds.get_secret("model_api_key"), "sk-test-secret-value-999")
            self.assertEqual(creds.get_secret("feishu_app_secret"), "sec-feishu-value-888")
            self.assertEqual(saved["embedding_port"], 11234)

            report = mgr.run_four_step_selfcheck(
                embedding_probe=lambda c: {"ok": True, "dim": 768, "endpoint": c.url},
                model_probe=lambda url, key: {"ok": bool(url and key), "status": 200},
                feishu_probe=lambda aid, sec: {"ok": bool(aid and sec), "ws": "CONNECTED"},
            )
            self.assertTrue(report["ok"])
            self.assertTrue(mgr.completed_path().is_file())


if __name__ == "__main__":
    unittest.main()
