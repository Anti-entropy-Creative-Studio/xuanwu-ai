"""Contract Test 12: Overlay Version Guard, v1.0.0 false-positive onboarding self-heal,
reinstall_cleaner reset-keep-ledger ledger preservation, and Windows NSIS installer hooks."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from xcsoa_runtime.onboarding_config import InMemoryCredentialStore
from xcsoa_runtime.supervision.reinstall_cleaner import (
    BUILTIN_APP_VERSION,
    heal_false_positive_onboarding,
    is_overlay_stale,
    quarantine_overlay_if_stale,
    run_cleanup_mode,
)


def _sha256_bytes(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class TestUpgradeCleanupAndOverlayVersionGuard(unittest.TestCase):
    def test_overlay_version_guard_blocks_stale_downgrade(self) -> None:
        self.assertTrue(is_overlay_stale("v1.0.0-personal-solo", "1.0.1"))
        self.assertTrue(is_overlay_stale("v1.0.1-personal-solo", "1.0.1"))
        self.assertFalse(is_overlay_stale("v1.0.2-personal-solo", "1.0.1"))
        self.assertFalse(is_overlay_stale("v1.1.0-personal-solo", "1.0.1"))

        with tempfile.TemporaryDirectory(prefix="xw_t12_ov_") as td:
            root = Path(td)
            rel_dir = root / "releases"
            old_dir = rel_dir / "v1.0.0-personal-solo"
            old_dir.mkdir(parents=True)
            (old_dir / "www").mkdir()
            (old_dir / "www" / "index.html").write_text("<html>old</html>", encoding="utf-8")
            ptr = rel_dir / "active_release.json"
            ptr.write_text(json.dumps({"active_tag": "v1.0.0-personal-solo", "www_dir": str(old_dir / "www")}), encoding="utf-8")

            res = quarantine_overlay_if_stale(root, BUILTIN_APP_VERSION)
            self.assertTrue(res["quarantined"])
            self.assertFalse(ptr.exists())
            self.assertTrue(Path(res["pointer_backup"]).is_file())

            # Newer overlay v1.0.2 must NOT be quarantined.
            ptr.write_text(json.dumps({"active_tag": "v1.0.2-personal-solo"}), encoding="utf-8")
            res_new = quarantine_overlay_if_stale(root, BUILTIN_APP_VERSION)
            self.assertFalse(res_new["quarantined"])
            self.assertTrue(ptr.is_file())

    def test_v100_false_positive_onboarding_heals_and_preserves_app_id(self) -> None:
        with tempfile.TemporaryDirectory(prefix="xw_t12_heal_") as td:
            root = Path(td)
            cfg_dir = root / "config"
            cfg_dir.mkdir(parents=True)
            (cfg_dir / "onboarding_config.json").write_text(
                json.dumps({"preset": "qwen_dashscope", "feishu_app_id": "cli_test_fixture_keep"}),
                encoding="utf-8",
            )
            marker = cfg_dir / "onboarding_completed.json"
            marker.write_text(json.dumps({"completed": True}), encoding="utf-8")

            empty_store = InMemoryCredentialStore()
            res = heal_false_positive_onboarding(root, empty_store)
            self.assertTrue(res["healed"])
            self.assertEqual(res["preserved_feishu_app_id"], "cli_test_fixture_keep")
            self.assertFalse(marker.exists())
            self.assertTrue((cfg_dir / "onboarding_completed.v1_0_0_invalid.bak").is_file())
            self.assertTrue((cfg_dir / "onboarding_config.json").is_file())

            # When valid credentials exist, marker stays untouched.
            marker.write_text(json.dumps({"completed": True}), encoding="utf-8")
            valid_store = InMemoryCredentialStore()
            valid_store.set_secret("model_api_key", "sk-valid-key")
            valid_store.set_secret("feishu_app_secret", "sec-valid-feishu")
            res_ok = heal_false_positive_onboarding(root, valid_store)
            self.assertFalse(res_ok["healed"])
            self.assertTrue(marker.is_file())

    def test_reset_keep_ledger_preserves_user_assets_byte_for_byte(self) -> None:
        with tempfile.TemporaryDirectory(prefix="xw_t12_reset_") as td:
            root = Path(td)
            (root / "locks").mkdir(parents=True)
            (root / "locks" / "stale.lock").write_text("stale", encoding="utf-8")
            (root / "releases").mkdir(parents=True)
            (root / "releases" / "active_release.json").write_text(json.dumps({"active_tag": "v1.0.2"}), encoding="utf-8")
            (root / "config").mkdir(parents=True)
            (root / "config" / "onboarding_completed.json").write_text(json.dumps({"completed": True}), encoding="utf-8")
            cache_dir = root / "webview_cache"
            cache_dir.mkdir(parents=True)
            (cache_dir / "old_css.cache").write_bytes(b"stale-cache")

            ledger_db = root / "ledger.db"
            output_db = root / "output.sqlite"
            mem_md = root / "PersonVault" / "owner" / "MEMORY.md"
            mem_md.parent.mkdir(parents=True, exist_ok=True)
            ledger_db.write_bytes(b"SQLite-ledger-payload-preserved-100pct")
            output_db.write_bytes(b"SQLite-output-payload-preserved-100pct")
            mem_md.write_text("# 个人记忆账本\n- [M01|USER_EDIT|2026-12-19] 绝不丢失记忆\n", encoding="utf-8")

            before = (_sha256_bytes(ledger_db), _sha256_bytes(output_db), _sha256_bytes(mem_md))
            out = run_cleanup_mode(
                "reset-keep-ledger",
                root,
                store=InMemoryCredentialStore(),
                webview_cache_dirs=[cache_dir],
            )
            self.assertTrue(out["ok"])
            self.assertEqual(list((root / "locks").iterdir()), [])
            self.assertFalse((root / "releases" / "active_release.json").exists())
            self.assertEqual(list(cache_dir.iterdir()), [])
            self.assertFalse((root / "config" / "onboarding_completed.json").exists())

            after = (_sha256_bytes(ledger_db), _sha256_bytes(output_db), _sha256_bytes(mem_md))
            self.assertEqual(before, after)

    def test_windows_nsis_installer_hooks_wired(self) -> None:
        hooks = REPO_ROOT / "packaging/windows_nsis/installer_hooks.nsi"
        self.assertTrue(hooks.is_file())
        txt = hooks.read_text(encoding="utf-8")
        self.assertIn("NSIS_HOOK_PREINSTALL", txt)
        self.assertIn("NSIS_HOOK_PREUNINSTALL", txt)
        self.assertIn("EBWebView", txt)
        win_cfg = json.loads((REPO_ROOT / "packaging/windows_nsis/tauri.windows.conf.json").read_text(encoding="utf-8"))
        self.assertEqual(win_cfg["bundle"]["windows"]["nsis"]["installerHooks"], "../../packaging/windows_nsis/installer_hooks.nsi")


if __name__ == "__main__":
    unittest.main()
