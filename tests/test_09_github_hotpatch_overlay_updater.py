"""Contract Test 09: GitHub hotpatch user-space overlay updater (WP-UPDATER-5).

Covers:
1. Stable & Canary (prerelease) version comparison, custom github_repo, requires_shell_installer.
2. SHA-256 verification mismatch rejection & zip path traversal rejection.
3. Offline hotpatch apply to `releases/<tag>/`, SQLite WAL checkpoint, atomic `active_release.json`
   switch, and 0-byte preservation of user PersonVault/MEMORY.md, onboarding_config.json, and SQLite.
4. 15s health probe failure -> automatic `ROLLED_BACK` to `previous_release.json`.
5. Explicit one-click `rollback()` back to previous tag or factory `builtin` baseline.
"""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
import zipfile

from xcsoa_runtime.supervision.release_updater import (
    DEFAULT_GITHUB_REPO,
    HOTPATCH_ASSET_NAME,
    PersonalOverlayManager,
)


def _make_hotpatch_zip(
    *,
    tag: str,
    html_body: str = "<!doctype html><title>v1.0.1</title>",
    daemon_body: str = "# hotpatched daemon\n",
    evil_member: str = "",
) -> tuple[bytes, str]:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("www/index.html", html_body)
        zf.writestr("xcsoa_runtime/personal_solo_daemon.py", daemon_body)
        zf.writestr("release_manifest.json", json.dumps({"tag_name": tag, "requires_shell_installer": False}))
        if evil_member:
            zf.writestr(evil_member, "traversal")
    raw = buf.getvalue()
    return raw, hashlib.sha256(raw).hexdigest()


class TestGithubHotpatchOverlayUpdater(unittest.TestCase):
    def test_check_stable_canary_custom_repo_and_shell_installer_flag(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mgr = PersonalOverlayManager(root, builtin_version="1.0.0-personal-solo")
            self.assertEqual(mgr.github_repo, DEFAULT_GITHUB_REPO)

            stable_doc = {
                "tag_name": "v1.0.1-personal-solo",
                "body": "Hotfix Feishu WS ping",
                "assets": [
                    {
                        "name": HOTPATCH_ASSET_NAME,
                        "browser_download_url": "https://example.invalid/hotpatch.zip",
                        "digest": "sha256:abcdef0123456789",
                    }
                ],
            }
            res_stable = mgr.check(channel="stable", github_repo="demo-org/xuanwu-fork", release_manifest=stable_doc)
            self.assertTrue(res_stable["ok"])
            self.assertTrue(res_stable["update_available"])
            self.assertTrue(res_stable["fast_path_eligible"])
            self.assertEqual(res_stable["github_repo"], "demo-org/xuanwu-fork")
            self.assertEqual(res_stable["archive_url"], "https://example.invalid/hotpatch.zip")
            self.assertEqual(res_stable["archive_sha256"], "abcdef0123456789")

            canary_doc = {"tag_name": "v1.0.1-beta.1", "prerelease": True, "archive_url": "https://example.invalid/c.zip"}
            res_canary = mgr.check(channel="canary", release_manifest=canary_doc)
            self.assertTrue(res_canary["ok"])
            self.assertTrue(res_canary["update_available"])
            self.assertEqual(res_canary["channel"], "canary")

            shell_doc = {"tag_name": "v2.0.0", "requires_shell_installer": True, "html_url": "https://example.invalid/v2"}
            res_shell = mgr.check(channel="stable", release_manifest=shell_doc)
            self.assertTrue(res_shell["requires_shell_installer"])
            self.assertFalse(res_shell["fast_path_eligible"])

    def test_apply_hotpatch_preserves_user_data_and_supports_one_click_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault_md = root / "PersonVault/owner/MEMORY.md"
            vault_md.parent.mkdir(parents=True, exist_ok=True)
            vault_md.write_text("# Owner Memory\n- Keep intact 100%\n", encoding="utf-8")
            vault_sha_before = hashlib.sha256(vault_md.read_bytes()).hexdigest()

            cfg_json = root / "config/onboarding_config.json"
            cfg_json.parent.mkdir(parents=True, exist_ok=True)
            cfg_json.write_text(json.dumps({"preset": "qwen_dashscope", "feishu_app_id": "cli_test_fixture_09"}), encoding="utf-8")
            cfg_sha_before = hashlib.sha256(cfg_json.read_bytes()).hexdigest()

            db_path = root / "R3/Workspace/M11_OUTBOX.sqlite"
            db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(db_path))
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, body TEXT)")
            conn.execute("INSERT INTO t(body) VALUES ('user-ledger-row')")
            conn.commit()
            conn.close()

            raw_zip, zip_sha = _make_hotpatch_zip(tag="v1.0.1-beta.1", html_body="<!doctype html><title>Hotpatch 1.0.1</title>")
            mgr = PersonalOverlayManager(root, builtin_version="1.0.0-personal-solo")
            applied = mgr.apply_fast(
                tag="v1.0.1-beta.1",
                archive_bytes=raw_zip,
                expected_sha256=zip_sha,
                channel="canary",
            )
            self.assertTrue(applied["ok"], applied)
            self.assertEqual(applied["status"], "ACTIVATED")
            self.assertEqual(applied["active_tag"], "v1.0.1-beta.1")
            self.assertEqual(applied["previous_tag"], "builtin")
            self.assertTrue((root / "releases/v1.0.1-beta.1/www/index.html").is_file())
            self.assertTrue((root / "releases/v1.0.1-beta.1/xcsoa_runtime/personal_solo_daemon.py").is_file())
            self.assertEqual(mgr.active_pointer()["tag"], "v1.0.1-beta.1")

            # Verify 0-byte touch on user memory, onboarding config, and SQLite ledger row.
            self.assertEqual(hashlib.sha256(vault_md.read_bytes()).hexdigest(), vault_sha_before)
            self.assertEqual(hashlib.sha256(cfg_json.read_bytes()).hexdigest(), cfg_sha_before)
            conn2 = sqlite3.connect(str(db_path))
            rows = conn2.execute("SELECT body FROM t").fetchall()
            conn2.close()
            self.assertEqual(rows, [("user-ledger-row",)])

            # One-click rollback returns cleanly to factory builtin baseline.
            rb = mgr.rollback()
            self.assertTrue(rb["ok"])
            self.assertEqual(rb["status"], "ROLLED_BACK")
            self.assertEqual(rb["active_tag"], "builtin")
            self.assertEqual(mgr.active_pointer(), {})
            self.assertEqual(hashlib.sha256(vault_md.read_bytes()).hexdigest(), vault_sha_before)

    def test_rejects_bad_sha256_path_traversal_and_auto_rolls_back_on_unhealthy_probe(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mgr = PersonalOverlayManager(root, builtin_version="1.0.0-personal-solo")

            raw_good, good_sha = _make_hotpatch_zip(tag="v1.0.1")
            bad_sha_res = mgr.apply_fast(tag="v1.0.1", archive_bytes=raw_good, expected_sha256="0" * 64)
            self.assertFalse(bad_sha_res["ok"])
            self.assertIn("UPDATE_SHA256_MISMATCH", bad_sha_res["reason"])

            raw_evil, evil_sha = _make_hotpatch_zip(tag="v1.0.2", evil_member="../../escape.txt")
            evil_res = mgr.apply_fast(tag="v1.0.2", archive_bytes=raw_evil, expected_sha256=evil_sha)
            self.assertFalse(evil_res["ok"])
            self.assertIn("ARCHIVE_PATH_TRAVERSAL", evil_res["reason"])

            # Health probe failure triggers automatic ROLLED_BACK to builtin.
            unhealthy_res = mgr.apply_fast(
                tag="v1.0.3",
                archive_bytes=raw_good,
                expected_sha256=good_sha,
                health_check_fn=lambda _: False,
                health_timeout_s=0.05,
                poll_interval_s=0.01,
            )
            self.assertFalse(unhealthy_res["ok"])
            self.assertEqual(unhealthy_res["status"], "ROLLED_BACK")
            self.assertEqual(unhealthy_res["active_tag"], "builtin")
            self.assertEqual(mgr.active_pointer(), {})


if __name__ == "__main__":
    unittest.main()
