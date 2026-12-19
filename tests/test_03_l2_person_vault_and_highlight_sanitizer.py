"""Contract Test 03: Single-owner PersonVault, MEMORY.md atomic write, 5-facet LTM, and wire sanitizer."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from xcsoa_runtime.auth_personal_solo import PersonalSoloAuthAdapter
from xcsoa_runtime.memory.person_vault_ltm import FACET_NAMES, PersonVaultLTM
from xcsoa_runtime.workspace.wire_payload_sanitizer import (
    desensitize_wire_text_for_human_surface,
    is_raw_feishu_wire_payload,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
WRITER_SCRIPT = REPO_ROOT / "portal" / "save_memory_md_user_edit.py"


class TestPersonVaultAndWireSanitizer(unittest.TestCase):
    def test_single_owner_vault_and_atomic_memory_md_write(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            auth = PersonalSoloAuthAdapter(data_root=root, owner_open_id="ou_test_fixture_01")
            layout = auth.vault.ensure_layout()
            mm = layout["memory_md"]
            mm.write_text(
                "# 个人记忆账本 (MEMORY.md｜owner)\n\n"
                "## 核心锁定偏好 (USER_EDIT)\n"
                "- [M01|USER_EDIT|2026-12-19] [偏好] 初始偏好\n\n"
                "## 动态习得记忆 (AGENT_CURATED)\n"
                "- [A01|AGENT_CURATED|2026-12-18] 必须原样保留的策展记忆\n",
                encoding="utf-8",
            )

            env = dict(os.environ)
            env["XUANWU_DATA_DIR"] = str(root)
            env["XUANWU_EDITION"] = "personal_solo"
            env["PYTHONUTF8"] = "1"
            payload = {
                "scope": "work",
                "entries": [
                    {"tag": "偏好", "text": "极简清晰<|im_end|>img_v3_0123456789abcdef", "date": "2026-12-19"},
                ],
            }
            res = subprocess.run(
                [sys.executable, "-B", str(WRITER_SCRIPT)],
                input=json.dumps(payload, ensure_ascii=False),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=15,
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr + res.stdout)
            out = json.loads(res.stdout)
            self.assertTrue(out["ok"])
            self.assertEqual(out["vault_id"], "owner")
            after = mm.read_text(encoding="utf-8")
            self.assertIn("极简清晰", after)
            self.assertNotIn("<|im_end|>", after)
            self.assertNotIn("img_v3_", after)
            self.assertIn("必须原样保留的策展记忆", after)

    def test_five_facet_ltm_and_wire_sanitizer(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ltm = PersonVaultLTM(workspace_root=Path(td))
            base = ltm.ensure_initialized("owner")
            self.assertTrue((base / "personal.md").is_file())
            for fname in FACET_NAMES:
                self.assertTrue((base / "facets" / f"{fname}.md").is_file())

        raw_img = '{"image_key":"img_v3_02ab1234567890"}'
        self.assertTrue(is_raw_feishu_wire_payload(raw_img))
        clean_img = desensitize_wire_text_for_human_surface(raw_img)
        self.assertNotIn("image_key", clean_img)
        self.assertNotIn("img_v3_", clean_img)

        raw_post = '{"title":"","content":[[{"tag":"text","text":"看看这张图"},{"tag":"img","image_key":"img_v3_02ab1234567890"}]]}'
        clean_post = desensitize_wire_text_for_human_surface(raw_post)
        self.assertIn("看看这张图", clean_post)
        self.assertNotIn("img_v3_", clean_post)


if __name__ == "__main__":
    unittest.main()
