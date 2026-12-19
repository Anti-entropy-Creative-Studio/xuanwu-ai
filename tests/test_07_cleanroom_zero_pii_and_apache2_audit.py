"""Contract Test 07: Cleanroom zero-PII (SHA-256 hash + generic path regex), zero-enterprise-residue,
Apache-2.0, whitepaper/video assets, and zero-elif/zero-else-if audit."""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path
import re
import subprocess
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]

TEXT_EXTS = frozenset({
    ".py", ".js", ".mjs", ".rs", ".swift", ".html", ".css", ".json", ".md", ".toml", ".txt", ".yml", ".yaml", ".ps1"
})

EMOJI_RE = re.compile(r"[\U0001F300-\U0001FAFF\U00002600-\U000027BF\U0001F1E0-\U0001F1FF\U0000FE0F\U0000200D]")
TOKEN_EXTRACT_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|/Users/[A-Za-z0-9._-]+|[A-Za-z0-9_]{6,}|[\u4e00-\u9fff]{4,}")

# SHA-256 digests of forbidden personal identifiers (zero plaintext personal identity in test source).
FORBIDDEN_TOKEN_SHA256: frozenset[str] = frozenset({
    "ca66f34ddb020580eb8b8ab36704b8147e330f9c0cec1b6b1f2009cea2c361ed",
    "0a545e0d01e05493d6064da91a92911ca27cd29845ca70ba15854575ee5c6c66",
    "be45b383adadfe426bd5d07c5262891a6f1605b635b9f596c6905869b4daa547",
    "7c0480b1ab6a9e787825073951d09f72882d5b80fdf97c2ecbf4a71749d077a0",
    "282d7d6d08778c5544774fd2df683e599f40eef504bbac49b71901fc2ce1d2b2",
    "e5d519bfc63218dd0ae194c8dbec5a132132b810fbae1ba0e0740054c5e209c0",
    "86250110c85b4fb30276446b1e1de61e9dbaf4c646f54644f1c1a6909d95a8a9",
    "203c5c0ea0532ba4e30dad0e205e595c39ac2c2cdf238dd13a50edec92984428",
})

FORBIDDEN_CONTENT_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("USER_HOME_PATH", re.compile(r"(?<![A-Za-z]:)/Users/(?!Shared\b)[A-Za-z0-9._-]+")),
    ("PERSONAL_GMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@gmail\.com\b", re.I)),
    ("PROD_CLI_ID", re.compile(r"\bcli_(?!test_fixture_)[0-9a-f]{10,}\b", re.I)),
    ("PROD_OU_ID", re.compile(r"\bou_(?!test_fixture_)[0-9a-f]{12,}\b", re.I)),
    ("PROD_OC_ID", re.compile(r"\boc_(?!test_fixture_)[0-9a-f]{12,}\b", re.I)),
    ("PROD_MEM_ID", re.compile(r"\bmem_(?!test_fixture_)[0-9a-f]{12,}\b", re.I)),
    ("ENTERPRISE_TEAM", re.compile(r"\bstudio_" + r"team\b", re.I)),
    ("ENTERPRISE_BOSS", re.compile(r"\bSTUDIO_" + r"BOSS\b")),
    ("ENTERPRISE_SKILL_VAULT", re.compile(r"StudioSkill" + r"Vault")),
    ("ENTERPRISE_OVERVIEW", re.compile(r"FOUNDER_STUDIO_" + r"OVERVIEW")),
    ("ENTERPRISE_PULSE", re.compile(r"GROUP_PROGRESS_" + r"PULSE")),
    ("ENTERPRISE_MATRIX", re.compile(r"enterprise-member-" + r"matrix")),
    ("ENTERPRISE_MARKER", re.compile(r"XUANWU_ENTERPRISE_" + r"ONLY")),
    ("ENTERPRISE_DATALAKE", re.compile(r"v33_" + r"datalake")),
    ("PRIVATE_STUDIO_DIR", re.compile(r"Anti-Entropy Studio " + r"Data")),
    ("INTERNAL_WORKTREE", re.compile(r"xuanwu-v222-6h-" + r"worktree")),
    ("INTERNAL_RAW_ENUM", re.compile(r"\bREADY_FOR_" + r"FEISHU_CONSOLE\b")),
    ("PRIVATE_DRIVE_LINK", re.compile(r"https://drive\.google\.com/" + r"file/d/")),
)

FORBIDDEN_REL_PATHS: tuple[str, ...] = (
    "m03_registration",
    "xcsoa_ext_overwatch",
    "xcsoa_runtime/business/coordination",
    "portal/modular_src/js/v33_" + "datalake.js",
)

STAGE5_NEW_PY_FILES: tuple[str, ...] = (
    "xcsoa_runtime/platform/platform_paths.py",
    "xcsoa_runtime/platform/file_lock_compat.py",
    "xcsoa_runtime/platform/single_instance_lock.py",
    "xcsoa_runtime/model_provider/embedding_endpoint.py",
    "xcsoa_runtime/model_provider/cloud_route_presets.py",
    "xcsoa_runtime/supervision/bundled_runtime_supervisor.py",
    "xcsoa_runtime/supervision/release_updater.py",
    "xcsoa_runtime/supervision/reinstall_cleaner.py",
    "xcsoa_runtime/auth.py",
    "xcsoa_runtime/auth_personal_solo.py",
    "xcsoa_runtime/legacy_schema.py",
    "xcsoa_runtime/onboarding_config.py",
    "xcsoa_runtime/personal_solo_daemon.py",
    "xcsoa_runtime/personal_solo_router_and_cards.py",
    "portal/save_memory_md_user_edit.py",
    "portal/audit_visual_balance_and_hig.py",
    "desktop/scripts/generate_onboarding_video.py",
    "desktop/scripts/build_personal_desktop_app.py",
    "tests/test_07_cleanroom_zero_pii_and_apache2_audit.py",
    "tests/test_08_keychain_llm_and_feishu_direct_tls.py",
    "tests/test_09_github_hotpatch_overlay_updater.py",
    "tests/test_10_windows_credman_and_daemon_readiness.py",
    "tests/test_11_static_css_glass_video206_and_ipc_parity.py",
    "tests/test_12_upgrade_cleanup_and_overlay_version_guard.py",
    "tests/test_13_auto_fast_deep_router_and_full_kernel_wiring.py",
    "tests/test_14_batch_schedule_clear_and_status_card_convergence.py",
    "tests/test_15_prefix_kv_cache_zero_mutation_across_steps_and_turns.py",
    "tests/test_16_feishu_token_delivery.py",
)

STAGE5_ZERO_ELSE_IF_FILES: tuple[str, ...] = (
    "desktop/macos_native_host/XuanwuPersonalApp.swift",
    "desktop/src-tauri/src/lib.rs",
    "portal/modular_src/js/personal_onboarding_wizard.js",
    "portal/modular_src/js/host_transport.js",
)


def _iter_repo_text_files() -> list[Path]:
    out: list[Path] = []
    for p in sorted(REPO_ROOT.rglob("*")):
        if not p.is_file() or ".git" in p.parts or "__pycache__" in p.parts:
            continue
        if p.suffix.lower() in TEXT_EXTS:
            out.append(p)
    return out


def _sha256_norm(token: str) -> str:
    return hashlib.sha256(token.strip().lower().encode("utf-8")).hexdigest()


def _find_hashed_pii_hits(text: str) -> list[str]:
    hits: list[str] = []
    for m in TOKEN_EXTRACT_RE.finditer(text):
        digest = _sha256_norm(m.group(0))
        if digest in FORBIDDEN_TOKEN_SHA256:
            hits.append(digest[:12])
    return hits


def _count_py_elif(path: Path) -> int:
    src = path.read_text(encoding="utf-8")
    tree = ast.parse(src)
    lines = src.splitlines()
    count = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.If) and len(node.orelse) == 1 and isinstance(node.orelse[0], ast.If):
            if lines[node.orelse[0].lineno - 1].lstrip().startswith("elif"):
                count += 1
    return count


class TestCleanroomZeroPiiAndApache2Audit(unittest.TestCase):
    def test_legal_whitepaper_video_and_forbidden_paths(self) -> None:
        for req in ("LICENSE", "LICENSE-ASSETS", "NOTICE", "THIRD_PARTY_NOTICES.txt", "README.md"):
            req_path = REPO_ROOT / req
            self.assertTrue(req_path.is_file() and req_path.stat().st_size > 200, f"MISSING_OR_EMPTY:{req}")
        lic_txt = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
        assets_txt = (REPO_ROOT / "LICENSE-ASSETS").read_text(encoding="utf-8")
        notice_txt = (REPO_ROOT / "NOTICE").read_text(encoding="utf-8")
        self.assertIn("Apache License", lic_txt)
        self.assertIn("LICENSE-ASSETS", lic_txt)
        self.assertIn("All Rights Reserved", assets_txt)
        self.assertIn("LICENSE-ASSETS", notice_txt)
        for bad in FORBIDDEN_REL_PATHS:
            self.assertFalse((REPO_ROOT / bad).exists(), f"FORBIDDEN_PATH:{bad}")
        self.assertEqual(list(REPO_ROOT.rglob("*.gguf")), [])
        test_files = sorted((REPO_ROOT / "tests").glob("test_*.py"))
        self.assertEqual(len(test_files), 16)
        wp_pdf = REPO_ROOT / "docs/whitepaper/玄武_AI_技术白皮书_公开脱敏版_v1.1_final.pdf"
        self.assertTrue(wp_pdf.is_file() and wp_pdf.stat().st_size > 100_000)
        svgs = sorted((REPO_ROOT / "docs/whitepaper").glob("*.svg"))
        self.assertEqual(len(svgs), 5)
        mp4 = REPO_ROOT / "desktop/onboarding_assets/feishu_bot_setup.mp4"
        poster = REPO_ROOT / "desktop/onboarding_assets/onboarding_poster.png"
        self.assertTrue(mp4.is_file() and 1_000_000 < mp4.stat().st_size < 26_214_400)
        self.assertTrue(poster.is_file() and poster.stat().st_size > 50_000)

    def test_zero_pii_and_zero_enterprise_markers(self) -> None:
        leaks: list[str] = []
        for p in _iter_repo_text_files():
            txt = p.read_text(encoding="utf-8", errors="ignore")
            rel = p.relative_to(REPO_ROOT).as_posix()
            for label, rx in FORBIDDEN_CONTENT_RULES:
                if rx.search(txt):
                    leaks.append(f"{rel}:{label}")
            for h in _find_hashed_pii_hits(txt):
                leaks.append(f"{rel}:HASH_PII_{h}")
        self.assertEqual(leaks, [], f"LEAKS_FOUND:{leaks[:10]}")

    def test_zero_elif_and_zero_emoji_in_stage5_modules(self) -> None:
        for rel in STAGE5_NEW_PY_FILES:
            p = REPO_ROOT / rel
            self.assertEqual(_count_py_elif(p), 0, f"ELIF_IN:{rel}")
            src = p.read_text(encoding="utf-8")
            self.assertIsNone(EMOJI_RE.search(src), f"EMOJI_IN:{rel}")
            self.assertNotIn("\u60a8", src, f"HONORIFIC_IN:{rel}")
        for rel in STAGE5_ZERO_ELSE_IF_FILES:
            p = REPO_ROOT / rel
            src = p.read_text(encoding="utf-8")
            self.assertIsNone(re.search(r"\belse\s+if\b", src), f"ELSE_IF_IN:{rel}")
            self.assertIsNone(EMOJI_RE.search(src), f"EMOJI_IN:{rel}")
            self.assertNotIn("\u60a8", src, f"HONORIFIC_IN:{rel}")

    def test_git_history_zero_sensitive_bytes_when_initialized(self) -> None:
        if not (REPO_ROOT / ".git").is_dir():
            return
        tracked = subprocess.check_output(["git", "-C", str(REPO_ROOT), "ls-files"], text=True).splitlines()
        self.assertFalse(any(f.endswith(".gguf") for f in tracked))
        log_out = subprocess.check_output(
            ["git", "-C", str(REPO_ROOT), "log", "--all", "--format=%H %s %an %ae"],
            text=True,
        )
        self.assertEqual(_find_hashed_pii_hits(log_out), [])
        home_re = re.compile(r"(?<![A-Za-z]:)/Users/(?!Shared\b)[A-Za-z0-9._-]+")
        grep_res = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "grep", "-n", "-E", r"/Users/[A-Za-z0-9._-]+"],
            capture_output=True,
            text=True,
        )
        bad_lines = [ln for ln in grep_res.stdout.splitlines() if home_re.search(ln)]
        self.assertEqual(bad_lines, [], f"GIT_HOME_PATH_HITS:{bad_lines[:5]}")


if __name__ == "__main__":
    unittest.main()
