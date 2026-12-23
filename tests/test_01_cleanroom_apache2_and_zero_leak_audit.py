"""E2E Proof 01: Apache-2.0 boundaries, zero enterprise/PII leaks (incl. tests/), and clean git tree."""
from __future__ import annotations

import ast
from pathlib import Path
import re
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
SKIP_DIRS = frozenset({".git", "__pycache__", "target", "node_modules"})
TEXT_SUFFIXES = frozenset({".py", ".rs", ".js", ".mjs", ".css", ".html", ".json", ".toml", ".md", ".txt", ".yml", ".yaml"})
ENTERPRISE_IMPORT_PREFIXES = ("m03_registration", "enterprise_" + "governance", "xcsoa_ext_overwatch", "studio_governance")
LEAK_RULES = (
    ("FEISHU_OPEN_ID", re.compile(r"\bou_" + r"[0-9a-f]{16,}\b", re.IGNORECASE)),
    ("FEISHU_CHAT_ID", re.compile(r"\boc_" + r"[0-9a-f]{16,}\b", re.IGNORECASE)),
    ("FEISHU_APP_ID", re.compile(r"\bcli_" + r"[0-9a-f]{12,}\b", re.IGNORECASE)),
    ("LOCAL_USER_PATH", re.compile(r"/Us" + r"ers/[A-Za-z0-9._-]+/")),
    ("ENTERPRISE_TEAM", re.compile(r"\bstudio_" + r"team\b", re.IGNORECASE)),
    ("ENTERPRISE_OVERVIEW", re.compile(r"FOUNDER_STUDIO_" + r"OVERVIEW")),
    ("ENTERPRISE_PULSE", re.compile(r"GROUP_PROGRESS_" + r"PULSE")),
    ("ENTERPRISE_MATRIX_SLOT", re.compile(r"SLOT_ENTERPRISE_MEMBER_" + r"MATRIX")),
    ("ENTERPRISE_BOSS", re.compile(r"\bSTUDIO_" + r"BOSS\b")),
    ("ENTERPRISE_SKILL_VAULT", re.compile(r"StudioSkill" + r"Vault")),
    ("ENTERPRISE_GOV_DIR", re.compile(r"enterprise_" + r"governance")),
    ("ENTERPRISE_STRIP_TAG", re.compile(r"XUANWU_ENTERPRISE_" + r"ONLY")),
)


class Test01CleanroomApache2AndZeroLeakAudit(unittest.TestCase):
    def test_license_boundaries_and_clean_tree_hygiene(self) -> None:
        for req in ("LICENSE", "NOTICE", "ASSET_PROPRIETARY_LICENSE.md", "README.md"):
            self.assertTrue((REPO_ROOT / req).is_file(), f"Missing {req}")
        self.assertIn("Apache License", (REPO_ROOT / "LICENSE").read_text(encoding="utf-8"))
        for forbidden_dir in ("m03_registration", "enterprise_" + "governance", "xcsoa_ext_overwatch"):
            self.assertFalse((REPO_ROOT / forbidden_dir).exists(), f"Enterprise dir leaked: {forbidden_dir}")
        bad_bins = [
            p.relative_to(REPO_ROOT).as_posix()
            for p in REPO_ROOT.rglob("*")
            if p.is_file() and not any(part in SKIP_DIRS for part in p.parts) and p.suffix.lower() in (".gguf", ".sqlite", ".bundle")
        ]
        self.assertEqual(bad_bins, [])
        test_files = sorted(p.name for p in (REPO_ROOT / "tests").glob("test_*.py"))
        self.assertGreaterEqual(len(test_files), 8, f"Expected >=8 cleanroom proof tests, got {test_files}")

    def test_full_tree_zero_leaks_and_zero_ast_enterprise_imports(self) -> None:
        regex_hits: list[tuple[str, str]] = []
        ast_hits: list[tuple[str, str]] = []
        for path in sorted(REPO_ROOT.rglob("*")):
            if not path.is_file() or any(part in SKIP_DIRS for part in path.parts):
                continue
            rel = path.relative_to(REPO_ROOT).as_posix()
            if path.suffix.lower() in TEXT_SUFFIXES:
                txt = path.read_text(encoding="utf-8", errors="ignore")
                for name, rx in LEAK_RULES:
                    if rx.search(txt):
                        regex_hits.append((rel, name))
            if path.suffix.lower() == ".py":
                tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            if alias.name.startswith(ENTERPRISE_IMPORT_PREFIXES):
                                ast_hits.append((rel, alias.name))
                    if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith(ENTERPRISE_IMPORT_PREFIXES):
                        ast_hits.append((rel, node.module))
        self.assertEqual(regex_hits, [], f"Leak hits: {regex_hits[:10]}")
        self.assertEqual(ast_hits, [], f"Enterprise AST imports: {ast_hits[:10]}")
