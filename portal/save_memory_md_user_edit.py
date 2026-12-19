#!/usr/bin/env python3
"""Controlled atomic writer for owner's own MEMORY.md USER_EDIT block (WP-CLEAN-1 / WP-BIND-3).

Security invariants (M03-ISO-03/04):
- ONLY callable via desktop shell TAURI_IPC (`xuanwu_memory_md_save_user_edit`), never from HTTP.
- Resolves target path strictly via `XuanwuPlatformPaths` and either `organization.sqlite`
  (enterprise) or fixed `PersonVault/owner` (personal_solo).
- Preserves `# 个人记忆账本` header and `## 动态习得记忆 (AGENT_CURATED)` section verbatim.
- Strips ChatML special tokens, control chars, and raw Feishu media keys.
- Uses cross-platform `file_lock_compat` (POSIX fcntl.flock / Windows msvcrt.locking),
  temp file, fsync, and `os.replace`.
- Strictly ZERO `elif`, <= 4 branches per function, ZERO Emoji, ZERO honorific character.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
from typing import Any
import urllib.parse

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from xcsoa_runtime.platform.file_lock_compat import acquire_file_lock, release_file_lock
from xcsoa_runtime.platform.platform_paths import XuanwuPlatformPaths, sqlite_readonly_uri

TZ_CN = datetime.timezone(datetime.timedelta(hours=8))
CHATML_RE = re.compile(r"<\|[^|>]{1,64}\|>")
CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
BARE_MEDIA_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:img_v[23]_[A-Za-z0-9_-]{8,}|file_v[23]_[A-Za-z0-9_-]{8,})(?![A-Za-z0-9_-])"
)
USER_EDIT_HDR = "## 核心锁定偏好 (USER_EDIT)"
CURATED_HDR = "## 动态习得记忆 (AGENT_CURATED)"


def clean_line(raw: Any, max_len: int = 220) -> str:
    s = str(raw or "").replace("\r", " ").replace("\n", " ")
    s = CHATML_RE.sub("", s)
    s = CTRL_RE.sub("", s)
    s = BARE_MEDIA_RE.sub("[附件]", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s[:max_len]


def _resolve_ids_from_org(org_db: Path) -> tuple[str, str]:
    uri = sqlite_readonly_uri(org_db, immutable=True)
    conn = sqlite3.connect(uri, uri=True, timeout=3.0)
    try:
        boss = conn.execute(
            "SELECT open_id FROM members WHERE active=1 AND (role LIKE '%BOSS%' OR role LIKE '%DIRECTOR%') LIMIT 1"
        ).fetchone()
        if not boss:
            return "owner", "owner"
        row = conn.execute(
            "SELECT internal_member_id FROM external_identity_bindings WHERE external_id=? AND binding_status='ACTIVE' LIMIT 1",
            (boss[0],),
        ).fetchone()
        work_id = str(row[0]) if (row and row[0]) else "owner"
        prow = conn.execute(
            "SELECT b.internal_member_id FROM members m JOIN external_identity_bindings b ON b.external_id = m.open_id "
            "WHERE m.account_type='PERSONAL' AND m.active=1 AND b.binding_status='ACTIVE' LIMIT 1"
        ).fetchone()
        pers_id = f"{prow[0]}__PERSONAL" if (prow and prow[0]) else work_id
        return work_id, pers_id
    finally:
        conn.close()


def resolve_owner_vault(scope: str) -> tuple[Path, str]:
    data_root = XuanwuPlatformPaths().data_root()
    pv_root = (data_root / "R3/Workspace/ScopedWorkRecords/V1034Vault/PersonVault").resolve()
    solo_root = (data_root / "PersonVault").resolve()
    org_db = data_root / "R3/Governance/organization.sqlite"
    if not org_db.is_file():
        target = (solo_root / "owner").resolve()
        target.mkdir(parents=True, exist_ok=True)
        return target, "owner"
    work_id, pers_id = _resolve_ids_from_org(org_db)
    vault_id = pers_id if scope == "personal" else work_id
    target_dir = (pv_root / vault_id).resolve()
    if not str(target_dir).startswith(str(pv_root) + os.sep):
        raise ValueError("VAULT_PATH_ESCAPE_FORBIDDEN")
    target_dir.mkdir(parents=True, exist_ok=True)
    return target_dir, vault_id


def _format_user_edit_lines(entries: list[Any], today: str) -> list[str]:
    bullet_lines: list[str] = []
    for item in entries[:60]:
        if not isinstance(item, dict):
            continue
        text = clean_line(item.get("text"), 220)
        if not text:
            continue
        tag = clean_line(item.get("tag") or "偏好", 40) or "偏好"
        date_s = clean_line(item.get("date") or today, 16) or today
        mid = f"M{len(bullet_lines) + 1:02d}"
        bullet_lines.append(f"- [{mid}|USER_EDIT|{date_s}] [{tag}] {text}")
    return bullet_lines


def rebuild_memory_md(existing: str, vault_id: str, entries: list[Any]) -> str:
    today = datetime.datetime.now(TZ_CN).strftime("%Y-%m-%d")
    first_line = existing.splitlines()[0].strip() if existing.strip() else ""
    header = first_line if first_line.startswith("# ") else f"# 个人记忆账本 (MEMORY.md｜{vault_id})"
    curated_tail = (
        existing[existing.index(CURATED_HDR) :].rstrip() + "\n"
        if CURATED_HDR in existing
        else f"{CURATED_HDR}\n# 暂无动态习得记忆\n"
    )
    bullet_lines = _format_user_edit_lines(entries, today)
    user_body = "\n".join(bullet_lines) if bullet_lines else "# 暂无手动锁定偏好"
    return f"{header}\n\n{USER_EDIT_HDR}\n{user_body}\n\n{curated_tail}"


def _atomic_write_locked(vault_dir: Path, vault_id: str, entries: list[Any]) -> tuple[bytes, int]:
    mm_path = vault_dir / "MEMORY.md"
    lock_path = vault_dir / "memory_md.lock"
    with lock_path.open("a+b") as lf:
        acquire_file_lock(lf.fileno())
        try:
            existing = mm_path.read_text(encoding="utf-8", errors="replace") if mm_path.is_file() else ""
            new_text = rebuild_memory_md(existing, vault_id, entries)
            data = new_text.encode("utf-8")
            tmp_path = vault_dir / f".MEMORY.md.tmp.{os.getpid()}"
            with tmp_path.open("wb") as tf:
                tf.write(data)
                tf.flush()
                os.fsync(tf.fileno())
            os.replace(tmp_path, mm_path)
            saved_count = sum(1 for ln in new_text.splitlines() if ln.startswith("- [M") and "|USER_EDIT|" in ln)
            return data, saved_count
        finally:
            release_file_lock(lf.fileno())


def main() -> int:
    for stream in (sys.stdin, sys.stdout):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    try:
        req = json.loads(sys.stdin.read() or "{}")
        scope = "personal" if str(req.get("scope") or "").strip().lower() == "personal" else "work"
        entries = req.get("entries")
        if not isinstance(entries, list):
            raise ValueError("ENTRIES_MUST_BE_LIST")
        vault_dir, vault_id = resolve_owner_vault(scope)
        data, saved_count = _atomic_write_locked(vault_dir, vault_id, entries)
        print(json.dumps({
            "ok": True,
            "scope": scope,
            "vault_id": vault_id,
            "entry_count": saved_count,
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }, ensure_ascii=False))
        return 0
    except Exception as exc:
        print(json.dumps({"ok": False, "reason": str(exc)}, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    sys.exit(main())
