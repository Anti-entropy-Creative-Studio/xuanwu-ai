"""C01: Local synchronous state-trigger store (`state_triggers.sqlite`, WAL mode).

Stores ONLY immutable provenance pointers (never copies, modifies, or deletes L1 raw text):
1. `important_marks`
2. `sampler_window_ledger`
3. `weekly_focus_topics`
4. `checkin_topic_states`

Every function keeps AST `If` branches <= 8 per R03 Gate 2 discipline.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any


DEFAULT_STATE_TRIGGERS_RELPATH = Path("state_triggers") / "state_triggers.sqlite"

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS important_marks (
    temp_important_id TEXT PRIMARY KEY,
    studio_id TEXT NOT NULL,
    author_internal_member_id TEXT NOT NULL,
    marked_by_internal_member_id TEXT NOT NULL,
    mark_channel TEXT NOT NULL CHECK (mark_channel IN ('M03_PRE_L1_BOSS', 'WORKSPACE_AT_XUANWU_TOOL')),
    source_ref TEXT NOT NULL,
    message_ref TEXT NOT NULL,
    source_version INTEGER NOT NULL,
    content_sha256 TEXT NOT NULL,
    chat_id TEXT NOT NULL,
    thread_id TEXT,
    root_id TEXT,
    attachment_refs_json TEXT NOT NULL DEFAULT '[]',
    f0_summary_md TEXT,
    f0_summary_sha256 TEXT,
    obs_highlight_id TEXT,
    weekly_focus_merged_epoch TEXT,
    created_at_ms INTEGER NOT NULL,
    UNIQUE(source_ref, message_ref)
);

CREATE TABLE IF NOT EXISTS sampler_window_ledger (
    trigger_id TEXT PRIMARY KEY,
    target_internal_member_id TEXT NOT NULL,
    temp_important_id TEXT NOT NULL,
    triggered_at_ms INTEGER NOT NULL,
    trigger_reason TEXT NOT NULL CHECK (trigger_reason IN ('GUARANTEED_48H_FLOOR', 'DAILY_60PCT_SAMPLE')),
    work_id TEXT
);

CREATE INDEX IF NOT EXISTS idx_sampler_member_time
    ON sampler_window_ledger (target_internal_member_id, triggered_at_ms);

CREATE TABLE IF NOT EXISTS weekly_focus_topics (
    week_key TEXT NOT NULL,
    studio_id TEXT NOT NULL,
    group_chat_id TEXT NOT NULL,
    root_message_id TEXT NOT NULL,
    thread_id TEXT,
    forwarded_file_hashes_json TEXT NOT NULL DEFAULT '[]',
    member_merged_digest_json TEXT NOT NULL DEFAULT '{}',
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (studio_id, week_key)
);

CREATE TABLE IF NOT EXISTS checkin_topic_states (
    checkin_id TEXT PRIMARY KEY,
    week_key TEXT NOT NULL,
    internal_member_id TEXT NOT NULL,
    group_chat_id TEXT NOT NULL,
    p2p_chat_id TEXT NOT NULL,
    root_message_id TEXT NOT NULL,
    thread_id TEXT,
    subject_scope TEXT NOT NULL,
    parent_l3_task_id TEXT NOT NULL,
    latest_work_id TEXT,
    latest_context_id TEXT,
    work_lineage_json TEXT NOT NULL DEFAULT '[]',
    daily_one_line_summaries_json TEXT NOT NULL DEFAULT '[]',
    nudge_stage_today TEXT NOT NULL DEFAULT 'NONE',
    last_rescue_date TEXT,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(week_key, internal_member_id, subject_scope)
);

CREATE INDEX IF NOT EXISTS idx_checkin_chat_thread
    ON checkin_topic_states (group_chat_id, thread_id, root_message_id);
"""


def _now_ms(override: int | None = None) -> int:
    return int(override) if override is not None else int(time.time() * 1000)


def make_temp_important_id(source_ref: str, message_ref: str, created_at_ms: int) -> str:
    """Deterministic `IMP_<utc_yyyymmdd>_<12hex>` identifier bound to immutable L1 pointer."""
    dt = datetime.fromtimestamp(created_at_ms / 1000.0, tz=timezone.utc)
    digest12 = hashlib.sha256(f"{source_ref}:{message_ref}".encode("utf-8")).hexdigest()[:12]
    return f"IMP_{dt.strftime('%Y%m%d')}_{digest12}"


def _json_dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def _row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    return dict(row) if row is not None else None


class StateTriggersStore:
    """Thread-safe WAL SQLite store for state triggers, focus topics, checkins, and sampler ledger."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    @classmethod
    def for_workspace(cls, workspace_root: str | Path) -> "StateTriggersStore":
        return cls(Path(workspace_root) / DEFAULT_STATE_TRIGGERS_RELPATH)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(_SCHEMA_SQL)
            conn.commit()

    def pragma_snapshot(self) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            jm = conn.execute("PRAGMA journal_mode;").fetchone()[0]
            sync = conn.execute("PRAGMA synchronous;").fetchone()[0]
            bt = conn.execute("PRAGMA busy_timeout;").fetchone()[0]
            fk = conn.execute("PRAGMA foreign_keys;").fetchone()[0]
        return {"journal_mode": str(jm).lower(), "synchronous": int(sync), "busy_timeout": int(bt), "foreign_keys": int(fk)}

    # ---- important_marks -------------------------------------------------
    def upsert_important_mark(
        self,
        *,
        studio_id: str,
        author_internal_member_id: str,
        marked_by_internal_member_id: str,
        mark_channel: str,
        source_ref: str,
        message_ref: str,
        source_version: int,
        content_sha256: str,
        chat_id: str,
        thread_id: str | None = None,
        root_id: str | None = None,
        attachment_refs: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
        created_at_ms: int | None = None,
    ) -> dict[str, Any]:
        ts = _now_ms(created_at_ms)
        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM important_marks WHERE source_ref=? AND message_ref=?",
                (source_ref, message_ref),
            ).fetchone()
            if existing is not None:
                return dict(existing)
            tid = make_temp_important_id(source_ref, message_ref, ts)
            conn.execute(
                """
                INSERT INTO important_marks (
                    temp_important_id, studio_id, author_internal_member_id,
                    marked_by_internal_member_id, mark_channel, source_ref, message_ref,
                    source_version, content_sha256, chat_id, thread_id, root_id,
                    attachment_refs_json, created_at_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tid, studio_id, author_internal_member_id, marked_by_internal_member_id,
                    mark_channel, source_ref, message_ref, int(source_version),
                    content_sha256, chat_id, thread_id, root_id,
                    _json_dumps(list(attachment_refs)), ts,
                ),
            )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM important_marks WHERE temp_important_id=?", (tid,)
            ).fetchone()
            return dict(row)

    def attach_f0_summary(
        self,
        temp_important_id: str,
        *,
        f0_summary_md: str,
        obs_highlight_id: str | None = None,
    ) -> dict[str, Any]:
        clean = str(f0_summary_md or "").strip()
        if not clean or len(clean) > 500:
            raise ValueError(f"F0_SUMMARY_LENGTH_INVALID:{len(clean)}")
        summary_sha = hashlib.sha256(clean.encode("utf-8")).hexdigest()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE important_marks
                SET f0_summary_md=?, f0_summary_sha256=?, obs_highlight_id=COALESCE(?, obs_highlight_id)
                WHERE temp_important_id=?
                """,
                (clean, summary_sha, obs_highlight_id, temp_important_id),
            )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM important_marks WHERE temp_important_id=?", (temp_important_id,)
            ).fetchone()
            if row is None:
                raise KeyError(f"IMPORTANT_MARK_NOT_FOUND:{temp_important_id}")
            return dict(row)

    def mark_weekly_focus_merged(self, temp_important_id: str, week_key: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE important_marks SET weekly_focus_merged_epoch=? WHERE temp_important_id=?",
                (week_key, temp_important_id),
            )
            conn.commit()

    def get_important_mark(self, temp_important_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM important_marks WHERE temp_important_id=?", (temp_important_id,)
            ).fetchone()
            return _row_to_dict(row)

    def list_f0_ready_important_marks(
        self,
        *,
        studio_id: str | None = None,
        unmerged_only: bool = False,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clauses = ["f0_summary_md IS NOT NULL", "length(trim(f0_summary_md)) > 0"]
        params: list[Any] = []
        if studio_id:
            clauses.append("studio_id=?")
            params.append(studio_id)
        if unmerged_only:
            clauses.append("weekly_focus_merged_epoch IS NULL")
        params.append(int(limit))
        sql = f"SELECT * FROM important_marks WHERE {' AND '.join(clauses)} ORDER BY created_at_ms ASC LIMIT ?"
        with self._lock, self._connect() as conn:
            return [dict(r) for r in conn.execute(sql, params).fetchall()]

    # ---- sampler_window_ledger -------------------------------------------
    def record_sampler_trigger(
        self,
        *,
        target_internal_member_id: str,
        temp_important_id: str,
        triggered_at_ms: int,
        trigger_reason: str,
        work_id: str | None = None,
    ) -> dict[str, Any]:
        raw = f"{target_internal_member_id}:{temp_important_id}:{triggered_at_ms}:{trigger_reason}"
        trig_id = "TRG_" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO sampler_window_ledger (
                    trigger_id, target_internal_member_id, temp_important_id,
                    triggered_at_ms, trigger_reason, work_id
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (trig_id, target_internal_member_id, temp_important_id, int(triggered_at_ms), trigger_reason, work_id),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM sampler_window_ledger WHERE trigger_id=?", (trig_id,)).fetchone()
            return dict(row)

    def list_sampler_triggers(
        self,
        target_internal_member_id: str,
        *,
        since_ms: int,
        until_ms: int,
        inclusive_start: bool = True,
    ) -> list[dict[str, Any]]:
        op = ">=" if inclusive_start else ">"
        sql = (
            f"SELECT * FROM sampler_window_ledger "
            f"WHERE target_internal_member_id=? AND triggered_at_ms {op} ? AND triggered_at_ms <= ? "
            f"ORDER BY triggered_at_ms ASC"
        )
        with self._lock, self._connect() as conn:
            return [dict(r) for r in conn.execute(sql, (target_internal_member_id, int(since_ms), int(until_ms))).fetchall()]

    def latest_sampler_trigger_ms(self, target_internal_member_id: str) -> int | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT MAX(triggered_at_ms) AS mx FROM sampler_window_ledger WHERE target_internal_member_id=?",
                (target_internal_member_id,),
            ).fetchone()
            return int(row["mx"]) if row is not None and row["mx"] is not None else None

    # ---- weekly_focus_topics ---------------------------------------------
    def get_weekly_focus_topic(self, studio_id: str, week_key: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM weekly_focus_topics WHERE studio_id=? AND week_key=?",
                (studio_id, week_key),
            ).fetchone()
            return _row_to_dict(row)

    def upsert_weekly_focus_topic(
        self,
        *,
        studio_id: str,
        week_key: str,
        group_chat_id: str,
        root_message_id: str,
        thread_id: str | None = None,
        forwarded_file_hashes: list[str] | None = None,
        member_merged_digest: dict[str, Any] | None = None,
        updated_at_ms: int | None = None,
    ) -> dict[str, Any]:
        ts = _now_ms(updated_at_ms)
        f_json = _json_dumps(list(forwarded_file_hashes or ()))
        m_json = _json_dumps(dict(member_merged_digest or {}))
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO weekly_focus_topics (
                    week_key, studio_id, group_chat_id, root_message_id, thread_id,
                    forwarded_file_hashes_json, member_merged_digest_json, updated_at_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(studio_id, week_key) DO UPDATE SET
                    group_chat_id=excluded.group_chat_id,
                    root_message_id=excluded.root_message_id,
                    thread_id=COALESCE(excluded.thread_id, weekly_focus_topics.thread_id),
                    forwarded_file_hashes_json=excluded.forwarded_file_hashes_json,
                    member_merged_digest_json=excluded.member_merged_digest_json,
                    updated_at_ms=excluded.updated_at_ms
                """,
                (week_key, studio_id, group_chat_id, root_message_id, thread_id, f_json, m_json, ts),
            )
            conn.commit()
            return dict(
                conn.execute(
                    "SELECT * FROM weekly_focus_topics WHERE studio_id=? AND week_key=?",
                    (studio_id, week_key),
                ).fetchone()
            )

    # ---- checkin_topic_states --------------------------------------------
    def upsert_checkin_topic_state(
        self,
        *,
        week_key: str,
        internal_member_id: str,
        group_chat_id: str,
        p2p_chat_id: str,
        root_message_id: str,
        subject_scope: str,
        parent_l3_task_id: str,
        thread_id: str | None = None,
        updated_at_ms: int | None = None,
    ) -> dict[str, Any]:
        ts = _now_ms(updated_at_ms)
        cid = "CHK_" + hashlib.sha256(f"{week_key}:{internal_member_id}:{subject_scope}".encode("utf-8")).hexdigest()[:12]
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO checkin_topic_states (
                    checkin_id, week_key, internal_member_id, group_chat_id, p2p_chat_id,
                    root_message_id, thread_id, subject_scope, parent_l3_task_id, updated_at_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(week_key, internal_member_id, subject_scope) DO UPDATE SET
                    group_chat_id=excluded.group_chat_id,
                    p2p_chat_id=excluded.p2p_chat_id,
                    root_message_id=excluded.root_message_id,
                    thread_id=COALESCE(excluded.thread_id, checkin_topic_states.thread_id),
                    parent_l3_task_id=excluded.parent_l3_task_id,
                    updated_at_ms=excluded.updated_at_ms
                """,
                (cid, week_key, internal_member_id, group_chat_id, p2p_chat_id, root_message_id, thread_id, subject_scope, parent_l3_task_id, ts),
            )
            conn.commit()
            return dict(
                conn.execute(
                    "SELECT * FROM checkin_topic_states WHERE week_key=? AND internal_member_id=? AND subject_scope=?",
                    (week_key, internal_member_id, subject_scope),
                ).fetchone()
            )

    def get_checkin_by_id(self, checkin_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            return _row_to_dict(
                conn.execute("SELECT * FROM checkin_topic_states WHERE checkin_id=?", (checkin_id,)).fetchone()
            )

    def find_checkin_by_topic(
        self,
        group_chat_id: str,
        *,
        thread_id: str | None = None,
        root_message_id: str | None = None,
    ) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            if thread_id:
                row = conn.execute(
                    "SELECT * FROM checkin_topic_states WHERE group_chat_id=? AND thread_id=? ORDER BY updated_at_ms DESC LIMIT 1",
                    (group_chat_id, thread_id),
                ).fetchone()
                if row is not None:
                    return dict(row)
            if root_message_id:
                row = conn.execute(
                    "SELECT * FROM checkin_topic_states WHERE group_chat_id=? AND root_message_id=? ORDER BY updated_at_ms DESC LIMIT 1",
                    (group_chat_id, root_message_id),
                ).fetchone()
                return _row_to_dict(row)
            return None

    def list_member_checkins(self, internal_member_id: str, *, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM checkin_topic_states WHERE internal_member_id=? ORDER BY updated_at_ms DESC LIMIT ?",
                (internal_member_id, int(limit)),
            ).fetchall()
            return [dict(r) for r in rows]

    def update_checkin_fields(self, checkin_id: str, **fields: Any) -> dict[str, Any]:
        allowed = {
            "latest_work_id", "latest_context_id", "work_lineage_json",
            "daily_one_line_summaries_json", "nudge_stage_today",
            "last_rescue_date", "updated_at_ms",
        }
        clean = {k: v for k, v in fields.items() if k in allowed}
        clean.setdefault("updated_at_ms", _now_ms())
        assigns = ", ".join(f"{k}=?" for k in clean)
        vals = [*clean.values(), checkin_id]
        with self._lock, self._connect() as conn:
            conn.execute(f"UPDATE checkin_topic_states SET {assigns} WHERE checkin_id=?", vals)
            conn.commit()
            row = conn.execute("SELECT * FROM checkin_topic_states WHERE checkin_id=?", (checkin_id,)).fetchone()
            if row is None:
                raise KeyError(f"CHECKIN_NOT_FOUND:{checkin_id}")
            return dict(row)
