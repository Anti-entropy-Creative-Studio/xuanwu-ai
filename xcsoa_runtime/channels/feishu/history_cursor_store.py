"""Durable cursors for Feishu history backfill.

The product catch-up worker binds the store under its control root and
commits page coverage after the registered ingress has checked Raw receipts.

Contract implemented here:

    durable Raw page/receipt  ->  source coverage  ->  cursor version CAS

* `advance_page` refuses to move the cursor unless every message in the page
  already has a durable receipt (the caller supplies the probe).
* The cursor row carries `version`; `compare_and_swap` only moves
  `expected_version -> expected_version + 1`, so two workers that started from
  the same version cannot both win.
* Page identity is hashed (coverage) so replaying the same page is provably the
  same page, and pending resource obligations survive a reopen instead of being
  silently dropped.
* Crashes between Raw and cursor are recoverable: the caller re-runs the page,
  Raw ingestion is idempotent, and the CAS then succeeds exactly once.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from contextlib import closing
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Callable, Iterable, Optional, Sequence, Tuple

SCHEMA_VERSION = 1
_UNSET = object()

_SCHEMA = """
CREATE TABLE IF NOT EXISTS history_cursor(
    container_type      TEXT    NOT NULL,
    container_id        TEXT    NOT NULL,
    version             INTEGER NOT NULL,
    page_token          TEXT,
    processed_count     INTEGER NOT NULL,
    is_finished         INTEGER NOT NULL,
    coverage_sha256     TEXT    NOT NULL,
    raw_receipt_sha256  TEXT    NOT NULL,
    pending_obligations TEXT    NOT NULL,
    updated_at_ms       INTEGER NOT NULL,
    PRIMARY KEY (container_type, container_id)
)
"""


class CursorStoreError(ValueError):
    pass


@dataclass(frozen=True)
class CursorState:
    container_type: str
    container_id: str
    version: int
    page_token: Optional[str]
    processed_count: int
    is_finished: bool
    coverage_sha256: str
    raw_receipt_sha256: str
    pending_obligations: Tuple[str, ...] = ()

    def to_row(self, now_ms: int) -> tuple:
        return (
            self.container_type, self.container_id, self.version, self.page_token,
            self.processed_count, 1 if self.is_finished else 0,
            self.coverage_sha256, self.raw_receipt_sha256,
            json.dumps(list(self.pending_obligations), separators=(",", ":")), now_ms,
        )

    @classmethod
    def from_row(cls, row) -> "CursorState":
        return cls(
            container_type=row[0], container_id=row[1], version=row[2],
            page_token=row[3], processed_count=row[4], is_finished=bool(row[5]),
            coverage_sha256=row[6], raw_receipt_sha256=row[7],
            pending_obligations=tuple(json.loads(row[8])),
        )


def _digest(values: Iterable[str]) -> str:
    h = hashlib.sha256()
    for value in values:
        h.update(value.encode("utf-8"))
        h.update(b"\x00")
    return h.hexdigest()


class HistoryCursorStore:
    """One SQLite file, one table, no scheduler and no permission source."""

    def __init__(self, path: str | os.PathLike) -> None:
        self.path = Path(path)
        if not self.path.is_absolute():
            raise CursorStoreError("ABSOLUTE_CURSOR_PATH_REQUIRED")
        if any(part.is_symlink() for part in (self.path, *self.path.parents)):
            raise CursorStoreError("CURSOR_SYMLINK_REJECTED")
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with closing(self._connect()) as db:
            db.execute(_SCHEMA)
            db.execute(
                "CREATE TABLE IF NOT EXISTS history_cursor_schema(version INTEGER NOT NULL)")
            if db.execute("SELECT COUNT(*) FROM history_cursor_schema").fetchone()[0] == 0:
                db.execute("INSERT INTO history_cursor_schema VALUES(?)", (SCHEMA_VERSION,))
            db.commit()

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def spend_background_list(self, *, now_ms: int) -> bool:
        """One durable LIST admission; restarts share the app's 10-minute cap.

        Account before the first network call, including failed and uncertain
        attempts. Strict wall-clock rollback cannot replenish the bucket.
        """
        if type(now_ms) is not int or now_ms < 0:
            raise ValueError("HISTORY_BUDGET_CLOCK_REQUIRED")
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS background_history_budget "
                       "(at_ms INTEGER NOT NULL)")
            latest, = db.execute("SELECT max(at_ms) FROM background_history_budget").fetchone()
            if latest is not None and now_ms < latest:
                db.rollback()
                return False
            db.execute("DELETE FROM background_history_budget WHERE at_ms<=?", (now_ms - 600_000,))
            total, recent = db.execute("SELECT count(*), coalesce(sum(at_ms>?),0) "
                                       "FROM background_history_budget", (now_ms-60_000,)).fetchone()
            if total >= 240 or recent >= 100:
                db.commit()
                return False
            db.execute("INSERT INTO background_history_budget VALUES(?)", (now_ms,))
            db.commit()
            return True

    def background_retry_at(self, *, now_ms: int) -> int:
        """Earliest conservative admission time, shared by all processes."""
        with closing(self._connect()) as db:
            db.execute("CREATE TABLE IF NOT EXISTS background_history_budget (at_ms INTEGER NOT NULL)")
            rows = [r[0] for r in db.execute(
                "SELECT at_ms FROM background_history_budget WHERE at_ms>? ORDER BY at_ms",
                (now_ms - 600_000,))]
        retry = max(now_ms, max(rows, default=now_ms))
        recent = [stamp for stamp in rows if stamp > now_ms - 60_000]
        if len(recent) >= 100:
            retry = max(retry, recent[-100] + 60_000)
        if len(rows) >= 240:
            retry = max(retry, rows[-240] + 600_000)
        return retry

    def read(self, container_type: str, container_id: str) -> Optional[CursorState]:
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT container_type,container_id,version,page_token,processed_count,"
                "is_finished,coverage_sha256,raw_receipt_sha256,pending_obligations "
                "FROM history_cursor WHERE container_type=? AND container_id=?",
                (container_type, container_id)).fetchone()
        return CursorState.from_row(row) if row else None

    def compare_and_swap(self, expected_version: Optional[int],
                         next_state: CursorState, *, now_ms: int) -> bool:
        """Move the cursor only if it still is at `expected_version`.

        `expected_version is None` means "no row exists yet".
        """
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                if expected_version is None:
                    try:
                        db.execute(
                            "INSERT INTO history_cursor VALUES(?,?,?,?,?,?,?,?,?,?)",
                            next_state.to_row(now_ms))
                    except sqlite3.IntegrityError:
                        db.execute("ROLLBACK")
                        return False
                    db.execute("COMMIT")
                    return True
                updated = db.execute(
                    "UPDATE history_cursor SET version=?,page_token=?,processed_count=?,"
                    "is_finished=?,coverage_sha256=?,raw_receipt_sha256=?,"
                    "pending_obligations=?,updated_at_ms=? "
                    "WHERE container_type=? AND container_id=? AND version=?",
                    (next_state.version, next_state.page_token, next_state.processed_count,
                     1 if next_state.is_finished else 0, next_state.coverage_sha256,
                     next_state.raw_receipt_sha256,
                     json.dumps(list(next_state.pending_obligations), separators=(",", ":")),
                     now_ms, next_state.container_type, next_state.container_id,
                     expected_version))
                if updated.rowcount != 1:
                    db.execute("ROLLBACK")
                    return False
                db.execute("COMMIT")
                return True
            except Exception:
                try:
                    db.execute("ROLLBACK")
                except Exception:
                    pass
                raise


def advance_page(
    store: HistoryCursorStore,
    *,
    container_type: str,
    container_id: str,
    page_message_ids: Sequence[str],
    next_page_token: Optional[str],
    page_has_more: bool,
    receipt_probe: Callable[[str], bool],
    pending_obligations: Sequence[str] = (),
    now_ms: int = 0,
    crash_before_cas: bool = False,
    expected_version: object = _UNSET,
) -> dict:
    """Raw receipts -> coverage -> CAS. Never advances on missing receipts."""
    if container_type not in ("chat", "thread"):
        raise CursorStoreError("INVALID_CONTAINER_TYPE")
    if not page_message_ids:
        raise CursorStoreError("EMPTY_PAGE")
    missing = tuple(sorted(m for m in page_message_ids if not receipt_probe(m)))
    if missing:
        return {"status": "RAW_NOT_DURABLE", "missing": missing}

    current = store.read(container_type, container_id)
    # A caller that observed a version earlier must pass it explicitly; that is
    # what makes the compare-and-swap meaningful under concurrency.
    if expected_version is _UNSET:
        expected_version = current.version if current is not None else None
    coverage = _digest(sorted(page_message_ids))
    receipts = _digest(sorted(page_message_ids))
    next_state = CursorState(
        container_type=container_type,
        container_id=container_id,
        version=(expected_version or 0) + 1,
        page_token=next_page_token if page_has_more else None,
        processed_count=(current.processed_count if current else 0) + len(page_message_ids),
        is_finished=not page_has_more,
        coverage_sha256=coverage,
        raw_receipt_sha256=receipts,
        pending_obligations=tuple(sorted(pending_obligations)),
    )
    if crash_before_cas:
        return {"status": "CRASH_BEFORE_CAS", "expected_version": expected_version,
                "next": next_state}
    moved = store.compare_and_swap(expected_version, next_state, now_ms=now_ms)
    return {"status": "ADVANCED" if moved else "CONFLICT",
            "expected_version": expected_version,
            "current": store.read(container_type, container_id), "next": next_state}
