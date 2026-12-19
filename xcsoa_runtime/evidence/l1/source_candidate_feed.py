"""Authorized L1 source-candidate feed for M5 / F0 retrieval.

Why this module exists
----------------------
The M5 retrieval index must be fed from the **source truth** that L1 actually
persisted (chat shard messages, runtime origins, resource registration,
publication visibility, recovery journal), not from rows that already exist in
a retrieval index. Scanning the index can only re-discover what was indexed; it
can never report "this authorized message has no index entry yet".

What it is not
--------------
* Not a permission store: every candidate is still authorized by the caller's
  original M03 authorization port (``SourceBackedAuthorizedCandidatePort`` calls
  ``authorize_scope`` and ``authorize_sources`` for each record returned here).
* Not a second Raw truth: reads go through the original ``ChatShardStore``
  snapshot methods and ``RawStorageManager.read_published_bytes_bounded``.
* Not a writer: this module only reads.

The records it returns are plain dictionaries accepted by
``authorized_candidate_port._extract_candidate``:
``{"source_ref", "source_revision", "anchor": {six anchor fields}}``.
"""
from __future__ import annotations

import base64
from collections import deque
from contextvars import ContextVar
from contextlib import contextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
from .l1_chat_shards import MeteredReadConnection
import sqlite3
import time
from typing import Callable, Optional

SCHEMA = "L1_SOURCE_CANDIDATE_FEED_V1"
PROJECTION_SCHEMA = "L1_SOURCE_PROJECTION_V1"

COMPLETE = "COMPLETE"
INCOMPLETE = "INCOMPLETE"
RETRY = "RETRY"

ANCHOR_FIELDS = ("source_ref", "message_ref", "author_id", "source_version",
                 "message_revision", "content_sha256")

# Reasons that a consumer must treat as "ask again later", never as "absent".
RETRY_REASONS = frozenset({
    "SOURCE_REVISION_CHANGED_DURING_ENUMERATION",
    "SOURCE_AUTHORITATIVE_INDEX_MISSING",
})
INCOMPLETE_REASONS = frozenset({
    "MULTI_TYPE_PARTIAL_COMMIT",
    "TYPE_COMPONENT_PENDING",
    "MESSAGE_REVISION_UNAVAILABLE",
    "ATTACHMENT_NOT_VERIFIED",
    "LOCATOR_MISMATCH",
    "SOURCE_WITHDRAWN",
})


class SourceFeedError(PermissionError):
    """Fail-closed refusal raised by the source feed."""


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _chunks(items, size):
    """Bounded SQL ``IN (...)`` batches: never build one oversized statement."""
    for start in range(0, len(items), size):
        yield items[start:start + size]


class L1SourceCandidateFeed:
    """Enumerate and project one authorized L1 source for M5.

    ``ctx`` is a live authenticated context; the feed refuses to act for any
    other subject or chat, so it can never widen the caller's ACL.
    """

    def __init__(self, store, *, ctx, source_ref: str, journal_path: Path,
                 raw_manager=None, receipt_authority=None,
                 max_messages: Optional[int] = None, page_size: int = 512,
                 timeout_s: Optional[float] = None, change_source=None):
        if not isinstance(journal_path, (str, Path)):
            raise ValueError("JOURNAL_PATH_REQUIRED")
        if max_messages is not None and (
                type(max_messages) is not int or not 1 <= max_messages <= 1_000_000):
            raise ValueError("MAX_MESSAGES_OUT_OF_RANGE")
        if type(page_size) is not int or not 1 <= page_size <= 4096:
            raise ValueError("PAGE_SIZE_OUT_OF_RANGE")
        if timeout_s is not None and (
                type(timeout_s) not in (int, float) or not 0 < timeout_s <= 3600):
            raise ValueError("TIMEOUT_OUT_OF_RANGE")
        self.store = store
        self._origin_ctx = ctx
        self._page_context = ContextVar("source_feed_live_context", default=None)
        self.source_ref = source_ref
        self.journal_path = Path(journal_path)
        self.raw_manager = raw_manager
        self.receipt_authority = receipt_authority
        # ``max_messages=None`` means "walk every page until the shard is
        # exhausted". A numeric value is an explicit enumeration budget: when it
        # is reached with pages remaining the feed raises with a resume cursor
        # instead of returning a prefix that could be mistaken for the source.
        self.max_messages = max_messages
        self.page_size = page_size
        # A wall-clock cap between pages, so one very large source cannot make a
        # single call run unbounded. The walk stops with a resume cursor.
        self.timeout_s = timeout_s
        # The committed-change feed lives on the five-type store
        # (``changes_since``), not on the chat shard. The feed never re-reads
        # recovery.sqlite itself: CB1 gets one owner implementation, not two.
        self.change_source = change_source
        self._last_enum: dict = {}
        self._walk_secret = os.urandom(32)
        self._walks: dict[str, dict] = {}
        self._walk_order: deque[str] = deque()
        self._consumed_steps: set[str] = set()
        self._consumed_order: deque[str] = deque()

    # -- authorization ---------------------------------------------------
    @property
    def ctx(self):
        return self._page_context.get() or self._origin_ctx

    def _check_context(self, ctx):
        fields = ("member_id", "conversation_ref", "purpose", "audience_ref", "binding")
        if (getattr(ctx, "ingest_only", False)
                or any(getattr(ctx, name, None) != getattr(self._origin_ctx, name, None)
                       for name in fields)
                or getattr(ctx, "issuer", None) is not getattr(self._origin_ctx, "issuer", None)):
            raise SourceFeedError("CANDIDATE_FEED_SCOPE_MISMATCH")

    @ctx.setter
    def ctx(self, ctx):
        # The original Host reissues READ for each event. Keep this binding
        # local to its executing context, just like an in-progress page walk.
        self._check_context(ctx)
        self._page_context.set(ctx)

    def _require(self, *, subject=None, scope_ref=None) -> None:
        if subject is not None and subject != getattr(self.ctx, "member_id", None):
            raise SourceFeedError("CANDIDATE_FEED_SUBJECT_MISMATCH")
        if scope_ref is not None and scope_ref != self.chat_id:
            raise SourceFeedError("CANDIDATE_FEED_SCOPE_MISMATCH")

    def _bind(self) -> None:
        """Bind the shard authorizer to this feed's authenticated context.

        Same pattern ``FiveTypeStorage._context`` uses: the store's authorizer
        is single-context by design, so a reader must present the context it was
        authorized for instead of relying on whatever was bound last.
        """
        authorizer = getattr(self.store, "authorize", None)
        expect = getattr(authorizer, "expect", None)
        if callable(expect):
            expect(self.ctx)

    @property
    def chat_id(self) -> str:
        return self.ctx.conversation_ref

    # -- enumeration -----------------------------------------------------
    def enumeration_state(self) -> dict:
        """Outcome of the most recent enumeration on this feed instance."""
        return dict(self._last_enum)

    def _page(self, cursor):
        return self.store.message_anchor_rows(self.ctx, self.source_ref,
                                              limit=self.page_size, after=cursor)

    @staticmethod
    def _row_cursor(row):
        event_time = row.get("event_time_ms")
        return [event_time if event_time is not None else -1, row["message_ref"]]

    def _summary(self, *, page, pages, scanned, emitted, state, reason,
                 resume_cursor=None, budget=None, has_more=None):
        summary = {
            "schema": SCHEMA,
            "source_ref": self.source_ref,
            "source_version": page["source_version"] if page else None,
            "page_size": self.page_size,
            "pages": pages,
            "scanned": scanned,
            "emitted": emitted,
            "budget": budget,
            "has_more": (page["has_more"] if page else False) if has_more is None
                        else has_more,
            "resume_cursor": resume_cursor,
            "state": state,
            "reason": reason,
            "retry": state in (RETRY, INCOMPLETE),
        }
        self._last_enum = summary
        return summary

    def iter_authorized_records(self, subject=None, scope_ref=None, *,
                                resume_cursor=None, max_messages=None):
        """Yield authorized records page by page; never silently truncate.

        ``resume_cursor`` continues a previous walk. When an explicit budget is
        reached while pages remain the walk raises
        ``CANDIDATE_ENUMERATION_BUDGET_EXHAUSTED`` and leaves the resume cursor
        in ``enumeration_state()``. A shard version change mid-walk raises
        ``SOURCE_REVISION_CHANGED_DURING_ENUMERATION``. Both are refusals, not
        partial results, so a consumer can never record "no match" for rows it
        has not actually read. ``max_messages=None`` walks to the end.
        """
        self._bind()
        self._require(subject=subject, scope_ref=scope_ref)
        budget = self.max_messages if max_messages is None else max_messages
        if budget is not None and (
                type(budget) is not int or not 1 <= budget <= 1_000_000):
            raise ValueError("MAX_MESSAGES_OUT_OF_RANGE")
        cursor = None if resume_cursor is None else self.store._anchor_cursor(resume_cursor)[:2]
        first_version = None
        pages = 0
        scanned = 0
        emitted = 0
        last_cursor = None
        deadline = None if self.timeout_s is None else time.monotonic() + self.timeout_s
        while True:
            if deadline is not None and time.monotonic() > deadline:
                self._summary(page=None, pages=pages, scanned=scanned,
                              emitted=emitted, state=INCOMPLETE,
                              reason="CANDIDATE_ENUMERATION_TIMEOUT",
                              resume_cursor=last_cursor if last_cursor is not None else cursor,
                              budget=budget, has_more=True)
                raise SourceFeedError("CANDIDATE_ENUMERATION_TIMEOUT")
            page = self._page(cursor)
            pages += 1
            scanned += len(page["rows"])
            if first_version is None:
                first_version = page["source_version"]
            elif page["source_version"] != first_version:
                self._summary(page=page, pages=pages, scanned=scanned, emitted=emitted,
                              state=RETRY,
                              reason="SOURCE_REVISION_CHANGED_DURING_ENUMERATION",
                              resume_cursor=cursor, budget=budget)
                raise SourceFeedError("SOURCE_REVISION_CHANGED_DURING_ENUMERATION")
            for row in page["rows"]:
                if row.get("message_revision") is None:
                    continue
                if budget is not None and emitted >= budget:
                    # Resume after the last row actually handed out, so the
                    # first unread row is included next time.
                    self._summary(page=page, pages=pages, scanned=scanned,
                                  emitted=emitted, state=INCOMPLETE,
                                  reason="CANDIDATE_ENUMERATION_BUDGET_EXHAUSTED",
                                  resume_cursor=last_cursor, budget=budget,
                                  has_more=True)
                    raise SourceFeedError("CANDIDATE_ENUMERATION_BUDGET_EXHAUSTED")
                emitted += 1
                last_cursor = self._row_cursor(row)
                yield self._to_record(row, page["source_version"], emitted)
            if not page["has_more"]:
                self._summary(page=page, pages=pages, scanned=scanned, emitted=emitted,
                              state=COMPLETE, reason=None, resume_cursor=None,
                              budget=budget)
                return
            cursor = page["next_cursor"]

    def authorized_records(self, subject=None, scope_ref=None, *,
                           resume_cursor=None, max_messages=None) -> tuple:
        """Source-owned records shaped for ``SourceBackedAuthorizedCandidatePort``.

        Each record is a plain mapping; the port converts it and performs the
        per-message M03 authorization. Records that cannot form a valid anchor
        (for example a legacy row without ``message_revision``) are omitted
        here and reported by ``coverage()`` instead of being invented.
        """
        return tuple(self.iter_authorized_records(
            subject, scope_ref, resume_cursor=resume_cursor,
            max_messages=max_messages))

    def _to_record(self, row, source_version, ordinal):
        anchor = {
            "source_ref": self.source_ref,
            "message_ref": row["message_ref"],
            "author_id": row["member_id"],
            "source_version": source_version,
            "message_revision": row["message_revision"],
            "content_sha256": row["content_sha256"],
        }
        if self.receipt_authority is not None:
            seal = self.receipt_authority.issue(
                self.ctx, self.source_ref, row["message_ref"]
            )
            anchor["source_receipt_id"] = seal.receipt_id
        return {
            # M5 treats source_ref as a *document* ref, while L1's
            # session.source_ref is the chat-level source-map key. The document
            # ref is therefore explicit and reversible, and the anchor keeps the
            # L1 source ref that receipts are issued under.
            "source_ref": self.document_ref(row["message_ref"]),
            "source_revision": str(row["message_revision"]),
            "anchor": anchor,
            "enumeration_ordinal": ordinal,
        }

    def _sign_continuation(self, payload: dict) -> str:
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
        mac = hmac.new(self._walk_secret, b64.encode("ascii"), hashlib.sha256).hexdigest()
        return f"l1c1.{b64}.{mac}"

    def _verify_and_consume_continuation(self, token, *, subject, scope_ref) -> dict:
        if type(token) is not str or token.count(".") != 2:
            raise SourceFeedError("CANDIDATE_CONTINUATION_INVALID")
        prefix, b64, mac = token.split(".", 2)
        if prefix != "l1c1" or not b64 or not mac:
            raise SourceFeedError("CANDIDATE_CONTINUATION_INVALID")
        expected = hmac.new(self._walk_secret, b64.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(mac, expected):
            raise SourceFeedError("CANDIDATE_CONTINUATION_INVALID")
        try:
            padded = b64 + ("=" * ((-len(b64)) % 4))
            payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        except Exception as exc:
            raise SourceFeedError("CANDIDATE_CONTINUATION_INVALID") from exc
        if type(payload) is not dict:
            raise SourceFeedError("CANDIDATE_CONTINUATION_INVALID")
        walk_id = payload.get("walk_id")
        step_id = payload.get("step_id")
        if type(walk_id) is not str or type(step_id) is not str:
            raise SourceFeedError("CANDIDATE_CONTINUATION_INVALID")
        if step_id in self._consumed_steps:
            raise SourceFeedError("CANDIDATE_CONTINUATION_REPLAYED")
        walk = self._walks.get(walk_id)
        if walk is None or walk.get("active_step") != step_id:
            raise SourceFeedError("CANDIDATE_CONTINUATION_INVALID")
        if walk["subject"] != subject or walk["scope_ref"] != scope_ref:
            raise SourceFeedError("CANDIDATE_CONTINUATION_INVALID")
        if payload.get("cursor") != walk["cursor"] or payload.get("first_version") != walk["first_version"]:
            raise SourceFeedError("CANDIDATE_CONTINUATION_INVALID")
        # Single-use: burn step before fetching the next page so retries cannot fork or replay.
        walk["active_step"] = None
        self._consumed_steps.add(step_id)
        self._consumed_order.append(step_id)
        while len(self._consumed_order) > 8192:
            self._consumed_steps.discard(self._consumed_order.popleft())
        return walk

    def _register_walk_step(self, walk_id: str, walk: dict) -> str:
        step_id = secrets.token_hex(16)
        walk["active_step"] = step_id
        if walk_id not in self._walks:
            self._walk_order.append(walk_id)
            while len(self._walk_order) > 1024:
                old = self._walk_order.popleft()
                self._walks.pop(old, None)
        self._walks[walk_id] = walk
        return self._sign_continuation(
            {
                "walk_id": walk_id,
                "step_id": step_id,
                "cursor": walk["cursor"],
                "first_version": walk["first_version"],
            }
        )

    def authorized_record_page(
        self,
        subject=None,
        scope_ref=None,
        *,
        continuation=None,
        page_size=None,
    ) -> dict:
        """Return ONE keyset-bounded page of authorized records plus explicit completeness."""
        self._bind()
        self._require(subject=subject, scope_ref=scope_ref)
        if page_size is None:
            effective_page_size = self.page_size
        elif type(page_size) is not int or not 1 <= page_size <= 4096:
            raise ValueError("PAGE_SIZE_OUT_OF_RANGE")
        else:
            effective_page_size = min(self.page_size, page_size)
        budget = self.max_messages
        if continuation is None:
            walk_id = secrets.token_hex(16)
            walk = {
                "subject": subject,
                "scope_ref": scope_ref,
                "cursor": None,
                "last_cursor": None,
                "first_version": None,
                "pages": 0,
                "scanned": 0,
                "emitted": 0,
                "max_event_time_ms": 0,
                "max_message_revision": 0,
                "started_monotonic": time.monotonic(),
                "active_step": None,
            }
        else:
            walk = self._verify_and_consume_continuation(
                continuation, subject=subject, scope_ref=scope_ref
            )
            walk_id = next(
                (wid for wid, item in self._walks.items() if item is walk),
                secrets.token_hex(16),
            )
        cursor = walk["cursor"]
        last_cursor = walk["last_cursor"]
        first_version = walk["first_version"]
        pages = walk["pages"]
        scanned = walk["scanned"]
        emitted = walk["emitted"]
        max_event_time_ms = walk["max_event_time_ms"]
        max_message_revision = walk["max_message_revision"]
        deadline = (
            None
            if self.timeout_s is None
            else walk["started_monotonic"] + self.timeout_s
        )
        if deadline is not None and time.monotonic() > deadline:
            self._walks.pop(walk_id, None)
            self._summary(
                page=None,
                pages=pages,
                scanned=scanned,
                emitted=emitted,
                state=INCOMPLETE,
                reason="CANDIDATE_ENUMERATION_TIMEOUT",
                resume_cursor=last_cursor if last_cursor is not None else cursor,
                budget=budget,
                has_more=True,
            )
            raise SourceFeedError("CANDIDATE_ENUMERATION_TIMEOUT")
        page = (
            self._page(cursor)
            if effective_page_size == self.page_size
            else self.store.message_anchor_rows(
                self.ctx, self.source_ref, limit=effective_page_size, after=cursor
            )
        )
        pages += 1
        scanned += len(page["rows"])
        if first_version is None:
            first_version = page["source_version"]
        elif page["source_version"] != first_version:
            self._walks.pop(walk_id, None)
            self._summary(
                page=page,
                pages=pages,
                scanned=scanned,
                emitted=emitted,
                state=RETRY,
                reason="SOURCE_REVISION_CHANGED_DURING_ENUMERATION",
                resume_cursor=cursor,
                budget=budget,
                has_more=True,
            )
            raise SourceFeedError("SOURCE_REVISION_CHANGED_DURING_ENUMERATION")
        pairs = []
        for row in page["rows"]:
            if row.get("message_revision") is None:
                continue
            if budget is not None and emitted >= budget:
                self._walks.pop(walk_id, None)
                self._summary(
                    page=page,
                    pages=pages,
                    scanned=scanned,
                    emitted=emitted,
                    state=INCOMPLETE,
                    reason="CANDIDATE_ENUMERATION_BUDGET_EXHAUSTED",
                    resume_cursor=last_cursor,
                    budget=budget,
                    has_more=True,
                )
                raise SourceFeedError("CANDIDATE_ENUMERATION_BUDGET_EXHAUSTED")
            emitted += 1
            last_cursor = self._row_cursor(row)
            ev_ms = row.get("event_time_ms") or 0
            if ev_ms > max_event_time_ms:
                max_event_time_ms = ev_ms
            msg_rev = row.get("message_revision") or 0
            if msg_rev > max_message_revision:
                max_message_revision = msg_rev
            pairs.append(self._to_record(row, first_version, emitted))
        if page["has_more"]:
            walk.update(
                {
                    "cursor": page["next_cursor"],
                    "last_cursor": last_cursor,
                    "first_version": first_version,
                    "pages": pages,
                    "scanned": scanned,
                    "emitted": emitted,
                    "max_event_time_ms": max_event_time_ms,
                    "max_message_revision": max_message_revision,
                }
            )
            next_token = self._register_walk_step(walk_id, walk)
            self._summary(
                page=page,
                pages=pages,
                scanned=scanned,
                emitted=emitted,
                state=INCOMPLETE,
                reason=None,
                resume_cursor=page["next_cursor"],
                budget=budget,
                has_more=True,
            )
            return {
                "schema": SCHEMA,
                "pairs": tuple(pairs),
                "complete": False,
                "continuation": next_token,
                "observed": len(page["rows"]),
                "watermark": {
                    "source_ref": self.source_ref,
                    "source_version": first_version,
                    "scanned": scanned,
                    "emitted": emitted,
                    "pages": pages,
                    "max_event_time_ms": max_event_time_ms,
                    "max_message_revision": max_message_revision,
                    "state": INCOMPLETE,
                },
            }
        total_info = self.store.message_anchor_total(self.ctx, self.source_ref)
        if total_info["source_version"] != first_version:
            self._walks.pop(walk_id, None)
            self._summary(
                page=page,
                pages=pages,
                scanned=scanned,
                emitted=emitted,
                state=RETRY,
                reason="SOURCE_REVISION_CHANGED_DURING_ENUMERATION",
                resume_cursor=cursor,
                budget=budget,
                has_more=True,
            )
            raise SourceFeedError("SOURCE_REVISION_CHANGED_DURING_ENUMERATION")
        self._walks.pop(walk_id, None)
        proven_complete = scanned >= total_info["total"]
        final_state = COMPLETE if proven_complete else INCOMPLETE
        self._summary(
            page=page,
            pages=pages,
            scanned=scanned,
            emitted=emitted,
            state=final_state,
            reason=None,
            resume_cursor=None,
            budget=budget,
            has_more=not proven_complete,
        )
        return {
            "schema": SCHEMA,
            "pairs": tuple(pairs),
            "complete": proven_complete,
            "continuation": None,
            "observed": len(page["rows"]),
            "watermark": {
                "source_ref": self.source_ref,
                "source_version": first_version,
                "total_authorized": total_info["total"],
                "scanned": scanned,
                "emitted": emitted,
                "pages": pages,
                "max_event_time_ms": max_event_time_ms,
                "max_message_revision": max_message_revision,
                "state": final_state,
            },
        }

    def record_enumerator(self) -> Callable:
        """A bounded paged callable accepted by ``SourceBackedAuthorizedCandidatePort``.

        Returns one keyset-bounded page per call with an explicit completeness
        flag, signed single-walk continuation token, and source watermark.
        """
        def _enumerate(subject=None, scope_ref=None, *, continuation=None, page_size=None):
            return self.authorized_record_page(
                subject,
                scope_ref,
                continuation=continuation,
                page_size=page_size,
            )

        @contextmanager
        def use_current(ctx):
            self._check_context(ctx)
            token = self._page_context.set(ctx)
            try:
                self._bind()
                yield
            finally:
                self._page_context.reset(token)

        def current_cut(ctx):
            with use_current(ctx):
                return self.store.metadata(ctx,self.source_ref)['version']
        _enumerate.current_cut = current_cut
        _enumerate.use_current = use_current
        return _enumerate

    # -- committed-change cursor (for CB1) -------------------------------
    def iter_change_records(self, after_cursor: int = 0, *, limit: int = 100,
                            with_facts: bool = False):
        """Post-commit change feed shaped for the M5 consumer.

        The events are the original ``FiveTypeStorage.changes_since`` payloads
        (no body, no Raw path, no token). This wrapper only adds the stable
        document identity and the cursor, and — on request — the authorized
        author/hash for that revision.

        The feed is deliberately *append-only*: a message can legitimately
        appear twice for the same revision (a PARTIAL event, then a completed
        one). Consumers must keep the newest coverage per
        ``(document_ref, source_revision)``; the cursor is ``max(sequence)`` and
        can be larger than the number of rows because ``INSERT OR IGNORE`` still
        consumes an AUTOINCREMENT value.
        """
        if self.change_source is None or not callable(
                getattr(self.change_source, "changes_since", None)):
            raise SourceFeedError("CHANGE_SOURCE_UNAVAILABLE")
        if type(after_cursor) is not int or after_cursor < 0:
            raise SourceFeedError("CHANGE_CURSOR_INVALID")
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise SourceFeedError("CHANGE_LIMIT_INVALID")
        self._bind()
        self._require()
        cursor, events = self.change_source.changes_since(after_cursor, limit=limit)
        records = []
        for event in events:
            message_ref = event.get("message_ref")
            if type(message_ref) is not str or not message_ref:
                continue
            record = {
                "document_ref": self.document_ref(message_ref),
                "source_ref": self.source_ref,
                "source_revision": str(event.get("revision")),
                "cursor": cursor,
                "coverage": event.get("coverage"),
                "change": dict(event),
                "append_only_duplicates_possible": True,
            }
            if with_facts:
                row = self.store.read_message(self.ctx, self.source_ref, message_ref)
                if row is not None:
                    record["author_id"] = row["member_id"]
                    record["content_sha256"] = row["content_sha256"]
                    record["message_revision"] = row["message_revision"]
                    record["source_version"] = row["source_version"]
            records.append(record)
        return cursor, tuple(records)

    def document_ref(self, message_ref: str) -> str:
        """Stable M5 document identity for one L1 message."""
        if type(message_ref) is not str or not message_ref:
            raise SourceFeedError("CANDIDATE_MESSAGE_REF_INVALID")
        return self.source_ref + "/" + message_ref

    # -- per-message facts ----------------------------------------------
    def candidate_facts(self, message_ref: str) -> dict:
        self._bind()
        """Full source fact envelope for one message (no bytes)."""
        self._require()
        row = self.store.read_message(self.ctx, self.source_ref, message_ref)
        if row is None:
            raise SourceFeedError("CANDIDATE_MESSAGE_NOT_STORED")
        origin = self.store.message_origin(self.ctx, self.source_ref, message_ref) or {}
        occurrences = self._occurrences(message_ref)
        platform_revision = row.get("platform_revision")
        projection = {
            "schema": "L1_SOURCE_FACTS_V1",
            "source_ref": self.source_ref,
            "message_ref": message_ref,
            "chat_id": row["chat_id"],
            "author_id": row["member_id"],
            "source_revision": row["message_revision"],
            "local_revision": row["message_revision"],
            "platform_revision": platform_revision,
            "platform_revision_state": "UNKNOWN" if platform_revision is None else "KNOWN",
            "source_version": row["source_version"],
            "occurred_at": row["occurred_at"],
            "content_sha256": row["content_sha256"],
            "representation": row["representation"],
            "thread": {
                "thread_id": origin.get("thread_id"),
                "root_id": origin.get("root_id"),
                "parent_id": origin.get("parent_id"),
                "basis": "runtime_event_origins.origin_json",
            },
            "hash_domain": origin.get("hash_domain"),
            "authenticated_payload_hash": origin.get("authenticated_payload_hash"),
            "withdrawn": bool(row.get("archival_status") != "STORED"),
            "occurrences": occurrences,
            "occurrence_count": len(occurrences),
        }
        projection["coverage"] = self._coverage_for(message_ref, occurrences)
        projection["index_state"] = self.index_state(message_ref)
        return projection

    def _occurrences(self, message_ref: str) -> list:
        """Occurrence-level rows from the L1 resource registry, if registered."""
        shard = self.store.shard_path(self.ctx, self.source_ref)
        if shard is None:
            return []
        try:
            with sqlite3.connect(shard.as_uri() + "?mode=ro", uri=True, timeout=5, factory=MeteredReadConnection) as db:
                db.row_factory = sqlite3.Row
                names = {r[0] for r in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'")}
                if "message_resources" not in names:
                    return []
                rows = db.execute(
                    "SELECT r.ordinal,r.file_key,r.entry_json,r.binding_json "
                    "FROM message_resources r JOIN message_resource_sets s "
                    "ON s.set_ref=r.set_ref WHERE s.message_id=? ORDER BY r.ordinal",
                    (message_ref,)).fetchall()
        except sqlite3.DatabaseError:
            return []
        out = []
        for row in rows:
            entry = json.loads(row["entry_json"]) if row["entry_json"] else {}
            binding = json.loads(row["binding_json"]) if row["binding_json"] else None
            state = (binding or {}).get("state", "PENDING_FETCH")
            out.append({
                "ordinal": row["ordinal"],
                "file_key": row["file_key"],
                "transport_type": entry.get("transport_type"),
                "storage_type": entry.get("storage_type"),
                "bytes_status": state,
                "available": state == "VERIFIED",
                "storage_ref_id": (binding or {}).get("storage_ref_id"),
                "byte_size": (binding or {}).get("byte_size"),
                "content_sha256": (binding or {}).get("content_sha256"),
                "locator_matches": self._locator_matches(binding),
            })
        return out

    def _locator_matches(self, binding) -> bool:
        if not binding or binding.get("state") != "VERIFIED":
            return False
        if self.raw_manager is None:
            return False
        locator = self.raw_manager.visibility_locator(binding.get("storage_ref_id"))
        if locator is None:
            return False
        return (locator.get("state") == "PROMOTED_TO_EVIDENCE"
                and locator.get("content_sha256") == binding.get("content_sha256")
                and locator.get("byte_size") == binding.get("byte_size")
                and locator.get("relpath") == binding.get("raw_relpath"))

    def _coverage_for(self, message_ref: str, occurrences) -> dict:
        reasons = []
        if any(not item["available"] for item in occurrences):
            reasons.append("ATTACHMENT_NOT_VERIFIED")
        if any(item["available"] and not item["locator_matches"] for item in occurrences):
            reasons.append("LOCATOR_MISMATCH")
        state = COMPLETE if not reasons else INCOMPLETE
        return {"state": state, "reasons": reasons,
                "scope": "AUTHORIZED_MESSAGE_ONLY"}

    # -- journal ---------------------------------------------------------
    def _journal(self):
        if not self.journal_path.is_file():
            return None
        return sqlite3.connect(self.journal_path.as_uri() + "?mode=ro", uri=True, timeout=5, factory=MeteredReadConnection)

    @staticmethod
    def _missing_index():
        return {"state": INCOMPLETE, "reason": "SOURCE_AUTHORITATIVE_INDEX_MISSING",
                "retry": True}

    def index_states(self, message_refs) -> dict:
        """Batch form of ``index_state``: one journal connection, one query set.

        ``coverage()`` needs this for a whole shard; calling ``index_state`` per
        message would open the journal thousands of times. The decision per
        message is identical to the single-message form.
        """
        refs = list(dict.fromkeys(message_refs))
        out = {ref: self._missing_index() for ref in refs}
        db = self._journal()
        if db is None or not refs:
            return out
        try:
            db.row_factory = sqlite3.Row
            ops = {}
            for chunk in _chunks(refs, 800):
                marks = ",".join("?" * len(chunk))
                for row in db.execute(
                        "SELECT message_id,operation_id,state,revision FROM operations "
                        "WHERE message_id IN (" + marks + ") ORDER BY revision ASC",
                        chunk):
                    # ASC order means the last row per message is the newest.
                    ops[row["message_id"]] = row
            if not ops:
                return out
            by_op = {}
            for message_ref, row in ops.items():
                by_op.setdefault(row["operation_id"], []).append(message_ref)
            components = {}
            op_ids = list(by_op)
            for chunk in _chunks(op_ids, 500):
                marks = ",".join("?" * len(chunk))
                for row in db.execute(
                        "SELECT operation_id,kind,ordinal,state,error FROM components "
                        "WHERE operation_id IN (" + marks + ") ORDER BY kind,ordinal",
                        chunk):
                    components.setdefault(row["operation_id"], []).append(dict(row))
        finally:
            db.close()
        for message_ref, op in ops.items():
            rows = components.get(op["operation_id"], [])
            pending = [item for item in rows if item["state"] != "APPLIED"]
            if op["state"] == "PARTIAL" or pending:
                out[message_ref] = {
                    "state": INCOMPLETE, "reason": "MULTI_TYPE_PARTIAL_COMMIT",
                    "retry": op["state"] in ("PENDING", "PARTIAL"),
                    "operation_state": op["state"],
                    "pending_kinds": sorted({item["kind"] for item in pending}),
                    "pending": pending}
            else:
                out[message_ref] = {
                    "state": COMPLETE, "reason": None, "retry": False,
                    "operation_state": op["state"],
                    "component_count": len(rows)}
        return out

    def index_state(self, message_ref: str) -> dict:
        """L1 operation state for one message: committed, or still partial.

        This reads the **L1 recovery journal**, not the M5 retrieval index. A
        COMPLETE answer means "Raw is durably committed and every typed
        component is APPLIED"; it says nothing about Vector/FTS coverage.
        """
        return self.index_states([message_ref])[message_ref]

    def coverage(self, *, scan_limit=None) -> dict:
        """Whole-source watermark for the authorized shard, page by page.

        ``total_authorized`` is an exact COUNT and ``scanned`` counts the rows
        this walk actually read. If a ``scan_limit`` or the feed budget stops
        the walk early, the result is INCOMPLETE with the resume cursor; it is
        never COMPLETE over a prefix.
        """
        self._bind()
        self._require()
        total_meta = self.store.message_anchor_total(self.ctx, self.source_ref)
        total = total_meta["total"]
        budget = self.max_messages if scan_limit is None else scan_limit
        if budget is not None and (
                type(budget) is not int or not 1 <= budget <= 1_000_000):
            raise ValueError("SCAN_LIMIT_OUT_OF_RANGE")
        cursor = None
        rows = []
        pages = 0
        first_version = total_meta["source_version"]
        truncated = False
        deadline = None if self.timeout_s is None else time.monotonic() + self.timeout_s
        while True:
            if deadline is not None and time.monotonic() > deadline:
                truncated = True
                break
            page = self._page(cursor)
            pages += 1
            if page["source_version"] != first_version:
                return {"schema": SCHEMA, "state": RETRY,
                        "reason": "SOURCE_REVISION_CHANGED_DURING_ENUMERATION",
                        "enumerated_version": first_version,
                        "current_version": page["source_version"],
                        "retry": True, "message_count": len(rows),
                        "total_authorized": total, "scanned": len(rows),
                        "has_more": True, "resume_cursor": cursor}
            remaining = None if budget is None else budget - len(rows)
            if remaining is not None and len(page["rows"]) > remaining:
                if remaining > 0:
                    rows.extend(page["rows"][:remaining])
                    cursor = self._row_cursor(rows[-1])
                truncated = True
                break
            rows.extend(page["rows"])
            if not page["has_more"]:
                break
            cursor = page["next_cursor"]
        refs = [row["message_ref"] for row in rows]
        states = self.index_states(refs)
        unanchorable = [row["message_ref"] for row in rows
                        if row.get("message_revision") is None]
        partial = [ref for ref in refs if states[ref]["state"] != COMPLETE]
        reasons = []
        if truncated:
            # Timeout and scan_limit share the same refusal: the walk did not
            # reach the end, so nothing here may be read as COMPLETE.
            reasons.append("CANDIDATE_ENUMERATION_TRUNCATED")
        if unanchorable:
            reasons.append("MESSAGE_REVISION_UNAVAILABLE")
        if partial:
            reasons.append("SOURCE_AUTHORITATIVE_INDEX_MISSING")
        current_version = self.store.metadata(self.ctx, self.source_ref)["version"]
        if current_version != first_version:
            return {"schema": SCHEMA, "state": RETRY,
                    "reason": "SOURCE_REVISION_CHANGED_DURING_ENUMERATION",
                    "enumerated_version": first_version,
                    "current_version": current_version,
                    "retry": True, "message_count": len(rows),
                    "total_authorized": total, "scanned": len(rows),
                    "has_more": True, "resume_cursor": cursor}
        return {
            "schema": SCHEMA,
            "source_ref": self.source_ref,
            "source_version": first_version,
            "message_count": len(rows),
            "total_authorized": total,
            "scanned": len(rows),
            "pages": pages,
            "page_size": self.page_size,
            "scan_limit": budget,
            "has_more": truncated,
            "resume_cursor": cursor if truncated else None,
            "coverage_model": "KEYSET_PAGED",
            "layers": {
                # L1 recovery journal: the original Raw write is committed and
                # every typed component reached APPLIED. This is NOT proof that
                # M5 embedded or indexed the message.
                "raw_durable": {
                    "state": COMPLETE if not partial else INCOMPLETE,
                    "basis": "recovery.operations + recovery.components",
                },
                # Attachments are a separate axis: a message can be durably
                # stored with zero downloaded bytes, or with bytes still pending.
                "attachment_availability": {
                    "state": "NOT_EVALUATED" if not rows else "SEE_CANDIDATE_FACTS",
                    "basis": "message_resources.binding_json + publication visibility",
                },
                # M5 Vector/FTS state is deliberately not inferred from the L1
                # journal; only the retrieval index can report it.
                "retrieval_index": {
                    "state": "NOT_OBSERVED",
                    "reason": "M5_VECTOR_FTS_NOT_QUERIED_HERE",
                },
            },
            "anchorable_count": len(rows) - len(unanchorable),
            "unanchorable": unanchorable,
            "messages_without_complete_index": partial,
            "watermark": {
                "max_event_time_ms": max((row.get("event_time_ms") or 0) for row in rows)
                if rows else 0,
                "max_message_revision": max((row.get("message_revision") or 0)
                                            for row in rows) if rows else 0,
            },
            "state": COMPLETE if not reasons else INCOMPLETE,
            "reasons": reasons,
            "retry": bool(reasons) and "MESSAGE_REVISION_UNAVAILABLE" not in reasons,
        }

    # -- bounded read ----------------------------------------------------
    def read_attachment(self, message_ref: str, *, ordinal: int, max_bytes: int) -> bytes:
        self._bind()
        """Bounded bytes for one occurrence, via the W7 owner contract."""
        self._require()
        facts = self.candidate_facts(message_ref)
        occurrences = facts["occurrences"]
        if type(ordinal) is not int or not 0 <= ordinal < len(occurrences):
            raise SourceFeedError("CANDIDATE_OCCURRENCE_INVALID")
        item = occurrences[ordinal]
        if not item["available"]:
            raise SourceFeedError("CANDIDATE_BYTES_NOT_VERIFIED")
        if not item["locator_matches"]:
            raise SourceFeedError("CANDIDATE_LOCATOR_MISMATCH")
        manager = self.raw_manager
        if manager is None:
            raise SourceFeedError("RAW_MANAGER_UNAVAILABLE")
        return manager.read_published_bytes_bounded(
            self._relpath_for(item["storage_ref_id"]), max_bytes=max_bytes,
            expected_sha256=item["content_sha256"],
            expected_byte_size=item["byte_size"],
            storage_ref_id=item["storage_ref_id"])

    def _relpath_for(self, storage_ref_id) -> str:
        if self.raw_manager is None:
            raise SourceFeedError("RAW_MANAGER_UNAVAILABLE")
        locator = self.raw_manager.visibility_locator(storage_ref_id)
        if locator is None:
            raise SourceFeedError("CANDIDATE_LOCATOR_MISSING")
        return locator["relpath"]

    # -- projection ------------------------------------------------------
    def projection(self, message_ref: str, *, max_bytes: int = 0) -> dict:
        self._bind()
        """Facts plus an optional bounded inline body for M5 indexing."""
        facts = self.candidate_facts(message_ref)
        body = None
        if max_bytes:
            row = self.store.read_message(self.ctx, self.source_ref, message_ref)
            raw = (row or {}).get("content") or ""
            encoded = raw.encode()
            if len(encoded) > max_bytes:
                raise SourceFeedError("PROJECTION_BODY_EXCEEDS_BOUND")
            body = {"text": raw, "byte_size": len(encoded),
                    "content_sha256": hashlib.sha256(encoded).hexdigest()}
        return {"schema": PROJECTION_SCHEMA, "facts": facts, "body": body,
                "acl_effect": "NONE", "index_effect": "NONE"}
