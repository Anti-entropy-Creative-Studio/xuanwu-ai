"""Host-facing history backfill for pages committed by registered ingress.

Turns the W7 cursor candidate into a Host-shaped adapter:

    page frames -> original ingress/ingest -> CB3/L1 durable receipt -> cursor CAS

W9 hardening
------------
* Page identity is enforced: a non-first page must present the exact
  ``expected_page_token`` the cursor is holding, so an out-of-order or skipped
  page can never advance the cursor. Two pages of the same token cannot both
  advance (the second sees a token mismatch, not a silent double-count).
* ``processed_count`` cannot be inflated by a duplicated message id inside one
  page.
* Edit/recall frames travel in a separate lane: they are recorded, never
  ingested as new messages, never counted as page content and never create a
  second Raw. ``upstream_capture_supported`` stays false.
* ``expected_version`` is always resolved here and passed explicitly, so the CAS
  is real rather than accidentally self-satisfying.

Only the original L1 receipt authority may certify a message as durable. This
module never accepts a caller-supplied boolean, never writes Raw, and never
creates a second truth store. Product catch-up binds the writer and store to
the service control root.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Optional, Sequence

from xcsoa_runtime.channels.feishu.history_cursor_store import (
    CursorStoreError,
    HistoryCursorStore,
    advance_page,
)
from xcsoa_runtime.evidence.l1.l1_source_receipt import L1MessageNotStored

_PAGE_TOKEN_UNSET = object()
_HEX64 = frozenset("0123456789abcdef")


class ReceiptProbeError(ValueError):
    pass


class L1DurableReceiptProbe:
    """Certifies durability through the original sealed-receipt authority."""

    def __init__(self, receipt_authority, source_ref: str) -> None:
        if not callable(getattr(receipt_authority, "issue", None)):
            raise ReceiptProbeError("ORIGINAL_RECEIPT_AUTHORITY_REQUIRED")
        if type(source_ref) is not str or not source_ref:
            raise ReceiptProbeError("SOURCE_REF_REQUIRED")
        self._authority = receipt_authority
        self._source_ref = source_ref

    def for_context(self, ctx) -> Callable[[str], bool]:
        """Bind one authenticated context; the probe is per-run, not ambient."""
        if ctx is None:
            raise ReceiptProbeError("AUTHENTICATED_CONTEXT_REQUIRED")

        def probe(message_id: str) -> bool:
            if type(message_id) is not str or not message_id:
                return False
            try:
                self._authority.issue(ctx, self._source_ref, message_id)
                return True
            except L1MessageNotStored:
                return False

        return probe


@dataclass(frozen=True)
class LifecycleNote:
    """Recorded, never ingested: the product has no upstream tombstone feed."""
    event_id: str
    message_id: str
    event_type: str
    upstream_capture_supported: bool
    effect: str = "ISOLATED_SINK_ONLY"

    def to_dict(self) -> dict:
        return {"event_id": self.event_id, "message_id": self.message_id,
                "event_type": self.event_type,
                "upstream_capture_supported": self.upstream_capture_supported,
                "effect": self.effect}


@dataclass(frozen=True)
class PageReceipt:
    container_type: str
    container_id: str
    status: str
    ingested: tuple
    missing_receipts: tuple
    cursor_version: Optional[int]
    page_token: Optional[str]
    is_finished: bool
    detail: str = ""
    lifecycle: tuple = ()
    provenance_sha256: Optional[str] = None

    def as_dict(self) -> dict:
        return {
            "container_type": self.container_type, "container_id": self.container_id,
            "status": self.status, "ingested": list(self.ingested),
            "missing_receipts": list(self.missing_receipts),
            "cursor_version": self.cursor_version, "page_token": self.page_token,
            "is_finished": self.is_finished, "detail": self.detail,
            "lifecycle": [n.to_dict() for n in self.lifecycle],
            "provenance_sha256": self.provenance_sha256,
        }


class HistoryBackfillHost:
    """One bounded page at a time; no scheduler, no queue, no retry loop."""

    def __init__(self, *, cursor_store: HistoryCursorStore,
                 probe: L1DurableReceiptProbe,
                 now_ms: Callable[[], int]) -> None:
        if type(cursor_store) is not HistoryCursorStore:
            raise CursorStoreError("ORIGINAL_CURSOR_STORE_REQUIRED")
        if type(probe) is not L1DurableReceiptProbe:
            raise ReceiptProbeError("ORIGINAL_L1_RECEIPT_PROBE_REQUIRED")
        if not callable(now_ms):
            raise ReceiptProbeError("CLOCK_REQUIRED")
        self.store = cursor_store
        self.probe = probe
        self.now_ms = now_ms

    def run_page(
        self,
        *,
        ctx,
        container_type: str,
        container_id: str,
        frames: Sequence,
        ingest: Callable[[object], dict],
        next_page_token: Optional[str],
        has_more: bool,
        pending_obligations: Sequence[str] = (),
        expected_version: object = None,
        expected_page_token: object = _PAGE_TOKEN_UNSET,
        lifecycle_frames: Sequence = (),
        provenance_sha256: Optional[str] = None,
        crash_before_cas: bool = False,
    ) -> PageReceipt:
        if not callable(ingest):
            raise ReceiptProbeError("ORIGINAL_INGEST_CALLABLE_REQUIRED")
        if provenance_sha256 is not None:
            if (type(provenance_sha256) is not str or len(provenance_sha256) != 64
                    or any(c not in _HEX64 for c in provenance_sha256.lower())):
                raise ReceiptProbeError("PROVENANCE_SHA256_INVALID")

        notes = self._lifecycle(lifecycle_frames)
        ingested: list[str] = []
        seen: set = set()
        for frame in frames:
            outcome = ingest(frame)
            if type(outcome) is not dict:
                raise ReceiptProbeError("INGEST_OUTCOME_SHAPE_REQUIRED")
            status = outcome.get("status")
            if status not in ("INGESTED", "APPLIED", "DUPLICATE"):
                return PageReceipt(container_type, container_id, "INGEST_FAILED",
                                   tuple(ingested), (), self._version(container_type, container_id),
                                   None, False, detail=str(status), lifecycle=notes,
                                   provenance_sha256=provenance_sha256)
            message_id = outcome.get("message_id")
            if type(message_id) is not str or not message_id:
                raise ReceiptProbeError("INGEST_MESSAGE_ID_REQUIRED")
            if message_id in seen:
                # One page, one message: a duplicate id would double-count the
                # cursor and could re-run a side effect downstream.
                return PageReceipt(container_type, container_id, "DUPLICATE_MESSAGE_IN_PAGE",
                                   tuple(ingested), (message_id,),
                                   self._version(container_type, container_id),
                                   None, False, detail=message_id, lifecycle=notes,
                                   provenance_sha256=provenance_sha256)
            seen.add(message_id)
            ingested.append(message_id)

        # The ingest owner may replace the current context per delivery; ask it
        # for the final one rather than trusting a stale caller snapshot.
        if callable(ctx):
            ctx = ctx()

        state = self.store.read(container_type, container_id)
        # Version first: a stale writer must lose on CAS semantics, not be
        # reclassified as a page-token problem.
        if expected_version is not None and (state is None
                                            or state.version != expected_version):
            return PageReceipt(container_type, container_id, "CONFLICT",
                               tuple(ingested), (),
                               (state.version if state else None),
                               (state.page_token if state else None),
                               bool(state.is_finished) if state else False,
                               detail=f"stale expected_version={expected_version}",
                               lifecycle=notes, provenance_sha256=provenance_sha256)
        token_check = self._check_page_token(state, expected_page_token)
        if token_check is not None:
            return PageReceipt(container_type, container_id, token_check,
                               tuple(ingested), (),
                               (state.version if state else None),
                               (state.page_token if state else None),
                               bool(state.is_finished) if state else False,
                               detail=self._token_detail(state, expected_page_token),
                               lifecycle=notes, provenance_sha256=provenance_sha256)

        resolved_version = state.version if state is not None else None
        try:
            outcome = advance_page(
                self.store, container_type=container_type, container_id=container_id,
                page_message_ids=tuple(ingested), next_page_token=next_page_token,
                page_has_more=has_more,
                receipt_probe=self.probe.for_context(ctx),
                pending_obligations=tuple(pending_obligations),
                now_ms=self.now_ms(), crash_before_cas=crash_before_cas,
                expected_version=resolved_version)
        except CursorStoreError as exc:
            return PageReceipt(container_type, container_id, "REJECTED",
                               tuple(ingested), (), self._version(container_type, container_id),
                               None, False, detail=str(exc), lifecycle=notes,
                               provenance_sha256=provenance_sha256)
        current = outcome.get("current")
        return PageReceipt(
            container_type=container_type, container_id=container_id,
            status=outcome["status"], ingested=tuple(ingested),
            missing_receipts=tuple(outcome.get("missing", ())),
            cursor_version=(current.version if current else None),
            page_token=(current.page_token if current else None),
            is_finished=(current.is_finished if current else False),
            detail="" if outcome["status"] == "ADVANCED" else str(outcome.get("expected_version")),
            lifecycle=notes, provenance_sha256=provenance_sha256)

    @staticmethod
    def _check_page_token(state, expected_page_token) -> Optional[str]:
        if state is None:
            if expected_page_token is not _PAGE_TOKEN_UNSET and expected_page_token is not None:
                return "PAGE_TOKEN_UNEXPECTED"
            return None
        if state.is_finished and state.page_token is None:
            return "ALREADY_FINISHED"
        if expected_page_token is _PAGE_TOKEN_UNSET:
            return "PAGE_TOKEN_REQUIRED"
        if expected_page_token != state.page_token:
            return "PAGE_TOKEN_MISMATCH"
        return None

    @classmethod
    def check_window_page(cls, state, version, token, *, replace_expired=False):
        """Reject stale responses before a recurring source changes any Raw rows."""
        if (state.version if state else None) != version:
            return "CONFLICT"
        if state is not None and (state.is_finished or replace_expired) and token is None:
            return None
        return cls._check_page_token(state, token)

    @staticmethod
    def _token_detail(state, expected_page_token) -> str:
        held = "ABSENT" if state is None else state.page_token
        wanted = "UNSET" if expected_page_token is _PAGE_TOKEN_UNSET else expected_page_token
        return f"held={held} expected={wanted}"

    @staticmethod
    def _lifecycle(lifecycle_frames: Sequence) -> tuple:
        notes = []
        for frame in lifecycle_frames:
            notes.append(LifecycleNote(
                event_id=str(getattr(frame, "event_id", "")),
                message_id=str(getattr(frame, "message_id", "")),
                event_type=str(getattr(frame, "event_type", "UNKNOWN")),
                upstream_capture_supported=bool(
                    getattr(frame, "upstream_capture_supported", False))))
        return tuple(notes)

    def _version(self, container_type: str, container_id: str) -> Optional[int]:
        state = self.store.read(container_type, container_id)
        return state.version if state else None

    def resume(self, *, container_type: str, container_id: str) -> Optional[dict]:
        state = self.store.read(container_type, container_id)
        if state is None:
            return None
        return {"container_type": state.container_type, "container_id": state.container_id,
                "version": state.version, "page_token": state.page_token,
                "processed_count": state.processed_count, "is_finished": state.is_finished,
                "pending_obligations": list(state.pending_obligations),
                "coverage_sha256": state.coverage_sha256}
