"""
XUANWU Flash E — Feishu History Backfill Planner & Legacy Migration Classifier (R2)

Task ID: XUANWU.STUDIO.FLASH_E.R2.THREAD_MULTIMODAL_AND_HISTORY_INTEGRATION.20261107

Role & Purpose:
1. Feishu History API Backfill Planner:
   - Offline, runnable, zero side-effect.
   - Strictly separates `chat` container and `thread` container.
   - Provides deterministic pagination, checkpointing, resume, and rate-limit backoff simulation.
   - Enforces cross-container deduplication keyed strictly by (channel_namespace, message_id).
2. Legacy Migration Classifier & Dry-Run Rehearsal:
   - Classifies legacy messages into 7 distinct provenance categories:
     1. LEGACY_REFERENCE_ONLY
     2. HISTORY_API_OBSERVED
     3. LIVE_EVENT_OBSERVED
     4. RESOURCE_BYTES_MISSING
     5. RESOURCE_BYTES_VERIFIED
     6. SOURCE_IDENTITY_UNKNOWN
     7. HISTORICAL_SCOPE_HOLD
   - Strictly rejects text-only deduplication.
   - Executes zero-write rehearsal reporting.
"""
from __future__ import annotations

import hashlib
import os
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from xcsoa_runtime.channels.feishu.history_cursor_store import (
    HistoryCursorStore,
    _UNSET as _CURSOR_UNSET,
    advance_page,
)

# 7 Provenance & Migration Classification Categories
CAT_LEGACY_REFERENCE_ONLY = "LEGACY_REFERENCE_ONLY"
CAT_HISTORY_API_OBSERVED = "HISTORY_API_OBSERVED"
CAT_LIVE_EVENT_OBSERVED = "LIVE_EVENT_OBSERVED"
CAT_RESOURCE_BYTES_MISSING = "RESOURCE_BYTES_MISSING"
CAT_RESOURCE_BYTES_VERIFIED = "RESOURCE_BYTES_VERIFIED"
CAT_SOURCE_IDENTITY_UNKNOWN = "SOURCE_IDENTITY_UNKNOWN"
CAT_HISTORICAL_SCOPE_HOLD = "HISTORICAL_SCOPE_HOLD"

MIGRATION_CATEGORIES = frozenset({
    CAT_LEGACY_REFERENCE_ONLY,
    CAT_HISTORY_API_OBSERVED,
    CAT_LIVE_EVENT_OBSERVED,
    CAT_RESOURCE_BYTES_MISSING,
    CAT_RESOURCE_BYTES_VERIFIED,
    CAT_SOURCE_IDENTITY_UNKNOWN,
    CAT_HISTORICAL_SCOPE_HOLD,
})

# Container Types
CONTAINER_CHAT = "chat"
CONTAINER_THREAD = "thread"
VALID_CONTAINERS = frozenset({CONTAINER_CHAT, CONTAINER_THREAD})


@dataclass(frozen=True)
class BackfillCheckpoint:
    """Serializable checkpoint representing backfill progress for a container."""
    container_type: str
    container_id: str
    channel_namespace: str
    page_token: Optional[str]
    processed_count: int
    is_finished: bool
    created_at_ms: int
    retry_count: int = 0
    last_error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "container_type": self.container_type,
            "container_id": self.container_id,
            "channel_namespace": self.channel_namespace,
            "page_token": self.page_token,
            "processed_count": self.processed_count,
            "is_finished": self.is_finished,
            "created_at_ms": self.created_at_ms,
            "retry_count": self.retry_count,
            "last_error": self.last_error,
        }


@dataclass(frozen=True)
class RateLimitBackoff:
    """Simulated rate limit backoff computation."""
    attempt: int
    backoff_seconds: float
    max_retries_exceeded: bool


def compute_rate_limit_backoff(attempt: int, base_seconds: float = 1.0, max_retries: int = 5) -> RateLimitBackoff:
    """Calculates exponential backoff for Feishu API rate limiting (HTTP 429 / 99991400)."""
    if attempt >= max_retries:
        return RateLimitBackoff(attempt=attempt, backoff_seconds=0.0, max_retries_exceeded=True)
    backoff = base_seconds * (2 ** attempt)
    return RateLimitBackoff(attempt=attempt, backoff_seconds=backoff, max_retries_exceeded=False)


class FeishuHistoryBackfillPlanner:
    """
    Offline Feishu History Backfill Planner.
    Simulates container pagination, checkpointing, and rate-limit backoff with zero network calls.
    """
    def __init__(
        self,
        channel_namespace: str,
        page_size: int = 50,
        max_retries: int = 5,
    ):
        self.channel_namespace = channel_namespace
        self.page_size = page_size
        self.max_retries = max_retries
        self._dedup_cache: Set[Tuple[str, str]] = set()  # (channel_namespace, message_id)

    def plan_container_sync(
        self,
        container_type: str,
        container_id: str,
        checkpoint: Optional[BackfillCheckpoint] = None,
    ) -> BackfillCheckpoint:
        """Initializes or resumes a container sync plan."""
        if container_type not in VALID_CONTAINERS:
            raise ValueError(f"INVALID_CONTAINER_TYPE: {container_type}. Must be 'chat' or 'thread'.")

        if checkpoint is not None:
            if checkpoint.container_id != container_id or checkpoint.container_type != container_type:
                raise ValueError("CHECKPOINT_CONTAINER_MISMATCH")
            return checkpoint

        return BackfillCheckpoint(
            container_type=container_type,
            container_id=container_id,
            channel_namespace=self.channel_namespace,
            page_token=None,
            processed_count=0,
            is_finished=False,
            created_at_ms=int(time.time() * 1000),
            retry_count=0,
        )

    def process_mock_page(
        self,
        checkpoint: BackfillCheckpoint,
        page_items: Sequence[Dict[str, Any]],
        has_more: bool,
        next_page_token: Optional[str],
        simulate_rate_limit: bool = False,
    ) -> Tuple[BackfillCheckpoint, List[Dict[str, Any]], Optional[RateLimitBackoff]]:
        """
        Processes a mock page of historical messages.
        Performs cross-container deduplication keyed strictly by (channel_namespace, message_id).
        Never dedups on message content/text.
        """
        if checkpoint.is_finished:
            return checkpoint, [], None

        if simulate_rate_limit:
            backoff = compute_rate_limit_backoff(checkpoint.retry_count, max_retries=self.max_retries)
            new_cp = BackfillCheckpoint(
                container_type=checkpoint.container_type,
                container_id=checkpoint.container_id,
                channel_namespace=checkpoint.channel_namespace,
                page_token=checkpoint.page_token,
                processed_count=checkpoint.processed_count,
                is_finished=backoff.max_retries_exceeded,
                created_at_ms=checkpoint.created_at_ms,
                retry_count=checkpoint.retry_count + 1,
                last_error="FEISHU_API_RATE_LIMIT_429",
            )
            return new_cp, [], backoff

        ingested: List[Dict[str, Any]] = []
        for item in page_items:
            mid = item.get("message_id", "")
            if not mid:
                continue

            dedup_key = (self.channel_namespace, mid)
            if dedup_key in self._dedup_cache:
                continue  # Skip duplicate across queries/containers

            self._dedup_cache.add(dedup_key)
            ingested.append(item)

        new_checkpoint = BackfillCheckpoint(
            container_type=checkpoint.container_type,
            container_id=checkpoint.container_id,
            channel_namespace=checkpoint.channel_namespace,
            page_token=next_page_token if has_more else None,
            processed_count=checkpoint.processed_count + len(ingested),
            is_finished=(not has_more),
            created_at_ms=checkpoint.created_at_ms,
            retry_count=0,
            last_error=None,
        )

        return new_checkpoint, ingested, None

    def resume_from_cursor_store(
        self,
        container_type: str,
        container_id: str,
        *,
        cursor_store: HistoryCursorStore,
    ) -> BackfillCheckpoint:
        """Build a checkpoint from an explicit isolated HistoryCursorStore."""
        if not isinstance(cursor_store, HistoryCursorStore):
            raise ValueError("EXPLICIT_HISTORY_CURSOR_STORE_REQUIRED")
        if container_type not in VALID_CONTAINERS:
            raise ValueError(f"INVALID_CONTAINER_TYPE: {container_type}. Must be 'chat' or 'thread'.")
        state = cursor_store.read(container_type, container_id)
        if state is None:
            return self.plan_container_sync(container_type, container_id)
        return BackfillCheckpoint(
            container_type=container_type,
            container_id=container_id,
            channel_namespace=self.channel_namespace,
            page_token=state.page_token,
            processed_count=state.processed_count,
            is_finished=state.is_finished,
            created_at_ms=int(time.time() * 1000),
            retry_count=0,
            last_error=None,
        )

    def process_page_with_cursor(
        self,
        checkpoint: BackfillCheckpoint,
        page_items: Sequence[Dict[str, Any]],
        has_more: bool,
        next_page_token: Optional[str],
        *,
        cursor_store: HistoryCursorStore,
        receipt_probe: Callable[[str], bool],
        pending_obligations: Sequence[str] = (),
        now_ms: Optional[int] = None,
        expected_version: Any = _CURSOR_UNSET,
        crash_before_cas: bool = False,
        simulate_rate_limit: bool = False,
    ) -> Tuple[BackfillCheckpoint, List[Dict[str, Any]], Optional[RateLimitBackoff], Dict[str, Any]]:
        """Commit durable Raw receipt + version-CAS cursor BEFORE advancing checkpoint.

        Caller must inject an explicit isolated HistoryCursorStore and Raw
        receipt_probe. Never opens a formal DB path or advances past failed CAS.
        """
        if not isinstance(cursor_store, HistoryCursorStore):
            raise ValueError("EXPLICIT_HISTORY_CURSOR_STORE_REQUIRED")
        if not callable(receipt_probe):
            raise ValueError("EXPLICIT_RAW_RECEIPT_PROBE_REQUIRED")
        if checkpoint.channel_namespace != self.channel_namespace:
            raise ValueError("CHECKPOINT_NAMESPACE_MISMATCH")
        if checkpoint.is_finished:
            return checkpoint, [], None, {
                "status": "ALREADY_FINISHED",
                "state": cursor_store.read(checkpoint.container_type, checkpoint.container_id),
            }
        if simulate_rate_limit:
            backoff = compute_rate_limit_backoff(checkpoint.retry_count, max_retries=self.max_retries)
            new_cp = BackfillCheckpoint(
                container_type=checkpoint.container_type,
                container_id=checkpoint.container_id,
                channel_namespace=checkpoint.channel_namespace,
                page_token=checkpoint.page_token,
                processed_count=checkpoint.processed_count,
                is_finished=backoff.max_retries_exceeded,
                created_at_ms=checkpoint.created_at_ms,
                retry_count=checkpoint.retry_count + 1,
                last_error="FEISHU_API_RATE_LIMIT_429",
            )
            return new_cp, [], backoff, {
                "status": "RATE_LIMITED_NO_CAS",
                "state": cursor_store.read(checkpoint.container_type, checkpoint.container_id),
            }

        page_message_ids: List[str] = []
        pending_items: List[Dict[str, Any]] = []
        for item in page_items:
            mid = item.get("message_id", "")
            if not mid:
                continue
            page_message_ids.append(mid)
            if (self.channel_namespace, mid) not in self._dedup_cache:
                pending_items.append(item)

        effective_now = int(time.time() * 1000) if now_ms is None else now_ms
        cas_result = advance_page(
            cursor_store,
            container_type=checkpoint.container_type,
            container_id=checkpoint.container_id,
            page_message_ids=page_message_ids,
            next_page_token=next_page_token if has_more else None,
            page_has_more=has_more,
            receipt_probe=receipt_probe,
            pending_obligations=tuple(pending_obligations),
            now_ms=effective_now,
            crash_before_cas=crash_before_cas,
            expected_version=expected_version,
        )
        if cas_result["status"] != "ADVANCED":
            held_cp = BackfillCheckpoint(
                container_type=checkpoint.container_type,
                container_id=checkpoint.container_id,
                channel_namespace=checkpoint.channel_namespace,
                page_token=checkpoint.page_token,
                processed_count=checkpoint.processed_count,
                is_finished=False,
                created_at_ms=checkpoint.created_at_ms,
                retry_count=checkpoint.retry_count,
                last_error=f"CURSOR_{cas_result['status']}",
            )
            return held_cp, [], None, cas_result

        for item in pending_items:
            self._dedup_cache.add((self.channel_namespace, item["message_id"]))
        state = cas_result["current"]
        new_checkpoint = BackfillCheckpoint(
            container_type=checkpoint.container_type,
            container_id=checkpoint.container_id,
            channel_namespace=checkpoint.channel_namespace,
            page_token=state.page_token,
            processed_count=state.processed_count,
            is_finished=state.is_finished,
            created_at_ms=checkpoint.created_at_ms,
            retry_count=0,
            last_error=None,
        )
        return new_checkpoint, pending_items, None, cas_result


@dataclass(frozen=True)
class ClassifiedMessage:
    """A historical or inbound message classified by provenance category."""
    channel_namespace: str
    message_id: str
    revision: Optional[int]
    category: str
    content_text: str
    sender_id: str
    resources: Tuple[Dict[str, Any], ...]
    holds: Tuple[str, ...] = field(default_factory=tuple)


class LegacyMigrationClassifier:
    """
    Classifies legacy messages from studio.db or history feeds into the 7 categories.
    Strictly enforces identity-based deduplication: (channel_namespace, message_id, revision).
    Rejects text-only deduplication.
    """
    def __init__(self, channel_namespace: str):
        self.channel_namespace = channel_namespace
        self._identity_seen: Set[Tuple[str, str, Optional[int]]] = set()

    def classify_message(
        self,
        raw_dict: Dict[str, Any],
        *,
        source_origin_type: str = "LEGACY_DB",
        audience_verified: bool = False,
        base_dir: Optional[str] = None,
    ) -> Tuple[ClassifiedMessage, bool]:
        """
        Classifies a single message record.
        Returns (ClassifiedMessage, is_duplicate).
        """
        mid = raw_dict.get("message_id") or raw_dict.get("id") or ""
        sender = raw_dict.get("sender_id") or raw_dict.get("sender") or ""
        content = raw_dict.get("content_text") or raw_dict.get("content") or ""
        revision = raw_dict.get("source_revision") or raw_dict.get("revision")

        ident_key = (self.channel_namespace, mid, revision)
        if ident_key in self._identity_seen:
            # Duplicate by identity
            return ClassifiedMessage(
                channel_namespace=self.channel_namespace,
                message_id=mid,
                revision=revision,
                category=CAT_LEGACY_REFERENCE_ONLY,
                content_text=content,
                sender_id=sender,
                resources=(),
                holds=("DUPLICATE_IDENTITY_DROPPED",),
            ), True

        self._identity_seen.add(ident_key)

        holds: List[str] = []
        # Check sender identity
        if not sender or sender == "unknown":
            return ClassifiedMessage(
                channel_namespace=self.channel_namespace,
                message_id=mid,
                revision=revision,
                category=CAT_SOURCE_IDENTITY_UNKNOWN,
                content_text=content,
                sender_id=sender,
                resources=(),
                holds=("SENDER_IDENTITY_UNKNOWN",),
            ), False

        # Check audience / consent verification
        if not audience_verified:
            holds.append("HISTORICAL_SCOPE_UNVERIFIED")

        # Classify origin
        if source_origin_type == "LIVE_EVENT":
            cat = CAT_LIVE_EVENT_OBSERVED
        elif source_origin_type == "HISTORY_API":
            cat = CAT_HISTORY_API_OBSERVED
        else:
            cat = CAT_LEGACY_REFERENCE_ONLY

        if not audience_verified:
            cat = CAT_HISTORICAL_SCOPE_HOLD

        # Resource verification
        raw_res = raw_dict.get("resources") or []
        classified_res: List[Dict[str, Any]] = []
        for r in raw_res:
            res_dict = dict(r)
            local_path = res_dict.get("local_path")
            expected_sha = res_dict.get("sha256_hash")

            if local_path and os.path.exists(local_path) and os.path.isfile(local_path):
                # Verify bytes
                try:
                    with open(local_path, "rb") as f:
                        data = f.read()
                    actual_sha = hashlib.sha256(data).hexdigest()
                    if expected_sha and actual_sha != expected_sha:
                        res_dict["byte_status"] = CAT_RESOURCE_BYTES_MISSING
                        holds.append(f"RESOURCE_SHA256_MISMATCH:{res_dict.get('resource_key')}")
                    else:
                        res_dict["byte_status"] = CAT_RESOURCE_BYTES_VERIFIED
                except Exception:
                    res_dict["byte_status"] = CAT_RESOURCE_BYTES_MISSING
                    holds.append(f"RESOURCE_READ_ERROR:{res_dict.get('resource_key')}")
            else:
                res_dict["byte_status"] = CAT_RESOURCE_BYTES_MISSING
                holds.append(f"RESOURCE_BYTES_ABSENT:{res_dict.get('resource_key')}")

            classified_res.append(res_dict)

        return ClassifiedMessage(
            channel_namespace=self.channel_namespace,
            message_id=mid,
            revision=revision,
            category=cat,
            content_text=content,
            sender_id=sender,
            resources=tuple(classified_res),
            holds=tuple(holds),
        ), False


@dataclass(frozen=True)
class DryRunRehearsalReport:
    """Summary report of legacy migration dry-run."""
    channel_namespace: str
    total_scanned: int
    unique_messages: int
    duplicates_dropped: int
    category_counts: Dict[str, int]
    resources_scanned: int
    resources_bytes_verified: int
    resources_bytes_missing: int
    total_holds: int
    migration_verdict: str


def run_legacy_dry_run_rehearsal(
    channel_namespace: str,
    raw_records: Sequence[Dict[str, Any]],
    *,
    audience_verified: bool = False,
) -> DryRunRehearsalReport:
    """
    Executes a dry-run migration rehearsal with ZERO writes to any database.
    Audits classification, duplicates, and missing resource bytes.
    """
    classifier = LegacyMigrationClassifier(channel_namespace)
    counts: Dict[str, int] = {cat: 0 for cat in MIGRATION_CATEGORIES}
    dup_count = 0
    unique_count = 0
    res_scanned = 0
    res_verified = 0
    res_missing = 0
    total_holds = 0

    for record in raw_records:
        classified, is_dup = classifier.classify_message(
            record,
            source_origin_type=record.get("origin_type", "LEGACY_DB"),
            audience_verified=audience_verified,
        )
        if is_dup:
            dup_count += 1
            continue

        unique_count += 1
        counts[classified.category] = counts.get(classified.category, 0) + 1
        total_holds += len(classified.holds)

        for r in classified.resources:
            res_scanned += 1
            if r.get("byte_status") == CAT_RESOURCE_BYTES_VERIFIED:
                res_verified += 1
            else:
                res_missing += 1

    verdict = "REHEARSAL_SUCCESS_MIGRATION_HELD" if total_holds > 0 else "REHEARSAL_SUCCESS_READY"

    return DryRunRehearsalReport(
        channel_namespace=channel_namespace,
        total_scanned=len(raw_records),
        unique_messages=unique_count,
        duplicates_dropped=dup_count,
        category_counts=counts,
        resources_scanned=res_scanned,
        resources_bytes_verified=res_verified,
        resources_bytes_missing=res_missing,
        total_holds=total_holds,
        migration_verdict=verdict,
    )
