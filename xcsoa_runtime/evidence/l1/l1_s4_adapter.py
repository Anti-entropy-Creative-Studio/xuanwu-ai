"""
XUANWU Flash E — L1 S4 Batch Reader Adapter & Audit Layer (R2)

Task ID: XUANWU.STUDIO.FLASH_E.R2.THREAD_MULTIMODAL_AND_HISTORY_INTEGRATION.20261107

Role & Purpose:
Adapts and audits the output of Flash D's L1 S4 batch reader:
`ChatShardStore.read_thread_evidence(ctx, source_ref, thread_id, authority=...)`

G1 Independent Audit Findings addressed:
1. Flash D returns coverage='COMPLETE' whenever `mid == thread_id` (has_root=True),
   completely ignoring missing intermediate `parent_id` references within the thread.
2. Incomplete pagination (more replies exist on platform or in feed) is not signaled.
3. If new messages have arrived in the store (or store version has advanced),
   the caller must be able to detect staleness / freshness changes.
4. Multi-attachment messages (>= 2) trigger fail-closed `MultiAttachmentOwnerSchemaPending`
   or are held without fabricating single-column lossy projections.
5. Preserves multi-author attribution and resource-to-message integrity without cross-author leakage.
6. Does NOT fake or mint SourceReceipts; reports receipt status honestly:
   - VERIFIED_L1_RECEIPT (when issued by real authority)
   - UNVERIFIED_SOURCE_HOLD (when authority was omitted or unavailable)
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from xcsoa_runtime.evidence.l1.e3_owner_proof import OwnerProofError
from xcsoa_runtime.evidence.l1.e3_owner_proof import live_verify_receipt
from xcsoa_runtime.channels.feishu.message_resources.feishu_models import FeishuRawMessage
from xcsoa_runtime.channels.feishu.message_resources.feishu_models import FeishuResourceRef
from xcsoa_runtime.channels.feishu.message_resources.feishu_models import FeishuThread
from xcsoa_runtime.channels.feishu.message_resources.thread_topology_parser import NormalizedThreadMessage
from xcsoa_runtime.channels.feishu.message_resources.thread_topology_parser import RECEIPT_STATUSES
from xcsoa_runtime.channels.feishu.message_resources.thread_topology_parser import ThreadTopologyBundle

# Coverage Audit Statuses
AUDITED_COVERAGE_COMPLETE = "COMPLETE"
AUDITED_COVERAGE_PARTIAL_ROOT_MISSING = "PARTIAL_ROOT_MISSING"
AUDITED_COVERAGE_PARTIAL_PARENT_MISSING = "PARTIAL_PARENT_MISSING"
AUDITED_COVERAGE_PARTIAL_PAGINATION_PENDING = "PARTIAL_PAGINATION_PENDING"
AUDITED_COVERAGE_PARTIAL_UPSTREAM_HOLD = "PARTIAL_UPSTREAM_HOLD"
AUDITED_COVERAGE_PARTIAL_UPSTREAM_COVERAGE = "PARTIAL_UPSTREAM_COVERAGE"
AUDITED_COVERAGE_NONE = "NONE"

# Freshness Statuses
FRESHNESS_CURRENT = "CURRENT"
FRESHNESS_STALE = "STALE_STORE_VERSION"

# Multimodal Byte Statuses
RESOURCE_BYTES_VERIFIED = "RESOURCE_BYTES_VERIFIED"
RESOURCE_BYTES_MISSING = "RESOURCE_BYTES_MISSING"
RESOURCE_REFERENCE_ONLY = "REFERENCE_ONLY"


def _freeze(value):
    """Recursively freeze dict/list/set evidence so callers cannot mutate it."""
    if isinstance(value, dict):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(item) for item in value)
    if isinstance(value, tuple):
        return tuple(_freeze(item) for item in value)
    if isinstance(value, set):
        return frozenset(_freeze(item) for item in value)
    return value


@dataclass(frozen=True)
class AuditedThreadEvidence:
    """
    Audited thread evidence produced by Flash E adapting Flash D's S4 batch reader.
    Corrects coverage gaps and enforces provenance & receipt honesty.
    """
    thread_id: str
    source_ref: str
    chat_id: str
    source_version: int
    raw_status: str
    raw_coverage: str
    audited_coverage: str
    has_root: bool
    missing_parents: Tuple[str, ...]
    has_pagination_pending: bool
    freshness_status: str
    receipt_status: str
    messages: Tuple[Dict[str, Any], ...]
    root_message: Optional[Dict[str, Any]]
    replies: Tuple[Dict[str, Any], ...]
    authors: Tuple[str, ...]
    all_resources: Tuple[Dict[str, Any], ...]
    multi_attachment_hold: bool
    missing_report: Optional[str] = None
    receipts_verified_count: int = 0
    receipts_present_count: int = 0
    receipts_absent_count: int = 0
    receipt_hold_reason: Optional[str] = None
    receipt_status_basis: str = "UNVERIFIED"
    upstream_status: str = ""
    upstream_coverage: str = ""

    def to_f0_topology_bundle(
        self,
        *,
        channel_namespace: str = "",
        candidate_tags: Sequence[str] = (),
        receipt_authority: Optional[Any] = None,
        l1_context: Optional[Any] = None,
        now_ms: Optional[int] = None,
        policy_epoch: Optional[Any] = None,
        require_exact_version: bool = False,
    ) -> ThreadTopologyBundle:
        """
        Converts the audited thread evidence into the deterministic F0 ThreadTopologyBundle contract.
        Honors real receipt status without forgery.
        """
        # Convert root if present
        root_raw = None
        if self.root_message:
            root_raw = self._dict_to_raw_message(self.root_message, channel_namespace)

        replies_raw = tuple(
            self._dict_to_raw_message(rep, channel_namespace)
            for rep in self.replies
        )

        all_res_refs = tuple(
            FeishuResourceRef(
                carrier_message_id=r.get("message_id") or r.get("carrier_message_id") or "om_unknown",
                file_key=r.get("resource_key") or r.get("file_key") or "key_unknown",
                resource_type=r.get("file_type") if r.get("file_type") in ("file", "image") else "file",
                file_name=r.get("file_name") or "unnamed_resource",
                download_state=r.get("download_state") or r.get("download_status") or "REFERENCE_ONLY",
                local_storage_path=Path(r["local_path"]) if r.get("local_path") else None,
                byte_size=r.get("file_size") or r.get("byte_size"),
                content_sha256=r.get("sha256_hash") or r.get("content_sha256"),
            )
            for r in self.all_resources
        )

        root_state = "VERIFIED" if self.has_root else "ROOT_MISSING"

        final_status = "UNVERIFIED_SOURCE_HOLD"
        final_basis = "UNVERIFIED"
        root_status = "UNVERIFIED_SOURCE_HOLD"
        if self.receipt_status == "VERIFIED_L1_RECEIPT":
            if receipt_authority is None or l1_context is None:
                final_basis = "FINAL_LIVE_REVALIDATION_REQUIRED"
            else:
                try:
                    for message in self.messages:
                        live_verify_receipt(
                            receipt_authority, message.get("source_receipt"),
                            message, l1_context=l1_context,
                            source_ref=self.source_ref, scope_ref=self.chat_id,
                            policy_epoch=policy_epoch, now_ms=now_ms,
                            require_exact_version=require_exact_version,
                        )
                    final_status = "VERIFIED_L1_RECEIPT"
                    final_basis = "FINAL_LIVE_REVALIDATION"
                    root_status = "VERIFIED_L1_RECEIPT"
                except OwnerProofError:
                    final_basis = "FINAL_LIVE_REVALIDATION_FAILED"
                except Exception:
                    final_basis = "FINAL_LIVE_REVALIDATION_FAILED"

        return ThreadTopologyBundle(
            thread_id=self.thread_id,
            chat_id=self.chat_id,
            channel_namespace=channel_namespace,
            root_message=root_raw,
            replies=replies_raw,
            root_state=root_state,
            coverage=self.audited_coverage,
            missing_parents=self.missing_parents,
            authors=self.authors,
            all_resources=all_res_refs,
            source_version=self.source_version,
            receipt_status=final_status,
            receipt_status_basis=final_basis,
            root_receipt_status=root_status,
            semantic_candidate_tags=tuple(candidate_tags),
        )

    @staticmethod
    def _dict_to_raw_message(m: Dict[str, Any], channel_namespace: str) -> FeishuRawMessage:
        mid = m.get("message_ref", "") or m.get("message_id", "")
        res_list = [
            FeishuResourceRef(
                carrier_message_id=mid,
                file_key=r.get("resource_key") or r.get("file_key") or "key_unknown",
                resource_type=r.get("file_type") if r.get("file_type") in ("file", "image") else "file",
                file_name=r.get("file_name") or "unnamed_resource",
                download_state=r.get("download_state") or r.get("download_status") or "REFERENCE_ONLY",
                local_storage_path=Path(r["local_path"]) if r.get("local_path") else None,
                byte_size=r.get("file_size") or r.get("byte_size"),
                content_sha256=r.get("sha256_hash") or r.get("content_sha256"),
            )
            for r in m.get("resources", [])
        ]
        return FeishuRawMessage(
            message_id=mid,
            chat_id=m.get("chat_id") or (channel_namespace.split(":")[-1] if channel_namespace else ""),
            chat_type="group",
            sender_open_id=m.get("author_id") or m.get("sender_id") or "ou_unknown",
            sender_type="user",
            msg_type="text",
            content_text=m.get("content", ""),
            raw_content_json=json.dumps({"text": m.get("content", "")}),
            create_time_ms=m.get("event_time_ms", 0),
            update_time_ms=None,
            deleted=False,
            updated=False,
            thread_id=m.get("thread_id"),
            root_id=m.get("root_id"),
            parent_id=m.get("parent_id"),
            source_revision=(
                m.get("message_revision")
                if m.get("message_revision") is not None
                else m.get("source_revision", 1)),
            source_version=m.get("source_version", 1),
            resources=tuple(res_list),
        )


def adapt_l1_s4_thread_evidence(
    s4_result: Dict[str, Any],
    *,
    expected_has_more: bool = False,
    current_store_version: Optional[int] = None,
    channel_namespace: str = "",
    receipt_authority: Optional[Any] = None,
    now_ms: Optional[int] = None,
    l1_context: Optional[Any] = None,
    policy_epoch: Optional[Any] = None,
    require_exact_version: bool = False,
) -> AuditedThreadEvidence:
    """
    Adapts and audits Flash D's `read_thread_evidence` output.

    Audit logic:
    1. Structure Validation: Ensures required keys are present.
    2. Missing Parent Audit:
       Inspects all messages. If message has `parent_id` and `parent_id != thread_id`
       and `parent_id not in all_mids`, records `missing_parents`.
       If missing parents exist -> audited_coverage = "PARTIAL_PARENT_MISSING".
    3. Root Presence Audit:
       If `has_root` is False -> audited_coverage = "PARTIAL_ROOT_MISSING".
    4. Pagination Audit:
       If `expected_has_more` is True -> audited_coverage = "PARTIAL_PAGINATION_PENDING".
    5. Coverage Determination:
       Only returns "COMPLETE" if root exists, no parents are missing, and no pagination is pending.
    6. Freshness Audit:
       If `current_store_version` is provided and exceeds `source_version`, flags "STALE_STORE_VERSION".
    7. Multi-Attachment Audit:
       Detects messages with >= 2 resources and flags `multi_attachment_hold`.
    8. Receipt Audit:
       Verifies presence of sealed `source_receipt` on messages:
       - If all have valid receipt: "VERIFIED_L1_RECEIPT"
       - If some have receipt: "PARTIAL_RECEIPT"
       - If none: "UNVERIFIED_SOURCE_HOLD"
       Never fabricates or substitutes receipts.
    9. Multi-Author and Resource Attribution:
       Preserves author_id and resources for each individual message without cross-author mixing.
    """
    if not isinstance(s4_result, dict):
        raise TypeError("s4_result must be a dictionary")

    thread_id = s4_result.get("thread_id", "")
    source_ref = s4_result.get("source_ref", "")
    source_version = s4_result.get("source_version", 0)
    raw_status = s4_result.get("status", "NOT_FOUND")
    raw_coverage = s4_result.get("coverage", "NONE")
    messages = s4_result.get("messages", [])

    if raw_status == "NOT_FOUND" or not messages:
        return AuditedThreadEvidence(
            thread_id=thread_id,
            source_ref=source_ref,
            chat_id="",
            source_version=source_version,
            raw_status="NOT_FOUND",
            raw_coverage="NONE",
            audited_coverage=AUDITED_COVERAGE_NONE,
            has_root=False,
            missing_parents=(),
            has_pagination_pending=expected_has_more,
            freshness_status=FRESHNESS_CURRENT,
            receipt_status="NO_RECEIPT_AVAILABLE",
            messages=(),
            root_message=None,
            replies=(),
            authors=(),
            all_resources=(),
            multi_attachment_hold=False,
            missing_report="NO_MESSAGES_FOUND",
        )

    # Collect message IDs and locate root
    all_mids: Set[str] = set()
    chat_id = messages[0].get("chat_id", "")
    root_message: Optional[Dict[str, Any]] = None
    replies_list: List[Dict[str, Any]] = []
    seen_authors: Set[str] = set()
    authors_ordered: List[str] = []
    all_res: List[Dict[str, Any]] = []
    multi_attachment_flag = False

    receipts_present_count = 0
    receipts_verified_count = 0
    receipt_hold_reasons: List[str] = []

    for msg in messages:
        mid = msg.get("message_ref", "")
        all_mids.add(mid)
        author = msg.get("author_id", "")
        if author and author not in seen_authors:
            seen_authors.add(author)
            authors_ordered.append(author)

        resources = msg.get("resources", [])
        if len(resources) >= 2:
            multi_attachment_flag = True
        for r in resources:
            all_res.append(r)

        rcpt = msg.get("source_receipt")
        if rcpt is not None:
            receipts_present_count += 1
            try:
                live_verify_receipt(
                    receipt_authority, rcpt, msg,
                    l1_context=l1_context,
                    source_ref=source_ref,
                    scope_ref=msg.get("chat_id") or chat_id,
                    policy_epoch=policy_epoch,
                    now_ms=now_ms,
                    require_exact_version=require_exact_version,
                )
                receipts_verified_count += 1
            except OwnerProofError as exc:
                receipt_hold_reasons.append(str(exc))
            except Exception as exc:
                receipt_hold_reasons.append(
                    f"RECEIPT_VERIFICATION_FAILED: {str(exc).split(':', 1)[0]}")
        else:
            receipt_hold_reasons.append("RECEIPT_ABSENT")

        if mid == thread_id:
            root_message = msg
        else:
            replies_list.append(msg)

    # Auditing Parent Chains
    missing_parents_list: List[str] = []
    for reply in replies_list:
        parent_id = reply.get("parent_id")
        # If parent_id is specified, not equal to thread_id / root_id, and not in all_mids
        if parent_id and parent_id != thread_id and parent_id not in all_mids:
            if parent_id not in missing_parents_list:
                missing_parents_list.append(parent_id)

    has_root = (root_message is not None)

    # Auditing Coverage: an upstream HOLD/PARTIAL is never upgraded locally.
    upstream_has_more = bool(s4_result.get("has_more", False))
    pagination_pending = bool(
        expected_has_more or upstream_has_more
        or raw_coverage == AUDITED_COVERAGE_PARTIAL_PAGINATION_PENDING)
    missing_report = None
    if raw_status not in ("FOUND", "OK"):
        audited_coverage = AUDITED_COVERAGE_PARTIAL_UPSTREAM_HOLD
        missing_report = f"UPSTREAM_STATUS_{raw_status or 'UNKNOWN'}"
    elif raw_coverage == AUDITED_COVERAGE_NONE:
        audited_coverage = AUDITED_COVERAGE_NONE
        missing_report = "UPSTREAM_COVERAGE_NONE"
    elif raw_coverage == AUDITED_COVERAGE_PARTIAL_ROOT_MISSING or not has_root:
        audited_coverage = AUDITED_COVERAGE_PARTIAL_ROOT_MISSING
        missing_report = "ROOT_MESSAGE_ABSENT"
    elif (raw_coverage == AUDITED_COVERAGE_PARTIAL_PARENT_MISSING
          or missing_parents_list):
        audited_coverage = AUDITED_COVERAGE_PARTIAL_PARENT_MISSING
        missing_report = f"PARENT_MESSAGE_MISSING: {','.join(missing_parents_list)}"
    elif pagination_pending:
        audited_coverage = AUDITED_COVERAGE_PARTIAL_PAGINATION_PENDING
        missing_report = "PAGINATION_PENDING_MORE_PAGES"
    elif raw_coverage != AUDITED_COVERAGE_COMPLETE:
        audited_coverage = AUDITED_COVERAGE_PARTIAL_UPSTREAM_COVERAGE
        missing_report = f"UPSTREAM_COVERAGE_{raw_coverage or 'UNKNOWN'}"
    else:
        audited_coverage = AUDITED_COVERAGE_COMPLETE

    # Auditing Freshness
    if current_store_version is not None and current_store_version > source_version:
        freshness_status = FRESHNESS_STALE
    else:
        freshness_status = FRESHNESS_CURRENT

    # Auditing Receipt Status: live D3 owner proof only.
    receipts_absent_count = len(messages) - receipts_present_count
    live_verified = (
        receipts_verified_count == len(messages)
        and audited_coverage == AUDITED_COVERAGE_COMPLETE
        and freshness_status == FRESHNESS_CURRENT
        and not multi_attachment_flag
    )
    if live_verified:
        receipt_status = "VERIFIED_L1_RECEIPT"
        receipt_status_basis = "D3_OWNER_LIVE_REVALIDATION"
        receipt_hold_reason = None
    else:
        receipt_status = "UNVERIFIED_SOURCE_HOLD"
        receipt_status_basis = "UNVERIFIED"
        reasons_summary = []
        if receipts_verified_count < len(messages):
            reasons_summary.append(f"{len(messages) - receipts_verified_count}_UNVERIFIED_MESSAGES")
        if audited_coverage != AUDITED_COVERAGE_COMPLETE:
            reasons_summary.append(f"INCOMPLETE_COVERAGE_{audited_coverage}")
        if freshness_status != FRESHNESS_CURRENT:
            reasons_summary.append("STALE_STORE_VERSION")
        if multi_attachment_flag:
            reasons_summary.append("MULTI_ATTACHMENT_COVERAGE_INCOMPLETE")
        if receipt_hold_reasons:
            reasons_summary.append(receipt_hold_reasons[0])
        if raw_status not in ("FOUND", "OK"):
            reasons_summary.append(f"UPSTREAM_STATUS_{raw_status or 'UNKNOWN'}")
        elif raw_coverage != AUDITED_COVERAGE_COMPLETE:
            reasons_summary.append(f"UPSTREAM_COVERAGE_{raw_coverage or 'UNKNOWN'}")
        receipt_hold_reason = "; ".join(reasons_summary)

    # Freeze the verified evidence before exposing it. A caller mutating the
    # original s4_result cannot change this snapshot or its VERIFIED status.
    frozen_messages = tuple(_freeze(message) for message in messages)
    root_message = None
    replies_list = []
    for frozen in frozen_messages:
        if frozen.get("message_ref", "") == thread_id:
            root_message = frozen
        else:
            replies_list.append(frozen)
    all_res = [_freeze(resource) for resource in all_res]

    return AuditedThreadEvidence(
        thread_id=thread_id,
        source_ref=source_ref,
        chat_id=chat_id,
        source_version=source_version,
        raw_status=raw_status,
        raw_coverage=raw_coverage,
        audited_coverage=audited_coverage,
        has_root=has_root,
        missing_parents=tuple(missing_parents_list),
        has_pagination_pending=pagination_pending,
        freshness_status=freshness_status,
        receipt_status=receipt_status,
        messages=frozen_messages,
        root_message=root_message,
        replies=tuple(replies_list),
        authors=tuple(authors_ordered),
        all_resources=tuple(all_res),
        multi_attachment_hold=multi_attachment_flag,
        missing_report=missing_report,
        receipts_verified_count=receipts_verified_count,
        receipts_present_count=receipts_present_count,
        receipts_absent_count=receipts_absent_count,
        receipt_hold_reason=receipt_hold_reason,
        receipt_status_basis=receipt_status_basis,
        upstream_status=raw_status,
        upstream_coverage=raw_coverage,
    )
