"""Single-ACL Source-backed producer adapter for RetrievalF0Index.AuthorizedCandidatePort.

Zero second ACL or permission cache: every scope check and per-message decision
delegates strictly to the original M03 `authorization` port over Source-supplied
descriptors. Formal `ChatShardStore` + `SourceFencePolicy` currently lack a
batch authorized candidate enumerator and `messages.message_revision` column,
which `probe_formal_source_candidate_gap` reproduces explicitly as `SOURCE_PORT_REQUIRED`.
"""
from __future__ import annotations

from dataclasses import dataclass
import inspect
import itertools
import json
from typing import Callable, Optional

from xcsoa_runtime.context.derived.cache import CacheDenied
from xcsoa_runtime.context.derived.retrieval_f0 import (
    AuthorizedCandidatePort,
    RetrievalUnavailable,
)
from xcsoa_runtime.context.derived.retrieval_mapping import (
    OriginalSourceMapping,
    _ANCHOR_KEYS,
    _canonical,
)
from xcsoa_runtime.context.derived.source_receipt import SourceFencePolicy
from xcsoa_runtime.evidence.l1.l1_chat_shards import ChatShardStore, SHARD_TABLES

SOURCE_PORT_REQUIRED = "SOURCE_PORT_REQUIRED"
DEFAULT_PAGE_SIZE = 256


@dataclass(frozen=True)
class SourceCandidatePage:
    """One page of an owner-authorised candidate enumeration.

    `complete=False` means the owner has more pages (or refused to say it is
    done). A consumer must then treat the candidate set as partial: it may not
    report an authoritative absence of matches. `continuation` is an opaque
    owner token; `watermark` is any owner value that identifies the revision of
    the enumeration (checked by the consumer only for reporting).
    """

    pairs: tuple
    complete: bool
    continuation: object = None
    observed: int = 0
    watermark: object = None

    def __post_init__(self):
        if type(self.pairs) is not tuple or type(self.complete) is not bool:
            raise ValueError("SOURCE_CANDIDATE_PAGE_INVALID")


def _extract_candidate(record):
    if isinstance(record, OriginalSourceMapping):
        return record.source_ref, record.source_revision, dict(record.anchor), record
    if type(record) is tuple and len(record) == 3:
        source_ref, source_revision, anchor = record
        mapping = None
    elif isinstance(record, dict):
        mapping = record.get("mapping")
        if isinstance(mapping, OriginalSourceMapping):
            return mapping.source_ref, mapping.source_revision, dict(mapping.anchor), mapping
        source_ref = record.get("source_ref")
        source_revision = record.get("source_revision")
        anchor = record.get("anchor")
    else:
        raise RetrievalUnavailable("AUTHORIZED_CANDIDATE_PORT_INVALID")
    if (type(source_ref) is not str or not source_ref
            or type(source_revision) is not str or not source_revision
            or type(anchor) is not dict
            or type(anchor.get("message_ref")) is not str
            or not anchor.get("message_ref")):
        raise RetrievalUnavailable("AUTHORIZED_CANDIDATE_PORT_INVALID")
    return source_ref, source_revision, dict(anchor), None


def _project_namespace_pair(namespace, scope_ref, source_ref, source_revision, anchor, mapping):
    anchor_source_ref = anchor.get("source_ref")
    message_ref = anchor.get("message_ref")
    if "/" in source_ref:
        if (type(anchor_source_ref) is not str or not anchor_source_ref
                or source_ref != anchor_source_ref + "/" + message_ref):
            raise RetrievalUnavailable("AUTHORIZED_CANDIDATE_PORT_INVALID")
    msg_rev = anchor.get("message_revision")
    if (type(msg_rev) is int and not source_revision.startswith("msgrev-")
            and source_revision != str(msg_rev)):
        raise RetrievalUnavailable("AUTHORIZED_CANDIDATE_PORT_INVALID")
    if namespace is None:
        return source_ref, source_revision
    if mapping is not None:
        if mapping.namespace != namespace or mapping.scope_ref != scope_ref:
            raise RetrievalUnavailable("AUTHORIZED_CANDIDATE_PORT_INVALID")
        return mapping.source_ref, mapping.source_revision
    allowed_keys = _ANCHOR_KEYS | {"source_receipt_id"}
    anchor_payload = {k: v for k, v in anchor.items() if k in allowed_keys}
    try:
        projected = OriginalSourceMapping(namespace, scope_ref, _canonical(anchor_payload))
    except (ValueError, TypeError) as exc:
        raise RetrievalUnavailable("AUTHORIZED_CANDIDATE_PORT_INVALID") from exc
    if source_ref.startswith("l1msg-") and source_ref != projected.source_ref:
        raise RetrievalUnavailable("AUTHORIZED_CANDIDATE_PORT_INVALID")
    if source_revision.startswith("msgrev-") and source_revision != projected.source_revision:
        raise RetrievalUnavailable("AUTHORIZED_CANDIDATE_PORT_INVALID")
    return projected.source_ref, projected.source_revision


def _supports_paged_protocol(enumerator: Callable) -> bool:
    try:
        sig = inspect.signature(enumerator)
    except (TypeError, ValueError):
        return False
    params = sig.parameters
    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return True
    return "continuation" in params and "page_size" in params


class SourceBackedAuthorizedCandidatePort(AuthorizedCandidatePort):
    """Adapts a Source-owned record enumerator without duplicating M03 policy."""

    def __init__(self, record_enumerator: Optional[Callable] = None, *, namespace=None):
        if record_enumerator is not None and not callable(record_enumerator):
            raise ValueError("SOURCE_ENUMERATOR_CALLABLE_REQUIRED")
        if namespace is not None and (
            type(namespace) is not tuple
            or len(namespace) != 4
            or any(type(item) is not str or not item for item in namespace)
        ):
            raise ValueError("ORIGINAL_SOURCE_NAMESPACE_REQUIRED")
        self._record_enumerator = record_enumerator
        self._namespace = namespace
        self._paged = (
            False if record_enumerator is None else _supports_paged_protocol(record_enumerator)
        )

    def enumerate_candidates(self, authorization, *, subject, scope_ref, now_ms,
                             continuation=None, page_size=DEFAULT_PAGE_SIZE):
        """One bounded page of authorised candidates, with a completeness flag.

        The owner decides what "complete" means for its own store (a 512-row
        ceiling, a cursor, a watermark). This adapter never assumes 512 or any
        other ceiling: it validates completeness explicitly, never hides
        producer-internal TypeErrors behind fallback, never treats unknown
        iterators as complete, and always enforces per-occurrence M03 checks.
        """
        if type(page_size) is not int or page_size < 1:
            raise ValueError("SOURCE_CANDIDATE_PAGE_SIZE_INVALID")
        if self._record_enumerator is None:
            raise NotImplementedError(SOURCE_PORT_REQUIRED)
        authorize_scope = getattr(authorization, "authorize_scope", None)
        authorize_sources = getattr(authorization, "authorize_sources", None)
        if not callable(authorize_scope) or not callable(authorize_sources):
            raise CacheDenied("RETRIEVAL_ORIGINAL_SOURCE_SCOPE_REQUIRED")
        if authorize_scope(subject, scope_ref) is not True:
            raise CacheDenied("RETRIEVAL_ORIGINAL_SOURCE_SCOPE_REQUIRED")
        if self._paged:
            raw_result = self._record_enumerator(
                subject,
                scope_ref,
                continuation=continuation,
                page_size=page_size,
            )
        else:
            if continuation is not None:
                raise RetrievalUnavailable("SOURCE_CONTINUATION_UNSUPPORTED_BY_LEGACY_ENUMERATOR")
            raw_result = self._record_enumerator(subject, scope_ref)
        if isinstance(raw_result, SourceCandidatePage):
            records = raw_result.pairs
            complete = raw_result.complete
            continuation_token = raw_result.continuation
            watermark = raw_result.watermark
            observed = raw_result.observed if raw_result.observed > 0 else len(records)
        elif isinstance(raw_result, dict):
            if "pairs" not in raw_result and "records" not in raw_result:
                raise RetrievalUnavailable("AUTHORIZED_CANDIDATE_PORT_INVALID")
            raw_seq = raw_result["pairs"] if "pairs" in raw_result else raw_result["records"]
            if not isinstance(raw_seq, (list, tuple)) or type(raw_result.get("complete")) is not bool:
                raise RetrievalUnavailable("AUTHORIZED_CANDIDATE_PORT_INVALID")
            records = raw_seq
            complete = raw_result["complete"]
            continuation_token = raw_result.get("continuation")
            watermark = raw_result.get("watermark")
            raw_observed = raw_result.get("observed")
            observed = (
                raw_observed
                if type(raw_observed) is int and raw_observed >= 0
                else len(records)
            )
        elif isinstance(raw_result, (list, tuple)) and not self._paged:
            records = raw_result
            complete = True
            continuation_token = None
            watermark = None
            observed = len(records)
        else:
            # Unknown iterator/generator (or unpaged return from a paged enumerator):
            # consume at most `page_size` entries so memory stays bounded, and NEVER claim completeness.
            try:
                iterator = iter(raw_result)
            except TypeError as exc:
                raise RetrievalUnavailable("AUTHORIZED_CANDIDATE_PORT_INVALID") from exc
            records = list(itertools.islice(iterator, page_size))
            complete = False
            continuation_token = None
            watermark = None
            observed = len(records)
        seen = set()
        authorized = []
        for record in records:
            source_ref, source_revision, anchor, mapping = _extract_candidate(record)
            if authorize_sources(
                subject, scope_ref, (anchor["message_ref"],), anchors=(anchor,)
            ) is True:
                pair = _project_namespace_pair(
                    self._namespace, scope_ref, source_ref, source_revision,
                    anchor, mapping)
                if pair not in seen:
                    seen.add(pair)
                    authorized.append(pair)
        return SourceCandidatePage(pairs=tuple(authorized), complete=complete,
                                   continuation=continuation_token,
                                   observed=observed, watermark=watermark)

    def authorized_candidates(self, authorization, *, subject, scope_ref, now_ms):
        seen = set()
        authorized = []
        seen_continuations = set()
        continuation = None
        while True:
            page = self.enumerate_candidates(
                authorization,
                subject=subject,
                scope_ref=scope_ref,
                now_ms=now_ms,
                continuation=continuation,
                page_size=DEFAULT_PAGE_SIZE,
            )
            for pair in page.pairs:
                if pair not in seen:
                    seen.add(pair)
                    authorized.append(pair)
            if page.complete:
                return tuple(authorized)
            if page.continuation is None:
                raise RetrievalUnavailable("SOURCE_ENUMERATION_INCOMPLETE")
            cont_key = (
                json.dumps(page.continuation, sort_keys=True, default=repr)
                if isinstance(page.continuation, (dict, list))
                else page.continuation
            )
            if cont_key in seen_continuations:
                raise RetrievalUnavailable("SOURCE_ENUMERATION_LOOP_DETECTED")
            seen_continuations.add(cont_key)
            continuation = page.continuation


def probe_formal_source_candidate_gap(
    *,
    shards_cls=ChatShardStore,
    fence_cls=SourceFencePolicy,
    tables=SHARD_TABLES,
):
    """Report concrete formal Owner schema/port gaps blocking unassisted wiring."""
    message_columns = tuple(col[0] for col in tables.get("messages", ()))
    missing_columns = []
    if "message_revision" not in message_columns:
        missing_columns.append("messages.message_revision")
    missing_ports = []
    if not callable(getattr(shards_cls, "authorized_candidates", None)):
        missing_ports.append("ChatShardStore.authorized_candidates")
    if not callable(getattr(fence_cls, "authorized_candidates", None)):
        missing_ports.append("SourceFencePolicy.authorized_candidates")
    blocked = bool(missing_columns or missing_ports)
    return {
        "status": "BLOCKED" if blocked else "READY",
        "blocker": SOURCE_PORT_REQUIRED if blocked else None,
        "missing_columns": tuple(missing_columns),
        "missing_ports": tuple(missing_ports),
        "per_message_revision_method": callable(
            getattr(shards_cls, "runtime_message_revision", None)
        ),
        "formal_writer_blocked": blocked,
    }
