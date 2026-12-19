"""Orchestration candidate: L1 evidence -> bundle -> MD -> SQLite -> projection.

The service does not create identity, source or permission truth. It calls a
supplied L1 reader (original ChatShardStore in integration) and a supplied
authorization port. A cache hit requires a freshly rebuilt source fingerprint;
an expired or changed bundle is rebuilt from L1 only after current permission.
"""
from contextlib import ExitStack
from dataclasses import dataclass, replace
from collections import OrderedDict
from copy import deepcopy
import threading
import time
import uuid
import json

from xcsoa_runtime.context.derived.bundle import build_bundle, prepare_assessment_target
from xcsoa_runtime.context.derived.cache import CacheDenied
from xcsoa_runtime.context.derived.cache import CacheResult
from xcsoa_runtime.context.derived.cache import TTL_MS
from xcsoa_runtime.context.derived.cache import SCAN_BUDGET
from xcsoa_runtime.context.derived.cache import SearchResults
from xcsoa_runtime.context.derived.fence import PENDING_CROSS_OWNER_INTERFACE
from xcsoa_runtime.context.derived.fence import SourceEpochFenceError
from xcsoa_runtime.context.derived.fence import open_publication_fence
from xcsoa_runtime.context.derived.l1_reader import L1EvidenceUnavailable
from xcsoa_runtime.context.derived.projection import AuthorizedBundleProjection
from xcsoa_runtime.context.derived.prescore import build_prescore_table
from xcsoa_runtime.context.derived.laya_decision_port import get_default_laya_decision_port
from xcsoa_runtime.context.derived.relation_scoring import ALGORITHM
from xcsoa_runtime.context.derived.relation_scoring import EXPERIMENTAL_THRESHOLD
from xcsoa_runtime.context.derived.relation_scoring import MAX_MESSAGES
from xcsoa_runtime.context.derived.relation_scoring import score_relations
from xcsoa_runtime.context.derived.summary import render_markdown
from xcsoa_runtime.context.derived.summary import validate_draft
from xcsoa_runtime.context.derived.util import identifier, digest_value
from xcsoa_runtime.context.derived.fast_evidence_port import TransportFastEvidenceAdapter
from xcsoa_runtime.context.derived.fast_binding import require_assessment_binding
from xcsoa_runtime.evidence.l1.l1_chat_shards import ShardNamespace


RETRIEVAL_OUTCOME_SCHEMA = 'RETRIEVAL_OUTCOME_V1'
RETRIEVAL_OUTCOME_STATUSES = frozenset({
    'FOUND', 'NO_MATCH', 'INCOMPLETE', 'UNAVAILABLE', 'AMBIGUOUS',
    'REJECTED', 'INVALIDATED',
})
RAW_SOURCE_IDENTITY_KEYS = ('source_ref', 'message_ref', 'message_revision', 'content_sha256', 'source_version')
_INDEX_CAPABILITY_FAILURES = frozenset({
    'NO_ACTIVE_PROJECTION', 'FTS5_UNAVAILABLE', 'STRICT_TABLES_UNAVAILABLE',
    'JSON1_UNAVAILABLE', 'ACTIVE_GENERATION_NOT_READY',
    'GENERATION_STATE:BUILDING',
})
_CONTROL_FAILURES = {
    'PHASE_STALE': ('INVALIDATED', 'STOP_OR_PHASE_INVALIDATED'),
    'STOPPED': ('REJECTED', 'STOP_REQUESTED'),
    'STOP_REQUESTED': ('REJECTED', 'STOP_REQUESTED'),
    'TOOL_BUDGET': ('REJECTED', 'BUDGET_REJECTED'),
    'BUDGET_EXHAUSTED': ('REJECTED', 'BUDGET_REJECTED'),
    'BUDGET_REJECTED': ('REJECTED', 'BUDGET_REJECTED'),
    'MESSAGE_VERSION_CHANGED': ('INVALIDATED', 'SOURCE_INVALIDATED'),
    'SOURCE_VERSION_CHANGED': ('INVALIDATED', 'SOURCE_INVALIDATED'),
    'SOURCE_CHANGED': ('INVALIDATED', 'SOURCE_INVALIDATED'),
    'RAW_SOURCE_PAGE_INVALIDATED': ('INVALIDATED', 'SOURCE_INVALIDATED'),
    'CANDIDATE_RELATION_UNAVAILABLE': ('REJECTED', 'CANDIDATE_RELATION_UNAVAILABLE'),
    'CANDIDATE_THREAD_MISMATCH': ('REJECTED', 'CANDIDATE_THREAD_MISMATCH'),
    'CANDIDATE_HANDLE_UNAVAILABLE': ('REJECTED', 'CANDIDATE_HANDLE_UNAVAILABLE'),
    'CANDIDATE_HANDLE_BINDING_MISMATCH': ('REJECTED', 'CANDIDATE_HANDLE_BINDING_MISMATCH'),
    'CANDIDATE_RELATION_STALE': ('INVALIDATED', 'CANDIDATE_RELATION_STALE'),
    'RAW_PAGE_HANDLE_UNAVAILABLE': ('REJECTED', 'RAW_PAGE_HANDLE_UNAVAILABLE'),
    'RAW_PAGE_BINDING_MISMATCH': ('REJECTED', 'RAW_PAGE_BINDING_MISMATCH'),
}


def retrieval_handle_binding(ctx, work):
    """Host binding only. A handle locates evidence and never authorizes READ."""
    if (type(work) is not dict or type(work.get('id')) is not str or not work['id']
            or type(work.get('revision')) is not int or work['revision'] < 1):
        raise ValueError('RETRIEVAL_WORK_BINDING_REQUIRED')
    return digest_value(dict(namespace=ShardNamespace.from_context(ctx).key,
        scope_ref=ctx.conversation_ref, member_id=ctx.member_id,
        purpose=ctx.purpose, audience_ref=ctx.audience_ref,
        policy_ref=ctx.policy_ref, policy_version=ctx.policy_version,
        policy_hash=ctx.policy_hash, work_id=work['id'], work_revision=work['revision']))


def validate_raw_origin(value):
    """Pure reader for the existing R03/Source boundary, before first write."""
    from xcsoa_runtime.context.derived.util import hex64
    if (type(value) is not dict or value.get('schema') != 'R03_RAW_ORIGIN_V1'
            or value.get('kind') not in ('CANDIDATE', 'DIRECT_SOURCE')
            or type(value.get('thread_id')) is not str or not value['thread_id']
            or not hex64(value.get('binding_ref'))
            or type(value.get('source_refs')) is not list):
        raise ValueError('RAW_ORIGIN_CONTRACT_INVALID')
    if value['kind'] == 'CANDIDATE':
        if not hex64(value.get('bundle_id')) or not hex64(value.get('source_fingerprint')):
            raise ValueError('RAW_CANDIDATE_ORIGIN_INVALID')
    elif value.get('bundle_id') is not None or value.get('source_fingerprint') is not None:
        raise ValueError('RAW_DIRECT_ORIGIN_INVALID')
    for anchor in value['source_refs']:
        if (type(anchor) is not dict or set(anchor) != set(RAW_SOURCE_IDENTITY_KEYS)
                or any(type(anchor[k]) is not str or not anchor[k] for k in ('source_ref','message_ref'))
                or not hex64(anchor['content_sha256'])
                or any(type(anchor[k]) is not int or anchor[k] < 1
                    for k in ('source_version','message_revision'))):
            raise ValueError('RAW_ORIGIN_SOURCE_INVALID')
    return value


def validate_retrieval_outcome(value):
    """Pure reader used before the nested tool-result writer is enabled."""
    if (type(value) is not dict or value.get('schema') != RETRIEVAL_OUTCOME_SCHEMA
            or value.get('status') not in RETRIEVAL_OUTCOME_STATUSES
            or type(value.get('safe_reason')) is not str
            or not value['safe_reason']
            or value.get('cost_owner') != 'ORIGINAL_BUDGET_OWNER'
            or value.get('unreported_cost') != 'UNKNOWN_NOT_ZERO'
            or type(value.get('actual_cost')) is not dict):
        raise ValueError('RETRIEVAL_OUTCOME_INVALID')
    return value


def retrieval_outcome(status, safe_reason, *, actual_cost=None, channel=None):
    return validate_retrieval_outcome(dict(schema=RETRIEVAL_OUTCOME_SCHEMA,
        status=status, safe_reason=safe_reason, channel=channel,
        actual_cost=dict(actual_cost or {}), cost_owner='ORIGINAL_BUDGET_OWNER',
        unreported_cost='UNKNOWN_NOT_ZERO'))


def retrieval_failure(exc, *, channel, actual_cost=None):
    """Classify an original Owner failure without publishing its text or IDs.

    A terminal classification is not permission to read a fallback. Callers
    can only attempt independent recovery after fresh Owner gates.
    """
    from xcsoa_runtime.context.derived.retrieval_store import RetrievalUnavailable, RetrievalRejected
    from xcsoa_runtime.context.derived.retrieval_schema import SchemaRejected
    from xcsoa_runtime.context.runtime_sources import SourceReadGap
    from xcsoa_runtime.evidence.l1.l1_chat_shards import SourceReadWindowError, current_source_read_meter
    meter = current_source_read_meter()
    # The original Source policy can return False after catching a receipt
    # wrapper. Its existing transient meter preserves the underlying refusal.
    # P045's enclosing window adds this observer; it never resets a budget.
    refusal = getattr(meter, 'last_refusal', None) if meter is not None else None
    if refusal is not None:
        exc = SourceReadWindowError(refusal, meter.snapshot())
        if actual_cost is None:
            actual_cost = meter.snapshot()
    # Receipt validation may wrap an original Source refusal. Inspect only
    # typed causes and finite owner codes; no diagnostic text is published.
    cursor = exc
    seen = set()
    for _ in range(8):
        if cursor is None or id(cursor) in seen:
            break
        seen.add(id(cursor))
        if isinstance(cursor, SourceReadWindowError):
            statuses = {
                'SOURCE_CHANGED': ('INVALIDATED', 'SOURCE_INVALIDATED'),
                'SOURCE_READ_BUDGET_EXHAUSTED': ('REJECTED', 'BUDGET_REJECTED'),
                'SOURCE_READ_ROW_LIMIT': ('REJECTED', 'BUDGET_REJECTED'),
                'SOURCE_READ_DEADLINE': ('REJECTED', 'SOURCE_READ_DEADLINE'),
                'SOURCE_READ_WORK_LIMIT': ('INCOMPLETE', 'SOURCE_READ_WORK_LIMIT'),
                'SOURCE_READ_METADATA_UNAVAILABLE': ('UNAVAILABLE', 'SOURCE_UNAVAILABLE'),
                'SOURCE_READ_METADATA_INCOMPLETE': ('INCOMPLETE', 'SOURCE_ENUMERATION_INCOMPLETE'),
                'SOURCE_READ_INTEGRITY_FAILURE': ('REJECTED', 'SOURCE_INTEGRITY_FAILURE'),
            }
            status, reason = statuses.get(cursor.outcome, ('REJECTED', 'SOURCE_INTERNAL_FAILURE'))
            cost = actual_cost if actual_cost is not None else getattr(exc, 'actual_read_cost', None)
            if cost is None:
                cost = cursor.actual_read_cost
            return retrieval_outcome(status, reason, channel=channel, actual_cost=cost)
        cursor = cursor.__cause__
    code = exc.args[0] if len(exc.args) == 1 and type(exc.args[0]) is str else None
    if isinstance(exc, SourceReadGap):
        status, reason = {'INVALIDATED': ('INVALIDATED', 'SOURCE_INVALIDATED'),
            'UNAVAILABLE': ('UNAVAILABLE', 'SOURCE_UNAVAILABLE'),
            'INCOMPLETE': ('INCOMPLETE', 'SOURCE_ENUMERATION_INCOMPLETE'),
            'REJECTED': ('REJECTED', 'SOURCE_REJECTED')}.get(exc.outcome,
                ('REJECTED', 'SOURCE_INTERNAL_FAILURE'))
        actual_cost = dict(exc.actual_read_cost)
    elif isinstance(exc, SourceEpochFenceError):
        status, reason = 'INVALIDATED', 'SOURCE_INVALIDATED'
    elif code in _CONTROL_FAILURES:
        status, reason = _CONTROL_FAILURES[code]
    elif isinstance(exc, PermissionError):
        status, reason = 'REJECTED', 'ACCESS_DENIED'
    elif type(exc) is RetrievalUnavailable and code in _INDEX_CAPABILITY_FAILURES:
        status, reason = 'UNAVAILABLE', 'INDEX_UNAVAILABLE'
    elif isinstance(exc, (RetrievalUnavailable, RetrievalRejected, SchemaRejected)):
        status, reason = 'REJECTED', 'INDEX_INTEGRITY_OR_CONTRACT_FAILURE'
    elif isinstance(exc, L1EvidenceUnavailable):
        if code in ('THREAD_NOT_FOUND_OR_NOT_AUTHORIZED', 'SOURCE_BOUNDED_PAGE_UNAVAILABLE'):
            status, reason = 'UNAVAILABLE', 'SOURCE_UNAVAILABLE'
        else:
            status, reason = 'REJECTED', 'SOURCE_CONTRACT_FAILURE'
    elif isinstance(exc, (TimeoutError, ConnectionError)):
        status, reason = 'UNAVAILABLE', 'CHANNEL_UNAVAILABLE'
    else:
        status, reason = 'REJECTED', 'RETRIEVAL_INTERNAL_FAILURE'
    return retrieval_outcome(status, reason, channel=channel, actual_cost=actual_cost)


def failed_search_result(exc, *, channel='RETRIEVAL', actual_cost=None):
    outcome = retrieval_failure(exc, channel=channel, actual_cost=actual_cost)
    result = SearchResults((), truncated=True, unavailable=outcome['status'] == 'UNAVAILABLE')
    result.status = outcome['status']
    result.retrieval_outcome = outcome
    result.retrieval_receipt = None
    return result


@dataclass(frozen=True)
class BuildReceipt:
    status: str
    bundle: object
    cache_write: object
    markdown_text: str
    md_sha256: str
    md_relpath: str
    valid_until_ms: int
    policy_epoch: int
    summary_model_version: str
    source_fence_qualification: str
    prescore_commit: object = None
    retrieval_receipt: object = None


@dataclass(frozen=True)
class Retrieval:
    status: str
    reason: str
    bundle: object = None
    cache_result: object = None
    receipt: object = None
    projection: object = None


@dataclass(frozen=True)
class RawExpansionRequest:
    scope_ref: str
    bundle_id: str | None
    thread_id: str
    subject: str
    challenge_id: str | None = None
    read_window: object = None


@dataclass(frozen=True)
class RawExpansionResult:
    scope_ref: str
    bundle_id: str | None
    thread_id: str
    messages: tuple
    source_receipts: tuple
    status: str
    challenge_state: str | None = None
    safe_reason: str | None = None
    outcome: object = None
    page: object = None
    candidate_relation: object = None



def _bg_read_thread_with_window(service, read_fn, ctx, *, scope_ref, thread_ref, **read_options):
    # Preserve current_source_read_meter() is None on background thread loads so
    # RegistryObservedEvidenceReader._validate_resource_items and ChatShardStore._message_at
    # retain their unmetered batch fast paths without requiring metered blobopen.
    return read_fn(ctx, scope_ref=scope_ref, thread_ref=thread_ref, **read_options)


def _build_f0_linkage_scope_context(service, jroot, scope_ref, bundle) -> dict:
    t_box = getattr(getattr(service, 'fast_evidence_adapter', None), 'last_context_topic_summary_box', None) or ['']
    ctx_map = {'journal_root': jroot, 'scope_ref': str(scope_ref or ''), 'context_topic_summary': str(t_box[0] or '')}
    provider = getattr(service, 'f0_linkage_context_provider', None)
    extra = provider(scope_ref, bundle) if callable(provider) else None
    if isinstance(extra, dict):
        ctx_map.update({k: v for k, v in extra.items() if v is not None})
    return ctx_map


def _notify_f0_cross_layer_linkage_safe(service, scope_ref, bundle, draft, now_ms) -> None:
    try:
        jroot = getattr(service, 'journal_root', None) or getattr(getattr(service, 'reader', None), 'journal_root', None)
        if jroot is None:
            return
        from xcsoa_runtime.context.derived.f0_rag_flywheel_bridge import on_f0_bundle_consolidated
        scope_ctx = _build_f0_linkage_scope_context(service, jroot, scope_ref, bundle)
        on_f0_bundle_consolidated(scope_ctx, bundle, draft, now_ms=now_ms)
    except Exception:
        pass


def _bg_index_bundle_safe(
    service,
    authorization,
    *,
    subject,
    scope_ref,
    messages,
    bundle,
    now_ms,
    assessment,
    owner_lock=None,
):
    # CRITICAL INVARIANT: Never wrap index_bundle in source_read_window()!
    # P3ModelAdmission.embedding_operation (p3_model_admission.py:1214) requires
    # `meter is None and attempt is None` for background DOCUMENT vectorization,
    # and SourceFencePolicy._verify_set (integration/business_b/core.py:370)
    # requires `current_source_read_meter() is None` for batch anchor verification.
    from xcsoa_runtime.evidence.l1.l1_chat_shards import SourceReadWindowError
    from .retrieval_f0 import RetrievalF0Index
    from .retrieval_store import RetrievalUnavailable
    options = {}
    if owner_lock is not None and type(service.retrieval_index) is RetrievalF0Index:
        options["owner_lock"] = owner_lock
    try:
        return service.retrieval_index.index_bundle(
            authorization,
            subject=subject,
            scope_ref=scope_ref,
            messages=messages,
            bundle=bundle,
            now_ms=now_ms,
            assessment=assessment,
            **options,
        )
    except (SourceReadWindowError, RetrievalUnavailable):
        return {"status": "DEGRADED_INDEX_WINDOW_SKIPPED", "bundle_id": bundle.bundle_id}


def _notify_f0_highlight_published(service, *, scope_ref, thread_ref, bundle, draft, markdown, fast_assessment, now_ms):
    hook = getattr(service, "on_f0_summary_published", None)
    if not callable(hook):
        return
    try:
        summary_txt = str(getattr(draft, "summary", None) or getattr(draft, "overview", None) or markdown or "").strip()
        first_item = bundle.items[-1] if getattr(bundle, "items", None) else None
        quote_txt = str(getattr(first_item, "quote", None) or getattr(first_item, "text", None) or "").strip()
        mref = str(getattr(first_item, "message_ref", None) or "")
        hint = getattr(fast_assessment, "salience_tier", None) if fast_assessment is not None else None
        hook(
            scope_ref=str(scope_ref),
            thread_ref=str(thread_ref),
            bundle_id=str(bundle.bundle_id),
            summary_text=summary_txt[:360],
            anchor_quote=quote_txt[:280],
            anchor_message_ref=mref,
            fast_salience_hint=hint,
            now_ms=int(now_ms or 0),
        )
    except Exception:
        pass


class DerivedEvidenceService:
    def __init__(self, *, reader, layout, summarizer,
                 ttl_ms=TTL_MS, extractor_version="F0_MD_RENDERER_V1",
                 require_identity_observation=False, identity_observation_validator=None,
                 identity_observation_bundle_validator=None, retrieval_index=None,
                 fast_evidence_adapter=None, journal_root=None):
        if not callable(getattr(reader, "load_thread", None)):
            raise ValueError("L1_EVIDENCE_READER_REQUIRED")
        if not callable(getattr(layout, "cache_for", None)):
            raise ValueError("CACHE_LAYOUT_REQUIRED")
        if not callable(getattr(summarizer, "summarize", None)):
            raise ValueError("SUMMARIZER_ADAPTER_REQUIRED")
        if type(ttl_ms) is not int or ttl_ms < 1:
            raise ValueError("SERVICE_TTL_INVALID")
        if (type(require_identity_observation) is not bool
                or (require_identity_observation and not callable(identity_observation_validator))
                or (identity_observation_bundle_validator is not None
                    and not callable(identity_observation_bundle_validator))):
            raise ValueError("ORIGINAL_IDENTITY_OBSERVATION_VALIDATOR_REQUIRED")
        self.reader = reader
        self.layout = layout
        self.summarizer = summarizer
        self.journal_root = journal_root
        self.ttl_ms = ttl_ms
        self.extractor_version = extractor_version
        self.require_identity_observation = require_identity_observation
        self.identity_observation_validator = identity_observation_validator
        self.identity_observation_bundle_validator = identity_observation_bundle_validator
        if retrieval_index is not None and not all(callable(getattr(retrieval_index, name, None))
                for name in ("index_bundle", "search_threads")):
            raise ValueError("EXPLICIT_RETRIEVAL_INDEX_PORT_REQUIRED")
        self.retrieval_index = retrieval_index
        if fast_evidence_adapter is not None:
            if (type(fast_evidence_adapter) is not TransportFastEvidenceAdapter
                    or retrieval_index is None
                    or not callable(getattr(summarizer, 'summarize_assessed', None))):
                raise ValueError('FAST_REQUIRES_ORIGINAL_RETRIEVAL_AND_ASSESSED_SUMMARIZER')
        self.fast_evidence_adapter = fast_evidence_adapter
        self.configured_fast = False
        self.relation_index = None
        from .laya_decision_port import get_default_laya_decision_port
        self.laya_port = get_default_laya_decision_port()
        self.request_rebuild = None
        # Ephemeral locator cache in this existing owner. Restart/eviction
        # invalidates handles; there is no durable resume or authority ledger.
        self._candidate_handles = OrderedDict()
        self._candidate_handle_lock = threading.RLock()

    def bind_fast_profile(self, config, *, budget, studio_control):
        from .assessed_summary import AssessedDeterministicSummarizer
        from .fast_evidence_port import configured_fast_adapter
        self.fast_evidence_adapter = configured_fast_adapter(config, budget=budget, studio_control=studio_control)
        self.summarizer = AssessedDeterministicSummarizer()
        self.configured_fast = True

    def issue_candidate_handle(self, ctx, work, projection):
        if type(projection) is not AuthorizedBundleProjection:
            raise ValueError('ORIGINAL_CANDIDATE_PROJECTION_REQUIRED')
        bundle = projection.bundle
        record = dict(binding_ref=retrieval_handle_binding(ctx, work),
            bundle_id=bundle.bundle_id, thread_id=bundle.thread_id,
            source_fingerprint=bundle.source_fingerprint,
            source_refs=[{key:item.anchor()[key] for key in RAW_SOURCE_IDENTITY_KEYS}
                for item in bundle.items])
        reference = 'r03-candidate:' + uuid.uuid4().hex
        with self._candidate_handle_lock:
            self._candidate_handles[reference] = record
            while len(self._candidate_handles) > 256:
                self._candidate_handles.popitem(last=False)
        return reference

    def resolve_candidate_handle(self, ctx, work, reference, thread_id):
        with self._candidate_handle_lock:
            record = deepcopy(self._candidate_handles.get(reference))
        if record is None:
            raise ValueError('CANDIDATE_HANDLE_UNAVAILABLE')
        if (record['binding_ref'] != retrieval_handle_binding(ctx, work)
                or record['thread_id'] != thread_id):
            raise ValueError('CANDIDATE_HANDLE_BINDING_MISMATCH')
        return record

    def current_candidate_relation(self, authorization, *, subject, scope_ref,
                                   bundle_id, thread_id, now_ms, issued=None):
        """Original cache relation plus fresh Source authorization, never a grant.

        Stable bundle IDs are locators. Opaque issued handles additionally pin
        the exact current source/version set and the host work/scope binding.
        This method reads no thread body and does not rebuild a summary.
        """
        self._require_scope(authorization, subject, scope_ref)
        cache = self.layout.cache_for(scope_ref)
        # peek() revalidates *every* summary anchor and may reread a sibling
        # body. This original cache metadata reader is deliberately only a
        # locator; the bounded Source page is the current authority below.
        with cache._lock:
            row = cache._metadata_row(bundle_id, scope_ref)
            metadata = None if row is None else dict(row)
        if metadata is None:
            raise ValueError('CANDIDATE_RELATION_UNAVAILABLE')
        if metadata.get('thread_id') != thread_id:
            raise ValueError('CANDIDATE_THREAD_MISMATCH')
        if (metadata.get('cache_status') != 'CURRENT'
                or type(metadata.get('valid_until_ms')) is not int
                or now_ms >= metadata['valid_until_ms']
                or metadata.get('policy_epoch') != authorization.policy_epoch(subject, scope_ref)
                or bundle_id != digest_value(['F0_EVIDENCE_BUNDLE_V1', scope_ref,
                    thread_id, metadata.get('source_fingerprint')])):
            raise ValueError('CANDIDATE_RELATION_STALE')
        relation = dict(bundle_id=metadata['bundle_id'], thread_id=metadata['thread_id'],
            source_fingerprint=metadata['source_fingerprint'],
            source_refs=[{key:anchor[key] for key in RAW_SOURCE_IDENTITY_KEYS}
                for anchor in json.loads(metadata['source_refs_json'])])
        if issued is not None and any(relation[key] != issued[key] for key in relation):
            raise ValueError('CANDIDATE_RELATION_STALE')
        return relation

    @staticmethod
    def validate_candidate_page(relation, messages):
        identity = RAW_SOURCE_IDENTITY_KEYS
        anchors = {tuple(anchor.get(k) for k in identity) for anchor in relation['source_refs']}
        if not anchors or any(tuple(msg.anchor().get(k) for k in identity) not in anchors
                              for msg in messages):
            raise ValueError('CANDIDATE_RELATION_STALE')

    def _require_identity_observations(self, authorization, bundle):
        if (any(item.resource_evidence_json is not None for item in bundle.items)
                and not self.require_identity_observation):
            raise CacheDenied("STRICT_RESOURCE_BUNDLE_VALIDATOR_REQUIRED")
        if not self.require_identity_observation:
            return
        if self.identity_observation_bundle_validator is not None:
            if any(item.identity_observation_json is None for item in bundle.items):
                raise CacheDenied("SOURCE_IDENTITY_OBSERVATION_MISSING")
            try:
                from .observed_source_reader import RegistryObservedEvidenceReader
                validator = self.identity_observation_bundle_validator
                original = (type(self.reader) is RegistryObservedEvidenceReader
                    and getattr(validator, "__self__", None) is self.reader
                    and getattr(validator, "__func__", None) is RegistryObservedEvidenceReader.validate_bundle)
                valid = validator(getattr(authorization, "context", None), bundle,
                    **({"authorization": authorization} if original else {}))
            except Exception:
                valid = False
            if valid is not True:
                raise CacheDenied("SOURCE_IDENTITY_OBSERVATION_NOT_VERIFIED")
            return
        for item in bundle.items:
            if item.identity_observation_json is None:
                raise CacheDenied("SOURCE_IDENTITY_OBSERVATION_MISSING")
            try:
                # Host binds the original A/B owner port. A serialized
                # observation is provenance, never its own verification.
                valid = self.identity_observation_validator(
                    getattr(authorization, "context", None), item)
            except Exception:
                valid = False
            if valid is not True:
                raise CacheDenied("SOURCE_IDENTITY_OBSERVATION_NOT_VERIFIED")

    def _build_bundle(self, messages, *, scope_ref, subject, authorization):
        bundle = build_bundle(messages,scope_ref=scope_ref,subject=subject,authorization=authorization)
        self._authorize_before_summary(authorization,subject,scope_ref,bundle)
        self._require_identity_observations(authorization,bundle)
        return bundle

    @staticmethod
    def _require_scope(authorization, subject, scope_ref):
        if not identifier(subject) or not identifier(scope_ref):
            raise ValueError("SERVICE_SCOPE_INVALID")
        if not authorization.authorize_scope(subject, scope_ref):
            raise CacheDenied("SERVICE_SCOPE_DENIED")

    @staticmethod
    def _authorize_before_summary(authorization, subject, scope_ref, bundle):
        """Authorize each exact message before any summarizer can see its text."""
        from integration.business_b.core import SourceFencePolicy
        # This owner validates each ordered anchor under a single policy epoch.
        # Other owners retain their existing per-source authorization calls.
        groups = (bundle.items,) if bundle.items and type(authorization) is SourceFencePolicy else (
            (item,) for item in bundle.items)
        for group in groups:
            refs = tuple(item.message_ref for item in group)
            anchors = tuple(dict(item.anchor()) for item in group)
            try:
                allowed = authorization.authorize_sources(
                    subject, scope_ref, refs, anchors=anchors)
            except Exception:
                allowed = False
            if allowed is not True:
                raise CacheDenied("SUMMARY_MESSAGE_SOURCE_NOT_AUTHORIZED")

    @staticmethod
    def _fence(authorization, subject, scope_ref, bundle):
        refs = tuple(item.message_ref for item in bundle.items)
        anchors = tuple(dict(item.anchor()) for item in bundle.items)
        return open_publication_fence(authorization, subject, scope_ref, refs, anchors)

    @staticmethod
    def _relation_assessment(messages, scope_ref, *, laya_port=None):
        """Bounded D scorer enriched by out-of-band Laya dual-state PreScore port when active."""
        result = dict(schema='F0_DETERMINISTIC_RELATION_ASSESSMENT_V1',
            status='INCOMPLETE', reason='RELATION_MESSAGE_BUDGET_EXCEEDED',
            algorithm=ALGORITHM, threshold=EXPERIMENTAL_THRESHOLD,
            threshold_status='ISOLATED_EXPERIMENTAL_NOT_CALIBRATED',
            message_count=len(messages), candidate_count=None, rows=[])
        if len(messages) > MAX_MESSAGES:
            return result
        rows = score_relations(messages, scope_ref=scope_ref)
        active_port = laya_port if laya_port is not None else get_default_laya_decision_port()
        if active_port is not None and rows:
            rows = active_port.score_relation_rows(messages, rows, scope_ref=scope_ref)
        result['candidate_count'] = len(rows)
        if len(rows) > 64:
            result['reason'] = 'PRESCORE_ROW_BUDGET_EXCEEDED'
            return result
        result.update(status='COMPLETE', reason=None, rows=list(rows))
        return result

    def build(self, authorization, *, subject, scope_ref, thread_ref, now_ms,
              force_refresh=False):
        self._require_scope(authorization, subject, scope_ref)
        messages = tuple(_bg_read_thread_with_window(self, self.reader.load_thread, getattr(authorization, "context", None),
            scope_ref=scope_ref, thread_ref=thread_ref))
        return self._build_messages(messages, authorization, subject=subject,
            scope_ref=scope_ref, thread_ref=thread_ref, now_ms=now_ms,
            force_refresh=force_refresh)

    def _build_messages(self, messages, authorization, *, subject, scope_ref,
                        thread_ref, now_ms, force_refresh, return_retrieval=False, relation_assessment=None, owner_lock=None):
        from integration.business_b.core import SourceFencePolicy
        from .summary import DeterministicSummarizer
        from .observed_source_reader import RegistryObservedEvidenceReader
        from .retrieval_f0 import RetrievalF0Index
        index = self.retrieval_index
        ordinary_index = index is None or (type(index) is RetrievalF0Index and index.embedding_adapter is None)
        plain = (owner_lock is not None and type(authorization) is SourceFencePolicy
                 and type(self.summarizer) is DeterministicSummarizer and self.fast_evidence_adapter is None
                 and ordinary_index and type(self.reader) is RegistryObservedEvidenceReader
                 and self.reader.resource_set_proofs and 1 <= len(messages) <= 64
                 and not any(m.resource_refs for m in messages))
        with ExitStack() as reservations:
            return self._publish_messages(messages, authorization, subject=subject, scope_ref=scope_ref,
                thread_ref=thread_ref, now_ms=now_ms, force_refresh=force_refresh,
                return_retrieval=return_retrieval, relation_assessment=relation_assessment,
                owner_lock=owner_lock, reservations=reservations if plain else None)

    def _publish_messages(self, messages, authorization, *, subject, scope_ref, thread_ref, now_ms,
                          force_refresh, return_retrieval, relation_assessment, owner_lock, reservations):
        from .fast_evidence_port import select_f0_prescore_role
        _msg_threads = {getattr(m, 'thread_id', None) for m in messages if getattr(m, 'thread_id', None)}
        _res_names = [
            getattr(r, 'file_name', None)
            for m in messages
            for r in (getattr(m, 'resource_refs', ()) or ())
            if getattr(r, 'file_name', None)
        ]
        _prescore_route = select_f0_prescore_role(
            len(messages),
            cross_topic=(len(_msg_threads) > 1),
            multi_version_files=(len(_res_names) != len(set(_res_names))),
            deep_resident=bool(getattr(self, '_deep_resident', False)),
            foreground_quiet_seconds=float(getattr(self, '_foreground_quiet_seconds', 90.0)),
            in_night_window=bool(getattr(self, '_in_night_window', False)),
        )
        self._last_prescore_route = _prescore_route
        if relation_assessment is None:
            relation_assessment = self._relation_assessment(messages, scope_ref, laya_port=getattr(self, 'laya_port', None))
        index_receipt = None
        fast_assessment = None
        retrieval_evidence = None
        if self.fast_evidence_adapter is not None:
            # Authorize exact Raw sources before any injected FAST call. This
            # ephemeral target shares original identity formulas but is not a
            # final EvidenceBundle, Summary or source authority.
            target = prepare_assessment_target(messages, scope_ref=scope_ref,
                subject=subject, authorization=authorization)
            query = next((m.text[m.quote_start:m.quote_end][:256] for m in messages
                          if m.text[m.quote_start:m.quote_end].strip()), thread_ref)
            if not self.configured_fast:
                index_receipt = self.retrieval_index.index_bundle(authorization,
                    subject=subject, scope_ref=scope_ref, messages=messages,
                    bundle=target, now_ms=now_ms)
            from .retrieval_store import RetrievalUnavailable
            from .retrieval_f0 import RetrievalF0Index
            from xcsoa_runtime.evidence.l1.l1_chat_shards import (
                ReadWindow,
                SourceReadWindowError,
                current_source_read_meter,
                source_read_window,
            )
            from xcsoa_runtime.tessera.execution_loop import _current_attempt
            _search_kwargs = {}
            _bg_unmetered = current_source_read_meter() is None and _current_attempt.get() is None
            if type(self.retrieval_index) is RetrievalF0Index and _bg_unmetered:
                _search_kwargs["allow_dense"] = False
            try:
                if self.configured_fast and _bg_unmetered:
                    _bg_window = ReadWindow(
                        max_rows=4096,
                        max_bytes=33_554_432,
                        max_vm_steps=4_000_000,
                        deadline_ms=int(time.time() * 1000) + 5000,
                    )
                    with source_read_window(_bg_window):
                        search_receipt = self.retrieval_index.search_threads(
                            authorization,
                            subject=subject,
                            scope_ref=scope_ref,
                            query=query,
                            now_ms=now_ms,
                            limit=5,
                            scan_budget=4096,
                            **_search_kwargs,
                        )
                else:
                    search_receipt = self.retrieval_index.search_threads(
                        authorization,
                        subject=subject,
                        scope_ref=scope_ref,
                        query=query,
                        now_ms=now_ms,
                        limit=5,
                        scan_budget=SCAN_BUDGET,
                        **_search_kwargs,
                    )
            except SourceReadWindowError:
                if not self.configured_fast:
                    raise
                search_receipt = dict(status='UNAVAILABLE', reason='READ_WINDOW_EXCEEDED', threads=[])
            except RetrievalUnavailable as exc:
                if not self.configured_fast or retrieval_failure(exc, channel='INDEX')['status'] != 'UNAVAILABLE':
                    raise
                search_receipt = dict(status='UNAVAILABLE', reason='INDEX_UNAVAILABLE', threads=[])
            retrieval_evidence = dict(index=index_receipt, search=search_receipt,
                query_basis='FIRST_SUPPLIED_QUOTE_PREFIX_256_NOT_USER_QUERY',
                other_thread_bodies='NOT_LOADED', global_raw_completeness='NOT_ASSERTED')
            namespace = ShardNamespace.from_context(authorization.context).key
            target_ref = digest_value(['F0_EVIDENCE_BUNDLE_V1', scope_ref,
                                       target.thread_id, target.source_fingerprint])
            prepare_assessment_target(messages, scope_ref=scope_ref, subject=subject, authorization=authorization)
            from .fast_evidence_port import FastEvidenceUnavailable
            release_owner = self.configured_fast and owner_lock is not None
            if release_owner:
                owner_lock.__exit__(None, None, None)
            try:
                fast_assessment = self.fast_evidence_adapter.assess(messages,
                    namespace=namespace, subject=subject, scope_ref=scope_ref,
                    assessment_target_ref=target_ref,
                    request_ref=digest_value(['F0_FAST_REQUEST_V1', target_ref,
                        target.policy_epoch_at_build, search_receipt.get('chunk_generation_id')]),
                    relation_rows=relation_assessment['rows'], retrieval_receipt=search_receipt,
                    unread_resources=tuple(r for m in messages for r in m.resource_refs))
            except FastEvidenceUnavailable:
                if not self.configured_fast:
                    raise
                retrieval_evidence['fast_status'] = 'DEGRADED_DETERMINISTIC_FAST_UNAVAILABLE'
            finally:
                if release_owner:
                    owner_lock.__enter__()
            if release_owner:
                messages = tuple(_bg_read_thread_with_window(self, self.reader.load_thread, authorization.context,
                    scope_ref=scope_ref, thread_ref=thread_ref))
            current = prepare_assessment_target(messages, scope_ref=scope_ref,
                subject=subject, authorization=authorization)
            if (current.source_fingerprint != target.source_fingerprint
                    or current.policy_epoch_at_build != target.policy_epoch_at_build):
                raise RuntimeError("PREPROCESS_SOURCE_SET_MOVED")
        if reservations is not None:
            ordered = sorted(messages, key=lambda msg: (msg.created_at_ms, msg.message_ref))
            reservations.enter_context(open_publication_fence(authorization, subject, scope_ref,
                tuple(m.message_ref for m in ordered), tuple(m.anchor() for m in ordered)))
            if authorization._active_plain_read.get() is None:
                reservations.close()
                reservations = None
        bundle = self._build_bundle(messages, scope_ref=scope_ref, subject=subject,
                                    authorization=authorization)
        if fast_assessment is not None:
            require_assessment_binding(fast_assessment, bundle, subject=subject)
        cache = self.layout.cache_for(scope_ref)
        publication = cache.publication_token(bundle=bundle, subject=subject,
            scope_ref=scope_ref, authorization=authorization)
        if self.retrieval_index is not None and index_receipt is None and not self.configured_fast:
            from .retrieval_f0 import RetrievalF0Index
            options = {}
            if owner_lock is not None and type(self.retrieval_index) is RetrievalF0Index:
                options["owner_lock"] = owner_lock
            index_receipt = self.retrieval_index.index_bundle(authorization,
                subject=subject, scope_ref=scope_ref, messages=messages,
                bundle=bundle, now_ms=now_ms, **options)
            # The deterministic path records the F0 generation it committed on.
            # It deliberately runs no extra query scan: a build must not spend a
            # candidate/vector budget that the caller never asked for.
            retrieval_evidence = dict(index=index_receipt, search=None,
                query_basis='NOT_RUN_DETERMINISTIC_PATH',
                other_thread_bodies='NOT_LOADED', global_raw_completeness='NOT_ASSERTED')
        table = build_prescore_table(bundle, authorization=authorization, subject=subject,
            relation_rows=relation_assessment['rows'])
        from .cache import ProjectionCache
        inputs = dict(table=table, bundle=bundle, scope_ref=scope_ref, subject=subject,
            publication_token=publication, relation_assessment=relation_assessment,
            fast_assessment=fast_assessment, retrieval_evidence=retrieval_evidence)
        prepare_outside = (reservations is not None and type(cache) is ProjectionCache
                           and 'commit_prescore' not in vars(cache))
        if prepare_outside:
            # No current state is published by the off-lock preparation. End both
            # source reservations before allowing foreground work to proceed.
            reservations.close()
            owner_lock.__exit__(None, None, None)
            try:
                prepared = cache._prepare_prescore(**inputs)
            finally:
                owner_lock.__enter__()
            prescore = cache._commit_prepared_prescore(prepared, bundle=bundle,
                subject=subject, scope_ref=scope_ref, authorization=authorization,
                publication_token=publication, now_ms=now_ms,
                bundle_validator=self._require_identity_observations)
        else:
            prescore = cache.commit_prescore(**inputs, authorization=authorization,
                now_ms=now_ms, bundle_validator=self._require_identity_observations)
        if self.configured_fast and self.relation_index is not None:
            self.relation_index.update(authorization, subject=subject, scope_ref=scope_ref,
                thread_ref=thread_ref, now_ms=now_ms)
        from .summary import DeterministicSummarizer
        from .observed_source_reader import RegistryObservedEvidenceReader
        unlocked = (owner_lock is not None and type(self.summarizer) is DeterministicSummarizer
                    and fast_assessment is None and type(self.reader) is RegistryObservedEvidenceReader
                    and self.reader.resource_set_proofs and not any(i.resources for i in bundle.items))
        if not unlocked:
            self._authorize_before_summary(authorization, subject, scope_ref, bundle)
        if reservations is not None:
            reservations.close()
        if unlocked:
            owner_lock.__exit__(None, None, None)
        try:
            draft = (self.summarizer.summarize(bundle) if fast_assessment is None else
                     self.summarizer.summarize_assessed(bundle, assessment=fast_assessment,
                                                       prescore_commit=prescore))
            validate_draft(bundle, draft)
            valid_until = now_ms + self.ttl_ms
            markdown = render_markdown(bundle, draft, built_at_ms=now_ms,
                valid_until_ms=valid_until, extractor_version=self.extractor_version,
                policy_epoch=bundle.policy_epoch_at_build, fast_assessment=fast_assessment)
        finally:
            if unlocked:
                owner_lock.__enter__()
        if unlocked:
            self._require_scope(authorization, subject, scope_ref)
        if self.configured_fast:
            index_receipt = _bg_index_bundle_safe(self, authorization,
                subject=subject, scope_ref=scope_ref, messages=messages, bundle=bundle,
                now_ms=now_ms, assessment=fast_assessment, owner_lock=owner_lock)
        validate_publication = self._require_identity_observations if self.require_identity_observation else None
        reserved_lease = None
        if reservations is not None:
            reserved_lease = reservations.enter_context(self._fence(authorization, subject, scope_ref, bundle))
            if authorization._active_plain_read.get() is None:
                reservations.close()
                reservations = None
            else:
                # Cache calls this before staging and again immediately before
                # making the SQLite row current. Both checks include membership.
                def validate_publication(live, current_bundle):
                    try:
                        self.reader.require_plain_relation_publication(live.context, current_bundle,
                            authorization=live)
                    except CacheDenied as exc:
                        if str(exc) == "CURRENT_RELATION_SOURCE_SET_CHANGED":
                            raise RuntimeError("PREPROCESS_SOURCE_SET_MOVED") from None
                        raise
        if unlocked and reservations is None:
            if not self.reader.matches_plain_relation_thread(authorization.context, bundle):
                raise RuntimeError("PREPROCESS_SOURCE_SET_MOVED")
        write_args = dict(subject=subject, scope_ref=scope_ref, bundle=bundle,
            markdown=markdown, authorization=authorization, now_ms=now_ms,
            extractor_version=self.extractor_version, force_refresh=force_refresh,
            publication_token=publication, prescore_commit=prescore,
            bundle_validator=validate_publication)
        staged = None
        if (unlocked and reservations is not None and return_retrieval and force_refresh
                and prepare_outside and 'put' not in vars(cache)):
            staged = cache._guarded_put(**write_args, stage_only=True)
            with cache._publication_errors():
                reservations.close()
            owner_lock.__exit__(None, None, None)
            try:
                # Pure verification of the original in-memory scoring inputs.
                # The final readback must still find exactly these linked bytes.
                encoded = prepared[0]
                record = json.loads(encoded)
                if (record.get('schema') != 'F0_PRESCORE_COMMIT_V2'
                        or not cache._valid_relation_assessment(record.get('relation_assessment'), bundle)):
                    raise CacheDenied('PRESCORE_COMMIT_INTEGRITY_OR_SOURCE_CHANGED')
                checked_payload = encoded, record
            finally:
                owner_lock.__enter__()
            with cache._publication_errors():
                reserved_lease = reservations.enter_context(self._fence(authorization, subject, scope_ref, bundle))
                if authorization._active_plain_read.get() is None:
                    reservations.close()
                    reservations = None
                    staged = None
        if staged is None:
            write = cache.put(**write_args)
        else:
            # Fresh M03/L1 reservation; _put_fenced checks original membership
            # and the CAS, PreScore, and live source again in its sole CURRENT txn.
            write = cache._guarded_put(**write_args, staged=staged)
        _notify_f0_cross_layer_linkage_safe(self, scope_ref, bundle, draft, now_ms)
        recent_map = getattr(self, '_recent_scope_facet_items', None)
        if recent_map is None:
            recent_map = {}
            self._recent_scope_facet_items = recent_map
        scope_bucket = recent_map.setdefault(str(scope_ref), [])
        seen_mrefs = {getattr(x, 'message_ref', None) for x in scope_bucket}
        for _bi in bundle.items:
            _mref = getattr(_bi, 'message_ref', None)
            if _mref not in seen_mrefs:
                scope_bucket.append(_bi)
                seen_mrefs.add(_mref)
        if len(scope_bucket) > 24:
            del scope_bucket[:-24]
        facet_source_items = (
            list(bundle.items)
            if len(bundle.items) >= 2
            else (list(scope_bucket) if (len(scope_bucket) >= 3 and len(scope_bucket) % 3 == 0) else [])
        )
        if facet_source_items and hasattr(cache, 'markdown'):
            try:
                from .f0_bidirectional_summary import write_multi_facet_f0_markdowns
                valid_mrefs = {fi.message_ref for fi in facet_source_items}
                model_facets = list(getattr(self.fast_evidence_adapter, 'last_semantic_facets', ()) or ())
                facets_payload = []
                for mf in model_facets[:4]:
                    if not isinstance(mf, dict):
                        continue
                    bound_refs = [r for r in (mf.get('message_refs') or ()) if r in valid_mrefs]
                    if not bound_refs:
                        continue
                    ftag = str(mf.get('facet_tag') or bundle.thread_id or 'topic_facet').strip()[:48]
                    facets_payload.append(dict(
                        facet_tag=ftag,
                        member_actions_markdown=str(mf.get('member_actions_markdown') or '').strip(),
                        model_one_liner=str(mf.get('model_one_liner') or ftag)[:180],
                        message_refs=bound_refs,
                        assistant_output_ids=list(mf.get('assistant_output_ids') or ()),
                        related_bundle_ids=[bundle.bundle_id],
                        attachment_handles=[str(h) for h in (mf.get('attachment_handles') or ()) if h],
                    ))
                if not facets_payload:
                    # Content-neutral structural fallback (by thread_id / resource presence / speaker continuity; 0 domain keywords)
                    facet_buckets = {}
                    for it in facet_source_items:
                        has_res = bool(getattr(it, 'resources', None))
                        t_key = str(getattr(it, 'thread_id', '') or bundle.thread_id or 'thread')
                        author_tail = str(getattr(it, 'author_id', None) or getattr(it, 'member_id', '') or 'member')[-6:]
                        structural_tag = f"{t_key}:{'artifact' if has_res else 'dialogue'}:{author_tail}"
                        facet_buckets.setdefault(structural_tag, []).append(it)
                    if len(facet_buckets) >= 2:
                        for ftag, fitems in list(facet_buckets.items())[:4]:
                            lines = [
                                f"- [{getattr(fi, 'author_id', None) or getattr(fi, 'member_id', 'member')}] {str(getattr(fi, 'text', '') or '').strip()[:120]}"
                                for fi in fitems[:8]
                            ]
                            facets_payload.append(dict(
                                facet_tag=ftag,
                                member_actions_markdown='\n'.join(lines),
                                model_one_liner=f"{ftag} ({len(fitems)} refs)"[:180],
                                message_refs=[fi.message_ref for fi in fitems],
                                assistant_output_ids=[],
                                related_bundle_ids=[bundle.bundle_id],
                                attachment_handles=[
                                    str(getattr(r, 'resource_name', '') or getattr(r, 'file_name', '') or getattr(r, 'file_key', ''))
                                    for fi in fitems
                                    for r in (getattr(fi, 'resources', ()) or ())
                                ],
                            ))
                if facets_payload:
                    self._last_multi_facet_markdowns = write_multi_facet_f0_markdowns(
                        cache.markdown,
                        bundle_id=bundle.bundle_id,
                        thread_id=bundle.thread_id,
                        facets=facets_payload,
                    )
            except Exception:
                pass
        refs = tuple(item.message_ref for item in bundle.items)
        source_refs = tuple(dict(item.anchor()) for item in bundle.items)
        try:
            from .cache import CacheWriteResult, ProjectionCache
            split = (unlocked and reservations is not None and return_retrieval
                     and type(cache) is ProjectionCache
                     and type(write) is CacheWriteResult and write.bundle_id == bundle.bundle_id
                     and not cache.conn.in_transaction)
            if split:
                # The original put is durable. Close BOTH Source owners' cuts
                # before letting another SDK operation acquire the shared lock.
                # No authorization proof is reused after this release.
                reservations.close()
                reservations = None
                reserved_lease = None
                owner_lock.__exit__(None, None, None)
                try:
                    # Immutable receipt facts only; no shared SQLite or L1 IO.
                    if not (write.unchanged or write.repaired):
                        from hashlib import sha256
                        if sha256(markdown.encode('utf-8')).hexdigest() != write.md_sha256:
                            raise CacheDenied('BUILD_RECEIPT_INTEGRITY_MISMATCH')
                finally:
                    owner_lock.__enter__()
                self._require_scope(authorization, subject, scope_ref)
                # A new fence/epoch, exact anchors and committed row are
                # required because a writer could have changed the source.
                with self._fence(authorization, subject, scope_ref, bundle) as lease:
                    # A valid foreground append is a retryable moved cut,
                    # not a permanent queue failure. Keep the same validator
                    # and error mapping used before the original commit.
                    validate_publication(authorization, bundle)
                    hit = cache._get_fenced(subject=subject, scope_ref=scope_ref,
                        bundle_id=bundle.bundle_id, authorization=authorization,
                        current_source_fingerprint=bundle.source_fingerprint,
                        current_source_versions={item.message_ref: item.source_version for item in bundle.items},
                        current_source_revisions={item.message_ref: item.revision for item in bundle.items},
                        now_ms=now_ms)
                    if (hit.status != 'HIT' or hit.md_sha256 != write.md_sha256
                            or (not (write.unchanged or write.repaired) and hit.body != markdown)):
                        return Retrieval('UNAVAILABLE', 'REBUILD_DID_NOT_PRODUCE_CURRENT_CACHE', bundle, hit)
                    if staged is not None:
                        qualified_prescore = cache._confirm_background_prescore(bundle=bundle,
                            write=write, prescore=prescore, checked_payload=checked_payload,
                            subject=subject, authorization=authorization)
                        if qualified_prescore is None:
                            return Retrieval('UNAVAILABLE', 'REBUILD_DID_NOT_PRODUCE_CURRENT_CACHE', bundle, hit)
                    else:
                        row = cache._metadata_row(bundle.bundle_id, scope_ref)
                        if (row is None or row['md_relpath'] != write.md_relpath
                                or row['valid_until_ms'] != write.valid_until_ms):
                            return Retrieval('UNAVAILABLE', 'REBUILD_DID_NOT_PRODUCE_CURRENT_CACHE', bundle, hit)
                        qualified_prescore = cache.require_projection_prescore(bundle=bundle,
                            md_sha256=write.md_sha256, subject=subject, authorization=authorization,
                            require_relation_assessment=True, require_fast_assessment=False)
                        if qualified_prescore != prescore:
                            raise CacheDenied('BUILD_RECEIPT_PRESCORE_CHANGED')
                    qualification = getattr(lease, 'qualification', None) or getattr(
                        authorization, 'publication_fence_qualification', 'OWNER_FENCE_ACTIVE')
                    receipt = BuildReceipt(write.status, bundle, write, hit.body,
                        write.md_sha256, write.md_relpath, write.valid_until_ms,
                        bundle.policy_epoch_at_build,
                        'UNKNOWN' if (write.unchanged or write.repaired) else draft.model_version,
                        qualification, prescore, index_receipt)
                    projection = AuthorizedBundleProjection(bundle, hit,
                        model_version=receipt.summary_model_version,
                        extractor_version=self.extractor_version, prescore_commit=qualified_prescore)
                    return Retrieval('REBUILT', 'RECONSTRUCTED_FROM_L1', bundle, hit, receipt, projection)
            # Keep the original active plain reservation only for its exact
            # committed bundle and current epoch. Resource and fallback paths
            # keep the original complete second check; the original exit checks.
            from contextlib import nullcontext
            from .cache import CacheWriteResult
            active = authorization._active_plain_read.get() if reservations is not None else None
            shared = (active is not None and reserved_lease is not None
                and type(write) is CacheWriteResult and write.bundle_id == bundle.bundle_id
                and not cache.conn.in_transaction
                and authorization.policy_epoch(subject, scope_ref) == bundle.policy_epoch_at_build
                and active(subject, scope_ref, refs, source_refs))
            fence = (nullcontext(reserved_lease) if shared else
                open_publication_fence(authorization, subject, scope_ref, refs, source_refs))
            with fence as lease:
                artifact = cache.markdown.read_relpath(write.md_relpath)
                row = cache.conn.execute(
                    "SELECT md_body, md_sha256, cache_status FROM derived_projections WHERE bundle_id=?",
                    (bundle.bundle_id,)).fetchone()
                if (row is None or row["cache_status"] != "CURRENT"
                        or row["md_sha256"] != write.md_sha256
                        or row["md_body"] != artifact.text
                        or artifact.sha256 != write.md_sha256
                        or (not (write.unchanged or write.repaired) and artifact.text != markdown)):
                    cache.invalidate_bundle(bundle.bundle_id,
                        reason="BUILD_RECEIPT_INTEGRITY_MISMATCH")
                    raise CacheDenied("BUILD_RECEIPT_INTEGRITY_MISMATCH")
                try:
                    auth_ok = shared or authorization.authorize_sources(
                        subject, scope_ref, refs, anchors=source_refs)
                except Exception:
                    auth_ok = False
                if auth_ok is not True:
                    cache.invalidate_bundle(bundle.bundle_id,
                        reason="SOURCE_AUTHORIZATION_REVOKED")
                    raise CacheDenied("BUILD_RECEIPT_SOURCES_REVOKED")
                if not return_retrieval:
                    self._require_identity_observations(authorization, bundle)
                qualified_prescore = cache.require_projection_prescore(bundle=bundle, md_sha256=write.md_sha256,
                    subject=subject, authorization=authorization, require_relation_assessment=True,
                        require_fast_assessment=self.fast_evidence_adapter is not None and not self.configured_fast)
                qualification = getattr(lease, "qualification", None) or getattr(
                    authorization, "publication_fence_qualification", "OWNER_FENCE_ACTIVE")
                receipt = BuildReceipt(write.status, bundle, write, artifact.text,
                    write.md_sha256, write.md_relpath, write.valid_until_ms,
                    bundle.policy_epoch_at_build,
                    'UNKNOWN' if (write.unchanged or write.repaired) else draft.model_version,
                    qualification, prescore, index_receipt)
                if return_retrieval:
                    # The cache owner checks the persisted ordered anchors, TTL,
                    # tombstones and bytes at the same real publication boundary.
                    hit = cache._get_fenced(subject=subject, scope_ref=scope_ref,
                        bundle_id=bundle.bundle_id, authorization=authorization,
                        current_source_fingerprint=bundle.source_fingerprint,
                        current_source_versions={item.message_ref: item.source_version for item in bundle.items},
                        current_source_revisions={item.message_ref: item.revision for item in bundle.items},
                        now_ms=now_ms)
                    if hit.status != "HIT" or hit.md_sha256 != receipt.md_sha256:
                        return Retrieval("UNAVAILABLE", "REBUILD_DID_NOT_PRODUCE_CURRENT_CACHE", bundle, hit)
                    self._require_identity_observations(authorization, bundle)
                    projection = AuthorizedBundleProjection(bundle, hit,
                        model_version=receipt.summary_model_version,
                        extractor_version=self.extractor_version, prescore_commit=qualified_prescore)
                    _pub_ret = Retrieval("REBUILT", "RECONSTRUCTED_FROM_L1", bundle, hit, receipt, projection)
                else:
                    _pub_ret = receipt
            try:
                from xcsoa_ext_overwatch.tap_emitter import emit_overwatch_tap as _ow_tap
                _ow_tap(tap_id=2, layer_enum=2, origin_db_family="DERIVED_RETRIEVAL_SQLITE", origin_db_relpath=f"retrieval/{scope_ref}/retrieval.sqlite", origin_table_or_stream="prescore_bundle", origin_primary_key=str(bundle.bundle_id), origin_row_sha256=str(write.md_sha256), primary_keys={"bundle_id": str(bundle.bundle_id), "scope_ref": str(scope_ref)}, payload={"md_relpath": str(write.md_relpath), "status": str(write.status), "source_refs_count": len(source_refs)}, fact_plane_bitmap=0b11000)
            except Exception:
                pass
            _notify_f0_highlight_published(self, scope_ref=scope_ref, thread_ref=thread_ref,
                bundle=bundle, draft=draft, markdown=markdown, fast_assessment=fast_assessment, now_ms=now_ms)
            return _pub_ret
        except CacheDenied:
            raise
        except SourceEpochFenceError as exc:
            cache.invalidate_bundle(bundle.bundle_id, reason="SOURCE_FENCE_UNAVAILABLE")
            raise CacheDenied(str(exc)) from exc
        except PermissionError as exc:
            cache.invalidate_bundle(bundle.bundle_id, reason="SOURCE_AUTHORIZATION_REVOKED")
            raise CacheDenied(str(exc)) from exc

    def ensure_current(self, authorization, *, subject, scope_ref, thread_ref, now_ms, allow_rebuild=True,
                       committed_change=None, owner_lock=None):
        """Idempotent background entry: reread L1, reuse only a verified HIT.

        A worker may crash after cache commit but before its queue ACK. Derive
        the current bundle identity from owner reads so retry does not call
        the summarizer again or duplicate an already-current MD artifact.
        """
        self._require_scope(authorization, subject, scope_ref)
        # An already resolved change can rule out an old projection without
        # reading the thread merely to choose a cache key. Never use a queue
        # locator or a cache miss as authority for the messages to summarize.
        cache = self.layout.cache_for(scope_ref)
        locate = getattr(cache, "_locate_projected_change", None)
        cold_change = allow_rebuild is True and committed_change is not None and callable(locate)
        from integration.business_b.core import SourceFencePolicy
        from .observed_source_reader import RegistryObservedEvidenceReader
        from .summary import DeterministicSummarizer
        from xcsoa_runtime.evidence.l1.five_type_storage import FiveTypeStorage
        defer_plain = (cold_change and owner_lock is not None and type(authorization) is SourceFencePolicy
                       and type(self.summarizer) is DeterministicSummarizer and self.fast_evidence_adapter is None
                       and type(self.reader) is RegistryObservedEvidenceReader and self.reader.resource_set_proofs
                       and type(self.reader.source) is FiveTypeStorage
                       and self.identity_observation_bundle_validator == self.reader.validate_bundle
                       and self.require_identity_observation)
        read_thread = self.reader._read_resource_thread if defer_plain else self.reader.load_thread
        read_options = {"deferred": True, "owner_lock": owner_lock} if defer_plain else {}
        messages = None
        if cold_change:
            candidate = locate(scope_ref, thread_ref, committed_change)
            if candidate is not None:
                from .observed_source_reader import RegistryObservedEvidenceReader
                from integration.business_b.core import SourceFencePolicy
                if (type(authorization) is SourceFencePolicy and type(self.reader) is RegistryObservedEvidenceReader
                        and self.reader.resource_set_proofs):
                    # The locator is only a hint. Bind the actual thread and its
                    # current membership before opening the single HIT release.
                    messages = _bg_read_thread_with_window(self, read_thread, authorization.context,
                        scope_ref=scope_ref, thread_ref=thread_ref, **read_options)
                    if all(not item.resource_refs for item in messages):
                        bundle = build_bundle(messages, scope_ref=scope_ref, subject=subject,
                            authorization=authorization)
                        if bundle.bundle_id == candidate:
                            hit = self._finish_retrieval(authorization, subject=subject,
                                scope_ref=scope_ref, cache=cache, status="HIT",
                                reason="VERIFIED_CACHE_HIT", bundle=bundle, receipt=None, now_ms=now_ms)
                            if hit.projection is not None:
                                return hit
                if (messages is None or any(m.resource_refs for m in messages)
                        or not any((m.message_ref, m.revision, m.anchor()["content_sha256"]) == committed_change
                                   for m in messages)):
                    return self._retrieve(authorization, subject=subject, scope_ref=scope_ref,
                        bundle_id=candidate, thread_ref=thread_ref, now_ms=now_ms,
                        allow_rebuild=True, locate_current=True)
                # The verified current thread already contains the committed change.
                # A superseded locator does not require another two full thread reads.
        if messages is None:
            messages = _bg_read_thread_with_window(self, read_thread, getattr(authorization, "context", None),
                scope_ref=scope_ref, thread_ref=thread_ref, **read_options)
        if cold_change:
            messages = tuple(messages)
            if any((item.message_ref, item.revision, item.anchor()["content_sha256"])
                    == committed_change for item in messages):
                # Only immutable message text enters the deterministic scorer.
                # All subsequent cache publication uses the original live validators.
                from .observed_source_reader import RegistryObservedEvidenceReader
                if (owner_lock is None or type(self.reader) is not RegistryObservedEvidenceReader
                        or not self.reader.resource_set_proofs or any(m.resource_refs for m in messages)):
                    assessment = self._relation_assessment(messages, scope_ref, laya_port=getattr(self, 'laya_port', None))
                else:
                    owner_lock.__exit__(None, None, None)
                    try:
                        assessment = self._relation_assessment(messages, scope_ref, laya_port=getattr(self, 'laya_port', None))
                    finally:
                        owner_lock.__enter__()
                current = self._build_messages(messages, authorization, subject=subject,
                    scope_ref=scope_ref, thread_ref=thread_ref, now_ms=now_ms,
                    force_refresh=True, return_retrieval=True, relation_assessment=assessment, owner_lock=owner_lock)
                # This background publication has replaced the exact locator.
                # Retire it only after the current authorized successor exists.
                if (candidate is not None and current.projection is not None
                        and candidate != current.bundle.bundle_id and owner_lock is not None
                        and getattr(self.retrieval_index, "embedding_adapter", None) is not None):
                    cache.invalidate_bundle(candidate, reason="SOURCE_CHANGED")
                return current
        bundle = self._build_bundle(messages, scope_ref=scope_ref, subject=subject,
                              authorization=authorization)
        return self.retrieve(authorization, subject=subject, scope_ref=scope_ref,
            bundle_id=bundle.bundle_id, now_ms=now_ms, thread_ref=thread_ref, allow_rebuild=allow_rebuild)

    def _finish_retrieval(self, authorization, *, subject, scope_ref, cache,
                          status, reason, bundle, receipt, now_ms):
        """Revalidate and construct the public result inside one owner fence."""
        try:
            fence = self._fence(authorization, subject, scope_ref, bundle)
            with fence:
                result = cache._get_fenced(subject=subject, scope_ref=scope_ref,
                    bundle_id=bundle.bundle_id, authorization=authorization,
                    current_source_fingerprint=bundle.source_fingerprint,
                    current_source_versions={item.message_ref: item.source_version
                                             for item in bundle.items},
                    current_source_revisions={item.message_ref: item.revision
                                              for item in bundle.items}, now_ms=now_ms)
                if result.status != "HIT":
                    return Retrieval("UNAVAILABLE", "PUBLICATION_FENCE_VALIDATION_FAILED")
                self._require_identity_observations(authorization,bundle)
                try:
                    prescore = cache.require_projection_prescore(bundle=bundle,
                        md_sha256=result.md_sha256, subject=subject, authorization=authorization, require_relation_assessment=True,
                        require_fast_assessment=self.fast_evidence_adapter is not None and not self.configured_fast)
                except CacheDenied:
                    return Retrieval('UNAVAILABLE', 'PRESCORE_PUBLICATION_REQUIRED')
                projection = AuthorizedBundleProjection(bundle, result,
                    model_version=(receipt.summary_model_version if receipt is not None
                                   else "UNKNOWN"),
                    extractor_version=self.extractor_version, prescore_commit=prescore)
                return Retrieval(status, reason, bundle, result, receipt, projection)
        except (SourceEpochFenceError, PermissionError):
            return Retrieval("UNAVAILABLE", PENDING_CROSS_OWNER_INTERFACE)

    def retrieve(self, authorization, *, subject, scope_ref, bundle_id, now_ms,
                 allow_rebuild=True, thread_ref=None):
        return self._retrieve(authorization, subject=subject, scope_ref=scope_ref, bundle_id=bundle_id,
            now_ms=now_ms, allow_rebuild=allow_rebuild, thread_ref=thread_ref, locate_current=False)

    def _retrieve(self, authorization, *, subject, scope_ref, bundle_id, now_ms,
                  allow_rebuild, thread_ref, locate_current):
        if type(allow_rebuild) is not bool:
            raise ValueError("ALLOW_REBUILD_BOOL_REQUIRED")
        self._require_scope(authorization, subject, scope_ref)
        cache = self.layout.cache_for(scope_ref)
        metadata = cache.peek(subject=subject, scope_ref=scope_ref,
                              bundle_id=bundle_id, authorization=authorization)
        if locate_current and (metadata is None or metadata["thread_id"] != thread_ref):
            # A locator can disappear, change or cease to be visible. Resolve
            # the requested thread through its current owner just as on retry.
            return self.ensure_current(authorization, subject=subject, scope_ref=scope_ref,
                thread_ref=thread_ref, now_ms=now_ms, allow_rebuild=allow_rebuild)
        if metadata is None:
            if not allow_rebuild or thread_ref is None:
                return Retrieval("MISSING", "CACHE_OR_SOURCE_NOT_AUTHORIZED")
            receipt = self.build(authorization, subject=subject, scope_ref=scope_ref,
                thread_ref=thread_ref, now_ms=now_ms, force_refresh=True)
            return self._read_rebuilt(authorization, subject=subject, scope_ref=scope_ref,
                cache=cache, receipt=receipt, now_ms=now_ms, reason="RECONSTRUCTED_FROM_L1")
        thread_ref = metadata["thread_id"]
        try:
            messages = self.reader.load_thread(getattr(authorization, "context", None),
                                               scope_ref=scope_ref, thread_ref=thread_ref)
            bundle = self._build_bundle(messages, scope_ref=scope_ref, subject=subject,
                                  authorization=authorization)
        except (L1EvidenceUnavailable, PermissionError) as exc:
            return Retrieval("UNAVAILABLE", "L1_REBUILD_UNAVAILABLE:" + type(exc).__name__)
        if locate_current and bundle.bundle_id != bundle_id:
            # A newer sibling or a changed source can move the true cache key.
            # Re-enter the exact-key path, including challenged and expired rows.
            return self.retrieve(authorization, subject=subject, scope_ref=scope_ref,
                bundle_id=bundle.bundle_id, thread_ref=thread_ref, now_ms=now_ms,
                allow_rebuild=allow_rebuild)
        versions = {item.message_ref: item.source_version for item in bundle.items}
        revisions = {item.message_ref: item.revision for item in bundle.items}
        result = cache.get(subject=subject, scope_ref=scope_ref, bundle_id=bundle_id,
            authorization=authorization,
            current_source_fingerprint=bundle.source_fingerprint,
            current_source_versions=versions,
            current_source_revisions=revisions, now_ms=now_ms)
        if result.status == "HIT":
            finished = self._finish_retrieval(authorization, subject=subject,
                scope_ref=scope_ref, cache=cache, status="HIT",
                reason="VERIFIED_CACHE_HIT", bundle=bundle, receipt=None, now_ms=now_ms)
            if (finished.projection is not None or not allow_rebuild
                    or finished.reason != 'PRESCORE_PUBLICATION_REQUIRED'):
                return finished
            # An old raw-cache row cannot acquire a backdated scoring receipt.
            # Rebuild through the same pre-generation commit path instead.
            result = CacheResult('INVALID', reason='PRESCORE_PUBLICATION_REQUIRED')
        if result.status == 'CHALLENGED':
            return Retrieval('CHALLENGED','SUMMARY_UNDER_ACTIVE_CHALLENGE',bundle,result)
        if not allow_rebuild:
            return Retrieval(result.status, "CACHE_NOT_CURRENT", bundle, result)
        receipt = self.build(authorization, subject=subject, scope_ref=scope_ref,
            thread_ref=thread_ref, now_ms=now_ms, force_refresh=True)
        reason = ("LEGAL_L1_REBUILD" if receipt.bundle.bundle_id == bundle_id
                  else "SOURCE_CHANGED_NEW_BUNDLE")
        return self._read_rebuilt(authorization, subject=subject, scope_ref=scope_ref,
            cache=cache, receipt=receipt, now_ms=now_ms, reason=reason)

    def _read_rebuilt(self, authorization, *, subject, scope_ref, cache, receipt, now_ms, reason):
        target_id = receipt.bundle.bundle_id
        refreshed = cache.get(subject=subject, scope_ref=scope_ref, bundle_id=target_id,
            authorization=authorization,
            current_source_fingerprint=receipt.bundle.source_fingerprint,
            current_source_versions={item.message_ref: item.source_version
                                     for item in receipt.bundle.items},
            current_source_revisions={item.message_ref: item.revision
                                      for item in receipt.bundle.items}, now_ms=now_ms)
        if refreshed.status != "HIT":
            return Retrieval("UNAVAILABLE", "REBUILD_DID_NOT_PRODUCE_CURRENT_CACHE",
                             receipt.bundle, refreshed)
        return self._finish_retrieval(authorization, subject=subject,
            scope_ref=scope_ref, cache=cache, status="REBUILT",
            reason=reason,
            bundle=receipt.bundle, receipt=receipt, now_ms=now_ms)

    def current_scope_summaries(self, authorization, *, subject, scope_ref, now_ms):
        """Return all verified CURRENT retrievals for a scope without rebuilding."""
        self._require_scope(authorization, subject, scope_ref)
        cache = self.layout.cache_for(scope_ref)
        refs = cache.list_current_bundle_refs(
            subject=subject, scope_ref=scope_ref, authorization=authorization
        )
        retrievals = []
        for bundle_id, thread_ref in refs:
            try:
                ret = self.retrieve(
                    authorization,
                    subject=subject,
                    scope_ref=scope_ref,
                    bundle_id=bundle_id,
                    now_ms=now_ms,
                    allow_rebuild=False,
                    thread_ref=thread_ref,
                )
            except (CacheDenied, L1EvidenceUnavailable, PermissionError, ValueError):
                continue
            if ret.status == "HIT" and ret.projection is not None:
                retrievals.append(ret)
        return tuple(retrievals)

    def _watermark_aligned_bundle(self, bundle, metadata, *, scope_ref):
        """Align a live-authorized bundle to its stored receipt watermark when ONLY the shard cut advanced.

        Runs only after self._build_bundle() has already authorized the live L1 messages and
        verified live receipts. Proves every message_ref, revision, content_sha256, quote_sha256,
        resource, and identity_metadata is cryptographically identical to the cached projection
        (exact _source_fingerprint and bundle_id equality) with strictly monotonic shard version.
        """
        from xcsoa_runtime.context.derived.bundle import _source_fingerprint, digest_value
        stored_refs = {a["message_ref"]: a for a in (metadata.get("source_refs") or ())}
        if not stored_refs or len(bundle.items) != len(stored_refs):
            return None
        aligned_items = []
        for item in bundle.items:
            anc = stored_refs.get(item.message_ref)
            if not anc or not anc.get("source_receipt_id"):
                return None
            stored_ver = anc.get("source_version")
            if type(stored_ver) is not int or item.source_version <= stored_ver:
                return None
            if item.revision != anc.get("message_revision", anc.get("revision")):
                return None
            if item.content_sha256 != anc.get("content_sha256"):
                return None
            aligned_items.append(replace(item, source_version=stored_ver))
        aligned_items = tuple(aligned_items)
        fp = _source_fingerprint(aligned_items)
        bid = digest_value(["F0_EVIDENCE_BUNDLE_V1", scope_ref, bundle.thread_id, fp])
        if fp != metadata.get("source_fingerprint") or bid != metadata.get("bundle_id"):
            return None
        return replace(
            bundle,
            bundle_id=bid,
            source_fingerprint=fp,
            items=aligned_items,
            source_refs=tuple(item.anchor() for item in aligned_items),
        )

    @staticmethod
    def _live_anchored_authorization(authorization, live_bundle):
        """Delegate M03 checks while substituting verified live anchors on watermark-aligned reads."""
        live_anchors = tuple(dict(item.anchor()) for item in live_bundle.items)
        live_refs = tuple(item.message_ref for item in live_bundle.items)

        class _LiveAnchoredAuthorization:
            def __getattr__(self, name):
                return getattr(authorization, name)

            def authorize_scope(self, subject, scope_ref):
                return authorization.authorize_scope(subject, scope_ref)

            def policy_epoch(self, subject, scope_ref):
                return authorization.policy_epoch(subject, scope_ref)

            def authorize_sources(self, subject, scope_ref, refs, anchors=None):
                use_anchors = live_anchors if tuple(refs) == live_refs else anchors
                return authorization.authorize_sources(subject, scope_ref, refs, anchors=use_anchors)

        return _LiveAnchoredAuthorization()

    @staticmethod
    def _revalidating_authorization(authorization):
        """Re-issue live L1 sealed receipts only when an unchanged cached anchor's 60s receipt expired."""
        l1_auth = getattr(authorization, "l1_authority", None)
        l1_ctx = getattr(authorization, "l1_ctx", None)
        if l1_auth is None or l1_ctx is None or not callable(getattr(l1_auth, "issue", None)):
            return authorization
        reissued = {}

        def _anchor_key(refs, anchors):
            if not anchors:
                return None
            return (
                tuple(refs),
                tuple(
                    (a.get("source_ref"), a.get("message_ref"), a.get("content_sha256"), a.get("message_revision"))
                    for a in anchors
                ),
            )

        def _refresh_anchors(refs, anchors):
            live = []
            for ref, anc in zip(refs, anchors):
                src = anc.get("source_ref")
                if not src or anc.get("message_ref") != ref:
                    return None
                rcpt = l1_auth.issue(l1_ctx, src, ref)
                if rcpt.content_sha256 != anc.get("content_sha256") or rcpt.message_revision != anc.get("message_revision"):
                    return None
                new_anc = dict(anc)
                new_anc["source_receipt_id"] = rcpt.receipt_id
                new_anc["source_version"] = rcpt.source_version
                live.append(new_anc)
            return tuple(live)

        class _RevalidatingAuthorization:
            def __getattr__(self, name):
                return getattr(authorization, name)

            def authorize_scope(self, subject, scope_ref):
                return authorization.authorize_scope(subject, scope_ref)

            def policy_epoch(self, subject, scope_ref):
                return authorization.policy_epoch(subject, scope_ref)

            def authorize_sources(self, subject, scope_ref, refs, anchors=None):
                if authorization.authorize_sources(subject, scope_ref, refs, anchors=anchors) is True:
                    return True
                err = str(getattr(authorization, "last_error", "") or "")
                if anchors and ("SourceReceiptExpired" in err or "SourceVersionMismatch" in err):
                    try:
                        live = _refresh_anchors(refs, anchors)
                    except Exception:
                        return False
                    if live is not None and authorization.authorize_sources(subject, scope_ref, refs, anchors=live) is True:
                        key = _anchor_key(refs, anchors)
                        if key is not None:
                            reissued[key] = live
                        return True
                return False

            def publication_fence(self, subject, scope_ref, refs, *, anchors=None, action="RELEASE_CONTEXT"):
                use_anchors = anchors
                key = _anchor_key(refs, anchors)
                if key is not None and key in reissued:
                    use_anchors = reissued[key]
                return authorization.publication_fence(subject, scope_ref, refs, anchors=use_anchors, action=action)

        return _RevalidatingAuthorization()

    @staticmethod
    def _fallback_cjk_bigram_candidates(cache, *, subject, scope_ref, query, search_auth, now_ms, candidate_limit, scan_budget):
        import re as _re
        cjk_probes = []
        for term in (t for t in str(query).split() if t):
            for run in _re.findall(r'[\u4e00-\u9fff]{6,}', term):
                mid = max(2, (len(run) // 2) - 1)
                for tok in (run[:2], run[mid:mid + 2], run[-2:]):
                    if len(tok) == 2 and tok not in cjk_probes:
                        cjk_probes.append(tok)
        if not cjk_probes:
            return None
        cjk_query = " ".join(cjk_probes[:4])
        candidates = cache.search_candidates(
            subject=subject, scope_ref=scope_ref, query=cjk_query,
            authorization=search_auth, now_ms=now_ms, limit=candidate_limit, scan_budget=scan_budget,
        )
        if not candidates and candidates.status in ("OK", "NO_MATCH"):
            for probe in cjk_probes[:3]:
                candidates = cache.search_candidates(
                    subject=subject, scope_ref=scope_ref, query=probe,
                    authorization=search_auth, now_ms=now_ms, limit=candidate_limit, scan_budget=scan_budget,
                )
                if candidates:
                    break
        return candidates

    def _build_search_output(self, *, items=(), unavailable=False, complete=True, candidates, proof_unavailable=False,
                             index_unavailable=False, index_result=None, summary_first_used=False,
                             summary_first_reason=None, refresh_required=False, refresh_evidence=None):
        result = SearchResults(items, truncated=not complete,
            authorized_scanned=candidates.authorized_scanned,
            unavailable=unavailable or proof_unavailable or index_unavailable
                or candidates.status == 'UNAVAILABLE')
        result.retrieval_receipt = index_result
        result.summary_first_used = summary_first_used
        result.summary_first_reason = summary_first_reason
        status = ('AMBIGUOUS' if index_result is not None and index_result['status'] == 'AMBIGUOUS'
            else 'UNAVAILABLE' if result.status == 'UNAVAILABLE'
            else 'INCOMPLETE' if result.truncated else 'FOUND' if items else 'NO_MATCH')
        reason = ('INDEX_UNAVAILABLE' if index_unavailable else
            'SOURCE_PROOF_UNAVAILABLE' if unavailable or proof_unavailable else
            'REFRESH_REQUIRED' if refresh_required or (index_result or {}).get('reason')=='REFRESH_REQUIRED' else
            'RETRIEVAL_AMBIGUOUS' if status == 'AMBIGUOUS' else
            'RETRIEVAL_INCOMPLETE' if status == 'INCOMPLETE' else
            'MATCHED_CURRENT_SOURCES' if status == 'FOUND' else 'COMPLETE_AUTHORIZED_QUERY_NO_MATCH')
        result.retrieval_outcome = retrieval_outcome(status, reason, actual_cost=dict(
            cache_authorized_scanned=candidates.authorized_scanned,
            index_attempted=self.retrieval_index is not None and not summary_first_used,
            index_scanned=(index_result.get('coverage', {}).get('store_scanned')
                if index_result is not None else None)))
        from xcsoa_runtime.evidence.l1.l1_chat_shards import current_source_read_meter
        meter = current_source_read_meter()
        if refresh_evidence:
            result.retrieval_outcome['refresh_intent'] = dict(refresh_evidence)
        if meter is not None:
            result.retrieval_outcome['actual_cost']['source_access'] = meter.snapshot()
        return result

    def _publish_fenced_projections(self, *, authorization, search_auth, cache, subject, scope_ref,
                                    projections, live_bundles, now_ms, output_fn):
        all_anchors = [dict(item.anchor()) for projection in projections
                       for item in (live_bundles[projection.bundle.bundle_id][0]
                                    if projection.bundle.bundle_id in live_bundles
                                    else projection.bundle).items]
        all_refs = tuple(anchor["message_ref"] for anchor in all_anchors)
        fence = open_publication_fence(authorization, subject, scope_ref, all_refs, all_anchors)
        with fence:
            published = []
            for projection in projections:
                bundle = projection.bundle
                lb, lv = live_bundles.get(bundle.bundle_id, (bundle, None))
                result = cache._get_fenced(subject=subject, scope_ref=scope_ref,
                    bundle_id=bundle.bundle_id, authorization=search_auth,
                    current_source_fingerprint=bundle.source_fingerprint,
                    current_source_versions=(lv if lv is not None else {item.message_ref: item.source_version
                                             for item in bundle.items}),
                    current_source_revisions={item.message_ref: item.revision
                                              for item in bundle.items}, now_ms=now_ms)
                if result.status != "HIT":
                    return output_fn(unavailable=True)
                self._require_identity_observations(authorization, lb)
                prescore_auth = (
                    self._live_anchored_authorization(authorization, lb)
                    if lb is not bundle else authorization
                )
                prescore = cache.require_projection_prescore(bundle=bundle,
                    md_sha256=result.md_sha256, subject=subject, authorization=prescore_auth, require_relation_assessment=True,
                    require_fast_assessment=self.fast_evidence_adapter is not None and not self.configured_fast)
                proj = AuthorizedBundleProjection(bundle, result,
                    model_version="UNKNOWN", extractor_version=self.extractor_version,
                    prescore_commit=prescore)
                if lb is not bundle:
                    proj.live_source_anchors = tuple(dict(item.anchor()) for item in lb.items)
                published.append(proj)
            return output_fn(published)

    def search(self, authorization, *, subject, scope_ref, query, now_ms, limit=5,
               scan_budget=SCAN_BUDGET, ranking=None, secondary_query=None,
               summary_first=False, required_message_refs=(), required_resource_keys=()):
        if type(limit) is not int or not 1 <= limit <= 250:
            raise ValueError('CACHE_LIMIT_INVALID')
        self._require_scope(authorization, subject, scope_ref)
        prepare = getattr(self.reader, "prepare_context", None)
        if callable(prepare):
            prepare(getattr(authorization, "context", None))
        cache = self.layout.cache_for(scope_ref)
        candidate_limit = min(scan_budget, 250)
        from xcsoa_runtime.context.derived.retrieval_f0 import CANDIDATE_PAGE
        search_auth = self._revalidating_authorization(authorization)
        candidates = (SearchResults(()) if CANDIDATE_PAGE.get() is not None else
            cache.search_candidates(subject=subject, scope_ref=scope_ref, query=query,
                authorization=search_auth, now_ms=now_ms, limit=candidate_limit, scan_budget=scan_budget))
        if not candidates and CANDIDATE_PAGE.get() is None and candidates.status in ("OK", "NO_MATCH"):
            fallback = self._fallback_cjk_bigram_candidates(
                cache, subject=subject, scope_ref=scope_ref, query=query,
                search_auth=search_auth, now_ms=now_ms, candidate_limit=candidate_limit, scan_budget=scan_budget,
            )
            if fallback is not None:
                candidates = fallback
        index_result = None
        index_unavailable = False
        refresh_evidence = {}
        refresh_attempted = False
        refresh_required = False

        def refresh_current(thread):
            nonlocal refresh_attempted, refresh_required
            from xcsoa_runtime.evidence.l1.l1_chat_shards import current_source_read_meter
            from xcsoa_runtime.context.derived.summary import DeterministicSummarizer
            from xcsoa_runtime.context.derived.retrieval_f0 import RetrievalF0Index
            meter = current_source_read_meter()
            if self.configured_fast and self.request_rebuild is not None:
                if not refresh_required:
                    self.request_rebuild(scope_ref, thread, now_ms)
                refresh_required = True
                return None
            # A retrieval dispatcher cannot spend a separate model lease. This
            # qualified synchronous repair is limited to model-free processing.
            if (refresh_attempted or not callable(getattr(authorization, 'publication_fence', None))
                    or meter is None or meter.remaining_bytes <= 0
                    or meter.cost['vm_steps'] >= meter.window.max_vm_steps
                    or type(self.summarizer) is not DeterministicSummarizer
                    or self.fast_evidence_adapter is not None
                    or type(self.retrieval_index) is not RetrievalF0Index
                    or self.retrieval_index.embedding_adapter is not None):
                refresh_required = True
                return None
            if meter.last_refusal:
                from xcsoa_runtime.evidence.l1.l1_chat_shards import SourceReadWindowError
                raise SourceReadWindowError(meter.last_refusal, meter.snapshot())
            import time
            if time.time()*1000 >= meter.window.deadline_ms:
                refresh_required = True
                return None
            def intent_ref():
                ctx = getattr(authorization,'context',None)
                return digest_value(dict(request=getattr(ctx,'request_id',None),
                    subject=subject,scope=scope_ref,purpose=getattr(ctx,'purpose',None),
                    query=query,ranking=ranking,hint=secondary_query,limit=limit,
                    scan_budget=scan_budget,summary_first=summary_first,
                    max_bytes=meter.window.max_bytes,max_steps=meter.window.max_vm_steps,
                    deadline_ms=meter.window.deadline_ms))
            refresh_evidence.update(before=intent_ref(), remaining_before=meter.remaining_bytes)
            refresh_attempted = True
            # Check the original source lease. build/retrieve reacquire the
            # current cut at publication; do not nest governance transactions.
            messages = self.reader.load_thread(getattr(authorization, 'context', None),
                scope_ref=scope_ref, thread_ref=thread)
            if not messages:
                refresh_required = True
                return None
            bundle = self._build_bundle(messages,scope_ref=scope_ref,subject=subject,
                                        authorization=authorization)
            with self._fence(authorization,subject,scope_ref,bundle):
                meter.check()
            current = self.ensure_current(authorization,subject=subject,scope_ref=scope_ref,
                thread_ref=thread,now_ms=now_ms)
            refresh_evidence.update(after=intent_ref(), remaining_after=meter.remaining_bytes)
            if (refresh_evidence['before'] != refresh_evidence['after']
                    or current_source_read_meter() is not meter):
                raise ValueError('RETRIEVAL_INTENT_INVALIDATED')
            if current.projection is None:
                refresh_required = True
                return None
            return current

        def read_index():
            nonlocal index_result, index_unavailable
            from xcsoa_runtime.context.derived.retrieval_store import RetrievalUnavailable
            try:
                index_result = self.retrieval_index.search_threads(authorization,
                    subject=subject, scope_ref=scope_ref, query=query, now_ms=now_ms,
                    limit=candidate_limit, scan_budget=scan_budget,
                    refresh_thread=refresh_current,
                    ranking=ranking, secondary_query=secondary_query)
            except RetrievalUnavailable as exc:
                # Persisted index corruption and unclassified failures cannot
                # be laundered into an optional channel outage.
                failure = retrieval_failure(exc, channel='INDEX')
                if failure['safe_reason'] != 'INDEX_UNAVAILABLE':
                    raise
                index_unavailable = True
                index_result = dict(status='UNAVAILABLE', threads=(),
                    reason='INDEX_UNAVAILABLE', channels=(),
                    coverage=dict(source_level_complete=False,
                        store_scanned=None, unreported_cost='UNKNOWN_NOT_ZERO'))
            if (type(index_result) is not dict or type(index_result.get('threads')) not in (tuple, list)
                    or index_result.get('status') not in {
                        'MATCH', 'NO_MATCH', 'EMPTY_AUTHORIZED_SET', 'INCOMPLETE',
                        'UNAVAILABLE', 'AMBIGUOUS', 'REJECTED', 'INVALIDATED'}):
                raise ValueError('RETRIEVAL_OUTCOME_INVALID')
            index_unavailable = index_unavailable or index_result['status'] == 'UNAVAILABLE'
            if index_result['status'] in ('REJECTED', 'INVALIDATED'):
                result = SearchResults((), truncated=True)
                result.status = index_result['status']
                result.retrieval_receipt = index_result
                result.retrieval_outcome = retrieval_outcome(result.status,
                    'SOURCE_INVALIDATED' if result.status == 'INVALIDATED' else 'INDEX_REJECTED',
                    channel='INDEX', actual_cost={'cache_authorized_scanned': candidates.authorized_scanned})
                return result
        # Preserve the ordinary candidate scan's early typed rejection.
        if self.retrieval_index is not None and not summary_first:
            terminal = read_index()
            if terminal is not None:
                return terminal
        projections = []
        live_bundles = {}
        proof_unavailable = False
        complete = not candidates.truncated
        examined = 0
        from xcsoa_runtime.evidence.l1.l1_chat_shards import current_source_read_meter as _cur_meter
        _search_meter = _cur_meter()
        def _vm_headroom_low():
            return (
                _search_meter is not None
                and _search_meter.window.max_vm_steps >= 100000
                and _search_meter.cost['vm_steps'] >= int(_search_meter.window.max_vm_steps * 0.70)
            )
        _thread_bundle_memo = {}
        for candidate in candidates:
            if _vm_headroom_low():
                complete = False
                break
            examined += 1
            metadata = cache.peek(subject=subject, scope_ref=scope_ref,
                                  bundle_id=candidate.bundle_id, authorization=search_auth)
            if metadata is None:
                complete = False
                continue
            t_ref = metadata["thread_id"]
            try:
                if t_ref in _thread_bundle_memo:
                    messages, bundle = _thread_bundle_memo[t_ref]
                else:
                    messages = self.reader.load_thread(getattr(authorization, "context", None),
                                                       scope_ref=scope_ref, thread_ref=t_ref)
                    bundle = self._build_bundle(messages, scope_ref=scope_ref, subject=subject,
                                          authorization=authorization)
                    _thread_bundle_memo[t_ref] = (messages, bundle)
            except L1EvidenceUnavailable as exc:
                if retrieval_failure(exc,channel='CACHE_SOURCE')['status'] != 'UNAVAILABLE':
                    raise
                complete = False
                proof_unavailable = True
                continue
            except PermissionError as exc:
                if str(exc) == 'RETRIEVAL_PURPOSE_SCOPE_UNAVAILABLE':
                    complete = False
                    continue
                raise
            live_bundle = bundle
            live_versions = {item.message_ref: item.source_version for item in bundle.items}
            result = cache.get(subject=subject, scope_ref=scope_ref,
                bundle_id=candidate.bundle_id, authorization=search_auth,
                current_source_fingerprint=bundle.source_fingerprint,
                current_source_versions=live_versions,
                current_source_revisions={item.message_ref: item.revision
                                          for item in bundle.items}, now_ms=now_ms)
            from xcsoa_runtime.context.derived.summary import DeterministicSummarizer as _DetSum
            _allow_watermark_align = (
                self.configured_fast
                or self.fast_evidence_adapter is not None
                or type(self.summarizer) is not _DetSum
                or getattr(self.retrieval_index, "embedding_adapter", None) is not None
            )
            if (_allow_watermark_align
                    and result.status == "SOURCE_CHANGED"
                    and result.reason == "SOURCE_FINGERPRINT_CHANGED"):
                aligned = self._watermark_aligned_bundle(bundle, metadata, scope_ref=scope_ref)
                if aligned is not None:
                    aligned_res = cache.get(subject=subject, scope_ref=scope_ref,
                        bundle_id=candidate.bundle_id, authorization=search_auth,
                        current_source_fingerprint=aligned.source_fingerprint,
                        current_source_versions=live_versions,
                        current_source_revisions={item.message_ref: item.revision
                                                  for item in aligned.items}, now_ms=now_ms)
                    if aligned_res.status == "HIT":
                        bundle = aligned
                        result = aligned_res
                        live_bundles[bundle.bundle_id] = (live_bundle, live_versions)
            if result.status == "SOURCE_CHANGED" and len(projections) < limit:
                complete = False
                # An original shard version can advance when a later message
                # lands. Rebuild this bounded, authorized candidate from L1;
                # the old Markdown/fingerprint is never returned as current.
                try:
                    current = refresh_current(metadata["thread_id"])
                except L1EvidenceUnavailable as exc:
                    if retrieval_failure(exc,channel='CACHE_SOURCE')['status'] != 'UNAVAILABLE':
                        raise
                    proof_unavailable = True
                    continue
                if current is not None and current.projection is not None:
                    if current.bundle.bundle_id != candidate.bundle_id:
                        cache.invalidate_bundle(candidate.bundle_id, reason="SOURCE_CHANGED")
                    else:
                        projections.append(current.projection)
                if len(projections) >= limit:
                    break
                continue
            if result.status != "HIT":
                complete = False
                continue
            try:
                with self._fence(authorization, subject, scope_ref, live_bundle):
                    prescore_auth = (
                        self._live_anchored_authorization(authorization, live_bundle)
                        if live_bundle is not bundle else authorization
                    )
                    prescore = cache.require_projection_prescore(bundle=bundle,
                        md_sha256=result.md_sha256, subject=subject, authorization=prescore_auth, require_relation_assessment=True,
                        require_fast_assessment=self.fast_evidence_adapter is not None and not self.configured_fast)
            except CacheDenied as exc:
                if exc.args and exc.args[0] in (
                    'PRESCORE_COMMIT_INTEGRITY_OR_SOURCE_CHANGED',
                    'PRESCORE_COMMIT_MISSING',
                    'PRESCORE_COMMIT_REQUIRED',
                ):
                    proof_unavailable = True
                    complete = False
                    continue
                raise
            except (SourceEpochFenceError, PermissionError):
                # A failed current Source gate terminates this result. It
                # cannot silently turn into a cache/index fallback.
                raise
            projections.append(AuthorizedBundleProjection(bundle, result,
                model_version="UNKNOWN", extractor_version=self.extractor_version,
                prescore_commit=prescore))
            if len(projections) >= limit:
                break
        complete = complete and examined == len(candidates)
        summary_first_used = False
        summary_first_reason = None
        if summary_first and complete and not proof_unavailable and projections and not secondary_query:
            # Bind cache scope to the same bounded, current exact material
            # the projection exposes. Business completion belongs downstream.
            visible = [item.model_context(query) for item in projections]
            selected = [row for item in visible for row in item['selected_items']]
            exposed_refs = {row['message_ref'] for row in selected}
            exposed_resources = {r['resource_key'] for row in selected for r in row['resources']}
            if (selected and not any(item['budget_exceeded'] for item in visible)
                    and set(required_message_refs) <= exposed_refs
                    and set(required_resource_keys) <= exposed_resources):
                summary_first_used = True
                summary_first_reason = 'CURRENT_SUMMARY_SATISFIES_REQUEST'
                index_result = dict(status='SKIPPED', channels=(),
                    coverage=dict(scope='CURRENT_SUMMARY', store_scanned=0,
                                  source_level_complete=False))
        if self.retrieval_index is not None and summary_first and not summary_first_used:
            terminal = read_index()
            if terminal is not None:
                return terminal
        if self.retrieval_index is not None and not summary_first_used:
            complete = complete and index_result["status"] in ('MATCH', 'NO_MATCH', 'EMPTY_AUTHORIZED_SET')
            for thread_ref in index_result["threads"]:
                if _vm_headroom_low():
                    complete = False
                    break
                if any(projection.bundle.thread_id == thread_ref for projection in projections):
                    continue
                if len(projections) >= limit:
                    complete = False
                    break
                try:
                    current = self.ensure_current(authorization, subject=subject,
                        scope_ref=scope_ref, thread_ref=thread_ref, now_ms=now_ms, allow_rebuild=False)
                    if current.projection is None and current.status in ('MISSING','EXPIRED','SUPERSEDED','SOURCE_CHANGED'):
                        current = refresh_current(thread_ref)
                except PermissionError as exc:
                    if str(exc) == 'RETRIEVAL_PURPOSE_SCOPE_UNAVAILABLE':
                        complete = False
                        continue
                    raise
                if current is not None and current.projection is not None:
                    projections.append(current.projection)
                else:
                    complete = False
        def output(items=(), unavailable=False):
            return self._build_search_output(
                items=items, unavailable=unavailable, complete=complete, candidates=candidates,
                proof_unavailable=proof_unavailable, index_unavailable=index_unavailable,
                index_result=index_result, summary_first_used=summary_first_used,
                summary_first_reason=summary_first_reason, refresh_required=refresh_required,
                refresh_evidence=refresh_evidence,
            )
        if not projections:
            return output()
        return self._publish_fenced_projections(
            authorization=authorization, search_auth=search_auth, cache=cache,
            subject=subject, scope_ref=scope_ref, projections=projections,
            live_bundles=live_bundles, now_ms=now_ms, output_fn=output,
        )

    def search_progressive_heads(self, authorization, *, subject, scope_ref, query, now_ms, limit=5):
        """Tier-1 Progressive Disclosure: compact F0 Summary heads (~60 tokens/item) without full raw dump."""
        res = self.search(
            authorization, subject=subject, scope_ref=scope_ref, query=query,
            now_ms=now_ms, limit=limit, summary_first=True,
        )
        heads = []
        for idx, proj in enumerate(res, 1):
            ctx_view = proj.model_context(query)
            first_line = str(ctx_view.get("summary_markdown") or proj.cache_result.body or "").splitlines()
            headline = next((ln.strip() for ln in first_line if ln.strip() and not ln.strip().startswith("#")), "")[:140]
            heads.append({
                "rank": idx,
                "bundle_id": proj.bundle.bundle_id,
                "thread_id": proj.bundle.thread_id,
                "message_count": len(proj.bundle.items),
                "headline": headline,
                "anchor_refs": tuple(item.message_ref for item in proj.bundle.items[:3]),
                "summary_first_used": bool(res.summary_first_used),
                "selected_count": len(ctx_view.get("selected_items") or ()),
            })
        return {"status": res.retrieval_outcome["status"], "heads": tuple(heads), "outcome": res.retrieval_outcome}

    def read_continuity_timeline(self, authorization, *, subject, scope_ref, thread_ref, anchor_message_ref=None, window_radius=2):
        """Tier-2 Progressive Disclosure: compact continuity neighborhood around an anchor message."""
        self._require_scope(authorization, subject, scope_ref)
        messages = tuple(self.reader.load_thread(getattr(authorization, "context", None),
            scope_ref=scope_ref, thread_ref=thread_ref))
        if not messages:
            return {"status": "EMPTY", "thread_id": thread_ref, "timeline": ()}
        center_idx = len(messages) - 1
        if anchor_message_ref:
            for idx, m in enumerate(messages):
                if getattr(m, "message_ref", None) == anchor_message_ref:
                    center_idx = idx
                    break
        rad = max(1, min(int(window_radius), 10))
        lo = max(0, center_idx - rad)
        hi = min(len(messages), center_idx + rad + 1)
        window = messages[lo:hi]
        bundle = self._build_bundle(window, scope_ref=scope_ref, subject=subject, authorization=authorization)
        with self._fence(authorization, subject, scope_ref, bundle):
            entries = tuple({
                "seq_offset": lo + i,
                "message_ref": m.message_ref,
                "author_id": getattr(m, "author_id", ""),
                "preview": str(getattr(m, "text", "") or "").replace("\n", " ")[:120],
            } for i, m in enumerate(window))
        return {"status": "OK", "thread_id": thread_ref, "total_messages": len(messages), "timeline": entries}

    def expand_authorized_raw_span(self, authorization, *, subject, scope_ref, thread_ref, offset=0, page_size=10):
        """Tier-3 Progressive Disclosure: M03-fenced bounded page of L1 raw messages (no full-thread prompt dump)."""
        if type(offset) is not int or offset < 0 or type(page_size) is not int or not 1 <= page_size <= 20:
            raise ValueError("RAW_SPAN_PAGE_BOUNDS_INVALID")
        self._require_scope(authorization, subject, scope_ref)
        messages = tuple(self.reader.load_thread(getattr(authorization, "context", None),
            scope_ref=scope_ref, thread_ref=thread_ref))
        slice_msgs = messages[offset : offset + page_size]
        if not slice_msgs:
            return {"status": "EOF", "thread_id": thread_ref, "offset": offset, "items": (), "has_more": False}
        bundle = self._build_bundle(slice_msgs, scope_ref=scope_ref, subject=subject, authorization=authorization)
        with self._fence(authorization, subject, scope_ref, bundle):
            self._require_identity_observations(authorization, bundle)
            items = tuple({
                "message_ref": m.message_ref,
                "author_id": getattr(m, "author_id", ""),
                "revision": getattr(m, "revision", 1),
                "text": str(getattr(m, "text", "") or ""),
                "resource_keys": tuple(getattr(r, "resource_key", "") for r in (getattr(m, "resource_refs", ()) or ())),
            } for m in slice_msgs)
        return {
            "status": "OK",
            "thread_id": thread_ref,
            "offset": offset,
            "items": items,
            "has_more": (offset + page_size) < len(messages),
        }

    def expand_raw(self, authorization, request: RawExpansionRequest, now_ms: int) -> RawExpansionResult:
        from dataclasses import replace
        from xcsoa_runtime.evidence.l1.l1_chat_shards import ReadWindow,source_read_window,current_source_read_meter
        import time
        parent=current_source_read_meter()
        window=request.read_window or (parent.window if parent else
            ReadWindow(deadline_ms=int(time.time()*1000)+5000))
        with source_read_window(window) as reads:
            try:
                result=self._expand_raw_in_window(authorization,request,now_ms,window)
            except Exception as exc:
                failure=retrieval_failure(exc,channel='RAW_SOURCE',actual_cost=reads.snapshot())
                result=RawExpansionResult(scope_ref=request.scope_ref,bundle_id=None,
                    thread_id=request.thread_id,messages=(),source_receipts=(),
                    status=failure['status'],safe_reason=failure['safe_reason'],outcome=failure)
            outcome=result.outcome or retrieval_outcome(
                'FOUND' if result.status=='SUCCESS' else result.status,
                result.safe_reason or ('RAW_PAGE_HAS_MORE' if result.status=='INCOMPLETE' else 'CURRENT_SOURCE_PAGE_READ'),
                channel='RAW_SOURCE')
            outcome=dict(outcome,actual_cost=reads.snapshot(),cost_cut='DERIVED_SOURCE_RELEASE')
            return replace(result,outcome=outcome,page=dict(result.page or {},actual_cost=reads.snapshot(),
                           cost_cut='DERIVED_SOURCE_RELEASE'))

    def _expand_raw_in_window(self, authorization, request, now_ms, window):
        from xcsoa_runtime.evidence.l1.l1_chat_shards import SourceReadWindowError
        self._require_scope(authorization, request.subject, request.scope_ref)
        relation=None
        if request.bundle_id is not None:
            relation=self.current_candidate_relation(authorization,subject=request.subject,
                scope_ref=request.scope_ref,bundle_id=request.bundle_id,
                thread_id=request.thread_id,now_ms=now_ms)
        elif request.challenge_id is not None:
            raise ValueError('CANDIDATE_RELATION_UNAVAILABLE')
        try:
            reader=getattr(self.reader,'load_thread_page',None)
            if not callable(reader):
                raise L1EvidenceUnavailable('SOURCE_BOUNDED_PAGE_UNAVAILABLE')
            page=reader(getattr(authorization,"context",None),scope_ref=request.scope_ref,
                        thread_ref=request.thread_id,window=window)
            messages=page.pop('messages')
        except SourceReadWindowError:
            raise
        except Exception as exc:
            failure = retrieval_failure(exc, channel='RAW_SOURCE')
            return RawExpansionResult(
                scope_ref=request.scope_ref,
                bundle_id=None,
                thread_id=request.thread_id,
                messages=(),
                source_receipts=(),
                status=failure['status'],
                challenge_state=None,
                safe_reason=failure['safe_reason'],
                outcome=failure,
            )
        if not messages:
            if page.get('has_more'):
                raise ValueError('RAW_PAGE_OWNER_CONTRACT_INVALID')
            reason='CURRENT_SOURCE_PAGE_EMPTY' if window.after is not None else 'COMPLETE_AUTHORIZED_THREAD_EMPTY'
            return RawExpansionResult(
                scope_ref=request.scope_ref,
                bundle_id=request.bundle_id,
                thread_id=request.thread_id,
                messages=(),
                source_receipts=(),
                status="NO_MATCH",
                challenge_state=None,
                safe_reason=reason,
                outcome=retrieval_outcome('NO_MATCH', reason,
                    channel='RAW_SOURCE'),
                page=page,
            )
        if relation is not None:
            self.validate_candidate_page(relation,messages)
        for m in messages:
            refs = (m.message_ref,)
            anchors = (dict(m.anchor()),)
            allowed = authorization.authorize_sources(request.subject, request.scope_ref, refs, anchors=anchors)
            if allowed is not True:
                raise CacheDenied("RAW_EXPANSION_SOURCE_NOT_AUTHORIZED")

        challenge_state = None
        if self.require_identity_observation:
            bundle = self._build_bundle(messages,scope_ref=request.scope_ref,subject=request.subject,
                                        authorization=authorization)
        if request.challenge_id:
            cache = self.layout.cache_for(request.scope_ref)
            ch = cache.get_challenge(request.challenge_id)
            if ch:
                challenge_state = ch["state"]

        def expanded():
            return RawExpansionResult(
                scope_ref=request.scope_ref,
                bundle_id=request.bundle_id,
                thread_id=request.thread_id,
                messages=tuple(messages),
                source_receipts=tuple(m.source_receipt for m in messages if getattr(m, "source_receipt", None)),
                status="INCOMPLETE" if page.get('has_more') else "SUCCESS",
                challenge_state=challenge_state,
                safe_reason='RAW_PAGE_HAS_MORE' if page.get('has_more') else 'CURRENT_SOURCE_PAGE_READ',
                candidate_relation=relation,
                page=page,
            )
        if any(m.resource_evidence_json is not None for m in messages):
            if not self.require_identity_observation:
                raise CacheDenied("STRICT_RESOURCE_EXPANSION_VALIDATOR_REQUIRED")
            with self._fence(authorization, request.subject, request.scope_ref, bundle):
                self._require_identity_observations(authorization, bundle)
                validate_page=getattr(self.reader,'validate_page',None)
                if not callable(validate_page) or validate_page(getattr(authorization,'context',None),page) is not True:
                    raise CacheDenied('RAW_SOURCE_PAGE_INVALIDATED')
                return expanded()
        refs=tuple(m.message_ref for m in messages)
        anchors=tuple(dict(m.anchor()) for m in messages)
        with open_publication_fence(authorization,request.subject,request.scope_ref,refs,anchors):
            self._require_scope(authorization,request.subject,request.scope_ref)
            if authorization.authorize_sources(request.subject,request.scope_ref,refs,anchors=anchors) is not True:
                raise CacheDenied('RAW_EXPANSION_SOURCE_NOT_AUTHORIZED')
            validate_page=getattr(self.reader,'validate_page',None)
            if not callable(validate_page) or validate_page(getattr(authorization,'context',None),page) is not True:
                raise CacheDenied('RAW_SOURCE_PAGE_INVALIDATED')
            return expanded()
