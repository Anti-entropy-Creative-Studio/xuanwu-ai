"""Deterministic Evidence Bundle over already-authorized L1 messages.

This module never reads a source. The caller must pass messages obtained through
the original M03/L1 owners; the authorization port is checked before any text is
hashed or grouped. A bundle is a derived view, not a second source of truth.
Every member statement is SPEAKER_CLAIM_NOT_WORLD_FACT; differing statements
remain separate claims/conflicts and are never merged into a verified consensus.
"""
from dataclasses import dataclass
from typing import Iterable

from xcsoa_runtime.context.derived.util import digest_bytes
from xcsoa_runtime.context.derived.util import digest_value
from xcsoa_runtime.context.derived.util import identifier
from xcsoa_runtime.context.derived.util import require_hex64
from xcsoa_runtime.context.derived.identity_observation import canonical_identity_observation
from xcsoa_runtime.context.derived.identity_observation import identity_metadata
from xcsoa_runtime.context.derived.resource_evidence import canonical_resource_evidence
from xcsoa_runtime.context.derived.resource_evidence import resource_metadata

SCHEMA = "F0_EVIDENCE_BUNDLE_V1"
CLAIM_STATUSES = frozenset({"SPEAKER_CLAIM_NOT_WORLD_FACT", "OBSERVED_EVENT",
    "INFERRED_CANDIDATE", "VERIFIED_TOOL_OBSERVATION"})
RESOURCE_STATES = frozenset({"REFERENCE_ONLY_NOT_DOWNLOADED", "PENDING",
    "UNAVAILABLE", "DOWNLOADED_VERIFIED"})
EXTRACTION_STATES = frozenset({"NOT_EXTRACTED", "EXTRACTED_TEXT", "EXTRACTION_FAILED", "UNSUPPORTED_TYPE"})
RELATION_EDGE_TYPES = frozenset({"CONTINUES", "REFERENCES", "CONTRADICTS", "SUPERSEDES", "FEEDBACK_LINK"})
RELATION_STATUSES = frozenset({"CANDIDATE_NOT_SOURCE", "ACTIVE", "REVOKED", "SUPERSEDED"})


def clean_l2_text(raw_text: str) -> tuple[str, str]:
    """Derive clean L2 text and clean_text_sha256 without mutating L1 source content_sha256."""
    import re as _re
    if not isinstance(raw_text, str):
        raw_text = ""
    cleaned = _re.sub(r"@_user_\d+", "", raw_text)
    cleaned = _re.sub(r"^\s*\[(?:系统卡片回执|处理状态)\]\s*", "", cleaned)
    cleaned = " ".join(cleaned.split()).strip()
    return cleaned, digest_bytes(cleaned.encode("utf-8"))


@dataclass(frozen=True)
class ResourceRef:
    carrier_message_ref: str
    resource_key: str
    resource_type: str
    ordinal: int
    download_state: str = "REFERENCE_ONLY_NOT_DOWNLOADED"
    content_sha256: str | None = None
    resource_name: str = ""
    extraction_state: str = "NOT_EXTRACTED"
    extracted_text: str | None = None

    def __post_init__(self):
        if not identifier(self.carrier_message_ref):
            raise ValueError("RESOURCE_CARRIER_REQUIRED")
        if not identifier(self.resource_key):
            raise ValueError("RESOURCE_KEY_INVALID")
        if self.resource_type not in ("file", "image"):
            raise ValueError("RESOURCE_TYPE_INVALID")
        if type(self.ordinal) is not int or self.ordinal < 0:
            raise ValueError("RESOURCE_ORDINAL_INVALID")
        if self.download_state not in RESOURCE_STATES:
            raise ValueError("RESOURCE_DOWNLOAD_STATE_INVALID")
        if self.content_sha256 is not None:
            require_hex64(self.content_sha256, "RESOURCE_SHA256_INVALID")
        if type(self.resource_name) is not str or len(self.resource_name) > 256:
            raise ValueError("RESOURCE_NAME_INVALID")
        if any(ord(c) < 32 for c in self.resource_name):
            raise ValueError("RESOURCE_NAME_INVALID")
        if self.download_state == "DOWNLOADED_VERIFIED" and self.content_sha256 is None:
            raise ValueError("DOWNLOADED_RESOURCE_REQUIRES_SHA256")
        if self.extraction_state not in EXTRACTION_STATES:
            raise ValueError("RESOURCE_EXTRACTION_STATE_INVALID")
        if self.extraction_state == "EXTRACTED_TEXT" and self.download_state != "DOWNLOADED_VERIFIED":
            raise ValueError("EXTRACTED_RESOURCE_REQUIRES_DOWNLOADED_VERIFIED")

    def to_dict(self):
        return dict(carrier_message_ref=self.carrier_message_ref,
            resource_key=self.resource_key, resource_type=self.resource_type,
            ordinal=self.ordinal, download_state=self.download_state,
            content_sha256=self.content_sha256, resource_name=self.resource_name,
            extraction_state=self.extraction_state, extracted_text=self.extracted_text)


@dataclass(frozen=True)
class EvidenceMessage:
    message_ref: str
    source_ref: str
    author_id: str
    text: str
    source_version: int
    revision: int
    created_at_ms: int
    thread_id: str | None = None
    root_id: str | None = None
    parent_id: str | None = None
    resource_refs: tuple = ()
    claim_key: str | None = None
    claim_value: str | None = None
    claim_status: str = "SPEAKER_CLAIM_NOT_WORLD_FACT"
    quote_start: int = 0
    quote_end: int | None = None
    source_receipt: object = None
    identity_observation_json: str | None = None
    resource_evidence_json: str | None = None

    def __post_init__(self):
        object.__setattr__(self, 'resource_evidence_json',
                           canonical_resource_evidence(self.resource_evidence_json))
        object.__setattr__(self, 'identity_observation_json',
                           canonical_identity_observation(self.identity_observation_json))
        for value, code in ((self.message_ref, "MESSAGE_REF_INVALID"),
                (self.source_ref, "SOURCE_REF_INVALID"), (self.author_id, "AUTHOR_ID_INVALID")):
            if not identifier(value):
                raise ValueError(code)
        if type(self.text) is not str or len(self.text) > 1_000_000:
            raise ValueError("MESSAGE_TEXT_INVALID")
        for value, code in ((self.thread_id, "THREAD_ID_INVALID"),
                (self.root_id, "ROOT_ID_INVALID"), (self.parent_id, "PARENT_ID_INVALID")):
            if value is not None and not identifier(value):
                raise ValueError(code)
        if type(self.source_version) is not int or self.source_version < 1:
            raise ValueError("SOURCE_VERSION_INVALID")
        if type(self.revision) is not int or self.revision < 1:
            raise ValueError("MESSAGE_REVISION_INVALID")
        if type(self.created_at_ms) is not int or self.created_at_ms < 0:
            raise ValueError("MESSAGE_TIME_INVALID")
        if type(self.resource_refs) is not tuple or any(type(x) is not ResourceRef for x in self.resource_refs):
            raise ValueError("RESOURCE_REFS_INVALID")
        for ref in self.resource_refs:
            if ref.carrier_message_ref != self.message_ref:
                raise ValueError("RESOURCE_MUST_BIND_CARRYING_MESSAGE")
        if self.claim_status not in CLAIM_STATUSES:
            raise ValueError("CLAIM_STATUS_INVALID")
        if self.claim_key is not None and not identifier(self.claim_key):
            raise ValueError("CLAIM_KEY_INVALID")
        if self.claim_value is not None and (type(self.claim_value) is not str
                or len(self.claim_value) > 4096):
            raise ValueError("CLAIM_VALUE_INVALID")
        end = len(self.text) if self.quote_end is None else self.quote_end
        if (type(self.quote_start) is not int or type(end) is not int
                or self.quote_start < 0 or end < self.quote_start
                or end > len(self.text)):
            raise ValueError("QUOTE_SPAN_INVALID")
        if self.text == "":
            if not self.resource_refs:
                raise ValueError("EMPTY_MESSAGE_WITHOUT_RESOURCE")
            if self.quote_start != 0 or end != 0:
                raise ValueError("EMPTY_MESSAGE_SPAN_MUST_BE_ZERO")
        elif self.quote_start == end:
            raise ValueError("QUOTE_SPAN_INVALID")
        object.__setattr__(self, "quote_end", end)

    def anchor(self):
        anchor = dict(source_ref=self.source_ref, message_ref=self.message_ref,
            source_version=self.source_version, message_revision=self.revision,
            content_sha256=digest_bytes(self.text.encode("utf-8")), author_id=self.author_id)
        receipt_id = getattr(self.source_receipt, "receipt_id", None)
        if receipt_id is not None:
            anchor["source_receipt_id"] = receipt_id
        return anchor


@dataclass(frozen=True)
class RelatedCandidate:
    target_bundle_ref: str
    reason: str
    source_refs: tuple = ()
    status: str = "CANDIDATE_NOT_MERGED"

    def __post_init__(self):
        require_hex64(self.target_bundle_ref, "CANDIDATE_BUNDLE_REF_INVALID")
        if not identifier(self.reason):
            raise ValueError("CANDIDATE_REASON_INVALID")
        if self.status != "CANDIDATE_NOT_MERGED":
            raise ValueError("CANDIDATE_MUST_NOT_MERGE")
        if type(self.source_refs) is not tuple or any(not identifier(x) for x in self.source_refs):
            raise ValueError("CANDIDATE_SOURCE_REFS_INVALID")

    def to_dict(self):
        return dict(target_bundle_ref=self.target_bundle_ref,
            reason=self.reason, source_refs=list(self.source_refs), status=self.status)


@dataclass(frozen=True)
class RelationCandidate:
    source_thread_id: str
    target_thread_id: str
    edge_type: str  # CONTINUES, REFERENCES, CONTRADICTS, SUPERSEDES, FEEDBACK_LINK
    confidence: float
    evidence_refs: tuple = ()
    validity_version: int = 1
    status: str = "CANDIDATE_NOT_SOURCE"
    target_bundle_ref: str = ""
    reason: str = ""
    source_scope: str = ""
    target_scope: str = ""

    def __post_init__(self):
        if not identifier(self.source_thread_id) or not identifier(self.target_thread_id):
            raise ValueError("RELATION_THREAD_IDS_REQUIRED")
        if self.edge_type not in RELATION_EDGE_TYPES:
            raise ValueError("RELATION_EDGE_TYPE_INVALID")
        if type(self.confidence) not in (float, int) or not (0.0 <= self.confidence <= 1.0):
            raise ValueError("RELATION_CONFIDENCE_INVALID")
        if self.status not in RELATION_STATUSES:
            raise ValueError("RELATION_STATUS_INVALID")
        if type(self.evidence_refs) is not tuple or any(not identifier(x) for x in self.evidence_refs):
            raise ValueError("RELATION_EVIDENCE_REFS_INVALID")
        if type(self.validity_version) is not int or self.validity_version < 1:
            raise ValueError("RELATION_VALIDITY_VERSION_INVALID")

    def to_dict(self):
        return dict(
            source_thread_id=self.source_thread_id,
            target_thread_id=self.target_thread_id,
            edge_type=self.edge_type,
            confidence=self.confidence,
            evidence_refs=list(self.evidence_refs),
            validity_version=self.validity_version,
            status=self.status,
            target_bundle_ref=self.target_bundle_ref,
            reason=self.reason,
            source_scope=self.source_scope,
            target_scope=self.target_scope,
        )

    def is_authorized(self, authorization, subject, audience=None) -> bool:
        """Verify that subject and publication audience are authorized for both scopes."""
        scopes = tuple(s for s in (self.source_scope, self.target_scope) if s)
        for s in scopes:
            if not authorization.authorize_scope(subject, s):
                return False
        if audience:
            aud = (audience,) if isinstance(audience, str) else tuple(audience)
            for m in aud:
                for s in scopes:
                    if not authorization.authorize_scope(m, s):
                        return False
        return True


@dataclass(frozen=True)
class Coverage:
    observed_messages: int
    observed_authors: int
    root_message_ref: str | None
    root_state: str
    missing_parent_refs: tuple = ()
    pending_attachments: int = 0
    out_of_scope_refs: tuple = ()
    notes: tuple = ()

    def __post_init__(self):
        if self.root_state not in ("OBSERVED", "MISSING", "UNKNOWN"):
            raise ValueError("ROOT_STATE_INVALID")
        for value in (self.missing_parent_refs, self.out_of_scope_refs):
            if type(value) is not tuple or any(not identifier(x) for x in value):
                raise ValueError("COVERAGE_REF_INVALID")
        if type(self.notes) is not tuple or any(type(x) is not str for x in self.notes):
            raise ValueError("COVERAGE_NOTES_INVALID")

    def to_dict(self):
        return dict(observed_messages=self.observed_messages, observed_authors=self.observed_authors,
            root_message_ref=self.root_message_ref, root_state=self.root_state,
            missing_parent_refs=list(self.missing_parent_refs),
            pending_attachments=self.pending_attachments,
            out_of_scope_refs=list(self.out_of_scope_refs), notes=list(self.notes))


@dataclass(frozen=True)
class EvidenceItem:
    message_ref: str
    source_ref: str
    author_id: str
    text: str
    source_version: int
    revision: int
    created_at_ms: int
    thread_id: str | None
    root_id: str | None
    parent_id: str | None
    quote_start: int
    quote_end: int
    quote_text: str
    quote_sha256: str
    content_sha256: str
    resources: tuple
    claim_id: str
    claim_status: str
    claim_key: str | None
    claim_value: str | None
    source_receipt: object = None
    identity_observation_json: str | None = None
    resource_evidence_json: str | None = None

    def anchor(self):
        anchor = dict(source_ref=self.source_ref, message_ref=self.message_ref,
            source_version=self.source_version, message_revision=self.revision,
            content_sha256=self.content_sha256, author_id=self.author_id)
        receipt_id = getattr(self.source_receipt, "receipt_id", None)
        if receipt_id is not None:
            anchor["source_receipt_id"] = receipt_id
        return anchor

    def to_dict(self):
        return dict(message_ref=self.message_ref, source_ref=self.source_ref,
            author_id=self.author_id, text=self.text, source_version=self.source_version,
            revision=self.revision, created_at_ms=self.created_at_ms,
            thread_id=self.thread_id, root_id=self.root_id, parent_id=self.parent_id,
            quote_start=self.quote_start, quote_end=self.quote_end,
            quote_text=self.quote_text, quote_sha256=self.quote_sha256,
            content_sha256=self.content_sha256,
            resources=[x.to_dict() for x in self.resources],
            claim_id=self.claim_id, claim_status=self.claim_status,
            claim_key=self.claim_key, claim_value=self.claim_value,
            **identity_metadata(self), **resource_metadata(self))


@dataclass(frozen=True)
class EvidenceBundle:
    bundle_id: str
    segment_id: str
    scope_ref: str
    thread_id: str
    thread_ids: tuple
    root_message_ref: str | None
    items: tuple
    participants: tuple
    claims: tuple
    conflicts: tuple
    coverage: Coverage
    resource_refs: tuple
    source_fingerprint: str
    source_refs: tuple
    policy_epoch_at_build: int
    related_candidates: tuple = ()
    schema: str = SCHEMA

    def scoring_messages(self):
        """Restore the exact message fields consumed by the deterministic scorer."""
        return tuple(EvidenceMessage(**{
            name: (item.resources if name == 'resource_refs' else getattr(item, name))
            for name in EvidenceMessage.__dataclass_fields__}) for item in self.items)

    def to_dict(self):
        return dict(schema=self.schema, bundle_id=self.bundle_id, segment_id=self.segment_id,
            scope_ref=self.scope_ref, thread_id=self.thread_id,
            thread_ids=list(self.thread_ids), root_message_ref=self.root_message_ref,
            items=[x.to_dict() for x in self.items], participants=list(self.participants),
            claims=list(self.claims), conflicts=[dict(x) for x in self.conflicts],
            coverage=self.coverage.to_dict(),
            resource_refs=[dict(x) for x in self.resource_refs],
            source_fingerprint=self.source_fingerprint,
            source_refs=[dict(x) for x in self.source_refs],
            policy_epoch_at_build=self.policy_epoch_at_build,
            related_candidates=[(x.to_dict() if hasattr(x, "to_dict") else dict(
                target_bundle_ref=x.target_bundle_ref,
                reason=x.reason, source_refs=list(x.source_refs), status=x.status))
                for x in self.related_candidates])


def _thread_key(messages):
    threads = {m.thread_id for m in messages if m.thread_id is not None}
    if len(threads) > 1:
        raise ValueError("CROSS_THREAD_MERGE_REJECTED")
    roots = {m.root_id for m in messages if m.root_id is not None}
    if len(roots) > 1:
        raise ValueError("MULTIPLE_ROOTS_REJECTED")
    root = next(iter(roots), None)
    thread = next(iter(threads)) if threads else root or messages[0].message_ref
    for message in messages:
        if message.thread_id is not None and message.thread_id != thread:
            raise ValueError("CROSS_THREAD_MERGE_REJECTED")
        if (message.thread_id is None and message.root_id is not None
                and message.root_id != root):
            raise ValueError("ORPHAN_ROOT_REFERENCE_REJECTED")
    return thread, root


@dataclass(frozen=True)
class SourceAssessmentTarget:
    """Ephemeral authorized Raw identity for retrieval, before final Bundle."""
    thread_id: str
    source_fingerprint: str
    policy_epoch_at_build: int


def _evidence_items(messages):
    items = []
    for message in messages:
        quote = message.text[message.quote_start:message.quote_end]
        quote_sha = digest_bytes(quote.encode("utf-8"))
        items.append(EvidenceItem(
            message_ref=message.message_ref, source_ref=message.source_ref,
            author_id=message.author_id, text=message.text,
            source_version=message.source_version, revision=message.revision,
            created_at_ms=message.created_at_ms, thread_id=message.thread_id,
            root_id=message.root_id, parent_id=message.parent_id,
            quote_start=message.quote_start, quote_end=message.quote_end,
            quote_text=quote, quote_sha256=quote_sha,
            content_sha256=digest_bytes(message.text.encode("utf-8")),
            resources=message.resource_refs,
            claim_id=digest_value(["F0_CLAIM_V1", message.message_ref,
                message.revision, message.quote_start, message.quote_end, quote_sha]),
            claim_status=message.claim_status, claim_key=message.claim_key,
            claim_value=message.claim_value, source_receipt=message.source_receipt,
            identity_observation_json=message.identity_observation_json,
            resource_evidence_json=message.resource_evidence_json))
    items = tuple(items)
    return items


def _source_fingerprint(items):
    fingerprint = digest_value(["F0_SOURCE_FINGERPRINT_V1",
        [dict({k: v for k, v in item.anchor().items() if k != "source_receipt_id"},
              thread_id=item.thread_id, root_id=item.root_id,
              parent_id=item.parent_id, quote_start=item.quote_start,
              quote_end=item.quote_end, quote_sha256=item.quote_sha256,
              resources=[r.to_dict() for r in item.resources],
              **identity_metadata(item), **resource_metadata(item)) for item in items]])
    return fingerprint


def prepare_assessment_target(messages, *, scope_ref, subject, authorization):
    """No derived summary or Bundle is created by this metadata target."""
    messages = tuple(messages)
    if (not messages or len(messages) > 256
            or any(type(m) is not EvidenceMessage for m in messages)
            or len({m.message_ref for m in messages}) != len(messages)):
        raise ValueError("ASSESSMENT_MESSAGES_INVALID")
    messages = tuple(sorted(messages, key=lambda m: (m.created_at_ms, m.message_ref)))
    if not authorization.authorize_scope(subject, scope_ref):
        raise PermissionError("BUNDLE_SCOPE_NOT_AUTHORIZED")
    for message in messages:
        if authorization.authorize_sources(subject, scope_ref,
                (message.message_ref,), anchors=(message.anchor(),)) is not True:
            raise PermissionError("ASSESSMENT_SOURCE_NOT_AUTHORIZED")
    thread, _ = _thread_key(messages)
    return SourceAssessmentTarget(thread, _source_fingerprint(_evidence_items(messages)),
                                  authorization.policy_epoch(subject, scope_ref))


def build_bundle(messages: Iterable[EvidenceMessage], *, scope_ref, subject,
                 authorization, related_candidates=(), explicit_conflicts=(),
                 out_of_scope_refs=(), notes=()):
    """Authorize, validate, and group messages into one deterministic bundle.

    The authorization port is checked before hashing text. The production
    adapter must be the original M03 owner; tests may inject the explicit
    synthetic policy.
    """
    if not identifier(scope_ref) or not identifier(subject):
        raise ValueError("BUNDLE_SCOPE_OR_SUBJECT_INVALID")
    messages = tuple(messages)
    if not messages or len(messages) > 256:
        raise ValueError("BUNDLE_MESSAGE_COUNT_INVALID")
    if any(type(m) is not EvidenceMessage for m in messages):
        raise ValueError("EVIDENCE_MESSAGE_REQUIRED")
    if len({m.message_ref for m in messages}) != len(messages):
        raise ValueError("DUPLICATE_MESSAGE_REF")
    if not authorization.authorize_scope(subject, scope_ref):
        raise PermissionError("BUNDLE_SCOPE_NOT_AUTHORIZED")
    messages = tuple(sorted(messages, key=lambda m: (m.created_at_ms, m.message_ref)))
    thread, root = _thread_key(messages)
    items = _evidence_items(messages)
    source_refs = tuple(item.anchor() for item in items)
    fingerprint = _source_fingerprint(items)
    bundle_id = digest_value(["F0_EVIDENCE_BUNDLE_V1", scope_ref, thread, fingerprint])
    segment_id = digest_value(["F0_SEGMENT_V1", thread,
                               [item.message_ref for item in items]])
    known = {item.message_ref for item in items}
    missing_parents = tuple(sorted({item.parent_id for item in items
        if item.parent_id is not None and item.parent_id not in known}))
    root_state = ("UNKNOWN" if root is None else
                  "OBSERVED" if root in known else "MISSING")
    pending = sum(1 for item in items for r in item.resources
                  if r.download_state in ("REFERENCE_ONLY_NOT_DOWNLOADED", "PENDING"))
    coverage = Coverage(len(items), len({item.author_id for item in items}),
        root, root_state, missing_parents, pending,
        tuple(sorted(set(out_of_scope_refs))), tuple(notes))
    participants = tuple(sorted((dict(author_id=author,
        message_refs=sorted(item.message_ref for item in items if item.author_id == author),
        message_count=sum(1 for item in items if item.author_id == author))
        for author in {item.author_id for item in items}), key=lambda row: row["author_id"]))
    claims = tuple(dict(claim_id=item.claim_id, author_id=item.author_id,
        message_ref=item.message_ref, source_ref=item.source_ref,
        source_version=item.source_version, revision=item.revision,
        quote_start=item.quote_start, quote_end=item.quote_end,
        claim_text=item.quote_text, quote_sha256=item.quote_sha256,
        content_sha256=item.content_sha256, epistemic_status=item.claim_status,
        claim_key=item.claim_key, claim_value=item.claim_value,
        **identity_metadata(item)) for item in items)
    grouped = {}
    for item in items:
        if item.claim_key is not None:
            grouped.setdefault(item.claim_key, []).append(item)
    conflicts = []
    for key in sorted(grouped):
        rows = grouped[key]
        values = {item.claim_value for item in rows}
        if len(values) > 1:
            conflicts.append(dict(conflict_id=digest_value(["F0_CONFLICT_V1", key,
                sorted(item.claim_id for item in rows)]), claim_key=key,
                claim_ids=sorted(item.claim_id for item in rows),
                values=sorted(values), status="UNRESOLVED_SPEAKER_CONFLICT",
                resolution="NOT_MERGED"))
    known_claims = {claim["claim_id"] for claim in claims}
    # A deliberately narrow automatic negative: two different speakers state
    # exactly opposite adoption/agreement sentences. This is an unresolved
    # inferred conflict, never a merged decision or a semantic truth claim.
    negations=(('不采用','采用'),('不同意','同意'),('do not adopt ','adopt '),("don't adopt ",'adopt '))
    for index,left in enumerate(items):
        for right in items[index+1:]:
            if left.author_id==right.author_id or max(len(left.text),len(right.text))>4096:
                continue
            texts=(left.text.strip().casefold(),right.text.strip().casefold())
            opposite=any(texts[i].startswith(negative) and
                affirmative+texts[i][len(negative):]==texts[1-i]
                for i in (0,1) for negative,affirmative in negations)
            ids=sorted((left.claim_id,right.claim_id))
            if opposite and not any(sorted(row['claim_ids'])==ids for row in conflicts):
                conflicts.append(dict(conflict_id=digest_value(['D_EXACT_NEGATION_V1',ids]),
                    claim_key='EXACT_NEGATED_STATEMENT',claim_ids=ids,
                    values=sorted((left.text,right.text)),status='UNRESOLVED_SPEAKER_CONFLICT',
                    resolution='NOT_MERGED',detection='D_EXACT_NEGATION_V1',
                    epistemic_status='INFERRED_CANDIDATE'))
    for index, conflict in enumerate(explicit_conflicts):
        if type(conflict) is not dict:
            raise ValueError("EXPLICIT_CONFLICT_INVALID")
        ids = conflict.get("claim_ids")
        if (type(ids) is not list or len(ids) < 2
                or any(claim_id not in known_claims for claim_id in ids)):
            raise ValueError("EXPLICIT_CONFLICT_CLAIMS_INVALID")
        row = dict(conflict_id=digest_value(["F0_EXPLICIT_CONFLICT_V1", index, sorted(ids)]),
            claim_ids=sorted(ids), status="UNRESOLVED_SPEAKER_CONFLICT",
            values=sorted({next(c["claim_value"] for c in claims
                if c["claim_id"] == claim_id) for claim_id in ids}),
            resolution="NOT_MERGED")
        if conflict.get("claim_key") is not None:
            row["claim_key"] = conflict["claim_key"]
        conflicts.append(row)
    conflicts = tuple(sorted(conflicts, key=lambda row: row["conflict_id"]))
    candidates = tuple(related_candidates)
    if any(type(x) not in (RelatedCandidate, RelationCandidate) for x in candidates):
        raise ValueError("RELATED_CANDIDATE_INVALID")
    return EvidenceBundle(bundle_id=bundle_id, segment_id=segment_id,
        scope_ref=scope_ref, thread_id=thread, thread_ids=(thread,),
        root_message_ref=root, items=items, participants=participants,
        claims=claims, conflicts=conflicts, coverage=coverage,
        resource_refs=tuple(dict(r.to_dict(), source_version=item.source_version)
                            for item in items for r in item.resources),
        source_fingerprint=fingerprint, source_refs=source_refs,
        policy_epoch_at_build=authorization.policy_epoch(subject, scope_ref),
        related_candidates=candidates)


def assert_no_cross_scope_merge(bundles):
    if type(bundles) not in (list, tuple) or any(type(x) is not EvidenceBundle for x in bundles):
        raise ValueError("BUNDLE_LIST_REQUIRED")
    by_scope = {}
    for bundle in bundles:
        by_scope.setdefault(bundle.scope_ref, []).append(bundle.bundle_id)
    if any(len(set(ids)) != len(ids) for ids in by_scope.values()):
        raise ValueError("DUPLICATE_BUNDLE_IN_SCOPE")
    return by_scope
