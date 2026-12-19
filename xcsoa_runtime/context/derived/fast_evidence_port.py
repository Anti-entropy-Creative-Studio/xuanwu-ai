"""Injected FAST evidence-assessment port over already-authorized L1 messages.

This module is a derived candidate assessor, not a source of truth, not an ACL,
not a retrieval ranker and not a model qualification. The caller must supply the
exact original EvidenceMessage objects it already obtained from the original L1
reader and M03/fence authorization; nothing here infers permission from text,
anchors or scope strings. A structurally coherent anchor is correlation data,
never proof that a Source body exists, is current or is permitted.

What this port does:

* builds exactly one deterministic request from the supplied quote spans, the
  caller's native relation rows, retrieval receipt facts and explicit unread
  resource states;
* performs exactly one injected transport call - no HTTP, SDK, filesystem,
  retry, fallback, discovery or model load;
* validates the response against the original input and emits structured
  per-source candidate decisions plus conflicts, coverage, missing refs, unread
  resources, exclusions and explicitly uncalibrated ranking facts.

What this port does not do:

* it does not build an EvidenceBundle, CURRENT, PreScore, summary, cache or
  index; Sol positions this port before final bundle selection and the trusted
  PreScore commit;
* it does not grant, widen or re-check authorization; namespace and scope
  strings are provenance metadata only;
* it does not emit a standalone probability, a calibrated score or a permanent
  identity for the dynamic assessment target;
* it does not rewrite author, revision, source version or anchor from anything
  the model returns: those fields are always emitted from the input truth.

Qualification is fixed at FAST_TRANSPORT_VALIDATED_NOT_MODEL_QUALIFIED: one
structurally valid response proves the injected transport answered once, not
that the model, prompt, labels or ranking are qualified. An unavailable or
failed transport raises FastEvidenceUnavailable with its own status; it is
never reported as NO_MATCH or as absent evidence.
"""
from collections.abc import Mapping
from dataclasses import dataclass
import math
from types import MappingProxyType

from xcsoa_runtime.context.derived.bundle import EvidenceMessage
from xcsoa_runtime.context.derived.bundle import RELATION_EDGE_TYPES
from xcsoa_runtime.context.derived.bundle import RELATION_STATUSES
from xcsoa_runtime.context.derived.bundle import RelationCandidate
from xcsoa_runtime.context.derived.bundle import ResourceRef
from xcsoa_runtime.context.derived.util import digest_bytes
from xcsoa_runtime.context.derived.util import digest_value
from xcsoa_runtime.context.derived.util import identifier
from xcsoa_runtime.context.derived.util import require_hex64

REQUEST_SCHEMA = "F0_FAST_EVIDENCE_REQUEST_V1"
RESPONSE_SCHEMA = "F0_FAST_EVIDENCE_RESPONSE_V1"
ASSESSMENT_SCHEMA = "F0_FAST_EVIDENCE_ASSESSMENT_V1"
DECISION_SCHEMA = "F0_FAST_EVIDENCE_DECISION_V1"
MODEL_ROLE = "FAST"
QUALIFICATION = "FAST_TRANSPORT_VALIDATED_NOT_MODEL_QUALIFIED"
AUTHORITY = "DERIVED_CANDIDATE_NOT_SOURCE_OF_TRUTH"
CANDIDATE_STATUS = "CANDIDATE_NOT_SOURCE"
EPISTEMIC_STATUS = "SPEAKER_CLAIM_NOT_WORLD_FACT"
INPUT_TRUTH_AUTHORITY = "ORIGINAL_EVIDENCE_MESSAGE"
RANKING_CALIBRATION = "UNCALIBRATED_NOT_PROBABILITY"
UNKNOWN = "UNKNOWN"

DECISION_STATES = frozenset({"SELECTED", "EXCLUDED", "UNKNOWN"})
DECISION_RELATIONSHIPS = frozenset({"SUPPORTS", "CONFLICTS", "RELATED", "UNCERTAIN"})
RECEIPT_FIELDS = ("status", "reason", "threads", "embedding_status",
                  "chunk_generation_id", "vector_generation_id",
                  "embedding_profile_id", "ranking")
CALL_RECEIPT_FIELDS = ("receipt_ref", "prompt_tokens", "completion_tokens",
                       "latency_ms")
MAX_MESSAGES = 256
MAX_RELATION_ROWS = 64
MAX_UNREAD_RESOURCES = 256
MAX_REASON_CHARS = 512
MAX_TEXT_CHARS = 1024


class FastEvidenceInputRejected(ValueError):
    """Caller-supplied input is not the exact original evidence shape."""


class FastEvidenceResponseRejected(ValueError):
    """The transport answered with a malformed or inconsistent response."""


class FastEvidenceUnavailable(RuntimeError):
    """The injected FAST transport is absent, busy or failed.

    This is deliberately distinct from NO_MATCH or absent evidence: the status
    describes transport availability only and says nothing about any Source.
    """

    def __init__(self, status, detail=None):
        if not identifier(status):
            raise FastEvidenceInputRejected("FAST_UNAVAILABLE_STATUS_INVALID")
        self.status = status
        self.detail = status if detail is None else str(detail)
        super().__init__(status)


def _text(value, code, limit=MAX_TEXT_CHARS):
    """Nonblank bounded text with no control characters; exact bytes kept."""
    if (type(value) is not str or not value.strip() or len(value) > limit
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        raise FastEvidenceInputRejected(code)
    return value


def _identifier(value, code):
    if not identifier(value):
        raise FastEvidenceInputRejected(code)
    return value


class _FrozenSequence(tuple):
    """Truly immutable tuple that still compares equal to the legacy list.

    The pre-repair Oracle asserts the ranking ordering against a list; a plain
    tuple would change that observable shape. Equality is widened only for a
    literal list, mutation remains impossible because tuple state is fixed.
    """

    __slots__ = ()

    def __eq__(self, other):
        if type(other) is list:
            return len(self) == len(other) and all(
                left == right for left, right in zip(self, other))
        return tuple.__eq__(self, other)

    def __ne__(self, other):
        result = self.__eq__(other)
        return NotImplemented if result is NotImplemented else not result

    __hash__ = tuple.__hash__


def _freeze(value):
    """Deep-copy JSON-shaped input into private read-only stdlib containers.

    MappingProxyType wraps a freshly built dict that is never exposed, and every
    nested list becomes a tuple, so later caller mutation cannot reach the
    assessment and no nested dict/list remains writable through the snapshot.
    """
    if isinstance(value, Mapping):
        frozen = {}
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("FAST_SNAPSHOT_KEY_INVALID")
            frozen[key] = _freeze(item)
        return MappingProxyType(frozen)
    if isinstance(value, (tuple, list)):
        return _FrozenSequence(_freeze(item) for item in value)
    if value is None or type(value) in (str, int, float, bool):
        return value
    raise ValueError("FAST_SNAPSHOT_VALUE_INVALID")


def _thaw(value):
    """Rebuild fresh ordinary dict/list containers at every nesting depth."""
    if isinstance(value, Mapping):
        return {key: _thaw(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [_thaw(item) for item in value]
    return value


def _validated_messages(messages):
    if type(messages) is not tuple or not 1 <= len(messages) <= MAX_MESSAGES:
        raise FastEvidenceInputRejected("FAST_ORIGINAL_EVIDENCE_MESSAGES_REQUIRED")
    if any(type(message) is not EvidenceMessage for message in messages):
        raise FastEvidenceInputRejected("FAST_ORIGINAL_EVIDENCE_MESSAGES_REQUIRED")
    refs = [message.message_ref for message in messages]
    if len(set(refs)) != len(refs):
        raise FastEvidenceInputRejected("FAST_DUPLICATE_MESSAGE_REF")
    pairs = [(message.source_ref, message.message_ref) for message in messages]
    if len(set(pairs)) != len(pairs):
        raise FastEvidenceInputRejected("FAST_DUPLICATE_SOURCE_MESSAGE")
    # Re-run every construction invariant immediately before the transport
    # call: frozen dataclasses can still be mutated through object.__setattr__.
    for message in messages:
        message.__post_init__()
    # Deterministic request order independent of caller tuple order; no identity
    # is minted here, the original anchors stay untouched.
    return tuple(sorted(messages, key=lambda message: (message.created_at_ms,
                                                       message.message_ref)))


def _resource_metadata(ref):
    """Only resource identity/availability; attachment text is not model input."""
    return dict(carrier_message_ref=ref.carrier_message_ref,
                resource_key=ref.resource_key, resource_type=ref.resource_type,
                ordinal=ref.ordinal, download_state=ref.download_state,
                content_sha256=ref.content_sha256, resource_name=ref.resource_name,
                extraction_state=ref.extraction_state, body_read=False)


def _message_row(message):
    """One request/input row: original anchor plus only the supplied span."""
    start, end = message.quote_start, message.quote_end
    quote = message.text[start:end]
    return dict(source_anchor=message.anchor(),
                thread_id=message.thread_id, root_id=message.root_id,
                parent_id=message.parent_id,
                created_at_ms=message.created_at_ms,
                claim_status=message.claim_status,
                claim_key=message.claim_key, claim_value=message.claim_value,
                quote_start=start, quote_end=end, quote_text=quote,
                quote_sha256=digest_bytes(quote.encode("utf-8")),
                resources=[_resource_metadata(ref)
                           for ref in message.resource_refs])


def _relation_row_from_candidate(relation):
    return _validated_relation_row(dict(
        relation_type=relation.edge_type, score=float(relation.confidence),
        evidence_refs=list(relation.evidence_refs),
        source_scope=relation.source_scope,
        target_scope=relation.target_scope, status=relation.status))


def _validated_relation_row(row):
    if type(row) is not dict:
        raise FastEvidenceInputRejected("FAST_RELATION_ROW_REQUIRED")
    relation_type = row.get("relation_type")
    if relation_type not in RELATION_EDGE_TYPES:
        raise FastEvidenceInputRejected("FAST_RELATION_TYPE_INVALID")
    score = row.get("score")
    if (type(score) is bool or type(score) not in (int, float)
            or not math.isfinite(float(score)) or not 0.0 <= float(score) <= 1.0):
        raise FastEvidenceInputRejected("FAST_RELATION_SCORE_INVALID")
    refs = row.get("evidence_refs")
    if type(refs) not in (tuple, list) or any(not identifier(ref) for ref in refs):
        raise FastEvidenceInputRejected("FAST_RELATION_EVIDENCE_REFS_INVALID")
    scopes = []
    for field in ("source_scope", "target_scope"):
        value = row.get(field, "")
        if type(value) is not str or (value and not identifier(value)):
            raise FastEvidenceInputRejected("FAST_RELATION_SCOPE_INVALID")
        scopes.append(value)
    if row.get("status") not in RELATION_STATUSES:
        raise FastEvidenceInputRejected("FAST_RELATION_STATUS_INVALID")
    return dict(relation_type=relation_type, score=float(score),
                evidence_refs=list(refs), source_scope=scopes[0],
                target_scope=scopes[1], status=row.get("status"))


def _relation_row(value):
    if type(value) is RelationCandidate:
        return _relation_row_from_candidate(value)
    if type(value) is dict:
        data = value["candidate"] if type(value.get("candidate")) is dict else value
        if "edge_type" in data and "confidence" in data:
            candidate = dict(data)
            candidate["evidence_refs"] = tuple(candidate.get("evidence_refs") or ())
            return _relation_row_from_candidate(RelationCandidate(**candidate))
        if "relation_type" in data and "score" in data:
            return _validated_relation_row(data)
    raise FastEvidenceInputRejected("FAST_RELATION_ROW_REQUIRED")


def _relation_rows(relation_rows):
    if type(relation_rows) not in (tuple, list) or len(relation_rows) > MAX_RELATION_ROWS:
        raise FastEvidenceInputRejected("FAST_RELATION_ROWS_INVALID")
    return tuple(_relation_row(value) for value in relation_rows)


def _receipt_text(value):
    if value is None:
        return None
    if (type(value) is not str or len(value) > MAX_TEXT_CHARS
            or any(ord(char) < 32 for char in value)):
        raise FastEvidenceInputRejected("FAST_RETRIEVAL_RECEIPT_INVALID")
    return value


def _receipt_facts(retrieval_receipt):
    """Preserve the actual receipt facts; a missing field is UNKNOWN, not 0."""
    facts = {"provided": retrieval_receipt is not None}
    if retrieval_receipt is None:
        facts.update({field: UNKNOWN for field in RECEIPT_FIELDS})
        return facts
    if type(retrieval_receipt) is not dict:
        raise FastEvidenceInputRejected("FAST_RETRIEVAL_RECEIPT_INVALID")
    for field in RECEIPT_FIELDS:
        if field not in retrieval_receipt:
            facts[field] = UNKNOWN
            continue
        value = retrieval_receipt[field]
        if field in ("status", "reason", "embedding_status", "ranking"):
            facts[field] = _receipt_text(value)
        elif field == "threads":
            if value is None:
                facts[field] = None
            elif (type(value) in (tuple, list)
                  and all(identifier(item) for item in value)):
                facts[field] = list(value)
            else:
                raise FastEvidenceInputRejected("FAST_RETRIEVAL_RECEIPT_INVALID")
        else:
            if value is None:
                facts[field] = None
            elif identifier(value):
                facts[field] = value
            else:
                raise FastEvidenceInputRejected("FAST_RETRIEVAL_RECEIPT_INVALID")
    return facts


def _unread_rows(unread_resources):
    """Explicit unread states; nothing here may claim a body was read."""
    if (type(unread_resources) not in (tuple, list)
            or len(unread_resources) > MAX_UNREAD_RESOURCES):
        raise FastEvidenceInputRejected("FAST_UNREAD_RESOURCES_INVALID")
    rows, seen = [], set()
    for ref in unread_resources:
        if type(ref) is not ResourceRef:
            raise FastEvidenceInputRejected("FAST_UNREAD_RESOURCE_REQUIRED")
        # Extraction availability is not evidence that this FAST call received
        # an attachment body. This input contains ResourceRef metadata only.
        key = (ref.carrier_message_ref, ref.resource_key)
        if key in seen:
            raise FastEvidenceInputRejected("FAST_UNREAD_RESOURCE_DUPLICATE")
        seen.add(key)
        rows.append(_resource_metadata(ref))
    return tuple(rows)


@dataclass(frozen=True)
class FastEvidenceSpec:
    model_id: str
    model_version: str
    prompt_version: str

    def __post_init__(self):
        _text(self.model_id, "FAST_MODEL_ID_INVALID", 256)
        _text(self.model_version, "FAST_MODEL_VERSION_INVALID", 256)
        _text(self.prompt_version, "FAST_PROMPT_VERSION_INVALID", 256)

    def to_dict(self):
        return dict(model_id=self.model_id, model_version=self.model_version,
                    prompt_version=self.prompt_version)


@dataclass(frozen=True)
class FastEvidenceDecision:
    """One per-source candidate decision; identity always from input truth."""

    message_ref: str
    source_ref: str
    author_id: str
    source_version: int
    message_revision: int
    content_sha256: str
    quote_start: int
    quote_end: int
    quote_sha256: str
    decision: str
    relationship: str
    reasons: tuple
    source_receipt_id: str | None = None
    schema: str = DECISION_SCHEMA
    status: str = CANDIDATE_STATUS
    epistemic_status: str = EPISTEMIC_STATUS

    def __post_init__(self):
        for value, code in ((self.message_ref, "FAST_DECISION_MESSAGE_REF_INVALID"),
                            (self.source_ref, "FAST_DECISION_SOURCE_REF_INVALID"),
                            (self.author_id, "FAST_DECISION_AUTHOR_INVALID")):
            if not identifier(value):
                raise ValueError(code)
        if type(self.source_version) is not int or self.source_version < 1:
            raise ValueError("FAST_DECISION_SOURCE_VERSION_INVALID")
        if type(self.message_revision) is not int or self.message_revision < 1:
            raise ValueError("FAST_DECISION_REVISION_INVALID")
        require_hex64(self.content_sha256, "FAST_DECISION_CONTENT_SHA_INVALID")
        if (type(self.quote_start) is not int or self.quote_start < 0
                or type(self.quote_end) is not int
                or self.quote_end < self.quote_start):
            raise ValueError("FAST_DECISION_SPAN_INVALID")
        require_hex64(self.quote_sha256, "FAST_DECISION_QUOTE_SHA_INVALID")
        if self.decision not in DECISION_STATES:
            raise ValueError("FAST_DECISION_STATE_INVALID")
        if self.relationship not in DECISION_RELATIONSHIPS:
            raise ValueError("FAST_DECISION_RELATIONSHIP_INVALID")
        if type(self.reasons) is not tuple or not self.reasons:
            raise ValueError("FAST_DECISION_REASON_REQUIRED")
        for reason in self.reasons:
            _text(reason, "FAST_DECISION_REASON_INVALID", MAX_REASON_CHARS)
        if self.source_receipt_id is not None:
            # Original L1 sealed anchors are opaque, often long base64 tokens.
            # Only the original resolver verifies them; this DTO carries bytes.
            _text(self.source_receipt_id, "FAST_DECISION_RECEIPT_INVALID", 16384)
        if self.schema != DECISION_SCHEMA:
            raise ValueError("FAST_DECISION_SCHEMA_FIXED")
        if self.status != CANDIDATE_STATUS:
            raise ValueError("FAST_DECISION_MUST_BE_CANDIDATE")
        if self.epistemic_status != EPISTEMIC_STATUS:
            raise ValueError("FAST_DECISION_EPISTEMIC_STATUS_FIXED")

    def anchor(self):
        anchor = dict(source_ref=self.source_ref,
                      message_ref=self.message_ref,
                      source_version=self.source_version,
                      message_revision=self.message_revision,
                      content_sha256=self.content_sha256,
                      author_id=self.author_id)
        if self.source_receipt_id is not None:
            anchor["source_receipt_id"] = self.source_receipt_id
        return anchor

    def to_dict(self):
        return dict(schema=self.schema, message_ref=self.message_ref,
                    source_anchor=self.anchor(), source_ref=self.source_ref,
                    author_id=self.author_id,
                    source_version=self.source_version,
                    message_revision=self.message_revision,
                    content_sha256=self.content_sha256,
                    quote_start=self.quote_start, quote_end=self.quote_end,
                    quote_sha256=self.quote_sha256, decision=self.decision,
                    relationship=self.relationship, reasons=list(self.reasons),
                    status=self.status,
                    epistemic_status=self.epistemic_status,
                    permission_effect="NONE")


@dataclass(frozen=True)
class FastEvidenceAssessment:
    """Immutable typed assessment metadata plus candidate decisions.

    Nested coverage/ranking/call-receipt and every row collection are converted
    in __post_init__ to a detached deep snapshot of read-only stdlib containers.
    to_dict thaws fresh ordinary dict/list containers at every nesting depth, so
    neither the constructor input nor an emitted dict can alias internal state.
    """

    scope_ref: str
    subject: str
    namespace: tuple
    assessment_target_ref: str
    request_ref: str
    input_fingerprint: str
    spec: FastEvidenceSpec
    decisions: tuple
    relations: tuple
    conflicts: tuple
    coverage: dict
    missing: tuple
    unread: tuple
    exclusions: tuple
    ranking: dict
    call_receipt: dict
    schema: str = ASSESSMENT_SCHEMA
    model_role: str = MODEL_ROLE
    qualification: str = QUALIFICATION
    authority: str = AUTHORITY
    status: str = CANDIDATE_STATUS
    input_truth_authority: str = INPUT_TRUTH_AUTHORITY

    def __post_init__(self):
        if self.schema != ASSESSMENT_SCHEMA:
            raise ValueError("FAST_ASSESSMENT_SCHEMA_FIXED")
        if self.model_role != MODEL_ROLE:
            raise ValueError("FAST_MODEL_ROLE_FIXED")
        if self.qualification != QUALIFICATION:
            raise ValueError("FAST_QUALIFICATION_FIXED")
        if self.authority != AUTHORITY:
            raise ValueError("FAST_AUTHORITY_FIXED")
        if self.status != CANDIDATE_STATUS:
            raise ValueError("FAST_STATUS_FIXED")
        if self.input_truth_authority != INPUT_TRUTH_AUTHORITY:
            raise ValueError("FAST_INPUT_TRUTH_AUTHORITY_FIXED")
        for value, code in ((self.scope_ref, "FAST_ASSESSMENT_SCOPE_INVALID"),
                            (self.subject, "FAST_ASSESSMENT_SUBJECT_INVALID"),
                            (self.assessment_target_ref,
                             "FAST_ASSESSMENT_TARGET_INVALID"),
                            (self.request_ref, "FAST_ASSESSMENT_REQUEST_REF_INVALID")):
            if not identifier(value):
                raise ValueError(code)
        if (type(self.namespace) is not tuple or len(self.namespace) != 4
                or any(not identifier(item) for item in self.namespace)):
            raise ValueError("FAST_ASSESSMENT_NAMESPACE_INVALID")
        require_hex64(self.input_fingerprint, "FAST_ASSESSMENT_FINGERPRINT_INVALID")
        if type(self.spec) is not FastEvidenceSpec:
            raise ValueError("FAST_ASSESSMENT_SPEC_REQUIRED")
        self.spec.__post_init__()
        if (type(self.decisions) is not tuple
                or any(type(row) is not FastEvidenceDecision for row in self.decisions)):
            raise ValueError("FAST_ASSESSMENT_DECISIONS_INVALID")
        if len({row.message_ref for row in self.decisions}) != len(self.decisions):
            raise ValueError("FAST_ASSESSMENT_DUPLICATE_DECISION")
        for name in ("relations", "conflicts", "missing", "unread", "exclusions"):
            value = getattr(self, name)
            if type(value) not in (tuple, _FrozenSequence) or any(not isinstance(row, Mapping) for row in value):
                raise ValueError("FAST_ASSESSMENT_" + name.upper() + "_INVALID")
        if not isinstance(self.coverage, Mapping):
            raise ValueError("FAST_ASSESSMENT_COVERAGE_INVALID")
        if not isinstance(self.ranking, Mapping):
            raise ValueError("FAST_ASSESSMENT_RANKING_INVALID")
        if not isinstance(self.call_receipt, Mapping):
            raise ValueError("FAST_ASSESSMENT_CALL_RECEIPT_INVALID")
        if self.ranking.get("calibration") != RANKING_CALIBRATION:
            raise ValueError("FAST_RANKING_MUST_BE_UNCALIBRATED")
        # Own a detached deep snapshot: caller dicts/lists are copied here and
        # only read-only stdlib containers remain reachable from the instance.
        object.__setattr__(self, "coverage", _freeze(self.coverage))
        object.__setattr__(self, "ranking", _freeze(self.ranking))
        object.__setattr__(self, "call_receipt", _freeze(self.call_receipt))
        for name in ("relations", "conflicts", "missing", "unread", "exclusions"):
            object.__setattr__(self, name, _freeze(getattr(self, name)))

    def to_dict(self):
        return dict(schema=self.schema, scope_ref=self.scope_ref,
                    subject=self.subject, namespace=list(self.namespace),
                    assessment_target_ref=self.assessment_target_ref,
                    request_ref=self.request_ref,
                    input_fingerprint=self.input_fingerprint,
                    model_role=self.model_role, spec=self.spec.to_dict(),
                    qualification=self.qualification, authority=self.authority,
                    status=self.status,
                    input_truth_authority=self.input_truth_authority,
                    decisions=[row.to_dict() for row in self.decisions],
                    relations=[_thaw(row) for row in self.relations],
                    conflicts=[_thaw(row) for row in self.conflicts],
                    coverage=_thaw(self.coverage),
                    missing=[_thaw(row) for row in self.missing],
                    unread=[_thaw(row) for row in self.unread],
                    exclusions=[_thaw(row) for row in self.exclusions],
                    ranking=_thaw(self.ranking),
                    call_receipt=_thaw(self.call_receipt),
                    permission_effect="NONE", formal_state="NOT_APPLIED")


def _unique_rows(rows):
    seen, unique = set(), []
    for row in rows:
        key = digest_value(row)
        if key not in seen:
            seen.add(key)
            unique.append(row)
    return tuple(unique)


def _call_receipt(response):
    value = response.get("call_receipt")
    out = {"provided": type(value) is dict}
    if value is None:
        out.update({field: UNKNOWN for field in CALL_RECEIPT_FIELDS})
        return out
    if type(value) is not dict or set(value) - set(CALL_RECEIPT_FIELDS):
        raise FastEvidenceResponseRejected("FAST_RESPONSE_CALL_RECEIPT_INVALID")
    for field in CALL_RECEIPT_FIELDS:
        if field not in value or value[field] is None:
            out[field] = UNKNOWN
        elif field == "receipt_ref":
            if not identifier(value[field]):
                raise FastEvidenceResponseRejected("FAST_RESPONSE_RECEIPT_REF_INVALID")
            out[field] = value[field]
        else:
            number = value[field]
            if type(number) is not int or isinstance(number, bool) or number < 0:
                raise FastEvidenceResponseRejected("FAST_RESPONSE_RECEIPT_NUMBER_INVALID")
            out[field] = number
    return out


class TransportFastEvidenceAdapter:
    """One injected FAST transport call per assessment; no retry or fallback."""

    def __init__(self, spec, *, transport):
        if type(spec) is not FastEvidenceSpec:
            raise FastEvidenceInputRejected("FAST_MODEL_SPEC_REQUIRED")
        spec.__post_init__()
        if not callable(transport):
            raise FastEvidenceInputRejected("FAST_TRANSPORT_REQUIRED")
        self.spec = spec
        self.transport = transport

    def _request(self, *, rows, namespace, subject, scope_ref,
                 assessment_target_ref, request_ref, relation_rows,
                 receipt_facts, unread_rows, input_fingerprint):
        return dict(schema=REQUEST_SCHEMA, model_role=MODEL_ROLE,
                    model_id=self.spec.model_id,
                    model_version=self.spec.model_version,
                    prompt_version=self.spec.prompt_version,
                    request_ref=request_ref,
                    input_fingerprint=input_fingerprint,
                    namespace=list(namespace), subject=subject,
                    scope_ref=scope_ref,
                    assessment_target_ref=assessment_target_ref,
                    messages=[dict(row) for row in rows],
                    relation_rows=[dict(row) for row in relation_rows],
                    retrieval_receipt=dict(receipt_facts),
                    unread_resources=[dict(row) for row in unread_rows])

    def _response(self, response, messages, request_ref):
        if type(response) is not dict:
            raise FastEvidenceResponseRejected("FAST_RESPONSE_SHAPE")
        allowed = {"schema", "model_id", "model_version", "prompt_version",
                   "request_ref", "decisions", "call_receipt"}
        required = allowed - {"call_receipt"}
        if not required <= set(response) or set(response) - allowed:
            raise FastEvidenceResponseRejected("FAST_RESPONSE_KEYS")
        if response["schema"] != RESPONSE_SCHEMA:
            raise FastEvidenceResponseRejected("FAST_RESPONSE_SCHEMA")
        for field, expected in (("model_id", self.spec.model_id),
                                ("model_version", self.spec.model_version),
                                ("prompt_version", self.spec.prompt_version)):
            if type(response[field]) is not str or response[field] != expected:
                raise FastEvidenceResponseRejected(
                    "FAST_RESPONSE_" + field.upper())
        if response["request_ref"] != request_ref:
            raise FastEvidenceResponseRejected("FAST_RESPONSE_REQUEST_REF")
        raw = response["decisions"]
        if type(raw) is not list or len(raw) > len(messages):
            raise FastEvidenceResponseRejected("FAST_RESPONSE_DECISIONS_INVALID")
        by_ref = {message.message_ref: message for message in messages}
        allowed_row = {"message_ref", "decision", "relationship", "reason",
                       "quote_start", "quote_end"}
        required_row = {"message_ref", "decision", "relationship", "reason"}
        returned, order = {}, []
        for row in raw:
            if type(row) is not dict:
                raise FastEvidenceResponseRejected("FAST_RESPONSE_DECISION_SHAPE")
            if not required_row <= set(row) or set(row) - allowed_row:
                raise FastEvidenceResponseRejected("FAST_RESPONSE_DECISION_KEYS")
            ref = row["message_ref"]
            if type(ref) is not str or ref not in by_ref:
                raise FastEvidenceResponseRejected("FAST_RESPONSE_UNKNOWN_SOURCE")
            if ref in returned:
                raise FastEvidenceResponseRejected("FAST_RESPONSE_DUPLICATE_SOURCE")
            if row["decision"] not in DECISION_STATES:
                raise FastEvidenceResponseRejected("FAST_RESPONSE_DECISION_INVALID")
            if row["relationship"] not in DECISION_RELATIONSHIPS:
                raise FastEvidenceResponseRejected("FAST_RESPONSE_RELATIONSHIP_INVALID")
            reason = row["reason"]
            if (type(reason) is not str or not reason.strip()
                    or len(reason) > MAX_REASON_CHARS
                    or any(ord(char) < 32 or ord(char) == 127 for char in reason)):
                raise FastEvidenceResponseRejected("FAST_RESPONSE_REASON_INVALID")
            message = by_ref[ref]
            start, end = row.get("quote_start"), row.get("quote_end")
            if start is None and end is None:
                start, end = message.quote_start, message.quote_end
            bounded = (type(start) is int and type(end) is int
                       and not isinstance(start, bool) and not isinstance(end, bool)
                       and message.quote_start <= start <= end <= message.quote_end)
            if not bounded or (start == end
                               and message.quote_start != message.quote_end):
                raise FastEvidenceResponseRejected("FAST_RESPONSE_SPAN_OUT_OF_BOUNDS")
            returned[ref] = (row["decision"], row["relationship"], reason, start, end)
            order.append(ref)
        decisions = []
        for message in messages:
            if message.message_ref in returned:
                decision, relationship, reason, start, end = returned[message.message_ref]
                reasons = (reason,)
            else:
                decision, relationship = "UNKNOWN", "UNCERTAIN"
                reasons = ("MODEL_RETURNED_NO_DECISION",)
                start, end = message.quote_start, message.quote_end
            quote = message.text[start:end]
            decisions.append(FastEvidenceDecision(
                message_ref=message.message_ref,
                source_ref=message.source_ref,
                author_id=message.author_id,
                source_version=message.source_version,
                message_revision=message.revision,
                content_sha256=digest_bytes(message.text.encode("utf-8")),
                quote_start=start, quote_end=end,
                quote_sha256=digest_bytes(quote.encode("utf-8")),
                decision=decision, relationship=relationship, reasons=reasons,
                source_receipt_id=getattr(message.source_receipt, "receipt_id", None)))
        return tuple(decisions), tuple(order), _call_receipt(response)

    def assess(self, messages, *, namespace, subject, scope_ref,
               assessment_target_ref, request_ref, relation_rows=(),
               retrieval_receipt=None, unread_resources=()):
        messages = _validated_messages(messages)
        if (type(namespace) is not tuple or len(namespace) != 4
                or any(not identifier(item) for item in namespace)):
            raise FastEvidenceInputRejected("FAST_NAMESPACE_INVALID")
        for value, code in ((subject, "FAST_SUBJECT_INVALID"),
                            (scope_ref, "FAST_SCOPE_INVALID"),
                            (assessment_target_ref, "FAST_ASSESSMENT_TARGET_INVALID"),
                            (request_ref, "FAST_REQUEST_REF_INVALID")):
            _identifier(value, code)
        relations = _relation_rows(relation_rows)
        receipt = _receipt_facts(retrieval_receipt)
        unread = _unread_rows(unread_resources)
        self.spec.__post_init__()
        rows = tuple(_message_row(message) for message in messages)
        input_fingerprint = digest_value(
            ["F0_FAST_EVIDENCE_INPUT_V1", list(namespace), subject, scope_ref,
             assessment_target_ref, request_ref, [dict(row) for row in rows],
             [dict(row) for row in relations], receipt,
             [dict(row) for row in unread]])
        request = self._request(rows=rows, namespace=namespace, subject=subject,
                                scope_ref=scope_ref,
                                assessment_target_ref=assessment_target_ref,
                                request_ref=request_ref,
                                relation_rows=relations,
                                receipt_facts=receipt, unread_rows=unread,
                                input_fingerprint=input_fingerprint)
        try:
            response = self.transport(request)
        except (FastEvidenceUnavailable, FastEvidenceResponseRejected):
            raise
        except Exception as exc:
            raise FastEvidenceUnavailable("FAST_TRANSPORT_FAILED",
                                          type(exc).__name__) from exc
        decisions, ordering, call_receipt = self._response(response, messages,
                                                           request_ref)
        conflicts = []
        for row in relations:
            if row["relation_type"] == "CONTRADICTS":
                conflicts.append(dict(kind="NATIVE_RELATION_CONTRADICTS",
                                      evidence_refs=list(row["evidence_refs"]),
                                      source_scope=row["source_scope"],
                                      target_scope=row["target_scope"],
                                      relation_status=row["status"],
                                      status="UNRESOLVED_SPEAKER_CONFLICT",
                                      resolution="NOT_MERGED",
                                      authority="NATIVE_RELATION_INPUT"))
        for decision in decisions:
            if decision.relationship == "CONFLICTS":
                conflicts.append(dict(kind="MODEL_FLAGGED_CONFLICT_CANDIDATE",
                                      message_ref=decision.message_ref,
                                      reasons=list(decision.reasons),
                                      status=CANDIDATE_STATUS,
                                      resolution="NOT_MERGED",
                                      authority=AUTHORITY))
        known = {message.message_ref for message in messages}
        missing = []
        for message in messages:
            if message.parent_id is not None and message.parent_id not in known:
                missing.append(dict(kind="PARENT_NOT_SUPPLIED",
                                    message_ref=message.message_ref,
                                    parent_ref=message.parent_id))
        for row in relations:
            for ref in row["evidence_refs"]:
                if ref not in known:
                    missing.append(dict(kind="RELATION_EVIDENCE_NOT_SUPPLIED",
                                        relation_type=row["relation_type"],
                                        evidence_ref=ref))
        for decision in decisions:
            if decision.reasons == ("MODEL_RETURNED_NO_DECISION",):
                missing.append(dict(kind="DECISION_NOT_RETURNED",
                                    message_ref=decision.message_ref))
        exclusions = tuple(dict(message_ref=decision.message_ref,
                                relationship=decision.relationship,
                                reasons=list(decision.reasons))
                           for decision in decisions
                           if decision.decision == "EXCLUDED")
        counts = {state: sum(1 for decision in decisions
                             if decision.decision == state)
                  for state in ("SELECTED", "EXCLUDED", "UNKNOWN")}
        unread_states = {}
        for row in unread:
            state = row["download_state"]
            unread_states[state] = unread_states.get(state, 0) + 1
        coverage = dict(observed_messages=len(messages),
                        observed_sources=len({message.source_ref for message in messages}),
                        observed_authors=len({message.author_id for message in messages}),
                        decided_by_model=len(ordering),
                        selected=counts["SELECTED"],
                        excluded=counts["EXCLUDED"],
                        unknown=counts["UNKNOWN"],
                        relation_rows=len(relations),
                        unread_resources=len(unread),
                        unread_by_state=dict(sorted(unread_states.items())),
                        missing_refs=len(missing))
        ranking = dict(calibration=RANKING_CALIBRATION,
                       basis="FAST_MODEL_DECISION_ORDER_AND_LABELS_NOT_SCORES",
                       ordering=list(ordering), score_scale="NONE",
                       qualification=QUALIFICATION)
        return FastEvidenceAssessment(
            scope_ref=scope_ref, subject=subject, namespace=namespace,
            assessment_target_ref=assessment_target_ref,
            request_ref=request_ref, input_fingerprint=input_fingerprint,
            spec=self.spec, decisions=decisions, relations=relations,
            conflicts=_unique_rows(conflicts), coverage=coverage,
            missing=_unique_rows(missing), unread=unread,
            exclusions=exclusions, ranking=ranking,
            call_receipt=call_receipt)


F0_CN_MICRO_PRESCORE_PROMPT_VERSION = 'F0_CN_MICRO_PRESCORE_V2'


def select_f0_prescore_role(
    message_count: int,
    *,
    cross_topic: bool = False,
    multi_version_files: bool = False,
    deep_resident: bool = False,
    foreground_quiet_seconds: float = 0.0,
    in_night_window: bool = False,
) -> dict:
    """Route <=12 short-window batches to FAST (zero swap); >12/cross-topic to DEEP under TRAP-08 guard."""
    needs_deep = (int(message_count) > 12) or bool(cross_topic) or bool(multi_version_files)
    if not needs_deep:
        return dict(role='FAST', prompt_version=F0_CN_MICRO_PRESCORE_PROMPT_VERSION,
                    deferred=False, reason='SHORT_WINDOW_FAST_ZERO_SWAP')
    can_run_deep_now = bool(deep_resident or foreground_quiet_seconds >= 90.0 or in_night_window)
    return dict(
        role='DEEP',
        prompt_version='F0_DEEP_MULTIFACET_CONSOLIDATION_V2',
        deferred=not can_run_deep_now,
        reason='DEEP_ALLOWED' if can_run_deep_now else 'DEFERRED_FOREGROUND_PRIORITY_TRAP08',
    )


def _record_adapter_semantic_outputs(payload_map, facets_sink: list, summary_box: list[str]) -> None:
    if isinstance(payload_map.get('facets'), list):
        facets_sink.clear()
        facets_sink.extend(payload_map['facets'])
    raw_topic = payload_map.get('context_topic_summary')
    if isinstance(raw_topic, str) and raw_topic.strip():
        summary_box[0] = raw_topic.strip()[:48]


def configured_fast_adapter(config, *, budget, studio_control, harness_background_fn=None):
    """One local chat-completions request for the existing F0 job's authorized cut."""
    import http.client
    import json
    import time
    from xcsoa_runtime.model_provider.model_provider_config import ModelProviderConfig
    from xcsoa_runtime.model_provider.omlx import headers

    if type(config) is not ModelProviderConfig or config.configured_role not in ('FAST', 'DEEP'):
        raise ValueError('CONFIGURED_FAST_PROFILE_REQUIRED')
    prompt_ver = (
        F0_CN_MICRO_PRESCORE_PROMPT_VERSION
        if config.configured_role == 'FAST'
        else 'F0_DEEP_MULTIFACET_CONSOLIDATION_V2'
    )
    spec = FastEvidenceSpec(config.model_key, config.fingerprint, prompt_ver)
    from xcsoa_runtime.tessera.prompt_facet_compiler import (
        ComponentSignals,
        HarnessInvocationFrame,
        PrevDecisionReceipt,
        get_default_prompt_facet_compiler,
    )
    bg_mode = 'BG_F0_MICRO' if config.configured_role == 'FAST' else 'BG_F0_MULTIFACET'
    bg_prompt = get_default_prompt_facet_compiler().compile_system_prompt(
        ComponentSignals(),
        HarnessInvocationFrame(call_mode=bg_mode, model_role=config.configured_role),
        PrevDecisionReceipt(),
    )['system_prompt']
    instruction = (
        bg_prompt
        + '\n\n输出契约：仅返回纯 JSON：{"decisions":[{"message_ref":"原ID",'
        '"decision":"SELECTED|EXCLUDED|UNKNOWN","relationship":"SUPPORTS|CONFLICTS|RELATED|UNCERTAIN",'
        '"reason":"简短中文依据"}],"context_topic_summary":"12~24字具体所聊话题一句话总结",'
        '"facets":[{"facet_tag":"精准业务主题","model_one_liner":"<=180字客观摘要",'
        '"member_actions_markdown":"- 成员结论摘要","message_refs":["原ID"],"attachment_handles":[]}]}。'
    )

    self_last_facets = []
    self_last_topic_box = [""]

    def transport(request):
        from xcsoa_runtime.model_provider.omlx_slot_guard import (
            GLOBAL_OMLX_8000_SLOT_LOCK,
            run_f0_prescore_under_slot_guard,
        )
        # Enforce TRAP-08 role/prompt routing metadata for <=12 FAST vs >12/cross-topic DEEP.
        req_msgs = request.get('messages') or ()
        req_threads = {
            (row.get('source_anchor') or {}).get('thread_id') or row.get('thread_id')
            for row in req_msgs
            if isinstance(row, dict)
        }
        req_threads.discard(None)
        res_names = [
            r.get('file_name')
            for row in req_msgs if isinstance(row, dict)
            for r in (row.get('resource_refs') or ())
            if isinstance(r, dict) and r.get('file_name')
        ]
        # The local reader keeps signed receipts for publication. The scoring
        # model needs stable source metadata and quotes, not the receipt token.
        prompt_rows = [dict(row, source_anchor={key:value for key,value in row['source_anchor'].items()
            if key != 'source_receipt_id'}) for row in request['messages']]
        prompt = dict(request, messages=prompt_rows)
        req_obj = dict(model=config.instance_id, messages=[
            dict(role='system', content=instruction),
            dict(role='user', content=json.dumps(prompt, ensure_ascii=False))],
            max_tokens=config.max_output_tokens, temperature=0, stream=False,
            chat_template_kwargs=dict(enable_thinking=(config.reasoning == 'on')))
        if config.reasoning == 'on':
            req_obj['reasoning_effort'] = 'low'
        body = json.dumps(req_obj, ensure_ascii=False).encode()
        if len(body) + config.max_output_tokens + 256 > config.context_length:
            raise FastEvidenceUnavailable('FAST_INPUT_EXCEEDS_CONFIGURED_CONTEXT')
        anchors = tuple(row['source_anchor'] for row in request['messages'])

        def _execute_http(_routing_decision):
            if callable(harness_background_fn):
                with budget.f0_operation(config, studio_control, digest_bytes(body), anchors) as observed:
                    bg_out = harness_background_fn(
                        call_mode=bg_mode,
                        system_prompt=instruction,
                        request_payload=prompt,
                        routing_decision=_routing_decision,
                    )
                    _record_adapter_semantic_outputs(bg_out, self_last_facets, self_last_topic_box)
                    decisions = list(bg_out.get('decisions') or ())
                    receipt = dict(
                        prompt_tokens=bg_out.get('prompt_tokens', 0),
                        completion_tokens=bg_out.get('completion_tokens', 0),
                        latency_ms=int(bg_out.get('latency_ms', 0)),
                    )
                    if all(type(n) is int and n >= 0 for n in (receipt['prompt_tokens'], receipt['completion_tokens'])):
                        observed['tokens'] = receipt['prompt_tokens'] + receipt['completion_tokens']
                return decisions, receipt
            with budget.f0_operation(config, studio_control, digest_bytes(body), anchors) as observed:
                connection = http.client.HTTPConnection(config.api_host, config.api_port, timeout=45)
                started = time.monotonic()
                try:
                    connection.request('POST', '/v1/chat/completions', body=body,
                        headers=headers() if config.backend == 'omlx' else {'Content-Type':'application/json'})
                    response = connection.getresponse()
                    if response.status != 200:
                        raise FastEvidenceUnavailable('FAST_HTTP_UNAVAILABLE', response.status)
                    raw = response.read(1_048_577)
                    if len(raw) > 1_048_576:
                        raise FastEvidenceResponseRejected('FAST_RESPONSE_BYTE_LIMIT')
                finally:
                    connection.close()
                try:
                    envelope = json.loads(raw)
                    if envelope['model'] not in (config.model_key, config.instance_id):
                        raise FastEvidenceResponseRejected('FAST_RESPONSE_MODEL_MISMATCH')
                    parsed_content = json.loads(envelope['choices'][0]['message']['content'])
                    decisions = parsed_content['decisions']
                    usage = envelope.get('usage') or {}
                    receipt = dict(prompt_tokens=usage.get('prompt_tokens'),
                        completion_tokens=usage.get('completion_tokens'),
                        latency_ms=int((time.monotonic()-started)*1000))
                    _record_adapter_semantic_outputs(parsed_content, self_last_facets, self_last_topic_box)
                except (ValueError, TypeError, AttributeError, KeyError, IndexError) as exc:
                    raise FastEvidenceResponseRejected('FAST_RESPONSE_INVALID') from exc
                if all(type(n) is int and n >= 0 for n in (receipt["prompt_tokens"], receipt["completion_tokens"])):
                    observed["tokens"] = receipt["prompt_tokens"] + receipt["completion_tokens"]
            return decisions, receipt

        guard_result = run_f0_prescore_under_slot_guard(
            select_role_fn=select_f0_prescore_role,
            message_count=len(req_msgs),
            cross_topic=len(req_threads) > 1,
            multi_version_files=(len(res_names) != len(set(res_names))),
            deep_resident=(config.configured_role == 'DEEP'),
            foreground_quiet_seconds=float(request.get('foreground_quiet_seconds', 0.0) or 0.0),
            in_night_window=bool(request.get('in_night_window', False)),
            configured_role=config.configured_role,
            execute_http_fn=_execute_http,
            slot_lock=GLOBAL_OMLX_8000_SLOT_LOCK,
            use_slot_lock=(config.backend == 'omlx'),
        )
        if not guard_result.get('http_executed'):
            raise FastEvidenceUnavailable(str(guard_result.get('status') or 'DEFERRED_BY_TRAP08'))
        decisions, receipt = guard_result['result']
        return dict(schema=RESPONSE_SCHEMA, model_id=spec.model_id, model_version=spec.model_version,
            prompt_version=spec.prompt_version, request_ref=request['request_ref'],
            decisions=decisions, call_receipt=receipt)

    adapter = TransportFastEvidenceAdapter(spec, transport=transport)
    adapter.last_semantic_facets = self_last_facets
    adapter.last_context_topic_summary_box = self_last_topic_box
    return adapter
