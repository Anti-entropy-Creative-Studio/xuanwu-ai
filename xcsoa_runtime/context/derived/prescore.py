"""F0 PreScore candidate table and scope-separated summary persistence port.

This module is an isolated candidate, not a second F0 truth or a production
database. It consumes only an already-authorized EvidenceBundle and relation
candidates produced by the existing D-lightweight scorer. Every row retains
SourceRef, revision, author, relation type, coverage, conflicts and an explicit
selection or rejection reason. Nothing here merges threads, changes permission,
writes L1, sends a message or scores a model.

Implementation status is deliberately split into three states:

* IMPLEMENTED: the table builder and its deterministic tests exist here.
* CANDIDATE: relation inputs and the persistence port are interface-ready but
  are not connected to a production database or scheduler.
* NOT_RUN: embedding recall, FAST summary and PostScore have no execution.
"""
from dataclasses import dataclass
from typing import Protocol

from xcsoa_runtime.context.derived.bundle import EvidenceBundle
from xcsoa_runtime.context.derived.bundle import RELATION_EDGE_TYPES
from xcsoa_runtime.context.derived.bundle import RelationCandidate
from xcsoa_runtime.context.derived.cache import CacheDenied
from xcsoa_runtime.context.derived.util import digest_value
from xcsoa_runtime.context.derived.util import hex64
from xcsoa_runtime.context.derived.util import identifier
from xcsoa_runtime.context.derived.util import require_hex64

TABLE_SCHEMA = "F0_PRESCORE_TABLE_V1"
ROW_SCHEMA = "F0_PRESCORE_ROW_V1"
SELECTION_STATES = frozenset({"SELECTED", "REJECTED"})

# The three states are preserved as data, not collapsed into a boolean.
PRESCORE_STATUS = (
    ("prescore_table_builder", "IMPLEMENTED"),
    ("relation_candidate_input", "CANDIDATE"),
    ("scope_summary_persistence_port", "CANDIDATE"),
    ("embedding_recall", "NOT_RUN"),
    ("fast_summary", "NOT_RUN"),
    ("postscore", "NOT_RUN"),
)


def _source_from_item(item):
    return PreScoreSource(
        source_ref=item.source_ref,
        message_ref=item.message_ref,
        source_version=item.source_version,
        message_revision=item.revision,
        content_sha256=item.content_sha256,
        author_id=item.author_id,
    )


@dataclass(frozen=True)
class PreScoreSource:
    """One exact F0 source anchor, never a discovery locator or ACL grant."""

    source_ref: str
    message_ref: str
    source_version: int
    message_revision: int
    content_sha256: str
    author_id: str

    def __post_init__(self):
        for value, code in ((self.source_ref, "PRESCORE_SOURCE_REF_INVALID"),
                            (self.message_ref, "PRESCORE_MESSAGE_REF_INVALID"),
                            (self.author_id, "PRESCORE_AUTHOR_INVALID")):
            if not identifier(value):
                raise ValueError(code)
        if type(self.source_version) is not int or self.source_version < 1:
            raise ValueError("PRESCORE_SOURCE_VERSION_INVALID")
        if type(self.message_revision) is not int or self.message_revision < 1:
            raise ValueError("PRESCORE_MESSAGE_REVISION_INVALID")
        require_hex64(self.content_sha256, "PRESCORE_CONTENT_SHA256_INVALID")

    def to_dict(self):
        return dict(source_ref=self.source_ref, message_ref=self.message_ref,
                    source_version=self.source_version,
                    message_revision=self.message_revision,
                    content_sha256=self.content_sha256,
                    author_id=self.author_id)


@dataclass(frozen=True)
class PreScoreRelation:
    relation_type: str
    score: float
    evidence_refs: tuple
    source_scope: str
    target_scope: str
    status: str = "CANDIDATE_NOT_SOURCE"

    def __post_init__(self):
        if self.relation_type not in RELATION_EDGE_TYPES:
            raise ValueError("PRESCORE_RELATION_TYPE_INVALID")
        if type(self.score) not in (int, float) or not 0.0 <= float(self.score) <= 1.0:
            raise ValueError("PRESCORE_RELATION_SCORE_INVALID")
        if type(self.evidence_refs) is not tuple or not self.evidence_refs:
            raise ValueError("PRESCORE_RELATION_EVIDENCE_REQUIRED")
        if any(not identifier(ref) for ref in self.evidence_refs):
            raise ValueError("PRESCORE_RELATION_EVIDENCE_INVALID")
        if not identifier(self.source_scope) or not identifier(self.target_scope):
            raise ValueError("PRESCORE_RELATION_SCOPE_INVALID")
        if self.status not in ("CANDIDATE_NOT_SOURCE", "ACTIVE", "REVOKED", "SUPERSEDED"):
            raise ValueError("PRESCORE_RELATION_STATUS_INVALID")

    def to_dict(self):
        return dict(relation_type=self.relation_type, score=float(self.score),
                    evidence_refs=list(self.evidence_refs),
                    source_scope=self.source_scope, target_scope=self.target_scope,
                    status=self.status)


@dataclass(frozen=True)
class PreScoreCoverage:
    observed_messages: int
    observed_authors: int
    root_state: str
    missing_refs: tuple = ()
    covered_scopes: tuple = ()

    def __post_init__(self):
        if type(self.observed_messages) is not int or self.observed_messages < 1:
            raise ValueError("PRESCORE_COVERAGE_COUNT_INVALID")
        if type(self.observed_authors) is not int or self.observed_authors < 1:
            raise ValueError("PRESCORE_COVERAGE_AUTHOR_COUNT_INVALID")
        if self.root_state not in ("OBSERVED", "MISSING", "UNKNOWN"):
            raise ValueError("PRESCORE_ROOT_STATE_INVALID")
        for value in (self.missing_refs, self.covered_scopes):
            if type(value) is not tuple or any(not identifier(x) for x in value):
                raise ValueError("PRESCORE_COVERAGE_REF_INVALID")

    def to_dict(self):
        return dict(observed_messages=self.observed_messages,
                    observed_authors=self.observed_authors,
                    root_state=self.root_state,
                    missing_refs=list(self.missing_refs),
                    covered_scopes=list(self.covered_scopes))


@dataclass(frozen=True)
class PreScoreConflict:
    conflict_id: str
    claim_ids: tuple
    status: str
    resolution: str

    def __post_init__(self):
        require_hex64(self.conflict_id, "PRESCORE_CONFLICT_ID_INVALID")
        if type(self.claim_ids) is not tuple or len(self.claim_ids) < 2:
            raise ValueError("PRESCORE_CONFLICT_CLAIMS_INVALID")
        for claim_id in self.claim_ids:
            require_hex64(claim_id, "PRESCORE_CONFLICT_CLAIM_INVALID")
        if not identifier(self.status) or not identifier(self.resolution):
            raise ValueError("PRESCORE_CONFLICT_STATUS_INVALID")

    def to_dict(self):
        return dict(conflict_id=self.conflict_id, claim_ids=list(self.claim_ids),
                    status=self.status, resolution=self.resolution)


@dataclass(frozen=True)
class PreScoreRow:
    candidate_id: str
    bundle_id: str
    scope_ref: str
    source_refs: tuple
    relations: tuple
    coverage: PreScoreCoverage
    conflicts: tuple
    selection: str
    reasons: tuple
    score: float
    retrieval_routes: tuple = ()
    schema: str = ROW_SCHEMA
    status: str = "CANDIDATE_NOT_SOURCE"

    def __post_init__(self):
        require_hex64(self.candidate_id, "PRESCORE_CANDIDATE_ID_INVALID")
        require_hex64(self.bundle_id, "PRESCORE_BUNDLE_ID_INVALID")
        if not identifier(self.scope_ref):
            raise ValueError("PRESCORE_SCOPE_INVALID")
        if type(self.source_refs) is not tuple or any(
                type(x) is not PreScoreSource for x in self.source_refs):
            raise ValueError("PRESCORE_SOURCES_REQUIRED")
        if type(self.relations) is not tuple or any(
                type(x) is not PreScoreRelation for x in self.relations):
            raise ValueError("PRESCORE_RELATIONS_REQUIRED")
        if type(self.coverage) is not PreScoreCoverage:
            raise ValueError("PRESCORE_COVERAGE_REQUIRED")
        if type(self.conflicts) is not tuple or any(
                type(x) is not PreScoreConflict for x in self.conflicts):
            raise ValueError("PRESCORE_CONFLICTS_INVALID")
        if self.selection not in SELECTION_STATES:
            raise ValueError("PRESCORE_SELECTION_STATE_INVALID")
        if type(self.reasons) is not tuple or not self.reasons or any(
                not identifier(x) for x in self.reasons):
            raise ValueError("PRESCORE_SELECTION_REASON_REQUIRED")
        if type(self.score) not in (int, float) or not 0.0 <= float(self.score) <= 1.0:
            raise ValueError("PRESCORE_SCORE_INVALID")
        if type(self.retrieval_routes) is not tuple or any(
                route not in ("EXACT_ID", "FTS", "SUBSTRING") for route in self.retrieval_routes):
            raise ValueError("PRESCORE_ROUTE_INVALID")
        if self.status != "CANDIDATE_NOT_SOURCE":
            raise ValueError("PRESCORE_MUST_NOT_BE_SOURCE")

    def to_dict(self):
        return dict(schema=self.schema, candidate_id=self.candidate_id,
                    bundle_id=self.bundle_id, scope_ref=self.scope_ref,
                    source_refs=[row.to_dict() for row in self.source_refs],
                    relations=[row.to_dict() for row in self.relations],
                    coverage=self.coverage.to_dict(),
                    conflicts=[row.to_dict() for row in self.conflicts],
                    selection=self.selection, reasons=list(self.reasons),
                    score=float(self.score),
                    retrieval_routes=list(self.retrieval_routes),
                    status=self.status, permission_effect="NONE",
                    formal_state="NOT_APPLIED")


@dataclass(frozen=True)
class PreScoreTable:
    scope_ref: str
    bundle_id: str
    source_fingerprint: str
    rows: tuple
    schema: str = TABLE_SCHEMA
    status: str = "CANDIDATE_NOT_SOURCE"
    implementation_status: tuple = PRESCORE_STATUS

    def __post_init__(self):
        if not identifier(self.scope_ref):
            raise ValueError("PRESCORE_TABLE_SCOPE_REQUIRED")
        require_hex64(self.bundle_id, "PRESCORE_TABLE_BUNDLE_INVALID")
        require_hex64(self.source_fingerprint, "PRESCORE_TABLE_FINGERPRINT_INVALID")
        if type(self.rows) is not tuple or any(type(row) is not PreScoreRow for row in self.rows):
            raise ValueError("PRESCORE_TABLE_ROWS_INVALID")
        if any(row.scope_ref != self.scope_ref for row in self.rows):
            raise ValueError("PRESCORE_TABLE_CROSS_SCOPE_ROW")
        if type(self.implementation_status) is not tuple:
            raise ValueError("PRESCORE_IMPLEMENTATION_STATUS_REQUIRED")
        if self.status != "CANDIDATE_NOT_SOURCE":
            raise ValueError("PRESCORE_TABLE_MUST_NOT_BE_SOURCE")

    @property
    def selected(self):
        return tuple(row for row in self.rows if row.selection == "SELECTED")

    @property
    def rejected(self):
        return tuple(row for row in self.rows if row.selection == "REJECTED")

    def rows_for_scope(self, authorization, *, subject, scope_ref):
        """Return rows only after the current owner allows exactly this scope."""
        if scope_ref != self.scope_ref:
            return ()
        if not authorization.authorize_scope(subject, scope_ref):
            raise CacheDenied("PRESCORE_SCOPE_DENIED")
        return self.rows

    def to_dict(self):
        return dict(schema=self.schema, scope_ref=self.scope_ref,
                    bundle_id=self.bundle_id,
                    source_fingerprint=self.source_fingerprint,
                    status=self.status,
                    implementation_status=dict(self.implementation_status),
                    selected_count=len(self.selected),
                    rejected_count=len(self.rejected),
                    rows=[row.to_dict() for row in self.rows],
                    permission_effect="NONE", formal_state="NOT_APPLIED")


def _coerce_relation(value):
    if type(value) is RelationCandidate:
        return value
    if type(value) is dict and type(value.get("candidate")) is dict:
        data = dict(value["candidate"])
        data["evidence_refs"] = tuple(data.get("evidence_refs") or ())
        return RelationCandidate(**data)
    raise ValueError("PRESCORE_RELATION_CANDIDATE_REQUIRED")


def _row_id(bundle_id, relation, selection):
    return digest_value([ROW_SCHEMA, bundle_id, relation.source_thread_id,
                         relation.target_thread_id, relation.edge_type,
                         relation.evidence_refs, selection])


def build_prescore_row(bundle, *, authorization, subject, relation,
                       retrieval_routes=(), threshold=0.0,
                       reject_on_conflict=False):
    """Build one auditable PreScore row from an authorized bundle + relation."""
    if type(bundle) is not EvidenceBundle:
        raise ValueError("PRESCORE_BUNDLE_REQUIRED")
    if not authorization.authorize_scope(subject, bundle.scope_ref):
        raise CacheDenied("PRESCORE_SCOPE_DENIED")
    return _prescore_row(bundle, relation=relation, retrieval_routes=retrieval_routes,
        threshold=threshold, reject_on_conflict=reject_on_conflict)


def _prescore_row(bundle, *, relation, retrieval_routes=(), threshold=0.0, reject_on_conflict=False):
    """Evaluate an in-memory candidate; the caller owns authorization and publication."""
    if type(threshold) not in (int, float) or not 0.0 <= float(threshold) <= 1.0:
        raise ValueError("PRESCORE_THRESHOLD_INVALID")
    relation = _coerce_relation(relation)
    sources = tuple(_source_from_item(item) for item in bundle.items)
    by_ref = {source.message_ref: source for source in sources}
    missing = tuple(ref for ref in relation.evidence_refs if ref not in by_ref)
    conflicts = tuple(PreScoreConflict(
        conflict_id=row["conflict_id"],
        claim_ids=tuple(row["claim_ids"]),
        status=row["status"],
        resolution=row["resolution"]) for row in bundle.conflicts)
    coverage = PreScoreCoverage(
        observed_messages=bundle.coverage.observed_messages,
        observed_authors=bundle.coverage.observed_authors,
        root_state=bundle.coverage.root_state,
        missing_refs=tuple(bundle.coverage.missing_parent_refs),
        covered_scopes=(bundle.scope_ref,))
    relation_row = PreScoreRelation(
        relation_type=relation.edge_type,
        score=float(relation.confidence),
        evidence_refs=tuple(relation.evidence_refs),
        source_scope=relation.source_scope,
        target_scope=relation.target_scope,
        status=relation.status)
    reasons = []
    if (relation.source_scope != bundle.scope_ref
            or relation.target_scope != bundle.scope_ref):
        reasons.append("CROSS_SCOPE_RELATION_REJECTED")
    if missing:
        reasons.append("EVIDENCE_NOT_IN_SCOPE_BUNDLE")
    if relation.status == "REVOKED":
        reasons.append("RELATION_REVOKED")
    if relation.confidence < threshold:
        reasons.append("BELOW_PRESCORE_THRESHOLD")
    if bundle.coverage.missing_parent_refs:
        reasons.append("COVERAGE_MISSING_PARENT")
    if conflicts and reject_on_conflict:
        reasons.append("UNRESOLVED_CONFLICT_REJECTED")
    rejected = bool([reason for reason in reasons
                     if reason in ("CROSS_SCOPE_RELATION_REJECTED",
                                   "EVIDENCE_NOT_IN_SCOPE_BUNDLE",
                                   "RELATION_REVOKED",
                                   "BELOW_PRESCORE_THRESHOLD",
                                   "COVERAGE_MISSING_PARENT",
                                   "UNRESOLVED_CONFLICT_REJECTED")])
    if rejected:
        selection = "REJECTED"
    else:
        selection = "SELECTED"
        reasons.append("AUTHORIZED_SCOPE")
        reasons.append("EXACT_SOURCE_BINDING")
        if conflicts:
            reasons.append("UNRESOLVED_CONFLICT_RETAINED")
    return PreScoreRow(
        candidate_id=_row_id(bundle.bundle_id, relation, selection),
        bundle_id=bundle.bundle_id,
        scope_ref=bundle.scope_ref,
        source_refs=sources,
        relations=(relation_row,),
        coverage=coverage,
        conflicts=conflicts,
        selection=selection,
        reasons=tuple(reasons),
        score=float(relation.confidence),
        retrieval_routes=tuple(retrieval_routes))


def build_prescore_table(bundle, *, authorization, subject, relation_rows=(),
                         retrieval_routes=(), threshold=0.0,
                         reject_on_conflict=False):
    """Build a deterministic, scope-local candidate table (no persistence)."""
    if type(bundle) is not EvidenceBundle:
        raise ValueError("PRESCORE_BUNDLE_REQUIRED")
    if type(relation_rows) not in (tuple, list):
        raise ValueError("PRESCORE_RELATION_ROWS_REQUIRED")
    if len(relation_rows) > 64:
        raise ValueError("PRESCORE_ROW_BUDGET_EXCEEDED")
    rows = tuple(build_prescore_row(bundle, authorization=authorization,
        subject=subject, relation=relation, retrieval_routes=retrieval_routes,
        threshold=threshold, reject_on_conflict=reject_on_conflict)
        for relation in relation_rows)
    _tbl = PreScoreTable(bundle.scope_ref, bundle.bundle_id,
                         bundle.source_fingerprint, rows)
    try:
        from xcsoa_ext_overwatch.tap_emitter import emit_overwatch_tap as _ow_tap
        _sel = _tbl.selected()
        _rej = _tbl.rejected()
        _ow_tap(tap_id=2, layer_enum=2, origin_db_family="DERIVED_RETRIEVAL_SQLITE", origin_db_relpath=f"retrieval/{bundle.scope_ref}/retrieval.sqlite", origin_table_or_stream="prescore_bundle", origin_primary_key=str(bundle.bundle_id), origin_row_sha256=str(bundle.source_fingerprint), primary_keys={"bundle_id": str(bundle.bundle_id), "scope_ref": str(bundle.scope_ref)}, numeric_telemetry={"prescore_selected": len(_sel), "prescore_rejected": len(_rej), "prescore_top1": float(_sel[0].score) if _sel and hasattr(_sel[0], "score") else 0.0}, payload={"selected_count": len(_sel), "rejected_count": len(_rej), "scope_ref": str(bundle.scope_ref)}, fact_plane_bitmap=0b1000)
    except Exception:
        pass
    return _tbl


@dataclass(frozen=True)
class ScopeSummaryRecord:
    """Candidate record for a future authorized-scope summary store.

    No production database is created by this module. A record always carries
    its exact scope and source anchors so a host-owned adapter can reject
    cross-scope insertion or retrieval.
    """

    scope_ref: str
    summary_id: str
    bundle_id: str
    source_fingerprint: str
    md_sha256: str
    source_refs: tuple
    created_at_ms: int
    status: str = "CANDIDATE_NOT_SOURCE"
    persistence_status: str = "CANDIDATE_INTERFACE_ONLY"

    def __post_init__(self):
        if not identifier(self.scope_ref) or not identifier(self.summary_id):
            raise ValueError("SCOPE_SUMMARY_ID_REQUIRED")
        require_hex64(self.bundle_id, "SCOPE_SUMMARY_BUNDLE_INVALID")
        require_hex64(self.source_fingerprint, "SCOPE_SUMMARY_FINGERPRINT_INVALID")
        require_hex64(self.md_sha256, "SCOPE_SUMMARY_MD_SHA256_INVALID")
        if type(self.source_refs) is not tuple or not self.source_refs:
            raise ValueError("SCOPE_SUMMARY_SOURCE_REFS_REQUIRED")
        for anchor in self.source_refs:
            if type(anchor) is not dict:
                raise ValueError("SCOPE_SUMMARY_ANCHOR_INVALID")
            for key in ("message_ref", "source_ref", "source_version",
                        "message_revision", "content_sha256"):
                if key not in anchor:
                    raise ValueError("SCOPE_SUMMARY_ANCHOR_INCOMPLETE")
            if not identifier(anchor["message_ref"]) or not identifier(anchor["source_ref"]):
                raise ValueError("SCOPE_SUMMARY_ANCHOR_ID_INVALID")
            if type(anchor["source_version"]) is not int or anchor["source_version"] < 1:
                raise ValueError("SCOPE_SUMMARY_SOURCE_VERSION_INVALID")
            if type(anchor["message_revision"]) is not int or anchor["message_revision"] < 1:
                raise ValueError("SCOPE_SUMMARY_REVISION_INVALID")
            require_hex64(anchor["content_sha256"], "SCOPE_SUMMARY_CONTENT_SHA256_INVALID")
        if type(self.created_at_ms) is not int or self.created_at_ms < 0:
            raise ValueError("SCOPE_SUMMARY_TIME_INVALID")
        if self.status != "CANDIDATE_NOT_SOURCE":
            raise ValueError("SCOPE_SUMMARY_MUST_NOT_BE_SOURCE")
        if not identifier(self.persistence_status):
            raise ValueError("SCOPE_SUMMARY_PERSISTENCE_STATUS_REQUIRED")

    def to_dict(self):
        return dict(scope_ref=self.scope_ref, summary_id=self.summary_id,
                    bundle_id=self.bundle_id,
                    source_fingerprint=self.source_fingerprint,
                    md_sha256=self.md_sha256,
                    source_refs=[dict(anchor) for anchor in self.source_refs],
                    created_at_ms=self.created_at_ms, status=self.status,
                    persistence_status=self.persistence_status)


class ScopeSummaryPersistencePort(Protocol):
    """Host-owned future persistence seam; no implementation is supplied here."""

    def put(self, *, scope_ref, record):
        ...

    def get(self, *, scope_ref, summary_id):
        ...

    def list(self, *, scope_ref):
        ...


class AuthorizedScopeSummaryPersistence:
    """Authorization wrapper around a caller-supplied scope summary port.

    This class never opens SQLite, never creates a database file and never
    offers a global (cross-scope) listing. A host adapter must implement the
    port; until then the seam is explicitly CANDIDATE, not production storage.
    """

    qualification = "INTERFACE_RESERVED_NOT_IMPLEMENTED"
    synthetic_only = False

    def __init__(self, port):
        if not all(callable(getattr(port, name, None)) for name in ("put", "get", "list")):
            raise ValueError("SCOPE_SUMMARY_PORT_REQUIRED")
        self.port = port

    @staticmethod
    def _require(authorization, subject, scope_ref):
        if not identifier(subject) or not identifier(scope_ref):
            raise ValueError("SCOPE_SUMMARY_SUBJECT_SCOPE_REQUIRED")
        if not authorization.authorize_scope(subject, scope_ref):
            raise CacheDenied("SCOPE_SUMMARY_SCOPE_DENIED")

    def put(self, authorization, *, subject, record):
        if type(record) is not ScopeSummaryRecord:
            raise ValueError("SCOPE_SUMMARY_RECORD_REQUIRED")
        self._require(authorization, subject, record.scope_ref)
        self.port.put(scope_ref=record.scope_ref, record=record)
        return record

    def get(self, authorization, *, subject, scope_ref, summary_id):
        self._require(authorization, subject, scope_ref)
        record = self.port.get(scope_ref=scope_ref, summary_id=summary_id)
        if record is None:
            return None
        if type(record) is not ScopeSummaryRecord or record.scope_ref != scope_ref:
            raise CacheDenied("SCOPE_SUMMARY_CROSS_SCOPE_LEAK")
        return record

    def list(self, authorization, *, subject, scope_ref):
        self._require(authorization, subject, scope_ref)
        records = tuple(self.port.list(scope_ref=scope_ref))
        if any(type(record) is not ScopeSummaryRecord or record.scope_ref != scope_ref
               for record in records):
            raise CacheDenied("SCOPE_SUMMARY_CROSS_SCOPE_LEAK")
        return records
