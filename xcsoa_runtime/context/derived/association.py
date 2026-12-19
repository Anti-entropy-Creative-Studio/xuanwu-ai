"""Derived semantic associations over already-authorized verified projections.

Associations never alter platform Root/Reply/Thread topology and never become a
new Raw source. Only deterministic topic labels are used in this R5 candidate.
"""
from dataclasses import dataclass

from xcsoa_runtime.context.derived.bundle import RelationCandidate
from xcsoa_runtime.context.derived.bundle import RELATION_EDGE_TYPES
from xcsoa_runtime.context.derived.util import digest_value
from xcsoa_runtime.context.derived.util import identifier


@dataclass(frozen=True)
class EvidenceGroup:
    group_id: str
    topic_key: str
    status: str
    source_fingerprint: str
    bundle_refs: tuple
    topology: tuple
    participants: tuple
    source_refs: tuple
    coverage: dict
    summary_markdown: str
    created_at_ms: int


def build_evidence_group(projections, *, topic_key, created_at_ms):
    if not identifier(topic_key):
        raise ValueError("ASSOCIATION_TOPIC_KEY_REQUIRED")
    projections = tuple(projections)
    if not projections:
        raise ValueError("AUTHORIZED_PROJECTIONS_REQUIRED")
    bundle_refs = []
    topology = []
    participants = []
    source_refs = []
    summaries = []
    observed = 0
    for projection in projections:
        bundle = projection.bundle
        if projection.cache_result.status != "HIT":
            raise ValueError("VERIFIED_CACHE_HIT_REQUIRED")
        labels = {claim["claim_value"] for claim in bundle.claims
                  if claim["claim_key"] == "semantic_topic"}
        if topic_key not in labels:
            raise ValueError("EXPLICIT_SEMANTIC_TOPIC_LABEL_REQUIRED")
        bundle_refs.append(dict(scope_ref=bundle.scope_ref,
            bundle_id=bundle.bundle_id, source_fingerprint=bundle.source_fingerprint,
            revision=max(item.revision for item in bundle.items)))
        topology.append(dict(scope_ref=bundle.scope_ref, bundle_id=bundle.bundle_id,
            thread_id=bundle.thread_id, root_message_ref=bundle.root_message_ref,
            root_state=bundle.coverage.root_state,
            messages=tuple(dict(message_ref=item.message_ref, parent_id=item.parent_id,
                root_id=item.root_id, thread_id=item.thread_id,
                source_version=item.source_version, message_revision=item.revision)
                for item in bundle.items)))
        participants.extend(dict(participant, scope_ref=bundle.scope_ref)
                            for participant in bundle.participants)
        source_refs.extend(dict(anchor, scope_ref=bundle.scope_ref)
                           for anchor in bundle.source_refs)
        summaries.append("### " + bundle.scope_ref + " / " + bundle.thread_id + "\n\n"
                         + projection.summary_brief())
        observed += bundle.coverage.observed_messages
    fingerprint = digest_value(["F0_R5_EVIDENCE_GROUP_V1", topic_key,
                                bundle_refs, topology, source_refs])
    group_id = digest_value(["F0_R5_EVIDENCE_GROUP_ID_V1", fingerprint])
    coverage = dict(observed_messages=observed,
        observed_bundles=len(bundle_refs),
        observed_scopes=len({row["scope_ref"] for row in bundle_refs}),
        source_count=len(source_refs),
        topology_changed=False, raw_source_created=False)
    summary = ("## Derived Semantic Association — NOT SOURCE OF TRUTH\n\n"
               "Topic key: `" + topic_key + "`\n\n" + "\n\n".join(summaries))
    return EvidenceGroup(group_id, topic_key, "CANDIDATE_NOT_SOURCE",
        fingerprint, tuple(bundle_refs), tuple(topology), tuple(participants),
        tuple(source_refs), coverage, summary, created_at_ms)


def filter_authorized_relations(relations, authorization, subject, audience=None):
    """Filter scoped relation metadata through the caller's current owner policy.

    Unknown objects and subclasses cannot supply their own authorization code.
    This does not validate source receipts or replace the final M03/L1 fence.
    """
    if not identifier(subject):
        return ()
    try:
        viewers = ((subject,) if audience is None else
                   (subject, audience) if type(audience) is str else
                   (subject, *tuple(audience)))
    except (TypeError, ValueError):
        return ()
    if any(not identifier(viewer) for viewer in viewers):
        return ()
    authorized = []
    for rel in relations:
        if (type(rel) is not RelationCandidate
                or not identifier(rel.source_scope)
                or not identifier(rel.target_scope)
                or not rel.evidence_refs):
            continue
        try:
            allowed = all(authorization.authorize_scope(viewer, scope) is True
                          for viewer in viewers
                          for scope in (rel.source_scope, rel.target_scope))
        except Exception:
            allowed = False
        if allowed:
            authorized.append(rel)
    return tuple(authorized)


def re_evaluate_relation_candidate(
    candidate: RelationCandidate,
    *,
    changed_versions: dict[str, int] | None = None,
    current_fingerprints: dict[str, str] | None = None,
) -> RelationCandidate:
    """Re-evaluates relation candidate. If underlying evidence changed, marks REVOKED."""
    if changed_versions:
        for ref in candidate.evidence_refs:
            if ref in changed_versions:
                return RelationCandidate(
                    source_thread_id=candidate.source_thread_id,
                    target_thread_id=candidate.target_thread_id,
                    edge_type=candidate.edge_type,
                    confidence=0.0,
                    evidence_refs=candidate.evidence_refs,
                    validity_version=candidate.validity_version + 1,
                    status="REVOKED",
                    reason="EVIDENCE_VERSION_CHANGED",
                    source_scope=candidate.source_scope,
                    target_scope=candidate.target_scope,
                )
    return candidate
