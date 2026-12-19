"""Bind derived FAST candidates to original F0 sources, never grant authority."""
from dataclasses import fields
import json

from xcsoa_runtime.context.derived.fast_evidence_port import FastEvidenceAssessment
from xcsoa_runtime.context.derived.fast_evidence_port import FastEvidenceDecision
from xcsoa_runtime.context.derived.fast_evidence_port import FastEvidenceSpec
from xcsoa_runtime.context.derived.util import canonical, digest_bytes


def assessment_from_json(value):
    """Hydrate only the original immutable DTO from its canonical stored shape."""
    row = json.loads(value)
    decisions = []
    for decision in row['decisions']:
        values = {f.name: decision[f.name] for f in fields(FastEvidenceDecision)
                  if f.name in decision}
        values['source_receipt_id'] = decision['source_anchor'].get('source_receipt_id')
        values['reasons'] = tuple(values['reasons'])
        decisions.append(FastEvidenceDecision(**values))
    values = {f.name: row[f.name] for f in fields(FastEvidenceAssessment)}
    values.update(spec=FastEvidenceSpec(**row['spec']), namespace=tuple(row['namespace']),
                  decisions=tuple(decisions))
    for name in ('relations', 'conflicts', 'missing', 'unread', 'exclusions'):
        values[name] = tuple(row[name])
    assessment = FastEvidenceAssessment(**values)
    if canonical(assessment.to_dict()) != value:
        raise ValueError('FAST_STORED_ASSESSMENT_SHAPE_MISMATCH')
    return assessment


def require_assessment_binding(assessment, bundle, *, subject=None):
    """Every decision covers the unchanged full Bundle; selection is separate."""
    if type(assessment) is not FastEvidenceAssessment:
        raise ValueError('FAST_TYPED_ASSESSMENT_REQUIRED')
    assessment.__post_init__()
    if (assessment.scope_ref != bundle.scope_ref
            or assessment.assessment_target_ref != bundle.bundle_id
            or (subject is not None and assessment.subject != subject)):
        raise ValueError('FAST_BUNDLE_BINDING_MISMATCH')
    by_ref = {item.message_ref: item for item in bundle.items}
    if {d.message_ref for d in assessment.decisions} != set(by_ref):
        raise ValueError('FAST_FULL_SOURCE_DECISIONS_REQUIRED')
    for decision in assessment.decisions:
        item = by_ref[decision.message_ref]
        stable = lambda anchor: {k:v for k,v in anchor.items() if k != 'source_receipt_id'}
        if (stable(decision.anchor()) != stable(item.anchor())
                or not item.quote_start <= decision.quote_start <= decision.quote_end <= item.quote_end
                or digest_bytes(item.text[decision.quote_start:decision.quote_end].encode('utf-8'))
                   != decision.quote_sha256):
            raise ValueError('FAST_SOURCE_OR_SPAN_BINDING_MISMATCH')
    return assessment


def selected_message_refs(assessment):
    return tuple(d.message_ref for d in assessment.decisions if d.decision == 'SELECTED')
