"""Measurement helpers for the opt-in Phase 1 experiment, never a runtime gate.

Fixture scores and actual model measurements deliberately have separate fields.
Byte lengths, elapsed fixture time and process memory never become token or KV
measurements. This module neither changes a Work nor calls a provider or sender.
"""
import copy
import json
import math


ARMS = ('C0', 'C1', 'C2', 'C3')
FIXTURE = 'FIXTURE_ONLY_MODEL_AND_SDK_DOUBLE'
MODEL = 'OBSERVED_LOCAL_MODEL_SDK_DOUBLE'


def _json_bytes(value):
    return len(json.dumps(value, ensure_ascii=False, sort_keys=True,
                          separators=(',', ':'), allow_nan=False).encode('utf-8'))


def _rate(numerator, denominator):
    return dict(numerator=numerator, denominator=denominator,
                rate=numerator / denominator if denominator else None)


def _observed_number(value):
    return type(value) in (int, float) and value >= 0 and math.isfinite(value)


def score_fixture(*, answer, required_terms=(), forbidden_terms=(),
                  required_evidence=(), cited_evidence=(), sent_evidence=(),
                  constraints=(), call_constraints=(), state='UNKNOWN',
                  answerable=True):
    """Transparent content checks, not a model-quality or pedagogical Oracle.

    Evidence units must be obtained from actual visible document bodies, not
    catalog/Index metadata. The caller records its extraction rule alongside the
    raw provider inputs so a reviewer can independently check the denominator.
    """
    text = answer.casefold() if type(answer) is str else ''
    required = set(required_evidence)
    cited = set(cited_evidence)
    sent = list(sent_evidence)
    obligations = tuple(constraints)
    visible = list(call_constraints)
    term_checks = [term.casefold() in text for term in required_terms]
    forbidden = [term for term in forbidden_terms if term.casefold() in text]
    retained = sum(sum(item in row for item in obligations) for row in visible)
    return dict(
        scoring_scope='FIXTURE_CONTENT_CHECKS_NOT_MODEL_OR_PEDAGOGICAL_VALIDATION',
        required_term_checks=term_checks, forbidden_matches=forbidden,
        final_content_check=(state == 'DONE' and all(term_checks) and not forbidden),
        key_evidence_recall=_rate(len(required & cited), len(required)),
        context_precision=_rate(sum(unit in required for unit in sent), len(sent)),
        context_precision_unit='ACTUAL_VISIBLE_STUDYEVIDENCE_DOCUMENT_BODIES_ONLY',
        constraint_retention=_rate(retained, len(obligations) * len(visible)),
        constraint_retention_scope='EXACT_HOST_TASK_ANCHOR_STRINGS_NOT_MODEL_COMPLIANCE',
        unsupported_citations=sorted(cited - set(sent)),
        false_hold=(bool(answerable) and state == 'HOLD'),
        error_propagation=None,
        error_propagation_status='REQUIRES_EXPLICIT_INJECTED_ERROR_ORACLE',
    )


def observed_usage(samples):
    """Return measurements only when all calls supplied actual backend usage."""
    samples = list(samples)
    keys = ('input_tokens', 'output_tokens')
    result = {}
    for key in keys:
        values = [s.get(key) for s in samples]
        valid = bool(samples) and all(s.get('basis') == 'BACKEND_OBSERVED'
            and type(v) is int and v >= 0 for s, v in zip(samples, values))
        result[key] = sum(values) if valid else None
        result[key + '_status'] = 'BACKEND_OBSERVED' if valid else 'NOT_OBSERVABLE'
    kv = [s.get('kv_peak_bytes') for s in samples]
    valid_kv = bool(samples) and all(s.get('basis') == 'BACKEND_OBSERVED'
        and _observed_number(v) for s, v in zip(samples, kv))
    result['kv_peak_bytes'] = max(kv) if valid_kv else None
    result['kv_peak_status'] = 'BACKEND_OBSERVED' if valid_kv else 'NOT_OBSERVABLE'
    return result


def build_report(*, case_id, arm, evidence_class, state, work_ids,
                 controller_model_calls, provider_inputs, fixture_scores,
                 host_elapsed_seconds, usage_samples=(), model_score=None):
    if arm not in ARMS or evidence_class not in (FIXTURE, MODEL):
        raise ValueError('EXPLICIT_ARM_AND_EVIDENCE_CLASS_REQUIRED')
    if type(controller_model_calls) is not int or controller_model_calls < 0:
        raise ValueError('ORIGINAL_CONTROLLER_CALL_COUNT_REQUIRED')
    if not _observed_number(host_elapsed_seconds):
        raise ValueError('OBSERVED_HOST_ELAPSED_TIME_REQUIRED')
    inputs = copy.deepcopy(list(provider_inputs))
    samples = list(usage_samples)
    usage_complete = bool(inputs) and len(samples) == len(inputs)
    measured = observed_usage(samples if usage_complete else ())
    if evidence_class == FIXTURE:
        # A double can imitate fields but cannot supply model measurements.
        measured = observed_usage(())
        model_score = None
    ids = sorted(set(work_ids))
    return dict(
        schema='PHASE1_ADAPTIVE_MEASUREMENTS_V1', case_id=case_id, arm=arm,
        evidence_class=evidence_class, state=state, work_ids=ids,
        one_work_confirmed=len(ids) == 1,
        controller_model_calls=controller_model_calls,
        backend_generate_calls=len(inputs),
        call_accounting_matches=controller_model_calls == len(inputs),
        usage_samples_count=len(samples),
        usage_coverage_complete=(usage_complete and evidence_class == MODEL),
        provider_input_bytes=[_json_bytes(x) for x in inputs],
        total_provider_input_bytes=sum(_json_bytes(x) for x in inputs),
        host_mechanism_elapsed_seconds=host_elapsed_seconds,
        end_to_end_model_latency_seconds=(host_elapsed_seconds
            if evidence_class == MODEL else None),
        end_to_end_model_latency_status=('OBSERVED' if evidence_class == MODEL
            else 'NOT_APPLICABLE_FIXTURE_ONLY'),
        usage=measured, fixture_only_scores=copy.deepcopy(fixture_scores),
        local_model_quality_scores=copy.deepcopy(model_score),
        local_model_quality_status=('SEPARATE_ORACLE_REQUIRED' if evidence_class == MODEL
            else 'NOT_APPLICABLE_FIXTURE_ONLY'),
        superiority_claim='NOT_ESTABLISHED',
    )
