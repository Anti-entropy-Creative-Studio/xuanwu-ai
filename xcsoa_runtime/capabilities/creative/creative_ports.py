"""Stateless consumers over host-authorized original evidence revisions.

No L4 store, promotion, invitation, provider, tool installation or sender lives
here. The host must bind original source authorization (including member,
scope, provenance and audience) and deterministic acquisition verification.
These Python ports are not registered or enabled by importing this module.
"""
from copy import deepcopy
import math
import re

from xcsoa_runtime.workspace.storage import digest


WINDOW_MS = 14 * 24 * 60 * 60 * 1000
DISCOVERY_PROFILE = 'core-skill-5-independent-works-14-days-v1'
_REF_FIELDS = {'object_type', 'object_id', 'revision_kind', 'revision', 'content_hash'}
_WORKFLOW_FIELDS = {
    'observation_id', 'work_instance_id', 'goal', 'input_kind', 'output_kind',
    'step_signature', 'tool_refs', 'method_refs', 'constraints', 'outcome',
    'source_refs', 'observed_at', 'scope_ref', 'derived_from', 'extractor_version',
    'retention_policy_ref', 'visibility_rule_ref',
}
_WORKFLOW_IDENTITY = (
    'goal', 'input_kind', 'output_kind', 'step_signature',
    'tool_refs', 'method_refs', 'constraints',
)
_OUTCOMES = ('SUCCESS', 'PARTIAL', 'FAILED', 'UNKNOWN')
_COUNT_METRICS = frozenset({'object_count', 'vertex_count', 'face_count', 'note_count'})
_MEASURED_UNITS = {'duration_ms': 'ms', 'mean_spacing': 'scene_unit',
                   'density': 'per_scene_unit', 'dominant_direction_degrees': 'degrees'}


class CreativePortError(ValueError):
    """Stable codes only; private source values never enter error messages."""


def _require(condition, code):
    if not condition:
        raise CreativePortError(code)


def _token(value):
    return type(value) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,127}', value) is not None


def _reference(ref, object_types=None):
    _require(type(ref) is dict and set(ref) == _REF_FIELDS, 'EXACT_REVISION_REF_REQUIRED')
    _require(_token(ref['object_type']) and _token(ref['object_id']), 'REVISION_ID_INVALID')
    if object_types is not None:
        _require(ref['object_type'] in object_types, 'SOURCE_TYPE_MISMATCH')
    kind, revision = ref['revision_kind'], ref['revision']
    _require((kind == 'RECORD_INTEGER' and type(revision) is int and revision >= 1)
             or (kind == 'DEFINITION_VERSION' and type(revision) is str and 1 <= len(revision) <= 128),
             'EXACT_REVISION_KIND_REQUIRED')
    _require(type(ref['content_hash']) is str
             and re.fullmatch('[0-9a-f]{64}', ref['content_hash']) is not None,
             'SOURCE_HASH_REQUIRED')


def _references(refs, object_types=None, *, allow_empty=False):
    # Native SkillPotential.observation_refs is bounded at 128.
    _require(type(refs) is list and (allow_empty or bool(refs)) and len(refs) <= 128,
             'REVISION_REFS_REQUIRED')
    result = {}
    for ref in refs:
        _reference(ref, object_types)
        key = (ref['object_type'], ref['object_id'])
        _require(key not in result or result[key] == ref, 'MIXED_SOURCE_REVISIONS')
        result[key] = deepcopy(ref)
    return [result[key] for key in sorted(result)]


def workflow_fingerprint(observation):
    """Exact grouping only; similarity or repeated habit is not validation."""
    _require(type(observation) is dict and set(observation) == _WORKFLOW_FIELDS,
             'WORKFLOW_CONTRACT_REQUIRED')
    for field in ('observation_id', 'work_instance_id', 'scope_ref',
                  'retention_policy_ref', 'visibility_rule_ref'):
        _require(_token(observation[field]), 'WORKFLOW_ID_INVALID')
    for field in ('goal', 'input_kind', 'output_kind', 'step_signature', 'extractor_version'):
        _require(type(observation[field]) is str and bool(observation[field].strip()),
                 'WORKFLOW_TEXT_REQUIRED')
    for field in ('tool_refs', 'method_refs', 'source_refs'):
        _require(type(observation[field]) is list and all(_token(x) for x in observation[field]),
                 'WORKFLOW_SOURCE_REFS_INVALID')
    _require(bool(observation['source_refs']), 'WORKFLOW_PROVENANCE_REQUIRED')
    _require(type(observation['constraints']) is list
             and all(type(x) is str for x in observation['constraints']), 'WORKFLOW_CONSTRAINTS_INVALID')
    _require(observation['outcome'] in _OUTCOMES, 'WORKFLOW_OUTCOME_INVALID')
    _require(type(observation['observed_at']) is int and observation['observed_at'] >= 0,
             'UTC_EPOCH_MS_REQUIRED')
    _references(observation['derived_from'])
    return digest({key: observation[key] for key in _WORKFLOW_IDENTITY})


class CreativeEvidenceConsumer:
    """Host-only source consumer, with no default authority or source reader.

    authorize_revision(ctx, ref, member_ref, phase) must consult the original
    source/governance owners for the exact revision and its underlying sources.
    phase is 'read' or 'disclose'; literal True is required. read_revision must
    resolve that exact revision, not latest or a path provided by a model.

    verify_structure(ctx, ref) must attest deterministic acquisition from the
    registered exporter/measurement handler, not a label in source/model text.
    None leaves deterministic structure consumption unavailable.
    """
    def __init__(self, *, read_revision, authorize_revision, verify_structure=None):
        _require(callable(read_revision) and callable(authorize_revision), 'ORIGINAL_HOST_PORTS_REQUIRED')
        _require(verify_structure is None or callable(verify_structure), 'ACQUISITION_PORT_INVALID')
        self.read_revision = read_revision
        self.authorize_revision = authorize_revision
        self.verify_structure = verify_structure

    def _read(self, ctx, ref, member_ref, phase):
        try:
            allowed = self.authorize_revision(ctx, deepcopy(ref), member_ref, phase)
        except Exception:
            raise CreativePortError('SOURCE_AUTHORIZATION_UNAVAILABLE') from None
        _require(allowed is True, 'SOURCE_NOT_AUTHORIZED')
        try:
            value = deepcopy(self.read_revision(ctx, deepcopy(ref)))
            actual = digest(value)
        except Exception:
            raise CreativePortError('SOURCE_READ_UNAVAILABLE') from None
        _require(actual == ref['content_hash'], 'SOURCE_REVISION_CHANGED')
        return value

    def _refresh(self, ctx, refs, member_ref):
        # Final consumer/Outbox must still revalidate at actual disclosure.
        for ref in refs:
            self._read(ctx, ref, member_ref, 'disclose')

    def _verify_structure(self, ctx, ref):
        try:
            verified = self.verify_structure(ctx, deepcopy(ref)) if self.verify_structure else False
        except Exception:
            raise CreativePortError('ACQUISITION_VERIFICATION_UNAVAILABLE') from None
        _require(verified is True, 'DETERMINISTIC_ACQUISITION_NOT_VERIFIED')

    def discover(self, ctx, *, member_ref, observation_refs, workflow_signature, now_ms):
        _require(_token(member_ref), 'MEMBER_REF_REQUIRED')
        _require(type(now_ms) is int and now_ms >= 0, 'UTC_EPOCH_MS_REQUIRED')
        _require(type(workflow_signature) is str
                 and re.fullmatch('[0-9a-f]{64}', workflow_signature) is not None,
                 'WORKFLOW_SIGNATURE_REQUIRED')
        refs = _references(observation_refs, {'WORKFLOW_OBSERVATION'}, allow_empty=True)
        start = max(0, now_ms - WINDOW_MS)
        selected = []
        outcomes = {}
        for ref in refs:
            row = self._read(ctx, ref, member_ref, 'read')
            signature = workflow_fingerprint(row)
            _require(row['observation_id'] == ref['object_id'], 'OBSERVATION_ID_MISMATCH')
            if signature != workflow_signature or not start <= row['observed_at'] <= now_ms:
                continue
            selected.append(ref)
            # Preserve mixed and failed observations; one work counts once.
            outcomes.setdefault(row['work_instance_id'], set()).add(row['outcome'])
        potential = None
        if len(outcomes) >= 5:
            identity = [member_ref, workflow_signature, selected, start, now_ms]
            potential = dict(potential_id='potential-' + digest(identity)[:32],
                member_ref=member_ref, observation_refs=selected,
                distinct_work_count=len(outcomes), window_start=start, window_end=now_ms,
                criterion_profile_ref=DISCOVERY_PROFILE, invitation_status='NOT_INVITED',
                candidate_skill_ref=None, version=1)
        self._refresh(ctx, refs, member_ref)
        return dict(status='SKILL_POTENTIAL' if potential else 'NO_POTENTIAL', potential=potential,
            evidence_summary=dict(distinct_work_count=len(outcomes),
                outcomes_by_work={key: sorted(value) for key, value in sorted(outcomes.items())},
                coverage='SUPPLIED_AUTHORIZED_REVISIONS_ONLY'),
            quality='NOT_EVALUATED', authoring='AUTHOR_CONSENT_REQUIRED',
            activation='NOT_REQUESTED', external_effect='NONE', source_refs=refs)

    def critique(self, ctx, *, member_ref, structure_refs, commentary):
        _require(_token(member_ref), 'MEMBER_REF_REQUIRED')
        _require(type(commentary) is dict
                 and set(commentary) == {'observation', 'analysis', 'interpretation', 'critique'}
                 and all(type(x) is str for x in commentary.values()), 'CRITIQUE_COMMENTARY_CONTRACT')
        commentary = deepcopy(commentary)
        refs = _references(structure_refs, {'ARTIFACT', 'PERCEPTION_OBSERVATION'}, allow_empty=True)
        facts = []
        for ref in refs:
            row = self._read(ctx, ref, member_ref, 'read')
            self._verify_structure(ctx, ref)
            _require(type(row) is dict and set(row) == {'schema', 'measurements', 'source_refs'}
                     and row['schema'] == 'CREATIVE_STRUCTURE_EVIDENCE_V1', 'STRUCTURE_CONTRACT_REQUIRED')
            _references(row['source_refs'])
            _require(type(row['measurements']) is list and bool(row['measurements']),
                     'MEASUREMENTS_REQUIRED')
            seen = set()
            for measurement in row['measurements']:
                _require(type(measurement) is dict and set(measurement) == {'metric', 'value', 'unit'},
                         'MEASUREMENT_CONTRACT_REQUIRED')
                name, value, unit = (measurement[k] for k in ('metric', 'value', 'unit'))
                _require(type(name) is str and name not in seen, 'MEASUREMENT_KEY_INVALID')
                seen.add(name)
                if name in _COUNT_METRICS:
                    valid = type(value) is int and value >= 0 and unit == 'count'
                else:
                    valid = (name in _MEASURED_UNITS and unit == _MEASURED_UNITS.get(name)
                             and (type(value) is int or (type(value) is float and math.isfinite(value)))
                             and value >= 0)
                _require(valid, 'UNSUPPORTED_STRUCTURAL_MEASUREMENT')
                facts.append(dict(measurement=deepcopy(measurement), evidence_ref=deepcopy(ref),
                    qualification='DETERMINISTIC_SOURCE_VALUE_NOT_AESTHETIC_QUALITY'))
        self._refresh(ctx, refs, member_ref)
        for ref in refs:
            self._verify_structure(ctx, ref)
        # Commentary is always a proposal, even when it cites measured facts.
        return dict(schema='CREATIVE_CRITIQUE_VIEW_V1',
            status='STRUCTURE_AND_COMMENTARY' if refs else 'LIMITED_NO_STRUCTURAL_EVIDENCE',
            stages=[dict(stage='Evidence', refs=refs),
                    dict(stage='Observation', structural_facts=facts,
                         model_observation=commentary['observation'], model_status='UNVERIFIED_PROPOSAL'),
                    dict(stage='Analysis', text=commentary['analysis'], status='MODEL_PROPOSAL'),
                    dict(stage='Interpretation', text=commentary['interpretation'], status='SUBJECTIVE_PROPOSAL'),
                    dict(stage='Critique', text=commentary['critique'], status='HUMAN_JUDGMENT_REQUIRED')],
            creative_quality='NOT_EVALUATED', human_review='REQUIRED',
            activation='NOT_REQUESTED', external_effect='NONE')
