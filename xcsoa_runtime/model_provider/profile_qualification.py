"""Named, inactive profile evidence candidate; never runtime admission.

Pure JSON-in/JSON-out comparison of a bounded installed-artifact snapshot.
The caller owns collection/provenance of that snapshot. Matching hashes do
not attest a loaded instance, full dependencies/weights, or Native behavior.
Nothing here constructs ModelProviderConfig or calls a provider/selector.
"""
import hashlib
import json


CANDIDATE_PROFILE_ID = 'r3-sol04-122b-5bit-mlx1.14.0-on3072-inactive-v1'
ENGINE_BUILD_REFERENCE = '5bc324798e026244a9072b1a36363d668e978c7e'
_BACKEND_NAME = 'mlx-llm-mac-arm64-apple-metal-advsimd'
_MODEL_KEY = 'xuanwu-local/qwen3.5-122b-a10b-5bit'

# B's reviewed static snapshot, independently rehashed by Sol-04. The tree
# digest covers precisely the 66 named source/text/JSON files in that manifest;
# dependency_metadata covers six package METADATA files, not package payloads.
# Exact member inventories/provenance accompany the candidate handoff.
_ARTIFACT_PINS = (
    ('14-MANIFEST', '575d02c60952f00d62d58fc7f1915f531122c52f6da1913fec6792abc7713f39'),
    ('14-NOTES', 'af7888e8f29858f999b43754250b1534cb600b67deacce0c8333cbafc1886fa6'),
    ('14-NORM', 'f5821a9d850eef2868e048977b56bf5798a57d36bf2141272661a5f59725000b'),
    ('14-MOE', '863d237b23a7178a978a7fcada8bdde8a743e26c47a2da01d671796324b9ae9a'),
    ('14-CACHE', '6796115d9286e864c3a3adee51fe66651b2df4b90218d28693c50c7d8cf36fae'),
    ('engine_source_tree_sha256', 'cfc71e88c6ee571803a35fa17346f219c820ad83c7067f095803da55b13afd48'),
    ('dependency_metadata_sha256', '76b8e6e6ce7cb706b6a9e35aafeae1cb815defebb8f900f57e65f49335c3bcd0'),
)


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=False, allow_nan=False)


def _digest(value):
    return hashlib.sha256(_canonical(value).encode()).hexdigest()


def profile_candidate():
    """Fresh review descriptor, deliberately not a ModelProviderConfig.

    No activation flag or constructor opt-in is supported. Runtime qualification
    still requires a separate reviewed implementation and authorization.
    """
    return dict(
        schema='SOL04_INACTIVE_PROFILE_CANDIDATE_V1',
        profile_id=CANDIDATE_PROFILE_ID, lifecycle='INACTIVE',
        production_admitted=False, native_qualified=False,
        declared=dict(
            model_id=_MODEL_KEY, model_variant=_MODEL_KEY+'@5bit',
            proposed_instance_id='r3-sol04-qualification-122b-5bit',
            model_type='qwen3_5_moe', text_model_type='qwen3_5_moe_text',
            architecture='Qwen3_5MoeForConditionalGeneration',
            layers=48, hidden_size=3072, experts=256, active_experts=8,
            quantization=dict(bits=5, group_size=64, mode='affine'),
            backend='lmstudio-native-mlx', backend_name=_BACKEND_NAME,
            backend_version='1.14.0', app_version='0.4.28+2',
            engine_build_reference=ENGINE_BUILD_REFERENCE,
            dependency_hash=dict(_ARTIFACT_PINS)['dependency_metadata_sha256'],
            reasoning='on', max_output_tokens=3072, context_length=16384,
            parallel=1, temperature=0.3, min_free_percent=20,
            stream=True, store=False, integrations=[]),
        required_artifact_sha256=dict(_ARTIFACT_PINS),
        coverage='66 listed engine files + six dependency METADATA + selected artifacts; '
                 'full dependency/app/weight payloads NOT_VERIFIED',
        native_qualification='NOT_RUN')


def qualify_profile_candidate(candidate, *, installed_evidence):
    """Fail closed on wrong/incomplete JSON evidence; never grant execution.

    installed_evidence has schema, app_version, backend_name/version,
    engine_build_reference, artifact_sha256, and backend_selection. Selection
    must explicitly be PERSISTED_PREFERENCES, not claimed instance attestation.
    Digests are caller-collected evidence, not a substitute for trusted IO.
    The returned fingerprint binds the entire reviewed descriptor to that
    evidence. It is not a reusable admission/authorization token.
    """
    expected = profile_candidate()
    result = dict(schema='SOL04_PROFILE_EVIDENCE_RESULT_V1',
                  profile_id=CANDIDATE_PROFILE_ID, status='HOLD',
                  lifecycle='INACTIVE', production_admitted=False,
                  native_qualified=False, native_qualification='NOT_RUN',
                  observed_instance_backend=None, observed_instance_build=None,
                  instance_observation='UNKNOWN', reasons=[])
    if type(candidate) is not dict or type(installed_evidence) is not dict:
        result['reasons'] = ['EXACT_JSON_OBJECT_REQUIRED']
        return result
    try:
        candidate_json = _canonical(candidate)
        _canonical(installed_evidence)
    except (TypeError, ValueError, RecursionError):
        result['reasons'] = ['INVALID_JSON_EVIDENCE']
        return result
    if candidate_json != _canonical(expected):
        result['reasons'] = ['NAMED_INACTIVE_CANDIDATE_REQUIRED']
        return result
    required = {'schema', 'app_version', 'backend_name', 'backend_version',
                'engine_build_reference', 'artifact_sha256', 'backend_selection'}
    if set(installed_evidence) != required:
        result['reasons'] = ['INCOMPLETE_OR_UNEXPECTED_BUILD_EVIDENCE']
        return result
    declared = expected['declared']
    for key in ('app_version', 'backend_name', 'backend_version', 'engine_build_reference'):
        if type(installed_evidence[key]) is not str or installed_evidence[key] != declared[key]:
            result['reasons'].append('BUILD_IDENTITY_MISMATCH:'+key)
    if installed_evidence['schema'] != 'SOL04_INSTALLED_ARTIFACT_EVIDENCE_V1':
        result['reasons'].append('BUILD_EVIDENCE_SCHEMA')
    pins = installed_evidence['artifact_sha256']
    if type(pins) is not dict or _canonical(pins) != _canonical(dict(_ARTIFACT_PINS)):
        result['reasons'].append('ARTIFACT_SET_OR_HASH_MISMATCH')
    selection = dict(name=_BACKEND_NAME, version='1.14.0',
                     evidence_kind='PERSISTED_PREFERENCES')
    if _canonical(installed_evidence['backend_selection']) != _canonical(selection):
        result['reasons'].append('BACKEND_SELECTION_UNVERIFIED_OR_DRIFT')
    if not result['reasons']:
        result.update(status='PASS_SCOPED',
                      qualification_scope='STATIC_ARTIFACT_MATCH_ONLY',
                      candidate_fingerprint=_digest(expected),
                      installed_evidence_sha256=_digest(installed_evidence))
    return result
