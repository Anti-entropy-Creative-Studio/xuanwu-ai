"""Primary registry of host-bound capabilities and their effect contracts.

No default fixture tools, permission store, state store, service or model choice.
Old fixture catalog/production activation flags are not changed by this module.
"""
import ast
import copy
import inspect
import json
import hashlib
import re
import uuid
from contextlib import contextmanager
from itertools import chain
from collections import defaultdict
from dataclasses import dataclass, field
from types import MappingProxyType

from xcsoa_runtime.auth import AccessDenied
from xcsoa_runtime.workspace import capability_bridge as bridge
from xcsoa_runtime.workspace.capabilities import ReadExecutor
from xcsoa_runtime.errors import ProtocolError
from xcsoa_runtime.workspace.storage import canonical
from xcsoa_runtime.workspace.storage import digest


def _token(value):
    return type(value) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,127}', value) is not None


@dataclass(frozen=True)
class RegisteredRead:
    tool_key: str
    tool_ref: str
    description: str
    argument_contract: object
    input_type: str
    output_type: str
    handler: object
    authorize: object
    dependencies: tuple
    definition_version: int
    handler_version: int
    argument_enums: object = None
    result_contract: object = None
    result_validator: object = None
    validator_version: int = 1
    descriptor_version: str | None = None
    effect: str = 'READ'
    argument_one_of: tuple = ()
    input_aliases: tuple = ()
    output_aliases: tuple = ()


_RESULT_TYPES = frozenset(('TextSnapshot', 'StructureReport', 'MessageRefs', 'CodeLocators',
    'MessageSnapshot', 'TutorContext', 'TutorFeedback', 'F0DerivedEvidenceBundleProjection',
    'F0RawExpansionResult', 'WorkMap', 'WorkMemoryEdition'))
_CUSTOM_RESULT_TYPES: set[str] = set()


def register_result_type(output_type: str) -> str:
    """ERR-05: Allow business/external plugins to register custom result contracts without editing core."""
    clean = str(output_type or '').strip()
    if not clean:
        raise ValueError('RESULT_TYPE_NAME_REQUIRED')
    _CUSTOM_RESULT_TYPES.add(clean)
    return clean


def registered_result_types() -> frozenset[str]:
    return _RESULT_TYPES | frozenset(_CUSTOM_RESULT_TYPES)


def validate_registered_result(ctx, arguments, work, payload, output_type):
    """Finite result contracts. Domain outcomes never assert business completion.

    This validates the exact value that will be published, after any explicit
    port conversion. Source qualification remains with the original Source.
    """
    if type(payload) is not dict or type(payload.get('status')) is not str:
        raise ValueError('RESULT_CONTRACT_PAYLOAD')
    status = payload['status']
    clean={k:v for k,v in payload.items() if k!='_tessera_view'}
    if clean == dict(status='PERMISSION_DENIED', reason='source or subject not authorized', coverage='withheld'):
        return dict(domain_outcome=status, dependency_eligible=False)
    if output_type not in _RESULT_TYPES and output_type not in _CUSTOM_RESULT_TYPES:
        raise ValueError('RESULT_CONTRACT_UNKNOWN')
    if output_type in _CUSTOM_RESULT_TYPES and output_type not in _RESULT_TYPES:
        return dict(domain_outcome=status, dependency_eligible=status in ('FOUND', 'SUCCESS', 'OK'))
    if output_type == 'F0DerivedEvidenceBundleProjection':
        from xcsoa_runtime.context.derived.retrieval_owner_port import validate_r03_raw_result
        # Both original SUMMARY ports publish this identical projection. Reuse
        # its pure finite shape reader; the final payload/hash is never altered.
        if status=='FOUND':
            if payload.get('derived',{}).get('bundle_id')!=arguments.get('bundle_id'):
                raise ValueError('RESULT_SUMMARY_OBJECT_MISMATCH')
            normalized=dict(payload,mode='SUMMARY')
        else:
            if (payload.get('output_type')!='F0DerivedEvidenceBundleUnavailable'
                    or payload.get('bundle_id')!=arguments.get('bundle_id')):
                raise ValueError('RESULT_SUMMARY_OBJECT_MISMATCH')
            normalized=dict(payload,mode='SUMMARY',output_type='F0ExpandedEvidenceResult')
        return validate_r03_raw_result(ctx,arguments,work,normalized,'F0ExpandedEvidenceResult')
    if output_type == 'F0RawExpansionResult':
        from xcsoa_runtime.context.derived.retrieval_owner_port import _result_common,_exact_message_identity
        from xcsoa_runtime.context.derived.service import validate_retrieval_outcome
        _result_common(payload)
        outcome=validate_retrieval_outcome(payload.get('retrieval_outcome'))
        messages=payload.get('messages');receipts=payload.get('source_receipts')
        if (payload.get('output_type')!=output_type or payload.get('thread_id')!=arguments.get('thread_id')
                or outcome['status']!=('FOUND' if status=='SUCCESS' else status)
                or payload.get('reason')!=outcome['safe_reason'] or type(messages) is not list
                or type(receipts) is not list or len(receipts)!=len(messages)
                or type(payload['_dependencies']) is not list or len(payload['_dependencies'])!=len(messages)
                or any(type(r) is not dict or not r for r in receipts)
                or status=='SUCCESS' and not messages
                or messages and (status not in ('SUCCESS','INCOMPLETE') or
                    payload.get('bundle_id')!=arguments.get('bundle_id'))
                or not messages and payload.get('bundle_id') not in (None,arguments.get('bundle_id'))):
            raise ValueError('RESULT_RAW_CONTRACT')
        for message,dependency in zip(messages,payload['_dependencies']):
            identity=_exact_message_identity(message)
            if (message['thread_id']!=arguments.get('thread_id') or type(dependency) is not dict
                    or any(dependency.get(k)!=v for k,v in identity.items() if k!='thread_id')):
                raise ValueError('RESULT_RAW_SOURCE_MISMATCH')
        return dict(domain_outcome=status,dependency_eligible=bool(messages))
    if status not in ('FOUND', 'NOT_FOUND', 'NO_MATCH', 'SYNTAX_ERROR', 'INCOMPLETE',
                       'UNAVAILABLE', 'AMBIGUOUS', 'PERMISSION_DENIED'):
        raise ValueError('RESULT_CONTRACT_STATUS')
    if output_type == 'WorkMap':
        if (payload.get('work_id') != work['id'] or type(payload.get('text')) is not str
                or not (status == 'FOUND' and payload['text'] and type(payload.get('plan_ref')) is dict
                        or status == 'NOT_FOUND' and payload['text'] == '' and payload.get('plan_ref') is None)):
            raise ValueError('RESULT_WORK_MAP_CONTRACT')
    elif output_type == 'WorkMemoryEdition':
        if (status != 'FOUND' or payload.get('work_id') != work['id']
                or payload.get('name') != arguments['name'] or payload.get('version') != arguments['version']
                or type(payload.get('body')) is not str or type(payload.get('requires')) is not list):
            raise ValueError('RESULT_WORK_MEMORY_CONTRACT')
    elif output_type == 'TextSnapshot':
        if (status != 'FOUND' or type(payload.get('text')) is not str
                or payload.get('artifact_ref') != arguments.get('artifact_ref')
                or payload.get('sha256') != hashlib.sha256(payload['text'].encode()).hexdigest()):
            raise ValueError('RESULT_TEXT_SNAPSHOT_CONTRACT')
    elif output_type == 'StructureReport':
        if payload.get('program_executed') is not False:
            raise ValueError('RESULT_AST_EXECUTION_CONTRACT')
        if status == 'FOUND':
            if (payload.get('syntax_valid') is not True or type(payload.get('functions')) is not list
                    or any(type(x) is not str for x in payload['functions'])
                    or type(payload.get('loops')) is not int or payload['loops'] < 0):
                raise ValueError('RESULT_AST_CONTRACT')
        elif status == 'SYNTAX_ERROR':
            if type(payload.get('line')) is not int or type(payload.get('message')) is not str:
                raise ValueError('RESULT_AST_CONTRACT')
        else: raise ValueError('RESULT_AST_CONTRACT')
    elif output_type in ('MessageRefs', 'CodeLocators'):
        if type(payload.get('rows')) is not list or status not in ('FOUND', 'NOT_FOUND', 'NO_MATCH'):
            raise ValueError('RESULT_LOCATOR_CONTRACT')
        if payload.get('source_ref') != arguments.get('source_ref'):
            raise ValueError('RESULT_SOURCE_OBJECT_MISMATCH')
        if any(type(x) is not dict or type(x.get('message_ref', x.get('artifact_ref'))) is not str
               for x in payload['rows']): raise ValueError('RESULT_LOCATOR_CONTRACT')
    elif output_type == 'MessageSnapshot':
        message = payload.get('message')
        if (status != 'FOUND' or type(message) is not dict
                or message.get('message_ref') != arguments.get('message_ref')
                or type(message.get('content')) is not str):
            raise ValueError('RESULT_MESSAGE_CONTRACT')
    elif output_type == 'TutorContext':
        value = payload.get('context')
        if (status != 'FOUND' or type(value) is not dict or value.get('schema') != 'TUTOR_CONTEXT_V1'
                or value.get('material_ref') != arguments.get('material_ref')
                or value.get('work_id') != work['id'] or value.get('member_id') != ctx.member_id
                or value.get('lesson_ref') != arguments.get('lesson_ref')
                or value.get('material_sha256') != arguments.get('material_sha256')
                or type(payload.get('tutor_context_ref')) is not dict):
            raise ValueError('RESULT_TUTOR_CONTEXT_CONTRACT')
    elif output_type == 'TutorFeedback':
        value = payload.get('observation')
        if (status != 'FOUND' or type(value) is not dict
                or value.get('schema') != 'TUTOR_FEEDBACK_OBSERVATION_V1'
                or type(value.get('context_ref')) is not dict
                or value['context_ref'].get('ref') != arguments.get('context_ref')
                or value.get('work_id') != work['id'] or value.get('member_id') != ctx.member_id
                or type(value.get('feedback_source')) is not dict
                or value['feedback_source'].get('message_ref') != arguments.get('message_ref')
                or type(value.get('grade')) is not dict
                or value['grade'].get('correctness') not in ('CORRECT','INCORRECT','UNDETERMINED')):
            raise ValueError('RESULT_TUTOR_FEEDBACK_CONTRACT')
        # INCORRECT is a valid teaching observation; correctness is not success.
        status = value['grade']['correctness']
    else:
        raise ValueError('RESULT_CONTRACT_UNKNOWN')
    if output_type in ('TutorContext','TutorFeedback'):
        ref=payload.get('tutor_context_ref' if output_type=='TutorContext' else 'tutor_feedback_ref')
        expected_sha=digest(value)
        if (type(ref) is not dict or ref.get('sha256')!=expected_sha
                or ref.get('ref')!='p4_tutor/'+expected_sha+'.json'
                or any(ref.get(k)!=value.get(k) for k in ('work_id','member_id','input_revision','lesson_ref'))):
            raise ValueError('RESULT_TUTOR_ARTIFACT_BINDING')
    return dict(domain_outcome=status, dependency_eligible=payload['status'] in ('FOUND', 'SYNTAX_ERROR'))


@dataclass(frozen=True)
class LiveMethod:
    """Host-selected symbol address, re-resolved before every binding check."""
    owner: object
    name: str
    _registered: object = field(init=False, repr=False, compare=False)

    def __post_init__(self):
        object.__setattr__(self, '_registered', self._method())

    def _method(self):
        if type(self.name) is not str or re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', self.name) is None:
            raise ValueError('RUNTIME_METHOD_ADDRESS')
        method = getattr(self.owner, self.name, None)
        if not inspect.ismethod(method) and not inspect.isfunction(method):
            raise ValueError('RUNTIME_METHOD_UNAVAILABLE')
        return method

    def resolve(self):
        method = self._method()
        registered = self._registered
        if (getattr(method, '__self__', None) is not getattr(registered, '__self__', None)
                or getattr(method, '__func__', method) is not getattr(registered, '__func__', registered)):
            raise ValueError('TOOL_BINDING_DRIFT')
        return method


def _live(value):
    if type(value) is LiveMethod:
        return value
    if inspect.ismethod(value):
        return LiveMethod(value.__self__, value.__func__.__name__)
    if inspect.isfunction(value):
        return value
    raise ValueError('RUNTIME_CALLABLE_REQUIRED')


def _resolve(value):
    return value.resolve() if type(value) is LiveMethod else value


def _candidate_fingerprint(descriptor):
    """Integrity metadata only; never a parameter Schema or invocation grant."""
    return digest({k:descriptor[k] for k in ('tool_ref','registry_ref','registry_version',
        'definition_sha256','schema_sha256','handler_identity')})


def _light_projection(definition):
    return {k: v for k, v in definition.items() if k not in ('argument_contract', 'argument_enums', 'argument_one_of')}


class RuntimeToolRegistry:
    def register_result_type(self, output_type: str, **_: object) -> str:
        return register_result_type(output_type)

    def registered_result_types(self) -> frozenset[str]:
        return registered_result_types()

    def __init__(self, registry_ref, *, version=1, semantic_discovery=False):
        if not _token(registry_ref) or type(version) is not int or version < 1:
            raise ValueError('REGISTRY_IDENTITY')
        self.semantic_discovery = semantic_discovery
        self.registry_ref = registry_ref
        self.version = version
        self._by_ref = {}; self._by_key = {}; self.frozen = False
        self._confirmed_effects = {}
        self._dual_track_adapters = {}
        self._isolated_tool_refs = set()

    def register_confirmed_effect(self, ref, handler, authorize):
        """Host-only writes use the primary registry without appearing in model READ discovery."""
        if self.frozen or not _token(ref) or ref in self._confirmed_effects or ref in self._by_ref:
            raise ValueError('INVALID_CONFIRMED_EFFECT_REGISTRATION')
        self._confirmed_effects[ref] = (_live(handler), _live(authorize))

    def invoke_confirmed_effect(self, ref, ctx, task_ref, *, work_id):
        from xcsoa_runtime.auth import require_user_outbound
        require_user_outbound()
        if not self.frozen or ref not in self._confirmed_effects:
            raise PermissionError('CONFIRMED_EFFECT_UNAVAILABLE')
        handler, authorize = self._confirmed_effects[ref]
        grant = _resolve(authorize)(ctx, task_ref)
        return _resolve(handler)(ctx, task_ref, grant, work_id=work_id)

    def register_read(self, **definition):
        return self._register(effect='READ', **definition)

    def register_temporary_execution(self, **definition):
        return self._register(effect='TEMPORARY_EXECUTION', **definition)

    def register_isolated_read(self, *, plugin_id: str = 'external', **definition):
        """Register an external bulkhead-isolated read-only tool without bypassing host binding."""
        del plugin_id
        ref = self._register(effect='READ', **definition)
        self._isolated_tool_refs.add(ref)
        return ref

    def is_isolated_read(self, tool_ref: str) -> bool:
        return tool_ref in self._isolated_tool_refs

    def _register(self, *, effect, tool_key, tool_ref, description, argument_contract,
            input_type, output_type, handler, authorize, dependencies,
            definition_version=1, handler_version=1,argument_enums=None,
            result_contract=None, result_validator=None, validator_version=1, descriptor_version=None,
            argument_one_of=(), input_aliases=(), output_aliases=()):
        if self.frozen:
            raise ValueError('REGISTRY_FROZEN')
        if (not all(_token(x) for x in (tool_key, tool_ref, input_type, output_type)) or
                type(description) is not str or not 1 <= len(description) <= 1500 or
                type(argument_contract) is not dict or len(argument_contract) > 16 or
                not all(_token(k) and type(v) is str for k, v in argument_contract.items()) or
                any(type(v) is not int or v < 1 for v in (definition_version, handler_version))):
            raise ValueError('REGISTRY_DEFINITION')
        for aliases in (input_aliases, output_aliases):
            if (type(aliases) not in (tuple, list) or len(aliases) > 16
                    or any(type(alias) is not str or not 1 <= len(alias) <= 128 for alias in aliases)):
                raise ValueError('REGISTRY_TYPE_ALIASES')
        if argument_one_of and (descriptor_version != 'v4' or type(argument_one_of) not in (tuple, list)):
            raise ValueError('REGISTRY_ARGUMENT_ONE_OF')
        if descriptor_version == 'v3':
            bridge.typed_parameter_schema(argument_contract)
        elif descriptor_version == 'v4':
            bridge._optional_parameter_schema(argument_contract, argument_one_of)
        elif descriptor_version is not None:
            raise ValueError('REGISTRY_DESCRIPTOR_VERSION')
        if argument_enums is not None and (type(argument_enums) is not dict
                or not set(argument_enums)<=set(argument_contract)
                or descriptor_version in ('v3', 'v4') and any(argument_contract[k].removesuffix('?') != 'str' for k in argument_enums)
                or any(type(v) not in (tuple,list) or not 1<=len(v)<=32
                    or any(type(x) is not str or not 1<=len(x)<=128 for x in v)
                    or len(set(v))!=len(v) for v in argument_enums.values())):
            raise ValueError('REGISTRY_ARGUMENT_ENUM_CONTRACT')
        if (not inspect.ismethod(_resolve(handler)) or
                not inspect.ismethod(_resolve(authorize)) or not dependencies):
            raise ValueError('ACTUAL_HOST_PORT_METHODS_REQUIRED')
        if tool_ref in self._by_ref or tool_ref in self._confirmed_effects or tool_key in self._by_key:
            raise ValueError('DUPLICATE_RUNTIME_TOOL')
        if result_contract is None and result_validator is None and output_type in _RESULT_TYPES:
            result_contract = dict(contract_id='runtime.result.'+output_type, version=1, output_type=output_type)
            result_validator = validate_registered_result
        if result_contract is not None or result_validator is not None:
            if (type(result_contract) is not dict
                    or set(result_contract) != {'contract_id', 'version', 'output_type'}
                    or not _token(result_contract['contract_id'])
                    or type(result_contract['version']) is not int or result_contract['version'] < 1
                    or result_contract['output_type'] != output_type
                    or type(validator_version) is not int or validator_version < 1
                    or result_validator is None):
                raise ValueError('RESULT_CONTRACT_UNKNOWN_OR_UNBOUND')
            result_validator = _live(result_validator)
        row = RegisteredRead(tool_key, tool_ref, description,
            MappingProxyType(dict(argument_contract)), input_type, output_type,
            _live(handler), _live(authorize), tuple(_live(x) for x in dependencies), definition_version, handler_version,
            None if not argument_enums else MappingProxyType({k:tuple(v) for k,v in argument_enums.items()}),
            None if result_contract is None else MappingProxyType(copy.deepcopy(result_contract)),
            result_validator, validator_version, descriptor_version, effect, tuple(argument_one_of),
            tuple(input_aliases), tuple(output_aliases))
        bridge.bind_runtime_read(tool_key, _resolve(row.handler), [_resolve(row.authorize),
            *[_resolve(x) for x in row.dependencies]])
        self._by_ref[tool_ref] = row; self._by_key[tool_key] = row
        return tool_ref


    def register_dual_track_adapter(self, spec):
        from xcsoa_runtime.workspace.dual_track_adapters import DualTrackAdapterSpec
        if not isinstance(spec, DualTrackAdapterSpec):
            raise TypeError('DUAL_TRACK_ADAPTER_SPEC_REQUIRED')
        self._dual_track_adapters[spec.tool_ref] = spec
        return spec.tool_ref

    def get_dual_track_adapter(self, tool_ref: str):
        from xcsoa_runtime.workspace.dual_track_adapters import BUILTIN_DUAL_TRACK_ADAPTERS
        return self._dual_track_adapters.get(tool_ref) or BUILTIN_DUAL_TRACK_ADAPTERS.get(tool_ref)

    def freeze(self):
        if self.frozen:
            return self
        # Index host-approved definitions once. Postings contain only opaque refs and
        # never replace the current per-request metadata authority.
        from skill_registry import normalize_l4_search_text, tokenize_l4_search_query
        self._ordered_refs = tuple(sorted(self._by_ref))
        self._postings = defaultdict(list)
        self._terms = {}
        self._types = {}
        for ref in self._ordered_refs:
            row = self._by_ref[ref]
            terms = set()
            for value in (ref, row.description, row.input_type, row.output_type, *row.input_aliases, *row.output_aliases):
                for word in normalize_l4_search_text(value).split():
                    for start in range(0, len(word), 256):
                        terms.update(tokenize_l4_search_query(word[start:start+256]))
            self._terms[ref] = terms
            self._types[ref] = {}
            for term in terms:
                self._postings['term', term].append(ref)
            for direction, names in (('input', (row.input_type, *row.input_aliases)),
                                     ('output', (row.output_type, *row.output_aliases))):
                supported = {normalize_l4_search_text(name) for name in names}
                self._types[ref][direction] = supported
                for name in supported:
                    self._postings[direction, name].append(ref)
        self.frozen = True
        return self

    def records(self):
        return tuple(self._by_ref.values())

    def record(self, ref):
        if type(ref) is not str or ref not in self._by_ref:
            raise ValueError('TOOL_UNAVAILABLE')
        return self._by_ref[ref]

    def authorize(self, ctx, row, phase):
        if phase not in ('metadata', 'invoke') or _resolve(row.authorize)(ctx, phase) is not True:
            raise AccessDenied('RUNTIME_TOOL_NOT_AUTHORIZED')


class RuntimeDirectory:
    def __init__(self, sources, registry, *, max_candidate_domain=64):
        if type(registry) is not RuntimeToolRegistry or not registry.frozen:
            raise ValueError('FROZEN_PRIMARY_REGISTRY_REQUIRED')
        if type(max_candidate_domain) is not int or not 1 <= max_candidate_domain <= 64:
            raise ValueError('REGISTRY_CANDIDATE_DOMAIN')
        self.max_candidate_domain = max_candidate_domain
        self.last_discovery_cost = None
        self.sources = sources; self.registry = registry
        self.version = registry.version; self._executor = None

    @property
    def handlers(self):
        return {x.tool_ref: x.tool_key for x in self.registry.records()}

    def _definition(self, row):
        value=dict(tool_ref=row.tool_ref, description=row.description,
            input_type=row.input_type, output_type=row.output_type,
            argument_contract=dict(row.argument_contract),
            definition_version=row.definition_version, handler_version=row.handler_version,
            registry_ref=self.registry.registry_ref, registry_version=self.registry.version,
            effect=row.effect)
        if row.argument_one_of:
            value['argument_one_of'] = list(row.argument_one_of)
        if row.descriptor_version is not None:
            value['descriptor_version'] = row.descriptor_version
        if row.argument_enums:value['argument_enums']={k:list(v) for k,v in row.argument_enums.items()}
        if row.result_contract is not None:
            value['result_contract'] = dict(row.result_contract)
            value['result_validator'] = dict(version=row.validator_version,
                identity=bridge.bind_runtime_read(row.result_contract['contract_id'], _resolve(row.result_validator),
                                                  [], version=row.validator_version).identity)
        return value

    @property
    def public(self):
        return {x.tool_ref: self._definition(x) for x in self.registry.records()}

    def _authorized_light(self, ctx, row):
        self.registry.authorize(ctx, row, 'metadata')
        definition = self._definition(row)
        metadata = _light_projection(definition)
        if getattr(self._executor, 'schema_feedback', False):
            actual, _ = self._bound_descriptor(row, definition)
            metadata['candidate_binding_sha256'] = _candidate_fingerprint(actual)
        return metadata

    def intent_catalog(self, ctx):
        """Metadata only, grouped by the live authorization method for this projection."""
        catalog, granted = {}, {}
        for row in self.registry.records():
            gate = _resolve(row.authorize)
            if gate not in granted:
                try:
                    self.registry.authorize(ctx, row, 'metadata')
                    granted[gate] = True
                except AccessDenied:
                    granted[gate] = False
            if granted[gate]:
                family = 'retrieval' if row.tool_key.startswith('f0-') else row.tool_key.partition('.')[0]
                catalog.setdefault(family, []).append([row.tool_key, row.tool_ref])
        return catalog

    def entries(self, ctx):
        result = []
        for row in self.registry.records():
            try:
                result.append(self._authorized_light(ctx, row))
            except AccessDenied:
                continue
        return result

    def project_visible(self, ctx, schemas, candidates):
        """Rebuild and compare only previously admitted metadata. Never expand a candidate."""
        if isinstance(schemas, dict):
            schemas = schemas.values()
        expanded, light, checked = [], [], {}
        for previous, output in chain(((r, expanded) for r in schemas), ((r, light) for r in candidates)):
            ref = previous['tool_ref']
            if ref not in checked:
                if ref not in self.registry._by_ref:
                    checked[ref] = None
                else:
                    try:
                        checked[ref] = self._resolve(ctx, ref)[0]
                    except AccessDenied:
                        checked[ref] = None
            actual = checked[ref]
            if actual is None:
                continue
            if output is expanded or 'parameter_schema' in previous:
                if previous == actual:
                    output.append(copy.deepcopy(actual))
            else:
                expected = self._light_from_descriptor(actual)
                if previous == expected:
                    output.append(expected)
        return expanded, light

    def _light_from_descriptor(self, actual):
        expanded_keys = {'binding_contract', 'schema_version', 'definition_sha256',
                         'parameter_schema', 'argument_profile', 'schema_sha256', 'handler_identity',
                         'handler_implementation', 'callable_eligibility'}
        light = _light_projection({k: v for k, v in actual.items() if k not in expanded_keys})
        if getattr(self._executor, 'schema_feedback', False):
            light['candidate_binding_sha256'] = _candidate_fingerprint(actual)
        return light

    def _query(self, goal, inputs, outputs, known):
        from skill_registry import MAX_L4_QUERY_LENGTH, normalize_l4_search_text, tokenize_l4_search_query
        if any(type(value) is not str or len(value) > MAX_L4_QUERY_LENGTH for value in (goal, inputs, outputs)):
            raise ValueError('REGISTRY_DISCOVERY_QUERY_BOUNDS')
        if type(known) not in (list, tuple) or len(known) > 16 or any(not _token(ref) for ref in known):
            raise ValueError('REGISTRY_DISCOVERY_KNOWN_REF_BOUND')
        return (tokenize_l4_search_query(normalize_l4_search_text(goal)),
                normalize_l4_search_text(inputs), normalize_l4_search_text(outputs))

    def _applicable(self, ref, inputs, outputs):
        types = self.registry._types[ref]
        return (not inputs or inputs in types['input']) and (not outputs or outputs in types['output'])

    def known_for_goal(self, ctx, goal, inputs, outputs, refs):
        """Recheck named descriptors only. An unsatisfied purpose or I/O requires discovery."""
        terms, inputs, outputs = self._query(goal, inputs, outputs, refs)
        result, covered = [], set()
        indexed = {term for term in terms if ('term', term) in self.registry._postings}
        for ref in dict.fromkeys(refs):
            if ref not in self.registry._by_ref:
                return []
            if not self._applicable(ref, inputs, outputs):
                continue
            row = self.registry.record(ref)
            try:
                metadata = self._authorized_light(ctx, row)
            except AccessDenied:
                return []
            matched = self.registry._terms[ref].intersection(indexed)
            if matched or (inputs or outputs) and not indexed:
                result.append(metadata)
                covered.update(matched)
        return result if indexed <= covered else []

    def discover(self, ctx, goal, inputs='', outputs='', *, known_tool_refs=()):
        terms, inputs, outputs = self._query(goal, inputs, outputs, known_tool_refs)
        postings = self.registry._postings
        domains = [postings.get(('term', t), ()) for t in terms]
        if inputs:
            domains.append(postings.get(('input', inputs), ()))
        if outputs:
            domains.append(postings.get(('output', outputs), ()))
        # Rarest matching terms first, then stable ref order inside each posting.
        # Charge duplicate postings too, so overlap cannot create an unmetered scan.
        cap = self.max_candidate_domain
        cost = dict(enumerated=0, authorized=0, metadata=0, scored=0, related=0, related_checks=0,
                    truncated=False, limit=cap)
        self.last_discovery_cost = cost
        seen, ranked = set(), []
        strict = self.registry.semantic_discovery

        def visit(ref, related=False):
            cost['enumerated'] += 1
            if related:
                cost['related'] += 1
            if ref in seen:
                return
            seen.add(ref)
            if ref not in self.registry._by_ref:
                return
            if strict and not self._applicable(ref, inputs, outputs):
                return
            row = self.registry.record(ref)
            cost['authorized'] += 1
            try:
                metadata = self._authorized_light(ctx, row)
            except AccessDenied:
                return
            cost['metadata'] += 1
            score = len(self.registry._terms[ref].intersection(terms))
            supported = self.registry._types[ref]
            score += int(bool(inputs) and inputs in supported['input'])
            score += int(bool(outputs) and outputs in supported['output'])
            cost['scored'] += 1
            ranked.append((score, metadata))

        def scan(domain, related=False):
            remaining = cap - cost['enumerated']
            for ref in domain[:remaining]:
                visit(ref, related)
            if len(domain) > remaining:
                cost['truncated'] = True

        # Named candidates use the very same work budget and metadata gate.
        scan(known_tool_refs)
        explicit = [row for _, row in ranked]
        for domain in sorted(domains, key=len):
            scan(domain)
        # Compatible output types may lead to a reader absent from the lexical hits.
        if not strict:
            top_hits = sorted(ranked, key=lambda item: (-item[0], item[1]['tool_ref']))[:3]
            from skill_registry import normalize_l4_search_text
            for output in dict.fromkeys(meta['output_type'] for _, meta in top_hits):
                scan(postings.get(('input', normalize_l4_search_text(output)), ()), related=True)
            if len(top_hits) < 3 or top_hits[-1][0] == 0:
                scan(self.registry._ordered_refs)
        cost['truncated'] |= len(seen) < len(self.registry._ordered_refs) and cost['enumerated'] == cap
        ranked.sort(key=lambda item: (-item[0], item[1]['tool_ref']))
        if strict:
            # An extra tool must cover an additional part of the request. A
            # shared word such as 'read' or a possible downstream type alone
            # does not make an unrelated descriptor useful on the next Wire.
            selected = list(explicit)
            covered = set().union(*(self.registry._terms[r['tool_ref']].intersection(terms)
                                    for r in selected))
            for score, row in ranked:
                matched = self.registry._terms[row['tool_ref']].intersection(terms)
                if not score or row in selected:
                    continue
                if matched - covered or not matched and (inputs or outputs):
                    selected.append(row)
                    covered.update(matched)
                if len(selected) >= 16:
                    break
            return selected
        count = 3 if len(ranked) >= 3 and ranked[2][0] else 16
        explicit_refs = {row['tool_ref'] for row in explicit}
        selected = (explicit + [row for _, row in ranked[:count] if row['tool_ref'] not in explicit_refs])[:16]
        if len(selected) < 16:
            outputs = {row['output_type'] for row in selected}
            selected_refs = {row['tool_ref'] for row in selected}
            for _, row in ranked:
                cost['related_checks'] += 1
                if row['input_type'] in outputs and row['tool_ref'] not in selected_refs:
                    selected.append(row)
                    if len(selected) == 16:
                        break
        return selected

    def describe(self, ctx, ref):
        try:
            return self._resolve(ctx, ref)[0]
        except Exception:
            # Unknown and protected refs have identical public failure. Never
            # disclose a protected Skill/tool's existence through error type.
            raise AccessDenied() from None

    def access_preflight(self, ctx, ref):
        """Metadata-only preflight. This cannot submit or approve an AccessRequest.

        A persistent AccessRequest/TemporaryGrant owner is unavailable in this
        source. Keep a safe redirect without adding a second ACL authority.
        """
        try:
            self.sources.admit(ctx, 'chat-current', 'metadata')
            self.describe(ctx, ref)
        except Exception:
            return dict(status='NOT_FOUND_OR_NOT_AUTHORIZED', permission_effect='NONE',
                access_request_status='CAPABILITY_UNAVAILABLE',
                next_action='可向有权限的负责人提出访问申请；当前请求不会读取或披露受保护内容。')
        return dict(status='AVAILABLE', permission_effect='NONE', access_request_status='NOT_REQUIRED')

    def _resolve(self, ctx, ref):
        row = self.registry.record(ref)
        self.registry.authorize(ctx, row, 'metadata')
        return self._bound_descriptor(row, self._definition(row))

    def _bound_descriptor(self, row, definition):
        if self._executor is None:
            raise ValueError('TOOL_BINDING_UNAVAILABLE')
        binding = self._executor._binding(row.tool_key)
        descriptor = bridge.describe_binding(definition, binding)
        descriptor['binding_contract'] = binding.implementation['contract']
        return descriptor, binding


class _RegisteredCall:
    def __init__(self, registry, row, sources, handler, source_view=None):
        self.registry = registry; self.row = row; self.sources = sources
        self.handler = handler; self.source_view = source_view

    def invoke(self, ctx, arguments, work):
        self.registry.authorize(ctx, self.row, 'invoke')
        result = self.handler(ctx, arguments, work)
        self.sources.validate_result(ctx, result)
        if self.row.result_contract is not None:
            # A validator may inspect the owned payload but may not silently
            # transform the value being certified.
            before = canonical(result)
            _resolve(self.row.result_validator)(ctx, arguments, work, result, self.row.output_type)
            if canonical(result) != before: raise ValueError('RESULT_VALIDATOR_MUTATED_PAYLOAD')
        if self.source_view is not None:
            if '_tessera_view' in result: self.source_view.validate_result(ctx, result)
            before=canonical({k:v for k,v in result.items() if k!='_tessera_view'})
            result = self.source_view.seal_result(ctx, result)
            if canonical({k:v for k,v in result.items() if k!='_tessera_view'})!=before:
                raise ValueError('SOURCE_SEAL_MUTATED_FINAL_PAYLOAD')
        return json.loads(canonical(result))


class RuntimeProposalRejected(ProtocolError):
    def __init__(self, ref, descriptor, arguments, rejection_ref, *, work=None,proposal=None):
        feedback = dict(kind='tool_rejection', code='ARGUMENT_SCHEMA', tool_ref=ref,
            rejection_ref=rejection_ref,
            schema_sha256=descriptor['schema_sha256'], handler_called=False,
            expected_fields=descriptor['parameter_schema']['required'],
            received_types={str(k)[:64]: type(v).__name__ for k, v in list(arguments.items())[:16]}
                if type(arguments) is dict else {'arguments': type(arguments).__name__},
            next_action='Use this selected schema exactly; preserve explicit single-reference choice.')
        if work is not None:
            feedback.update(work_id=work['id'],input_revision=work['revision'],
                proposal_sha256=digest(proposal),permission_effect='NONE')
        self.feedback = feedback
        ProtocolError.__init__(self,canonical(feedback))


class SchemaNotExpandedRejected(ProtocolError):
    """Host control rejection, not a tool result or a source Observation."""
    def __init__(self,work,proposal,candidate_pin):
        self.feedback=dict(kind='tool_rejection',code='SCHEMA_NOT_EXPANDED',
            rejection_ref='reject-schema-'+uuid.uuid4().hex,work_id=work['id'],
            input_revision=work['revision'],tool_ref=proposal['tool_ref'],
            proposal_sha256=digest(proposal),candidate_binding_sha256=candidate_pin,
            handler_called=False,permission_effect='NONE',schema_status='NOT_EXPANDED',
            next_action='If this candidate is still needed, select describe to obtain its current Schema; choose another legal action or stop otherwise. Do not guess or autofill arguments.')
        ProtocolError.__init__(self,canonical(self.feedback))


class RuntimeReadExecutor(ReadExecutor):
    def __init__(self, sources, directory, journal, *, schema_feedback=False, source_view=None):
        if type(schema_feedback) is not bool:raise ValueError('EXPLICIT_SCHEMA_FEEDBACK_FLAG_REQUIRED')
        self.schema_feedback=schema_feedback;self._schema_protocol=None
        self.source_view=source_view
        self.last_source_read_cost=None
        if source_view is not None and source_view.sources is not sources:
            raise ValueError('TESSERA_SOURCE_OWNER_MISMATCH')
        if type(directory) is not RuntimeDirectory:
            raise ValueError('RUNTIME_DIRECTORY_REQUIRED')
        self._dispatch_ports = (LiveMethod(ReadExecutor, 'dispatch'),
                                LiveMethod(bridge, 'validate_arguments'))
        super().__init__(sources, directory, journal)
        for row in directory.registry.records():
            port = _resolve(row.handler).__self__
            if isinstance(port, CodeReadHandlers):
                port.bind_executor(self)

    def dispatch_isolated_bulkhead(self, plugin_id: str, argv, **kwargs):
        """Execute an isolated external tool command via the shared bulkhead pool and ExecutionLoop wait."""
        from xcsoa_runtime.execution.fault_bulkhead import get_default_bulkhead_runner

        runner = get_default_bulkhead_runner()
        kwargs.setdefault('wait_via_execution_loop', True)
        kwargs.setdefault('journal_root', getattr(self.journal, 'root', None))
        return runner.run(argv, plugin_id=plugin_id, **kwargs)

    def _binding(self, name):
        for port in self._dispatch_ports:
            port.resolve()
        registry = self.directory.registry
        row = registry._by_key[name]
        handler = _resolve(row.handler)
        call = _RegisteredCall(registry, row, self.sources, handler, self.source_view)
        control=[] if not self.schema_feedback else [_candidate_fingerprint,
            self._schema_protocol_ready,self._schema_candidate,self._reject_unexpanded,
            self.validate_schema_feedback,RuntimeProposalRejected.__init__,SchemaNotExpandedRejected.__init__]
        if self.source_view is not None:
            control.extend([self.source_view.seal_result,self.source_view.validate_result])
        if row.result_validator is not None:
            control.extend([_resolve(row.result_validator), self._assess_result, self.validate_observation,
                            self._require_assessment_readers, validate_registered_result])
        bind = bridge.bind_runtime_read if row.effect == 'READ' else bridge.bind_temporary_execution
        return bind(name, call.invoke, [handler, _resolve(row.authorize),
            *[_resolve(x) for x in row.dependencies], registry.authorize, self.dispatch, self._binding,
            self._source_window_for,self._dispatch_with_source_cost,self._dispatch_runtime_original,
            ReadExecutor.dispatch, self.directory._resolve, self.directory.describe,
            bridge.bind_runtime_read, bridge.validate_arguments, bridge.describe_binding,
            self._guard_reference, self.sources.validate_result, self.sources.validate_dependencies,*control],
            version=row.handler_version)

    def _require_assessment_readers(self):
        from .storage import TOOL_RESULT_SCHEMA
        self.journal.require_schema(TOOL_RESULT_SCHEMA)
        for name, method in _ASSESSMENT_EXECUTOR_READERS:
            actual = getattr(self, name, None)
            if getattr(actual, '__func__', None) is not method:
                raise ValueError('RESULT_ASSESSMENT_READER_UNQUALIFIED')

    def _assess_result(self, ctx, work, described, arguments, result):
        row = self.directory.registry.record(described['tool_ref'])
        if row.result_contract is None:
            return None  # Preserved V1 observations have no fabricated VALID.
        self._require_assessment_readers()
        current, _ = self.directory._resolve(ctx, row.tool_ref)
        if current != described: raise ValueError('RESULT_VALIDATOR_OR_DESCRIPTOR_DRIFT')
        frozen = canonical(result)
        verdict = _resolve(row.result_validator)(ctx, arguments, work, result, row.output_type)
        if canonical(result) != frozen: raise ValueError('RESULT_VALIDATOR_MUTATED_PAYLOAD')
        if (type(verdict) is not dict or set(verdict) != {'domain_outcome', 'dependency_eligible'}
                or type(verdict['domain_outcome']) is not str
                or type(verdict['dependency_eligible']) is not bool):
            raise ValueError('RESULT_VALIDATOR_VERDICT')
        self.sources.validate_result(ctx, result)
        if self.source_view is not None: self.source_view.validate_result(ctx, result)
        if canonical(result)!=frozen:
            raise ValueError('RESULT_VALIDATION_MUTATED_FINAL_PAYLOAD')
        if self.directory._resolve(ctx, row.tool_ref)[0] != described:
            raise ValueError('RESULT_VALIDATOR_OR_DESCRIPTOR_DRIFT')
        return dict(schema='RESULT_ASSESSMENT_V1', technical_validity='VALID',
            payload_sha256=digest(result), tool_ref=row.tool_ref,
            descriptor_sha256=digest(described), result_contract=dict(row.result_contract),
            descriptor_binding={k:described[k] for k in ('definition_sha256','schema_sha256','handler_identity')},
            validator=copy.deepcopy(described['result_validator']),
            source_dependencies_sha256=digest(self.sources.result_dependencies(result)),
            source_qualification='CURRENT_AT_ASSESSMENT', business_acceptance='NOT_EVALUATED', **verdict)

    def validate_observation(self, ctx, work, observation, *, dependency=False, authorize_material=None):
        """Current consumer validation; replay never reexecutes the tool."""
        from .storage import TOOL_RESULT_SCHEMA, fold_tool_results
        assessment = observation.get('assessment')
        if assessment is None:
            # Legacy records remain readable but never acquire an assessment.
            self.sources.validate_result(ctx, observation['result'])
            if dependency: raise ValueError('RESULT_CONTRACT_NO_USE')
            return False
        self._require_assessment_readers()
        work_events = self.journal.committed_work_events(work['id'])
        records = fold_tool_results(work_events)
        event = records.get(observation['observation_ref'])
        if event is None: raise ValueError('RESULT_DURABLE_EVENT_REQUIRED')
        keys = ('observation_ref','call_id','work_id','revision','output_type','result','assessment')
        if (set(observation) not in (set(keys),set(keys)|{'artifact'})
                or observation.get('work_id')!=work['id']):
            raise ValueError('RESULT_OBSERVATION_SCOPE_OR_SHAPE')
        if any(canonical(event.get(k)) != canonical(observation.get(k)) for k in keys):
            raise ValueError('RESULT_DURABLE_PAYLOAD_MISMATCH')
        if authorize_material is None:
            self.journal.verify_artifacts([event['artifact']])
            raw = (self.journal.root/event['artifact']['ref']).read_bytes()
        else:
            from xcsoa_runtime.evidence.l1.l1_chat_shards import current_source_read_meter
            reads = current_source_read_meter()
            if getattr(reads,'retrieval_executor',None) is not self or not callable(authorize_material):
                raise ValueError('ORIGINAL_RETRIEVAL_RECEIPT_WINDOW_REQUIRED')
            authorize_material()
            origin = self.journal.warm_result_origin(observation['observation_ref'])
            if (origin['artifact'] != event['artifact'] or origin['origin_work'] != work['id']
                    or origin['origin_revision'] != work['revision']):
                raise ValueError('RESULT_ARTIFACT_REFERENCE_MISMATCH')
            body = self.journal.read_warm_result(origin,reads,authorize_material)
            raw = canonical(body).encode()
        if raw != canonical({k:event[k] for k in keys}).encode():
            raise ValueError('RESULT_ARTIFACT_PAYLOAD_MISMATCH')
        if observation.get('artifact', event['artifact']) != event['artifact']:
            raise ValueError('RESULT_ARTIFACT_REFERENCE_MISMATCH')
        dispatch = next(r for r in work_events if r['kind']=='tool_dispatch' and r['call_id']==event['call_id'])
        described, _ = self.directory._resolve(ctx, assessment['tool_ref'])
        if digest(described) != assessment['descriptor_sha256']:
            raise ValueError('RESULT_VALIDATOR_OR_DESCRIPTOR_DRIFT')
        expected = self._assess_result(ctx, work, described, dispatch['arguments'], copy.deepcopy(observation['result']))
        if expected != assessment: raise ValueError('RESULT_ASSESSMENT_CHANGED')
        if dependency and assessment['dependency_eligible'] is not True:
            raise ValueError('RESULT_NOT_DEPENDENCY_ELIGIBLE')
        return True

    def _schema_protocol_ready(self):
        p=self._schema_protocol
        if (not self.schema_feedback or p is None or p.schema_feedback is not True
                or p._schema_executor is not self or self.directory._executor is not self):
            raise ValueError('SCHEMA_FEEDBACK_BINDING_REQUIRED')
        return p

    def _schema_candidate(self,ctx,work,ref):
        candidates=[x for x in work['candidates'] if x.get('tool_ref')==ref]
        if len(candidates)!=1:raise ValueError('TOOL_NOT_DISCOVERED')
        registry=self.directory.registry;row=registry.record(ref)
        registry.authorize(ctx,row,'metadata');registry.authorize(ctx,row,'invoke')
        self.sources.admit(ctx,'chat-current')
        actual, _ = self.directory._resolve(ctx, ref)
        candidate = candidates[0]
        if 'parameter_schema' in candidate:
            matches = candidate == actual
        else:
            expected = self.directory._light_from_descriptor(actual)
            matches = candidate == expected
        if not matches:
            raise ValueError('TOOL_CANDIDATE_DEFINITION_OR_BINDING_DRIFT')
        pin = _candidate_fingerprint(actual)
        return pin

    def _reject_unexpanded(self,ctx,work,proposal,current):
        protocol=self._schema_protocol_ready()
        pin=self._schema_candidate(ctx,work,proposal['tool_ref'])
        if not current():raise ValueError('STALE_REVISION')
        work['tool_calls']+=1
        if work['protocol_repairs']>=1 or not protocol.can_repair():
            raise ValueError('SCHEMA_REPAIR_BUDGET_EXHAUSTED')
        if any(row['kind']=='tool_proposal_rejected' and row.get('work_id')==work['id']
                and row.get('revision')==work['revision']
                and row.get('feedback',{}).get('code')=='SCHEMA_NOT_EXPANDED' for row in self.journal.committed_work_events(work['id'])):
            raise ValueError('NO_PROGRESS_SCHEMA_NOT_EXPANDED')
        error=SchemaNotExpandedRejected(work,proposal,pin)
        self.journal.event('tool_proposal_rejected',work_id=work['id'],revision=work['revision'],feedback=error.feedback)
        raise error

    def validate_schema_feedback(self,work,snapshot,feedback):
        self._schema_protocol_ready()
        if (type(feedback.get('input_revision')) is not int or feedback['input_revision']<1
                or snapshot.get('work_id')!=work['id'] or snapshot.get('revision')!=work['revision']
                or feedback.get('work_id')!=work['id'] or feedback.get('input_revision')!=work['revision']):
            raise ValueError('STALE_SCHEMA_FEEDBACK')
        if (feedback.get('kind')!='tool_rejection' or feedback.get('code') not in ('SCHEMA_NOT_EXPANDED','ARGUMENT_SCHEMA')
                or feedback.get('handler_called') is not False or feedback.get('permission_effect')!='NONE'):
            raise ValueError('INVALID_SCHEMA_FEEDBACK')
        issued=[row for row in self.journal.committed_work_events(work['id']) if row['kind']=='tool_proposal_rejected'
            and row.get('work_id')==work['id'] and row.get('revision')==work['revision']
            and row.get('feedback')==feedback]
        if len(issued)!=1:raise ValueError('SCHEMA_FEEDBACK_NOT_HOST_ISSUED')
        ref=feedback['tool_ref']
        if feedback['code']=='ARGUMENT_SCHEMA':
            ctx=self.sources.context();row=self.directory.registry.record(ref)
            self.directory.registry.authorize(ctx,row,'metadata');self.directory.registry.authorize(ctx,row,'invoke')
            self.sources.admit(ctx,'chat-current');actual,_=self.directory._resolve(ctx,ref)
            if work['schemas'].get(ref)!=actual or feedback.get('schema_sha256')!=actual['schema_sha256']:
                raise ValueError('TOOL_BINDING_DRIFT')
            return True
        if ref in work['schemas']:raise ValueError('STALE_SCHEMA_FEEDBACK')
        pin=self._schema_candidate(self.sources.context(),work,ref)
        if pin!=feedback.get('candidate_binding_sha256'):raise ValueError('TOOL_CANDIDATE_BINDING_DRIFT')
        return True

    def _source_window_for(self,ctx,work,proposal):
        from xcsoa_runtime.evidence.l1.l1_chat_shards import ReadWindow,current_source_read_meter
        active=current_source_read_meter()
        if active is not None:return active.window
        if type(proposal) is not dict or type(proposal.get('arguments')) is not dict:return None
        if type(proposal.get('tool_ref')) is not str:return None
        row=self.directory.registry._by_ref.get(proposal.get('tool_ref'))
        if row is None:return None
        args=proposal['arguments']
        if row.output_type not in ('R03CandidateManifest', 'F0CandidateManifest', 'FileCandidateManifest',
                'F0SummaryRef', 'F0DerivedEvidenceBundleProjection', 'F0RawExpansionResult', 'F0ExpandedEvidenceResult',
                'WorkArchiveDirectory', 'WorkArchiveItem', 'KnowledgePassages'):
            return None
        host=_resolve(row.handler).__self__
        if row.output_type not in ('F0ExpandedEvidenceResult', 'F0RawExpansionResult'):
            from xcsoa_runtime.context.derived.retrieval_owner_port import R03ExpandEvidencePort
            from .attachment_recall_state_machine import resolve_read_window_policy
            limit = getattr(host, 'max_scan_budget', getattr(host, 'scan_budget', 32))
            win_ms, vm_steps, max_bytes = resolve_read_window_policy(row.tool_key, row.output_type, args, host)
            win_kwargs = dict(max_rows=limit, deadline_ms=R03ExpandEvidencePort._deadline_ms(ctx, work, window_ms=win_ms))
            if vm_steps is not None:
                win_kwargs['max_vm_steps'] = vm_steps
            if max_bytes is not None:
                win_kwargs['max_bytes'] = max_bytes
            return ReadWindow(**win_kwargs)
        maximum=getattr(host,'max_messages',8)
        if type(maximum) is not int or not 1<=maximum<=64:
            raise ValueError('ORIGINAL_RAW_PAGE_BOUND_REQUIRED')
        from xcsoa_runtime.context.derived.retrieval_owner_port import _parse_bounded_budget,R03ExpandEvidencePort
        try: _,limit,_=_parse_bounded_budget(args.get('budget'),default_value=maximum,host_max=maximum)
        except ValueError: limit=maximum  # Original port rejects bad arguments after original admission.
        deadline=R03ExpandEvidencePort._deadline_ms(ctx,work)
        return ReadWindow(max_rows=limit,max_vm_steps=600000,deadline_ms=deadline)

    def _dispatch_with_source_cost(self,ctx,work,proposal,current):
        from xcsoa_runtime.evidence.l1.l1_chat_shards import current_source_read_meter
        reads=current_source_read_meter()
        before_calls=set(self.calls)
        try:
            return self._dispatch_runtime_original(ctx,work,proposal,current)
        except BaseException as exc:
            if reads is not None:
                cost=reads.snapshot()
                exc.actual_read_cost=cost
                # Reuse the original failure family for direct/traceless reads.
                # This is a diagnostic witness, never an independent debit or refund.
                trace=getattr(self,'work_trace_bridge',None)
                active=trace.tool_active() if trace else None
                call=active.get('tool_call_id') if active else next((key for key in self.calls if key not in before_calls),None)
                self.journal.event('failure',work_id=work['id'],revision=work['revision'],call_id=call,
                    code='SOURCE_READ_DISPATCH_FAILED',phase='ORIGINAL_READ_EXECUTOR',
                    actual_read_cost=cost,cost_cut='SOURCE_FAILURE',additive=False)
            raise

    @contextmanager
    def source_window(self, ctx, work, proposal):
        """Charge registered retrieval to this Work and settle the actual source reads."""
        from contextlib import nullcontext
        from xcsoa_runtime.evidence.l1.l1_chat_shards import source_read_window
        window=self._source_window_for(ctx,work,proposal)
        owner = getattr(self.journal._schema_runtime, 'controller', None)
        budget = getattr(getattr(owner, 'provider', None), 'budget', None)
        reservation = None
        if window is not None and getattr(budget, '_journal', None) is not None:
            from dataclasses import replace
            from uuid import uuid4
            # One original account, including when this Controller is an
            # explicitly registered secondary root. Never synthesize a root.
            reservation = budget.reserve_retrieval(owner, self, work, uuid4().hex,
                dict(candidate_rows=window.max_rows, read_bytes=window.max_bytes,
                     vm_steps=window.max_vm_steps), window.deadline_ms)
            bounds = reservation['io']['bound']
            window = replace(window, max_bytes=bounds['read_bytes'], max_vm_steps=bounds['vm_steps'],
                deadline_ms=reservation['io']['deadline_ms'])
        with source_read_window(window) if window is not None else nullcontext() as reads:
            if reservation is not None:
                reads.retrieval_executor = self
                reads.retrieval_account = tuple(reservation['io'][k] for k in ('root_ref','account_ref','responsibility_ref'))
                reads.retrieval_reservation = reservation['event_id']
                reads.retrieval_origin = (budget,self,work['id'],work['revision'])
                reads.candidate_limit = bounds['candidate_rows']
                reads.candidate_rows = 0
            try:
                settlement = (self._settle_live_read(budget, reservation, reads)
                              if reservation is not None else nullcontext())
                with settlement:
                    yield reads
            finally:
                if reservation is not None:
                    with budget.lock:
                        budget._retrieval_live.discard(reservation['io']['step_id'])
                if reads is not None:self.last_source_read_cost=reads.snapshot()

    def dispatch(self,ctx,work,proposal,current):
        with self.source_window(ctx,work,proposal):
            trace=getattr(self,'work_trace_bridge',None)
            if trace and not trace.tool_active():
                return trace.dispatch(self,ctx,work,proposal,current,
                    lambda:self._dispatch_with_source_cost(ctx,work,proposal,current))
            return self._dispatch_with_source_cost(ctx,work,proposal,current)

    def _dispatch_runtime_original(self, ctx, work, proposal, current):
        # Structured feedback is a protocol admission repair, not Handler success.
        # Validate the exact current descriptor before allowing a schema error to
        # become repairable; drift/source/permission failures remain hard HOLD.
        if not current():
            raise ValueError('STALE_REVISION')
        if self.directory._executor is not self:
            raise ValueError('TOOL_BINDING_EXECUTOR_REPLACED')
        _eff_tools = max(0, work['tool_calls'] - work.get('_rev_tool_base', 0)) if work.get('_per_revision_step_budget') else work['tool_calls']
        if _eff_tools >= 12:
            raise ValueError('TOOL_BUDGET')
        ref = proposal.get('tool_ref')
        if type(ref) is not str:
            raise ValueError('TOOL_BINDING_DRIFT_OR_UNEXPANDED')
        previous = _ensure_dual_track_read_schema_current(self, ctx, work, ref, work['schemas'].get(ref))
        if self.schema_feedback:
            self._schema_protocol_ready()
            if previous is None:return self._reject_unexpanded(ctx,work,proposal,current)
            row=self.directory.registry.record(ref)
            self.directory.registry.authorize(ctx,row,'metadata')
            self.directory.registry.authorize(ctx,row,'invoke')
            self.sources.admit(ctx,'chat-current')
        if previous is not None:
            actual, _ = self.directory._resolve(ctx, ref)
            if previous != actual:
                raise ValueError('TOOL_BINDING_DRIFT' if self.schema_feedback else 'TOOL_BINDING_DRIFT_OR_UNEXPANDED')
            try:
                bridge.validate_arguments(actual, proposal.get('arguments'))
            except ValueError as exc:
                if str(exc) != 'ARGUMENT_SCHEMA': raise
                import uuid
                rejection_ref = 'reject-' + uuid.uuid4().hex
                work['tool_calls'] += 1
                error = RuntimeProposalRejected(ref, actual, proposal.get('arguments'), rejection_ref,
                    **dict(work=work,proposal=proposal) if self.schema_feedback else {})
                self.journal.event('tool_proposal_rejected', work_id=work['id'],
                    revision=work['revision'], feedback=error.feedback)
                raise error from exc
        return super().dispatch(ctx, work, proposal, current)


class CodeReadHandlers:
    """Only adapters over actual supplied source ports; no fixture creation."""
    def __init__(self, sources, *, authorize, source_view=None):
        self.sources = sources; self.authorizer = authorize; self.executor = None
        self.source_view = source_view

    def bind_executor(self, executor):
        if executor.sources is not self.sources:
            raise ValueError('CODE_SOURCE_PORT_MISMATCH')
        self.executor = executor

    def authorize(self, ctx, phase):
        return self.authorizer(ctx, phase) is True

    def read_text(self, ctx, arguments, work):
        if self.source_view is not None:
            return self.source_view.read_artifact(ctx, arguments['artifact_ref'])
        return self.sources.read_artifact(ctx, arguments['artifact_ref'])

    def search(self, ctx, arguments, work):
        if self.source_view is not None:
            return self.source_view.search(ctx, arguments['source_ref'], arguments['query'])
        return self.sources.search(ctx, arguments['source_ref'], arguments['query'])

    def inspect_ast(self, ctx, arguments, work):
        if self.executor is None:
            raise ValueError('CODE_EXECUTOR_NOT_BOUND')
        # Existing dispatch already checked work/revision/type using this ctx;
        # do not fabricate another context via the protected legacy _previous.
        previous = self.executor.results[arguments['observation_ref']]
        if (previous['work_id'] != work['id'] or previous['revision'] != work['revision'] or
                previous['output_type'] != 'TextSnapshot' or previous['result']['status'] != 'FOUND'):
            raise ValueError('RESULT_SCOPE_OR_TYPE')
        self.sources.validate_result(ctx, previous['result'])
        if self.source_view is not None:
            self.source_view.validate_result(ctx, previous['result'])
        dependencies = self.sources.result_dependencies(previous['result'])
        try:
            tree = ast.parse(previous['result']['text'])
        except SyntaxError as exc:
            return dict(status='SYNTAX_ERROR', line=exc.lineno, column=exc.offset,
                message=exc.msg, program_executed=False, _dependencies=dependencies)
        return dict(status='FOUND', syntax_valid=True, functions=[x.name for x in ast.walk(tree)
            if isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef))],
            loops=sum(isinstance(x, (ast.For, ast.While)) for x in ast.walk(tree)),
            program_executed=False, _dependencies=dependencies)


class TutorReadHandlers:
    """READ signature adapters over the actual F TutorEpisode and E source port.

    They create no lesson, learner record or grant. Capture/summary/state apply
    remain owner operations outside this READ directory. Context references are
    selected exactly from this work's original observations, never guessed.
    """
    def __init__(self, sources, episode, *, authorize):
        self.sources = sources; self.episode = episode; self.authorizer = authorize

    def authorize(self, ctx, phase):
        return self.authorizer(ctx, phase) is True

    def context(self, ctx, arguments, work):
        value = self.episode.context(ctx, work['id'], work['revision'],
            arguments['lesson_ref'], arguments['material_ref'], arguments['material_sha256'])
        return dict(value, status='FOUND')

    def feedback(self, ctx, arguments, work):
        matches = []
        for ob in work['observations']:
            ref = ob['result'].get('tutor_context_ref')
            if (type(ref) is dict and ref.get('ref') == arguments['context_ref']
                    and ob['work_id'] == work['id'] and ref.get('work_id') == work['id']
                    and ref.get('member_id') == ctx.member_id):
                if self.episode.controller.executor.validate_observation(ctx,work,ob,dependency=True) is not True:
                    raise ValueError('TUTOR_CONTEXT_RESULT_CONTRACT_NO_USE')
                matches.append(ref)
        if len(matches) != 1:
            raise ValueError('TUTOR_CONTEXT_REFERENCE_NOT_UNIQUE_OR_UNAVAILABLE')
        # The current original E source owner resolves the message anchor. F
        # checks its hash, member, latest ingress input, question and Revision.
        feedback_ref = self.sources.reference(ctx, arguments['message_ref'])
        value = self.episode.feedback(ctx, matches[0], feedback_ref, work['revision'])
        return dict(value, status='FOUND')


def _can_hot_refresh_read_descriptor(previous, actual):
    return (
        isinstance(previous, dict)
        and isinstance(actual, dict)
        and previous.get('handler_identity') == actual.get('handler_identity')
        and previous.get('binding_contract') == actual.get('binding_contract')
    )


def _ensure_dual_track_read_schema_current(executor, ctx, work, ref, previous):
    """Refresh cached dual-track read schema via M03 metadata+invoke auth when contract identity matches."""
    if (not getattr(executor.sources, '_dual_track_pre_expand', False)
            or executor.schema_feedback
            or ref not in executor.directory.registry._by_ref):
        return previous
    row = executor.directory.registry.record(ref)
    executor.directory.registry.authorize(ctx, row, 'metadata')
    executor.directory.registry.authorize(ctx, row, 'invoke')
    actual_cur, _ = executor.directory._resolve(ctx, ref)
    if previous is None or _can_hot_refresh_read_descriptor(previous, actual_cur):
        work['schemas'][ref] = actual_cur
        return actual_cur
    return previous


_ASSESSMENT_EXECUTOR_READERS = tuple((name, getattr(RuntimeReadExecutor, name)) for name in
    ('_assess_result', 'validate_observation', '_require_assessment_readers'))
