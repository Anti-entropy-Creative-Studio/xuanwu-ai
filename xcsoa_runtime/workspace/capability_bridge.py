"""Versioned fixture read bindings, not a production registry or authority.

The host supplies Python callables. Model arguments never select a path, module,
handler, actor or SQL statement. The registered operation and version identify a reader; the source port checks
current permission and source state.
"""
import hashlib
import json
import math
from dataclasses import dataclass


BINDING_CONTRACT = 'workspace-fixture-read-binding/2'


def _digest(value):
    wire = json.dumps(value, sort_keys=True, ensure_ascii=True,
                      separators=(',', ':'), allow_nan=False).encode()
    return hashlib.sha256(wire).hexdigest()


@dataclass(frozen=True)
class BoundRead:
    handler: object
    identity: str
    implementation: dict


def _binding(contract, logical_name, version, handler, dependencies):
    # The caller owns the actual registered callable and its authorization port.
    # Durable identity follows the host's versioned operation contract.
    if type(version) is not int or version < 1 or not callable(handler) or not all(map(callable, dependencies)):
        raise ValueError('TOOL_BINDING_UNAVAILABLE')
    for port in (handler, *dependencies):
        function = getattr(port, '__func__', port)
        closure = getattr(function, '__closure__', None)
        if not closure:
            continue
        if contract == BINDING_CONTRACT:
            raise ValueError('TOOL_BINDING_UNPINNABLE_CALLABLE')
        owner = getattr(port, '__self__', None)
        if (owner is None or len(closure) != 1
                or not any(closure[0].cell_contents is base for base in type(owner).__mro__)):
            raise ValueError('RUNTIME_BINDING_DYNAMIC_CLOSURE')
    declaration = dict(contract=contract, operation=logical_name, version=version)
    return BoundRead(handler, _digest(declaration), declaration)


def bind_read(logical_name, handler, dependencies):
    return _binding(BINDING_CONTRACT, logical_name, 1, handler, dependencies)


def parameter_schema(argument_contract):
    """Typed sibling of the original string-map contract; no parameter rewrite."""
    if type(argument_contract) is not dict or any(type(k) is not str or type(v) is not str
                                                for k, v in argument_contract.items()):
        raise ValueError('TOOL_BINDING_ARGUMENT_CONTRACT')
    return dict(type='object', properties={k: dict(type='string', minLength=1,
        maxLength=512, description=v) for k, v in argument_contract.items()},
        required=sorted(argument_contract), additionalProperties=False)


_TYPED_BOUNDS = {
    'str': dict(type='string', minLength=1, maxLength=512),
    'int': dict(type='integer', minimum=-(2**53 - 1), maximum=2**53 - 1),
    'float': dict(type='number', minimum=-1.7976931348623157e308, maximum=1.7976931348623157e308),
    'bool': dict(type='boolean'),
    'list[str]': dict(type='array', maxItems=32, items=dict(type='string', minLength=1, maxLength=512)),
}


def typed_parameter_schema(contract):
    if type(contract) is not dict or any(type(t) is not str or t not in _TYPED_BOUNDS for t in contract.values()):
        raise ValueError('REGISTRY_TYPED_ARGUMENT_CONTRACT')
    from copy import deepcopy
    return dict(type='object', properties={key: deepcopy(_TYPED_BOUNDS[t]) for key, t in contract.items()},
                required=sorted(contract), additionalProperties=False)


def _optional_parameter_schema(contract, one_of):
    from copy import deepcopy
    properties = {}
    required = []
    for key, declared in contract.items():
        kind = declared.removesuffix('?')
        if kind == 'source':
            properties[key] = dict(type='string', minLength=1, maxLength=20480)
        elif kind in _TYPED_BOUNDS:
            properties[key] = deepcopy(_TYPED_BOUNDS[kind])
        else:
            raise ValueError('REGISTRY_TYPED_ARGUMENT_CONTRACT')
        if not declared.endswith('?'):
            required.append(key)
    schema = dict(type='object', properties=properties, required=sorted(required), additionalProperties=False)
    if one_of:
        if (len(one_of) < 2 or len(set(one_of)) != len(one_of)
                or any(key not in properties or key in required for key in one_of)):
            raise ValueError('REGISTRY_ARGUMENT_ONE_OF')
        schema['oneOf'] = [dict(required=[key]) for key in one_of]
    return schema


def _typed_argument_ok(kind, value):
    if kind == 'source':
        return type(value) is str and 1 <= len(value) <= 20480
    if kind == 'str':
        return type(value) is str and 1 <= len(value) <= 512
    if kind == 'int':
        return type(value) is int and abs(value) <= 2**53 - 1
    if kind == 'float':
        return type(value) is float and math.isfinite(value)
    if kind == 'bool':
        return type(value) is bool
    return (kind == 'list[str]' and type(value) is list and len(value) <= 32
            and all(_typed_argument_ok('str', item) for item in value))


def describe_binding(row, binding):
    version = row.get('descriptor_version')
    typed = version in ('v3', 'v4')
    if version == 'v4':
        schema = _optional_parameter_schema(row['argument_contract'], row.get('argument_one_of', ()))
    else:
        schema = (typed_parameter_schema if typed else parameter_schema)(row['argument_contract'])
    enums=row.get('argument_enums',{})
    for key,values in enums.items():schema['properties'][key]['enum']=list(values)
    return dict(row, **({'argument_profile': 'TESSERA_ARGS_TYPED_V1'} if typed else {}),
        binding_contract=BINDING_CONTRACT, schema_version=int(version[1:]) if typed else 2 if enums else 1,
        definition_sha256=_digest(row), parameter_schema=schema,
        schema_sha256=_digest(schema), handler_identity=binding.identity,
        handler_implementation=dict(binding.implementation), callable_eligibility=(
            'BOUND_TEMPORARY_EXECUTION' if row.get('effect') == 'TEMPORARY_EXECUTION' else 'BOUND_READ_ONLY'))


def validate_arguments(descriptor, arguments):
    schema = descriptor['parameter_schema']
    if (type(arguments) is not dict or not set(schema['required']) <= arguments.keys()
            or not arguments.keys() <= schema['properties'].keys()):
        raise ValueError('ARGUMENT_SCHEMA')
    version = descriptor.get('descriptor_version')
    if version in ('v3', 'v4'):
        exclusive = descriptor.get('argument_one_of', ())
        if (descriptor.get('argument_profile') != 'TESSERA_ARGS_TYPED_V1'
                or descriptor.get('schema_version') != int(version[1:])
                or exclusive and sum(key in arguments for key in exclusive) != 1
                or any(not _typed_argument_ok(descriptor['argument_contract'][k].removesuffix('?'), v)
                       for k, v in arguments.items())):
            raise ValueError('ARGUMENT_SCHEMA')
        # Fast structural limits above bound serialization before checking the aggregate wire size.
        if len(json.dumps(arguments, ensure_ascii=False, allow_nan=False).encode()) > 32768:
            raise ValueError('ARGUMENT_SCHEMA')
    elif any(type(value) is not str or not 1 <= len(value) <= 512 for value in arguments.values()):
        raise ValueError('ARGUMENT_SCHEMA')
    for key,value in arguments.items():
        allowed=schema['properties'][key].get('enum')
        if allowed is not None and value not in allowed:raise ValueError('ARGUMENT_SCHEMA')


def metadata_progress_key(kind, rows):
    """Pure candidate key for the Controller owner; does not hold work state."""
    if kind not in ('discover', 'describe') or type(rows) is not list:
        raise ValueError('METADATA_KEY_INPUT')
    return _digest([kind, sorted(rows, key=lambda row: row['tool_ref'])])


RUNTIME_BINDING_CONTRACT = 'workspace-runtime-read-binding/2'


def bind_runtime_read(logical_name, handler, dependencies, *, version=1):
    return _binding(RUNTIME_BINDING_CONTRACT, logical_name, version, handler, dependencies)


def bind_temporary_execution(logical_name, handler, dependencies, *, version=1):
    return _binding('workspace-runtime-temporary-execution/1', logical_name, version, handler, dependencies)


# Compatibility for explicit historical qualification/diagnostic entry points.
def _runtime_callable_pin(value):
    from tools.historical_read_probe import _runtime_callable_pin as observe
    return observe(value)


def _constant(value):
    from tools.historical_read_probe import _constant as encode
    return encode(value)


def _runtime_constant(value):
    from tools.historical_read_probe import _runtime_constant as encode
    return encode(value)
