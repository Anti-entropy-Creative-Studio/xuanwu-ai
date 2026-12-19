"""Immutable historical identity transport, never a resolver or permission.

A owns identity resolution and B owns authenticated persistence. This module
only bounds/canonicalizes their serialized observation for derived outputs.
"""
import json

from xcsoa_runtime.context.derived.util import digest_bytes


def canonical_identity_observation(value):
    if value is None:
        return None
    if type(value) is not str or not 1 <= len(value.encode('utf-8')) <= 32768:
        raise ValueError('BOUNDED_IDENTITY_OBSERVATION_JSON_REQUIRED')
    def pairs(items):
        result = {}
        for key, item in items:
            if key in result:
                raise ValueError('DUPLICATE_IDENTITY_OBSERVATION_FIELD')
            result[key] = item
        return result
    def invalid_constant(value):
        raise ValueError('IDENTITY_OBSERVATION_NON_JSON_CONSTANT')
    try:
        parsed = json.loads(value, object_pairs_hook=pairs, parse_constant=invalid_constant)
        def bounded(item, depth=0):
            if depth > 8:
                raise ValueError('IDENTITY_OBSERVATION_DEPTH_EXCEEDED')
            if type(item) is dict:
                if len(item) > 64:
                    raise ValueError('IDENTITY_OBSERVATION_FIELDS_EXCEEDED')
                for key, child in item.items():
                    if not 1 <= len(key) <= 128:
                        raise ValueError('IDENTITY_OBSERVATION_KEY_INVALID')
                    bounded(child, depth+1)
            elif type(item) is list:
                if len(item) > 64:
                    raise ValueError('IDENTITY_OBSERVATION_LIST_EXCEEDED')
                for child in item:
                    bounded(child, depth+1)
            elif type(item) is str:
                if len(item) > 2048:
                    raise ValueError('IDENTITY_OBSERVATION_VALUE_EXCEEDED')
            elif item is not None and type(item) not in (int, bool):
                raise ValueError('IDENTITY_OBSERVATION_VALUE_INVALID')
        if type(parsed) is not dict or not parsed:
            raise ValueError('IDENTITY_OBSERVATION_OBJECT_REQUIRED')
        bounded(parsed)
    except (RecursionError, UnicodeError) as exc:
        raise ValueError('IDENTITY_OBSERVATION_JSON_INVALID') from exc
    return json.dumps(parsed, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def identity_metadata(item, *, compact=False):
    value = item.identity_observation_json
    if value is None:
        return {}
    observed=json.loads(value)
    if compact and observed.get('schema')=='L1_SOURCE_OBSERVATION_V1':
        registry=observed['registry_observation'];facts=registry['facts']
        # This explicitly labelled identity view is not the full observation
        # whose digest follows. Full provenance stays in Bundle/MD/B Raw.
        observed=dict(schema='M03_REGISTRY_IDENTITY_VIEW_V1',
            member=facts['member'],department_ids=facts['department_ids'],
            department_id_namespace=facts['department_id_namespace'],
            provider_department_mapping_state=facts['provider_department_mapping_state'],
            observed_at_ms=registry['observed_at_ms'],facts_sha256=registry['facts_sha256'],
            registry_observation_sha256=registry['observation_sha256'],
            full_observation='ORIGINAL_B_SOURCE_OBSERVATION_BY_MESSAGE_AND_SHA')
    return dict(identity_observation=observed,
        identity_observation_sha256=digest_bytes(value.encode('utf-8')),
        identity_semantics='HISTORICAL_SOURCE_OBSERVATION_NOT_CURRENT_AUTHORIZATION')
