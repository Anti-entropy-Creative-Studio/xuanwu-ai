"""Bounded immutable transport of original B resource proofs, never authority.

Tokens stay internal. Stable keyed bindings enter fingerprints; every use must
still call the original live receipt Owner. No issuer, registry or grant here.
"""
from dataclasses import dataclass
import json

from xcsoa_runtime.context.derived.util import digest_value

VERSION = 'L1_SOURCE_RESOURCE_RECEIPT_V1'


def canonical_resource_evidence(value):
    if value is None:
        return None
    if type(value) is not str or not 1 <= len(value.encode('utf-8')) <= 524288:
        raise ValueError('BOUNDED_RESOURCE_EVIDENCE_REQUIRED')
    def pairs(items):
        result = {}
        for key, item in items:
            if key in result:
                raise ValueError('DUPLICATE_RESOURCE_EVIDENCE_FIELD')
            result[key] = item
        return result
    def invalid(value):
        raise ValueError('RESOURCE_EVIDENCE_JSON_CONSTANT')
    parsed = json.loads(value, object_pairs_hook=pairs, parse_constant=invalid)
    if (type(parsed) is not dict or set(parsed) != {'version', 'anchors'}
            or parsed['version'] != VERSION or type(parsed['anchors']) is not list
            or not 2 <= len(parsed['anchors']) <= 64
            or any(type(a) is not dict for a in parsed['anchors'])):
        raise ValueError('ORIGINAL_ORDERED_RESOURCE_PROOFS_REQUIRED')
    return json.dumps(parsed, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False)


def resource_metadata(item):
    value = item.resource_evidence_json
    if value is None:
        return {}
    data = json.loads(value)
    # No token, expiry or renewed watermark in the stable derived identity.
    fields = ('schema_version', 'source_ref', 'message_ref', 'message_revision',
              'content_sha256', 'provider', 'binding_id', 'tenant_id', 'app_id',
              'member_id', 'scope_ref', 'resource_set_sha256', 'resource_ordinal',
              'authenticated_origin_sha256', 'attachment_claim')
    bindings = [{k: a[k] for k in fields} for a in data['anchors']]
    return dict(resource_proof_version=data['version'],
        resource_set_sha256=bindings[0]['resource_set_sha256'],
        resource_bindings_sha256=digest_value(bindings))


@dataclass(frozen=True)
class OriginalParentReceiptTransport:
    """Original sealed parent anchor data; no new receipt or key is created."""
    anchor_json: str

    @property
    def receipt_id(self):
        return self.to_anchor()['source_receipt_id']

    @property
    def attachment_coverage(self):
        return self.to_anchor()['attachment_coverage']

    def to_anchor(self):
        return json.loads(self.anchor_json)
