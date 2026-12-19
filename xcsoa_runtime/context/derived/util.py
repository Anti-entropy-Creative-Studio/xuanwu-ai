"""Small deterministic helpers for the F0 derived evidence candidate.

Nothing here reads Feishu, L1, SQLite or the filesystem. No value is a platform
fact; all IDs are derived from the caller-supplied evidence.
"""
from hashlib import sha256
import json
import re

_HEX64 = re.compile(r'^[0-9a-f]{64}$')
_IDENT = re.compile(r'^[^\x00-\x1f\x7f/\\]{1,256}$')


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False,
                      separators=(',', ':'), allow_nan=False)


def digest_bytes(value):
    return sha256(value).hexdigest()


def digest_value(value):
    return digest_bytes(canonical(value).encode('utf-8'))


def identifier(value):
    return (type(value) is str and bool(_IDENT.fullmatch(value)) and value not in ('.', '..'))


def hex64(value):
    return type(value) is str and bool(_HEX64.match(value))


def require_identifier(value, code='IDENTIFIER_INVALID'):
    if not identifier(value):
        raise ValueError(code)
    return value


def require_hex64(value, code='SHA256_INVALID'):
    if not hex64(value):
        raise ValueError(code)
    return value
