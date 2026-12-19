"""Read-only SchemaPlan preflight for a named Raw SourceGroup target.

This module never creates a directory, a key, a SQLite file or a lock. It only
uses ``os.lstat`` / ``Path`` metadata plus already-issued JSON manifests, and it
is the only place a caller may ask "what would happen if this exact plan were
initialized or reopened here".

Deliberately *not* included:

* no approval: ``READY_FOR_NAMED_APPROVAL`` is a request for a Human decision,
  never a grant;
* no writer proof: a maintenance lock is reported as evidence of active
  maintenance, never as evidence that all business writers stopped;
* no key material: the key file is described by mode/size/nlink only. Reading it
  to derive ``key_id`` requires the explicit ``allow_key_read=True`` opt-in and
  is off by default for production targets.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from .schema_bootstrap import (
    LAYOUT_MODE,
    READY_FILE,
    SchemaPlan,
    maintenance_write_footprint,
    safe_path,
)
from .storage_identity import MANIFEST_NAME

FORMAT = 'L1_SCHEMA_PREFLIGHT_V1'

# Conservative: identifiers only, no separators, no traversal, no spaces.
_IDENTIFIER = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$')

BOUND_STATUS = 'BOUND_BY_ORIGINAL_OWNER'
PENDING_STATUS = 'SOURCE_BINDING_PENDING'

# Verdicts. Exactly one is returned; ``verdict_reasons`` carries the detail.
READY_FOR_NAMED_APPROVAL = 'READY_FOR_NAMED_APPROVAL'
SOURCE_BINDING_NOT_READY = 'SOURCE_BINDING_NOT_READY'
TARGET_NOT_PROVISIONABLE = 'TARGET_NOT_PROVISIONABLE'
PARTIAL_HOLD = 'PARTIAL_HOLD'
WRITER_EXCLUSION_NOT_PROVEN = 'WRITER_EXCLUSION_NOT_PROVEN'
KEY_CUSTODY_MISSING = 'KEY_CUSTODY_MISSING'
REOPEN_AVAILABLE = 'REOPEN_AVAILABLE'

_QUIESCE_FIELDS = ('receipt_id', 'issued_by', 'issued_at', 'scope', 'writers',
                   'window_start', 'window_end')


@dataclass(frozen=True)
class PreflightResult:
    verdict: str
    reasons: tuple
    report: dict

    def as_dict(self) -> dict:
        return dict(self.report)


def _identifier_ok(value) -> bool:
    return type(value) is str and bool(_IDENTIFIER.match(value))


def _lstat(path: Path):
    try:
        return os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError:
        return None


def _describe(path: Path) -> dict:
    """Metadata only: no read, no follow of the final component."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return {'path': str(path), 'state': 'NOT_EXISTS'}
    except OSError as exc:
        return {'path': str(path), 'state': 'UNREADABLE', 'error': type(exc).__name__}
    kind = ('SYMLINK' if stat.S_ISLNK(info.st_mode) else
            'DIRECTORY' if stat.S_ISDIR(info.st_mode) else
            'REGULAR' if stat.S_ISREG(info.st_mode) else 'OTHER')
    return {
        'path': str(path),
        'state': 'EXISTS',
        'kind': kind,
        'mode': oct(stat.S_IMODE(info.st_mode)),
        'private': stat.S_IMODE(info.st_mode) & 0o077 == 0,
        'owner_is_caller': info.st_uid == os.getuid(),
        'uid': info.st_uid,
        'gid': info.st_gid,
        'nlink': info.st_nlink,
        'size': info.st_size,
        'dev': info.st_dev,
        'ino': info.st_ino,
    }


def _symlink_in_path(path: Path) -> str | None:
    for node in (path, *path.parents):
        if node.is_symlink():
            return str(node)
    return None


def _group_state(group_root: Path) -> dict:
    info = _lstat(group_root)
    if info is None:
        return {'state': 'NOT_EXISTS', 'entries': 0}
    if not stat.S_ISDIR(info.st_mode):
        return {'state': 'NOT_A_DIRECTORY', 'entries': None}
    try:
        entries = sorted(p.name for p in group_root.iterdir())
    except OSError as exc:
        return {'state': 'UNREADABLE', 'entries': None, 'error': type(exc).__name__}
    if not entries:
        return {'state': 'EMPTY', 'entries': 0}
    ready = group_root / READY_FILE
    identity = group_root / MANIFEST_NAME
    ready_info = _lstat(ready)
    identity_info = _lstat(identity)
    if ready_info is not None and identity_info is not None:
        phase = None
        try:
            phase = json.loads(ready.read_text()).get('phase')
        except (OSError, ValueError, UnicodeError):
            phase = 'UNREADABLE'
        return {'state': 'READY' if phase == 'READY' else 'PARTIAL',
                'entries': len(entries), 'ready_phase': phase,
                'has_identity': True, 'has_ready': True}
    return {'state': 'PARTIAL', 'entries': len(entries),
            'has_identity': identity_info is not None,
            'has_ready': ready_info is not None}


def _key_metadata(group_root: Path, *, allow_key_read: bool) -> dict:
    key_path = group_root / 'keys/receipt.key'
    described = _describe(key_path)
    out = dict(described)
    if described.get('state') != 'EXISTS':
        out['usable'] = False
        return out
    usable = (described['kind'] == 'REGULAR' and described['mode'] == '0o600'
              and described['size'] == 32 and described['nlink'] == 1
              and described['owner_is_caller'])
    out['usable'] = usable
    out['key_id'] = None
    out['key_id_checked'] = 'SKIPPED_BY_POLICY'
    if allow_key_read and usable:
        # Only the derived identity leaves this function; never the bytes.
        out['key_id'] = hashlib.sha256(key_path.read_bytes()).hexdigest()
        out['key_id_checked'] = 'HASHED_IN_PROCESS'
    return out


def _quiesce(receipt_path: Path | None) -> dict:
    if receipt_path is None:
        return {'provided': False, 'valid': False,
                'reason': 'NO_WRITER_QUIESCE_RECEIPT'}
    described = _describe(receipt_path)
    if described.get('state') != 'EXISTS' or described.get('kind') != 'REGULAR':
        return {'provided': True, 'valid': False, 'reason': 'RECEIPT_NOT_REGULAR_FILE',
                'path_state': described.get('state')}
    try:
        payload = json.loads(receipt_path.read_text())
    except (OSError, ValueError, UnicodeError):
        return {'provided': True, 'valid': False, 'reason': 'RECEIPT_UNREADABLE'}
    missing = [f for f in _QUIESCE_FIELDS if not payload.get(f)]
    if missing:
        return {'provided': True, 'valid': False, 'reason': 'RECEIPT_FIELDS_MISSING',
                'missing': missing}
    return {'provided': True, 'valid': True, 'reason': 'DECLARED_BY_OWNER_RECEIPT',
            'receipt_id': payload['receipt_id'],
            'issued_by': payload['issued_by'],
            'scope': payload['scope'],
            'writers': list(payload['writers']),
            'window_start': payload['window_start'],
            'window_end': payload['window_end'],
            'proof_limit': 'DECLARATION_ONLY_NOT_PROCESS_OBSERVATION'}


def preflight(plan: SchemaPlan, *, quiesce_receipt: Path | None = None,
              allow_key_read: bool = False) -> PreflightResult:
    """Evaluate one exact plan target. Performs zero writes by construction."""
    reasons: list[str] = []

    # -- binding -------------------------------------------------------
    identifiers = {
        'provider': plan.namespace.key[0],
        'binding_id': plan.namespace.key[1],
        'tenant_id': plan.namespace.key[2] if len(plan.namespace.key) > 2 else None,
        'app_id': plan.namespace.key[3] if len(plan.namespace.key) > 3 else None,
        'chat_id': plan.chat_id,
        'source_ref': plan.source_ref,
    }
    invalid = sorted(name for name, value in identifiers.items()
                     if not _identifier_ok(value))
    binding = {
        'status': plan.binding_status,
        'reference_present': bool(plan.binding_reference),
        'identifier_fields_invalid': invalid,
        'identifier_values_echoed': False,
        'expected_status': BOUND_STATUS,
    }
    binding_ready = (plan.binding_status == BOUND_STATUS
                     and bool(plan.binding_reference) and not invalid)
    if not binding_ready:
        reasons.append('BINDING_STATUS=' + str(plan.binding_status))
        if invalid:
            reasons.append('INVALID_IDENTIFIER_FIELDS=' + ','.join(invalid))

    # -- target --------------------------------------------------------
    raw_parent = safe_path(Path(plan.studio_root))
    symlink_hit = (_symlink_in_path(Path(plan.group_root))
                   or _symlink_in_path(Path(plan.raw_root))
                   or _symlink_in_path(raw_parent))
    studio = _describe(raw_parent)
    raw = _describe(Path(plan.raw_root))
    target = {
        'studio_root': studio,
        'raw_root': raw,
        'symlink_component': symlink_hit,
        'group_root': _describe(Path(plan.group_root)),
        'group': _group_state(Path(plan.group_root)),
    }
    target_ok = (symlink_hit is None
                 and studio.get('state') == 'EXISTS' and studio.get('kind') == 'DIRECTORY'
                 and raw.get('state') == 'EXISTS' and raw.get('kind') == 'DIRECTORY'
                 and raw.get('private') is True
                 and raw.get('owner_is_caller') is True)
    if not target_ok:
        if symlink_hit:
            reasons.append('SYMLINK_COMPONENT=' + symlink_hit)
        if raw.get('state') != 'EXISTS':
            reasons.append('RAW_ROOT_MISSING')
        elif raw.get('private') is not True:
            reasons.append('RAW_ROOT_NOT_PRIVATE')
        elif raw.get('owner_is_caller') is not True:
            reasons.append('RAW_ROOT_NOT_OWNER')

    # -- key -----------------------------------------------------------
    key = _key_metadata(Path(plan.group_root), allow_key_read=allow_key_read)

    # -- writers -------------------------------------------------------
    lock_path = Path(plan.raw_root) / ('.schema-maintenance-' + plan.group_id + '.lock')
    writers = {
        'quiesce': _quiesce(quiesce_receipt),
        'maintenance_lock': _describe(lock_path),
        'maintenance_lock_effect': 'SERIALIZES_MAINTENANCE_ENTRYPOINTS_ONLY',
        'proof_limit': 'NOT_EVIDENCE_THAT_BUSINESS_WRITERS_STOPPED',
    }

    # -- plan identity --------------------------------------------------
    payload = plan.payload()
    plan_block = {
        'plan_sha256': plan.plan_hash,
        'group_id': plan.group_id,
        'raw_root': str(plan.raw_root),
        'group_root': str(plan.group_root),
        'layout_mode': LAYOUT_MODE,
        'schema_version': payload['schema_version'],
        'plan_payload_keys': sorted(payload),
        'payload': payload,
        'write_footprint': maintenance_write_footprint(plan),
    }

    # -- verdict -------------------------------------------------------
    group_state = target['group']['state']
    if not binding_ready:
        verdict = SOURCE_BINDING_NOT_READY
        branch = 'BLOCKED'
    elif not target_ok:
        verdict = TARGET_NOT_PROVISIONABLE
        branch = 'BLOCKED'
    elif group_state in ('READY',):
        branch = 'REOPEN'
        verdict = REOPEN_AVAILABLE if key.get('usable') else KEY_CUSTODY_MISSING
        if not key.get('usable'):
            reasons.append('REOPEN_KEY_UNUSABLE')
    elif group_state in ('PARTIAL', 'NOT_A_DIRECTORY', 'UNREADABLE'):
        branch = 'PARTIAL_HOLD'
        verdict = PARTIAL_HOLD
        reasons.append('EXISTING_GROUP_NOT_READY')
    elif group_state == 'EMPTY':
        branch = 'NEW'
        verdict = (READY_FOR_NAMED_APPROVAL
                   if writers['quiesce']['valid'] else WRITER_EXCLUSION_NOT_PROVEN)
        if not writers['quiesce']['valid']:
            reasons.append(writers['quiesce']['reason'])
    else:  # NOT_EXISTS
        branch = 'NEW'
        verdict = (READY_FOR_NAMED_APPROVAL
                   if writers['quiesce']['valid'] else WRITER_EXCLUSION_NOT_PROVEN)
        if not writers['quiesce']['valid']:
            reasons.append(writers['quiesce']['reason'])

    report = {
        'format': FORMAT,
        'verdict': verdict,
        'branch': branch,
        'verdict_reasons': reasons,
        'approval': 'NOT_GRANTED_BY_THIS_FUNCTION',
        'writes_performed': 0,
        'binding': binding,
        'target': target,
        'key': key,
        'writers': writers,
        'plan': plan_block,
        'next_human_action': (
            'REQUEST_NAMED_ONE_SHOT_APPROVAL' if verdict == READY_FOR_NAMED_APPROVAL
            else 'RESOLVE_VERDICT_REASONS_THEN_RE_RUN'
        ),
    }
    return PreflightResult(verdict, tuple(reasons), report)


# Fields a Source/M03 owner must supply before any group_id can exist. This list
# is what a target-only preflight returns instead of inventing identifiers.
_BINDING_INPUTS = ('provider', 'binding_id', 'tenant_id', 'app_id',
                   'chat_id', 'source_ref', 'binding_reference', 'binding_status')


def preflight_target(studio_root, *, raw_directory: str = 'Raw') -> PreflightResult:
    """Target-only preflight: no plan, no group_id, no fabricated identity.

    Used when the Source/M03 binding is not yet issued. It answers only "is this
    filesystem a legal Raw parent, and what does it already contain".
    """
    root = Path(studio_root)
    plan_raw = root / raw_directory
    reasons: list[str] = []
    if not root.is_absolute():
        raise ValueError('ABSOLUTE_STUDIO_ROOT_REQUIRED')
    symlink_hit = _symlink_in_path(root) or _symlink_in_path(root / raw_directory)
    studio = _describe(root)
    raw = _describe(root / raw_directory)
    scopes = _describe(root / raw_directory / 'scopes')
    target_ok = (symlink_hit is None
                 and studio.get('kind') == 'DIRECTORY'
                 and raw.get('kind') == 'DIRECTORY'
                 and raw.get('private') is True
                 and raw.get('owner_is_caller') is True)
    if symlink_hit:
        reasons.append('SYMLINK_COMPONENT=' + symlink_hit)
    if raw.get('state') != 'EXISTS':
        reasons.append('RAW_ROOT_MISSING')
    elif raw.get('kind') != 'DIRECTORY':
        reasons.append('RAW_ROOT_NOT_DIRECTORY')
    elif raw.get('private') is not True:
        reasons.append('RAW_ROOT_NOT_PRIVATE')
    elif raw.get('owner_is_caller') is not True:
        reasons.append('RAW_ROOT_NOT_OWNER')

    try:
        raw_children = sorted(entry.name for entry in Path(plan_raw).iterdir())
    except OSError:
        raw_children = []
    existing = []
    if scopes.get('state') == 'EXISTS':
        try:
            existing = sorted(p.name for p in (root / raw_directory / 'scopes').iterdir()
                              if not p.name.startswith('.'))
        except OSError:
            existing = []
            reasons.append('SCOPES_UNREADABLE')

    report = {
        'format': FORMAT,
        'mode': 'TARGET_ONLY',
        'verdict': SOURCE_BINDING_NOT_READY,
        'branch': 'AWAITING_SOURCE_BINDING',
        'verdict_reasons': reasons + ['NO_SOURCE_BINDING_ISSUED'],
        'approval': 'NOT_GRANTED_BY_THIS_FUNCTION',
        'writes_performed': 0,
        'studio_root': studio,
        'raw_root': raw,
        'scopes': scopes,
        'raw_root_children': raw_children,
        'existing_groups': existing,
        'symlink_component': symlink_hit,
        'target_ok': target_ok,
        'binding_inputs_required': list(_BINDING_INPUTS),
        'binding_inputs_values_echoed': False,
        'group_id': None,
        'plan_sha256': None,
        'next_human_action': 'REQUEST_SOURCE_M03_RECEIPT_THEN_RE_RUN_WITH_PLAN',
    }
    return PreflightResult(SOURCE_BINDING_NOT_READY, tuple(report['verdict_reasons']), report)


def plan_from_document(data: dict) -> SchemaPlan:
    """Build the plan exactly the way ``schema_maintenance_cli`` does."""
    from xcsoa_runtime.workspace_prototype.l1_chat_shards import ShardNamespace
    namespace = data['namespace']
    if type(namespace) is not list or len(namespace) != 4:
        raise ValueError('FOUR_FIELD_NAMESPACE_REQUIRED')
    return SchemaPlan(
        Path(data['studio_root']),
        ShardNamespace(*namespace),
        data['chat_id'],
        data['source_ref'],
        data['binding_reference'],
        data.get('binding_status', PENDING_STATUS),
    )
