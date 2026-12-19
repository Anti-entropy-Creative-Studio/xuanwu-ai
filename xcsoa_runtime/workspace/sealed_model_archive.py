"""Operator evidence for one abandoned model attempt in a physically sealed budget epoch."""
from contextvars import ContextVar
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from .storage import budget_root_ref, digest, fold_budget_reservations

KIND = 'OWNER_SEALED_MODEL_DISPATCH'
DECISION = 'ABANDON_SEALED_MODEL_DISPATCH'
_operator_write = ContextVar('owner_archive_write', default=None)
FIELDS = {'operation_type', 'original_call_id', 'owner_ref', 'owner_operation_id', 'recovery_event_id',
          'archive_sha256', 'receipt_ref', 'receipt_sha256'}


def require(condition):
    if not condition:
        raise ValueError('SEALED_MODEL_DISPATCH_EVIDENCE_REQUIRED')


def eligible(call):
    if (call is None or call.get('stage') != 'UNKNOWN'
            or call.get('owner_unresolved') is not True or call.get('ambiguous_owner_event')
            or call.get('legacy_receipt_misrelease') or call.get('owner_receipt')):
        return False
    usage = call.get('usage')
    if usage is not None and not (isinstance(usage, dict) and all(v is None for v in usage.values())):
        return False
    if call.get('backend_started') is not False or call.get('backend_completed') is not False:
        return False
    if all(call.get(key) is False for key in ('submit_intent', 'submit_attempted', 'request_sent')):
        return not call.get('provider_receipt_ref')
    return call.get('submission_state') in (None, 'NOT_SUBMITTED', 'SUBMIT_ATTEMPTED')


def _private_bytes(path):
    require(path == path.resolve(strict=True))
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1
                and stat.S_IMODE(info.st_mode) == 0o400)
        data = stream.read()
        after = path.lstat()
        require(os.path.samestat(info, after) and info.st_mtime_ns == after.st_mtime_ns
                and after.st_ctime_ns == info.st_ctime_ns and len(data) == info.st_size)
        return data


def stamp(path):
    info = path.lstat()
    return (info.st_dev, info.st_ino, info.st_uid, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


@dataclass(frozen=True)
class DispatchPermit:
    work_id: str
    call_id: str
    owner_ref: str
    identities: tuple

    def matches(self, wid, cid, call):
        if (wid, cid, call.get('owner_ref')) != (self.work_id, self.call_id, self.owner_ref):
            return False
        try:
            return eligible(call) and all(stamp(path) == expected for path, expected in self.identities)
        except OSError:
            return False


def permits_write(trace, wid, eid, fields, ref):
    return _operator_write.get() == (trace, wid, eid, fields, ref)


_ARCHIVE_PROOF_CACHE = {}


def archive_proof(studio, policy, journal, active_account, shared_root, *, allow_superseded_account=False):
    cache_key = (
        str(studio),
        digest(policy) if isinstance(policy, dict) else None,
        budget_root_ref(journal.root),
        active_account.get('account_ref') if isinstance(active_account, dict) else None,
        active_account.get('root_ref') if isinstance(active_account, dict) else None,
        str(shared_root),
        bool(allow_superseded_account),
    )
    cached = _ARCHIVE_PROOF_CACHE.get(cache_key)
    if cached is not None:
        cached_proof, cached_witnessed = cached
        try:
            if all(stamp(p) == exp for p, exp in cached_witnessed.items()):
                return dict(cached_proof), dict(cached_witnessed)
        except OSError:
            pass
    proof, witnessed = _archive_proof_uncached(studio, policy, journal, active_account, shared_root, allow_superseded_account=allow_superseded_account)
    if len(_ARCHIVE_PROOF_CACHE) >= 32:
        _ARCHIVE_PROOF_CACHE.clear()
    _ARCHIVE_PROOF_CACHE[cache_key] = (dict(proof), dict(witnessed))
    return proof, witnessed


def _archive_proof_uncached(studio, policy, journal, active_account, shared_root, *, allow_superseded_account=False):
    """Read-only. The caller supplies the original deployment Owner's pinned policy."""
    require(set(policy) == {'decision','archive_id','archive_sha256','work_id','model_call_id',
                            'scope_ref','origin_root_ref','active_account_ref'})
    wid, cid = policy['work_id'], policy['model_call_id']
    require(policy['decision'] == DECISION and re.fullmatch(r'[0-9a-f]{64}', policy['archive_sha256'])
            and (active_account['account_ref'] == policy['active_account_ref'] or allow_superseded_account)
            and active_account['root_ref'] == budget_root_ref(shared_root)
            and policy['origin_root_ref'] == budget_root_ref(journal.root)
            and re.fullmatch(r'[A-Za-z0-9_-]{1,128}', policy['archive_id']))
    archive = Path(studio)/'ColdArchive'/'Backups'/policy['archive_id']
    require(archive == archive.resolve(strict=True) and archive.stat().st_uid == os.getuid()
            and stat.S_IMODE(archive.stat().st_mode) == 0o500)
    manifest_path = archive/'SHA256SUMS.txt'
    index_stamp = stamp(manifest_path)
    manifest = _private_bytes(manifest_path)
    require(hashlib.sha256(manifest).hexdigest() == policy['archive_sha256'])
    entries = {}
    for line in manifest.decode('utf-8').splitlines():
        sha, name = line.split('  ', 1)
        path = Path(name)
        require(re.fullmatch(r'[0-9a-f]{64}', sha) and not path.is_absolute()
                and name == str(path) and '..' not in path.parts and name not in entries)
        entries[name] = sha
    children = tuple(archive.rglob('*'))
    directories = {archive}
    files = set()
    for child in children:
        info = child.lstat()
        if stat.S_ISDIR(info.st_mode):
            require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o500)
            directories.add(child)
        else:
            files.add(str(child.relative_to(archive)))
    require(files == set(entries) | {'SHA256SUMS.txt'})
    witnessed = {path: stamp(path) for path in directories}
    witnessed[manifest_path] = index_stamp
    def verified(name):
        path = archive/name
        witnessed[path] = stamp(path)
        raw = _private_bytes(archive/name)
        require(hashlib.sha256(raw).hexdigest() == entries[name])
        return raw
    essential = {'MANIFEST_DETAILS.json', 'journal/events.jsonl', 'native-lease'}
    require(essential <= entries.keys())
    for name in entries.keys() - essential:
        verified(name)
    details = json.loads(verified('MANIFEST_DETAILS.json'))
    require(details['old_account'] != details['new_account'] == policy['active_account_ref']
            and active_account['account_ref'] != details['old_account']
            and (allow_superseded_account or details['new_account'] == active_account['account_ref'])
            and details['old']['events_sha256'] == entries['journal/events.jsonl']
            and details['old']['lease_sha256'] == entries['native-lease']
            and details['old']['anchor'] == hashlib.sha256(wid.encode()).hexdigest()[:16])
    raw = verified('journal/events.jsonl')
    require(raw.endswith(b'\n'))
    ledger = fold_budget_reservations([json.loads(line) for line in raw.splitlines()])
    require(ledger['account']['account_ref'] == details['old_account']
            and ledger['account']['root_ref'] == active_account['root_ref'])
    pending = set(ledger['unresolved']) | set(ledger['uncertain'])
    require(len(pending) == 1)
    reservation, = [r for r in ledger['reservations'].values() if r['event_id'] in pending]
    attempt = reservation['reservation']['attempt']
    lease = json.loads(verified('native-lease'))
    require(attempt['work_id'] == wid and attempt['call_ref'] == cid == lease['attempt_ref']
            and attempt['origin_root_ref'] == policy['origin_root_ref'] and lease['phase'] == 'READY')
    return dict(policy, old_account_ref=details['old_account'], reservation_ref=reservation['event_id'],
                lease_sha256=entries['native-lease'], ledger_sha256=entries['journal/events.jsonl'],
                work_revision=attempt['work_revision'], outcome='UNKNOWN'), witnessed


def bind_archived_dispatch(trace, *, studio, policy, active_account, shared_root, append=False):
    """Operator appends; product consumption only verifies. Original call and accounting stay UNKNOWN."""
    journal = trace.journal
    proof, witnessed = archive_proof(studio, policy, journal, active_account, shared_root, allow_superseded_account=not append)
    wid, cid = proof['work_id'], proof['model_call_id']
    with journal._mutex:
        state = trace.state(wid)
        require(state and state['identity']['scope_ref'] == proof['scope_ref'])
        call = state['calls'].get(cid)
        require(eligible(call) and state['created_event']['work_id'] == wid and call['work_revision'] == proof['work_revision']
                and call['owner_operation_id'] == cid)
        rows = journal.committed_work_events(wid)
        marks = [r for r in rows if r['kind'] == 'RECOVERY_UNCERTAINTY_DETECTED'
                 and r.get('operation_type') == 'MODEL' and r['original_call_id'] == cid
                 and r['owner_ref'] == call['owner_ref'] and r['owner_operation_id'] == cid]
        require(len(marks) == 1)
        receipt = dict(proof, recovery_event_id=marks[0]['event_id'], owner_ref=call['owner_ref'])
        sha = digest(receipt)
        ref = dict(ref='receipts/owner-archive-'+sha+'.json', sha256=sha)
        fields = dict(operation_type='MODEL', original_call_id=cid, owner_ref=call['owner_ref'], owner_operation_id=cid,
                      recovery_event_id=marks[0]['event_id'], archive_sha256=proof['archive_sha256'],
                      receipt_ref=ref['ref'], receipt_sha256=sha)
        reason = 'OWNER_MANUALLY_ARCHIVED:'+sha
        closure = dict(outcome='UNKNOWN', reason_ref=reason, external_unknown_refs=[cid])
        marker = state.get('dispatch_archive')
        closed = state.get('closed_event')
        if marker is not None:
            require(marker == fields)
        if closed is not None:
            require(marker == fields and all(closed.get(k) == v for k,v in closure.items()))
        def current_evidence():
            return all(stamp(path) == expected for path, expected in witnessed.items())
        require(current_evidence())
        if append:
            require(all(k == 'MODEL' and key == cid for k,key,_ in _unresolved(state)))
            if (journal.root/ref['ref']).exists():
                journal.verify_artifacts([ref])
            else:
                require(marker is None and journal.artifact(ref['ref'], receipt, bind=True) == ref)
            if marker is None:
                event_id = 'owner-archive:'+sha
                token = _operator_write.set((trace, wid, event_id, fields, ref))
                try:
                    trace._record_v2(KIND, wid, event_id, None, current_evidence, fields,
                                     artifact_reference=ref)
                finally:
                    _operator_write.reset(token)
            if closed is None:
                trace.record('WORK_CLOSED', work_id=wid, event_id='closed:'+wid, **closure)
        receipt_path = journal.root/ref['ref']
        witnessed[receipt_path] = stamp(receipt_path)
        journal.verify_artifacts([ref])
        require(current_evidence())
        state = trace.state(wid)
        require(state.get('dispatch_archive') == fields and state['state'] == 'CLOSED'
                and all(state['closed_event'].get(k) == v for k,v in closure.items()))
        trace._sealed_dispatch = DispatchPermit(wid, cid, fields['owner_ref'], tuple(witnessed.items()))
        return dict(status='OWNER_MANUALLY_ARCHIVED', operation_status='UNKNOWN', receipt_sha256=sha)


def _unresolved(state):
    from .work_trace import unresolved_operations
    return unresolved_operations(state)
