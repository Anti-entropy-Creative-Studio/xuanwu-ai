"""Private, rebuildable monthly archive deltas. No runtime database or sender.

An authorized local archive job supplies logical Owner records and current
source/retention decisions. Readers must independently supply current policy.
The monthly directory lock serializes export/replay, never an Owner operation.
"""
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
from xcsoa_runtime.platform.file_lock_compat import acquire_file_lock
import json
import os
from pathlib import Path
import re
import shutil
from zoneinfo import ZoneInfo

from xcsoa_runtime.business.studio.studio_reporting import ReportPeriod
from xcsoa_runtime.workspace.storage import canonical, durable_publish, sync_directory
from .lake_rows import DATASETS, FEEDBACK, MESSAGES, SAMPLES, WORK, project_journal, owner_rows

SCHEMA = 'MONTHLY_ANALYSIS_JSONL_V1'
VERSION = re.compile(r'v[0-9]{6,}')
DISPOSITIONS = {'ACTIVE','REVOKED','DELETED','EXPIRED','UNKNOWN'}


def month_window(month, zone):
    if not re.fullmatch(r'[0-9]{4}-(?:0[1-9]|1[0-2])', month):
        raise ValueError('YYYY-MM required')
    year, number = map(int, month.split('-'))
    tz = ZoneInfo(zone)
    start = datetime(year,number,1,tzinfo=tz)
    end = datetime(year+(number==12), number%12+1, 1, tzinfo=tz)
    period = ReportPeriod(start.isoformat(), end.isoformat(), 'monthly')
    a,b = period.bounds
    return dict(local_start=period.start, local_end=period.end, utc_start=a.isoformat(),
                utc_end=b.isoformat(), timezone=zone, boundary='[start,end)')


@contextmanager
def month_lock(root, month, *, write=False):
    month_window(month, 'UTC')
    path = Path(root)/month
    if write:
        path.mkdir(parents=True, mode=0o700, exist_ok=True)
    descriptor = os.open(path,os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        acquire_file_lock(descriptor, shared=(not write))
        yield path
    finally:
        os.close(descriptor)


def versions(path):
    return sorted((p for p in path.iterdir() if VERSION.fullmatch(p.name)),key=lambda p:int(p.name[1:]))


def manifest(path):
    doc = json.loads((path/'MANIFEST.json').read_text())
    if (doc.get('schema') != SCHEMA or doc['version'] != int(path.name[1:])
            or set(doc['datasets']) != set(DATASETS)):
        raise ValueError('invalid monthly manifest')
    return doc


def read_manifest(root,month):
    with month_lock(root,month) as path:
        published = versions(path)
        if not published:
            raise FileNotFoundError('month not yet published')
        return manifest(published[-1])


def materialize(path):
    files = versions(path)
    state = {name:{} for name in DATASETS}
    if not files:
        return state, None
    latest = manifest(files[-1])
    base = latest['base_version']
    for version in range(base, latest['version']+1):
        generation = path/f'v{version:06}'
        doc = manifest(generation)
        if doc['base_version'] != base:
            raise ValueError('snapshot lineage mismatch')
        for name, inventory in doc['datasets'].items():
            sha = hashlib.sha256()
            count = 0
            with (generation/(name+'.jsonl')).open('rb') as rows:
                for line in rows:
                    sha.update(line)
                    record = json.loads(line)
                    state[name][record['event_id']] = record
                    count += 1
            if (sha.hexdigest(),count,len(state[name])) != (inventory['sha256'],inventory['count'],inventory['total_count']):
                raise ValueError('monthly file integrity mismatch: '+name)
    return state,latest


def disposition(row, source_status):
    refs = row['source_refs']
    if not refs:
        return 'UNKNOWN'
    for ref in refs:
        state = source_status(ref)
        if state != 'ACTIVE':
            return state if state in DISPOSITIONS else 'UNKNOWN'
    return 'ACTIVE'


def replay_month(root, month, *, source_status):
    """Integrity-checked, deterministic read. No writes even on first access."""
    with month_lock(root,month) as path:
        state, last = materialize(path)
        if not last:
            raise FileNotFoundError('month not yet published')
        return {name:[row for row in sorted(rows.values(), key=lambda r:(r['utc_at'],r.get('seq',0),r['event_id']))
                      if disposition(row, source_status)=='ACTIVE'] for name,rows in state.items()}


def replay_evaluation(root, month, *, source_status):
    """Reconstruct observed answer/feedback pairs from the authorized frozen cut.

    A missing answer, comparator or external relevance label is unknown. An
    observed correction comparison is not a randomized experiment.
    """
    rows = replay_month(root,month,source_status=source_status)
    feedback = {r['event_id']:r for r in rows[FEEDBACK]}
    scores = {r['parent_event_id']:r for r in rows[SAMPLES] if r.get('parent_event_id')}
    cases = []
    for score in rows[SAMPLES]:
        rating = feedback.get(score.get('parent_event_id'))
        before = scores.get(score.get('before_feedback_ref'))
        link = feedback.get(score.get('comparison_ref'))
        matched = bool(rating and link and before and before.get('parent_event_id') in feedback
                       and link.get('trigger_feedback_ref')==before.get('parent_event_id')
                       and link.get('corrected_answer_ref')==score.get('answer_ref')
                       and link.get('original_answer_ref')==before.get('answer_ref'))
        cases.append(dict(sample_ref=score['event_id'],actual_call=score.get('final_call_ref'),
            actual_context=score.get('consumed_ref'), answer_ref=score.get('answer_ref'),
            label=score['label'] if rating else 'UNKNOWN', source_refs=score['source_refs'],
            candidate_lists=score['retrieval'], resources=score['resources'], profile=score.get('profile'),
            comparison='OBSERVED_BEFORE_AFTER' if matched else 'UNKNOWN',
            before_sample=before['event_id'] if matched else None,
            before_label=before['label'] if matched else 'UNKNOWN',
            relevance_ground_truth='UNKNOWN'))
    invitations = [r for r in rows[FEEDBACK] if r['kind']=='registered_feedback_offered']
    rating_stages = ('recent_memory','correction_outcome')
    rating_offers = {r['outbox_id'] for r in invitations if r.get('stage') in rating_stages and r.get('outbox_id')}
    ratings = {r['outbox_id'] for r in feedback.values() if r['kind']=='feedback'
               and r.get('stage') in rating_stages and r.get('outbox_id')}
    choices = {r['outbox_id'] for r in invitations if r.get('stage')=='correction_choice' and r.get('outbox_id')}
    return dict(samples=cases,observed_samples=len(cases),observed_offers=len({r['event_id'] for r in invitations}),
                rating_offers=len(rating_offers),rated_offers=len(rating_offers & ratings),correction_choice_offers=len(choices),
                denominator_basis='VISIBLE_OWNER_CUT',evaluation_kind='OFFLINE_OBSERVED_REPLAY')


def _publish(path, old, state, delta, header, *, rebase=False, failure_hook=None, before_publish=None):
    version = old['version']+1 if old else 1
    stage = path/'.pending'
    stage.mkdir(mode=0o700, exist_ok=True)
    base = version if not old or rebase else old['base_version']
    doc = dict(header,schema=SCHEMA,version=version,base_version=base,
               publication='BASE' if version==base else 'SUPPLEMENT',datasets={})
    for name in DATASETS:
        rows = (state if rebase else delta)[name]
        data = ''.join(canonical(row)+'\n' for _,row in sorted(rows.items())).encode()
        checksum = hashlib.sha256(data).hexdigest()
        target = stage/(name+'.jsonl')
        # A failed export may have completed these files. Reuse exact bytes
        # only, since Owner cuts and retention policy can change between tries.
        if not target.exists() or hashlib.sha256(target.read_bytes()).hexdigest()!=checksum:
            durable_publish(target,data,replace=True,private=True)
        doc['datasets'][name] = dict(sha256=checksum,count=len(rows),total_count=len(state[name]))
        if failure_hook:
            failure_hook(name)
    # Remove partial writes (durable_publish keeps these on interrupted I/O).
    for orphan in stage.glob('*.pending-*'):
        orphan.unlink()
    durable_publish(stage/'MANIFEST.json',(canonical(doc)+'\n').encode(),replace=True,private=True)
    if before_publish is not None:
        before_publish()
    stage.rename(path/f'v{version:06}')
    sync_directory(path)
    return doc


def _remove_superseded(path, published):
    for generation in versions(path):
        if int(generation.name[1:]) < published['base_version']:
            shutil.rmtree(generation)
    sync_directory(path)


def _filter_retained(state, source_status):
    withheld = Counter()
    for rows in state.values():
        for identifier,row in list(rows.items()):
            status = disposition(row,source_status)
            if status != 'ACTIVE':
                del rows[identifier]
                withheld[status] += 1
    return withheld


def reconcile_retention(root, *, source_status, before_publish=None):
    """Purge expired, deleted or revoked projections across *all* month versions."""
    result = {}
    root = Path(root)
    if not root.is_dir():
        return result
    for directory in sorted(root.iterdir()):
        if not re.fullmatch(r'[0-9]{4}-(?:0[1-9]|1[0-2])', directory.name):
            continue
        with month_lock(root,directory.name,write=True) as path:
            state, old = materialize(path)
            stage = path/'.pending'
            if stage.exists():
                # Keep completed, still-authorized files for normal job retries.
                # Unknown partial bytes and incomplete temporary writes are discarded.
                for staged in stage.iterdir():
                    if staged.name=='MANIFEST.json':
                        staged.unlink()
                        continue
                    reusable = staged.name in {name+'.jsonl' for name in DATASETS}
                    if reusable:
                        try:
                            with staged.open('rb') as f:
                                reusable = all(disposition(json.loads(line),source_status)=='ACTIVE' for line in f)
                        except (ValueError,KeyError,TypeError):
                            reusable = False
                    if not reusable:
                        staged.unlink()
            if not old:
                continue
            denied = _filter_retained(state,source_status)
            published = old
            if denied:
                header = dict(old, retention=dict(denied), publication_reason='RETENTION')
                published = _publish(path,old,state,state,header,rebase=True,before_publish=before_publish)
            _remove_superseded(path,published)
            result[directory.name] = dict(denied)
    return result


def _known_feedback_targets(state):
    refs = set()
    for dataset in (WORK,FEEDBACK,SAMPLES):
        for r in state[dataset].values():
            refs.update(r[k] for k in ('event_id','answer_outbox_id','outbox_id','trigger_feedback_ref')
                        if r.get(k))
    return refs


def _is_supplement(row, targets):
    if 'feedback' not in row['kind'] and 'correction' not in row['kind'] and row['kind']!='postscore_shadow':
        return False
    return any(row.get(k) in targets for k in ('parent_event_id','trigger_feedback_ref','comparison_ref',
                                               'answer_outbox_id','before_feedback_ref','feedback_ref'))


def export_month(root,month,*,events,source_version,source_status,timezone_name='UTC',
                 messages=(),packets=(),prescores=(),deliveries=(),coverage_gaps=(),failure_hook=None,before_publish=None):
    """Export a complete Owner cut or its incremental suffix into one calendar month.

    Later feedback can amend an older month only through an explicit original
    answer or feedback reference. Unknown timestamps are counted, never inferred.
    """
    window = month_window(month,timezone_name)
    with month_lock(root,month,write=True) as path:
        state,old = materialize(path)
        if old and window != old['window']:
            raise ValueError('month timezone or calendar changed')
        denied = _filter_retained(state, source_status)
        watermarks = dict(old['watermarks']) if old else {}
        owner_times = dict(old.get('owner_time_watermarks',{})) if old else {}
        delta = {name:{} for name in DATASETS}
        targets = _known_feedback_targets(state)
        missing_time = Counter()
        versions_seen = set(old['algorithm_versions']) if old else set()
        profiles = set(old['profile_versions']) if old else set()
        schemas = set(old['owner_schemas']) if old else set()
        withheld = Counter()
        def admit(dataset,row):
            time = row['utc_at']
            if time is None:
                missing_time[row['owner']] += 1
                return
            if time < window['utc_start']:
                return
            if time >= window['utc_end'] and not _is_supplement(row, targets):
                return
            status = disposition(row,source_status)
            if status != 'ACTIVE':
                withheld[status] += 1
                return
            for key,bag in (('algorithm_version',versions_seen),('profile',profiles),('schema',schemas),('trace_schema',schemas)):
                if row.get(key):
                    bag.add(str(row[key]))
            key = row['event_id']
            owner_times[row['owner']] = max(owner_times.get(row['owner'],''),time)
            if row.get('seq') is not None:
                owner = row['owner']
                watermarks[owner] = max(watermarks.get(owner,0),row['seq'])
            if dataset in (WORK,FEEDBACK,SAMPLES):
                targets.add(key)
                targets.update(row[k] for k in ('answer_outbox_id','outbox_id') if row.get(k))
            previous = state[dataset].get(key)
            if dataset == MESSAGES and previous and previous.get('content_sha256') == row.get('content_sha256'):
                # L1's source_version advances for unrelated messages in the shard.
                # Retain the cut at which this exact message edition was first exported.
                if 'source_version' in previous:
                    row['source_version'] = previous['source_version']
            if previous != row:
                if previous and row['owner']=='WorkJournal':
                    raise ValueError('conflicting immutable Journal event: '+key)
                state[dataset][key] = row
                delta[dataset][key] = row

        for dataset,projected in project_journal(events):
            admit(dataset,projected)
        for dataset,row in owner_rows(messages,packets,prescores,deliveries):
            admit(dataset,row)

        # Closed datasets can be empty in a supplied cut. Such absence does not
        # establish that the production component never ran.
        gaps = sorted(set(coverage_gaps) | {name+':NO_OBSERVED_ROWS' for name in DATASETS if not state[name]})
        missing = dict(missing_time) if missing_time or not old else old['missing_timestamp']
        retention = dict(denied | withheld) if denied or withheld or not old else old['retention']
        header = dict(month=month,source_version=source_version,window=window,watermarks=watermarks,
            algorithm_versions=sorted(versions_seen),profile_versions=sorted(profiles),owner_schemas=sorted(schemas),
            missing_timestamp=missing,coverage_gaps=gaps,retention=retention,owner_time_watermarks=owner_times,
            collection='EXPLICIT_OWNER_CUT',watermark_basis='OWNER_SEQUENCE_WHERE_AVAILABLE_AND_VERSIONED_EVENT_ID',
            hidden_model_reasoning='UNKNOWN')
        if old and not denied and not any(delta.values()) and all(old.get(k)==v for k,v in header.items()):
            if (path/'.pending').exists():
                shutil.rmtree(path/'.pending')
            _remove_superseded(path,old)
            return old
        # A late amendment stays replayable while the number of generations read by a
        # viewer remains bounded. Rebase the complete retained rows under the existing lock.
        compact = old and old['version'] - old['base_version'] + 1 >= 12
        published = _publish(path,old,state,delta,header,rebase=bool(denied or compact),
                           failure_hook=failure_hook,before_publish=before_publish)
        _remove_superseded(path,published)
        try:
            from xcsoa_ext_overwatch.tap_emitter import emit_overwatch_tap as _ow_tap
            _ow_tap(tap_id=11, layer_enum=6, origin_db_family="W4_FEEDBACK_AND_W5B_LAKE", origin_db_relpath=f"evaluation/monthly_lake/{month}/manifest.json", origin_table_or_stream="lake_rows", origin_primary_key=f"{month}:v{published.get('version', 0)}", origin_revision_or_gen=int(published.get('version', 0) or 0), primary_keys={"month": str(month), "version": int(published.get('version', 0) or 0)}, payload={"month": str(month), "version": published.get("version"), "watermarks": dict(watermarks)}, fact_plane_bitmap=0b100000000)
        except Exception:
            pass
        return published
