"""Read a registered viewer's original Owner records for local analysis."""
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import time

from xcsoa_runtime.workspace.storage import Journal, digest
from m03_registration.canonical_registry import exact_registered_member, resolve_registry_path
from .lake_rows import coordination_bindings, coordination_delivery_events
from .dashboard_sources import RegisteredViewer, readonly_db
from scripts.studio_service_control import _od02_read
from studio_organization import StudioOrganizationStore
from .trace_analysis import read_deliveries
from xcsoa_runtime.execution.outbox import OUTBOX_NAME, Intent, digest as intent_digest
from xcsoa_runtime.context.derived.layout import resolve_summary_layout_root


def _message_anchors(value):
    if isinstance(value, list):
        for item in value:
            yield from _message_anchors(item)
    elif isinstance(value, dict):
        if isinstance(value.get('message_ref'), str):
            yield value
        for item in value.values():
            yield from _message_anchors(item)


class OwnerArchive:
    """One read-only cut, scoped to an operator-selected local M03 principal."""

    def __init__(self, inventory_path, viewer_id, *, retention_days=None, as_of=None, service_ref=None, _sources_only=False):
        if retention_days is not None and (type(retention_days) is not int or retention_days < 1):
            raise ValueError('retention_days must be a positive integer')
        self._retention_days = retention_days
        self.viewer = RegisteredViewer(inventory_path, viewer_id)
        inv = self.viewer.inventory
        with readonly_db(resolve_registry_path(inv['registry'])) as db:
            self._account = exact_registered_member(db,viewer_id,app=inv['app'],tenant=inv['tenant'])
        from xcsoa_runtime.workspace.data_layout import workspace_path
        self.workspace = workspace_path(self.viewer.inventory['studio_root'], self.viewer.inventory.get('storage_layout'))
        now = time.time() if as_of is None else as_of.timestamp()
        self.cutoff = (now - 86400 * retention_days) * 1000 if retention_days else None
        self.messages, self.packets, self.prescores, self.events = [], [], [], []
        self.coverage_gaps, self.journal_cuts = [], []
        self._dispositions, self._current = {}, {}
        self._summary_sources = {}
        self._m11_private_scopes = {}
        self._task_versions = {}
        self._report_grants = {}
        self._snapshot_checksums = set()
        self._snapshot_editions = set()
        self._service_ref = service_ref
        self._policies = {}
        if service_ref is not None:
            manifest = _od02_read(service_ref)
            if _od02_read(manifest['r3_ingress']) != inv:
                raise PermissionError('REPORT_SERVICE_INVENTORY_MISMATCH')
            self._policies = manifest['production_runtime'].get('registered_tasks', {})
        for source, path, cut in self.viewer.sources:
            self._load_source(source, path, cut, now)
        self.messages = [r for ref,r in self._current.items() if self.source_status(ref) == 'ACTIVE']
        self.packets = [r for r in self.packets if self.source_status(r['message_id']) == 'ACTIVE']
        if _sources_only:
            return
        self._load_prescores()
        self._load_works()
        self.deliveries = []
        outbox = self.workspace / OUTBOX_NAME
        if outbox.is_file():
            with readonly_db(outbox) as db:
                db.execute('BEGIN')
                self.deliveries = read_deliveries(db,self.events,viewer_id)
                self._load_coordination_deliveries(db)
        else:
            self.coverage_gaps.append('M11 Outbox unavailable')

    def verify_current(self):
        # Acquire fresh policy and L1 read transactions before releasing a projection.
        # New unrelated messages can arrive while the earlier cut is being rendered.
        current = OwnerArchive(self.viewer.path, self.viewer.viewer, retention_days=self._retention_days,
                               service_ref=self._service_ref, _sources_only=True)
        if (current.viewer.inventory != self.viewer.inventory or current.viewer.sources != self.viewer.sources
                or current._account != self._account):
            raise PermissionError('ARCHIVE_AUTHORITY_CHANGED')
        if any(not current._task_revision_active(e) for e in self._task_versions.values()):
            raise PermissionError('ARCHIVE_TASK_SOURCE_CHANGED')
        if any(not current._report_granted(r) for r in self._report_grants.values()):
            raise PermissionError('REPORT_EXPORT_AUTHORITY_CHANGED')
        for ref, previous in self._current.items():
            if self.source_status(ref) != 'ACTIVE':
                continue
            if not current._anchor_active(previous):
                raise PermissionError('ARCHIVE_SOURCE_CHANGED')

    def source_status(self, ref):
        return self._dispositions.get(ref, 'UNKNOWN')

    def _observe_message(self, row):
        ref = row['message_ref']
        if ref in self._current:
            # A stable ID collision cannot select a different registered chat.
            if self._current[ref]['chat_id'] != row['chat_id']:
                self._dispositions[ref] = 'UNKNOWN'
            return
        self._current[ref] = row
        self._dispositions[ref] = ('EXPIRED' if self.cutoff is not None
                                   and row['event_time_ms'] < self.cutoff else 'ACTIVE')

    def _load_source(self, source, path, cut, now):
        with readonly_db(path) as db:
            for (mid,) in db.execute('SELECT message_id FROM messages WHERE deleted<>0'):
                self._dispositions[mid] = 'DELETED'
        before = None
        while True:
            page = list(self.viewer._records(source, path, cut, before=before, limit=512))
            for row in page:
                row['author_id'] = row['member_id']
                self._observe_message(row)
            if len(page) < 512:
                break
            before = page[-1]['event_time_ms'], page[-1]['message_ref']
        recovery = path.parents[2] / 'sqlite' / 'recovery.sqlite'
        if not recovery.is_file():
            self.coverage_gaps.append('Continuity Owner unavailable')
            return
        with readonly_db(recovery) as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='deferred_captures'").fetchone():
                self.coverage_gaps.append('Continuity history unavailable in legacy source')
                return
            rows = db.execute("""SELECT o.message_id,o.state,o.observation_json,d.batch_ref,
                    d.seal_batch_ref,d.observation_sequence,d.admitted_at_ms,d.segment_number,d.portal_release,
                    d.segment_sequence,b.seal_reason FROM deferred_captures d JOIN observations o
                    USING(observation_ref) LEFT JOIN sealed_capture_batches b ON b.batch_ref=d.seal_batch_ref""")
            for item in rows:
                row = dict(item)
                capture = json.loads(row.pop('observation_json'))
                origin = capture['origin']
                ref = row['message_id']
                if (ref not in self._current and ref not in self._dispositions and row['state'] == 'PENDING_COMMIT'
                        and origin['chat_id'] == source['chat_id'] and origin['tenant_id'] == source['namespace'][2]
                        and origin['app_id'] == source['namespace'][3] and origin['provider_binding_id'] == source['namespace'][1]
                        and origin['sender_id'] in source['senders'] and origin['message_create_time_ms'] >= cut
                        and (source['kind'] != 'PRIVATE' or self.viewer.viewer == origin['sender_id'])
                        and capture['retention']['expires_at_ms'] >= now * 1000):
                    ts = origin['message_create_time_ms']
                    self._observe_message(dict(message_ref=ref, author_id=origin['sender_id'],
                        chat_id=source['chat_id'], source_ref=origin['source_ref'], content_sha256=origin['content_sha256'],
                        message_revision=origin.get('platform_source_revision'), status='PENDING_COMMIT', event_time_ms=ts,
                        utc_at=datetime.fromtimestamp(ts/1000,timezone.utc).isoformat()))
                if ref in self._current and row['portal_release'] == 0:
                    self._current[ref]['workspace_admission'] = 'CAPTURE_ONLY'
                if row['batch_ref']:
                    self.packets.append(row)

    def _load_prescores(self):
        from xcsoa_runtime.workspace.data_layout import summary_paths
        roots = {resolve_summary_layout_root(summary_paths(self.workspace)[0],root_kind='SUMMARIES_ROOT',
                 namespace=tuple(source['namespace'])) for source, _, _ in self.viewer.sources}
        query = """SELECT c.prescore_id, c.payload_json, c.committed_at_ms, d.bundle_id,
                   d.md_sha256, d.created_at_ms, d.valid_until_ms, d.cache_status, d.extractor_version
                   FROM prescore_commits c LEFT JOIN projection_prescores p USING(prescore_id)
                   LEFT JOIN derived_projections d ON d.bundle_id=p.bundle_id AND d.scope_ref=p.scope_ref
                   AND d.md_sha256=p.md_sha256"""
        for root in sorted(roots):
            for path in sorted(root.glob('scopes/*/derived_cache.sqlite')):
                with readonly_db(path) as db:
                    for ref,payload,ts,bundle,md,created,expires,status,version in db.execute(query):
                        data = json.loads(payload)
                        anchors = data.get('source_refs', ())
                        if not anchors or not all(self._anchor_active(a) for a in anchors):
                            continue
                        if bundle and md and bundle == data.get('bundle_id'):
                            handle = f'F0:{bundle}:{md}'
                            summary = dict(summary_ref=handle,summary_revision=1,summary_sha256=md,
                                created_at_ms=created,valid_until_ms=expires,cache_status=status,extractor_version=version)
                            data['summary'] = summary
                            self._summary_sources[handle] = (path, bundle, summary,
                                {a['message_ref'] for a in anchors})
                        self.prescores.append(dict(data,prescore_id=ref,created_at_ms=ts))
                        self._dispositions[ref] = 'ACTIVE'

    def summaries_for_message(self, message_ref):
        """Read authorized, unexpired F0 markdown only when the Message Explorer needs it."""
        result = []
        for path, bundle, summary, refs in self._summary_sources.values():
            if message_ref not in refs:
                continue
            with readonly_db(path) as db:
                db.execute('BEGIN')
                anchors = [dict(r) for r in db.execute(
                    'SELECT message_ref,content_sha256 FROM projection_sources WHERE bundle_id=?',(bundle,))]
                if {a['message_ref'] for a in anchors} != refs or not all(self._anchor_active(a) for a in anchors):
                    continue
                row = db.execute("""SELECT md_body FROM derived_projections WHERE bundle_id=?
                    AND md_sha256=? AND cache_status='CURRENT' AND valid_until_ms>?""",
                    (bundle,summary['summary_sha256'],int(time.time()*1000))).fetchone()
            body = row[0] if row and isinstance(row[0],str) else None
            if body is not None and hashlib.sha256(body.encode()).hexdigest() != summary['summary_sha256']:
                body = None
            result.append(dict(summary, body=body))
        return result

    def _anchor_active(self, anchor):
        ref = anchor.get('message_ref')
        current = self._current.get(ref)
        return bool(current and self.source_status(ref) == 'ACTIVE'
                    and (not anchor.get('chat_id') or anchor['chat_id']==current['chat_id'])
                    and (not anchor.get('content_sha256') or anchor['content_sha256'] == current.get('content_sha256')))

    def _task_revision_active(self,event):
        # Host-task snapshots have their own L1 sender and immutable editions.
        # They are never reclassified as authenticated chat messages.
        origin = self._current.get(event.get('source_ref'))
        proposal = self._current.get(event.get('task_ref'))
        mid, checksum,rev = event.get('task_message_ref'),event.get('task_content_sha256'),event.get('task_revision')
        if (not origin or not proposal or origin['chat_id']!=proposal['chat_id'] or type(rev)!=int or rev<1
                or not mid or not checksum or not all(self._anchor_active(a) for a in (origin,proposal))):
            return False
        chat=origin['chat_id']
        sources=[(p,cut) for source,p,cut in self.viewer.sources if source['chat_id']==chat]
        if len(sources)!=1:
            return False
        path,cut=sources[0]
        with readonly_db(path) as db:
            db.execute('BEGIN')
            head=db.execute("""SELECT event_time_ms FROM messages WHERE message_id=? AND chat_id=? AND deleted=0
                AND sender='host:task-creation' AND representation IN ('HOST_TASK_CREATION','HOST_TASK_TRANSITION')""",
                (mid,chat)).fetchone()
            # Old host-authored snapshots have no Feishu message clock. The
            # signed proposal and transition sources already passed the cut.
            if not head or (head[0] is not None and head[0] < max(cut,self.cutoff or 0)):
                return False
            version=db.execute("""SELECT payload_json FROM message_versions WHERE message_id=?
                AND normalization_status='APPLIED' ORDER BY rowid LIMIT 1 OFFSET ?""",(mid,rev-1)).fetchone()
        if not version:
            return False
        data=json.loads(version[0])
        if (data.get('chat_id')!=chat or data.get('message_id')!=mid or data.get('sender')!='host:task-creation'
                or data.get('representation') not in ('HOST_TASK_CREATION','HOST_TASK_TRANSITION')
                or not isinstance(data.get('content'),str) or hashlib.sha256(data['content'].encode()).hexdigest()!=checksum):
            return False
        body=json.loads(data['content'])
        return ((body.get('kind'),body.get('task_ref'),body.get('audience_ref'))==('task_snapshot',event['task_ref'],chat)
                and (not event.get('assignee_id') or event['assignee_id'] == body.get('assignee_id')))

    def _report_granted(self, event):
        from integration.business_b.registered_weekly_report import report_export_grants
        member = self._account['internal_member_id']
        origin = self._current.get(event.get('source_ref'))
        if not origin or origin['source_kind'] != 'PRIVATE' or event.get('member_id') != member:
            return False
        title = event.get('report_kind')
        grants = report_export_grants(self._policies, member, origin['chat_id'], title)
        proof = event.get('weekly_report_exports') or {}
        if not proof or set(event.get('group_coverage', {})) != set(proof):
            return False
        live_groups = {s['chat_id'] for s, _, _ in self.viewer.sources if s['kind'] != 'PRIVATE'}
        for chat, saved in proof.items():
            live = grants.get(chat)
            if chat not in live_groups or not live or saved != live:
                return False
        if title == 'Weekly Studio Review':
            with readonly_db(resolve_registry_path(self.viewer.inventory['registry'])) as db:
                organization = StudioOrganizationStore(db)
                studios = organization.list_active_studio_ids_for_member_in_transaction(
                    connection=db, member_id=self.viewer.viewer)
                if not any(organization.has_active_studio_boss_assignment(studio_id=studio,
                           member_id=self.viewer.viewer) for studio in studios):
                    return False
        for fact in event.get('group_facts', ()):
            ref = fact.get('group_source') or {}
            chat = ref.get('chat_id')
            source = self._current.get(ref.get('evidence_message'))
            if (chat not in proof or fact.get('member_id') not in proof[chat]['subject_member_ids']
                    or not source or source['chat_id'] != chat or source['content_sha256'] != ref.get('evidence_sha256')
                    or fact.get('source_ref') != source['message_ref']):
                return False
            edition = dict(task_ref=fact.get('task_ref'), task_revision=ref.get('task_revision'),
                task_message_ref=ref.get('message_ref'), task_content_sha256=ref.get('content_sha256'),
                source_ref=source['message_ref'], assignee_id=fact['member_id'])
            if not self._task_revision_active(edition):
                return False
        return True

    def _coordination_active(self, event, *, scope_refs=(), parent_task=None):
        kind = event['kind']
        member = self._account['internal_member_id']
        bindings = coordination_bindings(event)
        task_source=None
        if kind=='registered_task_fact':
            if not self._task_revision_active(event):
                return False
            task_source=event.get('task_message_ref')
        group_editions = {}
        cross_report = kind == 'weekly_report_version' and bool(event.get('group_coverage') or event.get('group_facts'))
        if cross_report:
            if not self._report_granted(event):
                return False
            for fact in event.get('group_facts', ()):
                ref = fact['group_source']
                group_editions[ref['message_ref']] = ref
        if not bindings:
            return False
        for anchor in bindings:
            mid = anchor['message_ref']
            checksum = anchor.get('content_sha256')
            revision = anchor.get('message_revision')
            if (mid, checksum, revision) in self._snapshot_editions:
                continue
            if mid == task_source and checksum == event.get('task_content_sha256'):
                continue
            group = group_editions.get(mid)
            if group and (anchor.get('chat_id'),checksum) == (group['chat_id'],group['content_sha256']):
                continue
            if not self._anchor_active(anchor) or (revision and revision != self._current[mid]['message_revision']):
                return False
        issuer_task = kind == 'registered_task_fact' and event.get('issuer_member_id') == member and bool(task_source)
        issuer_trajectory = (kind == 'l5a_member_trajectory' and parent_task
                             and parent_task.get('issuer_member_id') == member
                             and event['member_id'] == parent_task['assignee_id'])
        if not issuer_task and not issuer_trajectory and event.get('member_id') not in (None, member, self.viewer.viewer):
            return False
        if kind=='weekly_report_version':
            if event.get('member_id') != member or any(f.get('member_id') != member for f in event.get('trajectory', ())):
                return False
            self._dispositions[event['event_id']] = 'ACTIVE'
            if cross_report:
                self._report_grants[event['event_id']] = event
                for mid, ref in group_editions.items():
                    self._dispositions[mid] = 'ACTIVE'
                    self._snapshot_checksums.add((mid, ref['content_sha256']))
        if kind=='l5a_member_trajectory':
            fact = event.get('evidence') or {}
            if (event.get('layer')!='L5A' or fact.get('member_id') != event.get('member_id')
                    or event.get('category')!=fact.get('category') or event.get('source_ref')!=fact.get('source_ref')):
                return False
            if event.get('work_id') is None and event.get('scope_ref') not in scope_refs:
                return False
        if task_source:
            self._task_versions[task_source,event['task_revision']]=event
            self._snapshot_checksums.add((task_source, event['task_content_sha256']))
            self._snapshot_editions.add((task_source, event['task_content_sha256'], event['task_revision']))
            self._dispositions[task_source]='ACTIVE'
        return True

    def _bind_private_m11_scope(self, rows, scopes):
        # Recover the versioned namespace from original prepared source evidence,
        # rather than inferring binding version from an Outbox row or hardcoding it.
        actor = self.viewer.viewer
        for event in rows:
            for anchor in event.get('source_anchors') or ():
                key = (anchor.get('source_evidence') or {}).get('scope_binding')
                if not isinstance(key,list) or len(key)!=10 or digest(key) not in scopes:
                    continue
                provider,binding,tenant,app,version,principal,member,chat,kind,audience = key
                if kind!='p2p' or (principal,member,audience)!=(actor,actor,chat):
                    continue
                if not any(s['kind']=='PRIVATE' and s['chat_id']==chat and s['namespace']==key[:4]
                           for s,_,_ in self.viewer.sources):
                    continue
                ns = digest([provider,tenant,app,binding,version,principal,member,audience])
                recipient = 'recipient-'+hashlib.sha256(('\0'.join([chat,actor,kind,audience])).encode()).hexdigest()[:24]
                self._m11_private_scopes[ns]=(chat,binding,recipient)

    def _load_coordination_deliveries(self, db):
        versions = {e['event_id']: e for e in self.events if e['kind']=='weekly_report_version'}
        has_cycles = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='reminder_occurrence_bindings'").fetchone()
        for namespace,(chat,binding,recipient) in self._m11_private_scopes.items():
            rows=db.execute("""SELECT o.outbox_id,o.attempt,o.state,o.version,o.updated_at,o.provider_message_id,
                o.payload_hash,a.input_hash,a.idempotency_key,a.intent_json,a.state AS action_state FROM outbox_records o JOIN action_runs a
                ON a.action_run_id=o.action_run_id AND a.namespace=o.namespace AND a.idempotency_key=o.idempotency_key
                WHERE o.namespace=? AND a.subject_id=? AND json_extract(a.intent_json,'$.audience_ref')=?
                AND json_extract(a.intent_json,'$.operation') IN ('REMIND','ATTACHMENT')""",
                (namespace,self.viewer.viewer,chat))
            for raw in rows:
                row = dict(raw)
                intent=json.loads(row['intent_json'])
                if (intent.get('payload_hash')!=row['payload_hash']
                        or intent_digest({k:v for k,v in intent.items() if k!='request_id'})!=row['input_hash']
                        or Intent(**dict(intent,source_bindings=tuple(intent.get('source_bindings',())))).key!=row['idempotency_key']):
                    continue
                if row['state']=='SENT' and row['action_state']!='SUCCEEDED':
                    continue
                if intent['operation']=='ATTACHMENT':
                    report=versions.get(intent.get('request_id'))
                    if (not report or intent.get('recipient_binding_id')!=recipient
                            or intent.get('object_version')!=report.get('version')
                            or intent.get('payload_hash')!=(report.get('docx') or {}).get('sha256')):
                        continue
                    records=dict(transport=row)
                else:
                    if (not has_cycles or intent.get('recipient_binding_id')!=binding or
                            not str(intent.get('object_id','')).startswith(('menu-','deadline-'))):
                        continue
                    cycle=db.execute("""SELECT logical_id,outbox_id,series,revision,occurrence_ref,payload
                        FROM reminder_occurrence_bindings WHERE outbox_id=? AND logical_id=? AND revision=?""",
                        (row['outbox_id'],intent['object_id'],intent['object_version'])).fetchone()
                    if not cycle or intent_digest(json.loads(cycle['payload']))!=intent['payload_hash']:
                        continue
                    history=[dict(e) for e in db.execute('SELECT seq,event,at_ms FROM execution_events WHERE outbox_id=? ORDER BY seq',
                                                          (row['outbox_id'],))]
                    response=db.execute("""SELECT status FROM outbox_recipient_responses WHERE outbox_id=? AND namespace=?
                        ORDER BY observed_at DESC,response_ref DESC LIMIT 1""",(row['outbox_id'],namespace)).fetchone()
                    row['recipient_ack']=response[0] if response else 'NO_RESPONSE'
                    bindings = [dict(cycle)]
                    items = {item['logical']:item for item in json.loads(cycle['payload']).get('items', ())}
                    if items:
                        for child in db.execute('SELECT logical_id,outbox_id,series,revision,occurrence_ref,payload '
                                                'FROM reminder_occurrence_bindings WHERE outbox_id=?', (row['outbox_id'],)):
                            if items.get(child['logical_id']) == json.loads(child['payload']):
                                bindings.append(dict(child))
                    records=dict(receipt=row,bindings=bindings,events=history)
                for event in coordination_delivery_events(records,member_id=self._account['internal_member_id']):
                    if self._coordination_active(event):
                        self.events.append(event)

    def _load_works(self):
        groups = defaultdict(set)
        for wid, root in self.viewer.work_roots().items():
            groups[root].add(wid)
        for root, ids in groups.items():
            view = Journal.read_analysis_cut(root/'journal')
            self.journal_cuts.append(dict(cut=view['cut'], prefix_sha256=view['prefix_sha256']))
            if view['incomplete_tail'] or view['rejections']:
                self.coverage_gaps.append('Journal contains an incomplete or rejected record')
            # A Wake has no inbound message of its own. Resolve it through the
            # authorized task's private message and the original wake receipts.
            from xcsoa_runtime.business.coordination.registered_task_wakes import wake_selection
            scopes = {e.get('scope_ref') for e in view['events'] if e['kind'] == 'WORK_CREATED'
                      and e.get('member_id') == self.viewer.viewer and e.get('work_id') in ids}
            for e in view['events']:
                if (e['kind'] == 'registered_task_wake' and e.get('scope_ref') in scopes
                        and self.source_status(e.get('task_ref')) == 'ACTIVE'):
                    try:
                        wake_selection(view['events'], e['work_id'], 1)
                    except (KeyError, ValueError):
                        continue
                    ids.add(e['work_id'])
                    self.viewer._work_roots[e['work_id']] = root
            by_work = defaultdict(list)
            for event in view['events']:
                if event.get('work_id') in ids:
                    by_work[event['work_id']].append(event)
            # A report or wake can cite a Task edition committed by an earlier
            # Work in the same Journal. Verify the immutable L3 edition first.
            for rows in by_work.values():
                for event in rows:
                    if event['kind'] == 'registered_task_fact':
                        self._coordination_active(event)
            report_parents = {}
            for wid, rows in by_work.items():
                # A report's source list or trajectory can carry out-of-scope
                # provenance. Do not expose its metadata through a generic Work.
                coordination = {'registered_task_proposal','registered_task_fact','registered_task_held',
                    'member_recurrence_changed','task_private_followup','registered_service_control',
                    'registered_processing_status','weekly_report_version','l5a_member_trajectory'}
                from integration.business_b.registered_weekly_report import _task_facts
                task_parents = {}
                accepted = []
                for event in rows:
                    kind = event['kind']
                    parent = task_parents.get(event.get('parent_event_id'))
                    if kind in coordination and not self._coordination_active(event, parent_task=parent):
                        continue
                    if kind == 'registered_task_fact':
                        task_parents[event['event_id']] = event
                    elif kind == 'l5a_member_trajectory':
                        if not parent or event.get('evidence') not in _task_facts(parent):
                            continue
                    accepted.append(event)
                rows = accepted
                receipts = {r[k] for r in rows if r['kind']=='registered_feedback_offered'
                            for k in ('provider_message_id','answer_message_id') if r.get(k)}
                # If any historical dependency has disappeared, withhold its derived Work.
                anchors = (a for r in rows for a in _message_anchors(r)
                           if a['message_ref'] not in receipts)
                if not all(self._anchor_active(a) or (a.get('message_ref'), a.get('content_sha256'))
                           in self._snapshot_checksums for a in anchors):
                    self._dispositions[wid] = 'UNKNOWN'
                    continue
                for ref in (wid, *receipts):
                    self._dispositions[ref] = 'ACTIVE'
                self.events.extend(rows)
                scopes = {r['scope_ref'] for r in rows if r['kind']=='WORK_CREATED'
                          and r.get('member_id')==self.viewer.viewer and r.get('scope_ref')}
                self._bind_private_m11_scope(rows,scopes)
                for report in rows:
                    if report['kind'] == 'weekly_report_version':
                        report_parents[report['event_id']] = (scopes, report)
            # The Learning/Project/Member-correction carrier has a runtime scope
            # hash but no work_id. It must match a live principal's Work scope in
            # this same Journal and have independently readable source witnesses.
            for r in view['events']:
                if r['kind'] != 'l5a_member_trajectory' or r.get('work_id') is not None:
                    continue
                claimed = r.get('parent_event_id')
                candidates = report_parents.values()
                if claimed:
                    candidates = [report_parents[claimed]] if claimed in report_parents else []
                for scopes, report in candidates:
                    if (report['seq'] < r['seq'] and r.get('scope_ref') in scopes
                            and r.get('member_id') == report['member_id'] and r.get('evidence') in report['trajectory']
                            and self._coordination_active(r, scope_refs=scopes)):
                        self.events.append(dict(r, parent_event_id=report['event_id']))
                        break
