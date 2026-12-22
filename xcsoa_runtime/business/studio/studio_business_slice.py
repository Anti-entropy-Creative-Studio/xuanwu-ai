"""Four bounded local Studio loops over existing Source/State/Outbox owners.

Host ports supply exact bindings and approvals. This module owns immutable
Journal projections only; it creates no database, worker, sender or agent loop.
"""

class _CleanroomNullObject:

    def __call__(self, *args, **kwargs):
        return None

    def __getattr__(self, _name):
        return self

    def __bool__(self):
        return False
_CLEANROOM_NULL_STUB = _CleanroomNullObject()
from dataclasses import asdict
import json
from pathlib import PurePosixPath
from types import MappingProxyType
import hashlib
from xcsoa_runtime.execution.outbox import Intent
from xcsoa_runtime.execution.outbox import OutboxOwner
from xcsoa_runtime.auth import utc_ms
from xcsoa_runtime.business.teaching.p3_vocabulary_ports import P3VocabularyPreparation
CoordinationProposals = _CLEANROOM_NULL_STUB
SourceLocator = _CLEANROOM_NULL_STUB
_scope = _CLEANROOM_NULL_STUB
from xcsoa_runtime.workspace.storage import canonical
from xcsoa_runtime.workspace.storage import digest

class StudioBusinessSlice:

    def __init__(self, journal, *, vocabulary, coordination, resolve_target=None, authorize_target=None, recipient_binding_id=None, create_followup=None, authorize_simulation=None, vocabulary_bindings=None, material_selections=None):
        if type(vocabulary) is not P3VocabularyPreparation or type(coordination) is not CoordinationProposals or type(coordination.outbox) is not OutboxOwner or (coordination.outbox.allow_commit is not False):
            raise ValueError('ORIGINAL_CAPTURE_ONLY_BUSINESS_OWNERS_REQUIRED')
        self.journal = journal
        self.vocabulary = vocabulary
        self.coordination = coordination
        self.resolve_target = resolve_target
        self.authorize_target = authorize_target
        self.recipient_binding_id = recipient_binding_id
        self.create_followup = create_followup
        self.authorize_simulation = authorize_simulation
        profiles = {} if vocabulary_bindings is None else dict(vocabulary_bindings)
        if any((type(k) is not str or not k or type(v) is not P3VocabularyPreparation or (v.journal is not journal) or (v.ports.sources is not coordination.planner.ports.sources) for k, v in profiles.items())):
            raise ValueError('HOST_SAME_OWNER_VOCABULARY_BINDINGS_REQUIRED')
        self.vocabulary_bindings = MappingProxyType(profiles)
        selections = {} if material_selections is None else dict(material_selections)
        fields = {'course_ref', 'week_ref', 'material_ref', 'material_sha256'}
        if any((type(k) is not str or type(v) is not dict or set(v) != fields or any((type(x) is not str or not x for x in v.values())) for k, v in selections.items())):
            raise ValueError('HOST_ASSIGNMENT_MATERIAL_SELECTION_REQUIRED')
        if profiles and set(profiles) != set(selections):
            raise ValueError('GRADER_AND_SELECTED_MATERIAL_BINDINGS_MUST_MATCH')
        self.material_selections = MappingProxyType({k: MappingProxyType(dict(v)) for k, v in selections.items()})

    def _vocabulary_for(self, assignment_ref):
        if self.vocabulary_bindings:
            if assignment_ref not in self.vocabulary_bindings:
                raise ValueError('APPROVED_ASSIGNMENT_GRADER_NOT_BOUND')
            return self.vocabulary_bindings[assignment_ref]
        return self.vocabulary

    def _material_reader(self, material_ref):
        if not self.vocabulary_bindings:
            return self.vocabulary.ports
        unique = {id(p): p for p in self.vocabulary_bindings.values()}
        matches = [p.ports for p in unique.values() if p.ports.material is not None and p.ports.material.material_ref == material_ref]
        if len(matches) != 1:
            raise ValueError('UNAMBIGUOUS_GRADING_MATERIAL_REQUIRED')
        return matches[0]

    def _selected_material(self, ctx, contract, work):
        required = {'course_ref', 'week_ref', 'material_ref', 'material_sha256'}
        if type(contract) is not dict or set(contract) != required or any((type(v) is not str or not v for v in contract.values())) or (type(work) is not dict) or (type(work.get('revision')) is not int) or (not work.get('id')) or work.get('input_pending'):
            raise PermissionError('CURRENT_SELECTED_MATERIAL_REQUIRED')
        observations = [o for o in work.get('observations', []) if o.get('output_type') == 'StudentMaterial' and o.get('work_id') == work['id'] and (o.get('revision') == work['revision'])]
        if not observations:
            raise PermissionError('ACTUAL_MATERIAL_READ_REQUIRED_BEFORE_GRADE')
        observation = observations[-1]
        result = observation['result']
        actual = dict(course_ref=result.get('course_ref'), week_ref=result.get('week_ref'), material_ref=result.get('material', {}).get('material_ref'), material_sha256=result.get('original_material_sha256'))
        if actual != contract:
            raise PermissionError('SELECTED_WEEK_OR_VERSION_MISMATCH')
        events = [e for e in self.journal.rows if e['kind'] == 'tool_result' and e.get('work_id') == work['id'] and (e.get('revision') == work['revision']) and (e.get('observation_ref') == observation.get('observation_ref')) and (e.get('call_id') == observation.get('call_id'))]
        if len(events) != 1:
            raise PermissionError('ORIGINAL_MATERIAL_TOOL_RESULT_REQUIRED')
        event = events[0]
        ref = event['artifact']
        path = PurePosixPath(ref['ref'])
        if path.is_absolute() or '..' in path.parts or path.parts[:1] != ('observations',):
            raise PermissionError('ORIGINAL_MATERIAL_JOURNAL_ARTIFACT_REQUIRED')
        file = self.journal.root / str(path)
        if any((p.is_symlink() for p in (file, file.parent, self.journal.root))):
            raise PermissionError('MATERIAL_JOURNAL_SYMLINK_REJECTED')
        raw = file.read_bytes()
        if hashlib.sha256(raw).hexdigest() != ref['sha256'] or json.loads(raw) != {k: v for k, v in observation.items() if k != 'artifact'}:
            raise PermissionError('MATERIAL_TOOL_RESULT_CHANGED')
        dispatches = [e for e in self.journal.rows if e['kind'] == 'tool_dispatch' and e.get('call_id') == observation['call_id'] and (e.get('work_id') == work['id']) and (e.get('revision') == work['revision']) and (e['seq'] < event['seq'])]
        if len(dispatches) != 1:
            raise PermissionError('ORIGINAL_MATERIAL_DISPATCH_REQUIRED')
        dispatch = dispatches[0]
        decisions = [e for e in self.journal.rows if e['kind'] == 'decision' and e.get('work_id') == work['id'] and (e.get('revision') == work['revision']) and (e['seq'] < dispatch['seq'])]
        if not decisions or decisions[-1]['value'].get('kind') != 'read' or decisions[-1]['value'].get('tool_ref') != dispatch['tool_ref']:
            raise PermissionError('CONTROLLER_MATERIAL_READ_DECISION_REQUIRED')
        self.coordination.planner.ports.sources.validate_result(ctx, result)
        return dict(contract=contract, work_id=work['id'], input_revision=work['revision'], observation_ref=observation['observation_ref'], artifact=ref, origin='ORIGINAL_CONTROLLER_TOOL_READ_NATIVE_STATUS_SEPARATE')

    def _artifact(self, value):
        raw = canonical(value).encode()
        name = 'studio_business/' + digest(value) + '.json'
        path = self.journal.root / name
        if path.exists():
            if path.read_bytes() != raw:
                raise ValueError('BUSINESS_ARTIFACT_DRIFT')
            return dict(ref=name, sha256=digest(value))
        return self.journal.artifact(name, raw)

    def _load(self, ref):
        if type(ref) is not dict or set(ref) != {'ref', 'sha256'}:
            raise ValueError('EXACT_BUSINESS_ARTIFACT_REQUIRED')
        p = PurePosixPath(ref['ref'])
        if p.is_absolute() or '..' in p.parts or p.parts[:1] != ('studio_business',):
            raise ValueError('BUSINESS_ARTIFACT_SCOPE_REQUIRED')
        path = self.journal.root / str(p)
        if any((p.is_symlink() for p in (path, path.parent, self.journal.root))):
            raise ValueError('BUSINESS_ARTIFACT_SYMLINK')
        raw = path.read_bytes()
        import hashlib
        if hashlib.sha256(raw).hexdigest() != ref['sha256']:
            raise ValueError('BUSINESS_ARTIFACT_DRIFT')
        return json.loads(raw)

    def _sources(self, ctx, anchors):
        messages = [a for a in anchors if 'message_ref' in a]
        if messages:
            self.coordination.planner.ports.validate(ctx, messages)
        for a in anchors:
            if 'material_ref' in a:
                material = self._material_reader(a['material_ref']).read_material(ctx, a['material_ref'])
                if digest(material) != a['material_sha256']:
                    raise ValueError('BUSINESS_MATERIAL_CHANGED')
        if not anchors:
            raise ValueError('BUSINESS_SOURCE_BINDINGS_REQUIRED')

    def _seal(self, ctx, kind, payload, anchors):
        self._sources(ctx, anchors)
        value = dict(schema='STUDIO_BUSINESS_RECEIPT_V1', kind=kind, scope=list(_scope(ctx)), source_bindings=anchors, payload=payload, evidence='LOCAL_SOURCE_BOUND_PROPOSE', model='NO_MODEL_CALL_IN_HANDLER', external_send='NOT_ASSEMBLED')
        return dict(value, receipt=self._artifact(value))

    def validate(self, ctx, value, kind, *, work=None):
        original = self._load(value['receipt'])
        if original != {k: v for k, v in value.items() if k != 'receipt'} or original['kind'] != kind or original['scope'] != list(_scope(ctx)):
            raise PermissionError('BUSINESS_SCOPE_OR_RECEIPT_CHANGED')
        self._sources(ctx, original['source_bindings'])
        if kind == 'homework' and original['payload'].get('selected_material') is not None:
            selected = original['payload']['selected_material']
            if self._selected_material(ctx, selected['contract'], work) != selected:
                raise PermissionError('GRADING_MATERIAL_SELECTION_CHANGED')
        if kind == 'schedule':
            self.coordination.planner.validate_proposal(ctx, original['payload']['proposal'], 'schedule')
        return original['payload']

    def _reports(self, ctx, content, anchors):
        """Two independently admitted audiences. No content on failed target gate."""
        rows = []
        for role in ('personal', 'work'):
            target = None
            try:
                if callable(self.resolve_target) and callable(self.authorize_target):
                    candidate = self.resolve_target(ctx, role)
                    required = {'role', 'provider', 'binding_id', 'tenant_id', 'app_id', 'principal_ref', 'target_ref', 'audience_ref', 'approval_ref'}
                    if type(candidate) is dict and set(candidate) == required and all((type(x) is str and x for x in candidate.values())) and (candidate['role'] == role) and (candidate['provider'] == ctx.binding.provider) and (candidate['binding_id'] == ctx.binding.binding_id) and (candidate['tenant_id'] == ctx.binding.tenant_id) and (candidate['app_id'] == ctx.binding.app_id) and (candidate['principal_ref'] == ctx.principal_id) and (candidate['target_ref'] == candidate['audience_ref']) and (self.authorize_target(ctx, candidate, anchors) is True):
                        target = candidate
            except Exception:
                target = None
            rows.append(dict(role=role, target=target, status='PREVIEW_ONLY' if target else 'HOLD', content=content if target else None, send_status='NOT_ASSEMBLED', acknowledgement='NOT_OBSERVED'))
        if rows[0]['target'] and rows[1]['target'] and (rows[0]['target']['target_ref'] == rows[1]['target']['target_ref']):
            for row in rows:
                row.update(target=None, content=None, status='HOLD', reason='DISTINCT_OWNER_AUDIENCES_REQUIRED')
        return rows

    def review_homework(self, ctx, assignment, *, now, evidence_refs=None, history_assignment_refs=(), selected_material=None, work=None):
        expected = self.material_selections.get(assignment['assignment_ref'])
        if expected is not None and selected_material != dict(expected):
            raise PermissionError('HOST_SELECTED_WEEK_CONTRACT_REQUIRED')
        if selected_material is not None and expected is None:
            raise PermissionError('HOST_SELECTED_WEEK_NOT_BOUND')
        selected = None if selected_material is None else self._selected_material(ctx, selected_material, work)
        vocabulary = self._vocabulary_for(assignment['assignment_ref'])
        result = vocabulary.run(ctx, assignment, now=now, evidence_refs=evidence_refs, history_assignment_refs=history_assignment_refs)
        if result['status'] == 'HOLD':
            return dict(status='HOLD', reason='HOMEWORK_SOURCE_UNAVAILABLE', external_send='NOT_ASSEMBLED')
        grading = result['grading']
        projection = grading['projection']
        members = []
        errors = []
        for member in projection['members']:
            questions = []
            for grade in member.get('questions', []):
                safe = {k: grade[k] for k in ('question_id', 'answer', 'status', 'correctness', 'reason', 'review_required', 'prior_incorrect_assignments')}
                questions.append(safe)
                if grade['correctness'] == 'INCORRECT':
                    errors.append(dict(member_id=member['member_id'], **safe, source=member['source']))
            members.append(dict(member_id=member['member_id'], submission_status=member['submission_status'], questions=questions))
        error_ref = self._artifact(dict(schema='STUDIO_ERROR_RECORDS_V1', assignment_ref=assignment['assignment_ref'], errors=errors, projection_artifact=grading['projection_artifact'], source_bindings=projection['source_bindings']))
        known = any((q['correctness'] in ('CORRECT', 'INCORRECT') for m in members for q in m['questions']))
        payload = dict(status='GRADED_RULE_BOUND' if known else 'UNDETERMINED', assignment_ref=assignment['assignment_ref'], members=members, error_records=error_ref, grading_projection=grading['projection_artifact'], feedback_preview=dict(status='PREVIEW_ONLY', members=members, accepted_answers='WITHHELD'), state_candidate=dict(status='PROPOSE_REQUIRES_EXPLICIT_HOST_APPROVAL', mastery='UNKNOWN'), qualification=vocabulary.ports.relation_evidence)
        if selected is not None:
            payload['selected_material'] = selected
        payload['feedback_preview'].pop('accepted_answers')
        return self._seal(ctx, 'homework', payload, projection['source_bindings'])

    def propose_learning(self, ctx, homework, *, patch, approval_ref, prior_outcome=None, work=None):
        payload = self.validate(ctx, homework, 'homework', work=work)
        adapter = self._vocabulary_for(homework['payload']['assignment_ref']).state_adapter
        if adapter is None:
            return dict(status='HOLD', reason='ORIGINAL_STATE_OWNER_UNAVAILABLE')
        if not any((m['member_id'] == ctx.member_id and m['submission_status'] == 'RECEIVED' for m in payload['members'])):
            return dict(status='HOLD', reason='CURRENT_SELF_SUBMISSION_REQUIRED')
        return adapter.propose(ctx, member_id=ctx.member_id, patch=patch, source_refs=[payload['grading_projection']], approval_ref=approval_ref, prior_outcome=prior_outcome)

    def apply_learning(self, ctx, homework, pending_id, *, approval_ref, work=None):
        payload = self.validate(ctx, homework, 'homework', work=work)
        adapter = self._vocabulary_for(homework['payload']['assignment_ref']).state_adapter
        if adapter is None:
            return dict(status='HOLD', reason='ORIGINAL_STATE_OWNER_UNAVAILABLE')

        def valid(current, refs):
            self.validate(current, homework, 'homework', work=work)
            return refs == [payload['grading_projection']]
        return adapter.apply(ctx, pending_id, approval_ref=approval_ref, validate_sources=valid)

    def task_candidates(self, ctx, task_locators, *, prior_outbox_ids=()):
        planner = self.coordination.planner
        proposals = planner.propose_reminders(ctx, task_locators)
        rows = []
        anchors = []
        for p in proposals:
            value = planner.validate_proposal(ctx, p, 'reminder')
            anchors.extend(p['source_bindings'])
            previous = tuple((oid for oid in prior_outbox_ids if self._task_matches(ctx, oid, value['task_ref'])))
            if value['status'] == 'REMINDER_CANDIDATE':
                owner = self.coordination.reserve_reminder(ctx, p, prior_outbox_ids=previous)
            else:
                owner = dict(status='NO_NEW_RESERVATION', reconciliation=self.coordination.suppress_obsolete(ctx, p, previous))
            rows.append(dict(task_ref=value['task_ref'], status=value['status'], proposal=p, owner=owner))
        content = dict(schema='STUDIO_TASK_REPORT_PREVIEW_V1', tasks=[dict(task_ref=r['task_ref'], status=r['status']) for r in rows])
        return self._seal(ctx, 'tasks', dict(tasks=rows, owner_previews=self._reports(ctx, content, anchors)), anchors)

    def _task_matches(self, ctx, oid, task_ref):
        row = self.coordination.outbox.inspect(ctx, oid)
        if row is None:
            raise PermissionError('PRIOR_OUTBOX_NOT_AUTHORIZED_OR_UNKNOWN')
        return json.loads(row['intent_json'])['object_id'] == task_ref

    def schedule_propose(self, ctx, course_locator, busy_locators, slots):
        p = self.coordination.planner.propose_schedule(ctx, course_locator, busy_locators, slots)
        value = self.coordination.planner.validate_proposal(ctx, p, 'schedule')
        return self._seal(ctx, 'schedule', dict(proposal=p, explanation=[dict(slot=s['slot'], status=s['status'], conflicting_members=s['conflicts'], uncovered_members=s['incomplete_coverage']) for s in value['slots']], calendar_write='NOT_ASSEMBLED'), p['source_bindings'])

    def collaboration_propose(self, ctx, request_locator, target_locator):
        planner = self.coordination.planner
        p = planner.preflight_collaboration(ctx, request_locator, target_locator)
        value = planner.validate_proposal(ctx, p, 'collaboration')
        if value['status'] != 'ALLOWED_FOR_PROPOSE':
            return self._seal(ctx, 'collaboration', dict(status=value['status'], reason=value['reason'], proposal=p), p['source_bindings'])
        if not self.recipient_binding_id:
            return dict(status='HOLD', reason='OWNER_PREVIEW_BINDING_UNAVAILABLE')
        payload = dict(schema='STUDIO_CONTACT_DRAFT_V1', target_id=value['target_id'], purpose=ctx.purpose, status='CONTACT_PROPOSAL_ONLY', contact_permission='NOT_GRANTED', proposal=p, request_locator=asdict(request_locator), target_locator=asdict(target_locator))
        ref = self._artifact(payload)
        intent = Intent('CAPTURE_REPLY', p['proposal_ref'], 1, self.recipient_binding_id, ctx.audience_ref, ctx.purpose, 'business-artifact-' + ref['sha256'], ref['sha256'], tuple(p['source_bindings']), ctx.policy_version, 0, ctx.request_id).checked()
        row = self.coordination.outbox.reserve(ctx, intent)
        payload['outbox'] = dict(outbox_id=row['outbox_id'], state=row['state'], attempt=row['attempt'], platform_result='NOT_RUN')
        return self._seal(ctx, 'collaboration', payload, p['source_bindings'])

    def simulate_followup(self, ctx, collaboration, *, approval_ref):
        """Host-only synthetic receipt; no sender or external delivery state."""
        payload = self.validate(ctx, collaboration, 'collaboration')
        if ctx.binding.provider != 'SYNTHETIC' or not callable(self.authorize_simulation) or self.authorize_simulation(ctx, approval_ref) is not True or (not callable(self.create_followup)):
            return dict(status='HOLD', reason='EXPLICIT_SYNTHETIC_TASK_PORT_REQUIRED')
        if payload.get('status') != 'CONTACT_PROPOSAL_ONLY':
            return dict(status='HOLD', reason='CONTACT_PROPOSAL_REQUIRED')
        planner = self.coordination.planner
        fresh = planner.preflight_collaboration(ctx, SourceLocator(**payload['request_locator']), SourceLocator(**payload['target_locator']))
        if fresh != payload['proposal']:
            raise PermissionError('COLLABORATION_SOURCE_CHANGED')
        row = self.coordination.outbox.inspect(ctx, payload['outbox']['outbox_id'])
        if row is None or row['state'] != 'PENDING' or row['attempt'] != 0:
            return dict(status='HOLD', reason='ORIGINAL_UNSTARTED_OUTBOX_REQUIRED')
        simulation = dict(schema='STUDIO_SYNTHETIC_CONTACT_RECEIPT_V1', status='SIMULATED_ACK_NOT_SENT', collaboration_ref=collaboration['receipt'], approval_ref=approval_ref, external_send=False, platform_ack=False)
        receipt = self._artifact(simulation)
        followup = self.create_followup(ctx, collaboration['receipt'], receipt)
        after = planner.preflight_collaboration(ctx, SourceLocator(**payload['request_locator']), SourceLocator(**payload['target_locator']))
        same = lambda rows: [{k: v for k, v in a.items() if k != 'source_version'} for a in rows]
        if after['payload'] != fresh['payload'] or same(after['source_bindings']) != same(fresh['source_bindings']):
            raise PermissionError('COLLABORATION_CHANGED_DURING_TASK_CREATION')
        return self._seal(ctx, 'collaboration_followup', dict(synthetic_receipt=receipt, followup=followup, original_outbox_state='PENDING', external_send='NOT_ASSEMBLED', source_revalidation='HOST_CURRENT_READ_AFTER_OWN_TASK_INGRESS_NOT_MODEL_TOOL_READ', original_proposal_ref=collaboration['receipt']), after['source_bindings'])

    def simulate_calendar(self, ctx, schedule, slot, *, approval_ref):
        """Separate synthetic receipt after a feasible original proposal only."""
        value = self.validate(ctx, schedule, 'schedule')
        if ctx.binding.provider != 'SYNTHETIC' or not callable(self.authorize_simulation) or self.authorize_simulation(ctx, approval_ref) is not True:
            return dict(status='HOLD', reason='SYNTHETIC_CALENDAR_APPROVAL_REQUIRED')
        selected = [s for s in value['proposal']['payload']['slots'] if s['slot'] == list(slot)]
        if len(selected) != 1 or selected[0]['status'] != 'FEASIBLE_CANDIDATE':
            return dict(status='HOLD', reason='CURRENT_FEASIBLE_SLOT_REQUIRED')
        receipt = dict(schema='STUDIO_SYNTHETIC_CALENDAR_RECEIPT_V1', status='SIMULATED_CALENDAR_CREATED_NOT_PLATFORM', slot=list(slot), schedule_receipt=schedule['receipt'], approval_ref=approval_ref, calendar_write=False, platform_event_id=None)
        return self._seal(ctx, 'calendar_simulation', receipt, schedule['source_bindings'])

    def due_preview(self, ctx, *, limit=32):
        """One original Scheduler read; clock comes from its existing owner."""
        rows = self.coordination.preview_due(ctx, limit=limit)
        candidates = []
        for row in rows:
            intent = json.loads(row['intent_json'])
            if intent['operation'] != 'REMIND':
                continue
            try:
                self._sources(ctx, intent['source_bindings'])
            except Exception:
                return dict(status='HOLD', reason='DUE_PROPOSAL_SOURCE_CHANGED', candidates=[], external_send='NOT_ASSEMBLED')
            candidates.append(dict(outbox_id=row['outbox_id'], idempotency_key=row['idempotency_key'], state=row['state'], attempt=row['attempt'], task_ref=intent['object_id'], due_at_ms=intent['due_at_ms']))
        clock = self.coordination.outbox.clock
        value = dict(schema='STUDIO_DUE_PREVIEW_V1', status='PREVIEW_ONLY', scope=list(_scope(ctx)), candidates=candidates, clock_source='ORIGINAL_OUTBOX_CLOCK', fixture_clock=True if getattr(clock, 'synthetic_only', None) is True else 'UNKNOWN', as_of_ms=utc_ms(clock), external_send='NOT_ASSEMBLED')
        return dict(value, receipt=self._artifact(value))
