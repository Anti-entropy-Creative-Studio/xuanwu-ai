"""Tutor projections over original Controller/L1 facts; no model, ingress or DB.

E owns authenticated input/Revision. D owns generated teaching and Registry
observations. This adapter never supplies an explanation or invents proficiency.
"""
from pathlib import Path
import hashlib
import json
from xcsoa_runtime.business.teaching.vocabulary import canonical
from xcsoa_runtime.business.teaching.vocabulary import content_hash
from xcsoa_runtime.business.teaching.vocabulary import grade_answers


METHOD_POLICY={
    'source':'precision-tutor method reference; not Active Skill activation',
    'skill_sha256':'de7d82faa25f8c4bb4ed95cd6c712b645c4ba55f9657ba927b38b4deddaa36e8',
    'rules':['Use permitted course evidence; unknown history means UNKNOWN and diagnosis',
        'Give a compact bridge when prerequisites were not taught',
        'Ask exactly the one supplied diagnostic question, preserving its wording',
        'Inspect the first blocking error; give the smallest useful hint',
        'Adjust from actual feedback, then request retrieval or near transfer',
        'One answer does not prove mastery, retention, transfer or learner benefit']}


class TutorEpisode:
    """Small source-bound lesson record, consuming the one existing work state.

    authorize_episode(ctx,work_id,revision,member_id,lesson_ref) -> exact True from
    original E/P4. Readers return original-owner DTOs, not self-declared grants.
    read_material returns {material,source_bindings}; model sees no answer key in
    context. model_evidence is D's trace attestation; absent evidence is UNKNOWN.
    """
    def __init__(self,journal,controller,*,read_material,read_learning_context,read_feedback,
                 authorize_episode,model_evidence=None,require_observed_feedback=False,source_view=None):
        self.journal=journal;self.controller=controller;self.read_material=read_material
        self.read_learning_context=read_learning_context;self.read_feedback=read_feedback
        self.authorize_episode=authorize_episode;self.model_evidence=model_evidence
        self.require_observed_feedback=require_observed_feedback
        self.source_view=source_view

    def _current(self,ctx,work_id,revision,lesson_ref):
        if (type(revision) is not int or revision<1 or not callable(self.authorize_episode) or
                self.authorize_episode(ctx,work_id,revision,ctx.member_id,lesson_ref) is not True):
            raise ValueError('CURRENT_TUTOR_SCOPE_REQUIRED')
        work=self.controller.works.get(work_id)
        if work is None or work['revision']!=revision:raise ValueError('STALE_TUTOR_REVISION')
        view=self.controller.view(work)
        if view['work_id']!=work_id or view['revision']!=revision:raise ValueError('TUTOR_WORK_MISMATCH')
        return work,view

    def _material(self,ctx,material_ref,sha,lesson_ref):
        pack=self.read_material(ctx,material_ref)
        if (type(pack) is not dict or type(pack.get('material')) is not dict
                or not pack.get('source_bindings')):raise ValueError('MATERIAL_SOURCE_REQUIRED')
        m=pack['material']
        if (content_hash(m)!=sha or m.get('material_ref')!=material_ref or m.get('lesson_ref')!=lesson_ref
                or m.get('schema')!='TUTOR_MATERIAL_V1' or m.get('subject') not in ('English','CS')
                or type(m.get('text')) is not str or type(m.get('question')) is not dict):
            raise ValueError('TUTOR_MATERIAL_DRIFT')
        q=m['question']
        if (type(q.get('question_id')) is not str or not q['question_id']
                or type(q.get('prompt')) is not str or not q['prompt']):
            raise ValueError('ONE_EXPLICIT_QUESTION_REQUIRED')
        return pack

    def _save(self,value):
        raw=canonical(value).encode();name='p4_tutor/'+content_hash(value)+'.json'
        path=self.journal.root/name
        if path.exists():
            if path.read_bytes()!=raw:raise ValueError('TUTOR_ARTIFACT_DRIFT')
            ref=dict(ref=name,sha256=hashlib.sha256(raw).hexdigest())
        else:ref=self.journal.artifact(name,raw)
        return dict(ref,work_id=value['work_id'],input_revision=value['input_revision'],
                    member_id=value['member_id'],lesson_ref=value['lesson_ref'])

    def _load(self,ctx,ref,revision):
        self._current(ctx,ref['work_id'],revision,ref['lesson_ref'])
        return self._artifact(ctx,ref)

    def _artifact(self,ctx,ref):
        """Hash/binding checks after caller's current work/P4 admission."""
        if ref['member_id']!=ctx.member_id:raise ValueError('TUTOR_MEMBER_MISMATCH')
        rel=Path(ref['ref'])
        if rel.is_absolute() or '..' in rel.parts or rel.parts[0]!='p4_tutor':
            raise ValueError('TUTOR_ARTIFACT_SCOPE')
        path=self.journal.root/rel
        if path.is_symlink():raise ValueError('TUTOR_ARTIFACT_SYMLINK')
        raw=path.read_bytes()
        if hashlib.sha256(raw).hexdigest()!=ref['sha256']:raise ValueError('TUTOR_ARTIFACT_DRIFT')
        value=json.loads(raw)
        if any(value[k]!=ref[k] for k in ('work_id','member_id','lesson_ref','input_revision')):
            raise ValueError('TUTOR_ARTIFACT_BINDING')
        return value

    def _feedback_record(self,ctx,context,feedback_ref,revision,work,*,historical=False):
        """Validate original L1 + question association, without grading/saving.

        historical is used only for already observed retained feedback; current
        Handler calls retain the strict latest-ingress default.
        """
        if type(historical) is not bool:raise ValueError('EXPLICIT_HISTORY_FLAG_REQUIRED')
        if revision<=context['input_revision']:raise ValueError('NEW_FEEDBACK_REVISION_REQUIRED')
        record=self.read_feedback(ctx,feedback_ref)
        # Aggregate chat version may advance after a later reply. Historical
        # observation identity still requires exact original message/hash/revision;
        # current Handler calls keep exact source_version equality as before.
        version_ok=record.get('source_version')==feedback_ref.get('source_version')
        if historical:
            version_ok=(type(record.get('source_version')) is int and type(feedback_ref.get('source_version')) is int
                        and record['source_version']>=feedback_ref['source_version'])
        if (record.get('member_id')!=ctx.member_id or record.get('binding_id')!=ctx.binding.binding_id
                or record.get('archival_status')!='STORED' or not version_ok
                or any(record.get(k)!=feedback_ref.get(k) for k in
                    ('source_ref','message_ref','message_revision','content_sha256'))
                or hashlib.sha256(record['content'].encode()).hexdigest()!=record['content_sha256']):
            raise ValueError('TRUSTED_FEEDBACK_SOURCE_REQUIRED')
        inputs=work['inputs'] if historical else work['inputs'][-1:]
        matches=[row for row in inputs if row['message_ref']==record['message_ref'] and row['text']==record['content']]
        if len(matches)!=1:raise ValueError('FEEDBACK_NOT_CURRENT_INGRESS_INPUT' if not historical else
                                           'FEEDBACK_NOT_ORIGINAL_WORK_INPUT')
        if feedback_ref.get('response_format')=='NATURAL_TEXT':
            bound=self.natural_feedback_reference(work,revision)
            if (bound is None or any(bound.get(k)!=feedback_ref.get(k) for k in
                    ('source_ref','message_ref','message_revision','content_sha256','response_format','episode_ref'))
                    or type(feedback_ref.get('source_version')) is not int
                    or feedback_ref['source_version']<bound['source_version']
                    or bound.get('episode_ref')!=content_hash(context)):
                raise ValueError('HOST_BOUND_NATURAL_ANSWER_REQUIRED')
            # Association metadata comes from the explicit host binding. The
            # answer remains the exact original authenticated member text.
            body=dict(schema='TUTOR_FEEDBACK_V1',work_id=context['work_id'],
                episode_ref=content_hash(context),lesson_ref=context['lesson_ref'],
                question_id=context['question']['question_id'],question_revision=context['input_revision'],
                material_sha256=context['material_sha256'],answer=record['content'])
            return record,body
        def pairs(rows):
            value={}
            for k,v in rows:
                if k in value:raise ValueError('DUPLICATE_FEEDBACK_FIELD')
                value[k]=v
            return value
        body=json.loads(record['content'],object_pairs_hook=pairs,parse_constant=lambda _:
            (_ for _ in ()).throw(ValueError('NONFINITE_FEEDBACK')))
        required={'schema','work_id','episode_ref','lesson_ref','question_id','question_revision','material_sha256','answer'}
        if (type(body) is not dict or set(body)!=required or body['schema']!='TUTOR_FEEDBACK_V1'
                or body['work_id']!=context['work_id'] or body['episode_ref']!=content_hash(context)
                or body['lesson_ref']!=context['lesson_ref'] or body['question_id']!=context['question']['question_id']
                or type(body['question_revision']) is not int or body['question_revision']!=context['input_revision']
                or body['material_sha256']!=context['material_sha256']):
            raise ValueError('FEEDBACK_QUESTION_LESSON_REVISION_MISMATCH')
        return record,body

    def natural_feedback_reference(self,work,revision):
        """Read an explicit host association in the original journal, never infer
        that arbitrary conversational text is an answer to an old question.
        """
        rows=[row['feedback_source'] for row in self.journal.committed_ingress_view()['events']
            if row['kind']=='tutor_natural_answer_bound' and row.get('work_id')==work['id']
            and row.get('input_revision')==revision]
        unique={content_hash(row):row for row in rows}
        if len(unique)>1:raise ValueError('NATURAL_ANSWER_BINDING_CONFLICT')
        return next(iter(unique.values())) if unique else None


    def _observed_attempts(self,ctx,work,snapshot,context_ref):
        """Current authorized feedback observations, not a second learner store."""
        context=self._artifact(ctx,context_ref);attempts=[];sources=[];seen=set()
        for item in snapshot['observations']:
            ref=item.get('result',{}).get('tutor_feedback_ref')
            if (type(ref) is not dict or ref.get('work_id')!=work['id'] or ref.get('member_id')!=ctx.member_id
                    or type(ref.get('input_revision')) is not int or ref['input_revision']>work['revision']):
                continue
            feedback=self._artifact(ctx,ref)
            if feedback.get('context_ref')!=context_ref:continue
            if (feedback.get('schema')!='TUTOR_FEEDBACK_OBSERVATION_V1'
                    or item.get('work_id')!=work['id'] or item.get('revision')!=ref['input_revision']
                    or feedback!=item['result'].get('observation')):
                raise ValueError('TUTOR_ATTEMPT_BINDING')
            record,body=self._feedback_record(ctx,context,feedback['feedback_source'],ref['input_revision'],work,
                                             historical=True)
            identity=(ref['input_revision'],record['message_ref'])
            if identity in seen:raise ValueError('TUTOR_ATTEMPT_NOT_UNIQUE')
            seen.add(identity)
            attempts.append(dict(input_revision=ref['input_revision'],feedback_observation_ref=item['observation_ref'],
                learner_answer=body['answer'],observed_correctness=feedback['grade']['correctness']))
            if feedback['feedback_source'] not in sources:sources.append(feedback['feedback_source'])
        return sorted(attempts,key=lambda row:row['input_revision']),sources


    def _teaching_intent(self,context,*,work_id,input_revision,context_observation_ref,phase,
                         feedback=None,feedback_observation_ref=None):
        """S2-TUTOR-INTENT-01: reference-only stage purpose, not generated teaching.

        Called only after original context/material/current-scope admission.
        A rule quotation is source evidence; a correction token can still be the
        whole answer. The model retains responsibility for both judgments.
        """
        if (type(context) is not dict or context.get('schema')!='TUTOR_CONTEXT_V1' or context.get('work_id')!=work_id
                or type(input_revision) is not int or type(context.get('input_revision')) is not int
                or input_revision<context['input_revision']
                or type(context_observation_ref) is not str or not context_observation_ref
                or not context.get('source_bindings') or type(context.get('material_ref')) is not str or not context['material_ref']
                or type(context.get('material_sha256')) is not str or len(context['material_sha256'])!=64
                or type(context.get('question')) is not dict
                or type(context['question'].get('question_id')) is not str or not context['question']['question_id']):
            raise ValueError('TUTOR_TEACHING_INTENT_CURRENT_BINDING_REQUIRED')
        grade=None
        if phase=='QUESTION_READY':
            if input_revision!=context['input_revision'] or feedback is not None or feedback_observation_ref is not None:
                raise ValueError('TUTOR_TEACHING_INTENT_QUESTION_PHASE')
            mode='SOURCE_RULE_AND_BOUND_QUESTION';remaining='ANSWER_BOUND_QUESTION'
        elif phase=='FEEDBACK_PENDING':
            if input_revision<=context['input_revision'] or feedback is not None or feedback_observation_ref is not None:
                raise ValueError('TUTOR_TEACHING_INTENT_UNASSESSED_PHASE')
            mode='AWAIT_ACTUAL_FEEDBACK';remaining='NOT_YET_ASSESSED'
        elif phase=='FEEDBACK_OBSERVED':
            if (type(feedback) is not dict or feedback.get('schema')!='TUTOR_FEEDBACK_OBSERVATION_V1'
                    or feedback.get('work_id')!=work_id or feedback.get('input_revision')!=input_revision
                    or feedback.get('member_id')!=context['member_id'] or feedback.get('lesson_ref')!=context['lesson_ref']
                    or input_revision<=context['input_revision']
                    or feedback.get('question_id')!=context['question']['question_id']
                    or type(feedback.get('context_ref')) is not dict
                    or feedback['context_ref'].get('sha256')!=content_hash(context)
                    or type(feedback_observation_ref) is not str or not feedback_observation_ref):
                raise ValueError('TUTOR_TEACHING_INTENT_ACTUAL_FEEDBACK_REQUIRED')
            grade=feedback.get('grade',{}).get('correctness')
            modes={'INCORRECT':('CHECKPOINT_QUESTION_AND_SAME_QUESTION_RETRY','CONSTRUCT_TARGET_REPAIR'),
                   'CORRECT':('SOURCE_REVIEW_AND_RETRIEVAL','EXPLAIN_RULE_FROM_MEMORY'),
                   'UNDETERMINED':('CLARIFY_FEEDBACK_BASIS','CLARIFY_ANSWER_OR_BASIS')}
            if grade not in modes:raise ValueError('TUTOR_TEACHING_INTENT_FEEDBACK_STATUS')
            mode,remaining=modes[grade]
        else:raise ValueError('TUTOR_TEACHING_INTENT_PHASE')
        return dict(schema='TUTOR_TEACHING_INTENT_V1',derived_only=True,permission_effect='NONE',
            work_id=work_id,input_revision=input_revision,question_revision=context['input_revision'],
            question_id=context['question']['question_id'],context_observation_ref=context_observation_ref,
            material_ref=context['material_ref'],material_sha256=context['material_sha256'],
            feedback_observation_ref=feedback_observation_ref,observed_correctness=grade,
            response_mode=mode,learner_remaining_work=remaining,
            rule_delivery='VERBATIM_VISIBLE_GENERAL_RULE',
            source_fidelity='Keep the source proposition, subject and negation intact. Use an exact visible general-rule quote; do not reassert it in changed wording.',
            adjustment_form='Ask one actionable checking question and invite the appropriate learner action; do not supply the constructed repair.',
            withholding_scope='INSTRUCTIONAL_HINTS_AND_EXAMPLES_NOT_ORIGINAL_ANSWER_RECORD',
            withheld=['target_answer','target_replacement_token','parenthetical_unique_repair','completed_target_trace'],
            hint_boundary='A sole repair word is still the target answer. Leave its selection or construction to the learner, including in examples and parentheses.',
            evidence_limit="Use only this request's visible source. A source quote is not permission to disclose a target solution.",
            error_cause='NOT_DIAGNOSED',learner_effect='NOT_EVALUATED')

    def reviewable_reply_admission(self, ctx, work_id, expected_revision, lesson_ref):
        """Original Owner's deterministic entry checks, without accepting a Task."""
        c = self.controller
        with c.lock:
            work, _ = self._current(ctx, work_id, expected_revision, lesson_ref)
            if c.task_obligation_owner is not self:
                raise ValueError('CURRENT_TUTOR_CONTRACT_OWNER_REQUIRED')
            mid = ctx.envelope.message.message_id
            if not work['inputs'] or work['inputs'][-1]['message_ref'] != mid:
                raise ValueError('TUTOR_REQUEST_ANCHOR_MISMATCH')
            selection = dict(purpose='REVIEWABLE_TEXT', lesson_ref=lesson_ref,
                             message_ref=mid, event_id=ctx.envelope.event_id, payload_hash=ctx.envelope.payload_hash)
            prior = c._latest_task_row(work_id)
            if prior and prior['contract']['work_revision'] == expected_revision:
                if prior['contract'].get('business_request') != selection:
                    raise ValueError('TASK_CONTRACT_BODY_CONFLICT')
            elif work['model_calls'] or work['state'] not in ('NEW', 'READY'):
                from xcsoa_runtime.workspace.controller import TASK_OUTCOME_KIND, _task_receipt
                rows = c.journal.committed_ingress_view()['events']
                prior_terminal = (prior is not None and any(r['kind'] == TASK_OUTCOME_KIND
                    and r.get('task_ref') == _task_receipt(prior) for r in rows))
                current_call = any(r['kind'] == 'model_start' and r.get('work_id') == work_id
                    and r.get('revision') == expected_revision for r in rows)
                if (not prior_terminal or prior['contract']['work_revision'] >= expected_revision
                        or current_call or work['state'] not in ('NEW', 'READY')):
                    raise ValueError('REVIEWABLE_REPLY_MUST_PRECEDE_CALL')
            return selection, prior

    def admit_reviewable_reply(self, ctx, work_id, expected_revision, lesson_ref):
        """Business entry for one explicitly requested reviewable reply, before its call."""
        c = self.controller
        with c.lock:
            selection, prior = self.reviewable_reply_admission(ctx, work_id, expected_revision, lesson_ref)
            self._selecting_reviewable = selection
            try:
                from xcsoa_runtime.workspace.controller import _task_receipt
                return c.admit_task_obligations(work_id, expected_revision=expected_revision,
                                                expected_current=_task_receipt(prior) if prior else None)
            finally:
                self._selecting_reviewable = None

    def _reviewable_basis(self, work, selection):
        ctx = self.controller._context_for(work)
        if (self.authorize_episode(ctx, work['id'], work['revision'], ctx.member_id, selection['lesson_ref']) is not True
                or work['inputs'][-1]['message_ref'] != selection['message_ref']):
            raise ValueError('CURRENT_TUTOR_SCOPE_REQUIRED')
        version = 'TUTOR_REVIEWABLE_TEXT_V1'
        predicate_id = 'TutorEpisode.reviewable_result'
        if getattr(self.reviewable_result, '__func__', None) is not TutorEpisode.reviewable_result:
            raise ValueError('CURRENT_TUTOR_CONTRACT_OWNER_REQUIRED')
        basis_hash = content_hash(selection)
        predicate = dict(predicate_id=predicate_id, predicate_version=version, verification_scope='REVIEWABLE',
                         owner_ref='TutorEpisode', implementation_version='TutorEpisode.reviewable_result/1',
                         input_contract=['current_request','accepted_task_ref','original_final_output'],
                         failure_type='REVIEWABLE_REPLY_BINDING_MISMATCH')
        return dict(lineage_ref=basis_hash,request_key=selection['event_id'],business_request=dict(selection),
                    owner_ref='TutorEpisode',owner_contract_sha256=basis_hash,owner_source_refs=[],
                    quality_scope=dict(delivery='REVIEWABLE',domain_correctness='NOT_EVALUATED'),
                    predicates=[predicate],mandatory_obligations=[dict(obligation_id='reviewable_reply',
                        predicate_id=predicate_id,predicate_version=version,verification_scope='REVIEWABLE',
                        parameter_refs=[selection['payload_hash']])],optional_obligations=[],
                    completion_policy='ALL_REQUIRED',freshness_policy='REVALIDATE_EXACT',
                    distinctness_policy='SOURCE_OBJECT_AND_VERSION',conflict_policy='CURRENT_RESOLUTION_REQUIRED',
                    terminal_policy_ref=predicate_id)

    def context_request_basis(self, work, task_ref, cause_ref):
        """Only the P016 explicit reviewable reply; no general Host task policy.

        References are the original accepted task and L1 message-version objects,
        not parameter hashes, model-generated roots, or authority tokens.
        """
        from xcsoa_runtime.workspace.controller import context_host_cause, _task_receipt
        from xcsoa_runtime.workspace.storage import digest
        c = self.controller
        if c._bound_task_owner() is not self or c.works.get(work['id']) is not work:
            raise ValueError('CURRENT_TUTOR_CONTRACT_OWNER_REQUIRED')
        current = c.current_task_obligations(work['id'])
        if current is None or digest(current['reference']) != digest(task_ref):
            raise ValueError('CONTEXT_TASK_STALE')
        task = current['contract']
        selection = task.get('business_request')
        if not selection or selection.get('purpose') != 'REVIEWABLE_TEXT':
            raise ValueError('CONTEXT_OWNER_BASIS_UNAVAILABLE')
        owner_basis = self._reviewable_basis(work, selection)
        if any(digest(task.get(k)) != digest(v) for k, v in owner_basis.items()):
            raise ValueError('CONTEXT_OWNER_TASK_DRIFT')
        ctx = c._context_for(work)
        anchors = task['request_anchor_refs']
        c.sources.validate_dependencies(ctx, anchors)
        # All required roots are exact original request messages. No course
        # material is implied by a request for a reviewable text-only draft.
        if not anchors or anchors[-1]['message_ref'] != selection['message_ref']:
            raise ValueError('CONTEXT_OWNER_REQUEST_ANCHOR_MISSING')
        if any(a.get('source_ref') != 'chat-current' or type(a.get('message_revision')) is not int
               for a in anchors):
            raise ValueError('CONTEXT_OWNER_SOURCE_UNQUALIFIED')
        row = c._latest_task_row(work['id'])
        if digest(_task_receipt(row)) != digest(task_ref):
            raise ValueError('CONTEXT_TASK_STALE')
        identity = dict(kind='FOREGROUND', work_id=work['id'], work_revision=work['revision'],
                        task_ref=task_ref, task_revision=task['task_revision'])
        view = self.journal.committed_ingress_view()
        cause_seq = context_host_cause(view, dict(execution_identity=identity, cause_ref=cause_ref), row)
        # The selected causal event must be the Owner's actual request, not
        # merely another older message in the Work's input closure.
        sealed = [x for x in view['selections'] if x['commit_seq'] == cause_seq]
        if sealed:
            envelope = sealed[0]['envelope']
            if (envelope.get('original_event_id') != selection['event_id'] or
                    envelope['payload_hash'] != selection['payload_hash'] or
                    envelope['scope_hash'] != work['authenticated_scope'] or
                    not any(b['message_ref'] == selection['message_ref'] and
                            b['message_revision'] == anchors[-1]['message_revision'] and
                            b['input_sha256'] == work['inputs'][-1]['input_sha256']
                            for b in envelope['bindings'])):
                raise ValueError('CONTEXT_OWNER_CAUSE_UNQUALIFIED')
        else:
            handled = next(x for x in view['events'] if x['seq'] == cause_seq)
            if (handled.get('event_key') != digest([c._integration_scope, selection['event_id']]) or
                    handled.get('payload_hash') != selection['payload_hash'] or
                    not any(x['kind'] == 'runtime_ingress_received' and x['seq'] < cause_seq and
                            x.get('event_key') == handled['event_key'] and
                            x.get('payload_hash') == selection['payload_hash'] and
                            x.get('message_ref') == selection['message_ref'] for x in view['events'])):
                raise ValueError('CONTEXT_OWNER_CAUSE_UNQUALIFIED')
        predicate = task['predicates'][0]
        return dict(execution_identity=identity, plan_ref=None, plan_revision=None,
            cause_ref=cause_ref, goal_contract_ref=task_ref, purpose='REVIEWABLE_TEXT',
            required_roots=[dict(obligation_id='reviewable_reply', source_or_result_ref=a,
                exact_object_version=a['message_revision'], accepted_representation='EXACT_SOURCE_TEXT',
                required_reason='CURRENT_REQUEST') for a in anchors], optional_roots=[],
            completion_scope_ref=dict(task_ref=task_ref, quality_scope=task['quality_scope']),
            output_contract_ref=dict(task_ref=task_ref, predicate_id=predicate['predicate_id'],
                predicate_version=predicate['predicate_version'], input_contract=predicate['input_contract']),
            selection_policy_ref=dict(task_ref=task_ref, freshness_policy=task['freshness_policy'],
                distinctness_policy=task['distinctness_policy'], conflict_policy=task['conflict_policy']),
            budget_ref=task['budget_scope_ref'], task_deadline_ref=task['deadline_ref'],
            scope_binding_ref=work['authenticated_scope'], parent_context_refs=[])

    def validate_context_request_basis(self, work, frozen_request, basis=None):
        from xcsoa_runtime.workspace.storage import digest
        current = self.context_request_basis(work, frozen_request['execution_identity']['task_ref'],
                                             frozen_request['cause_ref'])
        actual = {k: v for k, v in frozen_request.items() if k not in
                  ('schema', 'request_id', 'logical_context_id', 'logical_context_revision')}
        if (basis is not None and digest(current) != digest(basis)) or digest(actual) != digest(current):
            raise ValueError('CONTEXT_OWNER_BASIS_MISMATCH')
        return True

    def reviewable_result(self, work, snapshot, decision, output_ref):
        ref = snapshot.get('task_obligation_ref')
        if ref is None:
            return {}
        current = self.controller.current_task_obligations(work['id'])
        if current is None or current['reference'] != ref:
            raise ValueError('REVIEWABLE_REPLY_BINDING_MISMATCH')
        contract = current['contract']
        selection = contract.get('business_request')
        if not selection:
            return {}
        if (self._reviewable_basis(work, selection)['owner_contract_sha256'] != contract['owner_contract_sha256']
                or decision.get('kind') != 'final' or not decision['answer'].strip()):
            raise ValueError('REVIEWABLE_REPLY_BINDING_MISMATCH')
        expected_path = f"model_outputs/{work['id']}-{work['model_calls']}.json"
        if output_ref.get('ref') != expected_path:
            raise ValueError('REVIEWABLE_REPLY_BINDING_MISMATCH')
        self.journal.verify_artifacts([output_ref])
        from xcsoa_runtime.workspace.controller import parse
        raw = json.loads((self.journal.root / expected_path).read_bytes())
        if parse(raw) != decision:
            raise ValueError('REVIEWABLE_REPLY_BINDING_MISMATCH')
        return dict(task_obligation_ref=ref, quality_scope=contract['quality_scope'], model_output=output_ref)

    def task_obligation_basis(self, work, snapshot, *, acknowledged=None):
        """Prospective requirements for the structured reply after observed feedback."""
        selection = getattr(self, '_selecting_reviewable', None)
        if selection is None and snapshot.get('task_obligation_ref'):
            current = self.controller.current_task_obligations(work['id'])
            selection = current['contract'].get('business_request') if current else None
        turn = snapshot.get('tutor_turn')
        feedback_observed = turn and turn.get('stage') == 'FEEDBACK_OBSERVED'
        if selection is None and not feedback_observed and acknowledged is None:
            return None
        from .p4_runtime_harness import ScopeSourcePorts
        binding = getattr(self.controller.protocol, 'tutor_projection', None)
        ports = getattr(binding, '__self__', None)
        if (getattr(binding, '__func__', None) is not ScopeSourcePorts.tutor_projection
                or ports.tutor is not self or ports.runtime.controller is not self.controller):
            raise ValueError('CURRENT_TUTOR_CONTRACT_OWNER_REQUIRED')
        if selection is not None:
            return self._reviewable_basis(work, selection)
        summary_reader = self.capture_model_summary
        if (getattr(summary_reader, '__func__', None) is not TutorEpisode.capture_model_summary
                or getattr(summary_reader, '__self__', None) is not self):
            raise ValueError('CURRENT_TUTOR_CONTRACT_OWNER_REQUIRED')
        if not feedback_observed:
            # An ACK lookup may outlive the active teaching turn. Only reuse its exact
            # committed feedback artifact under the original, current course authority.
            feedback_refs = (ob.get('result', {}).get('tutor_feedback_ref') for ob in work['observations'])
            ref = next((r for r in feedback_refs if r and r['sha256'] == acknowledged['request_key']), None)
            ctx = self.controller._context_for(work)
            if (not ref or ref['work_id'] != work['id'] or ref['input_revision'] != work['revision']
                    or self.authorize_episode(ctx, work['id'], work['revision'], ctx.member_id, ref['lesson_ref']) is not True):
                raise ValueError('CURRENT_TUTOR_SCOPE_REQUIRED')
            self._artifact(ctx, ref)
            return acknowledged
        if (turn['work_id'], turn['input_revision']) != (work['id'], work['revision']):
            raise ValueError('CURRENT_TUTOR_CONTRACT_OWNER_REQUIRED')
        ctx = self.controller._context_for(work)
        if self.authorize_episode(ctx, work['id'], work['revision'], ctx.member_id, turn['lesson_ref']) is not True:
            raise ValueError('CURRENT_TUTOR_SCOPE_REQUIRED')
        terms = turn['model_summary_contract']
        version = terms['schema']
        verifier = 'TutorEpisode.capture_model_summary'
        quality = terms['semantic_status']
        basis_hash = content_hash(terms)
        predicate = dict(predicate_id=verifier, predicate_version=version,
                         verification_scope='BOUND_PROVIDER_SUMMARY', owner_ref='TutorEpisode',
                         implementation_version='TutorEpisode.capture_model_summary/1',
                         input_contract=['current_context_ref','observed_feedback_ref',
                                         'actual_provider_final','visible_material'],
                         failure_type='MODEL_SUMMARY_CONTRACT_MISMATCH')
        obligation = dict(obligation_id='structured_tutor_reply', predicate_id=verifier,
                          predicate_version=version, verification_scope=predicate['verification_scope'],
                          parameter_refs=[basis_hash, turn['context_ref']['sha256'],
                                          turn['feedback_artifact_ref']['sha256']])
        return dict(lineage_ref=turn['context_ref']['sha256'],
                    request_key=turn['feedback_artifact_ref']['sha256'],
                    owner_ref='TutorEpisode', owner_contract_sha256=basis_hash,
                    owner_source_refs=turn['source_bindings'],
                    quality_scope=dict(semantic_status=quality, learner_effect=terms['expected']['learner_effect']),
                    predicates=[predicate], mandatory_obligations=[obligation], optional_obligations=[],
                    completion_policy='ALL_REQUIRED', freshness_policy='REVALIDATE_EXACT',
                    distinctness_policy='SOURCE_OBJECT_AND_VERSION', conflict_policy='CURRENT_RESOLUTION_REQUIRED',
                    terminal_policy_ref=verifier)

    def project_turn(self,ctx,work,snapshot,feedback_ref):
        """Derived facts only; original Controller remains the sole work state.

        snapshot is the original Controller's already source-filtered view.
        Do not call view/_current here: this runs inside protocol.decorate.
        feedback_ref, when present, is resolved by the original E source owner.
        """
        wid=work['id'];revision=work['revision']
        if (self.controller.works.get(wid) is not work or snapshot.get('work_id')!=wid
                or snapshot.get('revision')!=revision or snapshot.get('latest_input')!=work['inputs'][-1]):
            raise ValueError('STALE_TUTOR_PROJECTION')
        base=dict(schema='P5_TUTOR_TURN_V1',work_id=wid,input_revision=revision,
            derived_only=True,business_completion='NOT_ESTABLISHED',permission_effect='NONE')
        if self.controller.focus!=wid:return dict(base,stage='INACTIVE_WORK')
        if work['state'] in ('PAUSED','HOLD','STOPPED','SWITCH_CONFIRM'):
            return dict(base,stage=work['state'])
        if snapshot.get('awaiting_switch_classification'):return dict(base,stage='SWITCH_PENDING')
        contexts=[ob for ob in snapshot['observations'] if type(ob.get('result',{}).get('tutor_context_ref')) is dict]
        if not contexts:
            if feedback_ref is not None:raise ValueError('FEEDBACK_CONTEXT_NOT_OBSERVED')
            return None
        def was_presented(item):
            value=item['result']['context'];cref=item['result']['tutor_context_ref']
            return any(row['kind']=='captured_result' and row.get('work_id')==wid
                and row.get('revision')==cref['input_revision']
                and row.get('value',{}).get('kind')=='final'
                and item['observation_ref'] in row['value'].get('observation_refs',[])
                and value['question']['prompt'] in row['value'].get('answer','')
                for row in self.journal.committed_ingress_view()['events'])
        if feedback_ref is not None:
            # A refreshed context is a READ result, not a newly presented item.
            # Select the explicit response target among actual presented items;
            # an actually newer presented question supersedes older questions.
            contexts=[ob for ob in contexts if was_presented(ob)]
            if not contexts:raise ValueError('FEEDBACK_QUESTION_NOT_PRESENTED')
            newest=max(ob['result']['tutor_context_ref']['input_revision'] for ob in contexts)
            requested=(feedback_ref.get('episode_ref') if feedback_ref.get('response_format')=='NATURAL_TEXT'
                       else json.loads(work['inputs'][-1]['text']).get('episode_ref'))
            contexts=[ob for ob in contexts if ob['result']['tutor_context_ref']['sha256']==requested
                and ob['result']['tutor_context_ref']['input_revision']==newest]
        else:
            newest=max(ob['result']['tutor_context_ref']['input_revision'] for ob in contexts)
            contexts=[ob for ob in contexts if ob['result']['tutor_context_ref']['input_revision']==newest]
        if len(contexts)!=1:raise ValueError('TUTOR_CONTEXT_NOT_UNIQUE')
        ob=contexts[0];ref=ob['result']['tutor_context_ref']
        if (ref['work_id']!=wid or ref['member_id']!=ctx.member_id
                or self.authorize_episode(ctx,wid,revision,ctx.member_id,ref['lesson_ref']) is not True):
            raise ValueError('CURRENT_TUTOR_SCOPE_REQUIRED')
        context=self._artifact(ctx,ref)
        if (context.get('schema')!='TUTOR_CONTEXT_V1' or context!=ob['result'].get('context')
                or context['input_revision']>revision):raise ValueError('TUTOR_CONTEXT_BINDING')
        self._material(ctx,context['material_ref'],context['material_sha256'],context['lesson_ref'])
        base.update(context_ref=ref,context_observation_ref=ob['observation_ref'],
            lesson_ref=context['lesson_ref'],question_revision=context['input_revision'],
            material_sha256=context['material_sha256'],question=context['question'])
        if feedback_ref is None:
            if revision==context['input_revision']:
                base['teaching_intent']=self._teaching_intent(context,work_id=wid,input_revision=revision,
                    context_observation_ref=ob['observation_ref'],phase='QUESTION_READY')
            return dict(base,stage='QUESTION_READY' if revision==context['input_revision'] else
                'UNCLASSIFIED_NEW_INPUT',question_status='NO_BOUND_RESPONSE',
                current_task='Use the current input and permitted sources; do not invent a learner answer.')
        record,body=self._feedback_record(ctx,context,feedback_ref,revision,work)
        base.update(answer=body['answer'],feedback_source=feedback_ref,
            source_bindings=[*context['source_bindings'],feedback_ref])
        observed=[]
        for item in snapshot['observations']:
            fref=item.get('result',{}).get('tutor_feedback_ref')
            if (type(fref) is dict and item['revision']==revision and fref.get('input_revision')==revision
                    and fref.get('work_id')==wid and fref.get('member_id')==ctx.member_id):
                feedback=self._artifact(ctx,fref)
                if (feedback.get('context_ref')==ref and feedback.get('feedback_source')==feedback_ref
                        and feedback==item['result'].get('observation')):observed.append(item)
        if len(observed)>1:raise ValueError('TUTOR_FEEDBACK_NOT_UNIQUE')
        if observed:
            from xcsoa_runtime.business.teaching.studio_tutor_summary import summary_contract
            attempts,attempt_sources=self._observed_attempts(ctx,work,snapshot,ref)
            contract=summary_contract(context,observed[0]['result']['observation'],observed[0]['observation_ref'])
            contract['expected'].update(learner_answer=body['answer'],attempts=attempts)
            for source in attempt_sources:
                if source not in base['source_bindings']:base['source_bindings'].append(source)
            base['teaching_intent']=self._teaching_intent(context,work_id=wid,input_revision=revision,
                context_observation_ref=ob['observation_ref'],phase='FEEDBACK_OBSERVED',
                feedback=observed[0]['result']['observation'],feedback_observation_ref=observed[0]['observation_ref'])
            return dict(base,stage='FEEDBACK_OBSERVED',question_status='ANSWER_OBSERVED',
                model_summary_contract=contract,attempt_history_scope='CURRENT_AUTHORIZED_OBSERVATIONS_ONLY',
                feedback_observation_ref=observed[0]['observation_ref'],
                feedback_artifact_ref=observed[0]['result']['tutor_feedback_ref'],
                current_task='Use the actual feedback Observation to adjust teaching and close this attempt with sources; learner mastery is not established.')
        base['teaching_intent']=self._teaching_intent(context,work_id=wid,input_revision=revision,
            context_observation_ref=ob['observation_ref'],phase='FEEDBACK_PENDING')
        return dict(base,stage='FEEDBACK_PENDING',question_status='ANSWER_RECEIVED_UNASSESSED',
            current_task='The bound question has a response in the latest input. Assess that response through the available READ capabilities before adjusting teaching; the initial ask-and-wait goal is historical for this item.')

    def context(self,ctx,work_id,expected_revision,lesson_ref,material_ref,material_sha256):
        self._current(ctx,work_id,expected_revision,lesson_ref)
        pack=self._material(ctx,material_ref,material_sha256,lesson_ref)
        if self.source_view is not None:pack=self.source_view.student_material(ctx,material_ref)
        m=pack['material']
        history=self.read_learning_context(ctx,ctx.member_id,lesson_ref)
        if (type(history) is not dict or history.get('status')!='SOURCE_BOUND'
                or not history.get('source_bindings')):
            history=dict(status='UNKNOWN',records=[],source_bindings=[])
        q=m['question']
        value=dict(schema='TUTOR_CONTEXT_V1',work_id=work_id,input_revision=expected_revision,
            member_id=ctx.member_id,lesson_ref=lesson_ref,subject=m['subject'],
            material_ref=material_ref,material_sha256=material_sha256,material_text=m['text'],
            material_label=m.get('label','NOT_PROVIDED'),source_bindings=pack['source_bindings'],
            learning_context=history,question=dict(question_id=q['question_id'],prompt=q['prompt']),
            method_policy=METHOD_POLICY,explanation_status='MODEL_GENERATION_REQUIRED',
            learner_effect='NOT_EVALUATED')
        self._current(ctx,work_id,expected_revision,lesson_ref)
        return dict(context=value,tutor_context_ref=self._save(value),
            _dependencies=[dict(b) for b in pack['source_bindings']+history['source_bindings']])

    def _capture(self,ctx,context_ref,revision,*,feedback_ref=None):
        context=self._load(ctx,context_ref,revision)
        self._material(ctx,context['material_ref'],context['material_sha256'],context['lesson_ref'])
        work,view=self._current(ctx,context['work_id'],revision,context['lesson_ref'])
        current=[row for row in self.controller.journal.committed_ingress_view()['events'] if row['kind']=='decision'
            and row.get('work_id')==context['work_id'] and row.get('revision')==revision
            and row.get('value',{}).get('kind')=='final']
        allowed=view.get('decision_history',[])
        if not current or work['state']=='DONE' and current[-1]['value'] not in allowed:
            raise ValueError('CURRENT_MODEL_REPLY_NOT_OBSERVED')
        if work['state']!='DONE':
            # A finite summary's Capture is a prerequisite of completion. Use
            # the original durable final body, never a temporary DONE state.
            c=self.controller;task=c.current_task_obligations(work['id'])
            if (work['state'] not in ('NEW','READY','HOLD','PAUSED') or work.get('input_pending') or c.tokens[work['id']].is_set()
                    or task is None or not any(o['predicate_id']=='TutorEpisode.capture_model_summary'
                        for o in task['contract']['mandatory_obligations'])):
                raise ValueError('CURRENT_MODEL_REPLY_NOT_OBSERVED')
            captures=[r for r in self.journal.committed_ingress_view()['events'] if r['kind']=='captured_result'
                and r.get('work_id')==work['id'] and type(r.get('revision')) is int and r['revision']==revision
                and canonical(r.get('task_obligation_ref'))==canonical(task['reference'])
                and canonical(r.get('value'))==canonical(current[-1]['value']) and r['seq']>current[-1]['seq']]
            if len(captures)!=1:raise ValueError('CURRENT_MODEL_REPLY_NOT_OBSERVED')
            if task['contract']['freshness_policy']=='CURRENT_READ_REQUIRED':
                read=c.current_read_view(work['id'])
                if read is None or read['status']!='SATISFIED' or read['seq']>=captures[0]['seq']:
                    raise ValueError('CURRENT_FINAL_READ_REQUIRED')
        answer=current[-1]['value']['answer']
        if self.require_observed_feedback and feedback_ref is None and revision!=context['input_revision']:
            raise ValueError('EXPLANATION_REVISION_NOT_BOUND')
        if feedback_ref is None and context['question']['prompt'] not in answer:
            raise ValueError('BOUND_QUESTION_NOT_PRESENTED')
        observed_context=any(ob.get('result',{}).get('tutor_context_ref')==context_ref
                             for ob in view.get('observations',[]))
        observed_feedback=False
        if feedback_ref is not None:
            feedback=self._load(ctx,feedback_ref,revision)
            if feedback.get('context_ref')!=context_ref:raise ValueError('FEEDBACK_CONTEXT_MISMATCH')
            # Re-read original feedback, not only the retained grading artifact.
            fresh=self.read_feedback(ctx,feedback['feedback_source'])
            if any(fresh.get(k)!=feedback['feedback_source'].get(k) for k in
                   ('source_ref','message_ref','source_version','message_revision','content_sha256')):
                raise ValueError('FEEDBACK_SOURCE_CHANGED')
            observed_feedback=any(ob.get('result',{}).get('tutor_feedback_ref')==feedback_ref
                                   for ob in view.get('observations',[]))
            if self.require_observed_feedback:
                self._feedback_record(ctx,context,feedback['feedback_source'],revision,work)
                exact=[ob for ob in view['observations'] if ob.get('result',{}).get('tutor_feedback_ref')==feedback_ref
                    and ob['revision']==revision and feedback['input_revision']==revision]
                if (len(exact)!=1 or exact[0]['observation_ref'] not in current[-1]['value'].get('observation_refs',[])):
                    raise ValueError('CURRENT_FINAL_FEEDBACK_OBSERVATION_REQUIRED')
        evidence=self.model_evidence(ctx,context['work_id'],revision) if callable(self.model_evidence) else dict(level='NOT_PROVIDED')
        value=dict(schema='TUTOR_MODEL_CAPTURE_V1',work_id=context['work_id'],input_revision=revision,
            member_id=ctx.member_id,lesson_ref=context['lesson_ref'],context_ref=context_ref,
            feedback_ref=feedback_ref,answer=answer,controller_decision_seq=current[-1]['seq'],
            model_evidence=evidence,context_observed_in_controller=observed_context,
            feedback_observed_in_controller=observed_feedback,
            runtime_assembly='OBSERVED' if (observed_feedback if feedback_ref else observed_context) else
                'HOLD_REGISTRY_OBSERVATION_NOT_ASSEMBLED',learner_effect='NOT_EVALUATED')
        return dict(capture=value,capture_ref=self._save(value))

    def capture_explanation(self,ctx,context_ref,expected_revision):
        return self._capture(ctx,context_ref,expected_revision)

    def feedback(self,ctx,context_ref,feedback_ref,expected_revision):
        context=self._load(ctx,context_ref,expected_revision)
        pack=self._material(ctx,context['material_ref'],context['material_sha256'],context['lesson_ref'])
        work,_=self._current(ctx,context['work_id'],expected_revision,context['lesson_ref'])
        natural=self.natural_feedback_reference(work,expected_revision)
        if (natural is not None and all(natural.get(k)==feedback_ref.get(k) for k in
                ('source_ref','message_ref','message_revision','content_sha256'))
                and feedback_ref.get('source_version',0)>=natural['source_version']):
            feedback_ref=dict(feedback_ref,response_format='NATURAL_TEXT',episode_ref=natural['episode_ref'])
        record,body=self._feedback_record(ctx,context,feedback_ref,expected_revision,work)
        q=pack['material']['question']
        worksheet=dict(schema='VOCABULARY_MATERIAL_V1',material_ref=context['material_ref'],questions=[q])
        grade=grade_answers(worksheet,{q['question_id']:body['answer']},material_ref=context['material_ref'],
            material_sha256=content_hash(worksheet),question_ids=[q['question_id']])[0]
        if self.source_view is not None:
            grade=self.source_view.student_grade(grade)
            pack=self.source_view.student_material(ctx,context['material_ref'])
        value=dict(schema='TUTOR_FEEDBACK_OBSERVATION_V1',work_id=context['work_id'],input_revision=expected_revision,
            member_id=ctx.member_id,lesson_ref=context['lesson_ref'],context_ref=context_ref,
            feedback_source={k:record[k] for k in ('source_ref','message_ref','source_version','message_revision','content_sha256')},
            question_id=q['question_id'],grade=grade,source_bindings=pack['source_bindings'],
            material_text=pack['material']['text'],question_prompt=q['prompt'],method_policy=METHOD_POLICY,
            adjustment_request='CLARIFY_BASIS' if grade['correctness']=='UNDETERMINED' else
                'GIVE_SMALLEST_HINT_AND_ONE_RETRY' if grade['correctness']=='INCORRECT' else
                'REQUEST_RETRIEVAL_OR_NEAR_TRANSFER',generated_adjustment='MODEL_GENERATION_REQUIRED',
            learner_effect='NOT_EVALUATED')
        if feedback_ref.get('response_format')=='NATURAL_TEXT':
            value['feedback_source'].update(response_format='NATURAL_TEXT',episode_ref=feedback_ref['episode_ref'])
        return dict(observation=value,tutor_feedback_ref=self._save(value),
            _dependencies=[dict(b) for b in pack['source_bindings']]+[
                {k:record[k] for k in ('source_ref','message_ref','source_version',
                    'message_revision','content_sha256')}])

    def capture_adjustment(self,ctx,context_ref,feedback_observation_ref,expected_revision):
        return self._capture(ctx,context_ref,expected_revision,feedback_ref=feedback_observation_ref)

    def summary(self,ctx,context_ref,feedback_observation_ref,explanation_ref,adjustment_ref,expected_revision):
        context=self._load(ctx,context_ref,expected_revision)
        feedback=self._load(ctx,feedback_observation_ref,expected_revision)
        explanation=self._load(ctx,explanation_ref,expected_revision)
        adjustment=self._load(ctx,adjustment_ref,expected_revision)
        if (feedback.get('context_ref')!=context_ref or explanation.get('context_ref')!=context_ref
                or adjustment.get('feedback_ref')!=feedback_observation_ref
                or adjustment['input_revision']!=expected_revision):raise ValueError('TUTOR_SUMMARY_BINDING')
        if self.require_observed_feedback and (explanation['input_revision']!=context['input_revision']
                or explanation.get('runtime_assembly')!='OBSERVED'):
            raise ValueError('TUTOR_SUMMARY_EXPLANATION_EVIDENCE_REQUIRED')
        # Current safe model projection must still authorize the adjustment.
        current=self._capture(ctx,context_ref,expected_revision,feedback_ref=feedback_observation_ref)
        if current['capture_ref']!=adjustment_ref:raise ValueError('TUTOR_SUMMARY_STALE')
        value=dict(schema='TUTOR_SUMMARY_V1',work_id=context['work_id'],input_revision=expected_revision,
            member_id=ctx.member_id,lesson_ref=context['lesson_ref'],question_id=feedback['question_id'],
            material_ref=context['material_ref'],material_sha256=context['material_sha256'],
            feedback_source=feedback['feedback_source'],observed_correctness=feedback['grade']['correctness'],
            current_model_adjustment=adjustment['answer'],explanation_audit_ref=explanation_ref,
            adjustment_ref=adjustment_ref,source_bindings=feedback['source_bindings'],
            state_candidate=dict(member_id=ctx.member_id,lesson_ref=context['lesson_ref'],
                evidence_ref=feedback_observation_ref,requires_explicit_owner_approval=True,
                completion='PRACTISED_NOT_MASTERED',apply_status='NOT_APPLIED'),
            model_evidence=adjustment['model_evidence'],runtime_assembly=adjustment['runtime_assembly'],
            learner_effect='NOT_EVALUATED')
        return dict(summary=value,summary_ref=self._save(value))


    def capture_model_summary(self,ctx,context_ref,feedback_observation_ref,expected_revision):
        """Capture separate model-authored fields from the same current final.

        This is an explicit host capture operation, not another model turn or
        Registry capability. The historical HOST_ASSEMBLED summary is separate.
        """
        from xcsoa_runtime.business.teaching.studio_tutor_summary import summary_contract
        from xcsoa_runtime.business.teaching.studio_tutor_summary import decode_summary
        context=self._load(ctx,context_ref,expected_revision)
        feedback=self._load(ctx,feedback_observation_ref,expected_revision)
        if feedback.get('context_ref')!=context_ref:raise ValueError('TUTOR_SUMMARY_BINDING')
        work,view=self._current(ctx,context['work_id'],expected_revision,context['lesson_ref'])
        # A host artifact or raw feedback body is not a successful tool result.
        observed=[ob for ob in view['observations'] if ob.get('result',{}).get('tutor_feedback_ref')==feedback_observation_ref
            and ob.get('revision')==expected_revision and feedback.get('input_revision')==expected_revision
            and ob['result'].get('observation')==feedback]
        if len(observed)!=1:raise ValueError('CURRENT_FINAL_FEEDBACK_OBSERVATION_REQUIRED')
        record,body=self._feedback_record(ctx,context,feedback['feedback_source'],expected_revision,work)
        capture=self._capture(ctx,context_ref,expected_revision,feedback_ref=feedback_observation_ref)
        value=capture['capture'];decision_seq=value['controller_decision_seq']
        events=self.journal.committed_ingress_view()['events']
        decisions=[row for row in events if row.get('seq')==decision_seq]
        if (len(decisions)!=1 or observed[0]['observation_ref'] not in decisions[0]['value'].get('observation_refs',[])
                or not value['context_observed_in_controller'] or not value['feedback_observed_in_controller']):
            raise ValueError('CURRENT_FINAL_FEEDBACK_OBSERVATION_REQUIRED')
        ends=[row for row in events if row['kind']=='model_end' and row.get('work_id')==work['id']
              and row.get('revision')==expected_revision and row['seq']<decision_seq]
        if not ends:raise ValueError('MODEL_SUMMARY_TRACE_REQUIRED')
        end=ends[-1]
        starts=[row for row in events if row['kind']=='model_start' and row.get('work_id')==work['id']
                and row.get('revision')==expected_revision and row['seq']<end['seq']]
        if not starts:raise ValueError('MODEL_SUMMARY_TRACE_REQUIRED')
        start=starts[-1]
        def artifact(ref,prefix):
            rel=Path(ref['ref'])
            if (rel.is_absolute() or '..' in rel.parts or not rel.parts or rel.parts[0]!=prefix):
                raise ValueError('MODEL_SUMMARY_TRACE_SCOPE')
            path=self.journal.root/rel
            if any(p.is_symlink() for p in (path,*path.parents)):
                raise ValueError('MODEL_SUMMARY_TRACE_SYMLINK')
            raw=path.read_bytes()
            if hashlib.sha256(raw).hexdigest()!=ref['sha256']:raise ValueError('MODEL_SUMMARY_TRACE_HASH')
            return json.loads(raw)
        output=artifact(end['output'],'model_outputs')
        from xcsoa_runtime.workspace.controller import parse
        if type(output) is not str or parse(output)!=decisions[0]['value']:
            raise ValueError('MODEL_SUMMARY_TRACE_FINAL_MISMATCH')
        model_input=artifact(start['input'],'model_inputs')
        projection=model_input.get('model_projection')
        if type(projection) is not dict:raise ValueError('MODEL_SUMMARY_TRACE_PROJECTION_REQUIRED')
        turn=projection.get('tutor_turn',{})
        if (projection.get('work_id')!=work['id'] or projection.get('revision')!=expected_revision
                or turn.get('stage')!='FEEDBACK_OBSERVED' or turn.get('context_ref')!=context_ref
                or turn.get('feedback_observation_ref')!=observed[0]['observation_ref']
                or turn.get('answer')!=body['answer']):raise ValueError('MODEL_SUMMARY_TRACE_TURN_MISMATCH')
        attempts,attempt_sources=self._observed_attempts(ctx,work,view,context_ref)
        contract=summary_contract(context,feedback,observed[0]['observation_ref'])
        contract['expected'].update(learner_answer=body['answer'],attempts=attempts)
        if turn.get('model_summary_contract')!=contract:raise ValueError('MODEL_SUMMARY_TRACE_CONTRACT_MISMATCH')
        task_ref = projection.get('task_obligation_ref')
        current = self.controller.current_task_obligations(work['id'])
        if current is not None or task_ref is not None:
            if (current is None or current['reference'] != task_ref
                    or current['contract']['owner_contract_sha256'] != content_hash(contract)):
                raise ValueError('MODEL_SUMMARY_TASK_CONTRACT_MISMATCH')
        # Quote evidence is limited to the actual selected model projection,
        # never the host's larger full source or user-supplied input wrappers.
        material=[]
        for index,ob in enumerate(projection.get('observations',[])):
            result=ob.get('result',{})
            for name,schema in [('context','TUTOR_CONTEXT_V1'),('observation','TUTOR_FEEDBACK_OBSERVATION_V1')]:
                item=result.get(name,{})
                if type(item) is dict and item.get('schema')==schema:
                    text=item.get('material_text')
                    if type(text) is str:material.append(dict(path=f'/observations/{index}/result/{name}/material_text',text=text))
                    for i,block in enumerate(item.get('material_blocks',[])):
                        if type(block.get('text')) is str:
                            material.append(dict(path=f'/observations/{index}/result/{name}/material_blocks/{i}/text',text=block['text']))
        for index,block in enumerate(projection.get('blocks',[])):
            if type(block.get('text')) is str:material.append(dict(path=f'/blocks/{index}/text',text=block['text']))
        reply,quote_paths=decode_summary(value['answer'],contract,material)
        history=context['learning_context']
        if contract['expected']['history_status']=='SOURCE_BOUND':
            if self.read_learning_context(ctx,ctx.member_id,context['lesson_ref'])!=history:
                raise ValueError('MODEL_SUMMARY_HISTORY_CHANGED')
        bindings=[]
        for binding in [*feedback['source_bindings'],*attempt_sources,*history.get('source_bindings',[])]:
            if binding not in bindings:bindings.append(binding)
        summary=dict(schema='STUDIO_TUTOR_MODEL_SUMMARY_CAPTURE_V1',authorship='CAPTURED_PROVIDER_FINAL',
            work_id=work['id'],input_revision=expected_revision,member_id=ctx.member_id,lesson_ref=context['lesson_ref'],
            context_ref=context_ref,feedback_ref=feedback_observation_ref,capture_ref=capture['capture_ref'],
            model_input_ref=start['input'],model_output_ref=end['output'],controller_decision_seq=decision_seq,
            final_provider_status=end.get('provider_evidence',{}).get('status','NOT_PROVIDED'),
            model_summary=reply['summary'],adjustment_text=reply['adjustment'],source_quote_paths=quote_paths,
            source_bindings=bindings,model_evidence=value['model_evidence'],permission_effect='NONE',
            attempt_history_scope='CURRENT_AUTHORIZED_OBSERVATIONS_ONLY',
            semantic_status='INDEPENDENT_REVIEW_REQUIRED',learner_effect='NOT_EVALUATED')
        if task_ref is not None:
            summary['task_obligation_ref'] = task_ref
        # Revalidate current original sources and captured final before saving.
        again=self._capture(ctx,context_ref,expected_revision,feedback_ref=feedback_observation_ref)
        if again['capture_ref']!=capture['capture_ref']:raise ValueError('TUTOR_SUMMARY_STALE')
        return dict(summary=summary,summary_ref=self._save(summary))


class LearningStateReader:
    """READ adapter over the original State owner, with no invented progress.

    The host supplies current P4/lesson authorization and the original provenance
    validator. Its anchor is a State audit version, never an L1 chat version.
    Register validate_dependency with E's exact owner-result domain before D
    registers handler. Missing source-bound State remains UNKNOWN to Tutor.
    """
    def __init__(self,store,*,source_ref,authorize,validate_sources):
        if (type(source_ref) is not str or not source_ref or source_ref=='chat-current'
                or not callable(authorize) or not callable(validate_sources)):
            raise ValueError('ORIGINAL_STATE_READ_PORTS_REQUIRED')
        self.store=store;self.source_ref=source_ref
        self.authorize=authorize;self.validate_sources=validate_sources

    def read(self,ctx,member_id,lesson_ref):
        def admit():
            if (member_id!=ctx.member_id or type(lesson_ref) is not str or not lesson_ref
                    or self.authorize(ctx,member_id,lesson_ref) is not True):
                raise ValueError('CURRENT_STATE_READ_PERMISSION_REQUIRED')
        admit()
        connection=self.store.connection
        if connection.in_transaction:raise ValueError('STATE_READ_AMBIENT_TRANSACTION')
        # A coherent read through original owner APIs; no State/ACL SQL or writes.
        connection.execute('BEGIN')
        try:
            state=self.store.get_member_state(member_id)
            changes=self.store.get_state_changes('member',member_id,limit=50)
        finally:connection.rollback()
        unknown=dict(status='UNKNOWN',records=[],source_bindings=[])
        learning=[c for c in changes if 'learning_stage' in c['changed_fields']]
        if (not state or not state.get('source_refs') or not learning
                or state.get('learning_stage')!=learning[0]['after_values'].get('learning_stage')):
            return unknown
        refs=[state['source_refs']]+[c['source_refs'] for c in learning]
        if any(not ref or self.validate_sources(ctx,ref) is not True for ref in refs):return unknown
        records=[dict(state_change_id=c['id'],learning_stage=c['after_values']['learning_stage'],
                      source_refs=c['source_refs']) for c in learning]
        payload=dict(member_id=member_id,lesson_ref=lesson_ref,learning_stage=state['learning_stage'],
            records=records,source_refs=state['source_refs'],
            scope='MEMBER_LEARNING_STAGE_NOT_LESSON_MASTERY')
        version=changes[0]['id']
        if type(version) is not int or version<1:raise ValueError('STATE_AUDIT_VERSION_REQUIRED')
        anchor=dict(source_ref=self.source_ref,version=version,source_version=version,
            sha256=content_hash(payload),member_id=member_id,lesson_ref=lesson_ref)
        admit()
        return dict(payload,status='SOURCE_BOUND',source_bindings=[anchor])

    def validate_dependency(self,ctx,anchor):
        if type(anchor) is not dict or anchor.get('source_ref')!=self.source_ref:return False
        current=self.read(ctx,anchor.get('member_id'),anchor.get('lesson_ref'))
        return current.get('status')=='SOURCE_BOUND' and current['source_bindings']==[anchor]

    def handler(self,ctx,arguments,work):
        """D READ signature; arguments contain only lesson_ref (strict string)."""
        value=self.read(ctx,ctx.member_id,arguments['lesson_ref'])
        if value['status']!='SOURCE_BOUND':raise ValueError('LEARNING_STATE_SOURCE_NOT_PROVIDED')
        return dict(status='FOUND',learning_context=value,
                    _dependencies=[dict(x) for x in value['source_bindings']])

def decode_summary_completion_input(contract,decision,request):
    from xcsoa_runtime.business.teaching.studio_tutor_summary import decode_summary
    projection=request.get('model_projection',{});turn=projection.get('tutor_turn',{})
    terms=turn.get('model_summary_contract')
    if type(terms) is not dict or content_hash(terms)!=contract['owner_contract_sha256']:
        raise ValueError('COMPLETION_SUMMARY_FROZEN_CONTRACT_REQUIRED')
    material=[]
    for index,ob in enumerate(projection.get('observations',[])):
        result=ob.get('result',{})
        for name,schema in [('context','TUTOR_CONTEXT_V1'),('observation','TUTOR_FEEDBACK_OBSERVATION_V1')]:
            item=result.get(name,{})
            if type(item) is dict and item.get('schema')==schema:
                text=item.get('material_text')
                if type(text) is str:material.append(dict(path=f'/observations/{index}/result/{name}/material_text',text=text))
                for i,block in enumerate(item.get('material_blocks',[])):
                    if type(block.get('text')) is str:material.append(dict(path=f'/observations/{index}/result/{name}/material_blocks/{i}/text',text=block['text']))
    for index,block in enumerate(projection.get('blocks',[])):
        if type(block.get('text')) is str:material.append(dict(path=f'/blocks/{index}/text',text=block['text']))
    return decode_summary(decision['answer'],terms,material)

def validate_summary_completion(contract,task_ref,decision,request,input_ref,output_ref,verification,artifacts,decision_seq,model_events):
    """Pure replay of the original Tutor decoder against the same actual final."""
    from xcsoa_runtime.business.teaching.studio_tutor_summary import decode_summary
    from xcsoa_runtime.workspace.storage import canonical as encode,digest
    def same(a,b):return encode(a)==encode(b)
    def load(ref):
        if (type(ref) is not dict or set(ref)!={'ref','sha256','work_id','input_revision','member_id','lesson_ref'}
                or type(ref['input_revision']) is not int or ref['input_revision']!=contract['work_revision']
                or ref['work_id']!=contract['work_id'] or any(type(ref[k]) is not str or not ref[k] for k in ('ref','sha256','member_id','lesson_ref'))
                or ref['ref']!='p4_tutor/'+ref['sha256']+'.json'):
            raise ValueError('COMPLETION_SUMMARY_ARTIFACT_BINDING')
        value=artifacts[ref['ref']]
        if (content_hash(value)!=ref['sha256'] or any(not same(value.get(k),ref[k]) for k in ('work_id','input_revision','member_id','lesson_ref'))):
            raise ValueError('COMPLETION_SUMMARY_ARTIFACT_BINDING')
        return value
    expected={'task_obligation_ref','quality_scope','model_output','business_capture_ref','business_capture_parent_ref'}
    if set(verification)!=expected:raise ValueError('COMPLETION_SUMMARY_VERIFIER_REQUIRED')
    summary=load(verification['business_capture_ref']);capture=load(verification['business_capture_parent_ref'])
    ends=[e for e in model_events if e['kind']=='model_end' and e.get('work_id')==contract['work_id']
        and type(e.get('revision')) is int and e['revision']==contract['work_revision'] and e['seq']<decision_seq]
    if not ends or not same(ends[-1].get('output'),output_ref):raise ValueError('COMPLETION_SUMMARY_ORIGINAL_MODEL_FACTS_REQUIRED')
    native=[];scripted=[]
    for end in ends:
        evidence=end.get('provider_evidence',{})
        if evidence.get('backend_started') is True and evidence.get('backend_completed') is True and evidence.get('status')=='SUCCESS':
            native.append(dict(model_end_seq=end['seq'],output_ref=end['output'],request_number=evidence.get('request_number'),
                serialized_body_sha256=evidence.get('serialized_body_sha256'),model=evidence.get('model'),usage=evidence.get('usage')))
        elif evidence.get('status')=='SCRIPTED_NOT_QWEN':scripted.append(end['seq'])
    original_evidence=dict(level='MODEL_TESTED_CAPTURE' if native else 'SCRIPTED_TEST_PROVIDER' if scripted else 'NOT_PROVIDED',
        work_id=contract['work_id'],input_revision=contract['work_revision'],native_requests=len(native),
        native_trace_refs=native,scripted_model_end_seqs=scripted,learner_effect='NOT_EVALUATED')
    if (summary.get('final_provider_status')!=ends[-1].get('provider_evidence',{}).get('status','NOT_PROVIDED')
            or not same(summary.get('model_evidence'),original_evidence) or not same(capture.get('model_evidence'),original_evidence)):
        raise ValueError('COMPLETION_SUMMARY_ORIGINAL_MODEL_FACTS_REQUIRED')
    projection=request.get('model_projection',{});turn=projection.get('tutor_turn',{})
    terms=turn.get('model_summary_contract')
    if (type(terms) is not dict or content_hash(terms)!=contract['owner_contract_sha256']
            or summary.get('schema')!='STUDIO_TUTOR_MODEL_SUMMARY_CAPTURE_V1'
            or capture.get('schema')!='TUTOR_MODEL_CAPTURE_V1'
            or not same(summary.get('task_obligation_ref'),task_ref) or not same(verification['task_obligation_ref'],task_ref)
            or not same(projection.get('task_obligation_ref'),task_ref)
            or not same(summary.get('model_input_ref'),input_ref) or not same(summary.get('model_output_ref'),output_ref)
            or not same(verification['model_output'],output_ref) or not same(verification['quality_scope'],contract['quality_scope'])
            or summary.get('authorship')!='CAPTURED_PROVIDER_FINAL' or summary.get('permission_effect')!='NONE'
            or summary.get('semantic_status')!='INDEPENDENT_REVIEW_REQUIRED' or summary.get('learner_effect')!='NOT_EVALUATED'
            or not same(summary.get('capture_ref'),verification['business_capture_parent_ref'])
            or not same(summary.get('context_ref'),turn.get('context_ref'))
            or any(x.get(k)!=turn.get('context_ref',{}).get(k) for x in (summary,capture) for k in ('member_id','lesson_ref'))
            or not same(summary.get('feedback_ref'),turn.get('feedback_artifact_ref'))
            or any(type(x.get('controller_decision_seq')) is not int or x['controller_decision_seq']!=decision_seq for x in (summary,capture))
            or capture.get('answer')!=decision['answer'] or capture.get('context_observed_in_controller') is not True
            or capture.get('feedback_observed_in_controller') is not True or capture.get('runtime_assembly')!='OBSERVED'
            or not same(capture.get('context_ref'),summary['context_ref']) or not same(capture.get('feedback_ref'),summary['feedback_ref'])
            or not same(capture.get('model_evidence'),summary.get('model_evidence'))):
        raise ValueError('COMPLETION_SUMMARY_ORIGINAL_CALL_REQUIRED')
    decoded,paths=decode_summary_completion_input(contract,decision,request)
    if (not same(summary.get('model_summary'),decoded['summary']) or summary.get('adjustment_text')!=decoded['adjustment']
            or not same(summary.get('source_quote_paths'),paths)):
        raise ValueError('COMPLETION_SUMMARY_DECODE_MISMATCH')
    # Recompute the original Capture's source list from the actual saved read
    # observations. A namespace read cut may advance while object revision and
    # body stay exact; never relabel that observation to the older Task cut.
    observations=request['snapshot'].get('observations',[])
    contexts=[o['result']['context'] for o in observations
        if same(o.get('result',{}).get('tutor_context_ref'),summary['context_ref'])]
    feedbacks=[o['result']['observation'] for o in observations
        if same(o.get('result',{}).get('tutor_feedback_ref'),summary['feedback_ref'])]
    if len(contexts)!=1 or len(feedbacks)!=1:raise ValueError('COMPLETION_SUMMARY_SOURCE_CUT_REQUIRED')
    attempts=[]
    for ob in observations:
        feedback=ob.get('result',{}).get('observation',{})
        if same(feedback.get('context_ref'),summary['context_ref']) and feedback.get('schema')=='TUTOR_FEEDBACK_OBSERVATION_V1':
            source=feedback['feedback_source']
            if not any(same(source,x) for x in attempts):attempts.append(source)
    bindings=[]
    for source in [*feedbacks[0]['source_bindings'],*attempts,*contexts[0]['learning_context'].get('source_bindings',[])]:
        if not any(same(source,x) for x in bindings):bindings.append(source)
    if not same(summary.get('source_bindings'),bindings):raise ValueError('COMPLETION_SUMMARY_SOURCE_CUT_REQUIRED')
    return summary

_SUMMARY_COMPLETION_READER=validate_summary_completion

from xcsoa_runtime.business.teaching import studio_tutor_summary as _summary_module
_SUMMARY_DECODER_READER=_summary_module.decode_summary
_SUMMARY_CONTRACT_READER=_summary_module.summary_contract
_SUMMARY_INPUT_READER=decode_summary_completion_input
