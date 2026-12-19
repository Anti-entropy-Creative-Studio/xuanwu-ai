"""Host metadata wiring over the original Workspace and Tessera execution port.

No model, Source, authorization, Registry or scheduler implementation lives here.
Every observed stage is appended through the original Journal, then projected.
"""
import copy
import hashlib
import json
import threading
import time
import uuid
from .storage import (digest,canonical,RECEIPT_SCHEMA,RECEIPT_PLAN,RECEIPT_CHILD,RECEIPT_COMMIT,
                      provider_receipt_key,_require_receipt_readers,_require_output_readers,_history_meter)
from .work_trace import WorkTraceV2,aggregate,TERMINAL,_projection_view


class _BorrowedCloseJournalPort:
    """Forward to the same Journal; no writer, rows, clock or state of its own.

    WorkTraceV2 consumes its admission callback before calling Journal.event.
    This scoped port carries the Host close guard to that original commit API.
    """
    def __init__(self,journal,work_id,guard):
        self._journal=journal;self._work_id=work_id;self._guard=guard
    def __getattr__(self,name):return getattr(self._journal,name)
    def event(self,kind,**kwargs):
        if kind in ('GAP_RECORDED','WORK_CLOSED') and kwargs.get('work_id')==self._work_id:
            previous=kwargs.get('before_commit')
            def current():
                if previous is not None and previous() is not True:return False
                return self._guard()
            kwargs=dict(kwargs,before_commit=current)
        return self._journal.event(kind,**kwargs)


OWNER_OPERATION_SOURCE_PREFIX = 'original-M03-owner-operation:'
PRIVATE_TURN_SCOPE_FIELDS = ('member_id', 'authority_subject_ref', 'chat_ref', 'tenant_ref',
                             'binding_ref', 'auth_policy_ref', 'scope_ref', 'thread_ref', 'topic_ref')


def receipt_child_specifications(stage, correlation, evidence, reference, state, *, legacy_pre_submit=False):
    wid=correlation['work_id'];call=correlation['model_call_id'];cid=correlation['context_id']
    current=(state or {}).get('calls',{}).get(call)
    if (current is None or current.get('owner_ref')!=correlation['provider_owner_ref']
            or current.get('context')!=(cid,correlation['context_revision'])
            or current.get('work_revision')!=correlation['work_revision']):
        raise ValueError('RECEIPT_ORIGINAL_CALL_MISMATCH')
    specifications=[]
    def add(kind,identity,**fields):specifications.append((kind,identity,fields))
    if stage=='ADMITTED':add('MODEL_ADMITTED',stage+':'+call,model_call_id=call,admission_receipt_ref=reference['ref'])
    elif stage in {'SUBMIT_INTENT','SUBMIT_ATTEMPTED'}:
        fields=dict(model_call_id=call,request_payload_hash=evidence['request_payload_hash'])
        if stage=='SUBMIT_INTENT':fields.update(owner_ref=correlation['provider_owner_ref'],owner_operation_id=call)
        add('MODEL_'+stage,stage+':'+call,**fields)
    elif stage=='BACKEND_STARTED':
        add('MODEL_BACKEND_STARTED',stage+':'+call,model_call_id=call,request_payload_hash=evidence['request_payload_hash'],provider_receipt_ref=reference['ref'])
        add('CONTEXT_CONSUMED','consumed:'+call,context_id=cid,context_revision=correlation['context_revision'],model_call_id=call,provider_receipt_ref=reference['ref'])
        for summary_ref,rev,c,cr in sorted(state['summary_placements']):
            if (c,cr)==(cid,correlation['context_revision']):
                add('SUMMARY_CONSUMED','SUMMARY_CONSUMED:'+wid+':'+summary_ref+':'+cid+':'+call,
                    summary_ref=summary_ref,summary_revision=rev,context_id=cid,context_revision=cr,
                    model_call_id=call,provider_receipt_ref=reference['ref'])
    elif stage=='BACKEND_COMPLETED':add('MODEL_BACKEND_COMPLETED',stage+':'+call,model_call_id=call,provider_receipt_ref=reference['ref'])
    elif stage=='TERMINAL':
        if (type(evidence.get('receipt')) is not dict or type(evidence.get('returned')) is not bool
                or type(evidence.get('cancel_requested')) is not bool
                or evidence.get('error_type') is not None and type(evidence['error_type']) is not str):
            raise ValueError('RECEIPT_TERMINAL_TYPED_FACTS_REQUIRED')
        original=evidence['receipt'];usage=original.get('usage',{})
        if 'transport_observation' in original:
            from xcsoa_runtime.tessera.tessera_wire import validate_transport_observation
            validate_transport_observation(original['transport_observation'],attempt_ref=call,receipt=original)
        if (type(usage) is not dict or any(k in original and type(original[k]) is not bool
                for k in ('backend_started','backend_completed'))
                or evidence['returned'] and (original.get('status')!='SUCCESS'
                    or original.get('submission_state')!='COMPLETED'
                    or original.get('backend_started') is not True or original.get('backend_completed') is not True)):
            raise ValueError('RECEIPT_TERMINAL_TYPED_FACTS_REQUIRED')
        if original.get('wire_image_part'):
            from xcsoa_runtime.tessera.tessera_wire import recorded_image_part
            raw = original.get('actual_serialized_request')
            if type(raw) is not str or digest(raw.encode()) != original['serialized_body_sha256']:
                raise ValueError('VISION_TRACE_WIRE_UNVERIFIED')
            recorded_image_part(original, json.loads(raw))
            vision = original.get('vision_processing')
            if type(vision) is not dict or vision.get('known_input_tokens') != usage.get('prompt_tokens'):
                raise ValueError('VISION_TRACE_COST_UNVERIFIED')
        counts=dict(input_tokens=usage.get('prompt_tokens'),output_tokens=usage.get('completion_tokens'),reasoning_tokens=usage.get('reasoning_tokens'))
        submission = original.get('submission_state', 'NOT_SUBMITTED' if legacy_pre_submit else 'UNKNOWN')
        not_submitted = submission == 'NOT_SUBMITTED' and (legacy_pre_submit or
            bool(original.get('pre_submit_closed')) and not current.get('submit_attempted'))
        if submission == 'NOT_SUBMITTED' and not not_submitted:
            submission = 'UNKNOWN'
        status = 'SUCCESS' if evidence['returned'] else 'FAILED' if not_submitted else 'UNKNOWN'
        if evidence['cancel_requested'] and not current['cancel_requested']:
            add('MODEL_CANCEL_REQUESTED','cancel:'+call,model_call_id=call,reason_ref='ORIGINAL_P3_STOP_EVENT')
        add('MODEL_TERMINAL',stage+':'+call,model_call_id=call,provider_receipt_ref=reference['ref'],usage=counts,status=status,submission_state=submission,backend_started=bool(original.get('backend_started')),backend_completed=bool(original.get('backend_completed')),disclosure=original.get('tessera_wire',{}).get('disclosure','OWNER_RETURNED' if evidence['returned'] else 'WITHHELD'),observed_instance_ref=original.get('model') if original.get('backend_started') else None,observed_backend_ref=None,declared_model_ref=original.get('definition'),selected_model_ref=original.get('model'))
    return specifications


def _metering_actual_metrics(facts):
    """Detached observation arithmetic; original receipt facts are never changed."""
    if len({fact['stream_generation'] for fact in facts.values()})>1:
        raise ValueError('METERING_STREAM_GENERATION_MISMATCH')
    superseded={ref for fact in facts.values() for ref in fact['supersedes']}
    for fact in facts.values():
        for ref in fact['supersedes']:
            old=facts.get(ref)
            if (old is None or any(old[k]!=fact[k] for k in ('metric','unit','coverage','stream_generation'))
                    or old['commit_seq']>=fact['commit_seq'] or fact['finality']!='FINAL'):
                raise ValueError('METERING_SUPERSEDES_LINEAGE_MISMATCH')
    result={}
    for name,unit,coverage in (('input_tokens','tokens','ATTEMPT_INPUT'),
                               ('output_tokens','tokens','ATTEMPT_OUTPUT'),
                               ('active_seconds','seconds','LOCAL_ACTIVE')):
        active={ref:f for ref,f in facts.items() if ref not in superseded and f['metric']==name}
        finals={canonical(f['value']) for f in active.values() if f['finality']=='FINAL'}
        if len(finals)>1:raise ValueError('METERING_FINAL_VALUE_CONFLICT')
        value=json.loads(next(iter(finals))) if finals else None
        lower=max((f['value'] for f in active.values() if f['finality']=='PROVISIONAL'),default=None)
        conflict=value is not None and lower is not None and lower>value
        result[name]=dict(value=None if conflict else value,unit=unit,coverage=coverage,
            knowledge='CONFLICT' if conflict else 'KNOWN' if value is not None else 'UNKNOWN',
            provisional_lower_bound=lower,source_metric_refs=sorted(active),
            source_receipt_refs=sorted({f['commit_ref'] for f in active.values()}))
    return result

WORK_BILL_SCHEMA = 'WORK_BILL_7KEY_V1'
WORK_BILL_VISIBILITY_CLASSES = frozenset({'USER_VISIBLE', 'INTERNAL_HIDDEN_ROUTE'})


def _extract_usage_tokens_from_evidence(evidence):
    if not isinstance(evidence, dict):
        return 0, 0, 0
    rec = evidence.get('receipt') if isinstance(evidence.get('receipt'), dict) else evidence
    usage = rec.get('usage') if isinstance(rec.get('usage'), dict) else {}
    prompt_tok = int(usage.get('prompt_tokens') or usage.get('input_tokens') or rec.get('prompt_tokens') or 0)
    comp_tok = int(usage.get('completion_tokens') or usage.get('output_tokens') or rec.get('completion_tokens') or 0)
    cached_tok = int(
        usage.get('cached_prefix_tokens')
        or (usage.get('prompt_tokens_details') or {}).get('cached_tokens', 0)
        or rec.get('cached_prefix_tokens')
        or 0
    )
    return prompt_tok, comp_tok, cached_tok


def build_work_bill_7key_record(
    *,
    correlation,
    work=None,
    visibility_class='USER_VISIBLE',
    prompt_tokens=0,
    completion_tokens=0,
    cached_prefix_tokens=0,
    tool_chain_steps=0,
    model_role='FAST',
    initiator_member_id=None,
    initiator_name=None,
    chat_type=None,
    chat_label=None,
    started_at_ms=None,
):
    """FSM-3 P3 7-Key WorkBill record binding tokens, visibility, initiator and context."""
    corr = correlation if isinstance(correlation, dict) else {}
    w = work if isinstance(work, dict) else {}
    vis = visibility_class if visibility_class in WORK_BILL_VISIBILITY_CLASSES else 'USER_VISIBLE'
    p7 = {
        'work_id': str(corr.get('work_id') or w.get('id') or ''),
        'work_revision': int(corr.get('work_revision') or w.get('revision') or 1),
        'context_id': str(corr.get('context_id') or ''),
        'context_revision': int(corr.get('context_revision') or 1),
        'model_call_id': str(corr.get('model_call_id') or ''),
        'provider_owner_ref': str(corr.get('provider_owner_ref') or ''),
        'request_payload_hash': str(corr.get('request_payload_hash') or ''),
    }
    return {
        'schema': WORK_BILL_SCHEMA,
        'p3_7key': p7,
        'visibility_class': vis,
        'model_role': str(model_role or 'FAST'),
        'prompt_tokens': int(prompt_tokens),
        'completion_tokens': int(completion_tokens),
        'total_tokens': int(prompt_tokens) + int(completion_tokens),
        'cached_prefix_tokens': int(cached_prefix_tokens),
        'tool_chain_steps': int(tool_chain_steps),
        'initiator_member_id': str(initiator_member_id or w.get('member_id') or w.get('initiator_member_id') or ''),
        'initiator_name': str(initiator_name or w.get('_initiator_name') or w.get('initiator_name') or ''),
        'chat_type': str(chat_type or w.get('chat_type') or 'p2p'),
        'chat_label': str(chat_label or w.get('_chat_label') or w.get('chat_id') or ''),
        'started_at_ms': int(started_at_ms or w.get('created_at_ms') or int(time.time() * 1000)),
        'recorded_at_ms': int(time.time() * 1000),
    }


def record_work_bill_dual_write(
    bridge,
    *,
    correlation,
    evidence=None,
    work=None,
    visibility_class='USER_VISIBLE',
    tool_chain_steps=0,
    model_role='FAST',
):
    """Dual-write WorkBill to local in-memory Work ledger AND Overwatch TAP-13 (0 SQL DDL)."""
    p_tok, c_tok, cached_tok = _extract_usage_tokens_from_evidence(evidence)
    w = work if isinstance(work, dict) else (bridge.controller.works.get((correlation or {}).get('work_id')) if bridge is not None else None)
    bill = build_work_bill_7key_record(
        correlation=correlation,
        work=w,
        visibility_class=visibility_class,
        prompt_tokens=p_tok,
        completion_tokens=c_tok,
        cached_prefix_tokens=cached_tok,
        tool_chain_steps=tool_chain_steps,
        model_role=model_role,
    )
    wid = bill['p3_7key']['work_id']
    if isinstance(w, dict):
        w.setdefault('_work_bill_records', []).append(bill)
    if bridge is not None and wid:
        getattr(bridge, '_work_bill_ledger', {}).setdefault(wid, []).append(bill)
    _emit_overwatch_tap13_work_bill(bill)
    return bill


def _emit_overwatch_tap13_work_bill(bill):
    try:
        from xcsoa_ext_overwatch.ipc_ring import LayerEnum
        from xcsoa_ext_overwatch.tap_emitter import FACT_VERIFIED, emit_overwatch_tap
        p7 = bill['p3_7key']
        return emit_overwatch_tap(
            tap_id=13,
            layer_enum=int(LayerEnum.WORKSPACE),
            origin_db_family='WORK_TRACE_BRIDGE',
            origin_db_relpath='work_trace/work_bill_7key.jsonl',
            origin_table_or_stream='work_bill_7key',
            origin_primary_key=f"{p7['work_id']}:{p7['model_call_id']}",
            origin_revision_or_gen=int(p7['work_revision']),
            payload=bill,
            primary_keys=p7,
            principal_scope={
                'member_id': bill['initiator_member_id'],
                'initiator_name': bill['initiator_name'],
                'chat_type': bill['chat_type'],
                'chat_label': bill['chat_label'],
            },
            numeric_telemetry={
                'model_role': bill['model_role'],
                'prompt_tokens': bill['prompt_tokens'],
                'completion_tokens': bill['completion_tokens'],
                'cached_prefix_tokens': bill['cached_prefix_tokens'],
                'tool_hop_count': bill['tool_chain_steps'],
            },
            fact_plane_bitmap=FACT_VERIFIED,
        )
    except Exception:
        return False


class WorkTraceBridge:
    def __init__(self,controller,store,*,recover=True):
        self.controller=controller;self.journal=controller.journal;self.store=store
        self.trace=WorkTraceV2(self.journal,on_ack=store.ensure_projected)
        self.local=threading.local();self.inflight=set();self._work_bill_ledger={}
        if self.journal._receipt_bridge is not None:raise ValueError('ONE_ORIGINAL_RECEIPT_BRIDGE_REQUIRED')
        self.journal._receipt_bridge=self
        if recover:self.recover()
    def recover(self):
        # Complete durable receipt facts before classifying genuinely missing owner results.
        for key in self.journal.receipt_view():self.replay_provider_receipt(key)
        self.recover_output_links()
        self.trace.detect_recovery_uncertainty()
        self.reconcile_proven_unstarted_calls()
        self.store.ensure_projected()

    def reconcile_proven_unstarted_calls(self):
        """Deterministically reconcile unresolved MODEL calls cryptographically proven NOT_STARTED.

        Strictly fail-closed: only reconciles calls whose committed TERMINAL receipt artifact
        proves backend_started=False, backend_completed=False, physical_start_status='NOT_STARTED',
        physical_start_release.status='RELEASED_NOT_STARTED', and returned=False. Any call with
        backend_started=True, unknown physical start, or missing/unverified TERMINAL receipt
        remains strictly held (dispatch_held == True).
        """
        reconciled = []
        unresolved = self.trace._unresolved_operations()
        if not unresolved:
            return reconciled
        receipts = self.journal.receipt_view()
        for wid, kind, cid, call in unresolved:
            if (kind != 'MODEL' or call.get('stage') != 'UNKNOWN'
                    or call.get('owner_unresolved') is not True
                    or call.get('backend_started') is not False
                    or call.get('backend_completed') is not False
                    or call.get('ambiguous_owner_event')
                    or call.get('owner_receipt')
                    or call.get('submit_intent') is not True):
                continue
            receipt_ref = call.get('provider_receipt_ref')
            if not isinstance(receipt_ref, str) or not receipt_ref:
                continue
            matched_entry = None
            for entry in receipts.values():
                if not isinstance(entry, dict):
                    continue
                committed = entry.get('commit')
                plan_row = entry.get('plan_row')
                if not isinstance(committed, dict) or not isinstance(plan_row, dict):
                    continue
                plan = plan_row.get('plan')
                if not isinstance(plan, dict):
                    continue
                envelope = plan.get('envelope')
                art = plan.get('artifact')
                if not isinstance(envelope, dict) or not isinstance(art, dict):
                    continue
                if envelope.get('stage') != 'TERMINAL':
                    continue
                env_corr = envelope.get('correlation')
                if (not isinstance(env_corr, dict)
                        or env_corr.get('work_id') != wid
                        or env_corr.get('model_call_id') != cid):
                    continue
                if art.get('ref') == receipt_ref or committed.get('event_id') == receipt_ref:
                    matched_entry = (committed, art)
                    break
            if matched_entry is None:
                continue
            committed, art = matched_entry
            receipt_eid = committed.get('event_id')
            if not isinstance(receipt_eid, str) or not receipt_eid:
                continue
            if not art.get('ref') or not art.get('sha256'):
                continue
            try:
                self.journal.verify_artifacts([art])
                raw_payload = json.loads((self.journal.root / art['ref']).read_text(encoding='utf-8'))
            except Exception:
                continue
            if not isinstance(raw_payload, dict) or raw_payload.get('returned') is not False:
                continue
            rec = raw_payload.get('receipt')
            if not isinstance(rec, dict):
                continue
            rel = rec.get('physical_start_release')
            arm = rec.get('physical_start_arm')
            corr = (rec.get('final_wire') or {}).get('correlation') if isinstance(rec.get('final_wire'), dict) else None
            post_release_unstarted = (
                isinstance(rel, dict)
                and rel.get('status') == 'RELEASED_NOT_STARTED'
                and rec.get('physical_start_status') == 'NOT_STARTED'
                and rec.get('physical_start') is None
                and rec.get('local_transport_write') is None
            )
            pre_release_unstarted = (
                rel is None
                and rec.get('physical_start_status') is None
                and rec.get('physical_start') is None
                and rec.get('local_transport_write') is None
                and isinstance(arm, dict)
                and arm.get('attempt_ref') == cid
            )
            if (rec.get('backend_started') is not False
                    or rec.get('backend_completed') is not False
                    or not (post_release_unstarted or pre_release_unstarted)
                    or rec.get('attempt_evidence_ref') != cid
                    or not isinstance(corr, dict)
                    or corr.get('work_id') != wid
                    or corr.get('model_call_id') != cid):
                continue
            ctx_pair = call.get('context')
            if not isinstance(ctx_pair, (tuple, list)) or len(ctx_pair) != 2:
                continue
            owner_ref = call.get('owner_ref')
            owner_op_id = call.get('owner_operation_id') or cid
            if not owner_ref:
                continue
            verif_ref = f'proven-unstarted-recovery:{cid}'
            receipt_body = dict(
                operation_type='MODEL',
                original_call_id=cid,
                owner_ref=owner_ref,
                owner_operation_id=owner_op_id,
                context_id=ctx_pair[0],
                context_revision=ctx_pair[1],
                receipt_id=receipt_eid,
                receipt_revision=1,
                supersedes_receipt_id=None,
                status='FAILED',
                usage={'input_tokens': 0, 'output_tokens': 0, 'reasoning_tokens': 0},
                observed_at=committed.get('utc_at'),
                receipt_ref=art['ref'],
                receipt_sha256=art['sha256'],
                verification_ref=verif_ref,
            )
            had_verifier = owner_ref in self.trace.owner_verifiers
            prev_verifier = self.trace.owner_verifiers.get(owner_ref)
            def _scoped_verifier(payload, phase, _rid=receipt_eid, _sha=art['sha256'], _cid=cid, _vref=verif_ref):
                if phase == 'ATTACH':
                    return (payload.get('receipt_id') == _rid
                            and payload.get('receipt_sha256') == _sha
                            and payload.get('original_call_id') == _cid
                            and payload.get('verification_ref') == _vref)
                if phase == 'RELEASE_GATE':
                    return (payload.get('receipt_id') == _rid
                            and payload.get('original_call_id') == _cid
                            and payload.get('verification_ref') == _vref)
                return False
            self.trace.owner_verifiers[owner_ref] = _scoped_verifier
            try:
                self.trace.attach_owner_receipt(wid, receipt_body)
                self.trace.reconcile_owner(
                    wid,
                    original_call_id=cid,
                    owner_ref=owner_ref,
                    owner_operation_id=owner_op_id,
                    verification_ref=verif_ref,
                    receipt_id=receipt_eid,
                    operation_type='MODEL',
                )
                reconciled.append((wid, cid))
            finally:
                if had_verifier:
                    self.trace.owner_verifiers[owner_ref] = prev_verifier
                else:
                    self.trace.owner_verifiers.pop(owner_ref, None)
        return reconciled

    def _find_terminal_receipt_entry(self, receipts, wid, cid):
        for entry in receipts.values():
            if not isinstance(entry, dict):
                continue
            committed = entry.get('commit')
            plan = (entry.get('plan_row') or {}).get('plan')
            envelope = plan.get('envelope') if isinstance(plan, dict) else None
            art = plan.get('artifact') if isinstance(plan, dict) else None
            if (not isinstance(committed, dict)
                    or not isinstance(envelope, dict)
                    or not isinstance(art, dict)
                    or envelope.get('stage') != 'TERMINAL'):
                continue
            env_corr = envelope.get('correlation')
            if (isinstance(env_corr, dict)
                    and env_corr.get('work_id') == wid
                    and env_corr.get('model_call_id') == cid):
                return committed, art, copy.deepcopy(env_corr)
        return None

    def _reconcile_post_backend_returned_false_entry(self, wid, cid, call, committed, art, env_corr):
        receipt_eid = committed.get('event_id')
        ctx_pair = call.get('context')
        owner_ref = call.get('owner_ref')
        owner_op_id = call.get('owner_operation_id') or cid
        if (not isinstance(receipt_eid, str) or not receipt_eid
                or not art.get('ref') or not art.get('sha256')
                or not isinstance(ctx_pair, (tuple, list)) or len(ctx_pair) != 2
                or not owner_ref or call.get('submit_intent') is not True):
            return False
        try:
            self.journal.verify_artifacts([art])
            raw_payload = json.loads((self.journal.root / art['ref']).read_text(encoding='utf-8'))
        except Exception:
            return False
        if not isinstance(raw_payload, dict) or raw_payload.get('returned') is not False:
            return False
        rec = raw_payload.get('receipt')
        if (not isinstance(rec, dict)
                or rec.get('status') != 'SUCCESS'
                or rec.get('submission_state') != 'COMPLETED'
                or rec.get('backend_started') is not True
                or rec.get('backend_completed') is not True
                or (rec.get('transport_observation') or {}).get('origin') != 'LOCAL_TRANSPORT'
                or rec.get('attempt_evidence_ref') != cid
                or not isinstance(rec.get('accounting_metrics'), dict)):
            return False
        wire_hash = rec.get('serialized_body_sha256')
        if not isinstance(wire_hash, str) or len(wire_hash) != 64:
            return False
        for stage_name in ('SUBMIT_INTENT', 'SUBMIT_ATTEMPTED'):
            sub = self.read_provider_receipt(env_corr, stage_name)
            if (not sub or not sub.get('ack')
                    or (sub.get('envelope', {}).get('evidence') or {}).get('request_payload_hash') != wire_hash):
                return False
        known_usage = call.get('usage') or {}
        rec_usage = rec.get('usage') or {}
        in_tok = known_usage.get('input_tokens')
        out_tok = known_usage.get('output_tokens')
        reas_tok = known_usage.get('reasoning_tokens')
        usage_body = {
            'input_tokens': in_tok if in_tok is not None else int(rec_usage.get('prompt_tokens') or 0),
            'output_tokens': out_tok if out_tok is not None else int(rec_usage.get('completion_tokens') or 0),
            'reasoning_tokens': reas_tok if reas_tok is not None else rec_usage.get('reasoning_tokens'),
        }
        verif_ref = f'proven-post-backend-wrapper-recovery:{cid}'
        receipt_body = dict(
            operation_type='MODEL',
            original_call_id=cid,
            owner_ref=owner_ref,
            owner_operation_id=owner_op_id,
            context_id=ctx_pair[0],
            context_revision=ctx_pair[1],
            receipt_id=receipt_eid,
            receipt_revision=1,
            supersedes_receipt_id=None,
            status='FAILED',
            usage=usage_body,
            observed_at=committed.get('utc_at'),
            receipt_ref=art['ref'],
            receipt_sha256=art['sha256'],
            verification_ref=verif_ref,
        )
        c = self.controller
        def _scoped_verifier(payload, phase, _rid=receipt_eid, _sha=art['sha256'], _cid=cid, _vref=verif_ref):
            if c is not None and not c.check_execution_authority():
                return False
            if phase == 'ATTACH':
                return (payload.get('receipt_id') == _rid
                        and payload.get('receipt_sha256') == _sha
                        and payload.get('original_call_id') == _cid
                        and payload.get('verification_ref') == _vref)
            if phase == 'RELEASE_GATE':
                return (payload.get('receipt_id') == _rid
                        and payload.get('original_call_id') == _cid
                        and payload.get('verification_ref') == _vref)
            return False
        had_verifier = owner_ref in self.trace.owner_verifiers
        prev_verifier = self.trace.owner_verifiers.get(owner_ref)
        self.trace.owner_verifiers[owner_ref] = _scoped_verifier
        try:
            self.trace.attach_owner_receipt(wid, receipt_body)
            self.trace.reconcile_owner(
                wid,
                original_call_id=cid,
                owner_ref=owner_ref,
                owner_operation_id=owner_op_id,
                verification_ref=verif_ref,
                receipt_id=receipt_eid,
                operation_type='MODEL',
            )
            return True
        finally:
            if had_verifier:
                self.trace.owner_verifiers[owner_ref] = prev_verifier
            else:
                self.trace.owner_verifiers.pop(owner_ref, None)

    def _attach_settled_terminal_receipt(self, wid, cid, correlation, ack, account):
        c = self.controller
        with self.journal._mutex:
            call = self.trace.state(wid)['calls'].get(cid)
            if not call or call.get('stage') != 'UNKNOWN' or not call.get('owner_unresolved'):
                return False
            durable = self.journal.receipt_view(ack['receipt_key'])
            plan = durable['plan_row']['plan']
            native = plan['envelope']['evidence']['receipt']
            usage = native['usage']
            release = dict(
                original_call_id=cid,
                owner_ref=correlation['provider_owner_ref'],
                owner_operation_id=cid,
                operation_type='MODEL',
                verification_ref=account['settlement_ref'],
                receipt_id=ack['commit_ref'],
            )
            proof = dict(
                release,
                context_id=correlation['context_id'],
                context_revision=correlation['context_revision'],
                receipt_revision=1,
                supersedes_receipt_id=None,
                observed_at=durable['commit']['utc_at'],
                receipt_ref=plan['artifact']['ref'],
                receipt_sha256=plan['artifact']['sha256'],
                status='SUCCESS',
                usage=dict(
                    input_tokens=usage['prompt_tokens'],
                    output_tokens=usage['completion_tokens'],
                    reasoning_tokens=usage.get('reasoning_tokens'),
                ),
            )
            def _verified(fields, phase):
                expected = proof if phase == 'ATTACH' else release
                return fields == expected and c.check_execution_authority()
            had_verifier = release['owner_ref'] in self.trace.owner_verifiers
            prev_verifier = self.trace.owner_verifiers.get(release['owner_ref'])
            self.trace.owner_verifiers[release['owner_ref']] = _verified
            try:
                self.trace.attach_owner_receipt(wid, proof)
                self.trace.reconcile_owner(wid, **release)
            finally:
                if had_verifier:
                    self.trace.owner_verifiers[release['owner_ref']] = prev_verifier
                else:
                    self.trace.owner_verifiers.pop(release['owner_ref'], None)
            return True

    def reconcile_proven_settled_terminal_calls(self, candidate_providers=()):
        """Deterministically reconcile post-terminal wrapper-withheld MODEL calls across configured role providers.

        Strictly fail-closed: delegates cryptographic wire verification, receipt projection,
        and full budget liability settlement to P3NativeProvider.reconcile_attempt. Any call
        that lacks a verified LOCAL_TRANSPORT TERMINAL receipt or fully covered budget
        settlement remains strictly held (dispatch_held == True).
        """
        from xcsoa_runtime.model_provider.p3_model_admission import P3NativeProvider
        reconciled = []
        unresolved = self.trace._unresolved_operations()
        if not unresolved:
            return reconciled
        providers = []
        for cand in (*tuple(candidate_providers or ()), getattr(self.controller, 'provider', None)):
            if isinstance(cand, P3NativeProvider) and all(cand is not p for p in providers):
                providers.append(cand)
        by_owner = {'P3:' + p.config.instance_id: p for p in providers}
        receipts = self.journal.receipt_view()
        for wid, kind, cid, call in unresolved:
            if (kind != 'MODEL' or cid in self.inflight
                    or call.get('stage') != 'UNKNOWN'
                    or call.get('owner_unresolved') is not True
                    or call.get('backend_started') is not True
                    or call.get('backend_completed') is not True
                    or call.get('ambiguous_owner_event')
                    or call.get('owner_receipt')):
                continue
            found_entry = self._find_terminal_receipt_entry(receipts, wid, cid)
            if found_entry is None:
                continue
            committed, art, env_corr = found_entry
            if self._reconcile_post_backend_returned_false_entry(wid, cid, call, committed, art, env_corr):
                reconciled.append((wid, cid))
                continue
            provider = by_owner.get(env_corr.get('provider_owner_ref'))
            if provider is None or getattr(provider, 'uncertain', False):
                continue
            result = provider.reconcile_attempt(env_corr, receipt_sink=self.provider_sink)
            account = result.get('budget_ack') or {}
            ack = result.get('provider_ack') or {}
            if (result.get('status') != 'TERMINAL'
                    or ack.get('projection_status') != 'CAUGHT_UP'
                    or not account.get('liability', {}).get('fully_covered')
                    or getattr(provider, 'uncertain', False)):
                continue
            if self._attach_settled_terminal_receipt(wid, cid, env_corr, ack, account):
                reconciled.append((wid, cid))
        return reconciled

    def persist_background(self, call, body=None):
        """Materialize or recover the restricted result from its settled native receipt."""
        call.check()
        budget = call.provider.budget
        state = budget.refresh()
        attempt = call.attempt()
        original = state['reservations'].get('attempt:' + digest(attempt))
        if original is None or original['reservation']['attempt'] != attempt:
            raise ValueError('BACKGROUND_DURABLE_NATIVE_RECEIPT_REQUIRED')
        ref = original['event_id']
        reserved = original['reservation']
        observed = state['observations'].get(ref)
        if (self.controller is not call.runtime.controller or self.journal._receipt_bridge is not self
                or not budget.owns_service_controller(self.controller) or not observed or observed['observation']['uncertain']
                or ref not in state['settled_refs']):
            raise ValueError('BACKGROUND_DURABLE_NATIVE_RECEIPT_REQUIRED')
        receipt = observed['observation']['receipt']
        actual = receipt.get('partial_visible_output')
        if (receipt.get('status') != 'SUCCESS' or not receipt.get('backend_completed')
                or receipt.get('transport_origin') != 'LOCAL_TRANSPORT'
                or receipt.get('serialized_body_sha256') != reserved['request_hash']
                or not isinstance(actual, str) or not actual or (body is not None and
                    (body != actual or receipt != call.terminal
                     or reserved['request_hash'] != call.final.receipt['serialized_body_sha256']))):
            raise ValueError('BACKGROUND_DURABLE_NATIVE_RECEIPT_REQUIRED')
        trace = self.journal.event('background_inference_completed', event_id=call.call_ref+':terminal',
                identity=call.identity.as_dict(), reservation_ref=ref, receipt_sha256=digest(receipt),
                input_receipt=reserved['bound_basis']['input_admission'], body_sha256=hashlib.sha256(actual.encode()).hexdigest())
        return self.store.output_records.save_background(call, actual, trace)

    def read_transport_observation(self, correlation):
        """Read exact facets only after the original receipt's durable commit.

        Historical stream association has no new exposure/identity authority.
        Late receipts remain facts and never mutate a CLOSED Work snapshot.
        """
        committed=self.read_provider_receipt(correlation)
        if committed is None:return None
        original=committed['envelope']['evidence'].get('receipt',{})
        value=original.get('transport_observation')
        if value is None:
            return dict(schema='TRANSPORT_OBSERVATION_LEGACY_VIEW_V1',origin='LEGACY_PROXY',
                attempt_ref=correlation['model_call_id'],receipt_ref=copy.deepcopy(committed['ack']),
                input_exposure='UNKNOWN',backend_identity='UNKNOWN',usage_qualification='UNKNOWN')
        from xcsoa_runtime.tessera.tessera_wire import validate_transport_observation
        observed=validate_transport_observation(value,attempt_ref=correlation['model_call_id'],receipt=original)
        return dict(observation=observed,receipt_ref=copy.deepcopy(committed['ack']))

    def read_metering(self, work_id, model_call_id, *, semantic_cut=None, accounting_cut=None):
        """Join committed original facts by call/attempt, never by newest value.

        Historical actual, potential source size, current admitted input, and
        future reservation liability remain separate quantities. The two
        Journal prefixes are explicit; no cross-database atomicity is claimed.
        Missing or unqualified usage stays null, including before settlement.
        """
        from .storage import (Journal,budget_root_ref,fold_provider_receipts,
            budget_metric_facts,_require_budget_readers)
        from .work_trace import fold_work
        from .controller import ESTIMATE_ACCEPTED,NEXT_CALL_ACCEPTED,NEXT_CALL_BOUND
        if type(model_call_id) is not str or not model_call_id:
            raise ValueError('METERING_EXACT_CALL_REQUIRED')
        if any(value is not None and (type(value) is not int or value<0)
               for value in (semantic_cut,accounting_cut)):
            raise ValueError('METERING_EXACT_INTEGER_CUT_REQUIRED')
        if (self.journal._receipt_bridge is not self or self.controller.work_trace_bridge is not self
                or self.controller.journal is not self.journal):
            raise ValueError('ORIGINAL_METERING_BRIDGE_REQUIRED')
        if not self.authorize_work(work_id):raise PermissionError('METERING_CURRENT_READ_REQUIRED')
        journal=self.journal
        budget=getattr(self.controller.provider,'budget',None)
        account_journal=getattr(budget,'_journal',None)
        if account_journal is not None and type(account_journal) is not Journal:
            raise ValueError('METERING_ORIGINAL_ACCOUNT_REQUIRED')
        # Original ordering is Controller -> budget -> origin -> account. The
        # caller holds Controller.lock; budget is read without calling refresh.
        from contextlib import nullcontext
        with (budget.lock if account_journal is not None else nullcontext()),journal._mutex:
            _require_receipt_readers(journal)
            if semantic_cut is None or semantic_cut == len(journal._rows):
                view = journal._borrow_committed_view()
                history = journal._semantic_state()
                events = history['by_work'].get(work_id, ())
                receipts = {r['receipt_key']:history['receipts'][r['receipt_key']]
                            for r in history['physical_by_work'].get(work_id, ()) if r['kind'] == RECEIPT_PLAN}
            else:
                view = journal.committed_ingress_view(semantic_cut)
                events = view['events']
                receipts = fold_provider_receipts(r for r in journal._rows[:semantic_cut] if r.get('work_id') == work_id)
            cut=view['cut'];origin=budget_root_ref(journal.root)
            state=fold_work(events,work_id)
            calls=state and state['calls'] or {}
            if model_call_id not in calls:raise ValueError('METERING_CALL_NOT_IN_CUT')
            account_state=None;account_view=None
            if account_journal is not None:
                with account_journal._mutex:
                    _require_budget_readers(account_journal)
                    selected=cut if account_journal is journal and accounting_cut is None else accounting_cut
                    account_view=account_journal.committed_ingress_view(selected)
                    account_state=account_journal._validate_budget_origin_history(account_view['events'],
                        physical_rows=account_journal._rows[:account_view['cut']])
                    original_account=account_state['account']
                    if (original_account is None or original_account['root_ref']!=budget_root_ref(account_journal.root)
                            or canonical(original_account)!=canonical(budget._account)):
                        raise ValueError('METERING_ORIGINAL_ACCOUNT_MISMATCH')
                    for item in account_state['settlements'].values():
                        source=item['settlement']['source_receipt']
                        if source['origin_root_ref']==origin and source['commit_seq']>cut:
                            raise ValueError('METERING_ACCOUNT_CUT_AHEAD_OF_ORIGIN')
            elif accounting_cut is not None:
                raise ValueError('METERING_ACCOUNT_NOT_BOUND')
            reservations={}
            if account_state is not None:
                for row in account_state['reservations'].values():
                    identity=row['reservation']['attempt']
                    if identity['work_id']==work_id and identity.get('origin_root_ref',account_state['account']['root_ref'])==origin:
                        call=identity['call_ref']
                        if call in reservations:raise ValueError('METERING_MULTIPLE_RESERVATIONS_FOR_CALL')
                        reservations[call]=row
            actual=[]
            for call,call_state in calls.items():
                facts={};receipt_refs=[];supplemental=[]
                reservation=reservations.get(call)
                for key,entry in receipts.items():
                    envelope=entry['plan_row']['plan']['envelope'];corr=envelope['correlation']
                    if (corr['work_id'],corr['model_call_id'])!=(work_id,call):continue
                    if (corr['work_revision']!=call_state['work_revision']
                            or (corr['context_id'],corr['context_revision'])!=call_state['context']
                            or corr['provider_owner_ref']!=call_state['owner_ref']):
                        raise ValueError('METERING_RECEIPT_LINEAGE_MISMATCH')
                    committed=entry['commit']
                    if committed is None:continue
                    plan=entry['plan_row']['plan'];journal.verify_artifacts([plan['artifact']])
                    original=envelope['evidence'].get('receipt')
                    if type(original) is not dict:continue
                    source=dict(receipt_key=key,commit_ref=committed['event_id'],commit_seq=committed['seq'],
                        envelope_sha256=digest(envelope),stage=envelope['stage'])
                    receipt_refs.append(source)
                    metrics=budget_metric_facts(original,corr)
                    if metrics is None:continue
                    if reservation is not None:
                        owner_receipt=original.get('reservation')
                        if (type(owner_receipt) is not dict
                                or owner_receipt.get('reservation_ref')!=reservation['event_id']
                                or owner_receipt.get('attempt_ref')!=reservation['reservation']['attempt_ref']):
                            raise ValueError('METERING_RECEIPT_RESERVATION_MISMATCH')
                    for metric in metrics['metrics']:
                        metric_ref=('budget-metric:'+digest([reservation['event_id'],origin,key,
                            metric['metric'],metric['unit'],metric['coverage']]) if reservation else
                            'provider-metric:'+digest([origin,key,metric['metric'],metric['unit'],metric['coverage']]))
                        facts[metric_ref]=dict(copy.deepcopy(metric),stream_generation=metrics['stream_generation'],
                            commit_ref=committed['event_id'],commit_seq=committed['seq'])
                    # Diagnostic provider subfields are never summed with their
                    # inclusive parent. This port does not invent a cache or
                    # reasoning normalization unsupported by the original bill.
                    supplemental.append(dict(receipt_ref=committed['event_id'],
                        reasoning_tokens=original.get('usage',{}).get('reasoning_tokens'),
                        cache_read_tokens=original.get('usage',{}).get('cache_read_tokens'),
                        additive=False,qualification='DIAGNOSTIC_ONLY_NOT_ADDITIONAL_BILLING'))
                actual.append(dict(model_call_id=call,context_id=call_state['context'][0],
                    context_revision=call_state['context'][1],work_revision=call_state['work_revision'],
                    provider_owner_ref=call_state['owner_ref'],metrics=_metering_actual_metrics(facts),
                    receipt_refs=receipt_refs,supplemental_usage=supplemental,
                    status=call_state['stage'],owner_unresolved=bool(call_state.get('owner_unresolved'))))
            totals={}
            for name in ('input_tokens','output_tokens','active_seconds'):
                unknown=[item['model_call_id'] for item in actual if item['metrics'][name]['value'] is None]
                subtotal=sum(item['metrics'][name]['value'] for item in actual if item['metrics'][name]['value'] is not None)
                totals[name]=dict(value=None if unknown else subtotal,known_subtotal=subtotal,
                    unit='seconds' if name=='active_seconds' else 'tokens',unknown_call_ids=unknown,
                    knowledge='UNKNOWN' if unknown else 'KNOWN')
            selected_call=calls[model_call_id];reserved=reservations.get(model_call_id)
            lineage=dict(origin_root_ref=origin,work_id=work_id,work_revision=selected_call['work_revision'],
                model_call_id=model_call_id,provider_attempt_ref=model_call_id,
                context_id=selected_call['context'][0],context_revision=selected_call['context'][1],
                provider_owner_ref=selected_call['owner_ref'],
                budget_attempt_ref=reserved['reservation']['attempt_ref'] if reserved else None)
            estimate_refs=[]
            bound=[row for row in events if row['kind']==NEXT_CALL_BOUND and row.get('work_id')==work_id
                   and row.get('model_call_id')==model_call_id]
            for row in bound:
                accepted=[r for r in events if r['kind']==NEXT_CALL_ACCEPTED
                          and r['event_id']==row['accepted_ref']['accepted_event_ref']]
                if len(accepted)!=1:raise ValueError('METERING_NEXT_CALL_ORIGIN_MISSING')
                estimate_refs.append(accepted[0]['request'].get('initial_estimate_ref'))
            context=[r for r in events if r['kind']=='CONTEXT_COMPILED' and r.get('work_id')==work_id
                     and (r.get('context_id'),r.get('context_revision'))==selected_call['context']]
            starts=[r for r in events if r['kind']=='model_start' and r.get('work_id')==work_id
                    and (r.get('context_id')==selected_call['context'][0]
                         or any(r.get('input',{}).get('ref')==c['projection_ref'] for c in context))]
            estimate_refs.extend(r.get('initial_estimate_ref') for r in starts)
            if reserved:
                basis=reserved['reservation']['source_receipt'].get('estimate_basis')
                if type(basis) is dict:estimate_refs.append(basis.get('estimate_ref'))
            unique={canonical(ref) for ref in estimate_refs if ref is not None}
            if len(unique)>1:raise ValueError('METERING_ESTIMATE_LINEAGE_CONFLICT')
            potential=dict(knowledge='UNKNOWN',estimate_ref=None,quantities=None,
                reason='NO_BOUND_INITIAL_METADATA_ESTIMATE',permission_effect='NONE')
            if unique:
                ref=json.loads(next(iter(unique)))
                matches=[row for row in events if row['kind']==ESTIMATE_ACCEPTED
                         and row['event_id']==ref['accepted_event_ref']]
                if (len(matches)!=1 or matches[0]['estimate_hash']!=ref['estimate_hash']
                        or matches[0]['work_id']!=work_id
                        or matches[0]['estimate']['work_revision']!=selected_call['work_revision']):
                    raise ValueError('METERING_ESTIMATE_ORIGIN_MISMATCH')
                estimate=matches[0]['estimate']
                potential=dict(knowledge='BOUND_ESTIMATE_NOT_ACTUAL',estimate_ref=ref,
                    input_basis_hash=estimate['input_basis_hash'],estimate_phase=estimate['estimate_phase'],
                    quantities=copy.deepcopy(estimate['basis']['quantities']),permission_effect='NONE')
            current=dict(knowledge='UNKNOWN',value=None,unit='tokens',admitted_upper_bound=None,
                         reason='NO_BOUND_FINAL_INPUT_RECEIPT')
            future=dict(knowledge='UNKNOWN',account_ref=None,reservation_ref=None,
                        liability=None,reason='NO_BOUND_ORIGINAL_RESERVATION')
            if reserved:
                body=reserved['reservation'];ref=reserved['event_id']
                adjusted=account_state['current_adjustments'].get(ref)
                effective=adjusted['adjustment'] if adjusted else body
                future=dict(knowledge='ORIGINAL_ACCOUNT_PROJECTION_NOT_ACTUAL',
                    account_ref=body['account_ref'],root_ref=body['root_ref'],responsibility_ref=body['responsibility_ref'],
                    reservation_ref=ref,reservation_revision=effective['reservation_revision'],
                    accounting_revision=account_state['accounting_revision'],attempt_ref=body['attempt_ref'],
                    original_bound=copy.deepcopy(body['bound']),current_bound=copy.deepcopy(effective['bound']),
                    liability=copy.deepcopy(account_state['liabilities'][ref]),original_deadline=effective['deadline'],
                    unresolved=ref in account_state['unresolved'],uncertain=ref in account_state['uncertain'],
                    unattributed_owner_unknown='NOT_IN_THIS_DURABLE_PROJECTION',
                    settlement_refs=[r['event_id'] for r in account_state['settlements'].values()
                                     if r['settlement']['reservation_ref']==ref],permission_effect='NONE')
                if adjusted:
                    inp=effective['input_admission'];final=effective['final_context']
                    exact=inp['basis']=='EXACT_TOKENIZER'
                    current=dict(knowledge='KNOWN_EXACT' if exact else 'QUALIFIED_CONSERVATIVE_BOUND',
                        value=inp.get('measured_input_tokens') if exact else None,unit='tokens',
                        admitted_upper_bound=inp['admitted_input_bound'],basis=inp['basis'],
                        receipt_ref=inp['receipt_ref'],receipt_sha256=effective['input_admission_hash'],
                        actual_ref=final['actual_ref'],context_hash=final['context_hash'],
                        payload_hash=final['payload_hash'],profile_identity=final['profile_identity'],
                        ready_profile_ref=final['ready_profile_ref'],pre_adjust=copy.deepcopy(final['pre_adjust']),
                        measurement_receipt=copy.deepcopy(inp),permission_effect='NONE')
            accounting=None if account_view is None else dict(root_ref=budget_root_ref(account_journal.root),
                cut=account_view['cut'],prefix_sha256=account_view['prefix_sha256'])
            return dict(schema='M1_FOUR_FACET_METERING_VIEW_V1',lineage=lineage,
                semantic_cut=cut,prefix_sha256=view['prefix_sha256'],accounting_cut=accounting,
                historical_actual=dict(attempts=actual,totals=totals,scope='THIS_ORIGINAL_WORK_AT_CUT'),
                potential_size=potential,current_input=current,future_budget=future,
                comparison=dict(status='NOT_COMPARABLE',reason='METADATA_ESTIMATE_AND_FINAL_INPUT_HAVE_DIFFERENT_BASIS'),
                authority='READ_ONLY_NO_SETTLEMENT_OR_ADMISSION')

    def recover_output_links(self, *, failure_hook=None):
        """Only complete the same saved links; no model call or new body writes."""
        output=getattr(self.store,'output_records',None)
        if output is None:return ()
        results=[]
        with self.journal._mutex:
            _require_output_readers(self.journal, output)
            pending_links = output.pending_links()
            linked = self.journal.output_link_view() if failure_hook is None and _history_meter.get() is None else {}
            for pending in pending_links:
                if pending['body_state'] != 'VISIBLE':
                    continue
                output_id = pending['output_id']
                original = linked.get(output_id)
                if original is None:
                    results.append(self.journal.link_output(output_id, writer=output, failure_hook=failure_hook))
                else:
                    # pending_links just re-read and verified the original body.
                    if canonical(original['pending_link']) != canonical(pending):
                        raise ValueError('OUTPUT_LINK_BODY_MISMATCH')
                    results.append(dict(status='IDENTICAL_REPLAY', output_ref=self.journal.output_reference(original)))
        return tuple(results)
    def emit(self,kind,wid,identity,**fields):
        res=self.trace.record(kind,work_id=wid,event_id=identity,**fields)
        if kind=='WORK_CLOSED':
            for cb in getattr(self,'_on_work_closed_hooks',()):
                try:
                    cb(wid)
                except Exception:
                    pass
        return res
    def is_closed(self,wid):
        st=self.trace.state(wid);return bool(st and st['state']=='CLOSED')
    def created(self,work,ctx,message_ref,*,wake_ref=None,purpose_kind='INTERACTION'):
        sources=self.controller.sources
        sources.require(ctx)
        if sources.context_origin(ctx)=='OWNER_OPERATION':
            if not wake_ref or message_ref is not None:
                raise ValueError('OWNER_OPERATION_WAKE_REQUIRED')
            topic=thread=None
            source_policy=OWNER_OPERATION_SOURCE_PREFIX+str(ctx.policy_version)
        else:
            _unified_p2p = (
                getattr(getattr(self.controller, '_runtime', None), '_unified_1work_ncontexts', False) is True
                and ctx.chat_type == 'p2p'
            )
            topic=None if _unified_p2p else getattr(ctx.envelope.message,'root_id',None)
            thread=None if _unified_p2p else getattr(ctx.envelope.message,'thread_id',None)
            source_policy='original-L1:'+str(ctx.binding.version)
        extra={}
        if getattr(self.controller,'_pending_purpose',None):extra['summary_target_work_id']=self.controller._pending_purpose['source_work_id']
        self.emit('WORK_CREATED',work['id'],'created:'+work['id'],member_id=ctx.member_id,message_ref=message_ref,
            work_revision=work['revision'],auth_policy_ref=ctx.policy_ref+':'+ctx.policy_hash,source_policy_ref=source_policy,
            trigger_kind='WAKE' if wake_ref else 'INTERACTION',wake_id=wake_ref,authority_subject_ref=ctx.principal_id,
            chat_ref=ctx.conversation_ref,topic_ref=topic,thread_ref=thread,
            tenant_ref=ctx.binding.tenant_id,binding_ref=ctx.binding.binding_id,scope_ref=digest(self.controller._integration_scope),purpose_kind=purpose_kind,**extra)
    def supplement(self,work,message_ref,*,control=False,relation_decision_ref=None):
        self.controller.sources.require(self.controller.sources.context())
        kind='WORK_REVISION_ADVANCED' if control else 'SUPPLEMENT_RECEIVED'
        fields=dict(message_ref=message_ref,work_revision=work['revision']+1)
        if relation_decision_ref is not None:fields['relation_decision_ref']=relation_decision_ref
        if control:fields['reason_ref']='EXPLICIT_MEMBER_CONTROL'
        else:fields['supplement_id']='supplement:'+message_ref
        self.emit(kind,work['id'],'revision:'+work['id']+':'+str(work['revision']+1),**fields)
    def begin_context(self,work):
        if self.is_closed(work['id']):raise ValueError('WORK_CLOSED_NEW_WORK_REQUIRED')
        cid='context-'+uuid.uuid4().hex
        self.local.active=dict(work_id=work['id'],context_id=cid,context_revision=1,model_call_id=None)
        self.emit('CONTEXT_COMPILE_ATTEMPTED',work['id'],'compile-attempt:'+cid,context_id=cid,context_revision=1,work_revision=work['revision'],compiler_ref='ContextCompiler' if self.controller.context_compiler else 'LEGACY_SHORT')
        return cid
    def compiled(self,work,cid,compiled,snapshot,request_ref):
        with self.journal._mutex:
            rows = self.journal._borrow_work_events(work['id'], extra_kinds=('CONTEXT_COMPILE_ATTEMPTED',))
            attempts = [r for r in rows if r['kind'] == 'CONTEXT_COMPILE_ATTEMPTED' and r['context_id'] == cid]
            if (not attempts or any(r['work_id'] != work['id'] for r in attempts)
                    or attempts[-1]['work_revision'] != work['revision']):
                raise ValueError('CONTEXT_HAS_ONE_CURRENT_WORK_OWNER')
        self.journal.bind_artifact(request_ref)
        evidence=compiled.evidence if compiled else {}
        projection=compiled.model_projection if compiled else snapshot
        self.emit('CONTEXT_COMPILED',work['id'],'compiled:'+cid,context_id=cid,context_revision=1,work_revision=work['revision'],projection_ref=request_ref['ref'],projection_sha256=digest(projection),compiler_ref='ContextCompiler' if compiled else 'LEGACY_SHORT',source_anchors=copy.deepcopy(evidence.get('dependencies',[])),summary_anchors=self._summary_anchors(projection),exclusions_ref='compiler-evidence:'+digest(evidence),projection_kind='TESSERA' if compiled else 'LEGACY_SHORT')
        # Only original F0 DTOs actually present in the frozen wire count as placed.
        for summary in self._summaries(projection):
            ref,rev=summary;self._summary_stage(work['id'],'SUMMARY_IN_CONTEXT',ref,rev,cid=cid)
    def context_failed(self,work,cid,error):
        self.emit('CONTEXT_HOLD',work['id'],'context-hold:'+cid,context_id=cid,context_revision=1,reason_ref=type(error).__name__)
        self.local.active=None
    @staticmethod
    def _summary_anchors(projection):
        """Receipt metadata for F0 sections actually in this frozen projection.

        Identity follows the existing content-addressed F0 ref/revision-1
        protocol. These observations neither qualify Source/ACL nor infer
        semantic model use. Full source dependencies and serialized message
        rows are deliberately distinct, linked to the persisted wire artifact.
        """
        anchors=[]
        source_fields=('source_ref','message_ref','source_version',
                       'message_revision','content_sha256','author_id')
        projection_sha=digest(projection)
        def visit(value,path):
            if isinstance(value,dict):
                derived=value.get('derived')
                if (value.get('schema')=='F0_DERIVED_EVIDENCE_BUNDLE_V1'
                        and isinstance(derived,dict)):
                    body=derived.get('markdown_body')
                    # Legacy partial DTOs retain their existing event handling;
                    # absent body binding is not manufactured as an anchor.
                    if isinstance(body,str):
                        body_sha=hashlib.sha256(body.encode('utf-8')).hexdigest()
                        if body_sha!=derived.get('md_sha256'):
                            raise ValueError('COMPILED_SUMMARY_BODY_BINDING_MISMATCH')
                        bundle_id=derived['bundle_id']
                        prescore=derived.get('prescore_ref')
                        prescore_id=(prescore.get('prescore_id') if isinstance(prescore,dict)
                            and prescore.get('bundle_id')==bundle_id
                            and prescore.get('md_sha256')==body_sha else None)
                        rows=value.get('messages',[])
                        serialized=[{k:row[k] for k in source_fields if k in row}
                            for row in rows if isinstance(row,dict) and isinstance(row.get('content'),str)]
                        source_refs=derived.get('source_refs',[])
                        dependencies=value.get('_dependencies',[])
                        citations=derived.get('citations',[])
                        anchors.append(dict(summary_ref='F0:'+bundle_id+':'+body_sha,
                            summary_revision=1,revision_semantics='CONTENT_ADDRESSED_F0_ID',
                            bundle_id=bundle_id,md_sha256=body_sha,prescore_id=prescore_id,
                            source_refs_sha256=digest(source_refs),
                            dependencies_sha256=digest(dependencies),
                            serialized_message_source_refs=serialized,
                            citation_message_refs=[row['message_ref'] for row in citations],
                            projection_sha256=projection_sha,
                            markdown_projection_path=path+'/derived/markdown_body',
                            coverage='F0_OBSERVATION_MESSAGE_ROWS_NOT_GLOBAL_CONTEXT_DISCOVERY',
                            authority='DERIVED_CONSUMPTION_METADATA_NOT_SOURCE_AUTHORITY'))
                for key,child in value.items():
                    escaped=str(key).replace('~','~0').replace('/','~1')
                    visit(child,path+'/'+escaped)
            elif isinstance(value,(list,tuple)):
                for index,child in enumerate(value):visit(child,path+'/'+str(index))
        visit(projection,'')
        return anchors

    @staticmethod
    def _summaries(value):
        found=set()
        def visit(v):
            if isinstance(v,dict):
                if v.get('schema')=='F0_DERIVED_EVIDENCE_BUNDLE_V1' and isinstance(v.get('derived'),dict):
                    d=v['derived'];found.add(('F0:'+d['bundle_id']+':'+d['md_sha256'],1))
                for x in v.values():visit(x)
            elif isinstance(v,(list,tuple)):
                for x in v:visit(x)
        visit(value);return found
    def _summary_stage(self,wid,kind,ref,rev,*,cid=None,call=None,receipt=None):
        st=self.trace.state(wid);stages=st['summaries'].get((ref,rev),set())
        if kind in {'SUMMARY_SELECTED','SUMMARY_IN_CONTEXT'} and 'SUMMARY_CANDIDATE' not in stages:self._summary_stage(wid,'SUMMARY_CANDIDATE',ref,rev)
        if kind=='SUMMARY_IN_CONTEXT' and 'SUMMARY_SELECTED' not in stages:
            # In-context placement alone cannot invent a selection receipt.
            raise ValueError('ORIGINAL_SUMMARY_SELECTION_REQUIRED')
        fields=dict(summary_ref=ref,summary_revision=rev)
        suffix=''
        if cid:fields.update(context_id=cid,context_revision=1);suffix=':'+cid
        if call:fields.update(model_call_id=call,provider_receipt_ref=receipt);suffix+=':'+call
        self.emit(kind,wid,kind+':'+wid+':'+ref+suffix,**fields)
    def model_attempt(self,work,cid,*,provider=None):
        call='model-'+uuid.uuid4().hex
        cfg=getattr(self.controller.provider if provider is None else provider,'config',None)
        owner='P3:'+getattr(cfg,'instance_id','UNOBSERVED')
        corr=dict(work_id=work['id'],work_revision=work['revision'],context_id=cid,context_revision=1,model_call_id=call,provider_owner_ref=owner,request_payload_hash=None)
        self.emit('MODEL_ATTEMPTED',work['id'],'attempt:'+call,model_call_id=call,context_id=cid,context_revision=1,provider_instance_ref=getattr(cfg,'instance_id',None),owner_ref=owner,owner_operation_id=call,work_revision=work['revision'])
        self.local.active=dict(work_id=work['id'],context_id=cid,context_revision=1,model_call_id=call)
        self.inflight.add(call);return corr
    def _receipt_children(self, stage, correlation, evidence, reference):
        specs=receipt_child_specifications(stage,correlation,evidence,reference,
                                          self.trace.state(correlation['work_id']))
        return self.trace.plan_receipt_children(correlation['work_id'],specs)

    def _record_terminal_work_bill_if_applicable(self, stage, correlation, evidence, replayed):
        if stage != 'TERMINAL' or replayed:
            return
        w = self.controller.works.get((correlation or {}).get('work_id')) if isinstance(correlation, dict) else None
        vis = str((w or {}).get('_current_route_visibility') or 'USER_VISIBLE')
        steps = int(((w or {}).get('_live_tool_status_trace') or {}).get('step_count') or 0)
        role = str((evidence or {}).get('model_role') or (w or {}).get('_active_model_role') or 'FAST')
        record_work_bill_dual_write(
            self,
            correlation=correlation,
            evidence=evidence,
            work=w,
            visibility_class=vis,
            tool_chain_steps=steps,
            model_role=role,
        )

    def provider_sink(self,stage,correlation,evidence):
        """One original Journal receipt, all frozen children, then a durable commit ACK."""
        envelope=json.loads(canonical(dict(schema=RECEIPT_SCHEMA,stage=stage,
                                         correlation=correlation,evidence=evidence)))
        key=provider_receipt_key(envelope)
        with self.journal._mutex:
            _require_receipt_readers(self.journal,self)
            old=self.journal.receipt_view(key)
            if old is not None:
                # This precedes artifact access and every publication, including identical replay.
                if canonical(old['plan_row']['plan']['envelope'])!=canonical(envelope):
                    raise ValueError('RECEIPT_ENVELOPE_CONFLICT')
                plan_row=old['plan_row'];replayed=old['commit'] is not None
            else:
                if stage=='TERMINAL' and evidence.get('receipt',{}).get('physical_start') is not None:
                    # A first-time physical fact must come from the original
                    # live Controller ticket. A matching dictionary is not a
                    # sender. Cold replay uses the already frozen plan above.
                    from .controller import Controller,_TransportStartTicket
                    c=self.controller;receipt=evidence['receipt'];witness=receipt['physical_start']
                    ticket=getattr(c,'_transport_tickets',{}).get(correlation['model_call_id'])
                    intent=self.read_provider_receipt(correlation,'SUBMIT_INTENT')
                    if (type(c) is not Controller or type(ticket) is not _TransportStartTicket
                            or ticket.owner is not c or not ticket.started
                            or canonical(ticket.witness)!=canonical(witness)
                            or canonical(ticket.correlation)!=canonical(correlation)
                            or canonical(ticket.arm)!=canonical(receipt.get('physical_start_arm'))
                            or intent is None or intent['ack'] is None
                            or canonical(intent['envelope']['evidence'].get('physical_start_arm'))!=canonical(ticket.arm)
                            or witness.get('arm_ref')!=intent['ack']['commit_ref']
                            or witness.get('arm_envelope_sha256')!=intent['ack']['envelope_sha256']):
                        raise ValueError('ORIGINAL_PHYSICAL_START_WITNESS_REQUIRED')
                    c.require_transport_start_readers()
                ref=dict(ref='owner_receipts/'+correlation['model_call_id']+'-'+stage+'.json',sha256=digest(evidence))
                children=self._receipt_children(stage,correlation,evidence,ref)
                plan_row=self.journal.receipt_plan(envelope,children,ref,writer=self);replayed=False
            plan=plan_row['plan'];ref=plan['artifact'];path=self.journal.root/ref['ref']
            if replayed:
                # A committed receipt is a read/reprojection, including on cold reopen.
                # Do not require a new writer or current ingress authorization to read history.
                self.journal.verify_artifacts([ref]);committed=old['commit']
            else:
                if path.exists():
                    self.journal.verify_artifacts([ref]);self.journal.bind_artifact(ref)
                else:
                    produced=self.journal.artifact(ref['ref'],plan['envelope']['evidence'],bind=True)
                    if produced!=ref:raise ValueError('RECEIPT_ARTIFACT_HASH_CONFLICT')
                for ordinal in range(1,len(plan['children'])+1):self.journal.receipt_child(key,ordinal,writer=self)
                committed=self.journal.receipt_commit(key,writer=self)
            view=self.journal.committed_ingress_view(committed['seq'], after=committed['seq'])
            try:
                projection=self.store.receipt_projection_ack(committed['event_id'],cut=committed['seq'],
                    prefix_sha256=view['prefix_sha256'])
            except Exception as error:
                projection=dict(status='PROJECTION_PENDING',reason=type(error).__name__)
            self._record_terminal_work_bill_if_applicable(stage, correlation, evidence, replayed)
            return dict(schema='PROVIDER_RECEIPT_ACK_V1',receipt_key=key,
                envelope_sha256=digest(envelope),commit_ref=committed['event_id'],
                status='IDENTICAL_REPLAY' if replayed else 'COMMITTED',
                projection_status='CAUGHT_UP' if projection.get('status')=='CAUGHT_UP' else 'PENDING',
                cut=committed['seq'],prefix_sha256=view['prefix_sha256'],projection=projection)

    def replay_provider_receipt(self,receipt_key):
        with self.journal._mutex:
            state=self.journal.receipt_view(receipt_key)
            if state is None:raise ValueError('RECEIPT_COMMIT_UNKNOWN')
            envelope=state['plan_row']['plan']['envelope']
            return self.provider_sink(envelope['stage'],envelope['correlation'],envelope['evidence'])

    def read_provider_receipt(self, correlation, stage='TERMINAL'):
        """Pure readback of the original envelope and commit; no model or projection work."""
        envelope=dict(schema=RECEIPT_SCHEMA,correlation=correlation,stage=stage,evidence={})
        key=provider_receipt_key(envelope)
        with self.journal._mutex:
            state=self.journal._borrow_receipt(key)
            if state is None:return None
            frozen=state['plan_row']['plan']['envelope']
            if canonical(frozen['correlation'])!=canonical(correlation):raise ValueError('RECEIPT_CORRELATION_CONFLICT')
            committed=state['commit']
            ack=None
            if committed is not None:
                view=self.journal.committed_ingress_view(committed['seq'], after=committed['seq'])
                ack=dict(schema='PROVIDER_RECEIPT_ACK_V1',receipt_key=key,
                    envelope_sha256=digest(frozen),commit_ref=committed['event_id'],status='IDENTICAL_REPLAY',
                    projection_status='PENDING',cut=committed['seq'],prefix_sha256=view['prefix_sha256'],
                    projection=dict(status='PROJECTION_PENDING',reason='READBACK_REQUIRES_VERIFIED_PROJECTION_CUT'))
            return dict(envelope=copy.deepcopy(frozen),ack=ack)

    def reconcile_model_attempt(self, ctx, correlation):
        """The original P3 and budget validate this receipt before Trace releases its own gate."""
        from xcsoa_runtime.model_provider.p3_model_admission import P3NativeProvider
        c = self.controller
        wid = correlation['work_id']
        cid = correlation['model_call_id']
        with c.lock, c.execution_scope():
            c.sources.require(ctx, 'READ')
            c.check_execution_authority()
            state = self.trace.state(wid)
            if not state or state['identity'].get('member_id') != ctx.member_id or (
                    state['identity'].get('scope_ref') != digest(c._integration_scope)):
                raise PermissionError('CURRENT_WORK_VISIBILITY_REQUIRED')
            provider = c.provider
            if type(provider) is not P3NativeProvider or cid in self.inflight:
                return dict(status='UNKNOWN', provider_ack=None, budget_ack=None)
            with c.sources.authority.authorization_fence(ctx, 'READ'):
                result = provider.reconcile_attempt(correlation, receipt_sink=self.provider_sink)
                account = result['budget_ack'] or {}
                ack = result['provider_ack'] or {}
                if (result['status'] != 'TERMINAL' or ack.get('projection_status') != 'CAUGHT_UP'
                        or not account.get('liability', {}).get('fully_covered') or provider.uncertain):
                    return result
                with self.journal._mutex:
                    call = self.trace.state(wid)['calls'][cid]
                    if call['stage'] != 'UNKNOWN':
                        return result
                    durable = self.journal.receipt_view(ack['receipt_key'])
                    plan = durable['plan_row']['plan']
                    native = plan['envelope']['evidence']['receipt']
                    usage = native['usage']
                    release = dict(original_call_id=cid, owner_ref=correlation['provider_owner_ref'],
                        owner_operation_id=cid, operation_type='MODEL', verification_ref=account['settlement_ref'],
                        receipt_id=ack['commit_ref'])
                    proof = dict(release, context_id=correlation['context_id'],
                        context_revision=correlation['context_revision'], receipt_revision=1,
                        supersedes_receipt_id=None, observed_at=durable['commit']['utc_at'],
                        receipt_ref=plan['artifact']['ref'], receipt_sha256=plan['artifact']['sha256'],
                        status='SUCCESS', usage=dict(input_tokens=usage['prompt_tokens'],
                            output_tokens=usage['completion_tokens'], reasoning_tokens=usage.get('reasoning_tokens')))
                    def verified(fields, phase):
                        expected = proof if phase == 'ATTACH' else release
                        return fields == expected and c.check_execution_authority()
                    temporary = release['owner_ref'] not in self.trace.owner_verifiers
                    if temporary:
                        self.trace.register_owner(release['owner_ref'], verified)
                    try:
                        self.trace.attach_owner_receipt(wid, proof)
                        self.trace.reconcile_owner(wid, **release)
                    finally:
                        if temporary:
                            del self.trace.owner_verifiers[release['owner_ref']]
                    return result

    def require_success_receipt(self, correlation):
        observed=self.read_provider_receipt(correlation)
        if observed is None:raise ValueError('RECEIPT_COMMIT_UNKNOWN')
        key=provider_receipt_key(observed['envelope'])
        ack=self.replay_provider_receipt(key)
        if ack['projection_status']!='CAUGHT_UP':raise ValueError('RECEIPT_PROJECTION_PENDING')
        state=self.trace.state(correlation['work_id']);call=state['calls'][correlation['model_call_id']]
        if call['stage']!='SUCCESS':raise ValueError('HOLD_PROVIDER_SUCCESS_TERMINAL_REQUIRED')
        return ack

    def require_work_receipts(self, work_id):
        """Consume this Work's original receipt commits before business completion.

        An earlier failed attempt may precede a successful retry. Every call
        still needs its own committed terminal, and every existing receipt plan
        must be complete. Projection recovery advances the original Journal
        cut only; it never calls P3 or constructs another terminal.
        """
        with self.journal._mutex:
            state=self.trace.state(work_id)
            if state is None:raise ValueError('WORK_NOT_CREATED')
            calls=state['calls']
            if not calls:return ()  # Original verified zero-model outcomes remain valid.
            _require_receipt_readers(self.journal)
            trace_journal=self.trace.journal
            if (self.journal._receipt_bridge is not self or self.controller.journal is not self.journal
                    or self.store is not self.journal._work_records or self.store.journal is not self.journal
                    or not (trace_journal is self.journal
                        or type(trace_journal) is _BorrowedCloseJournalPort
                        and trace_journal._journal is self.journal and trace_journal._work_id==work_id)):
                raise ValueError('ORIGINAL_WORK_RECEIPT_READER_REQUIRED')
            if any(call['stage'] not in TERMINAL or call.get('owner_unresolved') for call in calls.values()):
                raise ValueError('UNRESOLVED_OWNER_OUTCOME_HOLD')
            terminals=set();acks=[];artifacts=[]
            history = self.journal._semantic_state()
            for row in history['physical_by_work'].get(work_id, ()):
                if row['kind'] != RECEIPT_PLAN:
                    continue
                receipt = history['receipts'][row['receipt_key']]
                plan=receipt['plan_row']['plan'];envelope=plan['envelope'];correlation=envelope['correlation']
                call_id=correlation['model_call_id'];call=calls.get(call_id)
                if (call is None or call.get('owner_ref')!=correlation['provider_owner_ref']
                        or call.get('context')!=(correlation['context_id'],correlation['context_revision'])
                        or call.get('work_revision')!=correlation['work_revision']):
                    raise ValueError('RECEIPT_ORIGINAL_CALL_MISMATCH')
                if receipt['commit'] is None:raise ValueError('RECEIPT_COMMIT_UNKNOWN')
                observed=self.read_provider_receipt(correlation,envelope['stage'])
                if observed is None or observed['ack'] is None:raise ValueError('RECEIPT_COMMIT_UNKNOWN')
                acks.append(observed['ack']);artifacts.append(plan['artifact'])
                if envelope['stage']=='TERMINAL':terminals.add(call_id)
            if terminals!=set(calls):raise ValueError('RECEIPT_COMMIT_UNKNOWN')
            self.journal.verify_artifacts(artifacts)
            # The original prefix/offset verifier covers every preceding receipt
            # when all three projections reach this last relevant committed cut.
            last=max(acks,key=lambda ack:ack['cut'])
            try:
                projection=self.store.receipt_projection_ack(last['commit_ref'],cut=last['cut'],
                    prefix_sha256=last['prefix_sha256'])
            except Exception as error:
                raise ValueError('RECEIPT_PROJECTION_PENDING') from error
            if projection.get('status')!='CAUGHT_UP':raise ValueError('RECEIPT_PROJECTION_PENDING')
            for ack in acks:
                ack.update(projection_status='CAUGHT_UP',projection=copy.deepcopy(projection))
            _acked = tuple(acks)
        try:
            from xcsoa_ext_overwatch.tap_emitter import emit_overwatch_tap as _ow_tap
            _last_ack = _acked[-1] if _acked else {}
            _ow_tap(tap_id=9, layer_enum=8, origin_db_family="OMLX_DUAL_TRACK_RECEIPT", origin_db_relpath="workspace/journal/events.jsonl", origin_table_or_stream="work_trace_receipts", origin_primary_key=str(_last_ack.get("commit_ref") or work_id), origin_rowid_or_offset=int(_last_ack.get("cut") or 0), origin_row_sha256=str(_last_ack.get("prefix_sha256") or ""), primary_keys={"work_id": str(work_id), "model_call_id": str(sorted(terminals)[-1]) if terminals else ""}, payload={"terminal_calls": sorted(terminals), "projection_status": "CAUGHT_UP", "ack_count": len(_acked)}, fact_plane_bitmap=0b111111111)
        except Exception:
            pass
        return _acked

    def provider_failed_without_terminal(self,correlation,error):
        from xcsoa_runtime.model_provider.p3_model_admission import ReceiptCommitUnknown
        observed=self.read_provider_receipt(correlation)
        if observed is None and (isinstance(error,ReceiptCommitUnknown) or str(error).startswith('RECEIPT_')):
            # P3 can hold an immutable physical terminal while earlier receipt callbacks
            # are still pending. A wrapper must not manufacture its replacement.
            raise ValueError('RECEIPT_COMMIT_UNKNOWN')
        if observed is not None:
            # A failed ACK/projection callback cannot rewrite the sealed terminal payload.
            ack=self.replay_provider_receipt(provider_receipt_key(observed['envelope']))
            if isinstance(error,ReceiptCommitUnknown) or str(error).startswith('RECEIPT_'):
                return ack
        state=self.trace.state(correlation['work_id']);call=state['calls'][correlation['model_call_id']]
        if call['stage'] in TERMINAL:
            if call['stage']=='SUCCESS':
                # A late wrapper failure refers to the original call's durable receipt.
                # Never borrow another invocation's mutable debug last_evidence.
                terminal = next(r for r in reversed(self.journal.committed_work_events(correlation['work_id']))
                    if r['kind']=='MODEL_TERMINAL' and r.get('model_call_id')==correlation['model_call_id'])
                ref=self.journal.artifact('owner_receipts/'+correlation['model_call_id']+'-wrapper-withheld.json',dict(error_type=type(error).__name__,owner_receipt_ref=terminal['provider_receipt_ref']),bind=True)
                self.emit('MODEL_DISCLOSURE_WITHHELD',correlation['work_id'],'wrapper-withheld:'+correlation['model_call_id'],model_call_id=correlation['model_call_id'],provider_receipt_ref=ref['ref'],reason_ref='ORIGINAL_WRAPPER_POST_RESULT_REJECTED')
            return
        ref=self.journal.artifact('owner_receipts/'+correlation['model_call_id']+'-host-unknown.json',dict(error_type=type(error).__name__,original_owner_ref=correlation['provider_owner_ref'],observation='WRAPPER_BOUNDARY_RAISED_WITHOUT_TERMINAL_SINK'),bind=True)
        self.emit('MODEL_TERMINAL',correlation['work_id'],'host-unknown:'+correlation['model_call_id'],model_call_id=correlation['model_call_id'],provider_receipt_ref=ref['ref'],usage=dict(input_tokens=None,output_tokens=None,reasoning_tokens=None),status='UNKNOWN',submission_state='OWNER_TERMINAL_NOT_OBSERVED',backend_started=bool(call.get('backend_started')),backend_completed=bool(call.get('backend_completed')),disclosure='WITHHELD')
    def model_finished(self,correlation):
        self.inflight.discard(correlation['model_call_id']);self.local.active=None
    def current_metadata(self):
        active=getattr(self.local,'active',None)
        return {} if active is None else dict(active)

    def persist_visible_output(self, work, *, channel='ASSISTANT_FINAL', failure_hook=None):
        """Bind the real captured final to its original call and Output Owner.

        The source is the committed captured_result, not caller-supplied text.
        Storage acknowledgement is deliberately separate from business success.
        """
        from .output_records import OutputRecords
        output = getattr(self.store,'output_records',None)
        if type(output) is not OutputRecords:
            raise ValueError('ORIGINAL_OUTPUT_SCOPE_OWNER_REQUIRED')
        c=self.controller
        c.sources.require(c._context_for(work))
        # A committed visible capture may precede the business CompletionView.
        # The original Loop retains NEW/READY until that decision; the
        # immutable capture/call/receipt below are the body authority.
        if c.works.get(work['id']) is not work or work.get('state') not in ('NEW','READY','DONE'):
            raise ValueError('OUTPUT_CURRENT_CAPTURE_REQUIRED')
        with self.journal._mutex:
            rows=self.journal._borrow_work_events(work['id'])
            captures=[e for e in rows if e['kind']=='captured_result' and e.get('work_id')==work['id']
                      and e.get('revision')==work['revision'] and canonical(e.get('value'))==canonical(work.get('result'))]
            if len(captures)!=1 or type(work.get('result',{}).get('answer')) is not str:
                raise ValueError('OUTPUT_CURRENT_CAPTURE_REQUIRED')
            capture=captures[0]
            ends=[e for e in rows if e['kind']=='model_end' and e.get('work_id')==work['id']
                  and e.get('revision')==work['revision'] and e['seq']<capture['seq']]
            if not ends:raise ValueError('OUTPUT_ORIGINAL_CALL_REQUIRED')
            end=ends[-1]
            starts=[e for e in rows if e['kind']=='model_start' and e.get('work_id')==work['id']
                    and e.get('revision')==work['revision'] and e['seq']<end['seq']
                    and end['output']['ref']=='model_outputs/'+work['id']+'-'+str(e['call_number'])+'.json']
            if len(starts)!=1:raise ValueError('OUTPUT_ORIGINAL_CALL_REQUIRED')
            start=starts[0];self.journal.verify_artifacts([start['input'],end['output']])
            contexts=[e for e in rows if e['kind']=='CONTEXT_COMPILED' and e.get('work_id')==work['id']
                      and e.get('projection_ref')==start['input']['ref']]
            if len(contexts)!=1:raise ValueError('OUTPUT_ORIGINAL_CALL_REQUIRED')
            attempts=[e for e in rows if e['kind']=='MODEL_ATTEMPTED' and e.get('work_id')==work['id']
                      and e.get('work_revision')==work['revision'] and start['seq']<e['seq']<end['seq']
                      and (e['context_id'],e['context_revision'])==(contexts[0]['context_id'],contexts[0]['context_revision'])]
            if len(attempts)!=1:raise ValueError('OUTPUT_ORIGINAL_CALL_REQUIRED')
            attempt=attempts[0]
            _require_receipt_readers(self.journal)
            history = self.journal._semantic_state()
            receipts = [history['receipts'][key] for key in
                        history['terminal_keys_by_call'].get(attempt['model_call_id'], ())]
            if len(receipts)!=1 or receipts[0]['commit'] is None:
                raise ValueError('OUTPUT_ORIGINAL_RECEIPT_REQUIRED')
            terminal=receipts[0];envelope=terminal['plan_row']['plan']['envelope']
            attribution=dict(status='QUALIFIED',receipt_key=terminal['plan_row']['receipt_key'],
                commit_ref=terminal['commit']['event_id'],envelope_sha256=digest(envelope))
            identity=dict(kind='FOREGROUND',scope_ref=digest(c._integration_scope),
                origin_stream=self.store.binding['stream_id'],work_id=work['id'],work_revision=work['revision'],
                call_ref=attempt['model_call_id'],part=0,version=1,channel=channel,
                goal_ref=dict(artifact=copy.deepcopy(start['input']),pointer='/snapshot/goal',value_sha256=digest(work['goal'])))
            ack=output.save(identity=identity,body=capture['value']['answer'],
                body_fact=dict(kind='CAPTURED_FINAL',event_ref=capture['event_id'],event_sha256=digest(capture)),
                attempt_attribution=attribution,failure_hook=failure_hook)
            linked=self.journal.link_output(ack['output_id'],writer=output,failure_hook=failure_hook)
            _res=dict(ack,output_ref=linked['output_ref'],link_status=linked['status'])
            try:
                from xcsoa_ext_overwatch.tap_emitter import emit_overwatch_tap as _ow_tap
                _ow_raw_answer = str(capture['value']['answer'])
                _ow_tap(tap_id=6, layer_enum=8, origin_db_family="WORKSPACE_OUTPUT_SQLITE", origin_db_relpath="workspace/output.sqlite", origin_table_or_stream="output_parts", origin_primary_key=str(ack.get('output_id') or ''), origin_revision_or_gen=int(work['revision']), origin_row_sha256=hashlib.sha256(_ow_raw_answer.encode('utf-8')).hexdigest(), primary_keys={"output_id": str(ack.get('output_id') or ''), "work_id": str(work['id']), "work_revision": int(work['revision']), "model_call_id": str(attempt['model_call_id'])}, payload={"output_ref": str(linked.get('output_ref') or ''), "channel": str(channel), "body_text": _ow_raw_answer}, fact_plane_bitmap=0b111111)
            except Exception:
                pass
            return _res
    def tool_active(self):return getattr(self.local,'tool',None)
    def tool_dispatched(self,row):
        current=self.tool_active()
        if current:
            current['dispatched']=True
            self.emit('TOOL_DISPATCHED',current['work_id'],'tool-dispatched:'+current['tool_call_id'],tool_call_id=current['tool_call_id'],dispatch_receipt_ref=row['event_id'])
    def dispatch(self,executor,ctx,work,proposal,current,invoke):
        call='tool-'+uuid.uuid4().hex;previous=self.tool_active();meta=self.current_metadata()
        tool=dict(work_id=work['id'],tool_call_id=call,dispatched=False)
        self.emit('TOOL_ATTEMPTED',work['id'],'tool-attempt:'+call,tool_call_id=call,tool_ref=str(proposal.get('tool_ref','INVALID')),owner_ref='ReadExecutor',context_id=meta.get('context_id'),context_revision=meta.get('context_revision'),model_call_id=meta.get('model_call_id'),direct_reason_ref=None if meta.get('context_id') else 'DIRECT_HOST_READ')
        self.local.tool=tool
        try:
            result=invoke()
        except BaseException as error:
            detail=dict(error_type=type(error).__name__,original_event_refs=[r['event_id'] for r in self.journal.committed_work_events(work['id']) if r.get('call_id')==call])
            cost=getattr(error,'actual_read_cost',None)
            if type(cost) is dict:
                # Original Source observation only; the same failure witness
                # may also appear in Journal and is not an additional charge.
                detail.update(actual_read_cost=copy.deepcopy(cost),cost_cut='SOURCE_FAILURE',additive=False)
            ref=self.journal.artifact('owner_receipts/'+call+'-error.json',detail,bind=True)
            self.emit('TOOL_RESULT',work['id'],'tool-terminal:'+call,tool_call_id=call,status='FAILED',observation_ref=ref['ref'])
            raise
        else:
            status='FAILED' if result['result'].get('status') in {'PERMISSION_DENIED','FAILED','UNAVAILABLE'} else 'SUCCESS'
            if result['output_type'] == 'PythonRunResult' and result['result']['status'] != 'SUCCESS':
                status = 'FAILED'
            self.emit('TOOL_RESULT',work['id'],'tool-terminal:'+call,tool_call_id=call,status=status,observation_ref=result['observation_ref'])
            owner_result=result['result']
            for item in owner_result.get('summary_candidates',[]):self._summary_stage(work['id'],'SUMMARY_CANDIDATE',item['summary_ref'],item['summary_revision'])
            for ref,rev in self._summaries(owner_result):self._summary_stage(work['id'],'SUMMARY_SELECTED',ref,rev)
            if 'retrieval_receipt' in owner_result:
                receipt=owner_result['retrieval_receipt'];self.emit('RETRIEVAL',work['id'],'retrieval:'+call,retrieval_id='retrieval:'+call,algorithm=receipt['algorithm'],algorithm_version=receipt['algorithm_version'],candidate_budget=receipt['candidate_budget'],candidate_count=receipt['candidate_count'],coverage=receipt['coverage'],truncated=receipt['truncated'],retrieval_receipt_ref=result['artifact']['ref'] if 'artifact' in result else result['observation_ref'])
            if owner_result.get('raw_read_receipt'):
                rr=owner_result['raw_read_receipt'];self.emit('RAW_READ',work['id'],'raw-tool:'+call,raw_read_call_id='raw-tool:'+call,source_receipt_ref=rr['source_receipt_ref'],row_count=rr['row_count'],object_refs=rr.get('object_refs',[]),coverage=rr['coverage'],body_read=rr['body_read'],owner_ref=rr['owner_ref'],owner_receipt_ref=result['observation_ref'],context_id=meta.get('context_id'),context_revision=meta.get('context_revision'),model_call_id=meta.get('model_call_id'),direct_reason_ref=None if meta.get('context_id') else 'DIRECT_HOST_READ',source_version=rr.get('source_version'))
            return result
        finally:self.local.tool=previous
    def observe_source(self,operation,result):
        meta=self.current_metadata()
        if not meta:return
        ref=self.journal.artifact('source_receipts/'+uuid.uuid4().hex+'.json',dict(operation=operation,observation=result),bind=True)
        rows=result.get('rows',result.get('matches',result.get('messages'))) if isinstance(result,dict) else None
        count=len(rows) if isinstance(rows,list) else 1 if result is not None and operation in {'read_message','read_artifact'} else 0 if result is None else None
        self.emit('RAW_READ',meta['work_id'],'source-read:'+ref['sha256']+':'+ref['ref'],raw_read_call_id='source-read:'+ref['ref'],source_receipt_ref=ref['ref'],row_count=count,owner_ref='RuntimeSources',owner_receipt_ref=ref['ref'],context_id=meta.get('context_id'),context_revision=meta.get('context_revision'),model_call_id=meta.get('model_call_id'),direct_reason_ref=None,object_refs=[],coverage=result.get('coverage','ORIGINAL_OWNER_RETURN') if isinstance(result,dict) else 'NOT_FOUND',body_read=operation!='search',source_version=result.get('source_version',result.get('version')) if isinstance(result,dict) else None)
    def route_changed(self,work,old_route,new_route,*,reason_ref,supplement_id=None):
        if old_route==new_route:return False
        self.emit('ROUTE_CHANGED',work['id'],'route:'+uuid.uuid4().hex,old_route=old_route,
            new_route=new_route,reason_ref=reason_ref,router_version='HOST_STABLE_SELECTION_V1',
            supplement_id=supplement_id)
        return True
    def finish_episode(self,work,*,commit_guard=None,**kwargs):
        if commit_guard is None:return self._finish_episode(work,**kwargs)
        if not callable(commit_guard):raise ValueError('HOST_COMMIT_GUARD_REQUIRED')
        # Original Journal uses an RLock. Trace record/rows and projection replay
        # use that same mutex, including reentrant on_ack. Other Work events are
        # forwarded unchanged; another thread cannot enter this borrowing window.
        with self.journal._mutex:
            previous=self.trace.journal
            if previous is not self.journal:raise ValueError('ORIGINAL_TRACE_JOURNAL_REQUIRED')
            self.trace.journal=_BorrowedCloseJournalPort(self.journal,work['id'],commit_guard)
            try:return self._finish_episode(work,**kwargs)
            finally:self.trace.journal=previous

    def _finish_episode(self,work,*,outcome,reason_ref,gaps=(),external_unknown_refs=(),acceptance_ref=None,summary_ref=None,derivation_receipt_ref=None,summary_from_final=False):
        if self.inflight:raise ValueError('LOCAL_CALL_STILL_RUNNING')
        self.controller.sources.require(self.controller._context_for(work))
        if outcome=='COMPLETED' and not acceptance_ref:raise ValueError('HOST_ACCEPTANCE_RECEIPT_REQUIRED')
        identity=self.trace.state(work['id'])['identity']
        if identity.get('purpose_kind')=='SUMMARIZATION':
            deterministic=self.journal.artifact('work_summaries/'+work['id']+'-purpose.json',dict(text='生成指定 Work 用途摘要',derivation='HOST_DETERMINISTIC_NONRECURSIVE'),bind=True)
            summary_ref=deterministic['ref'];derivation_receipt_ref=deterministic['ref']
        elif summary_from_final:
            published=[r for r in self.journal.committed_work_events(work['id']) if r['kind']=='captured_result' and r.get('work_id')==work['id'] and r.get('revision')==work['revision'] and r.get('value')==work.get('result')]
            if not published:raise ValueError('ORIGINAL_VISIBLE_OUTPUT_RECEIPT_REQUIRED')
            derived=self.journal.artifact('work_summaries/'+work['id']+'.json',dict(text=work['result']['answer'].split('\n')[0][:240],derivation='LLM_VISIBLE_OUTPUT_EXCERPT',original_event_id=published[-1]['event_id']),bind=True)
            summary_ref=derived['ref'];derivation_receipt_ref=published[-1]['event_id']
        for gap in gaps:self.emit('GAP_RECORDED',work['id'],'gap:'+gap['gap_id'],**gap)
        self.emit('WORK_CLOSED',work['id'],'closed:'+work['id'],outcome=outcome,reason_ref=reason_ref,external_unknown_refs=list(external_unknown_refs))
        if summary_ref and derivation_receipt_ref:self.emit('WORK_SUMMARY_READY',work['id'],'purpose-summary:'+work['id'],summary_ref=summary_ref,derivation_receipt_ref=derivation_receipt_ref)
        else:self.emit('WORK_SUMMARY_UNAVAILABLE',work['id'],'purpose-summary:'+work['id'],failure_ref='NO_VERIFIED_DERIVATION_RECEIPT')
        target=identity.get('summary_target_work_id')
        if target and outcome=='COMPLETED' and work.get('result'):
            if not self.authorize_work(target):raise PermissionError('CURRENT_SUMMARY_TARGET_REQUIRED')
            source=self.trace.state(target)
            derived=self.journal.artifact('work_summaries/'+target+'-from-'+work['id']+'.json',dict(text=work['result']['answer'].split('\n')[0][:240],derivation='BOUNDED_SEPARATE_SUMMARIZATION_WORK',derivation_work_id=work['id']),bind=True)
            extra={'supersedes_summary_ref':source['summary_ref']} if source['summary_ref'] else {}
            self.emit('WORK_SUMMARY_READY',target,'summary-from:'+work['id'],summary_ref=derived['ref'],derivation_receipt_ref='closed:'+work['id'],**extra)
        return self.store.read_work(work['id'],authorize=self.authorize_work)
    def previous_private_turn(self, current_work, ctx, inspect_outbox):
        """Revalidate one original interaction, including its actual sent output."""
        c = self.controller
        c.sources.require(ctx, 'READ')
        if ctx.chat_type != 'p2p' or c._context_for(current_work) != ctx or current_work.get('_explicit_topic_reset'):
            return None
        with self.journal._mutex:
            cut = len(self.journal._rows)
            _projection_view(self.journal, after=cut)
            history = self.journal._semantic_state()
            current = next((r for r in history['by_work'].get(current_work['id'], ()) if r['kind'] == 'WORK_CREATED'), None)
            if current is None or current.get('purpose_kind') != 'INTERACTION':
                return None
            entry = next((r for r in reversed(history['by_kind'].get('WORK_CREATED', ()))
                          if r['seq'] < current['seq'] and r.get('purpose_kind') == 'INTERACTION'
                          and all(r.get(key) == current.get(key) for key in PRIVATE_TURN_SCOPE_FIELDS)), None)
            if entry is None:
                return None
            entry = copy.deepcopy(entry)
            rows = self.journal.committed_work_events(entry['work_id'])
        if not self.authorize_work(entry['work_id']):
            return None
        terminal = next((r for r in reversed(rows) if r['kind'] == 'host_episode_outcome_verified'), None)
        if terminal is None:
            return None
        receipt = self._history_artifact(terminal['receipt'])['owner_receipt']
        quote = getattr(ctx.envelope.message, 'parent_id', None)
        prior_work = c.works.get(entry['work_id']) or {}
        prior_mrefs = {i.get('message_ref') for i in (prior_work.get('inputs') or ()) if isinstance(i, dict)}
        if quote and quote not in (prior_mrefs | {entry.get('message_ref'), receipt.get('provider_message_id')}):
            return None
        return self._previous_sent_result(rows, entry, terminal, receipt, ctx, inspect_outbox)

    def _history_artifact(self, reference):
        with self.journal._mutex:
            if set(reference) != {'ref', 'sha256'}:
                self.journal.verify_artifacts([reference])
            return copy.deepcopy(self.journal._artifact_file(reference, body=True))

    def _previous_sent_result(self, rows, entry, terminal, receipt, ctx, inspect_outbox, depth=0):
        if depth >= 8:
            return None
        wid = entry['work_id']
        revision = terminal['revision']
        c = self.controller
        work = c.works.get(wid)
        if (work is None or work['revision'] != revision or not work.get('inputs')
                or not self.is_closed(wid) or receipt.get('owner_ref') != 'R3_ORIGINAL_M11'
                or receipt.get('outcome') != 'PARTIAL'
                or (receipt.get('work_id'), receipt.get('work_revision')) != (wid, revision)
                or receipt.get('send_status') != 'SENT' or receipt.get('attempt') != 1
                or not receipt.get('provider_message_id')):
            return None
        episode = [r for r in rows[:rows.index(terminal)] if r.get('work_id') == wid and r.get('revision') == revision]
        finals = [r for r in episode if r['kind'] == 'captured_result']
        if len(finals) != 1 or finals[0]['value'] != work.get('result'):
            return None
        final, = finals
        model_end = next((r for r in reversed(episode[:episode.index(final)])
                          if r['kind'] == 'model_end'), None)
        if model_end is None or final['value'].get('kind') != 'final':
            return None
        requests = [r for r in episode[:episode.index(model_end)] if r['kind'] == 'model_start']
        if not requests:
            return None
        if not self._previous_projection_current(rows, entry, requests[-1], work, ctx,
                                                 inspect_outbox, depth):
            return None
        answer = final['value'].get('answer')
        generated = json.loads(self._history_artifact(model_end['output']))
        if generated.get('answer') != answer or generated.get('kind') != 'final':
            return None

        sent = inspect_outbox(ctx, receipt['outbox_id'])
        if (sent is None or sent['state'] != 'SENT' or sent['attempt'] != 1
                or sent['subject_id'] != ctx.member_id
                or sent['provider_message_id'] != receipt['provider_message_id']):
            return None
        intent = json.loads(sent['intent_json'])
        if (intent['operation'], intent['object_id'], intent['object_version'], intent['audience_ref']) != (
                'CAPTURE_REPLY', 'work_reply_' + wid, revision, ctx.conversation_ref):
            return None
        plain_hash = digest(dict(work_id=wid, answer=answer, chat_id=ctx.conversation_ref))
        if sent['payload_hash'] != plain_hash:
            links = [r for r in rows[:rows.index(terminal)]
                     if r['kind'] == 'output_link_committed'
                     and r.get('pending_link', {}).get('body_fact', {}).get('event_ref') == final['event_id']]
            if (len(links) != 1
                    or intent.get('payload_ref') != 'output:' + links[0]['pending_link']['output_id']
                    or intent.get('payload_hash') != sent['payload_hash']):
                return None

        bound_mrefs = {s.get('message_ref') for s in intent['source_bindings'] if s.get('message_ref')}
        message = next((inp for inp in reversed(work['inputs']) if inp.get('message_ref') in bound_mrefs), work['inputs'][-1])
        mid = message['message_ref']
        if len(work['inputs']) == 1 and mid != entry['message_ref']:
            return None
        raw = c.sources.read_message(ctx, 'chat-current', mid)
        if (raw is None or raw['message_revision'] != message['message_revision']
                or digest(raw['content']) != message['input_sha256']):
            return None
        question = raw['content']
        if (type(question) is not str or type(answer) is not str or not question.strip()
                or not answer.strip() or len(question.encode()) + len(answer.encode()) > 2048):
            return None
        anchor = {key: raw[key] for key in ('source_ref', 'message_ref',
                  'message_revision', 'content_sha256')}
        anchor['source_version'] = message['source_version_at_ingest']
        c.sources.validate_dependencies(ctx, [anchor])
        if not any(s.get('source_ref') == anchor['source_ref'] and s.get('message_ref') == mid
                   and s.get('content_sha256') == anchor['content_sha256']
                   for s in intent['source_bindings']):
            return None
        c.sources.require(ctx, 'READ')
        return dict(question=question, answer=answer, raw_anchor=anchor,
                    work_id=wid, work_revision=revision, source_final_event=final['event_id'],
                    model_output=model_end['output'], owner_outcome=terminal['receipt'],
                    outbox_id=sent['outbox_id'], outbox_version=sent['version'],
                    provider_message_id=sent['provider_message_id'])

    def _previous_projection_current(self, rows, entry, request, work, ctx, inspect_outbox, depth):
        """Recheck all original input sources, including a previously carried turn."""
        c = self.controller
        snapshot = self._history_artifact(request['input'])['snapshot']
        if (snapshot['work_id'], snapshot['revision']) != (work['id'], work['revision']):
            return False
        for item in snapshot['other_work_summaries']:
            other = c.works[item['work_id']]
            if not self.authorize_work(other['id']) or ('goal' in item and other['goal'] != item['goal']):
                return False
            old_scope = (self.trace.state(other['id']) or {}).get('identity') or {}
            if not all(old_scope.get(key) == entry.get(key) for key in PRIVATE_TURN_SCOPE_FIELDS):
                return False
            c.sources.validate_dependencies(ctx, c._input_dependencies(other, ctx=ctx))
        decisions = list(snapshot['decision_history'])
        if snapshot['intent_assessment'] is not None:
            decisions.append(snapshot['intent_assessment'])
        for decision in decisions:
            c.sources.validate_dependencies(ctx, c._decision_proof(work, decision)['dependencies'])
        for observation in snapshot['observations']:
            if observation.get('actor') != 'HOST_PREFETCH':
                c.sources.validate_result(ctx, observation['result'])
                continue
            issued = [r for r in rows[:rows.index(request)] if r['kind'] == 'private_turn_prefetched'
                      and r.get('work_id') == work['id']
                      and r['call_id'] == observation['call_id']
                      and r['observation_ref'] == observation['observation_ref']
                      and r['result_sha256'] == digest(observation['result'])]
            if len(issued) != 1:
                return False
            proof, = issued
            previous_rows = self.journal.committed_work_events(proof['previous_work_id'])
            previous = next((r for r in previous_rows if r['kind'] == 'WORK_CREATED'
                             and r['seq'] < entry['seq']), None)
            if previous is None or not all(previous.get(key) == entry.get(key)
                                           for key in PRIVATE_TURN_SCOPE_FIELDS):
                return False
            if not self.authorize_work(previous['work_id']):
                return False
            terminal = next((r for r in previous_rows if r['kind'] == 'host_episode_outcome_verified'
                             and r['seq'] < proof['seq'] and r['receipt'] == proof['owner_outcome']), None)
            if terminal is None:
                return False
            owner = self._history_artifact(terminal['receipt'])['owner_receipt']
            verified = self._previous_sent_result(previous_rows, previous, terminal, owner, ctx,
                                                  inspect_outbox, depth + 1)
            if verified is None or (verified['source_final_event'], verified['provider_message_id']) != (
                    proof['previous_final_event'], proof['provider_message_id']):
                return False
            result = observation['result']
            if (verified['question'], verified['answer'], [verified['raw_anchor']]) != (
                    result['prior_user_input'], result['prior_assistant_reply'], result['_dependencies']):
                return False
        return True

    def authorize_work(self, wid, *, metadata_cut=None, context=None):
        try:
            sources = self.controller.sources
            from contextlib import nullcontext
            acl = nullcontext()
            if metadata_cut is not None and sources.authority._metadata_read.get() is None:
                acl = sources.authority.bounded_metadata_read(context, 1024)
            with acl:
                ctx = sources.require(sources.context() if metadata_cut is None else context)
                if metadata_cut is None:
                    state = self.trace.state(wid)
                    identity = state and state['identity']
                else:
                    # Only this bridge's original projection can supply a verified identity.
                    if metadata_cut is not self.store._current_metadata_cut():
                        return False
                    identity = self.store._position_descriptor(wid)
                if (not identity or identity['member_id'] != ctx.member_id
                        or identity.get('scope_ref') != digest(self.controller._integration_scope)):
                    return False
                if not identity['source_policy_ref'].startswith(OWNER_OPERATION_SOURCE_PREFIX):
                    return True
                ref = self.controller._runtime._wake_origin_ref(ctx)
                if ref is None:
                    return False
                if metadata_cut is not None:
                    return (identity.get('wake_id'), ref) in self.store._wake_origins
                with self.journal._mutex:
                    self.journal._borrow_committed_view()
                    wakes = self.journal._semantic_state()['by_kind'].get('runtime_wake_received', ())
                    return any(r.get('wake_id') == identity.get('wake_id') and r.get('owner_operation_ref') == ref for r in wakes)
        except (ValueError, PermissionError):
            if metadata_cut is not None:
                raise
            return False


_RECEIPT_BRIDGE_READERS=tuple((WorkTraceBridge,m) for m in
    (WorkTraceBridge.provider_sink,WorkTraceBridge._receipt_children,
     WorkTraceBridge.replay_provider_receipt,WorkTraceBridge.recover,
     WorkTraceBridge.read_provider_receipt,WorkTraceBridge.require_success_receipt,
     WorkTraceBridge.require_work_receipts,
     WorkTraceBridge.provider_failed_without_terminal))

_RECEIPT_BRIDGE_PURE_READERS=tuple((n,globals()[n]) for n in
    ('receipt_child_specifications',))

_OUTPUT_BRIDGE_READERS=tuple((n,getattr(WorkTraceBridge,n)) for n in
    ('persist_visible_output','recover_output_links','recover'))

WorkTraceBridge._background_readers = (WorkTraceBridge.persist_background,)
