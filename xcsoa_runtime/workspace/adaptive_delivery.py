"""Explicit SDK-double single-card adaptation over original Reply and Outbox.

The only changed resolution seam is an opt-in subclass method that can find
the original confirmed card across authenticated revisions of the same Work.
No second Controller, card database, Outbox or production SEND grant exists.
"""
import copy
import hashlib
import json
import re
from types import SimpleNamespace

from scripts.studio_owner_reply import OwnerReplyCapture
from scripts.studio_owner_reply_host import FeishuReplyTransport, OwnerReplyHost
from xcsoa_runtime.workspace.storage import digest


SDK_DOUBLE = 'SDK_DOUBLE_NOT_REAL_FEISHU'


class RevisionBoundSingleCardCapture(OwnerReplyCapture):
    """Original capture/authorization/attempt implementation, one new resolver."""

    def _status_message(self, ctx, work_id, revision, target):
        if not self.single_card or self._current(ctx, work_id, revision) != target:
            raise PermissionError('CURRENT_SINGLE_CARD_TARGET_REQUIRED')
        statuses = []
        for row in self._rows(ctx):
            intent = json.loads(row['intent_json'])
            if intent['object_id'] == self._object(work_id, 'status'):
                statuses.append((row, intent))
        # A second creation or a partially known creation cannot be resolved by
        # choosing the newest row or by starting another provider message.
        if len(statuses) != 1:
            raise PermissionError('UNIQUE_ORIGINAL_STATUS_CARD_REQUIRED')
        row, intent = statuses[0]
        payload = self._load(row)  # Original payload-hash verification.
        old_revision = intent['object_version']
        if (row['state'] != 'SENT' or row['namespace'] != self.outbox._scope(ctx)
                or intent['operation'] != 'CAPTURE_REPLY'
                or intent['audience_ref'] != ctx.audience_ref or intent['purpose'] != ctx.purpose
                or intent['policy_version'] != ctx.policy_version
                or type(old_revision) is not int or not 1 <= old_revision <= revision
                or payload.get('kind') != 'status' or payload.get('operation') != 'CREATE_REPLY'
                or payload.get('work_id') != work_id or payload.get('input_revision') != old_revision
                or re.fullmatch(r'om_[A-Za-z0-9_-]+', row.get('provider_message_id') or '') is None):
            raise PermissionError('ORIGINAL_CONFIRMED_STATUS_CARD_REQUIRED')
        old_target = payload['target']
        identity = ('app_id', 'tenant_id', 'sender_open_id', 'chat_id')
        if any(old_target.get(k) != target.get(k) for k in identity):
            raise PermissionError('CARD_TARGET_IDENTITY_CHANGED')

        journal = self.runtime.controller.journal
        work = self.runtime.controller.works[work_id]
        current_inputs = [v['message_ref'] for v in work['inputs']]
        previous_inputs = []
        previous_seq = -1
        original_inputs = None
        for rev in range(old_revision, revision + 1):
            candidates = []
            for event in journal.rows:
                if (event['kind'] != 'checkpoint' or event.get('work_id') != work_id
                        or event.get('revision') != rev or event['seq'] <= previous_seq):
                    continue
                ref = event.get('ref')
                if type(ref) is not str or re.fullmatch(r'checkpoints/[a-f0-9]+\.json', ref) is None:
                    raise PermissionError('CARD_CHECKPOINT_REFERENCE_INVALID')
                path = journal.root / ref
                if path.is_symlink() or path.parent.is_symlink():
                    raise PermissionError('CARD_CHECKPOINT_SYMLINK')
                raw = path.read_bytes()
                if hashlib.sha256(raw).hexdigest() != event['sha256']:
                    raise PermissionError('CARD_CHECKPOINT_CHANGED')
                saved = json.loads(raw)
                refs = [v['message_ref'] for v in saved.get('inputs', [])]
                if (saved.get('id') == work_id and saved.get('revision') == rev
                        and saved.get('authenticated_scope') == digest(self.runtime.scope.key)
                        and refs and current_inputs[:len(refs)] == refs
                        and refs[:len(previous_inputs)] == previous_inputs):
                    candidates.append((event['seq'], refs))
            if not candidates:
                raise PermissionError('CONTINUOUS_AUTHENTICATED_WORK_REVISION_REQUIRED')
            previous_seq, previous_inputs = max(candidates)
            if rev == old_revision:
                original_inputs = list(previous_inputs)
        if (not original_inputs or old_target['reply_to_message_id'] != original_inputs[-1]
                or target['reply_to_message_id'] != current_inputs[-1]):
            raise PermissionError('AUTHENTICATED_INPUT_LINEAGE_REQUIRED')
        return row['provider_message_id']


def is_delivery_unconfirmed_stage(stage):
    return isinstance(stage, str) and (
        stage == 'delivery_unconfirmed' or stage.startswith('delivery_unconfirmed:')
    )


def is_initial_terminal_status_stage(stage):
    return (
        stage in ('PAUSED', 'STOPPED', 'HOLD', 'FAILED', 'SWITCH_CONFIRM', 'dispatch_failed')
        or is_delivery_unconfirmed_stage(stage)
    )


def is_queued_processing_stage(stage):
    return (
        stage in ('queued', 'queued_deep', 'queued_resume', 'queued_background')
        or (isinstance(stage, str) and stage.startswith(('queued:', 'queued_deep:', 'queued_resume:')))
    )


def _is_terminal_status_stage_allowed(work, state, stage):
    if stage == 'dispatch_failed':
        return True
    if stage == 'HOLD':
        has_reason = bool(work.get('hold_reason') or work.get('dispatch_error') or work.get('error'))
        return state == 'HOLD' or (state in ('NEW', 'READY', 'DONE') and has_reason)
    return state == stage


def _is_status_stage_allowed(work, stage, token_set, delivery_unconfirmed):
    state = work['state']
    if delivery_unconfirmed:
        return state == 'DONE'
    if stage == 'MERGED':
        return state == 'MERGED'
    if stage == 'superseded_by_supplement':
        return state in ('NEW', 'READY', 'DONE', 'MERGED', 'STOPPED')
    if stage in ('DONE', 'PAUSED', 'STOPPED', 'HOLD', 'FAILED', 'SWITCH_CONFIRM', 'dispatch_failed'):
        return _is_terminal_status_stage_allowed(work, state, stage)
    allowed_states = ('NEW', 'READY', 'DONE') if stage in ('receiving_supplement', 'merging_supplement') else ('NEW', 'READY')
    return state in allowed_states and not token_set


_STATUS_TRACE_ELIGIBLE_STAGES = frozenset({
    'tool', 'retrieval', 'organizing', 'model', 'waiting_model', 'DONE',
    'loading_l5_prefs', 'context_compiled', 'injecting_model', 'escalating_deep',
})


def _attach_live_status_trace(card, work, stage, card_kind):
    if card_kind != 'status' or stage not in _STATUS_TRACE_ELIGIBLE_STAGES:
        return
    tr = work.get('_live_tool_status_trace')
    active_role = str(work.get('_active_model_role') or '').strip().upper()
    if not (isinstance(tr, dict) and tr.get('revision') == work['revision']):
        return
    if int(tr.get('step_count') or 0) <= 0 and active_role != 'DEEP':
        return
    trace_copy = copy.deepcopy(tr)
    if active_role:
        trace_copy['model_role'] = active_role
    card['status_trace'] = trace_copy


def registered_status_card(runtime, outbox, ctx, work_id, stage, *, allow_initial_terminal=False):
    """Resolve a registered PATCH only from the original scoped M11 SENT receipt."""
    from scripts.studio_owner_reply import update_confirmed_card
    from .workspace_presenter import (
        PROCESSING_STAGES,
        format_processing_stage_text,
        project_runtime,
    )
    c = runtime.controller
    work = c.works[work_id]
    delivery_unconfirmed = is_delivery_unconfirmed_stage(stage)
    grey_closure = stage in ('superseded_by_supplement', 'MERGED')
    if (runtime.current_context(work_id).envelope is not ctx.envelope
            or not _is_status_stage_allowed(work, stage, c.tokens[work_id].is_set(), delivery_unconfirmed)):
        raise PermissionError('STATUS_WORK_CHANGED')
    text = format_processing_stage_text(stage, work=work)
    card_kind = 'grey' if grey_closure else ('terminal' if delivery_unconfirmed else 'status')
    if stage == 'DONE' and getattr(runtime.authority, 'has_registered_replies', False):
        _decs = work.get('decision_history') or ()
        _provs = work.get('decision_provenance') or ()
        if (_decs and _provs and len(_decs) == len(_provs)
                and isinstance(_decs[-1], dict) and _decs[-1].get('kind') == 'final'
                and isinstance(_provs[-1], dict) and _provs[-1].get('revision') == work['revision']):
            _fr = _decs[-1].get('feishu_reaction')
            if isinstance(_fr, dict) and _fr.get('reply_mode') == 'REACT_ONLY':
                card_kind = 'grey'
                text = PROCESSING_STAGES['DONE_REACT_MEMO']
    card = dict(operation='CREATE_REPLY', format='PLAIN_TEXT_CARD', title='处理状态',
                text=text, kind=card_kind, stage=stage, work_revision=work['revision'],
                chat_type=getattr(ctx, 'chat_type', 'p2p'))
    from .hold_recovery_and_retry import attach_hold_retry_action_if_terminal
    attach_hold_retry_action_if_terminal(card, runtime, ctx, work_id, work, stage)
    _attach_live_status_trace(card, work, stage, card_kind)
    if stage == 'PAUSED' and work.get('wait_reason') == 'CLARIFY' and ctx.chat_type == 'p2p':
        visible = project_runtime(runtime, work_id, work['revision'], ctx.audience_ref)
        if visible.status == 'STATE':
            card['text'] = visible.text
    revision = work['revision']
    burst_rev = work.get('_burst_status_card_rev')
    card_rev = int(burst_rev) if isinstance(burst_rev, int) and burst_rev >= 1 else revision
    created_event_id = f'status-created:{work_id}' if card_rev <= 1 else f'status-created:{work_id}:r{card_rev}'
    expected_object_id = f'work_status_{work_id}' if card_rev <= 1 else f'work_status_{work_id}_r{card_rev}'
    first = c.journal._event_ids.get(created_event_id)
    if first is None and card_rev > 1 and (grey_closure or not getattr(runtime, '_unified_1work_ncontexts', False)):
        first = c.journal._event_ids.get('status-created:' + work_id)
        expected_object_id = 'work_status_' + work_id
    is_initial_stage = (
        stage == 'received'
        or is_queued_processing_stage(stage)
        or (allow_initial_terminal and is_initial_terminal_status_stage(stage))
    )
    creating_initial = first is None and is_initial_stage
    if not creating_initial:
        if first is None or first['status'] != 'SENT':
            raise PermissionError('ORIGINAL_CONFIRMED_STATUS_CARD_REQUIRED')
        row = outbox.inspect(ctx, first['outbox_id'])
        target = runtime.authority.registered_reply_target(ctx)
        _expected_thread_ref = (
            target.thread_id
            if (ctx.chat_type == 'p2p' and getattr(runtime, '_unified_1work_ncontexts', False))
            else (target.thread_id or target.root_id)
        )
        if (not row or row['state'] != 'SENT' or row['provider_message_id'] != first['provider_message_id']
                or json.loads(row['intent_json'])['object_id'] != expected_object_id
                or first['member_id'] != ctx.member_id or first['audience_ref'] != ctx.audience_ref
                or first['thread_ref'] != _expected_thread_ref):
            raise PermissionError('CARD_TARGET_IDENTITY_CHANGED')
        update_confirmed_card(card, row['provider_message_id'])
    return card


class AdaptiveCardDelivery:
    """One opt-in view adapter; all durable dispatch facts stay in OutboxOwner."""

    def __init__(self, runtime, outbox, *, transport, grant_ref, max_attempts=128):
        if (type(transport) is not FeishuReplyTransport
                or type(transport.session) is not SDKDoubleSession
                or transport.presentation != 'single_card'):
            raise ValueError('EXPLICIT_ORIGINAL_TRANSPORT_WITH_SDK_DOUBLE_REQUIRED')
        if type(max_attempts) is not int or not 1 <= max_attempts <= 128:
            raise ValueError('BOUNDED_EXPERIMENT_CARD_ATTEMPTS_REQUIRED')
        self.runtime = runtime
        self.outbox = outbox
        self.transport = transport
        self.max_attempts = max_attempts
        self._guard = lambda: False
        self.capture = RevisionBoundSingleCardCapture(runtime, outbox,
            transport=transport, enabled_send=True, grant_path=grant_ref['path'],
            grant_sha256=grant_ref['sha256'], single_card=True,
            fresh_authorize=lambda **kw: self._guard() is True and OwnerReplyHost.fresh(runtime, **kw))

    @staticmethod
    def _withheld(status, **extra):
        return dict(status=status, provider_confirmed=False, external_send=False,
            real_feishu_send=False, automatic_retry=False, evidence_class=SDK_DOUBLE,
            business_acceptance='NOT_EVALUATED', **extra)

    def publish(self, work_id, *, kind='status', expected_revision=None,
                progress_seq=None, current_guard=None):
        if not callable(current_guard):
            raise ValueError('EXPLICIT_CURRENT_DRIVER_GUARD_REQUIRED')
        c = self.runtime.controller
        with c.lock:
            self._guard = current_guard
            try:
                if current_guard() is not True:
                    return self._withheld('CURRENT_DRIVER_CHANGED')
                ctx = self.runtime.current_context(work_id)
                revision = c.works[work_id]['revision']
                if expected_revision is not None and expected_revision != revision:
                    return self._withheld('STALE_REVISION')
                self.capture._current(ctx, work_id, revision)
                attempts = self.outbox.connection.execute(
                    'SELECT COALESCE(sum(attempt),0) FROM outbox_records').fetchone()[0]
                if attempts >= self.max_attempts:
                    return self._withheld('CARD_ATTEMPT_BUDGET_EXHAUSTED')
                rows = self.capture._rows(ctx)
                statuses = [(row, json.loads(row['intent_json'])) for row in rows
                    if json.loads(row['intent_json'])['object_id'] == self.capture._object(work_id, 'status')]
                if kind == 'status' and statuses:
                    if len(statuses) != 1 or statuses[0][0]['state'] != 'SENT':
                        return self._withheld('ORIGINAL_CARD_NOT_CONFIRMED_NO_FALLBACK')
                    if statuses[0][1]['object_version'] < revision:
                        events = [e for e in c.journal.rows if e.get('work_id') == work_id
                            and e.get('revision') == revision and e['kind'] in ('model_end', 'tool_result')]
                        if progress_seq is None and not events:
                            return self._withheld('REVISION_WAIT_NO_NEW_CARD')
                        progress_seq = progress_seq if progress_seq is not None else events[-1]['seq']
                        kind = 'progress'
                if kind == 'progress':
                    self.capture._progress_event(work_id, revision, progress_seq)
                    delivered = []
                    for row in rows:
                        intent = json.loads(row['intent_json'])
                        if (intent['object_id'].startswith(self.capture._object(work_id, 'progress-'))
                                and intent['object_version'] == revision
                                and row['state'] == 'SENT'):
                            payload = self.capture._load(row)
                            delivered.append(payload['progress_seq'])
                    if delivered and progress_seq <= max(delivered):
                        return self._withheld('DUPLICATE_OR_OUT_OF_ORDER_PROGRESS')
                self.transport.prepare()
                result = self.capture.publish(ctx, work_id, revision, kind=kind,
                    **({'progress_seq': progress_seq} if kind == 'progress' else {}))
                result = dict(result, external_send=False, real_feishu_send=False,
                    evidence_class=SDK_DOUBLE, simulated_provider_confirmed=result.get('provider_confirmed', False))
                c.journal.event('adaptive_card_delivery', work_id=work_id, revision=revision,
                    publication_kind=kind, progress_seq=progress_seq, status=result['status'],
                    simulated_provider_confirmed=result.get('provider_confirmed', False),
                    evidence_class=SDK_DOUBLE, real_feishu_send=False)
                return result
            except Exception as exc:
                c.journal.event('adaptive_card_withheld', work_id=work_id,
                    revision=c.works.get(work_id, {}).get('revision'),
                    publication_kind=kind, error_class=type(exc).__name__, evidence_class=SDK_DOUBLE)
                return self._withheld('WITHHELD', error_class=type(exc).__name__)


class SDKDoubleSession:
    """Simulated provider only; no socket, HTTP library or real credentials."""
    evidence_class = SDK_DOUBLE

    def __init__(self):
        self.calls = []
        self.messages = {}
        self.lose_next_response = False

    def post(self, url, **kwargs):
        self.calls.append(dict(method='POST', url=url, json=kwargs.get('json'),
            timeout=kwargs.get('timeout'), allow_redirects=kwargs.get('allow_redirects'), evidence_class=SDK_DOUBLE))
        if '/auth/' in url:
            return SimpleNamespace(status_code=200,
                json=lambda: dict(code=0, tenant_access_token='SYNTHETIC_5f128b536f25b5', expire=7200))
        body = kwargs['json']
        mid = 'om_phase1_card_' + str(len(self.messages) + 1)
        self.messages[mid] = dict(chat_id=body['receive_id'], content=body['content'])
        if self.lose_next_response:
            self.lose_next_response = False
            raise TimeoutError('SDK_DOUBLE_RESPONSE_LOST_AFTER_CREATE')
        return SimpleNamespace(status_code=200,
            json=lambda: dict(code=0, data=dict(message_id=mid, chat_id=body['receive_id'])))

    def patch(self, url, **kwargs):
        self.calls.append(dict(method='PATCH', url=url, json=kwargs.get('json'),
            timeout=kwargs.get('timeout'), allow_redirects=kwargs.get('allow_redirects'), evidence_class=SDK_DOUBLE))
        mid = url.rsplit('/', 1)[-1]
        if mid not in self.messages:
            return SimpleNamespace(status_code=404, json=lambda: dict(code=404))
        self.messages[mid]['content'] = kwargs['json']['content']
        if self.lose_next_response:
            self.lose_next_response = False
            raise TimeoutError('SDK_DOUBLE_RESPONSE_LOST_AFTER_PATCH')
        return SimpleNamespace(status_code=200, json=lambda: dict(code=0))

    def get(self, url, **kwargs):
        self.calls.append(dict(method='GET', url=url, evidence_class=SDK_DOUBLE))
        mid = url.rsplit('/', 1)[-1]
        message = self.messages.get(mid)
        if message is None:
            return SimpleNamespace(status_code=404, json=lambda: dict(code=404))
        item = dict(message_id=mid, chat_id=message['chat_id'], deleted=False,
            msg_type='interactive', body=dict(content=message['content']))
        return SimpleNamespace(status_code=200, json=lambda: dict(code=0, data=dict(items=[item])))

    def trace(self):
        mutations = [c for c in self.calls if '/auth/' not in c['url'] and c['method'] in ('POST', 'PATCH')]
        return dict(evidence_class=SDK_DOUBLE, real_feishu_send=False,
            creates=sum(c['method'] == 'POST' for c in mutations),
            updates=sum(c['method'] == 'PATCH' for c in mutations),
            message_ids=list(self.messages), calls=list(self.calls))
