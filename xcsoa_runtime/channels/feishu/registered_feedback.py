"""Registered feedback projections over M11, WorkTrace and the original Work Journal."""
import re

from xcsoa_runtime.workspace.storage import digest


ACTIONS = {
    'recent_memory': ('相符，有帮助', '部分相符', '记忆关联错误', '没有解决我的问题', '这次不需要历史信息'),
    'history_selection': tuple('资料 '+str(n) for n in range(1,9)),
    'history_confirmation': ('结合历史继续', '选择相关资料', '仅使用当前内容'),
    'correction_choice': ('重新查找并回答', '补充正确资料', '仅记录反馈'),
    'correction_outcome': ('这次解决了', '有所改善，但仍不完整', '仍然没有解决'),
}
PROMPTS = {
    'recent_memory': '本次参考了近期讨论。这些信息与你这次想了解的内容相符吗？',
    'history_confirmation': '需要结合之前的讨论吗？',
    'history_selection': '选择要使用的相关资料',
    'correction_choice': '需要重新查找原始资料并回答吗？',
    'correction_outcome': '这次重新查找后的回答解决了你的问题吗？',
}
SCHEMA = 'REGISTERED_WORK_FEEDBACK_V1'
NEGATIVE = ('记忆关联错误', '没有解决我的问题', '部分相符')
# v1.0.33.9 DEF-01/03: stages whose card carries an inline supplement input, and the label used when a
# member quote-replies the card itself with free text that matches no fixed choice.
FORM_STAGES = ('recent_memory', 'correction_outcome')
SUPPLEMENT_PLACEHOLDER = '补充具体哪里不对，或希望玄武下次怎么做（选填，点下方评分按钮一并提交）'
QUOTED_SUPPLEMENT_DEFAULT = {
    'recent_memory': '部分相符',
    'correction_outcome': '有所改善，但仍不完整',
    'correction_choice': '仅记录反馈',
}


def render(offer, outbox_id):
    stage = offer['stage']
    # The shared presentation contains neither source titles nor an individual's
    # previous selection. Button payloads hold only routing references.
    prompt = PROMPTS[stage] if not offer['shared'] else '请选择下一步' if stage in (
        'correction_choice', 'history_confirmation','history_selection') else '可选反馈'
    if stage == 'correction_choice':
        prompt = prompt.rstrip('？。') + '。选择补充资料后可回复本卡，注明“请重查”即可重新作答。'
    elements = [
        dict(tag='button', text=dict(tag='plain_text', content=value),
             behaviors=[dict(type='callback', value=dict(kind='REGISTERED_WORK_FEEDBACK',
                 work_id=offer['work_id'], work_revision=offer['revision'], outbox_id=outbox_id,
                 feedback=value))])
        for value in actions(offer)
    ]
    if stage in FORM_STAGES:
        # DEF-01: keep quick buttons above and append the Schema 2.0 form with inline feedback_supplement input below.
        from xcsoa_runtime.channels.feishu.unified_choice_card import build_feedback_supplement_form
        elements.append(build_feedback_supplement_form(
            work_id=offer['work_id'], work_revision=offer['revision'],
            outbox_id=outbox_id, labels=actions(offer), placeholder=SUPPLEMENT_PLACEHOLDER))
    return dict(schema='2.0', header=dict(title=dict(tag='plain_text', content=prompt)),
                body=dict(elements=elements))


def _delivered(outbox, ctx, outbox_id):
    row = outbox.inspect(ctx, outbox_id)
    if (not row or row['state'] != 'SENT' or row['action_state'] != 'SUCCEEDED'
            or row['subject_id'] != ctx.member_id or not row['provider_message_id']):
        raise PermissionError('FEEDBACK_CONFIRMED_DELIVERY_REQUIRED')
    return row, outbox._intent(row)


def _last_wire(controller, work):
    rows = controller.journal.committed_work_events(work['id'], include_publications=True)
    end = next((r for r in reversed(rows) if r['kind'] == 'model_end'
                and r.get('revision') == work['revision']), None)
    wire = (end or {}).get('provider_evidence', {}).get('final_wire') or {}
    if not wire.get('actual_ref'):
        return None, {}, ()
    call = wire['correlation']['model_call_id']
    if not any(r['kind'] == 'MODEL_TERMINAL' and r['model_call_id'] == call
               and r['status'] == 'SUCCESS' for r in rows):
        return None, {}, ()
    path = 'final_contexts/' + wire['actual_ref'].split(':')[1] + '.json'
    pub = next(r['artifact'] for r in rows if r['kind'] == 'artifact_published' and r['artifact']['ref'] == path)
    obj = controller.journal.read_artifact_json(pub)
    if (obj['final_context']['serialized_body_sha256'] != wire['serialized_body_sha256']
            or obj['final_context']['projection_sha256'] != digest(obj['model_projection'])):
        raise ValueError('FEEDBACK_FINAL_CONTEXT_CHANGED')
    return wire['actual_ref'], obj['model_projection'], rows


def _summary(ctl, ctx, work, projection):
    refs = []
    for observation in projection.get('observations', ()):
        result = observation['result']
        derived = result.get('derived') or {}
        if ((observation.get('output_type') not in ('F0ExpandedEvidenceResult','F0DerivedEvidenceBundleProjection')
                and result.get('schema') != 'F0_DERIVED_EVIDENCE_BUNDLE_V1')
                or not derived.get('markdown_body') or not derived.get('md_sha256')):
            continue
        original = next((r for r in work['observations']
                         if r['observation_ref'] == observation['observation_ref']), None)
        if original is None or original['result'].get('derived',{}).get('md_sha256') != derived['md_sha256']:
            raise ValueError('FEEDBACK_CONSUMED_OBSERVATION_REQUIRED')
        ctl.sources.validate_dependencies(ctx, original['result']['_dependencies'])
        refs.append({k:derived.get(k) for k in ('bundle_id','md_sha256','summary_revision','prescore_ref')})
    return refs


def _current_offer(controller, ctx, stage, wid, answer_outbox_id, trigger_feedback_ref):
    runtime = controller._runtime
    outbox = runtime._schema_host.outbox
    work = controller.works[wid]
    rev = work['revision']
    runtime.require_context(ctx, 'READ')
    runtime.authority.registered_reply_target(ctx)
    closed_feedback = stage == 'correction_choice' and controller.work_trace_bridge.is_closed(wid)
    if ((controller.tokens[wid].is_set() or work.get('input_pending')) and not closed_feedback
            or ctx.member_id != ctx.principal_id):
        raise PermissionError('FEEDBACK_CURRENT_WORK_REQUIRED')
    if stage in ('history_confirmation','history_selection'):
        if work['state'] != 'PAUSED' or answer_outbox_id is not None:
            return None
    else:
        if work['state'] != 'DONE' and not closed_feedback:
            return None
        reply, intent = _delivered(outbox, ctx, answer_outbox_id)
        if ((intent.object_id, intent.object_version, intent.audience_ref) !=
                ('work_reply_' + wid, rev, ctx.audience_ref) or not intent.payload_ref.startswith('output:')):
            raise PermissionError('FEEDBACK_ORIGINAL_ANSWER_REQUIRED')
    wire_ref, projection, rows = _last_wire(controller, work)
    if not wire_ref:
        return None
    bundles = _summary(controller, ctx, work, projection) if stage == 'recent_memory' else []
    if stage == 'recent_memory':
        if not bundles:
            return None
        wire = next(r['provider_evidence']['final_wire'] for r in reversed(rows)
                    if r['kind'] == 'model_end' and r.get('revision') == rev)
        call = wire['correlation']['model_call_id']
        context = wire['correlation']['context_id']
        consumed = [r for r in rows if r.get('model_call_id') == call and r.get('context_id') == context]
        if not any(r['kind'] == 'CONTEXT_CONSUMED' for r in consumed):
            return None
        summary_refs = {r['summary_ref'] for r in consumed if r['kind'] == 'SUMMARY_CONSUMED'}
        if any('F0:'+b['bundle_id']+':'+b['md_sha256'] not in summary_refs for b in bundles):
            return None
    candidates = []
    if stage in ('history_confirmation','history_selection'):
        # The actual bounded probe left the target unresolved. Re-open every
        # candidate in the current M03 scope before offering even a generic card.
        last = next((r['value'] for r in reversed(rows) if r['kind'] == 'decision'
                     and r.get('revision') == rev), {})
        if projection.get('next_call_request', {}).get('purpose') != 'INTENT_PROBE' or last.get('kind') != 'clarify':
            return None
        candidates = [r['message_ref'] for r in projection.get('purpose_candidates', ()) if r['scope'] == 'HISTORY']
        if not candidates:
            return None
        gate = controller.executor.source_view
        if set(gate._visible_history_locators(controller, ctx, work, candidates)) != set(candidates):
            raise PermissionError('HISTORY_SOURCE_UNAVAILABLE')
        if stage == 'history_selection':
            trigger = controller.journal._event_ids.get(trigger_feedback_ref, {})
            if (trigger.get('stage') != 'history_confirmation' or trigger.get('value') != '选择相关资料'
                    or (trigger['work_id'],trigger['revision'],trigger['recipient']) != (wid,rev,ctx.member_id)):
                raise PermissionError('HISTORY_SELECTION_TRIGGER_REQUIRED')
    if stage == 'correction_choice':
        fact = controller.journal._event_ids.get(trigger_feedback_ref, {})
        if (fact.get('schema') != SCHEMA or fact.get('stage') != 'recent_memory'
                or fact['value'] not in NEGATIVE or (fact['work_id'],fact['revision'],fact['recipient'])
                    != (wid,rev,ctx.member_id) or fact['answer_outbox_id'] != answer_outbox_id):
            raise PermissionError('FEEDBACK_NEGATIVE_RECEIPT_REQUIRED')
    if stage == 'correction_outcome':
        from xcsoa_runtime.evaluation.derived_context.postscore import eligible_correction
        link = eligible_correction(controller, wid, rev, answer_outbox_id)
        if not link or link['trigger_feedback_ref'] != trigger_feedback_ref:
            raise PermissionError('FEEDBACK_CORRECTION_RELATION_REQUIRED')
    return dict(stage=stage, work_id=wid, revision=rev, recipient=ctx.member_id, audience_ref=ctx.audience_ref,
                shared=ctx.chat_type=='group', answer_outbox_id=answer_outbox_id, trigger_feedback_ref=trigger_feedback_ref,
                wire_ref=wire_ref, bundle_refs=bundles, candidate_refs=candidates)


def current_offer(controller, ctx, stage, wid, answer_outbox_id=None, trigger_feedback_ref=None):
    if stage not in ACTIONS:
        raise ValueError('FEEDBACK_STAGE_INVALID')
    return _current_offer(controller, ctx, stage, wid, answer_outbox_id, trigger_feedback_ref)


def require_offer(controller, ctx, offer):
    if offer != current_offer(controller, ctx, offer['stage'], offer['work_id'],
                              offer['answer_outbox_id'], offer['trigger_feedback_ref']):
        raise PermissionError('FEEDBACK_OFFER_CHANGED')


def offer_object(offer):
    return 'feedback-offer-' + digest([offer['work_id'],offer['revision'],offer['stage']])


def _accepted_offer(controller, ctx, outbox_id, message_id):
    outbox = controller._runtime._schema_host.outbox
    row, intent = _delivered(outbox, ctx, outbox_id)
    if row['provider_message_id'] != message_id or not intent.payload_ref.startswith('feedback-offer:'):
        raise PermissionError('FEEDBACK_DELIVERED_CARD_REQUIRED')
    fingerprint = intent.payload_ref.split(':')[1]
    offer = controller.journal.read_artifact_json(dict(ref='registered_feedback/'+fingerprint+'.json', sha256=fingerprint))
    if (intent.object_id != offer_object(offer) or offer['recipient'] != ctx.member_id
            or offer['audience_ref'] != ctx.audience_ref or intent.object_version != offer['revision']):
        raise PermissionError('FEEDBACK_RECIPIENT_REQUIRED')
    return offer


def text_value(text):
    if not isinstance(text, str) or not 0 < len(text) <= 4096:
        return None
    text = text.strip()
    for labels in ACTIONS.values():
        if text in labels:
            return text
    if re.search(r'(?:不需要|不用)(?:历史|之前的)(?:信息|记录|讨论)?', text):
        return '这次不需要历史信息'
    if re.search(r'(?:关联|记忆|引用|资料|记录|找|用|话题)(?:有|弄|搞)?错|(?:记错了|不是(?:这段|那个话题|这份资料))', text):
        return '记忆关联错误'
    if correction_without_search(text) or _asks_recheck(text):
        return '没有解决我的问题'
    if re.search(r'(?:没有|没|未)(?:能)?解决|(?:重新|再)(?:查找|查一下|核对|查原)', text):
        return '没有解决我的问题'
    return None


def correction_without_search(text):
    if not text or re.search(r'查找|回源|重查|原始(?:消息|资料)|记忆关联',text):
        return False
    return bool(re.search(r'(?:计算|算术|措辞|表达)(?:有误|错误|错了|不清(?:楚|晰))',text))


def _asks_recheck(text):
    return bool(re.search(r'(?:请|麻烦|帮我)?(?:重新|再)(?:查找|查一下|核对|查原)|请(?:重查|纠正|更正|重新计算|重新表述)', text)) and not bool(
        re.search(r'不(?:要|用|必)(?:再|重新)?(?:查|核对)|只(?:需|要)?记录|仅记录', text))


def text_observation(controller, ctx, text):
    """Resolve a real signed text reply to the sent offer or its original answer."""
    choice = text_value(text)
    if not choice:
        return _quoted_card_supplement_observation(controller, ctx, text)
    msg = ctx.envelope.message
    if (msg.raw_content_type != 'text' or msg.body_text.strip() != text.strip()
            or not msg.parent_id and ctx.chat_type != 'p2p'):
        return None
    journal = controller.journal
    with journal._mutex:
        journal._borrow_committed_view()
        offered = journal._semantic_state()['by_kind'].get('registered_feedback_offered', ())
        for row in reversed(offered):
            if row['recipient'] != ctx.member_id or row['audience_ref'] != ctx.audience_ref:
                continue
            if msg.parent_id:
                if msg.parent_id not in (row['provider_message_id'], row['answer_message_id']):
                    continue
            else:
                if row['work_id'] != controller.focus:
                    continue
                focus_work = controller.works.get(row['work_id'])
                if focus_work is None or row['revision'] != focus_work.get('revision'):
                    continue
                receipt_id = 'work-card-feedback:' + digest([ctx.audience_ref, row['outbox_id'], ctx.member_id])
                if receipt_id in journal._event_ids:
                    continue
            value = ('重新查找并回答' if row['stage']=='correction_choice' and _asks_recheck(text) else choice)
            if value not in ACTIONS[row['stage']]:
                continue
            return dict(work_id=row['work_id'], work_revision=row['revision'], message_id=row['provider_message_id'],
                        outbox_id=row['outbox_id'], operator_id=ctx.member_id, chat_id=ctx.audience_ref,
                        feedback=value, event_id=ctx.envelope.event_id, payload_sha256=ctx.envelope.payload_hash,
                        text_message_id=msg.message_id, text=text.strip(), explicit_recheck=_asks_recheck(text))
    return None


def _offered_row_for_card(controller, ctx, parent_id):
    journal = controller.journal
    with journal._mutex:
        journal._borrow_committed_view()
        offered = journal._semantic_state()['by_kind'].get('registered_feedback_offered', ())
        return next((row for row in reversed(offered)
                     if row['provider_message_id'] == parent_id and row['recipient'] == ctx.member_id
                     and row['audience_ref'] == ctx.audience_ref), None)


def quoted_feedback_card(controller, parent_id):
    """True when ``parent_id`` is a delivered feedback card in this scope (DEF-03 routing guard)."""
    if not isinstance(parent_id, str) or not parent_id:
        return False
    journal = controller.journal
    with journal._mutex:
        journal._borrow_committed_view()
        offered = journal._semantic_state()['by_kind'].get('registered_feedback_offered', ())
        return any(row.get('provider_message_id') == parent_id for row in offered)


def _quoted_card_supplement_observation(controller, ctx, text):
    """DEF-03: free text quote-replying the feedback card itself is a detailed supplement, never a new turn."""
    msg = ctx.envelope.message
    if (not isinstance(text, str) or not 0 < len(text.strip()) <= 4096 or msg.raw_content_type != 'text'
            or not msg.parent_id or msg.body_text.strip() != text.strip()):
        return None
    row = _offered_row_for_card(controller, ctx, msg.parent_id)
    value = QUOTED_SUPPLEMENT_DEFAULT.get(row['stage']) if row else None
    if value is None:
        return None
    value = '重新查找并回答' if row['stage'] == 'correction_choice' and _asks_recheck(text) else value
    return dict(work_id=row['work_id'], work_revision=row['revision'], message_id=row['provider_message_id'],
                outbox_id=row['outbox_id'], operator_id=ctx.member_id, chat_id=ctx.audience_ref,
                feedback=value, event_id=ctx.envelope.event_id, payload_sha256=ctx.envelope.payload_hash,
                text_message_id=msg.message_id, text=text.strip(), explicit_recheck=_asks_recheck(text))


def response_state(controller, ctx, outbox_id, provider_message_id):
    """Read an authorized offer's response without creating an assessment or another send."""
    runtime = controller._runtime
    with controller.lock, runtime.authority.authorization_fence(ctx, 'READ'), controller.journal._mutex:
        runtime.require_context(ctx, 'READ')
        _accepted_offer(controller, ctx, outbox_id, provider_message_id)
        receipt_id = 'work-card-feedback:'+digest([ctx.audience_ref, outbox_id, ctx.member_id])
        controller.journal._borrow_committed_view()
        fact = controller.journal._event_ids.get(receipt_id)
        return dict(status='RECEIVED' if fact else 'UNKNOWN', value=fact['value'] if fact else None,
                    feedback_ref=receipt_id if fact else None)


def record(controller, click, *, text_ctx=None):
    wid, rev = click['work_id'], click['work_revision']
    work = controller.works.get(wid)
    if work is None:
        raise PermissionError('FEEDBACK_WORK_REQUIRED')
    ctx = text_ctx or controller._context_for(work)
    runtime, journal = controller._runtime, controller.journal
    with controller.lock, runtime.authority.authorization_fence(ctx, 'INGEST'), journal._mutex:
        runtime.require_context(ctx, 'READ')
        runtime.require_context(ctx, 'INGEST')
        if (ctx.envelope.sender_id != click['operator_id'] or ctx.member_id != click['operator_id']
                or ctx.principal_id != ctx.member_id or ctx.audience_ref != click['chat_id']):
            raise PermissionError('FEEDBACK_OPERATOR_OR_REVISION_CHANGED')
        offer = _accepted_offer(controller, ctx, click['outbox_id'], click['message_id'])
        if ((offer['work_id'], offer['revision']) != (wid,rev) or click['feedback'] not in actions(offer)):
            raise PermissionError('FEEDBACK_STAGE_OR_REVISION_CHANGED')
        # A legitimate click on a delivered card can arrive after its Work closes.
        # Reauthorize its audience/revision here; display no historical source bodies.
        receipt = 'work-card-feedback:'+digest([ctx.audience_ref,click['outbox_id'],ctx.member_id])
        platform_key = digest([ctx.binding.app_id, ctx.binding.tenant_id, click['event_id']])
        journal._borrow_committed_view()
        rows = journal._semantic_state()['by_kind'].get('feedback', ())
        seen = next((r for r in rows if r.get('card_platform_key') == platform_key), None)
        if seen and (seen['event_id'] != receipt or seen['payload_sha256'] != click['payload_sha256']):
            raise ValueError('CARD_FEEDBACK_EVENT_CONFLICT')
        old = journal._event_ids.get(receipt)
        if work['revision'] != rev:
            # Allow a first-time delayed button rating on an unrated historical offer
            # (scored against offer['revision']'s frozen slice in PostScore).
            # Duplicate/re-clicked cards or state-mutating choices retain strict checks.
            delayed_rating = (
                old is None
                and text_ctx is None
                and rev < work['revision']
                and offer['stage'] in ('recent_memory', 'correction_outcome')
            )
            if not delayed_rating and (
                    not old or old.get('card_platform_key') != platform_key
                    or old.get('payload_sha256') != click['payload_sha256']
                    or old['value'] != click['feedback']
                    or 'correction-admitted:'+digest(receipt) not in journal._event_ids):
                raise PermissionError('FEEDBACK_OPERATOR_OR_REVISION_CHANGED')
        if old and old['value'] != click['feedback']:
            raise ValueError('CARD_FEEDBACK_ALREADY_RECORDED')
        if not old:
            event = dict(offer, schema=SCHEMA, value=click['feedback'], outbox_id=click['outbox_id'],
                provider_message_id=click['message_id'], card_platform_key=platform_key,
                payload_sha256=click['payload_sha256'], formal_fact_mutation=False,
                feedback_source='FEISHU_TEXT_REPLY' if text_ctx else 'FEISHU_WS_CARD',
                origin=dict(event_id=click['event_id'],message_ref=click.get('text_message_id', click['message_id'])),
                supplement=click.get('text'), explicit_recheck=click.get('explicit_recheck', False))
            journal.event('feedback', event_id=receipt, **event)
        _fb_res = dict(status='DUPLICATE' if old else 'RECORDED', work_id=wid, receipt_id=receipt)
        try:
            from xcsoa_ext_overwatch.tap_emitter import emit_overwatch_tap as _ow_tap
            _ow_tap(tap_id=11, layer_enum=6, origin_db_family="W4_FEEDBACK_AND_W5B_LAKE", origin_db_relpath="workspace/journal/events.jsonl", origin_table_or_stream="registered_feedback", origin_primary_key=str(receipt), origin_revision_or_gen=int(rev), origin_row_sha256=str(click.get("payload_sha256") or ""), primary_keys={"feedback_id": str(receipt), "work_id": str(wid), "work_revision": int(rev), "outbox_id": str(click.get("outbox_id") or "")}, payload={"stage": str(offer.get("stage") or ""), "value": str(click.get("feedback") or ""), "supplement": str(click.get("text") or ""), "status": _fb_res["status"]}, fact_plane_bitmap=0b110000000, has_human_feedback=True)
        except Exception:
            pass
        return _fb_res


def consume(controller, feedback_id):
    """Harness routing consumes the acknowledged Journal fact, including after a redelivery."""
    journal = controller.journal
    with journal._mutex:
        journal._borrow_committed_view()
        fact = journal._event_ids[feedback_id]
        if fact['kind'] != 'feedback' or fact.get('schema') != SCHEMA:
            raise ValueError('REGISTERED_FEEDBACK_FACT_REQUIRED')
        stage, value = fact['stage'], fact['value']
        if stage == 'recent_memory' and value in NEGATIVE:
            route = 'RECHECK_REQUESTED' if fact['explicit_recheck'] else 'OFFER_NEXT_STEP'
        elif stage == 'correction_choice':
            route = {'重新查找并回答':'RECHECK_REQUESTED', '补充正确资料':'WAIT_FOR_MATERIAL', '仅记录反馈':'EVALUATE'}[value]
        elif stage == 'history_selection':
            route = 'USE_HISTORY'
        elif stage == 'history_confirmation':
            route = {'结合历史继续':'USE_HISTORY', '选择相关资料':'SELECT_HISTORY','仅使用当前内容':'CURRENT_ONLY'}[value]
        else:
            route = 'EVALUATE'
        ref = 'feedback-consumed:'+digest(feedback_id)
        if ref not in journal._event_ids:
            journal.event('registered_feedback_consumed', event_id=ref, work_id=fact['work_id'],
                revision=fact['revision'], feedback_ref=feedback_id, route=route, stage=stage, value=value)
        _cons_res = dict(work_id=fact['work_id'], revision=fact['revision'], feedback_ref=feedback_id, route=route,
                    stage=stage, value=value, answer_outbox_id=fact['answer_outbox_id'], consumer_ref=ref)
    try:
        from xcsoa_ext_overwatch.tap_emitter import emit_overwatch_tap as _ow_tap
        _ow_tap(tap_id=11, layer_enum=6, origin_db_family="W4_FEEDBACK_AND_W5B_LAKE", origin_db_relpath="workspace/journal/events.jsonl", origin_table_or_stream="registered_feedback", origin_primary_key=str(feedback_id), origin_revision_or_gen=int(fact['revision']), primary_keys={"feedback_id": str(feedback_id), "work_id": str(fact['work_id']), "work_revision": int(fact['revision'])}, payload={"route": str(route), "stage": str(stage), "value": str(value), "answer_outbox_id": str(fact.get('answer_outbox_id') or "")}, fact_plane_bitmap=0b110000000, has_human_feedback=True)
    except Exception:
        pass
    return _cons_res


def history_proposal(previous, fact):
    from xcsoa_runtime.workspace.controller import next_call_reference
    request = previous['request']
    chosen = fact['value']
    if (request['purpose'] != 'INTENT_PROBE' or fact.get('schema') != SCHEMA
            or fact['stage'] not in ('history_confirmation','history_selection')
            or (fact['work_id'], fact['revision']) != (previous['work_id'],request['work_revision'])):
        raise PermissionError('HISTORY_CHOICE_PROBE_REQUIRED')
    if chosen == '仅使用当前内容':
        purpose = 'CURRENT'
    elif chosen == '结合历史继续' or chosen in actions(fact) and fact['stage'] == 'history_selection':
        purpose = 'HISTORY'
    else:
        raise ValueError('HISTORY_SOURCE_SELECTION_REQUIRED')
    schema = 'TESSERA_NEXT_CALL_PROPOSAL_V2' if request['schema'] == 'TESSERA_LIGHT_NEXT_CALL_V1' else 'TESSERA_NEXT_CALL_PROPOSAL_V1'
    return dict(schema=schema,request_id='history-choice:'+digest(fact['event_id']),
                work_id=fact['work_id'],work_revision=fact['revision'],purpose=purpose,plan_ref=None,
                plan_revision=None,required_memory=[],optional_memory=[],resource_requests=[],expected_current=next_call_reference(previous))


def check_history_origin(previous, origin, proposal, events):
    fact = next((r for r in reversed(events) if r['event_id']==origin.get('feedback_ref')), None)
    if (not previous or not fact or fact['kind'] != 'feedback' or origin.get('feedback_sha256') != digest(fact)
            or history_proposal(previous, fact) != proposal):
        raise PermissionError('HISTORY_CHOICE_PROPOSAL_UNBOUND')


def resume_history(controller, event):
    """A bounded member decision resumes the same paused Task at its accepted probe."""
    with controller.lock:
        wid = event['work_id']
        work = controller.works[wid]
        fact = controller.journal._event_ids[event['feedback_ref']]
        req_id = 'history-choice:'+digest(fact['event_id'])
        key = 'next-call:'+digest([work['authenticated_scope'],wid,req_id])
        if key in controller.journal._event_ids:
            return None
        if (work['state'] != 'PAUSED'
                or controller.focus != wid or controller.tokens[wid].is_set() or work.get('input_pending')):
            raise PermissionError('HISTORY_CHOICE_CURRENT_PAUSE_REQUIRED')
        previous = controller._next_call_state()['current'][wid]
        proposal = history_proposal(previous,fact)
        original = dict(kind='MEMBER_HISTORY_CHOICE', feedback_ref=fact['event_id'],feedback_sha256=digest(fact))
        work['state'] = 'READY'
        try:
            controller.accept_next_call(wid,proposal=proposal,origin=original,expected_work_revision=fact['revision'],
                                        expected_current=proposal['expected_current'])
        except BaseException:
            work['state'] = 'PAUSED'
            raise
        # Keep the accepted NextCall reference on this Work through its final delivery.
        work['history_choice_request'] = work['accepted_next_call_ref']
        work.pop('wait_reason',None)
        controller.journal.checkpoint(work)
        ctx = controller._context_for(work)
        return wid,ctx.envelope.event_id,ctx.envelope.message.message_id


def actions(offer):
    if offer['stage'] == 'history_selection':
        return ACTIONS['history_selection'][:len(offer['candidate_refs'])]
    return ACTIONS[offer['stage']]


def history_material(gate, ctl, work, ctx, origin):
    fact = ctl.journal._event_ids[origin['feedback_ref']]
    if digest(fact) != origin['feedback_sha256']:
        raise ValueError('HISTORY_CHOICE_CHANGED')
    refs = fact['candidate_refs']
    if fact['value'] == '仅使用当前内容':
        refs = []
    elif fact['stage'] == 'history_selection':
        refs = [refs[actions(fact).index(fact['value'])]]
    permitted = gate._visible_history_locators(ctl, ctx, work, refs)
    messages, anchors = [], []
    for ref in refs:
        gate.require_history_work(ctl, ctx, ctl.works.get(permitted.get(ref)), work, ref)
        entry = gate.read_message(ctx, 'chat-current', ref)
        messages.append(entry['message'])
        anchors.extend(entry['_dependencies'])
    return dict(feedback_ref=fact['event_id'], member_choice=fact['value'], selected_messages=messages), anchors
