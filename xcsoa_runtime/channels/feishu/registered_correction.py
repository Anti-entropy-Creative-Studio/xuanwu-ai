"""Explicit member correction admissions over the original Journal and registered source owners."""
from copy import deepcopy
from threading import Event

from .registered_feedback import NEGATIVE, SCHEMA, _accepted_offer, _asks_recheck, _delivered, correction_without_search
from xcsoa_runtime.workspace.storage import digest


def await_material(controller, decision_ref):
    journal = controller.journal
    with journal._mutex:
        choice = journal._event_ids[decision_ref]
        if choice.get('schema') != SCHEMA or choice['stage'] != 'correction_choice' or choice['value'] != '补充正确资料':
            raise ValueError('MEMBER_MATERIAL_REQUEST_REQUIRED')
        journal.event('correction_material_requested', event_id='await-material:'+digest(choice['provider_message_id']),
            work_id=choice['work_id'], revision=choice['revision'], decision_ref=decision_ref)


def material_request(controller, parent):
    if not parent:
        return None
    with controller.journal._mutex:
        return controller.journal._event_ids.get('await-material:'+digest(parent))


def receive_material(runtime, ctx, wait, text):
    """A reply to the delivered choice card can add evidence. Only explicit consent dispatches B."""
    if not isinstance(text,str) or not 0 < len(text.strip()) <= 4096:
        raise ValueError('CORRECTION_MATERIAL_TEXT_REQUIRED')
    c, msg = runtime.controller, ctx.envelope.message
    j = c.journal
    with c.lock, runtime.authority.authorization_fence(ctx,'INGEST'), j._mutex:
        choice = j._event_ids[wait['decision_ref']]
        runtime.require_context(ctx,'READ')
        if (ctx.principal_id != ctx.member_id or ctx.member_id != choice['recipient']
                or ctx.audience_ref != choice['audience_ref'] or c.works[choice['work_id']]['revision'] != choice['revision']
                or msg.body_text.strip() != text.strip() or msg.parent_id != choice['provider_message_id']):
            raise PermissionError('CORRECTION_MATERIAL_BINDING_CHANGED')
        offer = _accepted_offer(c,ctx,choice['outbox_id'],msg.parent_id)
        if offer['trigger_feedback_ref'] != choice['trigger_feedback_ref'] or offer['stage'] != 'correction_choice':
            raise PermissionError('CORRECTION_SOURCE_CARD_REQUIRED')
        ref = 'correction-material:'+digest([wait['event_id'],ctx.envelope.event_id])
        payload = dict(work_id=choice['work_id'],revision=choice['revision'],request_ref=wait['event_id'],
            recipient=ctx.member_id,audience_ref=ctx.audience_ref,text=text.strip(),
            message_ref=msg.message_id,platform_event=ctx.envelope.event_id,payload_sha256=ctx.envelope.payload_hash)
        j.event('correction_material_received',event_id=ref,**payload)
        if not _asks_recheck(text) and text.strip() != '重新查找并回答':
            return None
        decision_ref = 'material-recheck:'+digest(wait['event_id'])
        if decision_ref not in j._event_ids:
            materials = [r for r in j._borrow_work_events(choice['work_id'])
                if r['kind']=='correction_material_received' and r['request_ref']==wait['event_id']][-4:]
            j.event('feedback',event_id=decision_ref,**offer,schema=SCHEMA,value='重新查找并回答',
                outbox_id=choice['outbox_id'],provider_message_id=msg.parent_id,formal_fact_mutation=False,
                feedback_source='FEISHU_TEXT_REPLY',explicit_recheck=True,
                origin=dict(event_id=ctx.envelope.event_id,message_ref=msg.message_id),
                payload_sha256=ctx.envelope.payload_hash,material_refs=[r['event_id'] for r in materials],
                supplement='\n'.join(r['text'] for r in materials))
        return dict(receipt_id=decision_ref)


def _checked_facts(decision, trigger):
    if (not trigger or not decision or trigger.get('kind') != 'feedback' or decision.get('kind') != 'feedback'
            or trigger.get('schema') != SCHEMA or decision.get('schema') != SCHEMA
            or trigger['stage'] != 'recent_memory' or trigger['value'] not in NEGATIVE
            or any(trigger[k] != decision[k] for k in ('work_id','revision','recipient','audience_ref','answer_outbox_id'))
            or (not trigger.get('explicit_recheck') if decision == trigger else
                decision['stage'] != 'correction_choice' or decision['value'] != '重新查找并回答'
                or decision['trigger_feedback_ref'] != trigger['event_id'])):
        raise PermissionError('CORRECTION_EXPLICIT_CONSENT_REQUIRED')


def feedback_selection(rows, wid, revision):
    """Replay a B input only when a real consumer read the corresponding A feedback and consent."""
    admitted = [r for r in rows if r['kind'] == 'correction_admitted'
                and (r['work_id'],r['revision']) == (wid,revision)]
    if len(admitted) != 1:
        raise ValueError('CORRECTION_SINGLE_ADMISSION_REQUIRED')
    admission, = admitted
    by_id = {r['event_id']:r for r in rows if r['seq'] < admission['seq']}
    decision, trigger = (by_id.get(admission[k]) for k in ('decision_ref','trigger_feedback_ref'))
    _checked_facts(decision, trigger)
    if (admission['original_work_ref'] != dict(work_id=trigger['work_id'],revision=trigger['revision'])
            or (admission['recipient'],admission['audience_ref']) != (trigger['recipient'],trigger['audience_ref'])
            or by_id.get('feedback-consumed:'+digest(decision['event_id']),{}).get('route') != 'RECHECK_REQUESTED'
            or by_id.get('feedback-consumed:'+digest(trigger['event_id']),{}).get('route') not in
                ('OFFER_NEXT_STEP','RECHECK_REQUESTED')):
        raise ValueError('CORRECTION_FEEDBACK_CONSUMER_REQUIRED')
    transition = [row for row in rows if row.get('work_id') == wid and row['seq'] > admission['seq']]
    if wid == trigger['work_id']:
        qualified = revision == trigger['revision']+1 and any(row['kind']=='WORK_REVISION_ADVANCED'
            and row['work_revision']==revision and row['reason_ref']==decision['event_id'] for row in transition)
    else:
        qualified = revision == 1 and any(row['kind']=='LINEAGE_LINKED' and row['relation']=='DERIVED_FROM'
            and row['old_work_id']==trigger['work_id'] and trigger['event_id'] in row['source_refs']
            and decision['event_id'] in row['source_refs'] for row in transition)
    if not qualified:
        raise ValueError('CORRECTION_WORKTRACE_TRANSITION_REQUIRED')
    return dict(kind='REGISTERED_FEEDBACK', event_ref=admission['event_id'], sha256=digest(admission), generation=admission['input_generation'])


def _freeze_material(runtime, work, ctx, trigger, decision):
    from xcsoa_runtime.workspace.runtime_registry import _resolve
    c = runtime.controller
    _, intent = _delivered(runtime._schema_host.outbox, ctx, trigger['answer_outbox_id'])
    if (intent.object_id != 'work_reply_'+work['id'] or intent.object_version != work['revision']
            or intent.audience_ref != ctx.audience_ref or not intent.payload_ref.startswith('output:')):
        raise PermissionError('CORRECTION_ORIGINAL_DELIVERY_REQUIRED')
    output = c.journal.read_output_ref(intent.payload_ref.removeprefix('output:'))
    if (output['identity']['work_id'], output['identity']['work_revision'], output['identity']['channel']) != (
            work['id'], work['revision'], 'ASSISTANT_FINAL'):
        raise PermissionError('CORRECTION_ORIGINAL_OUTPUT_REQUIRED')
    registry = c.executor.directory.registry
    find, read = (registry.record(ref) for ref in ('find-work-archive','read-work-archive'))
    for row in (find, read):
        registry.authorize(ctx,row,'invoke')
    issue = (trigger.get('supplement') or '')+' '+(decision.get('supplement') or '')
    needs_search = not correction_without_search(issue)
    question_text = ' '.join(row['text'] for row in work['inputs'])
    query = ' '.join([question_text[:176],issue[:78]]).strip()[:256]
    args = dict(query=query,scope='TOPICS')
    with c.executor.source_window(ctx,work,dict(tool_ref=find.tool_ref,arguments=args)) as meter:
        old = runtime.read_historical_output(ctx, output, meter=meter, archive=True)
        anchors = [r['readset'] for r in old['readset']['readset']]
        reads = _resolve(find.handler).__self__
        page = (reads.find_archive(ctx,args,work,raw_only=True) if needs_search else
                dict(items=[],status='NOT_REQUESTED',continuation=None))
        current = ctx.envelope.message
        items = sorted(page['items'],key=lambda i:i['thread_ref'] in (current.thread_id,current.root_id))
        raw, memories = [], []
        from xcsoa_runtime.auth import ArchiveReadDenied
        prior_refs = {a.get('message_ref') for a in anchors}
        fresh = [
            i for i in items
            if i.get('message_ref') and i['message_ref'] not in prior_refs
            and i.get('chat_id') in (None, ctx.conversation_ref)
        ]
        for item in fresh:
            if len(raw) >= 4:
                break
            try:
                result = reads.read_archive(ctx,dict(facet='MESSAGE',message_ref=item['message_ref']),work)
            except ArchiveReadDenied:
                continue
            source, = result['_dependencies']
            if source not in anchors:
                anchors.append(source)
            raw.append(dict(source,thread_id=item['thread_ref'],body=result['body']))
        if needs_search and not raw and not decision.get('material_refs'):
            raise ValueError('CORRECTION_AUTHORIZED_RAW_UNAVAILABLE')
        directory, _ = runtime.work_store.memory_directory_view(ctx,work['id'],archive=True,exclude_stale=True)
        latest = {}
        for entry in directory:
            if entry['version'] > latest.get(entry['name'],{}).get('version',0):
                latest[entry['name']] = entry
        for entry in list(latest.values())[-4:]:
            edition = runtime.work_store.read_memory(ctx,work['id'],
                {k:entry[k] for k in ('work_id','name','version')},archive=True)
            memories.append({k:edition[k] for k in ('name','version','body','requires')})
            anchors.extend(a for a in edition['dependencies'] if a not in anchors)
    material = dict(schema='REGISTERED_CORRECTION_CONTEXT_V1', original_work_ref=dict(
        work_id=work['id'], revision=work['revision']), original_question=[
        dict(message_ref=r['message_ref'],text=r['text']) for r in work['inputs']],
        original_answer=dict(output_id=output['output_id'],text=old['body']),
        previous_bundle_refs=trigger['bundle_refs'], original_wire_ref=trigger['wire_ref'],
        trigger_feedback=dict(feedback_ref=trigger['event_id'],value=trigger['value'],supplement=trigger['supplement']),
        member_decision=dict(feedback_ref=decision['event_id'],value=decision['value'],supplement=decision['supplement']),
        retrieval_scope='REGISTERED_AUTHORIZED_TOPICS_RAW' if needs_search else 'RECHECK_EXISTING_INPUTS',
        raw_evidence=raw,work_memory=memories)
    search = dict(query=query,scope='TOPICS',representation='BOUNDED_RAW' if needs_search else 'EXISTING_VERIFIED_INPUTS',
        ordered_candidate_refs=[i['message_ref'] for i in items], selected_refs=[r['message_ref'] for r in raw],
        status=page['status'],continuation=page['continuation'],actual_read_cost=c.executor.last_source_read_cost)
    return dict(material=material, source_anchors=anchors, retrieval=search)


def correction_material(controller, work, ctx):
    admission = controller.journal._event_ids[work['correction_ref']]
    if ((admission['work_id'],admission['revision'],admission['recipient'],admission['audience_ref']) !=
            (work['id'],work['revision'],ctx.member_id,ctx.audience_ref)):
        raise PermissionError('CORRECTION_SCOPE_CHANGED')
    controller._runtime.require_context(ctx,'READ')
    controller._runtime.authority.registered_reply_target(ctx)
    data = controller.journal.read_artifact_json(admission['material_ref'])
    anchors = data['source_anchors']
    controller.executor.source_view.authorize_archive_dependencies(ctx,anchors,include_attachments=True)
    controller.sources.validate_dependencies(ctx,anchors)
    return data['material'], anchors


def prepare_correction(runtime, event):
    c = runtime.controller
    journal = c.journal
    with c.lock, journal._mutex:
        decision = journal._event_ids[event['feedback_ref']]
        trigger = journal._event_ids[decision.get('trigger_feedback_ref') or decision['event_id']]
        _checked_facts(decision, trigger)
        receipt = 'correction-admitted:'+digest(decision['event_id'])
        admission = journal._event_ids.get(receipt)
        if ('correction-held:'+digest(receipt) in journal._event_ids
                or 'correction-dispatched:'+digest(receipt) in journal._event_ids):
            return None
        old = c.works[trigger['work_id']]
        ctx = c._context_for(old)
        with runtime.authority.authorization_fence(ctx,'READ'):
            runtime.require_context(ctx,'INGEST')
            if ((ctx.member_id,ctx.principal_id,ctx.audience_ref) !=
                    (trigger['recipient'],trigger['recipient'],trigger['audience_ref'])
                    or ctx.envelope.message.message_id != old['inputs'][-1]['message_ref']):
                raise PermissionError('CORRECTION_CURRENT_MEMBER_AND_QUESTION_REQUIRED')
            c.sources.set_context(ctx)
            bridge = c.work_trace_bridge
            if admission is None:
                if old['revision'] != trigger['revision']:
                    raise PermissionError('CORRECTION_CURRENT_REVISION_REQUIRED')
                closed = bridge.is_closed(old['id'])
                if not closed and (old['state'] != 'DONE' or c.tokens[old['id']].is_set()):
                    raise ValueError('CORRECTION_TERMINAL_ANSWER_REQUIRED')
                try:
                    frozen = _freeze_material(runtime, old, ctx, trigger, decision)
                except (PermissionError,ValueError) as exc:
                    journal.event('correction_held',event_id='correction-held:'+digest(receipt),
                        work_id=old['id'],revision=old['revision'],decision_ref=decision['event_id'],
                        reason=str(exc)[:160],trigger_feedback_ref=trigger['event_id'])
                    return None
                material_ref = journal.artifact('corrections/'+digest(frozen)+'.json',frozen,bind=True)
                wid = 'work-'+digest(receipt)[:32] if closed else old['id']
                rev = 1 if closed else old['revision']+1
                admission = journal.event('correction_admitted', event_id=receipt, work_id=wid, revision=rev,
                    original_work_ref=dict(work_id=old['id'],revision=old['revision']),
                    trigger_feedback_ref=trigger['event_id'],decision_ref=decision['event_id'],
                    recipient=ctx.member_id,audience_ref=ctx.audience_ref,material_ref=material_ref,
                    input_generation=0 if closed else old.get('prepare_generation',0))
            wid, rev = admission['work_id'], admission['revision']
            closed = wid != old['id']
            message = ctx.envelope.message.message_id
            work = c.works.get(wid)
            if work is None or work.get('correction_ref') != receipt:
                if old['revision'] != trigger['revision'] or closed != bridge.is_closed(old['id']):
                    raise ValueError('CORRECTION_TARGET_CHANGED')
                work = c._new_input_work(wid,old['goal'],deepcopy(old['inputs']),None)
                work.update(authenticated_scope=old['authenticated_scope'],revision=rev,correction_ref=receipt)
                if not closed:
                    for k in ('admission_key','prepare_generation','model_calls','tool_calls','active_seconds'):
                        if k in old:
                            work[k] = old[k]
            if work['revision'] != rev or work['state'] not in ('NEW','READY'):
                return None
            correction_material(c,work,ctx)
            if closed:
                bridge.created(work,ctx,message)
                bridge.trace.link_work(work_id=wid,old_work_id=old['id'],edge_id='edge:'+digest(receipt),
                    relation='DERIVED_FROM',source_refs=list(dict.fromkeys([trigger['event_id'],decision['event_id']])),
                    authority_check_ref=ctx.request_id,authorize=bridge.authorize_work,event_id='lineage:'+digest(receipt))
            else:
                bridge.emit('WORK_REVISION_ADVANCED',wid,'revision:'+wid+':'+str(rev),
                    work_revision=rev,message_ref=message,reason_ref=decision['event_id'])
            # Idempotent checkpoint before exposing B to a scheduler. A's prior immutable
            # checkpoint, accepted output and exact model input remain independently readable.
            checkpoint = 'correction-checkpoint:'+digest(receipt)
            if checkpoint not in journal._event_ids:
                journal.checkpoint(work,event_id=checkpoint,payload_hash=digest(work))
            c.works[wid],c._external_contexts[wid],c.focus = work,ctx,wid
            c.tokens[wid] = Event()
            c._track_idle_work(wid)
            from xcsoa_runtime.evaluation.derived_context.postscore import register_correction
            register_correction(c, wid, rev, trigger['event_id'], decision['event_id'])
            return wid, decision['event_id'], message
