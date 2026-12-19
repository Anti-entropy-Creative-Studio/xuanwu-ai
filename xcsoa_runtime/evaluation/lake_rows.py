"""Narrow metadata projections from the existing logical Owner records.

Rows contain stable identity, versions, observed ratings and costs. Projection
never serializes a raw message, a model wire, an attachment or source receipt.
"""
import json
from collections import defaultdict
from datetime import datetime, timezone
from xcsoa_runtime.workspace.storage import digest
from .trace_analysis import component_metrics

DATASETS = (
    'messages_and_source_refs', 'continuity_and_lineage', 'prescore_bundle_summary_events',
    'work_traces', 'component_metrics', 'retrieval_traces', 'context_consumption',
    'map_memory_plan_events', 'model_and_tool_calls', 'feedback_and_corrections',
    'postscore_evaluation_samples', 'member_project_task_trajectory',
)
(MESSAGES, PACKETS, SCORES, WORK, METRICS, RETRIEVAL, CONTEXT, MEMORY, CALLS,
 FEEDBACK, SAMPLES, TRAJECTORY) = DATASETS

COMMON = ('work_id', 'revision', 'work_revision', 'event_id', 'kind', 'seq', 'schema',
          'schema_version', 'trace_schema', 'parent_event_id', 'status', 'member_id',
          'message_ref', 'model_call_id', 'context_id', 'context_revision')
IDS = ('source_ref', 'source_version', 'message_ref', 'message_revision', 'content_sha256',
       'author_id', 'prescore_id', 'bundle_id', 'summary_ref', 'summary_revision',
       'md_sha256', 'consumed_ref', 'candidate_ref', 'thread_id', 'rank', 'score')
COST = ('model_calls', 'input_tokens', 'output_tokens', 'reasoning_tokens',
        'provider_elapsed_seconds', 'sql_rows', 'body_bytes', 'metadata_rows', 'vm_steps',
        'file_reads', 'file_bytes', 'connections', 'elapsed_ms', 'duration_ns', 'self_ns')
RATINGS = frozenset(('记忆关联错误','没有解决我的问题','部分相符','相符，有帮助','这次不需要历史信息',
                     '这次解决了','有所改善，但仍不完整','仍然没有解决','重新查找并回答',
                     'DELIVERED_AWAITING_RATING','UNKNOWN'))

def pick(row, keys):
    if not isinstance(row, dict):
        return {}
    return {key: row[key] for key in keys if key in row and isinstance(row[key], (int, float, str, bool, type(None)))}


def dictionaries(values):
    return (v for v in values or () if isinstance(v, dict))


def instant(row):
    value = row.get('utc_at') or row.get('observed_at')
    if value:
        dt = datetime.fromisoformat(value)
        if dt.tzinfo is None:
            raise ValueError('Owner timestamp needs UTC offset')
    else:
        field = next((key for key in ('admitted_at_ms','created_at_ms','event_time_ms','created_at_unix','received_at_unix')
                      if row.get(key) is not None), None)
        if not field:
            return None
        dt = datetime.fromtimestamp(int(row[field]) / (1000 if field.endswith('_ms') else 1), timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def episode(data):
    output = pick(data, ('answer_ref','answer_outbox_id','final_call_ref','wire_ref','wire_sha256',
                         'consumed_ref','profile','plan_ref','task_ref','provider_message_id'))
    output['work_ref'] = pick(data.get('work_ref'), ('work_id','revision'))
    output['sources'] = [pick(x, IDS) for x in dictionaries(data.get('source_refs'))]
    output['bundles'] = [pick(x,IDS) for x in dictionaries(data.get('bundle_refs'))]
    output['resources'] = pick(data.get('resources'), COST)
    output['retrieval'] = []
    for item in dictionaries(data.get('retrieval')):
        output['retrieval'].append(dict(**pick(item, ('event_ref','mode','status')),
            method=pick(item.get('method'), ('algorithm','algorithm_version','candidate_count','coverage')),
            ranked=[pick(x, IDS) if isinstance(x,dict) else x for x in item.get('ranked',()) if isinstance(x,(str,dict))],
            selected=[pick(x, IDS) if isinstance(x,dict) else x for x in item.get('selected',()) if isinstance(x,(str,dict))]))
    return output


TRAJECTORY_KINDS = {
    'task_snapshot':'TASK_STATE', 'project_snapshot':'PROJECT_STATE', 'learning_observation':'UNKNOWN',
    'human_review':'HUMAN_REVIEW','member_self_report':'MEMBER_SELF_REPORT',
    'model_inference':'MODEL_INFERENCE','artifact_accepted':'OBJECTIVE_ACCEPTANCE',
    'task_accepted':'OBJECTIVE_ACCEPTANCE','task_acceptance':'OBJECTIVE_ACCEPTANCE',
    'l5a_observation':'UNKNOWN','task_outcome_committed':'WORK_COMPLETION',
    'reminder_delivered':'DELIVERY','weekly_report_generated':'REPORT',
}



TASK_EFFECTS = {'registered_task_card_delivery', 'task_calendar_receipt', 'registered_task_wake',
                'registered_task_wake_decision', 'scheduled_weekly_delivery'}


def task_effect(event):
    kind = event['kind']
    fields = pick(event, ('object_id','outbox_id','status','outbox_state','provider_message_id','decision',
                          'task_ref','task_revision','occurrence_id','report_kind','slot_local'))
    if kind == 'registered_task_card_delivery':
        from .trace_analysis import task_card_kind
        fields['card_type'] = task_card_kind(event.get('object_id', ''))
    elif kind == 'task_calendar_receipt':
        fields.update(pick(event.get('result'), ('calendar_id','phase','status','external_write','outbox_id')))
        fields['calendar_event_id'] = (event.get('result') or {}).get('event_id')
    elif kind == 'registered_task_wake':
        fields.update(pick(event.get('occurrence'), ('occurrence_id','wake_id','slot_local','ledger_state')))
    elif kind == 'registered_task_wake_decision':
        fields.update(pick(event.get('delivery'), ('outbox_id','provider_message_id','status')))
    return fields


_COORDINATION = frozenset((
    'registered_task_proposal','registered_task_fact','registered_task_held',
    'member_recurrence_changed','task_private_followup','registered_service_control',
    'registered_processing_status','weekly_report_version','l5a_member_trajectory',
    'reminder_occurrence','report_delivery',
))


def coordination_bindings(event):
    """Message witnesses required before disclosing any coordination metadata."""
    if event.get('kind') not in _COORDINATION:
        return []
    anchors = []

    def add(mid, checksum=None, chat=None, revision=None):
        if not isinstance(mid,str) or not mid or mid == 'chat-current':
            return
        anchor = dict(message_ref=mid)
        if checksum:
            anchor['content_sha256'] = checksum
        if chat:
            anchor['chat_id'] = chat
        if revision:
            anchor['message_revision'] = revision
        if anchor not in anchors:
            anchors.append(anchor)

    def bindings(row):
        for a in dictionaries(row.get('source_bindings')):
            add(a.get('message_ref'), a.get('content_sha256'), a.get('chat_id'), a.get('message_revision'))

    add(event.get('source_ref'), event.get('source_sha256'))
    bindings(event)
    add(event.get('task_ref'))
    add(event.get('task_message_ref'), event.get('task_content_sha256'))
    artifact = event.get('artifact_ref')
    if isinstance(artifact,dict) and not event.get('issuer_member_id'):
        add(artifact.get('source_ref'))
    facts = [event.get('evidence'), *event.get('trajectory',()), *event.get('group_facts',())]
    for fact in dictionaries(facts):
        bindings(fact)
        group = fact.get('group_source') or {}
        chat = group.get('chat_id')
        add(group.get('message_ref'), group.get('content_sha256'), chat)
        add(group.get('evidence_message'), group.get('evidence_sha256'), chat)
        add(fact.get('source_ref'), chat=chat)
    return anchors


def coordination_delivery_events(records, *, member_id):
    """Normalize previously scoped M11 Owner receipts; omit provider bodies and receiver captures."""
    if not member_id or not isinstance(records,dict):
        return []
    if 'transport' in records or 'intent_json' in records:
        row = records.get('transport',records)
        intent = json.loads(row['intent_json'])
        if (intent.get('operation') != 'ATTACHMENT' or
                not str(intent.get('object_id','')).startswith('weekly-report-') or not row.get('outbox_id')):
            return []
        # M11 test readbacks may omit update time. Never substitute the report's due time.
        return [dict(kind='report_delivery', member_id=member_id,
            event_id='report-delivery:'+digest([row['outbox_id'], row.get('version'), row.get('state'), row.get('attempt')]),
            observed_at=_milliseconds(row.get('updated_at')), outbox_id=row['outbox_id'],
            source_bindings=intent.get('source_bindings',[]), report_event_ref=intent.get('request_id'),
            object_id=intent.get('object_id'), version=intent.get('object_version'),
            artifact_sha256=intent.get('payload_hash'),
            **pick(row, ('state','attempt','provider_message_id')))]
    receipt = records.get('receipt') or {}
    events = records.get('events') or []
    rows = []
    for binding in dictionaries(records.get('bindings',records.get('logical_bindings',()))):
        payload = binding.get('payload') or {}
        if isinstance(payload,str):
            payload = json.loads(payload)
        oid = binding.get('outbox_id')
        if not oid or not binding.get('logical_id') or not isinstance(payload,dict):
            continue
        matched = bool(receipt.get('outbox_id') == oid)
        anchors = []
        for item in [payload, *dictionaries(payload.get('items'))]:
            source = pick(item.get('source'),('message_ref','content_sha256','message_revision','source_version','chat_id'))
            if source.get('message_ref'):
                anchors.append(source)
            anchors.extend(dict(message_ref=item[k]) for k in ('task_ref','task_source_ref') if item.get(k))
        if not anchors:
            continue
        evidence = pick(receipt, ('state','status','provider_message_id','recipient_ack','version','attempt')) if matched else {}
        history = [pick(e,('seq','event','at_ms')) for e in dictionaries(events)
                   if matched and e.get('outbox_id',oid)==oid]
        ticks = [e['at_ms'] for e in history if type(e.get('at_ms')) is int]
        if matched and type(receipt.get('updated_at')) is int:
            ticks.append(receipt['updated_at'])
        observed = max(ticks, default=0)
        rows.append(dict(kind='reminder_occurrence', member_id=member_id, source_bindings=anchors,
            observed_at=_milliseconds(observed), event_id='reminder-occurrence:'+digest(
                [binding['logical_id'],oid,binding.get('revision'),evidence,history]),
            due_at_ms=payload.get('due_at_ms'), delivery_events=history,
            **pick(binding, ('logical_id','outbox_id','series','revision','occurrence_ref')), **evidence))
    return rows


def _milliseconds(value):
    if type(value) is int and value>0:
        return datetime.fromtimestamp(value/1000,timezone.utc).isoformat()
    return None


def _coordination_row(event, base):
    kind = event['kind']
    basis = {'registered_task_proposal':'TASK_PROPOSAL', 'registered_task_fact':'TASK_STATE',
        'registered_task_held':'NO_TRANSITION', 'member_recurrence_changed':'MEMBER_PREFERENCE',
        'task_private_followup':'MEMBER_SELF_REPORT', 'registered_service_control':'SERVICE_CONTROL',
        'weekly_report_version':'REPORT', 'l5a_member_trajectory':'UNKNOWN',
        'reminder_occurrence':'DELIVERY', 'report_delivery':'DELIVERY'}[kind]
    result = dict(base, **pick(event, ('task_ref','task_revision','task_state','task_action','logical_id',
        'owner_id','assignee_id','reviewer_id','project_id','task_message_ref','task_content_sha256',
        'reminder_opt_in','due_date','series_id','series','version','prior_version','source_ref',
        'disposition','response_kind','layer','scope_ref','category','occurrence_ref','due_at_ms',
        'outbox_id','provider_message_id','state','recipient_ack','attempt','report_event_ref','artifact_sha256','object_id')))
    if kind == 'registered_task_fact':
        result['temporal'] = pick(event.get('temporal'), ('precision','role','timezone','value'))
        result['artifact'] = pick(event.get('artifact_ref'), ('work_id','author_id','source_ref','content_sha256','media_type'))
        if event.get('issuer_member_id'):
            # Private submission provenance is retained by the Artifact Owner;
            # the task issuer received only its authorized version and hash.
            result['artifact'].pop('source_ref', None)
            result.update(pick(event,('interaction_event_ref','issuer_member_id')))
        if (event.get('task_action') == 'ACCEPT' and event.get('task_state') == 'DONE'
                and event.get('reviewer_id') and event.get('task_ref') and event.get('task_revision')
                and event.get('source_ref')):
            basis = 'OBJECTIVE_ACCEPTANCE'
        elif event.get('task_action') == 'REVIEW' and event.get('reviewer_id'):
            basis = 'HUMAN_REVIEW'
    if kind == 'weekly_report_version':
        result['period'] = pick(event.get('period'), ('start','end','boundary','cadence'))
        for key in ('docx','document_input'):
            result[key] = pick(event.get(key), ('ref','sha256'))
        result['report_kind'] = event.get('report_kind')
    if kind == 'l5a_member_trajectory':
        fact = event.get('evidence') or {}
        if (not event.get('member_id') or event.get('layer') != 'L5A'
                or (not event.get('work_id') and not event.get('scope_ref'))
                or event.get('member_id') != fact.get('member_id')
                or event.get('source_ref') != fact.get('source_ref') or not event.get('source_ref')
                or event.get('category') != fact.get('category')):
            return None
        category = fact['category']
        result.update(pick(fact, ('source_event','observed_at','revision','reviewer_id','task_ref','project_id')))
        if category == 'Human review' and fact.get('reviewer_id') and fact.get('source_event'):
            basis = 'HUMAN_REVIEW'
        elif category == 'Member correction':
            basis = 'MEMBER_SELF_REPORT'
        elif category in ('Task','Project') and fact.get('source_event'):
            basis = 'TASK_STATE' if category=='Task' else 'PROJECT_STATE'
        elif category in ('Model inference','Model inference hypothesis'):
            basis = 'MODEL_INFERENCE'
        # A learning-state journal entry alone does not qualify a skill as mastered.
    if kind == 'reminder_occurrence':
        result['delivery_events'] = [pick(e, ('seq','at_ms','event')) for e in dictionaries(event.get('delivery_events'))]
        result['state'] = event.get('state') or 'UNKNOWN'
        result['recipient_ack'] = event.get('recipient_ack') or 'UNKNOWN'
    result['evidence_class'] = basis
    return result


def project_journal(events):
    # Pair start/end receipts across the same clock epoch before projecting rows.
    events = list(events)
    by_event = defaultdict(list)
    for value in component_metrics(events):
        by_event[value['work_id'], value['event_id']].append(value)
    for event in events:
        yield from journal_rows(event, by_event[event.get('work_id'),event.get('event_id')])


def journal_rows(event, metrics=None):
    kind = event['kind']
    base = pick(event, COMMON)
    base['utc_at'] = instant(event)
    base['owner'] = 'WorkJournal'
    anchors = list(dictionaries(event.get('source_anchors')))
    refs = {a['message_ref'] for a in anchors if a.get('message_ref')}
    refs.update(v for v in (event.get('work_id'),event.get('message_ref')) if v)
    refs.update(v for v in event.get('source_refs') or () if isinstance(v,str))
    for source in dictionaries(event.get('source_refs')):
        if source.get('message_ref'):
            refs.add(source['message_ref'])
    original_work = event.get('original_work_ref') or {}
    if isinstance(original_work,dict) and original_work.get('work_id'):
        refs.add(original_work['work_id'])
    for key in ('evidence','corrected_episode'):
        ep = event.get(key)
        if isinstance(ep,dict):
            refs.update(x['message_ref'] for x in dictionaries(ep.get('source_refs')) if x.get('message_ref'))
    if kind in TASK_EFFECTS:
        base.update(task_effect(event))
        if event.get('task_ref'):
            refs.add(event['task_ref'])
    if kind=='registered_processing_status':
        # M11's stage and delivery outcome are independent; UNKNOWN_DELIVERY
        # carries no acknowledgement and must never become a feedback invite.
        base.update(pick(event,('outbox_id','provider_message_id','source_ref','stage','audience_ref','thread_ref')))
        if event.get('source_ref'):
            refs.add(event['source_ref'])
    if kind in _COORDINATION:
        refs.update(a['message_ref'] for a in coordination_bindings(event))
        if kind == 'weekly_report_version' and event.get('group_coverage'):
            refs.add(event['event_id'])
        if kind == 'report_delivery' and event.get('report_event_ref'):
            refs.add(event['report_event_ref'])
        if kind in ('reminder_occurrence','report_delivery'):
            base['owner'] = 'M11'
        if kind == 'l5a_member_trajectory' and _coordination_row(event, base) is None:
            return
    base['source_refs'] = sorted(refs or {event['event_id']})
    yield WORK, base
    if kind.startswith(('MODEL_', 'TOOL_')) or kind in ('model_end','tool_dispatch','tool_result'):
        yield CALLS, dict(base, **pick(event, ('tool_call_id','tool_ref','call_id','observation_ref',
            'backend_completed','provider_instance_ref','provider_receipt_ref','output_type',
            'declared_model_ref','observed_backend_ref')), usage=pick(event.get('usage'), COST))
    for metric in (component_metrics([event]) if metrics is None else metrics):
        row = {**base, **pick(metric, ('component','model_call_id','tool_call_id','status','algorithm_version',
            'input_tokens','output_tokens','reasoning_tokens','hidden_reasoning','cache_status','sql_rows',
            'vm_steps','connections','elapsed_ms','body_bytes','repair_granted','candidate_count','retry_event',
            'algorithm','span_id','parent_span_id','duration_ns','self_ns','fanout','started_at','ended_at',
            'component_version','start_ns','end_ns','collection_mode','dropped_spans','sql_scope',
            'error_type','metered_sql_execute_calls','provider_elapsed_seconds','profile_version','backend_version',
            'cache_hit','cached_tokens','prefill_seconds','ttft_seconds'))}
        if metric.get('span_id'):
            row.update(event_id=base['event_id']+'/'+metric['span_id'],journal_ref=base['event_id'])
        yield METRICS,row
    if kind in ('RETRIEVAL','RAW_READ','SUMMARY_CANDIDATE','SUMMARY_SELECTED'):
        yield RETRIEVAL, dict(base, **pick(event, ('retrieval_id','retrieval_receipt_ref','algorithm','algorithm_version',
            'candidate_count','candidate_budget','summary_ref','summary_revision','truncated','coverage','row_count',
            'body_read','source_version','direct_reason_ref')))
    if kind.startswith('CONTEXT_') or kind in ('SUMMARY_IN_CONTEXT','SUMMARY_CONSUMED'):
        yield CONTEXT, dict(base, **pick(event, ('summary_ref','summary_revision','projection_ref','projection_sha256',
            'provider_receipt_ref','projection_kind')), source_anchors=[pick(a,IDS) for a in anchors])
    if kind.startswith('SUMMARY_'):
        yield SCORES, dict(base, **pick(event, ('summary_ref','summary_revision')))
    decision = event.get('value')
    memory_proposal = kind=='decision' and isinstance(decision,dict) and decision.get('kind')=='work_memory'
    if memory_proposal or any(term in kind.lower() for term in ('memory','plan_','map_','next_call_')):
        memory = dict(base, **pick(event, ('item_ref','version','observation_ref','request_hash','plan_hash',
            'accepted_ref','model_input_ref','artifact_ref','memory_ref','plan_id')))
        plan = event.get('plan') or {}
        request = event.get('request') or {}
        memory['plan'] = pick(plan, ('plan_id','plan_revision','schema'))
        memory['request'] = pick(request, ('request_id','node_id','plan_revision','model_role'))
        memory['plan_ref'] = pick(request.get('plan_ref'), ('plan_id','plan_revision','plan_hash','event_id'))
        for key in ('required_memory','optional_memory','map_reads'):
            memory[key] = [pick(x, ('work_id','name','version','node_id','plan_revision','observation_ref'))
                           for x in dictionaries(request.get(key))]
        if memory_proposal:
            # A recorded decision alone does not establish that the edition was accepted.
            memory['proposal_editions'] = [pick(x, ('name','base_version'))
                                           for x in dictionaries(decision.get('entries'))]
        yield MEMORY,memory
    if 'feedback' in kind or 'correction' in kind:
        data = dict(base, **pick(event, ('stage','answer_outbox_id','answer_message_id','outbox_id','wire_ref',
            'original_answer_ref','corrected_answer_ref','decision_ref','trigger_feedback_ref',
            'before_postscore','feedback_ref','feedback_source','route','before_feedback','after_feedback')))
        for key in ('value','outcome'):
            if event.get(key) in RATINGS:
                data[key] = event[key]
        if kind=='correction_answer_delivered':
            data['corrected_episode'] = episode(event['corrected_episode'])
            data['resource_delta'] = {k:pick(v,COST) for k,v in event.get('resource_delta',{}).items()
                                      if k in ('before','after')}
        yield FEEDBACK, data
    if kind == 'model_end' and event.get('actual_memory_refs'):
        used = event['actual_memory_refs']
        wire = (event.get('provider_evidence') or {}).get('final_wire') or {}
        call = (wire.get('correlation') or {}).get('model_call_id')
        if (call and call == used.get('call_id') and wire.get('actual_ref') == used.get('wire_ref')
                and any(used.get(k) for k in ('plan_ref','work_memory','call_memory'))):
            yield MEMORY, dict(base, kind='memory_on_final_wire', model_call_id=call, wire_ref=used['wire_ref'],
                plan_ref=pick(used.get('plan_ref'), ('work_id','work_revision','plan_id','plan_revision','plan_hash','event_ref')),
                work_memory=[pick(item, ('work_id','name','version')) for item in dictionaries(used.get('work_memory'))],
                call_memory=[ref for ref in used.get('call_memory', ()) if isinstance(ref,str)])
    if kind=='postscore_shadow':
        sample = episode(event.get('evidence') or {})
        sample.update(base)
        sample.update(pick(event, ('comparison_ref','before_feedback_ref','after_feedback_ref','attribution')))
        sample['label'] = event.get('feedback_value') if event.get('feedback_value') in RATINGS else 'UNKNOWN'
        sample['evaluation_basis'] = 'OBSERVED_FEEDBACK'
        sample['dimension_basis'] = {k: v.get('knowledge','UNKNOWN') for k,v in event.get('dimensions',{}).items()
                                     if isinstance(v,dict)}
        yield SAMPLES,sample
    if kind in _COORDINATION and kind != 'registered_processing_status':
        yield TRAJECTORY, _coordination_row(event, base)
    if kind in TRAJECTORY_KINDS:
        supplied = event.get('evidence_class') or event.get('basis')
        basis = TRAJECTORY_KINDS[kind]
        if basis == 'UNKNOWN':
            reference = event.get('basis')
            if reference in ('MODEL_INFERENCE','MEMBER_SELF_REPORT'):
                basis = reference
            elif supplied in ('MEMBER_SELF_REPORT','MODEL_INFERENCE'):
                basis = supplied
            elif supplied == 'HUMAN_REVIEW' and event.get('review_ref'):
                basis = supplied
            elif (supplied == 'OBJECTIVE_ACCEPTANCE' and event.get('acceptance_event_ref')
                    and (event.get('task_ref') or event.get('artifact_ref'))):
                basis = supplied
        yield TRAJECTORY, dict(base, evidence_class=basis, **pick(event, ('task_ref','project_ref','assessment_ref',
            'artifact_ref','source_version','correctness','independence','assessment_type','review_ref',
            'completion_status','revision_ref','assignee_id','acceptance_event_ref')))


def owner_rows(messages, packets, prescores, deliveries=()):
    for item in deliveries:
        fields = pick(item, ('outbox_id','version','state','action_state','attempt','provider_message_id',
                             'answer_ref','work_id','work_revision'))
        yield WORK, dict(fields, kind='outbox_delivery', owner='M11Outbox',
                         event_id=f"outbox:{item['outbox_id']}:{item['version']}",
                         utc_at=instant({'created_at_ms':item['updated_at_ms']}),
                         source_refs=[item['work_id']])
    for message in messages:
        ref = message.get('message_id') or message['message_ref']
        version = message.get('message_revision', message.get('source_version','UNKNOWN'))
        yield MESSAGES, dict(**pick(message, ('author_id','member_id','chat_id','message_revision','source_version',
            'source_ref','content_sha256','workspace_admission','status','seq')), message_ref=ref, utc_at=instant(message), source_refs=[ref],
            event_id=f'message:{ref}:{version}', owner='L1',kind='message')
    for packet in packets:
        ref = packet.get('message_id') or packet['message_ref']
        batch = packet['batch_ref']
        yield PACKETS, dict(**pick(packet, ('batch_ref','seal_batch_ref','observation_sequence','segment_number',
            'segment_sequence','seal_reason','seq')), event_id=f'packet:{batch}:{ref}', message_ref=ref,
            source_refs=[ref], utc_at=instant(packet), owner='Continuity',kind='packet_member')
    for score in prescores:
        source_items = score.get('source_refs') or score.get('message_refs') or ()
        refs = [pick(x,IDS) if isinstance(x,dict) else {'message_ref':x}
                for x in source_items if isinstance(x,(str,dict))]
        score_id = score.get('prescore_id') or digest({k:v for k,v in score.items()
            if k not in ('utc_at','observed_at','created_at_ms','seq')})
        table = score.get('table') or {}
        fast = (table.get('assessment_evidence') or {}).get('fast') or {}
        yield SCORES, dict(**pick(score, ('bundle_id','generation','schema','source_fingerprint','scope_ref','seq')),
            prescore_id=score_id, event_id='prescore:'+score_id, kind='prescore',owner='F0', utc_at=instant(score),
            source_refs=sorted({x['message_ref'] for x in refs if x.get('message_ref')} or {score_id}), anchors=refs,
            summary=pick(score.get('summary'), ('summary_ref','summary_revision','summary_sha256','created_at_ms',
                                                'valid_until_ms','cache_status','extractor_version')),
            assessment=pick(score.get('relation_assessment'),('algorithm','candidate_count','threshold','status')),
            table=pick(table, ('schema','status','selected_count','rejected_count')),
            scores=[pick(x, ('candidate_id','bundle_id','score','selection','status'))
                    for x in dictionaries(table.get('rows'))],
            fast={**pick(fast, ('schema','status','model_role','request_ref','input_fingerprint','assessment_target_ref')),
                'decisions':[pick(x, IDS+('decision','epistemic_status','relationship','status','quote_sha256'))
                             for x in dictionaries(fast.get('decisions'))],
                'receipt':pick(fast.get('call_receipt'), ('completion_tokens','prompt_tokens','latency_ms','provided'))},
            candidates=[pick(x, IDS) for x in dictionaries(score.get('related_candidates'))])
