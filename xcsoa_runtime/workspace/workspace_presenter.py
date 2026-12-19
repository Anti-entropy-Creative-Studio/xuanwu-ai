"""Capture-only, audience-bound plain-text cards from current Controller view.

Never publish raw work.result, intent summaries, decision_history, tool payloads
or exception text. Every render revalidates current P4 and source dependencies.
Rendering is not transport, acknowledgement, business acceptance or a new state.
"""
from dataclasses import dataclass
from xcsoa_runtime.workspace.storage import digest
from xcsoa_runtime.workspace.workspace_events import EventRejected
from xcsoa_runtime.workspace.workspace_events import SyntheticScope
from xcsoa_runtime.workspace.workspace_events import require_context


@dataclass(frozen=True)
class CapturedCard:
    status: str
    text: str
    audience_ref: str
    work_id: str | None = None
    input_revision: int | None = None
    work_state: str | None = None
    source_dependencies: tuple = ()
    content_format: str = 'PLAIN_TEXT'
    capture: str = 'CAPTURED'
    external_send: str = 'NOT_ASSEMBLED'
    provider_ack: str = 'NOT_APPLICABLE'
    business_acceptance: str = 'NOT_EVALUATED'
    callback_binding: str = 'CORE_NONCE_ISSUANCE_REQUIRED'


_STATUS_TEXT = {
    'NEW': '正在准备。',
    'READY': '已就绪。',
    'WINDOW': '可以继续补充消息或文件，默认10秒后继续。',
    'PAUSED': '已暂停，等待明确继续。',
    'SWITCH_CONFIRM': '检测到另一项工作，等待明确确认是否切换。',
    'HOLD': '暂时无法继续，需要核对条件。',
    'STOPPED': '已停止。',
    'FAILED': '暂时无法完成。',
    'MERGED': '补充已转入原工作。'
}


# Only observed worker phases may select public text.
HOLD_REASON_MESSAGES = {
    'LOCAL_CALL_STILL_RUNNING': '前序请求仍在占用本地模型算力，排队等待超时，请稍后重发消息。',
    'MODEL_LEASE_BUSY': '本地模型租约正被前序请求占用，等待超时，请稍后重发消息。',
    'MODEL_LEASE_UNRESOLVED': '上一次模型调用状态尚未恢复，请稍候片刻后重试。',
    'NEXT_CALL_DEADLINE': '本轮处理窗口已超时，请直接重发消息继续。',
    'NEXT_CALL_CURRENT_BINDING_STALE': '本轮上下文引用已刷新，请直接重发消息继续。',
    'WALL_DEADLINE_EXPIRED': '本轮处理时间已达上限，请简化或重发消息重试。',
    'PHASE_TIMEOUT': '本地模型响应超时，请稍后重发消息重试。',
    'MODEL_PHASE_TIMEOUT': '本地模型响应超时，请稍后重发消息重试。',
    'MODEL_TIMEOUT': '本地模型响应超时，请稍后重发消息重试。',
    'MODEL_NOT_LOADED': '本地模型正在加载或切换中，请稍等几秒后重发消息。',
    'MODEL_LOAD_UNCERTAIN': '本地模型加载状态待确认，请稍等几秒后重发消息。',
    'MODEL_LOAD_RECONCILIATION_REQUIRED': '本地模型正在恢复加载状态，请稍等几秒后重试。',
    'MODEL_LOAD_DISPATCH_HELD': '前序模型调用状态待核验，请稍后重发消息或联系主理人恢复。',
    'PERSISTENT_OWNER_UNCERTAINTY_HOLD': '前序模型调用状态尚未收口确认，暂无法发起新推理，请稍后重试或联系主理人恢复。',
    'EXECUTION_LOOP_BUSY': '当前会话上一轮推理尚未完全退出，请稍等几秒后重发消息。',
    'MODEL_LOAD_WORK_CLOSED': '该工单已关闭，请直接发送新消息开启新对话。',
    'PROFILE_DEADLINE_EXPIRED': '本地模型准备超时，请稍等片刻后重发消息。',
    'PROFILE_LOAD_UNKNOWN': '本地模型加载状态待确认，正在自动核验，请稍等几秒后重发消息。',
    'MODEL_LEASE_PATH_CHANGED': '本地模型服务租约已更新，请直接重发消息继续。',
    'WORK_INPUT_MESSAGE_CHANGED': '检测到消息内容或引用已变更，请重新发送消息。',
    'QUEUED_ENVELOPE_AGE_EXCEEDED': '排队等待时间超过 30 分钟上限，请重新发送消息。',
    'OMLX_HTTP_507': '本地显存/模型槽位繁忙，正在自动恢复，请稍后重发消息。',
    'MODEL_HTTP_429': '本地模型并发队列繁忙（HTTP 429），请稍后重发消息。',
    'MODEL_HTTP_503': '本地模型服务短暂繁忙（HTTP 503），请稍后重发消息。',
    'HTTP_429': '本地模型并发队列繁忙（HTTP 429），请稍后重发消息。',
    'HTTP_503': '本地模型服务短暂繁忙（HTTP 503），请稍后重发消息。',
    'OMLX_8000_SINGLE_SLOT_FLOCK_TIMEOUT': '本地模型通道排队等待超时，请稍后重发消息。',
    'MODEL_CONNECTION_REFUSED': '本地模型服务暂未就绪，请检查模型服务后重试。',
    'CURRENT_AUTHORIZATION_REQUIRED': '本次会话鉴权凭证已过期，请直接重发消息刷新。',
    'STALE_AUTH_CONTEXT': '本次会话鉴权凭证已过期，请直接重发消息刷新。',
    'STALE_AUTHENTICATION': '本次会话鉴权凭证已过期，请直接重发消息刷新。',
    'HOST_CALL_CONTINUATION_STALE': '本轮续跑上下文已更新，请直接重发消息继续。',
    'HOST_CALL_TURN_EXPIRED': '排队期间本轮授权窗口已过期，请直接重发消息继续。',
    'BUDGET_EXHAUSTED': '本轮单次思考步数或时长已达安全上限，请重发消息或拆分需求。',
    'EPISODE_BUDGET': '本轮单次思考步数或时长已达安全上限，请重发消息或拆分需求。',
    'P3_ACTIVE_BUDGET': '本轮推理时长已达单轮上限，请重发消息或拆分任务。',
    'NO_PROGRESS_TWICE': '连续两步未能推进结果，已自动停止，请换个说法重发消息。',
    'TOKEN_BUDGET_NOT_ADMITTED': '当前消息上下文过长超出单轮上限，请精简后重试。',
    'PREVIOUS_RESULT_UNCONFIRMED': '前一次模型调用结果尚未确认，请稍候片刻再试。',
    'OUTPUT_DURABILITY_PENDING': '回复落盘确认受阻，请稍后重发消息重试。',
    'RESOURCE_HOLD': '本机内存资源紧张，模型推理暂时让行，请稍后重试。',
    'MODEL_CANCELLED': '本次请求已被新消息或停止指令取消。',
    'DOCUMENT_SOURCE_UNAVAILABLE': '目标文档附件不在当前授权会话范围或尚未同步入库，请确认文件所在话题后重试。',
    'DOCUMENT_READ_UNAUTHORIZED': '当前账号尚未开通原生文档精读权限，请联系主理人核对成员配置。',
    'DOCUMENT_BYTES_UNAVAILABLE': '目标文档原始字节尚未就绪或超出大小上限，请重新上传文件后再试。',
    'DOCUMENT_OCCURRENCE_UNAVAILABLE': '目标消息中未找到可挂载的文件附件，请确认引用了正确的文件消息后重试。',
    'DOCUMENT_OCCURRENCE_UNVERIFIED': '目标文档附件完整性校验尚未完成，请稍后重试或重新上传文件。',
    'STRUCTURED_SOURCE_OUTSIDE_PLAIN_PUBLICATION': '当前富文本/附件消息格式或下载授权未满足直通校验，请确认附件类型与账号授权后重试，或拆分为文字与文件分别发送。',
    'DOCUMENT_READER_ValueError': '目标文档当前无法按该定位方式解析，请稍后重试、指定具体章节或关键词，或重新发送该文件。',
    'DOCUMENT_LOCATOR_REQUIRED': '文档读取缺少有效的定位参数，请稍后重试或说明需要查看的章节与关键词。',
    'HISTORICAL_FILE_SHA_MISMATCH': '历史文件字节指纹核验未通过，请重新检索确认文件版本后再试。',
    'HISTORICAL_FILE_BYTES_UNAVAILABLE': '目标历史文件原始字节尚未同步就绪或已超过大小上限，请稍后重试。',
    'REGISTERED_RESOURCE_BYTES_UNAVAILABLE': '目标历史文件尚未完成本地入库拉取，请稍后重发消息重试。',
    'CROSS_SCOPE_FILE_REDELIVERY_DENIED': '该文件不在当前会话可调阅的授权群或已提交作业范围内。',
    'CROSS_MEMBER_PRIVATE_FILE_REDELIVERY_DENIED': '他人私聊未正式提交为作业的私人文件受隐私保护，无法跨账号调取。',
    'APPROVED_CONTEXT_CHANGED': '本轮上下文快照在推理期间发生状态刷新，请点击下方一键重试继续处理。',
    'SYSTEM_CHANGED': '系统提示词快照已更新，请点击下方一键重试继续处理。',
    'CURRENT_WORK_CHANGED': '当前工单状态已发生变化，请点击下方一键重试继续处理。',
    'OWNER_REVALIDATION_REQUIRED': '当前会话授权状态需要重新确认，请点击下方一键重试继续处理。',
    'FINAL_PAYLOAD_MUTATED': '本轮请求上下文完整性校验未通过，请点击下方一键重试继续处理。',
    'FINAL_CONTEXT_MUTATED': '本轮上下文封印校验未通过，请点击下方一键重试继续处理。',
    'FINAL_CONTEXT_OWNER_CHANGED': '当前工单上下文所有权已切换，请点击下方一键重试继续处理。',
    'FINAL_CONTEXT_EVIDENCE_CHANGED': '本轮只读证据快照已更新，请点击下方一键重试继续处理。',
    'ACTUAL_CONTEXT_SUPERSEDED': '本轮请求已被更新后的上下文接替，请点击下方一键重试继续处理。',
    'ACTUAL_PROFILE_CHANGED_RECOMPILE_REQUIRED': '本地模型运行配置已刷新，请点击下方一键重试继续处理。',
    'SOURCE_CHANGED': '后台正在同步最新会话记录导致只读窗口刷新，请点击下方一键重试继续处理。',
    'SOURCE_READ_SNAPSHOT_CHANGED': '会话资料快照在读取期间有新消息写入，请点击下方一键重试继续处理。',
    'SOURCE_READ_DEADLINE': '历史对话或资料库读取耗时超出单次窗口上限，请点击下方一键重试继续处理。',
    'SOURCE_READ_BUDGET_EXHAUSTED': '本轮历史资料回溯读取配额已满，请点击下方一键重试或缩小范围。',
    'SOURCE_READ_BATCH_FALLBACK': '批量读取历史分片时发生短暂回退，请点击下方一键重试继续处理。',
    'SOURCE_READ_UNAVAILABLE': '目标会话只读资料源暂不可用，请稍后点击下方一键重试。',
    'SOURCE_VERSION_MISMATCH': '会话资料版本号已更新，请点击下方一键重试刷新读取。',
    'SOURCE_WINDOW_EXPIRED': '只读资料访问窗口已超时，请点击下方一键重试刷新。',
    'REMOTE_VERIFY_FAILED': '文件已发出但飞书远端完整性回读核验未通过，请点击下方一键重试补发。',
    'RETRY_WAIT': '系统正在等待短暂退避窗口后重试，您也可以直接点击下方一键重试。',
    'MODEL_CONNECTION_RESET': '本地模型推理通道发生短暂连接重置，请点击下方一键重试继续处理。',
    'MODEL_REMOTE_PROTOCOL_ERROR': '本地模型流式通道返回短暂协议中断，请点击下方一键重试继续处理。',
    'MODEL_CONNECT_ERROR': '本地模型推理通道连接中断，请稍候片刻点击下方一键重试。',
    'MODEL_EOF': '本地模型响应流提前结束，请点击下方一键重试继续处理。',
    'WORK_HOLD': '本轮处理因临时上下文或连接波动暂缓，请点击下方一键重试继续处理。',
    'TOOL_BINDING_DRIFT_OR_UNEXPANDED': '会话工具版本已随系统升级更新，请点击下方一键重试或直接重发消息继续。',
    'TOOL_BINDING_DRIFT': '会话工具版本已随系统升级更新，请点击下方一键重试或直接重发消息继续。',
    'NEXT_CALL_SELECTION_STALE': '当前会话修订号已自动刷新，请点击下方一键重试或直接重发消息继续。',
}

PROCESSING_STAGES = {
    'received': '已收到，正在处理。',
    'queued': '排队等待前序请求完成…',
    'queued_deep': '前序深度推理任务执行中，已保存阶段进展并排队等待续跑…',
    'queued_resume': '已保存阶段取证结果，正在排队等待继续处理…',
    'queued_background': '已收到，正在完成后台同步，马上为你处理…',
    'processing': '轮到你了，正在处理中。',
    'receiving_supplement': '正在接收新消息，等待当前推理完成后合并计算…',
    'superseded_by_supplement': '已收到补充消息，已转至下方新卡片合并处理。',
    'MERGED': '已合并至后续最新指令一并处理。',
    'merging_supplement': '前序推理上下文已保存，正在结合新消息综合计算…',
    'DONE_REACT_MEMO': '已记入近期备忘（已贴表情确认）。',
    'loading_l5_prefs': '正在加载您对模型的输出偏好与个人长期记忆…',
    'context_compiled': '上下文编译成功，正在准备模型…',
    'injecting_model': '上下文注入成功，正在思考中…',
    'escalating_deep': '当前问题涉及多源深度推理，已保留前序取证平滑切换至深度模型…',
    'waiting_model': '正在准备模型。',
    'dispatch_failed': '本次处理未能继续。',
    'model': '正在等待模型回答。',
    'retrieval': '正在检索资料。',
    'tool': '正在调用工具。',
    'organizing': '工具已返回，正在整理回答。',
    'DONE': '思考完成。',
    'delivery_unconfirmed': '回答已生成并落盘保存，但发送飞书时遇网络波动未获确认，请稍后重发消息获取。',
    'PAUSED': '等待补充或确认。',
    'SWITCH_CONFIRM': '检测到另一项工作，等待明确确认是否切换。',
    'STOPPED': '已停止。',
    'HOLD': '本次处理因临时异常未能完成，请重发消息重试。',
    'FAILED': '处理失败。',
    **{f'HOLD:{code}': msg for code, msg in HOLD_REASON_MESSAGES.items()},
}


_DYNAMIC_QUEUE_STAGE_TEMPLATES = {
    'queued': ('queued', '已收到，当前正在排队等待处理（前面还有 {ahead} 个请求）。'),
    'queued_deep': ('queued_deep', '前序深度推理任务正在占用算力，本步已保存第 1 步取证结果并排队等待续跑（前面还有 {ahead} 个请求）。'),
    'queued_resume': ('queued_resume', '已保存第 1 步取证结果，当前正在排队等待续跑（前面还有 {ahead} 个请求）。'),
}


def _format_dynamic_queued_stage(stage):
    if not isinstance(stage, str) or ':' not in stage:
        return None
    prefix, tail = stage.split(':', 1)
    spec = _DYNAMIC_QUEUE_STAGE_TEMPLATES.get(prefix)
    if spec is None:
        return None
    base_key, template = spec
    cleaned = tail.strip()
    if cleaned.isdigit() and int(cleaned) > 0:
        return template.format(ahead=int(cleaned))
    return PROCESSING_STAGES[base_key]


def format_processing_stage_text(stage, *, work=None):
    """Render any observed processing stage, including dynamic queue positions (`queued:<N>`)."""
    if stage == 'HOLD':
        reason = work.get('hold_reason') or work.get('error') if isinstance(work, dict) else None
        return format_hold_status_text(reason, work=work)
    if stage == 'dispatch_failed':
        reason = (
            (work.get('dispatch_error') or work.get('hold_reason') or work.get('error'))
            if isinstance(work, dict) else None
        )
        return format_hold_status_text(reason, work=work, default=PROCESSING_STAGES['dispatch_failed'])
    if isinstance(stage, str) and (stage == 'delivery_unconfirmed' or stage.startswith('delivery_unconfirmed:')):
        return PROCESSING_STAGES['delivery_unconfirmed']
    queued_text = _format_dynamic_queued_stage(stage)
    if queued_text is not None:
        return queued_text
    default_text = PROCESSING_STAGES[stage]
    if stage in ('tool', 'retrieval', 'organizing', 'model', 'DONE') and isinstance(work, dict) and '_live_tool_status_trace' in work:
        from xcsoa_runtime.workspace.live_status_card_trace import render_enriched_stage_text
        return render_enriched_stage_text(stage, work=work, default_text=default_text)
    return default_text


def format_hold_status_text(reason=None, work=None, *, default=None):
    """Map an observed HOLD/dispatch_failed reason into clear human-readable Chinese text."""
    candidates = []
    if isinstance(reason, str) and reason.strip():
        candidates.append(reason.strip())
    if isinstance(work, dict):
        for key in ('dispatch_error', 'hold_reason', 'error', 'wait_reason'):
            val = work.get(key)
            if isinstance(val, str) and val.strip():
                candidates.append(val.strip())
    for raw in candidates:
        if raw in HOLD_REASON_MESSAGES:
            return HOLD_REASON_MESSAGES[raw]
        tail = raw.rsplit(':', 1)[-1].strip()
        if tail in HOLD_REASON_MESSAGES:
            return HOLD_REASON_MESSAGES[tail]
        for code, message in HOLD_REASON_MESSAGES.items():
            if code in raw:
                return message
    return default if default is not None else PROCESSING_STAGES['HOLD']


def _display_answer(answer):
    """Format the captured visible Tutor reply; never render reasoning fields."""
    import json
    try:value=json.loads(answer)
    except (ValueError,TypeError):return answer
    if (type(value) is not dict or value.get('schema')!='STUDIO_TUTOR_REPLY_V1'
            or type(value.get('adjustment')) is not str or type(value.get('summary')) is not dict):return answer
    summary=value['summary']
    if not all(type(summary.get(k)) is str for k in ('learner_answer','observed_correctness','source_quote')):
        return answer
    return (value['adjustment']+'\n\n你的本次回答：'+summary['learner_answer']+
        '\n批改记录：'+summary['observed_correctness']+'\n教材依据：'+summary['source_quote'])


def project_runtime(runtime, work_id, expected_revision, audience_ref):
    """Current Runtime identity and original final proof, capture only.

    This does not relax the historical SyntheticScope entry point below.
    No source body, tool payload or reasoning stream is a progress message.
    """
    from xcsoa_runtime.workspace.runtime_assembly import RuntimeAssembly
    unavailable=CapturedCard('UNAVAILABLE','当前内容不可用。',audience_ref)
    if type(runtime) is not RuntimeAssembly:return unavailable
    c=runtime.controller
    try:
        with c.lock:
            ctx=runtime.current_context(work_id);runtime.sources.require(ctx,'READ')
            w=c.works.get(work_id)
            if (w is None or type(expected_revision) is not int or expected_revision<1
                    or w['revision']!=expected_revision or ctx.audience_ref!=audience_ref
                    or c.focus!=work_id or (c.tokens[work_id].is_set() and not
                        (getattr(c,'_assistant_live',False) and w['state'] in ('PAUSED','STOPPED')))):return unavailable
            snapshot=c.view(w)
            if snapshot['work_id']!=work_id or snapshot['revision']!=expected_revision:return unavailable
            if w['state']!='DONE':
                text=(format_hold_status_text(w.get('hold_reason') or w.get('error'), work=w)
                      if w['state']=='HOLD' else _STATUS_TEXT.get(w['state']))
                if text is None:return unavailable
                if w['state'] in ('NEW','READY'):text='思考中，正在读取和处理获授权资料。'
                if getattr(c,'_assistant_live',False) and w['state'] in ('NEW','READY'):
                    last=snapshot['decision_history'][-1] if snapshot['decision_history'] else {}
                    text={'discover':'已找到获授权的能力候选，继续选择工具。','describe':'已取得工具说明，继续处理。',
                        'read':'已收到工具返回，正在核对并整理回答。','intent':'已整理当前请求，继续处理。'}.get(last.get('kind'),'正在理解你的请求并选择下一步。')
                if w['state']=='PAUSED':
                    for decision in reversed(snapshot['decision_history']):
                        if decision.get('kind')!='clarify':continue
                        proof=c._decision_proof(w,decision)
                        if proof['revision']!=expected_revision or proof['input_digest']!=digest(w['inputs']):continue
                        runtime.sources.validate_dependencies(ctx,proof['dependencies'])
                        question=decision.get('question')
                        if type(question) is str and 0<len(question)<=4096:text=question
                        break
                return CapturedCard('STATE',text,audience_ref,work_id,expected_revision,w['state'])
            for decision in reversed(snapshot['decision_history']):
                if decision.get('kind')!='final':continue
                proof=c._decision_proof(w,decision)
                if proof['revision']!=expected_revision or proof['input_digest']!=digest(w['inputs']):continue
                runtime.sources.validate_dependencies(ctx,proof['dependencies'])
                if type(decision.get('answer')) is not str or len(decision['answer'])>16384:return unavailable
                dependencies=tuple(tuple(sorted(a.items())) for a in proof['dependencies'])
                return CapturedCard('RESULT',_display_answer(decision['answer']),audience_ref,work_id,expected_revision,'DONE',dependencies)
            return CapturedCard('SOURCE_UNAVAILABLE','结果来源当前不可用。',audience_ref,work_id,expected_revision,'DONE')
    except Exception:
        return unavailable


def capture_runtime_update(runtime,work_id,expected_revision,audience_ref,*,validation_failed=False):
    """Idempotent updates of one captured card; one final per current Revision.

    The existing Journal owns recovery/idempotence. This is no second work
    state machine and makes no platform call or delivery acknowledgement.
    """
    from dataclasses import asdict
    if type(validation_failed) is not bool:raise ValueError('STRICT_CAPTURE_FAILURE_FLAG_REQUIRED')
    c=runtime.controller
    with c.lock:
        card=project_runtime(runtime,work_id,expected_revision,audience_ref)
        if card.status in ('UNAVAILABLE','SOURCE_UNAVAILABLE'):return dict(status=card.status,external_send=False)
        if validation_failed:
            # Local presentation outcome only: never rewrite the original
            # Controller DONE/Observation or expose an exception/model payload.
            if card.work_state!='DONE':return dict(status='VALIDATION_FAILURE_REQUIRES_DONE',external_send=False)
            card=CapturedCard('VALIDATION_HOLD','处理已结束，但结果未通过核验，暂不发布。',
                audience_ref,work_id,expected_revision,'DONE',business_acceptance='HOLD')
        card_id=digest(dict(scope=list(runtime.scope.key),work_id=work_id,revision=expected_revision,audience=audience_ref))
        content=asdict(card);fingerprint=digest(content)
        prior=[r for r in c.journal.rows if r['kind']=='studio_card_capture' and r.get('card_id')==card_id]
        for row in prior:
            if row['content_sha256']==fingerprint:
                return dict(status='UNCHANGED',card_id=card_id,seq=row['seq'],card=content,external_send=False)
            if row['final']:
                return dict(status='FINAL_ALREADY_CAPTURED',card_id=card_id,seq=row['seq'],external_send=False)
        artifact=c.journal.artifact('studio_cards/'+card_id+'-'+str(len(prior)+1)+'.json',content)
        c.journal.event('studio_card_capture',card_id=card_id,work_id=work_id,revision=expected_revision,
            audience_ref=audience_ref,content_sha256=fingerprint,artifact=artifact,
            final=card.status in ('RESULT','VALIDATION_HOLD'),external_send=False,platform_ack='NOT_OBSERVED')
        return dict(status='CAPTURED',card_id=card_id,seq=c.journal.rows[-1]['seq'],card=content,external_send=False)


def project(controller, work_id, expected_revision, audience_ref, *, expected_scope=None, context=None):
    """Render only one explicitly bound work at its expected input Revision.

    Missing/unauthorized work identifiers share the same fixed unavailable card.
    A captured card is a snapshot; call project again before any later disclosure.
    A future sender must independently enforce the same freshness fence.
    """
    unavailable = CapturedCard('UNAVAILABLE', '当前内容不可用。', audience_ref)
    try:
        require_context(context, expected_scope, 'READ')
        if (type(expected_scope) is not SyntheticScope or expected_scope.controller is not controller
                or audience_ref != expected_scope.audience_ref
                or type(expected_revision) is not int or expected_revision < 1):
            return unavailable
        with controller.lock:
            require_context(context, expected_scope, 'READ')
            w = controller.works.get(work_id)
            if w is None or w['revision'] != expected_revision:
                return unavailable
            snapshot = controller.view(w)
            if snapshot['work_id'] != work_id or snapshot['revision'] != expected_revision:
                return unavailable
            state = w['state']
            if state != 'DONE':
                text = _STATUS_TEXT.get(state)
                if text is None:
                    return unavailable
                return CapturedCard('STATE', text, audience_ref, work_id, expected_revision, state)
            # view filters revoked historical decisions. A valid current final
            # still needs its exact input/provenance proof, not w.result.answer.
            for decision in reversed(snapshot['decision_history']):
                if decision.get('kind') != 'final':
                    continue
                proof = controller._decision_proof(w, decision)
                if proof['revision'] != expected_revision or proof['input_digest'] != digest(w['inputs']):
                    continue
                controller.sources.validate_dependencies(context, proof['dependencies'])
                if type(decision.get('answer')) is not str or len(decision['answer']) > 16384:
                    return unavailable
                dependencies = tuple(tuple(sorted(anchor.items())) for anchor in proof['dependencies'])
                return CapturedCard('RESULT', decision['answer'], audience_ref, work_id,
                                    expected_revision, state, dependencies)
            return CapturedCard('SOURCE_UNAVAILABLE', '结果来源当前不可用。', audience_ref,
                                work_id, expected_revision, state)
    except Exception:
        return unavailable
