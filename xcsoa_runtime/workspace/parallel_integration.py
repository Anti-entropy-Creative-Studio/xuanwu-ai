"""R02-only synthetic ingress assembly. No service, new ACL or delivery engine."""
import json, uuid
from xcsoa_runtime.auth import AuthContext, Verdict
from xcsoa_runtime.workspace.storage import digest

CALLBACKS={'pause','resume','stop','select_work','confirm_switch','feedback'}

def scope_key(ctx):
    b=ctx.binding
    return (b.provider,b.binding_id,b.tenant_id,b.app_id,b.version,ctx.principal_id,
            ctx.member_id,ctx.conversation_ref,ctx.chat_type,ctx.audience_ref)

def require_context(c,ctx,operation='INGEST'):
    if getattr(c,'_runtime',None) is not None:
        return c._runtime.require_context(ctx,operation)
    if type(ctx) is not AuthContext or c._integration_scope is None:
        raise ValueError('TRUSTED_CONTEXT_REQUIRED')
    if scope_key(ctx)!=c._integration_scope:
        raise ValueError('CONTROLLER_SCOPE_MISMATCH')
    from xcsoa_runtime.workspace.workspace_events import require_context as require_event_context
    from xcsoa_runtime.workspace.workspace_events import SyntheticScope
    require_event_context(ctx,SyntheticScope.for_controller(c),operation)
    return ctx

def configure_controller(c,ingest_port):
    """Bind only this existing fixture's exact synthetic scope, never a real event."""
    if not callable(ingest_port):raise ValueError('INGEST_PORT_REQUIRED')
    if not getattr(c.provider,'synthetic_only',False):
        raise ValueError('LOCAL_MODEL_NOT_AUTHORIZED')
    ctx=c.sources.context()
    if ctx.binding.provider!='SYNTHETIC':raise ValueError('SYNTHETIC_ONLY')
    if c._integration_scope is not None:raise ValueError('ALREADY_BOUND')
    if c.works:raise ValueError('UNBOUND_EXISTING_WORKS')
    c._integration_scope=scope_key(ctx);c._ingest_port=ingest_port;c._shared_budget=True
    require_context(c,ctx)
    from xcsoa_runtime.workspace.protocols import DecisionProtocol
    c.protocol=DecisionProtocol('WP3-C0');c.protocol.usage=c.usage
    return c

def make_integrated(root,provider,alias_seed=0):
    from xcsoa_runtime.workspace.storage import Journal
    from xcsoa_runtime.workspace.storage import FixtureSources
    from xcsoa_runtime.evidence.l1.l1_chat_shards import ChatShardStore
    from xcsoa_runtime.workspace.capabilities import CapabilityDirectory
    from xcsoa_runtime.workspace.capabilities import ReadExecutor
    from xcsoa_runtime.workspace.controller import Controller
    stores=[]
    def factory(*args,**kwargs):
        store=ChatShardStore(*args,**kwargs);stores.append(store);return store
    j=Journal(root);s=FixtureSources(j,shard_store_factory=factory)
    try:
        d=CapabilityDirectory(s,alias_seed)
        c=Controller(s,d,ReadExecutor(s,d,j),provider,j)
        if len(stores)!=1:raise ValueError('ONE_SOURCE_STORE_REQUIRED')
        return configure_controller(c,s.ingest_authenticated)
    except Exception:
        s.close();raise

def issue_callback(c,work_id,expected_revision,audience_ref,action,confirm=None):
    with c.lock:
        w=c.works[work_id]
        require_context(c,c._external_contexts.get(work_id),'READ')
        if (w['revision']!=expected_revision or audience_ref!=c._integration_scope[-1]
                or action not in CALLBACKS):
            raise ValueError('CALLBACK_SCOPE_MISMATCH')
        if w.get('error')=='HANDLING_UNKNOWN' and action not in ('stop','select_work'):
            raise ValueError('RECONCILIATION_REQUIRED')
        if action=='confirm_switch' and (w['state']!='SWITCH_CONFIRM' or type(confirm) is not bool):
            raise ValueError('NO_SWITCH_PENDING')
        nonce=uuid.uuid4().hex
        c._callback_nonces[nonce]=(work_id,expected_revision,audience_ref,action,confirm)
        return nonce

def receipt(status,raw_status='NOT_ATTEMPTED',handling_status='NOT_ATTEMPTED',w=None,**extra):
    return dict(status=status,raw_status=raw_status,handling_status=handling_status,
        work_id=w['id'] if w else None,input_revision=w['revision'] if w else None,
        checkpoint_ref=None,journal_ref=None)

def _signed_dto(c,ctx,identity,kwargs):
    e=ctx.envelope
    expected=dict(binding_id=e.binding.binding_id,event_id=e.event_id,
                  message_id=e.message.message_id,payload_hash=e.payload_hash)
    if type(identity) is not dict or identity!=expected:raise ValueError('EVENT_IDENTITY_MISMATCH')
    # The same C mapper consumes authenticated bytes. Mapping alone grants nothing.
    from xcsoa_runtime.workspace.workspace_events import _mapped_envelope
    if e.message.raw_content_type!='ws0.workspace-event.fixture.v1':
        raise ValueError('EXACT_SYNTHETIC_EVENT_REQUIRED')
    dto=_mapped_envelope(e)
    for name,parameter in [('kind','action'),('text','text'),('artifact_ref','artifact_ref'),
        ('target_work_id','target_work_id'),('expected_input_revision','expected_input_revision'),
        ('audience_ref','audience_ref'),('nonce','callback_nonce'),('confirm','confirm')]:
        if getattr(dto,name)!=kwargs[parameter]:raise ValueError('SIGNED_EVENT_ARGUMENT_MISMATCH')
    return dto

def submit_authenticated(c,*,ctx,event_identity,text,artifact_ref=None,target_work_id=None,
        expected_input_revision=None,action='message',audience_ref=None,callback_nonce=None,confirm=None):
    """Exactly one authorized raw ingest, then the original Controller writer."""
    with c.lock:
        kwargs=dict(text=text,artifact_ref=artifact_ref,target_work_id=target_work_id,
            expected_input_revision=expected_input_revision,action=action,audience_ref=audience_ref,
            callback_nonce=callback_nonce,confirm=confirm)
        raw_attempted=False
        try:
            require_context(c,ctx);require_context(c,ctx,'READ')
            _signed_dto(c,ctx,event_identity,kwargs)
            if audience_ref!=ctx.audience_ref:raise ValueError('AUDIENCE_MISMATCH')
            event_key=digest([c._integration_scope,event_identity['event_id']])
            prior=[r for r in c.journal.rows if r['kind']=='ingress_handled' and r['event_key']==event_key]
            if prior:
                row=prior[-1]
                if row['payload_hash']!=event_identity['payload_hash']:raise ValueError('EVENT_PAYLOAD_CONFLICT')
                w=c.works.get(row['work_id'])
                out=receipt('DUPLICATE','DUPLICATE','DUPLICATE',w)
                out['input_revision']=row['revision'];out['checkpoint_ref']=row['checkpoint_ref']
                out['journal_ref']=dict(seq=row['seq']);return out
            w=c.works.get(target_work_id) if target_work_id else None
            if action!='message' and (w is None or type(expected_input_revision) is not int
                    or w['revision']!=expected_input_revision):
                raise ValueError('STALE_OR_UNKNOWN_WORK')
            if action=='message' and (target_work_id is not None or expected_input_revision is not None):
                raise ValueError('EXPLICIT_SUPPLEMENT_REQUIRED')
            if w and w.get('authenticated_scope')!=digest(c._integration_scope):
                raise ValueError('WORK_SCOPE_MISMATCH')
            if action in CALLBACKS:
                expected=(target_work_id,expected_input_revision,audience_ref,action,confirm)
                if not callback_nonce or c._callback_nonces.get(callback_nonce)!=expected:
                    raise ValueError('CALLBACK_NOT_CURRENT')
                if audience_ref!=ctx.audience_ref:raise ValueError('AUDIENCE_MISMATCH')
                if action not in ('select_work',) and c.focus!=target_work_id:
                    raise ValueError('WORK_NOT_FOCUSED')
                if action=='confirm_switch' and (w['state']!='SWITCH_CONFIRM' or type(confirm) is not bool):
                    raise ValueError('NO_SWITCH_PENDING')
                if action=='feedback' and text not in ('解决了','没解决','找错了'):
                    raise ValueError('FEEDBACK_INVALID')
            if action not in CALLBACKS|{'message','supplement'}:raise ValueError('ACTION_UNAVAILABLE')
            if w and w.get('error')=='HANDLING_UNKNOWN' and action not in ('stop','select_work'):raise ValueError('RECONCILIATION_REQUIRED')
            if action=='message' and text.strip() in ('继续','发完了') and c.focus in c.works and c.works[c.focus].get('error')=='HANDLING_UNKNOWN':raise ValueError('RECONCILIATION_REQUIRED')
            if action=='message' and text.strip() in ('继续','发完了') and c.focus in c.works and c.works[c.focus]['state']=='SWITCH_CONFIRM':
                raise ValueError('SWITCH_REQUIRES_EXPLICIT_CONFIRMATION')
            if action=='resume' and w['state']=='SWITCH_CONFIRM':raise ValueError('SWITCH_REQUIRES_EXPLICIT_CONFIRMATION')
            if artifact_ref is not None:
                if artifact_ref not in c.sources.artifacts:raise ValueError('ARTIFACT_UNAVAILABLE')
                c.sources.admit(ctx,c.sources.artifacts[artifact_ref]['source'],'metadata')
            payload=dict(source_ref='chat-current',message_id=ctx.envelope.message.message_id,
                chat_id=ctx.conversation_ref,sender=ctx.member_id,content=text,artifact_ref=artifact_ref,
                source_revision=1,event_time_ms=ctx.envelope.message.create_time,deleted=False,
                representation='SDK_NORMALIZED')
            raw_attempted=True
            raw=c._ingest_port(ctx,(ctx.binding.binding_id,event_identity['event_id']),payload)
            raw_status=raw['ingest_status'];normalization_status=raw['normalization_status']
        except Exception as exc:
            if raw_attempted:
                w=c._hold_ingress(target_work_id)
                return receipt('HANDLING_UNKNOWN','UNKNOWN','UNKNOWN',w)
            return receipt('REJECTED')
        if raw_status=='DUPLICATE':
            w=c._hold_ingress(target_work_id)
            return receipt('HANDLING_UNKNOWN','DUPLICATE','UNKNOWN',w)
        if raw_status!='STORED' or normalization_status!='APPLIED':
            w=c._hold_ingress(target_work_id)
            return receipt('HANDLING_UNKNOWN','STORED' if raw_status=='STORED' else 'UNKNOWN','UNKNOWN',w)
        try:
            c.journal.event('ingress_received',event_key=event_key,payload_hash=event_identity['payload_hash'],
                message_ref=raw['message_ref'],raw_ref=raw['raw_ref'],action=action)
            if action in CALLBACKS:c._callback_nonces.pop(callback_nonce)
            if action in ('message','supplement'):
                w=c._accept_input(text,artifact_ref,raw['message_ref'],target_work_id)
            elif action in ('pause','resume','stop'):
                if c.focus!=target_work_id:raise ValueError('WORK_NOT_FOCUSED')
                w=c._accept_input({'pause':'⏳','resume':'继续','stop':'停止'}[action],None,raw['message_ref'])
            elif action=='select_work':
                c.select_work(target_work_id);w=c.works[target_work_id]
            elif action=='confirm_switch':
                c.confirm_switch(confirm);w=c.works[target_work_id]
            else:
                c.feedback(text);w=c.works[target_work_id]
            if w is None:raise ValueError('NO_ACTIVE_WORK')
            for input_row in w['inputs']:
                if input_row['message_ref']==raw['message_ref']:
                    input_row['input_sha256']=digest(input_row['text'])
                    input_row['message_revision']=1
                    input_row['source_version_at_ingest']=raw['source_version']
            w['authenticated_scope']=digest(c._integration_scope)
            c._external_contexts[w['id']]=ctx
            checkpoint=c.journal.checkpoint(w)
            row=c.journal.event('ingress_handled',event_key=event_key,payload_hash=event_identity['payload_hash'],
                work_id=w['id'],revision=w['revision'],message_ref=raw['message_ref'],checkpoint_ref=checkpoint)
            out=receipt('HANDLED','STORED','HANDLED',w);out['checkpoint_ref']=checkpoint
            out['journal_ref']=dict(seq=row['seq']);return out
        except Exception as exc:
            held=c._hold_ingress(target_work_id)
            try:c.journal.event('ingress_handling_unknown',event_key=event_key,reason=type(exc).__name__)
            except Exception:pass
            return receipt('HANDLING_UNKNOWN','STORED','UNKNOWN',held)
