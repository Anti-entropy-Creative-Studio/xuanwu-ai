"""Bounded in-process SDK -> original P4/Workspace -> current-chat READ driver.

Construct/run/pump/close on ONE owner thread. Register sdk_callback only with
an authenticated host SDK session; it reads metadata and enqueues object refs,
never content or SQLite. The owner alone invokes the original SDK adapter,
authority, RuntimeAssembly and Controller. No SDK client/service/model default,
production DB opener, SEND, Outbox or new persistent task/permission truth.
"""
from collections import Counter, deque
from dataclasses import dataclass
from pathlib import Path
import copy, hashlib, json, threading, time, uuid
from xcsoa_runtime.auth import identifier, utc_ms
from xcsoa_runtime.channels.feishu.feishu_sdk_capture import FeishuSDKCaptureAdapter
from xcsoa_runtime.workspace.runtime_assembly import RuntimeAssembly
from xcsoa_runtime.workspace.runtime_registry import RuntimeDirectory
from xcsoa_runtime.workspace.runtime_registry import RuntimeReadExecutor
from xcsoa_runtime.workspace.storage import digest
from xcsoa_runtime.tessera.tessera_wire import qualify_observation


@dataclass(frozen=True)
class CaptureScope:
    app_id: str
    owner_open_id: str
    tenant_id: str
    chat_id: str
    confirmation_ref: str
    def __post_init__(self):
        if not all(identifier(x) for x in (self.app_id,self.owner_open_id,self.tenant_id,self.chat_id)) or not self.confirmation_ref:
            raise ValueError('EXACT_HOST_CAPTURE_SCOPE_REQUIRED')


@dataclass(frozen=True)
class DriverLimits:
    window_seconds: int = 600
    max_messages: int = 3
    max_queue: int = 3
    max_model_calls: int = 8
    schema_feedback: bool = False
    def __post_init__(self):
        for value,maximum in [(self.window_seconds,600),(self.max_messages,3),(self.max_queue,3),(self.max_model_calls,8)]:
            if type(value) is not int or not 1<=value<=maximum:raise ValueError('BOUNDED_DRIVER_LIMIT_REQUIRED')
        if type(self.schema_feedback) is not bool:raise ValueError('SCHEMA_FEEDBACK_BOOL_REQUIRED')


@dataclass(frozen=True)
class ContinuousDriverLimits:
    """Separate Root-GO opt-in; the bounded qualification defaults stay intact.

    These are one process/lease totals, never reset at midnight or after input.
    Native calls and seconds additionally remain in the original RunBudget.
    """
    window_seconds: int = 86400
    max_messages: int = 64
    max_queue: int = 3
    max_model_calls: int = 8
    schema_feedback: bool = True
    def __post_init__(self):
        for value,maximum in [(self.window_seconds,86400),(self.max_messages,64),
                (self.max_queue,3),(self.max_model_calls,8)]:
            if type(value) is not int or not 1<=value<=maximum:
                raise ValueError('BOUNDED_CONTINUOUS_DRIVER_LIMIT_REQUIRED')
        if self.schema_feedback is not True:raise ValueError('ONLINE_SCHEMA_FEEDBACK_REQUIRED')


@dataclass(frozen=True)
class ReadRuntimeOptions:
    """Host-bound Tutor wiring, never inferred from an inbound message body.

    A lesson locator grants no access. Original Authority/Source owners still
    admit each actual read. No State store, sender or alternate Registry.
    """
    lessons: tuple
    context_fusion: object
    mode: str = 'tutor'
    expected_tool_keys: tuple = ()

    def __post_init__(self):
        from xcsoa_runtime.business.teaching.p4_runtime_harness import LessonBinding
        from xcsoa_runtime.business.teaching.p4_runtime_harness import TesseraOptions
        if (self.mode not in ('tutor','chat_read') or type(self.lessons) is not tuple
                or (self.mode=='tutor' and not self.lessons) or (self.mode=='chat_read' and self.lessons)
                or any(type(x) is not LessonBinding for x in self.lessons)
                or len({x.lesson_ref for x in self.lessons})!=len(self.lessons)
                or len({x.material_ref for x in self.lessons})!=len(self.lessons)
                or (self.mode=='tutor' and type(self.context_fusion) is not TesseraOptions)
                or (self.context_fusion is not None and type(self.context_fusion) is not TesseraOptions)
                or type(self.expected_tool_keys) is not tuple or len(self.expected_tool_keys)>128
                or any(type(x) is not str or not x or len(x)>128 for x in self.expected_tool_keys)
                or len(set(self.expected_tool_keys))!=len(self.expected_tool_keys)):
            raise ValueError('EXPLICIT_HOST_BOUND_TUTOR_RUNTIME_REQUIRED')

    @property
    def tool_keys(self):
        if self.expected_tool_keys:return frozenset(self.expected_tool_keys)
        if self.mode=='chat_read':return frozenset(('chat.search','chat.read_message'))
        return frozenset(('chat.search','chat.read_message','artifacts.read_text',
            'python.inspect_ast','tutor.read_context','tutor.read_feedback'))


@dataclass(frozen=True)
class Submission:
    action: str = 'message'
    target_work_id: str|None = None
    expected_input_revision: int|None = None
    callback_nonce: str|None = None
    confirm: bool|None = None


def explicit_supplement(envelope,runtime):
    """Only explicit 补充:/补充： chooses the existing focus, never all chat input."""
    if envelope.message.content_text.lstrip().startswith(('补充:','补充：')):
        work=runtime.controller.works.get(runtime.controller.focus)
        if work is None:raise ValueError('SUPPLEMENT_WITHOUT_CURRENT_WORK')
        return Submission('supplement',work['id'],work['revision'])
    return Submission()


def assistant_input_route(envelope,runtime):
    """Exact human commands bind the original current callback, never model text."""
    text=envelope.message.content_text.strip();c=runtime.controller;work=c.works.get(c.focus)
    choices={'/switch yes':True,'确认切换':True,'/switch no':False,'不切换':False}
    if text in choices and work is not None and work['state']=='SWITCH_CONFIRM':
        ctx=runtime.authority.begin(envelope,runtime.adapter)
        runtime.require_context(ctx,'READ')
        nonce=c.issue_callback(work['id'],work['revision'],ctx.audience_ref,'confirm_switch',choices[text])
        return Submission('confirm_switch',work['id'],work['revision'],nonce,choices[text])
    return explicit_supplement(envelope,runtime)


def _root_builder(*args,**kwargs):
    # Root owns this shared builder. No fixture lessons or second Registry.
    from xcsoa_runtime.business.teaching.p4_runtime_harness import build_runtime
    return build_runtime(*args,**kwargs)


class P6FeishuReadDriver:
    def __init__(self,root,*,scope,clock,provider,authority_factory,
                 limits=None,runtime_factory=None,input_route=explicit_supplement,
                 owner_cleanup=None,monotonic=time.monotonic,runtime_options=None,event_callback=None,on_handled=None,reply_binding=False,assistant_live=False,control_route=None):
        if type(scope) is not CaptureScope or not callable(authority_factory) or not callable(input_route):
            raise ValueError('HOST_SCOPE_AND_ORIGINAL_OWNER_FACTORIES_REQUIRED')
        if not callable(getattr(provider,'generate',None)):raise ValueError('HOST_PROVIDER_REQUIRED')
        if runtime_options is not None and type(runtime_options) is not ReadRuntimeOptions:
            raise ValueError('EXPLICIT_READ_RUNTIME_OPTIONS_REQUIRED')
        if event_callback is not None and not callable(event_callback):raise ValueError('EVENT_CALLBACK_REQUIRED')
        if on_handled is not None and not callable(on_handled):raise ValueError('HOST_HANDLED_CALLBACK_REQUIRED')
        if control_route is not None and not callable(control_route):raise ValueError('TRUSTED_CONTROL_ROUTE_REQUIRED')
        self._control_route=control_route;self._control_receipts=[]
        self._on_handled=on_handled
        self._event_callback=event_callback;self._event_cursor=0
        self._runtime_options=runtime_options
        if type(assistant_live) is not bool:raise ValueError('EXPLICIT_ASSISTANT_LIVE_REQUIRED')
        self.assistant_live=assistant_live
        self.owner_thread=threading.get_ident();self.root=Path(root);self.scope=scope
        self.clock=clock;self.provider=provider;self.limits=limits or DriverLimits()
        if type(self.limits) not in (DriverLimits,ContinuousDriverLimits):raise ValueError('EXACT_DRIVER_LIMITS_REQUIRED')
        self._mono=monotonic;self._last_tick=self._mono();self.deadline=self._last_tick+self.limits.window_seconds
        self.expires_at_ms=utc_ms(clock)+self.limits.window_seconds*1000
        self._runtime_factory=runtime_factory or _root_builder;self._route=input_route
        self._cleanup=owner_cleanup;self.runtime=None;self.ports=None
        self._lock=threading.RLock();self._queue=deque();self._wake=threading.Event();self._stop=threading.Event()
        self._active_token=None;self._epoch=0;self._queued_total=0
        # Cache controls cancellation only. Original journal/L1 decides duplicates.
        self._handled_ids=set();self._counts=Counter();self._rejects=Counter();self._errors=Counter()
        self._receipts=[];self._captures=[];self._hold=None;self._closed=False;self._work_view=None;self._paused=False
        self._identity_diagnostics=Counter()
        # Root's original adapter must explicitly support the separate opt-in.
        # No local bypass, counter reset or alternate envelope issuer.
        adapter_options=({'max_events':self.limits.max_messages}
            if type(self.limits) is ContinuousDriverLimits else {})
        if type(reply_binding) is not bool:raise ValueError("EXPLICIT_REPLY_BINDING_FLAG_REQUIRED")
        if reply_binding:adapter_options["reply_binding"]=True
        self.adapter=FeishuSDKCaptureAdapter(app_id=scope.app_id,owner_open_id=scope.owner_open_id,
            confirmation_ref=scope.confirmation_ref,clock=clock,expires_at_ms=self.expires_at_ms,
            authority_factory=self._authority_factory(authority_factory),on_envelope=self._on_envelope,**adapter_options)
        self._receive=self.adapter.callback();self._adapter_view=self.adapter.diagnostics()

    def _owner(self):
        if threading.get_ident()!=self.owner_thread:raise RuntimeError('DRIVER_OWNER_THREAD_REQUIRED')
    def _authority_factory(self,factory):
        def create(binding,adapter):
            self._owner()
            return factory(binding,adapter) # host opens/borrows Governance here on owner
        return create
    def _error(self,stage,exc):
        name=type(exc).__name__
        if not name.isascii() or not name.isidentifier() or len(name)>64:name='Exception'
        self._errors[stage+':'+name]+=1
    def _reject(self,code):self._rejects[code]+=1

    def _metadata_fingerprint(self,data):
        h=data.header;s=data.event.sender;m=data.event.message
        return digest([h.app_id,h.tenant_key,h.event_id,s.sender_id.open_id,s.sender_type,s.tenant_key,
            m.chat_id,m.chat_type,m.message_id,m.create_time,m.message_type,
            *[getattr(m,k,None) for k in ('thread_id','root_id','parent_id')]])

    def sdk_callback(self,data):
        """Authenticated SDK host closure only. Never logs/parses m.content."""
        with self._lock:self._counts['sdk_callbacks']+=1
        try:
            now=utc_ms(self.clock);h=data.header;s=data.event.sender;m=data.event.message
            if (h.app_id!=self.scope.app_id or s.sender_id.open_id!=self.scope.owner_open_id
                    or s.sender_type!='user'):
                with self._lock:
                    self._reject('APP_OR_OWNER')
                    if h.app_id!=self.scope.app_id:self._identity_diagnostics['APP_MISMATCH']+=1
                    if s.sender_id.open_id!=self.scope.owner_open_id:self._identity_diagnostics['UNAUTHORIZED_SENDER']+=1
                    if s.sender_type!='user':self._identity_diagnostics['NON_USER_SENDER']+=1
                return
            if (h.tenant_key!=self.scope.tenant_id or s.tenant_key!=h.tenant_key
                    or m.chat_type!='p2p' or m.chat_id!=self.scope.chat_id):
                with self._lock:self._reject('TENANT_OR_CHAT')
                return
            if not identifier(h.event_id) or not identifier(m.message_id):
                with self._lock:self._reject('EVENT_ID')
                return
            if abs(now-int(m.create_time))>300000 or m.message_type!='text' or any(getattr(m,k,None) for k in ('thread_id','root_id','parent_id')):
                with self._lock:self._reject('STALE_OR_UNSUPPORTED')
                return
            with self._lock:
                if self._stop.is_set() or self._closed or now>=self.expires_at_ms:
                    self._reject('STOPPED_OR_EXPIRED');return
                if self._paused:self._reject('PAUSED');return
                if self._queued_total>=self.limits.max_messages:self._reject('MESSAGE_LIMIT');return
                if len(self._queue)>=self.limits.max_queue:self._reject('QUEUE_FULL');return
                self._queue.append((data,self._metadata_fingerprint(data)));self._queued_total+=1;self._counts['enqueued']+=1
                if h.event_id not in self._handled_ids:
                    self._epoch+=1
                    if self._active_token is not None:self._active_token.set()
                self._wake.set()
        except Exception as exc:
            with self._lock:self._error('SDK_METADATA',exc)

    def bind_control_route(self,route):
        """Explicit trusted host installation; never callable from model tools."""
        self._owner()
        if (not callable(route) or self._control_route is not None or self._queue
                or self._active_token is not None or self._closed):
            raise ValueError('SINGLE_IDLE_HOST_CONTROL_ROUTE_REQUIRED')
        self._control_route=route

    def _on_envelope(self,envelope,authority,normalized):
        self._owner();ctx=authority.begin(envelope,self.adapter)
        if self._control_route is not None:
            # Linearize the bounded control/commit with SDK metadata admission;
            # this lock is never held across a model call by this seam.
            with self._lock:
                control=self._control_route(envelope,self.runtime,self.ports)
            if control is not None:
                if (type(control) is not dict or control.get('kind')!='ARCHIVE_CONTROL'
                        or control.get('status') not in ('APPROVED','REVOKED','COMMITTED','HOLD','REJECTED')):
                    raise ValueError('HOST_CONTROL_RECEIPT_REQUIRED')
                metadata=dict(event_id=envelope.event_id,message_ref=envelope.message.message_id,
                    normalized_sha256=envelope.payload_hash,receipt=copy.deepcopy(control))
                with self._lock:
                    self._control_receipts.append(metadata);self._handled_ids.add(envelope.event_id)
                if self.runtime is not None:
                    self.runtime.controller.journal.event('p6_control_receipt',**metadata)
                self._refresh();return
        if self.runtime is None:
            options=self._runtime_options
            arguments=dict(authority=authority,adapter=self.adapter,initial_context=ctx,
                provider=self.provider,lessons=() if options is None else options.lessons,
                state_store=None,mode='chat_read' if options is None else options.mode,
                schema_feedback=self.limits.schema_feedback)
            if options is not None:arguments['context_fusion']=options.context_fusion
            runtime,ports=self._runtime_factory(self.root,**arguments)
            if (type(runtime) is not RuntimeAssembly or type(runtime.controller.directory) is not RuntimeDirectory
                    or type(runtime.controller.executor) is not RuntimeReadExecutor):
                raise ValueError('ORIGINAL_RUNTIME_REGISTRY_REQUIRED')
            keys={row.tool_key for row in runtime.controller.directory.registry.records()}
            expected=({'chat.search','chat.read_message'} if options is None else options.tool_keys)
            if keys!=expected:
                runtime.close();raise ValueError('EXACT_HOST_READ_TOOL_SET_REQUIRED' if options is not None else 'CURRENT_CHAT_TWO_READ_TOOLS_REQUIRED')
            self.runtime=runtime;self.ports=ports
            runtime._p6_read_owner=self
            if hasattr(self.provider,'usage'):self.provider.usage=runtime.controller.current_usage if self.assistant_live else runtime.controller.usage
        directive=self._route(envelope,self.runtime)
        if type(directive) is not Submission:raise ValueError('HOST_SUBMISSION_REQUIRED')
        extra=dict(callback_nonce=directive.callback_nonce,confirm=directive.confirm) if directive.callback_nonce is not None else {}
        receipt=self.runtime.submit(envelope,target_work_id=directive.target_work_id,
            expected_input_revision=directive.expected_input_revision,action=directive.action,**extra)
        metadata=dict(event_id=envelope.event_id,message_ref=envelope.message.message_id,
            tenant_id=envelope.binding.tenant_id,app_id=envelope.binding.app_id,chat_id=envelope.chat_id,
            sender_id=envelope.sender_id,hash_domain=envelope.message.payload_hash_domain,
            normalized_sha256=envelope.payload_hash,receipt=receipt)
        with self._lock:
            self._receipts.append(metadata)
            if receipt['status'] in ('HANDLED','DUPLICATE'):self._handled_ids.add(envelope.event_id)
            if receipt['status']=='HANDLED':self._hold=None
            elif receipt['status'] not in ('DUPLICATE','ARCHIVED_ONLY'):self._hold=receipt['status']
        self.runtime.controller.journal.event('p6_handling_receipt',**metadata)
        if receipt['status']=='HANDLED' and self._on_handled is not None:
            try:self._on_handled(self.runtime,self.ports,copy.deepcopy(receipt))
            except Exception as exc:
                with self._lock:self._error('HOST_PUBLICATION',exc);self._hold='HOST_PUBLICATION_HOLD'
                self.runtime.controller.journal.event('p6_publication_withheld',
                    work_id=receipt.get('work_id'),error_class=type(exc).__name__)
        self._refresh();self._emit_events()

    def process_pending(self):
        self._owner();processed=0
        while True:
            with self._lock:
                if not self._queue or self._stop.is_set() or self._paused:break
                data,fingerprint=self._queue.popleft()
            try:
                if self._metadata_fingerprint(data)!=fingerprint:raise ValueError('QUEUED_METADATA_CHANGED')
            except Exception as exc:
                with self._lock:
                    self._error('QUEUED_METADATA',exc);self._reject('QUEUED_METADATA_CHANGED');self._hold='QUEUED_METADATA_CHANGED'
                processed+=1;continue
            before=self.adapter.diagnostics()['ignored']
            self._receive(data);processed+=1
            with self._lock:
                self._adapter_view=self.adapter.diagnostics()
                if self._adapter_view['ignored']>before:
                    self._hold='ORIGINAL_ADAPTER_REJECTED_OR_FAILED'
        self._refresh();return processed

    def _refresh(self):
        self._owner();view=None
        if self.runtime is not None:
            c=self.runtime.controller;w=c.works.get(c.focus)
            if w:view=dict(work_id=w['id'],revision=w['revision'],state=w['state'],model_calls=w['model_calls'],
                tool_calls=w['tool_calls'],latest_message_ref=w['inputs'][-1]['message_ref'])
        with self._lock:self._work_view=view

    def advance(self):
        """At most ONE original Controller step. Drain input between model calls."""
        self._owner()
        if self.runtime is None or self._stop.is_set() or self._paused:return None
        c=self.runtime.controller;w=c.works.get(c.focus)
        if w is None:return None
        if self.assistant_live:
            now=self._mono();elapsed=max(0,now-self._last_tick);self._last_tick=now
            if w['state']=='WINDOW' and not self._queue:c.tick(elapsed)
        with self._lock:
            if self._queue or self._hold:return None
            if w['state']=='DONE':
                capture=self.capture_current(w['id'],w['revision']);self._emit_events();return capture
            if w['state'] not in ('NEW','READY') or w.get('input_pending'):return None
            if c.tokens[w['id']].is_set():self._hold='CANCELLED_WAITING_AUTHORIZED_INPUT';return None
            if (c.current_usage() if self.assistant_live else c.usage())['models']>=self.limits.max_model_calls:
                self._hold='DRIVER_MODEL_BUDGET';return None
            if self._mono()>=self.deadline:
                self.request_stop();return None
            self._active_token=c.tokens[w['id']];epoch=self._epoch
        try:c.step(w['id'])
        finally:
            with self._lock:self._active_token=None
        self._refresh();self._emit_events()
        with self._lock:
            if epoch!=self._epoch or self._queue or self._stop.is_set():return None
        current=c.works.get(c.focus)
        if current and current['state']=='DONE':
            capture=self.capture_current(current['id'],current['revision']);self._emit_events();return capture
        return None

    def finish_episode(self,work_id,*,expected_revision,outcome,reason_ref,owner_receipt,
                       gaps=(),external_unknown_refs=()):
        """Opt-in trusted Host close, independent of local capture qualification."""
        self._owner()
        with self._lock:
            if self.runtime is None:raise ValueError('RUNTIME_REQUIRED')
            if self._queue or self._active_token is not None:raise ValueError('PENDING_INPUT_OR_CALL_HOLD')
            result=self.runtime.finish_episode(work_id,expected_revision=expected_revision,
                outcome=outcome,reason_ref=reason_ref,owner_receipt=owner_receipt,
                gaps=gaps,external_unknown_refs=external_unknown_refs)
        self._refresh();self._emit_events()
        return result

    def _emit_events(self):
        """Detached original Journal metadata for Root's one-card projection."""
        if self._event_callback is None or self.runtime is None:return
        self._owner();c=self.runtime.controller
        rows=[r for r in c.journal.rows if r['seq']>self._event_cursor]
        if not rows:return
        allowed=('seq','kind','work_id','revision','call_id','tool_ref','state','status')
        payload=dict(events=[{k:r[k] for k in allowed if k in r} for r in rows],
            current=copy.deepcopy(self._work_view),external_send=False)
        self._event_callback(payload)
        self._event_cursor=rows[-1]['seq']

    def _artifact(self,ref):
        root=self.runtime.controller.journal.root;name=ref['ref'];p=Path(name)
        if p.is_absolute() or '..' in p.parts:raise ValueError('ARTIFACT_PATH')
        path=root/p
        if path.is_symlink():raise ValueError('ARTIFACT_PATH')
        data=path.read_bytes()
        if hashlib.sha256(data).hexdigest()!=ref['sha256']:raise ValueError('ARTIFACT_HASH')
        return json.loads(data)

    def _read_chain(self,work,ctx):
        c=self.runtime.controller
        current=[e['proof'] for e in c.journal._rows if e['kind']=='p6_adopted_final_candidate'
                 and e['proof'].get('work_id')==work['id'] and e['proof'].get('revision')==work['revision']]
        if not current:
            return self._current_read_chain(work,ctx)
        # A capture may follow a later independent final. Only that final's
        # actual bound input can contribute an adopted-use capture facet.
        end=next(e for e in reversed(c.journal._rows) if e['kind']=='model_end'
                 and e.get('work_id')==work['id'] and e.get('revision')==work['revision'])
        matched=[p for p in current if p['model_end_seq']==end['seq']]
        if not matched:
            return self._current_read_chain(work,ctx)
        if len(matched)!=1:
            raise ValueError('ADOPTION_CAPTURE_CONFLICT')
        start=next(e for e in reversed(c.journal._rows[:end['seq']-1]) if e['kind']=='model_start'
                   and e.get('work_id')==work['id'] and e.get('revision')==work['revision'])
        proof=adopted_final_candidate(self.runtime,work,work['result'],end,start['input'],captured=True)
        if proof!=matched[0]:
            raise ValueError('ADOPTION_CAPTURE_CHANGED')
        if current_read_requirement(self.runtime,work) is not None or work['result']['observation_refs']:
            observations, inputs=self._current_read_chain(work,ctx)
        else:
            observations, inputs=[],[]
        items,_=c.select_results(work,proof['next_call_ref'])
        if [i['acceptance_ref'] for i in items] != proof['acceptance_refs']:
            raise ValueError('ADOPTION_CURRENT_USE_STALE')
        observations.extend(dict(acceptance_ref=i['acceptance_ref'],mode='ADOPTED_PRIOR',
            wire_visibility=[dict(status='EXACT_ADOPTED_MATERIAL',qualification=proof['qualification'])],
            processor_exposure=proof['processor_exposure']) for i in items)
        return observations, [*inputs,start['input']]

    def _current_read_chain(self,work,ctx):
        c=self.runtime.controller;refs=work['result']['observation_refs']
        required=current_read_requirement(self.runtime,work)
        if required is not None:
            row=c.current_read_view(work['id'])
            if row is None or row['status']!='SATISFIED':raise ValueError('CURRENT_READ_PREFINAL_REQUIRED')
            proof=row['proof']
            if row['candidate']['decision']!=work['result']:raise ValueError('CURRENT_READ_CAPTURE_CANDIDATE')
            for item in proof['observations']:
                matches=[o for o in work['observations'] if o['observation_ref']==item['observation_ref']
                         and o['revision']==work['revision'] and o['call_id']==item['call_id']]
                if len(matches)!=1:raise ValueError('CURRENT_READ_CAPTURE_OBSERVATION')
                self.runtime.sources.validate_result(ctx,matches[0]['result'])
            observations=[dict(x,wire_visibility=[x['wire_visibility']]) for x in proof['observations']]
            return observations,[proof['model_input_ref']]
        if not refs:raise ValueError('NO_READ_OBSERVATION')
        observations=[];next_inputs=[]
        tools={x.tool_ref:x.tool_key for x in c.directory.registry.records()}
        for ref in refs:
            matches=[o for o in work['observations'] if o['observation_ref']==ref and o['work_id']==work['id'] and o['revision']==work['revision']]
            if len(matches)!=1:raise ValueError('CURRENT_OBSERVATION_REQUIRED')
            ob=matches[0];proof=self._artifact(ob['artifact'])
            if digest(proof)!=digest({k:v for k,v in ob.items() if k!='artifact'}):raise ValueError('OBSERVATION_ARTIFACT_MISMATCH')
            call=c.executor.calls.get(ob['call_id'])
            if (call is None or call['work_id']!=work['id'] or call['revision']!=work['revision']
                    or tools.get(call['tool_ref']) not in ({'chat.search','chat.read_message'}
                        if self._runtime_options is None else self._runtime_options.tool_keys)):
                raise ValueError('ORIGINAL_READ_CALL_REQUIRED')
            self.runtime.sources.validate_result(ctx,ob['result'])
            rows=[r for r in c.journal.rows if r['kind']=='tool_result' and r.get('call_id')==ob['call_id']]
            if len(rows)!=1:raise ValueError('ORIGINAL_TOOL_RESULT_REQUIRED')
            seen=[];wire_visibility=[]
            for row in c.journal.rows:
                if row['kind']!='model_start' or row.get('work_id')!=work['id'] or row.get('revision')!=work['revision'] or row['seq']<=rows[0]['seq']:continue
                request=self._artifact(row['input'])
                for candidate in request['snapshot']['observations']:
                    if candidate.get('observation_ref')==ref and candidate.get('call_id')==ob['call_id'] and digest(candidate['result'])==digest(ob['result']):
                        seen.append(row['input'])
                        later=[r for r in c.journal.rows if r['seq']>row['seq'] and
                            r.get('work_id')==work['id'] and r.get('revision')==work['revision']
                            and r['kind'] in ('model_start','model_end','failure')]
                        if later and later[0]['kind']=='model_end':
                            ev=later[0].get('provider_evidence',{})
                            wire_visibility.append(qualify_observation(ev,request['system'],request['snapshot'],ob))
            if not seen:raise ValueError('OBSERVATION_NOT_IN_NEXT_MODEL_REQUEST')
            observations.append(dict(observation_ref=ref,call_id=ob['call_id'],artifact=ob['artifact'],
                tool_ref=call['tool_ref'],dependencies=self.runtime.sources.result_dependencies(ob['result']),
                wire_visibility=wire_visibility))
            next_inputs.extend(seen)
        return observations,next_inputs

    def capture_current(self,work_id,revision):
        self._owner()
        if self.runtime is None:return None
        c=self.runtime.controller
        # Serialize publication with metadata admission, never with model latency.
        with self._lock:
            if self._mono()>=self.deadline or utc_ms(self.clock)>=self.expires_at_ms:
                self.request_stop();return None
            if self._queue or self._stop.is_set() or self._hold or c.focus!=work_id:return None
            w=c.works.get(work_id)
            if (w is None or w['revision']!=revision or w['state']!='DONE' or not w.get('result')
                    or c.tokens[work_id].is_set() or w.get('input_pending')):return None
            previous=[r for r in c.journal.rows if r['kind']=='p6_local_capture' and r['work_id']==work_id and r['revision']==revision]
            if previous:return previous[-1]['capture']
            try:
                ctx=self.runtime.current_context(work_id)
                adopted=any(e['kind']=='p6_adopted_final_candidate' and e.get('proof',{}).get('work_id')==work_id
                            and e['proof'].get('revision')==revision for e in c.journal._rows)
                direct=self.assistant_live and not w['result']['observation_refs'] and not adopted
                observations,next_inputs=([],[]) if direct else self._read_chain(w,ctx)
                ends=[r for r in c.journal.rows if r['kind']=='model_end' and r.get('work_id')==work_id and r.get('revision')==revision]
                native=[dict(seq=r['seq'],output=r['output'],request_number=r.get('provider_evidence',{}).get('request_number'),
                    serialized_body_sha256=r.get('provider_evidence',{}).get('serialized_body_sha256')) for r in ends
                    if r.get('provider_evidence',{}).get('backend_started') is True and r.get('provider_evidence',{}).get('backend_completed') is True and r.get('provider_evidence',{}).get('status')=='SUCCESS']
                level='OFFLINE_OR_UNVERIFIED_PROVIDER'
                if direct:
                    from xcsoa_runtime.tessera.tessera_wire import recorded_projection
                    from xcsoa_runtime.workspace.controller import parse
                    if not native or len(native)!=len(ends):raise ValueError('NATIVE_CONVERSATION_PROOF_REQUIRED')
                    proof=c._decision_proof(w,w['result'])
                    if proof['revision']!=revision or proof['input_digest']!=digest(w['inputs']):raise ValueError('CURRENT_FINAL_PROOF_REQUIRED')
                    self.runtime.sources.validate_dependencies(ctx,proof['dependencies'])
                    if parse(self._artifact(ends[-1]['output']))!=w['result']:raise ValueError('NATIVE_FINAL_MISMATCH')
                    for end in ends:
                        starts=[r for r in c.journal.rows if r['kind']=='model_start' and r.get('work_id')==work_id
                            and r.get('revision')==revision and r['seq']<end['seq']]
                        if not starts:raise ValueError('ORIGINAL_REQUEST_REQUIRED')
                        request=self._artifact(starts[-1]['input'])
                        recorded_projection(end['provider_evidence'],request['system'],request['snapshot'])
                        next_inputs.append(starts[-1]['input'])
                    level='NATIVE_CONVERSATION_REPLY'
                if native and len(native)==len(ends):
                    full=all(any(v['status']=='FULL_OBSERVATION' for v in o['wire_visibility']) for o in observations)
                    partial=all(any(v['status'] in ('FULL_OBSERVATION','SELECTED_SPANS_ONLY') for v in o['wire_visibility']) for o in observations)
                    if not direct:level=('NATIVE_EVIDENCE_READ_CHAIN' if full else
                           'NATIVE_SELECTED_SPANS_ONLY' if partial else 'NATIVE_HOST_READ_WIRE_UNVERIFIED')
                value=dict(work_id=work_id,input_revision=revision,answer=w['result']['answer'],
                    scope_fingerprint=digest(self.runtime.scope.key),latest_message_ref=w['inputs'][-1]['message_ref'],
                    observations=observations,next_model_input_refs=next_inputs,native_refs=native,
                    level=level,source_semantics='NOT_EVALUATED_BY_DRIVER',transport='HOST_SDK_SESSION_EVIDENCE_REQUIRED',
                    external_send='NOT_ASSEMBLED',business_acceptance='NOT_EVALUATED',
                    evidence_basis='CURRENT_INPUT_AND_MODEL_KNOWLEDGE_NO_READ' if direct else 'AUTHORIZED_TOOL_OBSERVATIONS',
                    read_qualification=not direct)
                capture=c.journal.artifact('p6_captures/'+uuid.uuid4().hex+'.json',value)
                c.journal.event('p6_local_capture',work_id=work_id,revision=revision,capture=capture,level=level,external_send=False)
                self._captures.append(dict(work_id=work_id,revision=revision,artifact=capture,level=level))
                return capture
            except Exception as exc:
                self._error('CAPTURE',exc);self._hold='CAPTURE_GUARD_HOLD'
                c.journal.event('p6_capture_withheld',work_id=work_id,revision=revision,error_class=type(exc).__name__)
                return None

    def pump(self):
        self._owner();self.process_pending();return self.advance()
    def request_stop(self):
        with self._lock:
            self._stop.set();self._wake.set()
            if self._active_token is not None:self._active_token.set()
    def request_pause(self):
        """Local owner control: latch pause and drop unconsumed queue references.

        There is deliberately no automatic resume. A new Root-controlled scope
        is required after stopping this one; no body is read to process pause.
        """
        with self._lock:
            self._paused=True
            self._counts['paused_pending_discarded']+=len(self._queue)
            self._queue.clear();self._wake.set()
            if self._active_token is not None:self._active_token.set()
    def snapshot(self):
        with self._lock:
            return copy.deepcopy(dict(owner_thread=self.owner_thread,expires_at_ms=self.expires_at_ms,
                stopped=self._stop.is_set(),closed=self._closed,pending=len(self._queue),
                counters=dict(self._counts),metadata_rejections=dict(self._rejects),exception_classes=dict(self._errors),
                adapter=self._adapter_view,work=self._work_view,receipts=self._receipts,control_receipts=self._control_receipts,captures=self._captures,
                hold=self._hold,paused=self._paused,identity_diagnostics=dict(self._identity_diagnostics),
                actual_limits=dict(window_seconds=self.limits.window_seconds,max_messages=self.limits.max_messages,
                    max_queue=self.limits.max_queue,max_model_calls=self.limits.max_model_calls),
                external_send='NOT_ASSEMBLED'))
    def run(self):
        self._owner();timer=threading.Timer(max(0,self.deadline-self._mono()),self.request_stop);timer.daemon=True;timer.start()
        try:
            while not self._stop.is_set() and self._mono()<self.deadline:
                self.pump();self._wake.wait(0.02);self._wake.clear()
        finally:timer.cancel();self.close()
    def close(self):
        self._owner()
        if self._closed:return
        self.request_stop()
        try:
            if self.runtime is not None:self.runtime.close()
        finally:
            if self._cleanup is not None:self._cleanup()
            with self._lock:self._closed=True;self._queue.clear()

CURRENT_READ_SCHEMA = 'TESSERA_CURRENT_READ_V1'
CURRENT_READ_KINDS = frozenset(('current_read_required', 'current_read_satisfied'))


def current_read_requirement(runtime, work):
    """Read the original finite business predicate or the bound P6 capture policy."""
    c = runtime.controller
    task = c.current_task_obligations(work['id']) if work['id'] in c.journal._task_obligation_cuts else None
    if task is not None:
        contract = task['contract']
        required = [o['obligation_id'] for o in contract['mandatory_obligations'] + contract['optional_obligations']
                    if o['verification_scope'] == 'EXACT_QUOTE_AND_CURRENT_READ'
                    or contract['freshness_policy'] == 'CURRENT_READ_REQUIRED']
        if required:
            return dict(policy='CURRENT_READ_REQUIRED', owner_ref=contract['owner_ref'],
                task_ref=task['reference'], obligation_ids=required,
                source_refs=copy.deepcopy(contract['owner_source_refs']))
    driver = getattr(runtime, '_p6_read_owner', None)
    if driver is not None:
        if type(driver) is not P6FeishuReadDriver or driver.runtime is not runtime:
            raise ValueError('ORIGINAL_P6_READER_REQUIRED')
        if not driver.assistant_live:
            return dict(policy='CURRENT_READ_REQUIRED',owner_ref='P6FeishuReadDriver',task_ref=None,
                        obligation_ids=[],source_refs=[])
    return None


def validate_current_read_row(row):
    def sha256(value):
        return type(value) is str and len(value) == 64 and all(c in '0123456789abcdef' for c in value)

    def artifact_ref(value):
        return (type(value) is dict and set(value) == {'ref','sha256'}
                and type(value['ref']) is str and bool(value['ref'])
                and not Path(value['ref']).is_absolute() and '..' not in Path(value['ref']).parts
                and Path(value['ref']).parts and str(Path(value['ref'])) == value['ref']
                and sha256(value['sha256']))

    fields = {'kind','required_schema','event_id','work_id','revision','requirement',
              'candidate','tools','status','reason','proof'}
    envelope = {'seq','schema_version','producer','utc_at','monotonic_ns','clock_epoch','parent_event_id'}
    if (type(row) is not dict or set(row) - envelope != fields
            or row['kind'] not in CURRENT_READ_KINDS or row['required_schema'] != CURRENT_READ_SCHEMA
            or type(row['work_id']) is not str or not row['work_id']
            or type(row['revision']) is not int or row['revision'] < 1):
        raise ValueError('CURRENT_READ_ROW_REQUIRED')
    req = row['requirement']; candidate = row['candidate']
    if (type(req) is not dict or set(req) != {'policy','owner_ref','task_ref','obligation_ids','source_refs'}
            or req['policy'] != 'CURRENT_READ_REQUIRED'
            or req['owner_ref'] not in ('StudioReadPorts','TutorEpisode','P6FeishuReadDriver')
            or type(req['obligation_ids']) is not list or type(req['source_refs']) is not list
            or any(type(x) is not str or not x for x in req['obligation_ids'])
            or len(set(req['obligation_ids'])) != len(req['obligation_ids'])
            or any(type(x) is not dict for x in req['source_refs'])
            or type(candidate) is not dict or set(candidate) != {'model_end_seq','model_input_ref','actual_model_input_ref','model_output_ref','decision'}
            or type(candidate['model_end_seq']) is not int or candidate['model_end_seq'] < 1
            or type(candidate['decision']) is not dict or candidate['decision'].get('kind') != 'final'
            or set(candidate['decision']) != {'kind','answer','observation_refs'}
            or type(candidate['decision']['answer']) is not str or not candidate['decision']['answer'].strip()
            or type(candidate['decision']['observation_refs']) is not list
            or any(type(x) is not str for x in candidate['decision']['observation_refs'])
            or not artifact_ref(candidate['model_input_ref']) or not artifact_ref(candidate['model_output_ref'])
            or (candidate['actual_model_input_ref'] is not None and not artifact_ref(candidate['actual_model_input_ref']))
            or type(row['tools']) is not dict or not row['tools']
            or any(type(k) is not str or not k or type(v) is not str or not v for k,v in row['tools'].items())
            or row['event_id'] != 'current-read:' + digest([row['work_id'],row['revision'],candidate['model_end_seq']])):
        raise ValueError('CURRENT_READ_BINDING_REQUIRED')
    tref = req['task_ref']
    if tref is None:
        if req['owner_ref'] != 'P6FeishuReadDriver' or req['obligation_ids'] or req['source_refs']:
            raise ValueError('CURRENT_READ_TASK_REQUIRED')
    elif (type(tref) is not dict or set(tref) != {'event_ref','obligation_contract_hash','work_id',
                                               'work_revision','cognitive_task_id','task_revision'}
            or req['owner_ref'] == 'P6FeishuReadDriver' or not req['obligation_ids']
            or any(type(tref[k]) is not str or not tref[k] for k in ('event_ref','work_id','cognitive_task_id'))
            or not sha256(tref['obligation_contract_hash'])
            or any(type(tref[k]) is not int or tref[k] < 1 for k in ('work_revision','task_revision'))
            or tref['work_id'] != row['work_id'] or tref['work_revision'] != row['revision']):
        raise ValueError('CURRENT_READ_TASK_BINDING')
    satisfied = row['kind'] == 'current_read_satisfied'
    if (row['status'] != ('SATISFIED' if satisfied else 'NEEDS_REREAD')
            or (row['reason'] is not None if satisfied else type(row['reason']) is not str or not row['reason'])
            or (type(row['proof']) is not dict if satisfied else row['proof'] is not None)):
        raise ValueError('CURRENT_READ_STATUS_REQUIRED')
    return row


def _bound_actual_attempt(actual, wire, call):
    """A trace call and its budget attempt have separate identities."""
    if not isinstance(call, str) or not call or wire.get('correlation', {}).get('model_call_id') != call:
        return False
    before = actual.get('pre_adjust')
    if before is None:
        return actual.get('attempt_ref') == call
    after = wire.get('post_adjust') or {}
    return (wire.get('lease', {}).get('attempt_ref') == call
            and actual.get('attempt_ref') == before.get('attempt_ref') == after.get('attempt_ref')
            and bool(before.get('attempt_ref')) and all(before.get(k) and before[k] == after.get(k) for k in
                ('reservation_ref','reservation_sha256','account_ref','root_ref','responsibility_ref'))
            and after.get('actual_ref') == actual.get('actual_ref')
            and after.get('context_hash') == actual.get('context_hash')
            and actual.get('actual_ref') == wire.get('actual_ref')
            and actual.get('context_hash') == wire.get('context_hash')
            and actual.get('serialized_body_sha256') == wire.get('serialized_body_sha256'))


def _current_candidate(events, artifacts, work_id, revision, candidate):
    from xcsoa_runtime.workspace.controller import parse
    ends = [e for e in events if e['seq'] == candidate['model_end_seq'] and e['kind'] == 'model_end'
            and e.get('work_id') == work_id and e.get('revision') == revision]
    if len(ends) != 1 or ends[0]['output'] != candidate['model_output_ref']:
        raise ValueError('CURRENT_FINAL_MODEL_END_REQUIRED')
    end = ends[0]
    prior = [e for e in events if e['seq'] < end['seq'] and e.get('work_id') == work_id
             and e.get('revision') == revision and e['kind'] in ('model_start','model_end','failure')]
    if not prior or prior[-1]['kind'] != 'model_start' or prior[-1]['input'] != candidate['model_input_ref']:
        raise ValueError('CURRENT_FINAL_MODEL_START_REQUIRED')
    start = prior[-1]; request = artifacts[start['input']['ref']]
    actual_ref=candidate['actual_model_input_ref']
    final_wire=end.get('provider_evidence',{}).get('final_wire')
    if final_wire is not None:
        if type(actual_ref) is not dict:raise ValueError('CURRENT_FINAL_ACTUAL_INPUT_REQUIRED')
        publications=[e for e in events if e['kind']=='artifact_published' and e.get('artifact')==actual_ref
                      and start['seq']<e['seq']<end['seq']]
        if len(publications)!=1:raise ValueError('CURRENT_FINAL_ACTUAL_INPUT_REQUIRED')
        request=artifacts[actual_ref['ref']];actual=request.get('final_context',{})
        attempts=[e for e in events if e['kind']=='MODEL_ATTEMPTED'
                  and e.get('model_call_id')==final_wire.get('correlation',{}).get('model_call_id')
                  and e.get('work_id')==work_id and e.get('work_revision')==revision
                  and start['seq']<e['seq']<publications[0]['seq']]
        if (len(attempts)!=1 or actual.get('work_id')!=work_id or actual.get('work_revision')!=revision
                or not _bound_actual_attempt(actual,final_wire,attempts[0]['model_call_id'])
                or actual.get('actual_ref')!=final_wire.get('actual_ref')
                or actual.get('context_hash')!=final_wire.get('context_hash')
                or actual.get('snapshot_sha256')!=digest(request.get('snapshot'))
                or actual.get('projection_sha256')!=digest(request.get('model_projection'))
                or actual.get('serialized_body_sha256')!=end['provider_evidence'].get('serialized_body_sha256')):
            raise ValueError('CURRENT_FINAL_ACTUAL_INPUT_BINDING')
    elif actual_ref is not None:raise ValueError('UNBOUND_CURRENT_FINAL_ACTUAL_INPUT')
    snap = request['snapshot']
    if (snap['work_id'] != work_id or snap['revision'] != revision
            or parse(artifacts[end['output']['ref']],decision_contract=snap.get('decision_contract')) != candidate['decision']):
        raise ValueError('CURRENT_FINAL_ORIGINAL_OUTPUT_REQUIRED')
    return start, end, request


def current_read_wire_proof(events, artifacts, work_id, revision, candidate, tools, requirement):
    """Pure exact-call reader. Wire inclusion never asserts hidden processor use."""
    start, end, request = _current_candidate(events,artifacts,work_id,revision,candidate)
    refs = candidate['decision']['observation_refs']
    if not refs or len(set(refs)) != len(refs):raise ValueError('NO_CURRENT_READ_OBSERVATION')
    ev = end.get('provider_evidence', {})
    wire = ev.get('actual_serialized_request')
    write = ev.get('local_transport_write')
    if (type(wire) is not str or type(write) is not dict
            or set(write) != {'schema','serialized_body_sha256','byte_length','status','backend_acceptance','model_input_exposure'}
            or write['schema'] != 'LOCAL_HTTP_BODY_WRITE_V1' or write['status'] != 'REQUEST_METHOD_RETURNED'
            or write['serialized_body_sha256'] != hashlib.sha256(wire.encode()).hexdigest()
            or ev.get('serialized_body_sha256') != write['serialized_body_sha256']
            or type(write['byte_length']) is not int or write['byte_length'] != len(wire.encode())
            or write['backend_acceptance'] != 'UNKNOWN' or write['model_input_exposure'] != 'UNKNOWN'
            or ev.get('transport_origin') != 'LOCAL_TRANSPORT'):
        raise ValueError('ACTUAL_TRANSPORT_WRITE_REQUIRED')
    observations = []
    for ref in refs:
        matches = [r for r in events if r['kind'] == 'tool_result' and r.get('work_id') == work_id
                   and r.get('revision') == revision and r.get('observation_ref') == ref and r['seq'] < start['seq']]
        if len(matches) != 1:raise ValueError('CURRENT_ORIGINAL_TOOL_RESULT_REQUIRED')
        result = matches[0]
        ob = artifacts[result['artifact']['ref']]
        if (ob.get('work_id') != work_id or ob.get('revision') != revision or ob.get('observation_ref') != ref
                or ob.get('call_id') != result['call_id'] or digest(ob.get('result')) != digest(result['result'])
                or ob.get('actor','MODEL_TOOL_READ') != 'MODEL_TOOL_READ'):
            raise ValueError('CURRENT_OBSERVATION_ARTIFACT_REQUIRED')
        calls = [r for r in events if r['kind'] == 'tool_dispatch' and r.get('call_id') == result['call_id']]
        if (len(calls) != 1 or calls[0]['work_id'] != work_id or calls[0]['revision'] != revision
                or calls[0]['seq'] >= result['seq'] or calls[0]['tool_ref'] not in tools):
            raise ValueError('CURRENT_ORIGINAL_READ_CALL_REQUIRED')
        projected = [o for o in request['snapshot'].get('observations',[]) if o.get('observation_ref') == ref]
        if (len(projected) != 1 or digest({k:v for k,v in projected[0].items() if k != 'artifact'}) != digest(ob)):
            raise ValueError('CURRENT_OBSERVATION_NOT_IN_FINAL_REQUEST')
        visibility = qualify_observation(ev,request['system'],request['snapshot'],projected[0])
        if visibility['status'] not in ('FULL_OBSERVATION','SELECTED_SPANS_ONLY'):
            raise ValueError('CURRENT_OBSERVATION_NOT_IN_ACTUAL_WIRE')
        # A selected historical quote must cover the whole required exact text;
        # one unrelated span from the same tool result is not enough.
        if requirement['owner_ref'] == 'StudioReadPorts':
            source = result['result'].get('message',{})
            if (tools[calls[0]['tool_ref']] != 'chat.read_message'
                    or not any(all(source.get(k) == v for k,v in anchor.items()) for anchor in requirement['source_refs'])
                    or calls[0].get('arguments') != {'message_ref':source.get('message_ref')}):
                raise ValueError('CURRENT_REQUIRED_SOURCE_READ_REQUIRED')
            if visibility['status'] == 'SELECTED_SPANS_ONLY' and not any(
                    s['source_path']=='/message/content' and s['source_start']==0
                    and s['source_end']==len(source.get('content','')) and s['actor']=='MODEL_TOOL_READ'
                    for s in visibility['spans']):
                raise ValueError('CURRENT_REQUIRED_TEXT_NOT_IN_WIRE')
        observations.append(dict(observation_ref=ref,call_id=result['call_id'],artifact=result['artifact'],
            tool_ref=calls[0]['tool_ref'],tool_result_event_ref=result['event_id'],
            wire_visibility=visibility,dependencies=copy.deepcopy(result['result'].get('_dependencies',[]))))
    return dict(observations=observations,model_input_ref=candidate['actual_model_input_ref'] or start['input'],
        logical_model_input_ref=start['input'],model_output_ref=end['output'],
        model_start_seq=start['seq'],model_end_seq=end['seq'],serialized_body_sha256=write['serialized_body_sha256'],
        qualification='CURRENT_READ_IN_FINAL_CALL_TRANSPORT_BYTES',processor_exposure='UNKNOWN',
        producer_qualification='NOT_EVALUATED',
        transport_origin=ev['transport_origin'])


def current_read_producer_receipt(events, work_id, revision, candidate, receipt_rows):
    """Pure original P3/Bridge chain; a Provider's self-labelled dict is insufficient."""
    from xcsoa_runtime.workspace.storage import fold_provider_receipts
    ends=[e for e in events if e['kind']=='model_end' and e['seq']==candidate['model_end_seq']]
    starts=[e for e in events if e['kind']=='model_start' and e.get('input')==candidate['model_input_ref']
            and e.get('work_id')==work_id and e.get('revision')==revision and e['seq']<candidate['model_end_seq']]
    if len(ends)!=1 or len(starts)!=1:raise ValueError('CURRENT_READ_ORIGINAL_PROVIDER_RECEIPT_REQUIRED')
    end=ends[0];start=starts[0];matches=[]
    for state in fold_provider_receipts(receipt_rows).values():
        plan=state['plan_row']['plan'];envelope=plan['envelope'];corr=envelope['correlation'];commit=state['commit']
        if (envelope['stage']!='TERMINAL' or commit is None or not start['seq']<commit['seq']<end['seq']
                or corr['work_id']!=work_id or corr['work_revision']!=revision):continue
        attempts=[e for e in events if e['kind']=='MODEL_ATTEMPTED' and e.get('model_call_id')==corr['model_call_id']
                  and e.get('work_id')==work_id and e.get('work_revision')==revision
                  and e.get('context_id')==corr['context_id'] and e.get('context_revision')==corr['context_revision']
                  and e.get('owner_ref')==corr['provider_owner_ref'] and start['seq']<e['seq']<commit['seq']]
        contexts=[e for e in events if e['kind']=='CONTEXT_COMPILED' and e.get('context_id')==corr['context_id']
                  and e.get('context_revision')==corr['context_revision'] and e.get('work_id')==work_id
                  and e.get('projection_ref')==start['input']['ref'] and e['seq']<start['seq']]
        receipt=envelope['evidence'].get('receipt',{})
        if (len(attempts)!=1 or len(contexts)!=1 or envelope['evidence'].get('returned') is not True
                or envelope['evidence'].get('error_type') is not None or receipt.get('status')!='SUCCESS'
                or receipt.get('attempt_evidence_ref')!=corr['model_call_id']
                or digest(receipt)!=digest(end.get('provider_evidence'))
                or receipt.get('transport_origin')!='LOCAL_TRANSPORT'
                or not corr['provider_owner_ref'].startswith('P3:')):continue
        submitted=[e for e in events if e['kind']=='MODEL_SUBMIT_ATTEMPTED' and e.get('model_call_id')==corr['model_call_id']
                   and e.get('request_payload_hash')==receipt.get('serialized_body_sha256') and start['seq']<e['seq']<commit['seq']]
        if len(submitted)!=1:continue
        matches.append(dict(receipt_key=state['plan_row']['receipt_key'],commit_ref=commit['event_id'],
            commit_sha256=digest(commit),envelope_sha256=digest(envelope),artifact=plan['artifact'],
            model_call_id=corr['model_call_id'],stream_generation=receipt.get('stream_generation'),
            owner_ref=corr['provider_owner_ref']))
    if len(matches)!=1:raise ValueError('CURRENT_READ_ORIGINAL_PROVIDER_RECEIPT_REQUIRED')
    return matches[0]


def current_read_proof(events, artifacts, work_id, revision, candidate, tools, requirement, *, receipt_rows=()):
    proof=current_read_wire_proof(events,artifacts,work_id,revision,candidate,tools,requirement)
    producer=current_read_producer_receipt(events,work_id,revision,candidate,receipt_rows)
    return dict(proof,producer_qualification='ORIGINAL_P3_COMMITTED_RECEIPT',producer_receipt=producer)


def fold_current_reads(events, artifacts, receipt_rows):
    """Read required facts at one committed cut; never execute or relabel a read."""
    from xcsoa_runtime.workspace.controller import _task_receipt
    state = {}
    for row in events:
        if row['kind'] not in CURRENT_READ_KINDS:continue
        validate_current_read_row(row)
        prior = [e for e in events if e['seq'] < row['seq']]
        req = row['requirement']; tref = req['task_ref']
        if tref is not None:
            tasks = [e for e in prior if e['kind'] == 'task_obligations_accepted' and e.get('work_id') == row['work_id']]
            if (not tasks or digest(_task_receipt(tasks[-1])) != digest(tref) or tref['work_revision'] != row['revision']
                    or tasks[-1]['contract']['owner_ref'] != req['owner_ref']
                    or digest(tasks[-1]['contract']['owner_source_refs']) != digest(req['source_refs'])):
                raise ValueError('CURRENT_READ_TASK_BINDING')
            contract = tasks[-1]['contract']
            required = [o['obligation_id'] for o in contract['mandatory_obligations'] + contract['optional_obligations']
                        if o['verification_scope'] == 'EXACT_QUOTE_AND_CURRENT_READ'
                        or contract['freshness_policy'] == 'CURRENT_READ_REQUIRED']
            if req['obligation_ids'] != required:raise ValueError('CURRENT_READ_OBLIGATION_BINDING')
        elif req['owner_ref'] != 'P6FeishuReadDriver':raise ValueError('CURRENT_READ_TASK_REQUIRED')
        _current_candidate(prior,artifacts,row['work_id'],row['revision'],row['candidate'])
        try:
            proof = current_read_proof(prior,artifacts,row['work_id'],row['revision'],row['candidate'],row['tools'],req,
                receipt_rows=[r for r in receipt_rows if r['seq']<row['seq']])
        except ValueError as exc:
            if row['status'] != 'NEEDS_REREAD' or row['reason'] != str(exc):raise ValueError('CURRENT_READ_FAILURE_UNBOUND') from exc
        else:
            if row['status'] != 'SATISFIED' or digest(proof) != digest(row['proof']):raise ValueError('CURRENT_READ_PROOF_UNBOUND')
        state[row['work_id']] = row
    return state


def adopted_final_candidate(runtime, work, decision, model_end, model_input_ref, *, captured=False):
    """P6 V2 observes this candidate's actual original Wire independently of Task outcome."""
    from xcsoa_runtime.workspace.controller import ADOPTION_KIND, fold_adopted_results
    from xcsoa_runtime.tessera.tessera_wire import recorded_projection
    c=runtime.controller
    applicable = any(e['kind']==ADOPTION_KIND and e.get('work_id')==work['id']
                     and e.get('revision')==work['revision'] for e in c.journal._rows)
    if not applicable:
        return None
    events=c.journal.committed_ingress_view()['events']
    request=c.journal._ingress_artifact(model_input_ref)
    next_ref=request['snapshot'].get('accepted_next_call_ref')
    rows=[e for e in fold_adopted_results(events,journal_root=c.journal.root).values() if e['next_call_ref']==next_ref]
    if not rows:
        return None
    if captured:
        from xcsoa_runtime.workspace.controller import parse
        c.journal.verify_artifacts([model_end['output']])
        output=json.loads((c.journal.root/model_end['output']['ref']).read_bytes())
        if parse(output,decision_contract=request['snapshot'].get('decision_contract'))!=decision:
            raise ValueError('ADOPTION_FINAL_OUTPUT_MISMATCH')
    elif getattr(c.execution_loop,'_current_read_candidate',None)!=(work['id'],work['revision'],model_end['seq'],digest(decision)):
        raise ValueError('ORIGINAL_LOOP_FINAL_CANDIDATE_REQUIRED')
    binds=[e for e in events if e['kind']=='next_call_bound' and e['accepted_ref']==next_ref
           and e['model_input_ref']==model_input_ref and e['seq']<model_end['seq']]
    if len(binds)!=1:
        raise ValueError('ADOPTION_CURRENT_NEXT_CALL_BIND_REQUIRED')
    starts=[e for e in events if e['kind']=='model_start' and e.get('input')==model_input_ref
            and e.get('work_id')==work['id'] and e.get('revision')==work['revision']]
    if len(starts)!=1 or not starts[0]['seq'] < binds[0]['seq'] < model_end['seq']:
        raise ValueError('ADOPTION_CURRENT_START_REQUIRED')
    evidence=model_end.get('provider_evidence',{})
    actual=evidence.get('final_wire',{}).get('actual_ref')
    if actual is not None:
        path='final_contexts/'+actual.split(':')[1]+'.json'
        publications=[e for e in events if e['kind']=='artifact_published' and e.get('artifact',{}).get('ref')==path
                      and starts[0]['seq']<e['seq']<model_end['seq']]
        if len(publications)!=1:
            raise ValueError('ADOPTION_ACTUAL_CONTEXT_REQUIRED')
        request=c.journal._ingress_artifact(publications[0]['artifact'])
        final=request.get('final_context',{})
        if final.get('actual_ref')!=actual or not _bound_actual_attempt(final,evidence['final_wire'],binds[0]['model_call_id']):
            raise ValueError('ADOPTION_ACTUAL_CONTEXT_MISMATCH')
    projection,_=recorded_projection(evidence,request['system'],request['snapshot'])
    materials=projection.get('adopted_prior_inputs',[])
    if (len(materials)!=len(rows) or any(item.get('acceptance_ref')!=row['event_id']
            or item.get('mode')!='ADOPTED_PRIOR' or digest(item.get('material'))!=row['material_sha256']
            for item,row in zip(materials,rows))):
        raise ValueError('ADOPTED_MATERIAL_NOT_IN_CURRENT_WIRE')
    qualification='SERIALIZED_ONLY'
    write=evidence.get('local_transport_write')
    if write is not None:
        if (write.get('schema')!='LOCAL_HTTP_BODY_WRITE_V1' or write.get('status')!='REQUEST_METHOD_RETURNED'
                or write.get('serialized_body_sha256')!=evidence['serialized_body_sha256']
                or write.get('byte_length')!=len(evidence['actual_serialized_request'].encode())
                or evidence.get('transport_origin')!='LOCAL_TRANSPORT'):
            raise ValueError('ADOPTION_TRANSPORT_WITNESS_MISMATCH')
        qualification='LOCAL_HTTP_BODY_WRITTEN'
    return dict(schema='P6_ADOPTED_FINAL_CANDIDATE_V2',qualification=qualification,work_id=work['id'],revision=work['revision'],
                acceptance_refs=[e['event_id'] for e in rows],next_call_ref=next_ref,
                model_end_seq=model_end['seq'],serialized_body_sha256=evidence['serialized_body_sha256'],
                processor_exposure='UNKNOWN',business_acceptance='NOT_EVALUATED')


def prefinal_current_read(runtime, work, decision, model_end, model_input_ref):
    """Original Loop calls this before any capture or DONE transition."""
    c = runtime.controller
    adopted = adopted_final_candidate(runtime, work, decision, model_end, model_input_ref)
    if adopted is not None:
        # A derived P6 facet belongs to this model_end. Original immutable
        # accepted, bound and serialized records remain its replay inputs.
        c._publishing_adopted_candidate=adopted
        try:
            c.journal.event('p6_adopted_final_candidate',event_id='p6-adoption:'+digest(adopted),proof=adopted)
        finally:
            c._publishing_adopted_candidate=None
    requirement = current_read_requirement(runtime,work)
    if requirement is None:return None
    runtime.require_current_read_readers()
    if getattr(c.execution_loop,'_current_read_candidate',None) != (work['id'],work['revision'],model_end['seq'],digest(decision)):
        raise ValueError('ORIGINAL_LOOP_FINAL_CANDIDATE_REQUIRED')
    ctx = runtime.current_context(work['id'])
    tools = {r.tool_ref:r.tool_key for r in c.directory.registry.records()}
    view = c.journal.committed_ingress_view()
    actual_ref=None;actual=model_end.get('provider_evidence',{}).get('final_wire',{}).get('actual_ref')
    if actual is not None:
        path='final_contexts/'+actual.split(':')[1]+'.json'
        publications=[e for e in view['events'] if e['kind']=='artifact_published'
                      and e.get('artifact',{}).get('ref')==path and e['seq']<model_end['seq']]
        if len(publications)!=1:raise ValueError('CURRENT_FINAL_ACTUAL_INPUT_REQUIRED')
        actual_ref=publications[0]['artifact']
    candidate = dict(model_end_seq=model_end['seq'],model_input_ref=model_input_ref,
                     actual_model_input_ref=actual_ref,model_output_ref=model_end['output'],decision=copy.deepcopy(decision))
    artifacts = current_read_artifacts(c.journal, view['events'])
    try:
        proof=current_read_proof(view['events'],artifacts,work['id'],work['revision'],candidate,tools,requirement,
            receipt_rows=c.journal._rows[:view['cut']])
        from xcsoa_runtime.model_provider.provider_health import require_trace_provider_chain
        try:require_trace_provider_chain(c.provider)
        except ValueError as exc:raise RuntimeError('CURRENT_READ_PRODUCER_UNQUALIFIED:'+str(exc)) from exc
        for item in proof['observations']:
            rows=[o for o in work['observations'] if o['observation_ref']==item['observation_ref']
                  and o['call_id']==item['call_id'] and o['revision']==work['revision']]
            if len(rows)!=1:raise ValueError('CURRENT_WORK_OBSERVATION_REQUIRED')
            runtime.sources.validate_result(ctx,rows[0]['result'])
        status='SATISFIED';reason=None
    except ValueError as exc:
        proof=None;status='NEEDS_REREAD';reason=str(exc)
    proposed=dict(kind='current_read_satisfied' if proof is not None else 'current_read_required',
        required_schema=CURRENT_READ_SCHEMA,event_id='current-read:'+digest([work['id'],work['revision'],model_end['seq']]),
        work_id=work['id'],revision=work['revision'],requirement=requirement,candidate=candidate,
        tools=tools,status=status,reason=reason,proof=proof)
    c._accepting_current_read=proposed
    try:
        row=c.journal.event(**proposed)
    finally:c._accepting_current_read=None
    return dict(status=status,event_ref=row['event_id'],event_sha256=digest(row),reason=reason,
                proof=proof,requirement=requirement)


def current_read_artifacts(journal, events):
    artifacts={}
    for row in events:
        refs=([row['input']] if row['kind']=='model_start' else [row['output']] if row['kind']=='model_end'
              else [row['artifact']] if row['kind']=='tool_result' and 'artifact' in row
              else [row['artifact']] if row['kind']=='artifact_published' and row.get('artifact',{}).get('ref','').startswith('final_contexts/') else [])
        for ref in refs:
            if ref['ref'] not in artifacts:
                artifacts[ref['ref']] = journal.read_artifact_json(ref)
    return artifacts


_CURRENT_READ_PURE_READERS=(current_read_requirement,validate_current_read_row,
    _current_candidate,current_read_wire_proof,current_read_producer_receipt,current_read_proof,
    fold_current_reads,prefinal_current_read,current_read_artifacts)

_CURRENT_READ_P6_READERS=(P6FeishuReadDriver._read_chain,P6FeishuReadDriver.capture_current)

ADOPTION_P6_READERS = tuple((f.__name__,f) for f in (_bound_actual_attempt,adopted_final_candidate,prefinal_current_read))
ADOPTION_CAPTURE_READER=P6FeishuReadDriver._read_chain
