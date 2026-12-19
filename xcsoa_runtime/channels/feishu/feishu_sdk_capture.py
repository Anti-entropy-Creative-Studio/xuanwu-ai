"""Narrow authenticated SDK callback with body-free diagnostic categories.

Register callback() only with a host-created AppID/AppSecret/TLS SDK session.
The private issuer is not model-visible. Hashes cover only the admitted SDK
business projection, never reconstructed wire bytes or SDK headers/tokens.
"""
from xcsoa_runtime.channels.feishu.feishu_runtime_adapter import CaptureAdmission
from xcsoa_runtime.channels.feishu.feishu_runtime_adapter import FeishuInboundMessage
from xcsoa_runtime.channels.feishu.feishu_runtime_adapter import FeishuCaptureAdapter
from xcsoa_runtime.auth import FeishuCaptureBinding,FeishuReplyBinding,AuthenticatedEventEnvelope,utc_ms,identifier
from xcsoa_runtime.workspace.storage import digest
import json
import weakref


class FeishuSDKCaptureAdapter(FeishuCaptureAdapter):
    def __init__(self,*,app_id,owner_open_id,confirmation_ref,clock,expires_at_ms,authority_factory,on_envelope,max_events=3,reply_binding=False):
        if not identifier(app_id) or not identifier(owner_open_id) or not confirmation_ref:
            raise ValueError('EXACT_OWNER_APP_ADMISSION_REQUIRED')
        if type(max_events) is not int or not 1 <= max_events <= 64:
            raise ValueError('BOUNDED_HOST_EVENT_LIMIT_REQUIRED')
        if type(reply_binding) is not bool:raise ValueError("EXPLICIT_REPLY_BINDING_FLAG_REQUIRED")
        self.reply_binding=reply_binding
        self.max_events=max_events
        self.app_id=app_id;self.owner_open_id=owner_open_id;self.confirmation_ref=confirmation_ref
        self.clock=clock;self.expires_at_ms=expires_at_ms;self._authority_factory=authority_factory
        self._on_envelope=on_envelope;self._issuer=object();self.binding=None;self.admission=None
        self._issued_envelopes=weakref.WeakValueDictionary()
        self.authority=None;self.accepted=0;self.ignored=0;self.callbacks=0
        self._reasons={};self._exceptions={};self._stages={};self._body_reads=0
    def accept(self,*args,**kwargs):raise ValueError('AUTHENTICATED_SDK_CALLBACK_ONLY')
    def diagnostics(self):
        """Fixed categories/counts only; no IDs, payload, exception text or token."""
        return dict(callbacks=self.callbacks,accepted=self.accepted,ignored=self.ignored,
            content_reads=self._body_reads,reasons=dict(self._reasons),
            exception_classes=dict(self._exceptions),exception_stages=dict(self._stages))
    def _reject(self,reason):
        self.ignored+=1;self._reasons[reason]=self._reasons.get(reason,0)+1
    def callback(self):
        """Host wires this closure to the installed SDK dispatcher, never a tool."""
        def receive(data):
            self.callbacks+=1;stage='METADATA';provisional=self.binding is None;qualified=False
            try:
                now=utc_ms(self.clock)
                if now>=self.expires_at_ms:self._reject('EXPIRED');return
                if self.accepted>=self.max_events:self._reject('LIMIT');return
                h=data.header;event=data.event;sender=event.sender;m=event.message
                sid=sender.sender_id.open_id
                # Every branch here precedes all access to m.content.
                if h.app_id!=self.app_id:self._reject('APP');return
                if sid!=self.owner_open_id or sender.sender_type!='user':self._reject('SENDER');return
                if m.chat_type!='p2p' or not identifier(m.chat_id):self._reject('CHAT_TYPE_OR_ID');return
                if not identifier(h.tenant_key) or sender.tenant_key!=h.tenant_key:self._reject('TENANT');return
                if not identifier(h.event_id) or not identifier(m.message_id):self._reject('EVENT_OR_MESSAGE_ID');return
                if self.binding is not None and (self.binding.tenant_id!=h.tenant_key or self.admission.chat_id!=m.chat_id):
                    self._reject('LOCKED_SCOPE');return
                created=int(m.create_time)
                if abs(now-created)>300000:self._reject('STALE');return
                if m.message_type!='text':self._reject('CONTENT_TYPE');return
                if any(getattr(m,k,None) for k in ('thread_id','root_id','parent_id')):
                    self._reject('THREAD_UNSUPPORTED');return
                stage='GOVERNANCE'
                if self.binding is None:
                    binding_type=FeishuReplyBinding if self.reply_binding else FeishuCaptureBinding
                    self.binding=binding_type('p4-owner-reply' if self.reply_binding else 'p4-owner-capture','FEISHU',h.tenant_key,self.app_id,
                        'APP','ACTIVE','p4-owner-reply-policy' if self.reply_binding else 'p4-capture-policy',1)
                    self.admission=CaptureAdmission(m.chat_id,(sid,),self.confirmation_ref,self.expires_at_ms)
                    self.authority=self._authority_factory(self.binding,self)
                self.admission.validate(now)
                if self.authority.governance_fence() is not True:raise ValueError('GOVERNANCE_STALE')
                self.authority._snapshot(sid,m.chat_id,'p2p',disclosure=True)
                if self.authority.governance_fence() is not True:raise ValueError('GOVERNANCE_CHANGED')
                stage='CONTENT_PARSE';self._body_reads+=1
                content=json.loads(m.content)
                if type(content) is not dict or set(content)!={'text'} or type(content['text']) is not str:
                    self._reject('CONTENT_SCHEMA');return
                text=content['text']
                if len(text)>16384:self._reject('CONTENT_LIMIT');return
                qualified=True # Persistent chat lock only for a qualified source event.
                normalized=dict(provider='FEISHU',app_id=self.app_id,tenant_id=h.tenant_key,event_id=h.event_id,
                    message_id=m.message_id,sender_id=sid,chat_id=m.chat_id,chat_type='p2p',create_time=created,text=text)
                message=FeishuInboundMessage(m.message_id,m.chat_id,'p2p',sid,text,text,'text',created,False,
                    payload_hash_domain='SDK_NORMALIZED_EVENT_SHA256')
                envelope=AuthenticatedEventEnvelope(self.binding,h.event_id,sid,m.chat_id,'p2p',sid,
                    digest(normalized),now,min(now+300000,self.expires_at_ms),message,self._issuer)
                self._issued_envelopes[id(envelope)]=envelope
                stage='ORIGINAL_RUNTIME'
                self._on_envelope(envelope,self.authority,normalized)
                self.accepted+=1
            except Exception as exc:
                # Class names and fixed stage only; never str/repr or packet logging.
                name=type(exc).__name__
                if not name.isascii() or not name.isidentifier() or len(name)>64:name='Exception'
                self._exceptions[name]=self._exceptions.get(name,0)+1
                self._stages[stage]=self._stages.get(stage,0)+1
                self._reject('EXCEPTION')
            finally:
                if provisional and not qualified:
                    self.binding=None;self.admission=None;self.authority=None
        return receive
