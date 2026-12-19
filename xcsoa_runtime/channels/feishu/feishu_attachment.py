"""Binary delivery over original Outbox and an explicitly injected client.

The default remains synthetic. The opt-in client port reuses the existing
FeishuReplyTransport session/token owner, with no auth loader or bootstrap.
Actual provider behavior and production assembly remain unqualified.
"""
from xcsoa_runtime.auth import require_user_outbound
from dataclasses import dataclass, asdict
import hashlib
import io
import json
import re
import uuid

from xcsoa_runtime.execution.attachment_contract import AttachmentBinding
from xcsoa_runtime.execution.attachment_contract import UploadReceipt
from xcsoa_runtime.execution.attachment_contract import LookupReceipt
from xcsoa_runtime.execution.outbox import OutboxOwner
from xcsoa_runtime.execution.outbox import ProviderReceipt
from xcsoa_runtime.execution.outbox import canonical
from xcsoa_runtime.auth import identifier


@dataclass(frozen=True)
class TransportReply:
    http_status: int
    body: object
    # Trusted transport evidence that the operation was rejected before effect.
    # A raw timeout, 404, 429 or 5xx alone never proves this.
    no_effect_ref: str | None = None


class ClientRequestNotIssued(RuntimeError):
    """Only local, pre-POST failures may assert that no request was issued."""
    def __init__(self,reason_ref):
        if not identifier(reason_ref):raise ValueError('LOCAL_NO_EFFECT_REFERENCE_REQUIRED')
        self.reason_ref=reason_ref
        super().__init__(reason_ref)


class ClientRequestUncertain(RuntimeError):
    """An exception after entering POST can never be a local no-effect proof."""
    def __init__(self,error_class):
        self.error_class=(error_class if type(error_class) is str and error_class.isascii()
                          and error_class.isidentifier() and len(error_class)<=64 else 'Exception')
        super().__init__('existing-client-post-uncertain')


@dataclass(frozen=True)
class ThreadReplyTarget:
    """Persisted source and exact recipient facts; never a permission grant."""
    chat_id: str
    thread_id: str
    root_message_id: str
    original_message_id: str
    requester_id: str
    author_id: str
    platform_message_sha256: str
    source_ref: str
    content_sha256: str
    source_version: int
    message_revision: int

    def checked(self):
        if not all(identifier(v) for v in (self.chat_id, self.thread_id,
                self.root_message_id, self.original_message_id, self.requester_id,
                self.author_id, self.source_ref)):
            raise ValueError('EXACT_THREAD_SOURCE_AND_RECIPIENT_REQUIRED')
        if self.author_id != self.requester_id:
            raise PermissionError('OWN_ORIGINAL_ATTACHMENT_REQUIRED')
        for value in (self.platform_message_sha256, self.content_sha256):
            if type(value) is not str or re.fullmatch('[0-9a-f]{64}', value) is None:
                raise ValueError('THREAD_SOURCE_HASH_REQUIRED')
        if any(type(v) is not int or v < 1 for v in (self.source_version, self.message_revision)):
            raise ValueError('L1_SOURCE_AND_MESSAGE_VERSION_REQUIRED')
        return self

    def facts(self):
        return asdict(self.checked())

    @property
    def recipient_binding_id(self):
        return 'thread-recipient-' + digest_facts(self.facts())


class FeishuThreadSDKTransport:
    """Thin SDK file/reply port over an explicitly injected prepared SDK.

    authorize_call freshly checks the persisted Outbox request key, source and
    recipient at the actual call boundary. No permissions, lookup guarantee or
    network client are inferred from a ThreadReplyTarget. LOOKUP is UNKNOWN
    without a separate trusted exact-key lookup provider (offline ledger here).
    """
    def __init__(self, driver, target, *, authorize_call, lookup_provider=None):
        from xcsoa_runtime.channels.feishu.message_resources.feishu_sdk_adapter import FeishuSDKDriver
        if type(driver) is not FeishuSDKDriver or type(target) is not ThreadReplyTarget:
            raise ValueError('EXPLICIT_SDK_AND_THREAD_TARGET_REQUIRED')
        if not callable(authorize_call) or (lookup_provider is not None and not callable(lookup_provider)):
            raise ValueError('THREAD_CALL_AUTHORIZATION_REQUIRED')
        self.driver = driver
        self.target = target.checked()
        self.authorize_call = authorize_call
        self.lookup_provider = lookup_provider

    def _admit(self, operation, key, facts):
        if not identifier(key):
            raise ClientRequestNotIssued('persisted-thread-request-key-required')
        try:
            allowed = self.authorize_call(operation, key, json.loads(canonical(facts)))
        except Exception:
            raise ClientRequestNotIssued('current-thread-owner-unavailable') from None
        if allowed is not True:
            raise ClientRequestNotIssued('current-thread-owner-denied')

    def upload(self, *, fields, file_bytes, request_key):
        require_user_outbound()
        from xcsoa_runtime.channels.feishu.message_resources.feishu_sdk_adapter import field_value
        from xcsoa_runtime.channels.feishu.message_resources.feishu_sdk_adapter import sdk_status
        if (type(fields) is not dict or set(fields) != {'file_type', 'file_name'}
                or fields['file_type'] != 'stream' or type(file_bytes) is not bytes
                or type(fields['file_name']) is not str or not 1 <= len(fields['file_name']) <= 255
                or fields['file_name'] in ('.', '..') or any(c in fields['file_name'] for c in '/\\\x00\r\n')
                or not 1 <= len(file_bytes) <= min(30_000_000, self.driver.max_resource_bytes)):
            raise ClientRequestNotIssued('bounded-thread-upload-required')
        facts = dict(target=self.target.facts(), file_name=fields['file_name'],
                     sha256=hashlib.sha256(file_bytes).hexdigest(), bytes=len(file_bytes))
        with io.BytesIO(file_bytes) as stream:
            body = self.driver.request('CreateFileRequestBody', **fields, file=stream)
            request = self.driver.request('CreateFileRequest', request_body=body)
            self._admit('UPLOAD', request_key, facts)
            response = self.driver.client.im.v1.file.create(request)
        status, error, _ = sdk_status(response)
        key = field_value(field_value(response, 'data'), 'file_key')
        return TransportReply(status, {'code': 0 if not error else None,
                                      'data': {'file_key': key} if not error else {}})

    def send(self, *, query, body):
        require_user_outbound()
        from xcsoa_runtime.channels.feishu.message_resources.feishu_sdk_adapter import field_value
        from xcsoa_runtime.channels.feishu.message_resources.feishu_sdk_adapter import sdk_status
        from xcsoa_runtime.channels.feishu.message_resources.feishu_sdk_adapter import message_projection
        if (query != {'receive_id_type': 'chat_id'} or type(body) is not dict
                or set(body) != {'receive_id', 'msg_type', 'content', 'uuid'}
                or body['receive_id'] != self.target.chat_id or body['msg_type'] != 'file'):
            raise ClientRequestNotIssued('exact-thread-destination-required')
        try:
            content = json.loads(body['content'])
            if (type(content) is not dict or set(content) != {'file_key'}
                    or not identifier(content['file_key']) or canonical(content) != body['content']
                    or str(uuid.UUID(body['uuid'])) != body['uuid']):
                raise ValueError()
        except (ValueError, TypeError, KeyError, AttributeError):
            raise ClientRequestNotIssued('exact-thread-file-and-uuid-required') from None
        facts = dict(target=self.target.facts(), file_key=content['file_key'])
        reply_body = self.driver.request('ReplyMessageRequestBody', msg_type='file',
                                        content=body['content'], uuid=body['uuid'], reply_in_thread=True)
        request = self.driver.request('ReplyMessageRequest',
                                      message_id=self.target.original_message_id, request_body=reply_body)
        self._admit('SEND', body['uuid'], facts)
        response = self.driver.client.im.v1.message.reply(request)
        status, error, _ = sdk_status(response)
        data = {}
        if not error:
            try:
                msg = message_projection(field_value(response, 'data'))
                returned = json.loads(msg['body']['content'])
                if (msg['chat_id'] == self.target.chat_id and msg.get('thread_id') == self.target.thread_id
                        and msg.get('root_id') == self.target.root_message_id
                        and msg.get('parent_id') == self.target.original_message_id
                        and msg.get('msg_type') == 'file' and msg.get('deleted') is False
                        and msg['message_id'] != self.target.original_message_id
                        and returned == content and re.fullmatch(r'om_[A-Za-z0-9_-]+', msg['message_id'])):
                    data = {'message_id': msg['message_id']}
            except (ValueError, TypeError, KeyError):
                pass
        # Missing/mismatched topology is UNKNOWN even after code=0. Never infer
        # a non-effect or silently fall back to a chat-level create call.
        return TransportReply(status, {'code': 0 if not error else None, 'data': data})

    def _lookup(self, kind, request_key):
        facts = dict(target=self.target.facts())
        self._admit('LOOKUP_' + kind.upper(), request_key, facts)
        if self.lookup_provider is None:
            return LookupReceipt(request_key, 'UNKNOWN', 'sdk-exact-key-lookup-unsupported')
        result = self.lookup_provider(kind, request_key, facts)
        if type(result) is not LookupReceipt or result.request_key != request_key:
            return LookupReceipt(request_key, 'UNKNOWN', 'thread-lookup-binding-mismatch')
        return result.checked()

    def lookup_upload(self, *, request_key):
        return self._lookup('upload', request_key)

    def lookup_send(self, *, request_key):
        return self._lookup('send', request_key)


class FeishuPreparedClientPort:
    """Stateless codec over the existing prepared Feishu client, host-only.

    authorize_call(operation, persisted_key, exact_request_facts) must freshly
    check the original M03/approval/Outbox attempt and exact CURRENT recipient.
    It receives a detached facts projection, never tokens or mutable wire data.
    No API implements a request-key reconciliation guarantee in this port.
    """
    def __init__(self,client,*,authorize_call,max_upload_bytes,expected_private_chat=None):
        from scripts.studio_owner_reply_host import FeishuReplyTransport
        if type(client) is not FeishuReplyTransport:
            raise ValueError('EXISTING_FEISHU_CLIENT_OWNER_REQUIRED')
        if not callable(authorize_call) or type(max_upload_bytes) is not int or max_upload_bytes<1:
            raise ValueError('EXPLICIT_HOST_CALL_POLICY_AND_BYTE_LIMIT_REQUIRED')
        if expected_private_chat is not None and not identifier(expected_private_chat):
            raise ValueError('EXACT_PRIVATE_RECEIPT_CHAT_REQUIRED')
        self.client=client;self.authorize_call=authorize_call
        self.expected_private_chat = expected_private_chat
        # Official IM file API says 30 MB, nonempty. Decimal MB is the
        # conservative local ceiling; the host can impose a smaller policy.
        self.max_upload_bytes=min(max_upload_bytes,30_000_000);self.last_result={}

    def _call(self,operation,key,request,facts):
        require_user_outbound()
        if not identifier(key):raise ClientRequestNotIssued('invalid-persisted-request-key')
        self.last_result=dict(operation=operation,classification='LOCAL_NOT_ISSUED',
                             request_facts_sha256=digest_facts(facts),http_status=None,provider_code=None)
        def admit():
            try:allowed=self.authorize_call(operation,key,json.loads(canonical(facts)))
            except Exception:raise ClientRequestNotIssued('original-call-admission-unavailable') from None
            if allowed is not True:raise ClientRequestNotIssued('original-call-admission-denied')
            return True
        try:
            # The existing client checks readiness/retry policy and calls admit
            # immediately before its single POST. It never refreshes auth here.
            response=self.client.attachment_request(operation=operation,request=request,admit=admit)
        except ClientRequestNotIssued as exc:
            self.last_result.update(classification='LOCAL_NOT_ISSUED',evidence_ref=exc.reason_ref)
            raise
        except Exception as exc:
            name=getattr(exc,'error_class',type(exc).__name__)
            self.last_result.update(classification='REQUEST_EXCEPTION_UNKNOWN',
                error_class=name if name.isascii() and name.isidentifier() and len(name)<=64 else 'Exception')
            return TransportReply(0,{})
        self.last_result['classification']='RESPONSE_RECEIVED_UNKNOWN'
        try:status=getattr(response,'status_code',None)
        except Exception:status=None
        if type(status) is not int or not 100<=status<=599:status=0
        try:body=response.json()
        except Exception:body={}
        if type(body) is not dict:body={}
        code=body.get('code');code=code if type(code) is int else None
        data=body.get('data');data=data if type(data) is dict else {}
        self.last_result.update(http_status=status or None,provider_code=code)
        category='MALFORMED_PROVIDER_RESPONSE'
        result={}
        if status and status!=200:category='HTTP_ERROR_UNKNOWN_EFFECT'
        elif code is not None and code!=0:category='PROVIDER_ERROR_UNKNOWN_EFFECT'
        elif status==200 and code==0:
            if operation=='UPLOAD' and identifier(data.get('file_key')):
                result={'file_key':data['file_key']};category='CONFIRMED_UPLOADED'
            elif operation=='SEND':
                mid=data.get('message_id')
                valid=(type(mid) is str and re.fullmatch(r'om_[A-Za-z0-9_-]+',mid) is not None
                       and identifier(data.get('chat_id')) and data.get('msg_type')=='file'
                       and data.get('deleted') is False)
                if request['query']['receive_id_type']=='chat_id':
                    valid=valid and data.get('chat_id')==request['body']['receive_id']
                if self.expected_private_chat is not None:
                    valid = valid and data.get('chat_id') == self.expected_private_chat
                try:
                    content=json.loads(data['body']['content'])
                    valid=valid and type(content) is dict and content.get('file_key')==facts['file_key']
                except (KeyError,TypeError,ValueError):valid=False
                if valid:result={'message_id':data['message_id']};category='CONFIRMED_SENT'
                else:category='SUCCESS_RECEIPT_MISMATCH_UNKNOWN'
        self.last_result['classification']=category
        # Nonzero API codes (including HTTP 200), duplicate responses, 4xx/5xx
        # and malformed replies never assert a remote no-effect proof.
        return TransportReply(status,{'code':code,'data':result})

    def upload(self,*,fields,file_bytes,request_key):
        require_user_outbound()
        if (type(fields) is not dict or set(fields)!={'file_type','file_name'}
                or fields['file_type']!='stream' or type(fields['file_name']) is not str
                or not 1<=len(fields['file_name'])<=255 or fields['file_name'] in ('.','..')
                or any(c in fields['file_name'] for c in '/\\\x00\r\n')
                or type(file_bytes) is not bytes or not 1<=len(file_bytes)<=self.max_upload_bytes):
            raise ClientRequestNotIssued('invalid-bounded-upload-projection')
        request=dict(fields=dict(fields),file_bytes=file_bytes)
        facts=dict(file_type='stream',file_name=fields['file_name'],bytes=len(file_bytes),
                   sha256=hashlib.sha256(file_bytes).hexdigest())
        return self._call('UPLOAD',request_key,request,facts)

    def send(self,*,query,body):
        require_user_outbound()
        if (type(query) is not dict or set(query)!={'receive_id_type'}
                or query['receive_id_type'] not in ('open_id','user_id','union_id','chat_id')
                or type(body) is not dict or set(body)!={'receive_id','msg_type','content','uuid'}
                or body['msg_type']!='file' or not identifier(body['receive_id'])
                or type(body['content']) is not str or len(body['content'])>1024):
            raise ClientRequestNotIssued('invalid-file-message-projection')
        try:
            content=json.loads(body['content'])
            valid=(type(content) is dict and set(content)=={'file_key'} and identifier(content['file_key'])
                   and body['content']==canonical(content)
                   and type(body['uuid']) is str and str(uuid.UUID(body['uuid']))==body['uuid'])
        except (ValueError,KeyError,TypeError,AttributeError):valid=False
        if not valid:raise ClientRequestNotIssued('invalid-file-key-or-send-uuid')
        request=dict(query=dict(query),body=dict(body))
        facts=dict(query,**body,file_key=content['file_key'])
        return self._call('SEND',body['uuid'],request,facts)

    def lookup_upload(self,*,request_key):
        return LookupReceipt(request_key,'UNKNOWN','feishu-upload-correlation-lookup-unsupported')

    def lookup_send(self,*,request_key):
        return LookupReceipt(request_key,'UNKNOWN','feishu-send-uuid-lookup-unsupported')


def digest_facts(facts):
    return hashlib.sha256(canonical(facts).encode()).hexdigest()


def current_artifact_revalidator(reader,prepared,*,authorize_destination):
    """Bind C11's original reader to the host callback without another registry.

    The caller retains the selected immutable byte object for this version.
    No import/copy of another lane's evolving source is needed in this patch.
    """
    if (not callable(getattr(reader,'revalidate_for_send',None)) or not callable(getattr(prepared,'receipt',None))
            or not callable(authorize_destination)):
        raise ValueError('ORIGINAL_CURRENT_READER_AND_PREPARED_BYTES_REQUIRED')
    def validate(ctx,binding,phase):
        if phase not in ('before_upload','before_send'):raise ValueError('CURRENT_BOUNDARY_REQUIRED')
        value=reader.revalidate_for_send(ctx,prepared,phase=phase)
        receipt=value.receipt()
        if (receipt.get('artifact_id')!=binding.artifact_id or receipt.get('version')!=binding.artifact_version
                or receipt.get('sha256')!=binding.sha256 or receipt.get('bytes')!=binding.size
                or receipt.get('filename')!=binding.file_name or type(value.raw) is not bytes):
            raise ValueError('CURRENT_RECEIPT_BINDING_CHANGED')
        binding.check_bytes(value.raw,max_bytes=binding.size)
        if authorize_destination(ctx,binding,phase) is not True:
            raise PermissionError('CURRENT_RECIPIENT_DISCLOSURE_REQUIRED')
        return True
    return validate


class FeishuAttachmentAdapter:
    def __init__(self,transport,*,host_client=False):
        if type(host_client) is not bool:raise ValueError('EXPLICIT_HOST_CLIENT_MODE_REQUIRED')
        admitted=(type(transport) in (FeishuPreparedClientPort, FeishuThreadSDKTransport) if host_client else
                  getattr(transport,'isolation_mode',None)=='LOCAL_SYNTHETIC_ONLY')
        if (not admitted
                or not all(callable(getattr(transport,k,None)) for k in
                           ('upload','send','lookup_upload','lookup_send'))):
            raise ValueError('ISOLATED_TRANSPORT_REQUIRED')
        self.transport=transport

    @classmethod
    def from_prepared_client(cls,client,*,authorize_call,max_upload_bytes,expected_private_chat=None):
        """Explicit host assembly only; no default client, token or permission."""
        return cls(FeishuPreparedClientPort(client,authorize_call=authorize_call,
                   max_upload_bytes=max_upload_bytes,expected_private_chat=expected_private_chat),
                   host_client=True)

    @classmethod
    def from_thread_sdk(cls, driver, target, *, authorize_call, lookup_provider=None):
        return cls(FeishuThreadSDKTransport(driver, target, authorize_call=authorize_call,
                                           lookup_provider=lookup_provider), host_client=True)

    @staticmethod
    def _parts(reply):
        if (type(reply) is not TransportReply or type(reply.http_status) is not int
                or not 100<=reply.http_status<=599 or type(reply.body) is not dict):
            return None,None,{},False
        code=reply.body.get('code')
        code=code if type(code) is int else None
        data=reply.body.get('data')
        data=data if type(data) is dict else {}
        proven=(400<=reply.http_status<500 and code is not None and code!=0
                and identifier(reply.no_effect_ref))
        return reply.http_status,code,data,proven

    def upload(self,binding,body,*,request_key):
        require_user_outbound()
        try:
            # The raw immutable bytes are the file part, never a path or a
            # decoded/re-encoded document. request_key is a transport correlation
            # key; no Feishu upload idempotency guarantee is asserted.
            reply=self.transport.upload(fields={'file_type':'stream','file_name':binding.file_name},
                                        file_bytes=body,request_key=request_key)
        except ClientRequestNotIssued as exc:
            return UploadReceipt('PROVEN_NOT_UPLOADED',evidence_ref=exc.reason_ref)
        except Exception:
            return UploadReceipt('UNKNOWN')
        status,code,data,proven=self._parts(reply)
        key=data.get('file_key')
        if status is not None and 200<=status<300 and code==0 and identifier(key):
            return UploadReceipt('CONFIRMED_UPLOADED',key,code,status).checked()
        if proven:
            return UploadReceipt('PROVEN_NOT_UPLOADED',provider_code=code,http_status=status,
                                 evidence_ref=reply.no_effect_ref).checked()
        return UploadReceipt('UNKNOWN',provider_code=code,http_status=status).checked()

    def send(self,binding,*,file_key,request_key):
        require_user_outbound()
        try:
            reply=self.transport.send(query={'receive_id_type':binding.receive_id_type},
                body={'receive_id':binding.receive_id,'msg_type':'file',
                      'content':canonical({'file_key':file_key}),'uuid':request_key})
        except ClientRequestNotIssued as exc:
            return ProviderReceipt('PROVEN_NOT_SENT',evidence_ref=exc.reason_ref)
        except Exception:
            return ProviderReceipt('UNKNOWN')
        status,code,data,proven=self._parts(reply)
        message_id=data.get('message_id')
        if status is not None and 200<=status<300 and code==0 and identifier(message_id):
            return ProviderReceipt('CONFIRMED_SENT',message_id,code,status).checked()
        if proven:
            return ProviderReceipt('PROVEN_NOT_SENT',provider_code=code,http_status=status,
                                   evidence_ref=reply.no_effect_ref).checked()
        return ProviderReceipt('UNKNOWN',provider_code=code,http_status=status).checked()

    def effect_endpoint(self):
        """Bind retries to the actual original transport and, for replies, its target."""
        transport = self.transport
        if type(transport) is FeishuThreadSDKTransport:
            return dict(kind='FEISHU_THREAD_REPLY', target=transport.target.facts())
        if type(transport) is FeishuPreparedClientPort:
            return dict(kind='FEISHU_PREPARED', app=transport.client.app_id, tenant=transport.client.tenant_id)
        reference = getattr(transport, 'effect_owner_ref', None)
        if identifier(reference):
            return dict(kind='ISOLATED', reference=reference)
        return None

    def read_effect_recovery(self, facts):
        transport = self.transport
        if type(transport) is FeishuThreadSDKTransport:
            transport._admit('LOOKUP_' + facts['operation'], facts['request_key'],
                             dict(target=transport.target.facts()))
            owner = getattr(transport.lookup_provider, '__self__', transport.lookup_provider)
        elif type(transport) is FeishuPreparedClientPort:
            owner = transport.client
        else:
            owner = transport
        reader = getattr(owner, 'effect_recovery', None)
        return reader(facts) if callable(reader) else None

    def lookup(self,kind,request_key):
        try:
            result=getattr(self.transport,'lookup_'+kind)(request_key=request_key)
            if type(result) is not LookupReceipt or result.request_key!=request_key:
                raise ValueError('LOOKUP_BINDING_REQUIRED')
            return result.checked()
        except Exception:
            return LookupReceipt(request_key,'UNKNOWN','lookup-unavailable')


class AttachmentDelivery:
    """One attempt driver; all durable transitions belong to OutboxOwner.

    revalidate(ctx, binding, phase) must invoke the C11 original CURRENT/file
    and C09 disclosure owners. Exact True is required at both boundaries (before_upload / before_send).
    The callbacks, bindings and transport are host ports, never model tools.
    """
    def __init__(self,owner,adapter,*,revalidate,max_upload_bytes):
        if type(owner) is not OutboxOwner or type(adapter) is not FeishuAttachmentAdapter:
            raise ValueError('ORIGINAL_OUTBOX_AND_ISOLATED_ADAPTER_REQUIRED')
        if not callable(revalidate) or type(max_upload_bytes) is not int or max_upload_bytes<1:
            raise ValueError('CURRENT_AUTHORIZATION_AND_BYTE_LIMIT_REQUIRED')
        self.owner=owner;self.adapter=adapter;self.revalidate=revalidate
        self.max_upload_bytes=max_upload_bytes

    def _validate(self,ctx,binding,body,phase):
        binding.check_bytes(body,max_bytes=self.max_upload_bytes)
        if self.revalidate(ctx,binding,phase) is not True:
            raise PermissionError('CURRENT_BYTES_AND_DISCLOSURE_REQUIRED')

    def dispatch(self,ctx,outbox_id,body,*,worker):
        require_user_outbound()
        row=self.owner.inspect(ctx,outbox_id);step=self.owner.attachment(ctx,outbox_id)
        if row is None or step is None:raise ValueError('BOUND_ATTACHMENT_REQUIRED')
        if row['state'] not in ('PENDING','RETRY_WAIT'):
            raise ValueError('DELIVERY_NOT_CLAIMABLE_RECONCILE_UNKNOWN')
        if step['phase'] not in ('READY','UPLOAD_REJECTED','UPLOADED'):
            raise ValueError('CHECKPOINT_REQUIRES_RECONCILIATION')
        binding=AttachmentBinding(**json.loads(step['binding_json'])).checked()
        self._validate(ctx,binding,body,'before_send' if step['phase']=='UPLOADED' else 'before_upload')
        claim=self.owner.claim(ctx,outbox_id,worker=worker,expected_version=row['version'])
        token=self.owner.start_attempt(ctx,outbox_id,worker=worker,fencing_token=claim['fencing_token'])
        if step['phase']!='UPLOADED':
            try:self._validate(ctx,binding,body,'before_upload')
            except Exception:
                return self.owner.stop_attachment_before_send(token,evidence_ref='local-upload-preflight-denied')
            self.owner.begin_attachment_upload(token, effect_endpoint=self.adapter.effect_endpoint())
            receipt=self.adapter.upload(binding,body,request_key=step['upload_request_key'])
            result=self.owner.record_attachment_upload(token,receipt)
            if receipt.outcome!='CONFIRMED_UPLOADED' or result['state']!='SENDING':return result
        try:
            self._validate(ctx,binding,body,'before_send')
            step=self.owner.begin_attachment_send(token, effect_endpoint=self.adapter.effect_endpoint())
        except Exception:
            # Includes missing files and unavailable original owners: every
            # failure here precedes the message call. Process loss still
            # propagates and is recovered conservatively as UNKNOWN.
            # No message call has been issued by this attempt. If recovery has
            # already fenced it, preserve that UNKNOWN rather than overriding.
            current=self.owner.inspect(ctx,outbox_id)
            if current['state']!='SENDING' or current['fencing_token']!=token.fencing_token:return current
            return self.owner.stop_attachment_before_send(token,evidence_ref='local-send-preflight-denied')
        receipt=self.adapter.send(binding,file_key=step['file_key'],request_key=step['send_request_key'])
        return self.owner.record_attachment_send(token,receipt)

    def reconcile(self,ctx,outbox_id):
        row=self.owner.inspect(ctx,outbox_id);step=self.owner.attachment(ctx,outbox_id)
        if row is None or step is None or row['state']!='UNKNOWN_DELIVERY':
            raise ValueError('UNKNOWN_ATTACHMENT_REQUIRED')
        phase=step['phase']
        if phase in ('READY','UPLOAD_REJECTED'):
            result=LookupReceipt(step['upload_request_key'],'PROVEN_ABSENT','durable-pre-upload-checkpoint',terminal=True)
        elif phase=='UPLOADED':
            result=LookupReceipt(step['upload_request_key'],'FOUND','durable-pre-send-checkpoint',step['file_key'])
        else:
            kind='send' if phase in ('SENDING','SEND_UNKNOWN','SENT') else 'upload'
            result=self.adapter.lookup(kind,step[kind+'_request_key'])
        return self.owner.reconcile_attachment(ctx, outbox_id, result, expected_version=row['version'],
                                               effect_owner=self)


def authorize_attachment_post(outbox, ctx, operation, key, wire, *, authorize_intent, authorize_destination):
    if operation not in ('UPLOAD', 'SEND'):
        return False
    upload = operation == 'UPLOAD'
    field = 'upload_request_key' if upload else 'send_request_key'
    row = outbox.connection.execute(f'SELECT outbox_id FROM outbox_attachment_steps WHERE {field}=?',
                                         (key,)).fetchone()
    if row is None:
        return False
    record = outbox.inspect(ctx, row[0])
    step = outbox.attachment(ctx, row[0])
    if (not record or record['state'] != 'SENDING' or record['lease_until'] <= outbox._now()
            or not step or step['phase'] != ('UPLOADING' if upload else 'SENDING')):
        return False
    binding = AttachmentBinding(**json.loads(step['binding_json'])).checked()
    match = ((wire['sha256'], wire['bytes'], wire['file_name']) ==
             (binding.sha256, binding.size, binding.file_name) if upload else
             (wire['receive_id_type'], wire['receive_id'], wire['file_key']) ==
             (binding.receive_id_type, binding.receive_id, step['file_key']))
    return (match and authorize_intent(ctx, 'COMMIT', outbox._intent(record))
            and authorize_destination(ctx, binding, 'before_upload' if upload else 'before_send'))
