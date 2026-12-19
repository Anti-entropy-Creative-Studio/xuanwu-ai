"""Runtime SourceReadPort over the existing L1 and P4; no ACL or course store."""
import hashlib
import sqlite3
from copy import deepcopy
from contextlib import contextmanager, ExitStack, nullcontext
from contextvars import ContextVar
from xcsoa_runtime.auth import AccessDenied, AuthContext, FeishuCaptureAuthority, Verdict
from xcsoa_runtime.evidence.l1.l1_chat_shards import ChatShardStore
from xcsoa_runtime.evidence.l1.l1_chat_shards import ShardNamespace
from xcsoa_runtime.workspace.storage import FixtureSources
from xcsoa_runtime.workspace.storage import digest


SOURCE_CATALOG_DEPENDENCY='SOURCE_CATALOG_ENTRY_V1'
_EXACT_MESSAGE_FIELDS = {'source_ref', 'source_version', 'message_ref', 'message_revision', 'content_sha256'}


def require_source_catalog_readers(sources):
    """Qualify the new narrow reader before publishing its first dependency.

    Legacy aggregate anchors retain their original meaning. A catalog anchor
    deliberately has no aggregate version, so an older reader fails closed.
    """
    from xcsoa_runtime.workspace.storage import UnsupportedSchema
    if type(sources) is not RuntimeSources:
        raise UnsupportedSchema('SCHEMA_UNSUPPORTED:original source catalog owner')
    for name,method in _SOURCE_CATALOG_READERS:
        actual=getattr(sources,name,None)
        if (getattr(actual,'__func__',None) is not method
                or getattr(RuntimeSources,name,None) is not method):
            raise UnsupportedSchema('SCHEMA_UNSUPPORTED:source catalog reader:'+name)


class SourceReadGap(ValueError):
    """Internal current-read outcome. The public rejection carries no object identity."""
    def __init__(self, outcome, cost):
        super().__init__('SOURCE_NOT_AVAILABLE')
        self.outcome = outcome
        self.actual_read_cost = dict(cost)


class CaptureConfirmationPending(RuntimeError):
    """The original shard committed this capture before its M03 confirmation failed."""

    def __init__(self, result):
        super().__init__('CAPTURE_COMMITTED_ACK_UNCONFIRMED')
        self.anchor = {key: result[key] for key in ('raw_ref', 'source_ref', 'message_ref', 'source_version')}


class OwnerOperationProjectionGate:
    """Keep the existing platform gate; short internal views stay issuer-bound."""

    def __init__(self,sources,platform_gate):
        self.sources=sources
        self.platform_gate=platform_gate

    def prepare(self,controller,work,snapshot):
        rt=controller._runtime
        with self.sources.measure_source_reads():
            ctx=controller._context_for(work)
        origin=rt._wake_origin_ref(ctx)
        trace=controller.work_trace_bridge
        state=trace.trace.state(work['id']) if trace else None
        source=(state or {}).get('identity',{}).get('summary_target_work_id')
        for summary in snapshot['other_work_summaries']:
            other=summary['work_id']
            other_origin=rt._wake_origin_ref(controller._external_contexts.get(other))
            if other_origin!=origin and not (origin is not None and other_origin is None and other==source):
                # Reject before any full snapshot is serialized to the Work
                # Journal. Do not confer an older Work's grant on a new one.
                raise PermissionError('WORK_CONTEXT_ORIGIN_HOLD')
        if (origin is None and work['inputs'] and work['inputs'][0].get('wake_receipt')
                and work['goal'].startswith('task-wake/')):
            prepare=getattr(self.platform_gate,'prepare_registered_wake',None)
            if prepare is not None:
                with self.sources.measure_source_reads() as cost:
                    prepared=prepare(controller,work,snapshot,self.sources)
                prepared['source_prepared']['actual_read_cost']=cost
                return prepared
        if origin is None:
            return self.platform_gate.prepare(controller,work,snapshot)
        if snapshot['observations'] or snapshot['attached_artifact_refs']:
            raise PermissionError('EXPLICIT_OWNER_OPERATION_SOURCE_PROJECTION_REQUIRED')
        with self.sources.measure_source_reads() as cost:
            deps=controller._projection_dependencies(work,snapshot)
            source = self.sources.prepare_readset(ctx, deps, purpose=ctx.purpose)
            identity=self.sources.identity_view(ctx)
        source['actual_read_cost'] = cost
        def validate(_phase):
            with self.sources.measure_source_reads():
                current=controller._context_for(work)
                if (current is not ctx or rt._wake_origin_ref(current)!=origin
                        or self.sources.identity_view(current)!=identity):
                    return False
                self.sources.validate_readset(current, source)
                controller._projected_input_dependencies(work,snapshot)
                return True
        return dict(snapshot=deepcopy(snapshot),spans=[],dependencies=self.sources.projection_readset(source),
                    source_prepared=deepcopy(source),
                    validate=validate,limits=['OWNER_OPERATION_SHORT_READ_ONLY'])


class RuntimeSources:
    def bind_artifact_lifecycle(self, *, authorize_artifact, approve_transition, max_bytes):
        """Install original host gates; does not create/migrate any database."""
        if (hasattr(self,'_artifact_authorize') or not callable(authorize_artifact)
                or not callable(approve_transition) or type(max_bytes) is not int or max_bytes<1):
            raise ValueError('EXPLICIT_SINGLE_ARTIFACT_HOST_BINDING_REQUIRED')
        self._artifact_authorize=authorize_artifact
        self._artifact_approve=approve_transition
        self._artifact_max_bytes=max_bytes
        return self

    def _artifact_guard(self,ctx,binding,phase,operation=None):
        import json
        from xcsoa_runtime.workspace.storage import canonical
        self.require(ctx,'READ')
        authorize=getattr(self,'_artifact_authorize',None)
        if not callable(authorize):raise PermissionError('ARTIFACT_HOST_POLICY_NOT_BOUND')
        if binding is not None:
            if (binding.get('scope_sha256')!=digest(list(self.scope_key(ctx)))
                    or binding.get('purpose')!=ctx.purpose or binding.get('audience_ref')!=ctx.audience_ref):
                raise PermissionError('ARTIFACT_SCOPE_PURPOSE_AUDIENCE_MISMATCH')
            provenance=json.loads(binding['provenance_json'])
            if canonical(provenance)!=binding['provenance_json'] or not provenance:
                raise ValueError('EXACT_ARTIFACT_PROVENANCE_REQUIRED')
            self.validate_dependencies(ctx,provenance)
        # Copy host request projections so callback mutation cannot alter SQL.
        copied=json.loads(canonical(dict(binding=binding,operation=operation)))
        if authorize(ctx,copied['binding'],phase,copied['operation']) is not True:
            raise PermissionError('CURRENT_ARTIFACT_HOST_POLICY_REQUIRED')
        self.require(ctx,'READ')
        return True

    def initialize_artifact_lifecycle(self,ctx):
        return self.shard_store.initialize_artifact_lifecycle(ctx,'chat-current',guard=self._artifact_guard)

    def create_artifact_draft(self,ctx,*,artifact_id,version,raw,filename,media_type,
            provenance_json,access_label,usage_label,license_ref,commercial_eligibility,
            expected_latest_version):
        from xcsoa_runtime.auth import identifier
        from xcsoa_runtime.artifacts.document_artifacts import ELIGIBILITY
        if (type(filename) is not str or not filename or filename in ('.','..')
                or any(c in filename for c in '/\\\x00\r\n')
                or type(media_type) is not str or not media_type or '\n' in media_type
                or not all(identifier(x) for x in (access_label,usage_label,license_ref))
                or commercial_eligibility not in ELIGIBILITY):
            raise ValueError('EXACT_ARTIFACT_LABELS_AND_DISPLAY_REQUIRED')
        binding=dict(filename=filename,media_type=media_type,provenance_json=provenance_json,
            access_label=access_label,usage_label=usage_label,license_ref=license_ref,
            commercial_eligibility=commercial_eligibility,
            scope_sha256=digest(list(self.scope_key(ctx))),purpose=ctx.purpose,audience_ref=ctx.audience_ref)
        self._artifact_guard(ctx,binding,'CREATE_DRAFT',dict(artifact_id=artifact_id,version=version))
        return self.shard_store.create_artifact_draft(ctx,'chat-current',artifact_id=artifact_id,
            version=version,raw=raw,binding=binding,expected_latest_version=expected_latest_version,
            guard=self._artifact_guard,max_bytes=self._artifact_max_bytes)

    def draft_registered_attachment(self, ctx, *, occurrence_ref, edition, artifact_id,
                                    version, expected_latest_version):
        """Host-side archive staging. The existing lifecycle owns confirmation and CURRENT."""
        from xcsoa_runtime.workspace.storage import canonical
        read = getattr(self, '_native_attachment_for_draft', None)
        if not callable(read) or not occurrence_ref.startswith('attachment:'):
            raise ValueError('REGISTERED_DOCUMENT_OCCURRENCE_REQUIRED')
        self._artifact_guard(ctx, None, 'CREATE_DRAFT', dict(artifact_id=artifact_id, version=version))
        meta, raw, origin = read(ctx, occurrence_ref, edition)
        message_ref = occurrence_ref.split(':')[1]
        anchors = [self.reference(ctx, message_ref), origin]
        self.validate_dependencies(ctx, anchors)
        return self.create_artifact_draft(ctx, artifact_id=artifact_id, version=version,
            expected_latest_version=expected_latest_version, raw=raw, filename=meta['filename'],
            media_type='application/octet-stream', provenance_json=canonical(anchors),
            access_label='UNKNOWN', usage_label='UNKNOWN', license_ref='UNKNOWN', commercial_eligibility='unknown')

    def inspect_artifact_version(self,ctx,artifact_id,version):
        rows=self.shard_store.artifact_versions(ctx,'chat-current',artifact_id=artifact_id,
            version=version,guard=self._artifact_guard)
        return rows[0] if len(rows)==1 else None

    def transition_artifact(self,ctx,artifact_id,version,*,expected_revision,expected_current,
            to_state,approval_ref,rights=None):
        from xcsoa_runtime.auth import identifier
        from xcsoa_runtime.artifacts.document_artifacts import ELIGIBILITY
        if rights is not None and (type(rights) is not dict or set(rights)!={
                'access_label','usage_label','license_ref','commercial_eligibility'}
                or not all(identifier(rights.get(k)) for k in ('access_label','usage_label','license_ref'))
                or rights.get('commercial_eligibility') not in ELIGIBILITY):
            raise ValueError('EXACT_ARTIFACT_RIGHTS_REQUIRED')
        self.require(ctx,'READ')
        approve=getattr(self,'_artifact_approve',None)
        if not callable(approve):raise PermissionError('ARTIFACT_HOST_CONFIRMATION_NOT_BOUND')
        return self.shard_store.transition_artifact(ctx,'chat-current',artifact_id=artifact_id,
            version=version,expected_revision=expected_revision,expected_current=expected_current,
            to_state=to_state,approval_ref=approval_ref,rights=rights,guard=self._artifact_guard,approve=approve)

    def resolve_current_artifact(self,ctx,artifact_id):
        """C11 source catalog; SQL bytes/current rows are the single truth."""
        rows=self.shard_store.artifact_versions(ctx,'chat-current',artifact_id=artifact_id,
            current=True,guard=self._artifact_guard)
        keys=('artifact_id','version','state','sha256','filename','media_type','provenance_json',
              'access_label','usage_label','license_ref')
        return tuple(dict({k:row[k] for k in keys},kind='GOVERNED_ARTIFACT') for row in rows)

    def read_artifact_version(self,ctx,artifact_id,version,sha256):
        rows=self.shard_store.artifact_versions(ctx,'chat-current',artifact_id=artifact_id,
            version=version,guard=self._artifact_guard,include_bytes=True,expected_sha256=sha256)
        if len(rows)!=1 or rows[0]['sha256']!=sha256:raise ValueError('EXACT_ARTIFACT_HASH_REQUIRED')
        result=rows[0]
        operation={k:result[k] for k in ('artifact_id','version','sha256','size')}
        self._artifact_guard(ctx,{k:v for k,v in result.items() if k!='raw'},'READ_BYTES',operation)
        return result['raw']

    def authorize_generated(self,ctx,artifact,phase):
        import json
        from xcsoa_runtime.workspace.storage import canonical
        from xcsoa_runtime.artifacts.document_artifacts import ValidatedArtifact
        if type(artifact) is not ValidatedArtifact or digest(artifact.raw)!=artifact.content_sha256:
            raise ValueError('VALIDATED_GENERATED_ARTIFACT_REQUIRED')
        value=artifact.metadata()
        binding=dict(scope_sha256=value['scope_sha256'],purpose=value['purpose'],
            audience_ref=value['audience_ref'],provenance_json=canonical(value['source_bindings']))
        return self._artifact_guard(ctx,binding,phase,dict(artifact_id=artifact.artifact_id,
            version=artifact.version,sha256=artifact.content_sha256))

    def register_generated(self,ctx,artifact):
        from xcsoa_runtime.workspace.storage import canonical
        self.authorize_generated(ctx,artifact,'REGISTER')
        row=self.create_artifact_draft(ctx,artifact_id=artifact.artifact_id,version=artifact.version,
            raw=artifact.raw,filename=artifact.artifact_id+'.'+artifact.format,
            media_type=artifact.metadata()['mime_type'],
            provenance_json=canonical(artifact.metadata()['source_bindings']),
            access_label='UNKNOWN',usage_label='UNKNOWN',license_ref='UNKNOWN',
            commercial_eligibility='unknown',expected_latest_version=None)
        return self._artifact_publication(row)

    @staticmethod
    def _artifact_publication(row):
        return dict(artifact_id=row['artifact_id'],version=row['version'],content_sha256=row['sha256'],
            registry_ref='original-chat-shard',lifecycle='formal',
            confirmed=row['confirmation_ref'] is not None,current=row['state']=='CURRENT',
            source_status='derived',commercial_eligibility=row['commercial_eligibility'])

    def resolve_publication(self,ctx,artifact_id):
        rows=self.shard_store.artifact_versions(ctx,'chat-current',artifact_id=artifact_id,
            guard=self._artifact_guard)
        # No guessed latest when the caller supplied only an immutable rendition
        # ID and several versions exist. C11 uses exact SQL CURRENT separately.
        return self._artifact_publication(rows[0]) if len(rows)==1 else None

    @property
    def synthetic_sources_only(self):
        # Projection metadata follows the original authenticated scope. This
        # neither grants access nor certifies that a platform test took place.
        # Unknown realms remain conservatively synthetic-only.
        return self._scope[0]!='FEISHU'

    def __init__(self,root,*,authority,adapter,initial_context,reopen=False,
                 borrowed_shard_store=None,source_receipt_authority=None,prepare_source_context=None):
        self.authority=authority;self.adapter=adapter;self.binding=authority.binding
        self._read_cost = ContextVar('source_read_cost', default=None)
        self._context=initial_context;self._scope=self.scope_key(initial_context)
        # Positional meaning of scope_key(...) kept explicit for the internal
        # OWNER_OPERATION branch below: a shared read must belong to this exact
        # source owner/scope, never to a re-labelled or copied context.
        (self._scope_principal,self._scope_member,self._scope_conversation,
         self._scope_audience)=(self._scope[5],self._scope[6],
                                self._scope[7],self._scope[9])
        self.sources={'chat-current':dict(chat_id=initial_context.conversation_ref,
            subject=initial_context.member_id,description='当前获授权聊天',version=1)}
        self.artifacts={};self.opened=[];self.reads=[];self._result_domains={}
        self._borrowed_shard_store=borrowed_shard_store is not None
        self._prepare_source_context=prepare_source_context
        self._source_receipt_authority=source_receipt_authority
        if self._borrowed_shard_store:
            from xcsoa_runtime.evidence.l1.l1_source_receipt import L1ReceiptAuthority
            from xcsoa_runtime.context.derived.source_receipt import SourceReceiptResolver
            if (type(borrowed_shard_store) is not ChatShardStore
                    or borrowed_shard_store.namespace!=ShardNamespace.from_context(initial_context)
                    or borrowed_shard_store._sources.get('chat-current')!=initial_context.conversation_ref
                    or type(source_receipt_authority) is not L1ReceiptAuthority
                    or source_receipt_authority._store is not borrowed_shard_store
                    or not callable(prepare_source_context)
                    or not SourceReceiptResolver(authority=source_receipt_authority,
                                                require_sealed=True).is_trusted()):
                raise ValueError('EXACT_ORIGINAL_BORROWED_SOURCE_AND_RECEIPT_OWNER_REQUIRED')
            self.shard_store=borrowed_shard_store
            self.admit(initial_context,'chat-current','metadata')
            meta=self.shard_store.metadata(initial_context,'chat-current')
            self.sources['chat-current']['version']=meta['version']
        else:
            if source_receipt_authority is not None or prepare_source_context is not None:
                raise ValueError('BORROWED_SOURCE_BINDING_REQUIRED')
            self.admit(initial_context,'chat-current','metadata')
            self.shard_store=ChatShardStore(root,namespace=ShardNamespace.from_context(initial_context),
                sources={'chat-current':initial_context.conversation_ref},authorize=self.admit,
                authorize_ingest=self._admit_ingest,create=not reopen)
        if not self._borrowed_shard_store and not reopen:
            self.sources['chat-current'].update(self.shard_store.provision_authenticated(initial_context)['chat-current'])
        elif not self._borrowed_shard_store:
            meta=self.shard_store.metadata(initial_context,'chat-current')
            self.sources['chat-current']['version']=meta['version']
    @staticmethod
    def scope_key(ctx):
        b=ctx.binding
        return (b.provider,b.binding_id,b.tenant_id,b.app_id,b.version,ctx.principal_id,
                ctx.member_id,ctx.conversation_ref,ctx.chat_type,ctx.audience_ref)
    def context_origin(self,ctx):
        """Issuer-private origin of one context; never a caller-supplied field.

        Only the original authority's own issuance registry answers. A copy, a
        dict or another authority's context is UNTRUSTED, and an authority
        without the classification port simply cannot claim OWNER_OPERATION.
        """
        if type(ctx) is not AuthContext:return 'UNTRUSTED'
        classify=getattr(self.authority,'context_origin',None)
        if not callable(classify):return 'UNTRUSTED'
        try:return classify(ctx)
        except Exception:return 'UNTRUSTED'
    def _require_owner_operation(self,ctx,operation):
        """Internal M03 OWNER_OPERATION: READ only, same source owner/scope.

        The owning port re-validates the original M03 facts on every call, so a
        revoked scope, a changed policy or a removed install fails closed here.
        It grants no ingest, no send and no second fact store.
        """
        if operation!='READ':raise ValueError('OWNER_OPERATION_READ_ONLY')
        validate=getattr(self.authority,'validate_owner_operation_context',None)
        if (not callable(validate)
                or validate(ctx,operation=operation,object_ref=ctx.conversation_ref) is not True):
            raise ValueError('OWNER_OPERATION_CONTEXT_REQUIRED')
        if (ctx.chat_type!='OWNER_OPERATION' or ctx.binding!=self.binding
                or ctx.principal_id!=self._scope_principal
                or ctx.member_id!=self._scope_member
                or ctx.conversation_ref!=self._scope_conversation
                or ctx.audience_ref!=self._scope_audience):
            raise ValueError('OWNER_OPERATION_SCOPE_MISMATCH')
        return ctx
    def require(self,ctx,operation='READ'):
        if self.context_origin(ctx)=='OWNER_OPERATION':
            return self._require_owner_operation(ctx,operation)
        if (type(ctx) is not AuthContext or self.scope_key(ctx)!=self._scope
                or ctx.envelope.binding!=self.binding or not self.adapter.owns(ctx.envelope)
                or ctx.principal_id!=ctx.envelope.sender_id or ctx.member_id!=ctx.envelope.sender_id
                or ctx.conversation_ref!=ctx.envelope.chat_id or ctx.chat_type!=ctx.envelope.chat_type
                or ctx.audience_ref!=ctx.conversation_ref or ctx.request_id!=ctx.envelope.event_id
                or ctx.trace_id!=ctx.envelope.event_id or ctx.expires_at>ctx.envelope.valid_until):raise ValueError('RUNTIME_SCOPE_MISMATCH')
        if type(self.authority) is FeishuCaptureAuthority and self.authority._uses_original_capture_decision():
            try:
                self.authority._require_authorized(ctx, operation)
            except AccessDenied as exc:
                raise ValueError('CURRENT_AUTHORIZATION_REQUIRED') from exc
        else:
            guard = self._current_text_read(ctx) if operation == 'READ' else nullcontext()
            with guard:
                decision = self.authority.authorize(ctx, operation, ctx.conversation_ref)
                if (not self.authority.valid_decision(decision, ctx, operation, ctx.conversation_ref)
                        or decision.decision is not Verdict.ALLOW):
                    raise ValueError('CURRENT_AUTHORIZATION_REQUIRED') from AccessDenied(
                        decision.reason_code, decision.decision)
        if operation == "READ" and self._borrowed_shard_store:
            # A different Work or F0 read can have used this original shard on
            # the same thread. Present the just-authorized context for this read.
            self._prepare_source_context(ctx)
        return ctx
    def current_admission_fence(self, ctx, event_key, payload_hash):
        if (self.scope_key(ctx) != self._scope or not self.adapter.owns(ctx.envelope)
                or event_key != digest([self._scope, ctx.envelope.event_id])
                or payload_hash != ctx.envelope.payload_hash):
            raise ValueError('ADMISSION_CONTEXT_BINDING_MISMATCH')
        return self.authority.authorization_fence(ctx, "INGEST", admission_commit=True)

    def set_context(self,ctx):
        self.require(ctx)
        self._context=ctx
    def context(self,text=''):
        return self.require(self._context)
    def admit(self,ctx,ref,field='content'):
        with self._current_text_read(ctx):
            self.require(ctx)
            if field == 'body':
                field = 'content'
            self.authority.source_field_basis(ctx, field)
            if ref!='chat-current':
                raise ValueError('SOURCE_NOT_FOUND_OR_NOT_AUTHORIZED')
            return ('ORIGINAL_P4_CURRENT_CHAT',self.binding.version)
    def _admit_ingest(self,ctx,ref):
        self.admit(ctx,ref);return self.require(ctx,'INGEST')
    def scope_view(self,ctx):
        self.admit(ctx,'chat-current','metadata')
        meta=self._read_metadata(ctx,'chat-current');self.sources['chat-current']['version']=meta['version']
        return [dict(source_ref='chat-current',description='当前获授权聊天',version=meta['version'])]
    def _catalog_descriptor(self,ctx,ref,meta):
        # This catalog says where a read may be requested. It contains no set
        # size, search completeness, body, aggregate revision or read grant.
        return dict(schema=SOURCE_CATALOG_DEPENDENCY,owner='ChatShardStore',
            source_ref=ref,description='当前获授权聊天',namespace=meta['namespace_fingerprint'],
            scope_binding=list(self.scope_key(ctx)),policy_hash=ctx.policy_hash,
            audience=ctx.audience_ref,purpose=ctx.purpose,
            permission_basis=self.authority.source_field_basis(ctx,'metadata'))
    def projection_catalog(self,ctx):
        """Current authorized source identities for the ordinary model catalog.

        Original scope_view remains a full aggregate metadata read for existing
        search, planning and resource consumers that actually need its version.
        """
        with self._current_text_read(ctx):
            require_source_catalog_readers(self)
            self.admit(ctx,'chat-current','metadata')
            meta=self._read_metadata(ctx,'chat-current')
            descriptor=self._catalog_descriptor(ctx,'chat-current',meta)
            self.require(ctx,'READ')
            return [dict(source_ref='chat-current',description=descriptor['description'],
                catalog_sha256=digest(descriptor))]
    def identity_view(self,ctx):
        # The original identity projection and its READ decision are one
        # synchronous private read. Neither publishes nor changes M03 state.
        with self._current_text_read(ctx):
            self.require(ctx)
            if self.context_origin(ctx)=='OWNER_OPERATION':
                return self.authority.identity_view(ctx,owner_operation_origin=ctx.envelope)
            return self.authority.identity_view(ctx)
    def ingest_authenticated(self,ctx,identity,payload):
        if self._borrowed_shard_store:
            raise ValueError('BORROWED_SOURCE_REQUIRES_ORIGINAL_COMMITTED_INGRESS')
        self._admit_ingest(ctx,payload['source_ref'])
        origin=dict(authenticated_payload_hash=ctx.envelope.payload_hash,hash_domain=getattr(ctx.envelope.message,'payload_hash_domain','SYNTHETIC_SIGNED_PAYLOAD_SHA256'),thread_id=getattr(ctx.envelope.message,'thread_id',None),
            root_id=getattr(ctx.envelope.message,'root_id',None),parent_id=getattr(ctx.envelope.message,'parent_id',None),authenticated_at=ctx.authenticated_at)
        message=ctx.envelope.message
        if getattr(message,'raw_content',None) is not None:
            origin.update(raw_content_type=message.raw_content_type,raw_content=message.raw_content,
                resources=[dict(type=r.type,file_key=r.file_key,file_name=r.file_name) for r in message.resources])
        result=None
        try:
            with self.authority.ingest_fence(ctx):
                result=self.shard_store.ingest_authenticated(ctx,identity,payload,origin=origin)
        except Exception as exc:
            if result is not None and result['ingest_status']=='STORED' and result['normalization_status']=='APPLIED':
                raise CaptureConfirmationPending(result) from exc
            raise
        self.sources['chat-current']['version']=result['source_version'];return result

    def adopt_committed_ingress(self,ctx,source_receipt):
        """Use the same original M4/L1 commit; never ingest a second Raw row."""
        if not self._borrowed_shard_store:
            raise ValueError('EXPLICIT_ORIGINAL_BORROWED_SOURCE_REQUIRED')
        self.require(ctx,'INGEST');self.set_context(ctx)
        ref='chat-current';message=ctx.envelope.message
        committed=self.shard_store.committed_delivery(ctx,ref,ctx.envelope.event_id)
        payload=committed['payload'];origin=committed['origin']
        expected_resources=[dict(type=r.type,file_key=r.file_key,file_name=r.file_name)
                            for r in message.resources]
        if (committed['message_ref']!=message.message_id
                or payload['chat_id']!=ctx.conversation_ref or payload['sender']!=ctx.member_id
                or payload['content']!=message.content_text
                or origin['authenticated_payload_hash']!=ctx.envelope.payload_hash
                or origin['hash_domain']!=message.payload_hash_domain
                or any(origin[k]!=getattr(message,k,None) for k in ('thread_id','root_id','parent_id'))
                or origin.get('raw_content_type')!=message.raw_content_type
                or origin.get('raw_content')!=message.raw_content
                or origin.get('resources')!=expected_resources):
            raise ValueError('ORIGINAL_COMMITTED_ENVELOPE_MISMATCH')
        verified=self._source_receipt_authority.revalidate_anchor(source_receipt,ctx=ctx,
            scope_ref=ctx.conversation_ref,require_exact_version=True)
        row=self.shard_store.read_message(ctx,ref,message.message_id)
        if (verified.basis!='SEALED_OWNER_TOKEN' or row is None
                or verified.message_ref!=message.message_id or verified.source_ref!=ref
                or row['source_version']!=verified.source_version
                or row['content']!=payload['content'] or row['content_sha256']!=verified.content_sha256
                or row['message_revision']!=verified.message_revision):
            raise ValueError('ORIGINAL_COMMITTED_RECEIPT_MISMATCH')
        self.require(ctx,'READ')
        self.sources[ref]['version']=row['source_version']
        return dict(ingest_status='STORED',normalization_status='APPLIED',
            source_ref=ref,message_ref=message.message_id,source_version=row['source_version'],
            message_revision=row['message_revision'],content_sha256=row['content_sha256'],
            source_receipt_id=verified.receipt_id,admission='ORIGINAL_COMMITTED_RAW_READ_ONLY')
    def search(self,ctx,ref,query):
        self.admit(ctx,ref)
        result=self.shard_store.search_current_thread(ctx,ref,query)
        if result is None or (result['status']=='NOT_FOUND' and not result['deictic']):
            result=self.shard_store.search(ctx,ref,query)
        # A search uses the complete set and emits selected message bodies.
        # Bind each returned excerpt to its exact L1 contents at that search cut.
        anchors = []
        for hit in result['rows']:
            row = self.read_message(ctx, ref, hit['message_ref'])
            if row is None or row['source_version'] != result['version'] or row['content'] != hit['excerpt']:
                raise ValueError('SOURCE_VERSION_CHANGED')
            anchors.append({k: row[k] for k in ('source_ref', 'message_ref', 'source_version',
                                                  'message_revision', 'content_sha256')})
        result['_dependencies'] = anchors
        self.sources[ref]['version']=result['version'];self.opened.append(ref);self.reads.append(ref)
        if getattr(self,'trace_observer',None):
            self.require(ctx)
            self.trace_observer('search',result)
        self.require(ctx)
        return result
    def read_message(self,ctx,ref,message_ref):
        row = self._read_current_message(ctx, ref, message_ref)
        if getattr(self, 'trace_observer', None):
            self.trace_observer('read_message', row)
            self.require(ctx)
        return row

    @contextmanager
    def _current_text_read(self, ctx):
        """Use the original M03 owner's bounded cut until this private read returns."""
        from xcsoa_runtime.auth import FeishuCaptureAuthority
        from xcsoa_runtime.evidence.l1.l1_chat_shards import current_source_read_meter
        owner = self.authority
        with ExitStack() as guards:
            if (type(owner) is FeishuCaptureAuthority and type(getattr(self, 'shard_store', None)) is ChatShardStore
                    and current_source_read_meter() is None and owner._metadata_read.get() is None
                    and not owner.archive.connection.in_transaction):
                try:
                    guards.enter_context(owner.bounded_metadata_read(ctx, None))
                except AccessDenied:
                    pass
            yield

    def _read_current_message(self,ctx,ref,message_ref,*,include_origin=True):
        """Read and charge the original body for an immediate owner check."""
        with self._current_text_read(ctx):
            self.admit(ctx,ref);row=self.shard_store.read_message(ctx,ref,message_ref)
            self._charge_message_read(row)
            if row is not None:
                if 'platform_revision' not in row:
                    row['platform_revision']=row.get('source_revision', row.get('message_revision'))
                    row['message_revision']=self.shard_store.runtime_message_revision(ctx,ref,message_ref)
                if include_origin:
                    row['origin']=self.shard_store.message_origin(ctx,ref,message_ref)
            self.require(ctx)
            return row

    def _charge_message_read(self, row):
        cost = self._read_cost.get()
        if cost is not None:
            cost['message_reads'] += 1
            if row is not None:
                cost['returned_body_bytes'] += len(row['content'].encode('utf-8'))

    def verified_input_reference(self, ctx, message_ref, expected_input_sha256):
        # Only identity leaves this operation. A Work's copy uses the Journal's
        # canonical digest, while the L1 content_sha256 uses the original UTF-8.
        row = self._read_current_message(ctx, 'chat-current', message_ref, include_origin=False)
        if (row is None or row['source_ref'] != 'chat-current' or row['message_ref'] != message_ref
                or digest(row['content']) != expected_input_sha256):
            raise ValueError('WORK_INPUT_CHANGED')
        if (type(row['source_version']) is not int or row['source_version'] < 1
                or type(row['message_revision']) is not int or row['message_revision'] < 1):
            raise ValueError('MESSAGE_PROVENANCE_INVALID')
        return {k: row[k] for k in ('source_ref', 'source_version', 'message_ref',
                                    'message_revision', 'content_sha256')}

    def message_refs(self,ctx,ref):
        self.admit(ctx,ref,'metadata');return self.shard_store.message_refs(ctx,ref)
    def reference(self,ctx,message_ref):
        result=self.read_message(ctx,'chat-current',message_ref)
        if result is None:raise ValueError('MESSAGE_UNAVAILABLE')
        return {k:result[k] for k in ('source_ref','message_ref','source_version','message_revision','content_sha256')}
    def bind_artifact(self,ctx,artifact_ref,message_ref):
        row=self.read_message(ctx,'chat-current',message_ref)
        if row is None:raise ValueError('ARTIFACT_SOURCE_UNAVAILABLE')
        self.artifacts[artifact_ref]=dict(source='chat-current',message_ref=message_ref,version=row['message_revision'])
    def read_artifact(self,ctx,ref):
        if ref not in self.artifacts:raise ValueError('ARTIFACT_UNAVAILABLE')
        cost = self._read_cost.get()
        if cost is not None:
            cost['artifact_reads'] += 1
        a=self.artifacts[ref];row=self.read_message(ctx,a['source'],a['message_ref'])
        if row is None:raise ValueError('ARTIFACT_UNAVAILABLE')
        result=dict(status='FOUND',artifact_ref=ref,source_ref=a['source'],version=row['message_revision'],
            source_version=row['source_version'],sha256=row['content_sha256'],text=row['content'],coverage='full_authorized_L1_message',
            _dependencies=[dict(source_ref=a['source'], artifact_ref=ref, carrier_message_ref=a['message_ref'],
                                version=row['message_revision'], source_version=row['source_version'], sha256=row['content_sha256'],
                                representation=row['representation'], carrier_author=row['member_id'],
                                carrier_platform_revision=row['platform_revision'])])
        if getattr(self,'trace_observer',None):
            self.require(ctx)
            self.trace_observer('read_artifact',result)
        self.require(ctx)
        return result
    def result_dependencies(self, result):
        if (
            isinstance(result, dict)
            and result.get('status') == 'UNAVAILABLE'
            and result.get('dependency_eligible') is False
            and not result.get('_dependencies')
        ):
            return []
        anchors = FixtureSources.result_dependencies(self, result)
        if result.get('artifact_ref') and result.get('source_ref'):
            # The original flattener also synthesizes a shorter top-level anchor.
            # Keep the Owner's bound carrier when both describe the same artifact.
            top = {k: result[k] for k in ('source_ref','source_version','version','artifact_ref','sha256','value_sha256') if k in result}
            if any('carrier_message_ref' in a and top.items() <= a.items() for a in anchors):
                anchors = [a for a in anchors if a != top]
        return anchors
    validate_result=FixtureSources.validate_result
    def bind_result_domain(self,source_ref,validator):
        from xcsoa_runtime.auth import identifier
        if not identifier(source_ref) or source_ref in self.sources or not callable(validator):raise ValueError('HOST_RESULT_DOMAIN_REQUIRED')
        self._result_domains[source_ref]=validator
    def _read_metadata(self, ctx, ref):
        with self._current_text_read(ctx):
            metadata = self.shard_store.metadata(ctx, ref)
            cost = self._read_cost.get()
            if cost is not None:
                cost['metadata_reads'] += 1
            return metadata

    @contextmanager
    def measure_source_reads(self):
        """Charge each returned L1 body before any further Source operation."""
        cost = dict(metadata_reads=0, message_reads=0, artifact_reads=0, returned_body_bytes=0)
        parent = self._read_cost.get()
        token = self._read_cost.set(cost)
        try:
            yield cost
        except SourceReadGap as exc:
            exc.actual_read_cost = dict(cost)
            raise
        except PermissionError as exc:
            outcome = 'UNAVAILABLE' if isinstance(exc, AccessDenied) and exc.state is Verdict.UNKNOWN else 'DENIED'
            raise SourceReadGap(outcome, cost) from exc
        except (sqlite3.Error, OSError) as exc:
            raise SourceReadGap('UNAVAILABLE', cost) from exc
        except ValueError as exc:
            reason = str(exc)
            outcomes = {
                'SOURCE_VERSION_CHANGED': 'SOURCE_CHANGED', 'MESSAGE_VERSION_CHANGED': 'SOURCE_CHANGED',
                'SOURCE_CATALOG_CHANGED': 'SOURCE_CHANGED', 'SOURCE_CATALOG_ANCHOR_INVALID': 'INCOMPLETE',
                'ARTIFACT_VERSION_CHANGED': 'SOURCE_CHANGED', 'CURRENT_INPUT_SOURCE_CHANGED': 'SOURCE_CHANGED',
                'OWNER_RESULT_ANCHOR_NOT_CURRENT': 'INVALIDATED', 'SOURCE_ORIGIN_NOT_VERIFIED': 'INVALIDATED',
                'SOURCE_NOT_FOUND_OR_NOT_AUTHORIZED': 'DENIED', 'RUNTIME_SCOPE_MISMATCH': 'DENIED',
                'MESSAGE_PROVENANCE_INVALID': 'INCOMPLETE', 'PROVENANCE_INVALID': 'INCOMPLETE',
                'ARTIFACT_UNAVAILABLE': 'UNAVAILABLE', 'STORE_CLOSED': 'UNAVAILABLE',
                'SOURCE_NOT_AVAILABLE': 'INCOMPLETE', 'ARTIFACT_CARRIER_UNCONFIRMED': 'INCOMPLETE',
                'OWNER_OPERATION_CONTEXT_REQUIRED': 'INVALIDATED', 'OWNER_OPERATION_SCOPE_MISMATCH': 'DENIED',
            }
            if reason == 'CURRENT_AUTHORIZATION_REQUIRED':
                denial = exc.__cause__
                if isinstance(denial, AccessDenied) and denial.reason_code in ('CONTEXT_EPOCH_CHANGED', 'STALE_POLICY'):
                    outcome = 'INVALIDATED'
                elif isinstance(denial, AccessDenied) and denial.state is Verdict.UNKNOWN:
                    outcome = 'UNAVAILABLE'
                else:
                    outcome = 'DENIED'
            elif reason in outcomes:
                outcome = outcomes[reason]
            else:
                raise
            raise SourceReadGap(outcome, cost) from exc
        finally:
            self._read_cost.reset(token)
            if parent is not None:
                for key, value in cost.items():
                    parent[key] += value

    def historical_output_readset(self, ctx, request, purpose_gate, *, archive=False):
        """Recreate the original L2 dependency set under the current purpose."""
        snapshot = request['snapshot']
        dependencies = request.get('context_projection', {}).get('dependencies')
        if not isinstance(dependencies, list) or not dependencies or not snapshot.get('inputs'):
            raise ValueError('HISTORICAL_INPUT_SOURCES_UNQUALIFIED')
        anchors = [{k: v for k, v in dep.items() if k not in ('source_evidence', 'source_handles')} for dep in dependencies]
        first = snapshot['inputs'][0]
        expected = hashlib.sha256(snapshot['goal'].encode()).hexdigest()
        if not any(a.get('message_ref') == first.get('message_ref') and
                   a.get('message_revision') == first.get('message_revision') and
                   a.get('content_sha256') == expected for a in anchors):
            raise ValueError('HISTORICAL_GOAL_SOURCE_REQUIRED')
        # A catalog dependency is a metadata proof. Actual content dependencies
        # must also qualify for disclosure in this new request.
        content = [a for a in anchors if a.get('dependency_kind') != SOURCE_CATALOG_DEPENDENCY]
        if archive:
            purpose_gate.authorize_archive_dependencies(ctx, content, include_attachments=True)
        else:
            purpose_gate.authorize_origin_dependencies(ctx, content)
        return self.prepare_readset(ctx, anchors, purpose=ctx.purpose)

    def prepare_readset(self, ctx, dependencies, *, purpose):
        return self._prepare_readset(ctx, dependencies, purpose, observe=True)

    def _prepare_readset(self, ctx, dependencies, purpose, *, observe):
        exact = (not observe and type(dependencies) is list and 0 < len(dependencies) <= 65
                 and all(type(a) is dict and a.get('source_ref') == 'chat-current' and
                     (a.keys() == _EXACT_MESSAGE_FIELDS or a.get('dependency_kind') == SOURCE_CATALOG_DEPENDENCY)
                     for a in dependencies))
        with self.measure_source_reads() as cost, (self._current_text_read(ctx) if exact else nullcontext()):
            self.require(ctx)
            epoch = self.authority._check_context_epoch(ctx)
            facts = self._read_dependencies(ctx, dependencies, cost, observe=observe)
            self.require(ctx)
            if epoch != self.authority._check_context_epoch(ctx):
                raise SourceReadGap('INVALIDATED', cost)
        return dict(schema='SourcePreparedV2', purpose=purpose, audience=ctx.audience_ref,
                    scope_binding=list(self.scope_key(ctx)), authority_epoch=epoch,
                    policy_hash=ctx.policy_hash, readset=facts, actual_read_cost=cost)

    @staticmethod
    def projection_readset(source):
        # Retain original anchor keys for current compiler/trace consumers.
        return [dict(deepcopy(fact['readset']), source_evidence=dict(
                    deepcopy(fact), schema=source['schema'], purpose=source['purpose'], audience=source['audience'],
                    authority_epoch=source['authority_epoch'], scope_binding=list(source['scope_binding']),
                    purpose_audience=source.get('purpose_audience', source['audience']),
                    policy_hash=source['policy_hash'])) for fact in source['readset']]

    def validate_readset(self, ctx, prepared):
        anchors = [fact['readset'] for fact in prepared['readset']]
        current = self._prepare_readset(ctx, anchors, prepared['purpose'], observe=False)
        for field in ('scope_binding', 'audience', 'authority_epoch', 'policy_hash'):
            if current[field] != prepared[field]:
                raise SourceReadGap('INVALIDATED', current['actual_read_cost'])
        for original, fresh in zip(prepared['readset'], current['readset']):
            if original.get('origin_kind') == 'DirectRawHandle' and fresh.get('source_set_cut', 0) >= original['source_set_cut']:
                fresh['source_set_cut'] = original['source_set_cut']
            if fresh != original:
                raise SourceReadGap('SOURCE_CHANGED', current['actual_read_cost'])
        return True

    def validate_dependencies(self, ctx, dependencies):
        # No body, observer callback or publish leaves this private read cut.
        with self._current_text_read(ctx):
            self._read_dependencies(ctx, dependencies, None, observe=False)
        return True

    def _read_dependencies(self, ctx, dependencies, cost, *, observe=True):
        if type(dependencies) is not list:
            raise ValueError('PROVENANCE_INVALID')
        # Revalidate a registered readset in one original L1 snapshot. Other
        # kinds, mixed scopes, observed publication and bounded reads retain
        # their original field-specific admission, meters and callbacks.
        from xcsoa_runtime.evidence.l1.l1_chat_shards import SourceReadWindowError, current_source_read_meter
        from xcsoa_runtime.workspace.work_trace_bridge import WorkTraceBridge
        observer = getattr(self, 'trace_observer', None)
        bridge = getattr(observer, '__self__', None)
        registered = (observe and type(bridge) is WorkTraceBridge
                      and getattr(observer, '__func__', None) is WorkTraceBridge.observe_source
                      and bridge.controller.sources is self and bool(bridge.current_metadata()))
        if (((not observe and 1 <= len(dependencies) <= 65)
                or (registered and 1 < len(dependencies) <= 65 and current_source_read_meter() is None))
                and type(self.shard_store) is ChatShardStore
                and all(type(a) is dict and a.get('source_ref') == 'chat-current' and (
                    a.keys() == _EXACT_MESSAGE_FIELDS or a.get('dependency_kind') == SOURCE_CATALOG_DEPENDENCY)
                    for a in dependencies)
                and any(a.keys() == _EXACT_MESSAGE_FIELDS for a in dependencies)):
            refs = [a['message_ref'] for a in dependencies if a.keys() == _EXACT_MESSAGE_FIELDS]
            if len(refs) > 64 or (observe and len(refs) < 2):
                return self._read_dependency_rows(ctx, dependencies, cost, observe=observe)
            self.admit(ctx, 'chat-current', 'content')
            fence = self.authority.authorization_fence(ctx, 'READ') if observe else nullcontext()
            try:
                returned = []
                complete = False
                try:
                    with fence, self.shard_store.exact_readset_snapshot(ctx, 'chat-current',
                            observed_refs=refs if observe else ()) as readers:
                        facts = self._read_dependency_rows(ctx, dependencies, cost, observe=observe,
                            readers=readers, returned=returned if observe else None)
                        self.admit(ctx, 'chat-current', 'content')
                    complete = True
                finally:
                    if observe and returned:
                        # The original Source has read this prefix under its
                        # grant. Publishing those bytes also needs current content
                        # permission after both database locks have closed.
                        self.admit(ctx, 'chat-current', 'content')
                        self.shard_store.authorize(ctx, 'chat-current', 'content')
                        rows = [row for _,row in returned if row is not None]
                        observer('read_messages', dict(messages=rows,
                            attempted_message_refs=[mid for mid,_ in returned],
                            source_ref='chat-current', source_version=rows[0]['source_version'] if rows else None,
                            coverage='ORIGINAL_OWNER_RETURN' if complete else 'PARTIAL_ORIGINAL_OWNER_RETURN'))
                if observe:
                    self.require(ctx)
                return facts
            except SourceReadWindowError as exc:
                if exc.outcome not in ('SOURCE_READ_SNAPSHOT_CHANGED','SOURCE_READ_BATCH_FALLBACK'):
                    raise
                # A writer completed mid-read. Original current reads distinguish
                # a harmless chat append from a changed required source.

        return self._read_dependency_rows(ctx, dependencies, cost, observe=observe)

    def _read_dependency_rows(self, ctx, dependencies, cost, *, observe, readers=None, returned=None):
        self.require(ctx)
        facts = []
        for anchor in dependencies:
            if not isinstance(anchor, dict) or not isinstance(anchor.get('source_ref'), str):
                raise ValueError('PROVENANCE_INVALID')
            ref = anchor['source_ref']
            dependency_kind=anchor.get('dependency_kind')
            if dependency_kind is not None:
                plain={k:v for k,v in anchor.items() if k!='source_evidence'}
                if (dependency_kind!=SOURCE_CATALOG_DEPENDENCY
                        or set(plain)!={'source_ref','field','dependency_kind','catalog_sha256'}
                        or anchor['field']!='metadata'):
                    raise ValueError('SOURCE_CATALOG_ANCHOR_INVALID')
                require_source_catalog_readers(self)
                self.admit(ctx,ref,'metadata')
                before=cost.copy() if cost is not None else None
                meta=self._read_metadata(ctx,ref)
                descriptor=self._catalog_descriptor(ctx,ref,meta)
                if anchor['catalog_sha256']!=digest(descriptor):
                    raise ValueError('SOURCE_CATALOG_CHANGED')
                fact=dict(canonical_source_id=dict(owner='ChatShardStore',
                    namespace=meta['namespace_fingerprint'],source_ref=ref,object_ref=ref),
                    source_object_revision=None,content_sha256=None,source_set_cut=None,
                    catalog_sha256=anchor['catalog_sha256'],origin_kind='SourceCatalogEntry',
                    readset=deepcopy(plain),field='metadata',
                    permission_basis=descriptor['permission_basis'],outcome='CURRENT',
                    representation=None,span=None,
                    actual_read_cost=dict(metadata_reads=1,message_reads=0,artifact_reads=0,returned_body_bytes=0))
                if 'source_evidence' in anchor:
                    # The original Compiler persists projection_readset's exact
                    # enriched form. Its annotation is never current authority:
                    # reread the Owner above, then bind every provenance field.
                    evidence=anchor['source_evidence']
                    if (type(evidence) is not dict
                            or any(type(evidence.get(k)) is not str or not evidence[k]
                                   for k in ('purpose','purpose_audience'))):
                        raise ValueError('SOURCE_CATALOG_ANCHOR_INVALID')
                    expected=dict(deepcopy(fact),schema='SourcePreparedV2',
                        purpose=evidence['purpose'],audience=ctx.audience_ref,
                        authority_epoch=self.authority._check_context_epoch(ctx),
                        scope_binding=list(self.scope_key(ctx)),purpose_audience=evidence['purpose_audience'],
                        policy_hash=ctx.policy_hash)
                    if digest(evidence)!=digest(expected):
                        raise ValueError('SOURCE_CATALOG_ANCHOR_INVALID')
                if cost is not None:
                    fact['actual_read_cost']={k:cost[k]-before[k] for k in cost}
                    facts.append(fact)
                continue
            version = anchor.get('source_version', anchor.get('version'))
            if ref in self._result_domains:
                if (type(anchor.get('version')) is not int or anchor['version'] < 1
                        or self._result_domains[ref](ctx, anchor) is not True):
                    raise ValueError('OWNER_RESULT_ANCHOR_NOT_CURRENT')
                if cost is not None:
                    facts.append(dict(owner=ref, readset=deepcopy(anchor), source_object_revision=anchor['version'],
                                      outcome='OWNER_VALIDATED', actual_read_cost=None))
                continue
            exact = any(k in anchor for k in ('message_ref', 'message_revision', 'content_sha256'))
            field = 'content' if exact or anchor.get('artifact_ref') else anchor.get('field', 'content')
            if readers is None:
                self.admit(ctx, ref, field)
            if anchor.get('candidate_bundle_id') is not None or anchor.get('origin_kind') == 'CandidateHandle':
                raise ValueError('SOURCE_ORIGIN_NOT_VERIFIED')
            if cost is not None:
                before = cost.copy()
            if readers is None:
                meta = self._read_metadata(ctx, ref)
            else:
                meta = readers[0]()
                meter = self._read_cost.get()
                if meter is not None:
                    meter['metadata_reads'] += 1
            current = meta['version']
            self.sources[ref]['version'] = current
            if (anchor.get('namespace_fingerprint', meta['namespace_fingerprint']) != meta['namespace_fingerprint']
                    or anchor.get('tenant_id', ctx.binding.tenant_id) != ctx.binding.tenant_id
                    or anchor.get('owner', 'ChatShardStore') != 'ChatShardStore'):
                raise ValueError('SOURCE_ORIGIN_NOT_VERIFIED')
            row = None
            artifact = None
            if exact:
                if (not {'message_ref', 'message_revision', 'content_sha256', 'source_version'} <= anchor.keys()
                        or type(version) is not int or not 1 <= version <= current
                        or type(anchor['message_revision']) is not int or anchor['message_revision'] < 1):
                    raise ValueError('MESSAGE_PROVENANCE_INVALID')
                if readers is None:
                    row = (self.read_message(ctx, ref, anchor['message_ref']) if observe else
                           self._read_current_message(ctx, ref, anchor['message_ref'], include_origin=False))
                else:
                    row = readers[1](anchor['message_ref'])
                    self._charge_message_read(row)
                    if returned is not None:
                        returned.append((anchor['message_ref'],row))
                if row is None or any(row[k] != anchor[k] for k in ('message_revision', 'content_sha256')):
                    raise ValueError('MESSAGE_VERSION_CHANGED')
                for claimed, actual in (('author_id','member_id'), ('member_id','member_id'),
                        ('tenant_id','tenant_id'), ('app_id','app_id'), ('provider','provider'),
                        ('binding_id','binding_id'), ('chat_id','chat_id')):
                    if anchor.get(claimed) is not None and row.get(actual) != anchor[claimed]:
                        raise ValueError('MESSAGE_VERSION_CHANGED')
                # Use the body transaction's cut even if the earlier metadata read raced an append.
                current = row['source_version']
                if type(current) is not int or current < version:
                    raise ValueError('SOURCE_VERSION_CHANGED')
            elif type(version) is not int or current != version:
                raise ValueError('SOURCE_VERSION_CHANGED')
            if anchor.get('artifact_ref'):
                if not anchor.get('carrier_message_ref'):
                    raise ValueError('ARTIFACT_CARRIER_UNCONFIRMED')
                artifact = self.read_artifact(ctx, anchor['artifact_ref'])
                if artifact['version'] != anchor.get('version') or artifact['sha256'] != anchor.get('sha256'):
                    raise ValueError('ARTIFACT_VERSION_CHANGED')
                artifact_binding = artifact['_dependencies'][0]
                carrier = artifact_binding['carrier_message_ref']
                if anchor['carrier_message_ref'] != carrier:
                    raise ValueError('ARTIFACT_VERSION_CHANGED')
                if artifact['source_version'] != current:
                    raise ValueError('SOURCE_VERSION_CHANGED')
            if cost is None:
                continue
            object_ref = row['message_ref'] if row else ref
            descriptor = dict(owner='ChatShardStore', namespace=meta['namespace_fingerprint'],
                              source_ref=ref, object_ref=object_ref)
            fact = dict(canonical_source_id=descriptor, source_object_revision=None,
                        content_sha256=None, source_set_cut=current, readset=deepcopy(anchor),
                        field=field, permission_basis=self.authority.source_field_basis(ctx, field),
                        outcome='CURRENT', representation=None, span=None,
                        actual_read_cost={k: cost[k]-before[k] for k in cost})
            if row:
                fact.update(source_object_revision=row['message_revision'], content_sha256=row['content_sha256'],
                            representation=row['representation'], origin_kind='DirectRawHandle', candidate_bundle_id=None,
                            span=dict(unit='unicode_codepoint', start=0, end=len(row['content'])),
                            provenance=dict(author_id=row['member_id'], platform_revision=row['platform_revision'],
                                            issued_source_version=version))
            if artifact:
                descriptor.update(object_ref=artifact['artifact_ref'], object_kind='artifact')
                fact.update(source_object_revision=artifact['version'], content_sha256=artifact['sha256'],
                            representation=artifact_binding['representation'], origin_kind='DirectRawHandle', candidate_bundle_id=None,
                            span=dict(unit='unicode_codepoint', start=0, end=len(artifact['text'])),
                            provenance=dict(message_ref=carrier, author_id=artifact_binding['carrier_author'],
                                            platform_revision=artifact_binding['carrier_platform_revision'],
                                            issued_source_version=version))
                fact['artifact'] = dict(ref=artifact['artifact_ref'], revision=artifact['version'], digest=artifact['sha256'])
            facts.append(fact)
        return facts

    def input_text(self,ref):
        return self.shard_store.input_text(self.context(),'chat-current',ref)
    def close(self):
        if not self._borrowed_shard_store:self.shard_store.close()


_SOURCE_CATALOG_READERS=tuple((name,getattr(RuntimeSources,name))
    for name in ('projection_catalog','_catalog_descriptor','prepare_readset',
                 'validate_readset','validate_dependencies','_read_dependencies','_read_dependency_rows'))
