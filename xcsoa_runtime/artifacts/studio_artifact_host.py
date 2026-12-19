"""Concrete controlled host binding of existing source/approval/Outbox owners.

No new registry, database, listener, scheduler or transport permission. The
current C13 adapter accepts local synthetic transports only. Actual platform
installation remains a separate, explicitly reviewed host change.
"""
from dataclasses import asdict
import json
from pathlib import Path

from scripts.studio_sprint_online import ConsumerLease,local_path
from xcsoa_runtime.execution.archive_approvals import SQLiteArchiveApprovalOwner
from xcsoa_runtime.execution.attachment_contract import AttachmentBinding
from xcsoa_runtime.channels.feishu.feishu_attachment import AttachmentDelivery
from xcsoa_runtime.channels.feishu.feishu_attachment import FeishuAttachmentAdapter
from xcsoa_runtime.channels.feishu.feishu_attachment import current_artifact_revalidator
from xcsoa_runtime.execution.outbox import Intent
from xcsoa_runtime.execution.outbox import OutboxOwner
from xcsoa_runtime.auth import Verdict, identifier
from xcsoa_runtime.artifacts.current_artifact_read import CurrentArtifactReader
from xcsoa_runtime.workspace.runtime_assembly import RuntimeAssembly
from xcsoa_runtime.workspace.storage import canonical
from xcsoa_runtime.workspace.storage import digest


class ControlledArtifactHost:
    """Host-only methods, with fixed concrete authorization implementations.

    Configuration identifies permitted objects, approvers, scope, exact rights
    and a byte ceiling. It is pinned by the existing ConsumerLease GO hash.
    Formal transitions and disclosure need separate authenticated commands in
    the original SQLiteArchiveApprovalOwner. No approve=True callback exists.
    """
    def __init__(self, runtime, connection, *, config, config_sha256, lease, cache_root,
                 transport=None,prepared_client=None):
        fields={'schema','scope_sha256','approver_ids','artifact_ids','rights','max_bytes'}
        rights={'access_label','usage_label','license_ref','commercial_eligibility'}
        if (type(runtime) is not RuntimeAssembly or type(lease) is not ConsumerLease
                or type(config) is not dict or set(config)!=fields
                or config['schema']!='CONTROLLED_ARTIFACT_HOST_V1'
                or digest(config)!=config_sha256 or lease.go_sha256!=config_sha256
                or config['scope_sha256']!=digest(list(runtime.scope.key))
                or lease.scope_id!=config['scope_sha256'] or not lease.owns_path()
                or type(config['approver_ids']) is not list or not config['approver_ids']
                or not all(identifier(x) for x in config['approver_ids'])
                or type(config['artifact_ids']) is not list or not config['artifact_ids']
                or not all(identifier(x) for x in config['artifact_ids'])
                or type(config['rights']) is not dict or set(config['rights'])!=rights
                or config['rights']['access_label']!='PRIVATE'
                or config['rights']['usage_label']!='SANCTIONED_RETRIEVAL'
                or not identifier(config['rights']['license_ref'])
                or config['rights']['license_ref']=='UNKNOWN'
                or config['rights']['commercial_eligibility']!='internal-reference'
                or type(config['max_bytes']) is not int or config['max_bytes']<1):
            raise ValueError('PINNED_EXACT_CONTROLLED_ARTIFACT_HOST_REQUIRED')
        self.runtime=runtime
        # Sever caller-held mutable configuration references.
        self.config=json.loads(canonical(config));self.config_sha256=config_sha256;self.lease=lease
        if runtime.scope.key[0]=='FEISHU':
            from xcsoa_runtime.auth import FeishuOwnerReplyAuthority,OwnerArtifactControlGrant
            grant=getattr(runtime.authority,'artifact_control_grant',None)
            if (type(runtime.authority) is not FeishuOwnerReplyAuthority
                    or type(grant) is not OwnerArtifactControlGrant
                    or grant.host_config_sha256!=config_sha256):
                raise PermissionError('EXACT_ORIGINAL_M03_CONTROL_CONFIG_REQUIRED')
            from scripts.studio_artifact_control_policy import PinnedArtifactControlPolicy
            supplier=getattr(runtime.authority.artifact_control_config_sha256,'__self__',None)
            if (type(supplier) is not PinnedArtifactControlPolicy
                    or supplier.approval_owner.connection is not connection
                    or supplier.clock is not runtime.authority.clock):
                raise PermissionError('ORIGINAL_PERSISTENT_CONTROL_TIME_AND_CONFIG_REQUIRED')
        self.approvals=SQLiteArchiveApprovalOwner(connection,clock=runtime.authority.clock)
        if (transport is None)==(prepared_client is None):
            raise ValueError('ONE_EXPLICIT_EXISTING_ATTACHMENT_CLIENT_REQUIRED')
        self.adapter=(FeishuAttachmentAdapter(transport) if prepared_client is None else
            FeishuAttachmentAdapter.from_prepared_client(prepared_client,
                authorize_call=self.authorize_attachment_call,max_upload_bytes=self.config['max_bytes']))
        runtime.sources.bind_artifact_lifecycle(authorize_artifact=self.authorize_artifact,
            approve_transition=self.approve_transition,max_bytes=self.config['max_bytes'])
        self.reader=CurrentArtifactReader.from_source_catalog(runtime.sources,root=cache_root,
            authorize_file=self.authorize_file,max_bytes=self.config['max_bytes'])
        self.outbox=OutboxOwner(connection,authorize=self.authorize_outbox,
            clock=runtime.authority.clock,allow_commit=True)
        self._active_disclosure=None
        self._active_attachment=None
        self._active_transition=None
        self._active_recovery=None

    def current(self, ctx=None, *, command=False):
        if (not self.lease.owns_path() or self.lease.go_sha256!=self.config_sha256
                or digest(self.config)!=self.config_sha256):
            raise PermissionError('CURRENT_SINGLE_CONSUMER_AND_CONFIG_REQUIRED')
        runtime=self.runtime;c=runtime.controller
        context=runtime.current_context(c.focus) if ctx is None else ctx
        runtime.require_context(context,'STATE_COMMAND' if command else 'READ')
        if command and runtime.scope.key[0]=='FEISHU':
            from xcsoa_runtime.auth import OwnerArtifactControlGrant
            grant=getattr(runtime.authority,'artifact_control_grant',None)
            if type(grant) is not OwnerArtifactControlGrant or grant.host_config_sha256!=self.config_sha256:
                raise PermissionError('EXACT_ORIGINAL_M03_CONTROL_CONFIG_REQUIRED')
        if (digest(list(runtime.sources.scope_key(context)))!=self.config['scope_sha256']
                or context.principal_id not in self.config['approver_ids']
                or context.member_id!=context.principal_id or context.chat_type!='p2p'):
            raise PermissionError('CURRENT_CONFIGURED_ARTIFACT_OWNER_REQUIRED')
        return context

    def adopt_consumer_lease(self,replacement):
        """Retain this original runtime/DB/ports after explicit lease turnover.

        This is a host-only HOLD boundary, not resume, reconciliation, approval
        renewal or grant recovery. The old descriptor must already be closed;
        losing its pathname is insufficient evidence of retirement.
        """
        with self.runtime.controller.lock:
            if (type(replacement) is not ConsumerLease or self.lease.fd is not None
                    or replacement.path!=self.lease.path
                    or replacement.scope_id!=self.config['scope_sha256']
                    or replacement.go_sha256!=self.config_sha256 or not replacement.owns_path()
                    or digest(self.config)!=self.config_sha256
                    or self._active_disclosure is not None or self._active_transition is not None
                    or self._active_recovery is not None
                    or self.approvals.connection.in_transaction):
                raise PermissionError('EXPLICIT_SAME_SCOPE_RETIRED_CONSUMER_REQUIRED')
            ctx=self.runtime.current_context(self.runtime.controller.focus)
            self.runtime.require_context(ctx,'STATE_COMMAND')
            if (digest(list(self.runtime.sources.scope_key(ctx)))!=self.config['scope_sha256']
                    or ctx.principal_id not in self.config['approver_ids']
                    or ctx.member_id!=ctx.principal_id or ctx.chat_type!='p2p'):
                raise PermissionError('CURRENT_CONFIGURED_ARTIFACT_OWNER_REQUIRED')
            self.lease=replacement
            return dict(schema='ORIGINAL_CONTROLLED_LEASE_REBOUND_V1',status='HOLD',
                work_id=self.runtime.controller.focus,automatic_resume=False,
                source_recreated=False,outbox_recreated=False,approval_renewed=False)

    def authorize_artifact(self,ctx,binding,phase,operation=None):
        if (phase in ('INITIALIZE','CREATE_DRAFT','CONFIRMED','CURRENT','SUPERSEDED','ARCHIVED')
                and self.approvals.connection.in_transaction):
            raise PermissionError('SOURCE_MUTATION_REQUIRES_ORIGINAL_EXECUTION_BOUNDARY')
        self.current(ctx,command=phase in ('INITIALIZE','CREATE_DRAFT','CONFIRMED','CURRENT','SUPERSEDED','ARCHIVED'))
        aid=(binding or {}).get('artifact_id',(operation or {}).get('artifact_id'))
        if aid is not None and aid not in self.config['artifact_ids']:
            raise PermissionError('CONFIGURED_ARTIFACT_REQUIRED')
        if phase=='READ_BYTES' and (binding is None or any(
                binding.get(k)!=v for k,v in self.config['rights'].items())):
            raise PermissionError('EXACT_CONFIGURED_SOURCE_RIGHTS_REQUIRED')
        return True

    def authorize_file(self,ctx,binding,phase):
        self.current(ctx)
        return (binding.artifact_id in self.config['artifact_ids']
            and all(getattr(binding,k)==v for k,v in self.config['rights'].items()
                    if k!='commercial_eligibility'))

    def operation_binding(self,ctx,operation,details):
        self.current(ctx,command=True)
        c=self.runtime.controller;work=c.works.get(c.focus)
        if work is None or self.runtime.current_context(work['id'])!=ctx:
            raise PermissionError('CURRENT_ORIGINAL_ARTIFACT_WORK_REQUIRED')
        return dict(schema='ORIGINAL_ARTIFACT_HOST_OPERATION_V1',operation=operation,
            principal_id=ctx.principal_id,member_id=ctx.member_id,request_id=ctx.request_id,
            work_id=work['id'],revision=work['revision'],scope_sha256=self.config['scope_sha256'],
            purpose=ctx.purpose,audience_ref=ctx.audience_ref,details=details)

    def _request(self,operation,details):
        ctx=self.current(command=True);binding=self.operation_binding(ctx,operation,details)
        ref=self.approvals.request_bound_operation(binding,
            expires_at_ms=min(ctx.expires_at,self.runtime.authority._now()+60_000))
        return dict(approval_ref=ref,status=self.approvals.inspect(ref)['status'],binding=binding,
            binding_sha256=digest(binding),human_action=dict(action='artifact.approve',
                approval_ref=ref,binding_sha256=digest(binding)))

    def transition_details(self,artifact_id,version,to_state):
        if to_state not in ('CONFIRMED','CURRENT','SUPERSEDED','ARCHIVED'):
            raise ValueError('EXACT_SOURCE_LIFECYCLE_TRANSITION_REQUIRED')
        ctx=self.current(command=True);sources=self.runtime.sources
        row=sources.inspect_artifact_version(ctx,artifact_id,version)
        if row is None:raise ValueError('ORIGINAL_ARTIFACT_VERSION_REQUIRED')
        current=sources.resolve_current_artifact(ctx,artifact_id)
        prior=sources.inspect_artifact_version(ctx,artifact_id,current[0]['version']) if current else None
        return dict(artifact_id=artifact_id,version=version,sha256=row['sha256'],
            scope_sha256=row['scope_sha256'],purpose=row['purpose'],audience_ref=row['audience_ref'],
            expected_revision=row['revision'],expected_current=None if prior is None else
                {k:prior[k] for k in ('version','revision','sha256')},
            from_state=row['state'],to_state=to_state,
            binding_sha256=digest({k:v for k,v in row.items() if k not in ('state','revision','approval_ref')}),
            rights=dict(self.config['rights']) if to_state=='CONFIRMED' else None)

    def prepare_transition(self,artifact_id,version,to_state):
        return self._request('ARTIFACT_TRANSITION',self.transition_details(artifact_id,version,to_state))

    def _pending(self,ref):
        ctx=self.current(command=True)
        row=self.approvals.inspect(ref)
        if row is None:raise PermissionError('ORIGINAL_APPROVAL_REQUEST_REQUIRED')
        binding=json.loads(row['binding_json'])
        if self.operation_binding(ctx,binding.get('operation'),binding.get('details'))!=binding:
            raise PermissionError('CURRENT_APPROVAL_WORK_SCOPE_REQUIRED')
        return row,binding

    def _fresh_details(self,binding):
        d=binding['details']
        if binding['operation']=='ARTIFACT_TRANSITION':
            return self.transition_details(d['artifact_id'],d['version'],d['to_state'])
        if binding['operation']=='ATTACHMENT_DISCLOSURE':
            if d.get('kind')=='ORIGINAL_OUTBOX_RECOVERY_V1':
                return self._recovery_details(d['outbox_id'],action=d['action'],
                    expected_version=d['version'],expected_fencing_token=d['fencing_token'])[0]
            return self.delivery_details(d['binding']['artifact_id'])[0]
        raise PermissionError('EXACT_ARTIFACT_OPERATION_REQUIRED')

    def handle_approval(self,envelope):
        # Control events use the original adapter/M03 but never revise the Work
        # whose exact operation the human is approving.
        if self.runtime.scope.key[0]=='FEISHU':
            ctx=self.runtime.authority.begin_artifact_control(envelope,self.runtime.adapter)
        else:
            ctx=self.runtime.authority.begin(envelope,self.runtime.adapter)
        self.current(ctx,command=True)
        def unique(pairs):
            result={}
            for k,v in pairs:
                if k in result:raise ValueError('DUPLICATE_APPROVAL_COMMAND_FIELD')
                result[k]=v
            return result
        command=json.loads(envelope.message.content_text,object_pairs_hook=unique)
        if (type(command) is not dict or set(command)!={'action','approval_ref','binding_sha256'}
                or command['action'] not in ('artifact.approve','artifact.revoke')):
            raise ValueError('EXPLICIT_AUTHENTICATED_ARTIFACT_COMMAND_REQUIRED')
        row=self.approvals.inspect(command['approval_ref'])
        binding=json.loads(row['binding_json']) if row is not None else {}
        if (row is None or row['principal_id']!=ctx.principal_id
                or row['binding_sha256']!=command['binding_sha256']
                or binding.get('schema')!='ORIGINAL_ARTIFACT_HOST_OPERATION_V1'
                or binding.get('operation') not in ('ARTIFACT_TRANSITION','ATTACHMENT_DISCLOSURE')
                or binding.get('scope_sha256')!=self.config['scope_sha256']
                or binding.get('audience_ref')!=ctx.audience_ref):
            raise PermissionError('EXACT_ARTIFACT_APPROVAL_REQUEST_REQUIRED')
        evidence=dict(event_id=envelope.event_id,payload_sha256=envelope.payload_hash,
            sender_id=ctx.principal_id,binding_id=ctx.binding.binding_id,
            authenticated_at_ms=ctx.authenticated_at,action=command['action'])
        if command['action']=='artifact.revoke':
            self.approvals.revoke(row['approval_ref'],approver_id=ctx.principal_id,evidence=evidence)
            return dict(status='REVOKED',approval_ref=row['approval_ref'])
        self._pending(command['approval_ref'])
        if self._fresh_details(binding)!=binding['details']:
            raise PermissionError('ARTIFACT_APPROVAL_REQUEST_CHANGED')
        self.approvals.approve(row['approval_ref'],binding=binding,approver_id=ctx.principal_id,evidence=evidence)
        return dict(status='APPROVED',approval_ref=row['approval_ref'])

    def approve_transition(self,ctx,operation):
        details={k:v for k,v in operation.items() if k!='approval_ref'}
        binding=self.operation_binding(ctx,'ARTIFACT_TRANSITION',details)
        active=self._active_transition
        return (active is not None and active[0]==digest(binding)
            and self.approvals.valid_bound_grant(active[1],operation['approval_ref'],binding))

    def transition(self,approval_ref):
        _,binding=self._pending(approval_ref);d=binding['details']
        if binding['operation']!='ARTIFACT_TRANSITION' or self._fresh_details(binding)!=d:
            raise PermissionError('CURRENT_EXACT_ARTIFACT_TRANSITION_REQUIRED')
        with self.runtime.controller.lock:
            if self._active_transition is not None:raise PermissionError('ONE_ORIGINAL_TRANSITION_ATTEMPT_REQUIRED')
            token=self.approvals.consume_bound_operation(approval_ref,binding)
            if token is None:raise PermissionError('CURRENT_SESSION_TRANSITION_CAPABILITY_REQUIRED')
            self._active_transition=(digest(binding),token)
            try:
                return self.runtime.sources.transition_artifact(self.current(command=True),d['artifact_id'],d['version'],
                    expected_revision=d['expected_revision'],expected_current=d['expected_current'],
                    to_state=d['to_state'],approval_ref=approval_ref,rights=d['rights'])
            finally:
                self._active_transition=None
                self.approvals.valid_bound_operation(approval_ref,binding)

    def delivery_metadata(self,artifact_id):
        ctx=self.current(command=True);c=self.runtime.controller;w=c.works[c.focus]
        rows=self.runtime.sources.resolve_current_artifact(ctx,artifact_id)
        if len(rows)!=1:raise PermissionError('ONE_ORIGINAL_CURRENT_ARTIFACT_REQUIRED')
        b=self.runtime.sources.inspect_artifact_version(ctx,artifact_id,rows[0]['version'])
        if (b is None or b['state']!='CURRENT' or b['sha256']!=rows[0]['sha256']
                or any(b.get(k)!=v for k,v in self.config['rights'].items())
                or type(b['size']) is not int or not 1<=b['size']<=self.config['max_bytes']):
            raise PermissionError('CURRENT_ORIGINAL_SOURCE_METADATA_REQUIRED')
        binding=AttachmentBinding(b['artifact_id'],b['version'],'source-bytes-'+b['sha256'],b['sha256'],b['size'],
            b['filename'],'current-chat-'+digest([list(self.runtime.scope.key),ctx.audience_ref]),
            ctx.audience_ref,'chat_id',ctx.audience_ref).checked()
        anchors=[dict(a,host_work_id=w['id'],host_input_revision=w['revision'])
                 for a in json.loads(b['provenance_json'])]
        return dict(binding=binding.as_dict(),source_bindings=anchors)

    def delivery_details(self,artifact_id):
        details=self.delivery_metadata(artifact_id);ctx=self.current(command=True)
        selection=self.reader.select(ctx,artifact_id);prepared=self.reader.read_selected(ctx,selection)
        b=selection.binding;expected=AttachmentBinding(**details['binding']).checked()
        if (b.artifact_id!=expected.artifact_id or b.version!=expected.artifact_version
                or b.sha256!=expected.sha256 or b.filename!=expected.file_name):
            raise PermissionError('CURRENT_SOURCE_METADATA_CHANGED_BEFORE_BYTES')
        expected.check_bytes(prepared.raw,max_bytes=self.config['max_bytes'])
        if self.delivery_metadata(artifact_id)!=details:
            raise PermissionError('CURRENT_SOURCE_METADATA_CHANGED_AFTER_BYTES')
        return details,prepared

    def prepare_delivery(self,artifact_id):
        details,_=self.delivery_details(artifact_id)
        return self._request('ATTACHMENT_DISCLOSURE',details)

    def _delivery_binding(self,ctx,intent):
        refs={a.get('host_delivery_approval_ref') for a in intent.source_bindings}
        if len(refs)!=1 or not identifier(next(iter(refs))):
            raise PermissionError('ONE_EXACT_DISCLOSURE_APPROVAL_REQUIRED')
        ref=next(iter(refs));row,binding=self._pending(ref)
        if (binding['operation']!='ATTACHMENT_DISCLOSURE'
                or set(binding['details'])!={'binding','source_bindings'}
                or not self.approvals.valid_bound_operation(ref,binding)):
            raise PermissionError('CURRENT_EXACT_DISCLOSURE_APPROVAL_REQUIRED')
        details=binding['details'];AttachmentBinding(**details['binding']).checked()
        anchors=[{k:v for k,v in a.items() if k!='host_delivery_approval_ref'} for a in intent.source_bindings]
        expected=details['binding']
        if (anchors!=details['source_bindings'] or intent.request_id!=ctx.request_id
                or intent.purpose!=ctx.purpose or intent.policy_version!=ctx.policy_version
                or intent.object_version!=expected['artifact_version']
                or intent.audience_ref!=expected['audience_ref']
                or intent.payload_ref!=expected['payload_ref'] or intent.payload_hash!=expected['sha256']
                or intent.recipient_binding_id!=expected['recipient_binding_id']
                or self.delivery_metadata(intent.object_id)!=details):
            raise PermissionError('CURRENT_EXACT_DISCLOSURE_APPROVAL_REQUIRED')
        return ref,binding

    def authorize_outbox(self,ctx,operation,intent):
        self.current(ctx)
        if operation=='READ':return True
        if self._active_recovery is not None and operation in (
                'COMMIT','RECONCILE','RECOVER_ATTACHMENT','RECOVER_ATTACHMENT_COMMIT'):
            return self._authorize_recovery(ctx,operation,intent)
        if operation not in ('PROPOSE','COMMIT','CANCEL'):return False
        self.current(ctx,command=True)
        # Original claim/start perform a namespace preflight, then re-admit the
        # actual stored Intent inside their transaction before mutating a row.
        if intent is None:return operation in ('COMMIT','CANCEL')
        if type(intent) is not Intent:return False
        if intent.operation!='ATTACHMENT':return False
        self.runtime.sources.validate_dependencies(ctx,list(intent.source_bindings))
        ref,binding=self._delivery_binding(ctx,intent)
        if operation=='COMMIT':
            active=self._active_disclosure
            if (active is None or active[0]!=digest(asdict(intent))
                    or not self.approvals.valid_bound_grant(active[1],ref,binding)):
                raise PermissionError('DURABLY_CONSUMED_CURRENT_DISCLOSURE_GRANT_REQUIRED')
        a=self.runtime.authority;fence=object();now=a._now()
        decision=a.authorize_send(ctx,intent.audience_ref,intent.payload_hash,fence)
        return (a.valid_send_decision(decision,ctx,intent.audience_ref,intent.payload_hash,fence,now)
                and decision.access.decision is Verdict.ALLOW)

    def authorize_attachment_call(self,operation,persisted_key,facts):
        """Concrete original-owner admission immediately before prepared POST.

        No inactive/direct-codec permissive path. A token/session does not prove
        any current artifact, recipient, operation, lease or source permission.
        """
        active=self._active_attachment
        if active is None or operation not in ('UPLOAD','SEND'):return False
        ctx=active['ctx'];intent=active['intent'];self.current(ctx,command=True)
        if self.authorize_outbox(ctx,'COMMIT',intent) is not True:return False
        row=self.outbox.inspect(ctx,active['outbox_id']);step=self.outbox.attachment(ctx,active['outbox_id'])
        if (row is None or step is None or row['state']!='SENDING'
                or row['fencing_token']!=active['fencing_token'] or row['attempt']!=active['attempt']
                or row['lease_owner']!='original-controlled-artifact-host'
                or type(row['lease_until']) is not int or self.runtime.authority._now()>=row['lease_until']
                or step['phase']!=('UPLOADING' if operation=='UPLOAD' else 'SENDING')
                or persisted_key!=step[('upload' if operation=='UPLOAD' else 'send')+'_request_key']):
            return False
        binding=AttachmentBinding(**json.loads(step['binding_json'])).checked()
        prepared=self.reader.revalidate_for_send(ctx,active['prepared'],
            phase='before_upload' if operation=='UPLOAD' else 'before_send')
        binding.check_bytes(prepared.raw,max_bytes=self.config['max_bytes'])
        if operation=='UPLOAD':
            expected=dict(file_type='stream',file_name=binding.file_name,bytes=binding.size,sha256=binding.sha256)
        else:
            expected=dict(receive_id_type=binding.receive_id_type,receive_id=binding.receive_id,msg_type='file',
                content=canonical(dict(file_key=step['file_key'])),uuid=step['send_request_key'],file_key=step['file_key'])
        if type(facts) is not dict or facts!=expected:return False
        if (self.outbox.inspect(ctx,active['outbox_id'])!=row
                or self.outbox.attachment(ctx,active['outbox_id'])!=step):return False
        return self.authorize_outbox(ctx,'COMMIT',intent) is True

    def reserve_delivery(self,approval_ref):
        proposal,binding=self._pending(approval_ref);d=binding['details'];ctx=self.current(command=True)
        if (binding['operation']!='ATTACHMENT_DISCLOSURE' or set(d)!={'binding','source_bindings'}
                or not self.approvals.valid_bound_operation(approval_ref,binding)
                or self.delivery_metadata(d['binding']['artifact_id'])!=d):
            raise PermissionError('CURRENT_EXACT_DISCLOSURE_APPROVAL_REQUIRED')
        b=AttachmentBinding(**d['binding']).checked()
        anchors=tuple(dict(a,host_delivery_approval_ref=approval_ref) for a in d['source_bindings'])
        intent=Intent('ATTACHMENT',b.artifact_id,b.artifact_version,b.recipient_binding_id,
            b.audience_ref,ctx.purpose,b.payload_ref,b.sha256,anchors,ctx.policy_version,
            proposal['requested_at_ms'],ctx.request_id)
        return self.outbox.reserve_attachment(ctx,intent,b)

    def dispatch(self,outbox_id):
        ctx=self.current(command=True);row=self.outbox.inspect(ctx,outbox_id)
        if row is None:raise ValueError('ORIGINAL_OUTBOX_ROW_REQUIRED')
        intent=Intent(**dict(json.loads(row['intent_json']),source_bindings=tuple(json.loads(row['intent_json'])['source_bindings'])))
        ref,approval_binding=self._delivery_binding(ctx,intent)
        if row['state'] not in ('PENDING','RETRY_WAIT'):
            raise ValueError('ORIGINAL_OUTBOX_RECONCILIATION_REQUIRED')
        with self.runtime.controller.lock:
            if self._active_disclosure is not None:raise PermissionError('ONE_ORIGINAL_DISCLOSURE_ATTEMPT_REQUIRED')
            token=self.approvals.consume_bound_operation(ref,approval_binding)
            if token is None:raise PermissionError('DISCLOSURE_APPROVAL_ALREADY_CONSUMED_OR_EXPIRED')
            self._active_disclosure=(digest(asdict(intent)),token)
            try:
                details,prepared=self.delivery_details(intent.object_id)
                if details!=approval_binding['details']:
                    raise PermissionError('CURRENT_EXACT_DISCLOSURE_APPROVAL_REQUIRED')
                def destination(context,binding,phase):return self.authorize_outbox(context,'COMMIT',intent)
                driver=AttachmentDelivery(self.outbox,self.adapter,revalidate=current_artifact_revalidator(
                    self.reader,prepared,authorize_destination=destination),max_upload_bytes=self.config['max_bytes'])
                self._active_attachment=dict(ctx=ctx,intent=intent,outbox_id=outbox_id,prepared=prepared,
                    fencing_token=row['fencing_token']+1,attempt=row['attempt']+1)
                return driver.dispatch(ctx,outbox_id,prepared.raw,worker='original-controlled-artifact-host')
            finally:
                self._active_disclosure=None
                self._active_attachment=None
                # Persist any expiry observed inside a rolled-back Outbox
                # transaction. A crash before this point still cannot reissue
                # the already consumed ephemeral attempt grant.
                self.approvals.valid_bound_operation(ref,approval_binding)

    def _recovery_identities(self):
        """Bind existing stores, not a new recovery database or registry."""
        runtime=self.runtime.controller.journal.root.parent
        execution=Path(self.approvals.connection.execute('PRAGMA database_list').fetchone()[2])
        paths=dict(runtime=runtime,descriptor=runtime/'runtime_scope.json',
            journal=self.runtime.controller.journal.root/'events.jsonl',execution=execution,
            source=self.runtime.sources.shard_store._path('chat-current'),
            cache=self.reader.root,consumer=self.lease.path)
        result={}
        for name,path in paths.items():
            path=local_path(path);info=path.stat()
            result[name]=dict(path=str(path),device=info.st_dev,inode=info.st_ino)
        return result

    def _recovery_details(self,outbox_id,*,action,expected_version,expected_fencing_token,read_bytes=True):
        ctx=self.current(command=True)
        if (not identifier(outbox_id) or action not in ('RECONCILE_ONLY','CONTINUE_PROVEN_NOT_SENT')
                or type(expected_version) is not int or expected_version<1
                or type(expected_fencing_token) is not int or expected_fencing_token<0):
            raise ValueError('EXACT_ORIGINAL_RECOVERY_CAS_REQUIRED')
        row=self.outbox.inspect(ctx,outbox_id);step=self.outbox.attachment(ctx,outbox_id)
        if (row is None or step is None or row['version']!=expected_version
                or row['fencing_token']!=expected_fencing_token):
            raise PermissionError('ORIGINAL_RECOVERY_CHECKPOINT_CHANGED')
        expired=(row['state'] in ('LEASED','SENDING') and type(row['lease_until']) is int
            and row['lease_until']<=self.runtime.authority._now())
        if action=='RECONCILE_ONLY':
            allowed=row['state']=='UNKNOWN_DELIVERY' or expired and row['state']=='SENDING'
        else:
            allowed=((row['state']=='PENDING' and row['attempt']==0 and step['phase']=='READY')
                or (row['state']=='RETRY_WAIT' and row['last_error'] in
                    ('PROVEN_NOT_SENT','RECONCILED_NO_MESSAGE_EFFECT')
                    and step['phase'] in ('READY','UPLOAD_REJECTED','UPLOADED'))
                or expired and row['state']=='LEASED')
            if row['state']=='PENDING' and not allowed:
                # An original targeted LEASED recovery can preserve a prior
                # proven-no-message retry checkpoint with attempt > 0. Only its
                # exact existing owner event authorizes this state provenance.
                event=self.approvals.connection.execute("SELECT detail_json FROM execution_events WHERE outbox_id=? AND event='TARGETED_EXPIRED_ATTACHMENT_RECOVERY' ORDER BY seq DESC LIMIT 1",
                    (outbox_id,)).fetchone()
                witness=json.loads(event[0]) if event else {}
                allowed=(row['last_error'] in ('PROVEN_NOT_SENT','RECONCILED_NO_MESSAGE_EFFECT')
                    and step['phase'] in ('READY','UPLOAD_REJECTED','UPLOADED')
                    and witness.get('previous_state')=='LEASED' and witness.get('state')=='PENDING'
                    and witness.get('fencing_token')==row['fencing_token']
                    and witness.get('previous_version')==row['version']-1
                    and witness.get('attachment_checkpoint_sha256')==digest(step))
            allowed=allowed and row['attempt']<3 and row['provider_message_id'] is None
        if not allowed:raise PermissionError('PROVEN_NO_NEW_MESSAGE_OR_EXPLICIT_RECONCILIATION_REQUIRED')
        intent=self.outbox._intent(row)
        if intent.operation!='ATTACHMENT':raise PermissionError('ORIGINAL_ATTACHMENT_RECOVERY_REQUIRED')
        if expired:
            # Ask the original C13 proof implementation; never duplicate its
            # durable no-call witness or infer absence from lease expiry.
            proof=getattr(type(self.outbox),'_recovery_attachment_proof',None)
            if not callable(proof):raise PermissionError('ORIGINAL_TARGETED_RECOVERY_PORT_REQUIRED')
            proof(self.outbox,row,intent,step)
            if row['state']=='LEASED':self.outbox._recovery_unstarted_attachment_proof(row,step)
        if read_bytes:details,prepared=self.delivery_details(intent.object_id)
        else:details=self.delivery_metadata(intent.object_id);prepared=None
        anchors=[{k:v for k,v in a.items() if k!='host_delivery_approval_ref'} for a in intent.source_bindings]
        expected=details['binding'];stored=AttachmentBinding(**json.loads(step['binding_json'])).checked()
        old_refs={a.get('host_delivery_approval_ref') for a in intent.source_bindings}
        if (len(old_refs)!=1 or not identifier(next(iter(old_refs)))
                or stored.as_dict()!=expected or anchors!=details['source_bindings']
                or intent.purpose!=ctx.purpose or intent.policy_version!=ctx.policy_version
                or intent.object_version!=expected['artifact_version']
                or intent.audience_ref!=expected['audience_ref'] or intent.payload_ref!=expected['payload_ref']
                or intent.payload_hash!=expected['sha256']
                or intent.recipient_binding_id!=expected['recipient_binding_id']):
            raise PermissionError('CURRENT_ORIGINAL_RECOVERY_BYTES_WORK_AND_RECIPIENT_REQUIRED')
        self.runtime.sources.validate_dependencies(ctx,list(intent.source_bindings))
        return dict(kind='ORIGINAL_OUTBOX_RECOVERY_V1',action=action,outbox_id=outbox_id,
            action_run_id=row['action_run_id'],namespace=row['namespace'],idempotency_key=row['idempotency_key'],
            intent_sha256=digest(asdict(intent)),original_request_id=intent.request_id,
            prior_disclosure_approval_ref=next(iter(old_refs)),version=row['version'],
            fencing_token=row['fencing_token'],attempt=row['attempt'],state=row['state'],
            lease_owner=row['lease_owner'],lease_until=row['lease_until'],
            attachment_sha256=digest(step),attachment=step,identities=self._recovery_identities(),
            current=details),prepared

    def prepare_delivery_recovery(self,outbox_id,*,action,expected_version,expected_fencing_token):
        """A distinct proposal in the original ApprovalOwner, never a renewal.

        The preserved Intent/request/checkpoint and a fresh current Work/actor
        are bound together. This neither reserves a row nor resumes an attempt.
        """
        details,_=self._recovery_details(outbox_id,action=action,expected_version=expected_version,
            expected_fencing_token=expected_fencing_token)
        return self._request('ATTACHMENT_DISCLOSURE',details)

    def _authorize_recovery(self,ctx,operation,intent):
        self.current(ctx,command=True);active=self._active_recovery
        if active is None:return False
        binding=active['binding'];d=binding['details']
        if (self.operation_binding(ctx,'ATTACHMENT_DISCLOSURE',d)!=binding
                or not self.approvals.valid_bound_grant(active['token'],active['ref'],binding)
                or self._recovery_identities()!=d['identities']):return False
        expiry=d['state'] in ('LEASED','SENDING')
        allowed_operations=({'RECONCILE','RECOVER_ATTACHMENT'} if expiry else
            {'RECONCILE'} if d['action']=='RECONCILE_ONLY' else {'COMMIT'})
        if expiry and d['state']=='LEASED':allowed_operations|={'RECOVER_ATTACHMENT_COMMIT','COMMIT'}
        if operation not in allowed_operations:return False
        # Original claim/start use a preflight with no Intent, then the actual
        # exact stored Intent inside their SQLite transaction before mutation.
        if intent is None:return operation=='COMMIT'
        if type(intent) is not Intent or digest(asdict(intent))!=d['intent_sha256']:return False
        row=self.outbox.inspect(ctx,d['outbox_id']);step=self.outbox.attachment(ctx,d['outbox_id'])
        if (row is None or step is None or row['namespace']!=d['namespace']
                or row['action_run_id']!=d['action_run_id'] or row['idempotency_key']!=d['idempotency_key']
                or row['intent_json']!=canonical(asdict(intent))):return False
        current=self.delivery_metadata(intent.object_id)
        if current!=d['current']:return False
        self.runtime.sources.validate_dependencies(ctx,list(intent.source_bindings))
        baseline=(row['state']==d['state'] and row['version']==d['version']
            and row['fencing_token']==d['fencing_token'] and row['attempt']==d['attempt']
            and row['lease_owner']==d['lease_owner'] and row['lease_until']==d['lease_until']
            and digest(step)==d['attachment_sha256'])
        if expiry:
            if not baseline or type(row['lease_until']) is not int or row['lease_until']>self.runtime.authority._now():
                return False
            if operation not in ('COMMIT','RECOVER_ATTACHMENT_COMMIT'):return True
        elif operation=='RECONCILE':return baseline
        leased=(row['state']=='LEASED' and row['version']==d['version']+1
            and row['fencing_token']==d['fencing_token']+1 and row['attempt']==d['attempt']
            and digest(step)==d['attachment_sha256'])
        sending=(row['state']=='SENDING' and row['version']==d['version']+2
            and row['fencing_token']==d['fencing_token']+1 and row['attempt']==d['attempt']+1)
        if not expiry and (leased or sending):
            if (row['lease_owner']!='original-controlled-artifact-host' or type(row['lease_until']) is not int
                    or self.runtime.authority._now()>=row['lease_until']):return False
            original=d['attachment']
            if any(step[k]!=original[k] for k in ('outbox_id','binding_json','upload_request_key','send_request_key')):
                return False
            if original['phase']=='UPLOADED' and (step['file_key']!=original['file_key']
                    or step['phase'] not in ('UPLOADED','SENDING')):return False
        if not (baseline or leased or sending):return False
        a=self.runtime.authority;fence=object();now=a._now()
        decision=a.authorize_send(ctx,intent.audience_ref,intent.payload_hash,fence)
        return (a.valid_send_decision(decision,ctx,intent.audience_ref,intent.payload_hash,fence,now)
                and decision.access.decision is Verdict.ALLOW)

    def recover_delivery(self,outbox_id,*,approval_ref,expected_version,expected_fencing_token):
        """One explicitly approved attempt/reconciliation over the old row.

        No new Intent, request rewrite, reservation, key or file upload reset.
        UNKNOWN cannot enter the continuation path; reconciliation is separate.
        """
        _,binding=self._pending(approval_ref);d=binding['details']
        if (binding['operation']!='ATTACHMENT_DISCLOSURE' or d.get('kind')!='ORIGINAL_OUTBOX_RECOVERY_V1'
                or d.get('outbox_id')!=outbox_id or d.get('version')!=expected_version
                or d.get('fencing_token')!=expected_fencing_token
                or type(expected_version) is not int or type(expected_fencing_token) is not int):
            raise PermissionError('EXACT_NEW_ORIGINAL_RECOVERY_APPROVAL_REQUIRED')
        ctx=self.current(command=True)
        with self.runtime.controller.lock:
            if self._active_disclosure is not None or self._active_recovery is not None:
                raise PermissionError('ONE_ORIGINAL_RECOVERY_ATTEMPT_REQUIRED')
            current,prepared=self._recovery_details(outbox_id,action=d['action'],expected_version=expected_version,
                expected_fencing_token=expected_fencing_token,read_bytes=False)
            if current!=d:raise PermissionError('ORIGINAL_RECOVERY_CHECKPOINT_CHANGED')
            token=self.approvals.consume_bound_operation(approval_ref,binding)
            if token is None:raise PermissionError('CURRENT_SESSION_RECOVERY_CAPABILITY_REQUIRED')
            intent=self.outbox._intent(self.outbox.inspect(ctx,outbox_id))
            self._active_recovery=dict(binding=binding,token=token,ref=approval_ref)
            expiry=d['state'] in ('LEASED','SENDING')
            try:
                if expiry:
                    method=getattr(type(self.outbox),'recover_expired_attachment',None)
                    if not callable(method):raise PermissionError('ORIGINAL_TARGETED_RECOVERY_PORT_REQUIRED')
                    result=method(self.outbox,ctx,outbox_id,expected_version=expected_version,
                        expected_fencing_token=expected_fencing_token)
                else:
                    details,prepared=self.delivery_details(intent.object_id)
                    if details!=d['current']:raise PermissionError('ORIGINAL_RECOVERY_CHECKPOINT_CHANGED')
                    def destination(context,attachment,phase):return self.authorize_outbox(context,'COMMIT',intent)
                    driver=AttachmentDelivery(self.outbox,self.adapter,revalidate=current_artifact_revalidator(
                        self.reader,prepared,authorize_destination=destination),max_upload_bytes=self.config['max_bytes'])
                    if d['action']=='RECONCILE_ONLY':result=driver.reconcile(ctx,outbox_id)
                    else:
                        self._active_attachment=dict(ctx=ctx,intent=intent,outbox_id=outbox_id,prepared=prepared,
                            fencing_token=d['fencing_token']+1,attempt=d['attempt']+1)
                        result=driver.dispatch(ctx,outbox_id,prepared.raw,worker='original-controlled-artifact-host')
                return dict(schema='ORIGINAL_CONTROLLED_RECOVERY_RESULT_V1',
                    status='FENCED_TO_UNKNOWN' if expiry and result['state']=='UNKNOWN_DELIVERY' else
                        'HOLD' if result['state']=='UNKNOWN_DELIVERY' else 'APPLIED',
                    action=d['action'],row=result,automatic_retry=False,ack_created=False)
            finally:
                self._active_recovery=None;self._active_attachment=None
                self.approvals.valid_bound_operation(approval_ref,binding)
