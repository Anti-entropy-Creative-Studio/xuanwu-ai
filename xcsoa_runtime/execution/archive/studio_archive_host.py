"""Trusted archive host adapter: original capture, P4 and CORE-EXEC owners.

No live listener/UI, implicit approval, test fixture or model call is installed.
"""
import json
from types import SimpleNamespace
import uuid

from xcsoa_runtime.auth import ArchiveCommitAuthority
from xcsoa_runtime.execution.archive_approvals import SQLiteArchiveApprovalOwner
from xcsoa_runtime.channels.feishu.p6_feishu_read import P6FeishuReadDriver
from xcsoa_runtime.workspace.storage import digest
from xcsoa_runtime.execution.archive.studio_archive_commit import archive_commit_binding
from xcsoa_runtime.execution.archive.studio_archive_commit import authorize_archive_execution
from xcsoa_runtime.execution.archive.studio_archive_commit import commit_observed_archive


class RuntimeArchiveCapture:
    """Non-channel hosts reuse P6's exact artifact/read-chain validator.

    The producer does not invent native receipts. Offline providers fail closed;
    explicit wire doubles in tests remain labelled synthetic evidence.
    """
    _artifact=P6FeishuReadDriver._artifact
    _read_chain=P6FeishuReadDriver._read_chain

    def __init__(self, runtime):
        self.runtime=runtime
        self._runtime_options=SimpleNamespace(tool_keys=tuple(
            r.tool_key for r in runtime.controller.directory.registry.records()))

    def capture(self, ports, work_id, revision):
        c=self.runtime.controller
        with c.lock:
            ctx=self.runtime.current_context(work_id)
            authorize_archive_execution(self.runtime,ports,ctx,'READ',work_id=work_id,revision=revision)
            w=c.works[work_id]
            prior=[r for r in c.journal.rows if r['kind']=='p6_local_capture'
                and r.get('work_id')==work_id and r.get('revision')==revision]
            if prior:return prior[-1]['capture']  # subsequent validator rejects tampering; never repair
            observations,next_inputs=self._read_chain(w,ctx)
            ends=[r for r in c.journal.rows if r['kind']=='model_end'
                and r.get('work_id')==work_id and r.get('revision')==revision]
            native=[dict(seq=r['seq'],output=r['output'],
                request_number=r.get('provider_evidence',{}).get('request_number'),
                serialized_body_sha256=r.get('provider_evidence',{}).get('serialized_body_sha256'))
                for r in ends if r.get('provider_evidence',{}).get('backend_started') is True
                and r.get('provider_evidence',{}).get('backend_completed') is True
                and r.get('provider_evidence',{}).get('status')=='SUCCESS']
            if not native or len(native)!=len(ends):raise ValueError('QUALIFIED_ARCHIVE_CAPTURE_REQUIRED')
            full=bool(observations) and all(any(v['status']=='FULL_OBSERVATION'
                for v in o['wire_visibility']) for o in observations)
            partial=bool(observations) and all(any(v['status'] in ('FULL_OBSERVATION','SELECTED_SPANS_ONLY')
                for v in o['wire_visibility']) for o in observations)
            if not partial:raise ValueError('QUALIFIED_ARCHIVE_CAPTURE_REQUIRED')
            level='NATIVE_EVIDENCE_READ_CHAIN' if full else 'NATIVE_SELECTED_SPANS_ONLY'
            value=dict(work_id=work_id,input_revision=revision,answer=w['result']['answer'],
                scope_fingerprint=digest(self.runtime.scope.key),latest_message_ref=w['inputs'][-1]['message_ref'],
                observations=observations,next_model_input_refs=next_inputs,native_refs=native,level=level,
                source_semantics='NOT_EVALUATED_BY_DRIVER',transport='HOST_EVIDENCE_NOT_A_PLATFORM_RECEIPT',
                external_send='NOT_ASSEMBLED',business_acceptance='NOT_EVALUATED',
                evidence_basis='AUTHORIZED_TOOL_OBSERVATIONS',read_qualification=True)
            ref=c.journal.artifact('p6_captures/'+uuid.uuid4().hex+'.json',value)
            c.journal.event('p6_local_capture',work_id=work_id,revision=revision,
                capture=ref,level=level,external_send=False)
            return ref


def _command(text):
    def unique(pairs):
        value={}
        for k,v in pairs:
            if k in value:raise ValueError('DUPLICATE_APPROVAL_COMMAND_FIELD')
            value[k]=v
        return value
    if type(text) is not str or not 1<=len(text)<=2048:raise ValueError('EXPLICIT_ARCHIVE_COMMAND_REQUIRED')
    command=json.loads(text,object_pairs_hook=unique)
    if (type(command) is not dict or set(command) not in ({'action','approval_ref','binding_sha256'},
                {'action','approval_ref','binding_sha256','view_sha256','view_version'})
            or command['action'] not in ('archive.approve','archive.revoke')):
        raise ValueError('EXPLICIT_ARCHIVE_COMMAND_REQUIRED')
    if 'view_sha256' in command and (type(command['view_sha256']) is not str
            or len(command['view_sha256'])!=64 or type(command['view_version']) is not int or command['view_version']<1):
        raise ValueError('EXACT_APPROVAL_VIEW_VERSION_REQUIRED')
    return command


class ArchiveApprovalHost:
    """Each plan requires a separate authenticated Owner command.

    approver_ids comes from existing host Owner configuration, never model input.
    handle() is a control endpoint, before model ingress; raw text/booleans are
    insufficient. Live routing of that endpoint requires its own reviewed host
    installation. No endpoint is automatically registered by this constructor.
    """
    def __init__(self, runtime, ports, owner, *, approver_ids):
        if (type(owner) is not SQLiteArchiveApprovalOwner or ports.runtime is not runtime
                or owner.clock is not runtime.authority.clock
                or type(approver_ids) is not frozenset or not approver_ids):
            raise ValueError('ORIGINAL_HOST_APPROVAL_BINDINGS_REQUIRED')
        self.runtime=runtime;self.ports=ports;self.owner=owner;self.approver_ids=approver_ids
        self.authority=ArchiveCommitAuthority(runtime.authority,host_approvals=owner)

    def prepare(self, work_id, revision, root, *, ttl_ms=60_000):
        if type(ttl_ms) is not int or not 0<ttl_ms<=300_000:raise ValueError('BOUNDED_APPROVAL_TTL_REQUIRED')
        c=self.runtime.controller
        with c.lock:
            ctx=self.runtime.current_context(work_id)
            if ctx.principal_id not in self.approver_ids:raise PermissionError('CONFIGURED_OWNER_REQUIRED')
            RuntimeArchiveCapture(self.runtime).capture(self.ports,work_id,revision)
            binding=archive_commit_binding(self.runtime,self.ports,ctx,c.works[work_id],revision,root)
            ref=self.owner.request(binding,expires_at_ms=min(self.runtime.authority._now()+ttl_ms,ctx.expires_at))
            record=self.owner.inspect(ref)
            return dict(approval_ref=ref,binding=binding,binding_sha256=digest(binding),
                expires_at_ms=record['expires_at_ms'],status=record['status'],
                human_action=dict(action='archive.approve',approval_ref=ref,binding_sha256=digest(binding)))

    def handle(self, envelope):
        """Authenticate an explicit structured Owner action without revising Work."""
        ctx=self.runtime.authority.begin(envelope,self.runtime.adapter)
        self.runtime.require_context(ctx,'READ')
        if (ctx.principal_id not in self.approver_ids or ctx.member_id!=ctx.principal_id
                or ctx.chat_type!='p2p'):
            raise PermissionError('AUTHENTICATED_ARCHIVE_OWNER_REQUIRED')
        command=_command(envelope.message.content_text)
        c=self.runtime.controller
        with c.lock:
            row=self.owner.inspect(command['approval_ref'])
            if (row is None or row['principal_id']!=ctx.principal_id
                    or row['binding_sha256']!=command['binding_sha256']):
                raise PermissionError('EXACT_ARCHIVE_APPROVAL_REQUEST_REQUIRED')
            binding=json.loads(row['binding_json'])
            binding['bundle_ids']=tuple(binding['bundle_ids']);binding['parent_identity']=tuple(binding['parent_identity'])
            evidence=dict(event_id=envelope.event_id,payload_sha256=envelope.payload_hash,
                sender_id=ctx.principal_id,binding_id=ctx.binding.binding_id,
                authenticated_at_ms=ctx.authenticated_at,action=command['action'])
            if 'view_sha256' in command:evidence.update(view_sha256=command['view_sha256'],view_version=command['view_version'])
            if command['action']=='archive.revoke':
                self.owner.revoke(row['approval_ref'],approver_id=ctx.principal_id,evidence=evidence)
                return dict(status='REVOKED',approval_ref=row['approval_ref'])
            current=self.runtime.current_context(binding['work_id'])
            fresh=archive_commit_binding(self.runtime,self.ports,current,c.works[binding['work_id']],
                binding['revision'],binding['approved_root'])
            if fresh!=binding:raise PermissionError('ARCHIVE_APPROVAL_REQUEST_CHANGED')
            return self.owner.approve(row['approval_ref'],binding=fresh,approver_id=ctx.principal_id,evidence=evidence)

    def grant(self, work_id, revision, root, *, approval_ref):
        c=self.runtime.controller
        with c.lock:
            ctx=self.runtime.current_context(work_id)
            if ctx.principal_id not in self.approver_ids:raise PermissionError('CONFIGURED_OWNER_REQUIRED')
            binding=archive_commit_binding(self.runtime,self.ports,ctx,c.works[work_id],revision,root)
            return self.authority.issue(ctx,binding,approval_ref=approval_ref)

    def commit(self, work_id, revision, root, *, approval_ref, reconcile=False):
        """No automatic approve/retry; callers must already hold the exact ref."""
        c=self.runtime.controller
        with c.lock:
            grant=self.grant(work_id,revision,root,approval_ref=approval_ref)
            ctx=self.runtime.current_context(work_id)
            binding=archive_commit_binding(self.runtime,self.ports,ctx,c.works[work_id],revision,root)
            results=[]
            for bundle in binding['bundle_ids']:
                result=commit_observed_archive(self.runtime,self.ports,work_id=work_id,revision=revision,
                    bundle_id=bundle,approved_root=root,observation_ref=binding['observation_ref'],
                    commit_authority=self.authority,commit_grant=grant,reconcile=reconcile)
                results.append(result)
                if result['status'] not in ('COMMITTED','VERIFIED_EXISTING'):break
            return results
