"""P3 thin adapters over original L1/P4 and legacy State proposal owners.

No course/ACL/task/scheduler/outbox database, worker, sender or new state truth.
Real course/topic bindings and durable owners remain explicit admission gates.
"""
from dataclasses import asdict,dataclass
from datetime import datetime,timezone
import json

from state_authority import AuthorizedStateMutationService,SELF
from state_confirmation import PendingStateMutationService,PendingMutationStateError,PendingMutationIdentityError
from studio_state import StudioStateStore
from xcsoa_runtime.workspace.storage import FixtureSources
from xcsoa_runtime.context.runtime_sources import RuntimeSources
from xcsoa_runtime.evidence.l1.l1_chat_shards import ChatShardStore
from xcsoa_runtime.business.teaching.vocabulary import canonical
from xcsoa_runtime.business.teaching.vocabulary import content_hash
from xcsoa_runtime.business.teaching.vocabulary import parse_homework
from xcsoa_runtime.business.teaching.vocabulary_workflow import VocabularyWorkflow
from xcsoa_runtime.business.teaching.vocabulary_workflow import submission_business_date


def _decode(text):
    def pairs(rows):
        result={}
        for key,value in rows:
            if key in result:raise ValueError('DUPLICATE_KEY')
            result[key]=value
        return result
    return json.loads(text,object_pairs_hook=pairs,parse_constant=lambda _:
        (_ for _ in ()).throw(ValueError('NONFINITE')))


@dataclass(frozen=True)
class MaterialLocator:
    material_ref: str
    source_ref: str
    message_ref: str
    message_revision: int
    material_sha256: str


class ArchivedVocabularyPorts:
    """Use actual original public read_message/message_refs, never private SQL.

    member_sources/course/topic are host-selected relation *projections*. They
    are not a new catalog or grant. Missing relation validation prevents complete
    arrival claims. Exact FixtureSources and RuntimeSources are supported through their public
    read ports. Real P4/Assignment grants still belong to the host; accepting a
    RuntimeSources object neither grants cross-chat access nor qualifies a channel.
    """
    def __init__(self,sources,material_locator,*,member_sources,course_ref=None,
                 topic_ref=None,validate_relation=None,relation_evidence='NOT_PROVIDED'):
        if type(sources) not in (FixtureSources,RuntimeSources) or type(sources.shard_store) is not ChatShardStore:
            raise ValueError('EXISTING_SOURCE_OWNER_REQUIRED')
        if material_locator is not None and type(material_locator) is not MaterialLocator:
            raise ValueError('ARCHIVED_MATERIAL_LOCATOR_REQUIRED')
        if type(sources) is RuntimeSources and (set(member_sources)!={sources.context().member_id}
                or any(tuple(refs)!=('chat-current',) for refs in member_sources.values())):
            raise ValueError('RUNTIME_CURRENT_MEMBER_SOURCE_SCOPE_REQUIRED')
        self.sources=sources;self.archive=sources.shard_store;self.material=material_locator
        self.member_sources={k:tuple(v) for k,v in member_sources.items()}
        self.course_ref=course_ref;self.topic_ref=topic_ref
        self.validate_relation=validate_relation;self.relation_evidence=relation_evidence

    @staticmethod
    def _reader(owner):
        # RuntimeVocabularyPorts supplies its existing _CurrentMessages adapter
        # without invoking this constructor. Preserve that reader and its gates.
        if type(owner.sources) is RuntimeSources and type(owner.archive) is ChatShardStore:
            return owner.sources
        return owner.archive

    def authorize(self,ctx,source_ref,purpose,audience):
        expected_purpose=ctx.purpose if type(self.sources) is RuntimeSources else 'prototype_read'
        if purpose!=expected_purpose or audience!=ctx.audience_ref:return False
        grant=self.sources.admit(ctx,source_ref)
        # Explicit existing experiment-read result contract; not truthiness of
        # PreAccessDecision/DENY/UNKNOWN. The original owner supplies freshness.
        return (type(grant) is tuple and len(grant)==2 and type(grant[0]) is str
                and bool(grant[0]) and type(grant[1]) is int and grant[1]>0)

    def read_evidence(self,ctx,ref):
        row=ArchivedVocabularyPorts._reader(self).read_message(ctx,ref['source_ref'],ref['message_ref'])
        if row is None or ref['source_ref'] not in self.member_sources.get(row['member_id'],()):
            raise ValueError('ATTRIBUTED_SOURCE_UNAVAILABLE')
        if any(row.get(key)!=ref.get(key) for key in VocabularyWorkflow.REF_FIELDS):
            raise ValueError('ARCHIVED_VERSION_CHANGED')
        return row

    def read_material(self,ctx,material_ref):
        loc=self.material
        if loc is None:return None
        if material_ref!=loc.material_ref:raise ValueError('MATERIAL_NOT_BOUND')
        row=ArchivedVocabularyPorts._reader(self).read_message(ctx,loc.source_ref,loc.message_ref)
        if row is None or row['message_revision']!=loc.message_revision:
            raise ValueError('MATERIAL_VERSION_UNAVAILABLE')
        material=_decode(row['content'])
        if (type(material) is not dict or material.get('material_ref')!=loc.material_ref
                or content_hash(material)!=loc.material_sha256):
            raise ValueError('ARCHIVED_MATERIAL_DRIFT')
        return material

    def _relation(self,ctx,assignment):
        if (not self.course_ref or not self.topic_ref or not callable(self.validate_relation)
                or set(self.member_sources)!=set(assignment['member_ids'])):return False
        plan=dict(assignment_ref=assignment['assignment_ref'],course_ref=self.course_ref,
            topic_ref=self.topic_ref,member_sources=self.member_sources,evidence=self.relation_evidence)
        return self.validate_relation(ctx,plan) is True

    def homework_refs(self,ctx,assignment,*,history_assignment_refs=()):
        if not self._relation(ctx,assignment):return []
        result=[]
        for member,refs in sorted(self.member_sources.items()):
            for source_ref in refs:
                snapshot=ArchivedVocabularyPorts._reader(self).message_refs(ctx,source_ref)
                for item in snapshot['rows']:
                    if item['member_id']!=member:continue
                    row=ArchivedVocabularyPorts._reader(self).read_message(ctx,source_ref,item['message_ref'])
                    if row is None or row['source_version']!=snapshot['source_version']:
                        raise ValueError('ARRIVAL_SNAPSHOT_CHANGED')
                    try:body=parse_homework(row['content'])
                    except (ValueError,TypeError):continue
                    if body['assignment_ref'] in {assignment['assignment_ref'],*history_assignment_refs}:
                        result.append({k:row[k] for k in VocabularyWorkflow.REF_FIELDS})
        return result

    def verify_coverage(self,ctx,assignment,hint):
        if not self._relation(ctx,assignment):return []
        coverage=[]
        for member,refs in sorted(self.member_sources.items()):
            versions={};observed=[];complete=bool(refs)
            for source_ref in refs:
                snapshot=ArchivedVocabularyPorts._reader(self).message_refs(ctx,source_ref)
                versions[source_ref]=snapshot['source_version']
                complete &= snapshot['coverage']=='complete_current_messages_in_this_authorized_shard_only'
                for item in snapshot['rows']:
                    if item['member_id']!=member:continue
                    if (self.material is not None and source_ref==self.material.source_ref
                            and item['message_ref']==self.material.message_ref):continue
                    stamp=item['event_time_ms']
                    if type(stamp) is not int or type(item['message_revision']) is not int:
                        complete=False;continue
                    when=datetime.fromtimestamp(stamp/1000,timezone.utc)
                    if submission_business_date(assignment,when)!=assignment['local_date']:continue
                    row=ArchivedVocabularyPorts._reader(self).read_message(ctx,source_ref,item['message_ref'])
                    if row is None or row['source_version']!=snapshot['source_version']:
                        complete=False;continue
                    try:body=parse_homework(row['content'])
                    except (ValueError,TypeError):complete=False;continue
                    if body['assignment_ref']==assignment['assignment_ref']:observed.append(row['message_ref'])
                if self.archive.metadata(ctx,source_ref)['version']!=snapshot['source_version']:complete=False
            coverage.append(dict(assignment_ref=assignment['assignment_ref'],local_date=assignment['local_date'],
                member_id=member,status='COMPLETE_FOR_ASSIGNMENT' if complete else 'PARTIAL',
                source_refs=list(refs),source_versions=versions,observed_message_refs=sorted(set(observed)),
                course_ref=self.course_ref,topic_ref=self.topic_ref,relation_evidence=self.relation_evidence))
        return coverage


class LegacyLearningStateAdapter:
    """Original pending-state API only. No confirmation/apply or automatic retry.

    Original State is labelled bounded legacy code, not formally qualified L3.
    resolve_actor/authorize_request are trusted host ports, not model parameters.
    """
    def __init__(self,pending_service,*,resolve_actor,authorize_request,authorize_application=None):
        if (type(pending_service) is not PendingStateMutationService or
                type(pending_service.authority_service) is not AuthorizedStateMutationService or
                type(pending_service.authority_service.state_store) is not StudioStateStore):
            raise ValueError('ORIGINAL_STATE_OWNER_REQUIRED')
        self.owner=pending_service;self.resolve_actor=resolve_actor
        self.authorize_request=authorize_request
        self.authorize_application=authorize_application

    def apply(self,ctx,pending_id,*,approval_ref,validate_sources,commit_hook=None):
        """Explicit P4 application approval, separate from old proposal approval."""
        if (not callable(self.authorize_application) or not callable(validate_sources)
                or self.authorize_application(ctx,dict(mode='APPLY_METADATA',pending_id=pending_id,
                    approval_ref=approval_ref)) is not True):
            return dict(status='HOLD',reason='APPLICATION_APPROVAL_NOT_BOUND')
        attempted=False
        def validate(connection,pending,approval):
            request=dict(mode='APPLY_ISOLATED',pending_id=pending_id,approval_ref=approval,
                member_id=pending['entity_id'],patch=pending['patch'],source_refs=pending['source_refs'])
            return (pending['actor_id']==ctx.member_id and pending['entity_id']==ctx.member_id
                and self.authorize_application(ctx,request) is True
                and validate_sources(ctx,pending['source_refs']) is True)
        try:
            attempted=True
            return self.owner.confirm_atomic(pending_id,confirmer_id=ctx.member_id,
                approval_ref=approval_ref,validate=validate,commit_hook=commit_hook)
        except (PendingMutationStateError,PendingMutationIdentityError) as exc:
            return dict(status='UNKNOWN' if 'OUTCOME_UNKNOWN' in str(exc) else 'HOLD',
                reason=str(exc),reconciliation='ORIGINAL_STATE_OWNER_NO_AUTO_RETRY')
        except Exception as exc:
            # The original owner transaction is authoritative. A generic lost
            # return cannot establish commit/rollback; never auto retry here.
            return dict(status='UNKNOWN' if attempted else 'HOLD',reason=type(exc).__name__,
                reconciliation='ORIGINAL_STATE_AND_CORE_EXEC_REQUIRED_NO_AUTO_RETRY')

    def propose(self,ctx,*,member_id,patch,source_refs,approval_ref,prior_outcome=None):
        if prior_outcome=='UNKNOWN':return dict(status='HOLD',reason='OWNER_RECONCILIATION_REQUIRED')
        if patch is None or not approval_ref:return dict(status='HOLD',reason='APPROVED_PATCH_NOT_PROVIDED')
        if not callable(self.owner.id_factory):
            return dict(status='HOLD',reason='ORIGINAL_STATE_ID_FACTORY_UNBOUND')
        request=dict(member_id=member_id,patch=patch,source_refs=source_refs,approval_ref=approval_ref,
            mode='PROPOSE_ONLY',binding_id=ctx.binding.binding_id)
        attempted=False
        try:
            if (ctx.binding.provider!='SYNTHETIC' or type(patch) is not dict
                    or set(patch)!={'learning_stage'} or type(patch['learning_stage']) is not str
                    or not callable(self.authorize_request) or not callable(self.resolve_actor)
                    or self.authorize_request(ctx,request) is not True):
                return dict(status='HOLD',reason='STATE_PROPOSAL_NOT_AUTHORIZED')
            actor=self.resolve_actor(ctx,request)
            if actor!={'actor_id':ctx.member_id,'actor_role':SELF} or member_id!=ctx.member_id:
                return dict(status='HOLD',reason='TRUSTED_SELF_ACTOR_REQUIRED')
            attempted=True
            row=self.owner.create_member_pending(**actor,member_id=member_id,patch=patch,
                source_refs=source_refs,reason='P3_ISOLATED_VOCABULARY_PROPOSAL:'+approval_ref)
            if row['status']!='PENDING':raise ValueError('UNEXPECTED_STATE_OWNER_RESULT')
            return dict(status='PENDING_ORIGINAL_LEGACY_OWNER',pending_id=row['pending_id'],
                request_sha256=content_hash(request),formal_state_applied=False,
                idempotency='ORIGINAL_OWNER_HAS_NO_KEY_API_NO_AUTOMATIC_RETRY')
        except Exception:
            return dict(status='UNKNOWN' if attempted else 'HOLD',
                reason='OWNER_OUTCOME_UNKNOWN_NO_RETRY' if attempted else 'OWNER_ADMISSION_FAILED',
                formal_state_applied=False)


class P3VocabularyPreparation:
    """One bounded invocation, consuming existing grading and owner adapters."""
    def __init__(self,journal,ports,*,state_adapter=None,resolve_target=None,
                 authorize_target=None,outbox_port=None):
        self.journal=journal;self.ports=ports;self.state_adapter=state_adapter
        self.resolve_target=resolve_target;self.authorize_target=authorize_target
        self.outbox_port=outbox_port
        self.workflow=VocabularyWorkflow(journal,read_evidence=ports.read_evidence,
            read_material=ports.read_material,authorize=ports.authorize,verify_coverage=ports.verify_coverage)

    def _save(self,value):
        name='p3_vocabulary/'+content_hash(value)+'.json';raw=canonical(value).encode()
        path=self.journal.root/name
        if path.exists():
            if path.read_bytes()!=raw:raise ValueError('REQUEST_ARTIFACT_DRIFT')
            import hashlib
            return dict(ref=name,sha256=hashlib.sha256(raw).hexdigest())
        return self.journal.artifact(name,raw)

    def _reports(self,ctx,result):
        requests=[];bound={}
        for preview,role in zip(result['owner_previews'],('personal','work')):
            target=None;reason='TARGET_NOT_PROVIDED'
            try:
                if callable(self.resolve_target) and callable(self.authorize_target):
                    candidate=self.resolve_target(ctx,role)
                    required={'role','provider','binding_id','tenant_id','app_id','principal_ref',
                              'target_ref','audience_ref','approval_ref'}
                    if (type(candidate) is dict and set(candidate)==required and candidate['role']==role
                            and all(type(v) is str and v for v in candidate.values())
                            and candidate['provider']==ctx.binding.provider
                            and candidate['binding_id']==ctx.binding.binding_id
                            and candidate['tenant_id']==ctx.binding.tenant_id
                            and candidate['app_id']==ctx.binding.app_id
                            and candidate['principal_ref']==ctx.principal_id
                            and candidate['audience_ref']==candidate['target_ref']
                            and self.authorize_target(ctx,candidate,result['projection']['source_bindings']) is True):
                        target=dict(candidate);reason='P4_BOUND_PREVIEW_ONLY'
            except Exception:reason='TARGET_ADMISSION_UNKNOWN'
            request=dict(schema='P3_VOCABULARY_REPORT_REQUEST_V1',role=role,target=target,
                status='REQUEST_ONLY' if target else 'HOLD',reason=reason,
                content=preview['content'],content_sha256=preview['content_sha256'],
                source_bindings=preview['source_bindings'],purpose='OWNER_REPORT_PREVIEW',
                idempotency_key=content_hash([role,preview['idempotency_key'],target]),
                outbox_status='ORIGINAL_P3_NOT_ASSEMBLED',send_status='NOT_ASSEMBLED',ack_status='NOT_OBSERVED')
            if target:bound[role]=(target['provider'],target['binding_id'],target['target_ref'])
            requests.append(request)
        if len(bound)==2 and bound['personal']==bound['work']:
            for req in requests:req.update(target=None,status='HOLD',reason='TARGETS_NOT_INDEPENDENT')
        # An admitted real FEISHU preview may use the original E/P3 wrapper.
        # Current original P4 is synthetic-only, so it cannot qualify this path.
        for req in requests:
            if req['target'] is None or req['target']['provider']!='FEISHU':continue
            from xcsoa_runtime.channels.feishu.feishu_sandbox import FeishuBindingRef
            from xcsoa_runtime.execution.archive.sandbox_outbox import prepare_preview
            from xcsoa_runtime.execution.archive.sandbox_outbox import queue_capture_preview
            t=req['target'];anchors=[]
            for ref in result['projection']['source_bindings']:
                if 'source_version' in ref:anchors.append((ref['source_ref'],ref['source_version'],ref['content_sha256']))
            try:
                preview=prepare_preview(key=req['idempotency_key'],binding=FeishuBindingRef(
                    t['provider'],t['tenant_id'],t['app_id'],t['binding_id'],ctx.binding.version),
                    principal_ref=t['principal_ref'],chat_id=t['target_ref'],work_id=result['projection']['assignment_ref'],
                    input_revision=1,audience_ref=t['audience_ref'],text=canonical(req['content']),
                    source_refs=tuple(anchors))
                receipt=queue_capture_preview(preview,ctx,outbox_port=self.outbox_port)
                req['outbox_receipt']=asdict(receipt);req['outbox_status']=receipt.status
                if receipt.status in ('UNKNOWN','HOLD'):req['status']='HOLD'
            except Exception:req.update(status='HOLD',outbox_status='OWNER_ADAPTER_UNAVAILABLE')
        return requests

    def run(self,ctx,assignment,*,now,evidence_refs=None,approved_patches=None,approval_ref=None,
            history_assignment_refs=()):
        try:refs=self.ports.homework_refs(ctx,assignment,history_assignment_refs=history_assignment_refs) if evidence_refs is None else evidence_refs
        except Exception:
            held=dict(status='HOLD',reason='CURRENT_SOURCE_OR_RELATION_UNAVAILABLE',state_proposals=[],
                scheduler_requests=[],owner_report_requests=[],external_effect='NOT_ASSEMBLED')
            held['artifact']=self._save(held);return held
        result=self.workflow.run(ctx,assignment,refs,{},now=now,history_assignment_refs=history_assignment_refs)
        states=[];scheduler=[];reports=[]
        if result['status']=='CAPTURED':
            for ref in refs:self.ports.read_evidence(ctx,ref)
            self.ports.read_material(ctx,assignment['material_ref'])
            for member in result['projection']['members']:
                patch=(approved_patches or {}).get(member['member_id'])
                if self.state_adapter is None:states.append(dict(member_id=member['member_id'],status='ORIGINAL_STATE_OWNER_NOT_ASSEMBLED'))
                elif member['submission_status']=='RECEIVED' and patch is not None:
                    states.append(dict(member_id=member['member_id'],**self.state_adapter.propose(ctx,
                        member_id=member['member_id'],patch=patch,source_refs=[result['projection_artifact']],approval_ref=approval_ref)))
                else:states.append(dict(member_id=member['member_id'],status='APPROVED_PATCH_NOT_PROVIDED'))
            if any(row['status']=='UNKNOWN' for row in states):
                held=dict(status='HOLD',reason='STATE_OWNER_OUTCOME_UNKNOWN',grading=result,
                    state_proposals=states,scheduler_requests=[],owner_report_requests=[],
                    formal_learning_state='NOT_ASSEMBLED',external_effect='NOT_ASSEMBLED')
                held['artifact']=self._save(held);return held
            for kind,items in [('REMIND',result['reminders']),('CANCEL',result['cancellations'])]:
                for item in items:scheduler.append(dict(schema='P3_SCHEDULER_REQUEST_V1',
                    kind=kind,request=item,source_bindings=result['projection']['source_bindings'],
                    projection_artifact=result['projection_artifact'],owner_status='ORIGINAL_SCHEDULER_NOT_ASSEMBLED',
                    effect_status='NOT_ASSEMBLED'))
            reports=self._reports(ctx,result)
        envelope=dict(status='LOCAL_SOURCE_BOUND_PREPARATION' if result['status']=='CAPTURED' else 'HOLD',
            grading=result,state_proposals=states,scheduler_requests=scheduler,owner_report_requests=reports,
            relation_evidence=self.ports.relation_evidence,formal_material_assignment='NOT_PROVIDED',
            formal_learning_state='NOT_ASSEMBLED',real_source_gate='HOLD',send_gate='NOT_AUTHORIZED',
            model='NOT_RUN',external_effect='NOT_ASSEMBLED')
        envelope['artifact']=self._save(envelope)
        return envelope
