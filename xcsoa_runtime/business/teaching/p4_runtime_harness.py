"""Single P4 wiring over E's original runtime and F's original Tutor/State ports.

No database creation, source ingestion, model service, grant, sender or state
mutation occurs here. The host supplies original owners and exact archived
lesson locators. All material bodies are read through E's current L1 port.
"""
from dataclasses import dataclass
import inspect
import json
import re
from types import MappingProxyType

from studio_state import StudioStateStore
from xcsoa_runtime.auth import identifier
from xcsoa_runtime.workspace.runtime_assembly import RuntimeScope
from xcsoa_runtime.workspace.runtime_assembly import make_runtime,attach_runtime
from xcsoa_runtime.workspace.runtime_registry import RuntimeToolRegistry
from xcsoa_runtime.workspace.runtime_registry import RuntimeDirectory
from xcsoa_runtime.workspace.runtime_registry import RuntimeReadExecutor
from xcsoa_runtime.workspace.runtime_registry import CodeReadHandlers
from xcsoa_runtime.workspace.runtime_registry import TutorReadHandlers
from xcsoa_runtime.workspace.runtime_registry import LiveMethod
from xcsoa_runtime.workspace.protocols import RuntimeReadProtocol
from xcsoa_runtime.business.teaching.p4_tutor import TutorEpisode
from xcsoa_runtime.business.teaching.p4_tutor import LearningStateReader
from xcsoa_runtime.business.teaching.vocabulary import content_hash
from xcsoa_runtime.workspace.storage import digest
from xcsoa_runtime.business.studio.studio_runtime_ports import StudioOptions
from xcsoa_runtime.business.studio.studio_runtime_ports import StudioReadPorts
from xcsoa_runtime.business.teaching.tutor_learning_journey import LearningJourneyOptions
from xcsoa_runtime.business.teaching.tutor_learning_journey import TutorLearningJourney


@dataclass(frozen=True)
class LessonBinding:
    lesson_ref: str
    material_ref: str
    message_ref: str
    material_sha256: str
    message_revision: int = 1

    def __post_init__(self):
        if (not all(identifier(x) for x in (self.lesson_ref,self.material_ref,self.message_ref))
                or type(self.material_sha256) is not str
                or re.fullmatch('[0-9a-f]{64}',self.material_sha256) is None
                or type(self.message_revision) is not int or self.message_revision<1):
            raise ValueError('EXACT_HOST_LESSON_BINDING_REQUIRED')


@dataclass(frozen=True)
class TesseraOptions:
    """Explicit host view narrowing; does not grant source access or native use."""
    student_views: tuple
    public_messages: tuple = ()
    selection_enabled: bool = False
    token_admission: object = None
    student_structures: tuple = ()

    def __post_init__(self):
        if (type(self.student_views) is not tuple or type(self.public_messages) is not tuple
                or type(self.student_structures) is not tuple
                or type(self.selection_enabled) is not bool
                or (self.token_admission is not None and not callable(self.token_admission))):
            raise ValueError('EXPLICIT_TESSERA_OPTIONS_REQUIRED')


class ScopeSourcePorts:
    def __init__(self,lessons,*,state_store=None,validate_state_sources=None,
                 state_source_ref='member-learning-state',registry_ref='p4-primary-read',mode='tutor',tool_refs=None,intelligence=False,
                 context_fusion=None,studio_options=None,creative_options=None):
        rows=tuple(lessons)
        if mode not in ('tutor','chat_read'):raise ValueError('EXPLICIT_RUNTIME_MODE_REQUIRED')
        if mode=='chat_read' and (rows or state_store is not None or validate_state_sources is not None):
            raise ValueError('CHAT_READ_HAS_NO_LESSON_OR_STATE_BINDING')
        if ((mode=='tutor' and not rows) or any(type(x) is not LessonBinding for x in rows)
                or len({x.lesson_ref for x in rows})!=len(rows)
                or len({x.material_ref for x in rows})!=len(rows)):
            raise ValueError('UNIQUE_HOST_LESSONS_REQUIRED')
        if state_store is not None and (type(state_store) is not StudioStateStore
                or not inspect.ismethod(validate_state_sources)):
            raise ValueError('ORIGINAL_STATE_EVIDENCE_VALIDATOR_REQUIRED')
        if type(intelligence) is not bool:raise ValueError('EXPLICIT_INTELLIGENCE_FLAG_REQUIRED')
        self.intelligence=intelligence;self.intelligence_projection=None
        self.mode=mode
        if tool_refs is not None and (type(tool_refs) is not dict or
                any(type(k) is not str or not identifier(v) for k,v in tool_refs.items())):
            raise ValueError('EXPLICIT_HOST_TOOL_REFS_REQUIRED')
        self.tool_refs=MappingProxyType(dict(tool_refs or {}))
        self.lessons=MappingProxyType({x.lesson_ref:x for x in rows})
        self.materials=MappingProxyType({x.material_ref:x for x in rows})
        self.state_store=state_store;self.validate_state_sources=validate_state_sources
        self.state_source_ref=state_source_ref;self.registry_ref=registry_ref
        self.sources=None;self.runtime=None;self.state_reader=None;self.tutor=None;self.learning=None
        if context_fusion is not None and type(context_fusion) is not TesseraOptions:
            raise ValueError('EXPLICIT_TESSERA_OPTIONS_REQUIRED')
        if context_fusion is not None and intelligence:
            raise ValueError('TESSERA_INTELLIGENCE_VIEW_NOT_QUALIFIED')
        self.context_fusion=context_fusion;self.source_view=None
        self.studio=None if studio_options is None else StudioReadPorts(self,studio_options)
        from xcsoa_runtime.capabilities.creative.creative_runtime import CreativeRuntimePorts
        self.creative=None if creative_options is None else CreativeRuntimePorts(self,creative_options)

    def current_tessera_binding(self,ctx,work):
        """Rebuild current binding from original owners; never infer mastery."""
        self.sources.require(ctx,'READ')
        if self.runtime is None or self.runtime.current_context(work['id'])!=ctx:
            raise ValueError('TESSERA_CURRENT_WORK_REQUIRED')
        snapshot=self.runtime.controller.view(work)
        binding=dict(purpose=ctx.purpose,audience=ctx.audience_ref,
            work_id=work['id'],input_revision=work['revision'],
            current_turn=snapshot.get('tutor_turn'),
            stage='UNKNOWN' if snapshot.get('tutor_turn') is None else snapshot['tutor_turn'].get('stage','UNKNOWN'),
            owner_epoch=self.sources.authority.policy.fingerprint)
        if 'studio_source_discovery' in snapshot:
            binding['studio_source_discovery_sha256']=digest(snapshot['studio_source_discovery'])
        return binding

    def authorize_tools(self,ctx,phase):
        if phase not in ('metadata','invoke'):return False
        self.sources.require(ctx,'READ')
        self.sources.admit(ctx,'chat-current','metadata' if phase=='metadata' else 'content')
        return True

    def authorize_learning(self,ctx,member_id,lesson_ref):
        self.sources.require(ctx,'READ')
        return member_id==ctx.member_id and lesson_ref in self.lessons

    def authorize_episode(self,ctx,work_id,revision,member_id,lesson_ref):
        if not self.authorize_learning(ctx,member_id,lesson_ref) or self.runtime is None:return False
        work=self.runtime.controller.works.get(work_id)
        if work is None or work['revision']!=revision:return False
        return self.runtime.current_context(work_id)==ctx

    def read_material(self,ctx,material_ref):
        self.sources.require(ctx,'READ')
        loc=self.materials.get(material_ref)
        if loc is None:raise ValueError('MATERIAL_NOT_HOST_BOUND')
        row=self.sources.read_message(ctx,'chat-current',loc.message_ref)
        if (row is None or row['archival_status']!='STORED'
                or row['message_revision']!=loc.message_revision):
            raise ValueError('MATERIAL_SOURCE_NOT_CURRENT')
        material=json.loads(row['content'])
        if (type(material) is not dict or material.get('material_ref')!=material_ref
                or material.get('lesson_ref')!=loc.lesson_ref
                or content_hash(material)!=loc.material_sha256):
            raise ValueError('MATERIAL_SOURCE_HASH_OR_LESSON_DRIFT')
        anchor={k:row[k] for k in ('source_ref','message_ref','source_version',
            'message_revision','content_sha256')}
        return dict(material=material,source_bindings=[anchor])

    def read_learning_context(self,ctx,member_id,lesson_ref):
        if not self.authorize_learning(ctx,member_id,lesson_ref):
            raise ValueError('CURRENT_LEARNING_SCOPE_REQUIRED')
        if self.state_reader is None:
            return dict(status='UNKNOWN',records=[],source_bindings=[])
        return self.state_reader.read(ctx,member_id,lesson_ref)

    def read_feedback(self,ctx,reference):
        self.sources.require(ctx,'READ')
        if type(reference) is not dict or reference.get('source_ref')!='chat-current':
            raise ValueError('EXACT_CURRENT_CHAT_FEEDBACK_REQUIRED')
        row=self.sources.read_message(ctx,'chat-current',reference.get('message_ref'))
        if row is None:raise ValueError('FEEDBACK_UNAVAILABLE')
        return row

    def tutor_projection(self,work,snapshot):
        """Optional protocol callback: current facts, no tool call or state write."""
        if self.runtime is None or self.tutor is None:raise ValueError('TUTOR_RUNTIME_NOT_BOUND')
        ctx=self.runtime.current_context(work['id']);self.sources.require(ctx,'READ')
        latest=work['inputs'][-1]
        try:body=json.loads(latest['text'])
        except (ValueError,TypeError):body=None
        reference=None
        if type(body) is dict and body.get('schema')=='TUTOR_FEEDBACK_V1':
            reference=self.sources.reference(ctx,latest['message_ref'])
        else:
            reference=self.tutor.natural_feedback_reference(work,work['revision'])
            if reference is not None:
                reference=dict(self.sources.reference(ctx,reference['message_ref']),
                    response_format='NATURAL_TEXT',episode_ref=reference['episode_ref'])
        return self.tutor.project_turn(ctx,work,snapshot,reference)

    def search(self,ctx,args,work):
        if self.source_view is not None:
            return self.source_view.search(ctx,args['source_ref'],args['query'])
        return self.sources.search(ctx,args['source_ref'],args['query'])

    def read_message(self,ctx,args,work):
        if self.source_view is not None:
            return self.source_view.read_message(ctx,'chat-current',args['message_ref'])
        row=self.sources.read_message(ctx,'chat-current',args['message_ref'])
        if row is None:raise ValueError('MESSAGE_UNAVAILABLE')
        anchor=self.sources.reference(ctx,args['message_ref'])
        return dict(status='FOUND',message=row,_dependencies=[anchor])

    def read_intelligence(self,ctx,args,work):
        from xcsoa_runtime.context.p6_intelligence import IntelligenceProjection
        if not self.intelligence or self.runtime is None:raise ValueError('INTELLIGENCE_HOST_PORT_NOT_CONNECTED')
        if self.intelligence_projection is None:self.intelligence_projection=IntelligenceProjection(self.runtime)
        result=self.intelligence_projection.read_handler(ctx,args,work)
        result['intelligence']['registry']='PRIMARY_RUNTIME_REGISTRY'
        return result

    def model_evidence(self,ctx,work_id,revision):
        self.sources.require(ctx,'READ')
        work=self.runtime.controller.works.get(work_id)
        if work is None or work['revision']!=revision:raise ValueError('STALE_MODEL_EVIDENCE')
        events=self.runtime.controller.journal.committed_ingress_view()['events']
        ends=[r for r in events if r['kind']=='model_end' and r.get('work_id')==work_id
            and r.get('revision')==revision]
        native=[];scripted=[]
        for row in ends:
            evidence=row.get('provider_evidence',{})
            if (evidence.get('backend_started') is True and evidence.get('backend_completed') is True
                    and evidence.get('status')=='SUCCESS'):
                native.append(dict(model_end_seq=row['seq'],output_ref=row['output'],
                    request_number=evidence.get('request_number'),
                    serialized_body_sha256=evidence.get('serialized_body_sha256'),
                    model=evidence.get('model'),usage=evidence.get('usage')))
            elif evidence.get('status')=='SCRIPTED_NOT_QWEN':scripted.append(row['seq'])
        return dict(level='MODEL_TESTED_CAPTURE' if native else
            'SCRIPTED_TEST_PROVIDER' if scripted else 'NOT_PROVIDED',
            work_id=work_id,input_revision=revision,native_requests=len(native),
            native_trace_refs=native,scripted_model_end_seqs=scripted,
            learner_effect='NOT_EVALUATED')

    def directory_factory(self,sources):
        self.sources=sources
        if self.context_fusion is not None:
            from xcsoa_runtime.tessera.tessera_source import SourcePurposeGate
            self.source_view=SourcePurposeGate(sources,read_material=self.read_material,
                student_views=self.context_fusion.student_views,
                public_messages=self.context_fusion.public_messages,
                student_structures=self.context_fusion.student_structures,
                current_binding=self.current_tessera_binding,
                **({'common_purpose':sources.context().purpose}
                   if self.studio is not None and (self.studio.options.semantic
                       or self.studio.options.context_retrieval) else {}))
        if self.state_store is not None:
            self.state_reader=LearningStateReader(self.state_store,source_ref=self.state_source_ref,
                authorize=self.authorize_learning,validate_sources=self.validate_state_sources)
            sources.bind_result_domain(self.state_source_ref,self.state_reader.validate_dependency)
        self.code_handlers=CodeReadHandlers(sources,authorize=self.authorize_tools,source_view=self.source_view)
        self.tutor_handlers=TutorReadHandlers(sources,None,authorize=self.authorize_tools)
        registry=RuntimeToolRegistry(self.registry_ref)
        common=[sources.require,sources.admit,sources.read_message,sources.reference,
            sources.result_dependencies,sources.validate_result,sources.validate_dependencies,
            self.authorize_tools,self.authorize_learning]
        if self.source_view is not None:
            common.extend([self.source_view.student_material,self.source_view.student_grade,
                self.source_view.read_message,self.source_view.search,self.source_view.read_artifact,
                self.source_view.seal_result,self.source_view.validate_result,self.current_tessera_binding])
            if self.studio is not None and self.studio.options.semantic:
                common.extend([self.source_view.approved_message_refs,self.source_view.approved_message])
        code=[sources.read_artifact,sources.search]
        tutor=[*[LiveMethod(TutorEpisode,name) for name in
            ('context','feedback','_current','_material','_load','_save','_artifact','_feedback_record','project_turn','_observed_attempts','_teaching_intent','natural_feedback_reference')],
            self.read_material,self.read_learning_context,self.read_feedback,self.authorize_episode]
        from xcsoa_runtime.business.teaching import studio_tutor_summary
        from xcsoa_runtime.business.teaching import p4_tutor
        from xcsoa_runtime.business.teaching import vocabulary
        tutor.extend([LiveMethod(studio_tutor_summary,'summary_contract'),LiveMethod(p4_tutor,'content_hash'),LiveMethod(vocabulary,'canonical')])
        state=[] if self.state_reader is None else [self.state_reader.read,
            self.state_reader.validate_dependency,self.validate_state_sources,
            self.state_store.get_member_state,self.state_store.get_state_changes]
        rows=[('chat.search','p4cap-c7','Search actual authorized current chat L1 messages, 返回消息与附件线索',
            {'source_ref':'chat-current only','query':'lexical search words'},'Query','MessageRefs',self.search,code),
            ('chat.read_message','p4cap-m2','Read actual authorized current chat L1 message by exact message_ref',
            {'message_ref':'explicit current chat message reference'},'MessageRefs','MessageSnapshot',self.read_message,[]),
            ('artifacts.read_text','p4cap-r9','Read one bound artifact text 正文 from original authorized L1, no path or execution',
            {'artifact_ref':'explicit single bound artifact reference'},'ArtifactRefs','TextSnapshot',self.code_handlers.read_text,code),
            ('python.inspect_ast','p4cap-a4','Inspect previously read Python AST structure only, 不执行代码',
            {'observation_ref':'current work text observation'},'TextSnapshot','StructureReport',self.code_handlers.inspect_ast,code),
            ('tutor.read_context','p4cap-t6','Tutor English CS lesson material 教学上下文、真实学习记录或UNKNOWN、一题，不生成讲解',
            {'lesson_ref':'host supplied lesson reference','material_ref':'bound lesson material reference',
             'material_sha256':'host supplied exact material SHA256'},'LessonRef','TutorContext',self.tutor_handlers.context,tutor+state),
            ('tutor.read_feedback','p4cap-f3','Tutor original member feedback 原始反馈核对、规则批改与调整要求 after new input Revision',
            {'context_ref':'exact prior tutor_context_ref.ref in this work','message_ref':'latest original feedback message_ref'},
            'TutorContext','TutorFeedback',self.tutor_handlers.feedback,tutor+state)]
        if self.state_reader is not None:
            rows.append(('learning.read_state','p4cap-s8','Read actual source-bound member learning State, 不推断精通',
                {'lesson_ref':'host supplied bound lesson'},'LessonRef','LearningContext',self.state_reader.handler,state))
        if self.mode=='chat_read':
            # Same registry and source owners, with a host-selected smaller
            # capability set. No fictional course is needed to read this chat.
            rows=rows[:2]
        if self.intelligence:
            from xcsoa_runtime.context import p6_intelligence as intel
            ideps=[*[LiveMethod(intel.IntelligenceProjection,n) for n in
                ('read_handler','scan','_scope','_metadata','_read','_latest','_response','_hold')],
                LiveMethod(intel,'extract_candidates'),LiveMethod(intel,'_labels'),LiveMethod(intel,'_span'),
                sources.message_refs,self.read_intelligence]
            rows.append(('studio.intelligence_candidates','p6cap-i1',
                'Read source-bound incremental current-chat Studio intelligence candidates and attributed summary; no formal Task/State write',
                {},'Query','IntelligenceCandidates',self.read_intelligence,ideps))
        if self.studio is not None:
            rows.extend(self.studio.registry_rows(tutor_dependencies=tuple(tutor+state)))
        if self.creative is not None:
            rows.extend(self.creative.registry_rows())
        if set(self.tool_refs)-{r[0] for r in rows}:raise ValueError('UNKNOWN_READ_TOOL_ALIAS')
        selected_refs=[self.tool_refs.get(r[0],r[1]) for r in rows]
        if len(set(selected_refs))!=len(selected_refs):raise ValueError('DUPLICATE_READ_TOOL_ALIAS')
        # ast.parse is resolved by CodeReadHandlers; pin its actual module symbol.
        import ast
        for key,ref,description,args,inp,out,handler,deps in rows:
            ref=self.tool_refs.get(key,ref)
            enum_options={}
            if key=='studio.semantic_candidate':
                from xcsoa_runtime.business.studio.studio_intelligence_semantics import KINDS
                from xcsoa_runtime.business.studio.studio_intelligence_semantics import CLASSIFICATIONS
                enum_options=dict(argument_enums=dict(kind=KINDS,classification=CLASSIFICATIONS),definition_version=2)
            elif key=='context.retrieve':
                enum_options=dict(argument_enums=dict(projection=('FAST','DEEP')))
            if self.studio is not None and getattr(handler,'__self__',None) is self.studio:
                enum_options.update(self.studio.result_contract_binding(key,out))
            registry.register_read(tool_key=key,tool_ref=ref,description=description,
                argument_contract=args,input_type=inp,output_type=out,handler=handler,
                authorize=self.authorize_tools,dependencies=[*common,*deps,LiveMethod(ast,'parse')],**enum_options)
        self.registry=registry.freeze()
        return RuntimeDirectory(sources,self.registry)


def build_runtime(root,*,authority,adapter,initial_context,provider,lessons,
        state_store=None,validate_state_sources=None,state_source_ref='member-learning-state',
        registry_ref='p4-primary-read',model_evidence=None,mode='tutor',schema_feedback=False,tool_refs=None,intelligence=False,
        reopen=False,context_fusion=None,studio_options=None,assistant_live=False,learning_options=None,creative_options=None,
        work_trace=False,owner_ports=None,episode_verifier=None):
    """Borrow original owners. Host archives material via runtime.submit afterward.

    Returns (actual E RuntimeAssembly, thin source ports). The host must close
    runtime and its borrowed governance/State connections independently.
    """
    if type(schema_feedback) is not bool:raise ValueError('EXPLICIT_SCHEMA_FEEDBACK_FLAG_REQUIRED')
    if type(reopen) is not bool:raise ValueError('EXPLICIT_REOPEN_FLAG_REQUIRED')
    if type(work_trace) is not bool:raise ValueError('EXPLICIT_WORK_TRACE_FLAG_REQUIRED')
    if owner_ports is not None and not work_trace:raise ValueError('OWNER_ATTACH_REQUIRES_WORK_TRACE')
    if learning_options is not None and (type(learning_options) is not LearningJourneyOptions or mode!='tutor'):
        raise ValueError('TUTOR_HOST_LEARNING_OPTIONS_REQUIRED')
    if studio_options is not None and type(studio_options) is not StudioOptions:
        raise ValueError('HOST_STUDIO_OPTIONS_REQUIRED')
    if studio_options is not None and studio_options.exact_quote_task and (mode!='chat_read' or context_fusion is None):
        raise ValueError('QUOTE_CHAT_READ_APPROVED_VIEW_REQUIRED')
    ports=ScopeSourcePorts(lessons,state_store=state_store,
        validate_state_sources=validate_state_sources,state_source_ref=state_source_ref,
        registry_ref=registry_ref,mode=mode,tool_refs=tool_refs,intelligence=intelligence,
        context_fusion=context_fusion,studio_options=studio_options,creative_options=creative_options)
    protocol_args=dict(tutor_projection=ports.tutor_projection if mode=='tutor' else None,assistant_live=assistant_live,
        context_fusion_guidance=context_fusion is not None and (mode=='tutor' or schema_feedback))
    if studio_options is not None and studio_options.source_discovery:
        if context_fusion is None:raise ValueError('SOURCE_DISCOVERY_APPROVED_VIEW_REQUIRED')
        protocol_args['source_projection']=ports.studio.source_discovery
    if schema_feedback:protocol_args['schema_feedback']=True
    protocol=RuntimeReadProtocol(**protocol_args)
    executor_factory=lambda s,d,j:RuntimeReadExecutor(s,d,j,
        schema_feedback=schema_feedback,source_view=ports.source_view)
    assembly=make_runtime if owner_ports is None else attach_runtime
    binding=dict(reopen=reopen,work_trace=work_trace) if owner_ports is None else dict(owner_ports=owner_ports)
    runtime=assembly(root,authority=authority,adapter=adapter,
        scope=RuntimeScope.from_context(initial_context),initial_context=initial_context,
        provider=provider,directory_factory=ports.directory_factory,
        executor_factory=executor_factory,decision_protocol=protocol,episode_verifier=episode_verifier,**binding)
    if schema_feedback:protocol.bind_schema_executor(runtime.controller.executor)
    if assistant_live:
        runtime.controller._per_work_budget=True
        runtime.controller._assistant_live=True
        protocol.usage=runtime.controller.current_usage
    ports.runtime=runtime
    if context_fusion is not None:
        from xcsoa_runtime.tessera.tessera_context import ContextCompiler
        runtime.controller.context_compiler=ContextCompiler(source_gate=ports.source_view,
            selection_enabled=context_fusion.selection_enabled,
            token_admission=context_fusion.token_admission)
    quote_enabled=(mode=='chat_read' and ports.studio is not None and ports.studio.options.exact_quote_task)
    if not quote_enabled and any(r['kind']=='task_obligations_accepted' and r.get('contract',{}).get('owner_ref')=='StudioReadPorts'
                                 for r in runtime.controller.journal._rows):
        runtime.close();raise ValueError('QUOTE_OWNER_BINDING_REQUIRED')
    if mode=='chat_read':
        if quote_enabled:
            if ports.source_view is None:
                runtime.close();raise ValueError('QUOTE_APPROVED_SOURCE_VIEW_REQUIRED')
            runtime.controller.task_obligation_owner=ports.studio
            runtime.require_task_readers()
        return runtime,ports
    ports.tutor=TutorEpisode(runtime.controller.journal,runtime.controller,
        read_material=ports.read_material,read_learning_context=ports.read_learning_context,
        read_feedback=ports.read_feedback,authorize_episode=ports.authorize_episode,
        model_evidence=model_evidence if model_evidence is not None else ports.model_evidence,
        require_observed_feedback=True,**({'source_view':ports.source_view} if ports.source_view is not None else {}))
    ports.tutor_handlers.episode=ports.tutor
    if mode == 'tutor':
        runtime.controller.task_obligation_owner = ports.tutor
    ports.learning=TutorLearningJourney(ports.tutor,runtime.sources,options=learning_options)
    return runtime,ports
