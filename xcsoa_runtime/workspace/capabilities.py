"""P3 in-memory fixture directory and read dispatcher, not a formal Tool Registry."""
import ast, copy, json, time, uuid
from contextlib import contextmanager
from contextvars import ContextVar
from xcsoa_runtime.workspace.storage import canonical, digest
from xcsoa_runtime.workspace import capability_bridge as bridge
from xcsoa_runtime.auth import AccessDenied

# Scoped to the Loop's invocation thread/task and to the exact executor and
# decision object; a concurrent Host READ cannot inherit a model-call witness.
_PLAN_READ_CALL = ContextVar("plan_read_call", default=None)
_TOOL_CALL_ID = ContextVar("registered_tool_call_id")


def current_tool_call_id():
    """Journal identity of the dispatch currently invoking its registered adapter."""
    return _TOOL_CALL_ID.get()


@contextmanager
def plan_read_call(executor, decision, binding):
    token = _PLAN_READ_CALL.set((executor, decision, binding))
    try:
        yield
    finally:
        _PLAN_READ_CALL.reset(token)


SPECS = [
('messages.search','检索 chat 消息、历史讨论、Python files 线索；当前无命中可查询其他获授权范围',
 {'source_ref':'authorized source ref','query':'short search keywords'},'Query','MessageRefs'),
('artifacts.references','从已查消息中读取附件引用，不读取附件正文',
 {'observation_ref':'previous message-search observation ref'},'MessageRefs','ArtifactRefs'),
('artifacts.read_text','读取合成 Python 文件或文本正文，必须传 artifact_ref',
 {'artifact_ref':'artifact reference'},'ArtifactRefs','TextSnapshot'),
('python.inspect_ast','只解析已读取 Python 源码的 AST 结构、函数、循环与语法错误；绝不执行',
 {'observation_ref':'previous artifact-read observation ref'},'TextSnapshot','StructureReport'),
('learning.read_progress','读取当前授权成员的英语 English 或 CS 学习进度',
 {'subject_ref':'synthetic-a'},'SubjectRef','LearningProgress'),
('courses.read_constraints','读取英语 English 或 CS 课程约束和建议下一单元',
 {'subject_ref':'synthetic-a'},'SubjectRef','CourseConstraints')]

class CapabilityDirectory:
    def __init__(self, sources, alias_seed=0):
        self.sources=sources;self.version=2;self.handlers={};self.public={};self._executor=None
        for index,(name,desc,args,inp,out) in enumerate(SPECS):
            alias=name if alias_seed==0 else 'cap-'+str(alias_seed)+'-'+str((index*7+3)%17)
            self.handlers[alias]=name
            self.public[alias]=dict(tool_ref=alias,description=desc,input_type=inp,output_type=out,
                definition_version=2,handler_version=2,argument_contract=args)
    def entries(self,ctx):
        # Capability eligibility and source authorization remain separate.
        self.sources.authority.authorize_experiment_read(ctx,'chat-current','synthetic-a','metadata',
            'prototype_read',ctx.audience_ref)
        return copy.deepcopy(list(self.public.values()))
    def discover(self,ctx,goal,inputs='',outputs=''):
        from skill_registry import tokenize_l4_search_query
        terms=tokenize_l4_search_query(goal) or [goal]
        rows=self.entries(ctx)
        def score(r):
            hay=' '.join(str(x) for x in r.values()).lower()
            return sum(1 for t in terms if t.lower() in hay)+int(bool(inputs) and inputs==r['input_type'])+int(bool(outputs) and outputs==r['output_type'])
        rows=sorted(rows,key=lambda r:-score(r))[:3]
        # Candidate metadata only. No argument schemas until explicit expansion.
        selected={r['tool_ref'] for r in rows}
        # Type-compatible successors are hints, never an automatically executed path.
        all_rows=rows if len(rows)==len(self.public) else self.entries(ctx)
        for row in list(rows):
            for candidate in all_rows:
                if candidate['input_type']==row['output_type'] and candidate['tool_ref'] not in selected:
                    rows.append(candidate);selected.add(candidate['tool_ref'])
        return [dict((k,v) for k,v in r.items() if k!='argument_contract') for r in rows]
    def describe(self,ctx,ref):
        return self._resolve(ctx,ref)[0]
    def _resolve(self,ctx,ref):
        self.entries(ctx)
        if type(ref) is not str or ref not in self.public:raise ValueError('TOOL_UNAVAILABLE')
        if self._executor is None:raise ValueError('TOOL_BINDING_UNAVAILABLE')
        row=copy.deepcopy(self.public[ref])
        binding=self._executor._binding(self.handlers[ref])
        return bridge.describe_binding(row,binding),binding

class ReadExecutor:
    def __init__(self,sources,directory,journal):
        self.sources=sources;self.directory=directory;self.journal=journal
        self.results={};self.calls={};self.last_fingerprint=None;self.repeats=0
        self.read_fingerprints={}
        self._issued_observation_number = 0
        if directory.sources is not sources:raise ValueError('TOOL_BINDING_SOURCE_MISMATCH')
        if directory._executor is not None and directory._executor.journal is not journal:
            raise ValueError('TOOL_BINDING_JOURNAL_MISMATCH')
        # Existing recovery consumers rebuild an executor on this same port and
        # journal. The previous executor is retired by the dispatch gate below.
        directory._executor=self
    def _binding(self,name):
        methods={'messages.search':self._handle_message_search,
            'artifacts.references':self._handle_artifact_refs,
            'artifacts.read_text':self._handle_artifact_read,
            'python.inspect_ast':self._handle_ast,
            'learning.read_progress':self._handle_progress,
            'courses.read_constraints':self._handle_course}
        if name not in methods:raise ValueError('TOOL_BINDING_NO_HANDLER')
        dependencies=[self.dispatch,self._binding,self._previous,self._guard_reference,
            self._read_state,CapabilityDirectory._resolve,CapabilityDirectory.describe,
            bridge.bind_read,bridge.validate_arguments,bridge.describe_binding,
            self.sources.context,self.sources.admit,self.sources.result_dependencies,
            self.sources.validate_result,self.sources.validate_dependencies]
        if name=='messages.search':dependencies.append(self.sources.search)
        if name=='artifacts.read_text':dependencies.append(self.sources.read_artifact)
        if name=='python.inspect_ast':dependencies.append(ast.parse)
        return bridge.bind_read(name,methods[name],dependencies)
    @contextmanager
    def _settle_live_read(self, budget, reservation, meter):
        """Settle measured IO on a bounded Source refusal, while its original meter is live."""
        from xcsoa_runtime.evidence.l1.l1_chat_shards import SourceReadWindowError
        from xcsoa_runtime.auth import ArchiveReadDenied
        from xcsoa_runtime.workspace.runtime_registry import RuntimeProposalRejected
        from xcsoa_runtime.workspace.work_records import ProjectionPending
        try:
            yield
        except (SourceReadWindowError, ArchiveReadDenied, RuntimeProposalRejected, ProjectionPending, PermissionError):
            budget.settle_retrieval(reservation, meter)
            raise
        except ValueError:
            # The in-process meter is synchronously live for any bounded ValueError
            # (including PROVENANCE_MISSING / validation refusals); settle actual IO
            # so a single tool exception never wedges the shared RunBudget account.
            if meter is not None:
                budget.settle_retrieval(reservation, meter)
            raise
        else:
            budget.settle_retrieval(reservation, meter)

    @contextmanager
    def warm_result_window(self, controller, work):
        from dataclasses import replace
        from xcsoa_runtime.evidence.l1.l1_chat_shards import ReadWindow, current_source_read_meter, source_read_window
        existing=current_source_read_meter()
        budget=getattr(controller.provider,'budget',None)
        durable=getattr(budget,'_journal',None) is not None
        if existing is not None:
            if durable and getattr(existing,'retrieval_origin',None)!=(budget,self,work['id'],work['revision']):
                raise ValueError('ORIGINAL_ADOPTION_COST_RESERVATION_REQUIRED')
            existing.check()
            yield existing
            return
        if not durable:
            raise ValueError('WARM_SOURCE_GATE_AND_REMAINING_WINDOW_REQUIRED')
        ctx=controller._context_for(work)
        self.source_view.authorize_warm_result(controller,work,ctx.purpose)
        window=ReadWindow(deadline_ms=min(int(ctx.expires_at),int(time.time()*1000)+5000))
        reserve=budget.reserve_retrieval(controller,self,work,uuid.uuid4().hex,
            dict(candidate_rows=window.max_rows, read_bytes=window.max_bytes,
                 vm_steps=window.max_vm_steps),window.deadline_ms)
        bounds=reserve['io']['bound']
        window=replace(window,max_rows=bounds['candidate_rows'],max_bytes=bounds['read_bytes'],
                       max_vm_steps=bounds['vm_steps'],deadline_ms=reserve['io']['deadline_ms'])
        try:
            with source_read_window(window) as meter:
                meter.retrieval_reservation=reserve['event_id']
                meter.retrieval_origin=(budget,self,work['id'],work['revision'])
                meter.candidate_limit=bounds['candidate_rows']
                meter.candidate_rows=0
                with self._settle_live_read(budget, reserve, meter):
                    yield meter
        finally:
            # A lost response/failed cleanup retains the outstanding durable reserve.
            with budget.lock:
                budget._retrieval_live.discard(reserve['io']['step_id'])

    def read_warm_origin(self, controller, work, origin, *, purpose, required_anchor=None):
        with self.warm_result_window(controller,work):
            return self._read_warm_origin(controller,work,origin,purpose=purpose,required_anchor=required_anchor)

    def _read_warm_origin(self, controller, work, origin, *, purpose, required_anchor):
        """Original Owner port for an explicitly selected origin. Never populates results."""
        from xcsoa_runtime.evidence.l1.l1_chat_shards import current_source_read_meter
        meter = current_source_read_meter()
        gate = getattr(self, 'source_view', None)
        if meter is None or gate is None or controller.executor is not self:
            raise ValueError('WARM_SOURCE_GATE_AND_REMAINING_WINDOW_REQUIRED')
        def authorize():
            meter.check()
            return gate.authorize_warm_result(controller, work, purpose)
        ctx = authorize()
        if isinstance(origin, dict) and origin.get('schema') == 'OUTPUT_REF_V1':
            receipt = controller._runtime.read_historical_output(ctx, origin, meter=meter)
            if required_anchor is not None:
                exact = ('source_ref', 'message_ref', 'message_revision', 'content_sha256')
                if not any(all(fact['readset'].get(k) == required_anchor.get(k) for k in exact)
                           for fact in receipt['readset']['readset']):
                    raise ValueError('ADOPTION_OBLIGATION_CONTENT_MISMATCH')
            authorize()
            return dict(receipt, acquisition='COMMITTED_OUTPUT_PART')
        if type(origin) is not dict or type(origin.get('observation_ref')) is not str:
            raise ValueError('ORIGIN_IDENTITY_REQUIRED')
        expected = self.journal.warm_result_origin(origin['observation_ref'])
        if expected != origin:
            raise ValueError('ORIGIN_IDENTITY_MISMATCH')
        with self.journal._mutex:
            target = controller.works.get(origin['origin_work'])
            live = self.results.get(origin['observation_ref'])
            if target is None or live is None or target['revision'] != origin['origin_revision']:
                raise ValueError('ORIGIN_COLD_READ_REQUIRED')
            # Warm metadata is already in the Owner's committed event. Nothing here
            # opens or hashes the artifact, even for a matching short observation ID.
            event = next(row for row in reversed(self.journal._rows) if
                         row['kind'] == 'tool_result' and row.get('call_id') == origin['call_id'])
            assessment = event['assessment']
            if not assessment['dependency_eligible']:
                raise ValueError('RESULT_NOT_DEPENDENCY_ELIGIBLE')
            deps = self.sources.result_dependencies(event['result'])
            if not deps:
                raise ValueError('ORIGIN_DEPENDENCIES_REQUIRED')
            registry_record = self.directory.registry.record(assessment['tool_ref'])
            self.directory.registry.authorize(ctx, registry_record, 'metadata')
            self.directory.registry.authorize(ctx, registry_record, 'invoke')
            for dep in deps:
                self.sources.admit(ctx, dep['source_ref'], 'metadata')
                self.sources.admit(ctx, dep['source_ref'], 'content')
            gate.authorize_origin_dependencies(ctx, deps)
            if required_anchor is not None and not any(all(d.get(k)==required_anchor.get(k) for k in
                    ('source_ref','message_ref','message_revision','content_sha256')) for d in deps):
                raise ValueError('ADOPTION_OBLIGATION_CONTENT_MISMATCH')
            source = self.sources.prepare_readset(ctx, deps, purpose=purpose)
            same = (work is target and any(o.get('call_id') == origin['call_id']
                    and o.get('artifact') == origin['artifact'] for o in work['observations']))
            if same:
                body = copy.deepcopy(live)
                if digest(body) != origin['artifact']['sha256']:
                    raise ValueError('ORIGIN_WARM_OBSERVATION_CHANGED')
            else:
                body = self.journal.read_warm_result(origin, meter, authorize)
            dispatch = self.calls.get(origin['call_id'])
            if dispatch is None:
                raise ValueError('ORIGIN_COLD_READ_REQUIRED')
            described = self.directory.describe(ctx, assessment['tool_ref'])
            if (digest(described) != assessment['descriptor_sha256']
                    or self._assess_result(ctx,target,described,dispatch['arguments'],body['result']) != assessment):
                raise ValueError('ORIGIN_ASSESSMENT_CHANGED')
            gate.authorize_origin_dependencies(authorize(), deps)
            self.sources.validate_readset(ctx,source)
            return dict(schema='HISTORICAL_READ_V1',origin=copy.deepcopy(expected),
                        work_id=work['id'],revision=work['revision'],request_id=ctx.request_id,
                        purpose=purpose,readset=source,observation=body,
                        acquisition='CURRENT_OBSERVATION' if same else 'WARM_ORIGIN_ARTIFACT',
                        actual_read_cost=meter.snapshot())

    def _guard_reference(self,ctx,work,args,descriptor):
        if 'observation_ref' not in args:return
        ref=args['observation_ref']
        if ref not in self.results:raise ValueError('RESULT_REFERENCE_UNKNOWN')
        previous=self.results[ref]
        if previous['work_id']!=work['id'] or previous['output_type']!=descriptor['input_type'] or previous['result']['status']!='FOUND':
            raise ValueError('RESULT_SCOPE_OR_TYPE')
        if previous['revision']!=work['revision']:raise ValueError('RESULT_REVISION')
        checker=getattr(self,'validate_observation',None)
        if checker is not None and checker(ctx,work,previous,dependency=True) is not True:
            raise ValueError('RESULT_CONTRACT_NO_USE')
        self.sources.validate_result(ctx,previous['result'])
    def dispatch(self,ctx,work,proposal,current):
        trace=getattr(self,'work_trace_bridge',None)
        if trace and not trace.tool_active():
            return trace.dispatch(self,ctx,work,proposal,current,lambda:self._dispatch_original(ctx,work,proposal,current))
        return self._dispatch_original(ctx,work,proposal,current)
    def _dispatch_original(self,ctx,work,proposal,current):
        if not current():raise ValueError('STALE_REVISION')
        if self.directory._executor is not self:raise ValueError('TOOL_BINDING_EXECUTOR_REPLACED')
        _eff_tools = max(0, work['tool_calls'] - work.get('_rev_tool_base', 0)) if work.get('_per_revision_step_budget') else work['tool_calls']
        if _eff_tools>=12:raise ValueError('TOOL_BUDGET')
        ref=proposal['tool_ref'];args=proposal['arguments']
        described=work['schemas'].get(ref)
        if described is None or type(ref) is not str or ref not in self.directory.public:
            raise ValueError('TOOL_BINDING_DRIFT_OR_UNEXPANDED')
        actual,binding=self.directory._resolve(ctx,ref)
        if described!=actual:raise ValueError('TOOL_BINDING_DRIFT_OR_UNEXPANDED')
        bridge.validate_arguments(described,args)
        self._guard_reference(ctx,work,args,described)
        input_obs=[]
        for o in work.get('observations',[]):
            if (o.get('work_id')==work['id'] and o.get('revision')==work['revision']
                    and o.get('output_type')==described['input_type']
                    and o.get('result',{}).get('status')=='FOUND'):
                cand=o.get('result',{}).get('candidate')
                token=cand.get('candidate_id') if type(cand) is dict and type(cand.get('candidate_id')) is str else o.get('observation_ref')
                if token not in input_obs:input_obs.append(token)
        fp=digest([work['id'],work['revision'],ref,args,described,self.directory.version,input_obs])
        previous=self.read_fingerprints.get(fp)
        retest=None
        if previous is not None:
            try:self.sources.validate_result(ctx,previous['result'])
            except ValueError as exc:
                if str(exc) not in ('SOURCE_VERSION_CHANGED','ARTIFACT_VERSION_CHANGED','STATE_VALUE_CHANGED'):raise
                retest=str(exc)
            else:
                # The registered continuation Owner must recheck the current
                # Source cut and return the identical completed page receipt.
                # All other repeated calls retain the original no-progress gate.
                if not (described.get('input_type') == 'CandidatePageRef'
                        and described.get('output_type') == 'R03CandidateManifest'
                        and ref == 'tool-next-candidate-page'):
                    raise ValueError('NO_PROGRESS_REPEATED_CALL')
        # Recheck after source/reference validation and use this exact resolved
        # callable. No model-selected implementation name or silent repair.
        actual,binding=self.directory._resolve(ctx,ref)
        if described!=actual:raise ValueError('TOOL_BINDING_DRIFT_OR_UNEXPANDED')
        if not current():raise ValueError('STALE_REVISION')
        self.repeats=int(previous is not None and retest is None)
        self.last_fingerprint=fp
        if retest:self.journal.event('source_version_retest',work_id=work['id'],revision=work['revision'],
            previous_observation_ref=previous['observation_ref'],reason=retest)
        trace=getattr(self,'work_trace_bridge',None)
        call=trace.tool_active()['tool_call_id'] if trace and trace.tool_active() else 'call-'+uuid.uuid4().hex
        work['tool_calls']+=1
        self.calls[call]=dict(work_id=work['id'],revision=work['revision'],tool_ref=ref,arguments=copy.deepcopy(args),
            definition_sha256=described['definition_sha256'],schema_sha256=described['schema_sha256'],
            handler_identity=described['handler_identity'])
        plan_call = _PLAN_READ_CALL.get()
        if plan_call and plan_call[0] is self and plan_call[1] is proposal:
            self.calls[call]['plan_read_origin'] = plan_call[2]
        dispatched=self.journal.event('tool_dispatch',call_id=call,**self.calls[call])
        self.calls[call]={k:v for k,v in dispatched.items() if k not in ('kind','seq','call_id')}
        if trace:trace.tool_dispatched(dispatched)
        invocation = _TOOL_CALL_ID.set(call)
        try:
            result=binding.handler(ctx,args,work)
        except AccessDenied:
            result=dict(status='PERMISSION_DENIED',reason='source or subject not authorized',coverage='withheld')
            source_view=getattr(self,'source_view',None)
            if source_view is not None:result=source_view.seal_result(ctx,result)
        finally:
            _TOOL_CALL_ID.reset(invocation)
        tool_time = {}
        if described.get('effect') == 'TEMPORARY_EXECUTION' and 'elapsed_ms' in result:
            work['active_seconds'] += result['elapsed_ms'] / 1000
            tool_time = dict(host_active_seconds=work['active_seconds'])
        if not current():
            self.journal.event('late_result',call_id=call,result=result, **tool_time,
                               **({'work_id':work['id'], 'revision':self.calls[call]['revision']} if tool_time else {}))
            raise ValueError('STALE_REVISION')
        # Freeze the final P through the original serializer. Assessment is
        # outside P; no wrapper/assessment hash is misreported as payload hash.
        result=json.loads(canonical(result))
        assessor=getattr(self,'_assess_result',None)
        assessment=None if assessor is None else assessor(ctx,work,described,args,result)
        with self.journal._mutex:
            self._issued_observation_number = max(self._issued_observation_number, len(self.results)) + 1
            ob = 'obs-' + str(self._issued_observation_number)
            # The original Journal owns committed locators, including CLOSED Works.
            # Only a witnessed old result may displace this name. A genuine
            # orphan still reaches the immutable artifact writer's normal HOLD.
            state = self.journal._semantic_state()
            if ob in state['assessed_refs'] or ob in state['legacy_observation_refs']:
                ob = 'obs-read-' + str(dispatched['seq'])
            row = dict(observation_ref=ob, call_id=call, work_id=work['id'], revision=work['revision'],
                       output_type=described['output_type'], result=result)
            if assessment is not None:
                row['assessment'] = assessment
            proof = self.journal.artifact('observations/' + ob + '.json', row)
        from xcsoa_runtime.evidence.l1.l1_chat_shards import current_source_read_meter
        reads=current_source_read_meter()
        source_cost=None if reads is None else dict(schema='SOURCE_READ_COST_V1',
            cost_cut='FINAL_SOURCE_PROOF_BEFORE_TOOL_RESULT_COMMIT',additive=False,
            limits={k:getattr(reads.window,k) for k in ('max_rows','max_bytes','max_vm_steps','deadline_ms')},
            actual_cost=reads.snapshot())
        def final_current():
            if not current():return False
            if assessment is not None:
                if assessor(ctx,work,described,args,copy.deepcopy(result))!=assessment:
                    raise ValueError('RESULT_ASSESSMENT_CHANGED')
            if source_cost is not None:
                source_cost['actual_cost']=reads.snapshot()
            return True
        host_cost=dict(tool_time)
        if source_cost is not None:
            host_cost['source_read_cost'] = source_cost
        if assessment is not None:
            from .storage import TOOL_RESULT_SCHEMA
            with self.journal._mutex:
                self.journal._accepting_tool_result=dict(row,artifact=proof,**host_cost)
                try:
                    self.journal.event('tool_result',**row,artifact=proof,before_commit=final_current,
                        required_schema=TOOL_RESULT_SCHEMA,**host_cost)
                finally:self.journal._accepting_tool_result=None
        else:self.journal.event('tool_result',**row,artifact=proof,before_commit=final_current,**host_cost)
        self.results[ob]=row
        self.read_fingerprints[fp]=row
        work['observations'].append(dict(row,artifact=proof))
        return row
    def _handle_message_search(self,ctx,args,work):
        return self.sources.search(ctx,args['source_ref'],args['query'])
    def _handle_artifact_refs(self,ctx,args,work):
        previous=self._previous(work,args['observation_ref'],'MessageRefs')
        return dict(status='FOUND',artifacts=[r['artifact_ref'] for r in previous['result']['rows'] if r.get('artifact_ref')],
            _dependencies=self.sources.result_dependencies(previous['result']))
    def _handle_artifact_read(self,ctx,args,work):
        return self.sources.read_artifact(ctx,args['artifact_ref'])
    def _handle_ast(self,ctx,args,work):
        previous=self._previous(work,args['observation_ref'],'TextSnapshot')
        text=previous['result']['text']
        self.sources.admit(ctx,previous['result']['source_ref'])
        try:
            tree=ast.parse(text)
            return dict(status='FOUND',syntax_valid=True,functions=[n.name for n in ast.walk(tree) if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef))],
                loops=sum(isinstance(n,(ast.For,ast.While)) for n in ast.walk(tree)),program_executed=False,
                source_ref=previous['result']['source_ref'],source_version=previous['result']['source_version'],
                artifact_ref=previous['result']['artifact_ref'],version=previous['result']['version'],
                sha256=previous['result']['sha256'],source_sha256=previous['result']['sha256'])
        except SyntaxError as e:
            return dict(status='SYNTAX_ERROR',line=e.lineno,column=e.offset,message=e.msg,program_executed=False,
                _dependencies=self.sources.result_dependencies(previous['result']))
    def _read_state(self,ctx,args,source,attribute):
        if args['subject_ref']!='synthetic-a':raise AccessDenied('SUBJECT_DENIED')
        self.sources.admit(ctx,source)
        value=copy.deepcopy(getattr(self.sources,attribute))
        return dict(status='FOUND',source_ref=source,version=1,coverage='full_fixture_record',
            value=value,value_sha256=digest(value))
    def _handle_progress(self,ctx,args,work):
        return self._read_state(ctx,args,'progress-a','progress')
    def _handle_course(self,ctx,args,work):
        return self._read_state(ctx,args,'course-a','course')
    def _previous(self,work,ref,kind):
        if ref not in self.results:raise ValueError('RESULT_REFERENCE_UNKNOWN')
        previous=self.results[ref]
        if previous['work_id']!=work['id'] or previous['output_type']!=kind or previous['result']['status']!='FOUND':
            raise ValueError('RESULT_SCOPE_OR_TYPE')
        checker=getattr(self,'validate_observation',None)
        if checker is not None and checker(self.sources.context(),work,previous,dependency=True) is not True:
            raise ValueError('RESULT_CONTRACT_NO_USE')
        self.sources.validate_result(self.sources.context(),previous['result'])
        return previous
