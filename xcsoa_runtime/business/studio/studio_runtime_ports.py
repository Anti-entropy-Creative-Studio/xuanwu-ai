"""Opt-in bindings in the existing Registry; no loop, database or sender.

The host binds already authorized owners. Every READ is chosen by the model.
Filesystem commits, State apply, Calendar and SEND are deliberately not tools
in this READ-only assembly.
"""
from copy import deepcopy
from dataclasses import dataclass, asdict, is_dataclass
from datetime import datetime, timezone
from types import MappingProxyType
from zoneinfo import ZoneInfo
import json
import uuid
import hashlib

from xcsoa_runtime.workspace.runtime_registry import LiveMethod
from xcsoa_runtime.workspace.storage import digest


def _binding_value(value):
    if is_dataclass(value):return _binding_value(asdict(value))
    if isinstance(value,dict):return {k:_binding_value(v) for k,v in value.items()}
    if isinstance(value,(tuple,list)):return [_binding_value(v) for v in value]
    return value


@dataclass(frozen=True)
class StudioOptions:
    semantic: bool = False
    materials: bool = False
    business: bool = False
    clock: bool = False
    timezone_name: str = 'Asia/Shanghai'
    fixture_time: str | None = None
    source_discovery: bool = False
    material_tutor_bridge: bool = False
    context_retrieval: bool = False
    exact_quote_task: bool = False  # EXPERIMENT NL-01, explicit host opt-in

    def __post_init__(self):
        if any(type(x) is not bool for x in (self.semantic,self.materials,self.business,self.clock,
                                           self.source_discovery,self.material_tutor_bridge,self.context_retrieval,self.exact_quote_task)):
            raise ValueError('STRICT_STUDIO_OPT_IN_REQUIRED')
        if (self.source_discovery and not self.semantic) or (self.material_tutor_bridge and not self.materials):
            raise ValueError('PARENT_STUDIO_CAPABILITY_REQUIRED')
        if self.exact_quote_task and not self.context_retrieval:
            raise ValueError('QUOTE_CONTEXT_RETRIEVAL_REQUIRED')
        if type(self.timezone_name) is not str:
            raise ValueError('HOST_TIMEZONE_REQUIRED')
        ZoneInfo(self.timezone_name)
        if self.fixture_time is not None:
            if type(self.fixture_time) is not str or datetime.fromisoformat(self.fixture_time).tzinfo is None:
                raise ValueError('AWARE_SYNTHETIC_CLOCK_REQUIRED')


class StudioReadPorts:
    def __init__(self, owner, options):
        if type(options) is not StudioOptions:raise ValueError('HOST_STUDIO_OPTIONS_REQUIRED')
        self.owner=owner;self.options=options;self.semantic=None;self.catalog=None
        self.business=None;self.bindings=None;self.clock_samples={}
        self.context_bindings={}
        self.preprocessed_context_bindings={}
        self.preprocessing_jobs=None
        self.preprocessing_binding=None

    def _quote_current(self, work):
        c = self.owner.runtime.controller
        if (not self.options.exact_quote_task or c._bound_task_owner() is not self
                or c.works.get(work['id']) is not work):
            raise ValueError('QUOTE_OWNER_REQUIRED')
        ctx = c._context_for(work)
        c.sources.require(ctx, 'READ')
        if self.owner.source_view is None:
            raise ValueError('QUOTE_APPROVED_SOURCE_VIEW_REQUIRED')
        return c, ctx

    def _quote_cause(self, work, selection):
        c, ctx = self._quote_current(work)
        view = c.journal.committed_ingress_view()
        # Only the already qualified single original Host event. Selected
        # sealed batches require a separate native proof and remain excluded.
        key = digest([c._integration_scope, selection['event_id']])
        events = view['events']
        rows = [r for r in events if r['kind'] == 'runtime_ingress_handled'
                and r.get('work_id') == work['id'] and r.get('revision') == work['revision']
                and r.get('event_key') == key and r.get('payload_hash') == selection['payload_hash']]
        if len(rows) != 1 or not any(r['kind']=='runtime_ingress_received'
                and r.get('event_key')==key and r.get('payload_hash')==selection['payload_hash']
                and r.get('message_ref')==selection['message_ref'] and r['seq'] < rows[0]['seq'] for r in events):
            raise ValueError('QUOTE_HOST_CAUSE_UNQUALIFIED')
        if 'prior_output_ref' in selection:
            from xcsoa_runtime.workspace.storage import fold_output_links
            prior = selection['prior_output_ref']
            link = (fold_output_links(events).get(prior.get('output_id'))
                    if isinstance(prior, dict) and isinstance(prior.get('output_id'), str) else None)
            if (link is None or digest(c.journal.output_reference(link)) != digest(prior)
                    or prior['identity']['scope_ref'] != work['authenticated_scope']
                    or prior['identity']['work_id'] == work['id']):
                raise ValueError('HISTORICAL_OUTPUT_REFERENCE_MISMATCH')
        return dict(kind='HOST_REQUEST', event_ref=rows[0]['event_id'], event_sha256=digest(rows[0]))

    def _quote_basis(self, work, selection):
        if type(selection) is dict and selection.get('purpose')=='EXACT_APPROVED_QUOTE_SET':return self._quote_set_basis(work,selection)
        c, ctx = self._quote_current(work)
        if (type(selection) is not dict or set(selection) - {'prior_output_ref'} != {'purpose','message_ref','event_id','payload_hash','source'}
                or selection['purpose'] != 'EXACT_APPROVED_TEXT_QUOTE'
                or selection['message_ref'] != work['inputs'][-1]['message_ref']):
            raise ValueError('QUOTE_SELECTION_STALE')
        anchor = selection['source']
        fields = ('source_ref','message_ref','source_version','message_revision','content_sha256')
        if (type(anchor) is not dict or set(anchor) != set(fields) or anchor['source_ref']!='chat-current'
                or anchor['message_ref'] in {x['message_ref'] for x in work['inputs']}):
            raise ValueError('QUOTE_HISTORICAL_SOURCE_REQUIRED')
        approved = self.owner.source_view.approved_message(ctx, anchor['message_ref'])
        c.sources.validate_dependencies(ctx, [anchor])
        if any(approved[k] != anchor[k] for k in fields if k != 'source_version'):
            raise ValueError('QUOTE_SOURCE_STALE')
        self._quote_cause(work, selection)
        predicate = dict(predicate_id='StudioReadPorts.exact_quote_result', predicate_version='EXACT_APPROVED_TEXT_QUOTE_V1',
            verification_scope='EXACT_QUOTE_AND_CURRENT_READ', owner_ref='StudioReadPorts',
            implementation_version='StudioReadPorts.reviewable_result/1',
            input_contract=['authenticated_request','approved_exact_source','current_registered_read','original_final_output'],
            failure_type='EXACT_QUOTE_RESULT_MISMATCH')
        return dict(lineage_ref=digest(['StudioReadPorts.exact_quote',anchor['message_ref']]),
            request_key=digest(selection), business_request=deepcopy(selection), owner_ref='StudioReadPorts',
            owner_contract_sha256=digest(selection), owner_source_refs=[deepcopy(anchor)],
            quality_scope=dict(delivery='EXACT_SOURCE_QUOTE', correctness='EXACT_TEXT_ONLY', other_domain_correctness='NOT_EVALUATED'),
            predicates=[predicate], mandatory_obligations=[dict(obligation_id='exact_approved_quote',
                predicate_id=predicate['predicate_id'], predicate_version=predicate['predicate_version'],
                verification_scope=predicate['verification_scope'], parameter_refs=[digest(selection)])],
            optional_obligations=[], completion_policy='ALL_REQUIRED', freshness_policy='REVALIDATE_EXACT',
            distinctness_policy='SOURCE_OBJECT_AND_VERSION', conflict_policy='CURRENT_RESOLUTION_REQUIRED',
            terminal_policy_ref=predicate['predicate_id'])

    def task_obligation_basis(self, work, snapshot, *, acknowledged=None):
        selection = getattr(self, '_selecting_exact_quote', None)
        if selection is None and snapshot.get('task_obligation_ref'):
            current = self.owner.runtime.controller.current_task_obligations(work['id'])
            if current is None or current['contract']['owner_ref']!='StudioReadPorts':
                raise ValueError('QUOTE_OWNER_REQUIRED')
            selection = current['contract']['business_request']
        if selection is None and acknowledged is not None:
            if acknowledged['owner_ref']!='StudioReadPorts':raise ValueError('QUOTE_OWNER_REQUIRED')
            selection = acknowledged['business_request']
        return None if selection is None else self._quote_basis(work, selection)

    def context_request_basis(self, work, task_ref, cause_ref):
        c, ctx = self._quote_current(work)
        task = c.current_task_obligations(work['id'])
        if task is None or digest(task['reference']) != digest(task_ref):raise ValueError('QUOTE_TASK_STALE')
        contract = task['contract']; selection = contract['business_request']
        basis = self._quote_basis(work, selection)
        if any(digest(contract.get(k)) != digest(v) for k,v in basis.items()):raise ValueError('QUOTE_TASK_DRIFT')
        if digest(cause_ref) != digest(self._quote_cause(work, selection)):raise ValueError('QUOTE_CAUSE_STALE')
        from xcsoa_runtime.workspace.controller import context_host_cause
        identity = dict(kind='FOREGROUND', work_id=work['id'],work_revision=work['revision'],
                        task_ref=task_ref,task_revision=contract['task_revision'])
        context_host_cause(c.journal.committed_ingress_view(),dict(execution_identity=identity,cause_ref=cause_ref),c._latest_task_row(work['id']))
        anchors=contract['request_anchor_refs']; c.sources.validate_dependencies(ctx,anchors)
        is_set=selection['purpose']=='EXACT_APPROVED_QUOTE_SET'
        first_id=(selection['mandatory_ids'][0] if is_set and selection['mandatory_ids'] else
                  selection['sources'][0]['obligation_id'] if is_set else 'exact_approved_quote')
        roots=[];optional=[]
        for a in anchors:
            root=dict(obligation_id=first_id,source_or_result_ref=a,exact_object_version=a['message_revision'],
                      accepted_representation='EXACT_SOURCE_TEXT',required_reason='CURRENT_REQUEST')
            if is_set and first_id not in selection['mandatory_ids']:
                root.update(priority_class='OWNER_SELECTED_OPTIONAL',stable_order=len(optional));optional.append(root)
            else:roots.append(root)
        selected=selection['sources'] if is_set else [dict(obligation_id=first_id,source=selection['source'])]
        for item in selected:
            a=item['source'];root=dict(obligation_id=item['obligation_id'],source_or_result_ref=a,
                exact_object_version=a['message_revision'],accepted_representation='EXACT_SOURCE_TEXT',required_reason='HOST_SELECTED_APPROVED_HISTORY')
            if is_set and item['obligation_id'] not in selection['mandatory_ids']:
                root.update(priority_class='OWNER_SELECTED_OPTIONAL',stable_order=len(optional));optional.append(root)
            else:roots.append(root)
        if 'prior_output_ref' in selection:
            prior = selection['prior_output_ref']
            roots.append(dict(obligation_id=first_id, source_or_result_ref=deepcopy(prior),
                exact_object_version=prior['identity']['version'], accepted_representation='ORIGINAL_OUTPUT_TEXT',
                required_reason='HOST_SELECTED_APPROVED_OUTPUT'))
        predicate=contract['predicates'][0]
        return dict(execution_identity=identity,plan_ref=None,plan_revision=None,cause_ref=cause_ref,
            goal_contract_ref=task_ref,purpose=selection['purpose'],required_roots=roots,optional_roots=optional,
            completion_scope_ref=dict(task_ref=task_ref,quality_scope=contract['quality_scope']),
            output_contract_ref=dict(task_ref=task_ref,predicate_id=predicate['predicate_id'],predicate_version=predicate['predicate_version'],input_contract=predicate['input_contract']),
            selection_policy_ref=dict(task_ref=task_ref,freshness_policy=contract['freshness_policy'],distinctness_policy=contract['distinctness_policy'],conflict_policy=contract['conflict_policy']),
            budget_ref=contract['budget_scope_ref'],task_deadline_ref=contract['deadline_ref'],scope_binding_ref=work['authenticated_scope'],parent_context_refs=[])

    def validate_context_request_basis(self, work, frozen_request, basis=None):
        current=self.context_request_basis(work,frozen_request['execution_identity']['task_ref'],frozen_request['cause_ref'])
        if basis is not None and digest(current) != digest(basis):
            raise ValueError('QUOTE_BASIS_MISMATCH')
        actual={k:v for k,v in frozen_request.items() if k not in ('schema','request_id','logical_context_id','logical_context_revision')}
        scope=frozen_request['completion_scope_ref']
        if type(scope) is dict and scope.get('schema')=='EXPLICIT_CONTEXT_SCOPE_V1':
            expected=self.context_scope_basis(work,current,scope)
            c=self.owner.runtime.controller
            _,_,folded=c._context_request_state()
            accepted=any(v['request']==frozen_request for v in folded['accepted'].values())
            if not accepted and getattr(c,'_accepting_context_scope',None)!=digest(frozen_request):
                raise ValueError('EXPLICIT_HOST_CONTEXT_SCOPE_REQUIRED')
            if digest(actual)!=digest(expected):
                raise ValueError('QUOTE_BASIS_MISMATCH')
            return True
        if digest(actual)!=digest(current):raise ValueError('QUOTE_BASIS_MISMATCH')
        return True

    def context_scope_basis(self, work, basis, scope):
        """An explicit subset is a new Context, never a rewrite of the original Task."""
        c,ctx=self._quote_current(work)
        task=c.current_task_obligations(work['id']);contract=task['contract']
        if contract['business_request']['purpose']!='EXACT_APPROVED_QUOTE_SET':
            raise ValueError('QUOTE_SET_CONTEXT_SCOPE_REQUIRED')
        from xcsoa_runtime.workspace.controller import validate_context_scope
        validate_context_scope(scope,contract,task['reference'])
        selected=set(scope['selected_obligation_ids']);partial=scope['kind']=='PARTIAL'
        anchors={x['obligation_id']:x['source'] for x in contract['business_request']['sources']}
        for oid in selected:
            if self.owner.source_view.context_source_status(ctx,anchors[oid])['available'] is not True:
                raise ValueError('CONTEXT_SCOPE_REQUIRED_SOURCE_UNAVAILABLE')
        result=deepcopy(basis)
        roots=[r for r in basis['required_roots']+basis['optional_roots']
               if r['obligation_id'] in selected]
        if partial:
            result['required_roots']=[{k:v for k,v in r.items() if k not in ('priority_class','stable_order')}
                                      for r in roots]
            result['optional_roots']=[]
            result['purpose']='EXACT_APPROVED_QUOTE_SET_PARTIAL'
        else:
            result['required_roots']=[r for r in basis['required_roots'] if r['obligation_id'] in selected]
            result['optional_roots']=[r for r in basis['optional_roots'] if r['obligation_id'] in selected]
        result['completion_scope_ref']=deepcopy(scope)
        result['parent_context_refs']=[deepcopy(scope['origin_context_ref'])]
        return result

    def admit_exact_quote(self, ctx, work_id, expected_revision, source_message_ref, *, prior_output_ref=None):
        """Explicit trusted Host selection after signed ordinary ingress. NOT a model tool.

        This experimental entry intentionally does not interpret arbitrary user text.
        """
        from xcsoa_runtime.workspace.controller import _task_receipt
        c=self.owner.runtime.controller
        with c.lock:
            w=c.works[work_id]; _, current_ctx=self._quote_current(w)
            if (ctx is not current_ctx or type(expected_revision) is not int or w['revision']!=expected_revision
                    or w.get('input_pending') or type(source_message_ref) is not str or not source_message_ref):
                raise ValueError('QUOTE_CURRENT_WORK_REQUIRED')
            with c.sources.authority.authorization_fence(ctx,'READ'),c.journal._mutex:
                previous=c._latest_task_row(work_id)
                if previous and previous['contract']['work_revision']==expected_revision:
                    if previous['contract']['owner_ref']!='StudioReadPorts':raise ValueError('QUOTE_OWNER_REQUIRED')
                    selection=previous['contract']['business_request']
                    if (selection.get('purpose') != 'EXACT_APPROVED_TEXT_QUOTE'
                            or selection['source']['message_ref'] != source_message_ref
                            or digest(selection.get('prior_output_ref')) != digest(prior_output_ref)):
                        raise ValueError('QUOTE_SELECTION_CONFLICT')
                else:
                    if (w['state'] not in ('NEW','READY') or c.focus!=work_id or c.tokens[work_id].is_set()
                        or any(r['kind']=='model_start' and r.get('work_id')==work_id and r.get('revision')==expected_revision for r in c.journal.committed_ingress_view()['events'])):
                        raise ValueError('QUOTE_SELECTION_MUST_PRECEDE_CALL')
                    env=ctx.envelope
                    if env.message.message_id!=w['inputs'][-1]['message_ref']:raise ValueError('QUOTE_REQUEST_ANCHOR_MISMATCH')
                    approved=self.owner.source_view.approved_message(ctx,source_message_ref)
                    anchor={k:approved[k] for k in ('source_ref','message_ref','source_version','message_revision','content_sha256')}
                    selection=dict(purpose='EXACT_APPROVED_TEXT_QUOTE',message_ref=env.message.message_id,event_id=env.event_id,payload_hash=env.payload_hash,source=anchor)
                    if prior_output_ref is not None:
                        if (not isinstance(prior_output_ref, dict) or prior_output_ref.get('schema') != 'OUTPUT_REF_V1'
                                or not isinstance(prior_output_ref.get('identity'), dict)
                                or prior_output_ref['identity'].get('work_id') == work_id):
                            raise ValueError('HISTORICAL_OUTPUT_REFERENCE_REQUIRED')
                        # This explicit selection consumes the same current READ and remaining
                        # budget as any other origin read. Record only the committed reference.
                        receipt = c.executor.read_warm_origin(c, w, prior_output_ref, purpose=ctx.purpose)
                        selection['prior_output_ref'] = deepcopy(receipt['origin'])
                self._quote_basis(w,selection)
                return self._accept_quote_selection(ctx,w,selection,previous)

    def reviewable_result(self, work, snapshot, decision, output_ref):
        """Original loop calls this named finite predicate, not a semantic grading claim."""
        c,ctx=self._quote_current(work); current=c.current_task_obligations(work['id'])
        if current is None or current['reference']!=snapshot.get('task_obligation_ref'):
            raise ValueError('EXACT_QUOTE_RESULT_MISMATCH')
        selection=current['contract']['business_request']; self._quote_basis(work,selection)
        if selection['purpose']=='EXACT_APPROVED_QUOTE_SET':return self.quote_set_result(work,snapshot,decision,output_ref)
        context=c.current_context_request(work['id'])
        if context is None or snapshot.get('context_request_ref')!=context['reference']:raise ValueError('EXACT_QUOTE_RESULT_MISMATCH')
        approved=self.owner.source_view.approved_message(ctx,selection['source']['message_ref'])
        if decision.get('kind')!='final' or decision.get('answer')!=approved['content']:
            raise ValueError('EXACT_QUOTE_RESULT_MISMATCH')
        rows=c.journal.committed_ingress_view()['events']
        matched=[]
        for ob in work['observations']:
            if ob['observation_ref'] not in decision['observation_refs'] or ob['revision']!=work['revision']:continue
            r=ob['result']; m=r.get('message',{})
            if (r.get('status')!='FOUND' or ob['output_type']!='MessageSnapshot'
                    or any(m.get(k)!=approved[k] for k in ('source_ref','message_ref','message_revision','content_sha256','content'))):continue
            c.sources.validate_result(ctx,r)
            c.journal.verify_artifacts([ob['artifact']])
            import json
            raw=json.loads((c.journal.root/ob['artifact']['ref']).read_bytes())
            if raw['result']!=r:raise ValueError('EXACT_QUOTE_RESULT_MISMATCH')
            event=[e for e in rows if e['kind']=='tool_result' and e.get('observation_ref')==ob['observation_ref'] and e.get('work_id')==work['id'] and e.get('revision')==work['revision'] and e.get('artifact')==ob['artifact']]
            dispatch=[e for e in rows if e['kind']=='tool_dispatch' and e.get('call_id')==ob['call_id']
                and e.get('work_id')==work['id'] and e.get('revision')==work['revision']
                and e.get('arguments')=={'message_ref':selection['source']['message_ref']}
                and c.directory.handlers.get(e.get('tool_ref'))=='chat.read_message']
            if len(event)==1 and len(dispatch)==1 and dispatch[0]['seq']<event[0]['seq']:
                matched.append(ob['observation_ref'])
        if not matched:raise ValueError('EXACT_QUOTE_RESULT_MISMATCH')
        expected=f"model_outputs/{work['id']}-{work['model_calls']}.json"
        if output_ref.get('ref')!=expected or len([e for e in rows if e['kind']=='model_end'
                and e.get('work_id')==work['id'] and e.get('revision')==work['revision'] and e.get('output')==output_ref])!=1:
            raise ValueError('EXACT_QUOTE_RESULT_MISMATCH')
        c.journal.verify_artifacts([output_ref])
        import json
        from xcsoa_runtime.workspace.controller import parse
        if parse(json.loads((c.journal.root/expected).read_bytes()))!=decision:raise ValueError('EXACT_QUOTE_RESULT_MISMATCH')
        return dict(task_obligation_ref=current['reference'],quality_scope=current['contract']['quality_scope'],model_output=output_ref)

    def _quote_set_basis(self, work, selection):
        c,ctx=self._quote_current(work)
        if (type(selection) is not dict or set(selection)!={'purpose','message_ref','event_id','payload_hash','sources','mandatory_ids','any_k','distinctness'}
                or selection['purpose']!='EXACT_APPROVED_QUOTE_SET' or selection['message_ref']!=work['inputs'][-1]['message_ref']
                or type(selection['sources']) is not list or not 1<=len(selection['sources'])<=8
                or selection['distinctness'] not in ('INDEPENDENT_SOURCE_OBJECT','SOURCE_OBJECT_AND_VERSION')
                or type(selection['mandatory_ids']) is not list):
            raise ValueError('QUOTE_SET_SELECTION_REQUIRED')
        ids=[];anchors=[]
        fields={'source_ref','message_ref','source_version','message_revision','content_sha256'}
        for item in selection['sources']:
            if (type(item) is not dict or set(item)!={'obligation_id','source'}
                    or type(item['obligation_id']) is not str or not 1<=len(item['obligation_id'])<=128
                    or item['obligation_id'] in ids or type(item['source']) is not dict or set(item['source'])!=fields):
                raise ValueError('QUOTE_SET_SOURCE_REQUIRED')
            anchor=item['source']
            if (anchor['source_ref']!='chat-current' or anchor['message_ref'] in {x['message_ref'] for x in work['inputs']}
                    or type(anchor['message_revision']) is not int or anchor['message_revision']<1):
                raise ValueError('QUOTE_SET_HISTORICAL_SOURCE_REQUIRED')
            status=self.owner.source_view.context_source_status(ctx,anchor)
            if not status['available']:
                # Only an existing immutable Task may retain unavailable source
                # obligations. First acceptance still requires every exact source.
                previous=c._latest_task_row(work['id'])
                if (previous is None or previous['contract']['work_revision']!=work['revision']
                        or digest(previous['contract']['business_request'])!=digest(selection)):
                    raise ValueError('QUOTE_SET_SOURCE_STALE')
            ids.append(item['obligation_id']);anchors.append(deepcopy(anchor))
        mandatory=selection['mandatory_ids'];k=selection['any_k']
        if (len(set(mandatory))!=len(mandatory) or not set(mandatory)<=set(ids)
                or k is None and mandatory!=ids
                or k is not None and (type(k) is not int or not 1<=k<=len(ids)-len(mandatory))):
            raise ValueError('QUOTE_SET_COMPLETION_POLICY')
        self._quote_cause(work,selection)
        predicate=dict(predicate_id='StudioReadPorts.exact_quote_set',predicate_version='EXACT_APPROVED_QUOTE_SET_V1',
            verification_scope='EXACT_QUOTE_SET_AND_CURRENT_READ',owner_ref='StudioReadPorts',
            implementation_version='StudioReadPorts.quote_set_result/1',
            input_contract=['authenticated_request','finite_exact_source_set','current_registered_reads','original_final_output'],
            failure_type='EXACT_QUOTE_SET_RESULT_MISMATCH')
        obligations=[dict(obligation_id=item['obligation_id'],predicate_id=predicate['predicate_id'],
            predicate_version=predicate['predicate_version'],verification_scope=predicate['verification_scope'],
            parameter_refs=[digest(item)]) for item in selection['sources']]
        optional=[o for o in obligations if o['obligation_id'] not in mandatory]
        return dict(lineage_ref=digest(['StudioReadPorts.quote_set',[a['message_ref'] for a in anchors]]),
            request_key=digest(selection),business_request=deepcopy(selection),owner_ref='StudioReadPorts',
            owner_contract_sha256=digest(selection),owner_source_refs=anchors,
            quality_scope=dict(delivery='EXACT_SOURCE_QUOTE_SET',correctness='EXACT_TEXT_ONLY',other_domain_correctness='NOT_EVALUATED'),
            predicates=[predicate],mandatory_obligations=[o for o in obligations if o['obligation_id'] in mandatory],
            optional_obligations=optional,completion_policy='ALL_REQUIRED' if k is None else
                dict(kind='K_OF_VALID',groups=[dict(group_id='selected_sources',k=k,candidate_obligation_ids=[o['obligation_id'] for o in optional])]),
            freshness_policy='CURRENT_READ_REQUIRED',distinctness_policy=selection['distinctness'],
            conflict_policy='CURRENT_RESOLUTION_REQUIRED',terminal_policy_ref=predicate['predicate_id'])

    def admit_quote_set(self,ctx,work_id,expected_revision,selections,*,any_k=None,mandatory_ids=(),
                        distinctness='INDEPENDENT_SOURCE_OBJECT'):
        """Explicit finite business selection, never inferred from arbitrary text."""
        from xcsoa_runtime.workspace.controller import _task_receipt
        c=self.owner.runtime.controller
        with c.lock:
            w=c.works[work_id];_,current=self._quote_current(w)
            if (ctx is not current or type(expected_revision) is not int or w['revision']!=expected_revision
                    or w.get('input_pending') or type(selections) not in (list,tuple) or not 1<=len(selections)<=8
                    or type(mandatory_ids) not in (list,tuple)):
                raise ValueError('QUOTE_SET_CURRENT_WORK_REQUIRED')
            with c.sources.authority.authorization_fence(ctx,'READ'),c.journal._mutex:
                ids=[];sources=[]
                for item in selections:
                    if (type(item) is not dict or set(item)!={'obligation_id','message_ref','message_revision'}
                            or type(item['message_revision']) is not int):raise ValueError('QUOTE_SET_SELECTION_REQUIRED')
                    approved=self.owner.source_view.approved_message(ctx,item['message_ref'])
                    if approved['message_revision']!=item['message_revision']:raise ValueError('QUOTE_SET_SOURCE_STALE')
                    ids.append(item['obligation_id']);sources.append(dict(obligation_id=item['obligation_id'],
                        source={k:approved[k] for k in ('source_ref','message_ref','source_version','message_revision','content_sha256')}))
                env=ctx.envelope
                if env.message.message_id!=w['inputs'][-1]['message_ref']:raise ValueError('QUOTE_REQUEST_ANCHOR_MISMATCH')
                selection=dict(purpose='EXACT_APPROVED_QUOTE_SET',message_ref=env.message.message_id,event_id=env.event_id,
                    payload_hash=env.payload_hash,sources=sources,mandatory_ids=ids if any_k is None else list(mandatory_ids),
                    any_k=any_k,distinctness=distinctness)
                previous=c._latest_task_row(work_id)
                if previous and previous['contract']['work_revision']==expected_revision:
                    prior=previous['contract']['business_request']
                    # Preserve the original source cut on replay; current anchors
                    # may carry a newer namespace version while content is exact.
                    if prior.get('purpose')!='EXACT_APPROVED_QUOTE_SET':raise ValueError('QUOTE_SELECTION_CONFLICT')
                    compare=deepcopy(selection)
                    for i,old in zip(compare['sources'],prior['sources']):i['source']['source_version']=old['source']['source_version']
                    if digest(compare)!=digest(prior):raise ValueError('QUOTE_SELECTION_CONFLICT')
                    selection=prior
                elif (w['state'] not in ('NEW','READY') or c.focus!=work_id or c.tokens[work_id].is_set()
                      or any(r['kind']=='model_start' and r.get('work_id')==work_id and r.get('revision')==expected_revision
                             for r in c.journal.committed_ingress_view()['events'])):
                    raise ValueError('QUOTE_SELECTION_MUST_PRECEDE_CALL')
                self._quote_set_basis(w,selection)
                return self._accept_quote_selection(ctx,w,selection,previous)

    def _accept_quote_selection(self,ctx,w,selection,previous):
        from xcsoa_runtime.workspace.controller import _task_receipt
        c=self.owner.runtime.controller;work_id=w['id'];expected_revision=w['revision']
        self._selecting_exact_quote=selection
        try:task_ref=c.admit_task_obligations(work_id,expected_revision=expected_revision,expected_current=_task_receipt(previous) if previous else None)
        finally:self._selecting_exact_quote=None
        cause=self._quote_cause(w,selection);basis=self.context_request_basis(w,task_ref,cause)
        _,_,folded=c._context_request_state();prior=folded['current'].get(work_id)
        logical_id=prior['request']['logical_context_id'] if prior else 'quote-context:'+digest([work_id,w['authenticated_scope']])
        request_id='quote-request:'+digest([task_ref,cause])
        historical=next((v for v in folded['accepted'].values() if v['request']['execution_identity']['work_id']==work_id
            and v['request']['logical_context_id']==logical_id and v['request']['request_id']==request_id),None)
        if historical:req=historical['request'];expected=historical['event']['expected_logical_revision']
        else:
            expected=prior['event']['next_logical_revision'] if prior else None
            req=dict(schema='CONTEXT_REQUEST_V2',request_id=request_id,logical_context_id=logical_id,
                     logical_context_revision=(expected or 0)+1,**basis)
        accepted=c.accept_context_request(ctx=ctx,proposal=req,expected_work_revision=expected_revision,
                                         expected_logical_revision=expected,cause_ref=cause)
        return dict(task_ref=task_ref,context_ref=accepted)

    def quote_set_result(self,work,snapshot,decision,output_ref):
        c,ctx=self._quote_current(work);task=c.current_task_obligations(work['id'])
        if task is None or snapshot.get('task_obligation_ref')!=task['reference']:raise ValueError('EXACT_QUOTE_SET_TASK_MISMATCH')
        self._quote_set_basis(work,task['contract']['business_request'])
        context=c.current_context_request(work['id'])
        if context is None or context['reference']!=snapshot.get('context_request_ref'):raise ValueError('EXACT_QUOTE_SET_CONTEXT_MISMATCH')
        rows=c.journal.committed_ingress_view()['events'];observations=[]
        for ob in work['observations']:
            if ob['revision']!=work['revision'] or ob['observation_ref'] not in decision['observation_refs']:continue
            c.sources.validate_result(ctx,ob['result']);c.journal.verify_artifacts([ob['artifact']])
            import json
            raw=json.loads((c.journal.root/ob['artifact']['ref']).read_bytes())
            events=[e for e in rows if e['kind']=='tool_result' and e.get('call_id')==ob['call_id']
                    and e.get('work_id')==work['id'] and e.get('revision')==work['revision'] and e.get('artifact')==ob['artifact']]
            dispatch=[e for e in rows if e['kind']=='tool_dispatch' and e.get('call_id')==ob['call_id']
                      and e.get('work_id')==work['id'] and e.get('revision')==work['revision']
                      and c.directory.handlers.get(e.get('tool_ref'))=='chat.read_message'
                      and e.get('arguments')=={'message_ref':ob['result'].get('message',{}).get('message_ref')}]
            if (digest(raw)!=digest({k:v for k,v in ob.items() if k!='artifact'}) or len(events)!=1 or len(dispatch)!=1
                    or dispatch[0]['seq']>=events[0]['seq']):raise ValueError('EXACT_QUOTE_SET_ORIGINAL_READ_REQUIRED')
            observations.append(ob)
        ends=[e for e in rows if e['kind']=='model_end' and e.get('work_id')==work['id']
              and e.get('revision')==work['revision'] and e.get('output')==output_ref]
        c.journal.verify_artifacts([output_ref])
        import json
        from xcsoa_runtime.workspace.controller import parse
        if (len(ends)!=1 or output_ref['ref']!=f"model_outputs/{work['id']}-{work['model_calls']}.json"
                or parse(json.loads((c.journal.root/output_ref['ref']).read_bytes()),decision_contract=snapshot.get('decision_contract'))!=decision):
            raise ValueError('EXACT_QUOTE_SET_ORIGINAL_FINAL_REQUIRED')
        verified=verify_quote_set_items(task['contract'],decision,observations)
        result=dict(task_obligation_ref=task['reference'],quality_scope=task['contract']['quality_scope'],
                    model_output=output_ref,verified_deliverables=verified['items'],verification_failures=verified['failures'])
        scope=context['request']['completion_scope_ref']
        if type(scope) is dict and scope.get('schema')=='EXPLICIT_CONTEXT_SCOPE_V1':
            permitted=set(scope['selected_obligation_ids'])
            if (verified['failures'] or not {i['obligation_id'] for i in verified['items']}<=permitted
                    or scope['kind']=='PARTIAL' and {i['obligation_id'] for i in verified['items']}!=permitted):
                raise ValueError('EXACT_CONTEXT_SCOPE_RESULT_MISMATCH')
            starts=[e for e in rows if e['kind']=='model_start' and e.get('work_id')==work['id']
                    and e.get('revision')==work['revision'] and e['seq']<ends[0]['seq']]
            if not starts:raise ValueError('EXACT_CONTEXT_SCOPE_INPUT_REQUIRED')
            c.journal.verify_artifacts([starts[-1]['input']])
            request=json.loads((c.journal.root/starts[-1]['input']['ref']).read_bytes())
            expected=self.owner.source_view.context_coverage(c,work,context)['context_scope_binding']
            if (request.get('context_projection',{}).get('context_scope_binding')!=expected
                    or scope['kind']=='PARTIAL' and not any(g.get('public_reason')=='PARTIAL_SCOPE'
                        for g in request.get('model_projection',{}).get('coverage_gaps',[]))):
                raise ValueError('EXACT_CONTEXT_SCOPE_INPUT_REQUIRED')
            result.update(context_scope_binding=expected,
                result_scope='PARTIAL_WITH_GAPS' if scope['kind']=='PARTIAL' else 'ORIGINAL_COMPLETION_POLICY')
        return result

    def bind_preprocessing_jobs(self,assembly,*,current_context=None,executor=None):
        """Attach D's original-source subscription to this host's job tick."""
        from xcsoa_runtime.context.preprocessing import WorkspacePreprocessing
        if type(assembly) is not WorkspacePreprocessing or self.preprocessing_jobs is not None:
            raise ValueError('SINGLE_ORIGINAL_PREPROCESSING_ASSEMBLY_REQUIRED')
        if (current_context is None)!=(executor is None):
            raise ValueError('EXPLICIT_HOST_PREPROCESSING_BINDING_REQUIRED')
        if assembly.service.require_identity_observation and current_context is None:
            raise ValueError('AUTOMATIC_IDENTITY_PREPROCESSING_BINDING_REQUIRED')
        self.preprocessing_jobs=assembly
        if current_context is not None:
            from xcsoa_runtime.workspace.preprocessing_binding import ExistingWorkspacePreprocessingBinding
            self.preprocessing_binding=ExistingWorkspacePreprocessingBinding(self,
                current_context=current_context,executor=executor)

    def consume_authenticated(self,ctx):
        """C Host consume callback -> B commit -> existing Workspace wake."""
        if self.preprocessing_binding is None:
            raise ValueError('AUTOMATIC_PREPROCESSING_BINDING_REQUIRED')
        return self.preprocessing_binding.consume_authenticated(ctx)

    def tick_preprocessing(self,ctx,*,max_jobs=8,max_batches=4,paused=False):
        self.owner.sources.require(ctx,'READ')
        if self.preprocessing_jobs is None:
            return dict(status='NOT_BOUND',queued=0,outcomes=[])
        # Called by the existing explicit host job tick. It owns no timer,
        # process, Runtime or independent scheduling loop.
        result=self.preprocessing_jobs.tick(max_jobs=max_jobs,max_batches=max_batches,paused=paused)
        controller=self.owner.runtime.controller
        with controller.lock:controller.journal.event('workspace_preprocessing_tick',**result)
        return result

    def bind_preprocessed_context(self,ctx,work,*,adapter,authorization_for,thread_refs,clock_ms):
        """Host-only F0 pilot binding for this existing Work/revision.

        Authorization is reacquired by the original owner on every query.
        The existing context tool, purpose view and result validators remain
        the only consumption path; no new Runtime or tool is registered.
        """
        from xcsoa_runtime.context.preprocessing import PreprocessedL2Context
        self._current(ctx,work)
        if (not self.options.context_retrieval or type(adapter) is not PreprocessedL2Context
                or not callable(authorization_for) or not callable(clock_ms)
                or type(thread_refs) is not tuple or len(thread_refs)>adapter.max_threads
                or any(type(x) is not str or not x for x in thread_refs)):
            raise ValueError('EXPLICIT_PREPROCESS_CONTEXT_BINDING_REQUIRED')
        self.preprocessed_context_bindings[(work['id'],work['revision'])]=dict(
            adapter=adapter,authorization_for=authorization_for,thread_refs=thread_refs,clock_ms=clock_ms)

    def bind_context(self,ctx,work,*,cursor,locators):
        """Host routing for one exact Work revision; never a model grant."""
        from xcsoa_runtime.context.context_retrieval import WorkingCursor
        from xcsoa_runtime.context.context_retrieval import ContextLocator
        self._current(ctx,work)
        if (not self.options.context_retrieval or type(cursor) is not WorkingCursor
                or type(locators) is not tuple or any(type(x) is not ContextLocator for x in locators)):
            raise ValueError('EXACT_HOST_CONTEXT_ROUTING_REQUIRED')
        self.context_bindings[(work['id'],work['revision'])]=(cursor,locators)

    def _context_config(self,ctx,work):
        from xcsoa_runtime.context.context_retrieval import WorkingCursor
        self._current(ctx,work)
        binding=self.context_bindings.get((work['id'],work['revision']))
        if binding is None:
            row=self.owner.sources.read_message(ctx,'chat-current',work['inputs'][-1]['message_ref'])
            if row is None:raise ValueError('CURRENT_CONTEXT_INPUT_REQUIRED')
            origin=row.get('origin') or {}
            cursor=WorkingCursor(topic_ref=origin.get('thread_id') or origin.get('root_id'))
            binding=(cursor,None)
        return binding

    def _context_anchor(self,ctx,work):
        cursor,locators=self._context_config(ctx,work)
        approved=None
        if self.owner.source_view is not None:
            view=self.owner.source_view
            if view.common_purpose is None or view.common_purpose!=ctx.purpose:
                raise ValueError('EXPLICIT_COMMON_SOURCE_PURPOSE_REQUIRED')
            # Bind the existing purpose-owner configuration without prefetching
            # unrelated message bodies. Selected reads still use approved_message.
            approved=dict(purpose=view.common_purpose,
                views=[asdict(x) for x in view.public_messages.values()])
        preprocessed=self.preprocessed_context_bindings.get((work['id'],work['revision']))
        preprocessing=None if preprocessed is None else dict(
            thread_refs=preprocessed['thread_refs'],
            adapter_id=id(preprocessed['adapter']),factory_id=id(preprocessed['authorization_for']),
            clock_id=id(preprocessed['clock_ms']))
        routing=dict(cursor=asdict(cursor),
            locators=None if locators is None else [asdict(x) for x in locators],approved=approved)
        if preprocessing is not None:
            routing['preprocessing']=preprocessing
        return dict(source_ref='studio-context-routing',version=1,work_id=work['id'],
            input_revision=work['revision'],binding_sha256=digest(routing))

    def context_retrieve(self,ctx,args,work):
        from xcsoa_runtime.context.context_retrieval import ContextRetrieval
        self._current(ctx,work)
        if not self.options.context_retrieval or set(args)!={'query','projection'}:
            raise ValueError('EXACT_CONTEXT_TOOL_ARGUMENTS_REQUIRED')
        anchor=self._context_anchor(ctx,work)
        cursor,locators=self._context_config(ctx,work)
        preprocessed=self.preprocessed_context_bindings.get((work['id'],work['revision']))
        reader=ContextRetrieval(self.owner.sources,source_view=self.owner.source_view)
        if preprocessed is not None and args['projection']=='DEEP':
            correction=any(term in args['query'].casefold() for term in ('不是这份','不是这个','not this'))
            previous=preprocessed.get('last_selection') if correction else None
            request_query=(preprocessed.get('last_query',args['query']) if correction
                           and preprocessed['adapter']._window(args['query'],preprocessed['clock_ms']()) is None
                           else args['query'])
            result=preprocessed['adapter'].resolve_with_owner_context(
                preprocessed['authorization_for'](ctx),context_retrieval=reader,
                ctx=ctx,cursor=cursor,subject=ctx.member_id,scope_ref=ctx.conversation_ref,
                thread_refs=preprocessed['thread_refs'],query=request_query,
                now_ms=preprocessed['clock_ms'](),rejected_selection=previous)
            if result['status']=='FOUND':
                trace=result['trace']['preprocessed_pdf']
                preprocessed['last_query']=request_query
                preprocessed['last_selection']=dict(status='FOUND',
                    messages=[dict(result['messages'][0],source=trace['selection_anchor'])],
                    derived=dict(bundle_id=trace['bundle_id']))
        else:
            result=reader.resolve(ctx,cursor=cursor,query='' if args['query']=='@context' else args['query'],
                projection=args['projection'],locators=locators,
                exclude_refs=tuple(('chat-current',x['message_ref']) for x in work['inputs']))
            self._context_policy_projection(result)
        result['_dependencies'].append(anchor)
        if not self.validate_context(ctx,anchor):raise ValueError('CONTEXT_ROUTING_CHANGED')
        return result

    @staticmethod
    def _context_policy_projection(result):
        # Same explicit policy-identity domain as the preprocessing adapter.
        # A policy ref/hash is not a Journal artifact ref/hash; qualify names
        # at original port conversion, before the exact final P is sealed.
        policy=result['trace']['policy']
        result['trace']['policy']=dict(policy_ref=policy['ref'],policy_sha256=policy['sha256'],
            revision=policy['revision'],purpose=policy['purpose'],audience=policy['audience'])

    def validate_context(self,ctx,anchor):
        self.owner.sources.require(ctx,'READ')
        work=self.owner.runtime.controller.works.get(anchor.get('work_id'))
        return (work is not None and work['revision']==anchor.get('input_revision')
                and self.owner.runtime.current_context(work['id'])==ctx
                and anchor==self._context_anchor(ctx,work))

    def _current(self,ctx,work):
        o=self.owner;o.sources.require(ctx,'READ')
        if (o.runtime is None or o.runtime.controller.works.get(work['id']) is not work
                or o.runtime.current_context(work['id'])!=ctx
                or o.runtime.controller.focus!=work['id']):
            raise ValueError('CURRENT_STUDIO_WORK_REQUIRED')

    def bind_catalog(self,locators):
        from xcsoa_runtime.business.teaching.studio_material_binding import CourseMaterialCatalog
        if not self.options.materials or self.catalog is not None:
            raise ValueError('SINGLE_HOST_MATERIAL_BINDING_REQUIRED')
        self.catalog=CourseMaterialCatalog(self.owner.sources,locators)

    def bind_business(self,business,bindings):
        from xcsoa_runtime.business.studio.studio_business_slice import StudioBusinessSlice
        if (not self.options.business or self.business is not None
                or type(business) is not StudioBusinessSlice
                or business.journal is not self.owner.runtime.controller.journal
                or type(bindings) is not dict
                or set(bindings)-{'homework','tasks','schedule','collaboration'}):
            raise ValueError('SINGLE_ORIGINAL_BUSINESS_BINDING_REQUIRED')
        self.business=business;self.bindings=MappingProxyType(deepcopy(bindings))

    def _projection(self):
        from xcsoa_runtime.business.studio.studio_intelligence_semantics import SemanticIntelligenceProjection
        if not self.options.semantic:raise ValueError('SEMANTIC_PORT_NOT_BOUND')
        if self.semantic is None:
            self.semantic=SemanticIntelligenceProjection(self.owner.runtime,source_view=self.owner.source_view)
        return self.semantic

    def semantic_sources(self,ctx,args,work):
        self._current(ctx,work);return self._projection().read_sources_handler(ctx,args,work)

    def source_discovery(self,work,snapshot):
        if not self.options.source_discovery:raise ValueError('SOURCE_DISCOVERY_NOT_OPTED_IN')
        ctx=self.owner.runtime.current_context(work['id']);self._current(ctx,work)
        return self._projection().source_discovery_projection(snapshot,ctx,work)

    def semantic_candidate(self,ctx,args,work):
        self._current(ctx,work);return self._projection().propose_candidate_handler(ctx,args,work)

    def semantic_summary(self,ctx,args,work):
        self._current(ctx,work);return self._projection().summary_handler(ctx,args,work)

    def archive_plan(self,ctx,args,work):
        self._current(ctx,work)
        if args != {}:raise ValueError('ARCHIVE_PLAN_NO_ARGUMENTS')
        value=self._projection().archive_plan(ctx,archive_date=self._now().date().isoformat(),work=work)
        return self._archive_result(ctx,work,value)

    def _archive_result(self,ctx,work,value):
        dependencies=[a for b in value['bundles'] for a in b['source_refs']]
        if not dependencies:
            dependencies=[dict(source_ref=r['source_ref'],version=r['version'],field='metadata')
                for r in self.owner.sources.scope_view(ctx)]
        source_refs=[o['observation_ref'] for o in work.get('observations',[])
            if o.get('work_id')==work['id'] and o.get('revision')==work['revision']
            and o.get('output_type')=='StudioSemanticSources'
            and o.get('result',{}).get('status')=='FOUND']
        if not value['bundles']:
            return dict(status='NO_CANDIDATES',archive=value,_dependencies=dependencies,
                required_input_type='StudioSemanticCandidate',
                source_observation_refs=source_refs,candidate_observation_refs=[],
                explanation='No source-bound semantic candidate exists. Source text alone is not a candidate or archive plan. No files were written.',
                physical_write='NOT_ATTEMPTED',external_send='NOT_ASSEMBLED')
        return dict(status='PROPOSE_ONLY',archive=value,_dependencies=dependencies,
            source_observation_refs=source_refs,
            candidate_observation_refs=value.get('candidate_observation_refs',[]),
            physical_write='HOST_COMMIT_REQUIRED',external_send='NOT_ASSEMBLED')

    def material_catalog(self,ctx,args,work):
        self._current(ctx,work)
        if self.catalog is None:raise ValueError('MATERIAL_CATALOG_NOT_HOST_BOUND')
        return self.catalog.discover(ctx)

    def material_read(self,ctx,args,work):
        self._current(ctx,work)
        if self.catalog is None:raise ValueError('MATERIAL_CATALOG_NOT_HOST_BOUND')
        return dict(self.catalog.read(ctx,**args),status='SOURCE_BOUND')

    def material_tutor_context(self,ctx,args,work):
        from xcsoa_runtime.business.teaching.studio_material_binding import CourseMaterialTutorAdapter
        self._current(ctx,work)
        if not self.options.material_tutor_bridge:raise ValueError('MATERIAL_TUTOR_BRIDGE_NOT_OPTED_IN')
        request=CourseMaterialTutorAdapter(self.owner).resolve(ctx,args,work)
        return self.owner.tutor_handlers.context(ctx,request,work)

    def _now(self):
        value=(datetime.fromisoformat(self.options.fixture_time) if self.options.fixture_time is not None
            else datetime.now(timezone.utc))
        return value.astimezone(ZoneInfo(self.options.timezone_name))

    def clock_read(self,ctx,args,work):
        self._current(ctx,work);now=self._now()
        body=dict(iso=now.isoformat(),timezone=self.options.timezone_name,
            basis='SYNTHETIC_FIXTURE' if self.options.fixture_time else 'LOCAL_SYSTEM_CLOCK',
            observed_at_utc=datetime.now(timezone.utc).isoformat(),
            work_id=work['id'],input_revision=work['revision'],scope=digest(self.owner.runtime.scope.key))
        key='clock-'+uuid.uuid4().hex
        anchor=dict(source_ref='studio-host-clock',version=1,sample_id=key,sha256=digest(body))
        self.clock_samples[key]=dict(body=body,anchor=anchor)
        self.owner.runtime.controller.journal.event('studio_clock_sample',work_id=work['id'],
            revision=work['revision'],sample=body,anchor=anchor)
        return dict(status='OBSERVED',clock=body,_dependencies=[anchor])

    def validate_clock(self,ctx,anchor):
        self.owner.sources.require(ctx,'READ');sample=self.clock_samples.get(anchor.get('sample_id'))
        if sample is None or sample['anchor']!=anchor:return False
        body=sample['body'];work=self.owner.runtime.controller.works.get(body['work_id'])
        if (work is None or work['revision']!=body['input_revision']
                or self.owner.runtime.current_context(work['id'])!=ctx):return False
        age=(datetime.now(timezone.utc)-datetime.fromisoformat(body['observed_at_utc'])).total_seconds()
        return 0<=age<=300 and digest(body)==anchor['sha256']

    def business_catalog(self,ctx,args,work):
        self._current(ctx,work)
        if self.business is None:raise ValueError('BUSINESS_OWNER_NOT_BOUND')
        rows=[]
        for kind,entries in self.bindings.items():
            for ref,row in entries.items():
                entry=dict(kind=kind,binding_ref=ref,title=row['title'])
                selected=row.get('selected_material')
                if kind=='homework' and selected is not None:
                    # Host binding metadata is not a material READ or a grade.
                    # Expose the same input/output precondition the original
                    # grade owner enforces, without invoking a tool for Qwen.
                    readers=[dict(tool_ref=r.tool_ref,output_type=r.output_type,
                        schema_expanded=r.tool_ref in work['schemas'])
                        for r in self.owner.runtime.controller.directory.registry.records()
                        if r.output_type=='StudentMaterial']
                    entry['selected_material']=dict(selected)
                    entry['required_read']=dict(output_type='StudentMaterial',
                        work_id=work['id'],input_revision=work['revision'],matches='selected_material',
                        actual_tool_result_required=True,metadata_is_not_observation=True,
                        legal_read_capabilities=readers)
                rows.append(entry)
        # These are host configuration labels, not source facts or an ACL.
        return dict(status='FOUND',bindings=rows,coverage='EXPLICIT_HOST_BINDINGS_ONLY',
            _dependencies=[self._binding_anchor()],permission_effect='NONE')

    def _binding_anchor(self):
        if self.bindings is None:raise ValueError('BUSINESS_OWNER_NOT_BOUND')
        return dict(source_ref='studio-business-bindings',version=1,
            binding_sha256=digest(_binding_value(dict(self.bindings))))

    def validate_binding(self,ctx,anchor):
        self.owner.sources.require(ctx,'READ')
        return self.bindings is not None and anchor==self._binding_anchor()

    def _business(self,ctx,args,work,kind):
        self._current(ctx,work)
        if self.business is None:raise ValueError('BUSINESS_OWNER_NOT_BOUND')
        binding=self.bindings.get(kind,{}).get(args['binding_ref'])
        if binding is None:raise ValueError('BUSINESS_BINDING_UNAVAILABLE')
        if kind=='homework':
            value=self.business.review_homework(ctx,binding['assignment'],now=self._now(),
                evidence_refs=binding['evidence_refs'],selected_material=binding.get('selected_material'),work=work)
        elif kind=='tasks':value=self.business.task_candidates(ctx,binding['task_locators'])
        elif kind=='schedule':
            value=self.business.schedule_propose(ctx,binding['course_locator'],binding['busy_locators'],binding['slots'])
        else:value=self.business.collaboration_propose(ctx,binding['request_locator'],binding['target_locator'])
        if 'receipt' not in value:
            return dict(status='HOLD',reason=value.get('reason','SOURCE_UNAVAILABLE'),
                _dependencies=[self._binding_anchor()])
        self.business.validate(ctx,value,kind,work=work)
        anchor=dict(source_ref='studio-business-owner',version=1,kind=kind,
            work_id=work['id'],input_revision=work['revision'],receipt=value['receipt'])
        return dict(status='SOURCE_BOUND',business=value,_dependencies=[anchor])

    def validate_business(self,ctx,anchor):
        self.owner.sources.require(ctx,'READ')
        work=self.owner.runtime.controller.works.get(anchor.get('work_id'))
        if (self.business is None or work is None or work['revision']!=anchor.get('input_revision')
                or self.owner.runtime.current_context(work['id'])!=ctx):return False
        value=self.business._load(anchor['receipt'])
        self.business.validate(ctx,dict(value,receipt=anchor['receipt']),anchor['kind'],work=work)
        return True

    def homework(self,ctx,args,work):return self._business(ctx,args,work,'homework')
    def tasks(self,ctx,args,work):return self._business(ctx,args,work,'tasks')
    def schedule(self,ctx,args,work):return self._business(ctx,args,work,'schedule')
    def collaboration(self,ctx,args,work):return self._business(ctx,args,work,'collaboration')

    def result_contract_binding(self,key,output_type):
        """Bind only these original Studio methods, never any port with the same output label."""
        known={'studio.material_catalog':'CourseMaterialRefs','studio.material_read':'StudentMaterial',
               'studio.semantic_sources':'StudioSemanticSources','context.retrieve':'ContextRetrieval',
               'studio.clock':'ClockSnapshot','studio.material_tutor_context':'TutorContext',
               'studio.semantic_candidate':'StudioSemanticCandidate','studio.archive_plan':'StudioArchivePlan'}
        if known.get(key)!=output_type:return {}
        return dict(result_contract=dict(contract_id='studio.result.'+output_type,version=1,output_type=output_type),
                    result_validator=self.validate_studio_result)

    def _prior_semantic_result(self,ctx,args,work,payload,output_type):
        """Recheck preserved observations at their original revision or plan cut."""
        projection=self._projection()
        journal=projection.journal
        issued_plan=output_type=='StudioArchivePlan'
        observations=[ob for ob in work.get('observations',[]) if ob.get('work_id')==work['id']
                      and ob.get('output_type')==output_type and ob.get('result')==payload
                      and (ob.get('revision')!=work['revision'] or issued_plan)]
        if not observations:
            return False
        from xcsoa_runtime.workspace.storage import fold_tool_results
        events=journal.committed_ingress_view()['events']
        records=fold_tool_results(events)
        completed={r['call_id'] for r in records.values()}
        keys={'StudioArchivePlan':'studio.archive_plan','StudioSemanticSources':'studio.semantic_sources',
              'StudioSemanticCandidate':'studio.semantic_candidate'}
        if any(r['kind']=='tool_dispatch' and r.get('work_id')==work['id'] and r.get('revision')==work['revision']
               and r['call_id'] not in completed and self.owner.runtime.controller.directory.handlers.get(r['tool_ref'])==keys[output_type]
               for r in events):
            return False
        for ob in observations:
            record=records.get(ob['observation_ref'])
            if (record is None or any(record.get(k)!=ob.get(k) for k in
                    ('work_id','revision','call_id','output_type','result','assessment'))
                    or not any(r['kind']=='tool_dispatch' and r['call_id']==record['call_id']
                               and r['arguments']==args for r in events)):
                raise ValueError('STUDIO_ORIGINAL_SEMANTIC_RESULT_REQUIRED')
            journal.verify_artifacts([record['artifact']])
        self.owner.sources.validate_result(ctx,payload)
        self.owner.source_view.validate_result(ctx,payload)
        if output_type=='StudioSemanticSources':
            live,_=projection._semantic_messages(ctx)
            for item in payload['messages']:
                if not any(r['content']==item['content'] and all(r['source'].get(k)==v for k,v in
                           item['source'].items() if k!='source_version') for r in live):
                    raise ValueError('STUDIO_SEMANTIC_SOURCE_MISMATCH')
        else:
            original=(projection.semantic_state or {}).get('candidates',{})
            candidates=([payload['candidate']] if output_type=='StudioSemanticCandidate' else
                        [c for b in payload['archive']['bundles'] for c in b['candidates']])
            if any(original.get(c['candidate_id'])!=c for c in candidates):
                raise ValueError('STUDIO_CANDIDATE_CHECKPOINT_MISMATCH')
        return True

    def validate_studio_result(self,ctx,args,work,payload,output_type):
        """Check final DTO against original purpose, selected object and current Owner proof.

        A newly issued archive plan binds the host calendar day. Historical
        plans retain their original qualified day and recheck current access.
        """
        self._current(ctx,work)
        value={k:v for k,v in payload.items() if k!='_tessera_view'}
        if value==dict(status='PERMISSION_DENIED',reason='source or subject not authorized',coverage='withheld'):
            return dict(domain_outcome='PERMISSION_DENIED',dependency_eligible=False)
        status=value.get('status')
        if output_type=='TutorContext':
            # The Studio bridge takes an observation ref, not fabricated Tutor
            # lesson arguments. Resolve the actual selected material through
            # its original consumer, then reuse the unchanged Tutor contract.
            from xcsoa_runtime.business.teaching.studio_material_binding import CourseMaterialTutorAdapter
            from xcsoa_runtime.workspace.runtime_registry import validate_registered_result
            selected=CourseMaterialTutorAdapter(self.owner).resolve(ctx,args,work)
            return validate_registered_result(ctx,selected,work,payload,output_type)
        elif output_type=='ClockSnapshot':
            deps=value.get('_dependencies');body=value.get('clock')
            if (args!={} or status!='OBSERVED' or type(deps) is not list or len(deps)!=1
                    or type(body) is not dict or not self.validate_clock(ctx,deps[0])
                    or self.clock_samples[deps[0]['sample_id']]['body']!=body
                    or body['work_id']!=work['id'] or body['input_revision']!=work['revision']
                    or set(value)!={'status','clock','_dependencies'}):
                raise ValueError('STUDIO_CLOCK_SAMPLE_CONTRACT')
        elif output_type in ('StudentMaterial','CourseMaterialRefs'):
            from xcsoa_runtime.business.teaching.studio_material_binding import asdict_structure,CourseMaterialCatalog
            catalog=self.catalog
            if type(catalog) is not CourseMaterialCatalog or catalog.sources is not self.owner.sources:
                raise ValueError('STUDIO_MATERIAL_OWNER_REQUIRED')
            if output_type=='StudentMaterial':
                keys=('course_ref','week_ref','material_ref','material_sha256')
                matches=[x for x in catalog.locators if tuple(args.get(k) for k in keys)==
                         (x.course_ref,x.week_ref,x.binding.material_ref,x.binding.material_sha256)]
                if set(args)!=set(keys) or len(matches)!=1:raise ValueError('STUDIO_MATERIAL_OBJECT_MISMATCH')
                item=matches[0];pack=catalog._read(ctx,item)
                expected=dict(pack,status='SOURCE_BOUND',course_ref=item.course_ref,week_ref=item.week_ref,
                    structure=None if item.structure is None else asdict_structure(item.structure),
                    _dependencies=pack['source_bindings'],permission_effect='NONE')
            else:
                if args!={}:raise ValueError('STUDIO_MATERIAL_CATALOG_CONTRACT')
                rows=[];anchors=[]
                for item in catalog.locators:
                    b=item.binding;pack=catalog._read(ctx,item);anchors.extend(pack['source_bindings'])
                    rows.append(dict(course_ref=item.course_ref,week_ref=item.week_ref,title=item.title,
                        lesson_ref=b.lesson_ref,material_ref=b.material_ref,material_sha256=b.material_sha256,
                        source_bindings=pack['source_bindings'],structure_version=None if item.structure is None
                        else item.structure.structure_version))
                expected=dict(status='FOUND',schema='STUDIO_APPROVED_MATERIAL_CATALOG_V1',materials=rows,
                    coverage='EXPLICIT_HOST_APPROVED_LOCATORS_ONLY',_dependencies=anchors,
                    selection='MODEL_CHOICE_REQUIRED',permission_effect='NONE')
            if digest(value)!=digest(expected):raise ValueError('STUDIO_MATERIAL_OBJECT_MISMATCH')
        elif output_type in ('StudioSemanticSources','StudioSemanticCandidate','StudioArchivePlan') and self._prior_semantic_result(
                ctx,args,work,payload,output_type):
            return dict(domain_outcome=status,dependency_eligible=status=='FOUND')
        elif output_type=='StudioSemanticSources':
            from xcsoa_runtime.business.studio import studio_intelligence_semantics as sm
            if args!={} or self.semantic is None:raise ValueError('STUDIO_SEMANTIC_SOURCE_CONTRACT')
            rows,coverage=self.semantic._semantic_messages(ctx)
            checkpoint=value.get('checkpoint');removed=value.get('retracted_candidate_ids')
            if type(removed) is not list or removed:
                raise ValueError('STUDIO_SEMANTIC_RETRACTION_UNQUALIFIED')
            if checkpoint is not None:
                journal=self.owner.runtime.controller.journal
                current_scope=self.semantic._semantic_scope(ctx)
                if not any(r['kind']=='studio_semantic_checkpoint' and r.get('scope_sha256')==current_scope
                        and {k:r.get(k) for k in ('ref','sha256')}==checkpoint for r in journal._rows):
                    raise ValueError('STUDIO_SEMANTIC_CHECKPOINT_UNPROVEN')
                journal.verify_artifacts([checkpoint])
            expected=dict(status='FOUND',schema=sm.SOURCE_SCHEMA,messages=rows,coverage=coverage,
                candidate_contract=sm.CANDIDATE_CONTRACT,axis_values=sm.AXES,retracted_candidate_ids=[],
                checkpoint=checkpoint,_dependencies=[r['source'] for r in rows],formal_task_state='NOT_APPLIED',
                permission_effect='NONE',model='CALLER_CONTROLLER_ONLY')
            if digest(value)!=digest(expected):raise ValueError('STUDIO_SEMANTIC_SOURCE_MISMATCH')
        elif output_type=='StudioSemanticCandidate':
            from xcsoa_runtime.business.studio import studio_intelligence_semantics as sm
            projection=self._projection()
            scope=projection._semantic_ready(ctx)
            source=projection._semantic_observation(ctx,args['observation_ref'],work)
            row=next((r for r in source['result']['messages'] if r['source']['message_ref']==args['message_ref']),None)
            if row is None: raise ValueError('STUDIO_CANDIDATE_SOURCE_MISMATCH')
            fields=sm.validate_candidate(args,row)
            key=digest([scope,args['message_ref'],row['source']['message_revision'],row['source']['content_sha256'],
                        fields['kind'],fields['classification'],fields['source_span']['start'],fields['source_span']['end']])
            candidate=projection.semantic_state['candidates'].get(key)
            if candidate is None or any(candidate.get(k)!=v for k,v in fields.items()):
                raise ValueError('STUDIO_CANDIDATE_CHECKPOINT_MISMATCH')
            journal=projection.journal
            checkpoint=value['checkpoint']
            if not any(r['kind']=='studio_semantic_checkpoint' and r.get('scope_sha256')==scope
                       and {k:r[k] for k in ('ref','sha256')}==checkpoint for r in journal.rows):
                raise ValueError('STUDIO_CANDIDATE_CHECKPOINT_MISMATCH')
            journal.verify_artifacts([checkpoint])
            saved=json.loads((journal.root/checkpoint['ref']).read_bytes())
            if saved['candidates'].get(key)!=candidate:
                raise ValueError('STUDIO_CANDIDATE_CHECKPOINT_MISMATCH')
            proposal=value['current_reconfirmation']['proposal']
            end=next((r for r in journal.rows if r['kind']=='model_end' and r['seq']==proposal['model_end_seq']
                      and r.get('work_id')==work['id'] and r.get('revision')==work['revision']),None)
            if end is None or proposal!=dict(model_end_seq=end['seq'],model_output=end['output'],
                    provider_evidence_sha256=digest(end.get('provider_evidence',{})),
                    provider_declares_model_tested=getattr(self.owner.runtime.controller.provider,'model_tested',False) is True,
                    native_qualification='A1_PROVIDER_AND_SCOPE_RECEIPT_REQUIRED'):
                raise ValueError('STUDIO_CANDIDATE_MODEL_ORIGIN_MISMATCH')
            decision=journal.read_artifact_json(end['output'])
            if type(decision) is str:decision=json.loads(decision)
            if decision.get('kind')!='read' or decision.get('arguments')!=args or (
                    self.owner.runtime.controller.directory.handlers.get(decision.get('tool_ref'))!='studio.semantic_candidate'):
                raise ValueError('STUDIO_CANDIDATE_MODEL_ORIGIN_MISMATCH')
            derivation=dict(work_id=work['id'],revision=work['revision'],observation_ref=args['observation_ref'],
                call_id=source['call_id'],original_result_sha256=digest(source['result']),proposal=proposal)
            expected=dict(status='FOUND',schema=sm.SCHEMA,candidate=candidate,current_reconfirmation=derivation,
                checkpoint=checkpoint,candidate_status='PROPOSED' if candidate['model_derivation']==derivation else 'UNCHANGED',
                _dependencies=[candidate['source']],formal_task_state='NOT_APPLIED',permission_effect='NONE')
            if value!=expected:raise ValueError('STUDIO_CANDIDATE_RESULT_MISMATCH')
        elif output_type=='StudioArchivePlan':
            if args!={}:raise ValueError('ARCHIVE_PLAN_NO_ARGUMENTS')
            from xcsoa_runtime.execution.archive.studio_archive_adapter import plan_from_semantic_bundle
            projection=self._projection()
            ids,refs=projection._verified_work_candidates(ctx,work)
            bundles=value['archive']['bundles']
            candidates=(projection.semantic_state or {}).get('candidates',{})
            expected=[c for key,c in candidates.items() if key in ids]
            groups={}
            for c in expected:
                org=c['organization']
                category='90_待确认' if org['project']=='UNKNOWN' else '10_项目归档'
                groups.setdefault((category,org['project'],org['topic']),[]).append(c)
            if len(bundles)!=len(groups):
                raise ValueError('STUDIO_ARCHIVE_PLAN_MISMATCH')
            issued_day=self._now().date().isoformat()
            for bundle,(key,items) in zip(bundles,sorted(groups.items())):
                plan_from_semantic_bundle(bundle)
                if (tuple(bundle[k] for k in ('category','project','topic'))!=key
                        or bundle['candidates']!=items or bundle['checkpoint']!=projection.semantic_checkpoint
                        or bundle['date']!=issued_day):
                    raise ValueError('STUDIO_ARCHIVE_PLAN_MISMATCH')
                lines=['# '+key[2],'','Model-proposed attributed summary; candidate only.','']
                for c in items:
                    lines.extend(['- ['+c['classification']+'] '+c['summary'],
                        '  Source: '+c['source']['message_ref']+' @ revision '+str(c['source']['message_revision']),
                        '  Quote: '+c['text'],'  Uncertainty: '+c['uncertainty']])
                if bundle['summary_text']!='\n'.join(lines)+'\n':
                    raise ValueError('STUDIO_ARCHIVE_PLAN_MISMATCH')
            plan=dict(status='PLANNED',bundles=bundles,checkpoint=projection.semantic_checkpoint,
                _dependencies=[c['source'] for c in expected],physical_write='A2_ROOT_BOUND_WRITER_REQUIRED',
                candidate_observation_refs=refs)
            if self._archive_result(ctx,work,plan)!=value:
                raise ValueError('STUDIO_ARCHIVE_PLAN_MISMATCH')
        elif output_type=='ContextRetrieval':
            from xcsoa_runtime.context.context_retrieval import ContextRetrieval
            if set(args)!={'query','projection'} or not self.options.context_retrieval:
                raise ValueError('STUDIO_CONTEXT_REQUEST_CONTRACT')
            if (work['id'],work['revision']) in self.preprocessed_context_bindings and args['projection']=='DEEP':
                raise ValueError('STUDIO_PREPROCESSED_CONTEXT_RESULT_UNQUALIFIED')
            # Only the ordinary, read-only bounded Source resolver. Never repeat
            # the Studio handler: the preprocessing/correction branch is stateful.
            cursor,locators=self._context_config(ctx,work)
            reader=ContextRetrieval(self.owner.sources,source_view=self.owner.source_view)
            expected=reader.resolve(ctx,cursor=cursor,query='' if args['query']=='@context' else args['query'],
                projection=args['projection'],locators=locators,
                exclude_refs=tuple(('chat-current',x['message_ref']) for x in work['inputs']))
            self._context_policy_projection(expected)
            expected['_dependencies'].append(self._context_anchor(ctx,work))
            if digest(value)!=digest(expected):raise ValueError('STUDIO_CONTEXT_REQUEST_MISMATCH')
        else:raise ValueError('STUDIO_RESULT_CONTRACT_UNKNOWN')
        return dict(domain_outcome=status,dependency_eligible=status in ('FOUND','SOURCE_BOUND','OBSERVED'))

    def registry_rows(self,*,tutor_dependencies=()):
        from xcsoa_runtime.business.studio import studio_intelligence_semantics as sm
        from xcsoa_runtime.business.teaching import studio_material_binding as mb
        from xcsoa_runtime.business.studio import studio_business_slice as bs
        deps=[LiveMethod(StudioReadPorts,n) for n in (
            '_current','_projection','_now','validate_clock','_business','validate_business',
            '_binding_anchor','validate_binding')]
        import sys
        deps.append(LiveMethod(sys.modules[__name__],'_binding_value'))
        rows=[]
        if self.options.context_retrieval:
            from xcsoa_runtime.context import context_retrieval as cr
            self.owner.sources.bind_result_domain('studio-context-routing',self.validate_context)
            cdeps=deps+[LiveMethod(StudioReadPorts,n) for n in
                ('bind_context','_context_config','_context_anchor','_context_policy_projection','validate_context')]
            cdeps += [LiveMethod(cr.ContextRetrieval,n) for n in
                ('_metadata','_read','_locators','resolve','_result')]
            cdeps += [LiveMethod(cr,'_label'),LiveMethod(cr.WorkingCursor,'__post_init__'),
                      LiveMethod(cr.ContextLocator,'__post_init__'),self.owner.sources.message_refs]
            if self.owner.source_view is not None:
                cdeps += [self.owner.source_view.approved_message_refs,self.owner.source_view.approved_message]
            rows.append(('context.retrieve','c10-context',
                'Recover bounded authorized L1 context, topic first then host-bound project. Query @context recovers elliptical references. UNKNOWN requires clarification. FAST reads no history. Host cursor/locators are never model permissions.',
                {'query':'lexical relevance query; @context for elliptical recovery','projection':'FAST or DEEP'},
                'Query','ContextRetrieval',self.context_retrieve,cdeps))
        if self.options.semantic:
            ideps=deps+[LiveMethod(sm,n) for n in ('_label','_json_object','validate_candidate')]
            ideps.extend(LiveMethod(StudioReadPorts,n) for n in ('_archive_result','_prior_semantic_result'))
            ideps += [LiveMethod(sm.SemanticIntelligenceProjection,n) for n in (
                '_semantic_scope','_current_work','_semantic_latest','_semantic_ready','_semantic_messages',
                '_semantic_publish','_semantic_refresh','_semantic_observation','_semantic_model_proposal',
                'read_sources_handler','propose_candidate_handler','current_summary','summary_handler',
                'resume_semantic','_verified_work_candidates','archive_plan','_scope','_metadata','_read')]
            rows.extend([
                ('studio.semantic_sources','s1-sem-read','Read authorized Studio messages for source-bound semantic organization',{},'Query','StudioSemanticSources',self.semantic_sources,ideps),
                ('studio.semantic_candidate','s1-sem-propose','Propose one source-span attributed semantic candidate; no formal State apply',sm.CANDIDATE_CONTRACT,'StudioSemanticSources','StudioSemanticCandidate',self.semantic_candidate,ideps),
                ('studio.semantic_summary','s1-sem-summary','Read current source-validated Studio semantic summary',{},'Query','StudioSemanticSummary',self.semantic_summary,ideps),
                ('studio.archive_plan','s1-archive-plan','Propose physical Studio archive bundles from actual source-bound semantic candidates; no filesystem write',{},'StudioSemanticCandidate','StudioArchivePlan',self.archive_plan,ideps)])
            if self.options.source_discovery:
                rows=[(key,ref,sm.SEMANTIC_TOOL_DESCRIPTIONS.get(key,description),args,inp,out,handler,dependencies)
                    for key,ref,description,args,inp,out,handler,dependencies in rows]
        if self.options.materials:
            mdeps=deps+[LiveMethod(mb.CourseMaterialCatalog,n) for n in ('discover','read','_read')]
            mdeps += [LiveMethod(mb.BoundMaterialReader,n) for n in ('read_material','student_gate')]
            rows.extend([
                ('studio.material_catalog','s1-materials','Discover authorized course week material versions; choose needed week yourself',{},'Query','CourseMaterialRefs',self.material_catalog,mdeps),
                ('studio.material_read','s1-material-read','Read model-selected course/week material and declared chunk structure',
                 {x:'exact approved '+x for x in ('course_ref','week_ref','material_ref','material_sha256')},'CourseMaterialRefs','StudentMaterial',self.material_read,mdeps)])
            if self.options.material_tutor_bridge:
                if self.owner.mode!='tutor' or not tutor_dependencies:
                    raise ValueError('ORIGINAL_TUTOR_DEPENDENCIES_REQUIRED')
                bridge_deps=mdeps+list(tutor_dependencies)+[
                    LiveMethod(mb.CourseMaterialTutorAdapter,n) for n in ('resolve','_current','_observation')]
                bridge_deps.append(LiveMethod(mb.LessonMaterialBinding,'as_runtime_binding'))
                rows.append(('studio.material_tutor_context','s2-material-tutor',
                    'Read original TutorContext for model-selected StudentMaterial Observation. Optional bridge; catalog lesson refs can also directly use tutor.read_context.',
                    {'material_observation_ref':'exact current Work/Revision issued StudentMaterial observation_ref'},
                    'StudentMaterial','TutorContext',self.material_tutor_context,bridge_deps))
        if self.options.clock:
            self.owner.sources.bind_result_domain('studio-host-clock',self.validate_clock)
            rows.append(('studio.clock','s1-clock','Read current host time and timezone, explicit fixture/live basis',{},'Query','ClockSnapshot',self.clock_read,deps))
        if self.options.business:
            self.owner.sources.bind_result_domain('studio-business-owner',self.validate_business)
            self.owner.sources.bind_result_domain('studio-business-bindings',self.validate_binding)
            bdeps=deps+[LiveMethod(bs.StudioBusinessSlice,n) for n in (
                '_load','_sources','_seal','_selected_material','_vocabulary_for','_material_reader','validate','review_homework','task_candidates','schedule_propose','collaboration_propose')]
            rows.append(('studio.business_catalog','s1-business','List host-bound assignments, task scopes, courses and coordination requests',{},'Query','BusinessBindings',self.business_catalog,bdeps))
            for name,handler,label in [('review_homework',self.homework,'Rule grade actual archived member answers. When binding declares selected_material, requires matching actual StudentMaterial ToolResult in current Work/input revision; BusinessBindings metadata alone is insufficient. Teacher keys withheld'),
                    ('task_candidates',self.tasks,'Read due reminders and separate Owner report previews'),
                    ('schedule_propose',self.schedule,'Read availability and propose conflict-checked lessons; no Calendar commit'),
                    ('collaboration_propose',self.collaboration,'Precheck requested collaboration and prepare Owner draft; no contact')]:
                rows.append(('studio.'+name,'s1-'+name,label,{'binding_ref':'exact host-bound entry from studio.business_catalog'},
                    'BusinessBindings','StudioBusinessResult',handler,bdeps))
        return rows


def verify_quote_set_items(contract,decision,observations):
    """Pure finite text predicate; current authorization belongs to the original Owner."""
    import json
    if (decision.get('kind')!='final' or type(contract.get('work_revision')) is not int
            or contract['work_revision']<1):raise ValueError('EXACT_QUOTE_SET_RESULT_MISMATCH')
    try:values=json.loads(decision['answer'])
    except (TypeError,ValueError):raise ValueError('EXACT_QUOTE_SET_RESULT_MISMATCH') from None
    if type(values) is not list or len(values)>8:raise ValueError('EXACT_QUOTE_SET_RESULT_MISMATCH')
    selected={x['obligation_id']:x for x in contract['business_request']['sources']}
    obligations={o['obligation_id']:o for o in contract['mandatory_obligations']+contract['optional_obligations']}
    accepted=[];failures=[];seen=set()
    for value in values:
        if (type(value) is not dict or set(value)!={'obligation_id','source_ref','message_ref','message_revision','content_sha256','quote'}
                or any(type(value[k]) is not str or not value[k] for k in ('obligation_id','source_ref','message_ref','content_sha256'))
                or type(value['message_revision']) is not int or value['message_revision']<1
                or type(value['quote']) is not str):raise ValueError('EXACT_QUOTE_SET_RESULT_MISMATCH')
        oid=value['obligation_id']
        if oid in seen:failures.append(dict(obligation_id=oid,reason='DUPLICATE_DELIVERABLE'));continue
        seen.add(oid)
        source=selected.get(oid,{}).get('source')
        if (source is None or type(source.get('message_revision')) is not int or source['message_revision']<1
                or any(value[k]!=source[k] for k in ('source_ref','message_ref','message_revision','content_sha256'))):
            failures.append(dict(obligation_id=oid,reason='EXACT_SOURCE_VERSION_MISMATCH'));continue
        if hashlib.sha256(value['quote'].encode()).hexdigest()!=source['content_sha256']:
            failures.append(dict(obligation_id=oid,reason='EXACT_TEXT_OR_CURRENT_READ_MISMATCH'));continue
        matches=[o for o in observations if o.get('work_id')==contract['work_id']
            and type(o.get('revision')) is int and o['revision']==contract['work_revision']
            and o.get('observation_ref') in decision['observation_refs']
            and o.get('actor','MODEL_TOOL_READ')=='MODEL_TOOL_READ' and o.get('output_type')=='MessageSnapshot'
            and o.get('result',{}).get('status')=='FOUND'
            and type(o.get('result',{}).get('message',{}).get('message_revision')) is int
            and all(o.get('result',{}).get('message',{}).get(k)==source[k] for k in
                    ('source_ref','message_ref','message_revision','content_sha256'))
            and o['result']['message'].get('content')==value['quote']]
        if not matches:failures.append(dict(obligation_id=oid,reason='EXACT_TEXT_OR_CURRENT_READ_MISMATCH'));continue
        ob=matches[0];term=obligations[oid]
        accepted.append(dict(obligation_id=oid,predicate_id=term['predicate_id'],predicate_version=term['predicate_version'],
            verification_scope=term['verification_scope'],parameter_refs=deepcopy(term['parameter_refs']),
            source_identity=dict(owner_namespace='chat-current',source_ref=source['source_ref'],object_ref=source['message_ref'],
                                 version=source['message_revision'],body_sha256=source['content_sha256']),
            observation_ref=ob['observation_ref'],tool_call_id=ob['call_id'],artifact=deepcopy(ob['artifact'])))
    return dict(items=accepted,failures=failures)

_QUOTE_SET_PURE_READER=verify_quote_set_items
