"""Host-only, source-bound archive commit over the existing Journal and writer.

Not a READ tool. The host must hold the separately approved destination binding.
Any exception after attempt-start is potentially committed and never retried.
"""
from pathlib import Path
from dataclasses import asdict
import json
from xcsoa_runtime.workspace.storage import digest
from xcsoa_runtime.execution.archive.studio_archive_adapter import ArchiveWriter
from xcsoa_runtime.execution.archive.studio_archive_adapter import plan_from_semantic_bundle

NO_WRITE_MARKERS=(
    '只提议','仅提议','PROPOSE_ONLY','propose-only','propose only','no-write','no_write','no write',
    '禁止写入','禁止物理写入','禁止写文件','禁止创建目录','禁止实际写盘','禁止写盘','禁止归档写入',
    '不要写入','不要写盘','不要创建目录','不写盘','不创建目录','不写入文件')


def _work_propose_only_constraint(work,revision):
    texts=[]
    for inp in work.get('inputs',[]):
        if type(inp) is dict and type(inp.get('text')) is str:
            texts.append(inp['text'])
    intent=work.get('intent')
    if type(intent) is dict:
        if type(intent.get('summary')) is str:texts.append(intent['summary'])
        for c in intent.get('constraints',[]) if type(intent.get('constraints')) is list else ():
            if type(c) is str:texts.append(c)
    for item in work.get('decision_history',[]):
        dec=item.get('decision') if type(item) is dict else None
        if type(dec) is dict and dec.get('kind')=='intent':
            if type(dec.get('summary')) is str:texts.append(dec['summary'])
            for c in dec.get('constraints',[]) if type(dec.get('constraints')) is list else ():
                if type(c) is str:texts.append(c)
    res=work.get('result')
    if type(res) is dict and type(res.get('answer')) is str:
        texts.append(res['answer'])
    return any(m in t for t in texts for m in NO_WRITE_MARKERS)


def authorize_archive_execution(runtime,ports,ctx,operation,*,work_id,revision,
        archive_principals=None,allow_commit=False,execution_gate=None,
        commit_authority=None,commit_grant=None,commit_binding=None,bundle_id=None,consume=False,verify_only=False):
    if operation not in ('READ','PROPOSE','COMMIT'):
        raise PermissionError('ARCHIVE_EXECUTION_OPERATION_INVALID')
    runtime.require_context(ctx,'READ')
    runtime.sources.require(ctx,'READ')
    if archive_principals is not None and (ctx.principal_id not in archive_principals or ctx.member_id!=ctx.principal_id):
        raise PermissionError('EXACT_OWNER_ARCHIVE_PRINCIPAL_REQUIRED')
    if ports is None or ports.source_view is None or ports.source_view.common_purpose!=ctx.purpose:
        raise ValueError('APPROVED_COMMON_ARCHIVE_VIEW_REQUIRED')
    c=runtime.controller;work=c.works[work_id]
    if (work['revision']!=revision or c.focus!=work_id or work['state']!='DONE'
            or work.get('input_pending') or c.tokens[work_id].is_set()):
        raise ValueError('CURRENT_COMPLETED_ARCHIVE_WORK_REQUIRED')
    if operation=='COMMIT':
        if _work_propose_only_constraint(work,revision):
            raise PermissionError('PROPOSE_ONLY_NO_WRITE_CONSTRAINT')
        if not allow_commit:
            raise PermissionError('PROPOSE_ONLY_COMMIT_DISABLED')
        from xcsoa_runtime.auth import ArchiveCommitAuthority
        if (type(commit_authority) is not ArchiveCommitAuthority
                or commit_authority.authority is not runtime.authority):
            raise PermissionError('TRUSTED_ARCHIVE_COMMIT_AUTHORITY_REQUIRED')
        if execution_gate is not None:
            if not callable(execution_gate) or execution_gate(ctx,operation,dict(commit_binding or {})) is not True:
                raise PermissionError('EXECUTION_GATE_COMMIT_DENIED')
        commit_authority.validate(ctx,commit_binding,commit_grant,bundle_id=bundle_id,consume=consume,verify_only=verify_only)
    return True


def select_current_archive_plan(runtime,ports,ctx,work,revision,*,
        require_capture=False,error_code='ONE_CURRENT_MODEL_SELECTED_ARCHIVE_PLAN_REQUIRED'):
    authorize_archive_execution(runtime,ports,ctx,'READ',work_id=work['id'],revision=revision)
    c=runtime.controller
    if c.works.get(work['id']) is not work:
        raise ValueError(error_code)
    obs_refs=[o.get('observation_ref') for o in work.get('observations',[])]
    if len(obs_refs)!=len(set(obs_refs)):
        raise ValueError(error_code)
    plans=[o for o in work.get('observations',[]) if o.get('revision')==revision
        and o.get('output_type')=='StudioArchivePlan']
    if not plans:
        return None,'NO_MODEL_SELECTED_ARCHIVE_PLAN'
    for ob in plans:
        previous=c.executor.results.get(ob.get('observation_ref'))
        if (ob.get('work_id')!=work['id'] or previous is None
                or any(ob.get(k)!=previous.get(k) for k in ('call_id','work_id','revision','output_type','result'))):
            raise ValueError(error_code)
        runtime.sources.validate_result(ctx,ob['result'])
        if ports is not None and ports.source_view is not None:
            ports.source_view.validate_result(ctx,ob['result'])
    qualified=[o for o in plans if o['result'].get('status')=='PROPOSE_ONLY'
        and o['result'].get('archive',{}).get('bundles')]
    if not qualified:
        if all(o['result'].get('status')=='NO_CANDIDATES'
                and not o['result'].get('archive',{}).get('bundles') for o in plans):
            return None,'NO_CANDIDATES_NO_WRITE'
        raise ValueError(error_code)
    if plans[-1] is not qualified[-1]:
        raise ValueError(error_code)
    plan_ob=qualified[-1]
    cand_refs=[o['observation_ref'] for o in work.get('observations',[])
        if o.get('revision')==revision and o.get('output_type')=='StudioSemanticCandidate'
        and o.get('result',{}).get('status')=='FOUND']
    if not cand_refs or plan_ob['result'].get('candidate_observation_refs')!=cand_refs:
        raise ValueError(error_code)
    final=work.get('result')
    final_refs=final.get('observation_refs') if type(final) is dict and final.get('kind')=='final' else None
    if [o for o in plans if type(final_refs) is list and o['observation_ref'] in final_refs]!=[plan_ob]:
        raise ValueError(error_code)
    if require_capture:
        captures=[r for r in c.journal.committed_ingress_view()['events'] if r['kind']=='p6_local_capture'
            and r.get('work_id')==work['id'] and r.get('revision')==revision
            and r.get('level') in ('NATIVE_EVIDENCE_READ_CHAIN','NATIVE_SELECTED_SPANS_ONLY')]
        if len(captures)!=1:
            raise ValueError('ORIGINAL_QUALIFIED_NATIVE_CAPTURE_REQUIRED')
        capture=captures[0]
        cap_ref=capture.get('capture')
        failure='ORIGINAL_QUALIFIED_NATIVE_CAPTURE_REQUIRED'
        try:
            if (type(cap_ref) is not dict or set(cap_ref)!={'ref','sha256'}
                    or type(cap_ref['ref']) is not str or type(cap_ref['sha256']) is not str):
                raise ValueError(failure)
            relative=Path(cap_ref['ref'])
            if (relative.is_absolute() or len(relative.parts)!=2
                    or relative.parts[0]!='p6_captures' or relative.suffix!='.json'
                    or '..' in relative.parts):
                raise ValueError(failure)
            cap_path=c.journal.root/relative
            if any(p.is_symlink() for p in (cap_path,cap_path.parent)):
                raise ValueError(failure)
            # The reference must be issued by the original persisted Journal,
            # not merely inserted into the mutable in-memory capture list.
            rows=[json.loads(line) for line in (c.journal.root/'events.jsonl').read_text().splitlines()]
            if [r for r in rows if r.get('seq')==capture.get('seq')]!=[capture]:
                raise ValueError(failure)
            raw=cap_path.read_bytes()
            if digest(raw)!=cap_ref['sha256']:
                raise ValueError(failure)
            cap_val=json.loads(raw)
            if (type(cap_val) is not dict or cap_val.get('work_id')!=work['id']
                    or type(cap_val.get('input_revision')) is not int
                    or cap_val['input_revision']!=revision
                    or cap_val.get('scope_fingerprint')!=digest(runtime.scope.key)
                    or cap_val.get('latest_message_ref')!=work['inputs'][-1]['message_ref']
                    or cap_val.get('answer')!=final.get('answer')
                    or cap_val.get('level')!=capture['level']
                    or cap_val.get('read_qualification') is not True
                    or type(cap_val.get('observations')) is not list):
                raise ValueError(failure)
            native=[dict(seq=r['seq'],output=r['output'],
                request_number=r.get('provider_evidence',{}).get('request_number'),
                serialized_body_sha256=r.get('provider_evidence',{}).get('serialized_body_sha256'))
                for r in rows if r.get('kind')=='model_end' and r.get('work_id')==work['id']
                and r.get('revision')==revision
                and r.get('provider_evidence',{}).get('backend_started') is True
                and r.get('provider_evidence',{}).get('backend_completed') is True
                and r.get('provider_evidence',{}).get('status')=='SUCCESS']
            if not native or cap_val.get('native_refs')!=native:
                raise ValueError(failure)
            cap_obs=cap_val['observations']
            if any(type(x) is not dict for x in cap_obs):
                raise ValueError(failure)
            refs=[x.get('observation_ref') for x in cap_obs]
            if len(refs)!=len(set(refs)):
                raise ValueError(failure)
            for item in cap_obs:
                originals=[o for o in work['observations'] if o.get('revision')==revision
                    and o.get('work_id')==work['id'] and o.get('observation_ref')==item.get('observation_ref')]
                if (len(originals)!=1 or any(item.get(k)!=originals[0].get(k)
                        for k in ('call_id','artifact'))):
                    raise ValueError(failure)
            if [o['observation_ref'] for o in plans if o['observation_ref'] in refs]!=[plan_ob['observation_ref']]:
                raise ValueError(error_code)
        except (OSError,KeyError,TypeError,ValueError,IndexError) as exc:
            raise ValueError(failure) from exc
    return plan_ob,'SELECTED'


def archive_target_identity(root):
    """Approval-time target identity; parent/no-follow checks remain separate."""
    import os,stat
    root=Path(root)
    try:st=root.lstat()
    except FileNotFoundError:return dict(state='MUST_CREATE')
    if (not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode & 0o077):
        raise ValueError('PRIVATE_APPROVED_TARGET_DIRECTORY_REQUIRED')
    return dict(state='EXISTING',device=st.st_dev,inode=st.st_ino,uid=st.st_uid,mode=stat.S_IMODE(st.st_mode))


def _created_target(runtime,binding,actual):
    return any(r['kind']=='studio_archive_root_created' and r.get('approved_root')==binding['approved_root']
        and r.get('authorization_sha256')==digest(binding) and r.get('target_identity')==actual
        for r in runtime.controller.journal.committed_ingress_view()['events'])


def validate_archive_target(runtime,binding):
    actual=archive_target_identity(binding['approved_root']);expected=binding['target_identity']
    if actual!=expected and not (expected==dict(state='MUST_CREATE') and _created_target(runtime,binding,actual)):
        raise ValueError('APPROVED_ARCHIVE_TARGET_IDENTITY_CHANGED')
    return actual


def _create_approved_target(root,binding):
    # Build under an unguessable private sibling and pin it before publishing
    # the approved absent name. The existing atomic no-replace primitive never
    # adopts a third party's directory that wins the destination race.
    import os,stat,uuid
    from xcsoa_runtime.execution.archive.studio_archive_adapter import _publish
    parent=os.open('/',os.O_RDONLY|os.O_DIRECTORY)
    child=None
    try:
        for part in root.parent.parts[1:]:
            nxt=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent)
            os.close(parent);parent=nxt
        st=os.fstat(parent)
        if ((st.st_dev,st.st_ino)!=tuple(binding['parent_identity'])
                or st.st_uid!=os.getuid() or st.st_mode & 0o077):
            raise ValueError('HOST_ARCHIVE_PARENT_IDENTITY_CHANGED')
        pending='.pending-root-'+uuid.uuid4().hex
        os.mkdir(pending,0o700,dir_fd=parent)
        child=os.open(pending,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent)
        st=os.fstat(child)
        target=dict(state='EXISTING',device=st.st_dev,inode=st.st_ino,uid=st.st_uid,mode=stat.S_IMODE(st.st_mode))
        if target['uid']!=os.getuid() or target['mode'] & 0o077:
            raise ValueError('PRIVATE_APPROVED_TARGET_DIRECTORY_REQUIRED')
        _publish(parent,pending,root.name);os.fsync(parent)
        if archive_target_identity(root)!=target:
            raise ValueError('APPROVED_ARCHIVE_TARGET_IDENTITY_CHANGED')
        return target
    finally:
        if child is not None:os.close(child)
        os.close(parent)


def _required_work_files(runtime, ports, ctx, work):
    """Build the approved Work's files from the existing owners, using their identities."""
    from xcsoa_runtime.workspace.storage import BUDGET_KINDS, TASK_OUTCOME_KIND, WORK_CONTROL_KINDS
    from xcsoa_runtime.workspace.work_trace import fold_work, unresolved_operations
    from xcsoa_runtime.evidence.l1.l1_chat_shards import ReadWindow, source_read_window
    from xcsoa_runtime.workspace.storage import canonical, row_trace_schema
    journal=runtime.controller.journal
    rows=[r for r in journal.committed_ingress_view()['events'] if r.get('work_id')==work['id']]
    trace=fold_work(rows,work['id'])
    if trace and (trace['external_unknown_refs'] or list(unresolved_operations(trace))
            or any(op['stage']=='UNKNOWN' and not op.get('reconciliation',{}).get('owner_gate_released')
                   for bucket in ('calls','tools') for op in trace[bucket].values())):
        raise ValueError('ARCHIVE_OUTSTANDING_WORK_RESPONSIBILITY')
    facts=[r for r in rows if row_trace_schema(r) or r['kind'] in WORK_CONTROL_KINDS or r['kind']==TASK_OUTCOME_KIND]
    for receipt in journal.receipt_view().values():
        envelope=receipt['plan_row']['plan']['envelope']
        if envelope['correlation']['work_id']!=work['id']:
            continue
        if receipt['commit'] is None:
            raise ValueError('ARCHIVE_ORIGINAL_RECEIPT_PENDING')
        facts.append(dict(kind='provider_receipt',receipt_key=receipt['commit']['receipt_key'],
                          commit_ref=receipt['commit']['event_id'],correlation=envelope['correlation'],
                          stage=envelope['stage'],usage=envelope['evidence'].get('usage')))
    delivery=work.get('host_delivery_binding')
    if delivery is not None:
        from xcsoa_runtime.execution.outbox import OutboxOwner
        outbox=getattr(getattr(runtime,'_schema_host',None),'outbox',None)
        if type(outbox) is not OutboxOwner or delivery.get('work_id')!=work['id']:
            raise ValueError('ARCHIVE_ORIGINAL_OUTBOX_REQUIRED')
        original=outbox.inspect_attachment_usage(ctx,delivery['outbox_id'])
        record=original and original['outbox_record']
        if record is None or record['state'] not in ('SENT','FAILED','CANCELLED'):
            raise ValueError('ARCHIVE_OUTSTANDING_DELIVERY')
        intent=json.loads(record['intent_json'])
        if (intent['request_id']!=delivery['request_id'] or intent['audience_ref']!=ctx.audience_ref
                or not any(a.get('host_work_id')==work['id'] and a.get('host_input_revision')==delivery['revision']
                           for a in intent['source_bindings'])):
            raise ValueError('ARCHIVE_DELIVERY_BINDING_MISMATCH')
        runtime.sources.validate_dependencies(ctx,intent['source_bindings'])
        facts.append(dict(kind='outbox',binding=delivery,original=original))
    journal.verify_artifacts(facts)
    evidence=[r for r in rows if r['kind'] in ('model_start','model_end','p6_local_capture','tool_result','checkpoint')]
    refs=[]
    for row in evidence:
        if row['kind']=='tool_result':
            ports.source_view.validate_result(ctx,row['result'])
        reference=({'ref':row['ref'],'sha256':row['sha256']} if row['kind']=='checkpoint'
                   else row[{'tool_result':'artifact','model_start':'input','model_end':'output',
                             'p6_local_capture':'capture'}[row['kind']]])
        journal.verify_artifacts([reference])
        refs.append(dict(kind=row['kind'],event_id=row['event_id'],reference=reference))
    captures={r['event_id']:r for r in rows if r['kind']=='captured_result' and r['value'].get('kind')=='final'}
    if not any(r.get('revision')==work['revision'] and r['value']==work['result'] for r in captures.values()):
        raise ValueError('ARCHIVE_CURRENT_CAPTURE_REQUIRED')
    files={}
    if trace:
        store=journal._work_records
        if store is None or store.output_records is None:
            raise ValueError('ARCHIVE_OUTPUT_DATABASE_REQUIRED')
        links={r['pending_link']['output_id']:r for r in rows if r['kind']=='output_link_committed'}
        pending={p['output_id']:p for p in store.output_records.pending_links() if p['identity']['work_id']==work['id']}
        visible={key for key,p in pending.items() if p['body_state']=='VISIBLE'}
        if set(links)!=visible or {p['body_fact']['event_ref'] for p in pending.values() if p['body_state']=='VISIBLE'}!=set(captures):
            raise ValueError('ARCHIVE_REQUIRED_OUTPUT_SET_MISMATCH')
        for key,row in links.items():
            ref=journal.read_output_ref(key)
            with source_read_window(ReadWindow(max_bytes=64*1024*1024)) as meter:
                result=runtime.read_historical_output(ctx,ref,meter=meter)
            files['output-'+key+'.txt']=result['body'].encode()
            refs.append(dict(output_ref=ref))
        facts.extend(p for p in pending.values() if p['body_state']=='METADATA_ONLY')
    else:
        # Legacy work has no Output SQLite identity. Preserve that exact distinction.
        for event_id,row in captures.items():
            files['captured-output-'+str(row['seq'])+'.txt']=row['value']['answer'].encode()
            refs.append(dict(kind='captured_result',event_id=event_id,revision=row['revision']))
    from xcsoa_runtime.workspace.storage import budget_root_ref
    account=getattr(getattr(getattr(runtime.controller,'provider',None),'budget',None),'_journal',None) or journal
    origin=budget_root_ref(journal.root)
    budget=account.budget_view()
    own={r['event_id'] for r in budget['reservations'].values()
         if r.get('work_id')==work['id'] and r['reservation']['attempt'].get('origin_root_ref',
             r['reservation']['root_ref'])==origin}
    if own & (set(budget['unresolved']) | set(budget['uncertain'])):
        raise ValueError('ARCHIVE_UNRESOLVED_BUDGET')
    for row in account.committed_ingress_view()['events']:
        if row.get('work_id')!=work['id'] or row['kind'] not in BUDGET_KINDS:
            continue
        if (row['event_id'] in own or any(type(v) is dict and v.get('reservation_ref') in own for v in row.values())
                or row.get('io',{}).get('origin_root_ref')==origin):
            facts.append(row)
        elif 'embedding' in row or 'load' in row:
            if account is not journal:
                raise ValueError('ARCHIVE_COST_ORIGIN_UNQUALIFIED')
            facts.append(row)
    for key in ('embedding_operations','model_loads'):
        if any(v['reservation'].get('work_id')==work['id'] and v.get('receipt') is None
               for v in budget.get(key,{}).values()):
            raise ValueError('ARCHIVE_UNRESOLVED_BUDGET')
    if any(step['reservation'].get('work_id')==work['id'] and step['reservation']['io']['origin_root_ref']==origin
           and step['receipt'] is None for step in budget.get('retrieval',{}).get('steps',{}).values()):
        raise ValueError('ARCHIVE_UNRESOLVED_BUDGET')
    files['work-refs.json']=canonical(dict(work_id=work['id'],revision=work['revision'],references=refs)).encode()
    files['work-facts.json']=canonical(facts).encode()
    return files


def archive_commit_binding(runtime,ports,ctx,work,revision,approved_root):
    """Read/propose only: exact host scope for the selected full archive plan."""
    import os
    root=Path(approved_root)
    if (not root.is_absolute() or '..' in root.parts
            or any(p.is_symlink() for p in (root,*root.parents))
            or not root.parent.is_dir()):
        raise ValueError('HOST_APPROVED_ROOT_REQUIRED')
    parent=root.parent.stat()
    if parent.st_uid!=os.getuid() or parent.st_mode & 0o077:
        raise ValueError('PRIVATE_HOST_ARCHIVE_PARENT_REQUIRED')
    plan_ob,status=select_current_archive_plan(runtime,ports,ctx,work,revision,require_capture=True)
    if status!='SELECTED' or plan_ob is None:
        raise ValueError('ONE_CURRENT_MODEL_SELECTED_ARCHIVE_PLAN_REQUIRED')
    for bundle in plan_ob['result']['archive']['bundles']:
        issued=ports.studio._projection().archive_plan(ctx,archive_date=bundle['date'],work=work)
        fresh=[b for b in issued['bundles'] if b['bundle_id']==bundle['bundle_id']]
        if len(fresh)!=1 or fresh[0]!=bundle:
            raise ValueError('ARCHIVE_PLAN_NO_LONGER_CURRENT')
    binding=dict(operation='ARCHIVE_COMMIT',principal_id=ctx.principal_id,
        member_id=ctx.member_id,request_id=ctx.request_id,work_id=work['id'],revision=revision,
        scope_sha256=digest(runtime.scope.key),purpose=ctx.purpose,audience_ref=ctx.audience_ref,
        observation_ref=plan_ob['observation_ref'],plan_sha256=digest(plan_ob['result']),
        work_files={k:digest(v) for k,v in _required_work_files(runtime,ports,ctx,work).items()},
        bundle_ids=tuple(b['bundle_id'] for b in plan_ob['result']['archive']['bundles']),
        approved_root=str(root),parent_identity=(parent.st_dev,parent.st_ino),
        target_identity=archive_target_identity(root))
    missing=dict(binding,target_identity=dict(state='MUST_CREATE'))
    if _created_target(runtime,missing,binding['target_identity']):return missing
    return binding


def commit_observed_archive(runtime,ports,*,work_id,revision,bundle_id,approved_root,
        observation_ref=None,execution_gate=None,commit_authority=None,commit_grant=None,reconcile=False):
    c=runtime.controller
    if ports.runtime is not runtime or ports.studio is None:
        raise ValueError('ORIGINAL_STUDIO_RUNTIME_REQUIRED')
    root=Path(approved_root)
    if not root.is_absolute():raise ValueError('HOST_APPROVED_ROOT_REQUIRED')
    with c.lock:
        ctx=runtime.current_context(work_id)
        authorize_archive_execution(runtime,ports,ctx,'PROPOSE',work_id=work_id,revision=revision)
        work=c.works[work_id]
        # Use the original tool result, not a model-provided path or plan body.
        plan_ob,plan_status=select_current_archive_plan(runtime,ports,ctx,work,revision,
            require_capture=True,error_code='ONE_ORIGINAL_ARCHIVE_PLAN_OBSERVATION_REQUIRED')
        if (plan_status!='SELECTED' or plan_ob is None
                or (observation_ref is not None and plan_ob['observation_ref']!=observation_ref)):
            raise ValueError('ONE_ORIGINAL_ARCHIVE_PLAN_OBSERVATION_REQUIRED')
        observed=[(plan_ob,b) for b in plan_ob['result']['archive']['bundles'] if b['bundle_id']==bundle_id]
        if len(observed)!=1:raise ValueError('ONE_ORIGINAL_ARCHIVE_PLAN_OBSERVATION_REQUIRED')
        observation,bundle=observed[0]
        issued=ports.studio._projection().archive_plan(ctx,archive_date=bundle['date'],work=work)
        fresh=[b for b in issued['bundles'] if b['bundle_id']==bundle_id]
        if len(fresh)!=1 or fresh[0]!=bundle:raise ValueError('ARCHIVE_PLAN_NO_LONGER_CURRENT')
        plan=plan_from_semantic_bundle(bundle)
        binding=dict(work_id=work_id,revision=revision,bundle_id=bundle_id,
            root_sha256=digest(str(root)),scope_sha256=digest(runtime.scope.key),
            observation_ref=observation['observation_ref'],plan_sha256=digest(asdict(plan)))
        commit_binding=archive_commit_binding(runtime,ports,ctx,work,revision,root)
        attempt_id=digest(binding)
        prior=[r for r in c.journal.committed_ingress_view()['events'] if r['kind']=='studio_archive_attempt' and r.get('attempt_id')==attempt_id]
        authorize_archive_execution(runtime,ports,ctx,'COMMIT',work_id=work_id,revision=revision,
            allow_commit=True,execution_gate=execution_gate,commit_authority=commit_authority,
            commit_grant=commit_grant,commit_binding=commit_binding,bundle_id=bundle_id,
            verify_only=bool(prior))
        def open_writer(target):
            def required_files():
                current=_required_work_files(runtime,ports,ctx,work)
                if {k:digest(v) for k,v in current.items()}!=commit_binding['work_files']:
                    raise ValueError('ARCHIVE_APPROVED_WORK_SET_CHANGED')
                return current
            return ArchiveWriter(runtime.sources,root=root,source_view=ports.source_view,
                required_files=required_files,
                expected_root_identity=(target['device'],target['inode']))

        def still_authorized():
            validate_archive_target(runtime,commit_binding)
            authorize_archive_execution(runtime,ports,ctx,'COMMIT',work_id=work_id,revision=revision,
                allow_commit=True,execution_gate=execution_gate,commit_authority=commit_authority,
                commit_grant=commit_grant,commit_binding=commit_binding,bundle_id=bundle_id,verify_only=True)
            return True

        def link(receipt, ref=None):
            still_authorized()
            if ref is None:
                ref=c.journal.artifact('studio_archive_receipts/'+attempt_id+'.json',receipt)
            c.journal.event('studio_archive_outcome',event_id='archive-receipt:'+attempt_id,
                attempt_id=attempt_id,status='COMMITTED',receipt=ref,automatic_retry=False,before_commit=still_authorized)
            return dict(status='COMMITTED',attempt_id=attempt_id,receipt=receipt,receipt_ref=ref,automatic_retry=False)

        def check_receipt(receipt,verified):
            if any(receipt.get(k)!=verified[k] for k in ('manifest_sha256','plan_id','files','relative_dir','source_bindings')):
                raise ValueError('ARCHIVE_RECEIPT_SET_CHANGED')

        if prior:
            outcomes=[r for r in c.journal.committed_ingress_view()['events']
                if r['kind']=='studio_archive_outcome' and r.get('attempt_id')==attempt_id]
            unknown=dict(status='UNKNOWN_COMMIT_NO_RETRY',attempt_id=attempt_id,automatic_retry=False)
            series=[r['status'] for r in outcomes]
            if (len(prior)!=1 or series not in ([],['COMMITTED'],['UNKNOWN_COMMIT_NO_RETRY'],
                    ['UNKNOWN_COMMIT_NO_RETRY','COMMITTED']) or
                    prior[0]['authorization_sha256']!=commit_grant.approval.binding_sha256 or
                    prior[0]['approval_ref']!=commit_grant.approval.approval_ref):
                return unknown
            if series==['UNKNOWN_COMMIT_NO_RETRY'] and not reconcile:
                return unknown
            target=validate_archive_target(runtime,commit_binding)
            if target.get('state')!='EXISTING':
                return unknown
            writer=open_writer(target)
            if series and series[-1]=='COMMITTED':
                verified=writer.verify_existing(ctx,plan)
                saved=c.journal.read_artifact_json(outcomes[-1]['receipt'])
                check_receipt(saved,verified)
                return dict(status='VERIFIED_EXISTING',attempt_id=attempt_id,receipt=verified,automatic_retry=False)
            try:
                verified=writer.verify_existing(ctx,plan)
            except (ValueError,OSError):
                return unknown
            receipt_file=c.journal.root/'studio_archive_receipts'/(attempt_id+'.json')
            receipt=dict(verified,attempt_attribution='LEGACY_NOT_PROVEN')
            if receipt_file.is_file():
                # Receipt bytes may already have been published before loss of its Journal link.
                if receipt_file.is_symlink() or receipt_file.parent.is_symlink():
                    raise ValueError('ARCHIVE_RECEIPT_PATH_CHANGED')
                raw=receipt_file.read_bytes()
                ref=dict(ref=str(receipt_file.relative_to(c.journal.root)),sha256=digest(raw))
                saved=c.journal.read_artifact_json(ref)
                check_receipt(saved,verified)
                expected=dict(verified,status=saved.get('status'),operation='COPY_PRESERVE_ORIGINALS',
                              qualification='PHYSICAL_ARCHIVE_NOT_FORMAL_STATE_OR_SEMANTIC_PROOF')
                if saved!=receipt and (saved!=expected or saved['status'] not in ('ARCHIVED','UNCHANGED')):
                    raise ValueError('ARCHIVE_RECEIPT_SET_CHANGED')
                return link(saved,ref)
            return link(receipt)
        if reconcile:
            raise ValueError('ORIGINAL_ARCHIVE_ATTEMPT_REQUIRED')
        validate_archive_target(runtime,commit_binding)
        authorize_archive_execution(runtime,ports,ctx,'COMMIT',work_id=work_id,revision=revision,
            allow_commit=True,execution_gate=execution_gate,commit_authority=commit_authority,
            commit_grant=commit_grant,commit_binding=commit_binding,bundle_id=bundle_id,consume=True)
        c.journal.event('studio_archive_attempt',attempt_id=attempt_id,**binding,
            approval_ref=commit_grant.approval.approval_ref,
            authorization_sha256=commit_grant.approval.binding_sha256,automatic_retry=False)
        try:
            # Authorization was consumed before Journal or destination writes.
            target=validate_archive_target(runtime,commit_binding)
            if target['state']=='MUST_CREATE':
                # Atomic no-replace creation: a destination race after
                # consumption is UNKNOWN, never adopted via exist_ok.
                target=_create_approved_target(root,commit_binding)
                c.journal.event('studio_archive_root_created',approved_root=str(root),
                    authorization_sha256=digest(commit_binding),target_identity=target)
            writer=open_writer(target)
            still_authorized()
            receipt=writer.archive(ctx,plan,before_publish=still_authorized)
            check_receipt(receipt,writer.verify_existing(ctx,plan))
            return link(receipt)
        except Exception as exc:
            c.journal.event('studio_archive_outcome',attempt_id=attempt_id,status='UNKNOWN_COMMIT_NO_RETRY',
                error_class=type(exc).__name__,may_have_committed=True,automatic_retry=False)
            return dict(status='UNKNOWN_COMMIT_NO_RETRY',attempt_id=attempt_id,
                error_class=type(exc).__name__,may_have_committed=True,automatic_retry=False)
