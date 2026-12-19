"""Source-bound daily vocabulary projection; no Task, course, ACL or sender truth.

All readers/gates are trusted host callbacks supplied by existing owners. A model
cannot supply those callbacks, a coverage witness, an answer key, or a recipient.
"""
from datetime import datetime, date, time, timedelta, timezone
from zoneinfo import ZoneInfo
from xcsoa_runtime.business.teaching.vocabulary import canonical
from xcsoa_runtime.business.teaching.vocabulary import content_hash
from xcsoa_runtime.business.teaching.vocabulary import text_hash
from xcsoa_runtime.business.teaching.vocabulary import parse_homework
from xcsoa_runtime.business.teaching.vocabulary import grade_answers


def _instant(value):
    result=datetime.fromisoformat(value) if type(value) is str else value
    if not isinstance(result,datetime) or result.tzinfo is None or result.utcoffset() is None:
        raise ValueError('AWARE_TIME_REQUIRED')
    return result.astimezone(timezone.utc)


def daily_window(assignment,now):
    """Explicit local business day; reject nonexistent or ambiguous DST deadlines."""
    now=_instant(now);zone=ZoneInfo(assignment['timezone'])
    day=date.fromisoformat(assignment['local_date'])
    rollover=assignment['day_rollover_hour']
    if type(rollover) is not int or not 0<=rollover<=23:raise ValueError('ROLLOVER_INVALID')
    due_time=time.fromisoformat(assignment['due_local_time'])
    if due_time.tzinfo is not None:raise ValueError('LOCAL_DUE_REQUIRED')
    due_day=day+timedelta(days=int(due_time.hour<rollover))
    naive=datetime.combine(due_day,due_time)
    due=naive.replace(tzinfo=zone,fold=0)
    if due.astimezone(timezone.utc).astimezone(zone).replace(tzinfo=None)!=naive:
        raise ValueError('NONEXISTENT_DUE_TIME')
    if due.utcoffset()!=naive.replace(tzinfo=zone,fold=1).utcoffset():
        raise ValueError('AMBIGUOUS_DUE_TIME')
    local=now.astimezone(zone)
    business_day=local.date()-timedelta(days=int(local.hour<rollover))
    return dict(assignment_date=day.isoformat(),business_date=business_day.isoformat(),
        due_at=due.astimezone(timezone.utc).isoformat(),due=due.astimezone(timezone.utc),now=now,
        same_business_day=business_day==day,after_due=now>=due)


def submission_business_date(assignment,occurred_at):
    """Archive occurrence time determines the assignment day, never its title."""
    local=_instant(occurred_at).astimezone(ZoneInfo(assignment['timezone']))
    rollover=assignment['day_rollover_hour']
    if type(rollover) is not int or not 0<=rollover<=23:raise ValueError('ROLLOVER_INVALID')
    return (local.date()-timedelta(days=int(local.hour<rollover))).isoformat()


class VocabularyWorkflow:
    """Stateless reduction of authorized archived evidence into immutable artifacts.

    Reader output is an owner-attested DTO, not permission by itself. authorize
    is always called before reads and again before saving derived projections.
    Missing-work claims additionally require the original retrieval owner's
    verify_coverage callback; an empty list alone never proves missing work.
    """
    REF_FIELDS=('source_ref','message_ref','source_version','message_revision','content_sha256')

    def __init__(self,journal,*,read_evidence,read_material,authorize,verify_coverage=None):
        if not all(callable(x) for x in (read_evidence,read_material,authorize)):
            raise ValueError('EXPLICIT_OWNER_PORTS_REQUIRED')
        self.journal=journal;self.read_evidence=read_evidence
        self.read_material=read_material;self.authorize=authorize
        self.verify_coverage=verify_coverage

    def _gate(self,ctx,assignment,source_ref):
        # Explicit boolean adapter contract. A P4 receipt is not a boolean:
        # DENY/UNKNOWN and arbitrary truthy objects must never authorize reads.
        receipt=self.authorize(ctx,source_ref,assignment['purpose'],assignment['audience_ref'])
        if receipt is not True:raise ValueError('CURRENT_AUTHORIZATION_REQUIRED')
        return receipt

    def _read(self,ctx,assignment,ref,now):
        if type(ref) is not dict or any(k not in ref for k in self.REF_FIELDS):
            raise ValueError('ARCHIVED_REFERENCE_REQUIRED')
        self._gate(ctx,assignment,ref['source_ref'])
        record=self.read_evidence(ctx,ref)
        if (type(record) is not dict or record.get('archival_status')!='STORED'
                or any(record.get(k)!=ref[k] for k in self.REF_FIELDS)
                or type(record.get('content')) is not str
                or text_hash(record['content'])!=record['content_sha256']
                or type(record['message_revision']) is not int or record['message_revision']<1
                or type(record['source_version']) is not int or record['source_version']<1
                or record.get('member_id') not in assignment['member_ids']
                or record.get('binding_id')!=ctx.binding.binding_id):
            raise ValueError('ARCHIVE_BINDING_MISMATCH')
        record=dict(record);record['instant']=_instant(record['occurred_at'])
        if record['instant']>now:raise ValueError('FUTURE_EVIDENCE')
        record['body']=parse_homework(record['content'])
        self._gate(ctx,assignment,ref['source_ref'])
        return record

    @staticmethod
    def _collapse(records):
        versions={};conflicted=set()
        for r in records:
            key=(r['binding_id'],r['message_ref'])
            old=versions.get(key)
            if old is None or r['message_revision']>old['message_revision']:
                versions[key]=r;conflicted.discard(key)
            elif r['message_revision']==old['message_revision'] and (
                    r['content_sha256']!=old['content_sha256'] or r['member_id']!=old['member_id']):
                conflicted.add(key)
        if conflicted:raise ValueError('MESSAGE_REVISION_CONFLICT')
        by_assignment={}
        for r in versions.values():
            key=(r['member_id'],r['body']['assignment_ref']);old=by_assignment.get(key)
            if old is None or r['instant']>old['instant']:by_assignment[key]=r
            elif r['instant']==old['instant'] and r['content_sha256']!=old['content_sha256']:
                raise ValueError('SUBMISSION_ORDER_UNDETERMINED')
        return by_assignment

    def _artifact(self,payload):
        raw=canonical(payload).encode();name='vocabulary/'+content_hash(payload)+'.json'
        path=self.journal.root/name
        if path.exists():
            if path.read_bytes()!=raw:raise ValueError('PROJECTION_ARTIFACT_DRIFT')
            return dict(ref=name,sha256=text_hash(raw.decode()))
        return self.journal.artifact(name,raw)

    def run(self,ctx,assignment,evidence_refs,coverage,*,now,history_assignment_refs=()):
        required={'assignment_ref','member_ids','material_ref','material_sha256',
            'material_source_ref','question_ids','local_date','timezone','day_rollover_hour',
            'due_local_time','purpose','audience_ref'}
        if (type(assignment) is not dict or set(assignment)!=required
                or type(assignment['member_ids']) is not list or not assignment['member_ids']
                or len(set(assignment['member_ids']))!=len(assignment['member_ids'])
                or type(assignment['question_ids']) is not list or not assignment['question_ids']
                or len(set(assignment['question_ids']))!=len(assignment['question_ids'])
                or assignment['audience_ref']!=ctx.audience_ref):
            raise ValueError('ASSIGNMENT_CONTRACT_INVALID')
        window=daily_window(assignment,now)
        source_refs={assignment['material_source_ref']};records=[];errors=[];material=None
        try:
            self._gate(ctx,assignment,assignment['material_source_ref'])
            material=self.read_material(ctx,assignment['material_ref'])
            if material is not None and (type(material) is not dict or
                    material.get('material_ref')!=assignment['material_ref']):
                raise ValueError('MATERIAL_OWNER_IDENTITY_MISMATCH')
            for ref in evidence_refs:
                source_refs.add(ref['source_ref']);records.append(self._read(ctx,assignment,ref,window['now']))
            eligible=[]
            for record in records:
                assignment_ref=record['body']['assignment_ref']
                business_date=submission_business_date(assignment,record['instant'])
                if assignment_ref==assignment['assignment_ref']:
                    if business_date==assignment['local_date']:eligible.append(record)
                elif assignment_ref in history_assignment_refs and business_date<=assignment['local_date']:
                    eligible.append(record)
            selected=self._collapse(eligible)
        except Exception as exc:
            # No rejected protected body, object name or error text in previews.
            errors.append(type(exc).__name__);selected={}
        coverage_by_member={}
        if not errors and callable(self.verify_coverage):
            try:
                verified=self.verify_coverage(ctx,assignment,coverage)
                for row in verified:
                    if (row.get('assignment_ref')!=assignment['assignment_ref'] or
                            row.get('local_date')!=assignment['local_date'] or
                            row.get('member_id') not in assignment['member_ids'] or
                            row.get('status')!='COMPLETE_FOR_ASSIGNMENT' or not row.get('source_refs')
                            or type(row.get('observed_message_refs')) is not list
                            or type(row.get('source_versions')) is not dict
                            or set(row['source_versions'])!=set(row['source_refs'])):
                        continue
                    for sr in row['source_refs']:
                        self._gate(ctx,assignment,sr);source_refs.add(sr)
                    coverage_by_member[row['member_id']]=row
            except Exception:
                coverage_by_member={}
        members=[];reminders=[];cancellations=[]
        material_available=(type(material) is dict and content_hash(material)==assignment['material_sha256']
                            and material.get('material_ref')==assignment['material_ref'])
        for member in assignment['member_ids']:
            current=selected.get((member,assignment['assignment_ref']))
            key=content_hash([assignment['assignment_ref'],member,assignment['local_date'],
                window['due_at'],assignment['purpose']])
            prior={qid:0 for qid in assignment['question_ids']}
            history_bindings=[]
            for history_ref in sorted(set(history_assignment_refs)):
                if history_ref==assignment['assignment_ref']:continue
                old=selected.get((member,history_ref))
                if old and old['body']['material_ref']==assignment['material_ref'] and old['body']['material_sha256']==assignment['material_sha256']:
                    old_grades=grade_answers(material,old['body']['answers'],material_ref=assignment['material_ref'],
                        material_sha256=assignment['material_sha256'],question_ids=assignment['question_ids'])
                    for g in old_grades:
                        if g['correctness']=='INCORRECT':prior[g['question_id']]+=1
                    history_bindings.append({k:old[k] for k in self.REF_FIELDS})
            grades=[];binding=None
            if current and not errors:
                body=current['body'];binding={k:current[k] for k in self.REF_FIELDS}
                valid_material=(body['material_ref']==assignment['material_ref'] and
                                body['material_sha256']==assignment['material_sha256'])
                grades=grade_answers(material if valid_material else None,body['answers'],
                    material_ref=assignment['material_ref'],material_sha256=assignment['material_sha256'],
                    question_ids=assignment['question_ids'],prior_incorrect=prior)
                state='RECEIVED';cancellations.append(dict(idempotency_key=key,
                    status='CANCEL_CANDIDATE',reason='CURRENT_SUBMISSION_RECEIVED',member_id=member))
            elif (errors or not material_available or member not in coverage_by_member or
                    coverage_by_member[member]['observed_message_refs']):state='UNDETERMINED'
            elif window['after_due']:state='MISSING'
            else:state='NOT_YET_DUE'
            if state=='MISSING' and window['same_business_day']:
                reminders.append(dict(schema='VOCABULARY_REMINDER_CANDIDATE_V1',
                    status='CANDIDATE_NOT_SCHEDULED',member_id=member,due_at=window['due_at'],
                    purpose=assignment['purpose'],idempotency_key=key,
                    source_refs=coverage_by_member[member]['source_refs'],
                    source_versions=coverage_by_member[member]['source_versions'],
                    material_ref=assignment['material_ref'],material_sha256=assignment['material_sha256'],
                    cancel_if=['submission_received','authorization_revoked','material_or_source_changed',
                               'business_day_changed'],external_send='NOT_ASSEMBLED'))
            members.append(dict(member_id=member,submission_status=state,source=binding,
                history_sources=history_bindings,graded_at=window['now'].isoformat(),questions=grades,
                unrecognized_question_ids=sorted(set(current['body']['answers'])-set(assignment['question_ids']))
                    if current and not errors else []))
        # Fresh gates before releasing *any* historical/current derived bytes.
        try:
            for sr in sorted(source_refs):self._gate(ctx,assignment,sr)
            if not errors:
                for ref in evidence_refs:self._read(ctx,assignment,ref,window['now'])
                fresh_material=self.read_material(ctx,assignment['material_ref'])
                if content_hash(fresh_material)!=content_hash(material):raise ValueError('MATERIAL_CHANGED')
                if coverage_by_member:
                    fresh=self.verify_coverage(ctx,assignment,coverage)
                    fresh_by_member={row.get('member_id'):row for row in fresh}
                    if any(fresh_by_member.get(m)!=row for m,row in coverage_by_member.items()):
                        raise ValueError('COVERAGE_CHANGED')
        except Exception:
            errors.append('FINAL_AUTHORIZATION_FAILED')
            members=[dict(member_id=m,submission_status='UNDETERMINED',questions=[])
                     for m in assignment['member_ids']]
            reminders=[];cancellations=[]
        unique_bindings={content_hash(ref):dict(ref) for ref in evidence_refs} if not errors else {}
        bindings=[unique_bindings[key] for key in sorted(unique_bindings)]
        if not errors:bindings.append(dict(source_ref=assignment['material_source_ref'],
            material_ref=assignment['material_ref'],material_sha256=assignment['material_sha256']))
        projection=dict(schema='VOCABULARY_PROJECTION_V1',assignment_ref=assignment['assignment_ref'],
            material_ref=assignment['material_ref'],material_sha256=assignment['material_sha256'],
            material_label=material.get('label','UNSPECIFIED') if not errors and isinstance(material,dict) else 'NOT_PROVIDED',
            business_date=window['business_date'],assignment_date=assignment['local_date'],
            due_at=window['due_at'],as_of=window['now'].isoformat(),members=members,
            source_refs=sorted(source_refs) if not errors else [],
            source_bindings=bindings,
            status='HOLD' if errors else 'SOURCE_BOUND_PROJECTION_ONLY',
            limitations=['No formal learning state write','No learner-effect evidence',
                         'No sender or long-running Scheduler'],error_classes=errors)
        artifact=self._artifact(projection)
        counts={s:sum(m['submission_status']==s for m in members)
                for s in ('RECEIVED','MISSING','NOT_YET_DUE','UNDETERMINED')}
        previews=[]
        for target in ('OWNER_PERSONAL_UNBOUND','OWNER_WORK_UNBOUND'):
            content=dict(assignment_ref=assignment['assignment_ref'],counts=counts,
                grading_counts={s:sum(g['status']==s for m in members for g in m.get('questions',[]))
                    for s in ('CORRECT','INCORRECT','NEEDS_REVIEW','UNDETERMINED')},
                projection_artifact=artifact,as_of=projection['as_of'])
            previews.append(dict(schema='VOCABULARY_OUTBOX_PREVIEW_V1',target_label=target,
                target_ref=None,binding_status='UNBOUND',status='PREVIEW_ONLY',
                content=content,content_sha256=content_hash(content),purpose=assignment['purpose'],
                due_at=window['due_at'],source_refs=projection['source_refs'],
                source_bindings=projection['source_bindings'],
                material_sha256=assignment['material_sha256'],idempotency_key=
                    content_hash([target,artifact['sha256'],assignment['assignment_ref']]),
                cancel_if=['authorization_revoked','source_or_material_changed','target_unapproved'],
                external_send='NOT_ASSEMBLED'))
        envelope=dict(status='HOLD' if errors else 'CAPTURED',projection=projection,
            projection_artifact=artifact,reminders=reminders,cancellations=cancellations,
            owner_previews=previews,state_write='NOT_ASSEMBLED',scheduler_effect='NOT_ASSEMBLED',
            external_send='NOT_ASSEMBLED')
        envelope['artifact']=self._artifact(envelope)
        return envelope
