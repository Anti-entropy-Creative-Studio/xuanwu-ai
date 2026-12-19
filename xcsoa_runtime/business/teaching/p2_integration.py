"""R02 source-owner glue for a bounded daily worksheet; no new course/state store."""
import json
from datetime import datetime,timedelta
from zoneinfo import ZoneInfo
from xcsoa_runtime.workspace.storage import digest
from xcsoa_runtime.auth import Verdict

class ArchivedVocabularyPorts:
    """Host-selected closed assignment sources and material references.

    Source topology/roster remain caller-owned. Every body and current coverage
    is fetched from the existing L1 store under original P4, not cached chat text.
    """
    def __init__(self,sources,*,source_refs,material_locations,purpose='prototype_read'):
        if sources.shard_store is None or not source_refs:raise ValueError('L1_STORE_REQUIRED')
        self.sources=sources;self.source_refs=tuple(source_refs)
        self.material_locations=dict(material_locations);self.purpose=purpose
    def authorize(self,ctx,source_ref,purpose,audience_ref):
        if (source_ref not in self.source_refs or purpose!=self.purpose
                or audience_ref!=ctx.audience_ref):return False
        try:
            authority=self.sources.authority
            d=authority.authorize(ctx,'READ',ctx.conversation_ref)
            if not authority.valid_decision(d,ctx,'READ',ctx.conversation_ref) or d.decision is not Verdict.ALLOW:return False
            self.sources.admit(ctx,source_ref)
            return True
        except Exception:return False
    def _require(self,ctx,ref):
        if not self.authorize(ctx,ref,self.purpose,ctx.audience_ref):raise ValueError('CURRENT_AUTHORIZATION_REQUIRED')
    def read_evidence(self,ctx,ref):
        self._require(ctx,ref['source_ref'])
        result=self.sources.shard_store.read_message(ctx,ref['source_ref'],ref['message_ref'])
        if result is None:raise ValueError('ARCHIVED_MESSAGE_UNAVAILABLE')
        return result
    def reference(self,ctx,source_ref,message_ref):
        record=self.read_evidence(ctx,dict(source_ref=source_ref,message_ref=message_ref))
        return {k:record[k] for k in ('source_ref','message_ref','source_version','message_revision','content_sha256')}
    def read_material(self,ctx,material_ref):
        if material_ref not in self.material_locations:raise ValueError('MATERIAL_NOT_REGISTERED')
        source_ref,message_ref=self.material_locations[material_ref]
        record=self.read_evidence(ctx,dict(source_ref=source_ref,message_ref=message_ref))
        material=json.loads(record['content'])
        if type(material) is not dict or material.get('material_ref')!=material_ref:raise ValueError('MATERIAL_IDENTITY_CHANGED')
        return material
    def _coverage(self,ctx,assignment):
        from xcsoa_runtime.business.teaching.vocabulary import parse_homework
        if assignment['purpose']!=self.purpose or assignment['audience_ref']!=ctx.audience_ref:raise ValueError('COVERAGE_SCOPE')
        zone=ZoneInfo(assignment['timezone']);versions={};observed={m:[] for m in assignment['member_ids']}
        for source_ref in self.source_refs:
            self._require(ctx,source_ref)
            snapshot=self.sources.shard_store.message_refs(ctx,source_ref)
            versions[source_ref]=snapshot['source_version']
            for meta in snapshot['rows']:
                if meta['member_id'] not in observed:continue
                record=self.sources.shard_store.read_message(ctx,source_ref,meta['message_ref'])
                if record is None or record['source_version']!=snapshot['source_version']:raise ValueError('COVERAGE_CHANGED')
                try:
                    occurred=datetime.fromisoformat(record['occurred_at']).astimezone(zone)
                    day=occurred.date()-timedelta(days=int(occurred.hour<assignment['day_rollover_hour']))
                    if day.isoformat()!=assignment['local_date']:continue
                    body=parse_homework(record['content'])
                    if body['assignment_ref']!=assignment['assignment_ref']:continue
                except Exception:
                    # A malformed/undated message in this closed homework source
                    # prevents a false MISSING conclusion for its actual sender.
                    pass
                observed[meta['member_id']].append(record['message_ref'])
        return dict(assignment_sha256=digest(assignment),source_versions=versions,observed=observed)
    def capture_coverage(self,ctx,assignment):
        return self._coverage(ctx,assignment)
    def verify_coverage(self,ctx,assignment,witness):
        current=self._coverage(ctx,assignment)
        if witness!=current:raise ValueError('COVERAGE_WITNESS_STALE')
        return [dict(assignment_ref=assignment['assignment_ref'],local_date=assignment['local_date'],
            member_id=member,status='COMPLETE_FOR_ASSIGNMENT',source_refs=list(self.source_refs),
            source_versions=current['source_versions'],observed_message_refs=refs)
            for member,refs in current['observed'].items()]
    def workflow(self,journal):
        from xcsoa_runtime.business.teaching.vocabulary_workflow import VocabularyWorkflow
        return VocabularyWorkflow(journal,read_evidence=self.read_evidence,
            read_material=self.read_material,authorize=self.authorize,verify_coverage=self.verify_coverage)
