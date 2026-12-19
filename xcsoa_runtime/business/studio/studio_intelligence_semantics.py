"""Model-proposed, source-validated Studio candidates over original owners.

No model call, tool loop, permission store, task mutation or filesystem writer.
The Controller chooses registered READs. Journal is the only checkpoint owner.
"""
import copy
from datetime import date
import hashlib
import json
from pathlib import Path

from xcsoa_runtime.auth import AccessDenied
from xcsoa_runtime.context.p6_intelligence import AXES
from xcsoa_runtime.context.p6_intelligence import IntelligenceProjection
from xcsoa_runtime.context.p6_intelligence import MAX_CHECKPOINT_BYTES
from xcsoa_runtime.workspace.storage import canonical
from xcsoa_runtime.workspace.storage import digest


SCHEMA = 'STUDIO_SEMANTIC_CANDIDATE_V1'
SOURCE_SCHEMA = 'STUDIO_SEMANTIC_SOURCES_V1'
CHECKPOINT_SCHEMA = 'STUDIO_SEMANTIC_CHECKPOINT_V1'
KINDS = ('STATEMENT', 'TASK', 'DEADLINE', 'LEARNING_ERROR', 'CHANGE')
CLASSIFICATIONS = ('fact', 'inference', 'intent', 'quote')
MAX_CANDIDATES = 128
READ_CONTRACT = {}
SOURCE_DISCOVERY_SCHEMA = 'STUDIO_SOURCE_DISCOVERY_V1'
SEMANTIC_TOOL_DESCRIPTIONS = {
    'studio.semantic_sources': '读取本次用途已批准的现有 Studio 消息原文与来源锚点 / Read already '
        'host-bound messages for the current purpose. No file path, upload, query or new data grant is needed; '
        'use its exact empty argument Schema. This READ creates the source Observation; metadata alone does not.',
    'studio.semantic_candidate': '提议一个引用实际来源 Observation 的语义候选 / Propose one exact-quote, '
        'source-span attributed candidate from a real current StudioSemanticSources Observation. '
        'Fact means speaker claim; axes are model assessments. No formal Task/State apply.',
    'studio.semantic_summary': '读取当前来源校验的已保存语义候选摘要 / Read the current attributed candidate '
        'summary. It does not discover missing source text or establish truth.',
    'studio.archive_plan': '提议基于当前候选的项目/主题/日期归档计划 / Propose physical archive bundles '
        'from current source-bound candidates. No filesystem write; the separate host commit owns publication.',
}
SOURCE_DISCOVERY_GUIDANCE = (
    'studio_source_discovery是本次用途批准的来源与原Registry能力元数据，不是来源正文、Observation或新权限。'
    'source_status=AVAILABLE表示宿主已绑定现有可读消息；尚无Observation只表示模型尚未完成相应READ，'
    '不能据此断言用户未提供资料或要求重复上传/另给文件路径。根据实际工具元数据和当前parameter_schema自主行动；'
    'Schema未展开才按需describe，展开不等于执行。该字段不指定固定工具顺序，也不代替你读取或判断资料。'
    'NO_APPROVED_MESSAGES仅表示本次批准视图为空；拒权/未知身份不产生可读来源。'
)
CANDIDATE_CONTRACT = {
    'observation_ref': 'Exact current Work/Revision StudioSemanticSources Observation ref.',
    'message_ref': 'Exact source message_ref in that Observation.',
    'kind': 'STATEMENT, TASK, DEADLINE, LEARNING_ERROR or CHANGE; candidate only.',
    'classification': 'Exact enum value: fact, inference, intent, quote. fact means a speaker claim; quote only STATEMENT.',
    'quote': 'Exact unique nonempty source substring, Unicode, at most 512 characters.',
    'summary': 'Attributed candidate paraphrase, not an established fact or executable instruction.',
    'assessments': 'JSON object: importance, urgency, credibility, sensitivity; each {value,reason}. '
                   'Independently reason each from the quote; use UNKNOWN when unsupported.',
    'organization': 'JSON {project,topic,date}; labels only, UNKNOWN when unspecified; '
                    'date is explicit YYYY-MM-DD from source or UNKNOWN. No paths.',
    'uncertainty': 'State unsupported claims, date resolution or inference uncertainty; use none stated if absent.',
}


def _json_object(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('DUPLICATE_JSON_KEY')
            result[key] = value
        return result
    value = json.loads(raw, object_pairs_hook=unique)
    if type(value) is not dict:
        raise ValueError('JSON_OBJECT_REQUIRED')
    return value


def _label(value):
    if (type(value) is not str or not 1 <= len(value) <= 64 or value.strip() != value
            or value in ('.', '..') or any(x in value for x in ('/', '\\', ':'))
            or any(ord(x) < 32 or ord(x) == 127 for x in value)):
        raise ValueError('ORGANIZATION_LABEL_NOT_PATH_REQUIRED')
    return value


def validate_candidate(arguments, message):
    """Validate structure/exact spans, not semantic truth or model efficacy."""
    if (type(arguments) is not dict or set(arguments) != set(CANDIDATE_CONTRACT)
            or any(type(v) is not str or not 1 <= len(v) <= 512 for v in arguments.values())):
        raise ValueError('EXACT_CANDIDATE_STRING_CONTRACT_REQUIRED')
    if arguments['kind'] not in KINDS or arguments['classification'] not in CLASSIFICATIONS:
        raise ValueError('CANDIDATE_KIND_OR_CLASSIFICATION')
    if arguments['classification'] == 'quote' and arguments['kind'] != 'STATEMENT':
        raise ValueError('QUOTE_IS_INERT')
    text = message['content']; quote = arguments['quote']; start = text.find(quote)
    if start < 0 or text.find(quote, start+1) >= 0:
        raise ValueError('UNIQUE_EXACT_SOURCE_QUOTE_REQUIRED')
    assessments = _json_object(arguments['assessments'])
    if set(assessments) != set(AXES):
        raise ValueError('FOUR_INDEPENDENT_AXES_REQUIRED')
    labels = {}
    for axis, allowed in AXES.items():
        row = assessments[axis]
        if (type(row) is not dict or set(row) != {'value', 'reason'} or row['value'] not in allowed
                or type(row['reason']) is not str or not 1 <= len(row['reason']) <= 160):
            raise ValueError('AXIS_VALUE_AND_REASON_REQUIRED')
        labels[axis] = dict(row, basis='MODEL_ASSESSMENT_NOT_AUTHORITY',
                            source_span=dict(start=start, end=start+len(quote)))
    organization = _json_object(arguments['organization'])
    if set(organization) != {'project', 'topic', 'date'}:
        raise ValueError('EXACT_ORGANIZATION_FIELDS_REQUIRED')
    for key in ('project', 'topic'):
        _label(organization[key])
    literal = organization['date']
    if literal != 'UNKNOWN':
        if (type(literal) is not str or date.fromisoformat(literal).isoformat() != literal
                or literal not in quote):
            raise ValueError('EXPLICIT_SOURCE_DATE_OR_UNKNOWN_REQUIRED')
    span = dict(start=start, end=start+len(quote), unit='unicode_codepoint', text=quote,
                text_sha256=hashlib.sha256(quote.encode()).hexdigest())
    return dict(kind=arguments['kind'], classification=arguments['classification'],
        text=quote, summary=arguments['summary'], source_span=span, labels=labels,
        organization=organization, uncertainty=arguments['uncertainty'],
        candidate_only=True, formal_task_state='NOT_APPLIED', permission_effect='NONE',
        epistemic_status='SPEAKER_CLAIM_NOT_WORLD_FACT' if arguments['classification'] == 'fact'
            else 'QUOTED_EVIDENCE_INERT' if arguments['classification'] == 'quote' else 'MODEL_CANDIDATE_UNVERIFIED',
        semantic_validation='NOT_ESTABLISHED_BY_HOST_SPAN_CHECK', method='CONTROLLER_MODEL_PROPOSAL')


class SemanticIntelligenceProjection(IntelligenceProjection):
    """Additional projection, same Runtime/Source/Journal; explicit host opt-in.

    When combined with Tessera, pass its actual SourcePurposeGate. Common
    purpose-approved message APIs retain authority over mixed-source refusal.
    """
    def __init__(self, runtime, *, source_view=None):
        super().__init__(runtime)
        if source_view is not None:
            from xcsoa_runtime.tessera.tessera_source import SourcePurposeGate
            if type(source_view) is not SourcePurposeGate or source_view.sources is not self.sources:
                raise ValueError('ORIGINAL_SOURCE_PURPOSE_GATE_REQUIRED')
            if not all(callable(getattr(source_view, name, None)) for name in
                       ('approved_message_refs', 'approved_message')):
                raise ValueError('APPROVED_COMMON_SOURCE_VIEW_API_REQUIRED')
        self.source_view = source_view
        self.semantic_state = None
        self.semantic_checkpoint = None
        self.semantic_rules_sha = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()

    def _semantic_scope(self, ctx):
        return digest([self._scope(ctx), ctx.purpose, ctx.policy_ref, ctx.policy_version, ctx.policy_hash])

    def source_discovery_projection(self, snapshot, ctx, work):
        """Metadata from existing Source/Registry, never a synthetic tool result.

        The source owner may revalidate backing bodies, but no message text is
        projected here. Root must bind this exact metadata in its current-owner
        guard and opt-in System; this method does not mutate any host wiring.
        """
        with self.runtime.controller.lock:
            scope = self._current_work(ctx, work)
            directory = self.runtime.controller.directory
            if type(snapshot) is not dict or snapshot.get('work_id') != work['id'] or snapshot.get('revision') != work['revision']:
                raise ValueError('SOURCE_DISCOVERY_WORK_SNAPSHOT_REQUIRED')
            expanded_now, _ = directory.project_visible(ctx, work['schemas'], ())
            if snapshot.get('known_or_expanded_tools') != expanded_now:
                if snapshot.get('known_or_expanded_tools') == list(work['schemas'].values()):
                    raise ValueError('SEMANTIC_DISCOVERY_SCHEMA_DRIFT')
                raise ValueError('SOURCE_DISCOVERY_WORK_SNAPSHOT_REQUIRED')
            if self.source_view is None:
                raise ValueError('SEMANTIC_DISCOVERY_APPROVED_VIEW_REQUIRED')
            before = self.source_view.approved_message_refs(ctx)
            if (type(before) is not dict or before.get('source_ref') != 'chat-current'
                    or before.get('coverage') != 'APPROVED_MESSAGES_CURRENT_PURPOSE_ONLY'
                    or type(before.get('source_version')) is not int or before['source_version'] < 1
                    or type(before.get('rows')) is not list or len(before['rows']) > 32):
                raise ValueError('SEMANTIC_DISCOVERY_CURRENT_APPROVAL_REQUIRED')
            anchors = []
            for row in before['rows']:
                if (type(row) is not dict or type(row.get('message_ref')) is not str
                        or not 1 <= len(row['message_ref']) <= 256
                        or type(row.get('message_revision')) is not int or row['message_revision'] < 1
                        or type(row.get('content_sha256')) is not str or len(row['content_sha256']) != 64
                        or any(x not in '0123456789abcdef' for x in row['content_sha256'])):
                    raise ValueError('SEMANTIC_DISCOVERY_SOURCE_IDENTITY')
                anchors.append(dict(source_ref='chat-current', source_version=before['source_version'],
                    **{k:row[k] for k in ('message_ref','message_revision','content_sha256')}))
            if len({a['message_ref'] for a in anchors}) != len(anchors):
                raise ValueError('SEMANTIC_DISCOVERY_DUPLICATE_SOURCE')
            tools = []
            expanded_by_ref = {row['tool_ref']: row for row in expanded_now}
            for key in SEMANTIC_TOOL_DESCRIPTIONS:
                registered = directory.registry._by_key.get(key)
                if registered is None:
                    continue
                try:
                    row = directory._authorized_light(ctx, registered)
                except AccessDenied:
                    continue
                expanded = expanded_by_ref.get(row['tool_ref'])
                safe = {k:row[k] for k in ('tool_ref','description','input_type','output_type',
                    'definition_version','handler_version','registry_ref','registry_version','effect')}
                safe.update(schema_state='EXPANDED_IN_SNAPSHOT' if expanded is not None else 'METADATA_ONLY',
                    schema_sha256=expanded['schema_sha256'] if expanded is not None else None)
                tools.append(safe)
            self.sources.validate_dependencies(ctx, anchors)
            if self.source_view.approved_message_refs(ctx) != before:
                raise ValueError('SEMANTIC_DISCOVERY_APPROVAL_CHANGED')
            self._current_work(ctx, work)
            return dict(schema=SOURCE_DISCOVERY_SCHEMA, work_id=work['id'], input_revision=work['revision'],
                scope_sha256=scope, source_status='AVAILABLE' if anchors else 'NO_APPROVED_MESSAGES',
                coverage='APPROVED_MESSAGES_CURRENT_PURPOSE_ONLY', approved_messages=anchors,
                available_message_count=len(anchors), retrieval_capabilities=tools,
                attribution='HOST_METADATA_REVALIDATION', model_tool_read_created=False,
                message_content_included=False, schema_expansion_performed=False, permission_effect='NONE')

    def validate_source_discovery(self, snapshot, ctx, work, metadata):
        """Current owner closure for Root's existing send/disclosure guard."""
        if type(metadata) is not dict or metadata != self.source_discovery_projection(snapshot, ctx, work):
            raise ValueError('SEMANTIC_DISCOVERY_CHANGED')
        return True

    def _current_work(self, ctx, work):
        scope = self._semantic_scope(ctx)
        if (self.runtime.controller.works.get(work.get('id')) is not work
                or self.runtime.current_context(work['id']) != ctx):
            raise ValueError('CURRENT_ORIGINAL_WORK_REQUIRED')
        return scope

    def _semantic_latest(self, scope):
        rows = [r for r in self.journal.rows if r['kind'] == 'studio_semantic_checkpoint'
                and r.get('scope_sha256') == scope]
        return rows[-1] if rows else None

    def _semantic_ready(self, ctx):
        scope = self._semantic_scope(ctx); latest = self._semantic_latest(scope)
        if self.semantic_state is None and latest is not None:
            raise ValueError('EXPLICIT_SEMANTIC_RESUME_REQUIRED')
        if self.semantic_state is not None and (self.semantic_state['scope_sha256'] != scope
                or latest is None or {k:latest[k] for k in ('ref', 'sha256')} != self.semantic_checkpoint):
            raise ValueError('SEMANTIC_SCOPE_OR_CHECKPOINT_STALE')
        return scope

    def _semantic_messages(self, ctx):
        self._semantic_scope(ctx)
        if self.source_view is None:
            before = self._metadata(ctx)
            ids = [r['message_ref'] for r in before['rows']]
            if len(ids) > 32:
                raise ValueError('SEMANTIC_READ_MESSAGE_BOUND_32')
            rows = [self._read(ctx, mid, before['source_version'])[0] for mid in ids]
            if self._metadata(ctx) != before:
                raise ValueError('SOURCE_CHANGED_DURING_SEMANTIC_READ')
            coverage = 'COMPLETE_CURRENT_AUTHORIZED_CHAT_ONLY'
        else:
            before = self.source_view.approved_message_refs(ctx)
            if (type(before) is not dict or before.get('source_ref') != 'chat-current'
                    or before.get('coverage') != 'APPROVED_MESSAGES_CURRENT_PURPOSE_ONLY'
                    or type(before.get('source_version')) is not int or before['source_version'] < 1
                    or type(before.get('rows')) is not list):
                raise ValueError('APPROVED_COMMON_SOURCE_COVERAGE_REQUIRED')
            ids = [r.get('message_ref') for r in before['rows']]
            if (any(type(mid) is not str or not mid for mid in ids) or len(set(ids)) != len(ids)):
                raise ValueError('APPROVED_COMMON_SOURCE_IDENTITIES_REQUIRED')
            if len(ids) > 32:
                raise ValueError('SEMANTIC_READ_MESSAGE_BOUND_32')
            rows = [self.source_view.approved_message(ctx, mid) for mid in ids]
            if self.source_view.approved_message_refs(ctx) != before:
                raise ValueError('APPROVED_SOURCE_CHANGED_DURING_SEMANTIC_READ')
            if any(any(row.get(k) != meta.get(k) for k in
                       ('message_ref', 'message_revision', 'content_sha256'))
                   or row.get('source_version') != before['source_version']
                   for row, meta in zip(rows, before['rows'])):
                raise ValueError('APPROVED_SOURCE_ROW_CHANGED')
            coverage = 'APPROVED_MESSAGES_CURRENT_PURPOSE_ONLY'
        if sum(len(r['content']) for r in rows) > 32768:
            raise ValueError('SEMANTIC_READ_CHARACTER_BOUND_32768')
        safe = []
        for row in rows:
            anchor = {k:row[k] for k in ('source_ref', 'message_ref', 'source_version',
                                        'message_revision', 'content_sha256')}
            if hashlib.sha256(row['content'].encode()).hexdigest() != anchor['content_sha256']:
                raise ValueError('SOURCE_HASH_INVALID')
            safe.append(dict(content=row['content'], source=anchor))
        self.sources.validate_dependencies(ctx, [r['source'] for r in safe])
        return safe, coverage

    def _semantic_publish(self, ctx, candidates):
        scope = self._semantic_ready(ctx)
        generation = 1 if self.semantic_state is None else self.semantic_state['generation']+1
        state = dict(schema=CHECKPOINT_SCHEMA, rules_sha256=self.semantic_rules_sha,
            scope_sha256=scope, generation=generation, candidates=candidates,
            parent_checkpoint=copy.deepcopy(self.semantic_checkpoint), permission_effect='NONE')
        raw = canonical(state).encode()
        if len(raw) > MAX_CHECKPOINT_BYTES:
            raise ValueError('SEMANTIC_CHECKPOINT_BOUND')
        self.sources.validate_dependencies(ctx, [c['source'] for c in candidates.values()])
        ref = self.journal.artifact('studio_semantic/checkpoints/'+scope+'/'+str(generation)+'-'+digest(raw)+'.json', raw)
        self._semantic_scope(ctx)
        self.journal.event('studio_semantic_checkpoint', scope_sha256=scope,
            generation=generation, **ref)
        self.semantic_state = state; self.semantic_checkpoint = ref
        return copy.deepcopy(ref)

    def _semantic_refresh(self, ctx, messages):
        self._semantic_ready(ctx)
        old = self.semantic_state['candidates'] if self.semantic_state else {}
        by_id = {r['source']['message_ref']:r['source'] for r in messages}
        current = {key:copy.deepcopy(c) for key,c in old.items() if c['source']['message_ref'] in by_id
            and all(c['source'][k] == by_id[c['source']['message_ref']][k]
                for k in ('message_revision', 'content_sha256'))}
        removed = sorted(set(old)-set(current))
        if removed:
            self._semantic_publish(ctx, current)
        return removed

    def read_sources_handler(self, ctx, arguments, work):
        with self.runtime.controller.lock:
            self._current_work(ctx, work)
            if arguments != {}:
                raise ValueError('SEMANTIC_READ_NO_ARGUMENTS')
            rows, coverage = self._semantic_messages(ctx)
            removed = self._semantic_refresh(ctx, rows)
            return dict(status='FOUND', schema=SOURCE_SCHEMA, messages=rows,
                coverage=coverage, candidate_contract=copy.deepcopy(CANDIDATE_CONTRACT),
                axis_values=copy.deepcopy(AXES), retracted_candidate_ids=removed,
                checkpoint=copy.deepcopy(self.semantic_checkpoint),
                _dependencies=[r['source'] for r in rows],
                formal_task_state='NOT_APPLIED', permission_effect='NONE', model='CALLER_CONTROLLER_ONLY')

    def _semantic_observation(self, ctx, ref, work):
        executor = self.runtime.controller.executor
        previous = executor.results.get(ref)
        if (previous is None or previous['work_id'] != work['id']
                or previous['revision'] != work['revision'] or previous['output_type'] != 'StudioSemanticSources'
                or previous['result'].get('schema') != SOURCE_SCHEMA
                or previous['result'].get('status') != 'FOUND'
                or not any(r['observation_ref'] == ref and all(r[k] == previous[k]
                    for k in ('call_id', 'work_id', 'revision', 'output_type', 'result')) for r in work['observations'])):
            raise ValueError('ACTUAL_CURRENT_SOURCE_OBSERVATION_REQUIRED')
        call = executor.calls.get(previous['call_id'])
        if (call is None or not any(r['kind'] == 'tool_result' and r.get('call_id') == previous['call_id']
                and r.get('observation_ref') == ref and r.get('result') == previous['result'] for r in self.journal.rows)):
            raise ValueError('ORIGINAL_TOOL_RESULT_CHAIN_REQUIRED')
        if executor.validate_observation(ctx,work,previous,dependency=True) is not True:
            raise ValueError('STUDIO_SEMANTIC_SOURCE_NO_USE')
        self.sources.validate_result(ctx, previous['result'])
        if self.source_view is not None:
            self.source_view.validate_result(ctx, previous['result'])
        return previous

    def _semantic_model_proposal(self, arguments, work):
        """Bind submitted fields to the original Controller model artifact.

        A direct handler invocation cannot impersonate a model decision. A
        ScriptProvider retains SCRIPTED evidence; a native claim needs A1's
        separately reviewed provider receipt, not this boolean.
        """
        rows = [r for r in self.journal.rows if r['kind'] == 'model_end'
                and r.get('work_id') == work['id'] and r.get('revision') == work['revision']]
        if not rows:
            raise ValueError('ORIGINAL_MODEL_PROPOSAL_REQUIRED')
        row = rows[-1]; ref = row['output']; relative = Path(ref['ref']); path = self.journal.root/relative
        if (relative.is_absolute() or len(relative.parts) != 2 or relative.parts[0] != 'model_outputs'
                or '..' in relative.parts or any(p.is_symlink() for p in (path, *path.parents))):
            raise ValueError('MODEL_PROPOSAL_ARTIFACT_PATH')
        raw = path.read_bytes()
        if len(raw) > 65536 or hashlib.sha256(raw).hexdigest() != ref['sha256']:
            raise ValueError('MODEL_PROPOSAL_ARTIFACT_HASH_OR_SIZE')
        decision = json.loads(raw)
        if type(decision) is str:
            decision = _json_object(decision)
        if (type(decision) is not dict or decision.get('kind') != 'read'
                or decision.get('arguments') != arguments):
            raise ValueError('CANDIDATE_NOT_ORIGINAL_MODEL_PROPOSAL')
        dispatches = [r for r in self.journal.rows if r['kind'] == 'tool_dispatch'
            and r.get('work_id') == work['id'] and r.get('revision') == work['revision']]
        if (not dispatches or dispatches[-1]['seq'] <= row['seq']
                or dispatches[-1].get('tool_ref') != decision.get('tool_ref')
                or dispatches[-1].get('arguments') != arguments):
            raise ValueError('CURRENT_MODEL_PROPOSAL_DISPATCH_REQUIRED')
        return dict(model_end_seq=row['seq'], model_output=copy.deepcopy(ref),
            provider_evidence_sha256=digest(row.get('provider_evidence', {})),
            provider_declares_model_tested=getattr(self.runtime.controller.provider,'model_tested',False) is True,
            native_qualification='A1_PROVIDER_AND_SCOPE_RECEIPT_REQUIRED')

    def propose_candidate_handler(self, ctx, arguments, work):
        with self.runtime.controller.lock:
            scope = self._current_work(ctx, work); self._semantic_ready(ctx)
            if type(arguments) is not dict or set(arguments) != set(CANDIDATE_CONTRACT):
                raise ValueError('EXACT_CANDIDATE_STRING_CONTRACT_REQUIRED')
            previous = self._semantic_observation(ctx, arguments['observation_ref'], work)
            selected = [r for r in previous['result']['messages'] if r['source']['message_ref'] == arguments['message_ref']]
            if len(selected) != 1:
                raise ValueError('MESSAGE_NOT_IN_ACTUAL_OBSERVATION')
            row = selected[0]
            if self.source_view is not None:
                self.source_view.approved_message(ctx, arguments['message_ref'])
            candidate = validate_candidate(arguments, dict(content=row['content']))
            model_proposal = self._semantic_model_proposal(arguments, work)
            candidate['source'] = copy.deepcopy(row['source'])
            current_derivation = dict(work_id=work['id'], revision=work['revision'],
                observation_ref=previous['observation_ref'], call_id=previous['call_id'],
                original_result_sha256=digest(previous['result']),
                proposal=model_proposal)
            candidate['model_derivation'] = copy.deepcopy(current_derivation)
            key = digest([scope, row['source']['message_ref'], row['source']['message_revision'],
                row['source']['content_sha256'], candidate['kind'], candidate['classification'],
                candidate['source_span']['start'], candidate['source_span']['end']])
            candidate['candidate_id'] = key
            old = copy.deepcopy(self.semantic_state['candidates']) if self.semantic_state else {}
            if key in old:
                # Exact duplicate is harmless; altered interpretation needs new
                # source/review instead of silently overwriting a stored claim.
                previous_value = copy.deepcopy(old[key]); proposed_value = copy.deepcopy(candidate)
                for value in (previous_value, proposed_value):
                    value.pop('model_derivation')
                    # A later unrelated message increments aggregate shard
                    # version without changing this exact message/revision/hash.
                    value['source'].pop('source_version')
                if previous_value != proposed_value:
                    raise ValueError('CANDIDATE_ALREADY_EXISTS_DIFFERENT_PAYLOAD')
                status = 'UNCHANGED'; candidate = old[key]
            else:
                if len(old) >= MAX_CANDIDATES:
                    raise ValueError('SEMANTIC_CANDIDATE_BOUND_128')
                old[key] = candidate; self._semantic_publish(ctx, old); status = 'PROPOSED'
            return dict(status='FOUND', candidate_status=status, schema=SCHEMA,
                candidate=copy.deepcopy(candidate),
                current_reconfirmation=copy.deepcopy(current_derivation),
                checkpoint=copy.deepcopy(self.semantic_checkpoint),
                _dependencies=[copy.deepcopy(candidate['source'])],
                formal_task_state='NOT_APPLIED', permission_effect='NONE')

    def current_summary(self, ctx):
        with self.runtime.controller.lock:
            self._semantic_ready(ctx)
            messages, coverage = self._semantic_messages(ctx)
            removed = self._semantic_refresh(ctx, messages)
            candidates = [] if self.semantic_state is None else list(self.semantic_state['candidates'].values())
            for candidate in candidates:
                if not any(r['kind'] == 'tool_result' and r.get('result', {}).get('schema') == SCHEMA
                        and r['result'].get('candidate') == candidate for r in self.journal.rows):
                    raise ValueError('SEMANTIC_CANDIDATE_TOOL_RESULT_UNCONFIRMED')
            return dict(status='FOUND' if candidates else 'NOT_FOUND', schema=SCHEMA,
                coverage=coverage, candidates=copy.deepcopy(candidates),
                summary=[dict(candidate_id=c['candidate_id'], text=c['summary'],
                    classification=c['classification'], source=c['source'], source_span=c['source_span'],
                    epistemic_status=c['epistemic_status'], uncertainty=c['uncertainty']) for c in candidates],
                retracted_candidate_ids=removed, checkpoint=copy.deepcopy(self.semantic_checkpoint),
                _dependencies=[copy.deepcopy(c['source']) for c in candidates],
                formal_task_state='NOT_APPLIED', permission_effect='NONE')

    def summary_handler(self, ctx, arguments, work):
        self._current_work(ctx, work)
        if arguments != {}:
            raise ValueError('SEMANTIC_SUMMARY_NO_ARGUMENTS')
        return self.current_summary(ctx)

    def resume_semantic(self, ctx, checkpoint):
        """Explicit host restart; validate artifact and each original observation."""
        with self.runtime.controller.lock:
            scope = self._semantic_scope(ctx); latest = self._semantic_latest(scope)
            if (type(checkpoint) is not dict or set(checkpoint) != {'ref', 'sha256'}
                    or latest is None or any(checkpoint[k] != latest[k] for k in checkpoint)):
                raise ValueError('CURRENT_EXACT_SEMANTIC_CHECKPOINT_REQUIRED')
            ref = Path(checkpoint['ref']); path = self.journal.root/ref
            if (ref.is_absolute() or '..' in ref.parts or len(ref.parts) != 4
                    or ref.parts[:2] != ('studio_semantic', 'checkpoints') or ref.parts[2] != scope
                    or any(p.is_symlink() for p in (path, *path.parents))):
                raise ValueError('SEMANTIC_CHECKPOINT_PATH')
            raw = path.read_bytes()
            if len(raw) > MAX_CHECKPOINT_BYTES or hashlib.sha256(raw).hexdigest() != checkpoint['sha256']:
                raise ValueError('SEMANTIC_CHECKPOINT_HASH_OR_SIZE')
            state = json.loads(raw)
            if (state.get('schema') != CHECKPOINT_SCHEMA or state.get('scope_sha256') != scope
                    or state.get('rules_sha256') != self.semantic_rules_sha
                    or state.get('generation') != latest['generation'] or type(state.get('candidates')) is not dict
                    or len(state['candidates']) > MAX_CANDIDATES):
                raise ValueError('SEMANTIC_CHECKPOINT_IDENTITY')
            # The immutable original tool_result must attest each complete
            # candidate, not just a caller-rehashed checkpoint dictionary.
            for key, candidate in state['candidates'].items():
                issued = [r for r in self.journal.rows if r['kind'] == 'tool_result'
                    and r.get('result', {}).get('schema') == SCHEMA
                    and r['result'].get('candidate') == candidate]
                if candidate.get('candidate_id') != key or not issued:
                    raise ValueError('SEMANTIC_CHECKPOINT_CANDIDATE_NOT_ISSUED')
            self.semantic_state = state; self.semantic_checkpoint = copy.deepcopy(checkpoint)
            # Source edits/deletions are retracted before any display.
            return self.current_summary(ctx)

    def _verified_work_candidates(self, ctx, work):
        self._current_work(ctx, work); self._semantic_ready(ctx)
        c = self.runtime.controller; executor = c.executor
        for ob in work.get('observations', []):
            if ob.get('output_type') == 'StudioSemanticCandidate' and ob.get('work_id') != work['id']:
                raise ValueError('ACTUAL_CURRENT_CANDIDATE_OBSERVATION_REQUIRED')
        current_obs = [o for o in work.get('observations', [])
            if o.get('revision') == work['revision'] and o.get('output_type') == 'StudioSemanticCandidate']
        issued_in_executor = [r for r in executor.results.values()
            if r.get('work_id') == work['id'] and r.get('revision') == work['revision']
            and r.get('output_type') == 'StudioSemanticCandidate']
        if len(current_obs) != len(issued_in_executor):
            raise ValueError('ACTUAL_CURRENT_CANDIDATE_OBSERVATION_REQUIRED')
        verified_ids = []; verified_refs = []
        for ob in current_obs:
            ref = ob.get('observation_ref')
            previous = executor.results.get(ref)
            if (previous is None or previous.get('work_id') != work['id']
                    or previous.get('revision') != work['revision']
                    or previous.get('output_type') != 'StudioSemanticCandidate'
                    or previous.get('result', {}).get('schema') != SCHEMA
                    or previous.get('result', {}).get('status') != 'FOUND'
                    or any(ob.get(k) != previous.get(k) for k in ('call_id','work_id','revision','output_type','result'))):
                raise ValueError('ACTUAL_CURRENT_CANDIDATE_OBSERVATION_REQUIRED')
            call = executor.calls.get(previous['call_id'])
            if (call is None or call.get('work_id') != work['id'] or call.get('revision') != work['revision']
                    or c.directory.handlers.get(call.get('tool_ref')) != 'studio.semantic_candidate'
                    or not any(r['kind'] == 'tool_dispatch' and r.get('call_id') == previous['call_id']
                        and r.get('work_id') == work['id'] and r.get('revision') == work['revision'] for r in self.journal.rows)
                    or not any(r['kind'] == 'tool_result' and r.get('call_id') == previous['call_id']
                        and r.get('observation_ref') == ref and r.get('result') == previous['result'] for r in self.journal.rows)):
                raise ValueError('ORIGINAL_CANDIDATE_TOOL_RESULT_CHAIN_REQUIRED')
            descriptor = c.directory.describe(ctx, call['tool_ref'])
            row = c.directory.registry.record(call['tool_ref'])
            c.directory.registry.authorize(ctx, row, 'invoke')
            if (work['schemas'].get(call['tool_ref']) != descriptor
                    or any(call.get(k) != descriptor[k] for k in ('definition_sha256','schema_sha256','handler_identity'))):
                raise ValueError('CANDIDATE_TOOL_BINDING_CHANGED')
            self.sources.validate_result(ctx, previous['result'])
            if self.source_view is not None:
                self.source_view.validate_result(ctx, previous['result'])
            candidate = previous['result'].get('candidate')
            derivation = candidate.get('model_derivation') if type(candidate) is dict else None
            c_status = previous['result'].get('candidate_status')
            if (type(candidate) is not dict or type(candidate.get('candidate_id')) is not str
                    or self.semantic_state is None
                    or self.semantic_state.get('candidates', {}).get(candidate['candidate_id']) != candidate
                    or type(derivation) is not dict or type(derivation.get('work_id')) is not str
                    or type(derivation.get('revision')) is not int or derivation['revision'] < 1
                    or type(derivation.get('observation_ref')) is not str
                    or type(derivation.get('call_id')) is not str
                    or type(derivation.get('original_result_sha256')) is not str
                    or type(derivation.get('proposal')) is not dict
                    or c_status not in ('PROPOSED', 'UNCHANGED')):
                raise ValueError('ACTUAL_CURRENT_CANDIDATE_OBSERVATION_REQUIRED')
            if c_status == 'PROPOSED':
                active_derivation = derivation
            else:
                active_derivation = previous['result'].get('current_reconfirmation')
                if not any(r['kind'] == 'tool_result' and r.get('work_id') == derivation['work_id']
                        and r.get('revision') == derivation['revision']
                        and r.get('result', {}).get('schema') == SCHEMA
                        and r.get('result', {}).get('candidate_status') == 'PROPOSED'
                        and r.get('result', {}).get('candidate') == candidate for r in self.journal.rows):
                    raise ValueError('ACTUAL_CURRENT_CANDIDATE_OBSERVATION_REQUIRED')
            if (type(active_derivation) is not dict
                    or active_derivation.get('work_id') != work['id']
                    or active_derivation.get('revision') != work['revision']
                    or type(active_derivation.get('observation_ref')) is not str
                    or type(active_derivation.get('call_id')) is not str
                    or type(active_derivation.get('original_result_sha256')) is not str
                    or type(active_derivation.get('proposal')) is not dict):
                raise ValueError('ACTUAL_CURRENT_CANDIDATE_OBSERVATION_REQUIRED')
            src_ob = self._semantic_observation(ctx, active_derivation['observation_ref'], work)
            if (active_derivation['call_id'] != src_ob.get('call_id')
                    or active_derivation['original_result_sha256'] != digest(src_ob['result'])):
                raise ValueError('ACTUAL_CURRENT_CANDIDATE_OBSERVATION_REQUIRED')
            if candidate['candidate_id'] not in verified_ids:
                verified_ids.append(candidate['candidate_id'])
            verified_refs.append(ref)
        return verified_ids, verified_refs

    def archive_plan(self, ctx, *, archive_date, work=None):
        """Labels/content/provenance only; A2 owns approved physical root/write."""
        if type(archive_date) is not str or date.fromisoformat(archive_date).isoformat() != archive_date:
            raise ValueError('HOST_ARCHIVE_DATE_REQUIRED')
        verified_ids = None; verified_refs = []
        if work is not None:
            verified_ids, verified_refs = self._verified_work_candidates(ctx, work)
        value = self.current_summary(ctx); groups = {}
        candidates = value['candidates'] if verified_ids is None else [
            c for c in value['candidates'] if c['candidate_id'] in verified_ids]
        for candidate in candidates:
            org = candidate['organization']
            bucket = '90_待确认' if org['project'] == 'UNKNOWN' else '10_项目归档'
            key = (bucket, org['project'], org['topic'], archive_date)
            groups.setdefault(key, []).append(candidate)
        bundles = []
        for (bucket, project, topic, day), rows in sorted(groups.items()):
            lines = ['# '+topic, '', 'Model-proposed attributed summary; candidate only.', '']
            for c in rows:
                lines += ['- ['+c['classification']+'] '+c['summary'],
                    '  Source: '+c['source']['message_ref']+' @ revision '+str(c['source']['message_revision']),
                    '  Quote: '+c['text'], '  Uncertainty: '+c['uncertainty']]
            bundle = dict(category=bucket, project=project, topic=topic, date=day,
                summary_text='\n'.join(lines)+'\n', candidates=copy.deepcopy(rows),
                source_refs=[copy.deepcopy(c['source']) for c in rows],
                candidate_ids=[c['candidate_id'] for c in rows], checkpoint=value['checkpoint'],
                originals_policy='PRESERVE_SOURCE_NO_MOVE_DELETE_OVERWRITE', permission_effect='NONE')
            bundle['bundle_id'] = digest(bundle); bundles.append(bundle)
        result = dict(status='PLANNED', bundles=bundles, checkpoint=value['checkpoint'],
            _dependencies=[copy.deepcopy(c['source']) for c in candidates] if verified_ids is not None else value['_dependencies'],
            physical_write='A2_ROOT_BOUND_WRITER_REQUIRED')
        if work is not None:
            result['candidate_observation_refs'] = verified_refs
        return result


def bounded_scheduler_tick(scheduler, context, *, limit=8, paused=False):
    """One explicit host tick over existing Scheduler; no timer or dispatch."""
    from xcsoa_runtime.execution.scheduler import Scheduler
    if type(scheduler) is not Scheduler or type(paused) is not bool or type(limit) is not int or not 1 <= limit <= 32:
        raise ValueError('ORIGINAL_BOUNDED_SCHEDULER_REQUIRED')
    if paused:
        return dict(status='PAUSED', due=[], model_calls=0, dispatch='NOT_REQUESTED')
    return dict(status='PREVIEWED', due=scheduler.preview_due(context, limit=limit),
        model_calls=0, dispatch='NOT_REQUESTED')


def _verify_tick_work_checkpoint(journal, reference, work):
    """Read the original issued artifact; never restore, repair or rewrite it."""
    import os
    import stat
    if type(reference) is not dict or set(reference) != {'ref','sha256'}:
        raise ValueError('WORK_CHECKPOINT_REFERENCE')
    relative = Path(reference['ref']); path = journal.root/relative
    if (relative.is_absolute() or '..' in relative.parts or len(relative.parts) != 2
            or relative.parts[0] != 'checkpoints'):
        raise ValueError('WORK_CHECKPOINT_PATH')
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError('WORK_CHECKPOINT_SYMLINK')
    if not any(r['kind'] == 'checkpoint' and r.get('work_id') == work['id']
            and r.get('revision') == work['revision'] and r.get('ref') == reference['ref']
            and r.get('sha256') == reference['sha256'] for r in journal.rows):
        raise ValueError('WORK_CHECKPOINT_NOT_ISSUED')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_CHECKPOINT_BYTES:
            raise ValueError('WORK_CHECKPOINT_TYPE_OR_SIZE')
        raw = stream.read(MAX_CHECKPOINT_BYTES+1)
    if len(raw) > MAX_CHECKPOINT_BYTES or hashlib.sha256(raw).hexdigest() != reference['sha256']:
        raise ValueError('WORK_CHECKPOINT_HASH_OR_SIZE')
    saved = json.loads(raw)
    if (type(saved) is not dict or saved.get('id') != work['id']
            or saved.get('revision') != work['revision'] or saved.get('state') != 'DONE'
            or saved.get('authenticated_scope') != work.get('authenticated_scope')):
        raise ValueError('WORK_CHECKPOINT_IDENTITY')


def tick_information_task(scheduler, projection, context, *, envelope):
    """One explicit SYNTHETIC/ScriptProvider due-task dispatch, never a daemon.

    Original Outbox state remains a delivery fact; this adapter does not claim,
    send or mark it delivered. Original Journal owns local execution idempotency.
    Any started-but-unconfirmed execution is fenced, including across restart.
    Native/real SDK execution is deliberately outside this bounded adapter.
    """
    from xcsoa_runtime.execution.scheduler import Scheduler
    from xcsoa_runtime.execution.outbox import OutboxOwner
    from xcsoa_runtime.execution.outbox import Intent
    from xcsoa_runtime.model_provider.provider import ScriptProvider
    if (type(scheduler) is not Scheduler or type(scheduler.outbox) is not OutboxOwner
            or type(projection) is not SemanticIntelligenceProjection):
        raise ValueError('ORIGINAL_SCHEDULER_OUTBOX_PROJECTION_REQUIRED')
    runtime = projection.runtime; controller = runtime.controller; sources = runtime.sources
    if type(controller.provider) is not ScriptProvider or not sources.synthetic_sources_only:
        raise ValueError('SCRIPTED_SYNTHETIC_TICK_ONLY_NATIVE_NOT_AUTHORIZED')
    with controller.lock:
        scope = projection._semantic_ready(context)
        due = scheduler.preview_due(context, limit=1)
        if not due:
            return dict(status='NOT_DUE', dispatched=False, external_send='NOT_ASSEMBLED')
        row = due[0]
        data = _json_object(row['intent_json']); data['source_bindings'] = tuple(data['source_bindings'])
        intent = Intent(**data).checked()
        if (intent.operation != 'OWNER_REPORT' or intent.audience_ref != context.audience_ref
                or intent.purpose != context.purpose or len(intent.source_bindings) != 1
                or row['idempotency_key'] != intent.key or row['payload_hash'] != intent.payload_hash):
            raise ValueError('EXACT_INFORMATION_TASK_INTENT_REQUIRED')
        anchor = intent.source_bindings[0]
        if (set(anchor) != {'source_ref','message_ref','source_version','message_revision','content_sha256'}
                or anchor['source_ref'] != 'chat-current' or intent.payload_ref != anchor['message_ref']
                or intent.payload_hash != anchor['content_sha256']):
            raise ValueError('EXACT_INFORMATION_TASK_SOURCE_REQUIRED')
        sources.validate_dependencies(context, [anchor])
        task = (projection.source_view.approved_message(context, anchor['message_ref'])
            if projection.source_view is not None else sources.read_message(context, 'chat-current', anchor['message_ref']))
        if task is None or any(task.get(k) != anchor[k] for k in ('message_ref','message_revision','content_sha256')):
            raise ValueError('INFORMATION_TASK_SOURCE_CHANGED')
        body = _json_object(task['content'])
        if (set(body) != {'schema','prompt'} or body['schema'] != 'STUDIO_INFORMATION_TICK_V1'
                or type(body['prompt']) is not str or not 1 <= len(body['prompt']) <= 4096
                or body['prompt'].strip() in ('稍等','⏳','发完了','继续','停止','取消')):
            raise ValueError('SOURCE_BOUND_INFORMATION_TASK_PROMPT_REQUIRED')
        tick_id = digest([scope, row['outbox_id'], row['input_hash']])
        started = [r for r in projection.journal.rows if r['kind'] == 'studio_information_tick_started'
            and r.get('tick_id') == tick_id]
        if started:
            outcomes = [r for r in projection.journal.rows if r['kind'] == 'studio_information_tick_outcome'
                and r.get('tick_id') == tick_id]
            if len(outcomes) != 1 or outcomes[0]['status'] != 'COMPLETED':
                return dict(status='HOLD_UNKNOWN_NO_RETRY', tick_id=tick_id, dispatched=False,
                            automatic_retry=False, external_send='NOT_ASSEMBLED')
            previous = outcomes[0]; work = controller.works.get(previous['work_id'])
            if work is None or work['revision'] != previous['revision'] or work['state'] != 'DONE':
                return dict(status='HOLD_WORK_REVISION_CHANGED', tick_id=tick_id, dispatched=False,
                            automatic_retry=False, external_send='NOT_ASSEMBLED')
            try:
                _verify_tick_work_checkpoint(projection.journal, previous['work_checkpoint'], work)
            except (OSError, ValueError, TypeError, KeyError) as exc:
                reason = ('MISSING' if isinstance(exc, FileNotFoundError) else
                          str(exc) if type(exc) is ValueError and str(exc).startswith('WORK_CHECKPOINT_')
                          else 'UNREADABLE_OR_INVALID_ARTIFACT')
                return dict(status='HOLD_WORK_CHECKPOINT_INVALID', reason=reason,
                    tick_id=tick_id, dispatched=False, automatic_retry=False, external_send='NOT_ASSEMBLED')
            current = projection.current_summary(context)
            if current['checkpoint'] != previous['semantic_checkpoint']:
                return dict(status='HOLD_CHECKPOINT_CHANGED', tick_id=tick_id, dispatched=False,
                            automatic_retry=False, external_send='NOT_ASSEMBLED')
            return dict(status='VERIFIED_EXISTING', tick_id=tick_id, dispatched=False,
                work_id=work['id'], revision=work['revision'], work_checkpoint=previous['work_checkpoint'],
                semantic_checkpoint=current['checkpoint'], automatic_retry=False, external_send='NOT_ASSEMBLED')
        if any(w['state'] not in ('DONE','STOPPED','FAILED') for w in controller.works.values()):
            return dict(status='HOLD_RUNTIME_BUSY', dispatched=False, external_send='NOT_ASSEMBLED')
        admitted = runtime.authority.begin(envelope, runtime.adapter)
        sources.require(admitted, 'READ'); sources.require(admitted, 'INGEST')
        if (admitted.purpose != context.purpose or envelope.message.content_text != body['prompt']
                or envelope.message.raw_content_type != 'text'):
            raise ValueError('AUTHENTICATED_SOURCE_PROMPT_ENVELOPE_REQUIRED')
        projection.journal.event('studio_information_tick_started', tick_id=tick_id,
            outbox_id=row['outbox_id'], intent_key=intent.key, source=copy.deepcopy(anchor),
            scope_sha256=scope, automatic_retry=False)
        work_id = None; revision = None
        try:
            ingress = runtime.submit(envelope)
            if ingress['status'] != 'HANDLED':
                raise ValueError('TICK_INGRESS_NOT_CONFIRMED')
            work_id = ingress['work_id']; revision = ingress['input_revision']
        except Exception as exc:
            projection.journal.event('studio_information_tick_outcome', tick_id=tick_id,
                status='HOLD_UNKNOWN_NO_RETRY', work_id=work_id, revision=revision,
                error_class=type(exc).__name__, automatic_retry=False)
            return dict(status='HOLD_UNKNOWN_NO_RETRY', tick_id=tick_id, dispatched=False,
                        automatic_retry=False, external_send='NOT_ASSEMBLED')
    # Do not hold the host lock across the Controller's own model loop: original
    # cancellation, new input/Revision and source checks must remain effective.
    try:
        with controller.lock:
            work = controller.works[work_id]
            if work['revision'] != revision or controller.focus != work_id:
                raise ValueError('TICK_WORK_REVISION_CHANGED')
            sources.validate_dependencies(runtime.current_context(work_id), [anchor])
        controller.drive(work_id)
        with controller.lock:
            work = controller.works[work_id]; current_ctx = runtime.current_context(work_id)
            sources.validate_dependencies(current_ctx, [anchor])
            if (work['revision'] != revision or controller.focus != work_id or work['state'] != 'DONE'
                    or controller.tokens[work_id].is_set() or work.get('input_pending')):
                raise ValueError('TICK_RESULT_NOT_CURRENT_AND_COMPLETE')
            current_row = scheduler.outbox.inspect(current_ctx, row['outbox_id'])
            if current_row is None or any(current_row[k] != row[k] for k in ('version','state','input_hash')):
                raise ValueError('DUE_INTENT_CHANGED_DURING_EXECUTION')
            summary = projection.current_summary(current_ctx)
            if not summary['candidates'] or summary['checkpoint'] is None:
                raise ValueError('SEMANTIC_RESULT_NOT_CHECKPOINTED')
            checkpoint = projection.journal.checkpoint(work)
            projection.journal.event('studio_information_tick_outcome', tick_id=tick_id,
                status='COMPLETED', work_id=work_id, revision=revision,
                work_checkpoint=checkpoint, semantic_checkpoint=summary['checkpoint'], automatic_retry=False)
            return dict(status='COMPLETED', tick_id=tick_id, dispatched=True, work_id=work_id,
                revision=revision, work_checkpoint=checkpoint, semantic_checkpoint=summary['checkpoint'],
                model_calls=work['model_calls'], automatic_retry=False, external_send='NOT_ASSEMBLED')
    except Exception as exc:
        with controller.lock:
            projection.journal.event('studio_information_tick_outcome', tick_id=tick_id,
                status='HOLD_UNKNOWN_NO_RETRY', work_id=work_id, revision=revision,
                error_class=type(exc).__name__, automatic_retry=False)
        return dict(status='HOLD_UNKNOWN_NO_RETRY', tick_id=tick_id, dispatched=True,
            work_id=work_id, revision=revision, automatic_retry=False, external_send='NOT_ASSEMBLED')
