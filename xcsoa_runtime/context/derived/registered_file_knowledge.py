"""Version-pinned, owner-approved file projections in the original M03 retrieval domain."""
import json
import re

from xcsoa_runtime.context.derived.retrieval_lexical import LEXICAL_PROFILE_ID
from xcsoa_runtime.context.derived.retrieval_store import MAX_CHUNKS_PER_EVENT
from xcsoa_runtime.workspace.storage import digest


PIPELINE = dict(extractor_profile_id='native-utf8-lines-v1',
                chunker_profile_id='markdown-section-paragraph-fence-v1',
                chunk_budget_tokenizer_id='unicode-codepoints-4096',
                lexical_profile_id=LEXICAL_PROFILE_ID)
DOMAIN_REF = 'registered-knowledge-edition'
MAX_CHARS = 4096
MAX_DOCUMENT_BYTES = 2 * 1024 * 1024


def file_chunks(raw, media_type):
    """Original UTF-8 runs with native one-based inclusive lines; keep code fences together."""
    if media_type not in ('text/markdown', 'text/plain', 'text/x-python'):
        raise ValueError('FILE_FORMAT_UNSUPPORTED')
    if len(raw) > MAX_DOCUMENT_BYTES:
        raise ValueError('FILE_STRUCTURE_LIMIT')
    lines = raw.decode('utf-8-sig').splitlines(keepends=True)
    chunks = []
    headings = []
    start = None
    fence = None
    kind = 'CODE' if media_type == 'text/x-python' else 'BODY'

    def emit(end):
        nonlocal start
        if start is None:
            return
        text = ''.join(lines[start:end])
        if len(text) > MAX_CHARS or len(chunks) >= MAX_CHUNKS_PER_EVENT:
            raise ValueError('FILE_STRUCTURE_LIMIT')
        locator = dict(line_start=start + 1, line_end=end, headings=[name for _, name in headings])
        chunks.append(dict(chunk_kind=kind, chunk_text=text, body_evidence_state='CONTENT_AVAILABLE',
                           span_coordinate_system='STRUCTURED_LOCATOR', span_locator_json=locator))
        start = None

    for i, line in enumerate(lines):
        stripped = line.rstrip('\r\n')
        if fence:
            if re.fullmatch(r' {0,3}' + re.escape(fence[0]) + '{' + str(len(fence)) + r',}\s*', stripped):
                emit(i + 1)
                fence, kind = None, 'BODY'
            continue
        if media_type == 'text/markdown':
            heading = re.match(r'^ {0,3}(#{1,6})\s+(\S.*)', stripped)
            opening = re.match(r'^ {0,3}(`{3,}|~{3,})', stripped)
            if heading:
                emit(i)
                depth = len(heading[1])
                headings[:] = [(d, h) for d, h in headings if d < depth]
                headings.append((depth, heading[2]))
                start = i
                emit(i + 1)
                continue
            if opening:
                emit(i)
                start, kind, fence = i, 'CODE', opening[1]
                continue
        if not stripped.strip():
            emit(i)
        elif start is None:
            start = i
    emit(len(lines))
    return chunks


def _identity(row):
    return dict(artifact_id=row['artifact_id'], version=row['version'], sha256=row['sha256'])


class RegisteredFileKnowledge:
    """The grant selects exact eligible editions; the shared reader authorizes every disclosure."""

    scan_budget = 64

    def __init__(self, sources, reader, approvals, current_store, now_ms, *, owner_member_id):
        self.sources, self.reader, self.approvals = sources, reader, approvals
        self.current_store, self.now_ms = current_store, now_ms
        self.owner_member_id = owner_member_id

    def current(self, ctx, asset_id, approvals):
        if asset_id not in approvals:
            return None
        try:
            rows = self.reader.resolve_current_artifact(ctx, asset_id)
        except PermissionError:
            return None
        if len(rows) != 1:
            return None
        row = rows[0]
        if row['state'] != 'CURRENT' or row['sha256'] not in approvals[asset_id]:
            return None
        return row

    def revalidate(self, ctx, anchor):
        self.sources.require(ctx, 'READ')
        row = self.current(ctx, anchor['artifact_id'], self.approvals())
        if (anchor['owner_member_id'] != self.owner_member_id or row is None
                or any(row[k] != anchor[k] for k in ('version', 'sha256'))):
            raise PermissionError('KNOWLEDGE_EDITION_UNAVAILABLE')
        return True

    def _project(self, ctx, store, row):
        identity = dict(_identity(row), owner_member_id=self.owner_member_id)
        source = 'efile-' + digest([self.owner_member_id, row['artifact_id']])
        generation = 'file-gen-' + digest([source, identity, PIPELINE])
        active = store.connection.execute('SELECT chunk_generation_id,publication_revision '
            'FROM active_projection WHERE channel_key=?', (source,)).fetchone()
        if active and active[0] == generation:
            return source, generation
        raw = self.reader.read_artifact_version(ctx, row['artifact_id'], row['version'], row['sha256'])
        chunks = file_chunks(raw, row['media_type'])
        if not chunks:
            raise ValueError('FILE_HAS_NO_NATIVE_TEXT')
        revision = str(row['version'])
        mapping = dict(source_ref=row['artifact_id'], source_version=row['version'], sha256=row['sha256'],
                       owner_member_id=self.owner_member_id,
                       provenance=json.loads(row['provenance_json']))
        projection = dict(source_ref=source, source_revision=revision, source_type='E_FILE',
                          source_receipt_ref=row['sha256'], source_content_hash=row['sha256'],
                          visibility_ref=store.domain.m03_binding_ref,
                          visibility_revision=store.domain.m03_binding_revision,
                          metadata_projection_hash=digest(mapping), source_mapping=mapping)
        now = self.now_ms()
        state = store.create_chunk_generation(generation, pipeline_manifest=PIPELINE, now_ms=now)
        self.revalidate(ctx, identity)
        head = store.connection.execute('SELECT local_cas_revision,source_revision FROM source_head '
                                        'WHERE source_ref=?', (source,)).fetchone()
        if head and int(head[1]) > row['version']:
            raise PermissionError('KNOWLEDGE_EDITION_SUPERSEDED')
        if not head or head[1] != revision:
            cas = store.observe_source(projection, state='VISIBLE', expected_local_revision=head[0] if head else 0,
                                       observed_at_ms=now)['local_cas_revision']
        else:
            cas = head[0]
        if state['generation_state'] != 'READY':
            store.apply_chunks(owner_event_ref=generation, projection_profile_id=PIPELINE['chunker_profile_id'],
                               source_ref=source, source_revision=revision, generation_id=generation,
                               chunks=chunks, extraction_status='COMPLETE', coverage=dict(native_lines=True),
                               expected_local_revision=cas, now_ms=now)
            receipt = store.validate_generation(generation)['receipt']
        else:
            receipt = generation
        self.revalidate(ctx, identity)
        store.activate(chunk_generation_id=generation, activation_receipt_ref=receipt, now_ms=now,
                       channel_key=source, expected_publication_revision=active[1] if active else 0)
        return source, generation

    def search(self, ctx, arguments, work):
        self.sources.require(ctx, 'READ')
        approvals = self.approvals()
        hits = []
        gaps = False
        store = self.current_store()
        with store.measured_search(64):
            for asset_id in approvals:
                row = self.current(ctx, asset_id, approvals)
                if row is None:
                    continue
                try:
                    source, generation = self._project(ctx, store, row)
                except (UnicodeError, ValueError) as exc:
                    if isinstance(exc, UnicodeError) or str(exc) in (
                            'FILE_STRUCTURE_LIMIT','FILE_FORMAT_UNSUPPORTED','FILE_HAS_NO_NATIVE_TEXT'):
                        gaps = True
                        continue
                    raise
                result = store.search_fts(arguments['query'], allowed_sources=((source, str(row['version'])),),
                                          channel_key=source, now_ms=self.now_ms(), limit=4, scan_budget=64)
                gaps |= result['status'] == 'INCOMPLETE' or result['truncated']
                if not result['rows']:
                    continue
                # FTS is a locator. Disclose text from the exact current original bytes.
                raw = self.reader.read_artifact_version(ctx, asset_id, row['version'], row['sha256'])
                lines = raw.decode('utf-8-sig').splitlines(keepends=True)
                for candidate in result['rows']:
                    record = store.connection.execute('SELECT c.span_locator_json,p.source_mapping_json '
                        'FROM chunk c JOIN source_projection p USING(source_ref,source_revision) '
                        'WHERE c.chunk_generation_id=? AND c.chunk_id=?', (generation, candidate['chunk_id'])).fetchone()
                    locator, mapping = (json.loads(value) for value in record)
                    if (mapping['source_ref'], mapping['source_version'], mapping['sha256']) != (
                            asset_id, row['version'], row['sha256']):
                        raise ValueError('FILE_MAPPING_STALE')
                    text = ''.join(lines[locator['line_start']-1:locator['line_end']])
                    if text != candidate['chunk_text']:
                        raise ValueError('NATIVE_SPAN_CHANGED')
                    item = dict(source_ref=asset_id, source_version=row['version'], sha256=row['sha256'],
                                chunk_generation=generation, kind=candidate['chunk_kind'],
                                locator=locator, text=text)
                    hits.append((candidate['lexical_score'], item))
        hits.sort(key=lambda entry: (-entry[0], entry[1]['source_ref'], entry[1]['locator']['line_start']))
        items = [item for _, item in hits[:4]]
        anchors = {item['source_ref']: dict(source_ref=DOMAIN_REF, artifact_id=item['source_ref'],
                        owner_member_id=self.owner_member_id, version=item['source_version'], sha256=item['sha256']) for item in items}
        for anchor in anchors.values():
            self.revalidate(ctx, anchor)
        deps = list(anchors.values()) or [dict(source_ref=row['source_ref'], version=row['version'], field='metadata')
                                          for row in self.sources.scope_view(ctx)]
        return dict(status='PARTIAL' if gaps or len(hits) > 4 else 'FOUND' if items else 'NO_MATCH',
                    passages=items, _dependencies=deps)

    def authorize(self, ctx, phase):
        self.sources.require(ctx, 'READ')
        return True

    @staticmethod
    def validate_result(ctx, arguments, work, payload, output_type):
        status = payload['status']
        if status == 'PERMISSION_DENIED':
            return dict(domain_outcome=status, dependency_eligible=False)
        if (output_type != 'KnowledgePassages' or status not in ('FOUND','PARTIAL','NO_MATCH')
                or type(payload.get('passages')) is not list or len(payload['passages']) > 4):
            raise ValueError('FILE_PASSAGES_RESULT_INVALID')
        for item in payload['passages']:
            if (not item['text'] or type(item['source_version']) is not int or item['source_version'] < 1
                    or not any(dep.get('artifact_id') == item['source_ref'] and
                               dep['version'] == item['source_version'] and dep['sha256'] == item['sha256']
                               for dep in payload['_dependencies'])):
                raise ValueError('FILE_PASSAGE_WITHOUT_EDITION')
        _record_knowledge_wall_if_live(work, arguments, payload)
        return dict(domain_outcome=status, dependency_eligible=bool(payload['passages']))

    def register(self, registry):
        self.sources.bind_result_domain(DOMAIN_REF, self.revalidate)
        registry.register_read(tool_key='knowledge.search', tool_ref='search-file-knowledge',
            description='按原文关键词检索获准知识资料、代码或技术文档，返回精确版次与原生行段。Search approved knowledge passages.',
            argument_contract={'query':'str'}, input_type='KnowledgeQuery', output_type='KnowledgePassages',
            handler=self.search, authorize=self.authorize, descriptor_version='v3',
            result_contract=dict(contract_id='runtime.result.KnowledgePassages',version=1,output_type='KnowledgePassages'),
            result_validator=self.validate_result, dependencies=(self.sources.require, self.sources.validate_dependencies))


def _record_knowledge_wall_if_live(work, arguments, payload):
    if not isinstance(work, dict):
        return
    from xcsoa_runtime.workspace.progressive_recall_state_machine import record_knowledge_lane_outcome
    query = str((arguments or {}).get('query') or '')
    record_knowledge_lane_outcome(work, query, hit_count=len(payload.get('passages') or ()))


def approved_editions(grant_ref):
    from business_a.studioassets_host import GrantHold, load_owner_grant
    try:
        grant = load_owner_grant(grant_ref['path'])
    except (GrantHold, OSError) as exc:
        raise PermissionError('KNOWLEDGE_GRANT_UNAVAILABLE') from exc
    if grant.grant_sha256 != grant_ref['sha256']:
        raise PermissionError('KNOWLEDGE_GRANT_CHANGED')
    approvals = {}
    for asset_id, sha, allowed in grant.knowledge_editions:
        if allowed:
            approvals.setdefault(asset_id, set()).add(sha)
    return approvals
