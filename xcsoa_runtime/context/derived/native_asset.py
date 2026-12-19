"""Reader for reviewed, edition-bound native-object packages. No implicit ingestion."""
from dataclasses import dataclass
from hashlib import sha256
from io import BytesIO
import json
from zipfile import ZipFile, BadZipFile

from .retrieval_mapping import _canonical


@dataclass(frozen=True)
class NativeCandidate:
    manifest: dict
    objects: tuple

    def locate(self, locator, *, native_sha256):
        if native_sha256 != self.manifest['native_sha256']:
            raise ValueError('NATIVE_EDITION_MISMATCH')
        if not isinstance(locator, dict) or not locator:
            raise ValueError('STRUCTURED_LOCATOR_REQUIRED')
        key = _canonical(locator)
        for row in self.objects:
            if _canonical(row['locator']) == key:
                return row
        raise KeyError('NATIVE_LOCATOR_NOT_FOUND')


def read_candidate(package_bytes, *, native_sha256=None, locator=None, max_bytes=32 * 1024 * 1024, max_objects=16384):
    """Unpack bounded declarative records from host-authorized package bytes."""
    if type(package_bytes) is not bytes or not 0 < len(package_bytes) <= max(max_bytes,128 << 20):
        raise ValueError('CANDIDATE_SIZE_LIMIT')
    try:
        from .native_asset_batch import read_variant, select_inner
        descriptor = None
        with ZipFile(BytesIO(package_bytes)) as envelope:
            if 'CONTENTS.json' in envelope.namelist():
                package_bytes, descriptor = select_inner(envelope, native_sha256, max_bytes)
        with ZipFile(BytesIO(package_bytes)) as archive:
            names = archive.namelist()
            if len(names) != len(set(names)):
                raise ValueError('CANDIDATE_MEMBER_AMBIGUOUS')
            manifest_name = 'scope.json' if 'scope.json' in names else 'manifest.json'
            manifest_size = archive.getinfo(manifest_name).file_size
            if manifest_size > max_bytes:
                raise ValueError('CANDIDATE_SIZE_OR_MEMBER_LIMIT')
            manifest = json.loads(archive.read(manifest_name))
            if type(manifest) is not dict:
                raise ValueError('CANDIDATE_MANIFEST_REQUIRED')
            target = None
            if locator is not None:
                if type(locator) is not dict or not locator or native_sha256 is None:
                    raise ValueError('EXACT_NATIVE_LOCATION_REQUIRED')
                generation = manifest.get('generation')
                if (generation == 'r021.pdf.blocks.v1' and 'page' in locator
                        or generation == 'r021.stem.1' and 'member' in locator):
                    target = locator
                    if len(package_bytes) > max_bytes:
                        raise ValueError('CANDIDATE_SIZE_OR_MEMBER_LIMIT')
            if target is None and sum(i.file_size for i in archive.infolist()) > max_bytes:
                raise ValueError('CANDIDATE_SIZE_OR_MEMBER_LIMIT')
            if 'generation' in manifest:
                return read_variant(archive, manifest, descriptor=descriptor, native_sha256=native_sha256,
                                    max_objects=max_objects, target=target, member_budget=max_bytes-manifest_size)
            if sorted(names) != ['manifest.json', 'objects.jsonl'] or descriptor is not None:
                raise ValueError('CANDIDATE_MEMBERS_INVALID')
            if native_sha256 is not None and manifest.get('native_sha256') != native_sha256:
                raise ValueError('NATIVE_EDITION_MISMATCH')
            raw = archive.read('objects.jsonl')
    except (BadZipFile, UnicodeError, RuntimeError) as exc:
        raise ValueError('CANDIDATE_UNREADABLE') from exc
    if not isinstance(manifest, dict) or not all(
            isinstance(manifest.get(k), str) and manifest[k]
            for k in ('source_ref','native_sha256','parse_generation','license','kind','objects_sha256')):
        raise ValueError('CANDIDATE_PROVENANCE_REQUIRED')
    if len(manifest['native_sha256']) != 64 or any(c not in '0123456789abcdef'
                                                 for c in manifest['native_sha256']):
        raise ValueError('NATIVE_EDITION_REQUIRED')
    count = manifest.get('object_count')
    if type(count) is not int or not 1 <= count <= max_objects or count != raw.count(b'\n') + int(bool(raw) and not raw.endswith(b'\n')):
        raise ValueError('CANDIDATE_OBJECT_COUNT')
    if sha256(raw).hexdigest() != manifest['objects_sha256']:
        raise ValueError('CANDIDATE_OBJECT_BYTES_CHANGED')
    objects, locators = [], set()
    for line in BytesIO(raw):
        row = json.loads(line)
        if (not isinstance(row, dict) or row.get('source_ref') != manifest['source_ref']
                or row.get('version') != manifest['native_sha256']
                or row.get('parse_generation') != manifest['parse_generation']
                or row.get('kind') != manifest['kind']
                or not isinstance(row.get('locator'), dict) or not row['locator']
                or not isinstance(row.get('payload'), dict)):
            raise ValueError('NATIVE_OBJECT_BINDING_REQUIRED')
        key = _canonical(row['locator'])
        if key in locators:
            raise ValueError('NATIVE_LOCATOR_AMBIGUOUS')
        locators.add(key)
        objects.append(row)
    return NativeCandidate(manifest, tuple(objects))


def file_anchor(namespace, ctx, binding):
    from xcsoa_runtime.workspace.storage import digest
    source_ref = 'l1file-' + digest([list(namespace), ctx.conversation_ref, binding.artifact_id])
    revision = 'filerev-' + digest([binding.version, binding.sha256])
    return source_ref, revision


def file_chunks(candidate, policy=None):
    """One native object per searchable chunk. Payload fields retain units and relations."""
    from .native_asset_batch import permanent_projection
    m = candidate.manifest
    for row in candidate.objects:
        projection = permanent_projection(m, row, policy)
        if projection == 'EXCLUDE':
            continue
        metadata = projection == 'LOCATOR'
        fields = {'kind':row['kind'], 'locator':row['locator']}
        if not metadata:
            fields['value'] = row['payload']
        yield dict(chunk_kind='TITLE_METADATA' if metadata else 'BODY',
                   chunk_text=_canonical(fields), title=m['source_ref'] if metadata else m.get('title',m['source_ref']),
                   body_evidence_state='METADATA_ONLY' if metadata else 'EXTRACTED_UNREVIEWED',
                   span_coordinate_system='STRUCTURED_LOCATOR',
                   span_locator_json={'kind':row['kind'],'locator':row['locator'],
                                      'source_ref':row['source_ref'],'version':row['version'],
                                      'parse_generation':row['parse_generation']})


def _namespace(index, ctx):
    from xcsoa_runtime.evidence.l1.l1_chat_shards import ShardNamespace
    if ShardNamespace.from_context(ctx).key != index.namespace:
        raise PermissionError('FILE_INDEX_NAMESPACE_MISMATCH')


def index_file(index, ctx, package_bytes, *, reader, artifact_id, artifact_version, authorize_ingest, now_ms,
               cache_work=None, cache_owner=None, source_profiles=None):
    """Host-only COMMIT seam. The grant binds both reviewed package bytes and CURRENT source."""
    from contextlib import contextmanager
    from copy import deepcopy
    from uuid import uuid4
    from .retrieval_f0 import PIPELINE
    from .retrieval_store import RetrievalUnavailable
    from xcsoa_runtime.workspace.storage import digest

    _namespace(index, ctx)
    metadata = reader.current_metadata(ctx, artifact_id)
    candidate = read_candidate(package_bytes, native_sha256=metadata.sha256, max_objects=index.copy_budget)
    manifest = candidate.manifest
    if manifest.get('ingestion_authorized') is not True:
        raise PermissionError('FORMAL_INGESTION_NOT_AUTHORIZED')
    package_hash = sha256(package_bytes).hexdigest()
    selection = reader.select(ctx, artifact_id, expected_version=artifact_version,
                              cache_work=cache_work, cache_owner=cache_owner)
    binding = selection.binding
    if binding.sha256 != manifest['native_sha256']:
        raise ValueError('NATIVE_EDITION_MISMATCH')

    def grant():
        if reader.current_metadata(ctx, artifact_id) != binding:
            raise ValueError('NATIVE_ARTIFACT_CHANGED')
        receipt = authorize_ingest(ctx, binding, dict(manifest), package_hash)
        if type(receipt) is not str or not receipt.strip():
            raise PermissionError('EXACT_HOST_INGESTION_GRANT_REQUIRED')
        return receipt

    receipt = grant()

    def current_policy():
        return (source_profiles or {}).get(binding.sha256)

    policy = deepcopy(current_policy())
    if manifest.get('generation'):
        if type(policy) is not dict:
            raise PermissionError('HOST_SOURCE_PROJECTION_REQUIRED')
        if policy.get('source_ref') != manifest['source_ref']:
            raise PermissionError('REVIEWED_SOURCE_REF_REQUIRED')
    policy_hash = digest(policy) if policy is not None else None

    def grant_is_current():
        live = current_policy()
        return grant() == receipt and (digest(live) if live is not None else None) == policy_hash

    @contextmanager
    def fence():
        if not grant_is_current():
            raise PermissionError('HOST_INGESTION_GRANT_CHANGED')
        yield

    store = index.store
    db = store.connection
    source_ref, revision = file_anchor(index.namespace, ctx, binding)
    row = db.execute("""SELECT a.chunk_generation_id,i.coverage_json
        FROM active_projection a JOIN source_index_state i USING(chunk_generation_id)
        JOIN source_head h USING(source_ref,source_revision)
        WHERE a.channel_key='text' AND i.source_ref=? AND i.source_revision=?
        AND h.source_state='VISIBLE'""", (source_ref,revision)).fetchone()
    coverage = json.loads(row['coverage_json']) if row else {}
    if (row and coverage.get('package_sha256') == package_hash
            and coverage.get('source_profile_sha256') == policy_hash):
        if not grant_is_current():
            raise PermissionError('HOST_INGESTION_GRANT_CHANGED')
        return dict(status='INDEXED', replay=True, chunk_generation_id=row['chunk_generation_id'],
                    source_ref=source_ref, source_revision=revision, chunks=coverage.get('indexed_objects',len(candidate.objects)))

    chunks = list(file_chunks(candidate, policy))
    if not chunks:
        raise PermissionError('NO_AUTHORIZED_NATIVE_OBJECTS')
    head = store._head(source_ref)
    generation = 'fileg-' + uuid4().hex
    dense = 'filev-' + uuid4().hex if index.backend else None
    if dense:
        store.put_embedding_profile(index.embedding_profile_id, index.embedding_manifest)
    copied = store.fork_current_generation(generation, pipeline_manifest=PIPELINE,
            exclude_sources=(source_ref,), inherit_lexical_profile=True,
            copy_budget=index.copy_budget, now_ms=now_ms, vector_generation_id=dense,
            embedding_profile_id=index.embedding_profile_id if dense else None)
    # Persist reversible artifact identity only. Multiple occurrences remain on the L1
    # owner. No author, message, topic or thread is invented for a cloud source.
    mapping = dict(schema='NATIVE_FILE_MAPPING_V1', artifact_id=binding.artifact_id,
                   artifact_version=binding.version, native_sha256=binding.sha256,
                   namespace=list(index.namespace), scope_ref=ctx.conversation_ref)
    projection = dict(source_ref=source_ref, source_revision=revision, source_type='E_FILE',
                      source_receipt_ref=receipt, source_content_hash=binding.sha256,
                      visibility_ref=ctx.conversation_ref, visibility_revision=receipt,
                      metadata_projection_hash=digest(mapping), source_mapping=mapping)
    observed = store.observe_source(projection, state='VISIBLE',
            expected_local_revision=head['local_cas_revision'] if head else 0, observed_at_ms=now_ms)
    coverage = dict(package_sha256=package_hash, source_profile_sha256=policy_hash, indexed_objects=len(chunks), native_sha256=binding.sha256,
                    parse_generation=manifest['parse_generation'], source_ref=manifest['source_ref'],
                    kind=manifest['kind'], license=manifest['license'], chunker='NATIVE_STRUCTURED_OBJECT',
                    completeness_scope=manifest.get('completeness_scope','returned objects only'))
    store.apply_chunks(owner_event_ref=digest([source_ref,package_hash]),
        projection_profile_id=generation, source_ref=source_ref, source_revision=revision,
        generation_id=generation, chunks=chunks, extraction_status='COMPLETE', coverage=coverage,
        expected_local_revision=observed['local_cas_revision'], now_ms=now_ms)
    if dense:
        store.create_vector_generation(dense, chunk_generation_id=generation, profile_id=index.embedding_profile_id)
        docs = {r['chunk_id']:r['chunk_text'] for r in db.execute(
                'SELECT chunk_id,chunk_text FROM chunk WHERE chunk_generation_id=? AND source_ref=?',
                (generation,source_ref))}
        index._write_document_texts(dense, docs, fence, {})
        total = db.execute('SELECT count(*) FROM chunk WHERE chunk_generation_id=?',(generation,)).fetchone()[0]
        if copied.get('copied_vectors',0) + len(docs) != total:
            dense = None  # Partial vector generations cannot displace the lexical path.

    with fence():
        db.execute('BEGIN IMMEDIATE')
        try:
            if store._head(source_ref)['local_cas_revision'] != observed['local_cas_revision']:
                raise RetrievalUnavailable('FILE_SOURCE_CHANGED_BEFORE_PUBLICATION')
            qualified = store.validate_generation(generation, vector_generation_id=dense)
            publication = store.activate(chunk_generation_id=generation, vector_generation_id=dense,
                    expected_publication_revision=copied['previous_publication_revision'],
                    activation_receipt_ref=qualified['receipt'], now_ms=now_ms)
            if not grant_is_current():
                raise PermissionError('HOST_INGESTION_GRANT_CHANGED')
            db.commit()
        except BaseException:
            db.rollback()
            raise
    return dict(status='INDEXED', replay=False, source_ref=source_ref, source_revision=revision,
                chunk_generation_id=generation, publication_revision=publication['publication_revision'],
                chunks=len(chunks), vector_generation_id=dense)


def search_files(index, ctx, query, *, reader, artifacts, now_ms, limit, scan_budget, source_profile_for=None):
    """Bounded host-scoped candidates. Original bytes still require an exact read."""
    from contextlib import contextmanager
    from .retrieval_hybrid import rrf_scores
    from xcsoa_runtime.workspace.storage import digest
    from .retrieval_store import RetrievalUnavailable

    _namespace(index,ctx)
    if type(artifacts) not in (tuple,list) or len(artifacts) > scan_budget:
        raise ValueError('FILE_CANDIDATE_BUDGET')
    allowed = {}
    for artifact_id, version in artifacts:
        binding = reader.current_metadata(ctx, artifact_id)
        if type(version) is not int or binding.version != version:
            raise ValueError('NATIVE_EDITION_MISMATCH')
        allowed[file_anchor(index.namespace,ctx,binding)] = binding
    @contextmanager
    def fence():
        for binding in allowed.values():
            if reader.current_metadata(ctx, binding.artifact_id) != binding:
                raise ValueError('NATIVE_ARTIFACT_CHANGED')
        yield
    store = index.store
    with store.measured_search(scan_budget) as meter:
        try:
            active = dict(store._active())
        except RetrievalUnavailable as exc:
            if exc.args != ('NO_ACTIVE_PROJECTION',):
                raise
            return dict(status='NOT_INDEXED', rows=(), channels=(), truncated=False, chunk_generation_id=None)
        missing = False
        cuts = []
        for pair, binding in allowed.items():
            state = store.connection.execute(
                'SELECT coverage_json FROM source_index_state WHERE source_ref=? AND source_revision=? AND chunk_generation_id=?',
                (*pair, active['chunk_generation_id'])).fetchone()
            if state is None:
                missing = True
                continue
            coverage = json.loads(state['coverage_json'])
            expected = coverage.get('source_profile_sha256')
            requires_policy = coverage.get('parse_generation') in ('r021.stem.1', 'r021.pdf.blocks.v1', 'r021-hum.1')
            cuts.append((binding.sha256, expected, requires_policy))

        def projection_current():
            for edition, expected, required in cuts:
                live = source_profile_for(edition) if source_profile_for is not None else None
                if live is False or (required and expected is None) or (digest(live) if live is not None else None) != expected:
                    return False
            return True

        withheld = dict(status='REINDEX_REQUIRED', rows=(), channels=(), truncated=False,
                        chunk_generation_id=active['chunk_generation_id'])
        if not projection_current():
            return withheld
        lexical = store.search_fts(query, allowed_sources=tuple(allowed), now_ms=now_ms,
                                   limit=limit, scan_budget=scan_budget, retain_partial=True)
        channels = [('LEXICAL',lexical['rows'])]
        remaining = min(scan_budget, meter.candidate_limit - meter.candidate_rows)
        dense = None
        if remaining > 0 and index.backend and active['vector_generation_id'] and store.permits_dense_query(active, index.embedding_profile_id):
            if not projection_current():
                return withheld
            vector = index.backend.process((query,), 'QUERY', fence)
            dense = store.search_exact_vector(vector, profile_id=index.embedding_profile_id,
                    allowed_sources=tuple(allowed), now_ms=now_ms, limit=limit, scan_budget=remaining)
            channels.append(('DENSE',dense['rows']))
        keys, rows, _ = rrf_scores(channels)
        result = []
        for key in keys[:limit]:
            r = rows[key]
            binding = allowed[r['source_ref'],r['source_revision']]
            loc = store.connection.execute(
                'SELECT span_locator_json FROM chunk WHERE chunk_generation_id=? AND chunk_id=?',
                (active['chunk_generation_id'],r['chunk_id'])).fetchone()
            if loc is None:
                raise RetrievalUnavailable('FILE_CANDIDATE_CUT_CHANGED')
            result.append(dict(artifact_id=binding.artifact_id, artifact_version=binding.version,
                chunk_id=r['chunk_id'], **json.loads(loc[0]), evidence_state='RETRIEVED_CANDIDATE'))
        with fence():
            if dict(store._active()) != active:
                raise RetrievalUnavailable('FILE_CANDIDATE_CUT_CHANGED')
            if not projection_current():
                return withheld
            return dict(status='INCOMPLETE' if missing else lexical['status'], rows=tuple(result), channels=tuple(k for k,_ in channels),
                        truncated=lexical['truncated'] or bool(dense and dense.get('truncated')),
                        chunk_generation_id=active['chunk_generation_id'])


class _NativeFileSearchPort:
    """Bridge the registered document owner's read grant to the scope's live F0 index."""
    def __init__(self, sources, index_for, documents, clock_ms, scan_budget, limit):
        self.sources = sources
        self.index_for = index_for
        self.documents = documents
        self.clock_ms = clock_ms
        self.max_scan_budget = scan_budget
        self.limit = limit

    def authorize(self, ctx, phase):
        return self.documents.authorize(ctx, phase)

    def current_metadata(self, ctx, artifact_id):
        from types import SimpleNamespace
        return SimpleNamespace(**self.documents._metadata(ctx, artifact_id))

    def source_profile_for(self, edition):
        # Known research editions with a withdrawn grant are different from ordinary files.
        known, policy = self.documents._scope(edition)
        return False if known and policy is None else policy

    def search_attachment(self, ctx, requested, arguments, work):
        import json
        meta = self.documents._metadata(ctx, requested)
        if not meta['filename'].lower().endswith('.pdf'):
            raise ValueError('TEMPORARY_SEARCH_REQUIRES_PDF')
        known, policy = self.documents._scope(meta['sha256'])
        pages = (policy or {}).get('whole_text_pages', ())
        start = arguments.get('page', min(pages) if pages else 1)
        scope = dict(artifact_id=requested, edition=meta['sha256'])
        result = self.documents.read(ctx, dict(scope, operation='find_blocks', arguments=json.dumps(dict(
            query=arguments['query'], start=start, page_limit=1 if known or 'page' in arguments else 16))), work)
        hit = result['evidence']['value']
        rows = []
        if hit.get('state') == 'FOUND':
            page = hit['locator']['physical_page']
            for block in hit['blocks']:
                rows.append(dict(artifact_id=requested, edition=meta['sha256'],
                    chunk_id=f"page-{page}-object-{block['ordinal_0']}", locator=block['locator'],
                    evidence_state='RETRIEVED_CANDIDATE'))
            if not rows:
                rows.append(dict(artifact_id=requested,edition=meta['sha256'],chunk_id=f'page-{page}',
                                 locator=hit['locator'],evidence_state='RETRIEVED_CANDIDATE'))
        return dict(status='FOUND' if rows else 'INCOMPLETE', rows=rows[:self.limit],
                    channels=['temporary_native_pdf'],truncated=len(rows)>self.limit,
                    scan_state=hit['state'],next_page=hit.get('next_page'), query=arguments['query'],
                    evidence_use='LOCATE_ORIGINAL',_dependencies=result['_dependencies'])

    def search(self, ctx, arguments, work):
        requested = arguments.get('artifact_id')
        if requested and requested.startswith('attachment:'):
            return self.search_attachment(ctx, requested, arguments, work)
        if 'page' in arguments:
            raise ValueError('PAGE_REQUIRES_TEMPORARY_PDF')
        ids = self.documents.settings.get('artifact_ids', ())
        if requested is not None:
            if requested not in ids:
                raise PermissionError('DOCUMENT_SOURCE_UNAVAILABLE')
            ids = (requested,)
        if len(ids) > self.max_scan_budget:
            raise ValueError('FILE_SCOPE_REQUIRES_ARTIFACT_ID')
        metadata = [self.documents._metadata(ctx, aid) for aid in dict.fromkeys(ids)]
        anchors = [self.documents.anchor(m) for m in metadata]
        index = self.index_for()
        if index is None:
            raise ValueError('SCOPE_RETRIEVAL_NOT_BOUND')
        result = index.search_file_candidates(ctx, arguments['query'], reader=self,
            artifacts=tuple((m['artifact_id'],m['version']) for m in metadata),
            now_ms=self.clock_ms(), limit=self.limit, scan_budget=self.max_scan_budget,
            source_profile_for=self.source_profile_for)
        self.sources.validate_dependencies(ctx, anchors)
        return dict(result, rows=list(result['rows']), channels=list(result['channels']),
                    query=arguments['query'], evidence_use='LOCATE_ORIGINAL', _dependencies=anchors)

    def validate(self, ctx, args, work, result, output_type):
        if result.get('status') == 'PERMISSION_DENIED':
            return dict(domain_outcome='PERMISSION_DENIED',dependency_eligible=False)
        if (output_type != 'FileCandidateManifest' or result['query'] != args['query']
                or result['evidence_use'] != 'LOCATE_ORIGINAL' or len(result['rows']) > self.limit):
            raise ValueError('FILE_CANDIDATE_RESULT_INVALID')
        self.sources.validate_dependencies(ctx, result['_dependencies'])
        return dict(domain_outcome=result['status'], dependency_eligible=bool(result['rows']))


def register_native_file_search(sources, registry, index_for, documents, *, clock_ms, scan_budget=32, limit=5):
    """Register READ only. Formal publication remains a separately authorized host operation."""
    if not 1 <= limit <= scan_budget <= 250:
        raise ValueError('FILE_SEARCH_BOUNDS')
    port = _NativeFileSearchPort(sources, index_for, documents, clock_ms, scan_budget, limit)
    return registry.register_read(tool_key='document.search', tool_ref='search-native-documents',
        description='Locate an uploaded PDF by attachment artifact_id and optional physical page, or search approved indexed documents. 检索获准的专业文档与知识库，返回原件版次、原生对象位置及回读线索。',
        descriptor_version='v4', argument_contract={'query':'str','artifact_id':'str?','page':'int?'},
        input_type='Query', output_type='FileCandidateManifest',
        output_aliases=('文档检索候选','原文定位'), handler=port.search, authorize=port.authorize,
        dependencies=(port.current_metadata, documents._metadata, sources.validate_dependencies),
        result_contract=dict(contract_id='document.search.result',version=1,output_type='FileCandidateManifest'),
        result_validator=port.validate)
