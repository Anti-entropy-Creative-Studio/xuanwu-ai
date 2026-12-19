"""Original F0's explicit, authorized Retrieval SQLite port.

No default path, model, queue or runtime. The host supplies the already-open
domain store and original namespace. Raw/Source/M03 and PreScore/Summary remain
their original owners; an index hit is only a candidate for their fresh gates.
"""
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from hashlib import sha256
import json
import uuid

from xcsoa_runtime.auth import AuthContext
from xcsoa_runtime.evidence.l1.l1_chat_shards import ShardNamespace
from xcsoa_runtime.evidence.l1.source_candidate_feed import SourceFeedError
from xcsoa_runtime.context.derived.cache import CacheDenied
from xcsoa_runtime.context.derived.embedding_port import (admitted_windows, chunk_sources,
    TransportEmbeddingAdapter, EmbeddingUnavailable, EmbeddingResponseRejected,
    WitnessedLoopbackEmbedding, LoopbackEmbeddingQuery, MAX_BATCH_CHUNKS, MAX_EMBED_CELLS)
from xcsoa_runtime.context.derived.fence import open_publication_fence
from xcsoa_runtime.context.derived.retrieval_hybrid import (
    RANKING_LEXICAL_THEN_DENSE, RANKING_STRATEGIES, RANKING_THREAD_DIVERSIFIED,
    baseline, candidate_depth, thread_diversified)
from xcsoa_runtime.context.derived.retrieval_lexical import LITERAL_PROFILE_ID
from xcsoa_runtime.context.derived.retrieval_mapping import OriginalSourceMapping
from xcsoa_runtime.context.derived.retrieval_store import RetrievalUnavailable, RetrievalRejected


PIPELINE = dict(extractor_profile_id="ORIGINAL_L1_EVIDENCE_QUOTE_V1",
    chunker_profile_id="F0_EMBED_CHUNK_V1_CHARS800_OVERLAP80",
    chunk_budget_tokenizer_id="UNICODE_CODEPOINT_COUNTER_NOT_MODEL_TOKENS_V1",
    lexical_profile_id=LITERAL_PROFILE_ID)

# The original R03 port owns the bounded cursor table. This transient pointer
# only transports the current invocation's page through Service to F0.
CANDIDATE_PAGE = ContextVar('r03_candidate_page', default=None)
METADATA_PAGE_SIZE = 128
METADATA_SCAN_LIMIT = 8192

def _dense_capability_reason(exc):
    if type(exc) is not EmbeddingUnavailable:
        return None
    cause = exc.__cause__
    if cause is not None and not isinstance(cause, (TimeoutError, ConnectionError)):
        return None
    if exc.args in (("EMBEDDING_CAPABILITY_UNAVAILABLE",), ("F0_QUERY_TRANSPORT_UNAVAILABLE",)):
        return "DENSE_UNAVAILABLE"
    return None


# Most specific observed cause wins. Later stages may add a weaker cause but
# never rewrite one that was already observed upstream.
_REASON_PRIORITY = {
    "SOURCE_REVISION_CHANGED_DURING_ENUMERATION": 65,
    "SOURCE_INDEX_INCOMPLETE": 60,
    # Authorised by the source owner but absent from this index: the index is
    # behind the source watermark. Distinct from a stale refresh marker.
    "SOURCE_ENUMERATION_INCOMPLETE": 59,
    "CANDIDATE_ENUMERATION_TIMEOUT": 59,
    "CANDIDATE_ENUMERATION_BUDGET_EXHAUSTED": 59,
    "INDEX_LAG": 58,
    "SCAN_BUDGET_EXCEEDED": 50,
    "SOURCE_METADATA_SCAN_BUDGET": 40,
    "ORIGINAL_SOURCE_REFRESH_UNAVAILABLE": 30,
    "REFRESH_REQUIRED": 30,
    "SHARED_SCAN_BUDGET_EXHAUSTED": 20,
}


def _select_reason(*reasons):
    """Return the highest-priority non-null cause, or None."""
    best, best_rank = None, -1
    for reason in reasons:
        if reason is None:
            continue
        rank = _REASON_PRIORITY.get(reason, 0)
        if rank > best_rank:
            best, best_rank = reason, rank
    return best



def _digest(value):
    return sha256(json.dumps(value, ensure_ascii=False, sort_keys=True,
        separators=(",", ":"), allow_nan=False).encode("utf-8")).hexdigest()


class AuthorizedCandidatePort:
    """Structural port the original Source/M03 owner implements, not F0.

    `authorized_candidates(authorization, *, subject, scope_ref, now_ms)` must
    return only the `(source_ref, source_revision)` pairs that owner has
    *already* authorised for this subject and scope. F0 never derives authority
    from this answer: every returned pair is still re-checked against the
    original authorizer and Source fence before any row or body is used, so a
    stale or over-broad port cannot widen the visible set. The port exists so an
    authorised pair is never hidden behind unrelated metadata that the pre-ACL
    scan window happened to reach first (INT-C1).
    """

    def authorized_candidates(self, authorization, *, subject, scope_ref, now_ms):
        raise NotImplementedError("ORIGINAL_SOURCE_M03_PORT_REQUIRED")


def _require_current_attempt(phase):
    if phase is None:
        return
    from xcsoa_runtime.tessera.execution_loop import _current_attempt
    if _current_attempt.get() is not phase:
        raise ValueError("PHASE_STALE")
    loop, attempt, _ = phase
    work = loop.workspace.works.get(attempt.work_id)
    if (loop._attempt is not attempt or attempt.cancel.is_set() or work is None
            or work["revision"] != attempt.revision
            or work.get("prepare_generation",0) != attempt.generation):
        raise ValueError("PHASE_STALE")


class RetrievalF0Index:
    def __init__(self, store, *, namespace, copy_budget=4096,
                 embedding_adapter=None, embedding_manifest=None, query_embedding=None,
                 metadata_page_size=METADATA_PAGE_SIZE,
                 metadata_scan_limit=METADATA_SCAN_LIMIT,
                 authorized_candidate_port=None,
                 ranking=RANKING_LEXICAL_THEN_DENSE,
                 max_enumeration_pages=8):
        if (type(namespace) is not tuple or len(namespace) != 4
                or type(copy_budget) is not int or copy_budget < 0):
            raise ValueError("EXPLICIT_ORIGINAL_NAMESPACE_AND_BUDGET_REQUIRED")
        if (type(metadata_page_size) is not int or metadata_page_size < 1
                or type(metadata_scan_limit) is not int
                or metadata_scan_limit < metadata_page_size):
            raise ValueError("EXPLICIT_METADATA_PAGE_AND_LIMIT_REQUIRED")
        if (authorized_candidate_port is not None
                and not callable(getattr(authorized_candidate_port,
                                         "authorized_candidates", None))):
            raise ValueError("AUTHORIZED_CANDIDATE_PORT_INVALID")
        if ranking not in RANKING_STRATEGIES:
            raise ValueError("F0_RANKING_STRATEGY_INVALID")
        if (type(max_enumeration_pages) is not int
                or not 1 <= max_enumeration_pages <= 64):
            raise ValueError("F0_ENUMERATION_PAGE_BUDGET_INVALID")
        self.store = store
        self.namespace = namespace
        self.copy_budget = copy_budget
        self.metadata_page_size = metadata_page_size
        self.metadata_scan_limit = metadata_scan_limit
        self.authorized_candidate_port = authorized_candidate_port
        self.ranking = ranking
        self.max_enumeration_pages = max_enumeration_pages
        enabled = embedding_adapter is not None
        if (enabled != (embedding_manifest is not None) or enabled != (query_embedding is not None)
                or (enabled and (type(embedding_adapter) is not TransportEmbeddingAdapter
                    or type(embedding_manifest) is not dict
                    or (not isinstance(query_embedding, LoopbackEmbeddingQuery) and not callable(query_embedding))
                    or (type(query_embedding) is LoopbackEmbeddingQuery and
                        query_embedding.model_id != embedding_adapter.spec.embedding_model_id)
                    or embedding_manifest.get('dimensions') != embedding_adapter.spec.vector_dimension
                    or embedding_manifest.get('model_artifact_id') != embedding_adapter.spec.embedding_model_version
                    or embedding_manifest.get('document_format_id') != embedding_adapter.spec.preprocessing_version))):
            raise ValueError('EXPLICIT_MATCHING_EMBEDDING_PORTS_REQUIRED')
        backend = getattr(embedding_adapter, "backend", None)
        self.dense_configured = enabled
        from .native_embedding import PinnedNativeLoopbackEmbedding
        self.backend = backend if (type(backend) in (WitnessedLoopbackEmbedding, PinnedNativeLoopbackEmbedding)
            and query_embedding is backend and embedding_manifest == backend.manifest) else None
        self.embedding_adapter = embedding_adapter if self.backend is not None else None
        self.query_embedding = self.backend
        self.embedding_manifest = dict(embedding_manifest) if self.backend is not None else None
        self.embedding_profile_id = ("f0embed-" + _digest(embedding_manifest)
                                     if self.backend is not None else None)
        self._derived_build = None
        if self.backend is not None:
            self.store._dense_owner = self

    def _process_documents(self, generation_id, rows, profile):
        current_generation, documents, fence, _ = self._derived_build
        if (generation_id != current_generation or len(rows) > MAX_BATCH_CHUNKS or
                len(set(rows)) != len(rows) or any(chunk not in documents for chunk in rows) or
                self.embedding_profile_id != profile["embedding_profile_id"] or
                profile["manifest_hash"] != _digest(self.backend.manifest)):
            raise RetrievalRejected("PERSISTENT_DERIVED_INPUT_MISMATCH")
        return self.backend.process(tuple(documents[chunk] for chunk in rows), "DOCUMENT", fence), fence

    def _write_summaries(self, *, target, generation, authorization, subject, scope_ref,
                         messages, mappings, fence, previous_revision, assessment=None):
        # Produce semantic documents with the original Summary owner. A single
        # source per summary preserves the store's source-level ACL and CAS.
        from .bundle import build_bundle
        from .summary import DeterministicSummarizer, validate_draft
        summaries = {}
        plain_documents = {}
        owner = DeterministicSummarizer() if assessment is None else None
        decisions = {d.message_ref:d for d in assessment.decisions} if assessment is not None else {}

        with fence():
            for msg, mapping in zip(messages, mappings, strict=True):
                if owner is None:
                    decision = decisions[msg.message_ref]
                    if decision.decision != 'SELECTED':
                        continue
                    # A multi-source narrative cannot be embedded under a single
                    # source's ACL. Use the exact selected span for this source.
                    document = msg.text[decision.quote_start:decision.quote_end]
                else:
                    derived = build_bundle((msg,), scope_ref=scope_ref, subject=subject,
                                           authorization=authorization)
                    draft = owner.summarize(derived)
                    validate_draft(derived,draft)
                    document = draft.summary_text
                chunk_ids = self.store.connection.execute(
                    "SELECT chunk_id FROM chunk WHERE source_ref=? AND source_revision=? "
                    "AND chunk_generation_id=? ORDER BY chunk_ordinal",
                    (mapping.source_ref, mapping.source_revision, generation))
                ids = tuple(row["chunk_id"] for row in chunk_ids)
                for chunk in ids:
                    summaries[chunk] = document
                if (owner is not None and len(ids) == 1 and not msg.resource_refs and not msg.resource_evidence_json
                        and msg.quote_start == 0 and msg.quote_end == len(msg.text)):
                    # A per-document identity supplied only by the original Summary owner.
                    plain_documents[ids[0]] = _digest(["F0_SINGLE_PLAIN_DOCUMENT_V1",
                        mapping.source_ref, mapping.source_revision, mapping.logical_thread_ref,
                        msg.thread_id, msg.root_id, msg.parent_id, msg.author_id, msg.claim_status,
                        msg.quote_start, msg.quote_end, owner.model_version, owner.prompt_version,
                        draft.summary_text])
        if not summaries:
            return None, 0
        self.store.create_vector_generation(target, chunk_generation_id=generation,
                                            profile_id=self.embedding_profile_id)
        return self._write_document_texts(target, summaries, fence, plain_documents,
                                          previous_revision=previous_revision)

    def _write_document_texts(self, target, documents, fence, plain_documents, *, previous_revision=None):
        if self._derived_build is not None:
            raise RetrievalRejected("DERIVED_PUBLICATION_REENTRANT")
        self._derived_build = (target, documents, fence, plain_documents)
        try:
            size = min(MAX_BATCH_CHUNKS, MAX_EMBED_CELLS // self.backend.manifest["dimensions"])
            reused = self.store._reuse_plain_documents(target, previous_revision) if plain_documents else ()
            ids = tuple(chunk for chunk in documents if chunk not in reused)
            for start in range(0, len(ids), size):
                self.store.write_vectors(target, ids[start:start + size])
        finally:
            self._derived_build = None
        qualification = "WITNESSED_SUMMARY_DOCUMENT" if ids else "INHERITED_WITNESSED_SUMMARY_DOCUMENT"
        return qualification, len(reused)

    def index_file_candidate(self, ctx, package_bytes, *, reader, artifact_id, artifact_version,
                             authorize_ingest, now_ms, cache_work=None, cache_owner=None, source_profiles=None):
        from .native_asset import index_file
        with self.store._read_lock:
            return index_file(self, ctx, package_bytes, reader=reader, artifact_id=artifact_id,
                              artifact_version=artifact_version, authorize_ingest=authorize_ingest,
                              now_ms=now_ms, cache_work=cache_work, cache_owner=cache_owner, source_profiles=source_profiles)

    def search_file_candidates(self, ctx, query, *, reader, artifacts, now_ms, limit, scan_budget, source_profile_for=None):
        from .native_asset import search_files
        return search_files(self, ctx, query, reader=reader, artifacts=artifacts, now_ms=now_ms,
                            limit=limit, scan_budget=scan_budget, source_profile_for=source_profile_for)

    def _scope(self, authorization, subject, scope_ref):
        context = getattr(authorization, "context", None)
        if (type(context) is not AuthContext
                or ShardNamespace.from_context(context).key != self.namespace
                or context.member_id != subject or context.conversation_ref != scope_ref
                or authorization.authorize_scope(subject, scope_ref) is not True):
            raise CacheDenied("RETRIEVAL_ORIGINAL_SOURCE_SCOPE_REQUIRED")

    @staticmethod
    def _sources(authorization, subject, scope_ref, mappings):
        from integration.business_b.core import SourceFencePolicy
        if type(authorization) is SourceFencePolicy and mappings:
            anchors = tuple(m.anchor for m in mappings)
            if not authorization.authorize_sources(subject, scope_ref, tuple(a['message_ref'] for a in anchors),
                                                   anchors=anchors):
                raise CacheDenied("RETRIEVAL_ORIGINAL_SOURCE_DENIED")
            return
        for mapping in mappings:
            anchor = mapping.anchor
            if authorization.authorize_sources(subject, scope_ref,
                    (anchor["message_ref"],), anchors=(anchor,)) is not True:
                raise CacheDenied("RETRIEVAL_ORIGINAL_SOURCE_DENIED")

    def index_bundle(self, authorization, *, subject, scope_ref, messages, bundle, now_ms, assessment=None, owner_lock=None):
        self._scope(authorization, subject, scope_ref)
        if assessment is not None:
            from .fast_binding import require_assessment_binding
            require_assessment_binding(assessment, bundle, subject=subject)
        mappings = tuple(OriginalSourceMapping.from_message(self.namespace, scope_ref,
            message, logical_thread_ref=bundle.thread_id) for message in messages)
        self._sources(authorization, subject, scope_ref, mappings)
        by_message = {(m.anchor["source_ref"], m.anchor["message_ref"]): m for m in mappings}
        grouped = {mapping.source_ref: [] for mapping in mappings}
        windows = admitted_windows(messages, scope_ref=scope_ref)
        if windows is None:
            raise RetrievalRejected("CHUNK_CAP_EXCEEDED_BEFORE_CONSTRUCTION")
        spans = ((by_message[(message.source_ref, message.message_ref)],
                  message.text[start:end], start, end) for message, start, end in windows)
        for mapping, text, start, end in spans:
            grouped[mapping.source_ref].append(dict(chunk_kind="BODY", chunk_text=text,
                body_evidence_state="CONTENT_AVAILABLE", span_coordinate_system="UNICODE_CODEPOINT",
                start_offset=start, end_offset=end, span_locator_json=dict(original_source=mapping.to_dict()),
                chunk_token_count=None))
        # A source head invalidates old revisions before any long build. The
        # original Source fence still controls every eventual disclosure.
        for message, mapping in zip(messages, mappings):
            anchor = mapping.anchor
            old = self.store._head(mapping.source_ref)
            projection = dict(source_ref=mapping.source_ref, source_revision=mapping.source_revision,
                source_type="A_TEXT", source_receipt_ref=anchor.get("source_receipt_id", "UNSEALED"),
                source_content_hash=anchor["content_sha256"], message_id=message.message_ref,
                thread_id=message.thread_id, root_message_id=message.root_id,
                parent_message_id=message.parent_id, author_id=message.author_id,
                visibility_ref=scope_ref, visibility_revision=str(bundle.policy_epoch_at_build),
                metadata_projection_hash=_digest(mapping.to_dict()), source_mapping=mapping.to_dict())
            self.store.observe_source(projection, state="VISIBLE",
                expected_local_revision=0 if old is None else old["local_cas_revision"],
                observed_at_ms=now_ms)
        generation = "f0g-" + uuid.uuid4().hex
        target_vectors = None
        if self.embedding_adapter is not None:
            self.store.put_embedding_profile(self.embedding_profile_id, self.embedding_manifest)
            target_vectors = 'f0v-' + uuid.uuid4().hex
        copied = self.store.fork_current_generation(generation, pipeline_manifest=PIPELINE,
            inherit_lexical_profile=True,
            exclude_sources=tuple(grouped), now_ms=now_ms, copy_budget=self.copy_budget,
            vector_generation_id=target_vectors, embedding_profile_id=self.embedding_profile_id)
        try:
            return self._complete_forked_index_bundle(
                authorization,
                subject=subject,
                scope_ref=scope_ref,
                messages=messages,
                bundle=bundle,
                mappings=mappings,
                grouped=grouped,
                generation=generation,
                target_vectors=target_vectors,
                copied=copied,
                now_ms=now_ms,
                assessment=assessment,
                owner_lock=owner_lock,
            )
        except BaseException:
            try:
                self.store.mark_aborted_building_generation_invalid(generation, target_vectors)
            except Exception:
                pass
            raise

    def _complete_forked_index_bundle(self, authorization, *, subject, scope_ref, messages, bundle,
                                      mappings, grouped, generation, target_vectors, copied,
                                      now_ms, assessment, owner_lock):
        for mapping in mappings:
            chunks = grouped[mapping.source_ref]
            head = self.store._head(mapping.source_ref)
            self.store.apply_chunks(owner_event_ref="f0-" + _digest(
                [bundle.source_fingerprint, mapping.source_ref]), projection_profile_id=generation,
                source_ref=mapping.source_ref, source_revision=mapping.source_revision,
                generation_id=generation, chunks=chunks,
                extraction_status="COMPLETE" if chunks else "METADATA_ONLY",
                coverage=dict(supplied_message=True, body_chunks=len(chunks),
                    global_raw_completeness="NOT_ASSERTED"),
                expected_local_revision=head["local_cas_revision"], now_ms=now_ms)
        refs = tuple(mapping.anchor["message_ref"] for mapping in mappings)
        anchors = tuple(mapping.anchor for mapping in mappings)
        from xcsoa_runtime.tessera.execution_loop import _current_attempt
        phase = _current_attempt.get()

        @contextmanager
        def current_document():
            _require_current_attempt(phase)
            with open_publication_fence(authorization,subject,scope_ref,refs,anchors):
                self._sources(authorization,subject,scope_ref,mappings)
                _require_current_attempt(phase)
                yield

        batch = None
        reused_plain = 0
        embedding_status = 'UNAVAILABLE' if self.dense_configured else 'PENDING'
        if self.backend is not None and any(grouped.values()):
            from integration.business_b.core import SourceFencePolicy
            from xcsoa_runtime.tessera.execution_loop import f0_embedding_external_io
            external_io = nullcontext()
            if owner_lock is not None and type(authorization) is SourceFencePolicy:
                external_io = f0_embedding_external_io(
                    owner_lock, authorization.fence.connection, self.store.connection)
            try:
                with external_io:
                    batch, reused_plain = self._write_summaries(target=target_vectors, generation=generation,
                        authorization=authorization, subject=subject, scope_ref=scope_ref,
                        messages=messages, mappings=mappings, fence=current_document,
                        previous_revision=copied["previous_publication_revision"], assessment=assessment)
            except EmbeddingUnavailable as exc:
                if _dense_capability_reason(exc) is None:
                    raise
                with current_document():
                    embedding_status = 'UNAVAILABLE'
        inherited_vectors = copied.get("copied_vectors", 0) + reused_plain
        vector_generation = None
        if batch is not None or inherited_vectors:
            total=self.store.connection.execute('SELECT count(*) FROM chunk WHERE chunk_generation_id=?',
                                               (generation,)).fetchone()[0]
            vectors = self.store.connection.execute('SELECT count(*) FROM vector_blob WHERE vector_generation_id=?',
                                                    (target_vectors,)).fetchone()[0]
            if vectors == total:
                vector_generation, embedding_status = target_vectors, 'READY'
            # A partial generation remains BUILDING while the FTS cut can publish.
        with open_publication_fence(authorization, subject, scope_ref, refs, anchors):
            self._sources(authorization, subject, scope_ref, mappings)
            db = self.store.connection
            recheck_inherited = vector_generation is not None and inherited_vectors > 0
            if recheck_inherited:
                # The embedding call may have outlasted a copied source's head.
                # Hold the same writer transaction through validation and CAS.
                db.execute('BEGIN IMMEDIATE')
            try:
                if recheck_inherited and db.execute(
                        "SELECT 1 FROM chunk c LEFT JOIN source_head h "
                        "ON h.source_ref=c.source_ref WHERE c.chunk_generation_id=? "
                        "AND (h.source_ref IS NULL OR h.source_revision<>c.source_revision "
                        "OR h.source_state<>'VISIBLE' OR h.source_valid_until_ms<=?) LIMIT 1",
                        (generation, now_ms)).fetchone() is not None:
                    raise RetrievalUnavailable('SOURCE_HEAD_CHANGED_BEFORE_DENSE_PUBLICATION')
                qualified = self.store.validate_generation(generation, vector_generation_id=vector_generation)
                publication = self.store.activate(chunk_generation_id=generation,
                    vector_generation_id=vector_generation,
                    expected_publication_revision=copied["previous_publication_revision"],
                    activation_receipt_ref=qualified["receipt"], now_ms=now_ms)
                if recheck_inherited:
                    db.commit()
            except BaseException:
                if recheck_inherited:
                    db.rollback()
                raise
        return dict(schema="F0_RETRIEVAL_INDEX_RECEIPT_V1", status="INDEXED",
            chunk_generation_id=generation, publication_revision=publication["publication_revision"],
            supplied_source_count=len(mappings), supplied_chunk_count=sum(map(len, grouped.values())),
            embedding_status=embedding_status,vector_generation_id=vector_generation,
            embedding_profile_id=self.embedding_profile_id,
            embedding_qualification=batch,prescore_authority="ORIGINAL_F0_CACHE",
            source_authority="ORIGINAL_L1_M03_REQUIRED")

    def current_chunk_metadata(self, authorization, *, subject, scope_ref, anchors, now_ms):
        """Return only counts for exact current inputs in the original active text generation."""
        if len(anchors) > 16:
            raise ValueError('CURRENT_CHUNK_INPUT_BOUND')
        self._scope(authorization, subject, scope_ref)
        sql = """SELECT p.source_mapping_json, i.indexed_chunk_count, g.pipeline_manifest_hash,
                        a.publication_revision, a.chunk_generation_id
                 FROM source_projection p JOIN source_head h USING(source_ref,source_revision)
                 JOIN active_projection a ON a.channel_key='text'
                 JOIN chunk_generation g ON g.chunk_generation_id=a.chunk_generation_id
                 JOIN source_index_state i ON i.source_ref=p.source_ref AND i.source_revision=p.source_revision
                     AND i.chunk_generation_id=g.chunk_generation_id
                 WHERE p.source_ref=? AND p.source_revision=? AND p.visibility_ref=?
                     AND h.source_state='VISIBLE' AND (h.source_valid_until_ms IS NULL OR h.source_valid_until_ms>?)
                     AND g.generation_state='READY' AND g.validation_receipt_ref IS NOT NULL
                     AND i.extraction_status='COMPLETE' AND i.expected_chunk_count=i.indexed_chunk_count
                     AND length(CAST(p.source_mapping_json AS BLOB))<=8192"""
        results = {}
        db = self.store.connection
        for anchor in anchors:
            requested = OriginalSourceMapping(self.namespace, scope_ref, json.dumps(anchor))
            key = (requested.source_ref, requested.source_revision)
            if key in results:
                continue
            params = (*key, scope_ref, now_ms)
            row = db.execute(sql, params).fetchone()
            if row is None:
                continue
            mapped = OriginalSourceMapping.from_dict(json.loads(row['source_mapping_json']))
            if (mapped.namespace != self.namespace or mapped.scope_ref != scope_ref
                    or (mapped.source_ref, mapped.source_revision) != key
                    or mapped.anchor['author_id'] != anchor['author_id']):
                raise RetrievalUnavailable('PERSISTED_SOURCE_MAPPING_MISMATCH')
            if authorization.authorize_sources(subject, scope_ref, (anchor['message_ref'],), anchors=(mapped.anchor,)) is not True:
                continue
            if db.execute(sql, params).fetchone() != row:
                raise RetrievalUnavailable('CURRENT_CHUNK_PUBLICATION_CHANGED')
            results[key] = dict(source_ref=key[0], source_revision=key[1],
                                message_ref=anchor['message_ref'], message_revision=anchor['message_revision'],
                                representation=row['pipeline_manifest_hash'], count=row['indexed_chunk_count'])
        return tuple(results.values())

    def _iter_metadata_pages(self, scope_ref):
        """Current, visible metadata of this scope in stable keyset pages.

        The caller bounds how many pages it consumes; this iterator itself does
        not decide completeness and never authorises anything.
        """
        cursor = ("", "")
        while True:
            rows = self.store.connection.execute(
                "SELECT p.source_ref,p.source_revision,p.source_mapping_json "
                "FROM source_projection p JOIN source_head h "
                "ON h.source_ref=p.source_ref AND h.source_revision=p.source_revision "
                "WHERE p.source_type='A_TEXT' AND p.visibility_ref=? AND h.source_state='VISIBLE' "
                "AND (p.source_ref,p.source_revision) > (?,?) "
                "ORDER BY p.source_ref,p.source_revision LIMIT ?",
                (scope_ref, cursor[0], cursor[1], self.metadata_page_size)).fetchall()
            if not rows:
                return
            yield rows
            cursor = (rows[-1]["source_ref"], rows[-1]["source_revision"])

    def _scan_candidate_rows(self, scope_ref):
        """Bounded pre-ACL metadata window, used when no owner port is bound.

        INT-C1: every page is authorised by the caller before any decision, but
        the total number of observed metadata rows is still bounded by an
        explicit trusted limit. Hitting that limit is reported as an incomplete
        scan, never as NO_MATCH; a bound Source/M03 candidate port removes the
        bound entirely without widening authority.
        """
        rows = []
        scanned_metadata = 0
        metadata_truncated = False
        for page in self._iter_metadata_pages(scope_ref):
            for row in page:
                if scanned_metadata >= self.metadata_scan_limit:
                    metadata_truncated = True
                    break
                scanned_metadata += 1
                rows.append(row)
            if metadata_truncated:
                break
        return rows, metadata_truncated, scanned_metadata

    def _metadata_row(self, scope_ref, source_ref, source_revision):
        """One metadata row by exact authorised identity; never a scope scan."""
        return self.store.connection.execute(
            "SELECT p.source_ref,p.source_revision,p.source_mapping_json "
            "FROM source_projection p JOIN source_head h "
            "ON h.source_ref=p.source_ref AND h.source_revision=p.source_revision "
            "WHERE p.source_type='A_TEXT' AND p.visibility_ref=? AND h.source_state='VISIBLE' "
            "AND p.source_ref=? AND p.source_revision=?",
            (scope_ref, source_ref, source_revision)).fetchone()

    @staticmethod
    def _pair_of(item):
        if type(item) is tuple and len(item) == 2:
            source_ref, source_revision = item
        else:
            source_ref = getattr(item, "source_ref", None)
            source_revision = getattr(item, "source_revision", None)
        if (type(source_ref) is not str or not source_ref
                or type(source_revision) is not str or not source_revision):
            raise RetrievalUnavailable("AUTHORIZED_CANDIDATE_PORT_INVALID")
        return source_ref, source_revision

    def _authorized_pairs(self, authorization, subject, scope_ref, now_ms):
        """Authorised pairs plus what the owner said about enumeration.

        The answer is validated structurally only; it is never trusted as
        authority. A port that can paginate is followed for at most
        `max_enumeration_pages`; if the owner never says the enumeration is
        complete, the caller must not report an authoritative absence.
        """
        port = self.authorized_candidate_port
        enumeration = dict(
            complete=True,
            pages=1,
            observed=0,
            watermark=None,
            state=None,
            retry=False,
            reason=None,
            continuation=None,
        )
        if not hasattr(port, "enumerate_candidates"):
            pairs = [self._pair_of(item) for item in port.authorized_candidates(
                authorization, subject=subject, scope_ref=scope_ref, now_ms=now_ms)]
            enumeration["observed"] = len(pairs)
            enumeration["pages"] = 1
            return pairs, enumeration
        request_page = CANDIDATE_PAGE.get()
        pairs, seen = [], set()
        continuation = request_page['continuation'] if request_page is not None else None
        seen_continuations = set()
        prev_cont_key = None
        page_size = max(self.metadata_page_size, 1)
        max_pages = 1 if request_page is not None else self.max_enumeration_pages
        for page_index in range(1, max_pages + 1):
            try:
                page = port.enumerate_candidates(authorization, subject=subject,
                    scope_ref=scope_ref, now_ms=now_ms, continuation=continuation,
                    page_size=page_size)
            except SourceFeedError as exc:
                reason = str(exc)
                if reason in (
                    "SOURCE_REVISION_CHANGED_DURING_ENUMERATION",
                    "CANDIDATE_ENUMERATION_BUDGET_EXHAUSTED",
                    "CANDIDATE_ENUMERATION_TIMEOUT",
                ):
                    enumeration["complete"] = False
                    enumeration["pages"] = page_index
                    enumeration["retry"] = True
                    enumeration["reason"] = reason
                    enumeration["state"] = (
                        "RETRY"
                        if reason == "SOURCE_REVISION_CHANGED_DURING_ENUMERATION"
                        else "INCOMPLETE"
                    )
                    return pairs, enumeration
                raise
            if request_page is not None:
                watermark = page.watermark
                if (type(watermark) is not dict or watermark.get('source_version') != request_page['cut']):
                    raise SourceFeedError('SOURCE_CHANGED')
                request_page.update(next_token=page.continuation, observed=page.observed,
                    complete=page.complete, result_cut=watermark['source_version'])
            page_pairs = tuple(getattr(page, "pairs", ()))
            for item in page_pairs:
                pair = self._pair_of(item)
                if pair not in seen:
                    seen.add(pair)
                    pairs.append(pair)
            enumeration["observed"] += int(getattr(page, "observed", len(page_pairs)))
            enumeration["pages"] = page_index
            enumeration["watermark"] = getattr(page, "watermark", None)
            if getattr(page, "complete", False) is True:
                enumeration["state"] = "COMPLETE"
                return pairs, enumeration
            continuation = getattr(page, "continuation", None)
            if continuation is None:
                # The owner did not claim completeness and gave no way to ask
                # for more: treat the set as partial, never as empty.
                break
            cont_key = (
                json.dumps(continuation, sort_keys=True, default=repr)
                if isinstance(continuation, (dict, list))
                else continuation
            )
            if cont_key in seen_continuations:
                if len(page_pairs) == 0 and cont_key == prev_cont_key:
                    # Empty trailing poll with unchanged cursor (e.g. non-claiming
                    # page enumerator at tail): preserve partial/INCOMPLETE without
                    # treating it as a spurious infinite loop.
                    break
                raise RetrievalUnavailable("SOURCE_ENUMERATION_LOOP_DETECTED")
            seen_continuations.add(cont_key)
            prev_cont_key = cont_key
        enumeration["complete"] = False
        enumeration["state"] = "INCOMPLETE"
        enumeration["continuation"] = continuation
        return pairs, enumeration

    def search_threads(self, authorization, *, subject, scope_ref, query, now_ms,
                       limit, scan_budget, refresh_thread=None, ranking=None,
                       secondary_query=None, allow_dense=True):
        with self.store.measured_search(scan_budget):
            return self._search_threads(authorization, subject=subject, scope_ref=scope_ref,
                query=query, now_ms=now_ms, limit=limit, scan_budget=scan_budget,
                refresh_thread=refresh_thread, ranking=ranking, secondary_query=secondary_query,
                allow_dense=allow_dense)

    def _build_terminal_search_result(self, *, reason, enumeration, strategy, candidate_source, allowed_count, metadata_observed, unresolved):
        return dict(
            status="INCOMPLETE", threads=(), reason=reason,
            retry=bool(enumeration.get("retry")),
            enumeration_state=enumeration.get("state"),
            channels=(), ranking=strategy,
            coverage=dict(
                schema="F0_SOURCE_COVERAGE_V1", candidate_source=candidate_source,
                authorized_sources=allowed_count, metadata_observed=metadata_observed,
                metadata_truncated=False, index_lag_sources=unresolved, channels=(),
                store_status=None, store_scanned=None, store_truncated=False,
                source_level_complete=False, enumeration_complete=enumeration["complete"],
                enumeration_pages=enumeration["pages"], enumeration_observed=enumeration["observed"],
                enumeration_watermark=enumeration["watermark"], index_watermark=None,
            ),
        )

    def _enumerate_candidate_rows_for_scope(self, authorization, subject, scope_ref, now_ms):
        enum_state = dict(complete=True, pages=0, observed=0, watermark=None, state=None, retry=False, reason=None, continuation=None)
        if self.authorized_candidate_port is None:
            rows, trunc, obs = self._scan_candidate_rows(scope_ref)
            return rows, trunc, obs, 0, enum_state, None
        pairs, enum_state = self._authorized_pairs(authorization, subject, scope_ref, now_ms)
        stop_reasons = ("SOURCE_REVISION_CHANGED_DURING_ENUMERATION", "CANDIDATE_ENUMERATION_BUDGET_EXHAUSTED", "CANDIDATE_ENUMERATION_TIMEOUT")
        if enum_state.get("reason") in stop_reasons:
            return [], False, 0, 0, enum_state, enum_state["reason"]
        if len(pairs) > self.copy_budget:
            return [], False, len(pairs), 0, enum_state, "AUTHORIZED_SOURCE_SCAN_BUDGET"
        rows, unresolved = self._resolve_authorized_pair_rows(scope_ref, pairs)
        return rows, False, len(pairs), unresolved, enum_state, None

    def _resolve_authorized_pair_rows(self, scope_ref, pairs):
        rows, unresolved = [], 0
        for source_ref, source_revision in pairs:
            row = self._metadata_row(scope_ref, source_ref, source_revision)
            if row is None:
                unresolved += 1
                continue
            rows.append(row)
        return rows, unresolved

    def _authorize_candidate_rows(self, authorization, subject, scope_ref, rows, unresolved):
        allowed, mappings, refresh = [], {}, []
        stale = unresolved > 0
        for row in rows:
            mapping = self._decode_and_check_row_mapping(row, scope_ref)
            if mapping is None:
                continue
            if authorization.authorize_sources(subject, scope_ref, (mapping.anchor["message_ref"],), anchors=(mapping.anchor,)) is not True:
                stale = True
                if mapping.logical_thread_ref is not None and mapping.logical_thread_ref not in refresh:
                    refresh.append(mapping.logical_thread_ref)
                continue
            allowed.append((mapping.source_ref, mapping.source_revision))
            mappings[mapping.source_ref] = mapping
            if len(allowed) > self.copy_budget:
                return allowed, mappings, refresh, stale, "AUTHORIZED_SOURCE_SCAN_BUDGET"
        return allowed, mappings, refresh, stale, None

    def _decode_and_check_row_mapping(self, row, scope_ref):
        try:
            mapping = OriginalSourceMapping.from_dict(json.loads(row["source_mapping_json"]))
        except (ValueError, TypeError, KeyError) as exc:
            raise RetrievalUnavailable("PERSISTED_SOURCE_MAPPING_UNAVAILABLE") from exc
        if mapping.namespace != self.namespace or mapping.scope_ref != scope_ref:
            return None
        if mapping.source_ref != row["source_ref"] or mapping.source_revision != row["source_revision"]:
            raise RetrievalUnavailable("PERSISTED_SOURCE_MAPPING_MISMATCH")
        return mapping

    def _maybe_refresh_stale_search_thread(
        self, authorization, subject, scope_ref, query, now_ms, limit, scan_budget, strategy, secondary_query, refresh, refresh_thread,
    ):
        if not refresh or refresh_thread is None:
            return None, False
        from time import time
        from xcsoa_runtime.evidence.l1.l1_chat_shards import current_source_read_meter
        meter = current_source_read_meter()
        window = None if meter is None else meter.window
        intent_ref = lambda: _digest(dict(
            namespace=self.namespace, request=getattr(getattr(authorization, 'context', None), 'request_id', None),
            subject=subject, scope=scope_ref, query=query, hint=secondary_query, ranking=strategy,
            purpose=getattr(getattr(authorization, 'context', None), 'purpose', None),
            limit=limit, scan_budget=scan_budget, now_ms=now_ms, deadline_ms=window.deadline_ms if window else None,
        ))
        before = intent_ref()
        can_refresh = (
            meter is not None and not meter.last_refusal and meter.remaining_bytes > 0
            and meter.cost['vm_steps'] < window.max_vm_steps and time() * 1000 < window.deadline_ms
        )
        if not can_refresh or refresh_thread(refresh[0]) is None:
            return None, True
        after = intent_ref()
        if before != after or current_source_read_meter() is not meter:
            raise ValueError('RETRIEVAL_INTENT_INVALIDATED')
        meter.check()
        continued = self.search_threads(
            authorization, subject=subject, scope_ref=scope_ref, query=query, now_ms=now_ms,
            limit=limit, scan_budget=scan_budget, ranking=strategy, secondary_query=secondary_query,
        )
        continued['coverage']['refresh_intent'] = dict(before=before, after=after, refreshed_threads=1, deadline_ms=window.deadline_ms)
        if continued.get('reason') == 'ORIGINAL_SOURCE_REFRESH_UNAVAILABLE':
            continued['reason'] = 'REFRESH_REQUIRED'
        return continued, False

    def _run_secondary_lexical_channel(self, secondary_query, allowed, now_ms, depth, scan_budget, reads, initial_rows, lexical_rows, channels):
        if secondary_query is None:
            return None, 0
        if type(secondary_query) is not str or not secondary_query.strip():
            raise ValueError("F0_SECONDARY_QUERY_INVALID")
        remaining_hint = scan_budget - (reads.candidate_rows - initial_rows)
        if remaining_hint < 2:
            return 'BUDGET_EXHAUSTED', 0
        hinted = self.store.search_fts(
            secondary_query, allowed_sources=tuple(allowed), now_ms=now_ms, limit=depth,
            scan_budget=max(1, (remaining_hint + 1) // 2), retain_partial=True,
        )
        added = self._merge_unique_lexical_rows(lexical_rows, hinted.get('rows', ()))
        channels.append('LEXICAL_SECONDARY')
        return hinted['status'], added

    @staticmethod
    def _merge_unique_lexical_rows(lexical_rows, extra_rows) -> int:
        seen = {row["chunk_id"] for row in lexical_rows}
        added = 0
        for row in extra_rows:
            if row["chunk_id"] not in seen:
                seen.add(row["chunk_id"])
                lexical_rows.append(row)
                added += 1
        return added

    def _make_dense_current_source_ctx(self, authorization, subject, scope_ref, mappings):
        refs = tuple(m.anchor['message_ref'] for m in mappings.values())
        anchors = tuple(m.anchor for m in mappings.values())
        from xcsoa_runtime.tessera.execution_loop import _current_attempt
        phase = _current_attempt.get()

        @contextmanager
        def current_source():
            self._check_phase_not_stale(phase)
            with open_publication_fence(authorization, subject, scope_ref, refs, anchors):
                self._sources(authorization, subject, scope_ref, tuple(mappings.values()))
                yield

        return current_source

    @staticmethod
    def _check_phase_not_stale(phase):
        if phase is None:
            return
        loop, attempt, _ = phase
        work = loop.workspace.works.get(attempt.work_id)
        if (loop._attempt is not attempt or attempt.cancel.is_set() or work is None
                or work['revision'] != attempt.revision
                or work.get('prepare_generation', 0) != attempt.generation):
            raise ValueError('PHASE_STALE')

    def _run_dense_vector_channel(
        self, authorization, subject, scope_ref, query, allowed, mappings, active, now_ms, depth, scan_budget, reads, initial_rows, channels,
    ):
        state = dict(rows=[], embedding_status='PENDING', fallback_reason=None, shared_budget_reason=None, dense_reason=None, attempted=False, scanned=None, active_changed=False)
        if not self.store.permits_dense_query(active, self.embedding_profile_id):
            state.update(embedding_status='UNAVAILABLE', fallback_reason='DENSE_UNAVAILABLE')
            return state
        remaining = scan_budget - (reads.candidate_rows - initial_rows)
        if remaining < 1:
            state['shared_budget_reason'] = 'SHARED_SCAN_BUDGET_EXHAUSTED'
            return state
        return self._execute_dense_backend_query(
            self._make_dense_current_source_ctx(authorization, subject, scope_ref, mappings),
            query, allowed, active, now_ms, depth, remaining, channels, state,
        )

    def _execute_dense_backend_query(self, current_source, query, allowed, active, now_ms, depth, remaining, channels, state):
        try:
            state['attempted'] = True
            qvec = self.backend.process((query,), "QUERY", current_source)
            with current_source():
                if dict(self.store._active()) != active:
                    state['active_changed'] = True
                    return state
                dense = self.store.search_exact_vector(qvec, profile_id=self.embedding_profile_id, allowed_sources=tuple(allowed), now_ms=now_ms, limit=depth, scan_budget=remaining)
        except EmbeddingUnavailable as exc:
            return self._handle_dense_unavailable(exc, current_source, active, state)
        return self._apply_dense_query_result(dense, channels, state)

    def _handle_dense_unavailable(self, exc, current_source, active, state):
        reason = _dense_capability_reason(exc)
        if reason is None:
            raise exc
        with current_source():
            if dict(self.store._active()) != active:
                state['active_changed'] = True
                return state
        state.update(fallback_reason=reason, embedding_status='UNAVAILABLE')
        return state

    @staticmethod
    def _apply_dense_query_result(dense, channels, state):
        state['embedding_status'] = dense['status']
        state['scanned'] = dense.get('scanned')
        state['rows'] = list(dense.get('rows', ()))
        if dense['status'] == 'PENDING':
            state['fallback_reason'] = 'DENSE_UNAVAILABLE'
        if dense['status'] != 'PENDING':
            channels.append('DENSE')
        if dense['status'] == 'INCOMPLETE':
            state['dense_reason'] = dense.get('reason')
        return state

    def _select_and_authorize_threads(self, authorization, subject, scope_ref, strategy, lexical_rows, dense_rows, mappings, limit):
        thread_of = lambda row: None if mappings.get(row["source_ref"]) is None else mappings[row["source_ref"]].logical_thread_ref
        selected, selection = (
            thread_diversified((("LEXICAL", lexical_rows), ("DENSE", dense_rows)), thread_of=thread_of, limit=limit)
            if strategy == RANKING_THREAD_DIVERSIFIED
            else baseline(lexical_rows, dense_rows, limit=limit)
        )
        threads = []
        for row in selected:
            mapping = mappings[row["source_ref"]]
            self._sources(authorization, subject, scope_ref, (mapping,))
            thread = mapping.logical_thread_ref
            if thread is not None and thread not in threads:
                threads.append(thread)
        return selected, selection, threads

    def _search_threads(self, authorization, *, subject, scope_ref, query, now_ms,
                       limit, scan_budget, refresh_thread=None, ranking=None,
                       secondary_query=None, allow_dense=True):
        from xcsoa_runtime.evidence.l1.l1_chat_shards import current_source_read_meter
        reads = current_source_read_meter()
        scan_budget = min(scan_budget, reads.candidate_limit - reads.candidate_rows)
        self._scope(authorization, subject, scope_ref)
        strategy = self.ranking if ranking is None else ranking
        if strategy not in RANKING_STRATEGIES:
            raise ValueError("F0_RANKING_STRATEGY_INVALID")
        candidate_source = "ORIGINAL_SOURCE_OWNER_PORT" if self.authorized_candidate_port is not None else "BOUNDED_METADATA_SCAN"
        rows, metadata_truncated, metadata_observed, unresolved, enumeration, enum_stop = self._enumerate_candidate_rows_for_scope(authorization, subject, scope_ref, now_ms)
        if enum_stop is not None:
            return self._build_terminal_search_result(reason=enum_stop, enumeration=enumeration, strategy=strategy, candidate_source=candidate_source, allowed_count=0, metadata_observed=metadata_observed, unresolved=unresolved)
        allowed, mappings, refresh, stale, auth_stop = self._authorize_candidate_rows(authorization, subject, scope_ref, rows, unresolved)
        if auth_stop is not None:
            return self._build_terminal_search_result(reason=auth_stop, enumeration=enumeration, strategy=strategy, candidate_source=candidate_source, allowed_count=len(allowed), metadata_observed=metadata_observed, unresolved=unresolved)
        continued, refresh_deferred = self._maybe_refresh_stale_search_thread(
            authorization, subject, scope_ref, query, now_ms, limit, scan_budget, strategy, secondary_query, refresh, refresh_thread,
        )
        if continued is not None:
            return continued
        active = dict(self.store._active())
        depth = limit if strategy == RANKING_LEXICAL_THEN_DENSE else candidate_depth(limit)
        if scan_budget < 1:
            return self._build_terminal_search_result(reason='SHARED_SCAN_BUDGET_EXHAUSTED', enumeration=enumeration, strategy=strategy, candidate_source=candidate_source, allowed_count=len(allowed), metadata_observed=metadata_observed, unresolved=unresolved)
        initial_candidate_rows = reads.candidate_rows
        result = self.store.search_fts(query, allowed_sources=tuple(allowed), now_ms=now_ms, limit=depth, scan_budget=scan_budget, retain_partial=True)
        lexical_rows, channels = list(result['rows']), ['LEXICAL']
        secondary_status, secondary_added = self._run_secondary_lexical_channel(secondary_query, allowed, now_ms, depth, scan_budget, reads, initial_candidate_rows, lexical_rows, channels)
        dense_state = dict(rows=[], embedding_status='PENDING', fallback_reason=None, shared_budget_reason=None, dense_reason=None, attempted=False, scanned=None, active_changed=False)
        if self.dense_configured and self.backend is None:
            dense_state.update(fallback_reason="DENSE_UNAVAILABLE", embedding_status="UNAVAILABLE")
        if allow_dense and self.backend is not None and allowed and active['vector_generation_id'] is not None:
            dense_state = self._run_dense_vector_channel(authorization, subject, scope_ref, query, allowed, mappings, active, now_ms, depth, scan_budget, reads, initial_candidate_rows, channels)
            if dense_state['active_changed']:
                return self._build_terminal_search_result(reason='ACTIVE_GENERATION_CHANGED', enumeration=enumeration, strategy=strategy, candidate_source=candidate_source, allowed_count=len(allowed), metadata_observed=metadata_observed, unresolved=unresolved)
        if dict(self.store._active()) != active:
            return dict(status='INCOMPLETE', threads=(), reason='ACTIVE_GENERATION_CHANGED', embedding_status=dense_state['embedding_status'], channels=tuple(channels), ranking=strategy, coverage=dict(schema='F0_SOURCE_COVERAGE_V1', candidate_source=candidate_source, authorized_sources=len(allowed), metadata_observed=metadata_observed, metadata_truncated=metadata_truncated, index_lag_sources=unresolved, channels=tuple(channels), store_status=result.get('status'), store_scanned=result.get('scanned'), store_truncated=bool(result.get('truncated')), source_level_complete=False))
        selected, selection, threads = self._select_and_authorize_threads(authorization, subject, scope_ref, strategy, lexical_rows, dense_state['rows'], mappings, limit)
        return self._format_final_search_response(
            result=result, dense_state=dense_state, threads=threads, selected=selected, selection=selection,
            strategy=strategy, channels=channels, active=active, candidate_source=candidate_source,
            allowed=allowed, metadata_observed=metadata_observed, metadata_truncated=metadata_truncated,
            unresolved=unresolved, enumeration=enumeration, stale=stale, refresh_deferred=refresh_deferred,
            secondary_query=secondary_query, secondary_status=secondary_status, secondary_added=secondary_added,
            reads=reads, initial_candidate_rows=initial_candidate_rows, depth=depth,
        )

    @staticmethod
    def _resolve_stale_search_reason(stale: bool, refresh_deferred: bool) -> str | None:
        if not stale:
            return None
        return "REFRESH_REQUIRED" if refresh_deferred else "ORIGINAL_SOURCE_REFRESH_UNAVAILABLE"

    @staticmethod
    def _resolve_final_search_status_and_reason(result, dense_state, threads, metadata_truncated, enumeration, unresolved, stale, refresh_deferred):
        dense_fallback_reason = dense_state['fallback_reason']
        meta_r = "SOURCE_METADATA_SCAN_BUDGET" if metadata_truncated else None
        enum_r = "SOURCE_ENUMERATION_INCOMPLETE" if not enumeration["complete"] else None
        lag_r = "INDEX_LAG" if unresolved else None
        stale_r = RetrievalF0Index._resolve_stale_search_reason(stale, refresh_deferred)
        reason = _select_reason(result.get("reason"), dense_state['dense_reason'], meta_r, enum_r, lag_r, stale_r, dense_state['shared_budget_reason'])
        return RetrievalF0Index._adjust_final_status(result['status'], reason, threads, dense_fallback_reason)

    @staticmethod
    def _adjust_final_status(base_status, reason, threads, dense_fallback_reason):
        status = 'INCOMPLETE' if (reason is not None and base_status != 'INCOMPLETE') else base_status
        if threads and status == 'NO_MATCH':
            status = 'MATCH'
        if dense_fallback_reason is not None and not threads and status == 'NO_MATCH':
            return 'INCOMPLETE', 'DENSE_CHANNEL_UNAVAILABLE'
        return status, reason

    def _format_final_search_response(
        self, *, result, dense_state, threads, selected, selection, strategy, channels, active, candidate_source,
        allowed, metadata_observed, metadata_truncated, unresolved, enumeration, stale, refresh_deferred,
        secondary_query, secondary_status, secondary_added, reads, initial_candidate_rows, depth,
    ):
        dense_fallback_reason = dense_state['fallback_reason']
        status, reason = self._resolve_final_search_status_and_reason(
            result, dense_state, threads, metadata_truncated, enumeration, unresolved, stale, refresh_deferred,
        )
        coverage = dict(
            schema='F0_SOURCE_COVERAGE_V1', candidate_source=candidate_source, authorized_sources=len(allowed),
            metadata_observed=metadata_observed, metadata_truncated=metadata_truncated, index_lag_sources=unresolved,
            channels=tuple(channels), store_status=result.get('status'), store_scanned=result.get('scanned'),
            store_truncated=bool(result.get('truncated')), secondary_query_status=secondary_status,
            secondary_rows_added=secondary_added, candidate_rows_charged=reads.candidate_rows - initial_candidate_rows,
            sql_vm_steps=reads.cost['vm_steps'], sql_rows=reads.cost['sql_rows'], physical_disk_bytes=None,
            dense_fallback_reason=dense_fallback_reason, query_embedding_attempted=dense_state['attempted'],
            dense_scanned=dense_state['scanned'], accounting_owner='ORIGINAL_BUDGET_OWNER', unreported_cost='UNKNOWN_NOT_ZERO',
            secondary_query_usage=('UNION_PRIMARY_PRESERVED' if secondary_query is not None else 'NONE'),
            source_level_complete=bool(not metadata_truncated and unresolved == 0 and enumeration["complete"] and result.get('status') != 'INCOMPLETE'),
            enumeration_complete=enumeration["complete"], enumeration_pages=enumeration["pages"],
            enumeration_observed=enumeration["observed"], enumeration_watermark=enumeration["watermark"],
            index_watermark=dict(chunk_generation_id=active['chunk_generation_id'], vector_generation_id=active['vector_generation_id']),
            candidate_depth=depth, selected_rows=len(selected), per_thread_counts=selection.get('per_thread_counts', {}),
        )
        return dict(
            status=status, threads=tuple(threads), reason=reason,
            degradation=('FTS_FALLBACK' if dense_fallback_reason else None), safe_reason=dense_fallback_reason,
            embedding_status=dense_state['embedding_status'], chunk_generation_id=active['chunk_generation_id'],
            vector_generation_id=active['vector_generation_id'], embedding_profile_id=self.embedding_profile_id,
            ranking=strategy, channels=tuple(channels), coverage=coverage,
        )
