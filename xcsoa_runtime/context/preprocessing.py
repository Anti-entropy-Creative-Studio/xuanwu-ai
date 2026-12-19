"""Scoped F0 -> Workspace/L2 adapter using existing owner authorization.

No source catalog, ACL or Runtime is created. Host-supplied thread locators
bound discovery; natural language only narrows them. This deterministic
single-PDF pilot emits the existing ContextRetrieval shape for Tessera's
approved L1-context branch. Native execution remains a separate acceptance.
"""
from xcsoa_runtime.context.derived.fence import open_publication_fence
from xcsoa_runtime.context.derived.preprocessing import (
    clear_preprocessing_failure,
    preprocessing_failure_stage,
    preprocessing_stage,
)
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from xcsoa_runtime.context.derived.bundle import build_bundle
from xcsoa_runtime.context.derived.cache import CacheDenied
from xcsoa_runtime.context.derived.workspace import ContextBudget
from xcsoa_runtime.context.derived.workspace import estimated_tokens


SUMMARY_LAYOUT_MANIFEST_SCHEMA = "SUMMARY_LAYOUT_MANIFEST_V1"
_SUMMARY_ROOT_KINDS = ("SUMMARIES_ROOT", "LAYOUT_ROOT")
_MANIFEST_FIELDS = ("schema", "root_kind", "root", "namespace", "scope_ref",
                    "expected_layout_root", "expected_db_path",
                    "owner_manifest_ref")


def _manifest_path(value, code):
    """Absolute, ``..``-free, symlink-free manifest path (pure)."""
    from pathlib import Path
    if type(value) is not str or not value:
        raise ValueError(code)
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError(code)
    for part in (path, *path.parents):
        if part.is_symlink():
            raise ValueError(code)
    return path


def verify_summary_layout_manifest(manifest, *, source, summaries_root=None):
    """Exact-comparison layer for the approved layout manifest (no I/O).

    The runtime never re-derives a different root: the manifest's root kind,
    root, four-part namespace, scope and both expected paths are compared with
    the same pure resolver the initializer uses. Drift, a second namespace
    application, a singular ``Summary`` root, or an unapproved scope is
    rejected before any layout constructor, mkdir or SQLite connection.
    """
    from pathlib import Path

    from xcsoa_runtime.context.derived.layout import (
        derive_summary_db_path, resolve_summary_layout_root)
    from xcsoa_runtime.context.derived.util import digest_value

    if manifest is None:
        # No approved manifest: the caller keeps the W18 legacy derivation and
        # the composition reports it as non-formal rather than inventing one.
        return None
    if type(manifest) is not dict:
        raise ValueError("SUMMARY_LAYOUT_MANIFEST_REQUIRED")
    if any(name not in manifest for name in _MANIFEST_FIELDS):
        raise ValueError("SUMMARY_LAYOUT_MANIFEST_INCOMPLETE")
    if manifest["schema"] != SUMMARY_LAYOUT_MANIFEST_SCHEMA:
        raise ValueError("SUMMARY_LAYOUT_MANIFEST_SCHEMA_UNKNOWN")
    if manifest["root_kind"] not in _SUMMARY_ROOT_KINDS:
        raise ValueError("SUMMARY_LAYOUT_ROOT_KIND_UNKNOWN")
    root = _manifest_path(manifest["root"], "SUMMARY_LAYOUT_ROOT_REQUIRED")
    namespace = manifest["namespace"]
    if (type(namespace) is not tuple or len(namespace) != 4
            or any(type(item) is not str or not item for item in namespace)):
        raise ValueError("SUMMARY_NAMESPACE_REQUIRED")
    trusted_namespace = tuple(source.session.namespace.key)
    if namespace != trusted_namespace:
        raise ValueError("SUMMARY_LAYOUT_NAMESPACE_MISMATCH")
    approved_scope = manifest["scope_ref"]
    if type(approved_scope) is not str or not approved_scope:
        raise ValueError("SUMMARY_SCOPE_REF_REQUIRED")
    owner_ref = manifest["owner_manifest_ref"]
    if type(owner_ref) is not str or not owner_ref:
        raise ValueError("OWNER_MANIFEST_REF_REQUIRED")
    expected_root = _manifest_path(
        manifest["expected_layout_root"], "SUMMARY_LAYOUT_ROOT_REQUIRED")
    expected_db = _manifest_path(
        manifest["expected_db_path"], "SUMMARY_LAYOUT_DB_PATH_REQUIRED")
    if root.name == "Summary":
        raise ValueError("SINGULAR_SUMMARY_ROOT_REJECTED")
    resolved = resolve_summary_layout_root(
        root, root_kind=manifest["root_kind"], namespace=namespace)
    if resolved.name == "Summary":
        raise ValueError("SINGULAR_SUMMARY_ROOT_REJECTED")
    if (manifest["root_kind"] == "SUMMARIES_ROOT"
            and root.parts[-2:] == ("namespaces", digest_value(list(namespace)))):
        raise ValueError("SUMMARY_NAMESPACE_ALREADY_APPLIED")
    derived_db = derive_summary_db_path(
        root, root_kind=manifest["root_kind"], namespace=namespace,
        scope_ref=approved_scope)
    if str(resolved) != str(expected_root) or str(derived_db) != str(expected_db):
        raise ValueError("SUMMARY_LAYOUT_MANIFEST_DRIFT")
    if summaries_root is not None:
        legacy_root = resolve_summary_layout_root(
            summaries_root, root_kind="SUMMARIES_ROOT", namespace=namespace)
        if str(legacy_root) != str(resolved):
            raise ValueError(
                "SUMMARY_LAYOUT_MANIFEST_CONFLICTS_WITH_SUMMARIES_ROOT")
    return dict(
        schema=SUMMARY_LAYOUT_MANIFEST_SCHEMA,
        root_kind=manifest["root_kind"],
        root=str(root),
        namespace=namespace,
        scope_ref=approved_scope,
        layout_root=str(resolved),
        db_path=str(derived_db),
        expected_layout_root=str(expected_root),
        expected_db_path=str(expected_db),
        owner_manifest_ref=owner_ref,
    )


class _ManifestBoundScopeLayout:
    """Thin delegate to the original PerScopePhysicalLayout for one scope.

    Only the manifest's approved ``scope_ref`` may be materialised; any other
    scope is rejected before the per-scope directory is created or a cache is
    opened. No writer, schema or digest rule is replaced.
    """

    def __init__(self, root, manifest):
        from xcsoa_runtime.context.derived.layout import PerScopePhysicalLayout
        self.approved_scope_ref = manifest["scope_ref"]
        self.expected_db_path = manifest["expected_db_path"]
        self._layout = PerScopePhysicalLayout(root)
        final_db = self._layout.db_path_for(self.approved_scope_ref)
        if str(final_db) != str(self.expected_db_path):
            self._layout.close()
            raise ValueError("SUMMARY_LAYOUT_MANIFEST_DRIFT")

    def _require_approved_scope(self, scope_ref):
        if scope_ref != self.approved_scope_ref:
            raise ValueError("SUMMARY_LAYOUT_SCOPE_MISMATCH")

    @property
    def root(self):
        return self._layout.root

    @property
    def kind(self):
        return self._layout.kind

    def db_path_for(self, scope_ref):
        self._require_approved_scope(scope_ref)
        return self._layout.db_path_for(scope_ref)

    def scope_root(self, scope_ref):
        self._require_approved_scope(scope_ref)
        return self._layout.scope_root(scope_ref)

    def cache_for(self, scope_ref):
        self._require_approved_scope(scope_ref)
        return self._layout.cache_for(scope_ref)

    def close(self):
        self._layout.close()

    def describe(self):
        return self._layout.describe()


class WorkspacePreprocessing:
    """Thin original-owner composition driven by the existing host tick.

    Reopening this adapter opens only D's queue/cache; the host opens the same
    original B storage and M03 owners first. No daemon, Runtime, scheduler or
    permission store is created. New events are consumed by durable cursor,
    never by hand-constructed EvidenceMessage or per-message enqueue calls.
    """

    def __init__(self, root, *, source, fresh_context, governance_fence,
                 summarizer, clock_ms, feed_id, require_identity_observation=False,
                 identity_observation_validator=None, summaries_root=None, resource_set_proofs=False,
                 retrieval_index=None, fast_evidence_adapter=None,
                 summary_layout_manifest=None):
        from pathlib import Path
        from xcsoa_runtime.context.derived.layout import (
            PerScopePhysicalLayout, resolve_summary_layout_root)
        from xcsoa_runtime.context.derived.preprocessing import BackgroundPreprocessor
        from xcsoa_runtime.context.derived.preprocessing import PreprocessQueue
        from xcsoa_runtime.context.derived.service import DerivedEvidenceService
        from xcsoa_runtime.context.derived.util import identifier
        if (not all(callable(getattr(source, n, None)) for n in
                    ("load_thread", "changes_since", "resolve_current"))
                or not callable(fresh_context) or not callable(clock_ms)
                or not identifier(feed_id)):
            raise ValueError("ORIGINAL_SOURCE_AND_HOST_CONTEXT_PORTS_REQUIRED")
        if (type(require_identity_observation) is not bool
                or (identity_observation_validator is not None and not callable(identity_observation_validator))):
            raise ValueError("ORIGINAL_IDENTITY_OBSERVATION_VALIDATOR_REQUIRED")
        if (type(resource_set_proofs) is not bool or (resource_set_proofs and
                (not require_identity_observation or not source.resource_set_proofs))):
            raise ValueError("STRICT_ORIGINAL_RESOURCE_CONSUMER_OPTIN_REQUIRED")
        self.resource_set_proofs = resource_set_proofs
        self.queue_stale_publications = None
        self.completed_batches = 0
        reader = source
        bundle_validator = None
        if require_identity_observation:
            if identity_observation_validator is not None:
                raise ValueError('IDENTITY_VALIDATOR_IS_ORIGINAL_READER_OWNED')
            from xcsoa_runtime.context.derived.observed_source_reader import RegistryObservedEvidenceReader
            reader = RegistryObservedEvidenceReader(source, resource_set_proofs=resource_set_proofs)
            identity_observation_validator = reader.validate
            bundle_validator = reader.validate_bundle
        self.source, self.fresh_context = source, fresh_context
        self.governance_fence, self.clock_ms, self.feed_id = governance_fence, clock_ms, feed_id
        # W19-CTX-04/D02: an approved manifest (checked before any layout
        # constructor) or the unchanged W18 legacy derivation. Legacy is kept
        # byte-for-byte and is explicitly not formal-acceptance evidence.
        self.layout_manifest = verify_summary_layout_manifest(
            summary_layout_manifest, source=source,
            summaries_root=summaries_root)
        if self.layout_manifest is None:
            self.layout_contract = (
                "LEGACY_DEFAULT_SUMMARIES_NOT_FORMAL"
                if summaries_root is None
                else "LEGACY_SUMMARIES_ROOT_NOT_FORMAL")
            self.derived_root = (
                Path(root) / 'summaries' if summaries_root is None else
                resolve_summary_layout_root(
                    summaries_root, root_kind="SUMMARIES_ROOT",
                    namespace=tuple(source.session.namespace.key)))
            self.layout = PerScopePhysicalLayout(self.derived_root)
        else:
            self.layout_contract = "MANIFEST_VERIFIED"
            self.derived_root = Path(
                self.layout_manifest["expected_layout_root"])
            self.layout = _ManifestBoundScopeLayout(
                self.derived_root, self.layout_manifest)
        try:
            self.queue = PreprocessQueue(Path(root) / "jobs")
        except BaseException:
            self.layout.close()
            raise
        self.service = DerivedEvidenceService(reader=reader, layout=self.layout, summarizer=summarizer,
            require_identity_observation=require_identity_observation,
            identity_observation_validator=identity_observation_validator,
            identity_observation_bundle_validator=bundle_validator,retrieval_index=retrieval_index,
            fast_evidence_adapter=fast_evidence_adapter)
        self.service.request_rebuild = self.queue.request_rebuild
        self.worker = BackgroundPreprocessor(self.queue, self.service,
            changes=source, resolve_current=self.resolve_current, resource_set_proofs=resource_set_proofs)
        self.l2 = PreprocessedL2Context(self.service)

    def authorization_for(self, ctx):
        # Reuse A's original fence policy; no grants or receipt issuer in D.
        from integration.business_b.core import SourceFencePolicy
        session = self.source.session
        return SourceFencePolicy(fence=self.governance_fence, inbound=session.authority,
            l1_authority=session.receipt_auth, l1_ctx=ctx)

    def resolve_current(self, event):
        from xcsoa_runtime.context.derived.preprocessing import CurrentSource
        ctx = self.fresh_context(dict(event))
        resolved = self.source.resolve_current(ctx, event)
        if type(resolved) is not dict or resolved.get("coverage") != "COMPLETE":
            raise PermissionError("COMPLETE_ORIGINAL_SOURCE_REQUIRED")
        if self.service.require_identity_observation:
            allowed = ('L1_CHANGE_V2_REGISTRY',)
            if self.resource_set_proofs:
                allowed += ('L1_CHANGE_V3_RESOURCES',)
            if event.get('event_schema') not in allowed:
                raise PermissionError('IDENTITY_SOURCE_EVENT_V2_REQUIRED')
            self.service.reader.validate_record(ctx,resolved,
                expected_observation_sha256=event['observation_sha256'])
        anchor = resolved.get("source_receipt")
        if type(anchor) is not dict or anchor.get("message_ref") != event["message_ref"]:
            raise PermissionError("ORIGINAL_SOURCE_RECEIPT_REQUIRED")
        policy = self.authorization_for(ctx)
        if policy.authorize_sources(ctx.member_id, ctx.conversation_ref,
                (event["message_ref"],), anchors=(anchor,)) is not True:
            raise PermissionError("CURRENT_ORIGINAL_SOURCE_DENIED")
        return CurrentSource(policy, ctx.member_id)

    def tick(self, *, max_jobs=8, max_batches=4, paused=False, _owner_lock=None):
        from contextlib import nullcontext
        with preprocessing_stage('TICK_VALIDATION'):
            if (type(paused) is not bool or type(max_jobs) is not int or not 1 <= max_jobs <= 32
                    or type(max_batches) is not int or not 1 <= max_batches <= 16):
                raise ValueError("BOUNDED_PREPROCESS_TICK_REQUIRED")
        if paused:
            return dict(status="PAUSED", queued=0, outcomes=[], external_send="NOT_ASSEMBLED")
        if self.layout_manifest is not None:
            with preprocessing_stage('DERIVED_LAYOUT_GC'):
                with _owner_lock if _owner_lock is not None else nullcontext():
                    now = self.clock_ms()
                    cache = self.layout.cache_for(self.layout_manifest['scope_ref'])
                    if cache.conn.execute("SELECT 1 FROM derived_projections WHERE valid_until_ms<=? OR cache_status IN ('EXPIRED','INVALID') LIMIT 1",
                                          (now,)).fetchone():
                        cache.gc(now, limit=max_jobs)
                        self.worker.relations.prune(now)
        queued = 0
        feed_error = None
        feed_stage = None
        try:
            for _ in range(max_batches):
                with preprocessing_stage('CHANGE_FEED_POLL'):
                    with _owner_lock if _owner_lock is not None else nullcontext():
                        count = self.worker.poll(now_ms=self.clock_ms(), feed=self.feed_id)
                queued += count
                if count < 100:
                    break
        except Exception as exc:
            # A new, unreadable change must not starve jobs already committed in
            # the durable queue. Preserve the original error and its innermost
            # stage, but let each old job reacquire its own current Owner proof.
            feed_error = exc
            feed_stage = preprocessing_failure_stage('CHANGE_FEED_POLL')
            clear_preprocessing_failure()
        refresh_denied = False
        if feed_error is None and self.queue_stale_publications is not None:
            with preprocessing_stage('PUBLICATION_REFRESH'):
                with _owner_lock if _owner_lock is not None else nullcontext():
                    try:
                        self.queue_stale_publications(self.worker.position)
                    except PermissionError:
                        # This optional view grants nothing to the leased worker.
                        # Let each original job resolve its own current M03 proof.
                        refresh_denied = True
        outcomes = []
        try:
            for _ in range(max_jobs):
                with preprocessing_stage('JOB_RUN'):
                    status = self.worker.run_one(now_ms=self.clock_ms(), owner_lock=_owner_lock)
                if status == "IDLE":
                    break
                outcomes.append(status)
        except Exception:
            if feed_error is None:
                raise
            # Keep the first feed failure and its exact stage authoritative.
            # A separate claim failure remains retryable on the next bounded
            # batch; it must not erase the diagnostic that triggered this pass.
            clear_preprocessing_failure()
        if outcomes:
            self.completed_batches += 1
        if feed_error is not None:
            # Private host-only progress marker: never serialized or used as a
            # grant. The binding keeps a short retry cadence while old durable
            # jobs are actually completing; the typed feed error still escapes.
            feed_error._f0_durable_progress = tuple(outcomes)
            clear_preprocessing_failure()
            with preprocessing_stage(feed_stage):
                raise feed_error
        result = dict(status="TICKED", queued=queued, outcomes=outcomes,
            external_send="NOT_ASSEMBLED", permission_effect="NONE")
        if refresh_denied:
            result["publication_refresh"] = "DENIED"
        return result

    def close(self):
        self.layout.close()
        self.queue.close()

    def relation_candidates(self, ctx):
        """Experimental derived hints; current original M03/L1 gates apply."""
        return self.worker.relations.read(self.authorization_for(ctx), subject=ctx.member_id,
            scope_ref=ctx.conversation_ref, now_ms=self.clock_ms())

    def relation_scoring_status(self, ctx):
        return self.worker.relations.status(self.authorization_for(ctx), subject=ctx.member_id,
            scope_ref=ctx.conversation_ref, now_ms=self.clock_ms())


class PreprocessedL2Context:
    def __init__(self, service, *, timezone="Asia/Shanghai", max_threads=32):
        if type(max_threads) is not int or not 1 <= max_threads <= 64:
            raise ValueError("BOUNDED_HOST_THREADS_REQUIRED")
        self.service = service
        self.timezone = ZoneInfo(timezone)
        self.max_threads = max_threads

    def _window(self, query, now_ms):
        if (type(query) is not str or not 1 <= len(query) <= 256
                or type(now_ms) is not int or now_ms < 0):
            raise ValueError("L2_PDF_REQUEST_INVALID")
        q = query.casefold()
        if not ("pdf" in q and ("上周" in q or "last week" in q)
                and any(t in q for t in ("我发", "i sent", "my "))
                and any(t in q for t in ("单词", "词汇", "vocabulary", "word"))):
            return None
        today = datetime.fromtimestamp(now_ms / 1000, self.timezone)
        end = (today - timedelta(days=today.weekday())).replace(
            hour=0, minute=0, second=0, microsecond=0)
        start = end - timedelta(days=7)
        return int(start.timestamp() * 1000), int(end.timestamp() * 1000)

    def resolve_with_owner_context(self, authorization, *, context_retrieval,
            ctx, cursor, rejected_selection=None, **request):
        """Use the existing L2 reader and purpose view as the consumer gate.

        The host may seal the returned trusted handler result using its
        existing SourcePurposeGate; this adapter creates no seal or grant.
        """
        from xcsoa_runtime.context.context_retrieval import ContextLocator
        from xcsoa_runtime.context.context_retrieval import ContextRetrieval
        from xcsoa_runtime.context.context_retrieval import WorkingCursor
        if type(context_retrieval) is not ContextRetrieval or type(cursor) is not WorkingCursor:
            raise ValueError("ORIGINAL_L2_RETRIEVAL_REQUIRED")
        selected = (self.resolve(authorization,**request) if rejected_selection is None else
                    self.correct_selection(authorization,rejected_selection=rejected_selection,**request))
        if selected["status"] != "FOUND":
            return selected
        row = selected["messages"][0]
        anchor = row["source"]
        if cursor.source_ref != anchor["source_ref"]:
            return self._empty("WORKING_SCOPE_MISMATCH")
        # The query has already narrowed author/time/file metadata. Re-read
        # exactly that locator through original L2, including purpose approval.
        result = context_retrieval.resolve(ctx, cursor=cursor, query="", locators=(
            ContextLocator(anchor["source_ref"], anchor["message_ref"],
                topic_ref=cursor.topic_ref, project_ref=cursor.project_ref),))
        if (result["status"] != "FOUND" or len(result["messages"]) != 1
                or any(result["messages"][0]["source"].get(k) != anchor[k] for k in (
                    "source_ref", "message_ref", "source_version", "message_revision", "content_sha256"))
                or result["messages"][0]["content"] != row["content"]):
            return self._empty("ORIGINAL_L2_BINDING_CHANGED")
        for key in ("identity_observation", "identity_observation_sha256", "identity_semantics"):
            if key in row:
                result["messages"][0][key] = row[key]
        result["trace"]["preprocessed_pdf"] = dict(selected["trace"],
            md_sha256=selected["derived"]["md_sha256"],bundle_id=selected['derived']['bundle_id'],
            prescore_ref=selected['derived']['prescore_ref'],
            selection_anchor={k:v for k,v in row['source'].items() if k!='source_receipt_id'})
        result['retrieval_receipt'] = selected['retrieval_receipt']
        # These are original policy binding metadata, not Journal artifacts.
        # The original Journal interprets a ref/sha256 pair as a file reference.
        policy = result['trace']['policy']
        result['trace']['policy'] = dict(
            {k: v for k, v in policy.items() if k not in {'ref', 'sha256'}},
            policy_ref=policy['ref'], policy_sha256=policy['sha256'])
        if 'correction' in selected:
            result['correction']=selected['correction']
        # The F0 selection budget already includes the reference and receipt.
        # Original L2 separately enforces its own source/body selection budget;
        # its policy/routing envelope is not a second F0 projection payload.
        return result

    @staticmethod
    def _empty(reason, *, status="UNKNOWN"):
        # No unauthorized candidate counts, names, identifiers or snippets.
        return dict(status=status, reason=reason, schema="L2_CONTEXT_RETRIEVAL_V1",
            output_type="ContextRetrieval", messages=[], summary=[],
            _dependencies=[], permission_effect="NONE", formal_state="NOT_APPLIED",
            coverage="HOST_BOUND_AUTHORIZED_THREADS_ONLY")

    def resolve(self, authorization, *, subject, scope_ref, thread_refs,
                query, now_ms, budget=ContextBudget(), exclude_message_refs=()):
        window = self._window(query, now_ms)
        if window is None:
            return self._empty("EXPLICIT_AUTHOR_TIME_FILE_CRITERIA_REQUIRED", status="CLARIFY")
        if (type(thread_refs) is not tuple or len(thread_refs) > self.max_threads
                or len(set(thread_refs)) != len(thread_refs)
                or any(type(x) is not str or not x or len(x) > 256 for x in thread_refs)):
            raise ValueError("BOUNDED_HOST_THREADS_REQUIRED")
        if (type(exclude_message_refs) is not tuple or len(exclude_message_refs)>64
                or any(type(x) is not str or not x or len(x)>256 for x in exclude_message_refs)):
            raise ValueError('BOUNDED_CORRECTION_EXCLUSIONS_REQUIRED')
        try:
            self.service._require_scope(authorization, subject, scope_ref)
            import json
            exclusions=set(exclude_message_refs)
            for challenge in self.service.layout.cache_for(scope_ref).list_challenges(scope_ref=scope_ref):
                if (challenge['challenged_by']==subject and challenge['state'] in
                        ('CHALLENGED','VERIFYING','UNRESOLVED')):
                    overrides=json.loads(challenge['claim_overrides_json'] or '{}')
                    if overrides.get('kind')=='USER_REJECTED_FILE_SELECTION':
                        exclusions.add(overrides['rejected_message_ref'])
            matches = []
            bundles = []
            pending=[]
            for thread_ref in thread_refs:
                messages = self.service.reader.load_thread(
                    getattr(authorization, "context", None), scope_ref=scope_ref,
                    thread_ref=thread_ref)
                if not messages:
                    pending_reader=getattr(self.service.reader,'pending_thread',None)
                    if callable(pending_reader):
                        for record in pending_reader(getattr(authorization,'context',None),
                                scope_ref=scope_ref,thread_ref=thread_ref):
                            origin=record['source_observation']['origin']
                            if (origin['sender_id']==subject
                                    and window[0]<=origin['message_create_time_ms']<window[1]):
                                for resource in origin['resources']:
                                    name=resource['file_name'].casefold()
                                    if (resource['type']=='file' and name.endswith('.pdf')
                                            and any(t in name for t in ('单词','词汇','vocabulary','word'))):
                                        pending.append(dict(source_ref=origin['source_ref'],
                                            message_ref=origin['message_id'],thread_ref=thread_ref,
                                            resource_key=resource['file_key'],resource_name=resource['file_name'],
                                            state='PENDING_DOWNLOAD',content_not_read=True,
                                            coverage=record['coverage']))
                    continue
                # Authorize exact sources before examining author/name/body.
                for msg in messages:
                    if authorization.authorize_sources(subject, scope_ref,
                            (msg.message_ref,), anchors=(dict(msg.anchor()),)) is not True:
                        raise CacheDenied("L2_SOURCE_DENIED")
                bundle = self.service._build_bundle(messages, scope_ref=scope_ref,
                    subject=subject, authorization=authorization)
                bundles.append(bundle)
                for item in bundle.items:
                    if item.message_ref in exclusions:
                        continue
                    if item.author_id != subject or not window[0] <= item.created_at_ms < window[1]:
                        continue
                    for resource in item.resources:
                        description = (resource.resource_name + " " + item.text).casefold()
                        if (resource.resource_type == "file"
                                and resource.resource_name.casefold().endswith(".pdf")
                                and any(t in description for t in ("单词", "词汇", "vocabulary", "word"))):
                            matches.append((bundle, item, resource))
            result = None
            if pending:
                # Pending metadata has no source-body Receipt. Reuse the
                # current original Owner READ lease; never invent an anchor.
                ctx=getattr(authorization,'context',None)
                owner=getattr(authorization,'inbound',None)
                factory=getattr(owner,'read_release_fence',None)
                if not callable(factory):
                    return self._empty('PENDING_SOURCE_RELEASE_PORT_UNAVAILABLE')
                with factory(ctx):
                    value=self._empty('MATCHING_ORIGINAL_RESOURCE_NOT_READY',status='PARTIAL')
                    value['pending_sources']=pending[:5]
                    value['content_not_read']=True
                    return value
            if len(matches) == 1:
                selected_bundle, _, selected_resource = matches[0]
                if selected_resource.download_state == "DOWNLOADED_VERIFIED" and selected_resource.content_sha256:
                    result = self.service.ensure_current(authorization, subject=subject,
                        scope_ref=scope_ref, thread_ref=selected_bundle.thread_id, now_ms=now_ms)
            # A single owner fence avoids nested governance transactions.
            anchors = tuple(dict(item.anchor()) for bundle in bundles for item in bundle.items)
            if not anchors:
                return self._empty("NO_UNIQUE_AUTHORIZED_PDF")
            by_ref = {a["message_ref"]: a for a in anchors}
            if len(by_ref) != len(anchors):
                return self._empty("DUPLICATE_HOST_SOURCE_ROUTING")
            refs = tuple(by_ref)
            with open_publication_fence(authorization, subject, scope_ref, refs, anchors):
                for bundle in bundles:
                    self.service._require_identity_observations(authorization,bundle)
                if len(matches) != 1:
                    return self._empty("NO_UNIQUE_AUTHORIZED_PDF")
                bundle, item, resource = matches[0]
                if result is None:
                    return self._empty("ORIGINAL_BYTES_NOT_VERIFIED", status="PARTIAL")
                if result.projection is None or result.bundle.source_fingerprint != bundle.source_fingerprint:
                    return self._empty("SOURCE_CHANGED_DURING_SELECTION")
                row = dict(source=dict(item.anchor()), content=item.quote_text,
                    topic_ref=item.thread_id, author_id=item.author_id,
                    occurred_at_ms=item.created_at_ms,
                    resources=[resource.to_dict()])
                from xcsoa_runtime.context.derived.identity_observation import identity_metadata
                row.update(identity_metadata(item,compact=True))
                context = dict(status="FOUND", reason="UNIQUE_OWN_LAST_WEEK_PDF",
                    schema="L2_CONTEXT_RETRIEVAL_V1", output_type="ContextRetrieval",
                    messages=[row], summary=[],
                    _dependencies=[{k:v for k,v in x.anchor().items() if k != "author_id"} for x in bundle.items],
                    derived=dict(bundle_id=result.bundle.bundle_id,
                        md_sha256=result.cache_result.md_sha256,
                        prescore_ref=result.projection.prescore_reference(),
                        authority="DERIVED_NOT_SOURCE_OF_TRUTH"),
                    retrieval_receipt=dict(algorithm='L2_OWN_LAST_WEEK_PDF_METADATA',
                        algorithm_version='V1', candidate_budget=self.max_threads,
                        candidate_count=len(bundles),
                        coverage='HOST_BOUND_AUTHORIZED_NONEMPTY_THREADS_ONLY', truncated=False),
                    trace=dict(author_rule="EXACT_AUTHENTICATED_SUBJECT",
                        time_rule="PREVIOUS_CALENDAR_WEEK", timezone=str(self.timezone),
                        start_ms=window[0], end_exclusive_ms=window[1],
                        source_reads="ORIGINAL_L1_WITH_CURRENT_FENCE",
                        selected_message_ref=item.message_ref,
                        selected_resource_sha256=resource.content_sha256),
                    permission_effect="NONE", formal_state="NOT_APPLIED",
                    coverage="HOST_BOUND_AUTHORIZED_THREADS_ONLY")
                if len(item.quote_text) > budget.max_chars or estimated_tokens(context) > budget.max_estimated_tokens:
                    return self._empty("CONTEXT_BUDGET_EXCEEDED", status="HOLD")
                return context
        except PermissionError:
            return self._empty("SOURCE_NOT_AVAILABLE")

    def correct_selection(self, authorization, *, rejected_selection, subject, scope_ref,
            thread_refs, query, now_ms, budget=ContextBudget()):
        """Existing cache challenge + bounded authorized reread; Raw unchanged."""
        try:
            self.service._require_scope(authorization,subject,scope_ref)
            if (type(thread_refs) is not tuple or len(thread_refs)>self.max_threads
                    or len(set(thread_refs))!=len(thread_refs)
                    or any(type(t) is not str or not t or len(t)>256 for t in thread_refs)):
                raise ValueError('BOUNDED_HOST_THREADS_REQUIRED')
            if (type(rejected_selection) is not dict or rejected_selection.get('status')!='FOUND'
                    or len(rejected_selection.get('messages',[]))!=1):
                return self._empty('PRIOR_AUTHORIZED_SELECTION_REQUIRED')
            old=rejected_selection['messages'][0];anchor=old['source'];matched=None
            for thread in thread_refs:
                messages=self.service.reader.load_thread(getattr(authorization,'context',None),
                    scope_ref=scope_ref,thread_ref=thread)
                bundle=self.service._build_bundle(messages,scope_ref=scope_ref,subject=subject,
                                                  authorization=authorization)
                item=next((m for m in bundle.items if m.message_ref==anchor['message_ref']),None)
                if item is not None:
                    matched=(bundle,item);break
            if matched is None:
                return self._empty('REJECTED_SOURCE_OUTSIDE_AUTHORIZED_BOUND')
            bundle,item=matched;current=item.anchor()
            if (any(current.get(k)!=anchor.get(k) for k in
                    ('source_ref','message_ref','message_revision','content_sha256','author_id'))
                    or current['source_version']<anchor['source_version']):
                return self._empty('REJECTED_SOURCE_CHANGED')
            retrieval=self.service.ensure_current(authorization,subject=subject,scope_ref=scope_ref,
                thread_ref=bundle.thread_id,now_ms=now_ms)
            if retrieval.projection is None:
                return self._empty('REJECTED_SOURCE_NOT_CURRENT')
            cache=self.service.layout.cache_for(scope_ref)
            anchors=tuple(dict(m.anchor()) for m in bundle.items)
            with open_publication_fence(authorization,subject,scope_ref,
                    tuple(m.message_ref for m in bundle.items),anchors):
                self.service._require_identity_observations(authorization,bundle)
                challenge=cache.submit_challenge(subject=subject,scope_ref=scope_ref,
                    bundle_id=retrieval.bundle.bundle_id,reason='USER_REJECTED_FILE_SELECTION',
                    now_ms=now_ms,authorization=authorization,claim_overrides=dict(
                        kind='USER_REJECTED_FILE_SELECTION',rejected_message_ref=item.message_ref,
                        prior_bundle_id=rejected_selection['derived']['bundle_id']))
            result=self.resolve(authorization,subject=subject,scope_ref=scope_ref,
                thread_refs=thread_refs,query=query,now_ms=now_ms,budget=budget,
                exclude_message_refs=(item.message_ref,))
            result['correction']=dict(challenge_id=challenge,state='CHALLENGED',
                rejected_message_ref=item.message_ref,raw_effect='NONE',permission_effect='NONE',
                search_boundary='SAME_CURRENTLY_AUTHORIZED_HOST_THREADS')
            return result
        except PermissionError:
            return self._empty('SOURCE_NOT_AVAILABLE')
