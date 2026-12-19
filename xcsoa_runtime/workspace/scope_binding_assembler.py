"""M5 assembler: bind one approved Retrieval domain into a live scope binding.

There is exactly one production path:

* `assemble_production_scope(...)` constructs the `ScopeRuntimeBinding` from the
  original owners the host already built, opens the physically approved domain
  (`create=False`) and registers it through the host guard;
* `bind_retrieval_domain(...)` / `register_scoped_retrieval(...)` remain the
  incremental form used when a binding already exists.

Both forms do the same four things and nothing else:

1. open the physical store named by the approved descriptor (`create=False`);
2. build the original `RetrievalF0Index` over that store;
3. replace `retrieval_index` on the binding **and on the original
   `DerivedEvidenceService` that actually builds/searches**, so the binding
   guard cannot disagree with the worker that writes PreScore/CURRENT;
4. register through `LivePipelineHost.register_scope` **with** the expected
   domain id, binding ref and binding revision, so the host fails closed on a
   wrong or stale domain.

No registry, no second ACL, no summary store, no model selection, no second F0
worker.
"""
from dataclasses import replace

from xcsoa_runtime.context.derived.retrieval_hybrid import RANKING_THREAD_DIVERSIFIED
from xcsoa_runtime.context.derived.scope_mapping import ScopeRoute
from xcsoa_runtime.context.derived.scope_route import (
    require_request_scope,
    retrieval_index_for_domain,
)


_UNSET = object()


def _service_of(binding):
    """The original service that actually builds/scans for this binding."""
    return getattr(getattr(binding, "preprocessing", None), "service", None)


def _service_state(binding):
    """Return the service and its exact previous index, including None."""
    service = _service_of(binding)
    if service is None:
        return None, _UNSET
    return service, getattr(service, "retrieval_index", _UNSET)


def _restore_service_index(service, previous):
    """Restore the exact pre-attempt value; None is a legitimate value."""
    if service is None:
        return
    if previous is _UNSET:
        if hasattr(service, "retrieval_index"):
            delattr(service, "retrieval_index")
        return
    service.retrieval_index = previous


def _rebind_service_index(binding, index):
    """Point the existing M5 service at `index`, refusing a split-brain owner.

    The host guard reads `binding.retrieval_index`, but `sync_scope_f0` builds
    through `binding.preprocessing.service.retrieval_index`. Registering one
    and building through the other would silently write a different domain.
    """
    service, previous = _service_state(binding)
    if service is None:
        return service, previous
    bound = getattr(binding, "retrieval_index", None)
    if (previous is not _UNSET and previous is not None
            and previous is not bound and previous is not index):
        raise ValueError("M5_SERVICE_INDEX_DIVERGENCE")
    service.retrieval_index = index
    return service, previous


def bind_retrieval_domain(binding, *, descriptor, retrieval_root, namespace,
                          embedding_adapter=None, embedding_manifest=None,
                          query_embedding=None, copy_budget=4096,
                          authorized_candidate_port=None,
                          ranking=None):
    """Return a new binding whose F0 index reads `descriptor`'s physical domain."""
    index = retrieval_index_for_domain(retrieval_root, descriptor=descriptor,
        namespace=namespace, embedding_adapter=embedding_adapter,
        embedding_manifest=embedding_manifest, query_embedding=query_embedding,
        copy_budget=copy_budget, authorized_candidate_port=authorized_candidate_port,
        ranking=ranking)
    service, previous = None, _UNSET
    try:
        service, previous = _rebind_service_index(binding, index)
        return replace(binding, retrieval_index=index)
    except BaseException:
        _restore_service_index(service, previous)
        index.store.close()
        raise


def register_scoped_retrieval(host, binding, *, descriptor, retrieval_root,
                              namespace, embedding_adapter=None,
                              embedding_manifest=None, query_embedding=None,
                              copy_budget=4096, auto_dispatch=False,
                              authorized_candidate_port=None,
                              ranking=None):
    """Assemble and register in one call; returns the registered binding."""
    service, previous = _service_state(binding)
    assembled = bind_retrieval_domain(binding, descriptor=descriptor,
        retrieval_root=retrieval_root, namespace=namespace,
        embedding_adapter=embedding_adapter, embedding_manifest=embedding_manifest,
        query_embedding=query_embedding, copy_budget=copy_budget,
        authorized_candidate_port=authorized_candidate_port,
        ranking=ranking)
    try:
        host.register_scope(assembled, auto_dispatch=auto_dispatch,
            expected_domain_id=descriptor["domain_id"],
            expected_binding_ref=descriptor["m03_binding_ref"],
            expected_binding_revision=descriptor["m03_binding_revision"])
    except BaseException:
        _restore_service_index(service, previous)
        assembled.retrieval_index.store.close()
        raise
    return assembled


def _source_candidate_port(source_feed, namespace, *, chat_id, member_id):
    """Adapt the existing Source feed; never synthesize or widen authority."""
    if source_feed is None or not callable(
            getattr(source_feed, "record_enumerator", None)):
        raise ValueError("ORIGINAL_SOURCE_CANDIDATE_PRODUCER_REQUIRED")
    feed_ctx = getattr(source_feed, "ctx", None)
    if (getattr(feed_ctx, "member_id", None) != member_id
            or getattr(feed_ctx, "conversation_ref", None) != chat_id):
        raise ValueError("M5_SOURCE_FEED_CONTEXT_MISMATCH")
    from xcsoa_runtime.evidence.l1.l1_chat_shards import ShardNamespace
    try:
        feed_namespace = ShardNamespace.from_context(feed_ctx).key
    except Exception as exc:
        raise ValueError("M5_SOURCE_FEED_CONTEXT_MISMATCH") from exc
    if feed_namespace != namespace:
        raise ValueError("M5_SOURCE_FEED_NAMESPACE_MISMATCH")
    enumerator = source_feed.record_enumerator()
    if not callable(enumerator):
        raise ValueError("ORIGINAL_SOURCE_CANDIDATE_PRODUCER_REQUIRED")
    from xcsoa_runtime.context.derived.authorized_candidate_port import (
        SourceBackedAuthorizedCandidatePort,
    )
    return SourceBackedAuthorizedCandidatePort(enumerator, namespace=namespace)


def assemble_production_scope(host, *, descriptor, retrieval_root, namespace,
                              route, scope, chat_id, member_id, runtime, storage,
                              coordinator, preprocessing, source_feed, service,
                              authorization_for, context_provider,
                              provenance=None, preprocessing_binding=None,
                              replay_webhook_signer=None,
                              scope_summary_store=None,
                              scope_summary_facade=None,
                              embedding_adapter=None, embedding_manifest=None,
                              query_embedding=None, copy_budget=4096,
                              auto_dispatch=False, require_read=True,
                              ranking=RANKING_THREAD_DIVERSIFIED):
    """Build the one production binding from original owners and register it.

    `route` must already be the M03-authorized `ScopeRoute` for `chat_id`; this
    function never resolves or widens authorization. The original M03 READ
    gate is consulted before the index can serve any candidate or Top-K work.
    """
    from xcsoa_runtime.workspace.live_pipeline_host import ScopeRuntimeBinding

    if not isinstance(route, ScopeRoute):
        raise ValueError("EXPLICIT_SCOPE_ROUTE_REQUIRED")
    require_request_scope(route, scope_ref=chat_id)
    if type(require_read) is not bool:
        raise ValueError("EXPLICIT_READ_GATE_FLAG_REQUIRED")
    if getattr(preprocessing, "service", None) is not service:
        raise ValueError("SINGLE_M5_SERVICE_REQUIRED")
    ctx = context_provider()
    if (getattr(ctx, "conversation_ref", None) != chat_id
            or getattr(ctx, "member_id", None) != member_id):
        raise ValueError("M5_ROUTE_CONTEXT_MISMATCH")
    if require_read:
        # Original M03 owner. No new ACL and no cached allow.
        runtime.sources.require(ctx)
    candidate_port = _source_candidate_port(
        source_feed, namespace, chat_id=chat_id, member_id=member_id)

    index = retrieval_index_for_domain(retrieval_root, descriptor=descriptor,
        namespace=namespace, embedding_adapter=embedding_adapter,
        embedding_manifest=embedding_manifest, query_embedding=query_embedding,
        copy_budget=copy_budget, authorized_candidate_port=candidate_port,
        ranking=ranking)
    previous = getattr(service, "retrieval_index", _UNSET)
    try:
        service.retrieval_index = index
        binding = ScopeRuntimeBinding(
            scope=scope, chat_id=chat_id, member_id=member_id,
            runtime=runtime, storage=storage, coordinator=coordinator,
            preprocessing=preprocessing, retrieval_index=index,
            source_feed=source_feed, service=service,
            scope_summary_store=scope_summary_store,
            scope_summary_facade=scope_summary_facade,
            authorization_for=authorization_for, context_provider=context_provider,
            provenance=provenance, preprocessing_binding=preprocessing_binding,
            replay_webhook_signer=replay_webhook_signer)
        host.register_scope(binding, auto_dispatch=auto_dispatch,
            expected_domain_id=descriptor["domain_id"],
            expected_binding_ref=descriptor["m03_binding_ref"],
            expected_binding_revision=descriptor["m03_binding_revision"])
    except BaseException:
        _restore_service_index(service, previous)
        index.store.close()
        raise
    return binding


def scope_activation_state(binding, *, now_ms, ctx=None, context_id=None):
    """Report the real M5 state of this scope: domain, generations, DEGRADED.

    Read-only: it never builds, indexes, repairs or writes. `FULL` requires both
    a READY embedding generation and a committed FAST assessment for every
    CURRENT summary; anything else is explicitly `DEGRADED_DETERMINISTIC`, and
    zero CURRENT summaries is `NO_CURRENT` rather than success.
    """
    active_ctx = ctx if ctx is not None else binding.context_provider()
    authorization = binding.authorization_for(active_ctx)
    store = binding.retrieval_index.store
    domain = store.domain
    retrievals = binding.service.current_scope_summaries(
        authorization, subject=active_ctx.member_id,
        scope_ref=active_ctx.conversation_ref, now_ms=now_ms)
    summaries = []
    reasons = set()
    for retrieval in retrievals:
        projection = retrieval.projection
        join = projection.prescore_reference()
        generation = projection.retrieval_generations()
        anchors = [dict(item.anchor()) for item in retrieval.bundle.items]
        receipts = []
        for anchor in anchors:
            receipt_id = anchor.get("source_receipt_id")
            if receipt_id not in receipts:
                receipts.append(receipt_id)
        fast = (join or {}).get("assessments", {}).get("fast", "NOT_RUN")
        embedding = generation["embedding_status"]
        if embedding == "PENDING" and not generation["embedding_profile_id"]:
            # No adapter is configured at all; PENDING would imply a batch that
            # will never arrive, so name the actual state.
            embedding = "NOT_CONFIGURED"
        if embedding != "READY":
            reasons.add("EMBEDDING_" + str(embedding))
        if fast == "NOT_RUN":
            reasons.add("FAST_NOT_RUN")
        summaries.append(dict(
            summary_ref="F0:" + retrieval.bundle.bundle_id + ":" + retrieval.cache_result.md_sha256,
            bundle_id=retrieval.bundle.bundle_id,
            md_sha256=retrieval.cache_result.md_sha256,
            summary_current_revision=1,
            summary_version_kind="CONTENT_SHA256_IDENTITY",
            prescore_id=(join or {}).get("prescore_id"),
            prescore_ref=join,
            fast_assessment=fast,
            f0_generation=generation["chunk_generation_id"],
            vector_generation_id=generation["vector_generation_id"],
            embedding_status=embedding,
            embedding_profile_id=generation["embedding_profile_id"],
            source_receipt_ids=receipts,
            source_versions={a["message_ref"]: a.get("source_version") for a in anchors},
            l2_context_id=context_id,
        ))
    if not summaries:
        status = "NO_CURRENT"
    elif reasons:
        status = "DEGRADED_DETERMINISTIC"
    else:
        status = "FULL"
    revision = domain.m03_binding_revision
    policy_epoch = (revision.split(";")[0].split(":", 1)[1]
                    if revision.startswith("POLICY_EPOCH:") else None)
    return dict(
        schema="M5_SCOPE_ACTIVATION_STATE_V1",
        pipeline_status=status,
        degraded_reasons=sorted(reasons),
        scope_identity=dict(
            retrieval_scope=binding.chat_id,
            working_scope=binding.chat_id,
            summary_storage_key=active_ctx.conversation_ref,
            retrieval_domain_id=domain.domain_id,
            policy_epoch=policy_epoch),
        retrieval_domain=dict(domain_id=domain.domain_id,
            domain_kind=domain.domain_kind,
            m03_binding_ref=domain.m03_binding_ref,
            m03_binding_revision=domain.m03_binding_revision,
            db_path=str(store.path)),
        summaries=summaries,
    )
