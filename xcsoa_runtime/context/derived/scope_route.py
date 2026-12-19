"""Parse an M03 Authorized Scope handshake into the ORIGINAL `ScopeRoute`.

There is exactly one route type in this codebase:
`xcsoa_runtime.context.derived.scope_mapping.ScopeRoute`, and exactly one
authorization path: `ScopeDatabaseRouter.cache_for(...)`. This module adds no
dataclass, no permission layer and no storage. It only translates the
machine-readable handshake the original M03 owner publishes into that type.

Three identities are deliberately distinct and are never required to be equal:

* `retrieval_scope`  — the authorisation key the M03 port returns (chat id today)
* `summary_storage_key` — the per-scope Summary/F0 store key (`ctx.conversation_ref`,
  the same chat id for this compatible single-scope pilot)
* physical Retrieval Domain id — an independent identifier for the index files

`RawGroupDigest != sha256(scope_ref)` is normal: they are different domains.
"""
from xcsoa_runtime.context.derived.scope_mapping import ScopeRoute

HANDSHAKE_SCHEMA = "XUANWU_M03_RAW_TO_AUTHORIZED_SCOPE_HANDSHAKE_V1"
ROUTE_SCHEMA = "W11_AUTHORIZED_SCOPE_ROUTE_V1"

# Documented, not enforced: these three values answer different questions.
IDENTITY_DOMAINS = dict(
    retrieval_scope="authorisation key returned by the M03 port",
    summary_storage_key="per-scope Summary/F0 store key (ctx.conversation_ref)",
    retrieval_domain_id="physical Retrieval index identity; unrelated string",
    equality_required=False,
    raw_digest_note="Raw SourceGroup digest is sha256 over the layout payload, "
                    "not over scope_ref",
)

_PRIVACY = {"DEPARTMENT": "DEPARTMENT", "PRIVATE": "PRIVATE", "STUDIO": "SHARED",
            "SHARED": "SHARED", "PROJECT": "PROJECT"}


class ScopeRouteError(Exception):
    """Base class; every subclass is a hard stop for the caller."""


class ScopeRouteAmbiguous(ScopeRouteError):
    pass


class ScopeRouteMismatch(ScopeRouteError):
    pass


class ScopeRouteNotAuthorized(ScopeRouteError):
    pass


class ScopeRouteMalformed(ScopeRouteError):
    pass


def _routes_from(payload):
    if type(payload) is not dict:
        raise ScopeRouteMalformed("SCOPE_ROUTE_PAYLOAD_REQUIRED")
    schema = payload.get("schema")
    if schema == HANDSHAKE_SCHEMA:
        identity = payload.get("identity_domains") or {}
        scope = identity.get("summary_scope") or {}
        auth = identity.get("m03_authorization_scope") or {}
        chat_id = scope.get("value")
        if type(chat_id) is not str or not chat_id:
            raise ScopeRouteMalformed("SCOPE_ROUTE_CHAT_REQUIRED")
        verdict = payload.get("verdict") or {}
        legal_key = verdict.get("legal_summary_storage_key")
        if legal_key and "conversation_ref" not in str(legal_key):
            raise ScopeRouteMalformed("SCOPE_ROUTE_STORE_KEY_UNSUPPORTED")
        return [dict(chat_id=chat_id, working_scope=chat_id, retrieval_scope=chat_id,
                     scope_type=auth.get("scope_type") or "UNKNOWN",
                     scope_id=auth.get("scope_id") or "UNKNOWN",
                     binding_id=auth.get("binding_id") or "UNKNOWN",
                     binding_status="ACTIVE")]
    routes = payload.get("routes")
    if type(routes) is list:
        return [dict(route) for route in routes]
    raise ScopeRouteMalformed("SCOPE_ROUTE_SCHEMA_UNKNOWN")


def select_route(payload, *, chat_id):
    """The single authorised `ScopeRoute` for `chat_id`, or a hard stop."""
    routes = [route for route in _routes_from(payload)
              if route.get("chat_id") == chat_id]
    if not routes:
        raise ScopeRouteNotAuthorized("SCOPE_ROUTE_NOT_FOUND_FOR_CHAT")
    if len(routes) > 1:
        # A chat bound to several scopes must be partitioned by the original
        # Scope Resolver; folding them into one store would mix data.
        raise ScopeRouteAmbiguous("SCOPE_ROUTE_MULTIPLE_SCOPES_REQUIRE_PARTITION")
    route = routes[0]
    status = route.get("binding_status") or "ACTIVE"
    if status != "ACTIVE":
        raise ScopeRouteNotAuthorized("SCOPE_ROUTE_BINDING_NOT_ACTIVE")
    privacy = _PRIVACY.get(route.get("scope_type") or "", None)
    if privacy is None:
        raise ScopeRouteMalformed("SCOPE_ROUTE_PRIVACY_CLASS_UNKNOWN")
    return ScopeRoute(working_scope=route.get("working_scope") or route["chat_id"],
                      retrieval_scope=route.get("retrieval_scope") or route["chat_id"],
                      privacy_class=privacy)


def require_request_scope(route, *, scope_ref):
    """A request may only use the route's own retrieval scope."""
    if not isinstance(route, ScopeRoute):
        raise ValueError("EXPLICIT_SCOPE_ROUTE_REQUIRED")
    if scope_ref != route.retrieval_scope:
        raise ScopeRouteMismatch("SCOPE_ROUTE_SCOPE_MISMATCH")
    return route.retrieval_scope


def route_cache(router, authorization, subject, route, *, scope_ref, audience=None):
    """Delegate to `ScopeDatabaseRouter`; no local authorization decisions."""
    require_request_scope(route, scope_ref=scope_ref)
    return router.cache_for(authorization, subject, route, audience=audience)


def open_retrieval_store(root, *, domain_id, domain_kind, binding_ref,
                         binding_revision):
    """Open the physical Retrieval store for an already-authorised route.

    This is a *selection* seam, not an authority: the caller must already hold
    an authorised `ScopeRoute` from M03, and the on-disk domain row must match
    the descriptor exactly or the store's own `SchemaRejected` fires. `create`
    is always False here, so a missing domain can never be created by accident
    from a request path.
    """
    from pathlib import Path
    from xcsoa_runtime.context.derived.retrieval_schema import RetrievalDomain
    from xcsoa_runtime.context.derived.retrieval_store import RetrievalStore

    if type(domain_id) is not str or not domain_id:
        raise ScopeRouteMalformed("RETRIEVAL_DOMAIN_ID_REQUIRED")
    domain = RetrievalDomain(domain_id, domain_kind, binding_ref, binding_revision)
    path = Path(root) / domain_kind.lower() / domain_id / "retrieval.sqlite"
    return RetrievalStore(path, domain=domain, create=False, journal_mode="WAL")


def retrieval_index_for_domain(root, *, descriptor, namespace, embedding_adapter=None,
                               embedding_manifest=None, query_embedding=None,
                               copy_budget=4096, authorized_candidate_port=None,
                               ranking=None):
    """Build the F0 index the host will bind for one approved domain descriptor.

    This is the assembler seam: it opens the physical store named by the
    approved descriptor with `create=False`, verifies the on-disk domain rows
    through the store itself, and returns the original `RetrievalF0Index`.
    It keeps no registry and performs no authorization; the caller must already
    hold an authorised `ScopeRoute`.
    """
    from xcsoa_runtime.context.derived.retrieval_f0 import RetrievalF0Index
    from xcsoa_runtime.context.derived.retrieval_hybrid import RANKING_LEXICAL_THEN_DENSE

    store = open_retrieval_store(root,
        domain_id=descriptor["domain_id"],
        domain_kind=descriptor["domain_kind"],
        binding_ref=descriptor["m03_binding_ref"],
        binding_revision=descriptor["m03_binding_revision"])
    try:
        index = RetrievalF0Index(store, namespace=namespace, copy_budget=copy_budget,
            embedding_adapter=embedding_adapter,
            embedding_manifest=embedding_manifest,
            query_embedding=query_embedding,
            authorized_candidate_port=authorized_candidate_port,
            ranking=ranking if ranking is not None else RANKING_LEXICAL_THEN_DENSE)
    except BaseException:
        store.close()
        raise
    return index
