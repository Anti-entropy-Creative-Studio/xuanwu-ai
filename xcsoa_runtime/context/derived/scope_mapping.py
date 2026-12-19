"""Authorized Scope routing, federated search and no-clobber derived backups."""
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import shutil
import sqlite3

from xcsoa_runtime.context.derived.cache import CacheDenied
from xcsoa_runtime.context.derived.cache import ProjectionCache
from xcsoa_runtime.context.derived.util import identifier


@dataclass(frozen=True)
class M03ScopeDescriptor:
    scope_id: str
    scope_type: str  # "PRIVATE", "DEPARTMENT", "STUDIO", "PROJECT"
    tenant_id: str = "tenant-feishu-prod"
    status: str = "ACTIVE"
    binding_id: str = ""
    created_at_ms: int = 0
    audience: tuple[str, ...] = ()
    is_m03_backed: bool = True

    def __post_init__(self):
        if not identifier(self.scope_id):
            raise ValueError("M03_SCOPE_DESCRIPTOR_ID_REQUIRED")
        if self.scope_type not in ("PRIVATE", "DEPARTMENT", "STUDIO", "PROJECT"):
            raise ValueError("M03_SCOPE_TYPE_INVALID")
        if self.status not in ("ACTIVE", "INACTIVE", "ARCHIVED", "REVOKED"):
            raise ValueError("M03_SCOPE_STATUS_INVALID")


class M03ScopeBindingLoader:
    """Loads active M03 scope descriptors for a chat or member.

    Supports legal multi-ACTIVE scope bindings per chat without throwing
    AMBIGUOUS_GROUP_CHAT_SCOPE. Fails closed if bindings are missing,
    ambiguous, inactive, or unauthorized for subject or publication audience.
    """
    def __init__(self, organization_store=None, *, connection=None, connection_factory=None):
        self.organization_store = organization_store
        self.connection = connection
        self.connection_factory = connection_factory

    def resolve_authorized_scopes(
        self,
        authorization,
        *,
        subject: str,
        chat_id: str,
        descriptors: tuple[M03ScopeDescriptor, ...] | None = None,
        audience: tuple[str, ...] | str | None = None,
        connection: sqlite3.Connection | None = None,
    ) -> tuple[M03ScopeDescriptor, ...]:
        if not identifier(subject) or not identifier(chat_id):
            raise ValueError("SUBJECT_AND_CHAT_ID_REQUIRED")

        active_descriptors: list[M03ScopeDescriptor] = []
        if descriptors is not None:
            for desc in descriptors:
                if not isinstance(desc, M03ScopeDescriptor):
                    raise ValueError("INVALID_M03_SCOPE_DESCRIPTOR")
                if desc.status != "ACTIVE":
                    continue
                if not identifier(desc.scope_id):
                    continue
                if desc.scope_type == "PROJECT":
                    if not desc.is_m03_backed:
                        continue
                    has_m03 = hasattr(authorization, "verify_m03_project_backing") and callable(authorization.verify_m03_project_backing)
                    if not has_m03 or not authorization.verify_m03_project_backing(subject, desc.scope_id):
                        raise CacheDenied("PROJECT_SCOPE_NOT_SUPPORTED_BY_M03")
                active_descriptors.append(desc)
        elif self.organization_store is not None:
            # 1. Prefer formal controlled port: list_authorized_chat_scopes
            if hasattr(self.organization_store, "list_authorized_chat_scopes") and callable(self.organization_store.list_authorized_chat_scopes):
                try:
                    kwargs = dict(chat_id=chat_id, caller_member_id=subject)
                    conn = connection or self.connection
                    if conn is None and self.connection_factory:
                        conn = self.connection_factory()
                    if conn is not None:
                        kwargs["connection"] = conn
                    scope_results = self.organization_store.list_authorized_chat_scopes(**kwargs)
                    for item in scope_results:
                        if isinstance(item, dict):
                            stype = item.get("scope_type")
                            sid = item.get("scope_id")
                            status = item.get("status", "ACTIVE")
                            bid = item.get("binding_id", "")
                        elif isinstance(item, (tuple, list)) and len(item) >= 2:
                            stype, sid = item[0], item[1]
                            status = "ACTIVE"
                            bid = ""
                        else:
                            continue
                        if status != "ACTIVE":
                            continue
                        if not sid or not identifier(sid):
                            continue
                        active_descriptors.append(
                            M03ScopeDescriptor(
                                scope_id=sid,
                                scope_type=stype,
                                status="ACTIVE",
                                binding_id=bid,
                                is_m03_backed=True,
                            )
                        )
                except Exception as exc:
                    raise CacheDenied(f"M03_BINDING_LOAD_FAILED:{exc}") from exc

            # 2. Controlled fallback: list_active_chat_scope_bindings_in_transaction (REQUIRES connection)
            elif hasattr(self.organization_store, "list_active_chat_scope_bindings_in_transaction"):
                conn = connection or self.connection or getattr(self.organization_store, "connection", None)
                if conn is None and self.connection_factory:
                    conn = self.connection_factory()
                if conn is None:
                    raise CacheDenied("M03_CONNECTION_REQUIRED:CANNOT_CALL_TRANSACTION_WITHOUT_CONNECTION")
                try:
                    pairs = self.organization_store.list_active_chat_scope_bindings_in_transaction(
                        chat_id=chat_id, chat_type="group", connection=conn
                    )
                    for stype, sid in pairs:
                        if not sid or not identifier(sid):
                            continue
                        active_descriptors.append(
                            M03ScopeDescriptor(
                                scope_id=sid,
                                scope_type=stype,
                                status="ACTIVE",
                                is_m03_backed=True,
                            )
                        )
                except Exception as exc:
                    raise CacheDenied(f"M03_BINDING_LOAD_FAILED:{exc}") from exc

        if not active_descriptors:
            raise CacheDenied("SCOPE_RESOLUTION_HOLD:NO_ACTIVE_BINDINGS")

        aud = ()
        if audience:
            aud = (audience,) if isinstance(audience, str) else tuple(audience)

        authorized = []
        for desc in active_descriptors:
            # Check subject authorization
            if not authorization.authorize_scope(subject, desc.scope_id):
                continue
            # Check audience authorization (publication gate)
            if aud and any(not authorization.authorize_scope(m, desc.scope_id) for m in aud):
                continue
            authorized.append(desc)

        if not authorized:
            raise CacheDenied("SCOPE_RESOLUTION_HOLD:NO_AUTHORIZED_SCOPES")

        return tuple(authorized)


@dataclass(frozen=True)
class ScopeRoute:
    working_scope: str
    retrieval_scope: str
    privacy_class: str
    m03_descriptor: object = None

    def __post_init__(self):
        if not identifier(self.working_scope) or not identifier(self.retrieval_scope):
            raise ValueError("SCOPE_ROUTE_IDS_REQUIRED")
        if self.privacy_class not in ("PRIVATE", "DEPARTMENT", "SHARED", "PROJECT"):
            raise ValueError("SCOPE_PRIVACY_CLASS_INVALID")


class ScopeDatabaseRouter:
    def __init__(self, layout):
        self.layout = layout

    def cache_for(self, authorization, subject, route, audience=None):
        if not isinstance(route, ScopeRoute):
            raise ValueError("EXPLICIT_SCOPE_ROUTE_REQUIRED")
        if not authorization.authorize_scope(subject, route.retrieval_scope):
            raise CacheDenied("SCOPE_ROUTE_NOT_AUTHORIZED")
        if audience:
            aud = (audience,) if isinstance(audience, str) else tuple(audience)
            for aud_member in aud:
                if not authorization.authorize_scope(aud_member, route.retrieval_scope):
                    raise CacheDenied("SCOPE_ROUTE_AUDIENCE_NOT_AUTHORIZED")
        if route.privacy_class == "PROJECT":
            if route.m03_descriptor is not None and not getattr(route.m03_descriptor, "is_m03_backed", False):
                raise CacheDenied("PROJECT_SCOPE_NOT_SUPPORTED_BY_M03")
            has_m03_verifier = hasattr(authorization, "verify_m03_project_backing") and callable(authorization.verify_m03_project_backing)
            if not has_m03_verifier or not authorization.verify_m03_project_backing(subject, route.retrieval_scope):
                raise CacheDenied("PROJECT_SCOPE_NOT_SUPPORTED_BY_M03")
        return self.layout.cache_for(route.retrieval_scope)


@dataclass(frozen=True)
class FederatedSearchResult:
    status: str
    hits: tuple
    denied_scopes: tuple
    qualification: str


class FederatedEvidenceSearch:
    def __init__(self, service, router):
        self.service = service
        self.router = router

    def search(self, authorization, *, subject, routes, query, now_ms, limit=10, audience=None):
        hits = []
        denied = []
        incomplete = False
        for route in tuple(routes):
            try:
                self.router.cache_for(authorization, subject, route, audience=audience)
            except CacheDenied:
                denied.append(route.retrieval_scope)
                continue
            projections = self.service.search(authorization, subject=subject,
                scope_ref=route.retrieval_scope, query=query, now_ms=now_ms,
                limit=limit)
            # Legacy tuples and unknown statuses do not establish completeness.
            # Keep the original per-scope authority and result status vocabulary.
            incomplete |= (getattr(projections, 'status', None) not in ('MATCH', 'NO_MATCH')
                           or bool(getattr(projections, 'truncated', False)))
            hits.extend((route.retrieval_scope, projection) for projection in projections)
        hits.sort(key=lambda row: (
            max((item.created_at_ms for item in row[1].bundle.items), default=0),
            row[1].bundle.bundle_id), reverse=True)
        incomplete |= len(hits) > limit
        hits = hits[:limit]
        status = "ACCESS_DENIED" if denied and not hits else (
            "PARTIAL" if denied or incomplete else "PASS_SYNTHETIC")
        return FederatedSearchResult(status, tuple(hits), tuple(denied),
            "PER_SCOPE_LINEARIZATION_NOT_GLOBAL_SNAPSHOT")


def _sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _safe_absolute(path):
    path = Path(path)
    if not path.is_absolute():
        raise ValueError("ABSOLUTE_BACKUP_PATH_REQUIRED")
    for part in (path, *path.parents):
        if part.is_symlink():
            raise ValueError("BACKUP_SYMLINK_REJECTED")
    return path


def backup_scope(cache, destination):
    """Create one new derived backup; never overwrite an existing object."""
    destination = _safe_absolute(destination)
    try:
        destination.mkdir(mode=0o700, parents=True, exist_ok=False)
    except FileExistsError:
        raise CacheDenied("BACKUP_VERSION_CONFLICT") from None
    target_db = sqlite3.connect(destination / "derived_cache.sqlite")
    try:
        cache.conn.backup(target_db)
    finally:
        target_db.close()
    shutil.copytree(cache.root / "markdown", destination / "markdown")
    files = []
    for path in sorted(destination.rglob("*")):
        if path.is_file() and path.name != "MANIFEST.json":
            files.append(dict(path=path.relative_to(destination).as_posix(),
                size=path.stat().st_size, sha256=_sha(path)))
    manifest = dict(schema="F0_R5_DERIVED_BACKUP_V1", files=files)
    (destination / "MANIFEST.json").write_text(json.dumps(
        manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


def restore_scope(backup_root, destination, **cache_kwargs):
    backup_root = _safe_absolute(backup_root)
    destination = _safe_absolute(destination)
    manifest = json.loads((backup_root / "MANIFEST.json").read_text(encoding="utf-8"))
    if manifest.get("schema") != "F0_R5_DERIVED_BACKUP_V1":
        raise ValueError("BACKUP_SCHEMA_INVALID")
    for row in manifest["files"]:
        relative = Path(row["path"])
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("BACKUP_UNSAFE_PATH")
        source = backup_root / relative
        if not source.is_file() or source.stat().st_size != row["size"] or _sha(source) != row["sha256"]:
            raise CacheDenied("BACKUP_INTEGRITY_MISMATCH")
    try:
        destination.mkdir(mode=0o700, parents=True, exist_ok=False)
    except FileExistsError:
        raise CacheDenied("RESTORE_VERSION_CONFLICT") from None
    for row in manifest["files"]:
        source = backup_root / row["path"]
        target = destination / row["path"]
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if target.exists():
            raise CacheDenied("RESTORE_VERSION_CONFLICT")
        shutil.copy2(source, target)
    return ProjectionCache(destination, **cache_kwargs)
