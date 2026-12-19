"""Physical L2 cache layouts A/B/C as candidate adapters.

No layout writes into a ChatShardStore file, chooses a winner, or migrates L1.
All three must pass the same authorization/integrity/TTL tests; performance
numbers are observations only until an Owner benchmark is approved.
"""
from hashlib import sha256
from pathlib import Path

from xcsoa_runtime.context.derived.cache import ProjectionCache
from xcsoa_runtime.context.derived.util import digest_value


SUMMARY_LAYOUT_ROOT = "LAYOUT_ROOT"
SUMMARY_SUMMARIES_ROOT = "SUMMARIES_ROOT"
_SUMMARY_ROOT_KINDS = (SUMMARY_LAYOUT_ROOT, SUMMARY_SUMMARIES_ROOT)


class CacheLayoutUnavailable(RuntimeError):
    pass


def _slug(value):
    return sha256(value.encode("utf-8")).hexdigest()


def _checked_layout_root(root):
    """Trusted absolute root with no existing symlink and no ``..`` segment."""
    path = Path(root)
    if not path.is_absolute():
        raise ValueError("ABSOLUTE_LAYOUT_ROOT_REQUIRED")
    if ".." in path.parts:
        raise ValueError("LAYOUT_ROOT_DOTDOT_REJECTED")
    for part in (path, *path.parents):
        if part.is_symlink():
            raise ValueError("LAYOUT_SYMLINK_REJECTED")
    return path


def _checked_namespace(namespace):
    if (type(namespace) is not tuple or len(namespace) != 4
            or any(type(item) is not str or not item for item in namespace)):
        raise ValueError("SUMMARY_NAMESPACE_REQUIRED")
    return namespace


def resolve_summary_layout_root(root, *, root_kind, namespace=None):
    """Return the canonical layout root without creating or opening anything.

    ``LAYOUT_ROOT`` is already the layout root and never appends a namespace.
    ``SUMMARIES_ROOT`` appends ``namespaces/<digest>`` exactly once, using the
    same digest as ``WorkspacePreprocessing``; a missing/invalid four-tuple is
    rejected. This is pure path derivation: no layout instance, mkdir, chmod or
    SQLite connection is performed.
    """
    path = _checked_layout_root(root)
    if root_kind not in _SUMMARY_ROOT_KINDS:
        if type(root_kind) is not str or not root_kind:
            raise ValueError("SUMMARY_ROOT_KIND_REQUIRED")
        raise ValueError("SUMMARY_ROOT_KIND_UNKNOWN")
    if root_kind == SUMMARY_LAYOUT_ROOT:
        return path
    _checked_namespace(namespace)
    return path / "namespaces" / digest_value(list(namespace))


def derive_summary_db_path(root, *, root_kind, namespace=None, scope_ref):
    """Return one Summary SQLite path using the existing per-scope rule.

    Only the path is derived; the scope directory and database are not created.
    """
    if type(scope_ref) is not str or not scope_ref:
        raise ValueError("SUMMARY_SCOPE_REF_REQUIRED")
    layout_root = resolve_summary_layout_root(
        root, root_kind=root_kind, namespace=namespace)
    return layout_root / "scopes" / _slug(scope_ref) / "derived_cache.sqlite"


class _BaseLayout:
    def __init__(self, root):
        self.root = Path(root)
        if not self.root.is_absolute():
            raise ValueError("ABSOLUTE_LAYOUT_ROOT_REQUIRED")
        for part in (self.root, *self.root.parents):
            if part.is_symlink():
                raise ValueError("LAYOUT_SYMLINK_REJECTED")
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._cache_instances = {}

    def _cached(self, key, factory):
        if key not in self._cache_instances:
            self._cache_instances[key] = factory()
        return self._cache_instances[key]

    def close(self):
        for cache in self._cache_instances.values():
            cache.close()
        self._cache_instances.clear()


class PerScopePhysicalLayout(_BaseLayout):
    """A: one physical SQLite per authorized scope."""

    kind = "A_PER_SCOPE_SQLITE"

    def scope_root(self, scope_ref):
        return self.root / "scopes" / _slug(scope_ref)

    def db_path_for(self, scope_ref):
        return self.scope_root(scope_ref) / "derived_cache.sqlite"

    def cache_for(self, scope_ref):
        def build():
            scope_root = self.scope_root(scope_ref)
            scope_root.mkdir(mode=0o700, parents=True, exist_ok=True)
            return ProjectionCache(scope_root, db_path=self.db_path_for(scope_ref))
        return self._cached(("A", scope_ref), build)

    def describe(self):
        return dict(kind=self.kind, root=str(self.root),
                    databases=sorted(str(self.db_path_for(scope))
                                     for _, scope in self._cache_instances))


class ChatShardSidecarLayout(_BaseLayout):
    """B: a sidecar cache beside an existing chat shard, never inside it."""

    kind = "B_CHAT_SHARD_SIDECAR"

    def __init__(self, root, shard_path_for_scope):
        super().__init__(root)
        if not callable(shard_path_for_scope):
            raise ValueError("SHARD_PATH_RESOLVER_REQUIRED")
        self.shard_path_for_scope = shard_path_for_scope

    def sidecar_root(self, scope_ref):
        shard = self.shard_path_for_scope(scope_ref)
        if shard is None:
            raise CacheLayoutUnavailable("PENDING_INTERFACE_REVIEW")
        shard = Path(shard)
        if not shard.is_absolute():
            raise ValueError("ABSOLUTE_SHARD_PATH_REQUIRED")
        return Path(str(shard) + ".f0cache")

    def db_path_for(self, scope_ref):
        return self.sidecar_root(scope_ref) / "derived_cache.sqlite"

    def cache_for(self, scope_ref):
        def build():
            sidecar = self.sidecar_root(scope_ref)
            sidecar.mkdir(mode=0o700, parents=True, exist_ok=True)
            return ProjectionCache(sidecar, db_path=self.db_path_for(scope_ref))
        return self._cached(("B", scope_ref), build)

    def describe(self):
        return dict(kind=self.kind, root=str(self.root),
                    sidecars=sorted(str(self.db_path_for(scope))
                                    for _, scope in self._cache_instances))


class HybridCacheLayout(_BaseLayout):
    """C: private scopes use A; shared/department scopes use B sidecars."""

    kind = "C_HYBRID_SCOPE_ROUTED"

    def __init__(self, root, shard_path_for_scope, *,
                 private_prefixes=("member:", "p2p:")):
        super().__init__(root)
        if type(private_prefixes) is not tuple or not private_prefixes:
            raise ValueError("PRIVATE_PREFIXES_REQUIRED")
        self.private_prefixes = private_prefixes
        self.private = PerScopePhysicalLayout(self.root / "private")
        self.shared = ChatShardSidecarLayout(self.root / "shared", shard_path_for_scope)

    def _is_private(self, scope_ref):
        return any(scope_ref.startswith(prefix) for prefix in self.private_prefixes)

    def db_path_for(self, scope_ref):
        layout = self.private if self._is_private(scope_ref) else self.shared
        return layout.db_path_for(scope_ref)

    def cache_for(self, scope_ref):
        layout = self.private if self._is_private(scope_ref) else self.shared
        return layout.cache_for(scope_ref)

    def close(self):
        self.private.close()
        self.shared.close()
        super().close()

    def describe(self):
        return dict(kind=self.kind, root=str(self.root),
                    private=self.private.describe(), shared=self.shared.describe())
