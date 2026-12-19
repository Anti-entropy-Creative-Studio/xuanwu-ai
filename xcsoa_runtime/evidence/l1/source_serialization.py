"""Existing Owner SQLite writer reservations for bounded source release.

No source rows, schema, ACL or receipt are created here. The composition layer
only coordinates the exact original store/visibility databases named by the
existing keyed receipt Owner, never paths supplied by a request.
"""
from contextlib import contextmanager, ExitStack
from pathlib import Path
import sqlite3

from FLASH_C_MESSAGE_RESOURCE_ADAPTER_SOURCE.l1_source_receipt import L1ReceiptAuthority
from FLASH_C_MESSAGE_RESOURCE_ADAPTER_SOURCE.raw_storage_contract import RawStorageManager
from xcsoa_runtime.workspace_prototype.l1_chat_shards import ChatShardStore, ShardNamespace


class SourceSerializationError(PermissionError):
    pass


@contextmanager
def original_source_release_fence(l1_authority, *, ctx, anchors):
    """Reserve original writers until the caller's outer section ends.

    The caller must keep this context alive through M03 COMMIT. Reservations
    alone grant nothing: original M03 and sealed-source checks still run under
    them. Only BEGIN/ROLLBACK are issued; rw mode cannot create a missing DB.
    """
    if not isinstance(l1_authority, L1ReceiptAuthority):
        raise SourceSerializationError("ORIGINAL_L1_RECEIPT_OWNER_REQUIRED")
    store, storage = l1_authority._store, l1_authority._storage
    if (not isinstance(store, ChatShardStore)
            or ShardNamespace.from_context(ctx) != store.namespace):
        raise SourceSerializationError("SOURCE_LOCK_NAMESPACE_MISMATCH")
    if type(anchors) not in (tuple, list) or not anchors:
        raise SourceSerializationError("SOURCE_LOCK_ANCHORS_REQUIRED")
    targets = {}
    for anchor in anchors:
        if type(anchor) is not dict:
            raise SourceSerializationError("SOURCE_LOCK_ANCHOR_INVALID")
        ref = anchor.get("source_ref")
        if (type(ref) is not str or ref not in store._sources
                or store._sources[ref] != ctx.conversation_ref):
            raise SourceSerializationError("SOURCE_LOCK_SCOPE_MISMATCH")
        store.authorize(ctx, ref, "metadata")
        path = store._path(ref)
        targets[str(path)] = ("L1_SHARD", path, ref)
    if storage is not None:
        if not isinstance(storage, RawStorageManager):
            raise SourceSerializationError("ORIGINAL_RAW_VISIBILITY_OWNER_REQUIRED")
        storage._assert_root_path_identity()
        path = storage._visibility_path
        # The original owner fixes this location below its pinned root.
        if path != storage.raw_root / ".l1" / "publication-visibility.sqlite":
            raise SourceSerializationError("SOURCE_VISIBILITY_OWNER_PATH_MISMATCH")
        store._no_symlinks(path)
        targets[str(path)] = ("RAW_VISIBILITY", path, None)
    elif any(anchor.get("artifact_ref") is not None for anchor in anchors):
        raise SourceSerializationError("SOURCE_VISIBILITY_OWNER_REQUIRED")
    yielded = False
    try:
        with ExitStack() as stack:
            for _, (kind, path, ref) in sorted(targets.items()):
                if not path.is_file():
                    raise SourceSerializationError("SOURCE_LOCK_DATABASE_MISSING")
                if kind == "L1_SHARD":
                    db = stack.enter_context(store._opened_connection(path, ref, "rw"))
                else:
                    db = sqlite3.connect(Path(path).as_uri() + "?mode=rw", uri=True, timeout=0.25)
                    stack.callback(db.close)
                db.execute("PRAGMA busy_timeout=250")
                db.execute("BEGIN IMMEDIATE")
                stack.callback(db.rollback)
            yielded = True
            yield dict(qualification="M03_COMMIT_WITH_ORIGINAL_SOURCE_WRITERS_RESERVED",
                       locked_owners=tuple(sorted({v[0] for v in targets.values()})),
                       database_count=len(targets), source_rows_written=0)
    except sqlite3.Error as exc:
        reason = ("SOURCE_WRITER_CONFLICT_DURING_RELEASE" if yielded
                  else "SOURCE_RELEASE_RESERVATION_UNAVAILABLE")
        raise SourceSerializationError(reason) from exc
