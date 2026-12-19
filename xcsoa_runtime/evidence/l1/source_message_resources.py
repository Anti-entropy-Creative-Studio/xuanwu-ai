"""Optional resource registration inside the original ChatShardStore.

No connections, databases, permissions or Receipt issuer are owned here.
Only an explicitly provisioned EMPTY isolated shard gains the extension.
"""
import hashlib
import hmac
import json

TABLES = {"message_resource_schema", "message_resource_sets", "message_resources"}
RESOURCE_TABLE = """CREATE TABLE message_resources(
        set_ref TEXT NOT NULL REFERENCES message_resource_sets(set_ref),
        ordinal INTEGER NOT NULL, file_key TEXT NOT NULL,
        entry_json TEXT NOT NULL, binding_json TEXT,
        PRIMARY KEY(set_ref,ordinal))"""
RESOURCE_TRIGGERS = (
    """CREATE TRIGGER message_resource_identity_immutable BEFORE UPDATE OF
       set_ref,ordinal,file_key,entry_json ON message_resources
       BEGIN SELECT RAISE(ABORT,'RESOURCE_IDENTITY_IMMUTABLE'); END""",
    """CREATE TRIGGER message_resource_no_delete BEFORE DELETE ON message_resources
       BEGIN SELECT RAISE(ABORT,'RESOURCE_HISTORY_IMMUTABLE'); END""",
)
SCHEMA = (
    "CREATE TABLE message_resource_schema(version INTEGER PRIMARY KEY CHECK(version=1))",
    "INSERT INTO message_resource_schema VALUES(1)",
    """CREATE TABLE message_resource_sets(
        set_ref TEXT PRIMARY KEY, message_id TEXT NOT NULL,
        message_revision INTEGER NOT NULL, watermark INTEGER NOT NULL,
        metadata_json TEXT NOT NULL, registration_mac TEXT NOT NULL,
        UNIQUE(message_id,message_revision))""",
    RESOURCE_TABLE,
    """CREATE TRIGGER message_resource_set_immutable BEFORE UPDATE ON message_resource_sets
       BEGIN SELECT RAISE(ABORT,'RESOURCE_SET_IMMUTABLE'); END""",
    """CREATE TRIGGER message_resource_set_no_delete BEFORE DELETE ON message_resource_sets
       BEGIN SELECT RAISE(ABORT,'RESOURCE_HISTORY_IMMUTABLE'); END""",
    *RESOURCE_TRIGGERS,
)


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def require_schema(db):
    names = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if not TABLES <= names or db.execute("SELECT version FROM message_resource_schema").fetchall() != [(1,)]:
        raise ValueError("RESOURCE_SCHEMA_NOT_PROVISIONED")
    expected = {
        "message_resource_schema": {"version"},
        "message_resource_sets": {"set_ref", "message_id", "message_revision", "watermark", "metadata_json", "registration_mac"},
        "message_resources": {"set_ref", "ordinal", "file_key", "entry_json", "binding_json"},
    }
    for table, columns in expected.items():
        if {r[1] for r in db.execute("PRAGMA table_info(" + table + ")")} != columns:
            raise ValueError("RESOURCE_SCHEMA_MISMATCH")


def initialize(store, ctx, source_ref):
    with store._connection(ctx, source_ref, write=True) as (db, _):
        db.execute("BEGIN IMMEDIATE")
        try:
            names = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if names & TABLES:
                require_schema(db)
            else:
                if any(db.execute("SELECT count(*) FROM " + table).fetchone()[0]
                       for table in ("messages", "raw_events", "runtime_event_origins")):
                    raise ValueError("RESOURCE_PROVISION_REQUIRES_EMPTY_ISOLATED_SHARD")
                for sql in SCHEMA:
                    db.execute(sql)
                require_schema(db)
            db.commit()
        except BaseException:
            db.rollback()
            raise
    return dict(state="RESOURCE_SCHEMA_READY", owner="ORIGINAL_CHAT_SHARD_STORE", new_database=False)


def _source(db, store, ctx, source_ref, message_id):
    basic = db.execute("SELECT chat_id,sender,artifact_ref,event_time_ms FROM messages "
                     "WHERE message_id=? AND deleted=0", (message_id,)).fetchone()
    if basic is None or basic[0] != ctx.conversation_ref:
        raise PermissionError("NOT_FOUND_OR_NOT_AUTHORIZED")
    if ctx.chat_type == "p2p" and basic[1] != ctx.member_id:
        raise PermissionError("NOT_FOUND_OR_NOT_AUTHORIZED")
    content = db.execute("SELECT content FROM messages WHERE message_id=?", (message_id,)).fetchone()[0]
    row = (basic[0], basic[1], content, basic[2])
    origin = db.execute("SELECT o.event_id,o.origin_hash,o.origin_json FROM runtime_event_origins o "
        "JOIN raw_events r ON o.event_id=r.event_id WHERE o.message_id=? "
        "AND r.normalization_status='APPLIED' ORDER BY o.rowid DESC LIMIT 1", (message_id,)).fetchone()
    if origin is None:
        raise ValueError("AUTHENTICATED_RESOURCE_ORIGIN_MISSING")
    value = json.loads(origin[2])
    from xcsoa_runtime.evidence.l1.l1_chat_shards import _hash
    if _hash(value) != origin[1] or not {"resources", "raw_content", "raw_content_type"} <= value.keys():
        raise ValueError("AUTHENTICATED_RESOURCE_ORIGIN_MALFORMED")
    # The original scalar message order may classify a resource-only change
    # as UNCHANGED. It cannot silently keep proving the old resource order.
    # Hold until an actual source revision can represent the changed resource
    # set; never manufacture a platform or logical revision in this extension.
    later = db.execute("SELECT o.origin_hash,o.origin_json FROM runtime_event_origins o "
        "JOIN raw_events r ON o.event_id=r.event_id WHERE o.message_id=? "
        "AND r.normalization_status='UNCHANGED' AND o.rowid>(SELECT rowid FROM runtime_event_origins WHERE event_id=?)",
        (message_id, origin[0])).fetchall()
    for expected_hash, raw in later:
        observed = json.loads(raw)
        if (_hash(observed) != expected_hash or observed.get("resources") != value["resources"]
                or observed.get("raw_content_type") != value["raw_content_type"]
                or observed.get("raw_content") != value["raw_content"]):
            raise PermissionError("RESOURCE_ORIGIN_CHANGE_REQUIRES_ORIGINAL_SOURCE_REVISION")
    resources = value["resources"]
    minimum = 1 if value["raw_content_type"] == "post" else 2
    if type(resources) is not list or not minimum <= len(resources) <= 64:
        raise ValueError("MULTI_RESOURCE_ORIGIN_REQUIRED")
    entries = []
    descriptors = {}
    for ordinal, resource in enumerate(resources):
        if (type(resource) is not dict or set(resource) != {"type", "file_key", "file_name"}
                or resource["type"] not in {"image", "file", "audio", "video"}
                or type(resource["file_key"]) is not str or not resource["file_key"]
                or len(resource["file_key"]) > 256
                or resource["file_name"] is not None and type(resource["file_name"]) is not str):
            raise ValueError("AUTHENTICATED_RESOURCE_SET_AMBIGUOUS")
        descriptor = (resource["type"], resource["file_name"])
        if descriptors.setdefault(resource["file_key"], descriptor) != descriptor:
            raise ValueError("AUTHENTICATED_RESOURCE_SET_AMBIGUOUS")
        entries.append(dict(ordinal=ordinal, file_key=resource["file_key"], file_name=resource["file_name"],
            transport_type=resource["type"], storage_type="image" if resource["type"] == "image" else "file"))
    revision = db.execute("SELECT count(*) FROM message_versions WHERE message_id=? "
        "AND normalization_status='APPLIED'", (message_id,)).fetchone()[0]
    watermark = db.execute("SELECT version FROM shard_state").fetchone()[0]
    if revision < 1 or row[3] is not None:
        raise ValueError("RESOURCE_SOURCE_REGISTRATION_CONFLICT")
    stable_origin = {k: v for k, v in value.items() if k != "authenticated_at"}
    metadata = dict(schema="ORIGINAL_MESSAGE_RESOURCE_SET_V1", namespace=list(store.namespace.key),
        source_ref=source_ref, chat_id=row[0], chat_type=ctx.chat_type, member_id=row[1], message_id=message_id,
        message_revision=revision, content_sha256=hashlib.sha256(row[2].encode()).hexdigest(),
        source_event_time_ms=basic[3],
        original_event_id=origin[0], authenticated_origin_sha256=digest(stable_origin),
        authenticated_payload_hash=value["authenticated_payload_hash"], hash_domain=value["hash_domain"],
        resources=entries)
    return metadata, watermark, value


def owner_mac(issuer, store, payload):
    from xcsoa_runtime.evidence.l1.l1_source_receipt import L1ReceiptAuthority
    if (type(issuer) is not L1ReceiptAuthority or issuer._store is not store
            or issuer.seal_mode != "HMAC_SHA256_OWNER_KEY"):
        raise ValueError("ORIGINAL_KEYED_RESOURCE_ISSUER_REQUIRED")
    return hmac.new(issuer._key, canonical(payload).encode(), hashlib.sha256).hexdigest()


def binding_payload(registered, entry, binding):
    return dict(schema="ORIGINAL_RESOURCE_BYTE_BINDING_V1", set_ref=registered["set_ref"],
        ordinal=entry["ordinal"], file_key=entry["file_key"], storage_type=entry["storage_type"],
        **{k: binding[k] for k in ("storage_ref_id", "content_sha256", "byte_size", "raw_relpath", "stage_relpath")})


def register(store, ctx, source_ref, *, issuer):
    message_id = ctx.envelope.message.message_id
    with store._connection(ctx, source_ref, write=True) as (db, _):
        db.execute("BEGIN IMMEDIATE")
        try:
            require_schema(db)
            metadata, watermark, origin = _source(db, store, ctx, source_ref, message_id)
            m = ctx.envelope.message
            original = [dict(type=r.type, file_key=r.file_key, file_name=r.file_name) for r in m.resources]
            if (metadata["original_event_id"] != ctx.envelope.event_id
                    or metadata["authenticated_payload_hash"] != ctx.envelope.payload_hash
                    or metadata["member_id"] != ctx.member_id
                    or metadata["content_sha256"] != hashlib.sha256(m.body_text.encode()).hexdigest()
                    or original != origin["resources"]):
                raise PermissionError("ORIGINAL_AUTHENTICATED_RESOURCE_SOURCE_REQUIRED")
            ref = "rs1:" + digest(metadata)
            previous = db.execute("SELECT set_ref FROM message_resource_sets WHERE message_id=? "
                "AND message_revision=?", (message_id, metadata["message_revision"])).fetchone()
            if previous and previous[0] != ref:
                raise ValueError("RESOURCE_SET_REVISION_CONFLICT")
            mac = owner_mac(issuer, store, dict(schema="ORIGINAL_RESOURCE_REGISTRATION_V1",
                                               metadata=metadata, watermark=watermark))
            db.execute("INSERT OR IGNORE INTO message_resource_sets VALUES(?,?,?,?,?,?)",
                (ref, message_id, metadata["message_revision"], watermark, canonical(metadata), mac))
            # Older shards have an inline UNIQUE(set_ref,file_key), which SQLite
            # cannot drop separately. Rebuild once inside this writer transaction.
            if db.execute("SELECT 1 FROM pragma_index_list('message_resources') i WHERE i.origin='u' "
                          "AND (SELECT group_concat(name) FROM pragma_index_info(i.name))='set_ref,file_key'").fetchone():
                db.execute("ALTER TABLE message_resources RENAME TO message_resources_legacy")
                db.execute(RESOURCE_TABLE)
                db.execute("INSERT INTO message_resources SELECT set_ref,ordinal,file_key,entry_json,binding_json "
                           "FROM message_resources_legacy")
                db.execute("DROP TABLE message_resources_legacy")
                for trigger in RESOURCE_TRIGGERS:
                    db.execute(trigger)
            for entry in metadata["resources"]:
                db.execute("INSERT INTO message_resources VALUES(?,?,?,?,NULL) ON CONFLICT(set_ref,ordinal) DO NOTHING",
                    (ref, entry["ordinal"], entry["file_key"], canonical(entry)))
            db.commit()
        except BaseException:
            db.rollback()
            raise
    return read(store, ctx, source_ref, message_id, issuer=issuer)


def _read(db, store, ctx, source_ref, message_id, issuer):
    require_schema(db)
    current, watermark, _ = _source(db, store, ctx, source_ref, message_id)
    row = db.execute("SELECT set_ref,watermark,metadata_json,registration_mac FROM message_resource_sets "
        "WHERE message_id=? AND message_revision=?", (message_id, current["message_revision"])).fetchone()
    if row is None or row[0] != "rs1:" + digest(current) or row[2] != canonical(current) or not 1 <= row[1] <= watermark:
        raise ValueError("RESOURCE_SET_NOT_CURRENTLY_REGISTERED")
    expected_mac = owner_mac(issuer, store, dict(schema="ORIGINAL_RESOURCE_REGISTRATION_V1",
                                                metadata=current, watermark=row[1]))
    if not hmac.compare_digest(row[3], expected_mac):
        raise ValueError("RESOURCE_REGISTRATION_SEAL_INVALID")
    rows = db.execute("SELECT ordinal,file_key,entry_json,binding_json FROM message_resources "
                      "WHERE set_ref=? ORDER BY ordinal", (row[0],)).fetchall()
    if len(rows) != len(current["resources"]):
        raise ValueError("RESOURCE_REGISTRATION_INCOMPLETE")
    result = []
    for expected, actual in zip(current["resources"], rows):
        if (actual[0] != expected["ordinal"] or actual[1] != expected["file_key"]
                or actual[2] != canonical(expected)):
            raise ValueError("RESOURCE_ORDER_OR_IDENTITY_CHANGED")
        binding = json.loads(actual[3]) if actual[3] is not None else None
        if binding is not None and canonical(binding) != actual[3]:
            raise ValueError("RESOURCE_BINDING_NOT_CANONICAL")
        result.append(dict(**expected, binding=binding))
    registered = dict(metadata=current, set_ref=row[0], resource_set_sha256=row[0][4:],
                      source_version=watermark, resources=result)
    for entry in result:
        binding = entry["binding"]
        if binding is not None:
            expected_mac = owner_mac(issuer, store, binding_payload(registered, entry, binding))
            if not hmac.compare_digest(binding.get("registration_mac", ""), expected_mac):
                raise ValueError("RESOURCE_BYTE_REGISTRATION_SEAL_INVALID")
    return registered


def read(store, ctx, source_ref, message_id, *, issuer):
    with store._connection(ctx, source_ref) as (db, _):
        db.execute("BEGIN")
        return _read(db, store, ctx, source_ref, message_id, issuer)


class CrossAuthorPublicationHold(PermissionError):
    """A recovery refusal that names itself.

    ``UNKNOWN`` and ``HOLD`` are the same answer to a caller - do not write - so
    the reason is a stable code rather than a message a caller could parse into
    a decision.
    """

    def __init__(self, reason_code, *, detail=""):
        super().__init__(str(reason_code))
        self.reason_code = str(reason_code)
        self.detail = str(detail)


#: Binding states that are not an in-flight publication. ``INTENT`` and
#: ``PUBLISHED`` both mean a writer is midway through the same sealed set, so a
#: second writer can never take that set as a recovery base.
SETTLED_BINDING_STATES = (None, "VERIFIED")


def _siblings_in_flight(registered, ordinal):
    return [entry["ordinal"] for entry in registered["resources"]
            if entry["ordinal"] != ordinal
            and (entry["binding"] or {}).get("state") not in SETTLED_BINDING_STATES]


def sealed_occurrence(store, ctx, source_ref, message_id, ordinal, *, issuer,
                      expected_set_sha256):
    """One occurrence of the original L1 sealed set, named exactly.

    ``expected_set_sha256`` is the caller's own assertion about *which* sealed
    set it means; it is compared, never trusted. The ordinal is a registry
    ordinal, not a list position, and every identity field below comes from the
    L1 owner's persisted rows - there is no argument through which a caller could
    supply a ``file_key``, a hash, a size or an author.

    ``siblings_in_flight`` names every *other* ordinal whose publication is
    midway through: a recovery must not interleave with the original writer, so
    the caller refuses on a non-empty list rather than on a bool.
    """
    if type(ordinal) is not int or ordinal < 0:
        raise CrossAuthorPublicationHold("CROSS_AUTHOR_ORDINAL_REQUIRED")
    if (type(expected_set_sha256) is not str or len(expected_set_sha256) != 64
            or expected_set_sha256 != expected_set_sha256.lower()
            or any(c not in "0123456789abcdef" for c in expected_set_sha256)):
        raise CrossAuthorPublicationHold("CROSS_AUTHOR_SET_DIGEST_REQUIRED")
    try:
        registered = read(store, ctx, source_ref, message_id, issuer=issuer)
    except PermissionError:
        raise CrossAuthorPublicationHold(
            "CROSS_AUTHOR_SOURCE_NOT_AUTHORIZED") from None
    except ValueError as exc:
        # A missing/unsealed/not-current set is a refusal, never an empty answer.
        raise CrossAuthorPublicationHold(
            "CROSS_AUTHOR_SEALED_SET_UNAVAILABLE", detail=str(exc)) from None
    if registered["resource_set_sha256"] != expected_set_sha256:
        raise CrossAuthorPublicationHold("CROSS_AUTHOR_SET_DIGEST_MISMATCH")
    if ordinal >= len(registered["resources"]):
        raise CrossAuthorPublicationHold("CROSS_AUTHOR_ORDINAL_INVALID")
    entry = registered["resources"][ordinal]
    if entry["ordinal"] != ordinal:
        raise CrossAuthorPublicationHold("CROSS_AUTHOR_ORDINAL_MISMATCH")
    metadata = registered["metadata"]
    binding = entry["binding"]
    return dict(schema="ORIGINAL_SEALED_OCCURRENCE_V1",
                set_ref=registered["set_ref"],
                resource_set_sha256=registered["resource_set_sha256"],
                source_version=registered["source_version"],
                chat_id=metadata["chat_id"],
                message_id=metadata["message_id"],
                message_revision=metadata["message_revision"],
                original_event_id=metadata["original_event_id"],
                authenticated_payload_hash=metadata["authenticated_payload_hash"],
                author_id=metadata["member_id"],
                ordinal=ordinal,
                file_key=entry["file_key"],
                file_name=entry["file_name"],
                transport_type=entry["transport_type"],
                storage_type=entry["storage_type"],
                bytes_state=(binding or {}).get("state", "PENDING_FETCH"),
                content_sha256=(binding or {}).get("content_sha256"),
                byte_size=(binding or {}).get("byte_size"),
                siblings_in_flight=_siblings_in_flight(registered, ordinal))


def binding_intent(store, ctx, source_ref, message_id, ordinal, plan, *, issuer):
    """Only original Raw writer calls this after real download admission.

    Issuance never consumes this dictionary from a caller: it re-reads original
    persisted rows, authenticated origin, locator and physical bytes.
    """
    with store._connection(ctx, source_ref, write=True) as (db, _):
        db.execute("BEGIN IMMEDIATE")
        try:
            registered = _read(db, store, ctx, source_ref, message_id, issuer)
            if type(ordinal) is not int or not 0 <= ordinal < len(registered["resources"]):
                raise ValueError("RESOURCE_ORDINAL_INVALID")
            entry = registered["resources"][ordinal]
            expected_mac = owner_mac(issuer, store, binding_payload(registered, entry, plan))
            if not hmac.compare_digest(plan.get("registration_mac", ""), expected_mac):
                raise ValueError("RESOURCE_BYTE_REGISTRATION_SEAL_INVALID")
            if (ctx.envelope.message.message_id != message_id or ctx.member_id != registered["metadata"]["member_id"]
                    or ctx.envelope.payload_hash != registered["metadata"]["authenticated_payload_hash"]):
                raise PermissionError("ORIGINAL_RESOURCE_ACQUISITION_CONTEXT_REQUIRED")
            previous = entry["binding"]
            immutable = ("storage_ref_id", "content_sha256", "byte_size", "raw_relpath")
            if previous and any(previous[k] != plan[k] for k in immutable):
                raise ValueError("REGISTERED_RESOURCE_BYTES_CONFLICT")
            value = plan if previous is None or previous["state"] == "INTENT" else previous
            db.execute("UPDATE message_resources SET binding_json=? WHERE set_ref=? AND ordinal=?",
                       (canonical(value), registered["set_ref"], ordinal))
            db.commit()
        except BaseException:
            db.rollback()
            raise
    return value


def binding_state(store, ctx, source_ref, message_id, ordinal, state, *, issuer):
    if state not in {"PUBLISHED", "VERIFIED"}:
        raise ValueError("RESOURCE_BINDING_STATE_INVALID")
    with store._connection(ctx, source_ref, write=True) as (db, _):
        db.execute("BEGIN IMMEDIATE")
        try:
            registered = _read(db, store, ctx, source_ref, message_id, issuer)
            if ctx.member_id != registered["metadata"]["member_id"]:
                raise PermissionError("RESOURCE_RECOVERY_AUTHOR_REQUIRED")
            entry = registered["resources"][ordinal]
            if entry["binding"] is None:
                raise ValueError("RESOURCE_BINDING_INTENT_MISSING")
            binding = dict(entry["binding"])
            binding["state"] = state
            db.execute("UPDATE message_resources SET binding_json=? WHERE set_ref=? AND ordinal=?",
                       (canonical(binding), registered["set_ref"], ordinal))
            db.commit()
        except BaseException:
            db.rollback()
            raise
