"""Optional lossless representation of an original ChatShard message body."""
from dataclasses import dataclass
from hashlib import sha256

PROFILE = "EXACT_MESSAGE_BODY_UTF8_V1"
PART_BYTES = 65536
TABLES = {"message_body_active", "message_body_parts"}
ACTIVE_SCHEMA = """CREATE TABLE IF NOT EXISTS message_body_active(
    message_id TEXT PRIMARY KEY, source_ref TEXT NOT NULL, author_id TEXT NOT NULL,
    payload_hash TEXT NOT NULL, profile TEXT NOT NULL, content_sha256 TEXT NOT NULL,
    byte_len INTEGER NOT NULL, part_count INTEGER NOT NULL)"""
PART_SCHEMA = """CREATE TABLE IF NOT EXISTS message_body_parts(
    message_id TEXT NOT NULL, payload_hash TEXT NOT NULL, part_index INTEGER NOT NULL,
    byte_offset INTEGER NOT NULL, byte_len INTEGER NOT NULL, part_sha256 TEXT NOT NULL,
    body BLOB NOT NULL, PRIMARY KEY(message_id,payload_hash,part_index))"""


class CanonicalBodyRejected(ValueError):
    pass


@dataclass(frozen=True)
class CanonicalPart:
    part_index: int
    byte_offset: int
    byte_len: int
    part_sha256: str
    parent_payload_hash: str
    body: bytes


def split_canonical_parts(raw_bytes, parent_payload_hash):
    for index, offset in enumerate(range(0, len(raw_bytes), PART_BYTES)):
        body = raw_bytes[offset:offset + PART_BYTES]
        yield CanonicalPart(index, offset, len(body), sha256(body).hexdigest(),
                            parent_payload_hash, body)


def reconstruct_canonical_parts(parts, *, payload_hash, content_sha256, byte_len):
    output = bytearray()
    for index, part in enumerate(parts):
        if (type(part) is not CanonicalPart or part.part_index != index
                or part.byte_offset != len(output) or part.parent_payload_hash != payload_hash
                or type(part.body) is not bytes or not 0 < part.byte_len <= PART_BYTES
                or part.byte_len != min(PART_BYTES, byte_len - len(output))
                or len(part.body) != part.byte_len or sha256(part.body).hexdigest() != part.part_sha256):
            raise CanonicalBodyRejected("CANONICAL_PART_INTEGRITY_FAILURE")
        output.extend(part.body)
    if len(output) != byte_len or sha256(output).hexdigest() != content_sha256:
        raise CanonicalBodyRejected("CANONICAL_CONTENT_INTEGRITY_FAILURE")
    return bytes(output)


def large_body_bytes(content):
    # A UTF-8 code point occupies at most four bytes. The ordinary short
    # message path never encodes the text or opens a canonical table.
    if len(content) * 4 <= PART_BYTES:
        return None
    raw = content.encode("utf-8")
    return raw if len(raw) > PART_BYTES else None


def publish(db, payload, raw, payload_hash):
    """Called only inside the shard Owner's existing APPLIED write transaction."""
    db.execute(ACTIVE_SCHEMA)
    db.execute(PART_SCHEMA)
    key = payload["message_id"]
    db.execute("DELETE FROM message_body_parts WHERE message_id=?", (key,))
    db.executemany("INSERT INTO message_body_parts VALUES(?,?,?,?,?,?,?)", (
        (key, payload_hash, part.part_index, part.byte_offset, part.byte_len,
         part.part_sha256, part.body) for part in split_canonical_parts(raw, payload_hash)))
    db.execute("INSERT OR REPLACE INTO message_body_active VALUES(?,?,?,?,?,?,?,?)",
               (key, payload["source_ref"], payload["sender"], payload_hash, PROFILE,
                sha256(raw).hexdigest(), len(raw), (len(raw) + PART_BYTES - 1) // PART_BYTES))


def read_active(db, *, source_ref, message_id, author, payload_hash, byte_len,
                content_sha256, meter=None):
    """Use the current Owner cut and its separate payload and body hash domains."""
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='message_body_active'").fetchone() is None:
        return None  # A legacy shard can contain only Raw.
    active = db.execute("SELECT source_ref,author_id,payload_hash,profile,content_sha256,"
                        "byte_len,part_count FROM message_body_active WHERE message_id=?",
                        (message_id,)).fetchone()
    if active is None:
        if db.execute("SELECT 1 FROM message_body_parts WHERE message_id=? LIMIT 1",
                      (message_id,)).fetchone():
            raise CanonicalBodyRejected("CANONICAL_ACTIVE_LINK_MISSING")
        return None
    expected_parts = (byte_len + PART_BYTES - 1) // PART_BYTES
    if tuple(active) != (source_ref, author, payload_hash, PROFILE, content_sha256,
                         byte_len, expected_parts):
        raise CanonicalBodyRejected("CANONICAL_ACTIVE_LINK_MISMATCH")
    # Bound both the rows decoded and the bytes returned by SQLite, including
    # when stored lengths or BLOBs were corrupted outside the Owner.
    rows = db.execute(
        "SELECT part_index,byte_offset,byte_len,part_sha256,payload_hash,"
        "CASE WHEN part_index BETWEEN 0 AND ?-1 AND byte_offset=part_index*? "
        "AND byte_len=min(?,?-byte_offset) AND typeof(body)='blob' AND length(body)=byte_len THEN body END "
        "FROM message_body_parts WHERE message_id=? AND payload_hash=? ORDER BY part_index LIMIT ?",
        (expected_parts, PART_BYTES, PART_BYTES, byte_len, message_id, payload_hash, expected_parts + 1))

    def parts():
        for row in rows:
            if meter is not None:
                meter.check()
                meter.cost["body_rows"] += 1
                meter.cost["body_bytes"] += len(row[5]) if type(row[5]) is bytes else 0
            yield CanonicalPart(*row)
    if meter is not None:
        meter.opened_message(source_ref, message_id)
    return reconstruct_canonical_parts(parts(), payload_hash=payload_hash,
                                       content_sha256=content_sha256, byte_len=byte_len)
