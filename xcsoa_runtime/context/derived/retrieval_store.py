"""Isolated ordinary-SQLite retrieval reference store.

This is one rebuildable derived projection per already-resolved M03 domain. It
owns no Source truth, permission, PreScore, Summary, Outbox or runtime. Callers
must supply an authorized source set on every read; nothing here resolves a
domain, mints a grant or reads a formal root.

Reference properties deliberately implemented here:
  * create=False never initializes or migrates; create=True only creates a
    missing file or validates the exact existing contract.
  * SQL object symbols come from SHA256 of the opaque generation id, never from
    caller text.
  * Source revisions are opaque and unordered; CAS is a local counter.
  * Lexical and vector generations are immutable; the active pointer is the
    only publication fact.
  * Exactly one F32_LE BLOB representation; no vector extension is loaded.
"""
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import sqlite3
import stat
import struct
import threading

from xcsoa_runtime.context.derived.retrieval_lexical import LEXICAL_PROFILES, LEXICAL_PROFILE_ID
from xcsoa_runtime.context.derived.retrieval_lexical import LexicalInputRejected
from xcsoa_runtime.context.derived.retrieval_schema import BASE_STATEMENTS
from xcsoa_runtime.context.derived.retrieval_schema import BASE_TABLES
from xcsoa_runtime.context.derived.retrieval_schema import BODY_STATES
from xcsoa_runtime.context.derived.retrieval_schema import CHUNK_KINDS
from xcsoa_runtime.context.derived.retrieval_schema import EXTRACTION_STATUSES
from xcsoa_runtime.context.derived.retrieval_schema import RetrievalDomain
from xcsoa_runtime.context.derived.retrieval_schema import SCHEMA_CONTRACT_ID
from xcsoa_runtime.context.derived.retrieval_schema import SCHEMA_VERSION

ALLOWED_VECTOR_RECEIPT_PREFIXES = (
    "M5_SUMMARY_V1:",
    "SESSION_ONELINER_V1:",
    "EPOCH_BACKTRACK_V1:",
    "DEEP_LTM_V1:",
)


def _has_qualified_vector_receipt_prefix(receipt_ref, profile_hash):
    text = str(receipt_ref or "")
    suffix = f"{profile_hash}:"
    return any(text.startswith(f"{pfx}{suffix}") for pfx in ALLOWED_VECTOR_RECEIPT_PREFIXES)
from xcsoa_runtime.context.derived.retrieval_schema import SOURCE_STATES
from xcsoa_runtime.context.derived.retrieval_schema import SOURCE_TYPES
from xcsoa_runtime.context.derived.retrieval_schema import SPAN_SYSTEMS
from xcsoa_runtime.context.derived.retrieval_schema import SchemaRejected
from xcsoa_runtime.context.derived.retrieval_schema import generation_statements
from xcsoa_runtime.context.derived.retrieval_schema import generation_symbol
from xcsoa_runtime.context.derived.retrieval_schema import manifest_hash
from xcsoa_runtime.context.derived.retrieval_schema import statement_hash

MAX_CHUNKS_PER_EVENT = 4096
MAX_VECTOR_ROWS = 100000
MAX_DIMENSION = 65536
JOURNAL_MODES = ("DELETE", "WAL")
CHANNELS = ("text",)


class RetrievalRejected(ValueError):
    """Supplied data does not satisfy the trusted retrieval contract."""


class RetrievalUnavailable(RuntimeError):
    """The store or a requested generation is not usable."""


def validate_embedding_manifest(manifest):
    if type(manifest) is not dict:
        raise RetrievalRejected("PROFILE_MANIFEST_REQUIRED")
    required = ("model_artifact_id", "model_revision", "tokenizer_artifact_id",
                "tokenizer_revision", "dimensions", "element_type", "pooling_id",
                "query_format_id", "document_format_id", "normalization_id",
                "metric_id", "quantization_id")
    if set(manifest) != set(required):
        raise RetrievalRejected("PROFILE_MANIFEST_FIELDS")
    dimensions = manifest["dimensions"]
    if type(dimensions) is not int or isinstance(dimensions, bool) or not 1 <= dimensions <= MAX_DIMENSION:
        raise RetrievalRejected("PROFILE_DIMENSION_INVALID")
    if manifest["element_type"] != "F32_LE":
        raise RetrievalRejected("PROFILE_ELEMENT_TYPE")
    for key in required:
        if key != "dimensions" and (type(manifest[key]) is not str or
                not 1 <= len(manifest[key]) <= 256 or manifest[key] != manifest[key].strip()):
            raise RetrievalRejected("PROFILE_FIELD_INVALID")
    if (manifest["normalization_id"] not in ("l2", "L2", "L2_UNIT")
            or manifest["metric_id"] not in ("l2", "L2")):
        raise RetrievalRejected("MATH_UNSUPPORTED")


def _reject_vector_metadata(value):
    if isinstance(value, dict):
        for key, item in value.items():
            if key in {"embedding", "vector", "vectors", "usage_scope", "raw_vector", "embedding_batch"}:
                raise RetrievalRejected("EPHEMERAL_RAW_VECTOR_PERSISTENCE_FORBIDDEN")
            _reject_vector_metadata(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _reject_vector_metadata(item)


def _lexical_profile(profile_id):
    if type(profile_id) is not str or profile_id not in LEXICAL_PROFILES:
        raise RetrievalRejected("LEXICAL_PROFILE_UNSUPPORTED")
    return LEXICAL_PROFILES[profile_id]


def score_terms(query, channels, profile=LEXICAL_PROFILES[LEXICAL_PROFILE_ID]):
    return profile.rank(query, channels)


def _effective_pipeline(manifest):
    """R15 recorded this legacy ID while using its single Han/Latin analyzer.

    Preserve the declared identifier. An explicit request for NFKC semantics
    never qualifies against the implementation that actually wrote the rows.
    """
    declared = manifest["lexical_profile_id"]
    effective = LEXICAL_PROFILE_ID if declared == "nfkc-1" else declared
    _lexical_profile(effective)
    if manifest.get("effective_lexical_profile_id", effective) != effective:
        raise RetrievalRejected("LEXICAL_PROFILE_MANIFEST_MISMATCH")
    if declared != effective:
        return dict(manifest, effective_lexical_profile_id=effective)
    return manifest


def _generation_pipeline(generation):
    manifest = json.loads(generation["pipeline_manifest_json"])
    if (manifest.get("lexical_profile_id") != generation["lexical_profile_id"]
            or manifest_hash(manifest) != generation["pipeline_manifest_hash"]):
        raise RetrievalRejected("LEXICAL_PROFILE_MANIFEST_MISMATCH")
    return _effective_pipeline(manifest)


def _generation_profile(generation):
    manifest = _generation_pipeline(generation)
    return _lexical_profile(manifest.get("effective_lexical_profile_id", manifest["lexical_profile_id"]))


def _now_iso(ms):
    return datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc).isoformat()


def _opaque(value, code, *, max_len=256):
    if type(value) is not str or not value or value != value.strip():
        raise RetrievalRejected(code)
    if len(value) > max_len:
        raise RetrievalRejected(code)
    return value


def _hex64(value, code):
    if (type(value) is not str or len(value) != 64
            or any(char not in "0123456789abcdef" for char in value)):
        raise RetrievalRejected(code)
    return value


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _normalise_sql(sql):
    return " ".join(str(sql).split())


def _object_name(statement):
    """Trusted object name from a CREATE statement.

    REPAIR1 round 3: 'CREATE VIRTUAL TABLE <name> USING fts5(...)' carries the
    name at index 3, not 4; the earlier index returned the USING keyword.
    """
    words = statement.split()
    if len(words) < 4:
        raise SchemaRejected("TRUSTED_STATEMENT_INVALID")
    if words[1] == "VIRTUAL":
        return words[3]
    return words[2]


@dataclass(frozen=True)
class RetrievalRuntime:
    python_executable: str
    python_version: str
    sqlite_version: str
    sqlite_source_id: str
    compile_options: tuple
    journal_mode: str
    synchronous: str
    fts5: bool
    strict_tables: bool
    json1: bool
    qualification: str


def _connect(path):
    """Open without any mutating pragma.

    0018: journal_mode is a write and must never run against an unknown or
    mismatching existing database. Structural and domain qualification happens
    first; only a qualified store applies its requested journal mode.
    """
    from xcsoa_runtime.evidence.l1.l1_chat_shards import SourceReadConnection
    connection = sqlite3.connect(Path(path).as_uri() + "?mode=rw", uri=True,
                                 isolation_level=None, timeout=5.0,
                                 check_same_thread=False, factory=SourceReadConnection)
    connection.row_factory = sqlite3.Row
    return connection


def _compile_options(connection):
    try:
        return tuple(row[0] for row in connection.execute("PRAGMA compile_options"))
    except sqlite3.DatabaseError:
        return ()


def capabilities(connection):
    fts5 = True
    try:
        connection.execute("CREATE VIRTUAL TABLE temp.__fts_probe USING fts5(x)")
        connection.execute("DROP TABLE temp.__fts_probe")
    except sqlite3.DatabaseError:
        fts5 = False
    strict = True
    try:
        connection.execute("CREATE TABLE temp.__strict_probe(x INTEGER) STRICT")
        connection.execute("DROP TABLE temp.__strict_probe")
    except sqlite3.DatabaseError:
        strict = False
    json1 = connection.execute("SELECT json_valid('{\"a\":1}')").fetchone()[0] == 1
    return fts5, strict, json1


class RetrievalStore:
    def __init__(self, path, *, domain, create=False, journal_mode="DELETE"):
        if type(domain) is not RetrievalDomain:
            raise RetrievalRejected("RETRIEVAL_DOMAIN_REQUIRED")
        if type(create) is not bool:
            raise RetrievalRejected("CREATE_FLAG_REQUIRED")
        if journal_mode not in JOURNAL_MODES:
            raise RetrievalRejected("JOURNAL_MODE_INVALID")
        if type(path) is not str and not isinstance(path, Path):
            raise RetrievalRejected("PATH_REQUIRED")
        self.domain = domain
        self.journal_mode = journal_mode
        self.path = Path(path)
        if not self.path.is_absolute() or ".." in self.path.parts:
            raise RetrievalRejected("ABSOLUTE_PATH_REQUIRED")
        self._read_lock = threading.RLock()
        self.connection = None
        parent = self.path.parent
        for part in (parent, *parent.parents):
            if part.is_symlink():
                raise RetrievalRejected("PARENT_SYMLINK_REJECTED")
        descriptor = None
        created = False
        try:
            try:
                before = self.path.lstat()
            except FileNotFoundError:
                if not create:
                    raise RetrievalRejected("STORE_NOT_FOUND") from None
                parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                descriptor = self._create()
                created = True
                before = os.fstat(descriptor)
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
                raise RetrievalRejected("STORE_REGULAR_SINGLE_LINK_REQUIRED")
            if before.st_uid != os.getuid() or stat.S_IMODE(before.st_mode) != 0o600:
                raise RetrievalRejected("PRIVATE_STORE_PROTECTION_REQUIRED")
            if not created and before.st_size == 0:
                raise SchemaRejected("EXISTING_EMPTY_STORE_UNQUALIFIED")
            protection = parent.stat()
            if protection.st_uid != os.getuid() or stat.S_IMODE(protection.st_mode) != 0o700:
                raise RetrievalRejected("PRIVATE_PARENT_PROTECTION_REQUIRED")
            self._identity = (before.st_dev, before.st_ino)
            self.connection = _connect(self.path)
            self._assert_identity()
            self.connection.execute("PRAGMA foreign_keys=ON")
            self.connection.execute("PRAGMA synchronous=FULL")
            self._validate_capabilities()
            if created:
                self._initialize()
            else:
                self._validate_existing()
            self._apply_journal_mode(journal_mode)
            self._assert_identity()
        except BaseException:
            if self.connection is not None:
                self.connection.close()
            raise
        finally:
            if descriptor is not None:
                os.close(descriptor)

    def _apply_journal_mode(self, journal_mode):
        actual = self.connection.execute("PRAGMA journal_mode=" + journal_mode).fetchone()[0]
        if str(actual).lower() != journal_mode.lower():
            raise RetrievalUnavailable("JOURNAL_MODE_NOT_APPLIED:" + str(actual))
        self.connection.execute("PRAGMA synchronous=FULL")
        return str(actual).lower()

    # -- identity / creation -------------------------------------------
    def _assert_identity(self):
        current = self.path.lstat()
        if (not stat.S_ISREG(current.st_mode) or current.st_nlink != 1
                or current.st_uid != os.getuid()
                or (current.st_dev, current.st_ino) != self._identity):
            raise RetrievalRejected("STORE_IDENTITY_CHANGED")

    def _create(self):
        flags = os.O_CREAT | os.O_EXCL | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(self.path, flags, 0o600)
        try:
            os.fchmod(descriptor, 0o600)
        except BaseException:
            os.close(descriptor)
            raise
        return descriptor

    def _validate_capabilities(self):
        fts5, strict, json1 = capabilities(self.connection)
        if not fts5:
            raise RetrievalUnavailable("FTS5_UNAVAILABLE")
        if not strict:
            raise RetrievalUnavailable("STRICT_TABLES_UNAVAILABLE")
        if not json1:
            raise RetrievalUnavailable("JSON1_UNAVAILABLE")

    def _base_hash(self):
        return statement_hash(BASE_STATEMENTS)

    def _initialize(self):
        created_at = datetime.now(timezone.utc).isoformat()
        try:
            self.connection.execute("BEGIN IMMEDIATE")
            for statement in BASE_STATEMENTS:
                self.connection.execute(statement)
            self.connection.execute(
                "INSERT INTO retrieval_domain VALUES (1,?,?,?,?,?,?)",
                (self.domain.domain_id, self.domain.domain_kind,
                 self.domain.m03_binding_ref, self.domain.m03_binding_revision,
                  SCHEMA_CONTRACT_ID, created_at))
            self.connection.execute(
                "INSERT INTO migration_ledger VALUES (?,?,?,?)",
                (SCHEMA_VERSION, SCHEMA_CONTRACT_ID, self._base_hash(), created_at))
            self.connection.execute("COMMIT")
        except BaseException:
            self.connection.execute("ROLLBACK")
            raise

    def _validate_existing(self):
        tables = {row[0] for row in self.connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        missing = [name for name in BASE_TABLES if name not in tables]
        if missing:
            raise SchemaRejected("SCHEMA_TABLE_MISSING:" + ",".join(missing))
        row = self.connection.execute("SELECT * FROM retrieval_domain").fetchall()
        if len(row) != 1:
            raise SchemaRejected("DOMAIN_ROW_INVALID")
        stored = row[0]
        if stored["schema_contract_id"] != SCHEMA_CONTRACT_ID:
            raise SchemaRejected("SCHEMA_CONTRACT_MISMATCH")
        if (stored["domain_id"] != self.domain.domain_id
                or stored["domain_kind"] != self.domain.domain_kind
                or stored["m03_binding_ref"] != self.domain.m03_binding_ref
                or stored["m03_binding_revision"] != self.domain.m03_binding_revision):
            raise SchemaRejected("DOMAIN_BINDING_MISMATCH")
        ledger = self.connection.execute(
            "SELECT schema_version, schema_contract_id, statement_hash FROM migration_ledger"
        ).fetchall()
        if len(ledger) != 1:
            raise SchemaRejected("MIGRATION_LEDGER_INVALID")
        if (ledger[0]["schema_version"] != SCHEMA_VERSION
                or ledger[0]["schema_contract_id"] != SCHEMA_CONTRACT_ID
                or ledger[0]["statement_hash"] != self._base_hash()):
            raise SchemaRejected("SCHEMA_VERSION_OR_HASH_MISMATCH")
        self._validate_generation_objects()
        if self.connection.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise SchemaRejected("EXISTING_STORE_FOREIGN_KEY_FAILURE")

    def _validate_generation_objects(self):
        """Compare complete trusted object definitions, never just their names."""
        rows = self.connection.execute(
            "SELECT chunk_generation_id, fts_table_symbol FROM chunk_generation").fetchall()
        expected = sqlite3.connect(":memory:")
        try:
            for statement in BASE_STATEMENTS:
                expected.execute(statement)
            for row in rows:
                symbol = generation_symbol(row["chunk_generation_id"])
                if row["fts_table_symbol"] != symbol:
                    raise SchemaRejected("GENERATION_SYMBOL_MISMATCH")
                for statement in generation_statements(symbol, row["chunk_generation_id"]):
                    expected.execute(statement)
            query = "SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name"
            # Compare SQLite's own stored definitions, including autoindexes,
            # base constraints, FTS shadow tables and literal whitespace.
            actual = [tuple(row) for row in self.connection.execute(query)]
            if actual != expected.execute(query).fetchall():
                raise SchemaRejected("COMPLETE_SCHEMA_OBJECT_MISMATCH")
        finally:
            expected.close()

    # -- helpers --------------------------------------------------------
    def _require_generation(self, generation_id, *, state=("BUILDING", "READY")):
        row = self.connection.execute(
            "SELECT * FROM chunk_generation WHERE chunk_generation_id=?",
            (generation_id,)).fetchone()
        if row is None:
            raise RetrievalRejected("GENERATION_NOT_FOUND")
        if row["generation_state"] not in state:
            raise RetrievalUnavailable("GENERATION_STATE:" + row["generation_state"])
        return row

    def _head(self, source_ref):
        return self.connection.execute(
            "SELECT * FROM source_head WHERE source_ref=?", (source_ref,)).fetchone()

    def fork_current_generation(self, generation_id, *, pipeline_manifest,
                                exclude_sources=(), now_ms, copy_budget=4096,
                                vector_generation_id=None, embedding_profile_id=None,
                                inherit_lexical_profile=False):
        """Build an unpublished successor without losing other indexed Threads.

        This is bounded maintenance by the domain's existing writer. Copying is
        SQL-to-SQL; no other Source body is disclosed to the calling scope.
        Reads still require the original authorized Source set. Optionally copy
        vectors into a BUILDING successor with the same embedding profile.
        """
        if (type(exclude_sources) is not tuple
                or any(type(value) is not str for value in exclude_sources)
                or type(copy_budget) is not int or copy_budget < 0
                or type(now_ms) is not int or now_ms < 0):
            raise RetrievalRejected("FORK_INPUT_INVALID")
        if (vector_generation_id is None) != (embedding_profile_id is None):
            raise RetrievalRejected("FORK_VECTOR_PROFILE_REQUIRED")
        active = self.connection.execute(
            "SELECT * FROM active_projection WHERE channel_key='text'").fetchone()
        previous = None if active is None else active["chunk_generation_id"]
        if previous == generation_id:
            raise RetrievalRejected("ACTIVE_GENERATION_IMMUTABLE")
        old = self._require_generation(previous, state=("READY",)) if previous is not None else None
        if old is not None and inherit_lexical_profile:
            # A partial copy uses the original tokenizer. Switching requires a
            # complete source rebuild with its own explicit generation.
            _generation_profile(old)
            pipeline_manifest = dict(pipeline_manifest, lexical_profile_id=old["lexical_profile_id"])
        created = self.create_chunk_generation(generation_id,
            pipeline_manifest=pipeline_manifest, now_ms=now_ms)
        if created["replay"]:
            raise RetrievalRejected("FRESH_SUCCESSOR_GENERATION_REQUIRED")
        if previous is None:
            return dict(previous_publication_revision=0, copied_chunks=0)
        excluded = _canonical(list(exclude_sources))
        eligible = (" h.source_state='VISIBLE' AND "
            "(h.source_valid_until_ms IS NULL OR ?<h.source_valid_until_ms) "
            "AND s.source_ref NOT IN (SELECT value FROM json_each(?))")
        self.connection.create_function("xw_copy_chunk_id", 2,
            lambda chunk_id, target: sha256(_canonical(
                ["F0_COPIED_CHUNK_V1", chunk_id, target]).encode("utf-8")).hexdigest(),
            deterministic=True)
        copied_vectors = 0
        try:
            self.connection.execute("BEGIN IMMEDIATE")
            current = self.connection.execute(
                "SELECT * FROM active_projection WHERE channel_key='text'").fetchone()
            if current is None or dict(current) != dict(active):
                raise RetrievalUnavailable("PUBLICATION_CAS_CONFLICT")
            count = self.connection.execute(
                "SELECT count(*) FROM chunk c JOIN source_index_state s "
                "USING(source_ref,source_revision,chunk_generation_id) "
                "JOIN source_head h USING(source_ref,source_revision) "
                "WHERE c.chunk_generation_id=? AND" + eligible,
                (previous, now_ms, excluded)).fetchone()[0]
            source_count = self.connection.execute(
                "SELECT count(*) FROM source_index_state s "
                "JOIN source_head h USING(source_ref,source_revision) "
                "WHERE s.chunk_generation_id=? AND" + eligible,
                (previous, now_ms, excluded)).fetchone()[0]
            if count > copy_budget or source_count > copy_budget:
                raise RetrievalUnavailable("GENERATION_COPY_BUDGET_EXCEEDED")
            if count and _generation_pipeline(old) != _effective_pipeline(pipeline_manifest):
                raise RetrievalUnavailable("PIPELINE_CHANGE_REQUIRES_SOURCE_REBUILD")
            self.connection.execute(
                "INSERT INTO source_index_state SELECT s.source_ref,s.source_revision,?,"
                "s.extraction_status,s.extraction_receipt_ref,s.extracted_content_hash,"
                "s.expected_chunk_count,s.indexed_chunk_count,s.coverage_json,s.last_error_code "
                "FROM source_index_state s JOIN source_head h USING(source_ref,source_revision) "
                "WHERE s.chunk_generation_id=? AND" + eligible,
                (generation_id, previous, now_ms, excluded))
            self.connection.execute(
                "INSERT INTO chunk(chunk_id,source_ref,source_revision,chunk_generation_id,"
                "chunk_ordinal,chunk_kind,chunk_text,content_hash,extraction_receipt_ref,"
                "extracted_content_hash,span_coordinate_system,start_offset,end_offset,"
                "span_locator_json,chunk_token_count,body_evidence_state) "
                "SELECT xw_copy_chunk_id(c.chunk_id,?),c.source_ref,c.source_revision,?,"
                "c.chunk_ordinal,c.chunk_kind,c.chunk_text,c.content_hash,c.extraction_receipt_ref,"
                "c.extracted_content_hash,c.span_coordinate_system,c.start_offset,c.end_offset,"
                "c.span_locator_json,c.chunk_token_count,c.body_evidence_state "
                "FROM chunk c JOIN source_index_state s ON s.source_ref=c.source_ref "
                "AND s.source_revision=c.source_revision AND s.chunk_generation_id=? "
                "WHERE c.chunk_generation_id=?",
                (generation_id, generation_id, generation_id, previous))
            self.connection.execute(
                "INSERT INTO chunk_search_text SELECT n.chunk_rowid,?,"
                "t.title_terms,t.han1_terms,t.han2_terms,t.latin_terms "
                "FROM chunk c JOIN chunk_search_text t ON t.chunk_rowid=c.chunk_rowid "
                "JOIN chunk n ON n.chunk_id=xw_copy_chunk_id(c.chunk_id,?) "
                "AND n.chunk_generation_id=? WHERE c.chunk_generation_id=?",
                (generation_id, generation_id, generation_id, previous))
            if count and vector_generation_id is not None and active["vector_generation_id"] is not None:
                old_vectors = self.connection.execute(
                    "SELECT dimensions,validation_receipt_ref FROM vector_generation WHERE vector_generation_id=? "
                    "AND chunk_generation_id=? AND embedding_profile_id=? AND generation_state='READY'",
                    (active["vector_generation_id"], previous, embedding_profile_id)).fetchone()
                if old_vectors is not None:
                    profile = self._vector_profile(embedding_profile_id)
                    if not _has_qualified_vector_receipt_prefix(old_vectors["validation_receipt_ref"], profile["manifest_hash"]):
                        old_vectors = None
                if old_vectors is not None:
                    target = self.create_vector_generation(vector_generation_id,
                        chunk_generation_id=generation_id, profile_id=embedding_profile_id)
                    if target["replay"] or target["dimensions"] != old_vectors["dimensions"]:
                        raise RetrievalRejected("FORK_VECTOR_GENERATION_MISMATCH")
                    copied_vectors = self.connection.execute(
                        "INSERT INTO vector_blob SELECT ?,n.chunk_rowid,?,v.dimensions,"
                        "v.embedding,v.embedding_hash,v.numeric_validation_receipt_ref FROM vector_blob v "
                        "JOIN chunk c ON c.chunk_rowid=v.chunk_rowid "
                        "AND c.chunk_generation_id=v.chunk_generation_id "
                        "JOIN chunk n ON n.chunk_id=xw_copy_chunk_id(c.chunk_id,?) "
                        "AND n.chunk_generation_id=? WHERE v.vector_generation_id=? "
                        "AND v.chunk_generation_id=? AND v.dimensions=?",
                        (vector_generation_id, generation_id, generation_id, generation_id,
                         active["vector_generation_id"], previous, target["dimensions"])).rowcount
                    self.connection.execute("UPDATE vector_generation SET vector_count=? WHERE vector_generation_id=?",
                                            (copied_vectors, vector_generation_id))
            self.connection.execute("COMMIT")
        except BaseException:
            if self.connection.in_transaction:
                self.connection.execute("ROLLBACK")
            raise
        finally:
            self.connection.create_function("xw_copy_chunk_id", 2, None)
        result = dict(previous_publication_revision=active["publication_revision"], copied_chunks=count)
        if vector_generation_id is not None:
            result["copied_vectors"] = copied_vectors
        return result


    def create_chunk_generation(self, generation_id, *, pipeline_manifest, now_ms=0):
        _opaque(generation_id, "GENERATION_ID_REQUIRED")
        if type(pipeline_manifest) is not dict:
            raise RetrievalRejected("PIPELINE_MANIFEST_REQUIRED")
        required = ("extractor_profile_id", "chunker_profile_id",
                    "chunk_budget_tokenizer_id", "lexical_profile_id")
        if set(pipeline_manifest) != set(required):
            raise RetrievalRejected("PIPELINE_MANIFEST_FIELDS")
        for key in required:
            _opaque(pipeline_manifest[key], "PIPELINE_MANIFEST_VALUE")
        pipeline_manifest = _effective_pipeline(pipeline_manifest)
        manifest_json = _canonical(pipeline_manifest)
        digest = manifest_hash(pipeline_manifest)
        existing = self.connection.execute(
            "SELECT * FROM chunk_generation WHERE chunk_generation_id=?",
            (generation_id,)).fetchone()
        if existing is not None:
            if _generation_pipeline(existing) != pipeline_manifest:
                raise RetrievalRejected("GENERATION_MANIFEST_CONFLICT")
            return dict(chunk_generation_id=generation_id,
                        fts_table_symbol=existing["fts_table_symbol"],
                        generation_state=existing["generation_state"],
                        manifest_hash=existing["pipeline_manifest_hash"], replay=True)
        symbol = generation_symbol(generation_id)
        try:
            self.connection.execute("BEGIN IMMEDIATE")
            self.connection.execute(
                "INSERT INTO chunk_generation VALUES (?,?,?,?,?,?,?,?,?,?,NULL,NULL)",
                (generation_id, pipeline_manifest["extractor_profile_id"],
                 pipeline_manifest["chunker_profile_id"],
                 pipeline_manifest["chunk_budget_tokenizer_id"],
                 pipeline_manifest["lexical_profile_id"], symbol, manifest_json, digest,
                 "BUILDING", _now_iso(now_ms)))
            for statement in generation_statements(symbol, generation_id):
                self.connection.execute(statement)
            self.connection.execute("COMMIT")
        except BaseException:
            self.connection.execute("ROLLBACK")
            raise
        return dict(chunk_generation_id=generation_id, fts_table_symbol=symbol,
                    generation_state="BUILDING", manifest_hash=digest, replay=False)

    def observe_source(self, projection, *, state, expected_local_revision,
                       observed_at_ms, valid_until_ms=None):
        if type(projection) is not dict:
            raise RetrievalRejected("SOURCE_PROJECTION_REQUIRED")
        required = ("source_ref", "source_revision", "source_type", "source_receipt_ref",
                    "visibility_ref", "visibility_revision", "metadata_projection_hash")
        if not set(required) <= set(projection):
            raise RetrievalRejected("SOURCE_PROJECTION_FIELDS")
        if projection["source_type"] not in SOURCE_TYPES:
            raise RetrievalRejected("SOURCE_TYPE_INVALID")
        if state not in SOURCE_STATES:
            raise RetrievalRejected("SOURCE_STATE_INVALID")
        if expected_local_revision is not None and (
                type(expected_local_revision) is not int or expected_local_revision < 0):
            raise RetrievalRejected("CAS_REVISION_INVALID")
        if type(observed_at_ms) is not int or observed_at_ms < 0:
            raise RetrievalRejected("OBSERVED_AT_INVALID")
        if valid_until_ms is not None and (type(valid_until_ms) is not int):
            raise RetrievalRejected("VALID_UNTIL_INVALID")
        for key in ("source_ref", "source_revision"):
            _opaque(projection[key], "SOURCE_IDENTITY_INVALID")
        try:
            self.connection.execute("BEGIN IMMEDIATE")
            head = self._head(projection["source_ref"])
            current = 0 if head is None else head["local_cas_revision"]
            if ((head is not None and expected_local_revision is None) or
                    (expected_local_revision is not None and expected_local_revision != current)):
                self.connection.execute("ROLLBACK")
                raise RetrievalUnavailable("CAS_CONFLICT")
            self.connection.execute(
                "INSERT INTO source_projection (source_ref,source_revision,source_type,"
                "source_receipt_ref,source_content_hash,message_id,topic_id,thread_id,"
                "root_message_id,parent_message_id,author_id,resource_occurrence_ref,"
                "source_time,visibility_ref,visibility_revision,metadata_projection_hash,source_mapping_json) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(source_ref,source_revision) "
                "DO UPDATE SET metadata_projection_hash=excluded.metadata_projection_hash,"
                "source_receipt_ref=excluded.source_receipt_ref,"
                "visibility_revision=excluded.visibility_revision,"
                "source_mapping_json=excluded.source_mapping_json",
                (projection["source_ref"], projection["source_revision"],
                 projection["source_type"], projection["source_receipt_ref"],
                 projection.get("source_content_hash"), projection.get("message_id"),
                 projection.get("topic_id"), projection.get("thread_id"),
                 projection.get("root_message_id"), projection.get("parent_message_id"),
                 projection.get("author_id"), projection.get("resource_occurrence_ref"),
                 projection.get("source_time"), projection["visibility_ref"],
                 projection["visibility_revision"],
                  projection["metadata_projection_hash"],
                  _canonical(projection.get("source_mapping", {}))))
            self.connection.execute(
                "INSERT INTO source_head (source_ref,source_revision,"
                "observed_visibility_revision,local_cas_revision,source_state,"
                "observed_owner_receipt_ref,observed_at,source_valid_until_ms) "
                "VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(source_ref) DO UPDATE SET "
                "source_revision=excluded.source_revision,"
                "observed_visibility_revision=excluded.observed_visibility_revision,"
                "local_cas_revision=excluded.local_cas_revision,"
                "source_state=excluded.source_state,"
                "observed_owner_receipt_ref=excluded.observed_owner_receipt_ref,"
                "observed_at=excluded.observed_at,"
                "source_valid_until_ms=excluded.source_valid_until_ms",
                (projection["source_ref"], projection["source_revision"],
                 projection["visibility_revision"], current + 1, state,
                 projection["source_receipt_ref"], _now_iso(observed_at_ms), valid_until_ms))
            self.connection.execute("COMMIT")
        except RetrievalUnavailable:
            raise
        except BaseException:
            self.connection.execute("ROLLBACK")
            raise
        return dict(source_ref=projection["source_ref"], local_cas_revision=current + 1,
                    source_state=state)

    def apply_chunks(self, *, owner_event_ref, projection_profile_id, source_ref,
                     source_revision, generation_id, chunks, extraction_status,
                     coverage, expected_local_revision, now_ms):
        _opaque(owner_event_ref, "OWNER_EVENT_REF_REQUIRED")
        _opaque(projection_profile_id, "PROJECTION_PROFILE_REQUIRED")
        _opaque(source_ref, "SOURCE_REF_REQUIRED")
        _opaque(source_revision, "SOURCE_REVISION_REQUIRED")
        if extraction_status not in EXTRACTION_STATUSES:
            raise RetrievalRejected("EXTRACTION_STATUS_INVALID")
        if type(coverage) is not dict:
            raise RetrievalRejected("COVERAGE_REQUIRED")
        _reject_vector_metadata(coverage)
        if type(chunks) is not list or len(chunks) > MAX_CHUNKS_PER_EVENT:
            raise RetrievalRejected("CHUNK_BATCH_INVALID")
        if type(now_ms) is not int or now_ms < 0:
            raise RetrievalRejected("TIME_INVALID")
        try:
            self.connection.execute("BEGIN IMMEDIATE")
            head = self._head(source_ref)
            if head is None or head["source_revision"] != source_revision:
                self.connection.execute("ROLLBACK")
                raise RetrievalUnavailable("SOURCE_HEAD_MISMATCH")
            if head["source_state"] != "VISIBLE":
                self.connection.execute("ROLLBACK")
                raise RetrievalUnavailable("SOURCE_NOT_VISIBLE")
            if expected_local_revision is not None and head["local_cas_revision"] != expected_local_revision:
                self.connection.execute("ROLLBACK")
                raise RetrievalUnavailable("CAS_CONFLICT")
            generation = self.connection.execute(
                "SELECT * FROM chunk_generation WHERE chunk_generation_id=?",
                (generation_id,)).fetchone()
            if generation is None:
                self.connection.execute("ROLLBACK")
                raise RetrievalRejected("GENERATION_NOT_FOUND")
            profile = _generation_profile(generation)
            prepared = [self._prepare_chunk(chunk, generation_id, index, source_ref,
                                            source_revision, profile)
                        for index, chunk in enumerate(chunks)]
            digest = sha256(_canonical(dict(
                projection_profile_id=projection_profile_id, source_ref=source_ref,
                source_revision=source_revision, generation_id=generation_id,
                extraction_status=extraction_status, coverage=coverage,
                chunks=[dict(row=chunk["row"], terms=chunk["terms"])
                        for chunk in prepared])).encode("utf-8")).hexdigest()
            prior = self.connection.execute(
                "SELECT input_digest FROM projection_application WHERE "
                "owner_event_ref=? AND projection_profile_id=?",
                (owner_event_ref, projection_profile_id)).fetchone()
            if prior is not None:
                if prior["input_digest"] != digest:
                    self.connection.execute("ROLLBACK")
                    raise RetrievalRejected("PROJECTION_EVENT_CONFLICT")
                self.connection.execute("ROLLBACK")
                return dict(outcome="APPLIED", idempotent=True, chunks=len(prepared))
            if not self._eligible(head, now_ms):
                self.connection.execute("ROLLBACK")
                raise RetrievalUnavailable("SOURCE_EXPIRED")
            if generation["generation_state"] != "BUILDING":
                self.connection.execute("ROLLBACK")
                raise RetrievalUnavailable("GENERATION_NOT_BUILDING")
            self.connection.execute(
                "DELETE FROM chunk_search_text WHERE chunk_rowid IN (SELECT chunk_rowid "
                "FROM chunk WHERE source_ref=? AND source_revision=? AND chunk_generation_id=?)",
                (source_ref, source_revision, generation_id))
            self.connection.execute(
                "DELETE FROM chunk WHERE source_ref=? AND source_revision=? AND chunk_generation_id=?",
                (source_ref, source_revision, generation_id))
            self.connection.execute(
                "INSERT INTO source_index_state VALUES (?,?,?,?,?,?,?,?,?,NULL) "
                "ON CONFLICT(source_ref,source_revision,chunk_generation_id) DO UPDATE SET "
                "extraction_status=excluded.extraction_status, extraction_receipt_ref=excluded.extraction_receipt_ref,"
                "extracted_content_hash=excluded.extracted_content_hash, expected_chunk_count=excluded.expected_chunk_count,"
                "indexed_chunk_count=excluded.indexed_chunk_count, coverage_json=excluded.coverage_json",
                (source_ref, source_revision, generation_id, extraction_status,
                 None, None, len(prepared), len(prepared), _canonical(coverage)))
            for chunk in prepared:
                cursor = self.connection.execute(
                    "INSERT INTO chunk (chunk_id,source_ref,source_revision,chunk_generation_id,"
                    "chunk_ordinal,chunk_kind,chunk_text,content_hash,extraction_receipt_ref,"
                    "extracted_content_hash,span_coordinate_system,start_offset,end_offset,"
                    "span_locator_json,chunk_token_count,body_evidence_state) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", chunk["row"])
                self.connection.execute(
                    "INSERT INTO chunk_search_text VALUES (?,?,?,?,?,?)",
                    (cursor.lastrowid, generation_id, chunk["terms"]["title_terms"],
                     chunk["terms"]["han1_terms"], chunk["terms"]["han2_terms"],
                     chunk["terms"]["latin_terms"]))
            self.connection.execute(
                "INSERT INTO projection_application VALUES (?,?,?,?,?,?,?,?)",
                (owner_event_ref, projection_profile_id, source_ref, source_revision,
                 "APPLIED", digest, _now_iso(now_ms), digest))
            self.connection.execute("COMMIT")
        except BaseException:
            if self.connection.in_transaction:
                self.connection.execute("ROLLBACK")
            raise
        return dict(outcome="APPLIED", idempotent=False, chunks=len(prepared))

    def _prepare_chunk(self, chunk, generation_id, index, source_ref, source_revision, profile):
        if type(chunk) is not dict:
            raise RetrievalRejected("CHUNK_DICT_REQUIRED")
        if set(chunk) - {"chunk_kind","chunk_text","body_evidence_state","span_coordinate_system",
                         "start_offset","end_offset","span_locator_json","chunk_token_count","title",
                         "extracted_content_hash","extraction_receipt_ref"}:
            raise RetrievalRejected("EPHEMERAL_RAW_VECTOR_PERSISTENCE_FORBIDDEN")
        kind = chunk.get("chunk_kind")
        if kind not in CHUNK_KINDS:
            raise RetrievalRejected("CHUNK_KIND_INVALID")
        text = chunk.get("chunk_text")
        if type(text) is not str:
            raise RetrievalRejected("CHUNK_TEXT_REQUIRED")
        body_state = chunk.get("body_evidence_state")
        if body_state not in BODY_STATES:
            raise RetrievalRejected("BODY_STATE_INVALID")
        span_system = chunk.get("span_coordinate_system")
        if span_system not in SPAN_SYSTEMS:
            raise RetrievalRejected("SPAN_SYSTEM_INVALID")
        start = chunk.get("start_offset")
        end = chunk.get("end_offset")
        if (start is None) != (end is None):
            raise RetrievalRejected("SPAN_PAIR_REQUIRED")
        if start is not None:
            if type(start) is not int or type(end) is not int or start < 0 or end < start:
                raise RetrievalRejected("SPAN_INVALID")
            if span_system == "UNICODE_CODEPOINT" and end - start != len(text):
                raise RetrievalRejected("SPAN_LENGTH_MISMATCH")
        locator = chunk.get("span_locator_json") or {}
        _reject_vector_metadata(locator)
        if type(locator) is not dict:
            raise RetrievalRejected("SPAN_LOCATOR_INVALID")
        content_hash = sha256(text.encode("utf-8")).hexdigest()
        identity = [source_ref, source_revision, generation_id, index, kind,
                    content_hash, start, end, body_state]
        chunk_id = sha256(_canonical(identity).encode("utf-8")).hexdigest()
        terms = profile.tokenize(text, title=chunk.get("title") or "")
        row = (chunk_id, source_ref, source_revision, generation_id, index, kind, text,
               content_hash, chunk.get("extraction_receipt_ref"),
               chunk.get("extracted_content_hash"), span_system, start, end,
               _canonical(locator), chunk.get("chunk_token_count"), body_state)
        return dict(row=row, terms=terms, identity=identity)

    def rebuild_fts(self, generation_id):
        generation = self._require_generation(generation_id)
        symbol = generation["fts_table_symbol"]
        fts = "chunk_fts_" + symbol
        try:
            self.connection.execute("BEGIN IMMEDIATE")
            self.connection.execute(
                f"INSERT INTO {fts}({fts}) VALUES('rebuild')")
            self.connection.execute("COMMIT")
        except BaseException:
            self.connection.execute("ROLLBACK")
            raise
        rows = self.connection.execute(
            "SELECT count(*) FROM chunk_search_text WHERE chunk_generation_id=?",
            (generation_id,)).fetchone()[0]
        return dict(chunk_generation_id=generation_id, indexed=rows)

    # -- vector profiles -------------------------------------------------
    def put_embedding_profile(self, profile_id, manifest):
        _opaque(profile_id, "PROFILE_ID_REQUIRED")
        validate_embedding_manifest(manifest)
        dimensions = manifest["dimensions"]
        digest = manifest_hash(manifest)
        existing = self.connection.execute(
            "SELECT manifest_hash FROM embedding_profile WHERE embedding_profile_id=?",
            (profile_id,)).fetchone()
        if existing is not None:
            if existing["manifest_hash"] != digest:
                raise RetrievalRejected("PROFILE_MANIFEST_CONFLICT")
            return dict(embedding_profile_id=profile_id, dimensions=dimensions, replay=True)
        self.connection.execute(
            "INSERT INTO embedding_profile VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (profile_id, manifest["model_artifact_id"], manifest["model_revision"],
             manifest["tokenizer_artifact_id"], manifest["tokenizer_revision"],
             dimensions, manifest["element_type"], manifest["pooling_id"],
             manifest["query_format_id"], manifest["document_format_id"],
             manifest["normalization_id"], manifest["metric_id"],
             manifest["quantization_id"], _canonical(manifest), digest))
        return dict(embedding_profile_id=profile_id, dimensions=dimensions, replay=False)

    def _vector_profile(self, profile_id):
        row = self.connection.execute("SELECT * FROM embedding_profile WHERE embedding_profile_id=?",
                                      (profile_id,)).fetchone()
        if row is None:
            raise RetrievalRejected("PROFILE_NOT_FOUND")
        manifest = json.loads(row["manifest_json"])
        validate_embedding_manifest(manifest)
        if (manifest_hash(manifest) != row["manifest_hash"] or
                any(row[key] != value for key, value in manifest.items())):
            raise RetrievalRejected("PROFILE_MANIFEST_CONFLICT")
        return row

    def create_vector_generation(self, vector_generation_id, *, chunk_generation_id, profile_id):
        _opaque(vector_generation_id, "VECTOR_GENERATION_ID_REQUIRED")
        generation = self._require_generation(chunk_generation_id)
        profile = self._vector_profile(profile_id)
        existing = self.connection.execute(
            "SELECT * FROM vector_generation WHERE vector_generation_id=?",
            (vector_generation_id,)).fetchone()
        if existing is not None:
            if (existing["chunk_generation_id"] != chunk_generation_id
                    or existing["embedding_profile_id"] != profile_id):
                raise RetrievalRejected("VECTOR_GENERATION_CONFLICT")
            return dict(vector_generation_id=vector_generation_id,
                        dimensions=existing["dimensions"], replay=True)
        self.connection.execute(
            "INSERT INTO vector_generation (vector_generation_id, chunk_generation_id, "
            "embedding_profile_id, dimensions, storage_backend_id, "
            "storage_backend_version, storage_format_id, generation_state, "
            "vector_count, source_watermarks_json, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (vector_generation_id, chunk_generation_id, profile_id,
             profile["dimensions"], "SQLITE_BLOB", "reference",
             "F32_LE_UNIT_NORMALIZED", "BUILDING", 0, "{}", _now_iso(0)))
        return dict(vector_generation_id=vector_generation_id,
                    dimensions=profile["dimensions"], replay=False)

    def _reuse_plain_documents(self, target, previous_revision):
        """Copy only exact owner-derived documents from the active, qualified generation."""
        from .retrieval_f0 import RetrievalF0Index
        owner = self._dense_owner
        if (type(owner) is not RetrievalF0Index or owner.store is not self
                or owner._derived_build is None or owner._derived_build[0] != target):
            return set()
        _, _, fence, documents = owner._derived_build
        if not previous_revision or not documents:
            return set()
        profile = self._vector_profile(owner.embedding_profile_id)
        if manifest_hash(owner.backend.manifest) != profile["manifest_hash"]:
            raise RetrievalRejected("PERSISTENT_DERIVED_INPUT_MISMATCH")
        prefix = "M5_SUMMARY_V1:" + profile["manifest_hash"] + ":"
        # source_projection can be refreshed in place. Compare the immutable
        # locators in the two chunk generations, allowing only a later watermark
        # and its newly issued receipt. All current source gates still apply.
        select = """
            SELECT n.chunk_rowid,n.chunk_generation_id,v.dimensions,v.embedding,
                   v.embedding_hash,v.numeric_validation_receipt_ref
            FROM chunk n JOIN vector_generation dst ON dst.vector_generation_id=?
              AND dst.chunk_generation_id=n.chunk_generation_id AND dst.generation_state='BUILDING'
            JOIN active_projection a ON a.channel_key='text' AND a.publication_revision=?
            JOIN chunk_generation cg ON cg.chunk_generation_id=a.chunk_generation_id
              AND cg.generation_state='READY' AND cg.validation_receipt_ref=a.activation_receipt_ref
            JOIN chunk_generation ng ON ng.chunk_generation_id=n.chunk_generation_id
              AND ng.pipeline_manifest_hash=cg.pipeline_manifest_hash
            JOIN vector_generation vg ON vg.vector_generation_id=a.vector_generation_id
              AND vg.chunk_generation_id=cg.chunk_generation_id AND vg.generation_state='READY'
              AND vg.embedding_profile_id=dst.embedding_profile_id AND dst.embedding_profile_id=?
              AND vg.validation_receipt_ref=? || cg.validation_receipt_ref
            JOIN chunk o ON o.chunk_generation_id=cg.chunk_generation_id
              AND o.source_ref=n.source_ref AND o.source_revision=n.source_revision
              AND o.chunk_ordinal=n.chunk_ordinal AND o.chunk_kind=n.chunk_kind
              AND o.span_coordinate_system=n.span_coordinate_system AND o.start_offset=n.start_offset
              AND o.end_offset=n.end_offset AND o.content_hash=n.content_hash AND o.chunk_text=n.chunk_text
            JOIN vector_blob v ON v.chunk_rowid=o.chunk_rowid AND v.vector_generation_id=vg.vector_generation_id
            JOIN source_head h ON h.source_ref=n.source_ref AND h.source_revision=n.source_revision
              AND h.source_state='VISIBLE'
            WHERE n.chunk_id=? AND n.chunk_kind='BODY' AND n.body_evidence_state='CONTENT_AVAILABLE'
              AND o.body_evidence_state=n.body_evidence_state
              AND json_extract(o.span_locator_json,'$.original_source.anchor.source_version')
                  <=json_extract(n.span_locator_json,'$.original_source.anchor.source_version')
              AND json_remove(o.span_locator_json,'$.original_source.anchor.source_version',
                  '$.original_source.anchor.source_receipt_id')=
                  json_remove(n.span_locator_json,'$.original_source.anchor.source_version',
                  '$.original_source.anchor.source_receipt_id')
        """
        copied = set()
        with fence():
            self.connection.execute("BEGIN IMMEDIATE")
            try:
                for chunk, document_id in documents.items():
                    row = self.connection.execute(select, (target, previous_revision,
                        owner.embedding_profile_id, prefix, chunk)).fetchone()
                    if row is None:
                        continue
                    receipt = row["numeric_validation_receipt_ref"]
                    if not receipt.startswith(prefix):
                        continue
                    try:
                        witness = json.loads(receipt[len(prefix):])
                    except ValueError:
                        continue
                    if (not isinstance(witness, dict) or witness.get("role") != "DOCUMENT"
                            or witness.get("profile_hash") != profile["manifest_hash"]
                            or witness.get("format_id") != profile["document_format_id"]
                            or not all(isinstance(witness.get(k), str) and witness[k] for k in
                                       ("operation_id", "lease_id", "instance_id", "input_sha256", "output_sha256"))
                            or sha256(row["embedding"]).hexdigest() != row["embedding_hash"]):
                        continue
                    saved = witness.pop("plain_document_binding", None)
                    if saved != self._plain_document_binding(document_id, row["embedding_hash"], witness):
                        continue
                    self.connection.execute("INSERT INTO vector_blob VALUES (?,?,?,?,?,?,?)", (
                        target, row["chunk_rowid"], row["chunk_generation_id"], row["dimensions"],
                        row["embedding"], row["embedding_hash"], receipt))
                    copied.add(chunk)
                if copied:
                    self.connection.execute("UPDATE vector_generation SET vector_count=vector_count+? "
                        "WHERE vector_generation_id=?", (len(copied), target))
                self.connection.execute("COMMIT")
            except BaseException:
                if self.connection.in_transaction:
                    self.connection.execute("ROLLBACK")
                raise
        return copied

    @staticmethod
    def _plain_document_binding(document_id, stored_vector_hash, receipt):
        return sha256(_canonical([document_id, stored_vector_hash, receipt]).encode("utf-8")).hexdigest()

    def write_vectors(self, vector_generation_id, rows):
        # The original F0 owner supplies only issued chunk identifiers. No public
        # vector input (even one labelled DERIVED) is eligible to reach sqlite.
        if type(rows) is not tuple or not rows or any(type(row) is not str for row in rows):
            raise RetrievalRejected("EPHEMERAL_RAW_VECTOR_PERSISTENCE_FORBIDDEN")
        owner = getattr(self, "_dense_owner", None)
        if owner is None or owner.store is not self or owner._derived_build is None:
            raise RetrievalRejected("DERIVED_DOCUMENT_OWNER_REQUIRED")
        generation = self.connection.execute(
            "SELECT * FROM vector_generation WHERE vector_generation_id=?",
            (vector_generation_id,)).fetchone()
        if generation is None or generation["generation_state"] != "BUILDING":
            raise RetrievalRejected("VECTOR_BUILDING_GENERATION_REQUIRED")
        dimensions = generation["dimensions"]
        profile = self._vector_profile(generation["embedding_profile_id"])
        batch, fence = owner._process_documents(vector_generation_id, rows, profile)
        owner.backend.consume(batch, role="DOCUMENT")
        if batch.profile_hash != profile["manifest_hash"] or batch.role != "DOCUMENT":
            raise RetrievalRejected("PERSISTENT_PROFILE_WITNESS_MISMATCH")
        prefix = "M5_SUMMARY_V1:" + profile["manifest_hash"] + ":"
        base_receipt = batch.receipt()
        from .retrieval_f0 import RetrievalF0Index
        # Only the original owner can record this extra single-document proof.
        plain_documents = owner._derived_build[3] if type(owner) is RetrievalF0Index else {}
        prepared = [self._prepare_vector(dict(chunk_id=chunk, vector=vector), dimensions)
                    for chunk, vector in zip(rows,batch.vectors,strict=True)]
        with fence():
            try:
                self.connection.execute("BEGIN IMMEDIATE")
                for chunk_id, blob, digest, vector in prepared:
                    chunk = self.connection.execute(
                        "SELECT c.chunk_rowid FROM chunk c JOIN source_head h USING(source_ref,source_revision) "
                        "WHERE c.chunk_id=? AND c.chunk_generation_id=? AND h.source_state='VISIBLE'",
                        (chunk_id, generation["chunk_generation_id"])).fetchone()
                    if chunk is None:
                        self.connection.execute("ROLLBACK")
                        raise RetrievalRejected("VECTOR_CHUNK_NOT_FOUND")
                    receipt = base_receipt
                    document_id = plain_documents.get(chunk_id)
                    if document_id is not None:
                        receipt = dict(base_receipt, plain_document_binding=self._plain_document_binding(
                            document_id, digest, base_receipt))
                    self.connection.execute(
                        "INSERT OR REPLACE INTO vector_blob VALUES (?,?,?,?,?,?,?)",
                        (vector_generation_id, chunk["chunk_rowid"],
                         generation["chunk_generation_id"], dimensions, blob, digest,
                         prefix + _canonical(receipt)))
                self.connection.execute(
                    "UPDATE vector_generation SET vector_count=(SELECT count(*) FROM vector_blob "
                    "WHERE vector_generation_id=?) WHERE vector_generation_id=?",
                    (vector_generation_id, vector_generation_id))
                self.connection.execute("COMMIT")
            except BaseException:
                if self.connection.in_transaction:
                    self.connection.execute("ROLLBACK")
                raise
            return dict(vector_generation_id=vector_generation_id, written=len(prepared),
                        dimensions=dimensions)

    @staticmethod
    def _prepare_vector(row, dimensions):
        if type(row) is not dict:
            raise RetrievalRejected("VECTOR_ROW_INVALID")
        chunk_id = row.get("chunk_id")
        _hex64(chunk_id, "VECTOR_CHUNK_ID_INVALID")
        values = row.get("vector")
        if type(values) not in (list, tuple) or len(values) != dimensions:
            raise RetrievalRejected("VECTOR_DIMENSION_MISMATCH")
        numbers = []
        for value in values:
            if type(value) is bool or type(value) not in (int, float):
                raise RetrievalRejected("VECTOR_VALUE_INVALID")
            try:
                number = float(value)
            except OverflowError:
                raise RetrievalRejected("VECTOR_NOT_FINITE") from None
            if not math.isfinite(number):
                raise RetrievalRejected("VECTOR_NOT_FINITE")
            numbers.append(number)
        norm = math.hypot(*numbers)
        if not math.isfinite(norm) or norm == 0.0:
            raise RetrievalRejected("VECTOR_ZERO_OR_OVERFLOW")
        unit = [value / norm for value in numbers]
        blob = struct.pack("<" + "f" * dimensions, *unit)
        stored = struct.unpack("<" + "f" * dimensions, blob)
        if (not all(math.isfinite(value) for value in stored) or
                not math.isclose(math.hypot(*stored), 1.0, rel_tol=1e-6, abs_tol=1e-6)):
            raise RetrievalRejected("VECTOR_F32_NORMALIZATION_INVALID")
        digest = sha256(blob).hexdigest()
        return chunk_id, blob, digest, stored

    # -- validation / activation ----------------------------------------
    def validate_generation(self, chunk_generation_id, *, vector_generation_id=None):
        generation = self._require_generation(chunk_generation_id)
        _generation_profile(generation)
        checks = {}
        checks["integrity"] = self.connection.execute("PRAGMA integrity_check").fetchone()[0]
        checks["foreign_keys"] = len(self.connection.execute("PRAGMA foreign_key_check").fetchall())
        if checks["integrity"] != "ok" or checks["foreign_keys"]:
            raise RetrievalUnavailable("GENERATION_INTEGRITY_OR_FOREIGN_KEY_FAILURE")
        chunk_count = self.connection.execute(
            "SELECT count(*) FROM chunk WHERE chunk_generation_id=?",
            (chunk_generation_id,)).fetchone()[0]
        lexical_count = self.connection.execute(
            "SELECT count(*) FROM chunk_search_text WHERE chunk_generation_id=?",
            (chunk_generation_id,)).fetchone()[0]
        checks["chunk_count"] = chunk_count
        checks["lexical_count"] = lexical_count
        if chunk_count != lexical_count:
            raise RetrievalUnavailable("LEXICAL_PARTIAL")
        fts = "chunk_fts_" + generation["fts_table_symbol"]
        # Real index consistency, not only an external-content row count.
        self.connection.execute(f"INSERT INTO {fts}({fts}) VALUES('integrity-check')")
        viewed = self.connection.execute(
            f"SELECT count(*) FROM {fts}").fetchone()[0]
        checks["fts_count"] = viewed
        if viewed != chunk_count:
            raise RetrievalUnavailable("FTS_NOT_CONSISTENT")
        states = self.connection.execute(
            "SELECT count(*) FROM source_index_state WHERE chunk_generation_id=? "
            "AND indexed_chunk_count != expected_chunk_count", (chunk_generation_id,)).fetchone()[0]
        checks["state_mismatch"] = states
        if states:
            raise RetrievalUnavailable("SOURCE_INDEX_STATE_INCOMPLETE")
        if vector_generation_id is not None:
            vector = self.connection.execute(
                "SELECT * FROM vector_generation WHERE vector_generation_id=?",
                (vector_generation_id,)).fetchone()
            if vector is None or vector["chunk_generation_id"] != chunk_generation_id:
                raise RetrievalRejected("VECTOR_GENERATION_MISMATCH")
            profile_hash = self._vector_profile(vector["embedding_profile_id"])["manifest_hash"]
            prefix = "M5_SUMMARY_V1:" + profile_hash + ":"
            dims = vector["dimensions"]
            blobs = self.connection.execute(
                "SELECT count(*), min(length(embedding)), max(length(embedding)) "
                "FROM vector_blob WHERE vector_generation_id=?",
                (vector_generation_id,)).fetchone()
            checks["vector_count"] = blobs[0]
            if blobs[0] != chunk_count or blobs[1] != dims * 4 or blobs[2] != dims * 4:
                raise RetrievalUnavailable("VECTOR_MAPPING_INCOMPLETE")
            for row in self.connection.execute(
                    "SELECT embedding, embedding_hash,numeric_validation_receipt_ref FROM vector_blob WHERE vector_generation_id=?",
                    (vector_generation_id,)):
                if not _has_qualified_vector_receipt_prefix(row["numeric_validation_receipt_ref"], profile_hash):
                    raise RetrievalRejected("EMBEDDING_PURPOSE_UNQUALIFIED")
                if sha256(row["embedding"]).hexdigest() != row["embedding_hash"]:
                    raise RetrievalUnavailable("VECTOR_HASH_MISMATCH")
                stored = struct.unpack("<" + "f" * dims, row["embedding"])
                if (not all(math.isfinite(value) for value in stored) or
                        not math.isclose(math.hypot(*stored), 1.0, rel_tol=1e-6, abs_tol=1e-6)):
                    raise RetrievalUnavailable("VECTOR_F32_NORMALIZATION_INVALID")
            checks["vector_dimensions"] = dims
        receipt = sha256(_canonical(checks).encode("utf-8")).hexdigest()
        self.connection.execute(
            "UPDATE chunk_generation SET generation_state='READY', validated_at=?, "
            "validation_receipt_ref=? WHERE chunk_generation_id=?",
            (datetime.now(timezone.utc).isoformat(), receipt, chunk_generation_id))
        if vector_generation_id is not None:
            self.connection.execute(
                "UPDATE vector_generation SET generation_state='READY', "
                "validation_receipt_ref=? WHERE vector_generation_id=?",
                (prefix + receipt, vector_generation_id))
        return dict(status="READY", receipt=receipt, checks=checks)

    def activate(self, *, chunk_generation_id, vector_generation_id=None,
                 expected_publication_revision, activation_receipt_ref, now_ms,
                 channel_key="text"):
        # A separately published file edition uses the same M03 domain, source
        # heads and FTS store. Its update must not displace the F0 text channel.
        if channel_key not in CHANNELS and not (
                isinstance(channel_key, str) and channel_key.startswith("efile-")
                and len(channel_key) == 70 and all(c in "0123456789abcdef" for c in channel_key[6:])):
            raise RetrievalRejected("CHANNEL_INVALID")
        _opaque(activation_receipt_ref, "ACTIVATION_RECEIPT_REQUIRED")
        generation = self._require_generation(chunk_generation_id, state=("READY",))
        _generation_profile(generation)
        if vector_generation_id is not None:
            vector = self.connection.execute(
                "SELECT * FROM vector_generation WHERE vector_generation_id=?",
                (vector_generation_id,)).fetchone()
            if (vector is None or vector["generation_state"] != "READY"
                    or vector["chunk_generation_id"] != chunk_generation_id):
                raise RetrievalUnavailable("VECTOR_GENERATION_NOT_READY")
            profile = self._vector_profile(vector["embedding_profile_id"])
            if not _has_qualified_vector_receipt_prefix(vector["validation_receipt_ref"], profile["manifest_hash"]):
                raise RetrievalRejected("EMBEDDING_PURPOSE_UNQUALIFIED")
        row = self.connection.execute(
            "SELECT * FROM active_projection WHERE channel_key=?", (channel_key,)).fetchone()
        if row is None:
            if expected_publication_revision != 0:
                raise RetrievalUnavailable("PUBLICATION_CAS_CONFLICT")
            self.connection.execute(
                "INSERT INTO active_projection VALUES (?,?,?,?,?,?)",
                (channel_key, chunk_generation_id, vector_generation_id, 1,
                 _now_iso(now_ms), activation_receipt_ref))
            return dict(publication_revision=1, channel_key=channel_key)
        if row["publication_revision"] != expected_publication_revision:
            raise RetrievalUnavailable("PUBLICATION_CAS_CONFLICT")
        updated = self.connection.execute(
            "UPDATE active_projection SET chunk_generation_id=?, vector_generation_id=?, "
            "publication_revision=publication_revision+1, activated_at=?, "
            "activation_receipt_ref=? WHERE channel_key=? AND publication_revision=?",
            (chunk_generation_id, vector_generation_id, _now_iso(now_ms),
             activation_receipt_ref, channel_key, expected_publication_revision))
        if updated.rowcount != 1:
            raise RetrievalUnavailable("PUBLICATION_CAS_CONFLICT")
        return dict(publication_revision=expected_publication_revision + 1,
                    channel_key=channel_key)

    # -- retrieval -------------------------------------------------------
    def _active(self, channel_key="text"):
        row = self.connection.execute(
            "SELECT * FROM active_projection WHERE channel_key=?", (channel_key,)).fetchone()
        if row is None:
            raise RetrievalUnavailable("NO_ACTIVE_PROJECTION")
        return row

    def _allowed(self, allowed_sources):
        if type(allowed_sources) is not tuple:
            raise RetrievalRejected("ALLOWED_SOURCES_TUPLE_REQUIRED")
        pairs = set()
        for item in allowed_sources:
            if type(item) is not tuple or len(item) != 2:
                raise RetrievalRejected("ALLOWED_SOURCE_PAIR_REQUIRED")
            pairs.add((item[0], item[1]))
        return pairs

    def _eligible(self, head, now_ms):
        if head is None or head["source_state"] != "VISIBLE":
            return False
        valid_until = head["source_valid_until_ms"]
        return valid_until is None or now_ms < valid_until

    def _freeze_allowed(self, allowed):
        """Materialize the authorized set inside the current read transaction."""
        self.connection.execute(
            "CREATE TEMP TABLE IF NOT EXISTS allowed_source("
            "source_ref TEXT NOT NULL, source_revision TEXT NOT NULL, "
            "PRIMARY KEY(source_ref, source_revision)) WITHOUT ROWID")
        self.connection.execute("DELETE FROM temp.allowed_source")
        self.connection.executemany(
            "INSERT INTO temp.allowed_source VALUES (?,?)", sorted(allowed))

    def _texts(self, generation_id, chunk_ids):
        if not chunk_ids:
            return {}
        marks = ",".join("?" for _ in chunk_ids)
        return {row["chunk_id"]: row["chunk_text"] for row in self.connection.execute(
            "SELECT chunk_id, chunk_text FROM chunk WHERE chunk_generation_id=? "
            "AND chunk_id IN (" + marks + ")", (generation_id, *chunk_ids))}

    @contextmanager
    def measured_search(self, candidate_limit):
        """Use the dispatch's original Source meter for SQL setup through body fetch."""
        from xcsoa_runtime.evidence.l1.l1_chat_shards import (
            current_source_read_meter, ReadWindow, source_read_window)
        meter = current_source_read_meter()
        window = meter.window if meter else ReadWindow(max_rows=min(4096, max(1, candidate_limit)))
        with source_read_window(window) as reads, self._read_lock:
            if not hasattr(reads, 'candidate_limit'):
                reads.candidate_limit = candidate_limit
                reads.candidate_rows = 0
            if getattr(reads, 'guarded_connection', None) is self.connection:
                yield reads
                return
            reads.guarded_connection = self.connection
            # sqlite3 callbacks are connection-scoped. Check the active dispatch
            # to keep an unrelated thread from consuming or interrupting this one.
            def progress():
                return reads.progress() if current_source_read_meter() is reads else 0
            had_transaction = self.connection.in_transaction
            self.connection.set_progress_handler(progress, 1)
            try:
                yield reads
            except sqlite3.OperationalError as error:
                reads.raise_if_meter_interrupted(error)
                raise
            finally:
                self.connection.set_progress_handler(None, 0)
                reads.guarded_connection = None
                # A VM interruption can interrupt the SQL ROLLBACK itself.
                # Clear the expired callback before releasing this read's
                # transaction. Never undo a transaction inherited on entry.
                if not had_transaction and self.connection.in_transaction:
                    self.connection.rollback()

    @staticmethod
    def _physical_candidate_limit(scan_budget):
        from xcsoa_runtime.evidence.l1.l1_chat_shards import current_source_read_meter
        reads = current_source_read_meter()
        if reads is None or not hasattr(reads, 'candidate_limit'):
            return scan_budget + 1
        return max(0, min(scan_budget, reads.candidate_limit - reads.candidate_rows))

    @staticmethod
    def _candidate_rows(cursor, scan_budget, *, inventory_count=None):
        from xcsoa_runtime.evidence.l1.l1_chat_shards import current_source_read_meter
        reads = current_source_read_meter()
        if reads is None or not hasattr(reads, 'candidate_limit'):
            rows = cursor.fetchmany(scan_budget + 1)
            return rows, len(rows) > scan_budget
        physical_limit = RetrievalStore._physical_candidate_limit(scan_budget)
        if physical_limit == 0:
            return [], True
        rows = cursor.fetchmany(physical_limit)
        reads.candidate_rows += len(rows)
        # The original chunk writer atomically sets indexed_chunk_count with its
        # rows. If all eligible chunks are already in this one query's rows,
        # completeness follows without fetching a sentinel from the next window.
        possible_tail = len(rows) == physical_limit and len(rows) != inventory_count
        return rows, possible_tail

    def search_fts(self, query, *, allowed_sources, now_ms, limit, scan_budget, lexical_profile_id=None,
                   channel_key="text", retain_partial=False):
        if type(limit) is not int or not 1 <= limit <= 250:
            raise RetrievalRejected("LIMIT_INVALID")
        if type(scan_budget) is not int or scan_budget < 1:
            raise RetrievalRejected("SCAN_BUDGET_INVALID")
        if type(now_ms) is not int or now_ms < 0:
            raise RetrievalRejected("TIME_INVALID")
        allowed = self._allowed(allowed_sources)
        self.connection.execute("BEGIN")
        try:
            active = self._active(channel_key)
            generation = self.connection.execute(
                "SELECT * FROM chunk_generation WHERE chunk_generation_id=?",
                (active["chunk_generation_id"],)).fetchone()
            if generation is None or generation["generation_state"] != "READY":
                raise RetrievalUnavailable("ACTIVE_GENERATION_NOT_READY")
            pipeline = _generation_pipeline(generation)
            declared_id = pipeline["lexical_profile_id"]
            effective_id = pipeline.get("effective_lexical_profile_id", declared_id)
            profile = _lexical_profile(effective_id)
            identity = (dict(declared_lexical_profile_id=declared_id, effective_lexical_profile_id=effective_id)
                        if effective_id != declared_id else {})
            if lexical_profile_id is not None and lexical_profile_id != effective_id:
                raise RetrievalRejected("LEXICAL_PROFILE_MISMATCH")
            match = profile.compile(query)
            if not allowed:
                self.connection.execute("COMMIT")
                return dict(status="EMPTY_AUTHORIZED_SET", rows=(), scanned=0, truncated=False, **identity)
            self._freeze_allowed(allowed)
            # Source completeness is independent of whether embeddings exist.
            # Only the caller's authorized, currently eligible Sources count.
            incomplete_sources, inventory_count = self.connection.execute(
                "SELECT coalesce(sum(CASE WHEN s.source_ref IS NULL "
                "OR s.extraction_status NOT IN ('COMPLETE','METADATA_ONLY') "
                "OR s.indexed_chunk_count!=s.expected_chunk_count THEN 1 ELSE 0 END),0), "
                "CASE WHEN count(s.source_ref)=count(*) THEN sum(s.indexed_chunk_count) END "
                "FROM temp.allowed_source a "
                "JOIN source_head h USING(source_ref,source_revision) "
                "LEFT JOIN source_index_state s ON s.source_ref=a.source_ref "
                "AND s.source_revision=a.source_revision AND s.chunk_generation_id=? "
                "WHERE h.source_state='VISIBLE' "
                "AND (h.source_valid_until_ms IS NULL OR h.source_valid_until_ms>?)",
                (generation["chunk_generation_id"], now_ms)).fetchone()
            fts = "chunk_fts_" + generation["fts_table_symbol"]
            # Bound SQLite itself so DB-API cursor prefetch cannot visit an
            # extra decoded row. SQLite VM work has its own shared deadline.
            cursor = self.connection.execute(
                "SELECT c.chunk_id,c.source_ref,c.source_revision,c.chunk_rowid,"
                "c.chunk_ordinal,c.chunk_kind,c.body_evidence_state,"
                "s.title_terms,s.han1_terms,s.han2_terms,s.latin_terms "
                "FROM chunk c "
                "JOIN chunk_search_text s ON s.chunk_rowid=c.chunk_rowid "
                "JOIN temp.allowed_source a ON a.source_ref=c.source_ref "
                "AND a.source_revision=c.source_revision "
                "JOIN source_head h ON h.source_ref=c.source_ref "
                "AND h.source_revision=c.source_revision "
                "WHERE c.chunk_generation_id=? "
                "AND c.chunk_rowid IN (SELECT rowid FROM " + fts + " WHERE " + fts + " MATCH ?) "
                "AND h.source_state='VISIBLE' "
                "AND (h.source_valid_until_ms IS NULL OR h.source_valid_until_ms > ?) LIMIT ?",
                (generation["chunk_generation_id"], match, now_ms,
                 self._physical_candidate_limit(scan_budget)))
            try:
                rows, overflow = self._candidate_rows(cursor, scan_budget, inventory_count=inventory_count)
            finally:
                cursor.close()
            self.connection.execute("COMMIT")
        except BaseException:
            if self.connection.in_transaction:
                self.connection.execute("ROLLBACK")
            raise
        scanned = len(rows)
        if overflow and not retain_partial:
            return dict(status="INCOMPLETE", reason="SCAN_BUDGET_EXCEEDED",
                        rows=(), scanned=scanned, truncated=True,
                        gap_count=incomplete_sources, **identity)
        score_rows = rows[:scan_budget] if overflow else rows
        scored = []
        for row in score_rows:
            score = score_terms(query, dict(row), profile)
            if score > 0:
                scored.append((score, row))
        scored.sort(key=lambda item: (-item[0], item[1]["chunk_id"]))
        top = scored[:limit]
        texts = self._texts(generation["chunk_generation_id"],
                            [item[1]["chunk_id"] for item in top])
        out = tuple(self._row(dict(item[1], chunk_text=texts.get(item[1]["chunk_id"], "")),
                              score=item[0]) for item in top)
        if overflow:
            return dict(status="INCOMPLETE", reason="SCAN_BUDGET_EXCEEDED",
                        rows=out, scanned=scanned, truncated=True,
                        gap_count=incomplete_sources, **identity)
        result = dict(status="MATCH" if out else "NO_MATCH", rows=out,
                      scanned=scanned, truncated=len(scored) > limit,
                      gap_count=incomplete_sources, **identity)
        if incomplete_sources:
            result.update(status="INCOMPLETE", reason="SOURCE_INDEX_INCOMPLETE")
        return result

    def permits_dense_query(self, active, expected_profile):
        """Inspect only the selected generation, before spending on a query."""
        row = self.connection.execute("SELECT * FROM vector_generation WHERE vector_generation_id=?",
                                      (active["vector_generation_id"],)).fetchone()
        if row is None or row["chunk_generation_id"] != active["chunk_generation_id"]:
            raise RetrievalRejected("VECTOR_GENERATION_MISMATCH")
        if row["generation_state"] != "READY":
            return False
        profile = self._vector_profile(row["embedding_profile_id"])
        if not _has_qualified_vector_receipt_prefix(row["validation_receipt_ref"], profile["manifest_hash"]):
            return False
        if row["embedding_profile_id"] != expected_profile:
            raise RetrievalRejected("PROFILE_GENERATION_MISMATCH")
        return True

    def search_exact_vector(self, query_vector, *, profile_id, allowed_sources,
                            now_ms, limit, scan_budget, retain_partial=True):
        if type(limit) is not int or not 1 <= limit <= 250:
            raise RetrievalRejected("LIMIT_INVALID")
        if type(scan_budget) is not int or scan_budget < 1:
            raise RetrievalRejected("SCAN_BUDGET_INVALID")
        allowed = self._allowed(allowed_sources)
        self.connection.execute("BEGIN")
        try:
            active = self._active()
            vector_id = active["vector_generation_id"]
            if vector_id is None:
                self.connection.execute("COMMIT")
                return dict(status="PENDING", reason="EMBEDDING_NOT_ACTIVE",
                            rows=(), scanned=0, truncated=False)
            vector = self.connection.execute(
                "SELECT * FROM vector_generation WHERE vector_generation_id=?",
                (vector_id,)).fetchone()
            if vector is None or vector["generation_state"] != "READY":
                self.connection.execute("COMMIT")
                return dict(status="PENDING", reason="EMBEDDING_NOT_READY",
                            rows=(), scanned=0, truncated=False)
            if vector["embedding_profile_id"] != profile_id:
                raise RetrievalRejected("PROFILE_GENERATION_MISMATCH")
            dimensions = vector["dimensions"]
            profile = self._vector_profile(vector["embedding_profile_id"])
            from .embedding_port import _WitnessedOutput
            if (type(query_vector) is not _WitnessedOutput or query_vector.role != "QUERY"
                    or query_vector.profile_hash != profile["manifest_hash"]
                    or query_vector.format_id != profile["query_format_id"]
                    or len(query_vector.vectors) != 1):
                raise RetrievalRejected("QUERY_PROFILE_WITNESS_REQUIRED")
            if not _has_qualified_vector_receipt_prefix(vector["validation_receipt_ref"], profile["manifest_hash"]):
                self.connection.execute("COMMIT")
                return dict(status="PENDING",reason="EMBEDDING_PURPOSE_UNQUALIFIED",
                            rows=(),scanned=0,truncated=False)
            owner = getattr(self, "_dense_owner", None)
            if owner is None or owner.store is not self:
                raise RetrievalRejected("QUERY_PROFILE_WITNESS_REQUIRED")
            owner.backend.consume(query_vector, role="QUERY")
            query_vector = query_vector.vectors[0]
            if type(query_vector) not in (list, tuple) or len(query_vector) != dimensions:
                raise RetrievalRejected("QUERY_VECTOR_DIMENSION_MISMATCH")
            numbers = []
            for value in query_vector:
                if type(value) is bool or type(value) not in (int, float):
                    raise RetrievalRejected("QUERY_VECTOR_VALUE_INVALID")
                number = float(value)
                if not math.isfinite(number):
                    raise RetrievalRejected("QUERY_VECTOR_NOT_FINITE")
                numbers.append(number)
            norm = math.hypot(*numbers)
            if not math.isfinite(norm) or norm == 0.0:
                raise RetrievalRejected("QUERY_VECTOR_ZERO_OR_OVERFLOW")
            unit = [value / norm for value in numbers]
            if not allowed:
                self.connection.execute("COMMIT")
                return dict(status="EMPTY_AUTHORIZED_SET", rows=(), scanned=0,
                            truncated=False)
            self._freeze_allowed(allowed)
            # Same authorized-only completeness source as search_fts: the LEFT
            # JOIN only sees temp.allowed_source, so an unauthorized Source can
            # never become observable here, and a missing/partial index row is
            # reported instead of being folded into a complete NO_MATCH.
            incomplete_sources, inventory_count = self.connection.execute(
                "SELECT coalesce(sum(CASE WHEN s.source_ref IS NULL "
                "OR s.extraction_status NOT IN ('COMPLETE','METADATA_ONLY') "
                "OR s.indexed_chunk_count!=s.expected_chunk_count THEN 1 ELSE 0 END),0), "
                "CASE WHEN count(s.source_ref)=count(*) THEN sum(s.indexed_chunk_count) END "
                "FROM temp.allowed_source a "
                "JOIN source_head h USING(source_ref,source_revision) "
                "LEFT JOIN source_index_state s ON s.source_ref=a.source_ref "
                "AND s.source_revision=a.source_revision AND s.chunk_generation_id=? "
                "WHERE h.source_state='VISIBLE' "
                "AND (h.source_valid_until_ms IS NULL OR h.source_valid_until_ms>?)",
                (vector["chunk_generation_id"], now_ms)).fetchone()
            cursor = self.connection.execute(
                "SELECT v.embedding,v.embedding_hash,v.chunk_rowid,v.dimensions,"
                "c.chunk_id,c.source_ref,c.source_revision,c.chunk_ordinal,c.chunk_kind,"
                "c.body_evidence_state "
                "FROM vector_blob v "
                "JOIN chunk c ON c.chunk_rowid=v.chunk_rowid "
                "JOIN temp.allowed_source a ON a.source_ref=c.source_ref "
                "AND a.source_revision=c.source_revision "
                "JOIN source_head h ON h.source_ref=c.source_ref "
                "AND h.source_revision=c.source_revision "
                "WHERE v.vector_generation_id=? AND h.source_state='VISIBLE' "
                "AND (h.source_valid_until_ms IS NULL OR h.source_valid_until_ms > ?) LIMIT ?",
                (vector_id, now_ms, self._physical_candidate_limit(scan_budget)))
            try:
                rows, overflow = self._candidate_rows(cursor, scan_budget, inventory_count=inventory_count)
            finally:
                cursor.close()
            self.connection.execute("COMMIT")
        except BaseException:
            if self.connection.in_transaction:
                self.connection.execute("ROLLBACK")
            raise
        scanned = len(rows)
        if overflow and not retain_partial:
            return dict(status="INCOMPLETE", reason="SCAN_BUDGET_EXCEEDED",
                        rows=(), scanned=scanned, truncated=True, gap_count=incomplete_sources)
        score_rows = rows[:scan_budget] if overflow else rows
        candidates = []
        for row in score_rows:
            if sha256(row["embedding"]).hexdigest() != row["embedding_hash"]:
                raise RetrievalUnavailable("VECTOR_BLOB_HASH_MISMATCH")
            stored = struct.unpack("<" + "f" * row["dimensions"], row["embedding"])
            if (not all(math.isfinite(value) for value in stored) or
                    not math.isclose(math.hypot(*stored), 1.0, rel_tol=1e-6, abs_tol=1e-6)):
                raise RetrievalUnavailable("VECTOR_F32_NORMALIZATION_INVALID")
            distance = math.hypot(*(a - b for a, b in zip(unit, stored)))
            if not math.isfinite(distance):
                raise RetrievalUnavailable("VECTOR_DISTANCE_NOT_FINITE")
            candidates.append((distance, row))
        candidates.sort(key=lambda item: (item[0], item[1]["chunk_id"]))
        top = candidates[:limit]
        texts = self._texts(vector["chunk_generation_id"],
                            [item[1]["chunk_id"] for item in top])
        out = tuple(self._row(dict(item[1], chunk_text=texts.get(item[1]["chunk_id"], "")),
                              distance=item[0]) for item in top)
        if overflow:
            return dict(status="INCOMPLETE", reason="SCAN_BUDGET_EXCEEDED",
                        rows=out, scanned=scanned, truncated=True, gap_count=incomplete_sources)
        result = dict(status="MATCH" if out else "NO_MATCH", rows=out,
                      scanned=scanned, truncated=len(candidates) > limit,
                      gap_count=incomplete_sources)
        if incomplete_sources:
            result.update(status="INCOMPLETE", reason="SOURCE_INDEX_INCOMPLETE")
        return result

    def mark_aborted_building_generation_invalid(self, chunk_generation_id, vector_generation_id=None):
        """Transition an aborted in-flight BUILDING generation to INVALID so GC can reclaim it."""
        if vector_generation_id is not None:
            self.connection.execute(
                "UPDATE vector_generation SET generation_state='INVALID' "
                "WHERE vector_generation_id=? AND generation_state='BUILDING'",
                (vector_generation_id,),
            )
        if chunk_generation_id is not None:
            self.connection.execute(
                "UPDATE chunk_generation SET generation_state='INVALID' "
                "WHERE chunk_generation_id=? AND generation_state='BUILDING'",
                (chunk_generation_id,),
            )

    def reclaim_orphan_building_generations(self):
        """Offline/idle maintenance: mark any unactivated BUILDING generations INVALID and GC them."""
        self.connection.execute(
            "UPDATE vector_generation SET generation_state='INVALID' WHERE generation_state='BUILDING'"
        )
        self.connection.execute(
            "UPDATE chunk_generation SET generation_state='INVALID' WHERE generation_state='BUILDING'"
        )
        return self.gc_superseded_generations()

    def gc_superseded_generations(self):
        """Reclaim superseded or revoked vector blobs, chunks, generations, and FTS tables.

        Never alters BASE_STATEMENTS or removes active / BUILDING generations.
        """
        import re as _re

        counts = dict(
            vector_blobs_deleted=0,
            vector_generations_deleted=0,
            chunks_deleted=0,
            chunk_generations_deleted=0,
            fts_tables_dropped=0,
        )
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            active_rows = self.connection.execute(
                "SELECT chunk_generation_id, vector_generation_id FROM active_projection"
            ).fetchall()
            active_chunks = {row["chunk_generation_id"] for row in active_rows if row["chunk_generation_id"]}
            active_vectors = {row["vector_generation_id"] for row in active_rows if row["vector_generation_id"]}

            revoked_blobs = self.connection.execute(
                "DELETE FROM vector_blob WHERE chunk_rowid IN ("
                "  SELECT c.chunk_rowid FROM chunk c "
                "  JOIN source_head h ON h.source_ref=c.source_ref AND h.source_revision=c.source_revision "
                "  WHERE h.source_state NOT IN ('VISIBLE')"
                ")"
            ).rowcount
            if revoked_blobs > 0:
                counts["vector_blobs_deleted"] += revoked_blobs

            all_vgens = self.connection.execute(
                "SELECT vector_generation_id, generation_state FROM vector_generation"
            ).fetchall()
            obsolete_vgens = [
                row["vector_generation_id"]
                for row in all_vgens
                if row["vector_generation_id"] not in active_vectors and row["generation_state"] != "BUILDING"
            ]
            for vgen_id in obsolete_vgens:
                counts["vector_blobs_deleted"] += self.connection.execute(
                    "DELETE FROM vector_blob WHERE vector_generation_id=?", (vgen_id,)
                ).rowcount
                counts["vector_generations_deleted"] += self.connection.execute(
                    "DELETE FROM vector_generation WHERE vector_generation_id=?", (vgen_id,)
                ).rowcount

            remaining_vec_chunks = {
                row[0] for row in self.connection.execute("SELECT DISTINCT chunk_generation_id FROM vector_generation").fetchall()
            }
            protected_chunks = active_chunks | remaining_vec_chunks
            all_cgens = self.connection.execute(
                "SELECT chunk_generation_id, generation_state, fts_table_symbol FROM chunk_generation"
            ).fetchall()
            obsolete_cgens = [
                (row["chunk_generation_id"], row["fts_table_symbol"])
                for row in all_cgens
                if row["chunk_generation_id"] not in protected_chunks and row["generation_state"] != "BUILDING"
            ]
            for cgen_id, symbol in obsolete_cgens:
                if isinstance(symbol, str) and _re.fullmatch(r"[A-Za-z0-9_]{1,64}", symbol):
                    for suffix in ("_ai", "_ad", "_au"):
                        self.connection.execute(f"DROP TRIGGER IF EXISTS {symbol}{suffix}")
                    self.connection.execute(f"DROP TABLE IF EXISTS chunk_fts_{symbol}")
                    self.connection.execute(f"DROP VIEW IF EXISTS chunk_search_text_{symbol}")
                    counts["fts_tables_dropped"] += 1
                self.connection.execute(
                    "DELETE FROM chunk_search_text WHERE chunk_generation_id=?", (cgen_id,)
                )
                counts["chunks_deleted"] += self.connection.execute(
                    "DELETE FROM chunk WHERE chunk_generation_id=?", (cgen_id,)
                ).rowcount
                self.connection.execute(
                    "DELETE FROM source_index_state WHERE chunk_generation_id=?", (cgen_id,)
                )
                counts["chunk_generations_deleted"] += self.connection.execute(
                    "DELETE FROM chunk_generation WHERE chunk_generation_id=?", (cgen_id,)
                ).rowcount

            self.connection.execute("COMMIT")
        except BaseException:
            if self.connection.in_transaction:
                self.connection.execute("ROLLBACK")
            raise
        return counts


    @staticmethod
    def _row(row, *, score=None, distance=None):
        payload = dict(chunk_id=row["chunk_id"], source_ref=row["source_ref"],
                       source_revision=row["source_revision"],
                       chunk_ordinal=row["chunk_ordinal"], chunk_kind=row["chunk_kind"],
                       body_evidence_state=row["body_evidence_state"],
                       chunk_text=row["chunk_text"],
                       authority="DERIVED_CANDIDATE_NOT_SOURCE_OF_TRUTH")
        if score is not None:
            payload["lexical_score"] = score
        if distance is not None:
            payload["distance"] = distance
        return payload

    # -- inspect / backup ------------------------------------------------
    def inspect(self):
        tables = {row[0]: row[1] for row in self.connection.execute(
            "SELECT name, sql FROM sqlite_master WHERE type='table'")}
        return dict(
            schema_version=SCHEMA_VERSION, schema_contract_id=SCHEMA_CONTRACT_ID,
            statement_hash=self._base_hash(), domain=self.domain.to_dict(),
            tables=len([name for name in tables if not name.startswith("chunk_fts")]),
            generations={row["chunk_generation_id"]: row["generation_state"] for row in
                         self.connection.execute("SELECT * FROM chunk_generation")},
            profiles={row["embedding_profile_id"]: row["dimensions"] for row in
                      self.connection.execute("SELECT * FROM embedding_profile")},
            active={row["channel_key"]: dict(row) for row in
                    self.connection.execute("SELECT * FROM active_projection")},
            journal_mode=self.connection.execute("PRAGMA journal_mode").fetchone()[0],
            synchronous=self.connection.execute("PRAGMA synchronous").fetchone()[0],
            capabilities=dict(zip(("fts5", "strict", "json1"),
                                  capabilities(self.connection))))

    def backup_to(self, new_path):
        target = Path(new_path)
        if not target.is_absolute():
            raise RetrievalRejected("ABSOLUTE_BACKUP_PATH_REQUIRED")
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        descriptor = os.open(target, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
        os.close(descriptor)
        try:
            destination = sqlite3.connect(str(target))
            try:
                self.connection.backup(destination)
            finally:
                destination.close()
        except BaseException:
            raise
        digest = sha256(Path(target).read_bytes()).hexdigest()
        return dict(path=str(target), sha256=digest, bytes=Path(target).stat().st_size)

    def runtime_receipt(self):
        import platform
        import sys
        return RetrievalRuntime(
            python_executable=sys.executable,
            python_version=platform.python_version(),
            sqlite_version=sqlite3.sqlite_version,
            sqlite_source_id=self.connection.execute("SELECT sqlite_source_id()").fetchone()[0],
            compile_options=_compile_options(self.connection),
            journal_mode=self.connection.execute("PRAGMA journal_mode").fetchone()[0],
            synchronous=self.connection.execute("PRAGMA synchronous").fetchone()[0],
            fts5=capabilities(self.connection)[0],
            strict_tables=capabilities(self.connection)[1],
            json1=capabilities(self.connection)[2],
            qualification="ISOLATED_REFERENCE_NOT_FORMAL_HOST")

    def close(self):
        try:
            self.connection.close()
        except sqlite3.Error:
            pass
