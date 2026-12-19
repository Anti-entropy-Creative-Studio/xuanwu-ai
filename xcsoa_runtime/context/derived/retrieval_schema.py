"""Trusted schema templates for the isolated retrieval reference store.

One copy of this schema belongs to one already-resolved M03 storage domain.
Nothing here resolves a domain, mints permission, reads a formal root or
initializes a production database. Table symbols for per-generation FTS
objects are derived internally from SHA256 of the opaque generation id, so a
caller string is never interpolated into SQL.

Documented owner-mapping additions over the research candidate:
  * source_head.source_valid_until_ms - absolute host source validity; this is
    not a Summary TTL and confers no permission.
  * migration_ledger - exact schema contract id plus the hash of the applied
    statement set, so reopening can prove it is the same contract.
"""
from dataclasses import dataclass
from hashlib import sha256
import json

SCHEMA_VERSION = 1
SCHEMA_CONTRACT_ID = "XW_R3_M5_RETRIEVAL_REFERENCE_SCHEMA_V1"
DOMAIN_KINDS = ("PRIVATE", "SHARED", "DEPARTMENT")
SOURCE_STATES = ("VISIBLE", "REVOKED", "WITHDRAWN", "UNKNOWN")
SOURCE_TYPES = ("A_TEXT", "B_IMAGE", "C_VIDEO", "D_VOICE", "E_FILE")
EXTRACTION_STATUSES = ("PENDING_FETCH", "PENDING_EXTRACT", "METADATA_ONLY",
                       "PARTIAL", "COMPLETE", "FAILED", "UNSUPPORTED")
BODY_STATES = ("METADATA_ONLY", "EXTRACTED_UNREVIEWED", "CONTENT_AVAILABLE",
               "PARTIAL_CONTENT")
CHUNK_KINDS = ("BODY", "TITLE_METADATA", "CAPTION", "OCR", "TRANSCRIPT", "CODE",
               "FRAME_DESCRIPTION")
SPAN_SYSTEMS = ("UTF8_BYTE", "UNICODE_CODEPOINT", "STRUCTURED_LOCATOR", "METADATA_ONLY")
GENERATION_STATES = ("BUILDING", "READY", "RETIRED", "INVALID")


class SchemaRejected(ValueError):
    """The database or a supplied schema value is not this trusted contract."""


def _opaque(value, code, *, max_len=256):
    if type(value) is not str or not value or value != value.strip():
        raise SchemaRejected(code)
    if len(value) > max_len:
        raise SchemaRejected(code)
    return value


@dataclass(frozen=True)
class RetrievalDomain:
    domain_id: str
    domain_kind: str
    m03_binding_ref: str
    m03_binding_revision: str

    def __post_init__(self):
        _opaque(self.domain_id, "DOMAIN_ID_INVALID")
        if self.domain_kind not in DOMAIN_KINDS:
            raise SchemaRejected("DOMAIN_KIND_INVALID")
        _opaque(self.m03_binding_ref, "DOMAIN_BINDING_REF_INVALID")
        _opaque(self.m03_binding_revision, "DOMAIN_BINDING_REVISION_INVALID")

    def to_dict(self):
        return dict(domain_id=self.domain_id, domain_kind=self.domain_kind,
                    m03_binding_ref=self.m03_binding_ref,
                    m03_binding_revision=self.m03_binding_revision)


def generation_symbol(generation_id):
    """Trusted SQL symbol for one opaque generation id; never caller text."""
    _opaque(generation_id, "GENERATION_ID_INVALID")
    return "g" + sha256(generation_id.encode("utf-8")).hexdigest()[:16]


BASE_STATEMENTS = (
    """CREATE TABLE retrieval_domain (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    domain_id TEXT NOT NULL UNIQUE,
    domain_kind TEXT NOT NULL CHECK (domain_kind IN ('PRIVATE','SHARED','DEPARTMENT')),
    m03_binding_ref TEXT NOT NULL,
    m03_binding_revision TEXT NOT NULL,
    schema_contract_id TEXT NOT NULL,
    created_at TEXT NOT NULL
) STRICT""",
    """CREATE TABLE source_projection (
    source_ref TEXT NOT NULL,
    source_revision TEXT NOT NULL,
    source_type TEXT NOT NULL CHECK (source_type IN ('A_TEXT','B_IMAGE','C_VIDEO','D_VOICE','E_FILE')),
    source_receipt_ref TEXT NOT NULL,
    source_content_hash TEXT,
    message_id TEXT,
    topic_id TEXT,
    thread_id TEXT,
    root_message_id TEXT,
    parent_message_id TEXT,
    author_id TEXT,
    resource_occurrence_ref TEXT,
    source_time TEXT,
    visibility_ref TEXT NOT NULL,
    visibility_revision TEXT NOT NULL,
    metadata_projection_hash TEXT NOT NULL,
    source_mapping_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(source_mapping_json)),
    PRIMARY KEY (source_ref, source_revision)
) STRICT""",
    """CREATE TABLE source_head (
    source_ref TEXT PRIMARY KEY,
    source_revision TEXT NOT NULL,
    observed_visibility_revision TEXT NOT NULL,
    local_cas_revision INTEGER NOT NULL CHECK (local_cas_revision >= 0),
    source_state TEXT NOT NULL CHECK (source_state IN ('VISIBLE','REVOKED','WITHDRAWN','UNKNOWN')),
    observed_owner_receipt_ref TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    source_valid_until_ms INTEGER,
    FOREIGN KEY (source_ref, source_revision)
      REFERENCES source_projection(source_ref, source_revision)
) STRICT""",
    """CREATE TABLE chunk_generation (
    chunk_generation_id TEXT PRIMARY KEY,
    extractor_profile_id TEXT NOT NULL,
    chunker_profile_id TEXT NOT NULL,
    chunk_budget_tokenizer_id TEXT NOT NULL,
    lexical_profile_id TEXT NOT NULL,
    fts_table_symbol TEXT NOT NULL UNIQUE,
    pipeline_manifest_json TEXT NOT NULL CHECK (json_valid(pipeline_manifest_json)),
    pipeline_manifest_hash TEXT NOT NULL,
    generation_state TEXT NOT NULL CHECK (generation_state IN ('BUILDING','READY','RETIRED','INVALID')),
    created_at TEXT NOT NULL,
    validated_at TEXT,
    validation_receipt_ref TEXT
) STRICT""",
    """CREATE TABLE source_index_state (
    source_ref TEXT NOT NULL,
    source_revision TEXT NOT NULL,
    chunk_generation_id TEXT NOT NULL,
    extraction_status TEXT NOT NULL CHECK (extraction_status IN
      ('PENDING_FETCH','PENDING_EXTRACT','METADATA_ONLY','PARTIAL','COMPLETE','FAILED','UNSUPPORTED')),
    extraction_receipt_ref TEXT,
    extracted_content_hash TEXT,
    expected_chunk_count INTEGER CHECK (expected_chunk_count IS NULL OR expected_chunk_count >= 0),
    indexed_chunk_count INTEGER NOT NULL DEFAULT 0 CHECK (indexed_chunk_count >= 0),
    coverage_json TEXT NOT NULL CHECK (json_valid(coverage_json)),
    last_error_code TEXT,
    PRIMARY KEY (source_ref, source_revision, chunk_generation_id),
    FOREIGN KEY (source_ref, source_revision)
      REFERENCES source_projection(source_ref, source_revision),
    FOREIGN KEY (chunk_generation_id) REFERENCES chunk_generation(chunk_generation_id)
) STRICT""",
    """CREATE TABLE chunk (
    chunk_rowid INTEGER PRIMARY KEY AUTOINCREMENT,
    chunk_id TEXT NOT NULL UNIQUE,
    source_ref TEXT NOT NULL,
    source_revision TEXT NOT NULL,
    chunk_generation_id TEXT NOT NULL,
    chunk_ordinal INTEGER NOT NULL CHECK (chunk_ordinal >= 0),
    chunk_kind TEXT NOT NULL CHECK (chunk_kind IN
      ('BODY','TITLE_METADATA','CAPTION','OCR','TRANSCRIPT','CODE','FRAME_DESCRIPTION')),
    chunk_text TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    extraction_receipt_ref TEXT,
    extracted_content_hash TEXT,
    span_coordinate_system TEXT NOT NULL CHECK (span_coordinate_system IN
      ('UTF8_BYTE','UNICODE_CODEPOINT','STRUCTURED_LOCATOR','METADATA_ONLY')),
    start_offset INTEGER,
    end_offset INTEGER,
    span_locator_json TEXT NOT NULL CHECK (json_valid(span_locator_json)),
    chunk_token_count INTEGER CHECK (chunk_token_count IS NULL OR chunk_token_count >= 0),
    body_evidence_state TEXT NOT NULL CHECK (body_evidence_state IN
      ('METADATA_ONLY','EXTRACTED_UNREVIEWED','CONTENT_AVAILABLE','PARTIAL_CONTENT')),
    UNIQUE (source_ref, source_revision, chunk_generation_id, chunk_ordinal),
    UNIQUE (chunk_rowid, chunk_generation_id),
    CHECK ((start_offset IS NULL AND end_offset IS NULL)
       OR (start_offset IS NOT NULL AND end_offset IS NOT NULL
           AND start_offset >= 0 AND end_offset >= start_offset)),
    CHECK (chunk_kind != 'TITLE_METADATA' OR body_evidence_state = 'METADATA_ONLY'),
    FOREIGN KEY (source_ref, source_revision, chunk_generation_id)
      REFERENCES source_index_state(source_ref, source_revision, chunk_generation_id)
) STRICT""",
    "CREATE INDEX chunk_source_revision ON chunk(source_ref, source_revision, chunk_generation_id)",
    "CREATE INDEX source_topic_thread ON source_projection(topic_id, thread_id, source_time)",
    "CREATE INDEX source_author_time ON source_projection(author_id, source_time)",
    "CREATE INDEX source_resource_occurrence ON source_projection(resource_occurrence_ref)",
    """CREATE TABLE chunk_search_text (
    chunk_rowid INTEGER PRIMARY KEY,
    chunk_generation_id TEXT NOT NULL,
    title_terms TEXT NOT NULL DEFAULT '',
    han1_terms TEXT NOT NULL DEFAULT '',
    han2_terms TEXT NOT NULL DEFAULT '',
    latin_terms TEXT NOT NULL DEFAULT '',
    FOREIGN KEY (chunk_rowid, chunk_generation_id)
      REFERENCES chunk(chunk_rowid, chunk_generation_id) ON DELETE CASCADE
) STRICT""",
    """CREATE TABLE embedding_profile (
    embedding_profile_id TEXT PRIMARY KEY,
    model_artifact_id TEXT NOT NULL,
    model_revision TEXT NOT NULL,
    tokenizer_artifact_id TEXT NOT NULL,
    tokenizer_revision TEXT NOT NULL,
    dimensions INTEGER NOT NULL CHECK (dimensions > 0),
    element_type TEXT NOT NULL CHECK (element_type = 'F32_LE'),
    pooling_id TEXT NOT NULL,
    query_format_id TEXT NOT NULL,
    document_format_id TEXT NOT NULL,
    normalization_id TEXT NOT NULL,
    metric_id TEXT NOT NULL,
    quantization_id TEXT NOT NULL,
    manifest_json TEXT NOT NULL CHECK (json_valid(manifest_json)),
    manifest_hash TEXT NOT NULL UNIQUE,
    UNIQUE (embedding_profile_id, dimensions)
) STRICT""",
    """CREATE TABLE vector_generation (
    vector_generation_id TEXT PRIMARY KEY,
    chunk_generation_id TEXT NOT NULL,
    embedding_profile_id TEXT NOT NULL,
    dimensions INTEGER NOT NULL,
    storage_backend_id TEXT NOT NULL,
    storage_backend_version TEXT NOT NULL,
    storage_format_id TEXT NOT NULL,
    generation_state TEXT NOT NULL CHECK (generation_state IN ('BUILDING','READY','RETIRED','INVALID')),
    vector_count INTEGER NOT NULL DEFAULT 0 CHECK (vector_count >= 0),
    source_watermarks_json TEXT NOT NULL CHECK (json_valid(source_watermarks_json)),
    validation_receipt_ref TEXT,
    created_at TEXT NOT NULL,
    UNIQUE (vector_generation_id, chunk_generation_id, dimensions),
    UNIQUE (vector_generation_id, chunk_generation_id),
    FOREIGN KEY (chunk_generation_id) REFERENCES chunk_generation(chunk_generation_id),
    FOREIGN KEY (embedding_profile_id, dimensions)
      REFERENCES embedding_profile(embedding_profile_id, dimensions)
) STRICT""",
    """CREATE TABLE vector_blob (
    vector_generation_id TEXT NOT NULL,
    chunk_rowid INTEGER NOT NULL,
    chunk_generation_id TEXT NOT NULL,
    dimensions INTEGER NOT NULL,
    embedding BLOB NOT NULL,
    embedding_hash TEXT NOT NULL,
    numeric_validation_receipt_ref TEXT NOT NULL,
    PRIMARY KEY (vector_generation_id, chunk_rowid),
    CHECK (length(embedding) = dimensions * 4),
    FOREIGN KEY (vector_generation_id, chunk_generation_id, dimensions)
      REFERENCES vector_generation(vector_generation_id, chunk_generation_id, dimensions),
    FOREIGN KEY (chunk_rowid, chunk_generation_id)
      REFERENCES chunk(chunk_rowid, chunk_generation_id) ON DELETE CASCADE
) STRICT""",
    """CREATE TABLE active_projection (
    channel_key TEXT PRIMARY KEY,
    chunk_generation_id TEXT NOT NULL,
    vector_generation_id TEXT,
    publication_revision INTEGER NOT NULL CHECK (publication_revision >= 0),
    activated_at TEXT NOT NULL,
    activation_receipt_ref TEXT NOT NULL,
    FOREIGN KEY (chunk_generation_id) REFERENCES chunk_generation(chunk_generation_id),
    FOREIGN KEY (vector_generation_id, chunk_generation_id)
      REFERENCES vector_generation(vector_generation_id, chunk_generation_id)
) STRICT""",
    """CREATE TABLE projection_application (
    owner_event_ref TEXT NOT NULL,
    projection_profile_id TEXT NOT NULL,
    source_ref TEXT NOT NULL,
    source_revision TEXT NOT NULL,
    application_outcome TEXT NOT NULL CHECK (application_outcome IN
      ('APPLIED','SUPERSEDED','REVOKED','DEFERRED','REJECTED')),
    projection_commit_ref TEXT NOT NULL,
    applied_at TEXT NOT NULL,
    input_digest TEXT NOT NULL,
    PRIMARY KEY (owner_event_ref, projection_profile_id)
) STRICT""",
    """CREATE TABLE source_watermark (
    source_owner_id TEXT NOT NULL,
    stream_id TEXT NOT NULL,
    owner_cursor TEXT NOT NULL,
    owner_receipt_ref TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    PRIMARY KEY (source_owner_id, stream_id)
) STRICT""",
    """CREATE TABLE migration_ledger (
    schema_version INTEGER PRIMARY KEY,
    schema_contract_id TEXT NOT NULL,
    statement_hash TEXT NOT NULL,
    applied_at TEXT NOT NULL
) STRICT""",
)

BASE_INDEXES = ("chunk_source_revision", "source_topic_thread", "source_author_time",
                "source_resource_occurrence")
BASE_TABLES = ("retrieval_domain", "source_projection", "source_head", "chunk_generation",
               "source_index_state", "chunk", "chunk_search_text", "embedding_profile",
               "vector_generation", "vector_blob", "active_projection",
               "projection_application", "source_watermark", "migration_ledger")


def generation_statements(symbol, generation_id):
    """Per-generation view, external-content FTS and maintain triggers.

    Object names and lookup literals use only the internal hashed symbol.
    Opaque caller IDs remain parameter-bound data in chunk_generation.
    """
    if (type(symbol) is not str or len(symbol) != 17 or not symbol.startswith("g")
            or any(c not in "0123456789abcdef" for c in symbol[1:])):
        raise SchemaRejected("GENERATION_SYMBOL_INVALID")
    _opaque(generation_id, "GENERATION_ID_INVALID")
    view = "chunk_search_text_" + symbol
    fts = "chunk_fts_" + symbol
    generation = ("(SELECT chunk_generation_id FROM chunk_generation "
                  f"WHERE fts_table_symbol='{symbol}')")
    return (
        f"""CREATE VIEW {view} AS
  SELECT chunk_rowid,title_terms,han1_terms,han2_terms,latin_terms
  FROM chunk_search_text WHERE chunk_generation_id={generation}""",
        f"""CREATE VIRTUAL TABLE {fts} USING fts5(
    title_terms, han1_terms, han2_terms, latin_terms,
    content='{view}', content_rowid='chunk_rowid',
    tokenize='unicode61 remove_diacritics 2')""",
        f"""CREATE TRIGGER {symbol}_ai AFTER INSERT ON chunk_search_text
WHEN new.chunk_generation_id={generation} BEGIN
  INSERT INTO {fts}(rowid,title_terms,han1_terms,han2_terms,latin_terms)
  VALUES(new.chunk_rowid,new.title_terms,new.han1_terms,new.han2_terms,new.latin_terms);
END""",
        f"""CREATE TRIGGER {symbol}_ad AFTER DELETE ON chunk_search_text
WHEN old.chunk_generation_id={generation} BEGIN
  INSERT INTO {fts}({fts},rowid,title_terms,han1_terms,han2_terms,latin_terms)
  VALUES('delete',old.chunk_rowid,old.title_terms,old.han1_terms,old.han2_terms,old.latin_terms);
END""",
        f"""CREATE TRIGGER {symbol}_au AFTER UPDATE ON chunk_search_text
WHEN old.chunk_generation_id={generation} AND new.chunk_generation_id={generation} BEGIN
  INSERT INTO {fts}({fts},rowid,title_terms,han1_terms,han2_terms,latin_terms)
  VALUES('delete',old.chunk_rowid,old.title_terms,old.han1_terms,old.han2_terms,old.latin_terms);
  INSERT INTO {fts}(rowid,title_terms,han1_terms,han2_terms,latin_terms)
  VALUES(new.chunk_rowid,new.title_terms,new.han1_terms,new.han2_terms,new.latin_terms);
END""",
    )


def statement_hash(statements):
    payload = "\n--\n".join(statements)
    return sha256(payload.encode("utf-8")).hexdigest()


def manifest_hash(manifest):
    return sha256(json.dumps(manifest, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=False).encode("utf-8")).hexdigest()
