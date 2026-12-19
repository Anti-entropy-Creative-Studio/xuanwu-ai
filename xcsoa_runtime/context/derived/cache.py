"""SQLite derived-projection cache with real Markdown bodies and scoped FTS.

This is a derived L2 candidate, not a second L1/source truth. A cache row is
usable only after a current authorization check, a policy-epoch/TTL/source
fingerprint check, and byte equality of the Markdown file and md_body. File and
SQLite writes are not one transaction; a crash can leave an orphan file or a
BROKEN row, which the read path rejects and the maintenance path reconciles.
"""
from xcsoa_runtime.evidence.l1.l1_chat_shards import MeteredReadConnection
from dataclasses import dataclass
from contextlib import closing, contextmanager
import json
from xcsoa_runtime.platform.file_lock_compat import acquire_file_lock, release_file_lock
import os
from pathlib import Path
import sqlite3
import threading
from uuid import uuid4

from xcsoa_runtime.context.derived.fence import PENDING_CROSS_OWNER_INTERFACE
from xcsoa_runtime.context.derived.fence import SourceEpochFenceError
from xcsoa_runtime.context.derived.fence import open_publication_fence
from xcsoa_runtime.context.derived.markdown_store import MarkdownChanged
from xcsoa_runtime.context.derived.markdown_store import MarkdownMissing
from xcsoa_runtime.context.derived.markdown_store import MarkdownStore
from xcsoa_runtime.context.derived.util import canonical
from xcsoa_runtime.context.derived.util import digest_bytes
from xcsoa_runtime.context.derived.util import digest_value
from xcsoa_runtime.context.derived.util import hex64
from xcsoa_runtime.context.derived.util import identifier

TTL_MS = 7 * 24 * 3600 * 1000
SCAN_BUDGET = 250
SCHEMA_VERSION = 5
CACHE_STATUSES = frozenset({"CURRENT", "EXPIRED", "INVALID", "BROKEN", "CHALLENGED", "SUPERSEDED"})
CHALLENGE_STATES = frozenset({"ACTIVE", "CHALLENGED", "VERIFYING", "CONFIRMED", "CORRECTED", "UNRESOLVED", "REJECTED"})
# A terminal decision is immutable. In particular CONFIRMED must never be
# rewritten into REJECTED, because a rejection may restore the CURRENT row.
TERMINAL_CHALLENGE_STATES = frozenset({"CONFIRMED", "CORRECTED", "UNRESOLVED", "REJECTED"})
ACTIVE_CHALLENGE_STATES = frozenset({"ACTIVE", "CHALLENGED", "VERIFYING"})


class CacheDenied(PermissionError):
    pass


@dataclass(frozen=True)
class PublicationToken:
    """F0-only CAS snapshot, captured before generation; never an ACL grant."""
    bundle_id: str
    scope_ref: str
    source_fingerprint: str
    policy_epoch: int
    generation: int


@dataclass(frozen=True)
class PreScoreCommit:
    """Committed derived evidence identity, never a source or permission grant."""
    prescore_id: str
    publication: PublicationToken
    committed_at_ms: int
    fast_assessment_json: str | None = None
    retrieval_evidence_json: str | None = None


class SearchResults(tuple):
    """Tuple-compatible results with per-call, authorized-only completeness."""
    def __new__(cls, items=(), *, truncated=False, authorized_scanned=0,
                unavailable=False):
        result = super().__new__(cls, items)
        result.status = ('UNAVAILABLE' if unavailable else 'TRUNCATED' if truncated
                         else 'MATCH' if result else 'NO_MATCH')
        result.truncated = bool(truncated)
        result.authorized_scanned = authorized_scanned
        return result


CACHE_RESULT_STATUSES = frozenset({
    "HIT", "MISSING", "INVALID", "EXPIRED", "POLICY_CHANGED",
    "SOURCE_CHANGED", "SOURCE_PROOF_REQUIRED", "SOURCE_PROOF_INVALID",
    "SOURCE_PROOF_INCOMPLETE", "BROKEN_FILE_MISSING", "BROKEN_HASH_MISMATCH",
    "CHALLENGED",
})


@dataclass(frozen=True)
class CacheResult:
    """Strict public result. Non-HIT carries status/reason only.

    There is deliberately no metadata dict, source refs, author, resource key,
    md_body, md_relpath, or nested object on a non-HIT result. HIT is the only
    state allowed to carry the Markdown body and its digest.
    """
    status: str
    reason: str | None = None
    body: str | None = None
    md_sha256: str | None = None
    bundle_id: str | None = None

    def __post_init__(self):
        if self.status not in CACHE_RESULT_STATUSES:
            raise ValueError("CACHE_RESULT_STATUS_INVALID")
        if self.status == "HIT":
            if (not hex64(self.bundle_id) or type(self.body) is not str
                    or not hex64(self.md_sha256) or self.reason is not None):
                raise ValueError("CACHE_HIT_RESULT_INVALID")
            return
        if any(value is not None for value in
               (self.body, self.md_sha256, self.bundle_id)):
            raise ValueError("CACHE_FAILURE_RESULT_MUST_BE_REDACTED")
        if type(self.reason) is not str or not self.reason:
            raise ValueError("CACHE_FAILURE_REASON_REQUIRED")

    def to_dict(self):
        """Whitelist serialization; no failure metadata can be added later."""
        return dict(status=self.status, reason=self.reason,
                    body=self.body if self.status == "HIT" else None,
                    md_sha256=self.md_sha256 if self.status == "HIT" else None,
                    bundle_id=self.bundle_id if self.status == "HIT" else None)


@dataclass(frozen=True)
class CacheWriteResult:
    status: str
    bundle_id: str
    created: bool
    unchanged: bool
    repaired: bool
    valid_until_ms: int
    md_sha256: str
    md_relpath: str


@dataclass(frozen=True)
class SearchCandidate:
    """A scoped candidate ID only; no body, snippet or source metadata."""
    bundle_id: str
    scope_ref: str
    thread_id: str
    created_at_ms: int
    valid_until_ms: int
    recall_routes: tuple = ()


@dataclass(frozen=True)
class SearchHit:
    bundle_id: str
    scope_ref: str
    snippet: str
    created_at_ms: int
    valid_until_ms: int


def _fallback_snippet(body, query):
    """Bounded snippet around the first literal match of the query.

    Multi-term recall is an AND across whitespace-delimited terms, so a body
    that satisfies every term may never contain the whole query as one
    contiguous string. Centering only on the whole query would then hide the
    very term that justified the candidate. Prefer the whole query, then the
    earliest individual term, then the head. Ordering is deterministic.
    """
    folded = body.casefold()
    index = folded.find(query.casefold())
    width = len(query)
    if index < 0:
        for term in query.split():
            found = folded.find(term.casefold())
            if found >= 0 and (index < 0 or found < index):
                index, width = found, len(term)
    if index < 0:
        return body[:120].replace("\n", " ")
    start = max(0, index - 40)
    end = min(len(body), index + width + 80)
    prefix = "…" if start else ""
    suffix = "…" if end < len(body) else ""
    return prefix + body[start:end].replace("\n", " ") + suffix


def _like_contains(term):
    """Escape one literal query term for a bounded substring recall branch."""
    if type(term) is not str or not term:
        raise ValueError("CACHE_QUERY_TERM_INVALID")
    escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return "%" + escaped + "%"


class ProjectionCache:
    def __init__(self, root, *, db_path=None, ttl_ms=TTL_MS, fault_hook=None,
                 require_exact_version=False):
        self.root = Path(root)
        if not self.root.is_absolute():
            raise ValueError("ABSOLUTE_CACHE_ROOT_REQUIRED")
        for part in (self.root, *self.root.parents):
            if part.is_symlink():
                raise ValueError("CACHE_SYMLINK_REJECTED")
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.db_path = Path(db_path) if db_path is not None else self.root / "derived_cache.sqlite"
        if not self.db_path.is_absolute() or self.db_path.parent != self.root:
            raise ValueError("CACHE_DB_SCOPE")
        if type(ttl_ms) is not int or ttl_ms < 1:
            raise ValueError("CACHE_TTL_INVALID")
        if fault_hook is not None and not callable(fault_hook):
            raise ValueError("FAULT_HOOK_INVALID")
        self.ttl_ms = ttl_ms
        self.fault_hook = fault_hook
        self.require_exact_version = bool(require_exact_version)
        self.markdown = MarkdownStore(self.root / "markdown")
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False, factory=MeteredReadConnection)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=FULL")
        self._schema()

    def _schema(self):
        with self.conn:
            self.conn.executescript("""
                CREATE TABLE IF NOT EXISTS schema_meta(version INTEGER NOT NULL);
                INSERT INTO schema_meta(version) SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM schema_meta);
                CREATE TABLE IF NOT EXISTS derived_projections(
                    bundle_id TEXT PRIMARY KEY,
                    scope_ref TEXT NOT NULL,
                    policy_epoch INTEGER NOT NULL,
                    thread_id TEXT NOT NULL,
                    segment_id TEXT NOT NULL,
                    source_fingerprint TEXT NOT NULL,
                    source_refs_json TEXT NOT NULL,
                    source_version INTEGER NOT NULL,
                    md_body TEXT NOT NULL,
                    md_sha256 TEXT NOT NULL,
                    md_relpath TEXT NOT NULL,
                    extractor_version TEXT NOT NULL,
                    created_at_ms INTEGER NOT NULL,
                    valid_until_ms INTEGER NOT NULL,
                    cache_status TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS ix_projection_scope
                    ON derived_projections(scope_ref, thread_id, valid_until_ms);
                CREATE INDEX IF NOT EXISTS ix_projection_validity
                    ON derived_projections(cache_status, valid_until_ms);
                CREATE TABLE IF NOT EXISTS projection_sources(
                    bundle_id TEXT NOT NULL,
                    message_ref TEXT NOT NULL,
                    source_ref TEXT NOT NULL,
                    source_version INTEGER NOT NULL,
                    revision INTEGER NOT NULL,
                    author_id TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    PRIMARY KEY(bundle_id, message_ref)
                );
                CREATE INDEX IF NOT EXISTS ix_projection_source_revision
                    ON projection_sources(message_ref,revision,content_sha256);
                CREATE VIRTUAL TABLE IF NOT EXISTS projection_fts USING fts5(
                    bundle_id UNINDEXED, scope_ref UNINDEXED, md_body,
                    tokenize="unicode61");
                CREATE TABLE IF NOT EXISTS message_tombstones(
                    scope_ref TEXT NOT NULL,
                    message_ref TEXT NOT NULL,
                    recalled_at_ms INTEGER NOT NULL,
                    reason TEXT NOT NULL,
                    PRIMARY KEY(scope_ref, message_ref)
                );
                CREATE INDEX IF NOT EXISTS ix_tombstone_scope
                    ON message_tombstones(scope_ref, message_ref);
                CREATE TABLE IF NOT EXISTS summary_challenges (
                    challenge_id TEXT PRIMARY KEY,
                    bundle_id TEXT NOT NULL,
                    scope_ref TEXT NOT NULL,
                    target_version INTEGER NOT NULL,
                    challenged_by TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    state TEXT NOT NULL,
                    created_at_ms INTEGER NOT NULL,
                    resolved_at_ms INTEGER,
                    resolution_note TEXT,
                    claim_overrides_json TEXT NOT NULL DEFAULT '{}',
                    target_md_sha256 TEXT
                );
                CREATE INDEX IF NOT EXISTS ix_challenge_bundle
                    ON summary_challenges(bundle_id, scope_ref, state);
                CREATE TABLE IF NOT EXISTS publication_barriers(
                    bundle_id TEXT PRIMARY KEY,
                    scope_ref TEXT NOT NULL,
                    generation INTEGER NOT NULL
                );
                INSERT OR IGNORE INTO publication_barriers
                    SELECT bundle_id, scope_ref, count(*) FROM summary_challenges
                    GROUP BY bundle_id, scope_ref;
                CREATE TABLE IF NOT EXISTS prescore_commits(
                    prescore_id TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL,
                    committed_at_ms INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS projection_prescores(
                    bundle_id TEXT PRIMARY KEY,
                    scope_ref TEXT NOT NULL,
                    md_sha256 TEXT NOT NULL,
                    prescore_id TEXT NOT NULL REFERENCES prescore_commits(prescore_id)
                );
            """)
            # Keep source lineage independently of the seven-day hot row. Old
            # records whose hot rows already vanished retain explicit NULLs.
            columns = {r[1] for r in self.conn.execute('PRAGMA table_info(summary_challenges)')}
            for name, kind in (('source_fingerprint','TEXT'),('source_refs_json','TEXT'),
                               ('policy_epoch','INTEGER'),('generation_at_submit','INTEGER'),
                               ('target_md_sha256','TEXT')):
                if name not in columns:
                    self.conn.execute(f'ALTER TABLE summary_challenges ADD COLUMN {name} {kind}')
            self.conn.execute('UPDATE summary_challenges SET '
                'source_fingerprint=(SELECT d.source_fingerprint FROM derived_projections d '
                    'WHERE d.bundle_id=summary_challenges.bundle_id), '
                'source_refs_json=(SELECT d.source_refs_json FROM derived_projections d '
                    'WHERE d.bundle_id=summary_challenges.bundle_id), '
                'policy_epoch=(SELECT d.policy_epoch FROM derived_projections d '
                    'WHERE d.bundle_id=summary_challenges.bundle_id) '
                'WHERE source_fingerprint IS NULL')
            self.conn.execute('UPDATE schema_meta SET version=?', (SCHEMA_VERSION,))

    @contextmanager
    def _write_transaction(self):
        # BEGIN IMMEDIATE serializes CAS with other connections/processes, not
        # just this instance's Python lock. Never commit a nested caller txn.
        if self.conn.in_transaction:
            raise CacheDenied('NESTED_PUBLICATION_TRANSACTION_DENIED')
        self.conn.execute('BEGIN IMMEDIATE')
        try:
            yield
            self.conn.commit()
        except BaseException:
            self.conn.rollback()
            raise

    @contextmanager
    def _artifact_lock(self):
        # Serialize staging/GC/orphan cleanup across cache instances/processes.
        # Challenge writers deliberately do not take this lock: they can win
        # while Markdown is staged, before the final SQLite admission.
        with self._lock:
            if getattr(self, '_artifact_depth', 0):
                yield
                return
            fd = os.open(self.root / '.publication.lock',
                os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            try:
                acquire_file_lock(fd)
                self._artifact_depth = 1
                yield
            finally:
                self._artifact_depth = 0
                release_file_lock(fd)
                os.close(fd)

    def _generation(self, bundle_id, scope_ref):
        row = self.conn.execute('SELECT scope_ref, generation FROM publication_barriers '
            'WHERE bundle_id=?', (bundle_id,)).fetchone()
        if row is not None and row['scope_ref'] != scope_ref:
            raise CacheDenied('PUBLICATION_SCOPE_CONFLICT')
        return row['generation'] if row else 0

    def _advance_generation(self, bundle_id, scope_ref):
        self._generation(bundle_id, scope_ref)
        self.conn.execute('INSERT INTO publication_barriers VALUES (?,?,1) '
            'ON CONFLICT(bundle_id) DO UPDATE SET generation=generation+1',
            (bundle_id, scope_ref))

    def _challenge_blocks(self, bundle_id, scope_ref):
        return self.conn.execute('SELECT 1 FROM summary_challenges WHERE bundle_id=? '
            "AND scope_ref=? AND state!='REJECTED' LIMIT 1",
            (bundle_id, scope_ref)).fetchone() is not None

    def publication_token(self, *, bundle, subject, scope_ref, authorization):
        if bundle.scope_ref != scope_ref or not authorization.authorize_scope(subject, scope_ref):
            raise CacheDenied('PUBLICATION_SCOPE_DENIED')
        with self._lock:
            return PublicationToken(bundle.bundle_id, scope_ref, bundle.source_fingerprint,
                bundle.policy_epoch_at_build, self._generation(bundle.bundle_id, scope_ref))

    def _admit_current(self, token, *, subject, authorization, refs, anchors):
        """The sole CURRENT gate, called inside an owner fence + SQLite txn."""
        if (self._generation(token.bundle_id, token.scope_ref) != token.generation
                or self._challenge_blocks(token.bundle_id, token.scope_ref)):
            raise CacheDenied('PUBLICATION_CHALLENGE_OR_GENERATION_CHANGED')
        placeholders = ','.join('?' for _ in refs)
        if self.conn.execute(f'SELECT 1 FROM message_tombstones WHERE scope_ref=? '
                f'AND message_ref IN ({placeholders}) LIMIT 1',
                (token.scope_ref, *refs)).fetchone() is not None:
            raise CacheDenied('CACHE_MESSAGE_RECALLED')
        try:
            allowed = (authorization.authorize_scope(subject, token.scope_ref)
                and authorization.policy_epoch(subject, token.scope_ref) == token.policy_epoch
                and authorization.authorize_sources(subject, token.scope_ref, refs,
                    anchors=tuple(anchors)) is True)
        except Exception:
            allowed = False
        if not allowed:
            raise CacheDenied('PUBLICATION_SOURCE_OR_POLICY_CHANGED')

    def _fault(self, stage):
        if self.fault_hook is not None:
            self.fault_hook(stage)

    @staticmethod
    def _prescore_binding(bundle, publication):
        if (type(publication) is not PublicationToken
                or publication.bundle_id != bundle.bundle_id
                or publication.scope_ref != bundle.scope_ref
                or publication.source_fingerprint != bundle.source_fingerprint
                or publication.policy_epoch != bundle.policy_epoch_at_build):
            raise CacheDenied('PRESCORE_PUBLICATION_BINDING_MISMATCH')
        return dict(bundle_id=bundle.bundle_id, scope_ref=bundle.scope_ref,
            source_fingerprint=bundle.source_fingerprint,
            policy_epoch=publication.policy_epoch, generation=publication.generation)

    @staticmethod
    def _expected_relation_assessment(bundle):
        """Re-run the original scorer over the current exact evidence snapshot.

        Candidate-input verification does not create source, permission or
        quality authority. The service supplies a freshly authorized bundle.
        """
        from xcsoa_runtime.context.derived.relation_scoring import ALGORITHM
        from xcsoa_runtime.context.derived.relation_scoring import EXPERIMENTAL_THRESHOLD
        from xcsoa_runtime.context.derived.relation_scoring import MAX_MESSAGES
        from xcsoa_runtime.context.derived.relation_scoring import score_relations
        result = dict(schema='F0_DETERMINISTIC_RELATION_ASSESSMENT_V1',
            status='INCOMPLETE', reason='RELATION_MESSAGE_BUDGET_EXCEEDED',
            algorithm=ALGORITHM, threshold=EXPERIMENTAL_THRESHOLD,
            threshold_status='ISOLATED_EXPERIMENTAL_NOT_CALIBRATED',
            message_count=len(bundle.items), candidate_count=None, rows=[])
        if len(bundle.items) > MAX_MESSAGES:
            return result
        messages = bundle.scoring_messages()
        rows = score_relations(messages, scope_ref=bundle.scope_ref)
        result['candidate_count'] = len(rows)
        if len(rows) > 64:
            result['reason'] = 'PRESCORE_ROW_BUDGET_EXCEEDED'
            return result
        result.update(status='COMPLETE', reason=None, rows=list(rows))
        return result

    @classmethod
    def _valid_relation_assessment(cls, assessment, bundle):
        if type(assessment) is not dict:
            return False
        try:
            # A V2 label or structure cannot qualify itself: verify every
            # original candidate, component, reason, anchor and bounded outcome.
            return canonical(assessment) == canonical(cls._expected_relation_assessment(bundle))
        except (ValueError, TypeError, KeyError, AttributeError):
            return False

    def _require_prescore(self, receipt, *, bundle, publication, connection=None,
                          require_relation_assessment=False, require_fast_assessment=False,
                          known_record=None, row=None):
        if type(receipt) is not PreScoreCommit or receipt.publication != publication:
            raise CacheDenied('PRESCORE_COMMIT_REQUIRED')
        binding = self._prescore_binding(bundle, publication)
        if row is None:
            row = (connection or self.conn).execute(
                'SELECT payload_json, committed_at_ms FROM prescore_commits WHERE prescore_id=?',
                (receipt.prescore_id,)).fetchone()
        if row is None:
            raise CacheDenied('PRESCORE_COMMIT_MISSING')
        try:
            if known_record is None:
                payload = json.loads(row[0])
                canonical_json = canonical(payload)
            else:
                # Re-read the SQLite row even inside a write transaction:
                # injected callbacks can mutate it on this same connection.
                canonical_json, payload = known_record
            valid = (type(payload) is dict and canonical_json == row[0]
                and digest_bytes(row[0].encode("utf-8")) == receipt.prescore_id
                and row[1] == receipt.committed_at_ms
                and all(payload.get(k) == v for k, v in binding.items())
                and payload['coverage'] == bundle.coverage.to_dict()
                and payload['conflicts'] == list(bundle.conflicts))
            # Fresh L1 reads can issue a new receipt for unchanged exact bytes.
            # Preserve the original receipt in the record; compare stable source
            # anchors here, while the original owner checks the fresh receipts.
            stable = lambda rows: [{k: v for k, v in x.items()
                if k != 'source_receipt_id'} for x in rows]
            valid = valid and stable(payload['source_refs']) == stable(bundle.source_refs)
            if require_relation_assessment:
                valid = (valid and payload.get('schema') in ('F0_PRESCORE_COMMIT_V2', 'F0_PRESCORE_COMMIT_V3')
                    and self._valid_relation_assessment(payload.get('relation_assessment'), bundle))
            evidence = payload.get('table', {}).get('assessment_evidence', {})
            fast = evidence.get('fast')
            retrieval = evidence.get('retrieval')
            if retrieval is not None:
                valid = valid and receipt.retrieval_evidence_json == canonical(retrieval)
            else:
                valid = valid and receipt.retrieval_evidence_json is None
            if fast is not None:
                from xcsoa_runtime.context.derived.fast_binding import assessment_from_json, require_assessment_binding
                valid = (valid and payload.get('schema') == 'F0_PRESCORE_COMMIT_V3'
                    and receipt.fast_assessment_json == canonical(fast))
                require_assessment_binding(assessment_from_json(canonical(fast)), bundle)
            else:
                valid = valid and receipt.fast_assessment_json is None
            if require_fast_assessment:
                valid = valid and fast is not None
        except (ValueError, TypeError, KeyError, AttributeError):
            valid = False
        if not valid:
            raise CacheDenied('PRESCORE_COMMIT_INTEGRITY_OR_SOURCE_CHANGED')
        return row[0], payload

    def commit_prescore(self, *, table, bundle, subject, scope_ref, authorization,
                        publication_token, now_ms, bundle_validator=None,
                        relation_assessment=None, fast_assessment=None,
                        retrieval_evidence=None):
        """Commit the current candidate table before any service generation.

        Uses the existing Source owner fence and derived SQLite transaction;
        neither a table nor this receipt establishes a new source authority.
        """
        prepared = self._prepare_prescore(table=table, bundle=bundle, scope_ref=scope_ref,
            publication_token=publication_token, relation_assessment=relation_assessment,
            fast_assessment=fast_assessment, subject=subject, retrieval_evidence=retrieval_evidence)
        return self._commit_prepared_prescore(prepared, bundle=bundle, subject=subject,
            scope_ref=scope_ref, authorization=authorization, publication_token=publication_token,
            now_ms=now_ms, bundle_validator=bundle_validator)

    def _prepare_prescore(self, *, table, bundle, scope_ref, publication_token,
                          relation_assessment, fast_assessment, subject, retrieval_evidence):
        # Pure validation and serialization; the resulting bytes grant no access.
        from xcsoa_runtime.context.derived.prescore import PreScoreTable
        binding = self._prescore_binding(bundle, publication_token)
        if (type(table) is not PreScoreTable or scope_ref != bundle.scope_ref
                or table.scope_ref != scope_ref or table.bundle_id != bundle.bundle_id
                or table.source_fingerprint != bundle.source_fingerprint):
            raise CacheDenied('PRESCORE_TABLE_BUNDLE_MISMATCH')
        expected_sources = [{k: v for k, v in item.anchor().items()
            if k != 'source_receipt_id'} for item in bundle.items]
        if any(row.bundle_id != bundle.bundle_id or
                [source.to_dict() for source in row.source_refs] != expected_sources
                for row in table.rows):
            raise CacheDenied('PRESCORE_TABLE_SOURCE_MISMATCH')
        if relation_assessment is not None:
            if not self._valid_relation_assessment(relation_assessment, bundle):
                raise CacheDenied('PRESCORE_RELATION_ASSESSMENT_INVALID')
            from xcsoa_runtime.context.derived.prescore import _prescore_row
            expected_rows = tuple(_prescore_row(bundle, relation=relation)
                for relation in relation_assessment['rows'])
            expected = PreScoreTable(scope_ref, bundle.bundle_id, bundle.source_fingerprint, expected_rows)
            if expected.to_dict() != table.to_dict():
                raise CacheDenied('PRESCORE_RELATION_TABLE_MISMATCH')
        anchors = tuple(dict(item.anchor()) for item in bundle.items)
        payload = dict(binding, schema='F0_PRESCORE_COMMIT_V1',
            source_refs=list(anchors), coverage=bundle.coverage.to_dict(),
            conflicts=list(bundle.conflicts),
            related_candidates=bundle.to_dict()['related_candidates'],
            table=table.to_dict(), permission_effect='NONE', formal_state='NOT_APPLIED')
        if relation_assessment is not None:
            payload.update(schema='F0_PRESCORE_COMMIT_V2',
                           relation_assessment=relation_assessment)
        fast_json = retrieval_json = None
        if retrieval_evidence is not None:
            if type(retrieval_evidence) is not dict:
                raise ValueError('RETRIEVAL_EVIDENCE_INVALID')
            retrieval_json = canonical(retrieval_evidence)
            payload['table']['assessment_evidence'] = dict(
                retrieval=json.loads(retrieval_json),
                quality='NOT_RUN', postscore='NOT_RUN')
        if fast_assessment is not None:
            from xcsoa_runtime.context.derived.fast_binding import require_assessment_binding
            require_assessment_binding(fast_assessment, bundle, subject=subject)
            fast_json = canonical(fast_assessment.to_dict())
            if retrieval_json is None:
                raise ValueError('FAST_RETRIEVAL_EVIDENCE_REQUIRED')
            payload['schema'] = 'F0_PRESCORE_COMMIT_V3'
            payload['table']['assessment_evidence'] = dict(
                fast=json.loads(fast_json), retrieval=json.loads(retrieval_json),
                quality='NOT_RUN', postscore='NOT_RUN')
        encoded = canonical(payload)
        prescore_id = digest_bytes(encoded.encode("utf-8"))
        return encoded, prescore_id, fast_json, retrieval_json

    def _commit_prepared_prescore(self, prepared, *, bundle, subject, scope_ref, authorization,
                                  publication_token, now_ms, bundle_validator):
        if type(now_ms) is not int or now_ms < 0:
            raise ValueError('PRESCORE_TIME_INVALID')
        if bundle_validator is not None and not callable(bundle_validator):
            raise ValueError('CACHE_BUNDLE_VALIDATOR_REQUIRED')
        encoded, prescore_id, fast_json, retrieval_json = prepared
        payload = json.loads(encoded)
        known_record = encoded, payload
        refs = tuple(item.message_ref for item in bundle.items)
        anchors = tuple(dict(item.anchor()) for item in bundle.items)
        try:
            with open_publication_fence(authorization, subject, scope_ref, refs, anchors):
                if 'relation_assessment' in payload and any(
                        not authorization.authorize_scope(subject, scope_ref)
                        for _ in payload['relation_assessment']['rows']):
                    raise CacheDenied('PRESCORE_SCOPE_DENIED')
                with self._lock, self._write_transaction():
                    self._admit_current(publication_token, subject=subject,
                        authorization=authorization, refs=refs, anchors=anchors)
                    if bundle_validator is not None:
                        bundle_validator(authorization, bundle)
                    self.conn.execute('INSERT OR IGNORE INTO prescore_commits VALUES (?,?,?)',
                        (prescore_id, encoded, now_ms))
                    row = self.conn.execute('SELECT committed_at_ms FROM prescore_commits '
                        'WHERE prescore_id=?', (prescore_id,)).fetchone()
                    receipt = PreScoreCommit(prescore_id, publication_token, row[0],
                                            fast_json, retrieval_json)
                    self._require_prescore(receipt, bundle=bundle, publication=publication_token,
                        known_record=known_record)
                    self._fault('before_prescore_commit')
                    self._admit_current(publication_token, subject=subject,
                        authorization=authorization, refs=refs, anchors=anchors)
                    self._require_prescore(receipt, bundle=bundle, publication=publication_token,
                        known_record=known_record)
                self._fault('after_prescore_commit')
                # A different connection proves visibility beyond this caller's
                # transaction. It does not replace the Source checks above.
                with closing(sqlite3.connect(self.db_path, factory=MeteredReadConnection)) as committed:
                    self._require_prescore(receipt, bundle=bundle,
                        publication=publication_token, connection=committed, known_record=known_record)
                return receipt
        except (SourceEpochFenceError, PermissionError) as exc:
            raise CacheDenied(str(exc)) from exc

    def require_projection_prescore(self, *, bundle, md_sha256, subject, authorization,
                                   require_relation_assessment=False, require_fast_assessment=False):
        """Service/L2 gate; caller holds its original Source publication fence."""
        publication = self.publication_token(bundle=bundle, subject=subject,
            scope_ref=bundle.scope_ref, authorization=authorization)
        refs = tuple(item.message_ref for item in bundle.items)
        anchors = tuple(dict(item.anchor()) for item in bundle.items)
        with self._lock, self._write_transaction():
            self._admit_current(publication, subject=subject,
                authorization=authorization, refs=refs, anchors=anchors)
            link = self.conn.execute('SELECT prescore_id FROM projection_prescores '
                'WHERE bundle_id=? AND scope_ref=? AND md_sha256=?',
                (bundle.bundle_id, bundle.scope_ref, md_sha256)).fetchone()
            row = self._metadata_row(bundle.bundle_id, bundle.scope_ref)
            if (link is None or row is None or row['cache_status'] != 'CURRENT'
                    or row['md_sha256'] != md_sha256):
                raise CacheDenied('PRESCORE_PUBLICATION_REQUIRED')
            committed = self.conn.execute('SELECT committed_at_ms, payload_json FROM prescore_commits '
                'WHERE prescore_id=?', (link[0],)).fetchone()
            if committed is None:
                raise CacheDenied('PRESCORE_COMMIT_MISSING')
            try:
                evidence = json.loads(committed[1]).get('table', {}).get('assessment_evidence', {})
                receipt = PreScoreCommit(link[0], publication, committed[0],
                    canonical(evidence['fast']) if 'fast' in evidence else None,
                    canonical(evidence['retrieval']) if 'retrieval' in evidence else None)
            except (ValueError, TypeError, AttributeError, KeyError) as exc:
                raise CacheDenied('PRESCORE_COMMIT_INTEGRITY_OR_SOURCE_CHANGED') from exc
            self._require_prescore(receipt, bundle=bundle, publication=publication,
                require_relation_assessment=require_relation_assessment,
                require_fast_assessment=require_fast_assessment)
            return receipt

    def _stage_background_markdown(self, *, bundle, markdown, prescore, publication, subject, authorization):
        """Stage privately; an orphan can be reclaimed before final publication."""
        with self._artifact_lock():
            self._admit_current(publication, subject=subject, authorization=authorization,
                refs=tuple(item.message_ref for item in bundle.items),
                anchors=tuple(item.anchor() for item in bundle.items))
            self._require_prescore(prescore, bundle=bundle, publication=publication)
            self._projection_for_write(bundle.scope_ref, bundle)
            artifact = self.markdown.write_versioned(bundle.bundle_id, markdown)
            self._fault("after_markdown_before_db")
            return artifact

    def _confirm_background_prescore(self, *, bundle, write, prescore, checked_payload,
                                    subject, authorization):
        # The plain worker already rescored the exact canonical payload outside
        # the shared lock. A real database read still decides which bytes are linked.
        scope_ref = bundle.scope_ref
        refs = tuple(item.message_ref for item in bundle.items)
        anchors = tuple(item.anchor() for item in bundle.items)
        with self._lock, self._write_transaction():
            self._admit_current(prescore.publication, subject=subject,
                authorization=authorization, refs=refs, anchors=anchors)
            row = self.conn.execute(
                "SELECT d.md_relpath,d.valid_until_ms,c.payload_json,c.committed_at_ms "
                "FROM derived_projections d LEFT JOIN projection_prescores p ON p.bundle_id=d.bundle_id "
                "AND p.scope_ref=d.scope_ref AND p.md_sha256=d.md_sha256 AND p.prescore_id=? "
                "LEFT JOIN prescore_commits c ON c.prescore_id=p.prescore_id "
                "WHERE d.bundle_id=? AND d.scope_ref=? AND d.md_sha256=? AND d.cache_status='CURRENT'",
                (prescore.prescore_id, bundle.bundle_id, scope_ref, write.md_sha256)).fetchone()
            if row is None or (row[0], row[1]) != (write.md_relpath, write.valid_until_ms):
                return None
            if row[2] is None:
                raise CacheDenied('BUILD_RECEIPT_PRESCORE_CHANGED')
            self._require_prescore(prescore, bundle=bundle, publication=prescore.publication,
                known_record=checked_payload, row=row[2:])
        return prescore

    def put(self, *, subject, scope_ref, bundle, markdown, authorization,
            now_ms, extractor_version="F0_MD_RENDERER_V1", force_refresh=False,
            bundle_validator=None, publication_token=None, prescore_commit=None):
        return self._guarded_put(subject=subject, scope_ref=scope_ref, bundle=bundle,
            markdown=markdown, authorization=authorization, now_ms=now_ms,
            extractor_version=extractor_version, force_refresh=force_refresh,
            bundle_validator=bundle_validator, publication_token=publication_token,
            prescore_commit=prescore_commit)

    @staticmethod
    @contextmanager
    def _publication_errors():
        try:
            yield
        except CacheDenied:
            raise
        except PermissionError as exc:
            raise CacheDenied(str(exc)) from exc

    def _guarded_put(self, *, subject, scope_ref, bundle, markdown, authorization, now_ms,
                     extractor_version, force_refresh, bundle_validator, publication_token,
                     prescore_commit, stage_only=False, staged=None):
        if bundle_validator is not None and not callable(bundle_validator):
            raise ValueError("CACHE_BUNDLE_VALIDATOR_REQUIRED")
        if (any(getattr(item, "resource_evidence_json", None) is not None for item in getattr(bundle, "items", ()))
                and bundle_validator is None):
            raise CacheDenied("RESOURCE_BUNDLE_CURRENT_VALIDATOR_REQUIRED")
        if (not hasattr(bundle, "scope_ref") or not hasattr(bundle, "items")
                or not hasattr(bundle, "bundle_id")):
            raise ValueError("BUNDLE_REQUIRED")
        if getattr(bundle, "scope_ref", None) != scope_ref:
            raise ValueError("BUNDLE_SCOPE_MISMATCH")
        if not authorization.authorize_scope(subject, scope_ref):
            raise CacheDenied("CACHE_SCOPE_DENIED")
        refs = tuple(item.message_ref for item in bundle.items)
        source_refs = tuple(dict(item.anchor()) for item in bundle.items)
        try:
            auth_ok = authorization.authorize_sources(subject, scope_ref, refs, anchors=source_refs)
        except Exception:
            auth_ok = False
        if auth_ok is not True:
            raise CacheDenied("CACHE_SOURCES_DENIED")
        if publication_token is None:
            publication_token = self.publication_token(bundle=bundle, subject=subject,
                scope_ref=scope_ref, authorization=authorization)
            with self._lock:
                has_challenge_history = self.conn.execute('SELECT 1 FROM summary_challenges '
                    'WHERE bundle_id=? AND scope_ref=? LIMIT 1',
                    (bundle.bundle_id,scope_ref)).fetchone() is not None
            if has_challenge_history:
                # Legacy callers cannot attest when their candidate was built.
                # Existing no-history calls remain compatible; history needs
                # an explicit pre-generation snapshot (the service supplies it).
                raise CacheDenied('PUBLICATION_TOKEN_REQUIRED_AFTER_INVALIDATION')
        if (type(publication_token) is not PublicationToken
                or publication_token.bundle_id != bundle.bundle_id
                or publication_token.scope_ref != scope_ref
                or publication_token.source_fingerprint != bundle.source_fingerprint
                or publication_token.policy_epoch != bundle.policy_epoch_at_build):
            raise CacheDenied('PUBLICATION_TOKEN_BUNDLE_MISMATCH')
        with self._publication_errors():
            fence = open_publication_fence(authorization, subject, scope_ref,
                                           refs, source_refs)
            with fence:
                if staged is None and bundle_validator is not None:
                    bundle_validator(authorization, bundle)
                if stage_only:
                    return self._stage_background_markdown(bundle=bundle, markdown=markdown,
                        prescore=prescore_commit, publication=publication_token,
                        subject=subject, authorization=authorization)
                return self._put_fenced(subject=subject, scope_ref=scope_ref,
                    bundle=bundle, markdown=markdown, authorization=authorization,
                    now_ms=now_ms, extractor_version=extractor_version,
                    force_refresh=force_refresh, publication_token=publication_token,
                    bundle_validator=bundle_validator, prescore_commit=prescore_commit,
                    **({"staged": staged} if staged is not None else {}))

    def _projection_for_write(self, scope_ref, bundle):
        row = self.conn.execute('SELECT * FROM derived_projections WHERE bundle_id=?',
            (bundle.bundle_id,)).fetchone()
        if row is not None and row['scope_ref'] != scope_ref:
            raise ValueError('BUNDLE_SCOPE_CONFLICT')
        if row is not None and row["source_fingerprint"] != bundle.source_fingerprint:
            raise ValueError("BUNDLE_SOURCE_FINGERPRINT_CONFLICT")
        return row

    def _put_fenced(self, *, subject, scope_ref, bundle, markdown, authorization,
            now_ms, extractor_version="F0_MD_RENDERER_V1", force_refresh=False,
            publication_token, bundle_validator=None, prescore_commit=None, staged=None):
        """Stage bytes, then admit CURRENT once in the serialized final txn."""
        if type(now_ms) is not int or now_ms < 0:
            raise ValueError("CACHE_TIME_INVALID")
        if type(force_refresh) is not bool:
            raise ValueError("FORCE_REFRESH_BOOL_REQUIRED")
        if type(markdown) is not str or not markdown:
            raise ValueError("MARKDOWN_TEXT_REQUIRED")
        try:
            md_sha = digest_bytes(markdown.encode("utf-8"))
        except UnicodeError:
            raise ValueError("MARKDOWN_UTF8_INVALID") from None
        if not hex64(bundle.bundle_id) or not hex64(bundle.source_fingerprint):
            raise ValueError("BUNDLE_IDENTITY_INVALID")
        refs = tuple(item.message_ref for item in bundle.items)
        anchors = tuple(dict(item.anchor()) for item in bundle.items)
        with self._artifact_lock():
            if prescore_commit is not None:
                stored_prescore = self._require_prescore(prescore_commit, bundle=bundle, publication=publication_token)
            row = self._projection_for_write(scope_ref, bundle)
            # Reuse/repair is also an admission; a challenged row never becomes
            # current merely because a healthy old Markdown body still exists.
            reuse = (row is not None and row["cache_status"] == "CURRENT"
                     and not force_refresh
                     and row["policy_epoch"] == publication_token.policy_epoch
                     and now_ms < row["valid_until_ms"])
            if reuse and prescore_commit is not None:
                reuse = self.conn.execute('SELECT 1 FROM projection_prescores '
                    'WHERE bundle_id=? AND scope_ref=? AND md_sha256=? AND prescore_id=?',
                    (bundle.bundle_id, scope_ref, row['md_sha256'],
                     prescore_commit.prescore_id)).fetchone() is not None
            if reuse:
                stored = row["md_body"]
                if digest_bytes(stored.encode("utf-8")) != row["md_sha256"]:
                    raise ValueError("CACHE_DB_BODY_BROKEN_REBUILD_REQUIRED")
                try:
                    artifact = self.markdown.read_relpath(row["md_relpath"])
                    healthy = artifact.sha256 == row["md_sha256"] and artifact.text == stored
                except (MarkdownMissing, MarkdownChanged, ValueError):
                    healthy = False
                if not healthy:
                    self.markdown.write_relpath(row["md_relpath"], stored)
                with self._write_transaction():
                    if prescore_commit is not None:
                        self._require_prescore(prescore_commit, bundle=bundle, publication=publication_token,
                            known_record=stored_prescore)
                    self._admit_current(publication_token, subject=subject,
                        authorization=authorization, refs=refs, anchors=anchors)
                    if bundle_validator is not None:
                        bundle_validator(authorization, bundle)
                    current = self._metadata_row(bundle.bundle_id, scope_ref)
                    if current is None or current["cache_status"] != "CURRENT":
                        raise CacheDenied("PUBLICATION_ROW_CHANGED")
                    if prescore_commit is not None:
                        self._require_prescore(prescore_commit, bundle=bundle, publication=publication_token,
                            known_record=stored_prescore)
                return CacheWriteResult("UNCHANGED" if healthy else "REPAIRED",
                    bundle.bundle_id, False, healthy, not healthy,
                    row["valid_until_ms"], row["md_sha256"], row["md_relpath"])
            if staged is None:
                artifact = self.markdown.write_versioned(bundle.bundle_id, markdown)
                self._fault("after_markdown_before_db")
            else:
                # Cleanup can win between the two holds. Check the actual version
                # under the artifact lock held through SQLite commit. On a missing
                # or damaged orphan, revalidate before restaging.
                try:
                    artifact = self.markdown.read_relpath(staged.relpath)
                    intact = (artifact.bundle_id == bundle.bundle_id and artifact.sha256 == md_sha
                              and artifact.text == markdown)
                except (MarkdownChanged, MarkdownMissing):
                    intact = False
                if not intact:
                    bundle_validator(authorization, bundle)
                    artifact = self.markdown.write_versioned(bundle.bundle_id, markdown)
            # Both fault seams are before the indivisible SQLite publication
            # section. A fault cannot accidentally commit a nested challenge.
            self._fault("before_db_commit")
            valid_until = now_ms + self.ttl_ms
            with self._write_transaction():
                if prescore_commit is not None:
                    self._require_prescore(prescore_commit, bundle=bundle, publication=publication_token,
                            known_record=stored_prescore)
                self._admit_current(publication_token, subject=subject,
                    authorization=authorization, refs=refs, anchors=anchors)
                if bundle_validator is not None:
                    bundle_validator(authorization, bundle)
                self.conn.execute("DELETE FROM projection_fts WHERE bundle_id=?", (bundle.bundle_id,))
                self.conn.execute("""INSERT OR REPLACE INTO derived_projections(
                    bundle_id, scope_ref, policy_epoch, thread_id, segment_id,
                    source_fingerprint, source_refs_json, source_version, md_body,
                    md_sha256, md_relpath, extractor_version, created_at_ms,
                    valid_until_ms, cache_status) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (bundle.bundle_id, scope_ref, publication_token.policy_epoch,
                     bundle.thread_id, bundle.segment_id, bundle.source_fingerprint,
                     canonical(anchors), max(item.source_version for item in bundle.items),
                     markdown, md_sha, artifact.relpath, extractor_version, now_ms,
                     valid_until, "CURRENT"))
                self.conn.execute('DELETE FROM projection_prescores WHERE bundle_id=?',
                    (bundle.bundle_id,))
                if prescore_commit is not None:
                    self.conn.execute('INSERT INTO projection_prescores VALUES (?,?,?,?)',
                        (bundle.bundle_id, scope_ref, md_sha, prescore_commit.prescore_id))
                self.conn.execute("INSERT INTO projection_fts VALUES (?,?,?)",
                    (bundle.bundle_id, scope_ref, markdown))
                self.conn.execute("DELETE FROM projection_sources WHERE bundle_id=?", (bundle.bundle_id,))
                self.conn.executemany("INSERT INTO projection_sources VALUES (?,?,?,?,?,?,?)",
                    [(bundle.bundle_id, i.message_ref, i.source_ref, i.source_version,
                      i.revision, i.author_id, i.content_sha256) for i in bundle.items])
                # Reentrant callbacks must not change source/epoch after the
                # admission. The owner fence covers external writers.
                self._admit_current(publication_token, subject=subject,
                    authorization=authorization, refs=refs, anchors=anchors)
                if prescore_commit is not None:
                    self._require_prescore(prescore_commit, bundle=bundle, publication=publication_token,
                            known_record=stored_prescore)
            # Old artifacts are left for serialized orphan cleanup, avoiding
            # deletion of another connection's referenced/staged version.
            created = row is None
            self._fault('after_db_commit')
            return CacheWriteResult("CREATED" if created else "REFRESHED",
                bundle.bundle_id, created, False, False, valid_until, md_sha, artifact.relpath)

    @staticmethod
    def _product_source_filter(authorization):
        publication = getattr(authorization, "published_retrieval", None)
        if publication is None:
            return "", ()
        refs = publication.message_refs()
        threads = tuple(publication.threads)
        if not refs or not threads:
            return " AND 0", ()
        thread_marks = ",".join("?" for _ in threads)
        anchor_marks = ",".join("(?,?)" for _ in refs)
        sql = (" AND d.thread_id IN (" + thread_marks + ") "
               "AND EXISTS (SELECT 1 FROM projection_sources ps WHERE ps.bundle_id=d.bundle_id) "
               "AND NOT EXISTS (SELECT 1 FROM projection_sources ps WHERE ps.bundle_id=d.bundle_id "
               "AND (ps.source_ref!=? OR (ps.message_ref, ps.content_sha256) NOT IN (VALUES "
               + anchor_marks + ")))")
        return sql, (*threads, publication.feed.source_ref,
                     *(value for ref in refs for value in (ref, publication.digests[ref])))

    def _metadata_row(self, bundle_id, scope_ref, authorization=None):
        predicate, parameters = self._product_source_filter(authorization)
        return self.conn.execute("SELECT bundle_id, scope_ref, policy_epoch, thread_id, "
            "segment_id, source_fingerprint, source_refs_json, source_version, "
            "md_sha256, md_relpath, extractor_version, created_at_ms, valid_until_ms, "
            "cache_status, md_body FROM derived_projections d "
            "WHERE bundle_id=? AND scope_ref=?" + predicate, (bundle_id, scope_ref, *parameters)).fetchone()

    def needs_source_refresh(self, bundle_id, scope_ref, cut):
        """Internal scheduling hint. Never releases a projection or authorizes a rebuild."""
        with self._lock:
            row = self.conn.execute("SELECT source_version FROM derived_projections "
                "WHERE bundle_id=? AND scope_ref=? AND cache_status='CURRENT'",
                (bundle_id, scope_ref)).fetchone()
            return bool(row and row[0] < cut and not self._challenge_blocks(bundle_id, scope_ref))

    def _locate_projected_change(self, scope_ref, thread_ref, change):
        """Internal lookup hint. A matching row grants no source or cache access."""
        with self._lock:
            row = self.conn.execute(
                "SELECT d.bundle_id FROM projection_sources s JOIN derived_projections d "
                "ON d.bundle_id=s.bundle_id WHERE s.message_ref=? AND s.revision=? "
                "AND s.content_sha256=? AND d.scope_ref=? AND d.thread_id=? "
                "ORDER BY d.valid_until_ms DESC,d.rowid DESC LIMIT 1",
                (*change, scope_ref, thread_ref)).fetchone()
            return row[0] if row is not None else None

    def peek(self, *, subject, scope_ref, bundle_id, authorization):
        if not authorization.authorize_scope(subject, scope_ref):
            raise CacheDenied("CACHE_SCOPE_DENIED")
        with self._lock:
            row = self._metadata_row(bundle_id, scope_ref, authorization)
        if row is None:
            return None
        anchors = json.loads(row["source_refs_json"])
        refs = tuple(anchor["message_ref"] for anchor in anchors)
        try:
            allowed = authorization.authorize_sources(
                subject, scope_ref, refs, anchors=tuple(anchors))
        except Exception:
            allowed = False
        if allowed is not True:
            return None
        try:
            fence = open_publication_fence(authorization, subject, scope_ref,
                                           refs, anchors)
            with fence:
                return self._peek_fenced(subject=subject, scope_ref=scope_ref,
                    bundle_id=bundle_id, authorization=authorization)
        except (SourceEpochFenceError, PermissionError):
            return None

    def _peek_fenced(self, *, subject, scope_ref, bundle_id, authorization):
        if not authorization.authorize_scope(subject, scope_ref):
            raise CacheDenied("CACHE_SCOPE_DENIED")
        with self._lock:
            row = self.conn.execute("SELECT bundle_id, scope_ref, policy_epoch, thread_id, "
                "source_fingerprint, source_refs_json, md_sha256, md_relpath, "
                "created_at_ms, valid_until_ms, cache_status FROM derived_projections "
                "WHERE bundle_id=? AND scope_ref=?", (bundle_id, scope_ref)).fetchone()
        if row is None:
            return None
        anchors = json.loads(row["source_refs_json"])
        refs = tuple(x["message_ref"] for x in anchors)
        placeholders = ",".join("?" for _ in refs)
        with self._lock:
            tomb = self.conn.execute(
                f"SELECT message_ref FROM message_tombstones WHERE scope_ref=? AND message_ref IN ({placeholders}) LIMIT 1",
                (scope_ref, *refs)).fetchone()
        if tomb is not None:
            return None
        try:
            auth_ok = authorization.authorize_sources(subject, scope_ref, refs, anchors=tuple(anchors))
        except TypeError:
            auth_ok = False
        if not auth_ok:
            return None
        return dict(row, source_refs=anchors)

    @staticmethod
    def _miss(status, reason):
        return CacheResult(status, reason=reason)

    def get(self, *, subject, scope_ref, bundle_id, authorization,
            current_source_fingerprint, current_source_versions, now_ms,
            current_source_revisions=None, require_exact_version=None):
        if not authorization.authorize_scope(subject, scope_ref):
            raise CacheDenied("CACHE_SCOPE_DENIED")
        with self._lock:
            row = self._metadata_row(bundle_id, scope_ref, authorization)
        if row is None:
            return self._miss("MISSING", "CACHE_OR_SCOPE_NOT_FOUND")
        anchors = json.loads(row["source_refs_json"])
        refs = tuple(anchor["message_ref"] for anchor in anchors)
        try:
            allowed = authorization.authorize_sources(
                subject, scope_ref, refs, anchors=tuple(anchors))
        except Exception:
            allowed = False
        if allowed is not True:
            return self._miss("MISSING", "CACHE_SOURCE_NOT_AUTHORIZED")
        try:
            fence = open_publication_fence(authorization, subject, scope_ref,
                                           refs, anchors)
            with fence:
                return self._get_fenced(subject=subject, scope_ref=scope_ref,
                    bundle_id=bundle_id, authorization=authorization,
                    current_source_fingerprint=current_source_fingerprint,
                    current_source_versions=current_source_versions,
                    current_source_revisions=current_source_revisions, now_ms=now_ms,
                    require_exact_version=require_exact_version)
        except (SourceEpochFenceError, PermissionError):
            return self._miss("MISSING", PENDING_CROSS_OWNER_INTERFACE)

    def _get_fenced(self, *, subject, scope_ref, bundle_id, authorization,
            current_source_fingerprint, current_source_versions, now_ms,
            current_source_revisions=None, require_exact_version=None):
        """Return a redacted non-HIT or a fully verified HIT under the fence.

        A HIT requires a caller-supplied current L1 fingerprint plus a complete
        message_ref -> source_version map. Missing or partial proof cannot hit.
        """
        if type(now_ms) is not int or now_ms < 0:
            raise ValueError("CACHE_TIME_INVALID")
        if not authorization.authorize_scope(subject, scope_ref):
            raise CacheDenied("CACHE_SCOPE_DENIED")
        exact_check = self.require_exact_version if require_exact_version is None else bool(require_exact_version)
        with self._lock:
            row = self._metadata_row(bundle_id, scope_ref, authorization)
        if row is None:
            return self._miss("MISSING", "CACHE_OR_SCOPE_NOT_FOUND")
        anchors = json.loads(row["source_refs_json"])
        refs = tuple(x["message_ref"] for x in anchors)
        placeholders = ",".join("?" for _ in refs)
        with self._lock:
            tomb = self.conn.execute(
                f"SELECT message_ref FROM message_tombstones WHERE scope_ref=? AND message_ref IN ({placeholders}) LIMIT 1",
                (scope_ref, *refs)).fetchone()
        if tomb is not None:
            return self._miss("INVALID", "SOURCE_MESSAGE_RECALLED")
        try:
            auth_ok = authorization.authorize_sources(subject, scope_ref, refs, anchors=tuple(anchors))
        except TypeError:
            auth_ok = False
        if not auth_ok:
            return self._miss("MISSING", "CACHE_SOURCE_NOT_AUTHORIZED")
        if (not isinstance(current_source_fingerprint, str)
                or not hex64(current_source_fingerprint)):
            return self._miss("SOURCE_PROOF_REQUIRED", "CURRENT_FINGERPRINT_REQUIRED")
        if type(current_source_versions) is not dict:
            return self._miss("SOURCE_PROOF_REQUIRED", "CURRENT_VERSION_MAP_REQUIRED")
        expected_refs = {anchor["message_ref"] for anchor in anchors}
        if set(current_source_versions) != expected_refs:
            return self._miss("SOURCE_PROOF_INCOMPLETE", "CURRENT_VERSION_MAP_INCOMPLETE")
        for anchor in anchors:
            version = current_source_versions.get(anchor["message_ref"])
            if type(version) is not int or version < 1:
                return self._miss("SOURCE_PROOF_INVALID", "CURRENT_VERSION_INVALID")
            has_receipt = bool(anchor.get("source_receipt_id"))
            if version < anchor["source_version"]:
                return self._miss("SOURCE_CHANGED", "SOURCE_VERSION_ROLLED_BACK")
            if exact_check or not has_receipt:
                if version != anchor["source_version"]:
                    return self._miss("SOURCE_CHANGED", "SOURCE_VERSION_CHANGED")
        if current_source_revisions is None:
            return self._miss("SOURCE_PROOF_REQUIRED", "CURRENT_REVISION_MAP_REQUIRED")
        if type(current_source_revisions) is not dict:
            return self._miss("SOURCE_PROOF_INVALID", "CURRENT_REVISION_MAP_INVALID")
        if set(current_source_revisions) != expected_refs:
            return self._miss("SOURCE_PROOF_INCOMPLETE", "CURRENT_REVISION_MAP_INCOMPLETE")
        for anchor in anchors:
            rev = current_source_revisions.get(anchor["message_ref"])
            if type(rev) is not int or rev < 1:
                return self._miss("SOURCE_PROOF_INVALID", "CURRENT_REVISION_INVALID")
            expected_rev = anchor.get("message_revision", anchor.get("revision"))
            if rev != expected_rev:
                return self._miss("SOURCE_CHANGED", "MESSAGE_REVISION_CHANGED")
        if row["cache_status"] == "CHALLENGED":
            return self._miss("CHALLENGED", "SUMMARY_UNDER_ACTIVE_CHALLENGE")
        with self._lock:
            if self._challenge_blocks(bundle_id, scope_ref):
                return self._miss("CHALLENGED", "SUMMARY_UNDER_ACTIVE_CHALLENGE")
        if row["cache_status"] != "CURRENT":
            return self._miss("INVALID", "CACHE_NOT_CURRENT")
        if now_ms >= row["valid_until_ms"]:
            return self._miss("EXPIRED", "CACHE_TTL_EXPIRED")
        if row["policy_epoch"] != authorization.policy_epoch(subject, scope_ref):
            return self._miss("POLICY_CHANGED", "POLICY_EPOCH_CHANGED")
        if current_source_fingerprint != row["source_fingerprint"]:
            return self._miss("SOURCE_CHANGED", "SOURCE_FINGERPRINT_CHANGED")
        try:
            artifact = self.markdown.read_relpath(row["md_relpath"])
        except (MarkdownMissing, ValueError):
            return self._miss("BROKEN_FILE_MISSING", "MARKDOWN_FILE_MISSING")
        except MarkdownChanged:
            return self._miss("BROKEN_HASH_MISMATCH", "MARKDOWN_NOT_VALID")
        body = row["md_body"]
        if (artifact.sha256 != row["md_sha256"]
                or digest_bytes(body.encode("utf-8")) != row["md_sha256"]
                or artifact.text != body):
            return self._miss("BROKEN_HASH_MISMATCH", "MARKDOWN_HASH_MISMATCH")
        try:
            publication_ok = authorization.authorize_sources(
                subject, scope_ref, refs, anchors=tuple(anchors))
        except Exception:
            publication_ok = False
        if publication_ok is not True:
            return self._miss("MISSING", "CACHE_SOURCE_NOT_AUTHORIZED")
        with self._lock:
            current = self._metadata_row(bundle_id,scope_ref,authorization)
            if (current is None or current['cache_status'] != 'CURRENT'
                    or current['md_sha256'] != row['md_sha256']
                    or self._challenge_blocks(bundle_id,scope_ref)):
                return self._miss('INVALID','PUBLICATION_CHANGED_DURING_READ')
        return CacheResult("HIT", body=body, md_sha256=row["md_sha256"],
                           bundle_id=bundle_id)

    def get_body(self, **kwargs):
        result = self.get(**kwargs)
        return result.body if result.status == "HIT" else None

    def search_candidates(self, *, subject, scope_ref, query, authorization, now_ms, limit=5,
                          scan_budget=SCAN_BUDGET):
        """Union exact IDs, FTS and per-term substring recall.

        The original owner exposes a per-source predicate, not a SQL ACL table.
        Stream scoped metadata through that predicate/fence before constructing
        candidates, counting budget, or applying limit. Unseen/denied rows never
        change branch selection, ordering or the public completeness counters.
        No global BM25/document-frequency rank is used.

        FTS5's unicode61 tokenizer treats a contiguous Han run as one token, so
        a short Chinese query can miss even when it is a literal substring. The
        substring branch is therefore built from every whitespace-delimited
        term (AND), not from the whole query. If FTS is unavailable, recall
        degrades to that same authorized substring branch instead of failing.
        """
        if type(query) is not str or not 1 <= len(query) <= 256:
            raise ValueError("CACHE_QUERY_INVALID")
        if type(limit) is not int or not 1 <= limit <= 250:
            raise ValueError("CACHE_LIMIT_INVALID")
        if type(scan_budget) is not int or scan_budget < 1:
            raise ValueError("SCAN_BUDGET_INVALID")
        if type(now_ms) is not int or now_ms < 0:
            raise ValueError("CACHE_TIME_INVALID")
        if not authorization.authorize_scope(subject, scope_ref):
            raise CacheDenied("CACHE_SCOPE_DENIED")
        terms = [term for term in query.split() if term]
        if not terms:
            return SearchResults()
        match = " AND ".join('"' + term.replace('"','""') + '"' for term in terms)
        substrings = tuple(_like_contains(term) for term in terms)
        substring_sql = " AND ".join("d.md_body LIKE ? ESCAPE '\\'" for _ in terms)
        epoch = authorization.policy_epoch(subject, scope_ref)
        predicate, parameters = self._product_source_filter(authorization)
        # One row per bundle: UNION routes cannot duplicate or displace a hit.
        def recall_sql(with_fts):
            fts_expression = ("(d.bundle_id IN (SELECT bundle_id FROM projection_fts "
                              "WHERE projection_fts MATCH ?))" if with_fts else "0")
            return f"""SELECT d.*,
                (d.bundle_id=? OR d.thread_id=? OR EXISTS(
                    SELECT 1 FROM projection_sources s WHERE s.bundle_id=d.bundle_id
                    AND (s.message_ref=? OR s.source_ref=?))) AS exact_id,
                {fts_expression} AS fts_hit,
                ({substring_sql}) AS substring_hit
                FROM derived_projections d
                WHERE d.scope_ref=? AND d.cache_status='CURRENT'
                    AND d.valid_until_ms>? AND d.policy_epoch=? {predicate}
                    AND (exact_id OR fts_hit OR substring_hit)
                ORDER BY exact_id DESC, d.created_at_ms DESC, d.bundle_id ASC"""
        common = (query,query,query,query) + substrings + (scope_ref,now_ms,epoch,*parameters)
        fts_mode = "USED"
        with self._lock:
            try:
                cursor = self.conn.execute(recall_sql(True), (query,query,query,query,match) + substrings
                                           + (scope_ref,now_ms,epoch,*parameters))
            except sqlite3.OperationalError:
                # Corrupt/absent FTS is a degraded recall condition, never a
                # reason to fabricate NO_MATCH or to scan outside the scope.
                fts_mode = "FALLBACK_SUBSTRING"
                cursor = self.conn.execute(recall_sql(False), common)
        cap = min(limit,scan_budget)
        candidates = []
        truncated = False
        unavailable = False
        authorized_examined = 0
        denied_skipped = 0
        try:
            while True:
                with self._lock:
                    rows = cursor.fetchmany(32)
                if not rows:
                    break
                for row in rows:
                    anchors = tuple(json.loads(row["source_refs_json"]))
                    refs = tuple(a["message_ref"] for a in anchors)
                    try:
                        # Denied objects are never candidate output, budget, or
                        # completeness evidence. They are only counted for
                        # local observability, never returned.
                        if authorization.authorize_sources(subject,scope_ref,refs,anchors=anchors) is not True:
                            denied_skipped += 1
                            continue
                        with open_publication_fence(authorization,subject,scope_ref,refs,anchors):
                            with self._lock:
                                current = self._metadata_row(row["bundle_id"],scope_ref,authorization)
                                if (current is None or current["cache_status"] != "CURRENT"
                                        or current["policy_epoch"] != epoch
                                        or current["source_fingerprint"] != row["source_fingerprint"]
                                        or current["valid_until_ms"] <= now_ms
                                        or self._challenge_blocks(row["bundle_id"],scope_ref)):
                                    continue
                                token = PublicationToken(row["bundle_id"],scope_ref,
                                    row["source_fingerprint"],epoch,
                                    self._generation(row["bundle_id"],scope_ref))
                                self._admit_current(token,subject=subject,authorization=authorization,
                                                    refs=refs,anchors=anchors)
                        authorized_examined += 1
                        # One authorized lookahead detects truncation exactly;
                        # the lookahead is not consumed as a returned candidate.
                        if len(candidates) == cap:
                            truncated = True
                            break
                        routes = tuple(r for r,key in (("EXACT_ID","exact_id"),
                            ("FTS","fts_hit"),("SUBSTRING","substring_hit")) if row[key])
                        candidates.append(SearchCandidate(row["bundle_id"],scope_ref,row["thread_id"],
                            row["created_at_ms"],row["valid_until_ms"],routes))
                    except SourceEpochFenceError:
                        unavailable = True
                    except PermissionError:
                        denied_skipped += 1
                if truncated:
                    break
        finally:
            with self._lock:
                cursor.close()
        result = SearchResults(candidates,truncated=truncated,
            authorized_scanned=authorized_examined,unavailable=unavailable)
        self.last_search_scan = dict(scanned=result.authorized_scanned,
            denied_skipped=denied_skipped,fts=fts_mode,
            budget_exhausted=truncated,hits=len(result),status=result.status)
        return result

    def search(self, *, subject, scope_ref, query, authorization, now_ms, limit=5,
               scan_budget=SCAN_BUDGET,
               current_source_fingerprints=None, current_source_versions=None,
               current_source_revisions=None):
        """Same authorized union as search_candidates, with current L1 proof."""
        if not authorization.authorize_scope(subject,scope_ref):
            raise CacheDenied("CACHE_SCOPE_DENIED")
        if type(limit) is not int or not 1 <= limit <= 250:
            raise ValueError("CACHE_LIMIT_INVALID")
        candidates = self.search_candidates(subject=subject,scope_ref=scope_ref,query=query,
            authorization=authorization,now_ms=now_ms,limit=min(scan_budget,250),
            scan_budget=scan_budget)
        if (type(current_source_fingerprints) is not dict
                or type(current_source_versions) is not dict
                or type(current_source_revisions) is not dict):
            return SearchResults(unavailable=True)
        hits = []
        anchors_by_id = {}
        complete = not candidates.truncated
        for index,candidate in enumerate(candidates):
            b_id = candidate.bundle_id
            result = self.get(subject=subject,scope_ref=scope_ref,bundle_id=b_id,
                authorization=authorization,now_ms=now_ms,
                current_source_fingerprint=current_source_fingerprints.get(b_id),
                current_source_versions=current_source_versions.get(b_id),
                current_source_revisions=current_source_revisions.get(b_id))
            if result.status != "HIT":
                # An unverifiable cached match is not proof of no live match.
                complete = False
                continue
            with self._lock:
                row = self._metadata_row(b_id,scope_ref)
            if row is None:
                complete = False
                continue
            anchors_by_id[b_id] = tuple(json.loads(row["source_refs_json"]))
            hits.append(SearchHit(b_id,scope_ref,_fallback_snippet(result.body,query),
                                  candidate.created_at_ms,candidate.valid_until_ms))
            if len(hits) == limit:
                complete = complete and index+1 == len(candidates)
                break
        def output(items=(),unavailable=False):
            result = SearchResults(items,truncated=not complete,
                authorized_scanned=candidates.authorized_scanned,
                unavailable=unavailable or candidates.status == "UNAVAILABLE")
            self.last_search_scan = dict(scanned=result.authorized_scanned,
                budget_exhausted=result.truncated,hits=len(result),status=result.status)
            return result
        if not hits:
            return output()
        anchors = tuple(a for h in hits for a in anchors_by_id[h.bundle_id])
        refs = tuple(a["message_ref"] for a in anchors)
        try:
            with open_publication_fence(authorization,subject,scope_ref,refs,anchors):
                published = []
                for hit in hits:
                    result = self._get_fenced(subject=subject,scope_ref=scope_ref,
                        bundle_id=hit.bundle_id,authorization=authorization,now_ms=now_ms,
                        current_source_fingerprint=current_source_fingerprints.get(hit.bundle_id),
                        current_source_versions=current_source_versions.get(hit.bundle_id),
                        current_source_revisions=current_source_revisions.get(hit.bundle_id))
                    if result.status != "HIT":
                        return output(unavailable=True)
                    published.append(SearchHit(hit.bundle_id,scope_ref,
                        _fallback_snippet(result.body,query),hit.created_at_ms,hit.valid_until_ms))
                return output(published)
        except (SourceEpochFenceError,PermissionError):
            return output(unavailable=True)

    def invalidate_bundle(self, bundle_id, *, reason="SOURCE_CHANGED", now_ms=None):
        if type(reason) is not str or not reason:
            raise ValueError("INVALIDATION_REASON_REQUIRED")
        if reason.upper() == "MESSAGE_RECALL":
            # Preserve the safe legacy diagnostic without inferring a target.
            raise ValueError("MESSAGE_RECALL_TARGET_REQUIRED")
        if "RECALL" in reason.upper():
            # Message identity is never parsed from free-form operational text.
            raise ValueError("MESSAGE_RECALL_USE_INVALIDATE_MESSAGE")
        with self._lock, self._write_transaction():
            row = self.conn.execute('SELECT scope_ref FROM derived_projections WHERE bundle_id=?',
                (bundle_id,)).fetchone()
            if row is not None:
                self._advance_generation(bundle_id,row['scope_ref'])
            changed = self.conn.execute("UPDATE derived_projections SET cache_status='INVALID' "
                "WHERE bundle_id=? AND cache_status='CURRENT'", (bundle_id,)).rowcount
            self.conn.execute("DELETE FROM projection_fts WHERE bundle_id=?", (bundle_id,))
        return changed

    def invalidate_source(self, scope_ref, message_ref):
        """Invalidate derived edit/revoke dependants; do not tombstone L1.

        Recall keeps the separate irreversible invalidate_message semantics.
        An authorized revised source may be rebuilt immediately after an edit.
        """
        if not identifier(scope_ref) or not identifier(message_ref):
            raise ValueError("EXPLICIT_MESSAGE_REF_REQUIRED")
        with self._lock, self._write_transaction():
            ids = [row[0] for row in self.conn.execute(
                "SELECT d.bundle_id FROM derived_projections d JOIN projection_sources s "
                "ON d.bundle_id=s.bundle_id WHERE d.scope_ref=? AND s.message_ref=? "
                "AND d.cache_status='CURRENT'", (scope_ref, message_ref))]
            self.conn.executemany("UPDATE derived_projections SET cache_status='INVALID' "
                "WHERE bundle_id=?", [(key,) for key in ids])
            for key in ids:
                self._advance_generation(key,scope_ref)
            self.conn.executemany("DELETE FROM projection_fts WHERE bundle_id=?",
                [(key,) for key in ids])
        return len(ids)

    def invalidate_message(self, scope_ref, message_ref, *, now_ms=0, reason="MESSAGE_RECALL"):
        if not identifier(scope_ref) or not identifier(message_ref):
            raise ValueError("EXPLICIT_MESSAGE_REF_REQUIRED")
        if type(reason) is not str or not reason:
            raise ValueError("INVALIDATION_REASON_REQUIRED")
        if any(w in reason.upper() for w in ("CHALLENGE", "CORRECTION", "DISPUTE", "INACCURATE")):
            raise ValueError("SUMMARY_CHALLENGE_DO_NOT_TOMBSTONE_RAW_MESSAGE")
        if type(now_ms) is not int or now_ms < 0:
            raise ValueError("INVALIDATION_TIME_INVALID")
        with self._lock, self.conn:
            known = self.conn.execute(
                "SELECT 1 FROM derived_projections d JOIN projection_sources s ON d.bundle_id=s.bundle_id "
                "WHERE d.scope_ref=? AND s.message_ref=? LIMIT 1",
                (scope_ref, message_ref)).fetchone()
            if known is None:
                return 0  # Wrong scope or unknown target: no tombstone or cache change.
            self.conn.execute(
                "INSERT OR REPLACE INTO message_tombstones(scope_ref, message_ref, recalled_at_ms, reason) VALUES (?,?,?,?)",
                (scope_ref, message_ref, now_ms, reason))
            bundle_rows = self.conn.execute(
                "SELECT d.bundle_id FROM derived_projections d JOIN projection_sources s ON d.bundle_id=s.bundle_id "
                "WHERE d.scope_ref=? AND s.message_ref=? AND d.cache_status='CURRENT'",
                (scope_ref, message_ref)).fetchall()
            ids = [r["bundle_id"] for r in bundle_rows]
            if ids:
                self.conn.executemany("UPDATE derived_projections SET cache_status='INVALID' WHERE bundle_id=?",
                                      [(b,) for b in ids])
                self.conn.executemany("DELETE FROM projection_fts WHERE bundle_id=?",
                                      [(b,) for b in ids])
            return len(ids)

    def invalidate_scope(self, scope_ref):
        with self._lock, self._write_transaction():
            rows = [row[0] for row in self.conn.execute(
                "SELECT bundle_id FROM derived_projections WHERE scope_ref=? AND cache_status='CURRENT'",
                (scope_ref,)).fetchall()]
            self.conn.executemany("UPDATE derived_projections SET cache_status='INVALID' "
                "WHERE bundle_id=?", [(bundle_id,) for bundle_id in rows])
            self.conn.executemany("DELETE FROM projection_fts WHERE bundle_id=?",
                [(bundle_id,) for bundle_id in rows])
            for bundle_id in rows:
                self._advance_generation(bundle_id,scope_ref)
        return len(rows)

    def submit_challenge(self, *, subject, scope_ref, bundle_id, reason, now_ms,
                         authorization, claim_overrides=None):
        if not identifier(subject) or not identifier(scope_ref) or not identifier(bundle_id):
            raise ValueError("SUBJECT_SCOPE_AND_BUNDLE_REQUIRED")
        if type(reason) is not str or not reason.strip():
            raise ValueError("CHALLENGE_REASON_REQUIRED")
        if type(now_ms) is not int or now_ms < 0:
            raise ValueError("CHALLENGE_TIME_INVALID")
        if not authorization.authorize_scope(subject, scope_ref):
            raise CacheDenied("CHALLENGE_SCOPE_NOT_AUTHORIZED")
        with self._lock:
            row = self._metadata_row(bundle_id, scope_ref)
        if row is None:
            raise CacheDenied("CACHE_OR_SCOPE_NOT_FOUND")
        anchors = tuple(json.loads(row["source_refs_json"]))
        refs = tuple(a["message_ref"] for a in anchors)
        overrides_json = canonical(claim_overrides or {})
        # Real random identity: two legitimate challenges at the same millisecond
        # must not collide or silently replace each other's lineage.
        challenge_id = digest_value(["F0_CHALLENGE_V2", bundle_id, scope_ref,
                                     subject, now_ms, uuid4().hex])
        try:
            with open_publication_fence(authorization, subject, scope_ref, refs, anchors):
                with self._lock, self._write_transaction():
                    if authorization.authorize_sources(subject, scope_ref, refs, anchors=anchors) is not True:
                        raise CacheDenied("CACHE_OR_SCOPE_NOT_FOUND")
                    current = self._metadata_row(bundle_id, scope_ref)
                    if current is None or current["source_fingerprint"] != row["source_fingerprint"]:
                        raise CacheDenied("CACHE_OR_SCOPE_NOT_FOUND")
                    self.conn.execute(
                        "INSERT INTO summary_challenges(challenge_id,bundle_id,scope_ref,target_version,"
                        "challenged_by,reason,state,created_at_ms,claim_overrides_json,target_md_sha256) "
                        "VALUES (?,?,?,?,?,?,?,?,?,?)",
                        (challenge_id,bundle_id,scope_ref,current["source_version"],subject,
                         reason,"CHALLENGED",now_ms,overrides_json,current["md_sha256"]))
                    self._advance_generation(bundle_id, scope_ref)
                    self.conn.execute('UPDATE summary_challenges SET source_fingerprint=?, '
                        'source_refs_json=?,policy_epoch=?,generation_at_submit=? WHERE challenge_id=?',
                        (current['source_fingerprint'],current['source_refs_json'],current['policy_epoch'],
                         self._generation(bundle_id,scope_ref),challenge_id))
                    self.conn.execute("UPDATE derived_projections SET cache_status=CASE "
                        "WHEN cache_status IN ('INVALID','SUPERSEDED') THEN cache_status ELSE 'CHALLENGED' END "
                        "WHERE bundle_id=? AND scope_ref=?", (bundle_id,scope_ref))
                    self.conn.execute("DELETE FROM projection_fts WHERE bundle_id=?", (bundle_id,))
        except (SourceEpochFenceError, PermissionError) as exc:
            raise CacheDenied("CACHE_OR_SCOPE_NOT_FOUND") from exc
        return challenge_id

    def get_challenge(self, challenge_id):
        if not identifier(challenge_id):
            raise ValueError("CHALLENGE_ID_REQUIRED")
        with self._lock:
            row = self.conn.execute(
                "SELECT challenge_id, bundle_id, scope_ref, target_version, challenged_by, reason, state, "
                "created_at_ms, resolved_at_ms, resolution_note, claim_overrides_json, target_md_sha256 "
                "FROM summary_challenges WHERE challenge_id=?", (challenge_id,)).fetchone()
            return dict(row) if row else None

    def list_challenges(self, *, bundle_id=None, scope_ref=None, state=None):
        query = ("SELECT challenge_id, bundle_id, scope_ref, target_version, challenged_by, reason, state, "
                 "created_at_ms, resolved_at_ms, resolution_note, claim_overrides_json, target_md_sha256 "
                 "FROM summary_challenges WHERE 1=1")
        params = []
        if bundle_id:
            query += " AND bundle_id=?"
            params.append(bundle_id)
        if scope_ref:
            query += " AND scope_ref=?"
            params.append(scope_ref)
        if state:
            query += " AND state=?"
            params.append(state)
        query += " ORDER BY created_at_ms DESC"
        with self._lock:
            rows = self.conn.execute(query, tuple(params)).fetchall()
            return tuple(dict(r) for r in rows)

    def advance_challenge(self, *, challenge_id, new_state, now_ms, subject,
                          authorization, resolution_note=""):
        if not identifier(challenge_id):
            raise ValueError("CHALLENGE_ID_REQUIRED")
        if new_state not in CHALLENGE_STATES:
            raise ValueError("CHALLENGE_STATE_INVALID")
        if type(now_ms) is not int or now_ms < 0:
            raise ValueError("CHALLENGE_TIME_INVALID")
        with self._lock:
            ch = self.conn.execute("SELECT * FROM summary_challenges WHERE challenge_id=?",
                                   (challenge_id,)).fetchone()
        if ch is None:
            raise CacheDenied("CHALLENGE_NOT_FOUND")
        bundle_id, scope_ref = ch["bundle_id"], ch["scope_ref"]
        if not authorization.authorize_scope(subject, scope_ref):
            raise CacheDenied("CHALLENGE_ADVANCE_NOT_AUTHORIZED")

        def transition(*, restore=False):
            with self._lock, self._write_transaction():
                current = self.conn.execute("SELECT * FROM summary_challenges WHERE challenge_id=?",
                                            (challenge_id,)).fetchone()
                # CONFIRMED is terminal too. Re-opening it as REJECTED would
                # let a previously confirmed defect resurrect its CURRENT row.
                if current["state"] in TERMINAL_CHALLENGE_STATES:
                    raise ValueError("CHALLENGE_ALREADY_TERMINAL")
                if not authorization.authorize_scope(subject, scope_ref):
                    raise CacheDenied("CHALLENGE_ADVANCE_NOT_AUTHORIZED")
                row = self._metadata_row(bundle_id, scope_ref)
                if new_state == "REJECTED" and row is not None:
                    if current["target_version"] != row["source_version"]:
                        raise ValueError("CAS_VERSION_MISMATCH")
                    if row["cache_status"] not in ("CHALLENGED", "EXPIRED"):
                        raise ValueError("CANNOT_RESTORE_STATUS")
                    # The decision must bind the exact challenged snapshot,
                    # not merely a bundle id that survived a GC/rebuild cycle.
                    if (current["source_fingerprint"] is not None
                            and row["source_fingerprint"] != current["source_fingerprint"]):
                        raise ValueError("CAS_TARGET_FINGERPRINT_MISMATCH")
                    if (current["source_refs_json"] is not None
                            and row["source_refs_json"] != current["source_refs_json"]):
                        raise ValueError("CAS_TARGET_ANCHORS_MISMATCH")
                    if (current["policy_epoch"] is not None
                            and row["policy_epoch"] != current["policy_epoch"]):
                        raise ValueError("CAS_TARGET_EPOCH_MISMATCH")
                    if (current["target_md_sha256"] is not None
                            and row["md_sha256"] != current["target_md_sha256"]):
                        raise ValueError("CAS_TARGET_ARTIFACT_MISMATCH")
                terminal = new_state in TERMINAL_CHALLENGE_STATES
                self.conn.execute("UPDATE summary_challenges SET state=?,resolved_at_ms=?,"
                    "resolution_note=? WHERE challenge_id=?",
                    (new_state,now_ms if terminal else None,resolution_note,challenge_id))
                self._advance_generation(bundle_id,scope_ref)
                self.conn.execute("DELETE FROM projection_fts WHERE bundle_id=?", (bundle_id,))
                if row is None:
                    # GC does not remove either the decision or the CAS lineage.
                    # A future fresh build needs its own snapshot and source fence.
                    return
                status = row['cache_status'] if row['cache_status'] in ('INVALID','SUPERSEDED') else 'CHALLENGED'
                if new_state == "CORRECTED":
                    status = "SUPERSEDED"
                elif (new_state == "REJECTED" and restore
                      and not self._challenge_blocks(bundle_id,scope_ref)):
                    if now_ms >= row["valid_until_ms"]:
                        status = "EXPIRED"
                    else:
                        anchors = tuple(json.loads(row["source_refs_json"]))
                        refs = tuple(a["message_ref"] for a in anchors)
                        token = PublicationToken(bundle_id,scope_ref,row["source_fingerprint"],
                            row["policy_epoch"],self._generation(bundle_id,scope_ref))
                        # Same gate as put: source revisions/epoch/tombstone +
                        # the complete challenge set, under the same transaction.
                        self._admit_current(token,subject=subject,authorization=authorization,
                                            refs=refs,anchors=anchors)
                        artifact = self.markdown.read_relpath(row["md_relpath"])
                        if (artifact.sha256 != row["md_sha256"] or artifact.text != row["md_body"]
                                or digest_bytes(row["md_body"].encode("utf-8")) != row["md_sha256"]):
                            raise CacheDenied("RESTORE_MARKDOWN_INTEGRITY_FAILED")
                        status = "CURRENT"
                self.conn.execute("UPDATE derived_projections SET cache_status=? WHERE bundle_id=? "
                    "AND scope_ref=?", (status,bundle_id,scope_ref))
                if status == "CURRENT":
                    self.conn.execute("INSERT INTO projection_fts VALUES (?,?,?)",
                        (bundle_id,scope_ref,row["md_body"]))
                    self._admit_current(token,subject=subject,authorization=authorization,
                                        refs=refs,anchors=anchors)
        if new_state == "REJECTED":
            # Match the put/GC lock order; GC cannot remove Markdown mid-restore.
            with self._artifact_lock():
                row = self._metadata_row(bundle_id, scope_ref)
            if row is None:
                transition()  # No restoration possible; only record the decision.
            else:
                anchors = tuple(json.loads(row["source_refs_json"]))
                refs = tuple(a["message_ref"] for a in anchors)
                try:
                    with open_publication_fence(authorization,subject,scope_ref,refs,anchors):
                        with self._artifact_lock():
                            transition(restore=True)
                except (SourceEpochFenceError,PermissionError) as exc:
                    raise CacheDenied("CHALLENGE_RESTORE_NOT_AUTHORIZED") from exc
        else:
            transition()

    def gc(self, now_ms, *, delete_files=True, limit=None):
        if type(now_ms) is not int or now_ms < 0:
            raise ValueError("CACHE_TIME_INVALID")
        if type(delete_files) is not bool:
            raise ValueError("DELETE_FILES_BOOL_REQUIRED")
        if limit is not None and (type(limit) is not int or limit < 1):
            raise ValueError("GC_LIMIT_INVALID")
        removed_files = []
        with self._artifact_lock(), self._write_transaction():
            # An active challenge pins the exact artifact under review.
            # GC must not delete it and thereby let a later rebuild look like
            # a legitimate replacement for a still-questioned CURRENT row.
            active_states = tuple(sorted(ACTIVE_CHALLENGE_STATES))
            active_slots = ",".join("?" for _ in active_states)
            rows = self.conn.execute("SELECT d.bundle_id, d.md_relpath FROM derived_projections d "
                "WHERE (d.cache_status IN ('EXPIRED','INVALID') OR d.valid_until_ms<=?) "
                "AND NOT EXISTS (SELECT 1 FROM summary_challenges c "
                    "WHERE c.bundle_id=d.bundle_id AND c.scope_ref=d.scope_ref "
                    f"AND c.state IN ({active_slots})) ORDER BY d.valid_until_ms LIMIT ?",
                (now_ms, *active_states, -1 if limit is None else limit)).fetchall()
            ids = [row["bundle_id"] for row in rows]
            for row in rows:
                scope = self.conn.execute('SELECT scope_ref FROM derived_projections WHERE bundle_id=?',
                    (row['bundle_id'],)).fetchone()[0]
                self._advance_generation(row['bundle_id'], scope)
            if ids:
                self.conn.executemany("DELETE FROM projection_fts WHERE bundle_id=?",
                    [(bundle_id,) for bundle_id in ids])
                self.conn.executemany("DELETE FROM projection_sources WHERE bundle_id=?",
                    [(bundle_id,) for bundle_id in ids])
                self.conn.executemany("DELETE FROM derived_projections WHERE bundle_id=?",
                    [(bundle_id,) for bundle_id in ids])
            if delete_files:
                # File deletion stays under the same lock as the DB delete. The
                # versioned relpath additionally cannot name a replacement file.
                self._fault("gc_before_file_delete")
                for row in rows:
                    relpath = row["md_relpath"]
                    try:
                        self.markdown.remove_relpath(relpath)
                    except (OSError, ValueError):
                        continue
                    removed_files.append(relpath)
        return dict(rows=len(ids), removed_files=tuple(removed_files), bundle_ids=tuple(ids))

    def rebuild_index(self):
        with self._lock, self.conn:
            self.conn.execute("DELETE FROM projection_fts")
            rows = self.conn.execute("SELECT d.bundle_id, d.scope_ref, d.md_body FROM derived_projections d "
                "WHERE cache_status='CURRENT' AND NOT EXISTS (SELECT 1 FROM summary_challenges c "
                "WHERE c.bundle_id=d.bundle_id AND c.scope_ref=d.scope_ref AND c.state!='REJECTED')").fetchall()
            self.conn.executemany("INSERT INTO projection_fts(bundle_id, scope_ref, md_body) VALUES (?,?,?)",
                [(row["bundle_id"], row["scope_ref"], row["md_body"]) for row in rows])
        return len(rows)

    def orphan_markdown(self):
        with self._lock:
            paths = [row[0] for row in self.conn.execute(
                "SELECT md_relpath FROM derived_projections").fetchall()]
            return self.markdown.orphan_relpaths(paths)

    def cleanup_orphans(self, *, dry_run=False):
        with self._artifact_lock():
            paths = [row[0] for row in self.conn.execute(
                "SELECT md_relpath FROM derived_projections").fetchall()]
            return self.markdown.cleanup_orphan_relpaths(paths, dry_run=dry_run)

    def integrity(self, bundle_id):
        row = self.conn.execute("SELECT md_sha256, md_body, md_relpath FROM derived_projections "
            "WHERE bundle_id=?", (bundle_id,)).fetchone()
        if row is None:
            return dict(status="MISSING", bundle_id=bundle_id)
        try:
            artifact = self.markdown.read_relpath(row["md_relpath"])
            file_sha = artifact.sha256
            file_exists = True
        except (MarkdownMissing, MarkdownChanged, ValueError):
            file_sha = None
            file_exists = False
        body_sha = digest_bytes(row["md_body"].encode("utf-8"))
        return dict(status="OK" if (file_exists and file_sha == row["md_sha256"]
                                   and body_sha == row["md_sha256"]) else "BROKEN",
            bundle_id=bundle_id, file_exists=file_exists, file_sha256=file_sha,
            db_body_sha256=body_sha, row_sha256=row["md_sha256"],
            relpath=row["md_relpath"])

    def all_bundle_ids(self):
        return tuple(row[0] for row in self.conn.execute(
            "SELECT bundle_id FROM derived_projections ORDER BY bundle_id").fetchall())

    def list_current_bundle_refs(self, *, subject, scope_ref, authorization):
        """Return (bundle_id, thread_id) pairs marked CURRENT for an authorized scope."""
        if not authorization.authorize_scope(subject, scope_ref):
            raise CacheDenied("CACHE_SCOPE_DENIED")
        with self._lock:
            rows = self.conn.execute(
                "SELECT DISTINCT bundle_id, thread_id FROM derived_projections "
                "WHERE scope_ref=? AND cache_status='CURRENT' ORDER BY created_at_ms DESC",
                (scope_ref,),
            ).fetchall()
        return tuple((row["bundle_id"], row["thread_id"]) for row in rows)

    def close(self):
        try:
            self.conn.close()
        except Exception:
            pass
