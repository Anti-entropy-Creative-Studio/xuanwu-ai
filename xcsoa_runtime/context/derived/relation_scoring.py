"""Bounded experimental relation scores over current owner-authorized sources.

This D-only index is disposable derived data, never topology or authority.
Scores are heuristic similarities, not calibrated probabilities. Nothing here
can merge threads, change an ACL, reserve an Outbox intent or send a message.
"""
import json
import re

from xcsoa_runtime.context.derived.association import filter_authorized_relations
from xcsoa_runtime.context.derived.bundle import RelationCandidate
from xcsoa_runtime.context.derived.bundle import build_bundle
from xcsoa_runtime.context.derived.cache import TTL_MS
from xcsoa_runtime.context.derived.fence import open_publication_fence
from xcsoa_runtime.context.derived.message_signals import decode_message_signals
from xcsoa_runtime.context.derived.relation_candidates import detect_temporal_relations
from xcsoa_runtime.context.derived.identity_observation import identity_metadata


ALGORITHM = "D_LIGHTWEIGHT_RELATION_V1"
EXPERIMENTAL_THRESHOLD = 0.45
MAX_THREADS = 32
MAX_MESSAGES = 64
BUDGET_REASONS = ("RELATION_THREAD_BUDGET_EXCEEDED", "RELATION_MESSAGE_BUDGET_EXCEEDED")


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _anchor(message):
    # Renewable receipt tokens are not index identities or stored credentials.
    return {k: v for k, v in message.anchor().items() if k != "source_receipt_id"}


def _terms(message):
    text = (message.text + " " + " ".join(r.resource_name for r in message.resource_refs)).casefold()
    terms = set()
    for token in re.findall(r"[a-z0-9_]{2,}|[\u4e00-\u9fff]+", text[:8192]):
        if token[0].isascii():
            terms.add(token)
        else:
            terms.update(token[i:i+2] for i in range(len(token)-1))
    return set(sorted(terms)[:256])


def score_relations(messages, *, scope_ref, threshold=EXPERIMENTAL_THRESHOLD):
    """Pure scoring after owner gates; fixed limits prevent unbounded fanout."""
    if type(threshold) not in (int, float) or not 0 < threshold <= 1:
        raise ValueError("EXPERIMENTAL_RELATION_THRESHOLD_REQUIRED")
    messages = tuple(sorted(messages, key=lambda m: (m.created_at_ms, m.message_ref)))
    if len(messages) > MAX_MESSAGES or len({m.message_ref for m in messages}) != len(messages):
        raise ValueError("BOUNDED_UNIQUE_RELATION_SOURCES_REQUIRED")
    temporal = {(r.source_message_ref, r.target_message_ref): r
                for r in detect_temporal_relations(messages)}
    signals = {m.message_ref: decode_message_signals(m) for m in messages}
    terms = {m.message_ref: _terms(m) for m in messages}
    rows = []
    for i, source in enumerate(messages):
        for target in messages[i+1:]:
            left, right = terms[source.message_ref], terms[target.message_ref]
            common = len(left & right)
            overlap = common / len(left | right) if left | right else 0.0
            time = temporal.get((source.message_ref, target.message_ref))
            burst = time is not None and time.relation_type == "TEMPORAL_BURST"
            directive = any(signals[m.message_ref].action_directive_detected or
                            signals[m.message_ref].decision_keyword_detected for m in (source, target))
            components = dict(lexical_overlap=round(0.65 * overlap, 6),
                temporal_burst=0.20 if burst else 0.0,
                same_author=0.10 if source.author_id == target.author_id else 0.0,
                directive_or_decision=0.05 if directive else 0.0)
            score = round(sum(components.values()), 6)
            # A close timestamp/author alone is insufficient. No assertions of
            # contradiction, supersession or world truth are inferred.
            if not common or score < threshold:
                continue
            reasons = ["LEXICAL_OVERLAP"]
            if burst:
                reasons.append("TEMPORAL_BURST")
            if source.author_id == target.author_id:
                reasons.append("SAME_AUTHOR")
            if directive:
                reasons.append("DIRECTIVE_OR_DECISION_SIGNAL")
            relation = RelationCandidate(source.thread_id or source.message_ref,
                target.thread_id or target.message_ref, "CONTINUES" if burst else "REFERENCES",
                score, evidence_refs=(source.message_ref, target.message_ref),
                reason="+".join(reasons), source_scope=scope_ref, target_scope=scope_ref)
            rows.append(dict(candidate=relation.to_dict(), algorithm=ALGORITHM,
                threshold=threshold, threshold_status="ISOLATED_EXPERIMENTAL_NOT_CALIBRATED",
                score_components=components, shared_term_count=common,
                temporal=time.to_dict() if time else None,
                source_anchors=[_anchor(source), _anchor(target)],
                epistemic_status="INFERRED_CANDIDATE", permission_effect="NONE",
                topology_effect="NONE", external_send="NOT_ASSEMBLED"))
            if source.identity_observation_json is not None or target.identity_observation_json is not None:
                rows[-1]["identity_observations"] = [dict(message_ref=m.message_ref,
                    **identity_metadata(m,compact=True)) for m in (source,target)]
    # Retain every equal best score; lexical ordering only makes output stable.
    # There is deliberately no selected winner or automatic promotion.
    for row in rows:
        peers = [r for r in rows if r["source_anchors"][0] == row["source_anchors"][0]]
        best = max(r["candidate"]["confidence"] for r in peers)
        row["ranking"] = ("AMBIGUOUS_BEST_TIE" if row["candidate"]["confidence"] == best
            and sum(r["candidate"]["confidence"] == best for r in peers) > 1
            else "BEST_CANDIDATE" if row["candidate"]["confidence"] == best else "LOWER_CANDIDATE")
    return tuple(sorted(rows, key=lambda r: (-r["candidate"]["confidence"],
        tuple(r["candidate"]["evidence_refs"]))))


class RelationScoreIndex:
    """Reuse D queue SQLite; fresh source checks and fence govern every read.

    Indexed thread locators come solely from completed F0 processing. They are
    not a discovery catalog. Max 32 threads / 64 messages in one subject/scope;
    an oversized or unavailable set fails closed without partial ranking.
    """

    def __init__(self, conn, service):
        self.conn, self.service = conn, service
        conn.execute("""CREATE TABLE IF NOT EXISTS relation_threads(
            subject TEXT, scope_ref TEXT, thread_ref TEXT, indexed_ms INTEGER,
            metadata TEXT, PRIMARY KEY(subject,scope_ref,thread_ref))""")
        conn.execute("""CREATE TABLE IF NOT EXISTS relation_scores(
            subject TEXT, scope_ref TEXT, built_ms INTEGER, rows_json TEXT,
            PRIMARY KEY(subject,scope_ref))""")
        conn.execute("""CREATE TABLE IF NOT EXISTS relation_state(
            subject TEXT, scope_ref TEXT, status TEXT, reason TEXT, updated_ms INTEGER,
            algorithm TEXT, PRIMARY KEY(subject,scope_ref))""")

    def _state(self, subject, scope_ref, status, reason, now_ms):
        self.conn.execute("INSERT OR REPLACE INTO relation_state VALUES(?,?,?,?,?,?)",
                          (subject,scope_ref,status,reason,now_ms,ALGORITHM))

    def _budget_held(self, subject, scope_ref, now_ms):
        row = self.conn.execute("SELECT status,reason,updated_ms FROM relation_state WHERE subject=? AND scope_ref=?",
                                (subject,scope_ref)).fetchone()
        # A worker that started earlier may finish after another job latched
        # HOLD. Its older start time must not erase the newer incomplete set.
        return bool(row and row[0] == "HOLD" and row[1] in BUDGET_REASONS
                    and now_ms < row[2]+TTL_MS)

    def status(self, authorization, *, subject, scope_ref, now_ms):
        try:
            self.service._require_scope(authorization,subject,scope_ref)
            row = self.conn.execute("SELECT status,reason,updated_ms,algorithm FROM relation_state WHERE subject=? AND scope_ref=?",
                                    (subject,scope_ref)).fetchone()
            if row is None or not row[2] <= now_ms < row[2]+TTL_MS:
                return dict(status="UNKNOWN",reason="NO_CURRENT_SCORING_RUN")
            return dict(zip(("status","reason","updated_ms","algorithm"),row))
        except PermissionError:
            return dict(status="UNKNOWN",reason="SOURCE_NOT_AVAILABLE")

    def prune(self, now_ms):
        self.conn.execute("DELETE FROM relation_scores WHERE built_ms>? OR built_ms<=?",
                          (now_ms, now_ms-TTL_MS))
        self.conn.execute("DELETE FROM relation_threads WHERE indexed_ms>? OR indexed_ms<=?",
                          (now_ms, now_ms-TTL_MS))
        self.conn.execute("DELETE FROM relation_state WHERE updated_ms<=? OR (updated_ms>? AND NOT(status='HOLD' AND reason IN (?,?)))",
                          (now_ms-TTL_MS,now_ms,*BUDGET_REASONS))

    def _load(self, authorization, subject, scope_ref, thread_refs, *, owner_lock=None):
        self.service._require_scope(authorization, subject, scope_ref)
        if len(thread_refs) > MAX_THREADS:
            raise ValueError("RELATION_THREAD_BUDGET_EXCEEDED")
        messages, bundles = [], []
        for idx, thread in enumerate(thread_refs):
            if idx > 0 and owner_lock is not None:
                # Yield per-chat io_lock briefly between threads so live Feishu
                # messages and card clicks never stall behind a multi-thread scan.
                owner_lock.__exit__(None, None, None)
                owner_lock.__enter__()
                self.service._require_scope(authorization, subject, scope_ref)
            source = tuple(self.service.reader.load_thread(getattr(authorization, "context", None),
                scope_ref=scope_ref, thread_ref=thread))
            bundle = self.service._build_bundle(source, scope_ref=scope_ref, subject=subject, authorization=authorization)
            self.service._authorize_before_summary(authorization, subject, scope_ref, bundle)
            bundles.append(bundle)
            messages.extend(source)
        if len(messages) > MAX_MESSAGES:
            raise ValueError("RELATION_MESSAGE_BUDGET_EXCEEDED")
        if len({m.message_ref for m in messages}) != len(messages):
            raise ValueError("RELATION_DUPLICATE_SOURCE")
        return tuple(messages), tuple(bundles)

    @staticmethod
    def _metadata(bundle):
        return dict(fingerprint=bundle.source_fingerprint,
            anchors=[_anchor(item) for item in bundle.items])

    def update(self, authorization, *, subject, scope_ref, thread_ref, now_ms, published=None, owner_lock=None):
        self.service._require_scope(authorization, subject, scope_ref)
        self.prune(now_ms)
        # Overflow locators cannot be retained without defeating the bound.
        # Latch incompleteness for the full seven-day index window instead.
        # Ordinary refreshes/edits neither clear nor extend this deadline.
        if self._budget_held(subject,scope_ref,now_ms):
            self.conn.execute("DELETE FROM relation_scores WHERE subject=? AND scope_ref=?",(subject,scope_ref))
            return False
        previous = list(self.conn.execute("SELECT thread_ref FROM relation_threads WHERE subject=? AND scope_ref=? ORDER BY thread_ref",
                                         (subject, scope_ref)))
        threads = sorted({r[0] for r in previous} | {thread_ref})
        use_published = False
        verify = getattr(self.service.reader, 'matches_plain_relation_thread', None)
        try:
            if (len(threads) == 1 and published is not None and callable(verify)
                    and callable(getattr(self.service.reader, 'require_plain_relation_publication', None))
                    and published.bundle.scope_ref == scope_ref
                    and published.bundle.thread_id == thread_ref
                    and len(published.bundle.items) <= MAX_MESSAGES):
                from .observed_source_reader import RegistryObservedEvidenceReader
                from xcsoa_runtime.evidence.l1.five_type_storage import FiveTypeStorage
                reader = self.service.reader
                if (owner_lock is not None and type(reader) is RegistryObservedEvidenceReader
                        and type(reader.source) is FiveTypeStorage and reader.resource_set_proofs
                        and not any(item.resources for item in published.bundle.items)):
                    # This is only a routing decision for immutable scoring inputs.
                    # The complete current L1 + FiveType check still precedes the write.
                    operations = reader.source._thread_operations(authorization.context,
                        scope_ref=scope_ref, thread_ref=thread_ref)
                    latest_events = {(op["message_id"], op["event_id"], op["auth_hash"]) for op in operations}
                    previous_events = set()
                    for item in published.bundle.items:
                        origin = json.loads(item.identity_observation_json)["origin"]
                        previous_events.add((item.message_ref, origin["event_id"], origin["authenticated_payload_hash"]))
                    use_published = latest_events == previous_events
                    if not use_published:
                        raise RuntimeError("PREPROCESS_SOURCE_SET_MOVED")
                else:
                    use_published = verify(getattr(authorization, 'context', None), published.bundle)
            if use_published:
                bundles = (published.bundle,)
                messages = published.bundle.scoring_messages()
            else:
                messages, bundles = self._load(authorization, subject, scope_ref, threads, owner_lock=owner_lock)
        except ValueError as exc:
            if str(exc) not in BUDGET_REASONS:
                raise
            # Scoring is optional derived work. A complete ranking is no
            # longer possible; remove its previous output, record the hold,
            # and let the already-authorized summary job finish normally.
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                self.conn.execute("DELETE FROM relation_scores WHERE subject=? AND scope_ref=?",(subject,scope_ref))
                if not self._budget_held(subject,scope_ref,now_ms):
                    self._state(subject,scope_ref,"HOLD",str(exc),now_ms)
                self.conn.execute("COMMIT")
            except BaseException:
                self.conn.execute("ROLLBACK")
                raise
            return False
        if owner_lock is not None:
            # Scoring consumes immutable message copies. The exact source and
            # index membership are checked again below on reacquiring the owner.
            owner_lock.__exit__(None, None, None)
            try:
                rows = score_relations(messages, scope_ref=scope_ref)
            finally:
                owner_lock.__enter__()
            indexed = self.conn.execute("SELECT thread_ref FROM relation_threads WHERE subject=? AND scope_ref=?",
                                        (subject, scope_ref))
            if {row[0] for row in indexed} | {thread_ref} != set(threads):
                raise RuntimeError("RELATION_THREAD_SET_CHANGED")
        else:
            rows = score_relations(messages, scope_ref=scope_ref)
        anchors = tuple(dict(m.anchor()) for m in messages)
        with open_publication_fence(authorization, subject, scope_ref,
                tuple(m.message_ref for m in messages), anchors):
            if use_published:
                bundle = published.bundle
                from .observed_source_reader import RegistryObservedEvidenceReader
                reader = self.service.reader
                reader.require_plain_relation_publication(authorization.context, bundle,
                    **({"authorization": authorization} if type(reader) is RegistryObservedEvidenceReader else {}))
                cache = self.service.layout.cache_for(scope_ref)
                cache.require_projection_prescore(bundle=bundle, md_sha256=published.cache_result.md_sha256,
                    subject=subject, authorization=authorization, require_relation_assessment=True)
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                # A different job may have observed overflow while this job
                # was re-reading sources. Serialize against that durable HOLD.
                if self._budget_held(subject,scope_ref,now_ms):
                    self.conn.execute("COMMIT")
                    return False
                for thread, bundle in zip(threads, bundles):
                    old = self.conn.execute("SELECT indexed_ms FROM relation_threads WHERE subject=? AND scope_ref=? AND thread_ref=?",
                                            (subject,scope_ref,thread)).fetchone()
                    stamp = now_ms if thread == thread_ref or old is None else old[0]
                    self.conn.execute("INSERT OR REPLACE INTO relation_threads VALUES(?,?,?,?,?)",
                        (subject,scope_ref,thread,stamp,_json(self._metadata(bundle))))
                self.conn.execute("INSERT OR REPLACE INTO relation_scores VALUES(?,?,?,?)",
                                  (subject,scope_ref,now_ms,_json(rows)))
                self._state(subject,scope_ref,"CURRENT","EXPERIMENTAL_CANDIDATES_ONLY",now_ms)
                self.conn.execute("COMMIT")
            except BaseException:
                self.conn.execute("ROLLBACK")
                raise
        return True

    def read(self, authorization, *, subject, scope_ref, now_ms):
        # Never expose names, scores, IDs or candidate counts before the gate.
        try:
            self.service._require_scope(authorization, subject, scope_ref)
            self.prune(now_ms)
            if self._budget_held(subject,scope_ref,now_ms):
                return ()
            stored = self.conn.execute("SELECT built_ms,rows_json FROM relation_scores WHERE subject=? AND scope_ref=?",
                                       (subject,scope_ref)).fetchone()
            if stored is None:
                return ()
            indexed = list(self.conn.execute("SELECT thread_ref,metadata FROM relation_threads WHERE subject=? AND scope_ref=? ORDER BY thread_ref",
                                             (subject,scope_ref)))
            if not indexed:
                return ()
            messages,bundles = self._load(authorization,subject,scope_ref,[r[0] for r in indexed])
            if any(_json(self._metadata(b)) != r[1] for r,b in zip(indexed,bundles)):
                return ()
            rows = score_relations(messages,scope_ref=scope_ref)
            if _json(rows) != stored[1]:
                return ()
            relations = tuple(RelationCandidate(**dict(row["candidate"],
                evidence_refs=tuple(row["candidate"]["evidence_refs"]))) for row in rows)
            if len(filter_authorized_relations(relations,authorization,subject)) != len(rows):
                return ()
            anchors = tuple(dict(m.anchor()) for m in messages)
            with open_publication_fence(authorization,subject,scope_ref,
                    tuple(m.message_ref for m in messages),anchors):
                for bundle in bundles:
                    self.service._require_identity_observations(authorization,bundle)
                if self._budget_held(subject,scope_ref,now_ms):
                    return ()
                return tuple(dict(row, built_at_ms=stored[0], expires_at_ms=stored[0]+TTL_MS,
                    authority="DERIVED_NOT_SOURCE_OF_TRUTH") for row in rows)
        except (PermissionError, ValueError):
            return ()

    def invalidate_source(self, scope_ref, message_ref):
        for subject,thread,metadata in self.conn.execute(
                "SELECT subject,thread_ref,metadata FROM relation_threads WHERE scope_ref=?",(scope_ref,)).fetchall():
            if any(a["message_ref"] == message_ref for a in json.loads(metadata)["anchors"]):
                self.conn.execute("DELETE FROM relation_threads WHERE subject=? AND scope_ref=? AND thread_ref=?",
                                  (subject,scope_ref,thread))
        # Other scores may have used this source as a competitor for best/tie.
        self.conn.execute("DELETE FROM relation_scores WHERE scope_ref=?",(scope_ref,))
        self.conn.execute("DELETE FROM relation_state WHERE scope_ref=? AND NOT(status='HOLD' AND reason IN (?,?))",
                          (scope_ref,*BUDGET_REASONS))

    def invalidate_scope(self, scope_ref):
        self.conn.execute("DELETE FROM relation_scores WHERE scope_ref=?",(scope_ref,))
        self.conn.execute("DELETE FROM relation_threads WHERE scope_ref=?",(scope_ref,))
        self.conn.execute("DELETE FROM relation_state WHERE scope_ref=? AND NOT(status='HOLD' AND reason IN (?,?))",
                          (scope_ref,*BUDGET_REASONS))
