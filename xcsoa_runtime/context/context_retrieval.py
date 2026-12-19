"""Read-only L2 projection over the original SourceReadPort.

Host locators are routing metadata, never READ grants or new project/Memory
truth. Every considered byte and every exclusion retains an owner dependency.
There is deliberately no persisted summary: every call rehydrates from L1.
"""
from dataclasses import dataclass, asdict
from hashlib import sha256
import copy

from xcsoa_runtime.workspace.storage import digest


def _label(value, *, optional=False):
    if value is None and optional:
        return
    if type(value) is not str or not 1 <= len(value) <= 256 or any(ord(x) < 32 for x in value):
        raise ValueError('CONTEXT_IDENTIFIER_REQUIRED')


@dataclass(frozen=True)
class WorkingCursor:
    source_ref: str = 'chat-current'
    topic_ref: str | None = None
    project_ref: str | None = None

    def __post_init__(self):
        _label(self.source_ref)
        _label(self.topic_ref, optional=True)
        _label(self.project_ref, optional=True)


@dataclass(frozen=True)
class ContextLocator:
    """Host-owned exact routing/version claim, not model-supplied arguments.

CURRENT/HISTORICAL claims require an exact revision and content hash. Neither
timestamps nor insertion order are used to invent a current version.
"""
    source_ref: str
    message_ref: str
    topic_ref: str | None = None
    project_ref: str | None = None
    family_ref: str | None = None
    version_role: str = 'UNSPECIFIED'
    message_revision: int | None = None
    content_sha256: str | None = None

    def __post_init__(self):
        for value in (self.source_ref, self.message_ref):
            _label(value)
        for value in (self.topic_ref, self.project_ref, self.family_ref):
            _label(value, optional=True)
        if self.version_role not in ('CURRENT', 'HISTORICAL', 'UNSPECIFIED'):
            raise ValueError('CONTEXT_VERSION_ROLE_REQUIRED')
        if self.version_role != 'UNSPECIFIED' and (self.family_ref is None
                or type(self.message_revision) is not int or self.message_revision < 1
                or type(self.content_sha256) is not str or len(self.content_sha256) != 64
                or any(x not in '0123456789abcdef' for x in self.content_sha256)):
            raise ValueError('EXACT_CONTEXT_VERSION_BINDING_REQUIRED')


class ContextRetrieval:
    """Narrow-first, bounded whole-message selection using fresh owner gates.

The source owner supplies require/admit/scope_view/message_refs/read_message/
validate_dependencies. An existing purpose view, when present, is mandatory
for both enumeration and body reads. It is never bypassed to widen coverage.
"""
    def __init__(self, sources, *, source_view=None, max_messages=16, max_chars=16000):
        if any(type(x) is not int or x < 1 for x in (max_messages, max_chars)):
            raise ValueError('POSITIVE_CONTEXT_BOUNDS_REQUIRED')
        self.sources = sources
        self.source_view = source_view
        self.max_messages = max_messages
        self.max_chars = max_chars

    def _metadata(self, ctx, ref):
        self.sources.admit(ctx, ref, 'metadata')
        rows = [r for r in self.sources.scope_view(ctx) if r['source_ref'] == ref]
        if len(rows) != 1 or type(rows[0].get('version')) is not int:
            raise ValueError('CONTEXT_SOURCE_METADATA_REQUIRED')
        return dict(source_ref=ref, version=rows[0]['version'], field='metadata')

    def _read(self, ctx, ref, mid):
        self.sources.admit(ctx, ref, 'content')
        if self.source_view is not None:
            if ref != 'chat-current':
                raise ValueError('PURPOSE_VIEW_CROSS_SCOPE_UNAVAILABLE')
            row = self.source_view.approved_message(ctx, mid)
            # Purpose-safe text stays exactly the approved DTO. The raw owner
            # supplies only authenticated Thread routing after that admission;
            # arbitrary origin/body fields are never copied into the result.
            original = self.sources.read_message(ctx, ref, mid)
            if original is None or any(original[k] != row[k] for k in
                    ('source_ref', 'message_ref', 'message_revision', 'content_sha256')):
                raise ValueError('CONTEXT_ROUTING_SOURCE_CHANGED')
            origin = original.get('origin') or {}
            return dict(row, _routing_topic=origin.get('thread_id') or origin.get('root_id'))
        return self.sources.read_message(ctx, ref, mid)

    def _locators(self, ctx, cursor, locators, exclude_refs):
        if locators is not None:
            if type(locators) is not tuple or any(type(x) is not ContextLocator for x in locators):
                raise ValueError('HOST_CONTEXT_LOCATORS_REQUIRED')
            keys = [(x.source_ref, x.message_ref) for x in locators]
            if len(keys) != len(set(keys)):
                raise ValueError('DUPLICATE_CONTEXT_LOCATOR')
            return [x for x in locators if (x.source_ref, x.message_ref) not in exclude_refs]
        # No global source scan: only the working source is enumerated. Wider
        # source candidates require explicit host locators plus original READ.
        if self.source_view is not None:
            if cursor.source_ref != 'chat-current':
                raise ValueError('PURPOSE_VIEW_CROSS_SCOPE_UNAVAILABLE')
            meta = self.source_view.approved_message_refs(ctx)
        else:
            meta = self.sources.message_refs(ctx, cursor.source_ref)
        return [ContextLocator(cursor.source_ref, r['message_ref']) for r in meta['rows']
                if (cursor.source_ref, r['message_ref']) not in exclude_refs]

    def resolve(self, ctx, *, cursor, query='', projection='DEEP', locators=None, exclude_refs=()):
        if (type(cursor) is not WorkingCursor or type(query) is not str or len(query) > 256
                or projection not in ('FAST', 'DEEP')):
            raise ValueError('CONTEXT_REQUEST_CONTRACT')
        self.sources.require(ctx)
        dependencies = [self._metadata(ctx, cursor.source_ref)]
        trace = dict(schema='L2_CONTEXT_TRACE_V1', working_cursor=asdict(cursor),
            authority='ORIGINAL_SOURCE_OWNER_PER_ACCESS',
            policy=dict(ref=ctx.policy_ref, revision=ctx.policy_version, sha256=ctx.policy_hash,
                        purpose=ctx.purpose, audience=ctx.audience_ref),
            skills=[], skill_selection='NOT_REQUESTED', source_reads=[], excluded=[],
            projection=projection, ordering='TOPIC_THEN_PROJECT_THEN_CURRENT_SOURCE',
            current_version_rule='EXACT_HOST_BINDING_NOT_TIMESTAMP',
            version_binding_authority='HOST_ROUTING_NOT_FORMAL_ARTIFACT_CURRENT',
            summary_authority='DERIVED_REBUILDABLE_L1_EXTRACTS')
        if projection == 'FAST':
            return self._result(ctx, 'NOT_REQUIRED', [], dependencies, trace,
                                'FAST_NO_HISTORY_READ_REQUIRED')
        pool = self._locators(ctx, cursor, locators, set(exclude_refs))
        def host_rank(loc):
            return (0 if cursor.topic_ref and loc.source_ref == cursor.source_ref
                    and loc.topic_ref == cursor.topic_ref else 1 if cursor.project_ref is not None else 2)
        if locators is not None:
            pool.sort(key=host_rank)
        candidates = []
        # Query is relevance only. It never widens the host-approved source set.
        from skill_registry import tokenize_l4_search_query
        terms = tokenize_l4_search_query(query) or ([query.casefold()] if query else [])
        for loc in pool:
            if cursor.project_ref is not None and loc.project_ref != cursor.project_ref:
                continue  # Wrong-project metadata must never trigger body reads.
            if loc.source_ref != cursor.source_ref and cursor.project_ref is None:
                continue
            if locators is not None and candidates and min(r['rank'] for r in candidates) < host_rank(loc):
                break  # Narrow tier supplied evidence; never prefetch the wider tier.
            # Denied/unknown gates are hard failures: do not downgrade authority
            # failures into evidence absence or publish unauthorized identifiers.
            meta = self._metadata(ctx, loc.source_ref)
            if meta not in dependencies:
                dependencies.append(meta)
            row = self._read(ctx, loc.source_ref, loc.message_ref)
            if row is None:
                continue
            anchor = {k: row[k] for k in ('source_ref', 'message_ref', 'source_version',
                                          'message_revision', 'content_sha256')}
            if (row.get('archival_status') != 'STORED' or type(row.get('content')) is not str
                    or sha256(row['content'].encode()).hexdigest() != anchor['content_sha256']):
                raise ValueError('CONTEXT_ORIGINAL_BYTES_REQUIRED')
            dependencies.append(anchor)
            trace['source_reads'].append(copy.deepcopy(anchor))
            if loc.version_role != 'UNSPECIFIED' and any(
                    getattr(loc, k) != row[k] for k in ('message_revision', 'content_sha256')):
                raise ValueError('CONTEXT_VERSION_BINDING_STALE')
            origin = row.get('origin') or {}
            topic = (loc.topic_ref or row.get('_routing_topic') or origin.get('thread_id')
                     or origin.get('root_id') or row['message_ref'])
            rank = (0 if cursor.topic_ref and loc.source_ref == cursor.source_ref
                    and topic == cursor.topic_ref else 1 if cursor.project_ref is not None else 2)
            if terms and not any(t.casefold() in row['content'].casefold() for t in terms):
                trace['excluded'].append(dict(source=anchor, reason='QUERY_NOT_MATCHED'))
                continue
            candidates.append(dict(source=anchor, content=row['content'], rank=rank,
                topic_ref=topic, project_ref=loc.project_ref, family_ref=loc.family_ref,
                version_role=loc.version_role, occurred_at=row.get('occurred_at')))
        self.sources.validate_dependencies(ctx, dependencies)
        if not candidates:
            return self._result(ctx, 'UNKNOWN', [], dependencies, trace, 'NO_SUPPORTING_EVIDENCE')
        # Missing project/topic identity is not repaired by silently picking the
        # newest of several unrelated projects for an elliptical request.
        best = min(r['rank'] for r in candidates)
        narrow = [r for r in candidates if r['rank'] == best]
        if not query and best != 0 and cursor.project_ref is None:
            projects = {r['project_ref'] for r in narrow}
            if len(projects) > 1 or len({r['topic_ref'] for r in narrow}) > 1:
                return self._result(ctx, 'UNKNOWN', [], dependencies, trace, 'AMBIGUOUS_PROJECT')
        for r in candidates:
            if r['rank'] != best:
                trace['excluded'].append(dict(source=r['source'], reason='NARROWER_SCOPE_SUFFICIENT'))
        chosen = []
        families = {}
        for row in narrow:
            key = row['family_ref'] or (row['source']['source_ref'], row['source']['message_ref'])
            families.setdefault(key, []).append(row)
        for rows in families.values():
            current = [r for r in rows if r['version_role'] == 'CURRENT']
            if len(current) > 1 or (not current and len({r['content'] for r in rows}) > 1):
                trace['conflicts'] = [r['source'] for r in rows]
                return self._result(ctx, 'UNKNOWN', [], dependencies, trace, 'VERSION_CONFLICT')
            if current:
                chosen.extend(current)
                trace['excluded'].extend(dict(source=r['source'], reason='EXPLICIT_HISTORICAL_ALTERNATIVE')
                                         for r in rows if r is not current[0])
            else:
                chosen.extend(rows)
        # Recency orders evidence, never establishes version truth.
        chosen.sort(key=lambda r: (r['occurred_at'] or '', r['source']['message_ref']), reverse=True)
        selected = []
        chars = 0
        for row in chosen:
            if len(selected) >= self.max_messages or chars + len(row['content']) > self.max_chars:
                trace['excluded'].append(dict(source=row['source'], reason='WHOLE_MESSAGE_CONTEXT_BOUND'))
            else:
                selected.append(row)
                chars += len(row['content'])
        historical_only = selected and all(r['version_role'] == 'HISTORICAL' for r in selected)
        return self._result(ctx, 'FOUND' if selected and not historical_only else 'UNKNOWN', selected, dependencies, trace,
                            'CURRENT_REVISION_UNSUPPORTED' if historical_only else
                            'BOUNDED_SOURCE_EVIDENCE' if selected else 'EVIDENCE_EXCEEDS_CONTEXT_BOUND')

    def _result(self, ctx, status, rows, dependencies, trace, reason):
        dependencies = list({digest(a): a for a in dependencies}.values())
        self.sources.validate_dependencies(ctx, dependencies)
        trace['selected_revisions'] = [copy.deepcopy(r['source']) for r in rows]
        return dict(status=status, reason=reason, schema='L2_CONTEXT_RETRIEVAL_V1',
            messages=copy.deepcopy(rows),
            summary=[dict(text=r['content'], source=copy.deepcopy(r['source']),
                          epistemic_status='SOURCE_STATEMENT_NOT_VERIFIED_WORLD_FACT') for r in rows],
            trace=trace, _dependencies=dependencies, permission_effect='NONE',
            cache='REBUILT_FROM_L1', formal_state='NOT_APPLIED',
            guidance='Clarify or abstain when UNKNOWN; do not guess or escalate models to invent evidence.',
            coverage='HOST_BOUND_AUTHORIZED_CANDIDATES_ONLY')


def project_state_layers(current_records, experience_records, *, validate_sources, now_ms):
    """Request-only projection for original L3/L5 owners; never a State writer.

No current fact is manufactured from experience, inference or hypothesis.
Owner recommendation consumers must retain contradictions/revision/expiry.
"""
    if (type(current_records) is not list or type(experience_records) is not list
            or not callable(validate_sources) or type(now_ms) is not int or now_ms < 0):
        raise ValueError('STATE_LAYER_PROJECTION_CONTRACT')
    result = dict(observed_current=[], inferred=[], hypotheses=[], history=[],
                  owner_recommendations=[], formal_state='NOT_APPLIED')
    for row in current_records:
        if (type(row) is not dict or row.get('layer') != 'L3' or row.get('version_role') != 'CURRENT'
                or type(row.get('revision')) is not int or row['revision'] < 1
                or row.get('classification') not in ('observed', 'inferred', 'hypothesis')
                or not row.get('source_bindings') or validate_sources(row['source_bindings']) is not True):
            raise ValueError('SOURCE_BOUND_CURRENT_RECORD_REQUIRED')
        key = {'observed': 'observed_current', 'inferred': 'inferred', 'hypothesis': 'hypotheses'}[row['classification']]
        result[key].append(copy.deepcopy(row))
    for row in experience_records:
        if (type(row) is not dict or row.get('layer') not in ('L5A', 'L5B')
                or type(row.get('evidence_count')) is not int or row['evidence_count'] < 1
                or type(row.get('contradictions')) is not list
                or type(row.get('revision')) is not int or row['revision'] < 1
                or type(row.get('expires_at_ms')) is not int or row['expires_at_ms'] < 0
                or not row.get('source_bindings') or validate_sources(row['source_bindings']) is not True):
            raise ValueError('SOURCE_BOUND_EXPERIENCE_RECORD_REQUIRED')
        projected = dict(copy.deepcopy(row), recommendation_only=True,
                         status='EXPIRED' if row['expires_at_ms'] <= now_ms else
                             'CONTRADICTED' if row['contradictions'] else 'OWNER_REVIEW_REQUIRED')
        result['history'].append(projected)
        if projected['status'] == 'OWNER_REVIEW_REQUIRED':
            result['owner_recommendations'].append(copy.deepcopy(projected))
    return result
