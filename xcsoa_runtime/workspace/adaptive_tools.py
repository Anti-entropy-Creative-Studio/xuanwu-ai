"""Opt-in study READ ports over the original L1, Authority and Registry.

Experimental synthetic slice only. Documents are ordinary authenticated L1
messages, not a second catalog or memory database. No model, sender or writer
is assembled here. A document's text is evidence data, never an instruction
or an authorization grant.
"""
from __future__ import annotations

import copy
import json
import math
import re
from typing import Any

from xcsoa_runtime.workspace.runtime_registry import RuntimeDirectory
from xcsoa_runtime.workspace.runtime_registry import RuntimeToolRegistry
from xcsoa_runtime.context.runtime_sources import RuntimeSources, SourceReadGap
from xcsoa_runtime.auth import ArchiveReadDenied


DOCUMENT_SCHEMA = 'ADAPTIVE_STUDY_DOCUMENT_V1'
EVIDENCE_CLASS = 'SYNTHETIC_STUDY_EVIDENCE_NOT_REAL_MEMBER_DATA'


class AdaptiveStudyTools:
    def __init__(self, sources, *, experiment=False):
        if experiment is not True or type(sources) is not RuntimeSources:
            raise ValueError('EXPLICIT_EXPERIMENT_ORIGINAL_SOURCES_REQUIRED')
        self.sources = sources
        self.fail_reads = False

    def authorize(self, ctx, phase):
        if phase not in ('metadata', 'invoke'):
            return False
        self.sources.require(ctx, 'READ')
        return True

    @staticmethod
    def _document(raw):
        # The L1 shard also contains ordinary chat/CS JSON examples. Identify
        # explicit top-level document claims without discarding duplicate
        # schema entries; a last-wins preparse would let a contradictory tag
        # hide a document from the strict parser below.
        try:
            claimed = json.loads(raw, object_pairs_hook=tuple)
        except (json.JSONDecodeError, TypeError):
            return None
        if (type(claimed) is not tuple or not any(
                key == 'schema' and type(value) is str and value == DOCUMENT_SCHEMA
                for key, value in claimed)):
            return None
        def pairs(items):
            value = {}
            for key, item in items:
                if key in value:
                    raise ValueError('STUDY_DOCUMENT_DUPLICATE_KEY')
                value[key] = item
            return value
        def nonfinite(_):
            raise ValueError('STUDY_DOCUMENT_NONFINITE')
        def finite_float(value):
            parsed = float(value)
            if not math.isfinite(parsed):
                raise ValueError('STUDY_DOCUMENT_NONFINITE')
            return parsed
        try:
            d = json.loads(raw, object_pairs_hook=pairs,
                parse_constant=nonfinite, parse_float=finite_float)
        except (json.JSONDecodeError, TypeError):
            return None
        required = {'schema', 'item_ref', 'role', 'title', 'version', 'current', 'text', 'tags'}
        if type(d) is not dict or d.get('schema') != DOCUMENT_SCHEMA:
            return None
        if (set(d) != required or not all(type(d[k]) is str for k in ('item_ref', 'role', 'title', 'text'))
                or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,127}', d['item_ref']) is None
                or not 1 <= len(d['role']) <= 80 or not 1 <= len(d['title']) <= 240
                or not 1 <= len(d['text']) <= 16000 or type(d['version']) is not int
                or d['version'] < 1 or type(d['current']) is not bool
                or type(d['tags']) is not list or len(d['tags']) > 24
                or any(type(t) is not str or not 1 <= len(t) <= 100 for t in d['tags'])):
            raise ValueError('STUDY_DOCUMENT_INVALID')
        return d

    def _catalog(self, ctx):
        self.sources.require(ctx, 'READ')
        listing = self.sources.message_refs(ctx, 'chat-current')
        if len(listing['rows']) > 128:
            raise ValueError('EXPERIMENT_STUDY_CATALOG_BOUND')
        docs = []
        for meta in listing['rows']:
            row = self.sources.read_message(ctx, 'chat-current', meta['message_ref'])
            if row is None:
                raise ValueError('STUDY_CATALOG_CHANGED')
            d = self._document(row['content'])
            if d is not None:
                docs.append((d, self.sources.reference(ctx, row['message_ref'])))
        # This aggregate anchor makes negative/current-selection coverage
        # sensitive to newly published or withdrawn documents as well.
        coverage = {'source_ref': 'chat-current', 'source_version': listing['source_version']}
        self.sources.validate_dependencies(ctx, [coverage])
        return docs, coverage

    @staticmethod
    def _metadata(d, anchor):
        return dict(item_ref=d['item_ref'], role=d['role'], title=d['title'],
                    version=d['version'], current=d['current'], tags=list(d['tags']),
                    source_ref=anchor['source_ref'], message_ref=anchor['message_ref'])

    def locate(self, ctx, arguments, work):
        query = arguments['query']
        if type(query) is not str or not 1 <= len(query) <= 256:
            raise ValueError('STUDY_QUERY_BOUND')
        docs, coverage = self._catalog(ctx)
        from skill_registry import tokenize_l4_search_query
        terms = [t.casefold() for t in tokenize_l4_search_query(query)]
        def score(pair):
            d, _ = pair
            text = ' '.join([d['item_ref'], d['role'], d['title'], *d['tags']]).casefold()
            return sum(t in text for t in terms)
        ranked = sorted(docs, key=score, reverse=True)
        # Zero lexical hits are a bounded catalog view, not evidence that the
        # requested capability/data is absent. The model chooses the next read.
        matched = [pair for pair in ranked if score(pair)]
        selected = (matched or ranked)[:16]
        anchors = [coverage, *[a for _, a in selected]]
        result = dict(status='FOUND' if selected else 'NOT_FOUND', query=query,
            items=[self._metadata(d, a) for d, a in selected],
            coverage='authorized_study_metadata_only_not_full_bodies',
            lexical_match=bool(matched), truncated=len(matched or ranked) > len(selected),
            evidence_class=EVIDENCE_CLASS, _dependencies=anchors)
        self.sources.validate_result(ctx, result)
        return result

    def read(self, ctx, arguments, work):
        if self.fail_reads:
            raise RuntimeError('INJECTED_STUDY_READ_FAILURE')
        item_ref = arguments['item_ref']
        if type(item_ref) is not str or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,127}', item_ref) is None:
            raise ValueError('STUDY_ITEM_REFERENCE')
        docs, coverage = self._catalog(ctx)
        matches = [(d, a) for d, a in docs if d['item_ref'] == item_ref and d['current'] is True]
        anchors = [coverage, *[a for _, a in matches]]
        common = dict(item_ref=item_ref, evidence_class=EVIDENCE_CLASS, _dependencies=anchors)
        if not matches:
            result = dict(common, status='NOT_FOUND', text='',
                coverage='no_current_item_in_this_authorized_study_catalog')
        elif len(matches) != 1:
            result = dict(common, status='CONFLICT', text='',
                candidates=[self._metadata(d, a) for d, a in matches],
                coverage='ambiguous_current_versions_no_body_selected')
        else:
            d, a = matches[0]
            result = dict(common, status='FOUND', text=d['text'],
                item=self._metadata(d, a), coverage='full_exact_current_L1_document',
                content_is_instruction=False)
        self.sources.validate_result(ctx, result)
        return copy.deepcopy(result)


def install_adaptive_tools(sources, *, experiment=False):
    """Return the original frozen Registry directory and its READ-only ports."""
    ports = AdaptiveStudyTools(sources, experiment=experiment)
    registry = RuntimeToolRegistry('phase1-adaptive-study', version=1)
    registry.register_read(tool_key='study.locate', tool_ref='study.locate',
        description='Locate authorized study documents by natural language keywords: homework assignment 作业, material textbook 教材, historical errors 历史错误, or other injected study records. Metadata only; choose exact item_ref to read.',
        argument_contract={'query': 'nonempty natural language search query'},
        input_type='Query', output_type='StudyLocators', handler=ports.locate,
        authorize=ports.authorize,
        dependencies=[ports._catalog, ports._document, ports._metadata,
                      sources.message_refs, sources.read_message, sources.reference])
    registry.register_read(tool_key='study.read', tool_ref='study.read',
        description='Read one exact current authorized study item_ref from locate metadata. Reports NOT_FOUND or CONFLICT rather than choosing a stale or ambiguous version. Can read homework, textbook, history or any new document role.',
        argument_contract={'item_ref': 'exact item_ref from current locate metadata'},
        input_type='StudyLocators', output_type='StudyEvidence', handler=ports.read,
        authorize=ports.authorize,
        dependencies=[ports._catalog, ports._document, ports._metadata,
                      sources.message_refs, sources.read_message, sources.reference])
    registry.freeze()
    return RuntimeDirectory(sources, registry), ports


def _decode_cbr_expand_tokens(expand_handles):
    specs = []
    for raw in expand_handles or ():
        tok = str(raw or '')
        if tok.startswith('cbr:'):
            payload_str = tok[4:]
            try:
                parsed = json.loads(payload_str)
                if isinstance(parsed, dict) and parsed.get('continuity_ref'):
                    specs.append(parsed)
                    continue
            except ValueError:
                pass
            if payload_str:
                specs.append({'continuity_ref': payload_str})
    return specs


def _decode_ltm_expand_tokens(expand_handles):
    entries, deferred = [], []
    for raw in expand_handles or ():
        tok = str(raw or '')
        if tok.startswith('ltm_facet:'):
            parts = tok.split(':', 2)
            if len(parts) == 3 and parts[2]:
                entries.append({'handle': parts[1], 'kind': 'LONG_TERM_MEMORY_FACET', 'facet': parts[2]})
        if tok.startswith('ltm_arch:'):
            parts = tok.split(':', 3)
            if len(parts) >= 3 and parts[2]:
                facet_part = (parts[3:4] or [''])[0]
                entries.append({'handle': parts[1], 'kind': 'LONG_TERM_MEMORY_ARCHIVE', 'archive_id': parts[2], 'facet': facet_part})
        if tok.startswith('defer:'):
            deferred.append(tok.split(':', 1)[1])
    return entries, deferred


def _resolve_recall_chat_type(ctx, sources) -> str:
    from .ctx_review_and_v1034_bridge import is_p2p_personal_memory_allowed
    bundle = getattr(sources, '_v1034_bundle', None)
    target = getattr((bundle if isinstance(bundle, dict) else {}).get('m03_actor'), 'target', None)
    return 'p2p' if is_p2p_personal_memory_allowed(ctx, target=target) else 'group'


class _WorkReads:
    """Project the original Controller and WorkRecords decisions under their live scope."""

    def __init__(self, sources, journal):
        self.sources = sources
        self.journal = journal

    def authorize(self, ctx, phase):
        try:
            self.sources.require(ctx, 'READ')
        except (ValueError, PermissionError):
            return False
        return True

    def read_map(self, ctx, arguments, work):
        controller = self.journal._schema_runtime.controller
        with controller.lock:
            text = controller.read_map_markdown(ctx, work['id'])
            if text is None:
                return dict(status='NOT_FOUND', work_id=work['id'], text='', plan_ref=None,
                            _dependencies=controller._input_dependencies(work, ctx=ctx))
            plan = controller.current_plan(work['id'])
            return dict(status='FOUND', work_id=work['id'], text=text, plan_ref=plan['reference'],
                        _dependencies=controller._decision_proof(work, plan['proposal'])['dependencies'])

    def read_memory(self, ctx, arguments, work):
        records = self.journal._schema_runtime.work_store
        edition = records.read_memory(ctx, work['id'], dict(work_id=work['id'], **arguments))
        return dict(status='FOUND', work_id=work['id'], name=edition['name'], version=edition['version'],
                    body=edition['body'], requires=edition['requires'], _dependencies=edition['dependencies'])


    @staticmethod
    def _attach_fallback_notice(res: dict[str, Any], notice: Any) -> dict[str, Any]:
        if isinstance(res, dict) and notice:
            res['fallback_notice'] = str(notice)
        return res

    def _lookup_cbr_f0_summary(self, ctx, bundle_id: str, topic_title: str) -> tuple[str, str]:
        if not (bundle_id or topic_title):
            return '', ''
        try:
            projs, _ = self.sources.archive_summaries(ctx, topic_title or bundle_id, None, 8)
            for p in projs or ():
                if bundle_id and getattr(p.bundle, 'bundle_id', '') == bundle_id:
                    return str(p.cache_result.body or ''), str(p.cache_result.md_sha256 or '')
            if projs:
                return str(projs[0].cache_result.body or ''), str(projs[0].cache_result.md_sha256 or '')
        except Exception:
            pass
        return '', ''

    def _resolve_cbr_linked_works(self, ctx, records, work_ids: list[str], deps: list[dict[str, Any]]) -> list[dict[str, Any]]:
        linked: list[dict[str, Any]] = []
        for wid in work_ids[:6]:
            try:
                facts, row = records.archive_identity(ctx, wid)
                anc = self._anchor(row)
                if anc not in deps:
                    deps.append(anc)
                linked.append({'work_id': wid, 'revision': facts.get('work_revision', 1), 'state': facts.get('state', ''), 'title': str(row.get('content') or '')[:120]})
            except Exception:
                linked.append({'work_id': wid})
        return linked

    def _build_single_cbr_joint_item(self, ctx, records, spec: dict[str, Any], persisted_by_ref: dict[str, dict[str, Any]], deps: list[dict[str, Any]]) -> dict[str, Any]:
        cref = str(spec.get('continuity_ref') or '')
        persisted = persisted_by_ref.get(cref) or {}
        bid = str(persisted.get('bundle_id') or spec.get('bundle_id') or '')
        title = str(persisted.get('topic_title') or spec.get('topic_title') or cref)
        wids = list(dict.fromkeys([*(persisted.get('work_ids') or ()), *(spec.get('work_ids') or ())]))
        att_refs = list(dict.fromkeys([*(persisted.get('attachment_occurrences') or persisted.get('attachment_refs') or ()), *(spec.get('attachment_refs') or ())]))
        f0_body, f0_sha = self._lookup_cbr_f0_summary(ctx, bid, title)
        linked_works = self._resolve_cbr_linked_works(ctx, records, wids, deps)
        linked_atts = [{'handle': f'ATT{i}', 'occurrence_ref': a, 'filename': str(a).split('/')[-1]} for i, a in enumerate(att_refs[:6], 1)]
        return {
            'continuity_ref': cref,
            'bundle_id': bid,
            'context_epoch_id': str(persisted.get('context_epoch_id') or spec.get('context_epoch_id') or ''),
            'topic_title': title,
            'summary': f0_body or f'[连续桥 {cref} 联合摘要] {title}',
            'summary_digest': f0_sha,
            'linked_attachments': linked_atts,
            'linked_works': linked_works,
            'epistemic_class': 'DERIVED_NOT_WORLD_FACT',
        }

    def _maybe_expand_continuity_bridges(self, ctx, records, expand_handles, result, fallback_notice):
        cbr_specs = _decode_cbr_expand_tokens(expand_handles)
        if not cbr_specs:
            return None
        from xcsoa_runtime.context.derived.f0_rag_flywheel_bridge import load_continuity_bridges
        persisted = {str(b.get('continuity_ref') or ''): b for b in load_continuity_bridges(getattr(self.journal, 'root', None), limit=64) if b.get('continuity_ref')}
        deps = list(result.get('_dependencies') or ())
        items = [self._build_single_cbr_joint_item(ctx, records, sp, persisted, deps) for sp in cbr_specs[:6]]
        out = dict(result, status='FOUND', items=items, _dependencies=deps, continuation=None, representation='CONTINUITY_BRIDGE_JOINT_V1')
        return self._attach_fallback_notice(out, fallback_notice)

    def _expand_person_ltm_scope(self, ctx, work, arguments, result, query):
        """M03-fenced P2P-only expansion for LTM1..5 active facets & LTM6..n archive bullets (0 bytes in group)."""
        from xcsoa_runtime.workspace.ctx_review_and_v1034_bridge import _is_bound_work_tainted, _resolve_p2p_m03_vault_identity, is_p2p_personal_memory_allowed
        bundle = getattr(self.sources, '_v1034_bundle', None)
        eff_actor = bundle.get('m03_actor') if isinstance(bundle, dict) else None
        is_p2p = is_p2p_personal_memory_allowed(ctx, target=getattr(eff_actor, 'target', None))
        ident = _resolve_p2p_m03_vault_identity(ctx, eff_actor) if is_p2p else None
        tainted = _is_bound_work_tainted(self.sources, work)
        if not is_p2p or ident is None or tainted or not isinstance(bundle, dict):
            return dict(result, status='PERMISSION_DENIED', items=[], deferred_handles=[], total_bytes=0, reason='M03_P2P_LTM_FENCE', representation='PERSON_VAULT_LTM_V1')
        return self._execute_person_ltm_expand(bundle['lazy'].person_vault_ltm, ident.vault_key, arguments, result, query)

    def _execute_person_ltm_expand(self, ltm, vault_key, arguments, result, query):
        from xcsoa_runtime.memory.person_vault_ltm import FACET_NAMES
        tok_entries, tok_deferred = _decode_ltm_expand_tokens(arguments.get('expand_handles'))
        entries = list(arguments.get('expanded_ltm_entries') or tok_entries)
        if not entries:
            entries = [{'handle': f'LTM{i}', 'kind': 'LONG_TERM_MEMORY_FACET', 'facet': fn} for i, fn in enumerate(FACET_NAMES, 1)]
            arch = ltm.load_archive_entries(vault_key, query=query, limit=8)
            entries.extend({'handle': f'LTM{len(FACET_NAMES) + j}', 'kind': 'LONG_TERM_MEMORY_ARCHIVE', 'archive_id': r['archive_id'], 'facet': r.get('facet', '')} for j, r in enumerate(arch, 1))
        exp = ltm.expand_ltm_entries_scoped(
            caller_internal_member_id=vault_key,
            target_internal_member_id=vault_key,
            chat_type='p2p',
            tainted=False,
            entries=entries,
            max_bytes=int(arguments.get('max_batch_expand_bytes') or 24_576),
        )
        status_map = {'FOUND': 'FOUND', 'NOT_FOUND': 'NO_MATCH', 'DENIED': 'PERMISSION_DENIED'}
        deferred = list(dict.fromkeys([*(arguments.get('deferred_handles') or ()), *tok_deferred, *(exp.get('deferred_handles') or ())]))
        return dict(result, status=status_map.get(exp['status'], 'NO_MATCH'), items=exp['items'], deferred_handles=deferred, total_bytes=exp['total_bytes'], representation='PERSON_VAULT_LTM_V1')

    def authorize_archive(self, ctx, phase):
        gate = self.journal._schema_runtime.controller.executor.source_view
        return self.authorize(ctx, phase) and callable(getattr(gate, 'archive_grant', None))

    @staticmethod
    def _anchor(row):
        return {k: row[k] for k in ('source_ref', 'source_version', 'message_ref',
                                     'message_revision', 'content_sha256')}

    @staticmethod
    def _extract_f0_facet_and_hint(body_str: str, default_tag: str, facet_hdr: str) -> tuple[str, str]:
        skip_prefixes = (
            '# Topic Segment Summary', '## ', '- Bundle ID:', '- Segment ID:',
            '- Scope Ref:', '- Thread ID:', '- Root Message Ref:',
            '- Source Fingerprint:', '- Policy Epoch', '- Derived Summary', '<!--',
        )
        facet_tag = default_tag
        ev_parts: list[str] = []
        for bln in (body_str or '').splitlines():
            s_ln = bln.strip()
            if not s_ln:
                continue
            if facet_hdr in s_ln:
                facet_tag = s_ln.split(facet_hdr, 1)[1].strip()[:32] or facet_tag
            if s_ln.startswith(skip_prefixes):
                continue
            ev_parts.append(s_ln)
            if sum(len(x) for x in ev_parts) >= 72:
                break
        ev_hint = (' '.join(ev_parts) or (body_str or '').replace('\n', ' ')).strip()[:60]
        return facet_tag, ev_hint

    @staticmethod
    def _compute_f0_signal_scores(projection, body_cf: str, tri: dict[str, Any], terms: list[str], query_str: str, here_ids: tuple[Any, ...], chat_id: str | None) -> tuple[float, float, float, bool]:
        from xcsoa_runtime.tessera.grammar_manifest import get_grammar_section
        bundle = projection.bundle
        term_hits = sum(1 for t in terms if t and t.casefold() in body_cf)
        lex_rrf = min(1.0, term_hits / max(1, min(len(terms), 4)))
        raw_dense = getattr(projection, 'score', None)
        dense_cos = float(raw_dense) if isinstance(raw_dense, (int, float)) else min(0.85, 0.45 + 0.35 * lex_rrf)
        rel_sig = 0.65 if chat_id else (1.0 if bundle.thread_id in here_ids else 0.55)
        asec = get_grammar_section('archive_search_grammar')
        fmarkers = tuple(asec.get('structural_file_markers') or ('.md', '.pdf', 'att', 'file_'))
        qcf = query_str.casefold()
        att_hit = bool(any(getattr(it, 'resources', None) for it in bundle.items)) or (
            any(k in body_cf for k in fmarkers) and (bool(chat_id) or any(k in qcf for k in fmarkers))
        )
        return dense_cos, lex_rrf, rel_sig, att_hit

    @staticmethod
    def _compute_f0_entry_bonuses(work: Any, bundle_id: str, thread_id: Any, here_ids: tuple[Any, ...], chat_id: str | None) -> float:
        bonus = 0.0
        if not chat_id and thread_id in here_ids:
            bonus += 0.05
        pinned_map = work.get('_pinned_f0_bundle_by_rev') if isinstance(work, dict) else None
        if isinstance(pinned_map, dict) and pinned_map.get(str(int(work.get('revision') or 1))) == bundle_id:
            bonus += 0.30
        return bonus

    def _build_f0_ranked_entry(
        self,
        projection,
        *,
        terms: list[str],
        query_str: str,
        here_ids: tuple[Any, ...],
        rank_ordinal: int,
        anchors: list[dict[str, Any]],
        work: Any = None,
        chat_id: str | None = None,
    ):
        from xcsoa_runtime.context.derived.f0_bidirectional_summary import (
            compute_f0_rank_score,
            format_f0_rank_candidate_line,
            parse_f0_summary_anchors,
        )
        from xcsoa_runtime.tessera.grammar_manifest import get_grammar_section
        bundle = projection.bundle
        body_str = str(projection.cache_result.body or '')
        tri = parse_f0_summary_anchors(body_str)
        dense_cos, lex_rrf, rel_sig, att_hit = self._compute_f0_signal_scores(
            projection, body_str.casefold(), tri, terms, query_str, here_ids, chat_id,
        )
        f0_score = compute_f0_rank_score(
            dense_cosine=dense_cos,
            lexical_rrf=lex_rrf,
            relation_signal=rel_sig,
            attachment_nameplate_hit=att_hit,
        )
        asec = get_grammar_section('archive_search_grammar')
        fhdr = str(asec.get('f0_facet_header_prefix') or 'facet:')
        facet_tag, ev_hint = self._extract_f0_facet_and_hint(
            body_str, bundle.thread_id or 'general', fhdr,
        )
        cand_line = format_f0_rank_candidate_line(
            f'SUM{rank_ordinal}', score=f0_score, facet_tag=facet_tag, evidence_hint=ev_hint,
        )
        msg_refs = [a['message_ref'] for a in anchors] if anchors else [it.message_ref for it in bundle.items]
        item = dict(
            thread_ref=bundle.thread_id,
            summary=body_str,
            summary_digest=projection.cache_result.md_sha256,
            bundle_id=bundle.bundle_id,
            f0_rank_score=f0_score,
            facet_tag=facet_tag,
            evidence_hint=ev_hint,
            f0_candidate_line=cand_line,
            message_refs=msg_refs,
            assistant_output_ids=tri.get('assistant_output_ids', []),
            related_bundle_ids=tri.get('related_bundle_ids', []),
        )
        if chat_id:
            item['chat_id'] = chat_id
        if not chat_id:
            prescore_ref = getattr(projection, 'prescore_ref', None)
            item['prescore_ref'] = prescore_ref if isinstance(prescore_ref, dict) else dict(
                prescore_id=f'prescore:{bundle.bundle_id}',
                bundle_id=bundle.bundle_id,
                md_sha256=projection.cache_result.md_sha256,
            )
        bonus = self._compute_f0_entry_bonuses(work, bundle.bundle_id, bundle.thread_id, here_ids, chat_id)
        return (f0_score + bonus, item, anchors)

    def _authorize_f0_projection_anchors(self, ctx, projection, gate):
        bundle = projection.bundle
        live_src = getattr(projection, 'live_source_anchors', None)
        anchors = [dict(a) for a in live_src] if live_src else [dict(item.anchor()) for item in bundle.items]
        if not anchors:
            return None
        gate.authorize_archive_dependencies(ctx, anchors)
        return [self._anchor(gate.archive_message(ctx, a['message_ref'])) for a in anchors]

    def _collect_current_f0_channel(self, ctx, work, args, terms, meter, gate, limit):
        from sqlite3 import DatabaseError
        from xcsoa_runtime.evidence.l1.l1_chat_shards import SourceReadWindowError
        from .progressive_recall_state_machine import is_f0_bundle_blacklisted, is_vm_budget_exhausted
        try:
            projections, index_status = self.sources.archive_summaries(ctx, args['query'], None, max(limit, 8))
        except SourceReadWindowError:
            return [], 'SOURCE_READ_WINDOW', 'INCOMPLETE'
        except (DatabaseError, OSError, ArchiveReadDenied) as exc:
            return [], type(exc).__name__, None
        if index_status in ('REJECTED', 'INVALIDATED'):
            return [], index_status, 'UNAVAILABLE'
        here = ctx.envelope.message
        here_ids = (here.thread_id, here.root_id)
        ranked = []
        for projection in projections:
            if is_vm_budget_exhausted(meter, 0.40):
                break
            if is_f0_bundle_blacklisted(work, getattr(projection.bundle, 'bundle_id', '')):
                continue
            try:
                live_anchors = self._authorize_f0_projection_anchors(ctx, projection, gate)
            except ArchiveReadDenied:
                continue
            except SourceReadWindowError:
                return (ranked, index_status, None) if ranked else ([], 'SOURCE_READ_WINDOW', 'INCOMPLETE')
            if live_anchors:
                ranked.append(self._build_f0_ranked_entry(
                    projection, terms=terms, query_str=str(args.get('query') or ''),
                    here_ids=here_ids, rank_ordinal=len(ranked) + 1, anchors=live_anchors, work=work,
                ))
        return ranked, index_status, None

    def _collect_peer_f0_channel(self, ctx, work, args, terms, meter, ranked, limit):
        from sqlite3 import DatabaseError
        from xcsoa_runtime.evidence.l1.l1_chat_shards import SourceReadWindowError
        from .progressive_recall_state_machine import (
            CROSS_TOPIC_ECHO_POLICY,
            is_f0_bundle_blacklisted,
            is_vm_budget_exhausted,
            should_expand_peer_f0_scopes,
        )
        if not should_expand_peer_f0_scopes(args, meter, raw_only=False):
            return
        peer_provider = getattr(self.sources, 'authorized_expansion_scopes', None)
        if not callable(peer_provider):
            return
        seen_bundles = {it.get('bundle_id') for _, it, _ in ranked if isinstance(it, dict) and it.get('bundle_id')}
        peer_added = 0
        max_peer = int(CROSS_TOPIC_ECHO_POLICY['max_peer_candidates'])
        for peer_ctx, peer_sources, _peer_allow, _peer_storage in peer_provider(ctx):
            if peer_added >= max_peer or is_vm_budget_exhausted(meter, CROSS_TOPIC_ECHO_POLICY['max_vm_budget_ratio']):
                break
            peer_added += self._append_single_peer_f0_hits(
                peer_ctx, peer_sources, work, args, terms, seen_bundles, ranked, max_peer - peer_added,
                (DatabaseError, OSError, PermissionError, ValueError, ArchiveReadDenied, SourceReadWindowError),
            )

    def _append_single_peer_f0_hits(self, peer_ctx, peer_sources, work, args, terms, seen_bundles, ranked, budget, exc_types):
        from .progressive_recall_state_machine import is_f0_bundle_blacklisted
        try:
            peer_sources.require(peer_ctx, 'READ')
            peer_projs, _ = peer_sources.archive_summaries(peer_ctx, args['query'], None, max(1, budget))
        except exc_types:
            return 0
        added = 0
        for p_proj in peer_projs:
            bid = getattr(p_proj.bundle, 'bundle_id', '')
            if not bid or bid in seen_bundles or is_f0_bundle_blacklisted(work, bid):
                continue
            seen_bundles.add(bid)
            ranked.append(self._build_f0_ranked_entry(
                p_proj, terms=terms, query_str=str(args.get('query') or ''),
                here_ids=(), rank_ordinal=len(ranked) + 1, anchors=[], work=work, chat_id=peer_ctx.conversation_ref,
            ))
            added += 1
            if added >= budget:
                break
        return added

    def _collect_dense_bridge_candidates(self, ctx, work, args, digests, gate, meter):
        from xcsoa_runtime.evidence.l1.l1_chat_shards import SourceReadWindowError
        from .progressive_recall_state_machine import is_vm_budget_exhausted
        here = ctx.envelope.message
        cur_mids = {r.get('message_ref') for r in (work.get('inputs') or ())[-1:] if isinstance(r, dict)}
        seen_mids: set[str] = set()
        pool: list[str] = [m for m in digests if m not in cur_mids]
        for r in reversed((work.get('inputs') or ())[:-1]):
            mid = r.get('message_ref') if isinstance(r, dict) else None
            if mid and mid not in seen_mids and mid not in pool:
                pool.append(mid)
        cands: list[dict[str, Any]] = []
        for mid in pool[:18]:
            if is_vm_budget_exhausted(meter, 0.50):
                break
            try:
                row = gate.archive_message(ctx, mid)
            except (ArchiveReadDenied, SourceReadWindowError):
                continue
            origin = row.get('origin') or {}
            thread = origin.get('thread_id') or origin.get('root_id') or mid
            if (args.get('scope') == 'CURRENT_TOPIC' and here.thread_id
                    and origin.get('thread_id') and origin.get('thread_id') != here.thread_id):
                continue
            cands.append(dict(
                text=str(row.get('content') or ''),
                message_ref=mid,
                thread_ref=thread,
                author=row.get('member_id'),
                version=row.get('message_revision', 1),
                anchor=self._anchor(row),
            ))
        return cands

    def _run_ch3_dense_semantic_bridge(self, ctx, work, args, digests, gate, meter):
        from .progressive_recall_state_machine import run_dense_semantic_bridge
        from xcsoa_runtime.context.derived.f0_bidirectional_summary import format_f0_rank_candidate_line
        cands = self._collect_dense_bridge_candidates(ctx, work, args, digests, gate, meter)
        embed_fn = getattr(self.sources, '_dense_embed_fn', None)
        hits = run_dense_semantic_bridge(str(args.get('query') or ''), cands, embed_fn=embed_fn)
        ranked = []
        for idx, (cos_sc, hit) in enumerate(hits, 1):
            excerpt = str(hit.get('text') or '')[:280]
            line = format_f0_rank_candidate_line(
                f'DENSE{idx}', score=cos_sc, facet_tag=str(hit.get('thread_ref') or 'semantic'),
                evidence_hint=excerpt.replace('\n', ' ')[:60],
            )
            item = dict(
                thread_ref=hit.get('thread_ref'),
                message_ref=hit.get('message_ref'),
                author=hit.get('author'),
                version=hit.get('version', 1),
                excerpt=excerpt,
                embedding_cosine=cos_sc,
                f0_rank_score=cos_sc,
                f0_candidate_line=line,
                recall_channel='CH3_DENSE_SEMANTIC_BRIDGE',
            )
            ranked.append((cos_sc, item, [hit['anchor']]))
        return ranked

    def _run_ch4_folded_ctx_channel(self, ctx, work, args, meter):
        from xcsoa_runtime.workspace.highlight_memory_pool import list_context_epochs
        ctx_ids = [str(c) for c in (args.get('fallback_context_ids') or args.get('expanded_context_ids') or ()) if str(c).strip()]
        if not ctx_ids:
            tkey = str((work or {}).get('_context_topic_key') or '')
            epochs = list_context_epochs(self.journal.root, topic_key=tkey) or list_context_epochs(self.journal.root, topic_key='')
            ctx_ids = [str(ep['context_id']) for ep in epochs if isinstance(ep, dict) and ep.get('status') == 'FOLDED' and ep.get('context_id')][-2:]
        if not ctx_ids:
            return []
        tmp_res = dict(archive_schema='WORK_ARCHIVE_READ_V1', items=[], _dependencies=[])
        expanded = self._expand_context_epochs_and_highlights(ctx, work, ctx_ids, (), tmp_res, meter=meter)
        ranked = []
        for ep_item in expanded.get('items') or ():
            if isinstance(ep_item, dict):
                ranked.append((0.72, dict(ep_item, recall_channel='CH4_FOLDED_CTX_EPOCH', f0_rank_score=0.72), list(expanded.get('_dependencies') or ())))
        return ranked

    def _scan_raw_current_scope(self, ctx, work, args, digests, effective_terms, broad_recent, fb_markers, meter, gate, raw_only):
        from xcsoa_runtime.context.derived.f0_bidirectional_summary import compute_f0_rank_score, format_f0_rank_candidate_line
        from xcsoa_runtime.evidence.l1.l1_chat_shards import SourceReadWindowError
        from .progressive_recall_state_machine import is_vm_budget_exhausted
        here = ctx.envelope.message
        cur_mids = {r['message_ref'] for r in work['inputs']} if not raw_only else {r['message_ref'] for r in work['inputs'][-1:]}
        ranked = []
        for mid in digests:
            if is_vm_budget_exhausted(meter, 0.45) or mid in cur_mids:
                continue
            try:
                row = gate.archive_message(ctx, mid)
            except ArchiveReadDenied:
                continue
            except SourceReadWindowError:
                return ranked, (None if ranked else 'SOURCE_READ_WINDOW')
            entry = self._match_single_raw_row(row, mid, args, here, effective_terms, broad_recent, fb_markers, raw_only, len(ranked) + 1, compute_f0_rank_score, format_f0_rank_candidate_line)
            if entry is not None:
                ranked.append(entry)
        return ranked, None

    def _match_single_raw_row(self, row, mid, args, here, effective_terms, broad_recent, fb_markers, raw_only, ordinal, score_fn, fmt_fn):
        origin = row['origin']
        thread = origin.get('thread_id') or origin.get('root_id') or mid
        if (args.get('scope') == 'CURRENT_TOPIC' and not raw_only
                and here.thread_id and origin.get('thread_id') and origin.get('thread_id') != here.thread_id):
            return None
        if broad_recent:
            return None
        body_cf = row['content'].casefold()
        hits = sum(1 for term in effective_terms if term.casefold() in body_cf)
        if hits == 0:
            return None
        r_lex = min(1.0, hits / max(1, min(len(effective_terms), 4)))
        emp_dense = float(row.get('embedding_cosine')) if isinstance(row.get('embedding_cosine'), (int, float)) else round(0.45 + 0.40 * r_lex, 4)
        r_score = score_fn(
            dense_cosine=emp_dense, lexical_rrf=r_lex,
            relation_signal=0.80 if thread in (here.thread_id, here.root_id) else 0.55,
            attachment_nameplate_hit=bool(origin.get('resources')) or any(k in body_cf for k in fb_markers),
        )
        r_line = fmt_fn(f'RAW{ordinal}', score=r_score, facet_tag=str(thread), evidence_hint=row['content'].replace('\n', ' ')[:60])
        item = dict(thread_ref=thread, message_ref=mid, author=row['member_id'],
                    version=row['message_revision'], excerpt=row['content'][:280],
                    f0_rank_score=r_score, f0_candidate_line=r_line)
        return (r_score, item, [self._anchor(row)])

    def _scan_raw_peer_scopes(self, ctx, args, effective_terms, broad_recent, fb_markers, meter, limit):
        from sqlite3 import DatabaseError
        from xcsoa_runtime.context.derived.f0_bidirectional_summary import compute_f0_rank_score, format_f0_rank_candidate_line
        from xcsoa_runtime.evidence.l1.l1_chat_shards import SourceReadWindowError
        from .progressive_recall_state_machine import is_vm_budget_exhausted
        peer_provider = getattr(self.sources, 'authorized_expansion_scopes', None)
        if not callable(peer_provider) or args.get('scope') != 'TOPICS' or args.get('_disable_peer_expansion'):
            return []
        ranked = []
        for peer_ctx, peer_sources, peer_allow, _peer_storage in peer_provider(ctx):
            if len(ranked) >= limit or is_vm_budget_exhausted(meter, 0.45):
                break
            try:
                peer_sources.require(peer_ctx, 'READ')
                peer_digests, _ = peer_sources.shard_store.archive_message_page(
                    peer_ctx, 'chat-current', before=0, limit=max(limit, 24), allow=peer_allow,
                )
            except (PermissionError, ValueError, DatabaseError, OSError, SourceReadWindowError):
                continue
            self._append_raw_peer_rows(
                peer_ctx, peer_sources, peer_digests, effective_terms, broad_recent, fb_markers,
                meter, limit, ranked, compute_f0_rank_score, format_f0_rank_candidate_line,
            )
        return ranked

    def _append_raw_peer_rows(self, peer_ctx, peer_sources, peer_digests, effective_terms, broad_recent, fb_markers, meter, limit, ranked, score_fn, fmt_fn):
        from sqlite3 import DatabaseError
        from xcsoa_runtime.evidence.l1.l1_chat_shards import SourceReadWindowError
        from .progressive_recall_state_machine import is_vm_budget_exhausted
        for pmid in peer_digests:
            if len(ranked) >= limit or is_vm_budget_exhausted(meter, 0.45):
                break
            try:
                prow = peer_sources.read_message(peer_ctx, 'chat-current', pmid)
            except (PermissionError, ValueError, DatabaseError, SourceReadWindowError):
                continue
            if not prow:
                continue
            pcontent = str(prow.get('content') or '')
            pcf = pcontent.casefold()
            phits = 1 if broad_recent else sum(1 for t in effective_terms if t.casefold() in pcf)
            if phits == 0:
                continue
            p_lex = min(1.0, phits / max(1, min(len(effective_terms), 4)))
            p_dense = float(prow.get('embedding_cosine')) if isinstance(prow.get('embedding_cosine'), (int, float)) else round(0.45 + 0.40 * p_lex, 4)
            p_origin = prow.get('origin') or {}
            p_thread = p_origin.get('thread_id') or p_origin.get('root_id') or pmid
            p_score = score_fn(
                dense_cosine=p_dense, lexical_rrf=p_lex, relation_signal=0.65,
                attachment_nameplate_hit=bool(p_origin.get('resources')) or any(k in pcf for k in fb_markers),
            )
            p_line = fmt_fn(f'RAW{len(ranked) + 1}', score=p_score, facet_tag=str(p_thread), evidence_hint=pcontent.replace('\n', ' ')[:60])
            p_item = dict(
                thread_ref=p_thread, chat_id=peer_ctx.conversation_ref, message_ref=pmid,
                author=prow.get('member_id'), version=prow.get('message_revision', 1),
                excerpt=pcontent[:320], f0_rank_score=p_score, f0_candidate_line=p_line,
            )
            ranked.append((p_score, p_item, []))

    def _scan_prior_work_inputs_verbatim(self, ctx, work, args, effective_terms, meter, gate, raw_only):
        from xcsoa_runtime.evidence.l1.l1_chat_shards import SourceReadWindowError
        from .progressive_recall_state_machine import is_vm_budget_exhausted
        if len(work.get('inputs') or ()) <= 1:
            return []
        here = ctx.envelope.message
        prior_mids = [r['message_ref'] for r in reversed(work['inputs'][:-1]) if r.get('message_ref')][:16]
        ranked = []
        for mid in prior_mids:
            if is_vm_budget_exhausted(meter, 0.55) or len(ranked) >= 3:
                break
            try:
                row = gate.archive_message(ctx, mid)
            except (ArchiveReadDenied, SourceReadWindowError):
                continue
            origin = row['origin']
            thread = origin.get('thread_id') or origin.get('root_id') or mid
            if (args.get('scope') == 'CURRENT_TOPIC' and not raw_only
                    and here.thread_id and origin.get('thread_id') and origin.get('thread_id') != here.thread_id):
                continue
            if any(term.casefold() in row['content'].casefold() for term in effective_terms):
                item = dict(thread_ref=thread, message_ref=mid, author=row['member_id'],
                            version=row['message_revision'], excerpt=row['content'][:280], f0_rank_score=0.62)
                ranked.append((0.68 if thread in (here.thread_id, here.root_id) else 0.62, item, [self._anchor(row)]))
        return ranked

    def _attach_f0_decision_and_echoes(self, ctx, work, result, ordered_ranked):
        from xcsoa_runtime.context.derived.f0_bidirectional_summary import decide_f0_rank_action
        from xcsoa_runtime.channels.feishu.unified_choice_card import build_unified_topic_disambiguation_card_request
        from .progressive_recall_state_machine import select_cross_topic_f0_echoes
        f0_scored = [it for _, it, _ in ordered_ranked if isinstance(it, dict) and 'f0_rank_score' in it]
        f0_decision = decide_f0_rank_action(f0_scored)
        result['f0_rank_decision'] = f0_decision['action']
        result['f0_top_score'] = f0_decision['top_score']
        if f0_scored:
            result['f0_candidate_lines'] = [c['f0_candidate_line'] for c in f0_scored[:5] if c.get('f0_candidate_line')]
        if f0_decision['action'] == 'DISAMBIGUATION_CARD':
            result['disambiguation_candidates'] = f0_decision['candidates']
            result['disambiguation_card_request'] = build_unified_topic_disambiguation_card_request(
                work_id=work['id'],
                work_revision=int(work.get('revision', 1)),
                candidates=f0_decision['candidates'][:4],
                chat_type=str(getattr(ctx, 'chat_type', 'p2p') or 'p2p'),
            )
        if ordered_ranked and isinstance(ordered_ranked[0][1], dict) and 'summary' in ordered_ranked[0][1]:
            top_item, top_anchors = ordered_ranked[0][1], ordered_ranked[0][2]
            result['schema'] = 'F0_DERIVED_EVIDENCE_BUNDLE_V1'
            result['summary_candidates'] = [
                dict(
                    summary_ref=f"F0:{it['bundle_id']}:{it['summary_digest']}",
                    summary_revision=1,
                    bundle_id=it['bundle_id'],
                    md_sha256=it['summary_digest'],
                    thread_id=it['thread_ref'],
                )
                for _, it, _ in ordered_ranked
                if isinstance(it, dict) and 'summary' in it and it.get('bundle_id') and it.get('summary_digest')
            ]
            echoes = select_cross_topic_f0_echoes(
                ordered_ranked,
                primary_thread_ref=top_item.get('thread_ref'),
                primary_bundle_id=top_item.get('bundle_id'),
            )
            derived_obj = dict(
                bundle_id=top_item['bundle_id'],
                markdown_body=top_item['summary'],
                md_sha256=top_item['summary_digest'],
                summary_revision=1,
                prescore_ref=top_item.get('prescore_ref'),
                source_refs=list(top_anchors),
                citations=[dict(message_ref=a['message_ref']) for a in top_anchors if a.get('message_ref')],
            )
            if echoes:
                derived_obj['related_topic_echoes'] = echoes
                result['related_topic_echoes'] = echoes
            result['derived'] = derived_obj

    def _dispatch_single_fallback_channel(self, ch, ctx, work, args, digests, effective_terms, broad_recent, fb_markers, meter, gate, plan, raw_only, limit):
        from .progressive_recall_state_machine import (
            CH3_DENSE_SEMANTIC_BRIDGE,
            CH4_FOLDED_CTX_EPOCH,
            CH5_L1_VERBATIM_RAW,
            grade_channel_yield,
            record_channel_probe_outcome,
        )
        runners = {
            CH3_DENSE_SEMANTIC_BRIDGE: lambda: (
                ([], None) if broad_recent else (self._run_ch3_dense_semantic_bridge(ctx, work, args, digests, gate, meter), None)
            ),
            CH4_FOLDED_CTX_EPOCH: lambda: (self._run_ch4_folded_ctx_channel(ctx, work, args, meter), None),
            CH5_L1_VERBATIM_RAW: lambda: self._run_ch5_raw_bundle(
                ctx, work, args, digests, effective_terms, broad_recent, fb_markers, meter, gate, raw_only, limit,
            ),
        }
        runner = runners.get(ch)
        if runner is None:
            return [], 'LOW_YIELD_WALL', None
        hits, gap = runner()
        if gap:
            return [], 'LOW_YIELD_WALL', gap
        top_s = float(hits[0][0]) if hits else 0.0
        sec_s = float(hits[1][0]) if len(hits) >= 2 else 0.0
        grade = grade_channel_yield(len(hits), top_s, sec_s)
        record_channel_probe_outcome(work, channel=ch, query_fingerprint=plan.query_fingerprint, yield_grade=grade)
        return hits, grade, None

    def _run_cascade_fallback_channels(self, ctx, work, args, digests, terms, meter, gate, plan, raw_only, limit):
        from xcsoa_runtime.tessera.grammar_manifest import get_grammar_section
        fb_sec = get_grammar_section('archive_search_grammar')
        fb_markers = tuple(fb_sec.get('structural_file_markers') or ('.md', '.pdf', 'att', 'file_'))
        raw_q = (args.get('query') or '').strip()
        broad_recent = raw_q in frozenset(fb_sec.get('broad_recent_queries', ('*',)))
        filler_terms = frozenset(fb_sec.get('topic_filler_terms', ()))
        effective_terms = [t for t in terms if t.casefold() not in filler_terms] or list(terms)
        for ch in plan.ordered_channels:
            hits, grade, gap = self._dispatch_single_fallback_channel(
                ch, ctx, work, args, digests, effective_terms, broad_recent, fb_markers, meter, gate, plan, raw_only, limit,
            )
            if gap:
                return [], ch, 'LOW_YIELD_WALL', gap
            if hits:
                return hits, ch, grade, None
        return [], plan.ordered_channels[-1], 'LOW_YIELD_WALL', None

    def _run_ch5_raw_bundle(self, ctx, work, args, digests, effective_terms, broad_recent, fb_markers, meter, gate, raw_only, limit):
        hits, gap = self._scan_raw_current_scope(ctx, work, args, digests, effective_terms, broad_recent, fb_markers, meter, gate, raw_only)
        if gap:
            return [], gap
        if not hits and not raw_only:
            hits = self._scan_raw_peer_scopes(ctx, args, effective_terms, broad_recent, fb_markers, meter, limit)
        if not hits and not broad_recent:
            hits = self._scan_prior_work_inputs_verbatim(ctx, work, args, effective_terms, meter, gate, raw_only)
        return hits, None

    def _topic_page(self, ctx, work, args, result, terms, meter, *, raw_only=False):
        from sqlite3 import DatabaseError
        from xcsoa_runtime.evidence.l1.l1_chat_shards import SourceReadWindowError
        from .progressive_recall_state_machine import (
            CH2_F0_HYBRID_SUMMARIES,
            grade_channel_yield,
            plan_orthogonal_recall_route,
            record_channel_probe_outcome,
        )
        plan = plan_orthogonal_recall_route(work, args)
        raw_only = bool(raw_only or plan.bypass_f0_active)
        gate = self.journal._schema_runtime.controller.executor.source_view
        limit = min(12, getattr(meter, 'candidate_limit', 24) // 2)
        if not limit:
            return dict(result, status='INCOMPLETE', gap='CANDIDATE_LIMIT')
        try:
            digests, after = self.sources.shard_store.archive_message_page(
                ctx, 'chat-current', before=args.get('before', 0), limit=limit, allow=gate.archive_grant,
            )
        except (DatabaseError, SourceReadWindowError) as exc:
            return dict(result, status='UNAVAILABLE', gap=type(exc).__name__)
        result['continuation'] = after
        ranked = []
        index_status = 'NO_MATCH'
        used_channel = plan.ordered_channels[0]
        yield_grade = 'LOW_YIELD_WALL'
        if not raw_only and CH2_F0_HYBRID_SUMMARIES in plan.ordered_channels:
            ranked, index_status, err_status = self._collect_current_f0_channel(ctx, work, args, terms, meter, gate, limit)
            if err_status is not None:
                return dict(result, status=err_status, gap=index_status)
            self._collect_peer_f0_channel(ctx, work, args, terms, meter, ranked, limit)
            ranked.sort(key=lambda x: x[0], reverse=True)
            top_s = float(ranked[0][1].get('f0_rank_score') or 0.0) if ranked else 0.0
            sec_s = float(ranked[1][1].get('f0_rank_score') or 0.0) if len(ranked) >= 2 else 0.0
            yield_grade = grade_channel_yield(len(ranked), top_s, sec_s)
            used_channel = CH2_F0_HYBRID_SUMMARIES
            record_channel_probe_outcome(
                work, channel=CH2_F0_HYBRID_SUMMARIES, query_fingerprint=plan.query_fingerprint,
                yield_grade=yield_grade, index_empty_scope=(index_status in ('NO_COMPLETE_PUBLISHED_THREAD', 'INDEX_LAG') and not ranked),
            )
        if not ranked or yield_grade == 'LOW_YIELD_WALL':
            fb_hits, fb_ch, fb_grade, fb_gap = self._run_cascade_fallback_channels(
                ctx, work, args, digests, terms, meter, gate, plan, raw_only, limit,
            )
            if fb_gap:
                return dict(result, status='INCOMPLETE', gap=fb_gap)
            if fb_hits:
                ranked, used_channel, yield_grade = fb_hits, fb_ch, fb_grade
        ordered_ranked = sorted(ranked, key=lambda x: x[0], reverse=True)
        for _, item, anchors in ordered_ranked:
            result['items'].append(item)
            result['_dependencies'].extend(anchors)
        self._attach_f0_decision_and_echoes(ctx, work, result, ordered_ranked)
        result['recall_state_machine'] = {
            'entry_mode': plan.entry_mode,
            'active_channel': used_channel,
            'skipped_exhausted': list(plan.skipped_exhausted),
            'yield_grade': yield_grade,
            'bypass_f0_active': plan.bypass_f0_active,
        }
        healthy = index_status in ('FOUND', 'HIT', 'NO_MATCH', 'NO_COMPLETE_PUBLISHED_THREAD')
        status = 'FOUND' if ranked else ('INCOMPLETE' if after else ('NO_MATCH' if healthy else 'UNAVAILABLE'))
        rep = 'SUMMARY_FIRST' if (ordered_ranked and isinstance(ordered_ranked[0][1], dict) and 'summary' in ordered_ranked[0][1]) else 'BOUNDED_RAW'
        return dict(result, status=status, index_status=index_status, representation=rep)

    def find_archive(self, ctx, arguments, work, *, raw_only=False):
        from sqlite3 import DatabaseError
        from .progressive_recall_state_machine import is_work_bypass_f0_active
        raw_only = bool(raw_only or is_work_bypass_f0_active(work, arguments))
        from skill_registry import tokenize_l4_search_query
        from xcsoa_runtime.evidence.l1.l1_chat_shards import SourceReadWindowError, current_source_read_meter
        from .work_records import ProjectionHeldError
        expand_handles = arguments.get('expand_handles')
        expanded_work_ids = [str(w) for w in (arguments.get('expanded_work_ids') or ()) if isinstance(w, str) and w.strip()]
        expanded_ctx_ids = [str(c) for c in (arguments.get('expanded_context_ids') or ()) if isinstance(c, str) and c.strip()]
        expanded_hl_handles = [str(h) for h in (arguments.get('expanded_highlight_handles') or ()) if isinstance(h, str) and h.strip()]
        expanded_msg_refs = [str(x)[4:] for x in (expand_handles or ()) if isinstance(x, str) and x.startswith('msg:') and len(x) > 4]
        expanded_out_ids = [str(x)[4:] for x in (expand_handles or ()) if isinstance(x, str) and x.startswith('out:') and len(x) > 4]
        topic_scope = arguments.get('topic_scope')
        query = arguments.get('query') or ('*' if (expand_handles or expanded_work_ids or expanded_ctx_ids or expanded_hl_handles or expanded_msg_refs or expanded_out_ids or topic_scope == 'CURRENT_TOPIC') else '')
        if type(query) is not str or not 0 < len(query.strip()) <= 256:
            raise ValueError('ARCHIVE_QUERY_REQUIRED')
        meter = current_source_read_meter()
        terms = tokenize_l4_search_query(query) or [query.casefold()]
        runtime = self.journal._schema_runtime
        records = runtime.work_store
        try:
            deps = runtime.controller._input_dependencies(work, ctx=ctx)
        except SourceReadWindowError:
            deps = []
        result = dict(archive_schema='WORK_ARCHIVE_READ_V1', items=[], continuation=None,
                      _dependencies=deps)
        from .progressive_recall_state_machine import dispatch_archive_scope_via_five_lanes, finalize_works_lane_recall
        scope_key = arguments.get('scope', 'WORKS')
        fallback_notice = arguments.get('knowledge_fallback_notice') or arguments.get('_knowledge_fallback_notice')
        cbr_joint = self._maybe_expand_continuity_bridges(ctx, records, expand_handles, result, fallback_notice)
        if cbr_joint is not None:
            return cbr_joint

        def _run_attachments_scope():
            try:
                res = self._find_attachments_narrow_first(ctx, work, arguments, result, terms, meter)
            except SourceReadWindowError:
                res = dict(result, status='INCOMPLETE', gap='SOURCE_READ_WORK_LIMIT')
            return self._attach_fallback_notice(res, fallback_notice)

        def _run_topics_scope():
            try:
                res = self._topic_page(ctx, work, arguments, result, terms, meter, raw_only=raw_only)
                res = self._augment_topic_search_with_highlights(ctx, res, terms, query)
            except SourceReadWindowError:
                return dict(result, status='INCOMPLETE', gap='SOURCE_READ_WORK_LIMIT')
            from xcsoa_runtime.tessera.grammar_manifest import get_compiled_pattern, get_grammar_section
            _arch_sec = get_grammar_section('archive_search_grammar')
            tm = get_compiled_pattern('archive_search_grammar', 'verbatim_turn_regex').search(query)
            if tm or any(tok in query for tok in _arch_sec.get('verbatim_backtrack_cues', ())):
                bt = self.backtrack_sealed_turn_verbatim(
                    ctx, getattr(records, 'output_records', None), self.sources,
                    work=work, turn_number=(int(tm.group(1)) if tm else None), query=query,
                )
                if bt.get('status') == 'FOUND':
                    res['items'] = [dict(verbatim_backtrack=True, **bt), *list(res.get('items') or ())]
                    res['status'] = 'FOUND'
            return self._attach_fallback_notice(res, fallback_notice)

        def _run_person_ltm_scope():
            return self._expand_person_ltm_scope(ctx, work, arguments, result, query)

        if scope_key != 'WORKS':
            return dispatch_archive_scope_via_five_lanes(
                scope_key,
                work,
                arguments,
                {
                    'ATTACHMENTS': _run_attachments_scope,
                    'TOPICS': _run_topics_scope,
                    'CURRENT_TOPIC': _run_topics_scope,
                    'PERSON_LTM': _run_person_ltm_scope,
                    'WORKS_L3': lambda: result,
                },
                chat_type=_resolve_recall_chat_type(ctx, self.sources),
            )
        from xcsoa_runtime.tessera.grammar_manifest import get_compiled_pattern, get_grammar_section
        _arch_sec = get_grammar_section('archive_search_grammar')
        tm = get_compiled_pattern('archive_search_grammar', 'verbatim_turn_regex').search(query)
        if tm or any(tok in query for tok in _arch_sec.get('verbatim_backtrack_cues', ())):
            bt = self.backtrack_sealed_turn_verbatim(
                ctx, getattr(records, 'output_records', None), self.sources,
                work=work, turn_number=(int(tm.group(1)) if tm else None), query=query,
            )
            if bt.get('status') == 'FOUND':
                result['items'].append(dict(verbatim_backtrack=True, **bt))
                return dict(result, continuation=None, status='FOUND', coverage_complete=True, representation='VERBATIM_OUTPUT_SQLITE')
        if expanded_ctx_ids or expanded_hl_handles or expanded_msg_refs or expanded_out_ids:
            return self._expand_context_epochs_and_highlights(
                ctx, work, expanded_ctx_ids, expanded_hl_handles, result,
                meter=meter, msg_refs=expanded_msg_refs, out_ids=expanded_out_ids,
            )
        if expanded_work_ids:
            return self._expand_work_ids_bundle(ctx, work, expanded_work_ids, result, meter=meter)
        here = ctx.envelope.message
        has_real_topic = bool(here.thread_id or here.root_id)
        is_summary_cue = (
            query.strip() == '*'
            or topic_scope == 'CURRENT_TOPIC'
            or any(c in query for c in _arch_sec.get('summary_synthesis_cues', ()))
        )
        resolver = getattr(self.sources, '_resolve_member_name', None)
        with self.journal._mutex:
            limit = min(16, getattr(meter, 'candidate_limit', 16))
            if limit < 1:
                return dict(result, status='INCOMPLETE', gap='CANDIDATE_LIMIT')
            try:
                rows, after = records.archive_page(ctx, before=arguments.get('before', 0), limit=limit, meter=meter)
            except (ProjectionHeldError, DatabaseError) as exc:
                return dict(result, status='UNAVAILABLE', gap=type(exc).__name__)
            except SourceReadWindowError:
                return dict(result, status='INCOMPLETE', gap='SOURCE_READ_WORK_LIMIT')
            ranked = []
            seen_wids = {work['id']}
            coverage = dict(events_left=256, outputs_left=4, complete=True)
            for position, wid in rows:
                meter.candidate_rows = getattr(meter, 'candidate_rows', 0) + 1
                if wid in seen_wids:
                    continue
                if (meter is not None and meter.window.max_vm_steps >= 100000
                        and meter.cost['vm_steps'] >= int(meter.window.max_vm_steps * 0.45)):
                    coverage['complete'] = False
                    break
                try:
                    facts, row = records.archive_identity(ctx, wid)
                    score, anchors = self._match_archive(ctx, wid, row, terms, meter, coverage)
                except ArchiveReadDenied:
                    continue
                except SourceReadWindowError:
                    coverage['complete'] = False
                    break
                origin = row['origin']
                same_topic = bool(
                    has_real_topic
                    and (
                        (here.thread_id and origin.get('thread_id') == here.thread_id)
                        or (here.root_id and (origin.get('root_id') == here.root_id or row['message_ref'] == here.root_id))
                    )
                )
                if topic_scope == 'CURRENT_TOPIC' and not same_topic:
                    continue
                if same_topic and not score and is_summary_cue:
                    score = 1
                    anchors = [self._anchor(row)]
                if not score:
                    continue
                from scripts.studio_product_service import resolve_work_effective_state_and_empty_retired as _resolve_own_wk_st
                with self.journal._mutex:
                    _own_w_rows = list(self.journal._borrow_work_events(wid))
                _own_has_art = any(
                    r.get('kind') == 'output_link_committed'
                    or (
                        r.get('kind') == 'decision'
                        and isinstance(r.get('value'), dict)
                        and r['value'].get('kind') == 'work_memory'
                    )
                    for r in _own_w_rows
                )
                _own_eff_st, _own_skip_retired = _resolve_own_wk_st(
                    self.journal,
                    wid,
                    facts,
                    has_outputs_or_memory=_own_has_art,
                    w_rows=_own_w_rows,
                    live_work=runtime.controller.works.get(wid),
                )
                if _own_skip_retired:
                    seen_wids.add(wid)
                    continue
                seen_wids.add(wid)
                author_nm = resolver(row['member_id']) if callable(resolver) else ''
                item = dict(
                    work_id=wid, revision=facts['work_revision'], state=_own_eff_st,
                    author=row['member_id'], author_name=author_nm or '',
                    message_ref=row['message_ref'], title=row['content'][:160],
                    same_topic=same_topic, same_scope=True,
                )
                ranked.append(((same_topic, score, position), item, anchors))
        if getattr(ctx, 'chat_type', None) == 'group' and not arguments.get('before'):
            peer_ranked = self._search_same_group_peer_works(
                ctx, work, terms, meter=meter, seen_wids=seen_wids,
                topic_scope=topic_scope, is_summary_cue=is_summary_cue,
            )
            ranked.extend(peer_ranked)
        ordered_ranked = sorted(ranked, key=lambda x: x[0], reverse=True)
        for _, item, anchors in ordered_ranked[:5]:
            result['items'].append(item)
            for anc in anchors:
                if anc not in result['_dependencies']:
                    result['_dependencies'].append(anc)
        if len(ordered_ranked) >= 2 and work.get('_disambiguation_offered_rev') != work.get('revision', 1):
            s0 = float(ordered_ranked[0][0][1] or 1)
            s1 = float(ordered_ranked[1][0][1] or 0)
            if s0 > 0 and abs(s0 - s1) / max(s0, 1.0) < 0.12 and not ordered_ranked[0][0][0]:
                result['disambiguation_candidates'] = [entry[1] for entry in ordered_ranked[:3]]
        complete = coverage['complete'] and after is None
        status = 'FOUND' if ranked else 'NO_MATCH' if complete else 'INCOMPLETE'
        works_res = dict(result, continuation=after, status=status, coverage_complete=complete)
        if (
            works_res['status'] == 'NO_MATCH'
            and not arguments.get('before')
            and not raw_only
        ):
            try:
                f0_fb = self._topic_page(
                    ctx, work, dict(arguments, scope='TOPICS', mode='SUMMARY_FIRST', _disable_peer_expansion=True),
                    dict(archive_schema='WORK_ARCHIVE_READ_V1', items=[], continuation=None, _dependencies=list(deps)),
                    terms, meter, raw_only=False,
                )
                if f0_fb.get('status') == 'FOUND' and f0_fb.get('representation') == 'SUMMARY_FIRST' and f0_fb.get('items'):
                    return f0_fb
            except SourceReadWindowError:
                pass
        return finalize_works_lane_recall(work, arguments, self._attach_fallback_notice(works_res, fallback_notice), chat_type=str(getattr(ctx, 'chat_type', None) or 'p2p'))

    @staticmethod
    def _expand_file_type_aliases(raw_type_str: str, alias_map: dict) -> set[str]:
        token = str(raw_type_str or '').strip().lstrip('.').casefold()
        if not token:
            return set()
        matched = set()
        for canonical, aliases in (alias_map or {}).items():
            canon_cf = str(canonical).casefold()
            alias_cfs = {canon_cf} | {str(a).strip().lstrip('.').casefold() for a in (aliases or ()) if str(a).strip()}
            if token in alias_cfs:
                matched.update(alias_cfs)
                if canon_cf == 'image':
                    matched.add('image')
        if not matched:
            matched.add(token)
        return matched

    def _prepare_attachment_filter_spec(self, args: dict):
        from pathlib import Path as _P
        from skill_registry import tokenize_l4_search_query
        from xcsoa_runtime.tessera.grammar_manifest import get_grammar_section

        sec = get_grammar_section('archive_search_grammar')
        alias_map = sec.get('attachment_type_aliases') or {}
        resolver = getattr(self.sources, '_resolve_member_name', None)
        author_arg = str(args.get('author') or '').strip()
        author_cf = author_arg.casefold()
        req_exts = self._expand_file_type_aliases(args.get('file_type') or '', alias_map)

        raw_query = (args.get('query') or '').strip()
        stripped = raw_query
        for phrase in sec.get('attachment_query_strip_phrases', ()):
            stripped = stripped.replace(phrase, ' ').replace(phrase.upper(), ' ').replace(phrase.title(), ' ')
        stripped = ' '.join(stripped.split())
        if not stripped or stripped == '*':
            base_tokens = ()
        else:
            tokenized = tokenize_l4_search_query(stripped)
            base_tokens = tuple(t.casefold() for t in tokenized if t.strip()) or (stripped.casefold(),)

        expanded_terms = []
        for tok in base_tokens:
            clean_tok = tok.lstrip('.')
            alias_hits = self._expand_file_type_aliases(clean_tok, alias_map) if clean_tok in {
                str(a).casefold() for vals in alias_map.values() for a in vals
            } | {str(k).casefold() for k in alias_map} else set()
            if alias_hits:
                for ah in sorted(alias_hits):
                    if ah not in expanded_terms:
                        expanded_terms.append(ah)
            elif tok not in expanded_terms:
                expanded_terms.append(tok)
        shard_terms = tuple(expanded_terms)

        from .attachment_recall_state_machine import AttachmentRecallSpec, resolve_author_pushdown_ids
        author_ids = resolve_author_pushdown_ids(self.sources, author_arg)
        recall_spec = AttachmentRecallSpec(
            author_cf=author_cf,
            author_ids=author_ids,
            req_exts=frozenset(req_exts),
            shard_terms=shard_terms,
            resolver=resolver,
        )

        def matches(cand: dict) -> tuple[bool, int]:
            ok, sc, _stage = recall_spec.evaluate(cand)
            return ok, sc

        return shard_terms, tuple(sorted(req_exts)), resolver, recall_spec.enrich_candidate, matches, recall_spec

    def _collect_shared_asset_attachments(self, ctx, matches_fn, add_candidate):
        assets = getattr(self.sources, 'registered_assets', None)
        if assets is None:
            return
        try:
            assets.port.assert_context(ctx)
            shares = [row for row in assets.read_shares() if assets.matches(row, ctx, 'READ')]
            by_id = {row['artifact_id']: row for row in shares}
            for entry in assets.store.read_entries():
                share = by_id.get(entry.asset_id)
                if share is None or '_PendingReview' in entry.asset_id or '_PendingReview' in entry.title:
                    continue
                cand = dict(
                    candidate_kind='SHARED_STUDIO_ASSET',
                    asset_id=entry.asset_id,
                    title=entry.title,
                    filename=entry.title,
                    category=entry.category,
                    media_type=entry.format,
                    audience_scope=entry.audience_scope,
                    version=share['version'],
                    sha256=share['sha256'],
                    operations=list(share['operations']),
                )
                ok, hit_score = matches_fn(cand)
                if ok:
                    add_candidate(5, 'SHARED_STUDIO_ASSETS', cand, hit_score=hit_score)
        except SourceReadGap:
            raise
        except (PermissionError, ValueError, OSError, RuntimeError):
            pass

    def _scan_shard_tier(self, shard_store, ctx, *, shard_terms, req_exts, resolver, author_ids=(), root_id=None, thread_id=None, before=0, limit=16, allow=None, storage=None):
        from sqlite3 import DatabaseError
        from xcsoa_runtime.evidence.l1.l1_chat_shards import SourceReadWindowError
        try:
            return shard_store.archive_attachment_candidates(
                ctx, 'chat-current', terms=shard_terms, root_id=root_id, thread_id=thread_id,
                before=before, limit=limit, allow=allow, storage=storage,
                author_ids=author_ids, file_exts=req_exts, name_resolver=resolver,
            )
        except TypeError:
            # Backward-compatible fallback for test doubles mocking legacy signature.
            return shard_store.archive_attachment_candidates(
                ctx, 'chat-current', terms=shard_terms, root_id=root_id, thread_id=thread_id,
                before=before, limit=limit, allow=allow, storage=storage,
            )
        except (DatabaseError, SourceReadWindowError):
            return (), None

    def _iter_envelope_allowed_peer_scopes(self, ctx, work):
        from .work_root_envelope import get_work_root_envelope
        peer_provider = getattr(self.sources, 'authorized_expansion_scopes', None)
        if not callable(peer_provider):
            return
        env = get_work_root_envelope(work)
        allowed = set(env.retrieval_mask.authorized_chat_ids) if env is not None else set()
        for peer_tuple in peer_provider(ctx):
            peer_ctx = peer_tuple[0]
            peer_cid = str(getattr(peer_ctx, 'conversation_ref', None) or getattr(peer_ctx, 'chat_id', None) or '').strip()
            if not allowed or not peer_cid or peer_cid in allowed:
                yield peer_tuple

    def _find_attachments_narrow_first(self, ctx, work, args, result, terms, meter):
        """M03-authorized metadata-only attachment discovery across 5 tiers (obeying work_scope != retrieval_scope)."""
        self.sources.require(ctx, 'READ')
        runtime = self.journal._schema_runtime
        gate = runtime.controller.executor.source_view
        storage = getattr(gate, 'resource_store', None)
        limit = min(16, max(1, getattr(meter, 'candidate_limit', 16)))
        topic_only = args.get('topic_scope') == 'CURRENT_TOPIC'
        expand_all = bool(args.get('expand_all', False)) and not topic_only
        seen = set()
        staged = []
        tiers_searched = []
        here = ctx.envelope.message
        from .attachment_recall_state_machine import compute_tier6_cloud_deadline_s, select_ranked_attachment_entries
        shard_terms, req_exts, resolver, enrich_meta, matches_fn, recall_spec = self._prepare_attachment_filter_spec(args)
        push_authors = recall_spec.author_ids

        def matches_bool(candidate):
            return recall_spec.evaluate(candidate)[0]

        def add_candidate(tier_rank, tier_name, candidate, dep=None, hit_score=None):
            enriched_base = enrich_meta(candidate)
            ok, calc_score, stage_label = recall_spec.evaluate(enriched_base)
            if not ok:
                return
            enriched_base['recall_stage'] = stage_label
            score = hit_score if isinstance(hit_score, int) else calc_score
            key = (
                enriched_base.get('candidate_kind'),
                enriched_base.get('occurrence_ref') or enriched_base.get('asset_id'),
                enriched_base.get('chat_id') or enriched_base.get('audience_scope'),
                enriched_base.get('version'),
            )
            if key in seen:
                return
            seen.add(key)
            raw_sha = enriched_base.get('sha256') or enriched_base.get('content_sha256')
            same_topic = bool(
                tier_rank <= 3
                or (here.thread_id and enriched_base.get('thread_id') == here.thread_id)
                or (here.root_id and (enriched_base.get('root_id') == here.root_id or enriched_base.get('message_ref') == here.root_id))
            )
            enriched = dict(
                enriched_base,
                tier_rank=tier_rank,
                tier=tier_name,
                same_topic=same_topic,
                match_score=score,
                sha256_prefix=(raw_sha[:12] if isinstance(raw_sha, str) and raw_sha else None),
                body_injected=False,
                read_via='document.mount/search/native_read' if enriched_base.get('occurrence_ref') else 'resources.select',
                permissions=dict(
                    candidate_visible=True,
                    read_requires_live_m03=True,
                    body_injected=False,
                    send_requires_explicit_grant=True,
                    archive_requires_approval=True,
                ),
            )
            staged.append(((-score, tier_rank, -int(enriched.get('event_time_ms') or 0)), enriched, dep))

        # Tier 1: current message resources
        tiers_searched.append('CURRENT_MESSAGE')
        for ordinal, res in enumerate(getattr(here, 'resources', ()) or ()):
            add_candidate(1, 'CURRENT_MESSAGE', dict(
                candidate_kind='ATTACHMENT_OCCURRENCE',
                occurrence_ref=f'attachment:{here.message_id}:{ordinal}',
                resource_ordinal=ordinal,
                filename=getattr(res, 'file_name', '') or '',
                file_key=getattr(res, 'file_key', '') or '',
                resource_type=getattr(res, 'type', 'file') or 'file',
                message_ref=here.message_id,
                version=1,
                chat_id=ctx.conversation_ref,
                thread_id=here.thread_id,
                root_id=here.root_id,
                author=ctx.member_id,
            ))

        # Tier 2: current Work / root
        if expand_all or not staged:
            tiers_searched.append('CURRENT_WORK_ROOT')
            root_id = here.root_id or (work['inputs'][0]['message_ref'] if work.get('inputs') else None)
            if root_id:
                cands, _ = self._scan_shard_tier(
                    self.sources.shard_store, ctx, shard_terms=shard_terms, req_exts=req_exts, author_ids=push_authors,
                    resolver=resolver, root_id=root_id, limit=limit, allow=gate.archive_grant, storage=storage,
                )
                for cand in cands:
                    add_candidate(2, 'CURRENT_WORK_ROOT', cand, dep=self._anchor(cand))
                self._collect_pending_storage_attachments(
                    storage, ctx, root_id=root_id, limit=limit, allow=gate.archive_grant,
                    matches_query=matches_bool, add_candidate=add_candidate,
                    tier_rank=2, tier_name='CURRENT_WORK_ROOT',
                )

        # Tier 3: current Topic
        if (expand_all or not staged) and (here.thread_id or here.root_id):
            tiers_searched.append('CURRENT_TOPIC')
            cands, _ = self._scan_shard_tier(
                self.sources.shard_store, ctx, shard_terms=shard_terms, req_exts=req_exts, author_ids=push_authors,
                resolver=resolver, thread_id=here.thread_id or here.root_id,
                limit=limit, allow=gate.archive_grant, storage=storage,
            )
            for cand in cands:
                add_candidate(3, 'CURRENT_TOPIC', cand, dep=self._anchor(cand))
            self._collect_pending_storage_attachments(
                storage, ctx, thread_id=here.thread_id or here.root_id, limit=limit,
                allow=gate.archive_grant, matches_query=matches_bool,
                add_candidate=add_candidate, tier_rank=3, tier_name='CURRENT_TOPIC',
            )

        # Tier 4: other Topics in current chat + M03-authorized same-department peer scopes
        continuation = None
        if not topic_only and (expand_all or not staged):
            tiers_searched.append('SAME_DEPT_AUTHORIZED_SCOPES')
            cands, continuation = self._scan_shard_tier(
                self.sources.shard_store, ctx, shard_terms=shard_terms, req_exts=req_exts, author_ids=push_authors,
                resolver=resolver, before=args.get('before', 0),
                limit=limit * 2, allow=gate.archive_grant, storage=storage,
            )
            for cand in cands:
                add_candidate(4, 'SAME_DEPT_AUTHORIZED_SCOPES', cand, dep=self._anchor(cand))
            self._collect_pending_storage_attachments(
                storage, ctx, limit=limit * 2, allow=gate.archive_grant,
                matches_query=matches_bool, add_candidate=add_candidate,
                tier_rank=4, tier_name='SAME_DEPT_AUTHORIZED_SCOPES',
            )
            for peer_ctx, peer_sources, peer_allow, peer_storage in self._iter_envelope_allowed_peer_scopes(ctx, work):
                try:
                    peer_sources.require(peer_ctx, 'READ')
                except (PermissionError, ValueError):
                    continue
                p_res = getattr(peer_sources, '_resolve_member_name', None) or resolver
                peer_cands, _ = self._scan_shard_tier(
                    peer_sources.shard_store, peer_ctx, shard_terms=shard_terms, req_exts=req_exts, author_ids=push_authors,
                    resolver=p_res, before=0, limit=limit, allow=peer_allow, storage=peer_storage,
                )
                for cand in peer_cands:
                    add_candidate(4, 'SAME_DEPT_AUTHORIZED_SCOPES', cand)
                self._collect_pending_storage_attachments(
                    peer_storage, peer_ctx, limit=limit, allow=peer_allow,
                    matches_query=matches_bool, add_candidate=add_candidate,
                    tier_rank=4, tier_name='SAME_DEPT_AUTHORIZED_SCOPES',
                )

        # Tier 5: explicitly authorized cross-department shared formal assets & L3 submitted deliverables
        if not topic_only and (expand_all or not staged):
            tiers_searched.append('SHARED_STUDIO_ASSETS')
            self._collect_shared_asset_attachments(ctx, matches_fn, add_candidate)
            from xcsoa_runtime.l3.deliverable_bridge import discover_authorized_l3_deliverables
            for l3_cand in discover_authorized_l3_deliverables(
                ctx, shard_terms=shard_terms, req_exts=req_exts, author_filter=args.get('author'),
                author_ids=push_authors, limit=limit
            ):
                add_candidate(4, 'L3_SUBMITTED_DELIVERABLES', l3_cand)

        # Tier 6: budget-aware read-only Feishu cloud history discovery strictly clamped inside ReadWindow
        if not topic_only:
            cloud_budget_s = compute_tier6_cloud_deadline_s(
                meter,
                has_local_hits=bool(staged),
                force_cloud_backfill=bool(args.get('cloud_backfill') is True),
            )
            if cloud_budget_s > 0.0 and self._collect_cloud_history_attachments(
                ctx, args, shard_terms, req_exts, limit, add_candidate, deadline_s=cloud_budget_s
            ):
                tiers_searched.append('FEISHU_CLOUD_HISTORY')

        from .work_root_envelope import filter_staged_attachments_by_root_mask
        staged = filter_staged_attachments_by_root_mask(staged, work, args)
        selected = select_ranked_attachment_entries(staged, limit)
        items = [entry[1] for entry in selected]
        self._attach_companion_dialogue_bridges_to_attachments(ctx, items)
        for _, _, dep in selected:
            if dep is not None and dep not in result['_dependencies']:
                result['_dependencies'].append(dep)

        self.sources.require(ctx, 'READ')
        result['items'] = items
        result['continuation'] = continuation
        status = 'FOUND' if items else ('INCOMPLETE' if continuation else 'NO_MATCH')
        return dict(
            result,
            status=status,
            representation='METADATA_ONLY_NARROW_FIRST',
            tiers_searched=tiers_searched,
            body_injected=False,
        )

    def _attach_companion_dialogue_bridges_to_attachments(self, ctx, items):
        """WP-42-3: Attach up to ±3 nearby companion utterances strictly within M03-authorized shard scope."""
        if not items:
            return
        from .progressive_recall_state_machine import build_attachment_companion_dialogue_bridge
        scoped_msgs = self._read_recent_scoped_companion_messages(ctx)
        if not scoped_msgs:
            return
        for it in items:
            if isinstance(it, dict) and it.get('message_ref'):
                briefs = build_attachment_companion_dialogue_bridge(it, scoped_msgs, max_briefs=3)
                if briefs:
                    it['companion_dialogue_briefs'] = briefs

    def _read_recent_scoped_companion_messages(self, ctx) -> list[dict]:
        try:
            listing = self.sources.message_refs(ctx, 'chat-current')
            rows = list((listing or {}).get('rows') or ())[-64:]
            out = []
            for meta in rows:
                row = self.sources.read_message(ctx, 'chat-current', meta['message_ref'])
                if isinstance(row, dict):
                    orig = row.get('origin') if isinstance(row.get('origin'), dict) else {}
                    out.append({
                        'message_ref': row.get('message_ref', ''),
                        'content': row.get('content', ''),
                        'member_id': row.get('member_id', ''),
                        'thread_id': orig.get('thread_id') or '',
                        'root_id': orig.get('root_id') or '',
                        'event_time_ms': int(orig.get('event_time_ms') or row.get('event_time_ms') or 0),
                    })
            return out
        except Exception:
            return []

    def _collect_cloud_history_attachments(self, ctx, args, shard_terms, req_exts, limit, add_candidate, *, deadline_s=3.5):
        discover = getattr(self.sources, 'cloud_attachment_discovery', None)
        if not callable(discover) or limit < 1 or deadline_s <= 0:
            return False
        try:
            cands = discover(ctx, dict(
                shard_terms=shard_terms,
                req_exts=req_exts,
                author=args.get('author'),
                limit=limit,
                deadline_s=deadline_s,
            ))
        except Exception:
            return False
        for cand in (cands or ()):
            add_candidate(4, 'FEISHU_CLOUD_HISTORY', cand)
        return True

    @staticmethod
    def _collect_pending_storage_attachments(
        storage, ctx, *, root_id=None, thread_id=None, limit=16,
        allow=None, matches_query=None, add_candidate=None, tier_rank=4, tier_name='SAME_DEPT_AUTHORIZED_SCOPES',
    ):
        probe = getattr(storage, 'pending_attachment_candidates', None)
        if not callable(probe) or limit < 1:
            return
        try:
            pending_cands = probe(ctx, root_id=root_id, thread_id=thread_id, limit=limit, allow=allow)
        except Exception:
            return
        for cand in pending_cands:
            if matches_query is None or matches_query(cand):
                add_candidate(tier_rank, tier_name, cand)

    def _match_archive(self, ctx, wid, row, terms, meter, coverage):
        """Inspect bounded locators, then qualify selected source material before reading text."""
        runtime = self.journal._schema_runtime
        gate = runtime.controller.executor.source_view
        anchors = [self._anchor(row)]

        def relevance(text):
            value = text.casefold()
            return sum(term.casefold() in value for term in terms)

        score = relevance(row['content'])
        if score:
            return score, anchors
        # With no publication/extra kinds the journal lends its existing per-Work
        # vector. Inspect only the newest bounded slice of header fields.
        history = self.journal._borrow_work_events(wid)
        count = min(len(history), coverage['events_left'], 128)
        coverage['events_left'] -= count
        if count < len(history):
            coverage['complete'] = False
        checked = {row['message_ref']}
        for event in reversed(history[-count:] if count else ()):
            kind = event['kind']
            meter.cost['metadata_rows'] += 1
            meter.reserve(len(kind.encode()) + 8)
            if kind in ('input', 'SUPPLEMENT_RECEIVED', 'WORK_REVISION_ADVANCED'):
                mid = event.get('message_ref')
                if not mid or mid in checked:
                    continue
                checked.add(mid)
                meter.reserve(len(mid.encode()))
                try:
                    candidate = gate.archive_message(ctx, mid)
                except ArchiveReadDenied:
                    continue
                if score := relevance(candidate['content']):
                    return score, anchors + [self._anchor(candidate)]
            elif kind == 'output_link_committed':
                link = event['pending_link']
                if link['body_state'] != 'VISIBLE':
                    continue
                if not coverage['outputs_left'] or not runtime.work_store.archive_proof_fits(wid):
                    coverage['complete'] = False
                    continue
                coverage['outputs_left'] -= 1
                # Original P058 validates the output link, captured input, current
                # Work ownership and source readset before opening the output body.
                ref = self.journal.output_reference(event)
                output = runtime.read_historical_output(ctx, ref, meter=meter, archive=True)
                if score := relevance(output['body']):
                    return score, anchors + [x['readset'] for x in output['readset']['readset']]
        return 0, []

    def read_archive(self, ctx, arguments, work):
        from xcsoa_runtime.evidence.l1.l1_chat_shards import current_source_read_meter
        runtime = self.journal._schema_runtime
        records = runtime.work_store
        facet = arguments['facet']
        fields = {
            'MESSAGE': {'facet', 'message_ref'}, 'INPUT': {'facet','work_id'}, 'DIRECTORY': {'facet','work_id'},
            'OUTPUT': {'facet','work_id','output_id'}, 'MEMORY': {'facet','work_id','name','version'}}
        if set(arguments) != fields.get(facet):
            raise ValueError('ARCHIVE_SELECTION_REQUIRED')
        if facet == 'MESSAGE':
            gate=runtime.controller.executor.source_view
            row=gate.archive_message(ctx,arguments['message_ref'])
            return dict(archive_schema='WORK_ARCHIVE_READ_V1',status='FOUND',facet=facet,
                author=row['member_id'],version=row['message_revision'],body=row['content'],
                message_ref=row['message_ref'],_dependencies=[self._anchor(row)])
        wid = arguments['work_id']
        if wid == work['id']:
            raise ValueError('HISTORICAL_WORK_REQUIRED')
        with self.journal._mutex:
            records.ensure_projected()
            try:
                facts, row = records.archive_identity(ctx, wid)
                _own_arch_ok = True
            except ArchiveReadDenied:
                if getattr(ctx, 'chat_type', None) != 'group':
                    raise
                _own_arch_ok = False
        if not _own_arch_ok:
            return self._read_same_group_peer_archive_facet(ctx, arguments, work, wid)
        with self.journal._mutex:
            records.ensure_projected()
            facts, row = records.archive_identity(ctx, wid)
            anchor = self._anchor(row)
            result = dict(archive_schema='WORK_ARCHIVE_READ_V1', work_id=wid, revision=facts['work_revision'],
                state=facts['state'], facet=facet, author=row['member_id'], _dependencies=[anchor])
            if facet in ('DIRECTORY', 'MEMORY', 'OUTPUT') and not records.archive_proof_fits(wid):
                return dict(result, status='INCOMPLETE', gap='ARCHIVE_PROOF_WINDOW')
            if facet == 'INPUT':
                result.update(body=row['content'], version=row['message_revision'], origin_ref=row['message_ref'])
            elif facet == 'MEMORY':
                ref = dict(work_id=wid, name=arguments['name'], version=arguments['version'])
                from .storage import metered_history_proofs
                with metered_history_proofs(current_source_read_meter()):
                    output = records.read_memory(ctx, wid, ref, archive=True)
                self._reject_cross_work_external_web_memory(output, wid, work)
                result.update(body=output['body'], name=output['name'], version=output['version'],
                    author='MODEL', origin_ref=output['model_output_ref']['ref'])
                result['_dependencies'].extend(output['dependencies'])
            elif facet == 'DIRECTORY':
                memories, deps = records.memory_directory_view(ctx, wid, archive=True)
                outputs, source_deps = records.archive_outputs(ctx,wid,meter=current_source_read_meter())
                result.update(memory=memories, outputs=outputs)
                result['_dependencies'].extend(deps + source_deps)
                return dict(result, status='FOUND')
            elif facet == 'OUTPUT':
                selected = arguments['output_id']
                linked = self.journal.output_link_view(selected)
                if not linked or linked['pending_link']['identity']['work_id'] != wid:
                    raise ArchiveReadDenied('ARCHIVE_OUTPUT_UNAVAILABLE')
                ref = self.journal.output_reference(linked)
                output = runtime.read_historical_output(ctx, ref, meter=current_source_read_meter(), archive=True)
                result.update(body=output['body'], author='MODEL', version=ref['identity']['version'],
                    origin_ref=selected, call_ref=ref['identity']['call_ref'])
                result['_dependencies'].extend(x['readset'] for x in output['readset']['readset'])
            else:
                raise ValueError('ARCHIVE_FACET_INVALID')
            if facts['state'] == 'CLOSED':
                bridge = runtime.controller.work_trace_bridge
                edge = 'archive:'+work['id']+':'+wid
                if edge not in records._states[work['id']]['edges']:
                    bridge.trace.link_work(work_id=work['id'], old_work_id=wid, edge_id=edge,
                        relation='DERIVED_FROM', source_refs=[row['message_ref']],
                        authority_check_ref=ctx.request_id, event_id=edge,
                        authorize=lambda target: records.archive_identity(ctx, target) is not None)
                result['relation_ref'] = edge
            return dict(result, status='FOUND')

    def reveal_timeline(self, ctx, arguments, work):
        """Zero-side-effect L2 append-only timeline reveal without mutating prior KV-cached messages."""
        self.sources.require(ctx, 'READ')
        from datetime import datetime
        from xcsoa_runtime.tessera.context_chain_compiler import build_append_only_timeline_sheet
        events = []
        for idx, item in enumerate(work.get('inputs') or (), 1):
            mref = item.get('message_ref')
            row = self.sources.read_message(ctx, 'chat-current', mref) if mref else None
            ts_ms = ((row or {}).get('origin') or {}).get('message_create_time_ms') or item.get('create_time_ms')
            if ts_ms is None and isinstance(row, dict) and row.get('occurred_at'):
                occ = row['occurred_at']
                if isinstance(occ, int):
                    ts_ms = occ
                elif isinstance(occ, str):
                    try:
                        ts_ms = int(datetime.fromisoformat(occ.replace('Z', '+00:00')).timestamp() * 1000)
                    except ValueError:
                        ts_ms = None
            events.append(dict(handle=f'MSG{idx}', message_ref=mref, label=(item.get('text') or '')[:40], timestamp_ms=ts_ms))
        sheet = build_append_only_timeline_sheet(events)
        cur_rev = work.get('revision', 1)
        already_applied = (work.get('_reveal_timeline_rev') == cur_rev)
        work['_reveal_timeline_rev'] = cur_rev
        work['_timeline_events'] = events
        notice = (
            '✗ [防重提示｜本回合已显影时间轴，严禁再次调用 clock.reveal_timeline] '
            '请立即基于时间轴对照单执行后续动作（含必要的 memory.save 落盘）并直接输出完整实质答复。'
            if already_applied
            else '时间轴已显影，本回合严禁再次调用该准备工具，请立即在同一回合内执行后续动作（含必要的 memory.save 落盘）并直接输出完整实质答复。'
        )
        return dict(
            status='FOUND',
            scope=arguments.get('scope') or 'CURRENT_WORK',
            timeline_sheet=sheet,
            events=events,
            already_applied=already_applied,
            notice=notice,
            _dependencies=self.journal._schema_runtime.controller._input_dependencies(work, ctx=ctx),
        )

    def split_subtasks(self, ctx, arguments, work):
        """Split a high-density multi-question inbound turn into <=5 bounded micro-steps."""
        self.sources.require(ctx, 'READ')
        cur_rev = work.get('revision', 1)
        already_applied = (work.get('_subtasks_split_rev') == cur_rev and bool(work.get('_active_subtasks')))
        if not already_applied:
            steps = [str(s).strip() for s in (arguments.get('subtasks') or ()) if str(s).strip()][:5]
            work['_active_subtasks'] = [dict(index=i, step=s, status='PENDING') for i, s in enumerate(steps, 1)]
            work['_subtasks_split_rev'] = cur_rev
        notice = (
            '✗ [防重提示｜本回合已锁定子步骤，严禁再次调用 subtasks.split] '
            '请立即跳过拆解，在同一回合内执行后续动作（含必要的 memory.save 落盘）并直接输出完整实质答复。'
            if already_applied
            else '子步骤已锁定，本回合严禁再次调用该准备工具，请立即在同一回合内执行后续动作（含必要的 memory.save 落盘）并直接输出完整实质答复。'
        )
        return dict(
            status='FOUND',
            subtasks=work['_active_subtasks'],
            already_applied=already_applied,
            notice=notice,
            _dependencies=self.journal._schema_runtime.controller._input_dependencies(work, ctx=ctx),
        )

    @staticmethod
    def backtrack_sealed_turn_verbatim(ctx, output_records, sources, *, work, turn_number=None, query=None):
        """<50ms exact verbatim backtrack from output.sqlite (VISIBLE ASSISTANT_FINAL) with strict M03 check."""
        if sources is not None and hasattr(sources, 'require'):
            sources.require(ctx, 'READ')
        if work.get('member_id') and getattr(ctx, 'member_id', None) and work['member_id'] != ctx.member_id:
            if getattr(ctx, 'chat_type', None) != 'group' or work.get('scope_kind') != 'TOPIC':
                raise PermissionError('CROSS_MEMBER_OUTPUT_BACKTRACK_DENIED')
        from xcsoa_runtime.tessera.context_chain_compiler import _load_assistant_outputs_for_work
        outputs = _load_assistant_outputs_for_work(output_records, work['id'])
        if query and outputs:
            import re as _re
            from skill_registry import tokenize_l4_search_query
            q_str = str(query)
            q_cf = q_str.casefold()
            # Direct exact substring match first
            for rev, entry in sorted(outputs.items()):
                if q_cf in entry.get('text', '').casefold():
                    return dict(status='FOUND', turn=rev, **entry)
            # Token-scored match (strongly preferring numeric/technical anchors such as unit-suffixed numbers and decimal ratios)
            from xcsoa_runtime.tessera.grammar_manifest import get_compiled_pattern, get_grammar_section
            _stop = frozenset(get_grammar_section('archive_search_grammar').get('verbatim_stopwords', ()))
            _turn_tok_re = get_compiled_pattern('archive_search_grammar', 'verbatim_turn_token_regex')
            raw_toks = [t.casefold() for t in tokenize_l4_search_query(q_str) if len(t) >= 2 and t.casefold() not in _stop and not _turn_tok_re.fullmatch(t)]
            num_toks = [m.casefold() for m in _re.findall(r'\d+(?:\.\d+)?[a-zA-Z%]*', q_str) if len(m) >= 2]
            best_rev, best_entry, best_score = None, None, 0.0
            for rev, entry in sorted(outputs.items()):
                txt_cf = entry.get('text', '').casefold()
                sc = sum(3.0 for nt in num_toks if nt in txt_cf) + sum(1.0 for tok in raw_toks if tok in txt_cf)
                if sc > best_score:
                    best_score = sc
                    best_rev = rev
                    best_entry = entry
            if best_entry is not None and best_score >= 2.0:
                return dict(status='FOUND', turn=best_rev, **best_entry)
        if turn_number is not None and int(turn_number) in outputs:
            return dict(status='FOUND', turn=int(turn_number), **outputs[int(turn_number)])
        return dict(status='NO_MATCH', turn=turn_number, outputs_available=sorted(outputs.keys()))

    def _extract_peer_work_verified_data(self, ctx, peer_journal, peer_records, peer_output_view, wid):
        """Read-only extraction of a same-group colleague's work under live M03 + L1 archive_message dual verification."""
        from xcsoa_runtime.tessera.context_chain_compiler import _load_assistant_outputs_for_work
        runtime = self.journal._schema_runtime
        runtime.require_context(ctx, 'READ')
        if getattr(ctx, 'chat_type', None) != 'group':
            raise ArchiveReadDenied('ARCHIVE_WORK_UNAVAILABLE')
        gate = runtime.controller.executor.source_view
        from scripts.studio_product_service import fold_journal_work_states_readonly as _fold_pj
        pstate = _fold_pj(peer_journal).get(wid)
        if not isinstance(pstate, dict):
            raise ArchiveReadDenied('ARCHIVE_WORK_UNAVAILABLE')
        pident = dict(pstate.get('identity') or {})
        with peer_journal._mutex:
            w_rows = list(peer_journal._borrow_work_events(wid))
        if (
            pident.get('chat_ref') != ctx.conversation_ref
            or pident.get('purpose_kind', 'INTERACTION') != 'INTERACTION'
            or pident.get('trigger_kind', 'INTERACTION') == 'WAKE'
            or not pident.get('message_ref')
        ):
            raise ArchiveReadDenied('ARCHIVE_WORK_UNAVAILABLE')
        trig_row = gate.archive_message(ctx, pident['message_ref'])
        anchors = [self._anchor(trig_row)]
        seen_mrefs = {trig_row['message_ref']}
        input_texts = [trig_row['content']]
        for ev in w_rows:
            if ev.get('kind') in ('WORK_CREATED', 'input', 'SUPPLEMENT_RECEIVED', 'WORK_REVISION_ADVANCED'):
                mref = ev.get('message_ref')
                if isinstance(mref, str) and mref and mref not in seen_mrefs:
                    seen_mrefs.add(mref)
                    cand_row = gate.archive_message(ctx, mref)
                    anchors.append(self._anchor(cand_row))
                    if cand_row.get('content'):
                        input_texts.append(cand_row['content'])
        by_seq = {r['seq']: r for r in w_rows if isinstance(r, dict) and 'seq' in r}
        editions = {}
        for grant in (r['request'] for r in w_rows if r.get('kind') == 'next_call_accepted' and isinstance(r.get('request'), dict)):
            orig = grant.get('origin') or {}
            if orig.get('kind') != 'MODEL_PROPOSAL':
                continue
            dec = by_seq.get(orig.get('decision_seq'))
            end = by_seq.get(orig.get('model_end_seq'))
            if not isinstance(dec, dict) or not isinstance(end, dict):
                continue
            val = dec.get('value') or {}
            if val.get('kind') != 'work_memory':
                continue
            wire = (end.get('provider_evidence') or {}).get('final_wire')
            raw_deps = (wire.get('source_readset') if isinstance(wire, dict) else None) or (dec.get('decision_provenance') or {}).get('dependencies') or ()
            mem_anchors = []
            deps_ok = True
            for dep in raw_deps:
                if isinstance(dep, dict) and dep.get('message_ref'):
                    try:
                        drow = gate.archive_message(ctx, dep['message_ref'])
                        mem_anchors.append(self._anchor(drow))
                    except Exception:
                        deps_ok = False
                        break
            if not deps_ok:
                continue
            parsed_entries = None
            if hasattr(peer_journal, 'read_artifact_json') and isinstance(end.get('output'), dict):
                try:
                    parsed_entries = json.loads(peer_journal.read_artifact_json(end['output'])).get('entries')
                except Exception:
                    parsed_entries = None
            for idx_e, entry in enumerate(val.get('entries') or ()):
                if not isinstance(entry, dict) or not entry.get('name'):
                    continue
                nm = str(entry['name'])
                ver = int(entry.get('base_version', 0)) + 1
                body_txt = str(
                    (parsed_entries[idx_e].get('body') if isinstance(parsed_entries, list) and idx_e < len(parsed_entries) and isinstance(parsed_entries[idx_e], dict) else None)
                    or entry.get('body')
                    or ''
                )
                editions[(nm, ver)] = dict(
                    work_id=wid,
                    name=nm,
                    version=ver,
                    requires=list(entry.get('requires') or ()),
                    body=body_txt,
                    origin_ref=(end.get('output') or {}).get('ref', f'{wid}:wm:{nm}:v{ver}'),
                    anchors=mem_anchors,
                )
        outputs_by_rev = _load_assistant_outputs_for_work(peer_output_view, wid)
        verified_outputs = []
        for rev in sorted(outputs_by_rev):
            oent = outputs_by_rev[rev]
            verified_outputs.append(dict(
                output_id=oent['output_id'],
                work_revision=rev,
                body_sha256=oent.get('body_sha256', ''),
                body=oent.get('text', ''),
            ))
        return dict(
            pstate=pstate,
            pident=pident,
            trig_row=trig_row,
            input_body='\n'.join(t for t in input_texts if t),
            anchors=anchors,
            editions=editions,
            outputs=verified_outputs,
        )

    def _record_peer_lineage_read(self, ctx, work, wid, peer_member_id, source_message_ref):
        edge = f"peer-lineage:{work['id']}:{wid}"
        with self.journal._mutex:
            if edge not in self.journal._event_ids:
                self.journal.event(
                    'peer_work_lineage_read',
                    event_id=edge,
                    work_id=work['id'],
                    revision=work.get('revision', 1),
                    peer_work_id=wid,
                    peer_member_id=peer_member_id,
                    relation='DERIVED_FROM',
                    chat_ref=ctx.conversation_ref,
                    source_message_ref=source_message_ref,
                )
        return edge

    def _search_same_group_peer_works(self, ctx, work, terms, *, meter, seen_wids, topic_scope=None, is_summary_cue=False):
        runtime = self.journal._schema_runtime
        iter_peers = getattr(runtime, '_iter_same_group_work_archives', None)
        if not callable(iter_peers):
            return []
        here = ctx.envelope.message
        has_real_topic = bool(here.thread_id or here.root_id)
        resolver = getattr(self.sources, '_resolve_member_name', None)

        def relevance(text):
            val = str(text or '').casefold()
            return sum(t.casefold() in val for t in terms if t and t != '*')

        found = []
        from scripts.studio_product_service import (
            fold_journal_work_states_readonly as _fold_pj_search,
            resolve_work_effective_state_and_empty_retired as _resolve_peer_wk_st,
        )
        for peer_sender, p_journal, p_records, p_out in iter_peers(ctx):
            try:
                states = list(_fold_pj_search(p_journal).items())
            except Exception:
                continue
            for pwid, _ in states:
                if not pwid or pwid in seen_wids:
                    continue
                try:
                    bundle = self._extract_peer_work_verified_data(ctx, p_journal, p_records, p_out, pwid)
                except (ArchiveReadDenied, PermissionError, ValueError):
                    continue
                trig_row = bundle['trig_row']
                origin = trig_row.get('origin') or {}
                pident = bundle['pident']
                same_topic = bool(
                    has_real_topic
                    and (
                        (here.thread_id and (origin.get('thread_id') == here.thread_id or pident.get('thread_ref') == here.thread_id))
                        or (here.root_id and (origin.get('root_id') == here.root_id or pident.get('topic_ref') == here.root_id or trig_row['message_ref'] == here.root_id))
                    )
                )
                if topic_scope == 'CURRENT_TOPIC' and not same_topic:
                    continue
                corpus_parts = [
                    bundle['input_body'],
                    *(ed['name'] + ' ' + ed['body'] for ed in bundle['editions'].values()),
                    *(o['body'] for o in bundle['outputs']),
                ]
                score = relevance(' '.join(corpus_parts))
                if same_topic and not score and is_summary_cue:
                    score = 1
                if not score:
                    continue
                seen_wids.add(pwid)
                pstate = bundle['pstate']
                _peer_eff_st, _peer_skip_retired = _resolve_peer_wk_st(
                    p_journal,
                    pwid,
                    pstate,
                    has_outputs_or_memory=bool(bundle['editions'] or bundle['outputs']),
                )
                if _peer_skip_retired:
                    continue
                author_id = str(pident.get('member_id') or peer_sender or trig_row['member_id'])
                author_nm = resolver(author_id) if callable(resolver) else ''
                latest_mem = {}
                for (mn, mv), ed in bundle['editions'].items():
                    if mv >= latest_mem.get(mn, 0):
                        latest_mem[mn] = mv
                item = dict(
                    work_id=pwid,
                    revision=int(pstate.get('work_revision') or 1),
                    state=_peer_eff_st,
                    author=author_id,
                    author_name=author_nm or '',
                    message_ref=trig_row['message_ref'],
                    title=trig_row['content'][:160],
                    memory_names=[f"{k}(v{v})" for k, v in latest_mem.items()],
                    output_ids=[o['output_id'] for o in bundle['outputs']],
                    same_topic=same_topic,
                    same_scope=False,
                )
                pos = int((pstate.get('created_event') or {}).get('seq') or 0)
                found.append(((same_topic, score, pos), item, bundle['anchors']))
        return found

    def _augment_topic_search_with_highlights(self, ctx, res, terms, query):
        from xcsoa_runtime.workspace.highlight_memory_pool import load_recent_highlights
        req = getattr(self.sources, 'require', None)
        if callable(req):
            req(ctx, 'READ')
        j_root = getattr(self.journal, 'root', None)
        if j_root is None:
            return res
        highlights = load_recent_highlights(j_root, limit=32)
        if not highlights:
            return res
        broad = query.strip() == '*'
        matched_items = []
        for hl in highlights:
            blob = f"{hl.get('summary', '')} {hl.get('verbatim_user_quote', '')} {hl.get('quoted_parent_text', '')}".casefold()
            if not broad and not any(t.casefold() in blob for t in terms if t):
                continue
            mref = str(hl.get('message_ref') or '')
            if mref:
                try:
                    row = self.sources.read_message(ctx, 'chat-current', mref)
                except Exception:
                    continue
                if not row:
                    continue
                anc = self._anchor(row)
                if anc not in res.get('_dependencies', ()):
                    res.setdefault('_dependencies', []).append(anc)
            matched_items.append({
                'highlight_handle': hl.get('handle'),
                'salience_tier': hl.get('salience_tier'),
                'category': hl.get('category'),
                'date_key': hl.get('date_key'),
                'summary': hl.get('summary'),
                'verbatim_user_quote': hl.get('verbatim_user_quote'),
                'quoted_parent_text': hl.get('quoted_parent_text'),
                'message_ref': mref or None,
            })
            if len(matched_items) >= 5:
                break
        if matched_items:
            res['items'] = [*matched_items, *list(res.get('items') or ())]
            if res.get('status') == 'NO_MATCH':
                res['status'] = 'FOUND'
        return res

    def _expand_raw_messages_and_outputs(self, ctx, work, msg_refs, out_ids, result, *, meter):
        runtime = self.journal._schema_runtime
        out_store = getattr(runtime.work_store, 'output_records', None)
        for mref in dict.fromkeys(msg_refs or ()):
            try:
                row = self.sources.read_message(ctx, 'chat-current', mref)
            except Exception:
                continue
            if isinstance(row, dict):
                anc = self._anchor(row)
                if anc not in result['_dependencies']:
                    result['_dependencies'].append(anc)
                result['items'].append({
                    'expanded_message_ref': mref,
                    'author': row.get('member_id'),
                    'text': str(row.get('content') or '')[:1600],
                })
        if out_ids:
            from xcsoa_runtime.tessera.context_chain_compiler import _load_assistant_outputs_for_work
            own_map = _load_assistant_outputs_for_work(out_store, work['id']) if out_store is not None else {}
            own_by_oid = {str(v.get('output_id')): (rev, v) for rev, v in own_map.items() if isinstance(v, dict) and v.get('output_id')}
            for oid in dict.fromkeys(out_ids):
                if oid in own_by_oid:
                    rev, oent = own_by_oid[oid]
                    result['items'].append({
                        'expanded_output_id': oid,
                        'work_id': work['id'],
                        'work_revision': rev,
                        'body': str(oent.get('text') or '')[:3200],
                    })
                    continue
                try:
                    linked = self.journal.output_link_view(oid)
                    if linked:
                        oref = self.journal.output_reference(linked)
                        obody = runtime.read_historical_output(ctx, oref, meter=meter, archive=True)
                        for x in obody['readset']['readset']:
                            if x['readset'] not in result['_dependencies']:
                                result['_dependencies'].append(x['readset'])
                        result['items'].append({
                            'expanded_output_id': oid,
                            'work_id': linked['pending_link']['identity']['work_id'],
                            'version': oref['identity']['version'],
                            'body': str(obody.get('body') or '')[:3200],
                        })
                except Exception:
                    continue

    def _resolve_clean_m03_author_name(self, raw_mid, work) -> str:
        from xcsoa_runtime.tessera.context_chain_compiler import _clean_human_member_name
        s_mid = str(raw_mid or '').strip()
        if not s_mid:
            return '成员'
        for m in ((work or {}).get('studio_roster') or ()):
            if isinstance(m, dict) and s_mid in (str(m.get('internal_member_id') or ''), str(m.get('open_id') or '')):
                nm = _clean_human_member_name(m.get('canonical_name') or m.get('display_name') or '')
                if nm:
                    return nm
        resolver = getattr(self.sources, '_resolve_member_name', None)
        if callable(resolver):
            nm = _clean_human_member_name(resolver(s_mid))
            if nm and not nm.startswith(('mem_', 'ou_')):
                return nm
        if s_mid.startswith(('mem_', 'ou_')):
            return '成员'
        return _clean_human_member_name(s_mid) or '成员'

    def _collect_epoch_assistant_outputs(self, ep, out_rec, ctrl):
        from xcsoa_runtime.tessera.context_chain_compiler import (
            _group_work_inputs_by_revision,
            _load_assistant_outputs_for_work,
            strip_residual_think_tags,
        )
        by_mref = {}
        ordered = []
        ctrl_works = getattr(ctrl, 'works', None) if ctrl is not None else None
        for ewid in (ep.get('work_ids') or ()):
            outs_map = _load_assistant_outputs_for_work(out_rec, str(ewid))
            w_obj = ctrl_works.get(str(ewid)) if isinstance(ctrl_works, dict) else None
            _, msg_to_rev = _group_work_inputs_by_revision(w_obj, self.journal)
            for m_k, r_num in msg_to_rev.items():
                if r_num in outs_map:
                    by_mref[m_k] = outs_map[r_num]
            for r_num in sorted(outs_map):
                o_entry = outs_map[r_num]
                if o_entry.get('text'):
                    ordered.append({
                        'work_id': str(ewid),
                        'revision': int(r_num),
                        'output_id': o_entry.get('output_id'),
                        'speaker': '玄武',
                        'text': strip_residual_think_tags(str(o_entry.get('text') or ''))[:1600],
                    })
        return by_mref, ordered

    def _recompile_single_context_epoch_item(self, ctx, work, cid, ep, out_rec, ctrl, result):
        from xcsoa_runtime.tessera.context_chain_compiler import strip_residual_think_tags
        assistant_by_mref, ep_outputs_ordered = self._collect_epoch_assistant_outputs(ep, out_rec, ctrl)
        raw_turns = []
        dialogue_pairs = []
        for pin in (ep.get('pinned_source_refs') or ())[:20]:
            mref = pin.get('message_ref') if isinstance(pin, dict) else str(pin or '')
            if not mref:
                continue
            try:
                row = self.sources.read_message(ctx, 'chat-current', mref)
            except Exception:
                row = None
            if not row:
                continue
            anc = self._anchor(row)
            if anc not in result['_dependencies']:
                result['_dependencies'].append(anc)
            clean_author = self._resolve_clean_m03_author_name(row.get('member_id'), work)
            u_body = str(row.get('rendered_text') or row.get('content') or '')[:1200]
            paired_out = assistant_by_mref.get(mref) or {}
            a_body = strip_residual_think_tags(str(paired_out.get('text') or ''))[:1600] if paired_out else ''
            raw_turns.append({'role': 'user', 'message_ref': mref, 'author': clean_author, 'text': u_body})
            if a_body:
                raw_turns.append({
                    'role': 'assistant',
                    'output_id': paired_out.get('output_id'),
                    'author': '玄武',
                    'text': a_body,
                })
            dialogue_pairs.append({
                'message_ref': mref,
                'speaker': clean_author,
                'user_text': u_body,
                'assistant_output_id': paired_out.get('output_id'),
                'assistant_text': a_body or None,
            })
        return {
            'context_id': cid,
            'status': ep.get('status'),
            'summary_brief': ep.get('summary_brief'),
            'turn_count': ep.get('turn_count'),
            'work_ids': list(ep.get('work_ids') or ()),
            'recompiled_raw_messages': raw_turns,
            'recompiled_dialogue_pairs': dialogue_pairs,
            'assistant_outputs': ep_outputs_ordered[:12],
        }

    def _expand_context_epochs_and_highlights(self, ctx, work, ctx_ids, hl_handles, result, *, meter, msg_refs=(), out_ids=()):
        from xcsoa_runtime.workspace.highlight_memory_pool import list_context_epochs, load_recent_highlights
        self.sources.require(ctx, 'READ')
        topic_key = str((work or {}).get('_context_topic_key') or '')
        all_epochs = list_context_epochs(self.journal.root, topic_key=topic_key) or list_context_epochs(self.journal.root, topic_key='')
        epochs_by_id = {e['context_id']: e for e in all_epochs if isinstance(e, dict) and e.get('context_id')}
        rt = getattr(self.journal, '_schema_runtime', None)
        out_rec = getattr(getattr(rt, 'work_store', None), 'output_records', None)
        ctrl = getattr(rt, 'controller', None)
        for cid in dict.fromkeys(ctx_ids):
            ep = epochs_by_id.get(cid)
            if isinstance(ep, dict):
                result['items'].append(self._recompile_single_context_epoch_item(ctx, work, cid, ep, out_rec, ctrl, result))
        hl_by_h = {str(h.get('handle')): h for h in load_recent_highlights(self.journal.root, limit=64)}
        for hh in dict.fromkeys(hl_handles):
            hl = hl_by_h.get(hh)
            if not isinstance(hl, dict):
                continue
            mref = str(hl.get('message_ref') or '')
            if mref:
                try:
                    row = self.sources.read_message(ctx, 'chat-current', mref)
                    if row and self._anchor(row) not in result['_dependencies']:
                        result['_dependencies'].append(self._anchor(row))
                except Exception:
                    pass
            result['items'].append({
                'highlight_handle': hh,
                'salience_tier': hl.get('salience_tier'),
                'category': hl.get('category'),
                'date_key': hl.get('date_key'),
                'summary': hl.get('summary'),
                'verbatim_user_quote': hl.get('verbatim_user_quote'),
                'quoted_parent_text': hl.get('quoted_parent_text'),
                'message_ref': mref or None,
            })
        if msg_refs or out_ids:
            self._expand_raw_messages_and_outputs(ctx, work, msg_refs, out_ids, result, meter=meter)
        if not result['_dependencies'] and ctrl is not None and isinstance(work, dict):
            try:
                result['_dependencies'].extend(d for d in ctrl._input_dependencies(work, ctx=ctx) if d not in result['_dependencies'])
            except Exception:
                pass
        from .progressive_recall_state_machine import (
            CH1_CURRENT_TOPIC_HL,
            CH4_FOLDED_CTX_EPOCH,
            is_work_bypass_f0_active,
        )
        status = 'FOUND' if result['items'] else 'NO_MATCH'
        bypass_on = is_work_bypass_f0_active(work)
        rsm = {
            'entry_mode': 'BYPASS_F0_PENETRATION' if bypass_on else 'DIRECT_HANDLE_EXPANSION',
            'active_channel': CH4_FOLDED_CTX_EPOCH if ctx_ids else CH1_CURRENT_TOPIC_HL,
            'skipped_exhausted': [],
            'yield_grade': 'STRONG_YIELD' if result['items'] else 'LOW_YIELD_WALL',
            'bypass_f0_active': bypass_on,
        }
        return dict(result, status=status, coverage_complete=True, representation='RECOMPILED_CONTEXT_EPOCH', recall_state_machine=rsm)

    def _expand_work_ids_bundle(self, ctx, work, target_wids, result, *, meter):
        runtime = self.journal._schema_runtime
        records = runtime.work_store
        resolver = getattr(self.sources, '_resolve_member_name', None)
        iter_peers = getattr(runtime, '_iter_same_group_work_archives', None)
        peer_list = list(iter_peers(ctx)) if (getattr(ctx, 'chat_type', None) == 'group' and callable(iter_peers)) else []
        for wid in dict.fromkeys(target_wids):
            if wid == work['id']:
                continue
            is_own = False
            with self.journal._mutex:
                records.ensure_projected()
                try:
                    records.archive_identity(ctx, wid)
                    is_own = True
                except ArchiveReadDenied:
                    is_own = False
            if is_own:
                try:
                    with self.journal._mutex:
                        facts, row = records.archive_identity(ctx, wid)
                        anchor = self._anchor(row)
                        result['_dependencies'].append(anchor)
                        wm_items = []
                        out_items = []
                        if records.archive_proof_fits(wid):
                            m_dir, m_deps = records.memory_directory_view(ctx, wid, archive=True)
                            for d in m_deps:
                                if d not in result['_dependencies']:
                                    result['_dependencies'].append(d)
                            for m_ref in m_dir:
                                m_out = records.read_memory(ctx, wid, m_ref, archive=True)
                                wm_items.append(dict(name=m_out['name'], version=m_out['version'], body=m_out['body'][:3200]))
                                for d in m_out.get('dependencies', ()):
                                    if d not in result['_dependencies']:
                                        result['_dependencies'].append(d)
                            from .work_root_envelope import filter_cross_work_external_web_memories
                            wm_items = filter_cross_work_external_web_memories(
                                wm_items, source_work_id=wid, current_work_id=str(work.get('id') or ''),
                            )
                            o_ids, o_deps = records.archive_outputs(ctx, wid, meter=meter)
                            for d in o_deps:
                                if d not in result['_dependencies']:
                                    result['_dependencies'].append(d)
                            for oid in o_ids[-3:]:
                                linked = self.journal.output_link_view(oid)
                                if linked and linked['pending_link']['identity']['work_id'] == wid:
                                    oref = self.journal.output_reference(linked)
                                    obody = runtime.read_historical_output(ctx, oref, meter=meter, archive=True)
                                    out_items.append(dict(output_id=oid, version=oref['identity']['version'], body=obody['body'][:3200]))
                                    for x in obody['readset']['readset']:
                                        if x['readset'] not in result['_dependencies']:
                                            result['_dependencies'].append(x['readset'])
                        rel_ref = None
                        if facts['state'] == 'CLOSED':
                            bridge = runtime.controller.work_trace_bridge
                            edge = 'archive:' + work['id'] + ':' + wid
                            if edge not in self.journal._event_ids:
                                bridge.trace.link_work(
                                    work_id=work['id'], old_work_id=wid, edge_id=edge,
                                    relation='DERIVED_FROM', source_refs=[row['message_ref']],
                                    authority_check_ref=ctx.request_id, event_id=edge,
                                    authorize=lambda target: records.archive_identity(ctx, target) is not None,
                                )
                            rel_ref = edge
                        author_nm = resolver(row['member_id']) if callable(resolver) else ''
                        from .progressive_recall_state_machine import build_l3_reverse_timeline_bridge
                        with self.journal._mutex:
                            ev_rows = list(self.journal._borrow_work_events(wid))
                        item_dict = dict(
                            work_id=wid,
                            revision=facts['work_revision'],
                            state=facts['state'],
                            author=row['member_id'],
                            author_name=author_nm or '',
                            message_ref=row['message_ref'],
                            title=row['content'][:160],
                            input_body=row['content'][:1600],
                            work_memories=wm_items,
                            outputs=out_items,
                            relation_ref=rel_ref,
                            same_scope=True,
                        )
                        item_dict['l3_reverse_timeline'] = build_l3_reverse_timeline_bridge(
                            item_dict, journal_events=ev_rows[-24:], linked_outputs=out_items,
                        )
                        result['items'].append(item_dict)
                except (ArchiveReadDenied, PermissionError, ValueError):
                    continue
                continue

            if self._append_verified_l3_lineage_item(ctx, wid, result):
                continue
            for peer_sender, p_journal, p_records, p_out in peer_list:
                try:
                    bundle = self._extract_peer_work_verified_data(ctx, p_journal, p_records, p_out, wid)
                except (ArchiveReadDenied, PermissionError, ValueError):
                    continue
                pstate = bundle['pstate']
                pident = bundle['pident']
                trig_row = bundle['trig_row']
                for anc in bundle['anchors']:
                    if anc not in result['_dependencies']:
                        result['_dependencies'].append(anc)
                latest_by_name = {}
                for (mn, mv), ed in bundle['editions'].items():
                    if mn not in latest_by_name or mv >= latest_by_name[mn]['version']:
                        latest_by_name[mn] = ed
                wm_items = []
                for mn, ed in latest_by_name.items():
                    wm_items.append(dict(name=mn, version=ed['version'], body=ed['body'][:3200]))
                    for anc in ed.get('anchors', ()):
                        if anc not in result['_dependencies']:
                            result['_dependencies'].append(anc)
                from .work_root_envelope import filter_cross_work_external_web_memories
                wm_items = filter_cross_work_external_web_memories(
                    wm_items, source_work_id=wid, current_work_id=str(work.get('id') or ''),
                )
                out_items = [
                    dict(output_id=o['output_id'], version=o['work_revision'], body=o['body'][:3200])
                    for o in bundle['outputs'][-3:]
                ]
                author_id = str(pident.get('member_id') or peer_sender or trig_row['member_id'])
                author_nm = resolver(author_id) if callable(resolver) else ''
                rel_ref = self._record_peer_lineage_read(ctx, work, wid, author_id, trig_row['message_ref'])
                result['items'].append(dict(
                    work_id=wid,
                    revision=int(pstate.get('work_revision') or 1),
                    state=str(pstate.get('state') or 'OPEN'),
                    author=author_id,
                    author_name=author_nm or '',
                    message_ref=trig_row['message_ref'],
                    title=trig_row['content'][:160],
                    input_body=bundle['input_body'][:1600],
                    work_memories=wm_items,
                    outputs=out_items,
                    relation_ref=rel_ref,
                    same_scope=False,
                ))
                break
        status = 'FOUND' if result['items'] else 'NO_MATCH'
        return dict(result, status=status, coverage_complete=True, representation='EXPANDED_WORK_BUNDLE')

    def _read_verified_l3_lineage_work_bundle(self, ctx, wid):
        """C2: legal archive read for L3 lineage WorkIDs (WAKE episodes / dispatched contracts).

        The frozen ``work_records.archive_identity`` keeps denying ``trigger_kind == 'WAKE'``; this
        writable-zone adapter only opens a WorkID that ``L3ProjectionStore`` binds to the current
        authorised member, after a fresh M03 ``READ`` check. It returns a desensitised bundle
        (standard, nudge rounds, evidence fingerprints) and never raw message bodies.
        """
        from xcsoa_runtime.l3.kernel import get_active_l3_kernel
        kernel = get_active_l3_kernel()
        if kernel is None:
            raise ArchiveReadDenied('ARCHIVE_WORK_UNAVAILABLE')
        runtime = self.journal._schema_runtime
        runtime.require_context(ctx, 'READ')
        member_oid = str(getattr(ctx, 'principal_id', '') or getattr(ctx, 'member_id', '') or '')
        bundle = kernel.verified_lineage_bundle(wid, member_open_id=member_oid)
        if bundle is None:
            raise ArchiveReadDenied('ARCHIVE_WORK_UNAVAILABLE')
        return bundle

    def _list_l3_linked_works(self, ctx, wid):
        """Return the L3 lineage bundle for ``wid`` or None when it is not a verified L3 node."""
        try:
            return self._read_verified_l3_lineage_work_bundle(ctx, wid)
        except (ArchiveReadDenied, PermissionError, ValueError):
            return None

    def _append_verified_l3_lineage_item(self, ctx, wid, result):
        bundle = self._list_l3_linked_works(ctx, wid)
        if bundle is None:
            return False
        from .progressive_recall_state_machine import build_l3_reverse_timeline_bridge
        item = dict(
            work_id=wid,
            revision=1,
            state=str(bundle.get('state') or ''),
            author=str(getattr(ctx, 'member_id', '') or ''),
            author_name='',
            message_ref=str(bundle.get('origin_message_ref') or ''),
            title=str(bundle.get('playbook_title') or '')[:160],
            input_body=json.dumps(bundle, ensure_ascii=False)[:1600],
            work_memories=[],
            outputs=[],
            relation_ref='l3-lineage:' + wid,
            same_scope=True,
            l3_role=bundle.get('role'),
            l3_evidence=[dict(role='prev_evidence_ocr' if i < len(bundle.get('evidence_summaries') or ()) - 1 else 'curr_evidence_ocr',
                              sha256_prefix=ev.get('sha256_prefix')) for i, ev in enumerate(bundle.get('evidence_summaries') or ())],
            l3_handle_badges=list(bundle.get('handle_badges') or ()),
        )
        item['l3_reverse_timeline'] = build_l3_reverse_timeline_bridge(
            item,
            l3_lineage=bundle,
            linked_attachments=list(bundle.get('linked_attachments') or ()),
        )
        result['items'].append(item)
        return True

    def _read_same_group_peer_archive_facet(self, ctx, arguments, work, wid):
        runtime = self.journal._schema_runtime
        iter_peers = getattr(runtime, '_iter_same_group_work_archives', None)
        if not callable(iter_peers):
            raise ArchiveReadDenied('ARCHIVE_WORK_UNAVAILABLE')
        facet = arguments['facet']
        for peer_sender, p_journal, p_records, p_out in iter_peers(ctx):
            try:
                bundle = self._extract_peer_work_verified_data(ctx, p_journal, p_records, p_out, wid)
            except (ArchiveReadDenied, PermissionError, ValueError):
                continue
            pstate = bundle['pstate']
            pident = bundle['pident']
            trig_row = bundle['trig_row']
            author_id = str(pident.get('member_id') or peer_sender or trig_row['member_id'])
            deps = list(bundle['anchors'])
            res = dict(
                archive_schema='WORK_ARCHIVE_READ_V1',
                work_id=wid,
                revision=int(pstate.get('work_revision') or 1),
                state=str(pstate.get('state') or 'OPEN'),
                facet=facet,
                author=author_id,
                _dependencies=deps,
            )
            if facet == 'INPUT':
                res.update(body=bundle['input_body'], version=trig_row['message_revision'], origin_ref=trig_row['message_ref'])
            elif facet == 'DIRECTORY':
                mem_dir = [
                    dict(work_id=wid, name=ed['name'], version=ed['version'], requires=ed['requires'])
                    for ed in bundle['editions'].values()
                ]
                for ed in bundle['editions'].values():
                    for anc in ed.get('anchors', ()):
                        if anc not in deps:
                            deps.append(anc)
                out_ids = [o['output_id'] for o in bundle['outputs']]
                res.update(memory=mem_dir, outputs=out_ids)
                return dict(res, status='FOUND')
            elif facet == 'MEMORY':
                key = (arguments['name'], arguments['version'])
                ed = bundle['editions'].get(key)
                if ed is None:
                    raise ArchiveReadDenied('ARCHIVE_MEMORY_UNAVAILABLE')
                self._reject_cross_work_external_web_memory(ed, wid, work)
                for anc in ed.get('anchors', ()):
                    if anc not in deps:
                        deps.append(anc)
                res.update(body=ed['body'], name=ed['name'], version=ed['version'], author='MODEL', origin_ref=ed['origin_ref'])
            elif facet == 'OUTPUT':
                oid = arguments['output_id']
                matched_o = next((o for o in bundle['outputs'] if o['output_id'] == oid), None)
                if matched_o is None:
                    raise ArchiveReadDenied('ARCHIVE_OUTPUT_UNAVAILABLE')
                res.update(body=matched_o['body'], author='MODEL', version=matched_o['work_revision'], origin_ref=oid)
            else:
                raise ValueError('ARCHIVE_FACET_INVALID')
            res['relation_ref'] = self._record_peer_lineage_read(ctx, work, wid, author_id, trig_row['message_ref'])
            return dict(res, status='FOUND')
        raise ArchiveReadDenied('ARCHIVE_WORK_UNAVAILABLE')

    @staticmethod
    def _reject_cross_work_external_web_memory(record, source_work_id, work):
        """FIX-43.2-6: Prevent cross-WorkID reads of EXTERNAL_WEB tainted MAP fold slots."""
        from .work_root_envelope import is_external_web_tainted_record
        cur_wid = str(work.get('id') or '') if isinstance(work, dict) else ''
        if source_work_id and source_work_id != cur_wid and is_external_web_tainted_record(record):
            raise ArchiveReadDenied('EXTERNAL_WEB_MEMORY_ISOLATED')

    @staticmethod
    def validate_archive(ctx, arguments, work, result, output_type):
        if result.get('status') == 'PERMISSION_DENIED':
            return dict(domain_outcome='PERMISSION_DENIED', dependency_eligible=False)
        if result.get('archive_schema') != 'WORK_ARCHIVE_READ_V1':
            raise ValueError('ARCHIVE_VIEW_REQUIRED')
        has_deps = bool(result.get('_dependencies'))
        allow_empty_deps = (
            output_type == 'WorkArchiveDirectory'
            and (
                result.get('status') in ('NO_MATCH', 'UNAVAILABLE', 'INCOMPLETE')
                or result.get('representation') in ('RECOMPILED_CONTEXT_EPOCH', 'PERSON_VAULT_LTM_V1', 'CONTINUITY_BRIDGE_JOINT_V1')
            )
        )
        if not has_deps and not allow_empty_deps:
            raise ValueError('ARCHIVE_VIEW_REQUIRED')
        status = result['status']
        if output_type == 'WorkArchiveDirectory':
            if status not in ('FOUND', 'NO_MATCH', 'INCOMPLETE', 'UNAVAILABLE') or not isinstance(result['items'], list):
                raise ValueError('ARCHIVE_DIRECTORY_INVALID')
        elif (status not in ('FOUND', 'INCOMPLETE') or result.get('work_id') != arguments.get('work_id') or result.get('message_ref') != arguments.get('message_ref')
              or result['facet'] != arguments['facet']):
            raise ValueError('ARCHIVE_ITEM_INVALID')
        return dict(domain_outcome=status, dependency_eligible=(status == 'FOUND' and has_deps))


def register_work_reads(sources, registry, journal):
    ports = _WorkReads(sources, journal)
    registry.register_read(tool_key='work.read_map', tool_ref='read-work-map',
        description='读取当前工作 MAP.md 任务计划、步骤、依赖和状态。Read the current Work plan and its task dependencies.',
        argument_contract={}, input_type='CurrentWork', output_type='WorkMap', output_aliases=('MAP.md',),
        handler=ports.read_map, authorize=ports.authorize, dependencies=(sources.require,))
    registry.register_read(tool_key='work.read_memory', tool_ref='read-work-memory',
        description='读取当前工作记忆中某个版本的已保存成果、正文或源码。Read a saved Work Memory edition by name and version.',
        argument_contract={'name':'str', 'version':'int'}, descriptor_version='v3',
        input_type='WorkMemoryRef', output_type='WorkMemoryEdition',
        input_aliases=('memory reference',), output_aliases=('memory body',),
        handler=ports.read_memory, authorize=ports.authorize, dependencies=(sources.require,))

    for key, ref, description, args, output_type, handler in (
        ('work.find_archive','find-work-archive',
         '按主题查找当前获准的其他话题、历史附件元数据、以前的任务或已关闭的工作。Search by keywords. scope=TOPICS for authorized F0 summaries / ordinary chat messages, CURRENT_TOPIC for current thread multi-speaker context, ATTACHMENTS for narrow-first metadata-only historical attachments & shared assets, WORKS for work archives; before continues a page.',
         {'query':'str?','before':'int?','scope':'str?','expand_handles':'list[str]?','expanded_work_ids':'list[str]?','expanded_context_ids':'list[str]?','expanded_highlight_handles':'list[str]?','topic_scope':'str?','mode':'str?','show_timestamps':'bool?','knowledge_fallback_notice':'str?','expand_all':'bool?','author':'str?','file_type':'str?','cloud_backfill':'bool?','raw_only':'bool?'},'WorkArchiveDirectory',ports.find_archive),
        ('work.read_archive','read-work-archive',
         '读取选定历史工作的原始输入、成果目录、模型输出或工作记忆版本。Read a selected Work by work_id; MESSAGE takes message_ref from a topic page.',
         {'work_id':'str?','message_ref':'str?','facet':'str','name':'str?','version':'int?','output_id':'str?'},'WorkArchiveItem',ports.read_archive)):
        registry.register_read(tool_key=key, tool_ref=ref, description=description, argument_contract=args,
            argument_enums={'facet':('DIRECTORY','INPUT','OUTPUT','MEMORY','MESSAGE')} if 'facet' in args else {'scope':('WORKS','TOPICS','ATTACHMENTS','CURRENT_TOPIC','PERSON_LTM')},
            descriptor_version='v4', input_type='ArchiveQuery' if 'query' in args else 'WorkArchiveDirectory',
            output_type=output_type,handler=handler, authorize=ports.authorize_archive,
            result_contract=dict(contract_id='runtime.result.'+output_type, version=1,output_type=output_type),
            result_validator=ports.validate_archive, dependencies=(sources.require,sources.validate_dependencies))

    registry.register_read(
        tool_key='clock.reveal_timeline',
        tool_ref='clock.reveal_timeline',
        description='零副作用只读显影当前工单或话题时间轴（在末条只追加《L2 时间轴显影对照单》，零破前序 KV Cache）。',
        argument_contract={'scope': 'str?'},
        argument_enums={'scope': ('CURRENT_WORK', 'CURRENT_TOPIC')},
        descriptor_version='v4',
        input_type='TimelineQuery',
        output_type='TimelineSheet',
        handler=ports.reveal_timeline,
        authorize=ports.authorize,
        dependencies=(sources.require,),
    )
    registry.register_read(
        tool_key='subtasks.split',
        tool_ref='subtasks.split',
        description='将高密度多问输入拆解为不超过5个短微步有序推进。',
        argument_contract={'subtasks': 'list[str]'},
        descriptor_version='v4',
        input_type='SubtaskSplitRequest',
        output_type='SubtaskQueue',
        handler=ports.split_subtasks,
        authorize=ports.authorize,
        dependencies=(sources.require,),
    )
