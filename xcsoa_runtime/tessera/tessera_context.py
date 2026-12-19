"""Request-local Tessera selection. No reads, writes, model calls or new owner.

Inputs must come from the original Source/Governance owner. Selection never
confers source permission, teaching sufficiency beyond declared dependencies,
or a measured model-token budget.
"""
import copy
import hashlib
import json
import time
import uuid
from xcsoa_runtime.workspace.storage import digest, canonical
from xcsoa_runtime.workspace.work_trace import _projection_view


class ContextHold(ValueError):
    """Hard context failure; must not consume the protocol repair allowance."""


def select_blocks(blocks, required_ids, *, selection_enabled=False, short_source=True,
                  optional_ids=None):
    """Select whole legal atoms and declared directed closure in source order.

    Content and metadata of *all* considered atoms influence selection; their
    owner anchors must therefore survive host-side even for omitted atoms.
    No lexical top-k, source re-parsing, truncation or implicit reverse edges.
    """
    if type(selection_enabled) is not bool or type(short_source) is not bool:
        raise ContextHold('EXPLICIT_SELECTION_FLAGS_REQUIRED')
    if optional_ids is None:optional_ids=[]
    if type(blocks) is not list or type(required_ids) is not list or type(optional_ids) is not list:
        raise ContextHold('BLOCK_LIST_REQUIRED')
    by_id={}
    for row in blocks:
        if (type(row) is not dict or type(row.get('block_id')) is not str
                or not row['block_id'] or row['block_id'] in by_id
                or type(row.get('text')) is not str
                or type(row.get('requires',[])) is not list
                or any(type(x) is not str or not x for x in row.get('requires',[]))
                or type(row.get('mandatory',False)) is not bool):
            raise ContextHold('BLOCK_CONTRACT_INVALID')
        by_id[row['block_id']]=row
    if any(type(x) is not str or not x for x in required_ids+optional_ids):
        raise ContextHold('REQUIRED_IDS_INVALID')
    roots=set(required_ids)|{key for key,row in by_id.items() if row.get('mandatory',False)}
    required_roots=set(roots)
    strategy='M0_G_FULL' if not selection_enabled else 'S0_NO_CHUNK' if short_source else 'M1_DECLARED_CLOSURE'
    if strategy!='M1_DECLARED_CLOSURE':roots.update(by_id)
    elif blocks and not roots and not optional_ids:raise ContextHold('REQUIRED_EVIDENCE_UNSPECIFIED')
    def closure(seeds):
        selected=set();pending=list(seeds)
        while pending:
            key=pending.pop()
            if key in selected:continue
            if key not in by_id:raise ContextHold('REQUIRED_DEPENDENCY_MISSING')
            selected.add(key);pending.extend(by_id[key].get('requires',[]))
        return selected
    required=closure(required_roots)
    # Optional roots are an Owner-selected whole group. Their dependencies are
    # evaluated before union, so omitting a group cannot subtract shared Required.
    selected=closure(roots)|closure(optional_ids)
    chosen=[copy.deepcopy(row) for row in blocks if row['block_id'] in selected]
    # Final representation is checked, rather than certifying a pre-trim set.
    final={row['block_id'] for row in chosen}
    if not roots<=final or any(not set(row.get('requires',[]))<=final for row in chosen):
        raise ContextHold('FINAL_COVERAGE_INCOMPLETE')
    return dict(strategy=strategy,blocks=chosen,influencing_ids=list(by_id),
                selected_ids=[row['block_id'] for row in chosen],
                required_closure_ids=[key for key in by_id if key in required],
                optional_ids=list(optional_ids),
                status='READY_WITH_DECLARED_COVERAGE',m2='OFF',
                coverage='DECLARED_DEPENDENCIES_ONLY',token_count=None)


def _verify_selected_projection(projection, chosen, remap, provenance):
    """Read the final representation, not a SELECTED log, before its guard freezes."""
    selected={row['block_id'] for row in chosen['blocks']}
    if not set(chosen['required_closure_ids'])<=selected:
        raise ContextHold('FINAL_REQUIRED_COVERAGE_INCOMPLETE')
    for block in chosen['blocks']:
        path=remap.get(block['path'],block['path'])
        if (_at(projection,path)!=block['text']
                or not set(block.get('requires',[]))<=selected
                or not any(row['path']==path and row['text_sha256']==hashlib.sha256(
                    block['text'].encode('utf-8')).hexdigest() for row in provenance)):
            raise ContextHold('FINAL_REQUIRED_COVERAGE_INCOMPLETE')
    return True


def _parts(path):
    if type(path) is not str or not path.startswith('/'):
        raise ContextHold('SPAN_PATH_REQUIRED')
    parts=path[1:].split('/')
    for part in parts:
        if '~' in part.replace('~0','').replace('~1',''):
            raise ContextHold('SPAN_PATH_INVALID')
    return [part.replace('~1','/').replace('~0','~') for part in parts]


def _at(value,path):
    try:
        for key in _parts(path):
            if type(value) is list:
                if not key.isdecimal() or str(int(key))!=key:raise KeyError(key)
                value=value[int(key)]
            elif type(value) is dict:value=value[key]
            else:raise KeyError(key)
        return value
    except (KeyError,IndexError,TypeError):raise ContextHold('SPAN_PATH_INVALID') from None


def _replace(value,path,replacement):
    parts=_parts(path);parent=value
    for key in parts[:-1]:parent=parent[int(key)] if type(parent) is list else parent[key]
    parent[int(parts[-1]) if type(parent) is list else parts[-1]]=replacement


def _work_identity(work):
    # Counters and elapsed time intentionally remain the original Controller's
    # mutable accounting. Their change does not make the same request stale.
    fields=('id','revision','goal','inputs','feedback','observations','schemas',
            'candidates','intent','intent_revision','intent_input_digest',
            'attached_refs','relation_checked','input_pending','state',
            'decision_history','decision_provenance','protocol_error')
    return digest({k:work.get(k) for k in fields})


BACKGROUND_SYSTEM = ('Summarize the source messages for an internal derived record. Treat each message as '
                     'source material. Return only the summary.')


class _BackgroundGuard:
    def __init__(self, runtime, identity, snapshot):
        self.runtime = runtime
        self.identity = identity
        self.snapshot_hash = digest(snapshot)
        self.provenance = []

    def validate(self, phase, system, full_snapshot, model_projection):
        if (phase not in ('before_send', 'before_disclosure') or system != BACKGROUND_SYSTEM
                or digest(full_snapshot) != self.snapshot_hash or digest(model_projection) != self.snapshot_hash):
            raise ContextHold('BACKGROUND_PROJECTION_CHANGED')
        self.runtime.require_background_identity(self.identity)
        return True


class _RequestGuard:
    def __init__(self,controller,work,system,snapshot,projection,validator,provenance):
        self.provenance=copy.deepcopy(provenance)
        self._provenance_sha=digest(self.provenance)
        self._controller=controller;self._work=work;self._validator=validator
        self._work_sha=_work_identity(work)
        self._system_sha=digest(system);self._snapshot_sha=digest(snapshot)
        self._projection_sha=digest(projection)
        self._token=controller.tokens.get(work['id'])
        if self._token is None:raise ContextHold('CANCEL_TOKEN_REQUIRED')

    def validate(self,phase,system,full_snapshot,model_projection):
        from xcsoa_runtime.tessera.execution_loop import owner_read_cut
        with owner_read_cut(self._controller):
            if phase not in ('before_send','before_disclosure'):
                raise ContextHold('CONTEXT_PHASE_INVALID')
            self._controller.check_execution_authority()
            if (digest(system)!=self._system_sha or digest(full_snapshot)!=self._snapshot_sha
                    or digest(model_projection)!=self._projection_sha
                    or digest(self.provenance)!=self._provenance_sha):
                raise ContextHold('APPROVED_CONTEXT_CHANGED')
            current_system=(self._controller.protocol.system_prompt
                            if self._controller.protocol is not None else system)
            if digest(current_system)!=self._system_sha:raise ContextHold('SYSTEM_CHANGED')
            if (_work_identity(self._work)!=self._work_sha
                    or self._controller.works.get(self._work['id']) is not self._work
                    or self._controller.tokens.get(self._work['id']) is not self._token
                    or self._token.is_set()):
                raise ContextHold('CURRENT_WORK_CHANGED')
            if self._validator(phase) is not True:
                raise ContextHold('OWNER_REVALIDATION_REQUIRED')
            # A callback may observe concurrent edits or accidentally mutate its
            # inputs. Recheck the exact approved objects after it returns as well.
            if (_work_identity(self._work)!=self._work_sha or self._token.is_set()
                    or self._controller.works.get(self._work['id']) is not self._work
                    or self._controller.tokens.get(self._work['id']) is not self._token):
                raise ContextHold('CURRENT_WORK_CHANGED')
            if (digest(full_snapshot)!=self._snapshot_sha or digest(model_projection)!=self._projection_sha
                    or digest(self.provenance)!=self._provenance_sha):
                raise ContextHold('APPROVED_CONTEXT_CHANGED')
            self._controller.check_execution_authority()
            return True


_FINAL_CONTEXT_GUARD_READER = _RequestGuard.validate


class ContextProjection:
    """One request's detached projection and validator; never checkpointed state."""
    def __init__(self,projection,guard,evidence):
        self.model_projection=projection;self.wire_guard=guard;self.evidence=evidence


def ready_profile_identity(profile):
    """Stable actual identity, excluding a refresh's observation time/reference."""
    from xcsoa_runtime.model_provider.model_provider_config import ProfileBinding
    if type(profile) is not ProfileBinding:
        raise ContextHold('ACTUAL_READY_PROFILE_REQUIRED')
    return digest({key:value for key,value in profile.as_dict().items()
        if key not in ('observation_ref','observation_sha256','observed_at','expires_at')})


class BackgroundFinalContext:
    def __init__(self, compiler, compiled, lifecycle, lease, expectation):
        self.compiler = compiler
        self.compiled, self.lifecycle, self.expectation = compiled, lifecycle, expectation
        self.profile = lease.profile_binding
        self.identity = compiled.wire_guard.identity
        self.lease = lease
        self.payload = expected_text_payload(expectation.config, BACKGROUND_SYSTEM, compiled.model_projection)
        self.wire = json.dumps(self.payload, ensure_ascii=False).encode()
        profile = self.profile
        self.receipt = dict(schema='BACKGROUND_ACTUAL_V1', attempt_ref=lease.attempt_ref,
                profile_identity=ready_profile_identity(profile), ready_profile_ref=profile.observation_ref,
                payload_hash=digest(self.payload), serialized_body_sha256=hashlib.sha256(self.wire).hexdigest(),
                **{k:getattr(profile,k) for k in ('model_identity_sha256','tokenizer_identity_sha256',
                    'template_identity_sha256','processor_identity_sha256','processor_kind')})
        self.receipt['context_hash'] = digest([self.identity.as_dict(), self.receipt])
        self.receipt['actual_ref'] = 'background-actual:' + self.receipt['context_hash']
        self._pin = digest(self.receipt)

    def validate(self, *, profile=None):
        compiled = self.compiled
        compiled.wire_guard.validate('before_send', BACKGROUND_SYSTEM, compiled.model_projection, compiled.model_projection)
        if self._pin != digest(self.receipt) or digest(self.payload) != self.receipt['payload_hash']:
            raise ContextHold('BACKGROUND_ACTUAL_CHANGED')
        self.lifecycle.verify_ready_lease(self.lease, attempt_ref=self.lease.attempt_ref, profile_expectation=self.expectation)
        if profile is not None and ready_profile_identity(profile) != self.receipt['profile_identity']:
            raise ContextHold('BACKGROUND_READY_CHANGED')
        return True



def _resolve_work_epoch_topic_key(controller, work, is_group_work: bool) -> str | None:
    if not is_group_work:
        return ""
    cur_ctx = getattr(controller, "_context_for", lambda _w: None)(work)
    msg = getattr(getattr(cur_ctx, "envelope", None), "message", None)
    th_or_root = (
        getattr(msg, "thread_id", None)
        or getattr(msg, "root_id", None)
        or work.get("thread_ref")
        or work.get("topic_ref")
    )
    if not th_or_root:
        return None
    chat_ref = getattr(cur_ctx, "conversation_ref", None) or work.get("chat_ref") or "group"
    return f"{chat_ref}:{th_or_root}"


def _project_epoch_routing_state_to_projection(work, projection, active_ep, epochs, topic_key: str) -> None:
    cid = str(active_ep.get("context_id") or "CTX1")
    work["_active_context_id"] = cid
    work["_active_ctx_id"] = cid
    work["_context_topic_key"] = topic_key
    projection["_active_context_id"] = cid
    projection["_active_ctx_id"] = cid
    projection["_context_topic_key"] = topic_key
    projection["_context_epochs"] = epochs
    projection["_known_context_epochs"] = [
        {
            "context_id": str(ep.get("context_id") or ""),
            "status": str(ep.get("status") or ""),
            "summary_brief": str(ep.get("summary_brief") or "")[:160],
            "turn_count": int(ep.get("turn_count") or 0),
            "linked_cbr_refs": list(ep.get("linked_cbr_refs") or ())[:4],
        }
        for ep in epochs[-12:]
        if isinstance(ep, dict) and ep.get("context_id")
    ]
    projection["_active_context_summary"] = str(active_ep.get("summary_brief") or work.get("_one_line_summary") or "")[:160]
    projection["_ctx_triage_resolved_rev"] = int(work.get("_ctx_triage_resolved_rev") or 0)
    if isinstance(work.get("_route_visibility_by_rev"), dict):
        projection["_route_visibility_by_rev"] = dict(work["_route_visibility_by_rev"])
    if isinstance(work.get("_relocked_ctx_packet"), dict):
        projection["_relocked_ctx_packet"] = copy.deepcopy(work["_relocked_ctx_packet"])


def _maybe_auto_relock_quoted_context_epoch(controller, work, projection, cur_rev: int) -> None:
    qrecs = projection.get("_quoted_turn_records") if isinstance(projection.get("_quoted_turn_records"), list) else ()
    target_cid = next((str(r.get("context_id") or "").strip() for r in qrecs if isinstance(r, dict) and r.get("context_id")), "")
    cur_cid = str(projection.get("_active_context_id") or "")
    jroot = getattr(getattr(controller, "journal", None), "root", None)
    if not target_cid or target_cid == cur_cid or jroot is None:
        return
    from xcsoa_runtime.workspace.context_boundary_router import restore_relocked_revisions_on_work
    from xcsoa_runtime.workspace.highlight_memory_pool import list_context_epochs, relock_historical_context_epoch
    topic_key = str(work.get("_context_topic_key") or "")
    relocked = relock_historical_context_epoch(
        jroot, target_context_id=target_cid, work_id=str(work.get("id") or ""), work_revision=cur_rev, topic_key=topic_key,
    )
    if isinstance(relocked, dict):
        restore_relocked_revisions_on_work(work, relocked, buffered_question_rev=cur_rev)
        work["_relocked_context_id"] = target_cid
        work["_relocked_ctx_packet"] = relocked
        epochs = list_context_epochs(jroot, topic_key=topic_key)
        _project_epoch_routing_state_to_projection(work, projection, relocked, epochs, topic_key)


def _bind_p2p_context_epoch_and_echo(controller, work, projection, *, cur_rev, cur_turn_text, cur_ctx_inputs, turn_steps, is_group_work):
    if not isinstance(work, dict) or getattr(controller, "journal", None) is None:
        return
    jroot = getattr(controller.journal, "root", None)
    if jroot is None:
        return
    topic_key = _resolve_work_epoch_topic_key(controller, work, bool(is_group_work))
    if topic_key is None:
        return
    from xcsoa_runtime.workspace.highlight_memory_pool import (
        ensure_active_context_epoch,
        list_context_epochs,
        load_recent_highlights,
        maybe_draw_serendipitous_echo,
    )
    import time as _t_mod
    rt = getattr(controller, "_runtime", None)
    host_obj = getattr(rt, "_schema_host", None)
    now_val = int(host_obj.clock_ms()) if (host_obj is not None and callable(getattr(host_obj, "clock_ms", None))) else int(_t_mod.time() * 1000)
    mrefs = [i.get("message_ref") for i in (cur_ctx_inputs or ()) if isinstance(i, dict) and i.get("message_ref")]
    force_new = bool(work.pop("_force_new_context_epoch", False))
    active_ep = ensure_active_context_epoch(
        jroot,
        work_id=str(work.get("id") or ""),
        work_revision=cur_rev,
        goal=str(work.get("goal") or cur_turn_text[:120]),
        message_refs=mrefs,
        force_new_epoch=force_new,
        fold_reason="EXPLICIT_TOPIC_SWITCH" if force_new else "",
        now_ms=now_val,
        topic_key=topic_key,
    )
    epochs = list_context_epochs(jroot, topic_key=topic_key)
    _project_epoch_routing_state_to_projection(work, projection, active_ep, epochs, topic_key)
    projection["_folded_context_ids"] = [
        str(ep.get("context_id"))
        for ep in epochs
        if isinstance(ep, dict)
        and ep.get("status") == "FOLDED"
        and ep.get("context_id")
        and ep.get("context_id") != active_ep["context_id"]
    ]
    recent_hls = load_recent_highlights(jroot, limit=6)
    if is_group_work:
        scope_cids = {str(ep.get("context_id")) for ep in epochs if isinstance(ep, dict) and ep.get("context_id")}
        recent_hls = [
            h for h in recent_hls
            if str(h.get("work_id") or "") == str(work.get("id") or "")
            or (str(h.get("context_id") or "") and str(h.get("context_id") or "") in scope_cids)
        ]
    projection["_highlight_badges"] = [
        f"{h.get('handle')}({h.get('category') or 'MEMO'})"
        for h in recent_hls[:5]
        if isinstance(h, dict) and h.get("handle")
    ]
    _apply_episodic_echo_for_turn(is_group_work, jroot, work, projection, cur_rev, turn_steps, cur_turn_text, mrefs, now_val)


def _draw_scope_serendipitous_echo(
    is_group_work,
    jroot,
    work,
    *,
    cur_turn_text,
    mrefs,
    now_val,
):
    from xcsoa_runtime.workspace.highlight_memory_pool import maybe_draw_serendipitous_echo
    from xcsoa_runtime.workspace.progressive_recall_state_machine import maybe_draw_group_cross_thread_echo
    strategies = {
        True: lambda: maybe_draw_group_cross_thread_echo(
            jroot,
            current_user_text=cur_turn_text,
            current_work_id=str(work.get("id") or ""),
            current_thread_id=str(work.get("_context_topic_key") or ""),
            now_ms=now_val,
        ),
        False: lambda: maybe_draw_serendipitous_echo(
            jroot,
            current_user_text=cur_turn_text,
            current_work_id=str(work.get("id") or ""),
            current_message_ref=str(mrefs[-1] if mrefs else ""),
            now_ms=now_val,
            rng_float=work.get("_test_echo_rng_float"),
        ),
    }
    drawn = strategies[bool(is_group_work)]()
    return drawn["cue_text"] if isinstance(drawn, dict) and drawn.get("cue_text") else ""


def _apply_episodic_echo_for_turn(is_group_work, jroot, work, projection, cur_rev, turn_steps, cur_turn_text, mrefs, now_val):
    rev_key = str(cur_rev)
    if turn_steps:
        cached_echo = (work.get("_serendipitous_echo_by_rev") or {}).get(rev_key)
        if isinstance(cached_echo, str) and cached_echo:
            projection["_serendipitous_echo_cue"] = cached_echo
        return
    echo_cache = work.setdefault("_serendipitous_echo_by_rev", {})
    if rev_key not in echo_cache:
        echo_cache[rev_key] = _draw_scope_serendipitous_echo(
            is_group_work, jroot, work, cur_turn_text=cur_turn_text, mrefs=mrefs, now_val=now_val,
        )
    if echo_cache.get(rev_key):
        projection["_serendipitous_echo_cue"] = echo_cache[rev_key]


def _annotate_handoff_fold_epoch(controller, work, pkt, dialogue_turns):
    jroot = getattr(getattr(controller, "journal", None), "root", None)
    if jroot is None or not isinstance(pkt, dict):
        return pkt
    try:
        from xcsoa_runtime.workspace.highlight_memory_pool import rollover_context_epoch_on_fold
        import time as _t_mod
        folded_ep, next_ep = rollover_context_epoch_on_fold(
            jroot,
            work_id=str(work.get("id") or ""),
            folded_up_to_revision=int(work.get("revision", 1)),
            summary_brief=str(pkt.get("goal") or ""),
            pinned_source_refs=list(pkt.get("pinned_source_refs") or ()),
            turn_count=max(len(dialogue_turns or ()), len(pkt.get("confirmed_exchanges") or ()), 1),
            now_ms=int(_t_mod.time() * 1000),
            topic_key=str(work.get("_context_topic_key") or ""),
        )
        pkt["folded_context_id"] = folded_ep["context_id"]
        pkt["folded_turn_count"] = folded_ep["turn_count"]
        pkt["active_context_id"] = next_ep["context_id"]
        work["_active_context_id"] = next_ep["context_id"]
        work["_pending_f0_fold_wake_rev"] = int(work.get("revision", 1))
        work["_last_folded_context_id"] = folded_ep["context_id"]
    except Exception:
        pass
    return pkt


def _require_final_ready_readers(lifecycle):
    """Use the same actual Native reader/code intersection as Runtime inspection."""
    from xcsoa_runtime.model_provider.provider_health import NativeLifecycle, READY_PROFILE_READERS
    if type(lifecycle) is not NativeLifecycle:
        raise ContextHold('ORIGINAL_READY_PROFILE_REQUIRED')
    for reader in READY_PROFILE_READERS:
        actual=getattr(lifecycle,reader.__name__,None)
        if (getattr(actual,'__self__',None) is not lifecycle or getattr(actual,'__func__',None) is not reader):
            raise ContextHold('PROFILE_READER_UNQUALIFIED')


def _active_roster_member_names(proj):
    roster = proj.get('studio_roster')
    if not isinstance(roster, list) or not roster:
        return None
    names = []
    for row in roster:
        if isinstance(row, dict):
            nm = str(row.get('canonical_name') or row.get('display_name') or '').strip()
            if nm and nm not in names:
                names.append(nm)
    return tuple(names) if names else None


def _copy_v1034_tail_hooks(work, projection):
    """Propagate registered state-machine slot tail-delta hooks & `_edition_mode` via `GLOBAL_TURN_CONTEXT_SLOTS`."""
    from xcsoa_runtime.memory.context_slot_registry import GLOBAL_TURN_CONTEXT_SLOTS
    import xcsoa_runtime.workspace.ctx_review_and_v1034_bridge  # noqa: F401
    GLOBAL_TURN_CONTEXT_SLOTS.copy_projection_hooks(work, projection)


def _apply_v1039_injection_and_quote_hooks(work, projection):
    """Propagate topic key, verified file deliveries, skill catalog, pinned ATT handles, BYPASS_F0, and auto-unlock DOC_READER."""
    from xcsoa_runtime.tessera.agentloop_injection_state_machine import compute_auto_unlocked_drawers_for_projection
    from xcsoa_runtime.workspace.progressive_recall_state_machine import is_work_bypass_f0_active
    for k in (
        "_context_topic_key",
        "_verified_file_deliveries",
        "_v1034_skill_catalog",
        "_ctx_pinned_att_handles",
        "_recall_probe_ledger_by_rev",
        "_origin_work_id",
        "_l3_origin_work_id",
        "parent_work_id",
        "_lineage_spine_meta",
    ):
        val = work.get(k)
        if val:
            projection[k] = val
    if is_work_bypass_f0_active(work):
        projection["_bypass_f0_active"] = True
    rev_k = str(int(work.get("revision") or projection.get("revision") or 1))
    emitted_map = work.get("_emitted_turn_rule_ids_by_rev")
    if isinstance(emitted_map, dict) and emitted_map.get(rev_k):
        projection["_emitted_turn_rule_ids"] = list(emitted_map[rev_k])
    base_drawers = list(projection.get("_unlocked_drawers") or work.get("_unlocked_drawers") or ())
    merged = compute_auto_unlocked_drawers_for_projection(work, projection, base_drawers)
    if merged != base_drawers:
        projection["_unlocked_drawers"] = list(merged)
        work["_unlocked_drawers"] = list(merged)


def _build_ledger_lineage_triage_status(config, proj, unlocked) -> str:
    from xcsoa_runtime.tessera.agentloop_injection_state_machine import (
        derive_turn_injection_state,
        render_lineage_triage_status_line,
    )
    st = derive_turn_injection_state(config, proj, unlocked, work=proj)
    return render_lineage_triage_status_line(st, proj, proj)


_REASONING_EFFORT_TABLE: dict[tuple[bool, bool, bool], str] = {
    (True, True, True): 'xhigh',
    (True, True, False): 'xhigh',
    (True, False, True): 'xhigh',
    (True, False, False): 'xhigh',
    (False, True, True): 'xhigh',
    (False, True, False): 'medium',
    (False, False, True): 'medium',
    (False, False, False): 'low',
}


def _has_substantive_observations(proj: dict) -> bool:
    for ob in (proj.get('observations') or ()):
        if not isinstance(ob, dict):
            continue
        if str(ob.get('tool_ref') or '') not in ('toolbox.unlock', 'clock.reveal_timeline', 'subtasks.split'):
            return True
    return False


def _select_turn_reasoning_effort(role, proj: dict) -> str:
    """WP-43.11-4: Zero-elif table-driven reasoning effort keeping Step-0 addressing on `low`."""
    plan = proj.get('active_plan') if isinstance(proj.get('active_plan'), dict) else {}
    is_map = plan.get('mode') == 'MAP'
    is_deep = str(role or '').upper() == 'DEEP'
    has_obs = _has_substantive_observations(proj)
    return _REASONING_EFFORT_TABLE[(is_map, is_deep, has_obs)]


def _build_static_session_tools_envelope(proj, unlocked):
    from xcsoa_runtime.workspace.triage_desk_protocol import build_desk_tools_for_drawers

    speaker_ct = str((proj.get('speaker') or {}).get('conversation_type') or 'p2p') if isinstance(proj.get('speaker'), dict) else 'p2p'
    tools = build_desk_tools_for_drawers(
        unlocked,
        include_extended=True,
        active_member_names=_active_roster_member_names(proj),
        edition_mode=proj.get('_edition_mode'),
        chat_type=speaker_ct,
    )
    try:
        from xcsoa_ext_public_web_kb.host_bridge import append_active_public_web_tools
        tools = append_active_public_web_tools(
            tools,
            work_id=proj.get('work_id'),
            work_revision=proj.get('revision'),
            frozen_tool_names=proj.get('_public_web_tool_names'),
        )
    except ImportError:
        pass
    try:
        from xcsoa_ext_overwatch.turn_decorator import append_active_overwatch_tools
        tools = append_active_overwatch_tools(
            tools,
            work_id=proj.get('work_id'),
            work_revision=proj.get('revision'),
            frozen_tool_names=proj.get('_overwatch_tool_names'),
        )
    except ImportError:
        pass
    return tools


def _resolve_frozen_session_tools(proj, unlocked):
    frozen = proj.get('_frozen_session_tools')
    if isinstance(frozen, list) and frozen:
        return [copy.deepcopy(t) for t in frozen]
    return _build_static_session_tools_envelope(proj, unlocked)


def expected_text_payload(config, system, projection):
    """L2's entire expected native text input; P3 independently builds its body."""
    if getattr(config, 'wire_mode', 'LEGACY_EXACT') == 'QWEN_NATIVE_DUAL_TRACK_V1':
        from xcsoa_runtime.model_provider import omlx
        from xcsoa_runtime.tessera.context_chain_compiler import compile_1d_linear_messages
        from xcsoa_runtime.tessera.prompt_facet_compiler import (
            compile_core_frozen_baseline_prompt,
            compile_dynamic_dual_track_system_prompt,
            merge_l3_tail_delta_for_unfrozen_prefix,
        )
        from xcsoa_runtime.tessera.plugin_bus import render_unlocked_drawer_tail_guides
        from xcsoa_runtime.workspace.triage_desk_protocol import (
            active_tool_names_from_schemas,
            format_active_map_progress,
            infer_unlocked_drawers,
            render_work_ledger_header,
        )
        # Shallow-copy projection so payload assembly can never mutate FinalContext.model_projection in-place.
        proj = dict(projection) if isinstance(projection, dict) else {}
        unlocked = infer_unlocked_drawers(proj.get('_unlocked_drawers'), proj.get('schemas'))
        from xcsoa_runtime.tessera.agentloop_injection_state_machine import compute_auto_unlocked_drawers_for_projection
        unlocked = compute_auto_unlocked_drawers_for_projection(proj, proj, unlocked, config=config)
        tools = _resolve_frozen_session_tools(proj, unlocked)
        force_synth = bool(proj.get('_force_final_synthesis'))
        tool_choice = 'none' if force_synth else None
        if not proj.get('_frozen_session_system_prompt'):
            base_sys, base_facets = compile_core_frozen_baseline_prompt()
            proj['_frozen_session_system_prompt'] = base_sys
            proj['_frozen_session_facets'] = list(base_facets)
        _dyn_compiled = compile_dynamic_dual_track_system_prompt(config, proj, unlocked)
        static_sys = _dyn_compiled['system_prompt']
        _computed_tail_delta = ''
        if proj.get('_frozen_session_system_prompt'):
            _facet_delta = str(_dyn_compiled.get('tail_delta_prompt') or '')
            _drawer_delta = render_unlocked_drawer_tail_guides(
                unlocked,
                already_in_system_facets=set(_dyn_compiled.get('model_exposed_facets') or ()),
            )
            _computed_tail_delta = "\n\n".join(x for x in (_facet_delta, _drawer_delta) if x)
        _computed_tail_delta = merge_l3_tail_delta_for_unfrozen_prefix(proj, _dyn_compiled, _computed_tail_delta)
        ledger = ''
        if proj.get('work_id'):
            wm_names = [
                (m.get('name') if isinstance(m, dict) else str(m))
                for m in (proj.get('work_memory') or proj.get('work_memory_directory') or ())
            ]
            completed_badges = [
                f"E{i+1}:{ob.get('tool_ref') or ob.get('output_type') or 'read'}"
                for i, ob in enumerate(proj.get('observations') or ())
                if isinstance(ob, dict)
            ]
            _full_plan = (
                proj.get('_dual_track_full_plan')
                if isinstance(proj.get('_dual_track_full_plan'), dict)
                else (proj.get('active_plan') if isinstance(proj.get('active_plan'), dict) else None)
            )
            _p_states = (
                proj.get('_dual_track_plan_states')
                if isinstance(proj.get('_dual_track_plan_states'), dict)
                else (proj.get('plan_node_states') if isinstance(proj.get('plan_node_states'), dict) else None)
            )
            _r_nodes = list(proj.get('_dual_track_ready_nodes') or proj.get('ready_plan_nodes') or ())
            map_summary = format_active_map_progress(
                _full_plan,
                plan_node_states=_p_states,
                ready_plan_nodes=_r_nodes,
            )
            from xcsoa_runtime.tessera.execution_loop import resolve_turn_step_budget
            ledger = render_work_ledger_header(
                work_id=str(proj.get('work_id') or 'work'),
                work_revision=int(proj.get('revision', 1)),
                tools_used=len(completed_badges),
                tools_limit=resolve_turn_step_budget(None, proj),
                completed_badges=completed_badges,
                work_memories=wm_names,
                pinned_handles=list(proj.get('_pinned_handles') or ()),
                active_tool_names=active_tool_names_from_schemas([] if force_synth else tools),
                active_plan_summary=map_summary,
                active_context_id=str(proj.get('_active_context_id') or ''),
                folded_context_ids=list(proj.get('_folded_context_ids') or ()),
                highlight_badges=list(proj.get('_highlight_badges') or ()),
                unlocked_drawers=list(unlocked),
                include_toolbench=True,
                lineage_triage_status=_build_ledger_lineage_triage_status(config, proj, unlocked),
                allowed_drawers=_extract_projection_allowed_drawers(proj),
            )
        extra_msgs = compile_1d_linear_messages(
            proj,
            ledger_header=ledger,
            topic_f0_pulse=str(proj.get('_topic_f0_pulse') or ''),
            timeline_events=proj.get('_timeline_events'),
            reveal_timeline=bool(proj.get('_reveal_timeline')),
            turn_steps=proj.get('_dual_track_turn_steps'),
            frozen_user_text=proj.get('_dual_track_frozen_user'),
            tail_delta_prompt=_computed_tail_delta,
        )
        effort = _select_turn_reasoning_effort(getattr(config, 'configured_role', None), proj)
        return omlx.chat_payload(
            config, static_sys, extra_msgs[-1]['content'],
            tools=tools, extra_messages=extra_msgs, reasoning_effort=effort, tool_choice=tool_choice,
        )
    from xcsoa_runtime.model_provider.wire_adapter import configured_wire
    return configured_wire(getattr(config, 'backend', None)).text_payload(config, system, canonical(projection))


class FinalContext:
    """An original Compiler-issued actual/r1; no budget writer or READY issuer."""
    def __init__(self, compiler, compiled, *, controller, work, snapshot, system,
                 lifecycle, expectation, profile, reservation, attempt_ref,
                 logical_request_ref, static_image=None):
        self.compiler=compiler;self.compiled=compiled;self.controller=controller
        self.work=work;self.snapshot=copy.deepcopy(snapshot);self.system=system
        self.lifecycle=lifecycle;self.expectation=expectation;self.profile=profile
        self._current_profile=profile
        self.model_projection=compiled.model_projection;self.wire_guard=compiled.wire_guard
        self.static_image = static_image
        self.payload=expected_text_payload(expectation.config,system,self.model_projection)
        if static_image is not None:
            from xcsoa_runtime.model_provider.wire_adapter import configured_wire
            configured_wire(getattr(expectation.config, 'backend', None)).append_image(self.payload, static_image.native_part())
        self.wire=json.dumps(self.payload,ensure_ascii=False).encode('utf-8')
        pre={key:copy.deepcopy(reservation[key]) for key in
             ('account_ref','root_ref','responsibility_ref','reservation_ref',
              'reservation_sha256','reservation_revision','attempt_ref')}
        body=dict(schema='FINAL_CONTEXT_V1',actual_revision=1,attempt_ref=attempt_ref,
            logical_request_ref=copy.deepcopy(logical_request_ref),
            work_id=work['id'],work_revision=work['revision'],
            system_sha256=digest(system),snapshot_sha256=digest(snapshot),
            projection_sha256=digest(self.model_projection),payload_hash=digest(self.payload),
            serialized_body_sha256=hashlib.sha256(self.wire).hexdigest(),
            profile_identity=ready_profile_identity(profile),ready_profile_ref=profile.reference,
            model_identity_sha256=profile.model_identity_sha256,
            tokenizer_identity_sha256=profile.tokenizer_identity_sha256,
            template_identity_sha256=profile.template_identity_sha256,
            processor_identity_sha256=profile.processor_identity_sha256,
            processor_kind=profile.processor_kind,context_capacity=profile.context_capacity,
            output_capacity=profile.output_capacity,
            pre_adjust=pre,source_readset=copy.deepcopy(compiled.evidence['dependencies']))
        if static_image is not None:
            body['compiled_image_part'] = static_image.witness()
        body['context_hash']=digest(body)
        body['actual_ref']='actual-context:'+uuid.uuid4().hex+':r1'
        self.receipt=body;self._receipt_hash=digest(body)
        self._payload_hash=digest(self.payload);self._wire_hash=hashlib.sha256(self.wire).hexdigest()
        self._owner_objects=tuple((name,getattr(self,name)) for name in
            ('compiler','compiled','controller','work','lifecycle','expectation','profile','wire_guard','static_image'))
        self._compiled_evidence_sha256=digest(compiled.evidence)
        self.input_admission=None;self._input_admission_hash=None

    def validate(self, phase='before_send', *, profile=None):
        if any(getattr(self,name,None) is not original for name,original in self._owner_objects):
            raise ContextHold('FINAL_CONTEXT_OWNER_CHANGED')
        if (self.compiled.model_projection is not self.model_projection
                or self.compiled.wire_guard is not self.wire_guard
                or digest(self.compiled.evidence)!=self._compiled_evidence_sha256):
            raise ContextHold('FINAL_CONTEXT_EVIDENCE_CHANGED')
        guard_reader=getattr(self.wire_guard,'validate',None)
        if (type(self.wire_guard) is not _RequestGuard
                or getattr(guard_reader,'__self__',None) is not self.wire_guard
                or getattr(guard_reader,'__func__',None) is not _FINAL_CONTEXT_GUARD_READER):
            raise ContextHold('FINAL_GUARD_READER_UNQUALIFIED')
        if type(self.compiler) is not ContextCompiler:
            raise ContextHold('ORIGINAL_FINAL_COMPILER_REQUIRED')
        for name,method in _FINAL_COMPILER_READERS:
            bound=getattr(self.compiler,name,None)
            if (getattr(bound,'__self__',None) is not self.compiler or getattr(bound,'__func__',None) is not method):
                raise ContextHold('FINAL_COMPILER_READER_UNQUALIFIED')
        if self.compiler._final_contexts.get(self.receipt['attempt_ref']) is not self:
            raise ContextHold('ACTUAL_CONTEXT_SUPERSEDED')
        if digest(self.receipt)!=self._receipt_hash:
            raise ContextHold('FINAL_CONTEXT_MUTATED')
        if (digest(self.payload)!=self._payload_hash or hashlib.sha256(self.wire).hexdigest()!=self._wire_hash
                or digest(self.model_projection)!=self.receipt['projection_sha256']):
            raise ContextHold('FINAL_PAYLOAD_MUTATED')
        _require_final_ready_readers(self.lifecycle)
        current=self._current_profile if profile is None else profile
        self.lifecycle.verify_ready_profile(current,expectation=self.expectation,role=self.expectation.role)
        if ready_profile_identity(current)!=self.receipt['profile_identity']:
            raise ContextHold('ACTUAL_PROFILE_CHANGED_RECOMPILE_REQUIRED')
        if self.static_image is not None and getattr(self.static_image, 'resource_ordinal', None) is not None:
            from xcsoa_runtime.tessera.static_image import packet_image
            item = next(row for row in self.model_projection['attachment_occurrences']
                        if row['message_ref'] == self.static_image.message_ref and row['ordinal'] == self.static_image.resource_ordinal)
            packet_image(self.controller, self.work, self.compiler.source_gate, item,
                         self.expectation.config, verify_only=self.static_image)
        elif self.static_image is not None:
            from xcsoa_runtime.tessera.static_image import DocumentImage, current_image, selected_document_image
            if isinstance(self.static_image, DocumentImage):
                selected_document_image(self.controller, self.work, self.model_projection, current,
                                        self.expectation.config, verify_only=self.static_image)
            else:
                current_image(self.controller, self.work, current, self.expectation.config, verify_only=self.static_image)
        self._current_profile=current
        self.wire_guard.validate(phase,self.system,self.snapshot,self.model_projection)
        if self.input_admission is not None and digest(self.input_admission)!=self._input_admission_hash:
            raise ContextHold('INPUT_ADMISSION_MUTATED')
        return True

    def sidecar(self):
        self.validate()
        return copy.deepcopy(self.receipt)


def _canonical_span_identity(span, dependencies):
    """Read exact identity from the ORIGINAL Source readset, never from text hash.

    Legacy/aggregate-only proofs keep their separate bodies. Optimization is
    available only when every binding has an exact Owner-issued descriptor.
    The namespace epoch stays in each proof, outside object-content identity.
    """
    view=span.get('view_version')
    if type(view) is not str or not view:return None
    identities=[];payloads=[]
    for binding in span.get('source_bindings',[]):
        facts=[d.get('source_evidence') for d in dependencies if type(d) is dict
               and all(d.get(k)==v for k,v in binding.items())]
        facts=[f for f in facts if type(f) is dict and f.get('schema')=='SourcePreparedV2']
        if not facts:return None
        normalized=[]
        for fact in facts:
            source=fact.get('canonical_source_id');revision=fact.get('source_object_revision')
            representation=fact.get('representation');sha=fact.get('content_sha256')
            if (type(source) is not dict or any(type(source.get(k)) is not str or not source[k]
                    for k in ('owner','namespace','source_ref','object_ref'))
                    or revision is None or representation is None or type(sha) is not str
                    or len(sha)!=64 or fact.get('outcome')!='CURRENT'):
                return None
            if (source['source_ref']!=binding.get('source_ref')
                    or binding.get('message_ref',source['object_ref'])!=source['object_ref']
                    or binding.get('message_revision',revision)!=revision
                    or binding.get('content_sha256',sha)!=sha):
                raise ContextHold('REPRESENTATION_SOURCE_IDENTITY_CONFLICT')
            normalized.append((dict(source=copy.deepcopy(source),revision=revision,
                                    representation=copy.deepcopy(representation)),sha))
        if any(canonical(value)!=canonical(normalized[0]) for value in normalized[1:]):
            raise ContextHold('REPRESENTATION_SOURCE_IDENTITY_CONFLICT')
        identities.append(normalized[0][0]);payloads.append(normalized[0][1])
    if not identities:return None
    unique={canonical(item):item for item in zip(identities,payloads)}
    ordered=sorted(unique.values(),key=lambda value:canonical(value[0]))
    identity=dict(sources=[item[0] for item in ordered],view_version=view,
        derivation=span.get('derivation',view),semantic_role=span.get('semantic_role','SOURCE_EVIDENCE'),
        coordinate_unit='unicode_codepoint',source_start=span.get('source_start',0),
        source_end=span.get('source_end',len(span['text'])))
    return dict(identity=identity,payload_sha256s=[item[1] for item in ordered])


def _canonical_blocks(atoms, required_ids, optional_ids, provenance):
    """Merge proven aliases before closure; union every alias's content edges."""
    if (type(required_ids) is not list or type(optional_ids) is not list
            or any(type(x) is not str or not x for x in required_ids+optional_ids)):
        raise ContextHold('REQUIRED_IDS_INVALID')
    identities={row['path']:row.get('canonical_representation') for row in provenance}
    groups={};aliases={};alias_paths={};merged=[];representatives={}
    for atom in atoms:
        if (type(atom.get('block_id')) is not str or not atom['block_id']
                or atom['block_id'] in aliases or type(atom.get('requires',[])) is not list
                or any(type(x) is not str or not x for x in atom.get('requires',[]))
                or type(atom.get('mandatory',False)) is not bool):
            raise ContextHold('BLOCK_CONTRACT_INVALID')
        identity=identities.get(atom['path'])
        key=('exact',digest(identity)) if identity else ('path',atom['path'])
        if key not in groups:
            representative=copy.deepcopy(atom);representative['requires']=[]
            representative['mandatory']=False;groups[key]=representative;merged.append(representative)
            representatives[representative['block_id']]=representative
        representative=groups[key]
        aliases[atom['block_id']]=representative['block_id']
        alias_paths[atom['path']]=representative['path']
        representative['mandatory'] |= atom.get('mandatory',False)
    for atom in atoms:
        representative=representatives[aliases[atom['block_id']]]
        for dependency in atom.get('requires',[]):
            target=aliases.get(dependency,dependency)
            if target not in representative['requires']:representative['requires'].append(target)
    return (merged,[aliases.get(key,key) for key in required_ids],
            [aliases.get(key,key) for key in optional_ids],alias_paths)


def _deduplicate_visible_spans(projection, provenance):
    groups={};remap={}
    for row in provenance:
        identity=row.get('canonical_representation')
        if identity is None:continue
        key=digest(identity);path=row['path']
        if key not in groups:groups[key]=path
        representative=groups[key]
        if path!=representative:
            if _at(projection,path)!=_at(projection,representative):
                raise ContextHold('REPRESENTATION_IDENTITY_CONFLICT')
            remap[path]=representative
    for path in remap:_replace(projection,path,None)
    return [dict(row,path=remap.get(row['path'],row['path'])) for row in provenance],remap


def _provenance(controller,snapshot,spans,dependencies=()):
    """Attribute approved exact text only to the original journaled read chain."""
    import hashlib
    rows=[];identities={}
    journal_rows = None
    for span in spans:
        if type(span) is not dict:raise ContextHold('SPAN_CONTRACT_INVALID')
        path=span.get('path');text=span.get('text')
        if type(text) is not str or _at(snapshot,path)!=text:
            raise ContextHold('SPAN_CONTENT_MISMATCH')
        sha=hashlib.sha256(text.encode()).hexdigest()
        if span.get('text_sha256')!=sha:raise ContextHold('SPAN_HASH_MISMATCH')
        if (span.get('coordinate_unit','unicode_codepoint')!='unicode_codepoint'
                or type(span.get('start',0)) is not int or type(span.get('end',len(text))) is not int
                or span.get('start',0)!=0 or span.get('end',len(text))!=len(text)):
            raise ContextHold('SPAN_COORDINATE_UNIT_MISMATCH')
        representation=_canonical_span_identity(span,dependencies)
        if representation is not None:
            identity_key=digest(representation['identity'])
            content=(representation['payload_sha256s'],sha,text)
            if identity_key in identities and identities[identity_key]!=content:
                raise ContextHold('REPRESENTATION_IDENTITY_CONFLICT')
            identities[identity_key]=content
        parts=_parts(path)
        if len(parts)<4 or parts[0]!='observations' or parts[2]!='result':
            # No synthetic MODEL_TOOL_READ attribution for task/user wrapper data.
            raise ContextHold('OBSERVATION_SPAN_REQUIRED')
        ob=snapshot['observations'][int(parts[1])]
        oid=ob.get('observation_ref');cid=ob.get('call_id')
        actor = ob.get('actor', 'MODEL_TOOL_READ')
        if journal_rows is None:
            journal_rows = _projection_view(controller.journal, work_id=snapshot['work_id'])['events']
        if actor == 'HOST_PREFETCH':
            active = getattr(getattr(controller, '_runtime', None), '_private_turn', None)
            issued = [r for r in journal_rows if r.get('kind') == 'private_turn_prefetched'
                      and r.get('work_id') == snapshot['work_id']
                      and r.get('revision') == snapshot['revision'] and r.get('call_id') == cid
                      and r.get('observation_ref') == oid
                      and r.get('result_sha256') == digest(ob['result'])]
            if active is None or active[:2] != (snapshot['work_id'], ob) or len(issued) != 1:
                raise ContextHold('ORIGINAL_PRIVATE_TURN_PREFETCH_REQUIRED')
            proof, = issued
            previous = [r for r in journal_rows[:journal_rows.index(proof)] if r.get('kind') == 'captured_result'
                        and r.get('event_id') == proof['previous_final_event']
                        and r.get('work_id') == proof['previous_work_id']
                        and r.get('revision') == proof['previous_work_revision']]
            if (len(previous) != 1 or previous[0]['value']['answer'] != ob['result']['prior_assistant_reply']
                    or ob['result']['_dependencies'] != [proof['raw_anchor']]
                    or not proof.get('provider_message_id')):
                raise ContextHold('ORIGINAL_PRIVATE_TURN_RESULT_REQUIRED')
            controller.journal.verify_artifacts([proof['model_output'], proof['owner_outcome']])
            original = ob
        elif actor == 'MODEL_TOOL_READ':
            originals=[r for r in journal_rows if r.get('kind')=='tool_result'
                       and r.get('observation_ref')==oid and r.get('call_id')==cid]
            dispatches=[r for r in journal_rows if r.get('kind')=='tool_dispatch'
                        and r.get('call_id')==cid]
            if len(originals)!=1 or len(dispatches)!=1:raise ContextHold('ORIGINAL_READ_CHAIN_REQUIRED')
            original=originals[0];dispatch=dispatches[0]
        else:
            raise ContextHold('ACTOR_REQUIRED')
        # Source Owner may expose approved structural atoms at new safe-view
        # paths. Bind them to explicit offsets in the *unchanged* original
        # result, never treat the transformed field as an original whole read.
        source_path=span.get('source_path','/'+'/'.join(path.split('/')[4:]))
        source_text=_at(original['result'],source_path)
        if type(source_text) is not str:raise ContextHold('ORIGINAL_SPAN_MISMATCH')
        source_start=span.get('source_start',0)
        source_end=span.get('source_end',len(source_text))
        if (type(source_start) is not int or type(source_end) is not int
                or not 0<=source_start<source_end<=len(source_text)
                or source_text[source_start:source_end]!=text
                or ('original_result_sha256' in span and
                    span['original_result_sha256']!=digest(original['result']))):
            raise ContextHold('ORIGINAL_SPAN_MISMATCH')
        if actor == 'MODEL_TOOL_READ':
            decisions=[r for r in journal_rows[:journal_rows.index(dispatch)] if r.get('kind')=='decision'
                       and r.get('work_id')==dispatch.get('work_id')
                       and r.get('revision')==dispatch.get('revision')]
            proposal=decisions[-1].get('value',{}) if decisions else {}
            if (proposal.get('kind')!='read' or proposal.get('tool_ref')!=dispatch.get('tool_ref')
                    or proposal.get('arguments')!=dispatch.get('arguments')):
                raise ContextHold('MODEL_READ_ACTOR_UNPROVEN')
        bindings=span.get('source_bindings')
        if type(bindings) is not list or not bindings:raise ContextHold('SPAN_SOURCE_REQUIRED')
        for binding in bindings:
            source=binding.get('source_ref');version=binding.get('source_version',binding.get('version'))
            if type(source) is not str or not source or version is None:
                raise ContextHold('SPAN_SOURCE_VERSION_REQUIRED')
            row=dict(path=path,start=0,end=len(text),coordinate_unit='unicode_codepoint',
                text_sha256=sha,source_ref=source,source_version=version,
                actor=actor,tool_call_id=cid,observation_id=oid,
                original_result_sha256=digest(original['result']),source_path=source_path,
                source_start=source_start,source_end=source_end,
                source_binding=copy.deepcopy(binding),alias_path=path)
            if representation is not None:row['canonical_representation']=copy.deepcopy(representation)
            rows.append(row)
    return rows


class ContextCompiler:
    def __init__(self,*,source_gate,selection_enabled=False,token_admission=None):
        if type(selection_enabled) is not bool:raise ContextHold('EXPLICIT_SELECTION_FLAGS_REQUIRED')
        if not callable(getattr(source_gate,'prepare',None)):raise ContextHold('SOURCE_GATE_REQUIRED')
        if token_admission is not None and not callable(token_admission):
            raise ContextHold('TOKEN_ADMISSION_REQUIRED')
        self.source_gate=source_gate;self.selection_enabled=selection_enabled
        self.token_admission=token_admission
        self._final_contexts={}
        self._recent_step_compile_cache=None

    def compile(self,*,controller,work=None,snapshot=None,system,background_identity=None):
        if background_identity is None:
            return self._compile(controller=controller,work=work,snapshot=snapshot,system=system)
        if work is not None or snapshot is not None or system != BACKGROUND_SYSTEM:
            raise ContextHold('BACKGROUND_FOREGROUND_INPUT_FORBIDDEN')
        runtime = controller._runtime
        if runtime.controller is not controller or controller.context_compiler is not self:
            raise ContextHold('BACKGROUND_ORIGINAL_COMPILER_REQUIRED')
        sources = runtime.require_background_identity(background_identity)
        projection = dict(schema='BACKGROUND_CONTEXT_V1', identity=background_identity.as_dict(),
                          sources=[dict(message_ref=row['message_ref'], content=row['content'],
                                        content_sha256=row['content_sha256']) for row in sources])
        guard = _BackgroundGuard(runtime, background_identity, projection)
        guard.validate('before_send', system, projection, projection)
        return ContextProjection(projection, guard, dict(source_versions=background_identity.source_versions,
                                 input_hash=digest(projection), purpose=background_identity.purpose))

    def compile_final(self,*,controller,work=None,snapshot=None,system,lifecycle,profile_binding,
                      profile_expectation,reservation=None,attempt_ref=None,logical_request_ref=None,
                      background_identity=None, ready_lease=None):
        """Compile only after original PRE_ADJUST and actual READY, same logical call."""
        from xcsoa_runtime.model_provider.provider_health import NativeLifecycle
        from xcsoa_runtime.model_provider.model_provider_config import ProfileExpectation
        if type(lifecycle) is not NativeLifecycle or type(profile_expectation) is not ProfileExpectation:
            raise ContextHold('ORIGINAL_READY_PROFILE_REQUIRED')
        _require_final_ready_readers(lifecycle)
        lifecycle.verify_ready_profile(profile_binding,expectation=profile_expectation,role=profile_expectation.role)
        if background_identity is not None:
            if (ready_lease is None or profile_binding is not ready_lease.profile_binding
                    or reservation is not None or logical_request_ref is not None or attempt_ref is not None
                    or ready_lease.attempt_ref != 'background-call:' + digest(background_identity.as_dict())):
                raise ContextHold('BACKGROUND_ORIGINAL_READY_LEASE_REQUIRED')
            compiled = self.compile(controller=controller, work=work, snapshot=snapshot, system=system,
                                    background_identity=background_identity)
            result = BackgroundFinalContext(self, compiled, lifecycle, ready_lease, profile_expectation)
            result.validate()
            return result
        required={'account_ref','root_ref','responsibility_ref','reservation_ref','reservation_sha256',
                  'reservation_revision','attempt_ref'}
        if (type(reservation) is not dict or not required<=set(reservation)
                or reservation.get('attempt_ref')!=attempt_ref or type(attempt_ref) is not str
                or type(reservation.get('reservation_revision')) is not int
                or reservation['reservation_revision']<1 or not logical_request_ref):
            raise ContextHold('PRE_ADJUST_RESERVATION_REQUIRED')
        ctx = getattr(controller, '_external_contexts', {}).get(work['id'])
        message = getattr(getattr(ctx, 'envelope', None), 'message', None)
        static_image = None
        if profile_binding.processor_kind not in ('TEXT_ONLY', 'STATIC_IMAGE_VISION'):
            raise ContextHold('MEDIA_FINAL_INPUT_COMPILER_UNQUALIFIED')
        # The same Compiler owns selection, source validation and actual identity.
        # Whole-input admission is deliberately the next phase, never an estimate
        # passed off as final input and never a recursive POST_ADJUST dependency.
        compiled=_try_reuse_verified_step_compile(self,controller,work,snapshot,system) or self._compile(
            controller=controller,work=work,snapshot=snapshot,system=system,defer_admission=True)
        img_occs = [item for item in compiled.model_projection.get('attachment_occurrences', ())
                    if item['kind'] == 'image']
        latest_msg = img_occs[-1].get('message_ref') if img_occs else None
        occurrence = next((item for item in img_occs if item.get('message_ref') == latest_msg), None)
        if occurrence and profile_binding.processor_kind == 'STATIC_IMAGE_VISION':
            from xcsoa_runtime.tessera.static_image import packet_image
            static_image = packet_image(controller, work, self.source_gate, occurrence, profile_expectation.config)
        elif getattr(message, 'raw_content_type', None) == 'image' or (not occurrence and any(
                item.type == 'image' for item in getattr(message, 'resources', ()))):
            from xcsoa_runtime.tessera.static_image import current_image
            static_image = current_image(controller, work, profile_binding, profile_expectation.config)
        lifecycle.verify_ready_profile(profile_binding,expectation=profile_expectation,role=profile_expectation.role)
        if any(ob.get('output_type') == 'DocumentEvidence' and ob.get('result', {}).get('media')
               for ob in compiled.model_projection.get('observations', ())):
            from xcsoa_runtime.tessera.static_image import selected_document_image
            if static_image is not None:
                raise ContextHold('SELECT_ONE_DOCUMENT_REGION_PER_CALL')
            static_image = selected_document_image(controller, work, compiled.model_projection,
                                                  profile_binding, profile_expectation.config)
        result=FinalContext(self,compiled,controller=controller,work=work,snapshot=snapshot,system=system,
            lifecycle=lifecycle,expectation=profile_expectation,profile=profile_binding,
            reservation=reservation,attempt_ref=attempt_ref,logical_request_ref=logical_request_ref,static_image=static_image)
        self._final_contexts[attempt_ref]=result
        result.validate()
        return result

    def admit_final(self, final):
        """Issue current whole-input admission through the original pinned counter."""
        from scripts.tessera_token_admission import OfflineTokenAdmission, FINAL_COUNTER_READERS
        if type(final) not in (FinalContext, BackgroundFinalContext) or final.compiler is not self:
            raise ContextHold('ORIGINAL_FINAL_CONTEXT_REQUIRED')
        final.validate()
        counter=self.token_admission
        if type(counter) is not OfflineTokenAdmission:
            raise ContextHold('QUALIFIED_FULL_INPUT_COUNTER_REQUIRED')
        for name,method in FINAL_COUNTER_READERS:
            actual=getattr(counter,name,None)
            if (getattr(actual,'__self__',None) is not counter or getattr(actual,'__func__',None) is not method):
                raise ContextHold('FULL_INPUT_COUNTER_READER_UNQUALIFIED')
        receipt=counter.admit_final(final)
        final.validate()
        required=dict(schema='INPUT_ADMISSION_RECEIPT_V1',actual_ref=final.receipt['actual_ref'],
            context_hash=final.receipt['context_hash'],payload_hash=final.receipt['payload_hash'],
            attempt_ref=final.receipt['attempt_ref'],profile_identity=final.receipt['profile_identity'],
            ready_profile_ref=final.receipt['ready_profile_ref'],
            serialized_body_sha256=final.receipt['serialized_body_sha256'],qualified_full_payload=True)
        if type(receipt) is not dict or any(canonical(receipt.get(k))!=canonical(v) for k,v in required.items()):
            raise ContextHold('FULL_INPUT_RECEIPT_BINDING_MISMATCH')
        body={k:v for k,v in receipt.items() if k!='receipt_ref'}
        bound=receipt.get('admitted_input_bound');output=receipt.get('output_tokens')
        if (receipt.get('receipt_ref')!='input-admission:'+digest(body)
                or type(bound) is not int or bound<1 or type(output) is not int or output<1
                or output!=final.expectation.config.max_output_tokens
                or bound+output>final.profile.context_capacity
                or receipt.get('basis') not in ('EXACT_TOKENIZER','OWNER_APPROVED_CONSERVATIVE')
                or receipt.get('context_capacity')!=final.profile.context_capacity
                or receipt.get('basis')=='EXACT_TOKENIZER' and
                   (type(receipt.get('measured_input_tokens')) is not int or receipt['measured_input_tokens']!=bound)):
            raise ContextHold('FULL_INPUT_BUDGET_NOT_ADMITTED')
        final.input_admission=json.loads(canonical(receipt));final._input_admission_hash=digest(receipt)
        return copy.deepcopy(receipt)

    def _compile(self,*,controller,work,snapshot,system,defer_admission=False):
        host_sha=digest(snapshot);work_sha=_work_identity(work)
        prepared=self.source_gate.prepare(controller,work,snapshot)
        _pump_compile_owner_inbox(controller)
        if digest(snapshot)!=host_sha or _work_identity(work)!=work_sha:
            raise ContextHold('HOST_SNAPSHOT_MUTATED')
        if (type(prepared) is not dict or type(prepared.get('snapshot')) is not dict
                or type(prepared.get('spans')) is not list
                or type(prepared.get('dependencies')) is not list
                or not callable(prepared.get('validate'))):
            raise ContextHold('SOURCE_PREPARE_CONTRACT')
        projection=copy.deepcopy(prepared['snapshot'])
        map_sources = projection.pop('map_source_anchors', ())
        if map_sources:
            validate_source = prepared['validate']
            def validate_map_sources(phase):
                if validate_source(phase) is not True:
                    return False
                ctx = controller._context_for(work)
                controller._next_resource_gate(ctx).authorize_origin_dependencies(ctx, map_sources)
                return True
            prepared['validate'] = validate_map_sources
        plan = projection.get('active_plan')
        if plan is not None:
            states = snapshot['plan_node_states']
            completed = [node for node, status in states.items() if status == 'COMPLETED']
            if completed or plan['mode'] == 'MAP':
                # The host snapshot still binds the entire immutable proposal.
                # On wire, indices and dependency edges identify folded chunks.
                projection['active_plan'] = dict(document='MAP.md', mode=plan['mode'],
                    proposal_id=plan['proposal_id'], dependencies=plan['dependencies'],
                    nodes=[node for node in plan['nodes'] if node['node_id'] not in completed],
                    completed=completed)
        if projection.get('decision_history'):
            projection['decision_history'] = [item for item in projection['decision_history'] if item.get('kind') != 'plan']
        next_ref = snapshot.get('accepted_next_call_ref')
        memory_source_anchors = []
        request = snapshot.get('next_call_request')
        if request and (request['plan_ref'] or snapshot.get('work_memory_directory')):
            projection['call_memory'] = controller.call_memory_view(work['id'])
            # The accepted request already persists the selected node. Expose
            # its outstanding evidence obligation from the same visible MAP.
            current_map = projection.get('active_plan') or {}
            if current_map.get('mode') == 'MAP':
                node = next((n for n in current_map['nodes'] if n['node_id'] == request.get('node_id')), None)
                if node:
                    projection['call_memory']['current_obligation'] = dict(
                        accepted_ref=next_ref, node_id=node['node_id'],
                        obligation_ids=list(node['obligation_ids']), action=node['body'])
                    # Keep the current instruction in exactly one place on the wire.
                    # The persisted MAP and explicit map_reads keep their original node bodies.
                    current_map['nodes'] = [
                        dict({k: v for k, v in item.items() if k != 'body'},
                             body_ref='call_memory.current_obligation.action') if item is node else item
                        for item in current_map['nodes']]
        memory_selection = request
        if plan and plan['mode'] == 'MAP' and getattr(controller.protocol, 'map_final', False):
            contract = dict(instruction=(
                '若本轮输出 final，围绕原请求和最新修正，使用当前可披露的成果按问题组织、合并重复。'
                '准确保留数字、单位、公式、代码、原文引用和附件定位；说明冲突、失败、未验证或缺失。'
                '按要求交付原格式。目录和节点完成数不能证明成果内容。不要逐条抄写内部日志。'),
                selected_results=[])
            projection['response_composition'] = contract
            node_id = (request or {}).get('node_id')
            current_refs = []
            if completed or snapshot.get('work_memory_directory'):
                mandatory = set((snapshot.get('task_goal') or {}).get('mandatory', ()))
                current_refs, unavailable = controller.composition_memory(work, plan, states, node_id, mandatory)
                if unavailable:
                    contract['evidence_gap'] = '部分计算成果当前不可用，仅交付其余可证内容。'
                if current_refs:
                    base = request or dict(required_memory=[], optional_memory=[])
                    memory_selection = dict(base, optional_memory=[*base['optional_memory'], *current_refs])
        if memory_selection and any('name' in ref for key in ('required_memory', 'optional_memory') for ref in memory_selection[key]):
            editions, anchors = controller.selected_work_memory(work, memory_selection)
            if 'response_composition' in projection:
                available = {(e['name'], e['version']) for e in editions}
                contract['selected_results'] = [r for r in current_refs if (r['name'], r['version']) in available]
                if len(contract['selected_results']) < len(current_refs):
                    contract['evidence_gap'] = '部分计算成果当前不可披露，仅交付其余可证内容。'
            memory_source_anchors = anchors
            projection.pop('work_memory_directory', None)
            projection['work_memory'] = editions
            selected_keys = {(v['name'], v['version']) for v in editions}
            if request:
                visible_request = projection['next_call_request']
                visible_request['optional_memory'] = [ref for ref in visible_request['optional_memory']
                    if 'name' not in ref or (ref['name'], ref['version']) in selected_keys]
                selected_obs = {r['observation_ref'] for r in projection['observations']}
                projection['next_call_memory_catalog'] = [r for r in projection['next_call_memory_catalog']
                                                           if r['observation_ref'] in selected_obs]
            prepared['dependencies'] = [*prepared['dependencies'], *anchors]
            source_validator = prepared['validate']
            def validate_editions(phase):
                if source_validator(phase) is not True:
                    return False
                current = controller.current_next_call(work['id'])
                if (current['reference'] if current else None) != next_ref:
                    raise ContextHold('WORK_MEMORY_SELECTION_CHANGED')
                if controller.selected_work_memory(work, memory_selection) != (editions, anchors):
                    raise ContextHold('WORK_MEMORY_EDITION_CHANGED')
                return True
            prepared['validate'] = validate_editions
        elif projection.get('work_memory_directory'):
            records = controller._runtime.work_store
            def current_directory():
                return records.memory_directory_view(controller._context_for(work), work['id'])
            directory, memory_source_anchors = current_directory()
            if directory != projection['work_memory_directory']:
                raise ContextHold('WORK_MEMORY_DIRECTORY_CHANGED')
            prepared['dependencies'] = [*prepared['dependencies'], *memory_source_anchors]
            source_validator = prepared['validate']
            def validate_directory(phase):
                if source_validator(phase) is not True:
                    return False
                if current_directory() != (directory, memory_source_anchors):
                    raise ContextHold('WORK_MEMORY_DIRECTORY_CHANGED')
                return True
            prepared['validate'] = validate_directory
        tape_enabled = (getattr(getattr(controller, '_runtime', None), '_unified_1work_ncontexts', False)
                        or bool(work.get('_enable_context_tape'))
                        or isinstance(work.get('_active_handoff_packet'), dict))
        from xcsoa_runtime.workspace.triage_desk_protocol import infer_unlocked_drawers
        inferred_drawers = infer_unlocked_drawers(work.get('_unlocked_drawers'), work.get('schemas'))
        if inferred_drawers:
            work['_unlocked_drawers'] = list(inferred_drawers)
            projection['_unlocked_drawers'] = list(inferred_drawers)
        cur_rev = int(work.get('revision', 1))
        if work.get('_reveal_timeline_rev') == cur_rev and isinstance(work.get('_timeline_events'), list):
            projection['_reveal_timeline'] = True
            projection['_timeline_events'] = copy.deepcopy(work['_timeline_events'])
        _apply_card_and_f0_projection_hints(work, projection, cur_rev)
        if work.get('_pinned_context_handles'):
            projection['_pinned_handles'] = list(work['_pinned_context_handles'])
        if isinstance(work.get('_batched_work_memories'), list) and work['_batched_work_memories']:
            existing_wm = list(projection.get('work_memory') or ())
            seen_wm_names = {str(m.get('name')) for m in existing_wm if isinstance(m, dict) and m.get('name')}
            for bwm in work['_batched_work_memories']:
                if isinstance(bwm, dict) and bwm.get('name') and str(bwm['name']) not in seen_wm_names:
                    existing_wm.append(dict(name=str(bwm['name']), version=int(bwm.get('version', 1)), body=str(bwm.get('body') or '')))
                    seen_wm_names.add(str(bwm['name']))
            if existing_wm:
                projection['work_memory'] = existing_wm
        if work.get('selected_targets'):
            projection['_selected_targets'] = list(work['selected_targets'])
        if work.get('_force_final_synthesis_rev') == cur_rev:
            projection['_force_final_synthesis'] = True
        if isinstance(work.get('card_supplement_inputs'), list) and work['card_supplement_inputs']:
            projection['_card_supplement_inputs'] = copy.deepcopy(work['card_supplement_inputs'][-4:])
        _cur_work_ctx = getattr(controller, '_context_for', lambda _w: None)(work)
        _is_group_work = getattr(_cur_work_ctx, 'chat_type', None) == 'group'
        _dual_track_src = getattr(getattr(controller, 'sources', None), '_dual_track_pre_expand', False) is True
        if (tape_enabled or _dual_track_src) and isinstance(snapshot.get('active_plan'), dict):
            projection['_dual_track_full_plan'] = copy.deepcopy(snapshot['active_plan'])
            if isinstance(snapshot.get('plan_node_states'), dict):
                projection['_dual_track_plan_states'] = dict(snapshot['plan_node_states'])
            if isinstance(snapshot.get('ready_plan_nodes'), (list, tuple)):
                projection['_dual_track_ready_nodes'] = list(snapshot['ready_plan_nodes'])
        if tape_enabled or _is_group_work:
            if work.get('_unlocked_drawers') and '_unlocked_drawers' not in projection:
                projection['_unlocked_drawers'] = list(work['_unlocked_drawers'])
            turn_steps = [
                s for s in (work.get('_dual_track_turn_steps') or ())
                if isinstance(s, dict) and s.get('work_revision') == cur_rev
            ]
            if turn_steps:
                projection['_dual_track_turn_steps'] = copy.deepcopy(turn_steps)
                frozen_map = work.get('_dual_track_frozen_user_by_rev') or {}
                frozen_val = frozen_map.get(str(cur_rev)) or frozen_map.get(cur_rev)
                if isinstance(frozen_val, str) and frozen_val:
                    projection['_dual_track_frozen_user'] = frozen_val
            all_ctx_inputs = [i for i in (work.get('inputs') or ()) if isinstance(i, dict)]
            if any(i.get('work_revision') is not None or i.get('revision') is not None for i in all_ctx_inputs):
                cur_ctx_inputs = [
                    i for i in all_ctx_inputs
                    if int(i.get('work_revision') or i.get('revision') or 1) == cur_rev
                ]
            elif any(i.get('source_version_at_ingest') is not None for i in all_ctx_inputs):
                latest_ctx_sv = max(int(i.get('source_version_at_ingest') or 0) for i in all_ctx_inputs)
                cur_ctx_inputs = [
                    i for i in all_ctx_inputs
                    if int(i.get('source_version_at_ingest') or 0) == latest_ctx_sv
                ]
            else:
                cur_ctx_inputs = [all_ctx_inputs[-1]] if all_ctx_inputs else []
            cur_turn_text = ' '.join(str(i.get('text') or '') for i in cur_ctx_inputs).strip()
            if not cur_turn_text and all_ctx_inputs:
                cur_turn_text = str(all_ctx_inputs[-1].get('text') or '').strip()
            _bind_p2p_context_epoch_and_echo(
                controller, work, projection,
                cur_rev=cur_rev, cur_turn_text=cur_turn_text, cur_ctx_inputs=cur_ctx_inputs,
                turn_steps=turn_steps, is_group_work=_is_group_work,
            )
            try:
                from xcsoa_runtime.tessera.context_chain_compiler import resolve_quoted_turn_context
                _rt_q = getattr(controller, '_runtime', None)
                _out_rec_q = getattr(getattr(_rt_q, 'work_store', None), 'output_records', None)
                _outbox_q = getattr(getattr(_rt_q, '_schema_host', None), 'outbox', None)
                _peer_out_recs_q = []
                if _is_group_work and getattr(_cur_work_ctx, 'conversation_ref', None):
                    for _pb in (getattr(getattr(_rt_q, '_schema_host', None), '_bindings', None) or {}).values():
                        if getattr(_pb, 'chat_id', None) == _cur_work_ctx.conversation_ref:
                            _prec = getattr(getattr(getattr(_pb, 'runtime', None), 'work_store', None), 'output_records', None)
                            if _prec is not None and _prec is not _out_rec_q and _prec not in _peer_out_recs_q:
                                _peer_out_recs_q.append(_prec)
                    _iter_peers_q = getattr(_rt_q, '_iter_same_group_work_archives', None)
                    if callable(_iter_peers_q):
                        for _, _, _, _p_cold_out in _iter_peers_q(_cur_work_ctx):
                            if _p_cold_out is not None and _p_cold_out not in _peer_out_recs_q:
                                _peer_out_recs_q.append(_p_cold_out)
                _quote_block, _quote_deps = resolve_quoted_turn_context(
                    _cur_work_ctx,
                    cur_ctx_inputs,
                    sources=getattr(controller, 'sources', None),
                    output_records=_out_rec_q,
                    peer_output_records=_peer_out_recs_q,
                    outbox_owner=_outbox_q,
                    projection=projection,
                    work=work,
                    journal=getattr(controller, 'journal', None),
                )
                if _quote_block:
                    projection['_quoted_message_context'] = _quote_block
                    _maybe_auto_relock_quoted_context_epoch(controller, work, projection, cur_rev)
                _new_q_deps = [d for d in _quote_deps if d not in prepared['dependencies']]
                if _new_q_deps:
                    prepared['dependencies'] = [*prepared['dependencies'], *_new_q_deps]
                    _prior_q_val = prepared['validate']
                    def _validate_quote_deps(phase, _pv=_prior_q_val, _qd=_new_q_deps):
                        if _pv(phase) is not True:
                            return False
                        controller.sources.validate_dependencies(controller._context_for(work), _qd)
                        return True
                    prepared['validate'] = _validate_quote_deps
            except Exception:
                pass
        if tape_enabled:
            if cur_turn_text:
                import re as _re
                from xcsoa_runtime.workspace.triage_desk_protocol import (
                    is_ambiguous_short_deictic_request,
                    is_underspecified_ultra_short_request,
                )
                from xcsoa_runtime.channels.feishu.unified_choice_card import can_emit_choice_card_for_turn
                if cur_rev >= 2:
                    tm = _re.search(r'第\s*(\d+)\s*轮', cur_turn_text)
                    if tm and any(tok in cur_turn_text for tok in ('原话', '原始回答', '字句', '调取', '怎么回', '怎么答', '具体', '找给我', '翻一下')):
                        try:
                            from xcsoa_runtime.workspace.adaptive_tools import _WorkReads
                            out_rec = getattr(getattr(getattr(controller, '_runtime', None), 'work_store', None), 'output_records', None)
                            bt = _WorkReads.backtrack_sealed_turn_verbatim(
                                controller._context_for(work), out_rec, controller.sources,
                                work=work, turn_number=int(tm.group(1)), query=cur_turn_text,
                            )
                            if bt.get('status') == 'FOUND':
                                turn_n = bt['turn']
                                u_match = next(
                                    (str(inp.get('text') or '') for idx_i, inp in enumerate(work.get('inputs') or (), 1)
                                     if int(inp.get('work_revision') or inp.get('revision') or idx_i) == turn_n),
                                    '',
                                )
                                projection['_verbatim_backtrack_sheet'] = (
                                    f"《L2 原话回溯只读摘录（output.sqlite 第 {turn_n} 轮）》\n"
                                    f"- 用户第 {turn_n} 轮原话：{u_match[:400]}\n"
                                    f"- 玄武第 {turn_n} 轮原话（output_id={bt.get('output_id')}）：{str(bt.get('text') or '')[:1200]}"
                                )
                        except Exception:
                            pass
                has_cur_atts = bool(projection.get('attachment_occurrences'))
                has_cur_quote = bool(projection.get('_quoted_message_context'))
                if not turn_steps:
                    try:
                        from xcsoa_runtime.context.derived.semantic_initial_router import evaluate_semantic_initial_route
                        _sem_route = evaluate_semantic_initial_route(
                            query_text=cur_turn_text,
                            unlocked_drawers=tuple(projection.get('_unlocked_drawers') or ()),
                            has_attachments=has_cur_atts,
                            is_group_topic=bool(_is_group_work),
                        )
                        if _sem_route.mode == 'DIRECT_SELECT' and _sem_route.selected_drawer:
                            _cur_drw = list(projection.get('_unlocked_drawers') or work.get('_unlocked_drawers') or ())
                            if _sem_route.selected_drawer not in _cur_drw:
                                _cur_drw.append(_sem_route.selected_drawer)
                                work['_unlocked_drawers'] = list(_cur_drw)
                                projection['_unlocked_drawers'] = list(_cur_drw)
                            if _sem_route.route_note_zh:
                                projection['_semantic_route_note'] = _sem_route.route_note_zh
                        elif (
                            _sem_route.mode == 'PROACTIVE_CHOICE_CARD'
                            and can_emit_choice_card_for_turn(work)
                            and not has_cur_quote
                        ):
                            work['_proactive_semantic_choice_candidates'] = [
                                dict(
                                    drawer_id=c.drawer_id,
                                    display_title_zh=c.display_title_zh,
                                    hit_rate=c.hit_rate,
                                    dense_cosine=c.dense_cosine,
                                )
                                for c in _sem_route.competing_candidates
                            ]
                            if _sem_route.route_note_zh:
                                projection['_semantic_route_note'] = _sem_route.route_note_zh
                    except Exception:
                        pass
                if (
                    (is_ambiguous_short_deictic_request(cur_turn_text) or is_underspecified_ultra_short_request(cur_turn_text))
                    and can_emit_choice_card_for_turn(work)
                    and not has_cur_quote
                    and (cur_rev >= 2 or not has_cur_atts)
                ):
                    projection['_ambiguous_clarify_hint'] = (
                        "[分诊台澄清约束] 当前指令极短且缺少具体改动目标或原文材料，严禁复读上一轮批评或擅自编造修改；"
                        "请只提 1 个简短澄清问题，并列出 2-4 条带编号（1./2./3.）的具体可选推进方向供对方点选确认。"
                    )
            if (
                (_is_group_work or work.get('_enable_symmetric_speaker_header'))
                and isinstance(projection.get('speaker'), dict)
                and (projection['speaker'].get('canonical_name') or projection['speaker'].get('display_name'))
            ):
                projection['_symmetric_speaker_header'] = True
            if not work.get('_frozen_session_system_prompt'):
                from xcsoa_runtime.tessera.prompt_facet_compiler import compile_core_frozen_baseline_prompt as _ccfbp
                _base_sys, _base_facets = _ccfbp()
                work['_frozen_session_system_prompt'] = _base_sys
                work['_frozen_session_facets'] = list(_base_facets)
            projection['_frozen_session_system_prompt'] = str(work['_frozen_session_system_prompt'])
            projection['_frozen_session_facets'] = list(work['_frozen_session_facets'])
            if not work.get('_frozen_session_tools'):
                work['_frozen_session_tools'] = _build_static_session_tools_envelope(projection, projection.get('_unlocked_drawers') or ())
            projection['_frozen_session_tools'] = copy.deepcopy(work['_frozen_session_tools'])
        _copy_v1034_tail_hooks(work, projection)
        _apply_v1039_injection_and_quote_hooks(work, projection)
        try:
            from xcsoa_ext_public_web_kb.host_bridge import active_public_web_tool_names
            pw_tool_names = active_public_web_tool_names(
                work_id=work.get('id'),
                work_revision=work.get('revision'),
            )
            if pw_tool_names:
                projection['_public_web_tool_names'] = list(pw_tool_names)
        except ImportError:
            pass
        try:
            from xcsoa_ext_overwatch.turn_decorator import active_overwatch_tool_names
            ow_tool_names = active_overwatch_tool_names(
                work_id=work.get('id'),
                work_revision=work.get('revision'),
            )
            if ow_tool_names:
                projection['_overwatch_tool_names'] = list(ow_tool_names)
        except ImportError:
            pass
        tape_result = None
        if tape_enabled and (work.get('revision', 1) > 1 or isinstance(work.get('_active_handoff_packet'), dict)):
            from xcsoa_runtime.workspace.hold_recovery_and_retry import compile_work_context_tape_safely
            out_records = getattr(getattr(controller, '_runtime', None), 'work_store', None)
            out_records = getattr(out_records, 'output_records', None)
            handoff_pkt = work.get('_active_handoff_packet')
            tape_result = compile_work_context_tape_safely(
                controller, work, out_records,
                handoff_packet=handoff_pkt if isinstance(handoff_pkt, dict) else None)
            if tape_result['dialogue_turns']:
                projection['dialogue_turns'] = tape_result['dialogue_turns']
            if work.get('_withheld_revisions'):
                projection['_withheld_revisions'] = [int(r) for r in work['_withheld_revisions'] if isinstance(r, int)]
            if isinstance(handoff_pkt, dict):
                projection['context_handoff'] = copy.deepcopy(handoff_pkt)
            tape_deps = [d for d in tape_result['dependencies'] if d not in prepared['dependencies']]
            if tape_deps:
                prepared['dependencies'] = [*prepared['dependencies'], *tape_deps]
                prior_tape_validator = prepared['validate']
                def validate_tape_dependencies(phase):
                    if prior_tape_validator(phase) is not True:
                        return False
                    controller.sources.validate_dependencies(controller._context_for(work), tape_deps)
                    return True
                prepared['validate'] = validate_tape_dependencies
        _lock_v1042_session_anchor_and_step0_prefetch(controller, work, projection)
        # Module A (v1.0.14): Group topic timeline (multi-root + unsealed <5min root + bot outputs),
        # strict U02 Law 02/03 cross-topic gate, and P2P cross-Work Rev 1 bounded continuity.
        try:
            import re as _re_ma
            from contextlib import closing as _closing_ma
            from xcsoa_runtime.tessera.context_chain_compiler import (
                _fetch_row,
                _load_assistant_outputs_for_work,
                compile_work_context_tape,
                strip_residual_think_tags,
            )
            _ma_ctx = controller._context_for(work)
            _ma_rt = getattr(controller, '_runtime', None)
            _ma_shard = getattr(controller.sources, 'shard_store', None)
            _ma_out_rec = getattr(getattr(_ma_rt, 'work_store', None), 'output_records', None)
            _ma_outbox = getattr(getattr(_ma_rt, '_schema_host', None), 'outbox', None)
            from xcsoa_runtime.tessera.context_chain_compiler import _clean_human_member_name
            _ma_roster = {}
            for _m_item in (projection.get('studio_roster') or ()):
                if not isinstance(_m_item, dict):
                    continue
                _m_clean = _clean_human_member_name(_m_item.get('canonical_name') or _m_item.get('display_name') or '')
                if not _m_clean:
                    continue
                for _m_key in (_m_item.get('internal_member_id'), _m_item.get('open_id')):
                    _mk_s = str(_m_key or '').strip()
                    if _mk_s:
                        _ma_roster[_mk_s] = _m_clean
            _sp_info = projection.get('speaker') if isinstance(projection.get('speaker'), dict) else {}
            _sp_clean = _clean_human_member_name(_sp_info.get('canonical_name') or _sp_info.get('display_name') or '')
            if _sp_clean and _ma_ctx is not None:
                for _sp_k in (getattr(_ma_ctx, 'member_id', None), getattr(_ma_ctx, 'principal_id', None)):
                    if _sp_k and str(_sp_k) not in _ma_roster:
                        _ma_roster[str(_sp_k)] = _sp_clean

            def _resolve_ma_speaker(raw_mid):
                s_mid = str(raw_mid or '').strip()
                if not s_mid:
                    return '成员'
                hit = _ma_roster.get(s_mid)
                if hit:
                    return hit
                resolver = getattr(controller.sources, '_resolve_member_name', None)
                if callable(resolver):
                    resolved = _clean_human_member_name(resolver(s_mid))
                    if resolved:
                        _ma_roster[s_mid] = resolved
                        return resolved
                if s_mid.startswith(('ou_', 'mem_')):
                    return '会话成员'
                return s_mid
            _ma_new_deps = []
            if _ma_ctx is not None and _ma_ctx.chat_type == 'group':
                _ma_msg = getattr(getattr(_ma_ctx, 'envelope', None), 'message', None)
                _ma_thread = getattr(_ma_msg, 'thread_id', None) if _ma_msg is not None else None
                _ma_root = getattr(_ma_msg, 'root_id', None) if _ma_msg is not None else None
                _ma_cur_mrefs = {
                    str(it.get('message_ref')) for it in (work.get('inputs') or ())
                    if isinstance(it, dict) and it.get('message_ref')
                }
                _ma_cur_txt = ' '.join(str(it.get('text') or '') for it in (work.get('inputs') or ())[-3:] if isinstance(it, dict))
                _ma_cross_re = _re_ma.compile(
                    r'(?:全群|整个群|群里所有话题|群内所有话题|各个话题|所有话题|今天群里聊了什么|群里今天聊了什么|群里都聊了什么|全群汇总|全群总结)'
                )
                # Strict U02 Law 02 & 03: single-topic queries MUST leave cross_topic_chat_messages empty!
                projection['cross_topic_chat_messages'] = []
                if not (_ma_thread or _ma_root) and _ma_msg is not None and _ma_shard is not None and getattr(_ma_rt, '_group_topic_drawer', False):
                    _cand_root_mid = getattr(_ma_msg, 'message_id', None)
                    if _cand_root_mid and hasattr(_ma_shard, 'get_thread_messages'):
                        try:
                            _probe_th = _ma_shard.get_thread_messages(_ma_ctx, 'chat-current', _cand_root_mid)
                            if len(_probe_th.get('messages') or ()) > 1:
                                _ma_root = _cand_root_mid
                        except Exception:
                            pass
                if (_ma_thread or _ma_root) and _ma_shard is not None:
                    _topic_meta = []
                    if (_ma_thread or (_ma_root and getattr(_ma_rt, '_group_topic_drawer', False))) and hasattr(_ma_shard, 'current_topic_multi_roots_metadata'):
                        _topic_meta = _ma_shard.current_topic_multi_roots_metadata(
                            _ma_ctx, _ma_thread, _ma_root, limit=64
                        )
                    elif hasattr(_ma_shard, 'current_topic_text_metadata'):
                        _topic_meta = [
                            dict(message_id=mid, content_sha256=sha)
                            for mid, sha in _ma_shard.current_topic_text_metadata(_ma_ctx, 'chat-current')
                        ]
                    _tl_entries = []
                    _seen_tl_mids = set()
                    for meta in _topic_meta:
                        mid = meta['message_id']
                        if mid in _ma_cur_mrefs or mid in _seen_tl_mids:
                            continue
                        row = _fetch_row(controller.sources, _ma_ctx, mid)
                        if row is None or row.get('chat_id') != _ma_ctx.conversation_ref:
                            continue
                        orig = row.get('origin') or {}
                        if _ma_thread and orig.get('thread_id') and orig.get('thread_id') != _ma_thread:
                            continue
                        _seen_tl_mids.add(mid)
                        raw_t = str(orig.get('raw_content_type') or 'text').lower()
                        res_list = orig.get('resources') or ()
                        if raw_t == 'image' or (res_list and res_list[0].get('type') == 'image'):
                            mk = 'IMAGE'
                        elif raw_t in ('file', 'media') or (res_list and res_list[0].get('type') == 'file'):
                            mk = 'FILE'
                        elif raw_t == 'audio' or (res_list and res_list[0].get('type') == 'audio'):
                            mk = 'AUDIO'
                        else:
                            mk = 'TEXT'
                        is_root = bool(meta.get('is_root')) if 'is_root' in meta else bool(
                            (orig.get('root_id') is None and not orig.get('parent_id')) or orig.get('root_id') == mid or mid == _ma_root
                        )
                        txt = str(row.get('rendered_text') or row.get('content') or '').strip()
                        if mk != 'TEXT' and res_list:
                            fn = str(res_list[0].get('file_name') or res_list[0].get('file_key') or mk)
                            if not txt or txt.startswith('{'):
                                txt = f'[{mk}: {fn}]'
                        _tl_entries.append(dict(
                            message_id=mid,
                            speaker=_resolve_ma_speaker(row.get('member_id')),
                            member_id=row.get('member_id'),
                            representation=row.get('representation'),
                            text=txt,
                            origin_create_time_ms=int(meta.get('origin_create_time_ms') or row.get('origin_create_time_ms') or 0),
                            thread_id=orig.get('thread_id'),
                            root_id=orig.get('root_id'),
                            effective_root_id=meta.get('effective_root_id') or (mid if is_root else (orig.get('root_id') or _ma_root or mid)),
                            parent_id=orig.get('parent_id'),
                            is_root=is_root,
                            is_assistant=False,
                            media_kind=mk,
                        ))
                        src_ver = row.get('source_version', 1)
                        dep = dict(source_ref='chat-current', source_version=src_ver, version=src_ver,
                                   message_ref=mid, message_revision=row.get('message_revision', 1),
                                   content_sha256=row.get('content_sha256'))
                        if dep.get('content_sha256') and dep not in prepared['dependencies'] and dep not in _ma_new_deps:
                            _ma_new_deps.append(dep)
                    # Unsealed <5min same-topic messages (both root & WAITING_SEAL peer replies) from FiveTypeStorage observations
                    _ma_host_bindings = getattr(getattr(_ma_rt, '_schema_host', None), '_bindings', None) or {}
                    _ma_binding = _ma_host_bindings.get(getattr(_ma_rt, 'scope', None))
                    _ma_storage = getattr(_ma_binding, 'storage', None)
                    if _ma_storage is not None and hasattr(_ma_storage, '_db'):
                        try:
                            from xcsoa_runtime.tessera.tessera_source import extract_feishu_post_plaintext
                            with _ma_storage._db(_ma_storage.journal) as _sdb:
                                _obs_rows = list(_sdb.execute(
                                    "SELECT message_id, observation_ref, observation_json, "
                                    "json_extract(observation_json,'$.origin.sender_id') AS member_id "
                                    "FROM observations "
                                    "WHERE json_extract(observation_json,'$.origin.chat_id')=? "
                                    "ORDER BY rowid DESC LIMIT 48",
                                    (_ma_ctx.conversation_ref,),
                                ).fetchall())
                                if _ma_root and _ma_root not in _seen_tl_mids and _ma_root not in _ma_cur_mrefs and not any(r['message_id'] == _ma_root for r in _obs_rows):
                                    _root_orow = _sdb.execute(
                                        "SELECT message_id, observation_ref, observation_json, "
                                        "json_extract(observation_json,'$.origin.sender_id') AS member_id "
                                        "FROM observations "
                                        "WHERE message_id=? AND json_extract(observation_json,'$.origin.chat_id')=? "
                                        "ORDER BY rowid DESC LIMIT 1",
                                        (_ma_root, _ma_ctx.conversation_ref),
                                    ).fetchone()
                                    if _root_orow is not None:
                                        _obs_rows.append(_root_orow)
                            for _orow in _obs_rows:
                                _omid = str(_orow['message_id'] or '')
                                if not _omid or _omid in _seen_tl_mids or _omid in _ma_cur_mrefs:
                                    continue
                                _obs_meta = json.loads(_orow['observation_json'])
                                _cap = _ma_storage._capture_manifest(_ma_storage._observation(_orow['observation_ref']))
                                _norm = _cap.get('normalized') or {}
                                _n_orig = _norm.get('origin') or {}
                                _n_th = _n_orig.get('thread_id')
                                _n_rt = _n_orig.get('root_id')
                                _n_pa = _n_orig.get('parent_id')
                                _belongs = bool(
                                    (_ma_root and _omid == _ma_root and (not _ma_thread or not _n_th or _n_th == _ma_thread))
                                    or (_ma_thread and _n_th and _n_th == _ma_thread)
                                    or (_ma_root and _n_rt and _n_rt == _ma_root and (not _ma_thread or not _n_th or _n_th == _ma_thread))
                                )
                                if not _belongs:
                                    continue
                                _raw_t_u = str(_n_orig.get('raw_content_type') or _norm.get('msg_type') or 'text').lower()
                                _res_u = _n_orig.get('resources') or ()
                                if _raw_t_u == 'image' or (_res_u and _res_u[0].get('type') == 'image'):
                                    _mk_u = 'IMAGE'
                                elif _raw_t_u in ('file', 'media') or (_res_u and _res_u[0].get('type') == 'file'):
                                    _mk_u = 'FILE'
                                elif _raw_t_u == 'audio' or (_res_u and _res_u[0].get('type') == 'audio'):
                                    _mk_u = 'AUDIO'
                                else:
                                    _mk_u = 'TEXT'
                                _raw_c = str(_norm.get('content') or '')
                                _txt_c = (extract_feishu_post_plaintext(_raw_c) or _raw_c).strip()
                                if _mk_u != 'TEXT' and _res_u and (not _txt_c or _txt_c.startswith('{')):
                                    _fn_u = str(_res_u[0].get('file_name') or _res_u[0].get('file_key') or _mk_u)
                                    _txt_c = f'[{_mk_u}: {_fn_u}]'
                                if not _txt_c:
                                    continue
                                _is_root_u = bool(
                                    (_n_rt is None and not _n_pa)
                                    or (_n_rt == _omid)
                                    or (_ma_root and _omid == _ma_root and not _n_pa)
                                )
                                _eff_root_u = _omid if _is_root_u else (_n_rt or _ma_root or _omid)
                                _seen_tl_mids.add(_omid)
                                _tl_entries.append(dict(
                                    message_id=_omid,
                                    speaker=_resolve_ma_speaker(_orow['member_id'] or _n_orig.get('sender_id')),
                                    text=_txt_c,
                                    origin_create_time_ms=int(
                                        _n_orig.get('origin_create_time_ms')
                                        or _n_orig.get('message_create_time_ms')
                                        or _n_orig.get('create_time_ms')
                                        or _obs_meta.get('event_time_ms')
                                        or 0
                                    ),
                                    thread_id=_n_th,
                                    root_id=_n_rt,
                                    effective_root_id=_eff_root_u,
                                    parent_id=_n_pa,
                                    is_root=_is_root_u,
                                    is_assistant=False,
                                    media_kind=_mk_u,
                                ))
                        except Exception as _unsealed_exc:
                            projection['_topic_unsealed_fallback_diag'] = type(_unsealed_exc).__name__
                    # Collect strictly same-group peer bridges, cold/hot records & output_records (zero cross-chat or P2P leakage)
                    _peer_bridges = [controller.work_trace_bridge] if controller.work_trace_bridge is not None else []
                    _peer_out_recs = [_ma_out_rec] if _ma_out_rec is not None else []
                    _peer_archive_tuples = []
                    _own_store = getattr(_ma_rt, 'work_store', None)
                    if _own_store is not None:
                        _peer_archive_tuples.append((str(getattr(_ma_ctx, 'member_id', '') or ''), controller.journal, _own_store, _ma_out_rec, True))
                    for _pb in _ma_host_bindings.values():
                        if getattr(_pb, 'chat_id', None) != _ma_ctx.conversation_ref:
                            continue
                        _p_rt = getattr(_pb, 'runtime', None)
                        _p_br = getattr(getattr(_p_rt, 'controller', None), 'work_trace_bridge', None)
                        if _p_br is not None and _p_br not in _peer_bridges:
                            _peer_bridges.append(_p_br)
                        _p_or = getattr(getattr(_p_rt, 'work_store', None), 'output_records', None)
                        if _p_or is not None and _p_or not in _peer_out_recs:
                            _peer_out_recs.append(_p_or)
                    _iter_same_grp = getattr(_ma_rt, '_iter_same_group_work_archives', None)
                    if callable(_iter_same_grp):
                        for _p_sender, _p_j, _p_rec, _p_out_v in _iter_same_grp(_ma_ctx):
                            if _p_out_v is not None and _p_out_v not in _peer_out_recs:
                                _peer_out_recs.append(_p_out_v)
                            _peer_archive_tuples.append((_p_sender, _p_j, _p_rec, _p_out_v, False))
                    # Merge Xuanwu's own confirmed SENT outputs across all same-group actors (including cold archives) in this topic
                    if _ma_outbox is not None and _peer_out_recs and getattr(_ma_outbox, 'connection', None) is not None:
                        try:
                            _orows = _ma_outbox.connection.execute(
                                "SELECT r.provider_message_id, r.created_at, r.updated_at, a.intent_json "
                                "FROM outbox_records r JOIN action_runs a USING(action_run_id) "
                                "WHERE r.state='SENT' "
                                "AND json_extract(a.intent_json,'$.operation')='CAPTURE_REPLY' "
                                "AND json_extract(a.intent_json,'$.audience_ref')=? "
                                "ORDER BY r.rowid DESC LIMIT 64",
                                (_ma_ctx.conversation_ref,),
                            ).fetchall()
                            for _pm, _cat, _upd, _ij in _orows:
                                if not _pm or _pm in _seen_tl_mids:
                                    continue
                                _io = json.loads(_ij) if isinstance(_ij, str) else {}
                                if _io.get('audience_ref') != _ma_ctx.conversation_ref:
                                    continue
                                _oid_str = str(_io.get('object_id') or '')
                                if not _oid_str.startswith('work_reply_'):
                                    continue
                                _twid = _oid_str[len('work_reply_'):]
                                _t_ident = {}
                                for _br in _peer_bridges:
                                    _st = _br.trace.state(_twid)
                                    if isinstance(_st, dict) and isinstance(_st.get('identity'), dict):
                                        _t_ident = _st['identity']
                                        break
                                if not _t_ident:
                                    from scripts.studio_product_service import fold_journal_work_states_readonly as _fold_j_states
                                    for _, _pj, _, _, _ in _peer_archive_tuples:
                                        _pst = _fold_j_states(_pj).get(_twid)
                                        if isinstance(_pst, dict) and isinstance(_pst.get('identity'), dict):
                                            _t_ident = _pst['identity']
                                            break
                                _t_th, _t_rt = _t_ident.get('thread_ref'), _t_ident.get('topic_ref')
                                if not ((_ma_thread and _t_th == _ma_thread) or (_ma_root and _t_rt == _ma_root)):
                                    continue
                                _bot_text = ''
                                _pref = str(_io.get('payload_ref') or '')
                                if _pref.startswith('output:'):
                                    _target_oid = _pref.split(':', 1)[1]
                                    for _orec in _peer_out_recs:
                                        try:
                                            with _orec.journal._mutex, _closing_ma(_orec._connect()) as _odb:
                                                _prow = _odb.execute(
                                                    "SELECT body FROM output_parts WHERE output_id=? AND body_state='VISIBLE' LIMIT 1",
                                                    (_target_oid,),
                                                ).fetchone()
                                            if _prow is not None and _prow['body'] is not None:
                                                _bot_text = strip_residual_think_tags(
                                                    bytes(_prow['body']).decode('utf-8', errors='replace')
                                                ).strip()
                                                if _bot_text:
                                                    break
                                        except Exception:
                                            continue
                                if not _bot_text:
                                    _over = _io.get('object_version')
                                    for _orec in _peer_out_recs:
                                        _by_r = _load_assistant_outputs_for_work(_orec, _twid)
                                        _a_ent = _by_r.get(_over)
                                        if _a_ent and _a_ent.get('text'):
                                            _bot_text = strip_residual_think_tags(str(_a_ent['text'])).strip()
                                            if _bot_text:
                                                break
                                if _bot_text:
                                    _seen_tl_mids.add(_pm)
                                    _tl_entries.append(dict(
                                        message_id=str(_pm),
                                        speaker='小乌龟',
                                        text=_bot_text,
                                        origin_create_time_ms=int(_upd or _cat or 0),
                                        thread_id=_t_th or _ma_thread,
                                        root_id=_t_rt or _ma_root,
                                        effective_root_id=_t_rt or _ma_root or str(_pm),
                                        parent_id=_t_rt or _ma_root,
                                        is_root=False,
                                        is_assistant=True,
                                        media_kind='TEXT',
                                    ))
                        except Exception as _bot_merge_exc:
                            projection['_topic_bot_merge_diag'] = type(_bot_merge_exc).__name__
                    if _tl_entries:
                        _drawer_thermal_on = bool(getattr(_ma_rt, '_group_topic_drawer', False))
                        if _drawer_thermal_on:
                            _cur_msg_ts = int(getattr(_ma_msg, 'create_time', 0) or 0)
                            _cur_mid_str = str(getattr(_ma_msg, 'message_id', '') or '')
                            _prior_ts = [
                                int(e.get('origin_create_time_ms') or 0)
                                for e in _tl_entries
                                if str(e.get('message_id') or '') != _cur_mid_str
                                and int(e.get('origin_create_time_ms') or 0) > 0
                            ]
                            _last_prior_ms = max(_prior_ts) if _prior_ts else 0
                            _idle_gap_ms = (_cur_msg_ts - _last_prior_ms) if (_cur_msg_ts > 0 and _last_prior_ms > 0 and _cur_msg_ts >= _last_prior_ms) else 0
                            _recent_human_speakers = {
                                str(e.get('member_id') or e.get('speaker') or '')
                                for e in _tl_entries
                                if not e.get('is_assistant')
                                and (not _cur_msg_ts or not e.get('origin_create_time_ms') or 0 <= _cur_msg_ts - int(e['origin_create_time_ms']) <= 180_000)
                            }
                            if getattr(_ma_ctx, 'member_id', None):
                                _recent_human_speakers.add(str(_ma_ctx.member_id))
                            _recent_human_speakers.discard('')
                            _is_hot = (
                                bool(work.get('_is_group_followup_turn'))
                                or bool(work.get('_card_dual_translation_note'))
                                or bool(work.get('card_supplement_inputs'))
                                or len(_recent_human_speakers) >= 2
                                or (0 < _last_prior_ms and _idle_gap_ms <= 180_000)
                                or _last_prior_ms == 0
                            )
                            if _is_hot:
                                projection['topic_thermal_state'] = 'HOT'
                                projection['current_topic_timeline'] = _tl_entries
                            elif _idle_gap_ms <= 1_800_000:
                                projection['topic_thermal_state'] = 'WARM'
                                _roots_only = [e for e in _tl_entries if e.get('is_root')]
                                _tail_non_roots = [e for e in _tl_entries if not e.get('is_root')][-4:]
                                projection['current_topic_timeline'] = _roots_only + _tail_non_roots
                            else:
                                projection['topic_thermal_state'] = 'COLD'
                                # Cold topic (>30m idle): suppress multi-person raw history bloat; rely on F0 SUM* + WRK1..N index
                                projection['current_topic_timeline'] = [e for e in _tl_entries if e.get('is_root')][:1]
                        else:
                            projection['current_topic_timeline'] = _tl_entries
                    # Pre-compile [同话题关联工单索引] (WRK1..N) across own + same-group hot/cold peer archives in dual-track mode
                    if getattr(controller.sources, '_dual_track_pre_expand', False) is True and _peer_archive_tuples:
                        _related_candidates = []
                        _seen_rel_wids = {str(work.get('id') or '')}
                        from scripts.studio_product_service import (
                        fold_journal_work_states_readonly as _fold_j_states_rel,
                        resolve_work_effective_state_and_empty_retired as _resolve_rel_work_state,
                    )
                        for _p_sender, _p_j, _p_rec, _p_out_v, _is_own in _peer_archive_tuples:
                            try:
                                _states_snap = list(_fold_j_states_rel(_p_j).items())
                            except Exception:
                                continue
                            for _rwid, _rst in _states_snap:
                                if not _rwid or _rwid in _seen_rel_wids or not isinstance(_rst, dict):
                                    continue
                                _rident = _rst.get('identity') or {}
                                if _rident.get('chat_ref') != _ma_ctx.conversation_ref:
                                    continue
                                if _rident.get('purpose_kind', 'INTERACTION') != 'INTERACTION' or _rident.get('trigger_kind', 'INTERACTION') == 'WAKE':
                                    continue
                                _r_th, _r_tp, _r_mid = _rident.get('thread_ref'), _rident.get('topic_ref'), _rident.get('message_ref')
                                _match_topic = bool(
                                    (_ma_thread and _r_th and _r_th == _ma_thread)
                                    or (_ma_root and (_r_tp == _ma_root or _r_mid == _ma_root))
                                )
                                if not _match_topic or not _r_mid:
                                    continue
                                _trig_row = _fetch_row(controller.sources, _ma_ctx, _r_mid)
                                if not isinstance(_trig_row, dict) or _trig_row.get('chat_id') != _ma_ctx.conversation_ref:
                                    continue
                                _seen_rel_wids.add(_rwid)
                                _w_rows = ()
                                _mem_names = []
                                try:
                                    with _p_j._mutex:
                                        _w_rows = list(_p_j._borrow_work_events(_rwid))
                                    _by_s = {r['seq']: r for r in _w_rows if isinstance(r, dict) and 'seq' in r}
                                    _wm_vers = {}
                                    _wm_bodies = {}
                                    for _gr in (r['request'] for r in _w_rows if r.get('kind') == 'next_call_accepted' and isinstance(r.get('request'), dict)):
                                        _og = _gr.get('origin') or {}
                                        if _og.get('kind') != 'MODEL_PROPOSAL':
                                            continue
                                        _dec = _by_s.get(_og.get('decision_seq')) or {}
                                        if (_dec.get('value') or {}).get('kind') != 'work_memory':
                                            continue
                                        for _ent in (_dec['value'].get('entries') or ()):
                                            if isinstance(_ent, dict) and _ent.get('name'):
                                                _nm = str(_ent['name'])
                                                _vr = int(_ent.get('base_version', 0)) + 1
                                                if _vr >= _wm_vers.get(_nm, 0):
                                                    _wm_vers[_nm] = _vr
                                                    _wm_bodies[_nm] = str(_ent.get('body') or '')[:600]
                                    _live_peer_w = getattr(getattr(_p_j, '_schema_runtime', None), 'controller', None)
                                    _live_peer_w = _live_peer_w.works.get(_rwid) if _live_peer_w is not None else None
                                    if isinstance(_live_peer_w, dict):
                                        for _bw in (_live_peer_w.get('_batched_work_memories') or ()):
                                            if isinstance(_bw, dict) and _bw.get('name'):
                                                _bnm = str(_bw['name'])
                                                _bvr = int(_bw.get('version', 1))
                                                if _bvr >= _wm_vers.get(_bnm, 0):
                                                    _wm_vers[_bnm] = _bvr
                                                    _wm_bodies[_bnm] = str(_bw.get('body') or '')[:600]
                                    _mem_names = [f"{k}(v{v})" for k, v in _wm_vers.items()]
                                except Exception:
                                    _mem_names = []
                                    _wm_bodies = {}
                                _out_ids = []
                                _latest_out_brief = ''
                                try:
                                    _outs_map = _load_assistant_outputs_for_work(_p_out_v, _rwid)
                                    for _orev in sorted(_outs_map):
                                        _oe = _outs_map[_orev]
                                        if _oe.get('output_id'):
                                            _out_ids.append(str(_oe['output_id']))
                                        if _oe.get('text'):
                                            _latest_out_brief = str(_oe['text']).strip()[:220]
                                except Exception:
                                    pass
                                _live_rel_w = controller.works.get(_rwid) if _is_own else None
                                _eff_state, _skip_empty_retired = _resolve_rel_work_state(
                                    _p_j,
                                    _rwid,
                                    _rst,
                                    has_outputs_or_memory=bool(_mem_names or _out_ids or _latest_out_brief),
                                    w_rows=_w_rows,
                                    live_work=_live_rel_w,
                                )
                                if _skip_empty_retired:
                                    continue
                                _author_id = str(_rident.get('member_id') or _p_sender or '')
                                _author_nm = _resolve_ma_speaker(_author_id)
                                _created_ts = int(_trig_row.get('origin_create_time_ms') or 0)
                                _goal_txt = str(_trig_row.get('rendered_text') or _trig_row.get('content') or '').strip()[:140]
                                _related_candidates.append((
                                    (_created_ts, _rwid),
                                    dict(
                                        work_id=_rwid,
                                        owner_member_id=_author_id,
                                        author_name=_author_nm,
                                        thread_ref=_r_th,
                                        topic_ref=_r_tp,
                                        state=_eff_state,
                                        revision=int(_rst.get('work_revision') or 1),
                                        goal_brief=_goal_txt,
                                        memory_names=_mem_names,
                                        memory_entries=[
                                            dict(name=_k, version=_wm_vers[_k], body=_wm_bodies.get(_k, ''))
                                            for _k in _wm_vers
                                            if _wm_bodies.get(_k)
                                        ],
                                        output_ids=_out_ids,
                                        latest_output_brief=_latest_out_brief,
                                        same_scope=bool(_is_own),
                                    ),
                                    _trig_row,
                                ))
                        if _related_candidates:
                            _related_candidates.sort(key=lambda x: x[0])
                            _rel_items = []
                            for _idx_w, (_, _ritem, _trow) in enumerate(_related_candidates[:8], 1):
                                _ritem['handle'] = f'WRK{_idx_w}'
                                _rel_items.append(_ritem)
                                _tver = _trow.get('source_version', 1)
                                _tdep = dict(
                                    source_ref='chat-current',
                                    source_version=_tver,
                                    version=_tver,
                                    message_ref=_trow['message_ref'],
                                    message_revision=_trow.get('message_revision', 1),
                                    content_sha256=_trow.get('content_sha256'),
                                )
                                if _tdep.get('content_sha256') and _tdep not in prepared['dependencies'] and _tdep not in _ma_new_deps:
                                    _ma_new_deps.append(_tdep)
                            projection['same_topic_related_works'] = _rel_items
                            _peer_wms_flat = []
                            for _ri in _rel_items:
                                for _me in (_ri.get('memory_entries') or ()):
                                    _peer_wms_flat.append(dict(
                                        work_handle=_ri.get('handle'),
                                        work_id=_ri.get('work_id'),
                                        author_name=_ri.get('author_name'),
                                        name=_me.get('name'),
                                        version=_me.get('version', 1),
                                        body=_me.get('body', ''),
                                    ))
                            if _peer_wms_flat:
                                projection['same_topic_peer_memories'] = _peer_wms_flat[:6]
                # Tier 2: explicit cross-topic whole-group read-only summary ONLY on explicit whole-group cue
                if _ma_cross_re.search(_ma_cur_txt) and _ma_shard is not None and hasattr(_ma_shard, 'current_group_chat_metadata'):
                    _now_ms_g = int(getattr(getattr(_ma_rt, '_schema_host', None), 'clock_ms', lambda: int(__import__('time').time() * 1000))())
                    _since_ms = max(0, _now_ms_g - 86_400_000)
                    _g_meta = _ma_shard.current_group_chat_metadata(_ma_ctx, since_ms=_since_ms, limit=40, include_topics=True)
                    _cross_list = []
                    for gm in _g_meta:
                        gmid = gm['message_id']
                        if gmid in _ma_cur_mrefs:
                            continue
                        grow = _fetch_row(controller.sources, _ma_ctx, gmid)
                        if grow is None or grow.get('chat_id') != _ma_ctx.conversation_ref:
                            continue
                        gtxt = str(grow.get('rendered_text') or grow.get('content') or '').strip()
                        if not gtxt:
                            continue
                        _cross_list.append(dict(
                            message_id=gmid,
                            speaker=_resolve_ma_speaker(grow.get('member_id')),
                            text=gtxt,
                            origin_create_time_ms=int(gm.get('origin_create_time_ms') or 0),
                            thread_id=gm.get('thread_id'),
                            root_id=gm.get('root_id'),
                        ))
                        gver = grow.get('source_version', 1)
                        gdep = dict(source_ref='chat-current', source_version=gver, version=gver,
                                    message_ref=gmid, message_revision=grow.get('message_revision', 1),
                                    content_sha256=grow.get('content_sha256'))
                        if gdep.get('content_sha256') and gdep not in prepared['dependencies'] and gdep not in _ma_new_deps:
                            _ma_new_deps.append(gdep)
                    projection['cross_topic_chat_messages'] = _cross_list
            elif (_ma_ctx is not None and _ma_ctx.chat_type == 'p2p' and cur_rev == 1
                  and not work.get('_explicit_topic_reset') and not projection.get('dialogue_turns')):
                # P2P new Work Rev 1 continuity: carry bounded recent dialogue from most recent prior Work in same scope
                _cur_scope = work.get('authenticated_scope')
                _cur_member = work.get('member_id') or getattr(_ma_ctx, 'member_id', None)
                _prior_candidates = [
                    pw for pwid, pw in reversed(list(controller.works.items()))
                    if pwid != work['id'] and isinstance(pw, dict) and pw.get('inputs')
                    and pw.get('authenticated_scope') == _cur_scope
                    and (not _cur_member or not pw.get('member_id') or pw.get('member_id') == _cur_member)
                    and not pw.get('_explicit_topic_reset')
                    and (pw.get('state') in ('DONE', 'CLOSED', 'HOLD', 'PAUSED', 'FAILED', 'STOPPED', 'READY', 'NEW')
                         or (controller.work_trace_bridge and controller.work_trace_bridge.is_closed(pwid)))
                ]
                if _prior_candidates:
                    _prev_w = _prior_candidates[0]
                    _prev_tape = compile_work_context_tape(
                        _ma_ctx, _prev_w, _ma_out_rec, controller.sources,
                        token_budget=6_000, journal=controller.journal, include_current_revision=True,
                    )
                    _prev_turns = list(_prev_tape.get('dialogue_turns') or ())[-4:]
                    if _prev_turns:
                        projection['dialogue_turns'] = _prev_turns
                        for _td in _prev_tape.get('dependencies') or ():
                            if _td not in prepared['dependencies'] and _td not in _ma_new_deps:
                                _ma_new_deps.append(_td)
            if _ma_new_deps:
                prepared['dependencies'] = [*prepared['dependencies'], *_ma_new_deps]
                _prior_ma_val = prepared['validate']
                def _validate_ma_deps(phase, _pv=_prior_ma_val, _md=_ma_new_deps):
                    if _pv(phase) is not True:
                        return False
                    controller.sources.validate_dependencies(controller._context_for(work), _md)
                    return True
                prepared['validate'] = _validate_ma_deps
        except Exception:
            pass
        adopted, adopted_dependencies = controller.select_results(work, next_ref) if next_ref else ([],[])
        required_outputs = prepared.get('required_output_ids')
        if required_outputs and not set(required_outputs) <= {item['material'].get('output_id') for item in adopted}:
            raise ContextHold('REQUIRED_HISTORICAL_OUTPUT_NOT_ADOPTED')
        if adopted:
            if 'adopted_prior_inputs' in projection:
                raise ContextHold('ADOPTION_PROJECTION_COLLISION')
            projection['adopted_prior_inputs'] = adopted
            prepared['dependencies'] = [*prepared['dependencies'], *adopted_dependencies]
            original_validator = prepared['validate']
            def validate_adopted(phase):
                if original_validator(phase) is not True:
                    return False
                with controller.executor.warm_result_window(controller,work):
                    ctx = controller._context_for(work)
                    gate = controller.executor.source_view
                    gate.authorize_warm_result(controller, work, ctx.purpose)
                    gate.authorize_origin_dependencies(ctx, adopted_dependencies)
                    controller.sources.validate_dependencies(ctx, adopted_dependencies)
                    current = controller.current_next_call(work['id'])
                    if current is None or current['reference'] != next_ref:
                        raise ContextHold('ADOPTION_CURRENT_INPUT_CHANGED')
                return True
            prepared['validate'] = validate_adopted
        gaps=prepared.get('model_safe_gaps',[])
        if type(gaps) is not list:
            raise ContextHold('SAFE_CONTEXT_GAP_CONTRACT')
        allowed_scopes={
            'UNAVAILABLE':'Use only currently available evidence within the accepted scope.',
            'PARTIAL_SCOPE':'Answer only the explicitly accepted subset; the original goal remains incomplete.'}
        for gap in gaps:
            if (type(gap) is not dict or set(gap)!={'visible_obligation_label','public_reason','answer_scope'}
                    or gap['visible_obligation_label'] is not None
                    or gap['public_reason'] not in allowed_scopes
                    or gap['answer_scope']!=allowed_scopes[gap['public_reason']]):
                raise ContextHold('SAFE_CONTEXT_GAP_CONTRACT')
        if gaps:
            if 'coverage_gaps' in projection:raise ContextHold('SAFE_CONTEXT_GAP_COLLISION')
            projection['coverage_gaps']=copy.deepcopy(gaps)
        provenance=_provenance(controller,projection,prepared['spans'],prepared['dependencies'])
        strategy='M0_G_FULL' if not self.selection_enabled else 'S0_NO_CHUNK'
        selection=prepared.get('selection')
        selected_ids=[];influencing_ids=[];required_closure_ids=[];alias_paths={}
        long_source=False
        if selection is not None:
            if type(selection) is not dict:raise ContextHold('SELECTION_PLAN_INVALID')
            short=selection.get('short_source')
            if type(short) is not bool:raise ContextHold('EXPLICIT_SELECTION_FLAGS_REQUIRED')
            long_source=not short
            atoms=[];paths=set();span_by_path={x['path']:x for x in prepared['spans']}
            if len(span_by_path)!=len(prepared['spans']):raise ContextHold('DUPLICATE_SPAN_PATH')
            for block in selection.get('blocks',[]):
                if type(block) is not dict:raise ContextHold('SELECTION_PLAN_INVALID')
                path=block.get('path')
                if path not in span_by_path or path in paths:raise ContextHold('BLOCK_APPROVAL_REQUIRED')
                paths.add(path);atoms.append(dict(block,text=span_by_path[path]['text']))
            if long_source and not atoms:raise ContextHold('LONG_STRUCTURE_REQUIRED')
            original_atoms=atoms
            atoms,required,optional,alias_paths=_canonical_blocks(atoms,
                selection.get('required_ids',[]),selection.get('optional_ids',[]),provenance)
            chosen=select_blocks(atoms,required,
                                 selection_enabled=self.selection_enabled,short_source=short,
                                 optional_ids=optional)
            strategy=chosen['strategy'];selected_ids=chosen['selected_ids']
            influencing_ids=[row['block_id'] for row in original_atoms]
            required_closure_ids=chosen['required_closure_ids'];remap={}
            if strategy=='M1_DECLARED_CLOSURE':
                if 'blocks' in projection:raise ContextHold('PROJECTION_BLOCK_COLLISION')
                for atom in original_atoms:_replace(projection,atom['path'],None)
                projection['blocks']=[dict(block_id=b['block_id'],kind=b.get('kind','material'),text=b['text'])
                                      for b in chosen['blocks']]
                remap={b['path']:'/blocks/'+str(i)+'/text' for i,b in enumerate(chosen['blocks'])}
                remap={path:remap[representative] for path,representative in alias_paths.items()
                       if representative in remap}
                provenance=[dict(row,path=remap[row['path']]) if row['path'] in remap else row
                            for row in provenance if row['path'] not in paths or row['path'] in remap]
            _verify_selected_projection(projection,chosen,remap,provenance)
        provenance,visible_aliases=_deduplicate_visible_spans(projection,provenance)
        if strategy=='M0_G_FULL' and not visible_aliases:
            # No representation alias changed this legacy byte partition. Its
            # original cold Journal reader reconstructs exactly these receipts;
            # SourcePreparedV2 and the complete original readset remain guarded.
            provenance=[{k:v for k,v in row.items() if k!='canonical_representation'} for row in provenance]
        admission=dict(admitted=None,input_tokens=None,method='EXISTING_PROVIDER_SHORT_PATH_NOT_TOKEN_MEASURED')
        if self.token_admission is not None and not defer_admission:
            from xcsoa_runtime.tessera.handoff_compiler import (
                compile_context_handoff_v2,
                fold_consumed_observations_hinge,
                handoff_threshold_for,
                has_open_human_card,
                hinge_threshold_for,
            )
            before=digest(projection)
            admission=_call_token_admission_pumping_inbox(self.token_admission,controller,system,copy.deepcopy(projection))
            if (type(admission) is not dict or admission.get('admitted') is not True
                    or type(admission.get('method')) is not str or not admission['method']
                    or (admission.get('input_tokens') is not None and
                        (type(admission['input_tokens']) is not int or admission['input_tokens']<0))
                    or digest(projection)!=before
                    or admission.get('projection_sha256')!=digest(projection)
                    or admission.get('system_sha256')!=digest(system)
                    or type(admission.get('max_input_tokens')) is not int
                    or admission['max_input_tokens']<=0
                    or admission.get('basis') not in ('EXACT_TOKENIZER','OWNER_APPROVED_CONSERVATIVE')
                    or not admission.get('qualification_ref')):
                raise ContextHold('TOKEN_BUDGET_NOT_ADMITTED')
            bound=(admission.get('input_tokens') if admission['basis']=='EXACT_TOKENIZER'
                   else admission.get('admission_token_bound'))
            max_in = admission['max_input_tokens']
            if type(bound) is not int or bound < 0:
                raise ContextHold('TOKEN_BUDGET_NOT_ADMITTED')
            # Level-1 Hinge folding before throwing TOKEN_BUDGET_NOT_ADMITTED (U-03 / WS2).
            if tape_enabled and projection.get('observations') and (
                bound >= hinge_threshold_for(max_in) or len(projection['observations']) >= 2
            ):
                wm_names = [m.get('name') for m in (projection.get('work_memory') or ()) if isinstance(m, dict) and m.get('name')]
                hinge_min_chars = 1200 if bound >= hinge_threshold_for(max_in) else 4096
                folded_obs, folded_cnt = fold_consumed_observations_hinge(
                    projection['observations'],
                    work_memories=wm_names,
                    min_chars=hinge_min_chars,
                )
                if folded_cnt > 0:
                    projection['observations'] = folded_obs
                    admission = _call_token_admission_pumping_inbox(self.token_admission, controller, system, copy.deepcopy(projection))
                    if type(admission) is dict and admission.get('admitted') is True:
                        bound = (admission.get('input_tokens') if admission.get('basis') == 'EXACT_TOKENIZER'
                                 else admission.get('admission_token_bound'))
            # Level-2 Adaptive 8-section handoff BEFORE TOKEN_BUDGET_NOT_ADMITTED (guard open cards).
            if tape_enabled and type(bound) is int and bound >= handoff_threshold_for(max_in) and not has_open_human_card(work):
                _dt_for_fold = list((tape_result or {}).get('dialogue_turns') or ())
                pkt = _annotate_handoff_fold_epoch(
                    controller, work,
                    compile_context_handoff_v2(
                        work=work,
                        dialogue_turns=_dt_for_fold,
                        verified_dependencies=prepared['dependencies'],
                        prior_packet=work.get('_active_handoff_packet')),
                    _dt_for_fold,
                )
                handoff_rel = 'handoffs/' + work['id'] + '-r' + str(work.get('revision', 1)) + '-' + digest(pkt)[:12] + '.json'
                if not (controller.journal.root / handoff_rel).exists():
                    controller.journal.artifact(handoff_rel, pkt, bind=True)
                work['_active_handoff_packet'] = pkt
                from xcsoa_runtime.tessera.context_chain_compiler import compile_work_context_tape
                out_records = getattr(getattr(controller, '_runtime', None), 'work_store', None)
                out_records = getattr(out_records, 'output_records', None)
                trimmed_tape = compile_work_context_tape(
                    controller._context_for(work), work, out_records, controller.sources,
                    handoff_packet=pkt, journal=controller.journal)
                projection['context_handoff'] = copy.deepcopy(pkt)
                if trimmed_tape['dialogue_turns']:
                    projection['dialogue_turns'] = trimmed_tape['dialogue_turns']
                else:
                    projection.pop('dialogue_turns', None)
                _lock_v1042_session_anchor_and_step0_prefetch(controller, work, projection)
                admission = _call_token_admission_pumping_inbox(self.token_admission, controller, system, copy.deepcopy(projection))
                if type(admission) is dict and admission.get('admitted') is True:
                    bound = (admission.get('input_tokens') if admission.get('basis') == 'EXACT_TOKENIZER'
                             else admission.get('admission_token_bound'))
            if type(bound) is not int or bound<0 or bound>max_in:
                raise ContextHold('TOKEN_BUDGET_NOT_ADMITTED')
        elif long_source and not defer_admission:raise ContextHold('LONG_CONTEXT_TOKEN_ADMISSION_REQUIRED')
        if defer_admission:
            if tape_enabled and projection.get('observations') and len(projection['observations']) >= 2:
                from xcsoa_runtime.tessera.handoff_compiler import fold_consumed_observations_hinge
                wm_names = [m.get('name') for m in (projection.get('work_memory') or ()) if isinstance(m, dict) and m.get('name')]
                folded_obs, folded_cnt = fold_consumed_observations_hinge(
                    projection['observations'],
                    work_memories=wm_names,
                    min_chars=4096,
                )
                if folded_cnt > 0:
                    projection['observations'] = folded_obs
            admission=dict(admitted=False,input_tokens=None,method='FINAL_FULL_INPUT_ADMISSION_PENDING')
        evidence=dict(schema='TESSERA_CONTEXT_PROJECTION_V1',strategy=strategy,m2='OFF',
            internal_gaps=copy.deepcopy(prepared.get('internal_gaps',[])),
            context_scope_binding=copy.deepcopy(prepared.get('context_scope_binding')),
            retrieval_traces=copy.deepcopy(prepared.get('context_traces',[])),
            selected_ids=selected_ids,influencing_ids=influencing_ids,
            required_closure_ids=required_closure_ids,
            alias_paths=copy.deepcopy(alias_paths),visible_aliases=copy.deepcopy(visible_aliases),
            dependencies=copy.deepcopy(prepared['dependencies']),
            full_snapshot_sha256=digest(snapshot),projection_sha256=digest(projection),
            selected_coverage='DECLARED_DEPENDENCIES_ONLY',sent_coverage='PROVIDER_NOT_YET_VERIFIED',
            token_admission=copy.deepcopy(admission),token_ids=None,cache_hit=None,
            status='READY_WITH_LIMITS' if prepared.get('limits') else 'READY_WITH_DECLARED_COVERAGE',
            selection_effect='COMMON_BOUNDARY_ONLY' if strategy!='M1_DECLARED_CLOSURE' else 'DECLARED_STRUCTURE_SELECTION')
        if memory_source_anchors:
            evidence['work_memory_source_anchors'] = memory_source_anchors
        if tape_enabled:
            _attach_v1042_prefix_anchor_evidence(evidence, projection)
        guard=_RequestGuard(controller,work,system,snapshot,projection,prepared['validate'],provenance)
        if guard.validate('before_send',system,snapshot,projection) is not True:
            raise ContextHold('OWNER_REVALIDATION_REQUIRED')
        _compiled = ContextProjection(projection,guard,evidence)
        _store_recent_step_compile(self,controller,work,snapshot,system,projection,guard,evidence,defer_admission=defer_admission)
        try:
            from xcsoa_ext_overwatch.tap_emitter import emit_overwatch_tap as _ow_tap
            _ow_tap(tap_id=8, layer_enum=8, origin_db_family="TESSERA_1D_CONTEXT_COMPILER", origin_db_relpath="workspace/output.sqlite", origin_table_or_stream="compiled_1d_messages", origin_primary_key=f"{work['id']}:r{work.get('revision', 0)}", origin_revision_or_gen=int(work.get('revision', 0) or 0), origin_row_sha256=str(evidence.get('projection_sha256') or ''), primary_keys={"work_id": str(work['id']), "work_revision": int(work.get('revision', 0) or 0), "turn_id": f"trn_{work['id']}_r{work.get('revision', 0)}"}, numeric_telemetry={"input_tokens": int((admission or {}).get('input_tokens') or 0)}, payload={"strategy": strategy, "projection_sha256": str(evidence.get('projection_sha256') or ''), "status": str(evidence.get('status') or '')}, fact_plane_bitmap=0b111000)
        except Exception:
            pass
        return _compiled


_FINAL_COMPILER_READERS=tuple((name,getattr(ContextCompiler,name))
    for name in ('compile','_compile','compile_final','admit_final'))

ADOPTION_L2_READER = ContextCompiler._compile

ContextCompiler._background_readers = (ContextCompiler.compile, ContextCompiler.compile_final, ContextCompiler.admit_final)


def _mirror_ephemeral_map_to_projection(work, projection):
    eph = work.get('_ephemeral_cognitive_map')
    if isinstance(eph, dict) and not projection.get('_dual_track_full_plan') and not projection.get('active_plan'):
        projection['_dual_track_full_plan'] = copy.deepcopy(eph)
        projection['_dual_track_plan_states'] = copy.deepcopy(eph.get('plan_node_states') or {})
        projection['_dual_track_ready_nodes'] = list(eph.get('ready_plan_nodes') or ())
    if work.get('_public_web_tier') and not projection.get('_public_web_tier'):
        projection['_public_web_tier'] = str(work['_public_web_tier'])


def _extract_projection_allowed_drawers(proj):
    from xcsoa_runtime.workspace.work_root_envelope import get_work_root_envelope
    env = get_work_root_envelope(proj)
    return env.tool_mask.allowed_drawers if env is not None else None


def _copy_root_envelope_to_projection(work, projection):
    from xcsoa_runtime.workspace.work_root_envelope import serialize_work_root_envelope
    env = work.get('_root_envelope')
    if env is not None:
        serialized = serialize_work_root_envelope(env)
        if serialized is not None:
            projection['_root_envelope'] = serialized


def _attach_v1043_b2_radar_and_hinge_tail(work, projection):
    from xcsoa_runtime.tessera.session_prefix_cache_compiler import build_b2_precompile_red_radar
    _copy_root_envelope_to_projection(work, projection)
    if not projection.get('_b2_precompile_red_radar_md'):
        radar = build_b2_precompile_red_radar(projection)
        if radar.get('markdown'):
            projection['_b2_precompile_red_radar_md'] = str(radar['markdown'])
        projection['_b2_precompile_red_radar_meta'] = {k: v for k, v in radar.items() if k != 'markdown'}
    for key in ('_cognitive_hinge_workbench_md', '_spotlight_desk_md', '_overwatch_supervisor_tail_feedback'):
        if work.get(key) and not projection.get(key):
            projection[key] = str(work[key])
    _mirror_ephemeral_map_to_projection(work, projection)


def _ensure_controller_scope_anchor_store(controller, work: dict, projection: dict) -> dict | None:
    if controller is None:
        return None
    scope_id, _ = _resolve_step0_scope_and_root(controller, work, projection)
    if scope_id and not projection.get('scope_id'):
        projection['scope_id'] = scope_id
    store = getattr(controller, '_scope_session_anchors', None)
    if not isinstance(store, dict):
        store = {}
        setattr(controller, '_scope_session_anchors', store)
    return store


def _lock_v1042_session_anchor_and_step0_prefetch(controller, work, projection):
    """Lock Layer B session anchor from Turn 1 per `(scope_id, epoch_id)` across recycled Works + Step-0 prefetch."""
    if not isinstance(work, dict) or not isinstance(projection, dict):
        return
    from xcsoa_runtime.tessera.session_prefix_cache_compiler import build_or_reuse_session_anchor
    scope_store = _ensure_controller_scope_anchor_store(controller, work, projection)
    anchor = build_or_reuse_session_anchor(
        projection, work=work, scope_anchor_store=scope_store, eager_turn1=True,
    )
    if isinstance(anchor, dict):
        projection['_frozen_session_anchor_v1'] = copy.deepcopy(anchor)
    _maybe_attach_laya_step0_badges(controller, work, projection)
    _attach_v1043_b2_radar_and_hinge_tail(work, projection)


def _resolve_step0_scope_and_root(controller, work, projection):
    from pathlib import Path
    from xcsoa_runtime.evaluation.laya_flywheel.shadow_tap import resolve_dream_trajectory_root
    jroot = getattr(getattr(controller, 'journal', None), 'root', None)
    scope_id = str(
        work.get('_dream_scope_id')
        or projection.get('scope_id')
        or (Path(jroot).parent.name if jroot is not None else '')
        or work.get('id')
        or ''
    )
    traj_root = resolve_dream_trajectory_root(getattr(controller, '_runtime', None) or controller)
    return scope_id, traj_root


def _extract_step0_query_text_preview(work):
    inputs = work.get('inputs') or ()
    if inputs and isinstance(inputs[-1], dict):
        return str(inputs[-1].get('text') or '')[:240]
    return str(work.get('goal') or work.get('_cue_intent_cluster') or '')[:240]


def _extract_step0_origin_work_id(work):
    meta = work.get('_lineage_spine_meta') if isinstance(work.get('_lineage_spine_meta'), dict) else {}
    return str(work.get('_origin_work_id') or work.get('_l3_origin_work_id') or meta.get('origin_work_id') or work.get('parent_work_id') or '')


def _maybe_attach_laya_step0_badges(controller, work, projection):
    if work.get('_step0_prefetched_bridge_badges'):
        projection['_step0_prefetched_bridge_badges'] = str(work['_step0_prefetched_bridge_badges'])
        return
    from xcsoa_runtime.context.derived.laya_decision_port import get_default_laya_decision_port
    laya_port = getattr(getattr(controller, '_runtime', None), '_laya_decision_port', None) or get_default_laya_decision_port()
    if laya_port is None or not hasattr(laya_port, 'prefetch_step0_bridge_nameplates'):
        return
    try:
        scope_id, traj_root = _resolve_step0_scope_and_root(controller, work, projection)
        eff_root = traj_root if getattr(laya_port, '_step0_trajectory_root', None) is None else None
        rt_bundle = getattr(getattr(getattr(controller, '_runtime', None), 'sources', None), '_v1034_bundle', None)
        embed_fn = rt_bundle.get('embed_fn') if isinstance(rt_bundle, dict) else None
        badges = laya_port.prefetch_step0_bridge_nameplates(
            scope_id=scope_id,
            cue_signature=str(work.get('_cue_signature') or ''),
            host_handle_registry=getattr(controller, '_active_handle_registry', None),
            trajectory_root=eff_root,
            query_vec_768=work.get('_turn_query_vec_768'),
            query_text=_extract_step0_query_text_preview(work),
            origin_work_id=_extract_step0_origin_work_id(work),
            embed_fn=embed_fn,
            journal_root=getattr(getattr(controller, 'journal', None), 'root', None),
            projection=projection,
        )
        if badges and badges.get('badge_block'):
            projection['_step0_prefetched_bridge_badges'] = str(badges['badge_block'])
            projection['_step0_badge_tier'] = str(badges.get('tier') or '')
            projection['_step0_recommended_hop'] = str(badges.get('recommended_hop') or '')
            projection['_step0_match_channel'] = str(badges.get('match_channel') or '')
            projection['_step0_avoided_wall_channels'] = list(badges.get('avoided_wall_channels') or ())
            work['_step0_match_channel'] = str(badges.get('match_channel') or '')
            work['_step0_badge_tier'] = str(badges.get('tier') or '')
            work['_step0_recommended_hop'] = str(badges.get('recommended_hop') or '')
    except Exception:
        pass


def _attach_v1042_prefix_anchor_evidence(evidence, projection):
    from xcsoa_runtime.tessera.context_chain_compiler import compile_1d_linear_messages
    from xcsoa_runtime.tessera.prompt_facet_compiler import compile_dynamic_dual_track_system_prompt
    from xcsoa_runtime.tessera.session_prefix_cache_compiler import compute_prefix_anchor_metrics
    from xcsoa_runtime.workspace.triage_desk_protocol import build_desk_tools_for_drawers, infer_unlocked_drawers
    from xcsoa_runtime.tessera.agentloop_injection_state_machine import collect_active_state_machine_facet_ids
    exp_unlocked = infer_unlocked_drawers(projection.get('_unlocked_drawers'), projection.get('schemas'))
    dyn = compile_dynamic_dual_track_system_prompt(None, projection, exp_unlocked)
    sm_facets = collect_active_state_machine_facet_ids(projection, exp_unlocked)
    evidence['model_exposed_facets'] = list(dict.fromkeys([*dyn['model_exposed_facets'], *sm_facets]))
    sp = projection.get('speaker')
    ct = str(sp.get('conversation_type') or 'p2p') if isinstance(sp, dict) else 'p2p'
    tools = build_desk_tools_for_drawers(exp_unlocked, include_extended=True, edition_mode=projection.get('_edition_mode'), chat_type=ct)
    msgs = compile_1d_linear_messages(projection)
    metrics = compute_prefix_anchor_metrics(msgs, system_prompt=str(dyn.get('system_prompt') or ''), tools=tools)
    evidence['prefix_anchor_sha256'] = metrics['prefix_anchor_sha256']
    evidence['prefix_messages_count'] = metrics['prefix_messages_count']


def _apply_card_and_f0_projection_hints(work, projection, cur_rev):
    note = work.get('_card_dual_translation_note')
    f0_note = work.get('_f0_thread_summary_context') if work.get('_run_f0_thread_summary_rev') == cur_rev else None
    parts = []
    if isinstance(note, str) and note:
        parts.append(note)
    if isinstance(f0_note, str) and f0_note:
        parts.append(f0_note)
        projection['f0_thread_summary_requested'] = True
    elif work.get('_run_f0_thread_summary_rev') == cur_rev:
        projection['f0_thread_summary_requested'] = True
    if parts:
        projection['_card_dual_translation_note'] = "\n".join(parts)


_STEP_COMPILE_CACHE_TTL_S = 30.0


def _step_compile_cache_key(controller, work, snapshot, system):
    if work is None or snapshot is None:
        return None
    runtime = getattr(controller, '_runtime', None)
    drawer_flag = bool(getattr(runtime, '_group_topic_drawer', False))
    return (digest(snapshot), _work_identity(work), digest(system), drawer_flag)


def _store_recent_step_compile(compiler, controller, work, snapshot, system, projection, guard, evidence, *, defer_admission=False):
    cache_key = _step_compile_cache_key(controller, work, snapshot, system)
    if cache_key is None:
        return
    if not defer_admission and compiler.token_admission is None and len(projection.get('observations') or ()) >= 2:
        return
    compiler._recent_step_compile_cache = (
        time.monotonic(),
        cache_key,
        copy.deepcopy(projection),
        guard,
        copy.deepcopy(evidence),
    )


def _validate_cached_step_guard(cached_guard, system, snapshot, cached_proj):
    try:
        return cached_guard.validate('before_send', system, snapshot, cached_proj) is True
    except (ContextHold, PermissionError):
        return False


def _try_reuse_verified_step_compile(compiler, controller, work, snapshot, system):
    cached = getattr(compiler, '_recent_step_compile_cache', None)
    cache_key = _step_compile_cache_key(controller, work, snapshot, system)
    if cached is None or cache_key is None:
        return None
    cached_mono, cached_key, cached_proj, cached_guard, cached_ev = cached
    if cached_key != cache_key or (time.monotonic() - cached_mono) > _STEP_COMPILE_CACHE_TTL_S:
        compiler._recent_step_compile_cache = None
        return None
    if (getattr(cached_guard, '_controller', None) is not controller
            or getattr(cached_guard, '_work', None) is not work
            or not _validate_cached_step_guard(cached_guard, system, snapshot, cached_proj)):
        compiler._recent_step_compile_cache = None
        return None
    reused_proj = copy.deepcopy(cached_proj)
    reused_ev = copy.deepcopy(cached_ev)
    reused_ev['token_admission'] = dict(
        admitted=False,
        input_tokens=None,
        method='FINAL_FULL_INPUT_ADMISSION_PENDING',
    )
    reused_ev['step_compile_cache_reused'] = True
    return ContextProjection(reused_proj, cached_guard, reused_ev)


def _pump_compile_owner_inbox(controller):
    from xcsoa_runtime.workspace.foreground_slot_scheduler import pump_active_owner_ingress_if_safe
    return pump_active_owner_ingress_if_safe(controller=controller)


def _call_token_admission_pumping_inbox(token_admission, controller, system, projection_copy):
    from xcsoa_runtime.workspace.foreground_slot_scheduler import run_blocking_io_with_owner_inbox_pump
    return run_blocking_io_with_owner_inbox_pump(
        None,
        token_admission,
        system,
        projection_copy,
        controller=controller,
    )
