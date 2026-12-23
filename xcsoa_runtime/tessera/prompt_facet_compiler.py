"""Dynamic 3-Axis Prompt Facet Compiler with Session-Frozen Prefix KV-Cache Support.

Eliminates:
1. Monolithic static prompt bloat on trivial turns (`test_v1019` 3-axis facet orthogonality preserved 100%).
2. Token-0 `messages[0]` mutation across multi-step tool calls (`Step 1 -> Step 2..N`) and multi-turn
   sessions (`Turn 1 -> Turn 2..M`): when `_frozen_session_system_prompt` is present on `projection`,
   `messages[0]["content"]` stays 100% byte-identical while newly activated dynamic facets (unlocked
   business drawers, quote continuity, map rules) are returned as `tail_delta_prompt` for tail injection!
"""
from __future__ import annotations

from dataclasses import dataclass
import pathlib
import re
from typing import Any


PROMPTS_DIR = pathlib.Path(__file__).resolve().parents[1] / "prompts"

ALL_FOREGROUND_FACET_FILES: tuple[str, ...] = (
    "00_core_persona_and_output_v2.md",
    "02_routing_and_escalation_v2.md",
    "03_calling_desk_and_multiturn_v2.md",
    "04_map_hosting_and_replan_v2.md",
    "05_continuity_and_correction_v2.md",
    "06_group_topic_work_handoff_v2.md",
    "07_doc_progressive_reading_v2.md",
    "08_action_cards_and_side_effects_v2.md",
    "09_tutor_and_eval_redlines_v2.md",
    "10_sandbox_and_office_delivery_v2.md",
    "11_public_web_taint_guard_v2.md",
)

_EVAL_OR_HW_STRUCTURAL_TOKENS: tuple[str, ...] = (
    "Session C",
    "session_c",
    "评测红线",
    "作业批改",
    "tutor.",
    "learning.",
)

_FRONTMATTER_RE = re.compile(r"\A---\s*\n(.*?)\n---\s*\n", re.DOTALL)

# v1.0.33.9: L3 facet is tail-delta only. It is never part of ``select_facet_files`` so the
# ``messages[0]`` system prefix (and the :8000 KV-Cache prefix) stays byte-identical.
L3_TAIL_FACET_FILE = "15_l3_lineage_and_passgate_v2.md"


def _strip_frontmatter(raw: str) -> tuple[dict[str, str], str]:
    m = _FRONTMATTER_RE.match(raw)
    if not m:
        return {}, raw.strip()
    meta: dict[str, str] = {}
    for ln in m.group(1).splitlines():
        if ":" in ln:
            k, v = ln.split(":", 1)
            meta[k.strip()] = v.strip()
    return meta, raw[m.end() :].strip()


@dataclass(frozen=True)
class ComponentSignals:
    conversation_type: str = "p2p"
    has_continuity_supplement: bool = False
    has_quoted_message: bool = False
    has_non_image_attachments: bool = False
    related_work_count: int = 0
    has_task_interaction_context: bool = False
    card_affordance_active: bool = False
    tutor_or_eval_or_hw_cue: bool = False
    public_web_snapshot_count: int = 0
    bypass_f0: bool = False
    stage2_complexity: str = "TRIVIAL"
    stage2_estimated_turns: int = 1
    recommended_mode: str = "SINGLE_PASS"
    l3_obligation_active: bool = False
    speaker_open_id: str = ""


@dataclass(frozen=True)
class HarnessInvocationFrame:
    call_mode: str = "FOREGROUND_TURN"
    model_role: str = "FAST"
    turn_index: int = 0
    active_plan_mode: str | None = None
    unlocked_drawers: frozenset[str] = frozenset()
    mounted_doc_count: int = 0
    has_work_memory: bool = False


@dataclass(frozen=True)
class PrevDecisionReceipt:
    has_accepted_next_call: bool = False
    requested_model_role: str | None = None
    prev_tool_name: str | None = None
    prev_decision_kind: str | None = None
    pinned_handles: tuple[str, ...] = ()


class PromptFacetCompiler:
    """Deterministic 3-axis facet compiler with mtime-cached disk reads and tail-delta separation."""

    def __init__(self, prompts_dir: pathlib.Path | None = None) -> None:
        self.prompts_dir = pathlib.Path(prompts_dir) if prompts_dir is not None else PROMPTS_DIR
        self._cache: dict[str, tuple[int, dict[str, str], str]] = {}

    def _load_facet(self, filename: str) -> tuple[dict[str, str], str]:
        path = self.prompts_dir / filename
        st = path.stat()
        cached = self._cache.get(filename)
        if cached is not None and cached[0] == st.st_mtime_ns:
            return cached[1], cached[2]
        meta, body = _strip_frontmatter(path.read_text(encoding="utf-8"))
        if not body:
            raise ValueError(f"EMPTY_PROMPT_FACET:{filename}")
        self._cache[filename] = (st.st_mtime_ns, meta, body)
        return meta, body

    def select_facet_files(
        self,
        comp: ComponentSignals,
        frame: HarnessInvocationFrame,
        prev: PrevDecisionReceipt,
    ) -> list[str]:
        mode = frame.call_mode
        if mode == "INTENT_PROBE":
            return ["01_probe_intent_hr01_v2.md"]
        if mode in ("BG_F0_MICRO", "BG_F0_MULTIFACET"):
            return ["12_bg_f0_prescore_consolidation_v2.md"]
        if mode in ("SEMANTIC_CHECKPOINT", "HANDOFF_COMPACT"):
            return ["13_referee_semantic_checkpoint_and_handoff_v2.md"]

        rules: tuple[tuple[bool, str], ...] = (
            (True, "00_core_persona_and_output_v2.md"),
            (
                frame.model_role == "FAST"
                and (comp.stage2_complexity != "TRIVIAL" or frame.turn_index >= 1),
                "02_routing_and_escalation_v2.md",
            ),
            (
                frame.turn_index >= 1
                or comp.stage2_estimated_turns >= 2
                or frame.has_work_memory
                or prev.has_accepted_next_call,
                "03_calling_desk_and_multiturn_v2.md",
            ),
            (
                comp.recommended_mode == "MAP_CHUNKS"
                or frame.active_plan_mode == "MAP"
                or prev.prev_decision_kind == "plan_map"
                or comp.stage2_estimated_turns >= 3
                or (comp.stage2_complexity == "HEAVY" and comp.stage2_estimated_turns >= 2),
                "04_map_hosting_and_replan_v2.md",
            ),
            (
                comp.has_continuity_supplement
                or comp.has_quoted_message
                or comp.bypass_f0,
                "05_continuity_and_correction_v2.md",
            ),
            (
                comp.conversation_type == "group" or comp.related_work_count > 0,
                "06_group_topic_work_handoff_v2.md",
            ),
            (
                comp.has_non_image_attachments
                or "DOC_READER" in frame.unlocked_drawers
                or frame.mounted_doc_count > 0,
                "07_doc_progressive_reading_v2.md",
            ),
            (
                comp.has_task_interaction_context
                or comp.card_affordance_active
                or prev.prev_tool_name == "card.propose",
                "08_action_cards_and_side_effects_v2.md",
            ),
            (
                "TUTOR" in frame.unlocked_drawers or comp.tutor_or_eval_or_hw_cue,
                "09_tutor_and_eval_redlines_v2.md",
            ),
            (
                "PYTHON_SANDBOX" in frame.unlocked_drawers
                or "OFFICE_EXPORT" in frame.unlocked_drawers,
                "10_sandbox_and_office_delivery_v2.md",
            ),
            (
                comp.public_web_snapshot_count > 0,
                "11_public_web_taint_guard_v2.md",
            ),
        )
        return [fname for active, fname in rules if active]

    def compile_system_prompt(
        self,
        comp: ComponentSignals,
        frame: HarnessInvocationFrame,
        prev: PrevDecisionReceipt,
        *,
        user_text: str = "",
        glossary_path: pathlib.Path | str | None = None,
    ) -> dict[str, Any]:
        selected_files = self.select_facet_files(comp, frame, prev)
        facet_ids: list[str] = []
        sections: list[str] = []
        for fname in selected_files:
            meta, body = self._load_facet(fname)
            facet_ids.append(meta.get("facet_id", fname))
            sections.append(body)
        glossary_hits: tuple[str, ...] = ()
        if frame.call_mode == "FOREGROUND_TURN" and user_text:
            try:
                from xcsoa_runtime.evaluation.laya_flywheel.glossary import render_matched_glossary_block
                block, glossary_hits = render_matched_glossary_block(user_text, glossary_path=glossary_path)
                if block:
                    g_meta, g_body = self._load_facet("14_studio_glossary_v2.md")
                    facet_ids.append(g_meta.get("facet_id", "studio_glossary_v2"))
                    sections.append(f"{g_body}\n{block}")
            except Exception:
                pass
        assembled = "\n\n".join(sections)
        l3_tail, l3_ids = self.compile_l3_tail_delta(comp)
        return {
            "system_prompt": assembled,
            "system_prompt_facets": tuple(facet_ids),
            "model_exposed_facets": tuple(facet_ids) + l3_ids,
            "facet_count": len(facet_ids) + len(l3_ids),
            "char_length": len(assembled),
            "glossary_hits": glossary_hits,
            "tail_delta_prompt": l3_tail,
            "tail_delta_facets": l3_ids,
        }

    def compile_l3_tail_delta(self, comp: ComponentSignals) -> tuple[str, tuple[str, ...]]:
        """Return the L3 lineage/PassGate facet + active lineage & group/leader today-tomorrow board for tail injection (0 prefix drift)."""
        if not comp.l3_obligation_active:
            return "", ()
        meta, body = self._load_facet(L3_TAIL_FACET_FILE)
        parts: list[str] = [body]
        try:
            from xcsoa_runtime.l3.kernel import get_active_l3_kernel
            kernel = get_active_l3_kernel()
            if kernel is not None:
                if comp.speaker_open_id and hasattr(kernel, "active_lineage_context_sheet"):
                    sheet = str(kernel.active_lineage_context_sheet(comp.speaker_open_id) or "").strip()
                    if sheet:
                        parts.append(sheet)
                include_board = comp.conversation_type == "group" or (
                    bool(comp.speaker_open_id) and hasattr(kernel, "is_leader_open_id") and kernel.is_leader_open_id(comp.speaker_open_id)
                )
                if include_board and hasattr(kernel, "team_schedule_board_sheet"):
                    board_txt = str(kernel.team_schedule_board_sheet() or "").strip()
                    if board_txt:
                        parts.append(board_txt)
        except Exception:
            pass
        return "\n\n".join(parts), (meta.get("facet_id", L3_TAIL_FACET_FILE),)

    def compile_tail_delta_for_frozen_prefix(
        self,
        comp: ComponentSignals,
        frame: HarnessInvocationFrame,
        prev: PrevDecisionReceipt,
        *,
        frozen_facets: tuple[str, ...] | list[str] | set[str],
    ) -> tuple[str, tuple[str, ...]]:
        """Compile only newly-needed facets not present in `frozen_facets` for tail injection (0 prefix mutation)."""
        frozen_set = {str(x) for x in (frozen_facets or ())}
        delta_sections: list[str] = []
        delta_ids: list[str] = []
        for fname in self.select_facet_files(comp, frame, prev):
            meta, body = self._load_facet(fname)
            fid = meta.get("facet_id", fname)
            if fid not in frozen_set and fname not in frozen_set:
                delta_ids.append(fid)
                delta_sections.append(body)
        l3_tail, l3_ids = self.compile_l3_tail_delta(comp)
        if l3_tail:
            delta_sections.append(l3_tail)
            delta_ids.extend(x for x in l3_ids if x not in delta_ids)
        if not delta_sections:
            return "", ()
        return "[当轮动态增量操作规程]\n" + "\n\n".join(delta_sections), tuple(delta_ids)

    def compile_full_foreground_reference(self) -> str:
        sections = [self._load_facet(fname)[1] for fname in ALL_FOREGROUND_FACET_FILES]
        return "\n\n".join(sections)


_DEFAULT_COMPILER: PromptFacetCompiler | None = None


def get_default_prompt_facet_compiler() -> PromptFacetCompiler:
    global _DEFAULT_COMPILER
    if _DEFAULT_COMPILER is None:
        _DEFAULT_COMPILER = PromptFacetCompiler()
    return _DEFAULT_COMPILER


def compile_full_foreground_reference_prompt() -> str:
    return get_default_prompt_facet_compiler().compile_full_foreground_reference()


def compile_core_frozen_baseline_prompt() -> tuple[str, tuple[str, ...]]:
    """Compile the unified cross-topic Layer-A core baseline (`00_core_persona_and_output_v2.md`) for Radix KV reuse."""
    compiler = get_default_prompt_facet_compiler()
    meta, body = compiler._load_facet("00_core_persona_and_output_v2.md")
    fid = meta.get("facet_id", "core_persona_and_output_v2")
    return body, (fid,)


def derive_prompt_signals_from_projection(
    config: Any,
    projection: dict[str, Any] | None,
    unlocked_drawers: list[str] | tuple[str, ...] | set[str] | None = (),
) -> tuple[ComponentSignals, HarnessInvocationFrame, PrevDecisionReceipt]:
    """Pure read-only signal derivation from (config, projection, unlocked_drawers)."""
    proj = projection if isinstance(projection, dict) else {}
    speaker = proj.get("speaker") if isinstance(proj.get("speaker"), dict) else {}
    conv_type = "group" if str(speaker.get("conversation_type") or "p2p").strip() == "group" else "p2p"

    inputs = [i for i in (proj.get("inputs") or ()) if isinstance(i, dict)]
    cur_rev = int(proj.get("revision") or 1)
    has_rev_tags = any(i.get("work_revision") is not None or i.get("revision") is not None for i in inputs)
    cur_rev_inputs = [
        i for i in inputs
        if int(i.get("work_revision") if i.get("work_revision") is not None else (i.get("revision") if i.get("revision") is not None else 1)) == cur_rev
    ] if has_rev_tags else (inputs[-1:] if inputs else [])
    has_cont = bool(len(cur_rev_inputs) > 1 or proj.get("continuity_supplement") or proj.get("supplement"))
    has_quote = bool(proj.get("_quoted_message_context") or proj.get("_quoted_turn_records"))

    atts = [a for a in (proj.get("attachment_occurrences") or ()) if isinstance(a, dict)]
    from xcsoa_runtime.tessera.agentloop_injection_state_machine import derive_turn_injection_state
    _inj_st = derive_turn_injection_state(config, proj, unlocked_drawers)
    has_non_img_att = any(str(a.get("kind") or "file") != "image" for a in atts) or _inj_st.quoted_non_image_att_count > 0 or _inj_st.recalled_archive_att_count > 0
    rel_works = [w for w in (proj.get("related_works") or proj.get("same_topic_related_works") or ()) if isinstance(w, dict)]

    lho = proj.get("last_host_observation") if isinstance(proj.get("last_host_observation"), dict) else {}
    has_task_ctx = bool(
        isinstance(proj.get("task_interaction_context"), dict)
        or lho.get("kind") == "registered_task_interaction"
    )
    roster = proj.get("studio_roster") if isinstance(proj.get("studio_roster"), list) else []
    has_p2p_targets = any(isinstance(m, dict) and m.get("p2p_reachable") for m in roster)
    from xcsoa_runtime.tessera.grammar_manifest import has_explicit_user_card_command
    user_txt_joined = "\n".join(str(x.get("content") or x.get("text") or "") for x in (proj.get("inputs") or ()) if isinstance(x, dict))
    card_affordance = bool(has_task_ctx or has_p2p_targets or has_non_img_att or has_explicit_user_card_command(user_txt_joined))

    observations = [ob for ob in (proj.get("observations") or ()) if isinstance(ob, dict)]
    mounted_count = 0
    web_count = len(proj.get("_public_web_tool_names") or ())
    recommended_mode = "SINGLE_PASS"
    for ob in observations:
        otype = str(ob.get("output_type") or "")
        res = ob.get("result") if isinstance(ob.get("result"), dict) else {}
        if otype == "DocumentMount":
            docs = [d for d in (res.get("documents") or ()) if isinstance(d, dict)]
            mounted_count += len(docs)
            for doc in docs:
                cp = doc.get("coarse_profile") if isinstance(doc.get("coarse_profile"), dict) else {}
                if cp.get("recommended_mode") == "MAP_CHUNKS" or len(cp.get("chunks") or ()) >= 3:
                    recommended_mode = "MAP_CHUNKS"
        elif otype in ("PublicWebEvidenceSet", "PublicWebSnapshotPage") or res.get("taint") == "PUBLIC_WEB":
            web_count += 1
    if mounted_count >= 2:
        recommended_mode = "MAP_CHUNKS"

    from xcsoa_runtime.workspace.progressive_recall_state_machine import is_work_bypass_f0_active
    bypass_f0 = is_work_bypass_f0_active(proj)

    combined_user_txt = " ".join(str(i.get("text") or "") for i in (cur_rev_inputs or inputs[-2:]))
    tutor_or_eval = bool(
        proj.get("learning_mode")
        or proj.get("evaluation_context")
        or any(tok in combined_user_txt for tok in _EVAL_OR_HW_STRUCTURAL_TOKENS)
    )

    turn_steps = [s for s in (proj.get("_dual_track_turn_steps") or ()) if isinstance(s, dict)]
    turn_idx = max(len(turn_steps), len(observations))
    est_turns = 3 if recommended_mode == "MAP_CHUNKS" else (2 if (has_non_img_att or len(rel_works) > 0) else 1)
    complexity = "HEAVY" if recommended_mode == "MAP_CHUNKS" else ("MODERATE" if (est_turns >= 2 or turn_idx >= 1) else "TRIVIAL")

    active_plan = proj.get("_dual_track_full_plan") or proj.get("active_plan")
    plan_mode = str(active_plan.get("mode")) if isinstance(active_plan, dict) and active_plan.get("mode") else None
    wm_list = proj.get("work_memory") or proj.get("work_memory_directory") or ()
    has_wm = bool(wm_list)

    role = str(getattr(config, "configured_role", None) or proj.get("configured_role") or "FAST").upper()
    call_mode = str(proj.get("_prompt_call_mode") or "FOREGROUND_TURN")
    drawers_frozen = frozenset(str(d) for d in (unlocked_drawers or ()))

    last_tool = None
    if turn_steps:
        last_tcs = turn_steps[-1].get("tool_calls") or ()
        if last_tcs and isinstance(last_tcs[0], dict):
            last_tool = str(((last_tcs[0].get("function") or {}).get("name")) or "") or None
    elif observations:
        last_tool = str(observations[-1].get("tool_ref") or "") or None

    acc_nc = proj.get("accepted_next_call_ref")
    req_role = acc_nc.get("model_role") if isinstance(acc_nc, dict) else None
    pinned = tuple(str(h) for h in (proj.get("_pinned_handles") or ()))
    speaker_oid = _resolve_speaker_open_id_for_l3(proj, speaker)
    l3_active = _l3_obligation_active_for_projection(proj, speaker, speaker_oid=speaker_oid, conv_type=conv_type)

    comp = ComponentSignals(
        conversation_type=conv_type,
        has_continuity_supplement=has_cont,
        has_quoted_message=has_quote,
        has_non_image_attachments=has_non_img_att,
        related_work_count=len(rel_works),
        has_task_interaction_context=has_task_ctx,
        card_affordance_active=card_affordance,
        tutor_or_eval_or_hw_cue=tutor_or_eval,
        public_web_snapshot_count=web_count,
        bypass_f0=bypass_f0,
        stage2_complexity=complexity,
        stage2_estimated_turns=est_turns,
        recommended_mode=recommended_mode,
        l3_obligation_active=l3_active,
        speaker_open_id=speaker_oid,
    )
    frame = HarnessInvocationFrame(
        call_mode=call_mode,
        model_role=role,
        turn_index=turn_idx,
        active_plan_mode=plan_mode,
        unlocked_drawers=drawers_frozen,
        mounted_doc_count=mounted_count,
        has_work_memory=has_wm,
    )
    prev = PrevDecisionReceipt(
        has_accepted_next_call=bool(acc_nc),
        requested_model_role=req_role,
        prev_tool_name=last_tool,
        prev_decision_kind="plan_map" if plan_mode == "MAP" else ("tool" if last_tool else None),
        pinned_handles=pinned,
    )
    return comp, frame, prev


def _resolve_speaker_open_id_for_l3(proj: dict[str, Any], speaker: dict[str, Any]) -> str:
    raw = str(
        speaker.get("open_id")
        or speaker.get("sender_open_id")
        or speaker.get("principal_id")
        or speaker.get("member_id")
        or ""
    ).strip()
    if not raw or raw.startswith("ou_"):
        return raw
    from xcsoa_runtime.l3.slot_state_machine import RosterSlotBinder
    res = RosterSlotBinder(
        proj.get("studio_roster") if isinstance(proj.get("studio_roster"), list) else None,
        task_ctx=proj.get("task_interaction_context") if isinstance(proj.get("task_interaction_context"), dict) else None,
    ).bind(raw)
    if res.record is not None and res.record.open_id:
        return res.record.open_id
    return raw


def _l3_obligation_active_for_projection(
    proj: dict[str, Any],
    speaker: dict[str, Any],
    *,
    speaker_oid: str = "",
    conv_type: str = "p2p",
) -> bool:
    """True when projection flags L3, speaker holds a live obligation, or group chat has active team board items."""
    if proj.get("_l3_obligation_active") is True:
        return True
    if str(proj.get("_prompt_call_mode") or "FOREGROUND_TURN") != "FOREGROUND_TURN":
        return False
    try:
        from xcsoa_runtime.l3.kernel import get_active_l3_kernel
        kernel = get_active_l3_kernel()
        if kernel is None:
            return False
        if conv_type == "group" and hasattr(kernel, "has_any_live_obligations") and kernel.has_any_live_obligations():
            return True
        member = speaker_oid or _resolve_speaker_open_id_for_l3(proj, speaker)
        return bool(member and kernel.obligation_active_for(member))
    except Exception:
        return False


def compile_v1034_extension_tail_delta(proj: dict[str, Any]) -> str:
    """Append registered state-machine slot & extension tail-delta blocks via `GLOBAL_TURN_CONTEXT_SLOTS` (0 prefix drift)."""
    if not isinstance(proj, dict):
        return ""
    from xcsoa_runtime.memory.context_slot_registry import GLOBAL_TURN_CONTEXT_SLOTS
    import xcsoa_runtime.workspace.ctx_review_and_v1034_bridge  # noqa: F401
    keys = GLOBAL_TURN_CONTEXT_SLOTS.registered_tail_keys()
    blocks = [str(proj.get(k) or "").strip() for k in keys]
    return "\n\n".join(b for b in blocks if b)


def _join_unique_tail_parts(*parts: str) -> str:
    seen: list[str] = []
    for part in parts:
        for block in str(part or "").split("\n\n"):
            cleaned = block.strip()
            if cleaned and cleaned not in seen:
                seen.append(cleaned)
    return "\n\n".join(seen)


def merge_l3_tail_delta_for_unfrozen_prefix(proj: dict[str, Any], compiled: dict[str, Any], computed_tail: str) -> str:
    """Tail-delta merge used by TesseraContext: preserves L3, v1.0.34 slots, and deterministic AgentLoop tail guides (0 prefix drift)."""
    ext_tail = compile_v1034_extension_tail_delta(proj)
    plan_tail = _compile_agentloop_plan_tail(proj, compiled)
    if proj.get("_frozen_session_system_prompt"):
        return _join_unique_tail_parts(computed_tail, plan_tail, ext_tail)
    l3_tail = str(compiled.get("tail_delta_prompt") or "")
    return _join_unique_tail_parts(computed_tail, l3_tail, plan_tail, ext_tail)


def _compile_agentloop_plan_tail(proj: dict[str, Any], compiled: dict[str, Any]) -> str:
    """Evaluate zero-`elif` AgentLoop injection table with strict TURN_TAIL_ONCE dedup (never mutates `messages[0]`)."""
    if not isinstance(proj, dict):
        return ""
    from xcsoa_runtime.tessera.agentloop_injection_state_machine import (
        compile_turn_injection_plan,
        derive_turn_injection_state,
        emitted_turn_facet_ids,
    )
    unlocked = proj.get("_unlocked_drawers") or ()
    st = derive_turn_injection_state(None, proj, unlocked)
    plan = compile_turn_injection_plan(st, proj)
    extra_parts: list[str] = list(plan.tail_blocks)
    already_exposed = (
        set(compiled.get("model_exposed_facets") or ())
        | set(compiled.get("tail_delta_facets") or ())
        | set(emitted_turn_facet_ids(st.emitted_turn_rule_ids))
    )
    if not proj.get("_frozen_session_system_prompt"):
        compiler = get_default_prompt_facet_compiler()
        for fname in plan.extra_facet_files:
            meta, body = compiler._load_facet(fname)
            fid = meta.get("facet_id", fname)
            if fid not in already_exposed and fname not in already_exposed:
                extra_parts.insert(0, body)
    return "\n\n".join(p for p in extra_parts if p)


def compile_dynamic_dual_track_system_prompt(
    config: Any,
    projection: dict[str, Any] | None,
    unlocked_drawers: list[str] | tuple[str, ...] | set[str] | None = (),
) -> dict[str, Any]:
    """Compile dual-track System Prompt; freeze `messages[0]` and dedup already-emitted TURN_TAIL_ONCE facets."""
    from xcsoa_runtime.tessera.agentloop_injection_state_machine import (
        collect_active_state_machine_facet_ids,
        collect_emitted_turn_rule_ids,
        emitted_turn_facet_ids,
    )

    proj = projection if isinstance(projection, dict) else {}
    comp, frame, prev = derive_prompt_signals_from_projection(config, proj, unlocked_drawers)
    compiler = get_default_prompt_facet_compiler()
    sm_facets = collect_active_state_machine_facet_ids(proj, unlocked_drawers, config=config)
    frozen_sys = proj.get("_frozen_session_system_prompt")
    if isinstance(frozen_sys, str) and frozen_sys.strip():
        cur_rev = int(proj.get("revision") or 1)
        prior_emitted_fids = emitted_turn_facet_ids(collect_emitted_turn_rule_ids(proj, None, cur_rev))
        frozen_facets = tuple(proj.get("_frozen_session_facets") or ("core_persona_and_output_v2",))
        excl_facets = tuple(dict.fromkeys([*frozen_facets, *prior_emitted_fids]))
        tail_delta, delta_ids = compiler.compile_tail_delta_for_frozen_prefix(
            comp, frame, prev, frozen_facets=excl_facets
        )
        all_exposed = tuple(dict.fromkeys([*frozen_facets, *prior_emitted_fids, *delta_ids, *sm_facets]))
        new_sm_fids = tuple(f for f in sm_facets if f not in excl_facets)
        return {
            "system_prompt": frozen_sys,
            "model_exposed_facets": all_exposed,
            "frozen_prefix_facets": frozen_facets,
            "tail_delta_facets": tuple(dict.fromkeys([*delta_ids, *new_sm_fids])),
            "tail_delta_prompt": tail_delta,
            "facet_count": len(all_exposed),
            "char_length": len(frozen_sys),
            "glossary_hits": (),
        }
    compiled = compiler.compile_system_prompt(comp, frame, prev)
    if sm_facets:
        merged_exposed = tuple(dict.fromkeys([*compiled.get("model_exposed_facets", ()), *sm_facets]))
        compiled["model_exposed_facets"] = merged_exposed
        compiled["tail_delta_facets"] = tuple(dict.fromkeys([*compiled.get("tail_delta_facets", ()), *sm_facets]))
        compiled["facet_count"] = len(merged_exposed)
    return compiled
