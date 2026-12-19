"""Modular Stage Pipeline for P3 Dual-Track Output Normalization (`WO-2` De-Branching).

Decomposes `P3NativeProvider._normalize_dual_track_output` (formerly 1,010 lines / 235 branches)
into focused, cohesive stage functions (`<= 32` branches per function) while keeping 100% behavioral
parity for handle registration, `[memory.save, card.propose]` task draft hydration, Overwatch &
PublicWeb taint decorators, deduplication, adaptive lease/tool budget fencing, and turn step state.
"""
from __future__ import annotations

import copy
import json
import re
import time
from typing import Any, Callable

from xcsoa_runtime.tessera.host_handle_registry import (
    HostHandleRegistry,
    populate_file_handles_from_projection,
    populate_work_handles_from_projection,
)
from xcsoa_runtime.workspace.storage import canonical, digest
from xcsoa_runtime.workspace.triage_desk_protocol import (
    DRAWER_MAP,
    TASK_PROPOSAL_PENDING_CONFIRM_ANSWER,
    canonicalize_dual_track_tool_name,
    enforce_unapproved_task_proposal_answer,
    extract_json_object_from_text,
    guard_normalize_qwen_dual_track,
    infer_unlocked_drawers,
    looks_like_task_interaction_draft,
    normalize_feishu_reaction_emoji,
    normalize_task_interaction_draft,
    sanitize_dual_track_final_markdown,
)


def _resolve_task_obligations(proj: dict[str, Any], snapshot: Any, active: Any, live_work: Any):
    task_ob_ref = proj.get("task_obligation_ref") or (snapshot or {}).get("task_obligation_ref")
    task_goal = proj.get("task_goal") or (snapshot or {}).get("task_goal") or {}
    mandatory = list(task_goal.get("mandatory") or ()) if isinstance(task_goal, dict) else []
    if (not isinstance(task_ob_ref, dict) or not mandatory) and active is not None and live_work is not None:
        try:
            cur_task = active[0].workspace.current_task_obligations(live_work.get("id"))
            if isinstance(cur_task, dict):
                if not isinstance(task_ob_ref, dict) and isinstance(cur_task.get("reference"), dict):
                    task_ob_ref = cur_task["reference"]
                if not mandatory:
                    mandatory = [
                        str(o["obligation_id"])
                        for o in ((cur_task.get("contract") or {}).get("mandatory_obligations") or ())
                        if isinstance(o, dict) and o.get("obligation_id")
                    ]
        except Exception:
            pass
    return (task_ob_ref if isinstance(task_ob_ref, dict) else None), mandatory


def _register_archive_directory_handles(reg: HostHandleRegistry, full_res: Any, live_work: Any) -> None:
    if not isinstance(full_res, dict) or full_res.get("archive_schema") != "WORK_ARCHIVE_READ_V1":
        return
    default_wid = str((live_work or {}).get("id") or "")
    for item in full_res.get("items") or ():
        if not isinstance(item, dict):
            continue
        bid = item.get("bundle_id")
        mrefs = [str(x) for x in (item.get("message_refs") or ()) if isinstance(x, str) and x]
        oids = [str(x) for x in (item.get("assistant_output_ids") or item.get("output_ids") or ()) if isinstance(x, str) and x]
        if isinstance(bid, str) and bid:
            reg.register_summary(
                bid,
                md_sha256=str(item.get("summary_digest") or ""),
                message_refs=mrefs,
                assistant_output_ids=oids,
                related_bundle_ids=[str(x) for x in (item.get("related_bundle_ids") or ()) if isinstance(x, str) and x],
            )
        single_mref = item.get("message_ref")
        if isinstance(single_mref, str) and single_mref and single_mref not in mrefs:
            mrefs.append(single_mref)
        for mref in mrefs:
            reg.register_message(mref, source_ref="chat-current", message_revision=1, content_sha256=str(item.get("content_sha256") or ""))
        item_wid = str(item.get("work_id") or default_wid)
        for oid in oids:
            reg.register_output(oid, work_id=item_wid, body_sha256="")


def _register_observations(reg: HostHandleRegistry, proj: dict[str, Any], snapshot: Any, live_work: Any):
    obs_refs: list[str] = []
    all_obs_refs: list[str] = []
    latest_obs_handle: str | None = None
    raw_obs_by_ref: dict[str, Any] = {}
    raw_obs_full_by_ref: dict[str, dict[str, Any]] = {}
    for src_obs in ((live_work or {}).get("observations") or (), (snapshot or {}).get("observations") or ()):
        for ob in src_obs:
            if isinstance(ob, dict) and ob.get("observation_ref") and ob["observation_ref"] not in raw_obs_by_ref:
                raw_obs_by_ref[ob["observation_ref"]] = ob.get("result")
                raw_obs_full_by_ref[ob["observation_ref"]] = ob
    for ob in proj.get("observations") or ():
        if not isinstance(ob, dict) or not ob.get("observation_ref"):
            continue
        oref = ob["observation_ref"]
        all_obs_refs.append(oref)
        full_ob = raw_obs_full_by_ref.get(oref, ob)
        full_res = raw_obs_by_ref.get(oref, ob.get("result"))
        fallback_sha = ob.get("result_sha256") or full_ob.get("result_sha256") or ""
        latest_obs_handle = reg.register_observation(
            oref,
            full_res if full_res is not None else fallback_sha,
        )
        _register_archive_directory_handles(reg, full_res, live_work)
        out_t = full_ob.get("output_type") or ob.get("output_type")
        if out_t == "FileCandidateManifest":
            continue
        if out_t in ("DocumentMount", "DocumentEvidence") and (not isinstance(full_res, dict) or full_res.get("status") != "FOUND"):
            continue
        assess = full_ob.get("assessment") or (full_res.get("_source_assessment") if isinstance(full_res, dict) else None)
        if isinstance(assess, dict) and assess.get("dependency_eligible") is False:
            continue
        if isinstance(full_res, dict) and (full_res.get("evidence") or {}).get("original_reread") is False:
            continue
        obs_refs.append(oref)
    return obs_refs, all_obs_refs, latest_obs_handle, raw_obs_by_ref


def _register_memories_and_attachments(reg: HostHandleRegistry, proj: dict[str, Any], active: Any, live_work: Any, wrev: int):
    wm_versions: dict[str, int] = {}
    for wm in (proj.get("work_memory") or proj.get("work_memory_directory") or ()):
        if isinstance(wm, dict) and wm.get("name"):
            ver = int(wm.get("version") or wm.get("latest_version") or 1)
            wm_versions[wm["name"]] = max(wm_versions.get(wm["name"], 0), ver)
            reg.register_work_memory(wm["name"], version=ver)
    if active is not None and live_work is not None:
        try:
            ctrl = active[0].workspace
            ws = getattr(getattr(ctrl, "_runtime", None), "work_store", None)
            if ws is not None and hasattr(ws, "_memory_index"):
                for mname, mver in ws._memory_index(ctrl._context_for(live_work), live_work["id"]):
                    if int(mver) > wm_versions.get(mname, 0):
                        wm_versions[mname] = int(mver)
                        reg.register_work_memory(mname, version=int(mver))
        except Exception:
            pass
    if live_work is not None:
        for mname, mver in (live_work.get("_dual_track_wm_versions") or {}).items():
            if int(mver) > wm_versions.get(mname, 0):
                wm_versions[mname] = int(mver)
                reg.register_work_memory(mname, version=int(mver))
        for bwm in (live_work.get("_batched_work_memories") or ()):
            if isinstance(bwm, dict) and bwm.get("name"):
                bname = str(bwm["name"])
                bver = int(bwm.get("version") or 1)
                if bver >= wm_versions.get(bname, 0):
                    wm_versions[bname] = bver
                    reg.register_work_memory(bname, version=bver)
    for att in proj.get("attachment_occurrences") or ():
        if isinstance(att, dict) and att.get("source_ref"):
            reg.register_attachment(
                att["source_ref"],
                filename=str(att.get("filename") or ""),
                message_ref=str(att.get("message_ref") or ""),
                sha256=att.get("sha256") or att.get("resource_sha256"),
                ordinal=int(att.get("ordinal") or 0),
                media_kind=str(att.get("kind") or "file"),
            )
            if att.get("message_ref"):
                reg.register_message(str(att["message_ref"]), source_ref="chat-current", message_revision=int(att.get("message_revision") or 1), content_sha256=str(att.get("content_sha256") or ""))
    try:
        populate_file_handles_from_projection(reg, proj, live_work=live_work)
        populate_work_handles_from_projection(reg, proj, live_work=live_work)
        from xcsoa_runtime.tessera.host_handle_registry import (
            populate_context_and_highlight_handles,
            populate_skill_handles_from_projection,
        )
        populate_skill_handles_from_projection(reg, proj, live_work=live_work)
        _jroot = getattr(getattr(active[0].workspace, 'journal', None), 'root', None) if active is not None else None
        populate_context_and_highlight_handles(reg, proj, journal_root=_jroot)
    except Exception:
        pass
    for inp in proj.get("inputs") or ():
        if isinstance(inp, dict) and inp.get("message_ref"):
            reg.register_message(str(inp["message_ref"]), source_ref=str(inp.get("source_ref") or "chat-current"), message_revision=int(inp.get("message_revision") or 1), content_sha256=str(inp.get("content_sha256") or inp.get("input_sha256") or ""))
    _record_controlled_exports(live_work, wrev)
    return wm_versions


def _record_controlled_exports(live_work: Any, wrev: int) -> None:
    if live_work is None:
        return
    for ob in (live_work.get("observations") or ()):
        if not (isinstance(ob, dict) and ob.get("output_type") == "ControlledDocumentExport"):
            continue
        ores = ob.get("result")
        if isinstance(ores, dict) and ores.get("status") == "FOUND" and isinstance(ores.get("artifact_ref"), dict):
            ex_list = live_work.setdefault("_controlled_document_exports", [])
            sha_e = str(ores.get("content_sha256") or "")
            ob_rev = int(ob.get("revision") or wrev)
            if not any(isinstance(e, dict) and e.get("content_sha256") == sha_e and e.get("work_revision") == ob_rev for e in ex_list):
                ex_list.append({"format": ores.get("format"), "title": ores.get("title"), "byte_size": ores.get("byte_size"), "content_sha256": sha_e, "artifact_ref": copy.deepcopy(ores["artifact_ref"]), "observation_ref": ob.get("observation_ref"), "work_revision": ob_rev})


def _collect_mounted_docs_and_available_refs(proj: dict[str, Any], active: Any, live_work: Any):
    mounted_docs: dict[str, dict[str, Any]] = {}
    for src_obs in ((live_work or {}).get("observations") or (), proj.get("observations") or ()):
        for ob in src_obs:
            if not isinstance(ob, dict) or not isinstance(ob.get("result"), dict):
                continue
            ob_res = ob["result"]
            if ob.get("output_type") == "DocumentMount":
                for doc in ob_res.get("documents") or ():
                    if isinstance(doc, dict) and doc.get("artifact_id"):
                        aid = str(doc["artifact_id"])
                        mounted_docs[aid] = dict(mounted_docs.get(aid) or {}, **doc)
            elif ob.get("output_type") == "DocumentEvidence":
                aid = str(ob_res.get("artifact_id") or "")
                if aid and aid in mounted_docs:
                    ev_body = ob_res.get("evidence") if isinstance(ob_res.get("evidence"), dict) else ob_res
                    lcnt = ev_body.get("line_count") or ev_body.get("total_lines")
                    if isinstance(lcnt, int) and lcnt >= 1:
                        mounted_docs[aid]["line_count"] = lcnt
                    elif isinstance(ev_body.get("lines"), list) and ev_body.get("eof") is True:
                        mounted_docs[aid]["line_count"] = len(ev_body["lines"])
    avail_refs = None
    if active is not None:
        directory = getattr(active[0].workspace, "directory", None)
        reg_obj = getattr(directory, "registry", None)
        for attr_holder, attr in ((reg_obj, "_by_ref"), (reg_obj, "_tools"), (directory, "public")):
            if attr_holder is not None and hasattr(attr_holder, attr):
                avail_refs = set(getattr(attr_holder, attr).keys())
                break
    if avail_refs is None and live_work is not None:
        avail_refs = set((live_work.get("schemas") or {}).keys())
    return mounted_docs, avail_refs


def _is_consumed_card_propose_tc(tc: Any, sm: Any, binder: Any) -> bool:
    if not isinstance(tc, dict) or not isinstance(tc.get("function"), dict):
        return False
    fn = tc["function"]
    if str(fn.get("name") or "").strip() != "card.propose":
        return False
    try:
        args = json.loads(fn.get("arguments") or "{}") if isinstance(fn.get("arguments"), str) else dict(fn.get("arguments") or {})
    except Exception:
        return False
    td = args.get("task_draft") if isinstance(args, dict) and isinstance(args.get("task_draft"), dict) else {}
    raw = str(td.get("assignee_name") or td.get("assignee") or "").strip()
    if not raw:
        return False
    res = binder.bind(raw)
    oid = res.record.open_id if res.record is not None else ""
    cname = res.record.canonical_name if res.record is not None else raw
    new_title = str(td.get("title") or "").strip()
    if new_title:
        same_topic = any(
            (oid and s.get("assignee_open_id") == oid)
            and (new_title in str(s.get("slot_topic") or "") or new_title in str(s.get("instruction_text") or ""))
            for s in sm.slots.values()
        )
        if not same_topic and any(s.get("slot_topic") for s in sm.slots.values() if oid and s.get("assignee_open_id") == oid):
            return False
    return bool(sm.has_consumed_member(assignee_open_id=oid, assignee_name=cname))


def _prioritize_unconsumed_card_propose(raw_tcs: list[Any], proj: dict[str, Any], live_work: Any) -> list[Any]:
    """Drop stale duplicate card.propose calls for members already consumed in earlier revisions."""
    if len(raw_tcs) < 2 or not isinstance(live_work, dict):
        return raw_tcs
    from xcsoa_runtime.l3 import L3ObligationSlotMachine, RosterSlotBinder
    sm = L3ObligationSlotMachine(live_work)
    if not sm.slots:
        return raw_tcs
    t_ctx, roster = _resolve_task_ctx_and_roster(proj, live_work)
    binder = RosterSlotBinder(roster, task_ctx=t_ctx)
    unconsumed = [tc for tc in raw_tcs if not _is_consumed_card_propose_tc(tc, sm, binder)]
    return unconsumed or raw_tcs


def _sanitize_tool_calls(raw_tcs: list[Any], avail_refs: set[str] | None, proj: dict[str, Any], live_work: Any) -> list[Any]:
    if not raw_tcs or avail_refs is None:
        return raw_tcs
    last_web_handle = _find_last_web_handle(proj, live_work)
    sanitized = []
    for tc in raw_tcs:
        if not isinstance(tc, dict) or not isinstance(tc.get("function"), dict):
            sanitized.append(tc)
            continue
        tc_copy = copy.deepcopy(tc)
        fn_obj = tc_copy["function"]
        canon_name = canonicalize_dual_track_tool_name(fn_obj.get("name") or "", avail_refs)
        fn_obj["name"] = canon_name
        if canon_name in ("read-public-knowledge-snapshot", "public_web.read_snapshot") and last_web_handle:
            try:
                pa = json.loads(fn_obj.get("arguments") or "{}") if isinstance(fn_obj.get("arguments"), str) else dict(fn_obj.get("arguments") or {})
                if isinstance(pa, dict) and not str(pa.get("handle") or "").strip():
                    pa["handle"] = last_web_handle
                    fn_obj["arguments"] = json.dumps(pa, ensure_ascii=False)
            except Exception:
                pass
        sanitized.append(tc_copy)
    return sanitized


def _find_last_web_handle(proj: dict[str, Any], live_work: Any) -> str | None:
    if live_work is not None:
        for prev_step in reversed(live_work.get("_dual_track_turn_steps") or ()):
            for ptc in (prev_step.get("tool_calls") or ()):
                pfn = (ptc.get("function") or {}) if isinstance(ptc, dict) else {}
                if pfn.get("name") in ("read-public-knowledge-snapshot", "public_web.read_snapshot"):
                    try:
                        pa = json.loads(pfn.get("arguments") or "{}") if isinstance(pfn.get("arguments"), str) else dict(pfn.get("arguments") or {})
                        if isinstance(pa.get("handle"), str) and pa["handle"].strip():
                            return pa["handle"].strip()
                    except Exception:
                        pass
    for ob in reversed(proj.get("observations") or ()):
        if isinstance(ob, dict) and ob.get("output_type") == "PublicWebEvidenceSet":
            ob_res = ob.get("result") if isinstance(ob.get("result"), dict) else {}
            for it in (ob_res.get("items") or ob_res.get("results") or ()):
                if isinstance(it, dict) and isinstance(it.get("handle"), str) and it["handle"].strip():
                    return it["handle"].strip()
    return None


def _resolve_task_ctx_and_roster(proj: dict[str, Any], live_work: Any):
    t_ctx = proj.get("task_interaction_context")
    if not isinstance(t_ctx, dict) and isinstance(live_work, dict):
        t_ctx = live_work.get("task_interaction_context")
    if not isinstance(t_ctx, dict):
        lho = proj.get("last_host_observation")
        if isinstance(lho, dict) and lho.get("kind") == "registered_task_interaction":
            t_ctx = lho
    if isinstance(t_ctx, dict) and not str(t_ctx.get("work_id") or "").strip():
        live_wid = str((live_work.get("id") if isinstance(live_work, dict) else None) or proj.get("work_id") or "").strip()
        if live_wid:
            t_ctx = dict(t_ctx, work_id=live_wid)
    roster_val = proj.get("studio_roster")
    if not isinstance(roster_val, list) and isinstance(live_work, dict):
        roster_val = live_work.get("studio_roster")
    return (t_ctx if isinstance(t_ctx, dict) else None), (roster_val if isinstance(roster_val, list) else None)


WM_SCOPE_PENDING_SINKS: dict[str, tuple[str, Callable[[dict[str, Any], int], dict[str, Any]]]] = {
    "LONG_TERM": (
        "_pending_long_term_facets",
        lambda ent, wrev: {
            "facet": str(ent.get("facet") or "preferences"),
            "body": str(ent.get("body") or ""),
            "work_revision": int(wrev),
        },
    ),
    "PERSONAL_MD": (
        "_pending_personal_md_patches",
        lambda ent, wrev: {
            "op": "ADD",
            "condition": str(ent.get("condition") or ent.get("name") or "习得偏好"),
            "directive": str(ent.get("directive") or ent.get("body") or ""),
            "work_revision": int(wrev),
        },
    ),
    "PERSONA_STYLE": (
        "_pending_persona_style_patches",
        lambda ent, wrev: {
            "op": "ADD",
            "condition": str(ent.get("condition") or ent.get("name") or "全局表达风格"),
            "directive": str(ent.get("directive") or ent.get("body") or ""),
            "work_revision": int(wrev),
        },
    ),
}

PENDING_WORK_CARD_KEYS: tuple[str, ...] = (
    "_pending_redeliver_target",
    "_pending_preference_form_card",
)


def _record_wm_saved_revisions(live_work: Any, entries: list[Any], wrev: int) -> None:
    """Track revision at which each WM:* entry was written via table-driven `WM_SCOPE_PENDING_SINKS`."""
    if not isinstance(live_work, dict):
        return
    saved_map = live_work.setdefault("_wm_saved_rev", {})
    wm_vers = live_work.get("_dual_track_wm_versions") or {}
    for ent in entries or ():
        if isinstance(ent, dict) and ent.get("name"):
            nm = str(ent["name"])
            ver = int(ent.get("version") or (int(wm_vers.get(nm, 0)) + 1))
            saved_map[f"{nm}@{ver}"] = int(wrev)
            saved_map[nm] = int(wrev)
            sink = WM_SCOPE_PENDING_SINKS.get(str(ent.get("scope") or "").upper())
            if sink is not None:
                sink_key, payload_fn = sink
                live_work.setdefault(sink_key, []).append(payload_fn(ent, wrev))


def _lookup_wm_saved_rev(live_work: Any, mem_ref: dict[str, Any]) -> int | None:
    if not isinstance(live_work, dict):
        return None
    saved_map = live_work.get("_wm_saved_rev")
    if not isinstance(saved_map, dict):
        return None
    nm = str(mem_ref.get("name") or "")
    ver = int(mem_ref.get("version") or 0)
    vkey = f"{nm}@{ver}"
    if vkey in saved_map:
        return int(saved_map[vkey])
    if (nm, ver) in saved_map:
        return int(saved_map[(nm, ver)])
    if nm in saved_map:
        return int(saved_map[nm])
    return None


def _is_stale_consumed_wm_draft(
    mem_ref: dict[str, Any],
    parsed: dict[str, Any],
    live_work: Any,
    wrev: int,
    t_ctx: dict[str, Any] | None,
    roster_val: list[dict[str, Any]] | None,
) -> bool:
    """True when a prior-revision WM:* points to a member slot already emitted/committed in an earlier turn."""
    saved_rev = _lookup_wm_saved_rev(live_work, mem_ref)
    if saved_rev is not None and saved_rev >= int(wrev):
        return False
    if not isinstance(live_work, dict):
        return False
    from xcsoa_runtime.l3.kernel import get_active_l3_kernel
    from xcsoa_runtime.l3.slot_state_machine import L3ObligationSlotMachine, RosterSlotBinder
    sm = L3ObligationSlotMachine(live_work)
    sm.sync_from_kernel(get_active_l3_kernel(), str(live_work.get("id") or ""))
    raw_target = (
        parsed.get("assignee_name")
        or parsed.get("assignee_member_id")
        or parsed.get("assignee")
        or parsed.get("target_member")
        or ""
    )
    res = RosterSlotBinder(roster_val, task_ctx=t_ctx).bind(raw_target)
    if res.record is None:
        return False
    return sm.has_consumed_member(assignee_open_id=res.record.open_id, assignee_name=res.record.canonical_name)


def _stage_l3_slot_on_work(
    live_work: Any,
    wrev: int,
    raw_draft: dict[str, Any],
    t_ctx: dict[str, Any] | None,
    roster_val: list[dict[str, Any]] | None,
    user_text: str,
) -> None:
    if not isinstance(live_work, dict) or not isinstance(raw_draft, dict):
        return
    from xcsoa_runtime.workspace.business_task_plugin import build_staged_l3_slot_payload
    staged = build_staged_l3_slot_payload(
        raw_draft,
        task_ctx=t_ctx,
        studio_roster=roster_val,
        user_text=user_text,
        work_id=str(live_work.get("id") or ""),
        work_revision=int(wrev),
    )
    if staged is not None:
        live_work["_staged_l3_slot_payload"] = staged


def _build_missing_time_clarify_prompt(staged: dict[str, Any]) -> str:
    who = str(staged.get("assignee_name") or "成员").strip()
    what = str(staged.get("task_title") or staged.get("title") or "该事项").strip()
    return (
        f"已记下给{who}安排「{what}」——还没有收到具体时间。"
        f"请直接回复具体时段（如“明天 14:00-16:00”）、截止时间（如“今晚 21:00 前”），或重复频率（如“每天 09:30”），我立即生成立项确认卡。"
    )


def _is_cancel_schedule_turn(dec: dict[str, Any], user_text: str) -> bool:
    from xcsoa_runtime.tessera.grammar_manifest import is_cancel_schedule_action, is_schedule_cancel_clear_intent

    ti = dec.get("task_interaction") if isinstance(dec.get("task_interaction"), dict) else {}
    if is_cancel_schedule_action(ti.get("action")) or bool(dec.get("_pending_batch_cancel_request")):
        return True
    return is_schedule_cancel_clear_intent(user_text)


def _purge_pending_time_clarify_state(live_work: dict[str, Any]) -> None:
    from xcsoa_runtime.l3.slot_state_machine import L3ObligationSlotMachine, SLOT_AWAITING_TIME_CLARIFY

    live_work.pop("_pending_l3_time_clarify_slot", None)
    live_work.pop("_staged_l3_slot_payload", None)
    sm = L3ObligationSlotMachine(live_work)
    stale_keys = [k for k, v in list(sm.slots.items()) if isinstance(v, dict) and v.get("state") == SLOT_AWAITING_TIME_CLARIFY]
    for k in stale_keys:
        sm.slots.pop(k, None)


def _apply_schedule_cancel_clear_turn(
    dec: dict[str, Any],
    proj: dict[str, Any],
    live_work: dict[str, Any],
    wrev: int,
    user_text: str,
) -> None:
    from xcsoa_runtime.workspace.business_task_plugin import build_batch_clear_obligations_outcome

    _purge_pending_time_clarify_state(live_work)
    t_ctx, roster = _resolve_task_ctx_and_roster(proj, live_work)
    raw_req = dec.pop("_pending_batch_cancel_request", None) or (dec.get("task_interaction") if isinstance(dec.get("task_interaction"), dict) else {})
    outcome = build_batch_clear_obligations_outcome(
        user_text=user_text,
        raw_draft=raw_req if isinstance(raw_req, dict) else {},
        task_ctx=t_ctx,
        studio_roster=roster,
    )
    dec.pop("task_proposal_memory", None)
    dec["answer"] = str(outcome["answer"])
    if int(outcome.get("matched_count") or 0) > 0 and isinstance(outcome.get("confirm_card"), dict):
        dec["display_card"] = outcome["confirm_card"]
        live_work["_pending_batch_cancel_card"] = dict(outcome, work_revision=int(wrev))
        live_work["_terminal_status_card_summary"] = f"已定位 {outcome['matched_count']} 项待清除提醒与日程，等待点击确认"
        return
    dec.pop("task_interaction", None)
    dec.pop("display_card", None)
    live_work.pop("_pending_batch_cancel_card", None)
    live_work["_terminal_status_card_summary"] = str(outcome["answer"])[:120]


def _build_compact_terminal_convergence_card(
    *,
    answer_text: str,
    separate_action_card_emitted: bool,
    model_role: str,
    route_reason: str,
) -> dict[str, Any]:
    from xcsoa_runtime.channels.feishu.composed_card import enforce_card_byte_limit, render_composed_card

    clean_text = str(answer_text or "").strip() or "已完成本轮处理。"
    if separate_action_card_emitted:
        card = {
            "schema": "2.0",
            "header": {"template": "grey", "title": {"tag": "plain_text", "content": "已生成操作确认卡"}},
            "body": {"elements": [{"tag": "markdown", "content": clean_text[:600]}]},
        }
        return enforce_card_byte_limit(card, fallback_title="已生成操作确认卡")
    meta = f"模式：{model_role}" + (f" · 路由：{route_reason}" if route_reason else "")
    return render_composed_card(
        {"title": "玄武 AI · 回复结论", "elements": [{"type": "summary", "label": "运行路由", "value": meta}]},
        clean_text[:15000],
    )


def converge_transitional_status_card(
    *,
    status_card_id: str,
    patch_fn: Any,
    answer_text: str,
    terminal_card: dict[str, Any] | None = None,
    separate_action_card_emitted: bool = False,
    model_role: str = "DEEP",
    route_reason: str = "",
) -> tuple[bool, str]:
    """Guarantee any emitted transitional thinking status card is PATCH-converged in-place on every terminal exit."""
    if not str(status_card_id or "").strip() or not callable(patch_fn):
        return False, "no_status_card"
    if isinstance(terminal_card, dict) and not separate_action_card_emitted:
        return bool(patch_fn(status_card_id, terminal_card)), "patched_terminal_card"
    fallback = _build_compact_terminal_convergence_card(
        answer_text=answer_text,
        separate_action_card_emitted=separate_action_card_emitted,
        model_role=model_role,
        route_reason=route_reason,
    )
    mode = "patched_compact_summary" if separate_action_card_emitted else "patched_text_card"
    return bool(patch_fn(status_card_id, fallback)), mode


def _apply_l3_time_clarify_or_merge(
    dec: dict[str, Any],
    proj: dict[str, Any],
    live_work: Any,
    wrev: int,
    extract_user_txt_fn: Any,
) -> None:
    """Hold premature L3 card when time is unspecified; orthogonal hard gate routes cancel/clear turns directly."""
    if not isinstance(live_work, dict) or dec.get("kind") != "final":
        return
    from xcsoa_runtime.l3.composable_state_machine import text_has_explicit_time_signal
    from xcsoa_runtime.l3.kernel import get_active_l3_kernel
    from xcsoa_runtime.l3.slot_state_machine import (
        BIND_STATUS_AMBIGUOUS_OR_UNBOUND,
        L3ObligationSlotMachine,
        SLOT_AWAITING_TIME_CLARIFY,
    )
    u_txt = str(extract_user_txt_fn(proj, live_work, wrev) or "").strip()
    if _is_cancel_schedule_turn(dec, u_txt):
        _apply_schedule_cancel_clear_turn(dec, proj, live_work, wrev, u_txt)
        return
    if get_active_l3_kernel() is None:
        return
    pending = live_work.get("_pending_l3_time_clarify_slot")
    if isinstance(pending, dict) and int(pending.get("revision") or 0) < int(wrev) and text_has_explicit_time_signal(u_txt):
        cur_staged = live_work.get("_staged_l3_slot_payload")
        same_or_missing_turn_stage = (
            not isinstance(cur_staged, dict)
            or int(cur_staged.get("revision") or 0) != int(wrev)
            or cur_staged.get("bind_status") == BIND_STATUS_AMBIGUOUS_OR_UNBOUND
            or cur_staged.get("assignee_open_id") == pending.get("assignee_open_id")
        )
        if same_or_missing_turn_stage:
            t_ctx, roster = _resolve_task_ctx_and_roster(proj, live_work)
            merged_draft = dict(pending.get("raw_draft") or {"action": "PROPOSE"})
            merged_draft["action"] = "PROPOSE"
            merged_draft.setdefault("assignee_name", pending.get("assignee_name") or "")
            if pending.get("task_title"):
                merged_draft["title"] = pending["task_title"]
            merged_text = f"{pending.get('instruction_text') or ''} {u_txt}".strip()
            _stage_l3_slot_on_work(live_work, wrev, merged_draft, t_ctx, roster, merged_text)
            live_work.pop("_pending_l3_time_clarify_slot", None)
            if not str(dec.get("answer") or "").strip():
                dec["answer"] = TASK_PROPOSAL_PENDING_CONFIRM_ANSWER

    staged = live_work.get("_staged_l3_slot_payload")
    if not (isinstance(staged, dict) and int(staged.get("revision") or 0) == int(wrev) and staged.get("requires_time_clarify")):
        return
    if staged.get("bind_status") == BIND_STATUS_AMBIGUOUS_OR_UNBOUND:
        return
    live_work["_pending_l3_time_clarify_slot"] = dict(staged)
    sm = L3ObligationSlotMachine(live_work)
    sid = sm.slot_key(str(staged.get("assignee_open_id") or ""), "awaiting_time_v1", str(staged.get("task_title") or ""))
    sm.slots[sid] = {
        "slot_id": sid,
        "state": SLOT_AWAITING_TIME_CLARIFY,
        "staged_rev": int(wrev),
        "origin_work_id": str(staged.get("origin_work_id") or ""),
        "leader_open_id": str(staged.get("leader_open_id") or ""),
        "assignee_open_id": str(staged.get("assignee_open_id") or ""),
        "assignee_name": str(staged.get("assignee_name") or ""),
        "slot_topic": str(staged.get("task_title") or ""),
        "instruction_text": str(staged.get("instruction_text") or ""),
    }
    dec.pop("task_interaction", None)
    dec.pop("task_proposal_memory", None)
    cur_ans = str(dec.get("answer") or "").strip()
    if not cur_ans or cur_ans == TASK_PROPOSAL_PENDING_CONFIRM_ANSWER or "下方卡片确认" in cur_ans:
        dec["answer"] = _build_missing_time_clarify_prompt(staged)


def _hydrate_task_proposal_from_memory(dec_obj: dict[str, Any], proj: dict[str, Any], active: Any, live_work: Any, wrev: int, extract_user_txt_fn) -> None:
    mem_ref = dec_obj.get("task_proposal_memory")
    if not isinstance(mem_ref, dict) or not mem_ref.get("name"):
        return
    raw_body = None
    if active is not None and live_work is not None:
        try:
            ctrl = active[0].workspace
            wstore = getattr(getattr(ctrl, "_runtime", None), "work_store", None)
            if wstore is not None:
                ent = wstore.read_memory(ctrl._context_for(live_work), live_work["id"], mem_ref)
                if isinstance(ent, dict) and isinstance(ent.get("body"), str):
                    raw_body = ent["body"]
        except Exception:
            raw_body = None
    if raw_body is None:
        for wm in (proj.get("work_memory") or ()):
            if isinstance(wm, dict) and wm.get("name") == mem_ref.get("name"):
                if int(wm.get("version") or 0) == int(mem_ref.get("version") or 0) or raw_body is None:
                    raw_body = wm.get("body")
    if raw_body is None and isinstance(live_work, dict):
        wm_bodies = live_work.get("_dual_track_wm_bodies") or {}
        raw_body = wm_bodies.get(f"{mem_ref.get('name')}@{int(mem_ref.get('version') or 0)}") or wm_bodies.get(str(mem_ref.get("name") or ""))
    parsed = extract_json_object_from_text(raw_body) if isinstance(raw_body, str) else None
    if isinstance(parsed, dict):
        t_ctx, roster_val = _resolve_task_ctx_and_roster(proj, live_work)
        u_txt = extract_user_txt_fn(proj, live_work, wrev)
        if _is_stale_consumed_wm_draft(mem_ref, parsed, live_work, wrev, t_ctx, roster_val):
            dec_obj.pop("task_proposal_memory", None)
            _stage_l3_slot_on_work(live_work, wrev, {"action": "PROPOSE", "assignee_name": "", "objective": u_txt}, t_ctx, roster_val, u_txt)
            return
        normalized = normalize_task_interaction_draft(parsed, task_ctx=t_ctx, studio_roster=roster_val, user_text=u_txt)
        dec_obj["task_interaction"] = normalized
        _stage_l3_slot_on_work(live_work, wrev, parsed, t_ctx, roster_val, u_txt)
        try:
            exact_mem = json.loads(raw_body) if isinstance(raw_body, str) else None
        except ValueError:
            exact_mem = None
        if exact_mem != normalized:
            dec_obj.pop("task_proposal_memory", None)
    else:
        dec_obj.pop("task_proposal_memory", None)


def _try_merge_parallel_memory_and_card(raw_tcs: list[Any], msg_text: str, proj: dict[str, Any], live_work: Any, wrev: int, obs_refs: list[str], extract_user_txt_fn) -> str | None:
    if not raw_tcs or len(raw_tcs) < 2:
        return None
    mem_args = None
    card_args = None
    for ptc in raw_tcs:
        if not isinstance(ptc, dict):
            continue
        pfn = ptc.get("function") or {}
        pname = str(pfn.get("name") or "")
        try:
            pargs = json.loads(pfn.get("arguments") or "{}") if isinstance(pfn.get("arguments"), str) else dict(pfn.get("arguments") or {})
        except Exception:
            pargs = {}
        if not isinstance(pargs, dict):
            pargs = {}
        if pname == "memory.save" and mem_args is None:
            mem_args = pargs
        elif pname == "card.propose" and pargs.get("card_kind") == "TASK_OR_REMINDER" and card_args is None:
            card_args = pargs
    if mem_args is None or card_args is None:
        return None
    merged_draft = card_args.get("task_draft")
    if isinstance(merged_draft, str):
        merged_draft = extract_json_object_from_text(merged_draft)
    if not (isinstance(merged_draft, dict) and merged_draft):
        merged_draft = None
        for bk in ("content", "body", "text", "data"):
            bv = mem_args.get(bk)
            cand = bv if isinstance(bv, dict) else (extract_json_object_from_text(bv) if isinstance(bv, str) and bv.strip() else None)
            if isinstance(cand, dict) and cand:
                merged_draft = cand
                break
    if merged_draft is None and msg_text:
        merged_draft = extract_json_object_from_text(msg_text)
    if not (isinstance(merged_draft, dict) and merged_draft):
        return None
    t_ctx_m, roster_m = _resolve_task_ctx_and_roster(proj, live_work)
    u_txt_m = extract_user_txt_fn(proj, live_work, wrev)
    norm_merged = normalize_task_interaction_draft(merged_draft, task_ctx=t_ctx_m, studio_roster=roster_m, user_text=u_txt_m)
    _stage_l3_slot_on_work(live_work, wrev, merged_draft, t_ctx_m, roster_m, u_txt_m)
    merged_dec: dict[str, Any] = {"kind": "final", "answer": TASK_PROPOSAL_PENDING_CONFIRM_ANSWER, "observation_refs": list(dict.fromkeys(obs_refs)), "task_interaction": norm_merged}
    enforce_unapproved_task_proposal_answer(merged_dec, is_task_followup=bool(proj.get("task_followup")))
    _apply_l3_time_clarify_or_merge(merged_dec, proj, live_work, wrev, extract_user_txt_fn)
    if proj.get("purpose_candidates"):
        merged_dec["purpose_resolution"] = "SELF_CONTAINED" if not merged_dec["observation_refs"] else "CLEAR"
    if live_work is not None:
        live_work.pop("_dual_track_turn_steps", None)
        live_work.pop("_dual_track_frozen_user_by_rev", None)
    return json.dumps(merged_dec, ensure_ascii=False)


def _try_parse_raw_v3_json_message(msg_text: str, raw_tcs: list[Any], proj: dict[str, Any], active: Any, live_work: Any, wrev: int, mounted_docs: dict[str, Any], obs_refs: list[str], extract_user_txt_fn, clarify_fn) -> str | None:
    if raw_tcs or not (msg_text.startswith("{") and msg_text.endswith("}")):
        return None
    try:
        parsed_obj = json.loads(msg_text)
    except ValueError:
        return None
    valid_kinds = ("final", "read", "discover", "describe", "clarify", "stop", "intent", "plan", "work_memory")
    if not (isinstance(parsed_obj, dict) and parsed_obj.get("kind") in valid_kinds):
        return None
    if parsed_obj.get("kind") != "final":
        return msg_text
    if "task_proposal_memory" in parsed_obj and "task_interaction" not in parsed_obj:
        _hydrate_task_proposal_from_memory(parsed_obj, proj, active, live_work, wrev, extract_user_txt_fn)
    if "archive_proposal" in parsed_obj and {"display_card", "menu_proposal", "task_interaction"}.intersection(parsed_obj):
        parsed_obj.pop("archive_proposal", None)
    if "feishu_reaction" in parsed_obj:
        raw_fr = parsed_obj.get("feishu_reaction")
        if isinstance(raw_fr, dict) and raw_fr.get("emoji_type"):
            rm = str(raw_fr.get("reply_mode") or "REACT_AND_REPLY").strip().upper()
            parsed_obj["feishu_reaction"] = {"emoji_type": normalize_feishu_reaction_emoji(raw_fr.get("emoji_type")), "reply_mode": rm if rm in ("REACT_ONLY", "REACT_AND_REPLY") else "REACT_AND_REPLY"}
        else:
            parsed_obj.pop("feishu_reaction", None)
    if isinstance(parsed_obj.get("answer"), str) and not proj.get("task_followup"):
        parsed_obj["answer"] = sanitize_dual_track_final_markdown(parsed_obj["answer"], roster=proj.get("studio_roster"))
    enforce_unapproved_task_proposal_answer(parsed_obj, is_task_followup=bool(proj.get("task_followup")))
    _apply_l3_time_clarify_or_merge(parsed_obj, proj, live_work, wrev, extract_user_txt_fn)
    clarify_fn(parsed_obj, proj=proj, live_work=live_work, wrev=wrev, mounted_docs=mounted_docs, obs_refs=obs_refs, raw_tcs=raw_tcs)
    return json.dumps(parsed_obj, ensure_ascii=False)


def _dispatch_guarded_normalizer(controller: Any, live_work: Any, wid: str, wrev: int, proj: dict[str, Any], msg_text: str, raw_tcs: list[Any], reg: HostHandleRegistry, obs_refs: list[str], wm_versions: dict[str, int], next_step_seq: int, latest_obs_handle: str | None, avail_refs: set[str] | None, mounted_docs: dict[str, Any], wire_messages: Any) -> dict[str, Any]:
    pw_decorator = getattr(controller, "_public_web_decorator", None) if controller is not None else None
    if pw_decorator is not None:
        has_web_obs = any(
            isinstance(ob, dict) and ((isinstance(ob.get("result"), dict) and ob["result"].get("taint") == "PUBLIC_WEB") or ob.get("output_type") in ("PublicWebEvidenceSet", "PublicWebSnapshotPage"))
            for ob in (proj.get("observations") or () if isinstance(proj.get("observations"), list) else ())
        )
        if has_web_obs:
            try:
                pw_decorator.mark_web_evidence_model_exposed(wid, wrev)
            except Exception:
                pass
    ow_decorator = getattr(controller, "_overwatch_decorator", None) if controller is not None else None
    has_ow_call = any(isinstance(c, dict) and str((c.get("function") or {}).get("name") or "").startswith("overwatch.") for c in (raw_tcs or ()))
    use_pw_guard = False
    if pw_decorator is not None:
        try:
            from xcsoa_ext_public_web_kb.route_gate_and_taint import get_active_public_web_turn
            use_pw_guard = get_active_public_web_turn() is not None
        except ImportError:
            use_pw_guard = False

    base_kw = dict(
        content_markdown=msg_text,
        tool_calls=raw_tcs,
        registry=reg,
        visible_observation_Refs=obs_refs,
        work_memory_versions=wm_versions,
        step_seq=next_step_seq,
        auto_latest_observation_handle=latest_obs_handle,
        active_plan_ref=proj.get("active_plan_ref"),
        plan_revision=proj.get("plan_revision") or (proj.get("active_plan_ref") or {}).get("plan_revision") if isinstance(proj.get("active_plan_ref"), dict) else proj.get("plan_revision"),
        available_tool_refs=avail_refs,
        mounted_documents=mounted_docs,
        live_work=live_work if isinstance(live_work, dict) else None,
    )
    if has_ow_call and ow_decorator is not None:
        ow_work = dict(live_work) if isinstance(live_work, dict) else {"id": wid, "revision": wrev}
        ow_work.setdefault("id", wid)
        ow_work.setdefault("revision", wrev)
        ow_ctx = controller._context_for(live_work) if (controller is not None and isinstance(live_work, dict)) else None
        delegate = (lambda **kw: pw_decorator.guarded_normalize_dual_track(work=ow_work, active_messages=list(wire_messages) if wire_messages is not None else None, **kw)) if use_pw_guard else None
        return ow_decorator.guarded_normalize_overwatch_dual_track(ctx=ow_ctx, work=ow_work, delegate_fn=delegate, **base_kw)
    if use_pw_guard:
        pw_work = dict(live_work) if isinstance(live_work, dict) else {"id": wid, "revision": wrev}
        pw_work.setdefault("id", wid)
        pw_work.setdefault("revision", wrev)
        return pw_decorator.guarded_normalize_dual_track(work=pw_work, active_messages=list(wire_messages) if wire_messages is not None else None, **base_kw)
    return guard_normalize_qwen_dual_track(**base_kw)


def _dedup_discover_and_describe(dec: dict[str, Any], res_dec: dict[str, Any], live_work: dict[str, Any], wrev: int, seen_reads: list[str], avail_refs: set[str] | None, remaining_calls: int, msg_text: str, is_prep_tool_call: bool, obs_refs: list[str]):
    del avail_refs
    expanded_schemas = set((live_work.get("schemas") or {}).keys()) if isinstance(live_work, dict) else set()
    notice = None
    if dec.get("kind") == "discover":
        known_refs = sorted(str(r) for r in (dec.get("known_tool_refs") or ()))
        for dname, drefs in DRAWER_MAP.items():
            if any(r in drefs for r in known_refs):
                live_work["_unlocked_drawers"] = infer_unlocked_drawers([*(live_work.get("_unlocked_drawers") or ()), dname], live_work.get("schemas"))
        dsig = f"{wrev}|discover|{json.dumps(known_refs, ensure_ascii=False)}"
        if dsig in seen_reads or (known_refs and expanded_schemas and all(r in expanded_schemas for r in known_refs)):
            cand_refs = [c["tool_ref"] for c in (live_work.get("candidates") or ()) if isinstance(c, dict) and c.get("tool_ref") in known_refs and c["tool_ref"] not in expanded_schemas]
            if cand_refs:
                dec = {"kind": "describe", "tool_refs": cand_refs[:3]}
                if "next_call" in res_dec:
                    dec["next_call"] = res_dec["next_call"]
            elif remaining_calls > 1:
                notice = "✗ [防重提示｜对应抽屉工具已解锁并在桌面 tools[] 就绪，严禁重复调用 toolbox.unlock] 请立即直接调用已解锁领域工具读取内容或输出完整实质答复。"
            else:
                ans = msg_text if (msg_text and not is_prep_tool_call and "解锁文档阅读工具" not in msg_text) else "请确认需进一步读取的目标文档或具体条款，我已加载对应工具并准备直接分析。"
                dec = {"kind": "final", "answer": ans, "observation_refs": list(dict.fromkeys(obs_refs))}
        else:
            seen_reads.append(dsig)
    if dec.get("kind") == "describe":
        trefs = sorted(str(r) for r in (dec.get("tool_refs") or ()))
        esig = f"{wrev}|describe|{json.dumps(trefs, ensure_ascii=False)}"
        if esig in seen_reads or (trefs and expanded_schemas and all(r in expanded_schemas for r in trefs)):
            if remaining_calls > 1:
                notice = "✗ [防重提示｜所选工具参数表已展开就绪，严禁重复 describe/unlock] 请立即调用工具或直接输出完整实质答复。"
            else:
                ans = msg_text if (msg_text and not is_prep_tool_call and "解锁文档阅读工具" not in msg_text) else "工具参数已就绪，请指明需要直接执行的读取目标或具体问题。"
                dec = {"kind": "final", "answer": ans, "observation_refs": list(dict.fromkeys(obs_refs))}
        else:
            seen_reads.append(esig)
    return dec, notice


def _dedup_work_memory_and_reads(dec: dict[str, Any], active: Any, live_work: dict[str, Any], wrev: int, seen_reads: list[str], remaining_calls: int, msg_text: str, is_prep_tool_call: bool, obs_refs: list[str], repeat_notice: str | None):
    if dec.get("kind") == "work_memory":
        entries = dec.get("entries") or ()
        wmsig = f"{wrev}|work_memory|{json.dumps(entries, sort_keys=True, ensure_ascii=False)}"
        unchanged = wmsig in seen_reads or _is_work_memory_unchanged_in_store(entries, active, live_work)
        if unchanged:
            if remaining_calls > 1:
                repeat_notice = "✗ [防重提示｜该工作记忆版本内容未变化，无需重复写入] 请立即直接向用户输出完整实质结论。"
            else:
                wm_names = "、".join(str(e.get("name")) for e in entries if isinstance(e, dict) and e.get("name"))
                wm_body = "\n".join(str(e.get("body") or "").strip() for e in entries if isinstance(e, dict) and e.get("body"))
                dec = {"kind": "final", "answer": msg_text or wm_body or (f"工作记忆 {wm_names} 已保持最新落盘版本。" if wm_names else "阶段结论已归档。"), "observation_refs": list(dict.fromkeys(obs_refs))}
        else:
            seen_reads.append(wmsig)
            wm_track = live_work.setdefault("_dual_track_wm_versions", {})
            for ent in entries:
                if isinstance(ent, dict) and ent.get("name"):
                    wm_track[ent["name"]] = max(int(wm_track.get(ent["name"], 0)), int(ent.get("base_version") or 0) + 1)
    if dec.get("kind") == "read":
        dec, repeat_notice = _dedup_single_read_call(dec, live_work, wrev, seen_reads, remaining_calls, msg_text, is_prep_tool_call, obs_refs, repeat_notice)
    if dec.get("kind") == "work_memory" and isinstance(dec.get("entries"), list) and dec["entries"]:
        dec = _collapse_duplicate_wm_fingerprints(dec, live_work, wrev, msg_text, obs_refs)
    return dec, repeat_notice


def _is_work_memory_unchanged_in_store(entries: Any, active: Any, live_work: dict[str, Any]) -> bool:
    if not entries or active is None:
        return False
    try:
        ctrl = active[0].workspace
        wstore = getattr(getattr(ctrl, "_runtime", None), "work_store", None)
        if wstore is None:
            return False
        ctx_cur = ctrl._context_for(live_work)
        for ent in entries:
            bver = int(ent.get("base_version") or 0)
            if bver <= 0:
                return False
            prior = wstore.read_memory(ctx_cur, live_work["id"], {"work_id": live_work["id"], "name": ent["name"], "version": bver})
            if prior.get("body") != ent.get("body") or prior.get("requires") != ent.get("requires"):
                return False
        return True
    except Exception:
        return False


def _dedup_single_read_call(dec: dict[str, Any], live_work: dict[str, Any], wrev: int, seen_reads: list[str], remaining_calls: int, msg_text: str, is_prep_tool_call: bool, obs_refs: list[str], repeat_notice: str | None):
    req_ref = dec.get("tool_ref")
    sig = f"{wrev}|{req_ref}" if req_ref in ("subtasks.split", "clock.reveal_timeline") else f"{wrev}|{req_ref}|{json.dumps(dec.get('arguments'), sort_keys=True, ensure_ascii=False)}"
    if sig not in seen_reads:
        seen_reads.append(sig)
        return dec, repeat_notice
    if req_ref in ("subtasks.split", "clock.reveal_timeline") and remaining_calls > 1:
        return dec, f"✗ [防重提示｜{req_ref} 本轮已执行完毕，严禁重复调用] 请直接基于已显影时间轴/子步骤和当前证据输出最终完整答复。"
    if req_ref == "clock.reveal_timeline":
        ev_lines = [f"{ev.get('handle') or 'MSG'}: {ev.get('label') or ''} (ts_ms={ev.get('timestamp_ms')})" for ev in (live_work.get("_timeline_events") or ()) if isinstance(ev, dict)]
        fb = (msg_text if (msg_text and not is_prep_tool_call and "已显影当前工单时间轴对照" not in msg_text) else "") or ("工单时间轴记录如下：\n" + "\n".join(ev_lines) if ev_lines else "已核对当前工单消息顺序。")
    elif req_ref == "subtasks.split":
        st_lines = [f"{s.get('index', i)}. {s.get('step', '')}" for i, s in enumerate(live_work.get("_active_subtasks") or (), 1) if isinstance(s, dict) and s.get("step")]
        fb = (msg_text if (msg_text and not is_prep_tool_call and "已完成本轮子步骤拆解" not in msg_text) else "") or ("\n".join(st_lines[:3]) if st_lines else "请基于上述约束确认优先推进项。")
    else:
        fb = msg_text or "已完成当前已授权范围内检索，暂未找到更多新证据；请补充关键词或指明具体文件/话题。"
    return {"kind": "final", "answer": fb, "observation_refs": list(dict.fromkeys(obs_refs))}, repeat_notice


def _collapse_duplicate_wm_fingerprints(dec: dict[str, Any], live_work: dict[str, Any], wrev: int, msg_text: str, obs_refs: list[str]) -> dict[str, Any]:
    seen_wm = live_work.setdefault("_dual_track_wm_saved", {})
    if not isinstance(seen_wm, dict):
        seen_wm = {}
        live_work["_dual_track_wm_saved"] = seen_wm
    for ent in dec["entries"]:
        if not isinstance(ent, dict):
            return dec
        efp = [digest(str(ent.get("body") or "")), canonical(ent.get("requires") or [])]
        rev_scoped_key = f"{wrev}:{str(ent.get('name') or '')}"
        prev_fp = seen_wm.get(rev_scoped_key)
        if not (isinstance(prev_fp, (list, tuple)) and list(prev_fp) == efp):
            return dec
    wm_bodies = "\n\n".join(str(ent.get("body") or "").strip() for ent in dec["entries"] if isinstance(ent, dict) and str(ent.get("body") or "").strip())
    fb = wm_bodies if (wm_bodies and (not msg_text or len(wm_bodies) > len(msg_text))) else (msg_text or "已完成上述要点整理并同步至工作记忆。")
    return {"kind": "final", "answer": fb, "observation_refs": list(dict.fromkeys(obs_refs))}


def _enforce_lease_and_tool_budget_fence(provider: Any, controller: Any, dec: dict[str, Any], proj: dict[str, Any], live_work: dict[str, Any], wrev: int, seen_reads: list[str], remaining_tools: int, msg_text: str, is_prep_tool_call: bool, obs_refs: list[str], repeat_notice: str | None, lease_thresh_fn):
    rem_mono_s = None
    bound_lease = getattr(provider, "_bound_ready_lease", None)
    if isinstance(bound_lease, dict):
        life, exp = bound_lease.get("lifecycle"), bound_lease.get("expectation")
        dl_map = getattr(life, "_profile_deadlines", None) if (life is not None and exp is not None) else None
        if isinstance(dl_map, dict) and exp.fingerprint in dl_map:
            rem_mono_s = float(dl_map[exp.fingerprint]) - time.monotonic()
    cfg_role = getattr(getattr(provider, "config", None), "configured_role", None)
    warn_s, hard_s = lease_thresh_fn(cfg_role, live_work, wrev)
    plan_exhausted = False
    if controller is not None and proj.get("active_plan_ref"):
        try:
            cur_p = controller.current_plan(live_work["id"])
            plan_exhausted = bool(cur_p is not None and controller._plan_remaining(cur_p) <= 0)
        except Exception:
            plan_exhausted = False

    if dec.get("kind") in ("discover", "describe", "read", "work_memory"):
        if plan_exhausted or remaining_tools <= 0 or (rem_mono_s is not None and rem_mono_s <= hard_s):
            wm_b = "\n\n".join(str(e.get("body") or "").strip() for e in (dec.get("entries") or ()) if isinstance(e, dict) and str(e.get("body") or "").strip()) if dec.get("kind") == "work_memory" else ""
            saved_wm = "\n\n".join(str(v).strip() for k, v in ((live_work.get("_dual_track_wm_bodies") if isinstance(live_work, dict) else None) or {}).items() if "@" not in str(k) and str(v).strip())
            rich_text = wm_b or (msg_text if (msg_text and not is_prep_tool_call and len(msg_text.strip()) >= 24) else "") or saved_wm
            dec = _build_budget_fence_decision(rich_text, proj, live_work, obs_refs)
        elif rem_mono_s is not None and rem_mono_s <= warn_s and not repeat_notice:
            if isinstance(live_work, dict):
                live_work["_force_final_synthesis_rev"] = wrev
            repeat_notice = "⚠ [推理时限提醒｜本轮模型租约剩余时间紧张，下一步已卸载工具列表，必须直接输出最终答复] 请立即基于当前上下文与已获取的全部文档/检索回执汇总完整结论，并指出仍缺失的文件或线索。"
        elif remaining_tools == 1 and not repeat_notice:
            from xcsoa_runtime.tessera.execution_loop import resolve_turn_step_budget
            _cap = resolve_turn_step_budget(live_work, proj)
            if isinstance(live_work, dict):
                live_work["_force_final_synthesis_rev"] = wrev
            repeat_notice = f"⚠ [工具配额提醒｜本步为本轮最后一次工具调用（{_cap}/{_cap}），下一步已卸载工具列表] 请直接基于当前上下文与已有检索回执整理并输出完整最终答复。"
        elif dec.get("kind") == "read" and dec.get("tool_ref") == "find-work-archive" and not repeat_notice:
            if sum(1 for s in seen_reads if isinstance(s, str) and s.startswith(f"{wrev}|find-work-archive|")) >= 4:
                repeat_notice = "ℹ [检索收敛提醒｜本轮已完成多轮档案检索] 若已有聊天记录或检索摘要已含有效线索（包括 SUM 摘要/当前话题上下文），请直接汇总作答，避免反复改词空搜。"

    if dec.get("kind") == "work_memory" and isinstance(dec.get("entries"), list):
        seen_wm = live_work.setdefault("_dual_track_wm_saved", {})
        wm_bodies = live_work.setdefault("_dual_track_wm_bodies", {})
        if isinstance(seen_wm, dict):
            for ent in dec["entries"]:
                if isinstance(ent, dict) and ent.get("name"):
                    m_name, m_ver = str(ent["name"]), int(ent.get("base_version") or 0) + 1
                    seen_wm[f"{wrev}:{m_name}"] = [digest(str(ent.get("body") or "")), canonical(ent.get("requires") or [])]
                    wm_bodies[f"{m_name}@{m_ver}"] = str(ent.get("body") or "")
                    wm_bodies[m_name] = str(ent.get("body") or "")
    return dec, repeat_notice


def _stage_pending_redeliver_targets_on_work(dec: dict[str, Any], live_work: Any, wrev: int) -> None:
    raw_list = dec.pop("_pending_redeliver_targets", None)
    if live_work is None or not isinstance(raw_list, list) or not raw_list:
        return
    stamped = [dict(t, work_revision=wrev) for t in raw_list if isinstance(t, dict)]
    if stamped:
        live_work["_pending_redeliver_targets"] = stamped
        live_work["_pending_redeliver_target"] = dict(stamped[0])


def _merge_parallel_redeliver_tool_calls(dec: dict[str, Any], raw_tcs: list[Any], reg: HostHandleRegistry) -> None:
    """Merge multiple parallel `card.propose(REDELIVER_FILE)` calls into ordered `_pending_redeliver_targets`."""
    if not raw_tcs or len(raw_tcs) < 2:
        return
    from xcsoa_runtime.tessera.agentloop_injection_state_machine import collect_redeliver_targets_from_tool_calls
    try:
        merged = collect_redeliver_targets_from_tool_calls(raw_tcs, reg)
    except Exception:
        return
    if len(merged) > 1:
        dec["_pending_redeliver_targets"] = merged
        dec["_pending_redeliver_target"] = dict(merged[0])


def _finalize_cards_and_markdown(dec: dict[str, Any], proj: dict[str, Any], active: Any, live_work: Any, wid: str, wrev: int, mounted_docs: dict[str, Any], obs_refs: list[str], raw_tcs: list[Any], extract_user_txt_fn, clarify_fn) -> None:
    _stage_pending_redeliver_targets_on_work(dec, live_work, wrev)
    for card_key in PENDING_WORK_CARD_KEYS:
        pending_card = dec.pop(card_key, None)
        if live_work is not None and isinstance(pending_card, dict):
            live_work[card_key] = dict(pending_card, work_revision=wrev)
    if dec.get("kind") == "final" and "_inline_task_draft" in dec:
        inline_draft = dec.pop("_inline_task_draft", None)
        if isinstance(inline_draft, dict) and inline_draft:
            t_ctx, roster = _resolve_task_ctx_and_roster(proj, live_work)
            u_txt_in = extract_user_txt_fn(proj, live_work, wrev)
            dec["task_interaction"] = normalize_task_interaction_draft(inline_draft, task_ctx=t_ctx, studio_roster=roster, user_text=u_txt_in)
            _stage_l3_slot_on_work(live_work, wrev, inline_draft, t_ctx, roster, u_txt_in)
    if dec.get("kind") == "final" and "task_proposal_memory" in dec and "task_interaction" not in dec:
        _hydrate_task_proposal_from_memory(dec, proj, active, live_work, wrev, extract_user_txt_fn)
    if dec.get("kind") == "final" and isinstance(dec.get("task_interaction"), dict):
        _ensure_task_interaction_normalized(dec, proj, live_work, wrev, extract_user_txt_fn)
    _apply_l3_time_clarify_or_merge(dec, proj, live_work, wrev, extract_user_txt_fn)
    if dec.get("kind") == "final" and isinstance(dec.get("answer"), str) and not proj.get("task_followup"):
        dec["answer"] = sanitize_dual_track_final_markdown(dec["answer"], roster=proj.get("studio_roster"))
        enforce_unapproved_task_proposal_answer(dec, is_task_followup=False)
        _apply_l3_time_clarify_or_merge(dec, proj, live_work, wrev, extract_user_txt_fn)
        clarify_fn(dec, proj=proj, live_work=live_work, wrev=wrev, mounted_docs=mounted_docs, obs_refs=obs_refs, raw_tcs=raw_tcs)
    if dec.get("kind") == "final" and proj.get("purpose_candidates") and "purpose_resolution" not in dec:
        dec["purpose_resolution"] = "SELF_CONTAINED" if not dec.get("observation_refs") else "CLEAR"
    _bind_clarify_card_if_needed(dec, live_work, wid, wrev)


def _ensure_task_interaction_normalized(dec: dict[str, Any], proj: dict[str, Any], live_work: Any, wrev: int, extract_user_txt_fn) -> None:
    raw_ti = dec["task_interaction"]
    req_fields = ("title", "objective", "assignee_member_id", "project_scope", "due_at", "due_precision", "timezone", "deliverables", "acceptance_criteria", "reviewer_member_id", "followup_schedule", "create_feishu_calendar", "calendar")
    ti_act = str(raw_ti.get("action") or "PROPOSE").strip().upper()
    due_s = str(raw_ti.get("due_at") or "")
    needs_norm = ti_act == "PROPOSE" and (
        not set(req_fields) <= set(raw_ti)
        or not isinstance(raw_ti.get("deliverables"), list) or not raw_ti.get("deliverables")
        or not isinstance(raw_ti.get("acceptance_criteria"), list) or not raw_ti.get("acceptance_criteria")
        or not isinstance(raw_ti.get("followup_schedule"), list)
        or not isinstance(raw_ti.get("calendar"), dict)
        or not str(raw_ti.get("assignee_member_id") or "").startswith("mem_")
        or ("T" not in due_s and len(due_s) != 10)
    )
    if needs_norm:
        t_ctx, roster = _resolve_task_ctx_and_roster(proj, live_work)
        u_txt_n = extract_user_txt_fn(proj, live_work, wrev)
        dec["task_interaction"] = normalize_task_interaction_draft(raw_ti, task_ctx=t_ctx, studio_roster=roster, user_text=u_txt_n)
        _stage_l3_slot_on_work(live_work, wrev, raw_ti, t_ctx, roster, u_txt_n)
    elif ti_act == "PROPOSE":
        t_ctx, roster = _resolve_task_ctx_and_roster(proj, live_work)
        u_txt_n = extract_user_txt_fn(proj, live_work, wrev)
        _stage_l3_slot_on_work(live_work, wrev, raw_ti, t_ctx, roster, u_txt_n)


def _collect_fence_evidence_summary(proj: dict[str, Any]) -> tuple[list[str], list[str]]:
    mounted_names: list[str] = []
    candidate_files: list[str] = []
    for doc in (proj.get("mounted_documents") or ()):
        if isinstance(doc, dict):
            nm = str(doc.get("filename") or doc.get("title") or doc.get("artifact_id") or "").strip()
            if nm and nm not in mounted_names:
                mounted_names.append(nm)
    for ob in (proj.get("observations") or ()):
        if not isinstance(ob, dict):
            continue
        res = ob.get("result") if isinstance(ob.get("result"), dict) else ob
        for it in (res.get("items") or ()):
            if isinstance(it, dict):
                fn = str(it.get("filename") or it.get("title") or "").strip()
                if fn and fn not in candidate_files and fn not in mounted_names:
                    candidate_files.append(fn)
    return mounted_names[:4], candidate_files[:4]


def _build_budget_fence_decision(rich_text: str, proj: dict[str, Any], live_work: Any, obs_refs: list[str]) -> dict[str, Any]:
    dedup_obs = list(dict.fromkeys(obs_refs))
    mounted_names, candidate_files = _collect_fence_evidence_summary(proj if isinstance(proj, dict) else {})
    if rich_text:
        return {"kind": "final", "answer": rich_text, "observation_refs": dedup_obs}
    from xcsoa_runtime.channels.feishu.unified_choice_card import can_emit_choice_card_for_turn
    parts: list[str] = []
    action_opts: list[dict[str, Any]] = []
    if mounted_names:
        parts.append("本轮已读取文档：" + "、".join(mounted_names))
    if candidate_files:
        parts.append("已在当前话题定位到待精读附件：" + "、".join(candidate_files))
        action_opts.append({
            "option_id": "CLARIFY:READ_LOCATED_DOCS",
            "label": "继续精读已定位文档并汇总",
            "reply_text": "继续精读已定位的文档并给出完整总结：" + "、".join(candidate_files[:3]),
            "action_hint": "MOUNT_TOOLS:DOC_READER",
        })
    action_opts.append({
        "option_id": "CLARIFY:EXPAND_ALL_TOPICS",
        "label": "扩大到全群其他话题检索文件",
        "reply_text": "请开启跨话题检索群内其他历史文件并汇总",
        "action_hint": "MOUNT_TOOLS:DOC_READER",
    })
    lead = "；".join(parts) + "。" if parts else "已完成当前话题范围内的初步检索，暂未直接锁定目标正文。"
    prompt_q = lead + "单轮推理时限已到，可点选下方快捷操作，或直接在输入框补充具体文件名与关注点继续处理："
    if isinstance(live_work, dict) and can_emit_choice_card_for_turn(live_work):
        return {
            "kind": "clarify",
            "question": prompt_q,
            "options": [o["label"] for o in action_opts],
            "_fence_action_options": action_opts,
            "observation_refs": dedup_obs,
        }
    return {"kind": "final", "answer": prompt_q, "observation_refs": dedup_obs}


def _extract_clarify_choices_from_question(raw_opts: Any, q_text: str) -> list[str]:
    choices = [str(x).strip() for x in (raw_opts or ()) if str(x).strip()][:4]
    if choices or not q_text:
        return choices
    for line in q_text.splitlines():
        m = re.match(r"^\s*(?:\d+[.、)）]|[-•])\s*(.{2,64})$", line.strip())
        if m:
            choices.append(m.group(1).strip())
    return choices[:4]


def _pop_clarify_transient_fields(dec: dict[str, Any]) -> tuple[Any, Any, str | None, bool]:
    for transient_k in ("_is_context_triage_precheck", "step_budget_exempt", "route_visibility", "visibility_class", "_ctx_boundary_proposal"):
        dec.pop(transient_k, None)
    raw_opts = dec.pop("options", None)
    fence_opts = dec.pop("_fence_action_options", None)
    custom_title = dec.pop("_card_title", None)
    allow_input = bool(dec.pop("_allow_free_text_input", True))
    return raw_opts, fence_opts, (str(custom_title) if custom_title else None), allow_input


def _bind_clarify_card_if_needed(dec: dict[str, Any], live_work: Any, wid: str, wrev: int) -> None:
    if dec.get("kind") != "clarify" or live_work is None:
        _pop_clarify_transient_fields(dec)
        return
    try:
        from xcsoa_runtime.channels.feishu.unified_choice_card import build_clarify_card_request, can_emit_choice_card_for_turn, mark_choice_card_emitted
        from xcsoa_runtime.workspace.context_boundary_router import apply_context_triage_isolation_on_work
        apply_context_triage_isolation_on_work(live_work, dec, wrev)
        q_text = str(dec.get("question") or "").strip()
        raw_opts, fence_action_opts, custom_title, allow_input = _pop_clarify_transient_fields(dec)
        choices = _extract_clarify_choices_from_question(raw_opts, q_text)
        if q_text and can_emit_choice_card_for_turn(live_work):
            clar_card = build_clarify_card_request(
                work_id=wid,
                work_revision=wrev,
                question=q_text,
                choices=choices,
                allow_free_text_input=allow_input,
                action_options=fence_action_opts if isinstance(fence_action_opts, list) else None,
                title=custom_title,
            )
            live_work["_pending_clarification_card"] = clar_card
            live_work["pending_choice_card"] = dict(clar_card, status="PENDING")
            mark_choice_card_emitted(live_work)
    except Exception:
        _pop_clarify_transient_fields(dec)


def _persist_emitted_turn_rules_from_wire(live_work: dict[str, Any], wire_messages: list[Any], wrev: int) -> list[str]:
    """Record TURN_TAIL_ONCE rule IDs already delivered in wire messages onto current revision to avoid Step 2..m stacking."""
    from xcsoa_runtime.tessera.agentloop_injection_state_machine import scan_texts_for_emitted_turn_rules

    texts = [str(m.get("content") or "") for m in wire_messages[-4:] if isinstance(m, dict) and isinstance(m.get("content"), str)]
    found = scan_texts_for_emitted_turn_rules(texts)
    by_rev = live_work.get("_emitted_turn_rule_ids_by_rev")
    cur_map = {str(wrev): sorted(set(by_rev.get(str(wrev)) or ()) | found)} if isinstance(by_rev, dict) else {str(wrev): sorted(found)}
    if cur_map[str(wrev)]:
        live_work["_emitted_turn_rule_ids_by_rev"] = cur_map
    return cur_map[str(wrev)]


def _record_turn_step_buffers(live_work: Any, dec: dict[str, Any], raw_tcs: list[Any], wire_messages: Any, wrev: int, first_tc_name: str, is_prep_tool_call: bool, msg_text: str, parser: Any, all_obs_refs: list[str], repeat_notice: str | None) -> None:
    if live_work is None:
        return
    if dec.get("kind") in ("final", "clarify", "stop"):
        live_work.pop("_dual_track_turn_steps", None)
        live_work.pop("_dual_track_frozen_user_by_rev", None)
        live_work.pop("_emitted_turn_rule_ids_by_rev", None)
        return
    if not raw_tcs:
        return
    wmsgs = list(wire_messages or ())
    emitted_rules = _persist_emitted_turn_rules_from_wire(live_work, wmsgs, wrev)
    raw_frozen = live_work.get("_dual_track_frozen_user_by_rev")
    frozen_map = {str(k): v for k, v in raw_frozen.items()} if isinstance(raw_frozen, dict) else {}
    live_work["_dual_track_frozen_user_by_rev"] = frozen_map
    rev_key = str(wrev)
    if rev_key not in frozen_map and wmsgs:
        last_u = next((m for m in reversed(wmsgs) if isinstance(m, dict) and m.get("role") == "user"), None)
        if isinstance(last_u, dict):
            uc = last_u.get("content")
            utxt = "\n".join(p.get("text", "") for p in uc if isinstance(p, dict) and p.get("type") == "text") if isinstance(uc, list) else str(uc or "")
            if utxt:
                frozen_map[rev_key] = utxt
    steps = [s for s in (live_work.get("_dual_track_turn_steps") or ()) if isinstance(s, dict) and s.get("work_revision") == wrev]
    if steps and steps[-1].get("frozen_tool_contents") is None and wmsgs:
        tail_tools = []
        for m in reversed(wmsgs):
            if isinstance(m, dict) and m.get("role") == "tool":
                tail_tools.append(str(m.get("content") or ""))
            else:
                break
        if tail_tools:
            steps[-1]["frozen_tool_contents"] = list(reversed(tail_tools))
    if len(raw_tcs) > 1:
        skipped = [str(((tc.get("function") or {}).get("name")) or "tool") for tc in raw_tcs[1:] if isinstance(tc, dict)]
        skip_note = f"ℹ [单步执行说明] 本轮仅执行了第 1 个工具 {first_tc_name or 'tool'}，未执行的后续调用（{', '.join(skipped)}）尚未执行，如需执行请在本步单独调用。"
        repeat_notice = f"{repeat_notice}\n{skip_note}" if repeat_notice else skip_note
    steps.append({
        "work_revision": wrev,
        "assistant_content": "" if is_prep_tool_call else msg_text,
        "reasoning_content": str(getattr(parser, "transient_reasoning", "") or ""),
        "tool_calls": copy.deepcopy(raw_tcs[:1]),
        "decision_kind": dec.get("kind"),
        "tool_ref": dec.get("tool_ref"),
        "obs_count_before": len(all_obs_refs),
        "seen_obs_refs_before": list(all_obs_refs),
        "frozen_tool_contents": None,
        "repeat_prep_notice": repeat_notice,
        "emitted_turn_rule_ids": emitted_rules,
    })
    live_work["_dual_track_turn_steps"] = steps


def _resolve_effective_plan_triad(snapshot: Any, proj: dict[str, Any], live_work: Any) -> tuple[Any, Any, Any]:
    """FIX-43.1-6: Feed formal active_plan or ordinary-chat `_ephemeral_cognitive_map` into HostHandleRegistry."""
    snap = snapshot if isinstance(snapshot, dict) else {}
    eph = live_work.get("_ephemeral_cognitive_map") if isinstance(live_work, dict) else None
    plan = snap.get("active_plan") or proj.get("_dual_track_full_plan") or proj.get("active_plan") or eph
    states = snap.get("plan_node_states") or proj.get("_dual_track_plan_states") or proj.get("plan_node_states") or (eph.get("plan_node_states") if isinstance(eph, dict) else None)
    ready = snap.get("ready_plan_nodes") or proj.get("_dual_track_ready_nodes") or proj.get("ready_plan_nodes") or (eph.get("ready_plan_nodes") if isinstance(eph, dict) else None)
    return plan, states, ready


def _fold_work_observations_after_map_save(live_work: dict[str, Any], saved_names: list[str]) -> int:
    from xcsoa_runtime.tessera.handoff_compiler import fold_consumed_observations_hinge
    folded_obs, folded_cnt = fold_consumed_observations_hinge(
        list(live_work.get("observations") or ()),
        work_memories=saved_names,
        min_chars=900,
        keep_latest=0,
    )
    if folded_cnt > 0:
        live_work["observations"] = folded_obs
        live_work["_ephemeral_map_folded_obs_count"] = int(live_work.get("_ephemeral_map_folded_obs_count") or 0) + folded_cnt
    return folded_cnt


def _advance_ephemeral_map_and_fold_hinge(live_work: Any, entries: list[Any]) -> int:
    """FIX-43.1-6: Advance `_ephemeral_cognitive_map` READY node on memory.save and fold consumed observations."""
    eph = live_work.get("_ephemeral_cognitive_map") if isinstance(live_work, dict) else None
    if not isinstance(eph, dict) or not eph.get("ready_plan_nodes"):
        return 0
    saved_names = [str(e.get("name") or "").strip() for e in entries if isinstance(e, dict) and str(e.get("name") or "").strip() not in ("", "_map_plan_anchor")]
    cur_nid = str(eph["ready_plan_nodes"][0])
    nodes = [n for n in (eph.get("nodes") or ()) if isinstance(n, dict)]
    exp = str((next((n for n in nodes if n.get("node_id") == cur_nid), None) or {}).get("expected_result") or "")
    if not saved_names or not exp or exp not in saved_names:
        return 0
    states = eph.setdefault("plan_node_states", {})
    states[cur_nid] = "COMPLETED"
    next_pending = next((str(n["node_id"]) for n in nodes if states.get(n.get("node_id")) != "COMPLETED"), None)
    eph["ready_plan_nodes"] = [next_pending] if next_pending else []
    if next_pending:
        states[next_pending] = "READY"
    return _fold_work_observations_after_map_save(live_work, saved_names)


def _record_step_token_bill_safe(provider: Any, parser: Any, active: Any, live_work: Any, wid: str, wrev: int, proj: dict[str, Any]) -> None:
    try:
        from xcsoa_runtime.workspace.fault_receipt_and_lineage import sync_dual_track_step_token_bill

        seq = int((live_work or {}).get("_dual_track_step_seq") or 0) + 1
        sync_dual_track_step_token_bill(provider, parser, active, live_work, wid, wrev, seq, proj)
    except Exception:
        pass


def run_dual_track_output_pipeline(
    provider: Any,
    parser: Any,
    snapshot: Any,
    model_projection: Any,
    active: Any,
    *,
    wire_messages: Any = None,
    extract_user_txt_fn: Any,
    clarify_fn: Any,
    lease_thresh_fn: Any,
) -> str:
    """Execute the cohesive 6-stage dual-track normalization pipeline (<= 22 branches)."""
    proj = model_projection if isinstance(model_projection, dict) else (snapshot if isinstance(snapshot, dict) else {})
    wid = str(proj.get("work_id") or (snapshot or {}).get("work_id") or "work")
    wrev = int(proj.get("revision") or (snapshot or {}).get("revision") or 1)
    live_work = getattr(active[0].workspace, "works", {}).get(wid) if active is not None else None
    _record_step_token_bill_safe(provider, parser, active, live_work, wid, wrev, proj)
    accepted_nc = (live_work or {}).get("accepted_next_call_ref") or (snapshot or {}).get("accepted_next_call_ref") or proj.get("accepted_next_call_ref")
    task_ob_ref, mandatory_obs = _resolve_task_obligations(proj, snapshot, active, live_work)

    rem_model_calls = None
    if active is not None and live_work is not None and hasattr(active[0].workspace, "remaining_model_calls"):
        try:
            rem_model_calls = int(active[0].workspace.remaining_model_calls(live_work))
        except Exception:
            rem_model_calls = None

    _eff_plan, _eff_states, _eff_ready = _resolve_effective_plan_triad(snapshot, proj, live_work)
    reg = HostHandleRegistry(
        work_id=wid,
        work_revision=wrev,
        accepted_next_call_ref=accepted_nc,
        task_obligation_ref=task_ob_ref,
        mandatory_obligations=mandatory_obs,
        active_plan=_eff_plan,
        plan_node_states=_eff_states,
        ready_plan_nodes=_eff_ready,
        remaining_model_calls=rem_model_calls,
    )
    obs_refs, all_obs_refs, latest_obs_handle, raw_obs_by_ref = _register_observations(reg, proj, snapshot, live_work)
    wm_versions = _register_memories_and_attachments(reg, proj, active, live_work, wrev)
    mounted_docs, avail_refs = _collect_mounted_docs_and_available_refs(proj, active, live_work)
    raw_tcs = _sanitize_tool_calls(list(getattr(parser, "tool_calls", ()) or ()), avail_refs, proj, live_work)
    raw_tcs = _prioritize_unconsumed_card_propose(raw_tcs, proj, live_work)

    raw_md = getattr(parser, "content_markdown", None)
    msg_text = (raw_md if isinstance(raw_md, str) else (parser.message or "")).strip()
    if msg_text.startswith('{"dual_track_tool_calls"'):
        msg_text = ""

    merged_json = _try_merge_parallel_memory_and_card(raw_tcs, msg_text, proj, live_work, wrev, obs_refs, extract_user_txt_fn)
    if merged_json is not None:
        return merged_json

    from xcsoa_runtime.tessera.plugin_bus import ToolBatchExecutor
    from xcsoa_runtime.workspace.triage_desk_protocol import _sanitize_memory_name, normalize_feishu_reaction_emoji
    merged_react_json = ToolBatchExecutor.try_execute_memory_and_react_batch(
        raw_tcs,
        msg_text=msg_text,
        proj=proj,
        live_work=live_work,
        wrev=wrev,
        obs_refs=obs_refs,
        sanitize_mem_fn=_sanitize_memory_name,
        normalize_emoji_fn=normalize_feishu_reaction_emoji,
    )
    if merged_react_json is not None:
        return merged_react_json

    raw_v3_json = _try_parse_raw_v3_json_message(msg_text, raw_tcs, proj, active, live_work, wrev, mounted_docs, obs_refs, extract_user_txt_fn, clarify_fn)
    if raw_v3_json is not None:
        return raw_v3_json

    total_work_obs = max(len(raw_obs_by_ref), len(all_obs_refs), len(obs_refs))
    next_step_seq = max(int((live_work or {}).get("_dual_track_step_seq") or 0) + 1, int(wrev) * 1000 + total_work_obs * 10 + int((live_work or {}).get("model_calls") or 0) + 1)
    if live_work is not None:
        live_work["_dual_track_step_seq"] = next_step_seq

    controller = active[0].workspace if active is not None else None
    res = _dispatch_guarded_normalizer(controller, live_work, wid, wrev, proj, msg_text, raw_tcs, reg, obs_refs, wm_versions, next_step_seq, latest_obs_handle, avail_refs, mounted_docs, wire_messages)
    if live_work is not None and getattr(reg, "retained_context_pins", None):
        prev_pins = list(live_work.get("_pinned_context_handles") or ())
        for rh in reg.retained_context_pins:
            if rh not in prev_pins:
                prev_pins.append(rh)
        live_work["_pinned_context_handles"] = prev_pins[-6:]
    if live_work is not None and getattr(reg, "_auto_unlocked_drawers", None):
        live_work["_unlocked_drawers"] = infer_unlocked_drawers(
            [*(live_work.get("_unlocked_drawers") or ()), *[d for d in reg._auto_unlocked_drawers if d in DRAWER_MAP]],
            live_work.get("schemas"),
        )
    if res["ok"] and isinstance(res.get("decision"), dict):
        merged_dec = dict(res["decision"])
        _merge_parallel_redeliver_tool_calls(merged_dec, raw_tcs, reg)
        return _postprocess_valid_decision(provider, parser, controller, merged_dec, res["decision"], proj, active, live_work, wid, wrev, raw_tcs, wire_messages, msg_text, mounted_docs, avail_refs, obs_refs, all_obs_refs, rem_model_calls, extract_user_txt_fn, clarify_fn, lease_thresh_fn)

    return _finalize_rejected_or_self_healed_step(
        res, reg, proj, active, live_work, wrev, raw_tcs, wire_messages, msg_text,
        parser, mounted_docs, obs_refs, all_obs_refs, rem_model_calls, latest_obs_handle, clarify_fn,
    )


def _finalize_rejected_or_self_healed_step(
    res: dict[str, Any],
    reg: HostHandleRegistry,
    proj: dict[str, Any],
    active: Any,
    live_work: Any,
    wrev: int,
    raw_tcs: list[Any],
    wire_messages: Any,
    msg_text: str,
    parser: Any,
    mounted_docs: dict[str, Any],
    obs_refs: list[str],
    all_obs_refs: list[str],
    rem_model_calls: Any,
    latest_obs_handle: str | None,
    clarify_fn: Any,
) -> str:
    healed_json = _try_self_heal_rejected_tool_step(
        res, reg, proj, active, live_work, wrev, raw_tcs, wire_messages, msg_text,
        parser, all_obs_refs, rem_model_calls, latest_obs_handle,
    )
    if healed_json is not None:
        return healed_json
    if live_work is not None:
        live_work.pop("_dual_track_turn_steps", None)
        live_work.pop("_dual_track_frozen_user_by_rev", None)
    has_clean_msg = bool(msg_text and not msg_text.startswith("✗ [未执行拦截"))
    default_msg = "刚才引用的临时编号已不在当前会话账本中；请直接说明文件名关键词、发送人或您想确认的具体内容，我立即为您重新核查。"
    safe_fb = (default_msg, msg_text)[has_clean_msg]
    fallback: dict[str, Any] = {"kind": "final", "answer": safe_fb, "observation_refs": list(dict.fromkeys(obs_refs))}
    clarify_fn(fallback, proj=proj, live_work=live_work, wrev=wrev, mounted_docs=mounted_docs, obs_refs=obs_refs, raw_tcs=raw_tcs, allow_rejected_tc=True)
    if proj.get("purpose_candidates"):
        fallback["purpose_resolution"] = ("SELF_CONTAINED", "CLEAR")[bool(fallback["observation_refs"])]
    return json.dumps(fallback, ensure_ascii=False)


def _try_self_heal_rejected_tool_step(
    res: dict[str, Any],
    reg: HostHandleRegistry,
    proj: dict[str, Any],
    active: Any,
    live_work: Any,
    wrev: int,
    raw_tcs: list[Any],
    wire_messages: Any,
    msg_text: str,
    parser: Any,
    all_obs_refs: list[str],
    rem_model_calls: Any,
    latest_obs_handle: str | None,
) -> str | None:
    """WP-43.11-1: Bounded 1-shot internal role='tool' self-heal for TriageHandleError (0 leak to Feishu/output.sqlite)."""
    if active is None or not isinstance(live_work, dict) or not raw_tcs:
        return None
    raw_rem = rem_model_calls or (proj.get("remaining") or {}).get("model_calls") or 1
    heal_map = live_work.setdefault("_triage_self_heal_count_by_rev", {})
    rev_key = str(wrev)
    if int(raw_rem) < 2 or int(heal_map.get(rev_key) or 0) >= 1 or _compute_remaining_tools(active, live_work, proj) < 1:
        return None
    heal_map[rev_key] = int(heal_map.get(rev_key) or 0) + 1
    first_call = raw_tcs[0] if isinstance(raw_tcs[0], dict) else {}
    fn0 = first_call.get("function") or {}
    tc_name = str(fn0.get("name") or "tool")
    step_seq = int(live_work.get("_dual_track_step_seq") or 1)
    heal_dec: dict[str, Any] = {
        "kind": "discover",
        "query": "triage_handle_self_heal",
        "next_call": reg.build_next_call_v2(
            request_id=f"triage-self-heal-{wrev}-{step_seq}",
            purpose="SELF_HEAL_INVALID_HANDLE",
            pinned_handles=list(live_work.get("_pinned_context_handles") or ()),
            auto_latest_observation_handle=latest_obs_handle,
            tool_name=tc_name,
        ),
    }
    badge = str(res.get("receipt_badge") or "✗ [未执行拦截｜参数校验未通过]")
    heal_notice = (
        f"{badge}\n"
        "[内部自愈回流提示] 上述工具调用已被宿主拦截且未展示给用户：若当前消息已附直传图片 IMG* 请直接识图作答（无需检索或挂载图片）；"
        "若需检索历史文件请改用 query/author/file_type 重新检索真实短号牌，严禁向用户输出内部拦截代码。"
    )
    _record_turn_step_buffers(
        live_work, heal_dec, raw_tcs, wire_messages, wrev, tc_name, True, msg_text, parser, all_obs_refs, heal_notice,
    )
    return json.dumps(heal_dec, ensure_ascii=False)


def _postprocess_valid_decision(provider, parser, controller, dec, res_dec, proj, active, live_work, wid, wrev, raw_tcs, wire_messages, msg_text, mounted_docs, avail_refs, obs_refs, all_obs_refs, rem_model_calls, extract_user_txt_fn, clarify_fn, lease_thresh_fn) -> str:
    first_tc_name, first_tc_args = "", {}
    if raw_tcs and isinstance(raw_tcs[0], dict):
        fn0 = raw_tcs[0].get("function") or {}
        first_tc_name = str(fn0.get("name") or "")
        try:
            pa0 = json.loads(fn0.get("arguments") or "{}") if isinstance(fn0.get("arguments"), str) else dict(fn0.get("arguments") or {})
            first_tc_args = pa0 if isinstance(pa0, dict) else {}
        except Exception:
            first_tc_args = {}
    is_prep = first_tc_name in ("toolbox.unlock", "subtasks.split", "clock.reveal_timeline", "plan.map")
    rem_calls = rem_model_calls if isinstance(rem_model_calls, int) else int((proj.get("remaining") or {}).get("model_calls") or 2)
    rem_tools = _compute_remaining_tools(active, live_work, proj)

    repeat_notice = None
    if live_work is not None:
        if first_tc_name == "toolbox.unlock" and str(first_tc_args.get("drawer") or "").strip() in DRAWER_MAP:
            live_work["_unlocked_drawers"] = infer_unlocked_drawers([*(live_work.get("_unlocked_drawers") or ()), str(first_tc_args["drawer"]).strip()], live_work.get("schemas"))
        elif live_work.get("schemas"):
            synced = infer_unlocked_drawers(live_work.get("_unlocked_drawers"), live_work.get("schemas"))
            if synced:
                live_work["_unlocked_drawers"] = synced
        seen_reads = live_work.setdefault("_dual_track_reads_seen", [])
        if not isinstance(seen_reads, list):
            seen_reads = []
            live_work["_dual_track_reads_seen"] = seen_reads
        dec, repeat_notice = _dedup_discover_and_describe(dec, res_dec, live_work, wrev, seen_reads, avail_refs, rem_calls, msg_text, is_prep, obs_refs)
        dec, repeat_notice = _dedup_work_memory_and_reads(dec, active, live_work, wrev, seen_reads, rem_calls, msg_text, is_prep, obs_refs, repeat_notice)
        dec, repeat_notice = _enforce_lease_and_tool_budget_fence(provider, controller, dec, proj, live_work, wrev, seen_reads, rem_tools, msg_text, is_prep, obs_refs, repeat_notice, lease_thresh_fn)

    if dec.get("kind") == "work_memory" and dec.get("entries"):
        _record_wm_saved_revisions(live_work, dec["entries"], wrev)
        _advance_ephemeral_map_and_fold_hinge(live_work, dec["entries"])

    _finalize_cards_and_markdown(dec, proj, active, live_work, wid, wrev, mounted_docs, obs_refs, raw_tcs, extract_user_txt_fn, clarify_fn)
    _record_turn_step_buffers(live_work, dec, raw_tcs, wire_messages, wrev, first_tc_name, is_prep, msg_text, parser, all_obs_refs, repeat_notice)
    return json.dumps(dec, ensure_ascii=False)


def _compute_remaining_tools(active: Any, live_work: Any, proj: dict[str, Any]) -> int:
    from xcsoa_runtime.tessera.execution_loop import resolve_turn_step_budget
    cap = resolve_turn_step_budget(live_work, proj)
    if active is not None and live_work is not None and hasattr(active[0].workspace, "current_usage"):
        try:
            cur_u = active[0].workspace.current_usage(live_work)
            return max(0, cap - int(cur_u.get("rev_tools", cur_u.get("tools", 0))))
        except Exception:
            return cap
    if isinstance(proj.get("remaining"), dict) and proj["remaining"].get("tools") is not None:
        try:
            return min(cap, max(0, int(proj["remaining"]["tools"])))
        except Exception:
            return cap
    return cap
