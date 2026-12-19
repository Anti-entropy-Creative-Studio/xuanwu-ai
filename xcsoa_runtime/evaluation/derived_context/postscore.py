"""Feedback-derived observations in the original Work Journal. No model calls or PRE writes."""
import json

from xcsoa_runtime.tessera.tessera_wire import recorded_projection
from xcsoa_runtime.workspace.storage import digest


RECENT = "recent_memory"
OUTCOME = "correction_outcome"
NEGATIVE = {"记忆关联错误", "没有解决我的问题", "部分相符"}
OUTCOMES = {"这次解决了", "有所改善，但仍不完整", "仍然没有解决"}
ASSOCIATION = {"相符，有帮助", "部分相符", "记忆关联错误"}
SCOPE_PREFERENCE = "这次不需要历史信息"


def _correction_id(work_id, revision):
    return "correction-link:" + digest([work_id, revision])


def _feedback(journal, reference):
    row = journal._event_ids.get(reference)
    if not row or row["kind"] != "feedback" or row.get("schema") != "REGISTERED_WORK_FEEDBACK_V1":
        raise ValueError("COMMITTED_REGISTERED_FEEDBACK_REQUIRED")
    return row


def _one(rows, reason):
    if len(rows) != 1:
        raise ValueError(reason)
    return rows[0]


def _sent_output(controller, wid, revision, outbox_id):
    runtime = controller._runtime
    work = controller.works[wid]
    ctx = controller._context_for(work)
    runtime.require_context(ctx, "READ")
    host = runtime._schema_host
    row = host.outbox.inspect(ctx, outbox_id)
    if not row or row["state"] != "SENT" or row["action_state"] != "SUCCEEDED" or not row.get("provider_message_id"):
        raise ValueError("CORRECTION_SENT_ANSWER_REQUIRED")
    intent = json.loads(row["intent_json"])
    if (row["subject_id"] != ctx.member_id or intent["audience_ref"] != ctx.audience_ref
            or intent["recipient_binding_id"] != getattr(ctx, "recipient_binding_id", ctx.binding.binding_id)
            or intent["operation"] != "CAPTURE_REPLY" or intent["object_id"] != "work_reply_" + wid
            or intent["object_version"] != revision or not intent["payload_ref"].startswith("output:")):
        raise ValueError("DELIVERED_WORK_REVISION_MISMATCH")
    output = controller.journal.read_output_ref(intent["payload_ref"].removeprefix("output:"))
    identity = output["identity"]
    if ((identity["work_id"], identity["work_revision"], identity["channel"])
            != (wid, revision, "ASSISTANT_FINAL")):
        raise ValueError("ORIGINAL_VISIBLE_OUTPUT_REQUIRED")
    return output, row["provider_message_id"]


def _pick(row, fields):
    return {key: row[key] for key in fields if key in row}


def _wire_sources(projection):
    """Retain versioned identity, never copied prompt text, account tokens or receipt credentials."""
    sources = []
    fields = ("source_ref", "message_ref", "source_version", "message_revision", "content_sha256",
              "thread_id", "resource_ordinal", "resource_sha256")
    def collect(value):
        if isinstance(value, dict):
            if value.get("source_ref") and value.get("message_ref") and value.get("content_sha256"):
                ref = _pick(value, fields)
                if ref not in sources:
                    sources.append(ref)
            for child in value.values():
                collect(child)
        elif isinstance(value, list):
            for child in value:
                collect(child)
    # Candidate catalogues are not evidence that the content was selected.
    for observation in projection.get("observations", ()):
        if observation.get("output_type") != "R03CandidateManifest":
            collect(observation.get("result"))
    collect(projection.get("next_call_raw"))
    collect(projection.get("correction_context"))
    return sources


def _episode(controller, wid, revision, answer_outbox_id):
    output, message_id = _sent_output(controller, wid, revision, answer_outbox_id)
    call = output["identity"]["call_ref"]
    journal = controller.journal
    rows = journal._borrow_work_events(wid)
    ends = [r for r in rows if r["kind"] == "model_end" and r["revision"] == revision]
    end = _one([r for r in ends if r["provider_evidence"].get("attempt_evidence_ref") == call],
               "FINAL_CALL_REQUIRED")
    # A late rating observes the cut that produced this answer, including if
    # further activity occurred under the same work before the click arrived.
    rows = [r for r in rows if r["seq"] <= end["seq"]]
    ends = [r for r in ends if r["seq"] <= end["seq"]]
    evidence = end["provider_evidence"]
    wire = evidence["final_wire"]
    terminal = controller.work_trace_bridge.read_provider_receipt(wire["correlation"])
    consumed = _one([r for r in rows if r["kind"] == "CONTEXT_CONSUMED" and r["model_call_id"] == call],
                    "FINAL_CONTEXT_CONSUMPTION_REQUIRED")
    if (not terminal or not terminal["ack"] or not terminal["envelope"]["evidence"]["returned"]
            or wire["correlation"]["model_call_id"] != call
            or consumed["context_id"] != wire["correlation"]["context_id"]):
        raise ValueError("ORIGINAL_TERMINAL_WIRE_REQUIRED")
    native = terminal["envelope"]["evidence"]["receipt"]
    artifact_id = "artifact:final_contexts/" + wire["actual_ref"].split(":")[1] + ".json"
    artifact = journal._event_ids[artifact_id]["artifact"]
    actual = journal.read_artifact_json(artifact)
    projection, _ = recorded_projection(native, actual["system"], actual["snapshot"])
    if (native["serialized_body_sha256"] != wire["serialized_body_sha256"]
            or digest(projection) != actual["final_context"]["projection_sha256"]
            or wire["actual_ref"] != actual["final_context"]["actual_ref"]
            or (projection["work_id"], projection["revision"]) != (wid, revision)):
        raise ValueError("FINAL_WIRE_ORIGINAL_OUTPUT_MISMATCH")

    bundles = []
    consumed_summaries = {r["summary_ref"]: r["event_id"] for r in rows
                          if r["kind"] == "SUMMARY_CONSUMED" and r["model_call_id"] == call}
    for obs in projection.get("observations", ()):
        derived = obs.get("result", {}).get("derived") or {}
        if derived.get("bundle_id") and derived.get("md_sha256"):
            summary = "F0:" + derived["bundle_id"] + ":" + derived["md_sha256"]
            if summary in consumed_summaries:
                bundles.append(dict(bundle_id=derived["bundle_id"], md_sha256=derived["md_sha256"],
                    prescore_id=(derived.get("prescore_ref") or {}).get("prescore_id"),
                    consumed_ref=consumed_summaries[summary]))
    retrieval = []
    for event in rows:
        if event["kind"] != "tool_result" or event.get("revision") != revision:
            continue
        result = event["result"]
        if "candidate_manifest" in result or "retrieval_receipt" in result:
            candidates = (result.get("candidate_manifest") or {}).get("candidates") or result.get("summary_candidates", ())
            receipt = result.get("retrieval_receipt") or {}
            retrieval.append(dict(event_ref=event["event_id"], mode=result.get("mode_effective", result.get("mode")),
                method=_pick(receipt, ("algorithm", "algorithm_version", "coverage", "truncated", "candidate_count")),
                ranked=[_pick(item, ("candidate_ref", "source_ref", "message_ref", "bundle_id",
                                     "source_version", "thread_id", "rank"))
                        for item in candidates if isinstance(item, dict)],
                cost=(event.get("source_read_cost") or {}).get("actual_cost")))
    correction = projection.get("correction_context")
    correction_cost = []
    retained_memory = []
    if correction:
        admission = _one([r for r in rows if r["kind"] == "correction_admitted" and r["revision"] == revision],
                         "WIRE_CORRECTION_ADMISSION_REQUIRED")
        frozen = journal.read_artifact_json(admission["material_ref"])
        search = frozen["retrieval"]
        selected = [item["message_ref"] for item in correction["raw_evidence"]]
        if frozen["material"] != correction or search["selected_refs"] != selected:
            raise ValueError("CORRECTION_RECEIVER_AND_ARCHIVE_DIFFER")
        bundles.append(dict(kind="REGISTERED_CORRECTION_CONTEXT_V1", material_ref=admission["material_ref"],
                            projection_sha256=digest(correction), consumed_ref=consumed["event_id"]))
        retrieval.append(dict(event_ref=admission["event_id"], mode=search["representation"],
            scope=search["scope"], ranked=search["ordered_candidate_refs"], selected=selected,
            status=search["status"], continuation=search["continuation"], cost=search["actual_read_cost"]))
        correction_cost.append(dict(event_ref=admission["event_id"], read_cost=search["actual_read_cost"]))
        retained_memory = [_pick(m, ("name", "version", "requires")) for m in correction["work_memory"]]
    attempts = [r["model_call_id"] for r in rows if r["kind"] == "MODEL_ATTEMPTED"
                and r["work_revision"] == revision]
    terminals = [r["usage"] for r in rows if r["kind"] == "MODEL_TERMINAL" and r["model_call_id"] in attempts]
    resources = {"model_calls": len(attempts)}
    for key in ("input_tokens", "output_tokens", "reasoning_tokens"):
        known = [u[key] for u in terminals if u.get(key) is not None]
        resources[key] = sum(known) if len(known) == len(attempts) else None
    observed_times = [r["provider_evidence"].get("elapsed") for r in ends]
    resources["provider_elapsed_seconds"] = (sum(observed_times) if len(observed_times) == len(attempts)
                                              and all(type(t) in (float, int) for t in observed_times) else None)
    resources["tool_read_cost_cuts"] = [dict(event_ref=r["event_id"], **r["source_read_cost"]) for r in rows
        if r["kind"] == "tool_result" and r.get("revision") == revision and r.get("source_read_cost")]
    if correction_cost:
        resources["correction_source_read_costs"] = correction_cost
    return dict(work_ref={"work_id": wid, "revision": revision}, answer_ref=output["output_id"],
        answer_outbox_id=answer_outbox_id, provider_message_id=message_id, final_call_ref=call,
        task_ref=projection.get("task_obligation_ref"), wire_ref=wire["actual_ref"],
        wire_sha256=wire["serialized_body_sha256"], consumed_ref=consumed["event_id"],
        receipt_ref=terminal["ack"]["commit_ref"], profile=wire["profile_identity"],
        bundle_refs=bundles, source_refs=_wire_sources(projection), retrieval=retrieval,
        observations=[o.get("observation_ref") for o in projection.get("observations", ())],
        plan_ref=projection.get("active_plan_ref"),
        memory_refs=dict(work_memory=[_pick(r, ("work_id", "name", "version", "requires"))
                                      for r in projection.get("work_memory", ())],
            retained_correction_memory=retained_memory,
            observation_catalog=[_pick(r, ("observation_ref", "revision", "output_type", "result_sha256"))
                                 for r in projection.get("next_call_memory_catalog", ())]),
        resources=resources)


def _dimension(value=None, *, inference=False):
    if value is None:
        return {"knowledge": "UNKNOWN"}
    if inference:
        return {"knowledge": "INFERENCE", "value": value, "confidence": "LOW"}
    return {"knowledge": "FACT", "value": value}


def _rating_dimensions(feedback, episode):
    value, stage = feedback["value"], feedback["stage"]
    return dict(intent_alignment=_dimension(value if value == SCOPE_PREFERENCE else None),
        association=_dimension(value if value in ASSOCIATION else None),
        retrieval_relevance=_dimension("REVIEW_ASSOCIATION" if value == "记忆关联错误" else None, inference=True),
        coverage=_dimension(), summary_fidelity=_dimension(), answer_grounding=_dimension(),
        context_consumption=_dimension(episode["consumed_ref"]),
        task_resolution=_dimension(value if value == "没有解决我的问题" or stage == OUTCOME else None),
        efficiency=_dimension(), actual_resources=_dimension(episode["resources"]),
        correction_outcome=_dimension(value if stage == OUTCOME else None))


def _bounded_supplement(feedback):
    """DEF-05: the member's typed card/text supplement (None when only a button was clicked)."""
    text = feedback.get("supplement")
    return text.strip()[:1000] if isinstance(text, str) and text.strip() else None


def _resolve_live_work_context(controller, wid):
    """Return live AuthContext for ``wid``, or None when the work is archived/closed without a live lease."""
    work = controller.works.get(wid)
    if work is None:
        return None
    bridge = getattr(controller, "work_trace_bridge", None)
    is_closed = bool(work.get("state") == "CLOSED" or work.get("close_state") == "CLOSED"
                     or (bridge is not None and callable(getattr(bridge, "is_closed", None)) and bridge.is_closed(wid)))
    try:
        return controller._context_for(work)
    except (KeyError, PermissionError, ValueError):
        if is_closed:
            return None
        raise


def _record_closed_work_supplement(controller, journal, feedback, feedback_event_id):
    """DEF-04/C9: a delayed click on an archived/closed Work never raises ``KeyError``; the typed
    supplement is appended to the original journal as ``user_feedback_supplement_recorded`` and exported."""
    key = "feedback-supplement-archived:" + feedback_event_id
    existing = journal._event_ids.get(key)
    if existing:
        return {"event_id": existing["event_id"], "status": existing.get("status", "ARCHIVED_SUPPLEMENT_RECORDED")}
    supp = _bounded_supplement(feedback)
    row = journal.event("user_feedback_supplement_recorded", event_id=key, parent_event_id=feedback_event_id,
                        feedback_work_id=feedback["work_id"], feedback_revision=feedback["revision"],
                        feedback_stage=feedback["stage"], feedback_value=feedback["value"],
                        feedback_supplement=supp, status="ARCHIVED_SUPPLEMENT_RECORDED")
    try:
        from xcsoa_runtime.context.derived.laya_decision_port import export_postscore_feedback_to_laya_csv
        export_postscore_feedback_to_laya_csv(
            controller, feedback,
            {"work_ref": {"work_id": feedback["work_id"], "revision": feedback["revision"]}, "bundle_refs": feedback.get("bundle_refs") or (), "observations": ()},
        )
    except Exception:
        pass
    return {"event_id": row["event_id"], "status": "ARCHIVED_SUPPLEMENT_RECORDED"}


def consume_feedback(controller, feedback_event_id):
    """Called on accepted clicks/text. Re-open the original feedback and the exact answer's P3 receipt."""
    journal = controller.journal
    with controller.lock, journal._mutex:
        feedback = _feedback(journal, feedback_event_id)
        stage = feedback["stage"]
        if stage not in (RECENT, OUTCOME):
            return None
        key = "postscore-shadow:" + feedback_event_id
        existing = journal._event_ids.get(key)
        if existing:
            return {"event_id": existing["event_id"], "status": existing["status"]}
        wid, rev = feedback["work_id"], feedback["revision"]
        ctx = _resolve_live_work_context(controller, wid)
        if ctx is None:
            return _record_closed_work_supplement(controller, journal, feedback, feedback_event_id)
        if feedback["recipient"] != ctx.member_id or feedback["audience_ref"] != ctx.audience_ref:
            raise PermissionError("FEEDBACK_AUDIENCE_MISMATCH")
        episode = _episode(controller, wid, rev, feedback["answer_outbox_id"])
        if feedback["wire_ref"] != episode["wire_ref"]:
            raise ValueError("FEEDBACK_FOR_ANOTHER_WIRE")
        if stage == RECENT and not episode["bundle_refs"]:
            raise ValueError("ACTUALLY_CONSUMED_RECENT_BUNDLE_REQUIRED")
        comparison = None
        if stage == OUTCOME:
            if feedback["value"] not in OUTCOMES:
                raise ValueError("CORRECTION_RATING_REQUIRED")
            comparison = journal._event_ids.get("correction-delivered:" + digest([wid, rev]))
            if (not comparison or comparison["corrected_episode"] != episode
                    or comparison["trigger_feedback_ref"] != feedback.get("trigger_feedback_ref")):
                raise ValueError("RATING_REQUIRES_DELIVERED_CORRECTION")
        report = journal.event("postscore_shadow", event_id=key, work_id=wid, revision=rev,
            parent_event_id=feedback_event_id, schema="WORK_POSTSCORE_SHADOW_V1", status="EVALUATED",
            observed_at=feedback["utc_at"], feedback_value=feedback["value"], feedback_source=feedback["feedback_source"],
            evidence=episode, dimensions=_rating_dimensions(feedback, episode),
            comparison_ref=comparison["event_id"] if comparison else None,
            before_feedback_ref=comparison["trigger_feedback_ref"] if comparison else None,
            after_feedback_ref=feedback_event_id if comparison else None,
            outcome=feedback["value"] if comparison else None, attribution="UNKNOWN",
            feedback_supplement=_bounded_supplement(feedback))
        try:
            from xcsoa_runtime.context.derived.laya_decision_port import export_postscore_feedback_to_laya_csv
            export_postscore_feedback_to_laya_csv(controller, feedback, episode)
        except Exception:
            pass
        return {"event_id": report["event_id"], "status": report["status"]}


def register_correction(controller, correction_work_id, correction_revision, trigger_feedback_ref, decision_ref):
    """Record the user's decision on the actual target Task/Revision before its model call."""
    journal = controller.journal
    with controller.lock, journal._mutex:
        trigger = _feedback(journal, trigger_feedback_ref)
        decision = _feedback(journal, decision_ref)
        original = (trigger["work_id"], trigger["revision"])
        target = (correction_work_id, correction_revision)
        if (trigger["stage"] != RECENT or trigger["value"] not in NEGATIVE
                or (decision["work_id"], decision["revision"]) != original
                or decision["recipient"] != trigger["recipient"] or decision["audience_ref"] != trigger["audience_ref"]
                or target == original):
            raise ValueError("CORRECTION_FEEDBACK_BINDING_REQUIRED")
        if decision_ref == trigger_feedback_ref:
            if not trigger.get("explicit_recheck"):
                raise ValueError("EXPLICIT_RECHECK_REQUIRED")
        elif (decision["stage"] != "correction_choice" or decision["value"] != "重新查找并回答"
              or decision.get("trigger_feedback_ref") != trigger_feedback_ref):
            raise ValueError("CONSENT_TO_THIS_CORRECTION_REQUIRED")
        work = controller.works[correction_work_id]
        ctx = controller._context_for(work)
        controller._runtime.require_context(ctx, "READ")
        if work["revision"] != correction_revision or ctx.member_id != trigger["recipient"] or ctx.audience_ref != trigger["audience_ref"]:
            raise PermissionError("CORRECTION_CURRENT_REVISION_AND_MEMBER_REQUIRED")
        score = consume_feedback(controller, trigger_feedback_ref)
        return journal.event("correction_linked", event_id=_correction_id(*target), work_id=target[0], revision=target[1],
            parent_event_id=decision_ref, original_work_ref=dict(work_id=original[0], revision=original[1]),
            trigger_feedback_ref=trigger_feedback_ref, decision_ref=decision_ref, before_postscore=score["event_id"])


def eligible_correction(controller, work_id, revision, answer_outbox_id):
    """Second offer needs the original M11 SENT text receipt and a different, linked B episode."""
    journal = controller.journal
    with controller.lock, journal._mutex:
        linked = journal._event_ids.get(_correction_id(work_id, revision))
        if not linked:
            return None
        if controller.works[work_id]["revision"] != revision:
            raise ValueError("CORRECTION_CURRENT_REVISION_REQUIRED")
        delivery_id = "correction-delivered:" + digest([work_id, revision])
        existing = journal._event_ids.get(delivery_id)
        if existing:
            # Offer rendering and duplicate callbacks recheck the original
            # delivery without recompiling either historical projection.
            output, message_id = _sent_output(controller, work_id, revision, answer_outbox_id)
            episode = existing["corrected_episode"]
            if ((answer_outbox_id, output["output_id"], message_id)
                    != (episode["answer_outbox_id"], episode["answer_ref"], episode["provider_message_id"])):
                raise ValueError("DELIVERED_CORRECTION_IDENTITY_CHANGED")
            return existing
        after = _episode(controller, work_id, revision, answer_outbox_id)
        before = journal._event_ids[linked["before_postscore"]]["evidence"]
        def sides(key):
            return {"before": before[key], "after": after[key]}
        return journal.event("correction_answer_delivered", work_id=work_id, revision=revision,
            event_id=delivery_id, parent_event_id=linked["event_id"],
            original_work_ref=before["work_ref"], original_answer_ref=before["answer_ref"],
            trigger_feedback_ref=linked["trigger_feedback_ref"], correction_decision_ref=linked["decision_ref"],
            correction_work_ref=after["work_ref"], corrected_answer_ref=after["answer_ref"],
            original_bundle_ref=before["bundle_refs"], corrected_bundle_ref=after["bundle_refs"],
            retrieval_delta=sides("retrieval"), context_delta={k:sides(k) for k in ("source_refs", "observations", "wire_sha256")},
            plan_delta=sides("plan_ref"), memory_delta=sides("memory_refs"), resource_delta=sides("resources"),
            model_profiles=sides("profile"), corrected_episode=after, before_feedback=linked["trigger_feedback_ref"],
            after_feedback=None, outcome="DELIVERED_AWAITING_RATING", attribution="UNKNOWN")


def dispatch_delivered_correction(ingress, binding, work_id, answer_outbox_id):
    controller = binding.runtime.controller
    revision = controller.works[work_id]["revision"]
    if _correction_id(work_id, revision) not in controller.journal._event_ids:
        return None
    comparison = eligible_correction(controller, work_id, revision, answer_outbox_id)
    return ingress.offer_registered_feedback(binding, work_id, OUTCOME, answer_outbox_id=answer_outbox_id,
                                          trigger_feedback_ref=comparison["trigger_feedback_ref"])
