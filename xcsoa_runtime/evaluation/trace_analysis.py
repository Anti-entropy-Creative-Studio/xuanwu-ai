"""Read-only derivations from one authorized Owner cut. Never loads message bodies.

Pass semantic (expanded) Journal events and the corresponding L1/Continuity/F0
rows for the same namespace. A Work is a destination, never evidence that all
its calls consumed a given source. Edges carry the exact establishing witness.
"""
from collections import defaultdict, deque
from xcsoa_runtime.context.derived.util import digest_value
import json
import math


def _pick(obj, *fields):
    return {k: obj[k] for k in fields if k in obj and obj[k] is not None}


def _as_id(value):
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return value


def _ref(kind, value):
    return (kind, _as_id(value))


def _reference(node):
    return {"type": node[0], "ref": node[1]}


def read_deliveries(db, events, viewer_id):
    """Resolve CAPTURE_REPLY for visible Work/output pairs on an Owner read-only connection."""
    works, outputs = {}, {}
    for row in events:
        if row["kind"] == "WORK_CREATED" and row.get("member_id") == viewer_id:
            works[row["work_id"]] = row
        elif row["kind"] == "output_link_committed":
            pending = row["pending_link"]
            identity = pending["identity"]
            if identity.get("channel") == "ASSISTANT_FINAL" and identity.get("work_id") == row.get("work_id"):
                outputs[pending["output_id"]] = identity
    if not outputs:
        return []
    found = []
    sql = """SELECT o.outbox_id, o.version, o.state, o.attempt, o.updated_at, o.provider_message_id,
                    a.state, json_extract(a.intent_json,'$.object_id'),
                    json_extract(a.intent_json,'$.object_version'),json_extract(a.intent_json,'$.payload_ref'),
                    json_extract(a.intent_json,'$.recipient_binding_id'),json_extract(a.intent_json,'$.audience_ref')
             FROM outbox_records o JOIN action_runs a ON o.action_run_id=a.action_run_id
               AND o.namespace=a.namespace AND o.idempotency_key=a.idempotency_key
             WHERE a.subject_id=? AND json_extract(a.intent_json,'$.operation')='CAPTURE_REPLY'"""
    for oid, version, state, attempt, tick, pid, action, obj, rev, payload, binding, audience in db.execute(sql, (viewer_id,)):
        if not isinstance(payload,str) or not payload.startswith("output:"):
            continue
        answer = payload[7:]
        identity = outputs.get(answer)
        if not identity:
            continue
        wid = identity["work_id"]
        work = works.get(wid)
        if (not work or (obj, rev, binding, audience) !=
                ("work_reply_" + wid, identity.get("work_revision"), work.get("binding_ref"), work.get("chat_ref"))):
            continue
        found.append(dict(outbox_id=oid, version=version, state=state, action_state=action,
                          attempt=attempt, updated_at_ms=tick, provider_message_id=pid,
                          answer_ref=answer, work_id=wid, work_revision=rev))
    return found


def task_card_kind(object_id):
    for prefix, name in (('task_proposal_confirm_', 'proposal_confirmation'), ('task_assignment_', 'assignment'),
                         ('task_ack_receipt_', 'member_ack_receipt'), ('task_review_', 'review'),
                         ('task_calendar_receipt_', 'calendar_receipt'), ('task_followup_', 'followup')):
        if object_id.startswith(prefix):
            return name
    return 'task_notice'


class TraceIndex:
    stages = ("message", "packet", "prescore", "bundle", "summary", "work", "context",
              "call", "retrieval", "map", "call_memory", "work_memory", "outbox",
              "answer", "feedback", "comparison", "postscore")

    def __init__(self, events, *, messages=(), packets=(), prescores=(), deliveries=()):
        self.nodes = {}
        self.down = defaultdict(list)
        self.up = defaultdict(list)
        self.silent = set()
        for row in messages:
            mid = row.get("message_ref") or row.get("message_id")
            if mid:
                self.nodes[_ref("message", mid)] = _pick(row, "author_id", "author_ref",
                    "member_id", "sender", "chat_id", "thread_id", "event_time_ms", "message_revision", "status")
                if row.get("disposition") == "ARCHIVED_ONLY" or row.get("workspace_admission") == "CAPTURE_ONLY":
                    self.silent.add(mid)
        for row in packets:
            mid = row.get("message_id") or row.get("message_ref")
            batch = row.get("seal_batch_ref") or row.get("batch_ref")
            self.edge("message", mid, "packet", batch, batch, "packet_member")
            if batch and mid:
                self.nodes[_ref("packet", batch)].setdefault("members", []).append(dict(
                    message_ref=mid, **_pick(row, "segment_sequence", "segment_number", "admitted_at_ms")))
        for row in prescores:
            bundle = row.get("bundle_id")
            table = row.get("table") or {}
            # W4 PreScore commits have no separate row id. Version the exact
            # Owner commit so a later generation cannot overwrite an older one.
            pre = row.get("prescore_id") or digest_value(row)
            self.edge("prescore", pre, "bundle", bundle, pre, "assesses_sources")
            if not bundle:
                continue
            summary = row.get("summary") or {}
            if summary.get("summary_ref") and summary.get("summary_revision"):
                version = [summary["summary_ref"],summary["summary_revision"]]
                self.edge("bundle",bundle,"summary",version,pre,"F0_projection")
                self.nodes[_ref("summary",version)].update(_pick(summary,"cache_status","extractor_version","valid_until_ms"))
            for item in row.get("source_refs", ()):
                self.source(item)
                self.edge("message", item.get("message_ref"), "prescore", pre, pre, "scored_source")
            self.nodes[_ref("prescore", pre)].update(_pick(row, "generation", "schema"),
                                                       **_pick(table, "status"))
        for row in events:
            self.event(row)
        for row in deliveries:
            oid = row["outbox_id"]
            proof = f"{oid}@{row['version']}"
            self.edge("answer", row.get("answer_ref"), "outbox", oid, proof, "outbox_capture")
            self.nodes[_ref("outbox", oid)].update(_pick(row, "state", "action_state", "attempt",
                                                         "updated_at_ms", "version"))
            if row["state"] == "SENT" and row["action_state"] == "SUCCEEDED":
                self.edge("outbox", oid, "platform_delivery", row.get("provider_message_id"),
                          proof, "delivered_message")

    def source(self, anchor):
        mid = anchor.get("message_ref")
        if not mid:
            return
        evidence = anchor.get("source_evidence") or {}
        attrs = self.nodes.setdefault(_ref("message", mid), {})
        author = (evidence.get("provenance") or {}).get("author_id") or anchor.get("author_id")
        if author:
            attrs["author_id"] = author
        # Keep every historical revision separate on the versioned source node.
        cut = _pick(anchor, "source_ref", "message_ref", "message_revision",
                    "source_version", "content_sha256")
        return cut

    def edge(self, left_type, left, right_type, right, witness, relation):
        if not left or not right or not witness:
            return
        src, dst = _ref(left_type, left), _ref(right_type, right)
        edge = (src, dst, witness, relation)
        self.nodes.setdefault(src, {})
        self.nodes.setdefault(dst, {})
        if edge not in self.down[src]:
            self.down[src].append(edge)
            self.up[dst].append(edge)

    def event(self, r):
        kind, wid, eid = r["kind"], r.get("work_id"), r.get("event_id")
        mid, call = r.get("message_ref"), r.get("model_call_id")
        context = [wid, r["context_id"], r.get("context_revision")] if r.get("context_id") else None
        def link(a, x, b, y, why):
            self.edge(a, x, b, y, eid, why)
        if kind in ("WORK_CREATED", "input", "SUPPLEMENT_RECEIVED", "WORK_REVISION_ADVANCED"):
            link("message", mid, "work", wid, "work_input")
        elif kind == "CONTEXT_COMPILED":
            for anchor in r.get("source_anchors", ()):
                cut = self.source(anchor)
                if cut:
                    link("message", cut["message_ref"], "source_version", cut, "source_version")
                    link("source_version", cut, "prepared_context", context, "logical_compile")
        elif kind == "CONTEXT_CONSUMED":
            link("context", context, "call", call, "provider_consumed")
            link("call", call, "work", wid, "call_owner")
        elif kind == "model_end":
            wire = (r.get("provider_evidence") or {}).get("final_wire") or {}
            corr = wire.get("correlation") or {}
            call = corr.get("model_call_id")
            actual = wire.get("actual_ref")
            for anchor in wire.get("source_readset", ()):
                cut = self.source(anchor)
                if cut:
                    link("message", cut["message_ref"], "source_version", cut, "source_version")
                    link("source_version", cut, "context", actual, "final_wire_readset")
            link("context", actual, "call", call, "returned_wire")
            link("call", call, "work", wid, "call_owner")
            mem = r.get("actual_memory_refs") or {}
            if call and mem.get("call_id") == call and mem.get("wire_ref") == actual:
                self.nodes[_ref("call", call)]["wire_presence"] = {
                    "map": bool(mem.get("plan_ref")), "work_memory": bool(mem.get("work_memory")),
                    "call_memory": bool(mem.get("call_memory"))}
                link("call", call, "map", mem.get("plan_ref"), "wire_plan")
                for edition in mem.get("work_memory", ()):
                    link("call", call, "work_memory", edition, "wire_memory")
                for prior in mem.get("call_memory", ()):
                    link("call", call, "call_memory", prior, "wire_meter_reference")
        elif kind == "SUMMARY_CONSUMED":
            summary = [r["summary_ref"], r["summary_revision"]]
            ref = r["summary_ref"].split(":")
            if len(ref) == 3 and ref[0] == "F0":
                link("bundle", ref[1], "summary", summary, "summary_version")
            link("summary", summary, "context", context, "summary_consumed")
            link("context", context, "call", call, "summary_consumed")
            link("call", call, "work", wid, "call_owner")
        elif kind == "output_link_committed":
            out = r.get("pending_link") or {}
            link("call", (out.get("identity") or {}).get("call_ref"),
                 "answer", out.get("output_id"), "captured_output")
        elif kind == "registered_processing_status":
            link("message", r.get("source_ref"), "processing_status", eid, "status_of_input")
            link("processing_status", eid, "work", wid, "status_owner")
            link("processing_status", eid, "outbox", r.get("outbox_id"), "status_delivery")
            self.nodes.setdefault(_ref("processing_status", eid), {}).update(
                _pick(r, "stage", "status", "revision", "provider_message_id"))
        elif kind in ('registered_task_card_delivery','task_calendar_receipt','registered_task_wake',
                      'registered_task_wake_decision','scheduled_weekly_delivery','registered_task_fact',
                      'weekly_report_version','l5a_member_trajectory'):
            from .lake_rows import TASK_EFFECTS, task_effect
            fields = task_effect(r) if kind in TASK_EFFECTS else _pick(r, 'task_ref','task_revision','task_state',
                                                                      'parent_event_id','version','category')
            node = fields.get('card_type') or kind
            link('work', wid, node, eid, 'business_event')
            link('message', r.get('source_ref'), node, eid, 'business_source')
            link('task', r.get('task_ref'), node, eid, 'task_history')
            link(node, eid, 'outbox', fields.get('outbox_id'), 'effect_delivery')
            self.nodes.setdefault(_ref(node, eid), {}).update(fields)
        elif kind == "feedback":
            link("outbox", r.get("answer_outbox_id"), "feedback", eid, "rated_delivery")
            link("context", r.get("wire_ref"), "feedback", eid, "rated_wire")
            for item in r.get("bundle_refs", ()):
                if item.get("prescore_ref") and item.get("bundle_id"):
                    link("prescore", item["prescore_ref"].get("prescore_id"),
                         "bundle", item["bundle_id"], "rated_bundle_version")
            link("feedback", r.get("trigger_feedback_ref"), "feedback", eid, "followup")
        elif kind == "correction_answer_delivered":
            episode = r.get("corrected_episode") or {}
            self.episode(episode, eid)
            for field in ("original_answer_ref", "corrected_answer_ref"):
                link("answer", r.get(field), "comparison", eid, field)
            link("feedback", r.get("before_feedback"), "comparison", eid, "correction_trigger")
        elif kind == "postscore_shadow":
            episode = r.get("evidence") or {}
            self.episode(episode, eid)
            for field in ("before_feedback_ref", "after_feedback_ref"):
                link("feedback", r.get(field), "postscore", eid, field)
            link("comparison", r.get("comparison_ref"), "postscore", eid, "rated_comparison")
            link("answer", episode.get("answer_ref"), "postscore", eid, "score_subject")
        elif kind == "RETRIEVAL":
            link("retrieval", r.get("retrieval_id"), "work", wid, "retrieval_owner")
            # This is a candidate observation, not proof of model consumption.
            link("retrieval", r.get("retrieval_id"), "observation",
                 [wid, r.get("retrieval_receipt_ref")], "retrieval_receipt")
        elif kind in ("TOOL_ATTEMPTED", "RAW_READ"):
            link("call", call, "tool" if kind == "TOOL_ATTEMPTED" else "raw_read",
                 r.get("tool_call_id") or r.get("raw_read_call_id"), kind)
        elif kind == "registered_feedback_offered":
            link("outbox", r.get("answer_outbox_id"), "platform_delivery",
                 r.get("answer_message_id"), "delivered_message")

    def episode(self, ep, witness):
        call, answer, ctx = ep.get("final_call_ref"), ep.get("answer_ref"), ep.get("wire_ref")
        def link(a, x, b, y, why):
            self.edge(a, x, b, y, witness, why)
        for anchor in ep.get("source_refs", ()):
            cut = self.source(anchor)
            if cut:
                link("message", cut["message_ref"], "source_version", cut, "source_version")
                link("source_version", cut, "context", ctx, "episode_wire_source")
        consumed_bundles = {b["bundle_id"] for b in ep.get("bundle_refs", ())
                            if b.get("bundle_id") and b.get("consumed_ref")}
        for item in ep.get("retrieval", ()):
            rid = item.get("event_ref")
            link("retrieval", rid, "answer", answer, "episode_retrieval")
            for selected in item.get("selected", ()):
                link("message", selected, "retrieval", rid, "actually_selected")
            for candidate in item.get("ranked", ()):
                if isinstance(candidate, dict) and candidate.get("bundle_id") in consumed_bundles:
                    link("bundle", candidate["bundle_id"], "retrieval", rid, "ranked_and_consumed_bundle")
        link("context", ctx, "call", call, "episode_consumption")
        link("call", call, "answer", answer, "final_call")
        link("answer", answer, "outbox", ep.get("answer_outbox_id"), "delivered_answer")
        link("call", call, "map", ep.get("plan_ref"), "episode_plan")
        mem = ep.get("memory_refs") or {}
        for item in mem.get("work_memory", ()):
            link("call", call, "work_memory", _pick(item, "work_id", "name", "version"), "episode_memory")

    def query(self, kind, ref, *, reverse=False):
        origin = _ref(kind, ref)
        queue = deque([origin] if origin in self.nodes else [])
        found = set(queue)
        edges = []
        adjacent = self.up if reverse else self.down
        while queue:
            here = queue.popleft()
            for source, target, witness, relation in adjacent.get(here, ()):
                other = source if reverse else target
                edges.append(dict(source=_reference(source), target=_reference(target),
                                  witness=witness, relation=relation))
                if other not in found:
                    found.add(other)
                    queue.append(other)
        if reverse:
            # Work ownership is not a causal predecessor. Include it as an
            # attributed leaf; never walk sideways into sibling calls.
            for n in tuple(found):
                for src, dst, witness, relation in self.down.get(n, ()):
                    if dst[0] in ("work", "map", "call_memory", "work_memory"):
                        found.add(dst)
                        edges.append(dict(source=_reference(src), target=_reference(dst),
                                          witness=witness, relation=relation))
        observed = {n[0] for n in found}
        stages = {s: "OBSERVED" if s in observed else "UNKNOWN" for s in self.stages}
        calls = [self.nodes[n].get("wire_presence", {}) for n in found if n[0] == "call"]
        for stage in ("map", "work_memory", "call_memory"):
            if calls and stage not in observed and all(c.get(stage) is False for c in calls):
                stages[stage] = "NOT_RUN"
        if kind == "message" and ref in self.silent and "work" not in observed:
            stages["work"] = "NOT_RUN"
        return dict(direction="reverse" if reverse else "forward", origin=_reference(origin),
                    nodes=[dict(**_reference(n), **self.nodes[n]) for n in sorted(found)],
                    edges=edges, stages=stages)

    def forward(self, message_ref):
        return self.query("message", message_ref)

    def reverse(self, feedback_ref):
        return self.query("feedback", feedback_ref, reverse=True)


def component_metrics(events):
    """Lightweight Owner counts; unavailable fields stay explicitly unknown."""
    metrics = []
    starts = {}
    pairs = {"CONTEXT_COMPILE_ATTEMPTED": ("ContextCompiler", "context_id"),
             "CONTEXT_COMPILED": ("ContextCompiler", "context_id"),
             "MODEL_BACKEND_STARTED": ("ModelProvider", "model_call_id"),
             "MODEL_BACKEND_COMPLETED": ("ModelProvider", "model_call_id"),
             "TOOL_DISPATCHED": ("ToolExecutor", "tool_call_id"),
             "TOOL_RESULT": ("ToolExecutor", "tool_call_id")}
    for r in events:
        kind = r["kind"]
        key = dict(work_id=r.get("work_id"), event_id=r.get("event_id"),
                   observed_at=r.get("utc_at"), kind=kind)
        if kind in pairs:
            name, id_key = pairs[kind]
            logical = (r.get("work_id"), name, r.get(id_key), r.get("context_revision"))
            if r.get(id_key) and kind in ("CONTEXT_COMPILE_ATTEMPTED","MODEL_BACKEND_STARTED","TOOL_DISPATCHED"):
                starts[logical] = r
            elif logical in starts:
                first = starts.pop(logical)
                lo, hi = first.get("monotonic_ns"), r.get("monotonic_ns")
                if (first.get("clock_epoch") and first["clock_epoch"] == r.get("clock_epoch")
                        and isinstance(lo, int) and isinstance(hi, int) and hi >= lo):
                    metrics.append(dict(key, component=name + ".journal_ack_interval",
                        component_version=r.get("trace_schema") or "UNKNOWN",
                        collection_mode="OWNER_ACK_INTERVAL", operation_ref=r.get(id_key),
                        span_id=first["event_id"] + "/" + r["event_id"],
                        started_at=first.get("utc_at"), ended_at=r.get("utc_at"),
                        start_ns=lo, end_ns=hi, duration_ns=hi-lo,
                        self_ns=None, clock_epoch=r["clock_epoch"], parent_span_id=None))
        batch = r.get("component_measurements") or {}
        for span in batch.get("spans", ()):
            metrics.append(dict(key, **span, collection_mode=batch["collection_mode"],
                model_call_id=(r.get("provider_evidence") or {}).get("attempt_evidence_ref"),
                dropped_spans=batch["dropped_spans"], sql_scope=batch["sql_scope"]))
        if kind == "model_end":
            ev = r.get("provider_evidence") or {}
            cache = ev.get("cache_observation") or {}
            elapsed = ev.get("elapsed")
            duration = (round(elapsed * 1e9) if type(elapsed) in (float,int) and
                        math.isfinite(elapsed) and elapsed >= 0 else None)
            metrics.append(dict(key, component="ModelProvider.receipt", duration_ns=duration,
                self_ns=None, collection_mode="PROVIDER_OWNER_RECEIPT",
                model_call_id=ev.get("attempt_evidence_ref"), provider_elapsed_seconds=ev.get("elapsed"),
                profile_version=ev.get("profile_fingerprint") or "UNKNOWN",
                backend_version=ev.get("installed_backend_version") or "UNKNOWN",
                **{k: cache[k] if cache.get(k) is not None else "UNKNOWN" for k in
                   ("cache_hit", "cached_tokens", "prefill_seconds", "ttft_seconds")}))
        elif kind == "MODEL_TERMINAL":
            usage = r.get("usage") or {}
            metrics.append(dict(key, component="ModelProvider", model_call_id=r.get("model_call_id"),
                status=r.get("status", "UNKNOWN"), algorithm_version=r.get("observed_instance_ref") or "UNKNOWN",
                hidden_reasoning="UNKNOWN", **{k: usage[k] if usage.get(k) is not None else "UNKNOWN"
                    for k in ("input_tokens", "output_tokens", "reasoning_tokens")}))
        elif kind == "tool_result":
            cost = (r.get("source_read_cost") or {}).get("actual_cost") or {}
            metrics.append(dict(key, component="ToolExecutor", tool_call_id=r.get("call_id"),
                cache_status=(r.get("result") or {}).get("cache_status", "UNKNOWN"),
                **_pick(cost, "connections", "sql_rows", "vm_steps", "elapsed_ms", "body_bytes")))
        elif kind in ("failure", "MODEL_CANCEL_REQUESTED", "RETRIEVAL"):
            metrics.append(dict(key, component={"failure": "ExecutionLoop", "MODEL_CANCEL_REQUESTED":
                "ModelProvider", "RETRIEVAL": "Retrieval"}[kind], status=kind,
                repair_granted=(r.get("protocol_repair") or {}).get("granted", "UNKNOWN"),
                **_pick(r, "algorithm", "algorithm_version", "candidate_count", "model_call_id")))
        elif kind == "next_call_accepted":
            request = r.get("request") or {}
            if request.get("purpose") == "PROTOCOL_REPAIR" or (request.get("origin") or {}).get("kind") == "HOST_PROTOCOL_REPAIR":
                metrics.append(dict(key, component="ExecutionLoop", status="RETRY_ACCEPTED"))
    return metrics
