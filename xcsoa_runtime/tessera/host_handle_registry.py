"""Deterministic short-handle projection and CAS hydration for Triage Desk protocol.

Maps human/LLM-friendly handles (SUM1, MSG1, OUT1, ATT1, ASSET1, E1, WM:name)
to full M03/Journal/CAS anchors (with 64-char SHA-256s) inside the Host.
"""
from __future__ import annotations

import copy
from typing import Any
from xcsoa_runtime.workspace.storage import digest

HANDLE_PREFIXES = ("SUM", "MSG", "OUT", "ATT", "IMG", "ASSET", "WRK", "CTX", "HL", "SKL", "LTM", "CBR", "MCP", "FLT", "E", "WM:")


class TriageHandleError(ValueError):
    """Raised before handler execution (handler_called=False) when a short handle is unknown or mismatched."""

    def __init__(self, code: str, *, tool_name: str = "", detail: str = ""):
        super().__init__(code)
        self.code = code
        self.tool_name = tool_name
        self.detail = detail or code
        self.handler_called = False


def _handle_prefix_of(handle: str) -> str | None:
    if not isinstance(handle, str) or not handle:
        return None
    if handle.startswith("WM:"):
        return "WM:"
    if handle.startswith("CBR_") and len(handle) > 4:
        return "CBR"
    for prefix in ("ASSET", "SUM", "MSG", "OUT", "ATT", "IMG", "WRK", "CTX", "HL", "SKL", "LTM", "CBR", "MCP", "FLT", "E"):
        if handle.startswith(prefix) and handle[len(prefix) :].isdigit():
            return prefix
    return None


class HostHandleRegistry:
    """Per-Work deterministic short-handle table owned strictly by the Host."""

    def __init__(
        self,
        *,
        work_id: str,
        work_revision: int,
        accepted_next_call_ref: dict[str, Any] | None = None,
        task_obligation_ref: dict[str, Any] | None = None,
        mandatory_obligations: list[str] | None = None,
        active_plan: dict[str, Any] | None = None,
        plan_node_states: dict[str, str] | None = None,
        ready_plan_nodes: list[str] | None = None,
        remaining_model_calls: int | None = None,
    ):
        self.work_id = work_id
        self.work_revision = work_revision
        self.accepted_next_call_ref = copy.deepcopy(accepted_next_call_ref)
        self.task_obligation_ref = copy.deepcopy(task_obligation_ref) if isinstance(task_obligation_ref, dict) else None
        self.mandatory_obligations = list(mandatory_obligations) if isinstance(mandatory_obligations, (list, tuple)) else []
        self.active_plan = copy.deepcopy(active_plan) if isinstance(active_plan, dict) else None
        self.plan_node_states = dict(plan_node_states) if isinstance(plan_node_states, dict) else {}
        self.ready_plan_nodes = [str(n) for n in (ready_plan_nodes or ()) if str(n).strip()]
        self.remaining_model_calls = int(remaining_model_calls) if isinstance(remaining_model_calls, int) else None
        self._by_handle: dict[str, dict[str, Any]] = {}
        self._reverse_key: dict[tuple[str, str], str] = {}
        self._counters: dict[str, int] = {p: 0 for p in ("SUM", "MSG", "OUT", "ATT", "ASSET", "WRK", "CTX", "HL", "SKL", "LTM", "CBR", "MCP", "FLT", "E")}
        self._revealed_ltm_facets: set[str] = set()
        self._auto_unlocked_drawers: list[str] = []

    def _mint(self, prefix: str, unique_id: str, payload: dict[str, Any]) -> str:
        key = (prefix, unique_id)
        if key in self._reverse_key:
            handle = self._reverse_key[key]
            existing = self._by_handle.get(handle)
            merged = dict(existing) if isinstance(existing, dict) else {}
            for k, v in copy.deepcopy(payload).items():
                if v not in (None, "") or k not in merged:
                    merged[k] = v
            self._by_handle[handle] = merged
            return handle
        self._counters[prefix] += 1
        handle = f"{prefix}{self._counters[prefix]}"
        self._reverse_key[key] = handle
        self._by_handle[handle] = copy.deepcopy(payload)
        return handle

    def register_observation(self, observation_ref: str, result_obj: Any, *, summary_line: str = "") -> str:
        sha = (
            result_obj
            if isinstance(result_obj, str)
            and len(result_obj) == 64
            and all(c in "0123456789abcdef" for c in result_obj)
            else digest(result_obj)
        )
        is_doc_mount = bool(
            isinstance(result_obj, dict)
            and result_obj.get("status") == "FOUND"
            and isinstance(result_obj.get("documents"), list)
            and result_obj.get("documents")
        )
        return self._mint(
            "E",
            observation_ref,
            {
                "kind": "OBSERVATION",
                "observation_ref": observation_ref,
                "result_sha256": sha,
                "summary_line": summary_line[:160],
                "is_document_mount": is_doc_mount,
            },
        )

    def register_summary(
        self,
        bundle_id: str,
        *,
        md_sha256: str,
        message_refs: list[str],
        assistant_output_ids: list[str] | None = None,
        related_bundle_ids: list[str] | None = None,
    ) -> str:
        return self._mint(
            "SUM",
            bundle_id,
            {
                "kind": "F0_SUMMARY",
                "bundle_id": bundle_id,
                "md_sha256": md_sha256,
                "message_refs": list(message_refs),
                "assistant_output_ids": list(assistant_output_ids or ()),
                "related_bundle_ids": list(related_bundle_ids or ()),
            },
        )

    def register_message(
        self,
        message_ref: str,
        *,
        source_ref: str = "chat-current",
        message_revision: int = 1,
        content_sha256: str,
    ) -> str:
        return self._mint(
            "MSG",
            f"{source_ref}:{message_ref}:{message_revision}",
            {
                "kind": "RAW_MESSAGE",
                "source_ref": source_ref,
                "message_ref": message_ref,
                "message_revision": message_revision,
                "content_sha256": content_sha256,
            },
        )

    def register_output(self, output_id: str, *, work_id: str, body_sha256: str = "") -> str:
        return self._mint(
            "OUT",
            output_id,
            {
                "kind": "MODEL_OUTPUT",
                "work_id": work_id,
                "output_id": output_id,
                "body_sha256": body_sha256,
            },
        )

    def register_attachment(
        self,
        occurrence_ref: str,
        *,
        filename: str,
        message_ref: str,
        sha256: str | None = None,
        candidate_id: str | None = None,
        observation_ref: str | None = None,
        ordinal: int = 0,
        media_kind: str = "file",
    ) -> str:
        return self._mint(
            "ATT",
            occurrence_ref,
            {
                "kind": "ATTACHMENT_OCCURRENCE",
                "occurrence_ref": occurrence_ref,
                "filename": filename,
                "message_ref": message_ref,
                "sha256": sha256,
                "candidate_id": candidate_id,
                "observation_ref": observation_ref,
                "ordinal": ordinal,
                "media_kind": media_kind,
            },
        )

    def register_asset(
        self,
        asset_id: str,
        *,
        version: int,
        sha256: str,
        title: str = "",
        candidate_id: str | None = None,
        observation_ref: str | None = None,
    ) -> str:
        return self._mint(
            "ASSET",
            f"{asset_id}@{version}",
            {
                "kind": "SHARED_STUDIO_ASSET",
                "asset_id": asset_id,
                "version": version,
                "sha256": sha256,
                "title": title,
                "candidate_id": candidate_id,
                "observation_ref": observation_ref,
            },
        )

    def register_work(
        self,
        work_id: str,
        *,
        owner_member_id: str = "",
        author_name: str = "",
        thread_ref: str | None = None,
        topic_ref: str | None = None,
        state: str = "",
        revision: int = 1,
        memory_names: list[str] | None = None,
        output_ids: list[str] | None = None,
        same_scope: bool = False,
        observation_ref: str | None = None,
    ) -> str:
        return self._mint(
            "WRK",
            work_id,
            {
                "kind": "RELATED_WORK",
                "work_id": work_id,
                "owner_member_id": owner_member_id,
                "author_name": author_name,
                "thread_ref": thread_ref,
                "topic_ref": topic_ref,
                "state": state,
                "revision": int(revision or 1),
                "memory_names": list(memory_names or ()),
                "output_ids": list(output_ids or ()),
                "same_scope": bool(same_scope),
                "observation_ref": observation_ref,
            },
        )

    def register_context_epoch(
        self,
        context_id: str,
        *,
        status: str = "FOLDED",
        work_ids: list[str] | None = None,
        pinned_source_refs: list[dict[str, Any]] | None = None,
        summary_brief: str = "",
        turn_count: int = 1,
        parent_context_id: str | None = None,
    ) -> str:
        cid = str(context_id or "").strip()
        payload = {
            "kind": "CONTEXT_EPOCH",
            "context_id": cid,
            "status": str(status or "FOLDED"),
            "work_ids": [str(w) for w in (work_ids or ()) if w],
            "pinned_source_refs": copy.deepcopy(list(pinned_source_refs or ())),
            "summary_brief": str(summary_brief or "")[:240],
            "turn_count": int(turn_count or 1),
            "parent_context_id": parent_context_id,
        }
        if cid.startswith("CTX") and cid[3:].isdigit():
            num = int(cid[3:])
            self._counters["CTX"] = max(self._counters["CTX"], num)
            self._reverse_key[("CTX", cid)] = cid
            self._by_handle[cid] = payload
            return cid
        return self._mint("CTX", cid or "ctx_epoch", payload)

    def register_highlight(
        self,
        handle_or_id: str,
        *,
        highlight_id: str = "",
        summary: str = "",
        verbatim_user_quote: str = "",
        quoted_parent_text: str = "",
        message_ref: str = "",
        work_id: str = "",
        salience_tier: str = "NORMAL",
        category: str = "GENERAL",
        date_key: str = "",
    ) -> str:
        raw_h = str(handle_or_id or "").strip()
        payload = {
            "kind": "EPISODIC_HIGHLIGHT",
            "highlight_id": str(highlight_id or raw_h),
            "summary": str(summary or "")[:240],
            "verbatim_user_quote": str(verbatim_user_quote or "")[:280],
            "quoted_parent_text": str(quoted_parent_text or "")[:220],
            "message_ref": str(message_ref or ""),
            "work_id": str(work_id or ""),
            "salience_tier": str(salience_tier or "NORMAL"),
            "category": str(category or "GENERAL"),
            "date_key": str(date_key or ""),
        }
        if raw_h.startswith("HL") and raw_h[2:].isdigit():
            num = int(raw_h[2:])
            self._counters["HL"] = max(self._counters["HL"], num)
            self._reverse_key[("HL", raw_h)] = raw_h
            self._by_handle[raw_h] = payload
            return raw_h
        return self._mint("HL", str(highlight_id or raw_h or "hl"), payload)

    def register_work_memory(self, name: str, *, version: int) -> str:
        handle = f"WM:{name}"
        self._by_handle[handle] = {
            "kind": "WORK_MEMORY",
            "work_id": self.work_id,
            "name": name,
            "version": version,
        }
        return handle

    def register_skill(self, handle_or_slug: str, *, slug: str, domain: str, path: str = "", sha256: str = "") -> str:
        payload = {"kind": "L4_SKILL_CATALOG", "slug": slug, "domain": domain, "path": path, "sha256": sha256}
        raw_h = str(handle_or_slug or "").strip()
        if raw_h.startswith("SKL") and raw_h[3:].isdigit():
            self._counters["SKL"] = max(self._counters["SKL"], int(raw_h[3:]))
            self._reverse_key[("SKL", slug)] = raw_h
            self._by_handle[raw_h] = payload
            return raw_h
        return self._mint("SKL", slug, payload)

    def register_ltm_facet(self, facet_name: str, *, internal_member_id: str, score: float = 0.0) -> str:
        self._revealed_ltm_facets.add(str(facet_name))
        return self._mint(
            "LTM",
            f"{internal_member_id}:{facet_name}",
            {
                "kind": "LONG_TERM_MEMORY_FACET",
                "facet": str(facet_name),
                "internal_member_id": str(internal_member_id),
                "score": float(score),
            },
        )

    def register_ltm_archive(
        self,
        archive_id: str,
        *,
        internal_member_id: str,
        facet: str,
        bullet_preview: str = "",
        score: float = 0.0,
    ) -> str:
        return self._mint(
            "LTM",
            f"{internal_member_id}:archive:{archive_id}",
            {
                "kind": "LONG_TERM_MEMORY_ARCHIVE",
                "archive_id": str(archive_id),
                "facet": str(facet),
                "internal_member_id": str(internal_member_id),
                "bullet_preview": str(bullet_preview or "")[:160],
                "score": float(score),
            },
        )

    def register_continuity_bridge_link(
        self,
        continuity_ref: str,
        *,
        bundle_id: str = "",
        context_epoch_id: str = "",
        work_ids: list[str] | tuple[str, ...] = (),
        attachment_refs: list[str] | tuple[str, ...] = (),
        l3_task_ids: list[str] | tuple[str, ...] = (),
        topic_title: str = "",
    ) -> str:
        """Index F0 `CBR_*` cross-layer topology links on HostHandleRegistry as first-class `CBR` handles."""
        cref = str(continuity_ref or "").strip()
        if not cref:
            return ""
        if not hasattr(self, "_continuity_bridges"):
            self._continuity_bridges: dict[str, dict[str, Any]] = {}
        payload = {
            "kind": "CONTINUITY_BRIDGE",
            "continuity_ref": cref,
            "bundle_id": str(bundle_id or ""),
            "context_epoch_id": str(context_epoch_id or ""),
            "work_ids": [str(w) for w in work_ids if w],
            "attachment_refs": [str(a) for a in attachment_refs if a],
            "l3_task_ids": [str(t) for t in l3_task_ids if t],
            "topic_title": str(topic_title or "")[:120],
        }
        self._continuity_bridges[cref] = copy.deepcopy(payload)
        self._mint("CBR", cref, payload)
        self._by_handle[cref] = copy.deepcopy(payload)
        return cref

    def register_mcp_evidence(
        self,
        unique_id: str,
        *,
        plugin_id: str = "",
        tool_name: str = "",
        total_chunks: int = 1,
        spill_artifact_ref: str = "",
        summary_line: str = "",
    ) -> str:
        """Mint a deterministic `MCP*` short handle for spilled external MCP evidence."""
        return self._mint(
            "MCP",
            str(unique_id),
            {
                "kind": "EXTERNAL_MCP_EVIDENCE",
                "taint_label": "EXTERNAL_MCP",
                "plugin_id": str(plugin_id or ""),
                "tool_name": str(tool_name or ""),
                "total_chunks": max(1, int(total_chunks or 1)),
                "spill_artifact_ref": str(spill_artifact_ref or ""),
                "summary_line": str(summary_line or "")[:160],
            },
        )

    def register_fault_receipt(
        self,
        unique_id: str,
        *,
        fault_code: str = "",
        plugin_id: str = "",
        tool_name: str = "",
        message_id: str = "",
        artifact_ref: str = "",
        summary_line: str = "",
    ) -> str:
        """Mint a deterministic `FLT*` short handle for a pre-kill/finalized `FaultReceiptV1`."""
        return self._mint(
            "FLT",
            str(unique_id),
            {
                "kind": "FAULT_RECEIPT",
                "fault_code": str(fault_code or ""),
                "plugin_id": str(plugin_id or ""),
                "tool_name": str(tool_name or ""),
                "message_id": str(message_id or ""),
                "artifact_ref": str(artifact_ref or ""),
                "summary_line": str(summary_line or "")[:160],
            },
        )

    def lookup_continuity_bridges_for_handle(self, handle: str) -> list[dict[str, Any]]:
        bridges = getattr(self, "_continuity_bridges", None)
        entry = self._by_handle.get(str(handle or ""))
        if not isinstance(bridges, dict) or not isinstance(entry, dict):
            return []
        keys = {str(entry.get(k) or "") for k in ("bundle_id", "context_id", "work_id", "occurrence_ref", "continuity_ref") if entry.get(k)}
        return [
            copy.deepcopy(rec)
            for rec in bridges.values()
            if keys & ({rec["continuity_ref"], rec["bundle_id"], rec["context_epoch_id"]} | set(rec["work_ids"]) | set(rec["attachment_refs"]))
        ]

    def resolve(
        self,
        handle: str,
        *,
        expected_prefix: str | tuple[str, ...] | None = None,
        tool_name: str = "",
    ) -> dict[str, Any]:
        if not isinstance(handle, str) or not handle:
            raise TriageHandleError(
                f"EMPTY_SHORT_HANDLE:{handle}",
                tool_name=tool_name,
                detail="短号牌不能为空，请传入当前桌面已登记的短号牌。",
            )
        actual_prefix = _handle_prefix_of(handle)
        lookup_handle = handle
        if actual_prefix == "IMG" and handle[3:].isdigit():
            att_alias = "ATT" + handle[3:]
            alias_entry = self._by_handle.get(att_alias)
            alias_is_image = isinstance(alias_entry, dict) and str(alias_entry.get("media_kind") or "file").lower() == "image"
            if expected_prefix is None:
                if alias_is_image:
                    lookup_handle = att_alias
            else:
                allowed_raw = (expected_prefix,) if isinstance(expected_prefix, str) else tuple(expected_prefix)
                if ("IMG" in allowed_raw or "ATT" in allowed_raw) and alias_is_image:
                    actual_prefix = "IMG" if "IMG" in allowed_raw else "ATT"
                    lookup_handle = att_alias
        if expected_prefix is not None:
            allowed = (expected_prefix,) if isinstance(expected_prefix, str) else tuple(expected_prefix)
            if actual_prefix not in allowed or not (any(handle.startswith(p) for p in allowed) or any(lookup_handle.startswith(p) for p in allowed)):
                raise TriageHandleError(
                    f"HANDLE_PREFIX_MISMATCH:expected={allowed},got={handle}",
                    tool_name=tool_name,
                    detail=f"短号牌前缀不匹配：该槽位仅接受 {'/'.join(allowed)}，收到 {handle}。",
                )
        if lookup_handle not in self._by_handle:
            raise TriageHandleError(
                f"UNKNOWN_SHORT_HANDLE:{handle}",
                tool_name=tool_name,
                detail=f"未知或伪造的短号牌 {handle}；仅允许引用工单账本或工具回执中已出现的编号。",
            )
        return copy.deepcopy(self._by_handle[lookup_handle])

    def resolve_plan_transition_on_memory_save(self, saved_memory_name: str) -> tuple[str | None, list[str]]:
        """Compute target READY node_id and ancestor WM handles to inject after saving saved_memory_name."""
        if not isinstance(self.active_plan, dict) or not self.ready_plan_nodes:
            return None, []
        nodes = [n for n in (self.active_plan.get("nodes") or ()) if isinstance(n, dict) and n.get("node_id")]
        if not nodes:
            return self.ready_plan_nodes[0], []
        by_id = {str(n["node_id"]): n for n in nodes}
        cur_nid = self.ready_plan_nodes[0]
        cur_node = by_id.get(cur_nid) or {}
        completed = {nid for nid, st in self.plan_node_states.items() if st == "COMPLETED"}
        target_nid = cur_nid
        if cur_node.get("expected_result") == saved_memory_name:
            completed = set(completed) | {cur_nid}
            preds: dict[str, set[str]] = {str(n["node_id"]): set() for n in nodes}
            for edge in (self.active_plan.get("dependencies") or ()):
                if isinstance(edge, (list, tuple)) and len(edge) == 2:
                    p, c = str(edge[0]), str(edge[1])
                    if p in preds and c in preds:
                        preds[c].add(p)
            ready_after = [
                str(n["node_id"])
                for n in nodes
                if str(n["node_id"]) not in completed
                and self.plan_node_states.get(str(n["node_id"])) != "INVALIDATED"
                and preds[str(n["node_id"])] <= completed
            ]
            if ready_after:
                target_nid = ready_after[0]
        # Selective Call Memory Desk injection: auto-pin completed ancestor expected_result WM:* handles
        ancestors: set[str] = set()
        frontier = [target_nid]
        edges = [
            (str(e[0]), str(e[1]))
            for e in (self.active_plan.get("dependencies") or ())
            if isinstance(e, (list, tuple)) and len(e) == 2
        ]
        while frontier:
            cur = frontier.pop()
            for p, c in edges:
                if c == cur and p not in ancestors:
                    ancestors.add(p)
                    frontier.append(p)
        auto_wm_handles: list[str] = []
        for n in nodes:
            nid = str(n["node_id"])
            exp_res = n.get("expected_result")
            if nid in ancestors and isinstance(exp_res, str) and exp_res:
                wm_h = f"WM:{exp_res}"
                if wm_h in self._by_handle and wm_h not in auto_wm_handles:
                    auto_wm_handles.append(wm_h)
        return target_nid, auto_wm_handles

    def build_next_call_v2(
        self,
        *,
        request_id: str,
        purpose: str = "CONTINUE_CURRENT_TASK",
        pinned_handles: list[str] | None = None,
        auto_latest_observation_handle: str | None = None,
        active_plan_ref: dict[str, Any] | None = None,
        plan_revision: int | None = None,
        node_id: str | None = None,
        extra_wm_handles: list[str] | None = None,
        model_role: str | None = None,
        tool_name: str = "",
    ) -> dict[str, Any]:
        """Auto-compile TESSERA_NEXT_CALL_PROPOSAL_V2 with zero model-authored SHAs."""
        raw_chosen = list(dict.fromkeys((pinned_handles or [])[:6]))
        if any(not str(h).startswith(("E", "WM:", "MSG")) for h in raw_chosen):
            from xcsoa_runtime.tessera.plugin_bus import normalize_pinned_handles_for_next_call
            chosen, retained_ctx_pins = normalize_pinned_handles_for_next_call(raw_chosen, self)
            self.retained_context_pins = retained_ctx_pins
        else:
            chosen = raw_chosen[:3]
            if not hasattr(self, 'retained_context_pins'):
                self.retained_context_pins = []
        for h in chosen:
            self.resolve(h, expected_prefix=("E", "WM:", "MSG"), tool_name=tool_name)
        for wm_h in (extra_wm_handles or ()):
            if wm_h in self._by_handle and wm_h not in chosen and len(chosen) < 8:
                chosen.append(wm_h)
        doc_mount_pins = [
            eh for eh, ent in self._by_handle.items()
            if eh.startswith("E") and isinstance(ent, dict) and ent.get("is_document_mount") is True and eh not in chosen
        ]
        max_doc_pins = 8 if isinstance(active_plan_ref, dict) else 3
        for eh in doc_mount_pins[-max_doc_pins:]:
            if len(chosen) < 8:
                chosen.append(eh)
        if auto_latest_observation_handle and auto_latest_observation_handle not in chosen:
            if auto_latest_observation_handle in self._by_handle:
                chosen.append(auto_latest_observation_handle)

        required_memory: list[dict[str, Any]] = []
        resource_requests: list[dict[str, Any]] = []
        seen_wm_keys: set[tuple[str, int]] = set()
        seen_obs_refs: set[str] = set()
        for h in chosen:
            entry = self._by_handle[h]
            if entry["kind"] == "OBSERVATION":
                oref = entry["observation_ref"]
                if oref not in seen_obs_refs:
                    seen_obs_refs.add(oref)
                    required_memory.append(
                        {
                            "observation_ref": oref,
                            "result_sha256": entry["result_sha256"],
                        }
                    )
            elif entry["kind"] == "WORK_MEMORY" and entry["version"] >= 1:
                wkey = (entry["name"], int(entry["version"]))
                if wkey not in seen_wm_keys:
                    seen_wm_keys.add(wkey)
                    required_memory.append(
                        {
                            "work_id": entry["work_id"],
                            "name": entry["name"],
                            "version": entry["version"],
                        }
                    )
            elif entry["kind"] == "RAW_MESSAGE":
                resource_requests.append(
                    {
                        "source_ref": entry["source_ref"],
                        "message_ref": entry["message_ref"],
                        "message_revision": entry["message_revision"],
                        "content_sha256": entry["content_sha256"],
                        "required": True,
                    }
                )

        eff_plan_rev: int | None = None
        eff_node_id: str | None = None
        if isinstance(active_plan_ref, dict):
            if active_plan_ref.get("schema") != "TESSERA_LIGHT_PLAN_SUCCESSOR_V1":
                if isinstance(plan_revision, int) and plan_revision >= 1:
                    eff_plan_rev = plan_revision
                elif isinstance(active_plan_ref.get("plan_revision"), int):
                    eff_plan_rev = int(active_plan_ref["plan_revision"])
            if isinstance(node_id, str) and node_id.strip():
                eff_node_id = node_id.strip()
            elif self.ready_plan_nodes:
                eff_node_id = self.ready_plan_nodes[0]

        proposal: dict[str, Any] = {
            "schema": "TESSERA_NEXT_CALL_PROPOSAL_V2",
            "request_id": request_id,
            "work_id": self.work_id,
            "work_revision": self.work_revision,
            "purpose": purpose,
            "plan_ref": copy.deepcopy(active_plan_ref),
            "plan_revision": eff_plan_rev,
            "required_memory": required_memory,
            "optional_memory": [],
            "resource_requests": resource_requests,
            "expected_current": copy.deepcopy(self.accepted_next_call_ref),
        }
        if eff_node_id is not None:
            proposal["node_id"] = eff_node_id
        if model_role in ("FAST", "DEEP", "VISION"):
            proposal["model_role"] = model_role
        return proposal


def populate_file_handles_from_projection(
    registry: HostHandleRegistry,
    projection: dict[str, Any] | None,
    *,
    live_work: dict[str, Any] | None = None,
) -> dict[str, list[tuple[str, str]]]:
    """Deterministically mint ATT1..N / ASSET1..N short handles from projection & archive/candidate observations.

    Covers:
    - projection['attachment_occurrences'] (idempotent via registry._mint)
    - find-work-archive(scope='ATTACHMENTS') (archive_schema == 'WORK_ARCHIVE_READ_V1') items/attachments/matches
    - resources-propose-candidates candidates / ResourceCandidateList observations
    Returns {observation_ref: [(handle, display_name), ...]} for L2 badge printing.
    """
    proj = projection if isinstance(projection, dict) else {}
    _seed_ctx_pinned_att_handles(registry, proj, live_work=live_work)
    for att in proj.get("attachment_occurrences") or ():
        if isinstance(att, dict) and att.get("source_ref"):
            registry.register_attachment(
                str(att["source_ref"]),
                filename=str(att.get("filename") or att.get("file_name") or ""),
                message_ref=str(att.get("message_ref") or ""),
                sha256=att.get("sha256") or att.get("resource_sha256"),
                ordinal=int(att.get("ordinal") if att.get("ordinal") is not None else (att.get("resource_ordinal") or 0)),
                media_kind=str(att.get("kind") or att.get("resource_type") or "file"),
            )
    _register_quoted_attachments_on_registry(registry, proj)

    by_obs: dict[str, list[tuple[str, str]]] = {}
    seen_obs: set[str] = set()
    obs_sources: list[dict[str, Any]] = []
    for src in (proj.get("observations") or (), (live_work or {}).get("observations") or ()):
        for ob in src:
            if not isinstance(ob, dict):
                continue
            oref = str(ob.get("observation_ref") or "")
            if oref and oref in seen_obs:
                continue
            if oref:
                seen_obs.add(oref)
            obs_sources.append(ob)

    for idx, ob in enumerate(obs_sources, 1):
        res = ob.get("result")
        if not isinstance(res, dict):
            continue
        tref = str(ob.get("tool_ref") or "")
        otype = str(ob.get("output_type") or "")
        is_archive_or_candidates = (
            res.get("archive_schema") == "WORK_ARCHIVE_READ_V1"
            or tref in ("find-work-archive", "resources-propose-candidates")
            or otype in ("ResourceCandidateList", "WorkArchiveResult", "ArchiveResult")
            or isinstance(res.get("attachments"), list)
            or isinstance(res.get("candidates"), list)
        )
        if not is_archive_or_candidates:
            continue
        oref = str(ob.get("observation_ref") or f"obs_{idx}")
        minted_here: list[tuple[str, str]] = []
        seen_here: set[str] = set()
        for list_key in ("items", "attachments", "candidates", "matches"):
            entries = res.get(list_key)
            if not isinstance(entries, list):
                continue
            for cand in entries:
                if not isinstance(cand, dict):
                    continue
                ckind = str(cand.get("candidate_kind") or cand.get("kind") or "")
                is_asset = ckind == "SHARED_STUDIO_ASSET" or (
                    bool(cand.get("asset_id")) and not cand.get("occurrence_ref")
                )
                is_att = (
                    ckind == "ATTACHMENT_OCCURRENCE"
                    or bool(cand.get("occurrence_ref"))
                    or (
                        bool(cand.get("message_ref"))
                        and any(cand.get(k) for k in ("filename", "file_name", "file_key", "resource_ordinal"))
                    )
                )
                if is_asset:
                    asset_id = str(cand["asset_id"])
                    ver = int(cand.get("version") or 1)
                    sha = str(cand.get("sha256") or cand.get("content_sha256") or "")
                    title = str(cand.get("title") or cand.get("filename") or cand.get("file_name") or asset_id)
                    h = registry.register_asset(
                        asset_id,
                        version=ver,
                        sha256=sha,
                        title=title,
                        candidate_id=cand.get("candidate_id"),
                        observation_ref=oref,
                    )
                    if h not in seen_here:
                        seen_here.add(h)
                        minted_here.append((h, title))
                elif is_att:
                    mref = str(cand.get("message_ref") or "")
                    ordinal = int(
                        cand.get("resource_ordinal")
                        if cand.get("resource_ordinal") is not None
                        else (cand.get("ordinal") or 0)
                    )
                    occ_ref = str(cand.get("occurrence_ref") or (f"attachment:{mref}:{ordinal}" if mref else ""))
                    if not occ_ref:
                        continue
                    fname = str(cand.get("filename") or cand.get("file_name") or cand.get("title") or occ_ref)
                    sha = cand.get("sha256") or cand.get("resource_sha256")
                    h = registry.register_attachment(
                        occ_ref,
                        filename=fname,
                        message_ref=mref,
                        sha256=str(sha) if sha else None,
                        candidate_id=cand.get("candidate_id"),
                        observation_ref=oref,
                        ordinal=ordinal,
                        media_kind=str(cand.get("resource_type") or cand.get("media_kind") or cand.get("kind") or "file"),
                    )
                    entry = registry._by_handle.get(h)
                    if isinstance(entry, dict):
                        if cand.get("chat_id"):
                            entry["chat_id"] = str(cand["chat_id"])
                        if cand.get("author") or cand.get("member_id"):
                            entry["author"] = str(cand.get("author") or cand.get("member_id"))
                        if cand.get("file_key"):
                            entry["file_key"] = str(cand["file_key"])
                        if cand.get("is_l3_deliverable"):
                            entry["is_l3_deliverable"] = True
                        if cand.get("l3_obligation_id"):
                            entry["l3_obligation_id"] = str(cand["l3_obligation_id"])
                    if h not in seen_here:
                        seen_here.add(h)
                        minted_here.append((h, fname))
        if minted_here:
            by_obs[oref] = minted_here
    _save_ctx_pinned_att_handles(registry, proj, live_work=live_work)
    return by_obs


def _seed_ctx_pinned_att_handles(
    registry: HostHandleRegistry,
    proj: dict[str, Any],
    *,
    live_work: dict[str, Any] | None = None,
) -> None:
    """Seed monotonic ATT1..N ordering pinned to the active CTX epoch so mid-turn interjections never drift handles."""
    ctx_id = str(proj.get("_active_context_id") or (live_work or {}).get("_active_ctx_id") or "CTX_DEFAULT")
    pinned_store = (live_work or proj).get("_ctx_pinned_att_handles")
    if not isinstance(pinned_store, dict) or pinned_store.get("context_id") != ctx_id:
        return
    for item in pinned_store.get("entries") or ():
        if isinstance(item, dict) and item.get("occurrence_ref"):
            h = registry.register_attachment(
                str(item["occurrence_ref"]),
                filename=str(item.get("filename") or ""),
                message_ref=str(item.get("message_ref") or ""),
                sha256=item.get("sha256"),
                ordinal=int(item.get("ordinal") or 0),
                media_kind=str(item.get("media_kind") or "file"),
            )
            entry = registry._by_handle.get(h)
            if isinstance(entry, dict):
                for fk in ("chat_id", "author", "file_key", "l3_obligation_id"):
                    if item.get(fk):
                        entry[fk] = str(item[fk])
                if item.get("is_l3_deliverable"):
                    entry["is_l3_deliverable"] = True


def _save_ctx_pinned_att_handles(
    registry: HostHandleRegistry,
    proj: dict[str, Any],
    *,
    live_work: dict[str, Any] | None = None,
) -> None:
    """Persist monotonic ATT1..N mapping for the active CTX epoch onto live_work and projection."""
    ctx_id = str(proj.get("_active_context_id") or (live_work or {}).get("_active_ctx_id") or "CTX_DEFAULT")
    att_handles = sorted(
        (int(h[3:]), h, ent)
        for h, ent in registry._by_handle.items()
        if h.startswith("ATT") and h[3:].isdigit() and isinstance(ent, dict) and ent.get("occurrence_ref")
    )
    if not att_handles:
        return
    entries = [
        {
            "handle": h,
            "occurrence_ref": str(ent.get("occurrence_ref") or ""),
            "filename": str(ent.get("filename") or ""),
            "message_ref": str(ent.get("message_ref") or ""),
            "sha256": ent.get("sha256"),
            "ordinal": int(ent.get("ordinal") or 0),
            "media_kind": str(ent.get("media_kind") or "file"),
            "chat_id": ent.get("chat_id"),
            "author": ent.get("author"),
            "file_key": ent.get("file_key"),
            "is_l3_deliverable": bool(ent.get("is_l3_deliverable")),
            "l3_obligation_id": ent.get("l3_obligation_id"),
        }
        for _, h, ent in att_handles[:24]
    ]
    payload = {"context_id": ctx_id, "entries": entries}
    # Never mutate the approved `proj` (FinalContext.model_projection) in-place;
    # doing so shifts `digest(model_projection)` and triggers ContextHold:APPROVED_CONTEXT_CHANGED.
    if isinstance(live_work, dict):
        live_work["_ctx_pinned_att_handles"] = payload


def _iter_record_quoted_attachments(rec: Any):
    if not isinstance(rec, dict):
        return
    raw_list = rec.get("quoted_attachments")
    extra = raw_list if isinstance(raw_list, (list, tuple)) else ()
    seen: set[str] = set()
    for qatt in (rec.get("quoted_attachment"), *extra):
        if not isinstance(qatt, dict):
            continue
        occ_ref = str(qatt.get("occurrence_ref") or qatt.get("source_ref") or "").strip()
        if occ_ref and occ_ref not in seen:
            seen.add(occ_ref)
            yield occ_ref, qatt


def _register_quoted_attachments_on_registry(registry: HostHandleRegistry, proj: dict[str, Any]) -> None:
    """Mint ATT* handles for quoted inbound/outbound file bubbles so mount-native-document resolves them directly."""
    for rec in proj.get("_quoted_turn_records") or ():
        for occ_ref, qatt in _iter_record_quoted_attachments(rec):
            h = registry.register_attachment(
                occ_ref,
                filename=str(qatt.get("filename") or qatt.get("file_name") or occ_ref),
                message_ref=str(qatt.get("message_ref") or rec.get("quoted_message_ref") or ""),
                sha256=str(qatt.get("sha256") or "") or None,
                ordinal=int(qatt.get("ordinal") or 0),
                media_kind=str(qatt.get("media_kind") or qatt.get("kind") or "file"),
            )
            entry = registry._by_handle.get(h)
            if isinstance(entry, dict):
                for fk in ("chat_id", "file_key", "provider_message_id", "artifact_id"):
                    if qatt.get(fk):
                        entry[fk] = str(qatt[fk])
                if qatt.get("from_outbox_attachment"):
                    entry["from_outbox_attachment"] = True
                # Never mutate `qatt` inside approved `proj["_quoted_turn_records"]` in-place;
                # doing so shifts `digest(model_projection)` and triggers ContextHold:APPROVED_CONTEXT_CHANGED.


def populate_skill_handles_from_projection(
    registry: HostHandleRegistry,
    projection: dict[str, Any] | None,
    *,
    live_work: dict[str, Any] | None = None,
) -> list[str]:
    """Mint SKL1..N short handles from L4 skill catalog on projection/live_work (fixes UNKNOWN_SHORT_HANDLE:SKL1)."""
    proj = projection if isinstance(projection, dict) else {}
    catalog = proj.get("_v1034_skill_catalog") or (live_work or {}).get("_v1034_skill_catalog") or ()
    minted: list[str] = []
    for item in catalog:
        if not isinstance(item, dict):
            continue
        slug = str(item.get("slug") or item.get("skill_slug") or "").strip()
        if not slug:
            continue
        h = registry.register_skill(
            str(item.get("handle") or slug),
            slug=slug,
            domain=str(item.get("domain") or "PERSONAL"),
            path=str(item.get("path") or ""),
            sha256=str(item.get("sha256") or ""),
        )
        minted.append(h)
    return minted


def populate_work_handles_from_projection(
    registry: HostHandleRegistry,
    projection: dict[str, Any] | None,
    *,
    live_work: dict[str, Any] | None = None,
) -> dict[str, list[tuple[str, str]]]:
    """Deterministically mint WRK1..N short handles from same_topic_related_works and WORKS search observations."""
    proj = projection if isinstance(projection, dict) else {}
    for item in proj.get("same_topic_related_works") or ():
        if isinstance(item, dict) and item.get("work_id"):
            registry.register_work(
                str(item["work_id"]),
                owner_member_id=str(item.get("owner_member_id") or ""),
                author_name=str(item.get("author_name") or ""),
                thread_ref=item.get("thread_ref"),
                topic_ref=item.get("topic_ref"),
                state=str(item.get("state") or ""),
                revision=int(item.get("revision") or 1),
                memory_names=[str(x) for x in (item.get("memory_names") or ()) if x],
                output_ids=[str(x) for x in (item.get("output_ids") or ()) if x],
                same_scope=bool(item.get("same_scope", False)),
            )

    by_obs: dict[str, list[tuple[str, str]]] = {}
    seen_obs: set[str] = set()
    obs_sources: list[dict[str, Any]] = []
    for src in (proj.get("observations") or (), (live_work or {}).get("observations") or ()):
        for ob in src:
            if not isinstance(ob, dict):
                continue
            oref = str(ob.get("observation_ref") or "")
            if oref and oref in seen_obs:
                continue
            if oref:
                seen_obs.add(oref)
            obs_sources.append(ob)

    for idx, ob in enumerate(obs_sources, 1):
        res = ob.get("result")
        if not isinstance(res, dict):
            continue
        if res.get("archive_schema") != "WORK_ARCHIVE_READ_V1" and str(ob.get("tool_ref") or "") != "find-work-archive":
            continue
        entries = res.get("items")
        if not isinstance(entries, list):
            continue
        oref = str(ob.get("observation_ref") or f"obs_{idx}")
        minted_here: list[tuple[str, str]] = []
        seen_here: set[str] = set()
        for cand in entries:
            if not isinstance(cand, dict) or not cand.get("work_id"):
                continue
            if cand.get("occurrence_ref") or cand.get("asset_id"):
                continue
            wid = str(cand["work_id"])
            title = str(cand.get("title") or cand.get("author_name") or wid)[:48]
            h = registry.register_work(
                wid,
                owner_member_id=str(cand.get("author") or ""),
                author_name=str(cand.get("author_name") or ""),
                thread_ref=cand.get("thread_ref"),
                topic_ref=cand.get("topic_ref"),
                state=str(cand.get("state") or ""),
                revision=int(cand.get("revision") or 1),
                memory_names=[str(x) for x in (cand.get("memory_names") or ()) if x],
                same_scope=bool(cand.get("same_scope", False)),
                observation_ref=oref,
            )
            if h not in seen_here:
                seen_here.add(h)
                minted_here.append((h, title))
        if minted_here:
            by_obs[oref] = minted_here
    return by_obs


def _register_persisted_continuity_bridges(registry: HostHandleRegistry, journal_root: Any) -> None:
    if journal_root is None:
        return
    try:
        from xcsoa_runtime.context.derived.f0_rag_flywheel_bridge import load_continuity_bridges
        for br in load_continuity_bridges(journal_root, limit=32):
            cref = str(br.get("continuity_ref") or "").strip()
            if cref:
                registry.register_continuity_bridge_link(
                    cref,
                    bundle_id=str(br.get("bundle_id") or ""),
                    context_epoch_id=str(br.get("context_epoch_id") or ""),
                    work_ids=list(br.get("work_ids") or ()),
                    attachment_refs=list(br.get("attachment_occurrences") or br.get("attachment_refs") or ()),
                    l3_task_ids=list(br.get("l3_task_ids") or ()),
                    topic_title=str(br.get("topic_title") or ""),
                )
    except Exception:
        pass


def populate_context_and_highlight_handles(
    registry: HostHandleRegistry,
    projection: dict[str, Any] | None,
    *,
    journal_root: Any = None,
) -> None:
    """Register CTX1..N folded/active context epochs and HL1..N episodic highlights into HostHandleRegistry."""
    proj = projection if isinstance(projection, dict) else {}
    handoff = proj.get("context_handoff")
    if isinstance(handoff, dict) and handoff.get("folded_context_id"):
        registry.register_context_epoch(
            str(handoff["folded_context_id"]),
            status="FOLDED",
            work_ids=[str(handoff.get("work_id") or "")],
            pinned_source_refs=list(handoff.get("pinned_source_refs") or ()),
            summary_brief=str(handoff.get("goal") or ""),
            turn_count=int(handoff.get("folded_turn_count") or len(handoff.get("confirmed_exchanges") or ()) or 1),
        )
    for ep in (proj.get("_context_epochs") or ()):
        if isinstance(ep, dict) and ep.get("context_id"):
            registry.register_context_epoch(
                str(ep["context_id"]),
                status=str(ep.get("status") or "ACTIVE"),
                work_ids=list(ep.get("work_ids") or ()),
                pinned_source_refs=list(ep.get("pinned_source_refs") or ()),
                summary_brief=str(ep.get("summary_brief") or ""),
                turn_count=int(ep.get("turn_count") or 1),
                parent_context_id=ep.get("parent_context_id"),
            )
    if journal_root is not None:
        try:
            from xcsoa_runtime.workspace.highlight_memory_pool import list_context_epochs, load_recent_highlights
            _tk = str(proj.get("_context_topic_key") or "")
            for ep in list_context_epochs(journal_root, topic_key=_tk):
                registry.register_context_epoch(
                    str(ep["context_id"]),
                    status=str(ep.get("status") or "ACTIVE"),
                    work_ids=list(ep.get("work_ids") or ()),
                    pinned_source_refs=list(ep.get("pinned_source_refs") or ()),
                    summary_brief=str(ep.get("summary_brief") or ""),
                    turn_count=int(ep.get("turn_count") or 1),
                    parent_context_id=ep.get("parent_context_id"),
                )
            for hl in load_recent_highlights(journal_root, limit=32):
                if hl.get("handle"):
                    registry.register_highlight(
                        str(hl["handle"]),
                        highlight_id=str(hl.get("highlight_id") or ""),
                        summary=str(hl.get("summary") or ""),
                        verbatim_user_quote=str(hl.get("verbatim_user_quote") or ""),
                        quoted_parent_text=str(hl.get("quoted_parent_text") or ""),
                        message_ref=str(hl.get("message_ref") or ""),
                        work_id=str(hl.get("work_id") or ""),
                        salience_tier=str(hl.get("salience_tier") or "NORMAL"),
                        category=str(hl.get("category") or "GENERAL"),
                        date_key=str(hl.get("date_key") or ""),
                    )
            _register_persisted_continuity_bridges(registry, journal_root)
        except Exception:
            pass
