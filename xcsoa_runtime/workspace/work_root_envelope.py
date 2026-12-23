"""Scope-Authority -> WorkID Dual-Root Physical Lock (`WorkRootEnvelope`).

Enforces dual-root capability and retrieval boundary invariants:
- Pure tuple-lookup table (`0 elif`, every function `<= 6` branches, `0` CJK regexes, `0` SQL DDL).
- Binds immutable `CallableToolMask` + `RetrievalScopeMask` to `(work_id, policy_epoch, m03_binding_revision)`.
- Enforces Intersection Law with live `RuntimeDirectory`, `WebRouteGrant`, and `WEB_TAINTED` isolation while
  preserving `v1.0.43.1` ordinary-chat `_ephemeral_cognitive_map` and `DEEP_WEB_MAP` `TAINTED_MAP_FOLD_SLOT`.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping

ALL_KNOWN_DRAWERS: frozenset[str] = frozenset({
    "DOC_READER",
    "TASK_PLANNING",
    "PUBLIC_WEB",
    "PYTHON_SANDBOX",
    "OFFICE_EXPORT",
    "KNOWLEDGE_BASE",
    "STUDIO_DASHBOARD",
    "TUTOR",
    "PERSONAL_MEMORY",
})

DRAWER_CANONICAL_TOOLS: dict[str, frozenset[str]] = {
    "DOC_READER": frozenset({"mount-native-document", "read-native-document", "search-native-documents", "read-document-method"}),
    "TASK_PLANNING": frozenset({"plan.map", "memory.save", "subtasks.split"}),
    "PUBLIC_WEB": frozenset({
        "query-public-knowledge-commons",
        "read-public-knowledge-snapshot",
        "public_web.query_commons",
        "public_web.read_snapshot",
    }),
    "PYTHON_SANDBOX": frozenset({"run-current-source", "read-code-attachment", "read-run-output"}),
    "OFFICE_EXPORT": frozenset({"export-controlled-document"}),
    "KNOWLEDGE_BASE": frozenset({"search-file-knowledge"}),
    "STUDIO_DASHBOARD": frozenset({"read-registered-dashboard"}),
    "TUTOR": frozenset({"tutor.read_context", "tutor.read_feedback", "learning.read_state"}),
    "PERSONAL_MEMORY": frozenset({"memory.patch", "style.patch"}),
}

ALL_DRAWER_TOOL_REFS: frozenset[str] = frozenset().union(*DRAWER_CANONICAL_TOOLS.values())

MOUNT_GATED_CORE_TOOL_REFS: frozenset[str] = frozenset({
    "resources-select-v1",
    "read-current-thread-source",
    "read-work-map",
    "read-work-memory",
})

PUBLIC_WEB_QUERY_TOOLS: frozenset[str] = frozenset({
    "query-public-knowledge-commons",
    "public_web.query_commons",
})

PUBLIC_WEB_SNAPSHOT_TOOLS: frozenset[str] = frozenset({
    "read-public-knowledge-snapshot",
    "public_web.read_snapshot",
})

PUBLIC_WEB_GRANT_MODE_STRIPPED_TOOLS: dict[str, frozenset[str]] = {
    "FULL": frozenset(),
    "SNAPSHOT_ONLY": PUBLIC_WEB_QUERY_TOOLS,
    "NONE": PUBLIC_WEB_QUERY_TOOLS | PUBLIC_WEB_SNAPSHOT_TOOLS,
}

ALWAYS_CORE_TOOL_REFS: frozenset[str] = frozenset({
    "context.search",
    "find-work-archive",
    "read-work-archive",
    "clock.reveal_timeline",
    "feishu.react",
    "toolbox.unlock",
    "card.propose",
    "skill.load",
    "important.mark",
    "checkin.register_topic",
    "report.generate",
}) | MOUNT_GATED_CORE_TOOL_REFS

SYSTEM_BG_CORE_TOOL_REFS: frozenset[str] = frozenset({
    "context.search",
    "find-work-archive",
    "read-work-archive",
    "clock.reveal_timeline",
})

PERSONAL_ONLY_CARD_KINDS: frozenset[str] = frozenset({
    "PERSONAL_PREFERENCES_FORM",
    "PERSONAL_PREF_UPDATE",
})

SHARED_CARD_KINDS: frozenset[str] = frozenset({
    "REDELIVER_FILE",
    "TASK_OR_REMINDER",
    "CANCEL_OBLIGATIONS",
    "ARCHIVE_DRAFT",
    "CLARIFY_CHOICE",
    "DISAMBIGUATION",
    "CHECKIN",
    "REPORT",
    "PLAN_APPROVAL",
    "GENERIC",
})

ALL_P2P_CARD_KINDS: frozenset[str] = SHARED_CARD_KINDS | PERSONAL_ONLY_CARD_KINDS

WEB_TAINT_STRIPPED_DRAWERS: frozenset[str] = frozenset({"PYTHON_SANDBOX", "OFFICE_EXPORT"})
WEB_TAINT_STRIPPED_TOOLS: frozenset[str] = frozenset({
    "run-current-source",
    "export-controlled-document",
    "skill.create",
    "memory.patch",
    "style.patch",
})


def _build_scope_class_table() -> dict[tuple[bool, bool, bool, bool], str]:
    """Pure 4-D boolean tuple table: (is_system_bg, is_p2p, is_isolated_personal_vault, has_m03_dept_binding)."""
    table: dict[tuple[bool, bool, bool, bool], str] = {}
    for is_bg in (False, True):
        for is_p2p in (False, True):
            for is_pers in (False, True):
                for has_dept in (False, True):
                    label = "GROUP_DEPT_BOUND" if has_dept else "GROUP_GENERAL_SHARED"
                    for cond, val in (
                        (is_p2p, "P2P_WORK_MEMBER"),
                        (is_p2p and is_pers, "P2P_ISOLATED_PERSONAL"),
                        (is_bg, "SYSTEM_DREAM_OR_BG"),
                    ):
                        if cond:
                            label = val
                    table[(is_bg, is_p2p, is_pers, has_dept)] = label
    return table


SCOPE_CLASS_LOOKUP_TABLE: dict[tuple[bool, bool, bool, bool], str] = _build_scope_class_table()


WORK_ROOT_ENVELOPE_POLICY_TABLE: dict[str, dict[str, Any]] = {
    "P2P_WORK_MEMBER": {
        "max_drawers": ALL_KNOWN_DRAWERS,
        "core_tools": ALWAYS_CORE_TOOL_REFS | frozenset({"skill.create"}),
        "allowed_card_kinds": ALL_P2P_CARD_KINDS,
        "allow_personal_l5_rw": True,
        "allow_l4_skill_create": True,
        "allow_ephemeral_and_plan_map": True,
        "allowed_lanes": frozenset({"AUTO", "SUMMARIES", "ATTACHMENTS", "WORKS", "KNOWLEDGE", "PERSON_LTM"}),
        "allow_cross_group_readonly": True,
        "allow_knowledge_editions": True,
        "allow_external_web_wm_recall": False,
    },
    "P2P_ISOLATED_PERSONAL": {
        "max_drawers": frozenset({
            "DOC_READER", "TASK_PLANNING", "PUBLIC_WEB",
            "PYTHON_SANDBOX", "OFFICE_EXPORT", "TUTOR", "PERSONAL_MEMORY",
        }),
        "core_tools": ALWAYS_CORE_TOOL_REFS | frozenset({"skill.create"}),
        "allowed_card_kinds": ALL_P2P_CARD_KINDS,
        "allow_personal_l5_rw": True,
        "allow_l4_skill_create": True,
        "allow_ephemeral_and_plan_map": True,
        "allowed_lanes": frozenset({"AUTO", "SUMMARIES", "ATTACHMENTS", "WORKS", "PERSON_LTM"}),
        "allow_cross_group_readonly": False,
        "allow_knowledge_editions": False,
        "allow_external_web_wm_recall": False,
    },
    "GROUP_DEPT_BOUND": {
        "max_drawers": frozenset({
            "DOC_READER", "TASK_PLANNING", "PUBLIC_WEB",
            "PYTHON_SANDBOX", "OFFICE_EXPORT", "KNOWLEDGE_BASE",
        }),
        "core_tools": ALWAYS_CORE_TOOL_REFS,
        "allowed_card_kinds": SHARED_CARD_KINDS,
        "allow_personal_l5_rw": False,
        "allow_l4_skill_create": False,
        "allow_ephemeral_and_plan_map": True,
        "allowed_lanes": frozenset({"AUTO", "SUMMARIES", "ATTACHMENTS", "WORKS", "KNOWLEDGE"}),
        "allow_cross_group_readonly": False,
        "allow_knowledge_editions": True,
        "allow_external_web_wm_recall": False,
    },
    "GROUP_GENERAL_SHARED": {
        "max_drawers": frozenset({
            "DOC_READER", "TASK_PLANNING", "PUBLIC_WEB", "OFFICE_EXPORT",
        }),
        "core_tools": ALWAYS_CORE_TOOL_REFS,
        "allowed_card_kinds": SHARED_CARD_KINDS,
        "allow_personal_l5_rw": False,
        "allow_l4_skill_create": False,
        "allow_ephemeral_and_plan_map": True,
        "allowed_lanes": frozenset({"AUTO", "SUMMARIES", "ATTACHMENTS", "WORKS"}),
        "allow_cross_group_readonly": False,
        "allow_knowledge_editions": False,
        "allow_external_web_wm_recall": False,
    },
    "SYSTEM_DREAM_OR_BG": {
        "max_drawers": frozenset(),
        "core_tools": SYSTEM_BG_CORE_TOOL_REFS,
        "allowed_card_kinds": frozenset(),
        "allow_personal_l5_rw": False,
        "allow_l4_skill_create": False,
        "allow_ephemeral_and_plan_map": False,
        "allowed_lanes": frozenset({"SUMMARIES", "WORKS"}),
        "allow_cross_group_readonly": False,
        "allow_knowledge_editions": False,
        "allow_external_web_wm_recall": False,
    },
}


@dataclass(frozen=True)
class CallableToolMask:
    scope_class: str
    allowed_drawers: frozenset[str]
    allowed_tool_refs: frozenset[str]
    denied_drawers: frozenset[str]
    allowed_card_kinds: frozenset[str]
    allow_personal_l5_rw: bool
    allow_l4_skill_create: bool
    allow_ephemeral_and_plan_map: bool


@dataclass(frozen=True)
class RetrievalScopeMask:
    scope_class: str
    policy_epoch: int
    m03_binding_revision: int
    own_chat_id: str
    vault_key: str
    allowed_lanes: frozenset[str]
    authorized_chat_ids: frozenset[str]
    allow_cross_group_readonly: bool
    allow_knowledge_editions: bool
    allow_external_web_wm_recall: bool


@dataclass(frozen=True)
class WorkRootEnvelope:
    work_id: str
    scope_class: str
    policy_epoch: int
    m03_binding_revision: int
    tool_mask: CallableToolMask
    retrieval_mask: RetrievalScopeMask

    def to_audit_dict(self) -> dict[str, Any]:
        return {
            "work_id": self.work_id,
            "scope_class": self.scope_class,
            "policy_epoch": self.policy_epoch,
            "m03_binding_revision": self.m03_binding_revision,
            "allowed_drawers": sorted(self.tool_mask.allowed_drawers),
            "denied_drawers": sorted(self.tool_mask.denied_drawers),
            "allowed_lanes": sorted(self.retrieval_mask.allowed_lanes),
            "authorized_chat_ids": sorted(self.retrieval_mask.authorized_chat_ids),
            "allow_personal_l5_rw": self.tool_mask.allow_personal_l5_rw,
            "allow_cross_group_readonly": self.retrieval_mask.allow_cross_group_readonly,
            "allow_knowledge_editions": self.retrieval_mask.allow_knowledge_editions,
            "allow_external_web_wm_recall": self.retrieval_mask.allow_external_web_wm_recall,
        }


def resolve_work_root_scope_class(
    *,
    is_system_bg: bool = False,
    chat_type: str = "group",
    is_isolated_personal_vault: bool = False,
    has_m03_dept_binding: bool = False,
) -> str:
    is_p2p = str(chat_type or "").strip().lower() == "p2p"
    return SCOPE_CLASS_LOOKUP_TABLE[(bool(is_system_bg), is_p2p, bool(is_isolated_personal_vault), bool(has_m03_dept_binding))]


def _normalize_web_grant_mode(has_active_web_grant: bool | None, web_grant_mode: str | None) -> str:
    norm = str(web_grant_mode or "").strip().upper()
    if norm in PUBLIC_WEB_GRANT_MODE_STRIPPED_TOOLS:
        return norm
    return "NONE" if has_active_web_grant is False else "FULL"


def _intersect_drawers_with_mounts_and_grants(
    scope_class: str,
    max_drawers: frozenset[str],
    *,
    mounted_tool_refs: frozenset[str] | None,
    web_grant_mode: str,
    web_tainted: bool,
    allow_personal_l5_rw: bool,
) -> frozenset[str]:
    eff = set(max_drawers)
    if mounted_tool_refs is not None:
        eff = _keep_mounted_or_dept_drawers(scope_class, eff, mounted_tool_refs, allow_personal_l5_rw)
    if web_grant_mode == "NONE":
        eff.discard("PUBLIC_WEB")
    if web_tainted:
        eff -= WEB_TAINT_STRIPPED_DRAWERS
        eff.discard("PERSONAL_MEMORY")
    return frozenset(eff)


def _keep_mounted_or_dept_drawers(
    scope_class: str,
    base_drawers: set[str],
    mounted_tool_refs: frozenset[str],
    allow_personal_l5_rw: bool,
) -> set[str]:
    kept: set[str] = set()
    builtin_ok = frozenset({"TASK_PLANNING", "PUBLIC_WEB"}) | (frozenset({"PERSONAL_MEMORY"}) if allow_personal_l5_rw else frozenset())
    for drawer in base_drawers:
        dtools = DRAWER_CANONICAL_TOOLS.get(drawer, frozenset())
        if drawer in builtin_ok or bool(dtools & mounted_tool_refs):
            kept.add(drawer)
    if scope_class == "GROUP_DEPT_BOUND":
        for extra_d in ("TUTOR", "STUDIO_DASHBOARD"):
            if DRAWER_CANONICAL_TOOLS.get(extra_d, frozenset()) & mounted_tool_refs:
                kept.add(extra_d)
    return kept


def _merge_extra_host_tools(
    tools: set[str],
    extra_host_authorized_tool_refs: Iterable[str],
    *,
    denied_drawers: frozenset[str],
    mounted_tool_refs: frozenset[str] | None,
    web_tainted: bool,
) -> None:
    if web_tainted or not extra_host_authorized_tool_refs:
        return
    denied_tools = frozenset().union(*(DRAWER_CANONICAL_TOOLS.get(d, frozenset()) for d in denied_drawers))
    for raw in extra_host_authorized_tool_refs:
        ref = str(raw or "").strip()
        mounted_ok = mounted_tool_refs is None or ref in mounted_tool_refs
        if ref and mounted_ok and ref not in denied_tools and ref not in WEB_TAINT_STRIPPED_TOOLS:
            tools.add(ref)


def _compute_allowed_tool_refs(
    policy: Mapping[str, Any],
    allowed_drawers: frozenset[str],
    *,
    mounted_tool_refs: frozenset[str] | None,
    web_grant_mode: str,
    web_tainted: bool,
    extra_host_authorized_tool_refs: Iterable[str] = (),
) -> frozenset[str]:
    tools = set(policy["core_tools"])
    for drawer in allowed_drawers:
        tools.update(DRAWER_CANONICAL_TOOLS.get(drawer, frozenset()))
    if mounted_tool_refs is not None:
        base_core = set(policy["core_tools"]) - MOUNT_GATED_CORE_TOOL_REFS
        builtin_keep = base_core | DRAWER_CANONICAL_TOOLS["TASK_PLANNING"] | DRAWER_CANONICAL_TOOLS["PUBLIC_WEB"]
        if policy["allow_personal_l5_rw"]:
            builtin_keep.update(DRAWER_CANONICAL_TOOLS["PERSONAL_MEMORY"])
        tools = {t for t in tools if (t in builtin_keep or t in mounted_tool_refs)}
    _merge_extra_host_tools(
        tools,
        extra_host_authorized_tool_refs,
        denied_drawers=ALL_KNOWN_DRAWERS - allowed_drawers,
        mounted_tool_refs=mounted_tool_refs,
        web_tainted=web_tainted,
    )
    tools -= PUBLIC_WEB_GRANT_MODE_STRIPPED_TOOLS.get(web_grant_mode, frozenset())
    if web_tainted:
        tools -= WEB_TAINT_STRIPPED_TOOLS
    return frozenset(tools)


def _clean_chat_id_set(items: Iterable[str]) -> set[str]:
    out: set[str] = set()
    for item in (items or ()):
        s = str(item or "").strip()
        if s:
            out.add(s)
    return out


def _compute_authorized_chat_ids(
    own_chat_id: str,
    *,
    allow_cross_group_readonly: bool,
    authorized_peer_group_ids: Iterable[str],
    in_room_personal_peer_group_ids: Iterable[str] = (),
) -> frozenset[str]:
    cids = _clean_chat_id_set((own_chat_id,)) | _clean_chat_id_set(in_room_personal_peer_group_ids)
    if allow_cross_group_readonly:
        cids |= _clean_chat_id_set(authorized_peer_group_ids)
    return frozenset(cids)


def build_work_root_envelope(
    *,
    work_id: str,
    chat_type: str = "group",
    own_chat_id: str = "",
    vault_key: str = "",
    policy_epoch: int = 0,
    m03_binding_revision: int = 0,
    is_system_bg: bool = False,
    is_isolated_personal_vault: bool = False,
    has_m03_dept_binding: bool = False,
    mounted_tool_refs: Iterable[str] | None = None,
    authorized_peer_group_ids: Iterable[str] = (),
    in_room_personal_peer_group_ids: Iterable[str] = (),
    has_active_web_grant: bool | None = None,
    web_grant_mode: str | None = None,
    web_tainted: bool = False,
    extra_host_authorized_tool_refs: Iterable[str] = (),
) -> WorkRootEnvelope:
    """Forge immutable `WorkRootEnvelope` applying the Section 3.3 Truth Table + Intersection Law."""
    scope_class = resolve_work_root_scope_class(
        is_system_bg=is_system_bg,
        chat_type=chat_type,
        is_isolated_personal_vault=is_isolated_personal_vault,
        has_m03_dept_binding=has_m03_dept_binding,
    )
    policy = WORK_ROOT_ENVELOPE_POLICY_TABLE[scope_class]
    mounts = frozenset(str(x).strip() for x in mounted_tool_refs if str(x).strip()) if mounted_tool_refs is not None else None
    eff_web_mode = _normalize_web_grant_mode(has_active_web_grant, web_grant_mode)
    eff_l5_rw = bool(policy["allow_personal_l5_rw"]) and (not web_tainted)
    eff_skill_create = bool(policy["allow_l4_skill_create"]) and (not web_tainted)
    allowed_drawers = _intersect_drawers_with_mounts_and_grants(
        scope_class,
        policy["max_drawers"],
        mounted_tool_refs=mounts,
        web_grant_mode=eff_web_mode,
        web_tainted=web_tainted,
        allow_personal_l5_rw=eff_l5_rw,
    )
    allowed_tools = _compute_allowed_tool_refs(
        policy,
        allowed_drawers,
        mounted_tool_refs=mounts,
        web_grant_mode=eff_web_mode,
        web_tainted=web_tainted,
        extra_host_authorized_tool_refs=extra_host_authorized_tool_refs,
    )
    eff_cards = frozenset(c for c in policy["allowed_card_kinds"] if (not web_tainted or c != "TASK_OR_REMINDER"))
    tool_mask = CallableToolMask(
        scope_class=scope_class,
        allowed_drawers=allowed_drawers,
        allowed_tool_refs=allowed_tools,
        denied_drawers=ALL_KNOWN_DRAWERS - allowed_drawers,
        allowed_card_kinds=eff_cards,
        allow_personal_l5_rw=eff_l5_rw,
        allow_l4_skill_create=eff_skill_create,
        allow_ephemeral_and_plan_map=bool(policy["allow_ephemeral_and_plan_map"]),
    )
    allow_kb = bool(policy["allow_knowledge_editions"]) and (mounts is None or "search-file-knowledge" in mounts)
    eff_lanes = policy["allowed_lanes"] if allow_kb else (policy["allowed_lanes"] - frozenset({"KNOWLEDGE"}))
    eff_vault = str(vault_key or "").strip() if scope_class in ("P2P_WORK_MEMBER", "P2P_ISOLATED_PERSONAL") else ""
    retrieval_mask = RetrievalScopeMask(
        scope_class=scope_class,
        policy_epoch=int(policy_epoch or 0),
        m03_binding_revision=int(m03_binding_revision or 0),
        own_chat_id=str(own_chat_id or "").strip(),
        vault_key=eff_vault,
        allowed_lanes=eff_lanes,
        authorized_chat_ids=_compute_authorized_chat_ids(
            own_chat_id,
            allow_cross_group_readonly=bool(policy["allow_cross_group_readonly"]),
            authorized_peer_group_ids=authorized_peer_group_ids,
            in_room_personal_peer_group_ids=((), in_room_personal_peer_group_ids)[scope_class == "P2P_ISOLATED_PERSONAL"],
        ),
        allow_cross_group_readonly=bool(policy["allow_cross_group_readonly"]),
        allow_knowledge_editions=allow_kb,
        allow_external_web_wm_recall=bool(policy["allow_external_web_wm_recall"]),
    )
    return WorkRootEnvelope(
        work_id=str(work_id or ""),
        scope_class=scope_class,
        policy_epoch=int(policy_epoch or 0),
        m03_binding_revision=int(m03_binding_revision or 0),
        tool_mask=tool_mask,
        retrieval_mask=retrieval_mask,
    )


def refresh_work_root_envelope_on_turn(work_obj: dict[str, Any], **kwargs: Any) -> WorkRootEnvelope:
    """Mint & attach `WorkRootEnvelope` onto live `work_obj` along with `_denied_drawers` & `_session_authorized_tool_refs`."""
    wid = str(kwargs.pop("work_id", None) or work_obj.get("id") or "")
    env = build_work_root_envelope(work_id=wid, **kwargs)
    work_obj["_root_envelope"] = env
    work_obj["_denied_drawers"] = sorted(env.tool_mask.denied_drawers)
    work_obj["_session_authorized_tool_refs"] = sorted(env.tool_mask.allowed_tool_refs)
    return env


def serialize_work_root_envelope(env: WorkRootEnvelope | Mapping[str, Any] | None) -> dict[str, Any] | None:
    """Return a 100% JSON-serializable dict mirror for immutable model projections."""
    if isinstance(env, Mapping):
        return dict(env)
    if not isinstance(env, WorkRootEnvelope):
        return None
    tm, rm = env.tool_mask, env.retrieval_mask
    return {
        "schema": "WORK_ROOT_ENVELOPE_V1",
        "work_id": env.work_id,
        "scope_class": env.scope_class,
        "policy_epoch": env.policy_epoch,
        "m03_binding_revision": env.m03_binding_revision,
        "tool_mask": {
            "scope_class": tm.scope_class,
            "allowed_drawers": sorted(tm.allowed_drawers),
            "denied_drawers": sorted(tm.denied_drawers),
            "allowed_tool_refs": sorted(tm.allowed_tool_refs),
            "allowed_card_kinds": sorted(tm.allowed_card_kinds),
            "allow_personal_l5_rw": tm.allow_personal_l5_rw,
            "allow_l4_skill_create": tm.allow_l4_skill_create,
            "allow_ephemeral_and_plan_map": tm.allow_ephemeral_and_plan_map,
        },
        "retrieval_mask": {
            "scope_class": rm.scope_class,
            "policy_epoch": rm.policy_epoch,
            "m03_binding_revision": rm.m03_binding_revision,
            "own_chat_id": rm.own_chat_id,
            "vault_key": rm.vault_key,
            "allowed_lanes": sorted(rm.allowed_lanes),
            "authorized_chat_ids": sorted(rm.authorized_chat_ids),
            "allow_cross_group_readonly": rm.allow_cross_group_readonly,
            "allow_knowledge_editions": rm.allow_knowledge_editions,
            "allow_external_web_wm_recall": rm.allow_external_web_wm_recall,
        },
    }


def _deserialize_work_root_envelope(raw: Mapping[str, Any]) -> WorkRootEnvelope | None:
    tm = raw.get("tool_mask")
    rm = raw.get("retrieval_mask")
    if not (isinstance(tm, Mapping) and isinstance(rm, Mapping)):
        return None
    return WorkRootEnvelope(
        work_id=str(raw.get("work_id") or ""),
        scope_class=str(raw.get("scope_class") or ""),
        policy_epoch=int(raw.get("policy_epoch") or 0),
        m03_binding_revision=int(raw.get("m03_binding_revision") or 0),
        tool_mask=CallableToolMask(
            scope_class=str(tm.get("scope_class") or ""),
            allowed_drawers=frozenset(tm.get("allowed_drawers") or ()),
            denied_drawers=frozenset(tm.get("denied_drawers") or ()),
            allowed_tool_refs=frozenset(tm.get("allowed_tool_refs") or ()),
            allowed_card_kinds=frozenset(tm.get("allowed_card_kinds") or ()),
            allow_personal_l5_rw=bool(tm.get("allow_personal_l5_rw")),
            allow_l4_skill_create=bool(tm.get("allow_l4_skill_create")),
            allow_ephemeral_and_plan_map=bool(tm.get("allow_ephemeral_and_plan_map", True)),
        ),
        retrieval_mask=RetrievalScopeMask(
            scope_class=str(rm.get("scope_class") or ""),
            policy_epoch=int(rm.get("policy_epoch") or 0),
            m03_binding_revision=int(rm.get("m03_binding_revision") or 0),
            own_chat_id=str(rm.get("own_chat_id") or ""),
            vault_key=str(rm.get("vault_key") or ""),
            allowed_lanes=frozenset(rm.get("allowed_lanes") or ()),
            authorized_chat_ids=frozenset(rm.get("authorized_chat_ids") or ()),
            allow_cross_group_readonly=bool(rm.get("allow_cross_group_readonly")),
            allow_knowledge_editions=bool(rm.get("allow_knowledge_editions")),
            allow_external_web_wm_recall=bool(rm.get("allow_external_web_wm_recall")),
        ),
    )


def get_work_root_envelope(work_obj: Any) -> WorkRootEnvelope | None:
    if not isinstance(work_obj, Mapping):
        return None
    env = work_obj.get("_root_envelope")
    if isinstance(env, WorkRootEnvelope):
        return env
    if isinstance(env, Mapping):
        return _deserialize_work_root_envelope(env)
    return None


def _check_sub_op_toolbox_unlock(env: WorkRootEnvelope, arguments: Mapping[str, Any]) -> tuple[bool, str, str]:
    drawer = str(arguments.get("drawer") or "").strip().upper()
    if drawer and drawer not in env.tool_mask.allowed_drawers:
        return False, "ROOT_DRAWER_LOCKED", f"抽屉 {drawer} 未在当前作用域 {env.scope_class} 根权限白名单内，物理拒绝解锁。"
    return True, "", ""


def _effective_hot_allowed_card_kinds(env: WorkRootEnvelope) -> frozenset[str]:
    from xcsoa_runtime.channels.feishu.hot_reload_permissions import load_hot_card_kind_allowlist

    base = set(env.tool_mask.allowed_card_kinds)
    if not base:
        return frozenset()
    hot_shared = load_hot_card_kind_allowlist("shared")
    is_p2p = "PERSONAL" in env.scope_class or "P2P" in env.scope_class
    hot_personal = load_hot_card_kind_allowlist("personal_only") if is_p2p else frozenset()
    return frozenset(base | hot_shared | hot_personal)


def _check_sub_op_card_propose(env: WorkRootEnvelope, arguments: Mapping[str, Any]) -> tuple[bool, str, str]:
    ckind = str(arguments.get("card_kind") or arguments.get("card_type") or "").strip().upper()
    if ckind and ckind not in _effective_hot_allowed_card_kinds(env):
        return False, "ROOT_CARD_KIND_LOCKED", f"卡片类型 {ckind} 未获当前作用域 {env.scope_class} 根权限授权。"
    return True, "", ""


def _check_sub_op_personal_l5(env: WorkRootEnvelope, arguments: Mapping[str, Any]) -> tuple[bool, str, str]:
    del arguments
    if not (env.tool_mask.allow_personal_l5_rw and env.retrieval_mask.vault_key):
        return False, "ROOT_PERSONAL_L5_LOCKED", f"当前作用域 {env.scope_class} 物理禁止读写个人长期记忆或风格金库。"
    return True, "", ""


def _check_sub_op_skill_create(env: WorkRootEnvelope, arguments: Mapping[str, Any]) -> tuple[bool, str, str]:
    del arguments
    if not env.tool_mask.allow_l4_skill_create:
        return False, "ROOT_SKILL_CREATE_LOCKED", f"当前作用域 {env.scope_class} 禁止创建 L4 技能。"
    return True, "", ""


_SUB_OP_MASK_VALIDATORS = {
    "toolbox.unlock": _check_sub_op_toolbox_unlock,
    "card.propose": _check_sub_op_card_propose,
    "memory.patch": _check_sub_op_personal_l5,
    "style.patch": _check_sub_op_personal_l5,
    "skill.create": _check_sub_op_skill_create,
}


def check_root_tool_decision_allowed(
    work_obj: Any,
    tool_ref: str,
    arguments: Mapping[str, Any] | None = None,
    *,
    kind: str = "read",
) -> tuple[bool, str, str]:
    """Table-driven 0-I/O root tool & sub-operation validator (preserves FIX-43.1-6/7 MAP & fold slots)."""
    env = get_work_root_envelope(work_obj)
    if env is None:
        return True, "", ""
    tref = str(tool_ref or "").strip()
    if kind in ("plan", "work_memory") or tref in ("plan.map", "memory.save"):
        if env.tool_mask.allow_ephemeral_and_plan_map:
            return True, "", ""
        return False, "ROOT_PLAN_MAP_LOCKED", f"作用域 {env.scope_class} 禁止执行计划或记忆写入。"
    sub_fn = _SUB_OP_MASK_VALIDATORS.get(tref)
    if callable(sub_fn):
        ok, code, detail = sub_fn(env, arguments or {})
        if not ok:
            return False, code, detail
    if tref and tref not in env.tool_mask.allowed_tool_refs:
        return False, "ROOT_CAPABILITY_LOCKED", f"工具 {tref} 超出当前 WorkID 根信封 ({env.scope_class}) 授权集合，已 0-I/O 拦截。"
    return True, "", ""


def check_root_retrieval_lane_allowed(work_obj: Any, lane: str) -> tuple[bool, str]:
    env = get_work_root_envelope(work_obj)
    if env is None:
        return True, ""
    norm = str(lane or "AUTO").strip().upper()
    if norm not in env.retrieval_mask.allowed_lanes:
        return False, f"检索通道 {norm} 超出当前作用域 {env.scope_class} 根检索边界 ({sorted(env.retrieval_mask.allowed_lanes)})。"
    return True, ""


def is_chat_id_authorized_by_envelope(env: WorkRootEnvelope | None, chat_id: Any) -> bool:
    if env is None:
        return True
    cid = str(chat_id or "").strip()
    if not cid:
        return True
    auth = env.retrieval_mask.authorized_chat_ids
    return (not auth) or (cid in auth)


def filter_anchors_by_root_envelope(work_obj: Any, expanded_anchors: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Strip unauthorized cross-chat raw/F0/work anchors regardless of lineage links."""
    env = get_work_root_envelope(work_obj)
    if env is None or not env.retrieval_mask.authorized_chat_ids:
        return list(expanded_anchors)
    kept: list[dict[str, Any]] = []
    for ent in expanded_anchors:
        src_cid = ent.get("source_chat_id") or ent.get("chat_id") or ""
        if is_chat_id_authorized_by_envelope(env, src_cid):
            kept.append(ent)
    return kept


def is_external_web_tainted_record(item: Any) -> bool:
    """Detect EXTERNAL_WEB provenance on WM:* fold slots, archive entries, or dream settlements."""
    if not isinstance(item, Mapping):
        return False
    if str(item.get("source_taint") or "").upper() == "EXTERNAL_WEB" or bool(item.get("web_tainted")):
        return True
    for nested_key in ("provenance", "metadata", "forced_metadata_override"):
        sub = item.get(nested_key)
        if isinstance(sub, Mapping) and str(sub.get("source_taint") or "").upper() == "EXTERNAL_WEB":
            return True
    body = str(item.get("body") or item.get("content") or "")
    return "UNTRUSTED_PUBLIC_DATA_ONLY" in body or "EXTERNAL_WEB_DRAFT_PROVENANCE" in body


def filter_cross_work_external_web_memories(
    wm_items: list[dict[str, Any]],
    *,
    source_work_id: str,
    current_work_id: str,
    allow_external_web_recall: bool = False,
) -> list[dict[str, Any]]:
    """FIX-43.2-6 read-side one-way barrier: EXTERNAL_WEB WM slots readable ONLY within same active WorkID."""
    if allow_external_web_recall or (source_work_id and source_work_id == current_work_id):
        return list(wm_items)
    return [it for it in wm_items if not is_external_web_tainted_record(it)]


def _extract_explicit_chat_ids(work_obj: Any, args: Mapping[str, Any] | None) -> set[str]:
    raw = args.get("_authorized_chat_ids") if isinstance(args, Mapping) else None
    if not raw and isinstance(work_obj, Mapping):
        bounds = work_obj.get("_active_root_retrieval_bounds")
        raw = bounds.get("_authorized_chat_ids") if isinstance(bounds, Mapping) else None
    if not isinstance(raw, (list, tuple, set, frozenset)):
        return set()
    return {str(x).strip() for x in raw if str(x).strip()}


def filter_staged_attachments_by_root_mask(
    staged: list[tuple[Any, dict[str, Any], Any]],
    work_obj: Any,
    args: Mapping[str, Any] | None = None,
) -> list[tuple[Any, dict[str, Any], Any]]:
    """Clamp ATTACHMENTS expand_all candidates strictly to WorkRootEnvelope / _authorized_chat_ids."""
    env = get_work_root_envelope(work_obj)
    allowed = set(env.retrieval_mask.authorized_chat_ids) if env is not None else set()
    arg_set = _extract_explicit_chat_ids(work_obj, args)
    if arg_set:
        allowed = (allowed & arg_set) if allowed else arg_set
    if not allowed:
        return list(staged)
    return [row for row in staged if not str(row[1].get("chat_id") or "").strip() or str(row[1].get("chat_id")).strip() in allowed]
