"""v1.0.34.0-rc2 + v1.0.35.0 + v1.0.36.0 Enterprise/Personal Table-Driven Context Slot & M03 Bridge:
- Zero-`elif` Table-Driven State-Machine Slots (`GLOBAL_TURN_CONTEXT_SLOTS`):
  1. `personal_memory_md`: Active in `ENTERPRISE` & `PERSONAL` P2P scopes (`MEMORY.md` + Qwen XML compiler).
  2. `persona_style_md`: Active strictly in `PERSONAL` P2P scope (`STYLE.md` + `style.patch` + `<assistant_expression_style>`).
     Unmounted & fail-closed in `ENTERPRISE` (`EDITION_ENTERPRISE_FORBIDS_AI_STYLE_CUSTOMIZATION`).
  3. `person_vault_ltm`: Active in `ENTERPRISE` & `PERSONAL` P2P scopes (5-facet progressive LTM).
- Per-Account (`vault_key`) Strictly-One-Time Onboarding Preference Card (`ONBOARDING_ONCE`).
- M03-ISO-01..05 ("不串味"): Group chats purge all private personal/style slots (`0 bytes` leak).
- WP-RC2-2 & WP-RC2-3: Cross-CTX `WEB_TAINTED` epoch handoff release & `02:00` Semantic Centroid consolidator.
"""
from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
import re
import time
from typing import Any, Callable, Mapping
import uuid

from xcsoa_ext_state_triggers.checkin_and_rescue_engine import CheckinAndRescueEngine
from xcsoa_ext_state_triggers.schema_and_store import StateTriggersStore
from xcsoa_runtime.channels.feishu.personal_preference_card import (
    append_memory_mutation_to_p2p_l1_shard,
    build_personal_preference_form_card,
)
from xcsoa_runtime.l4.skill_protocol_and_port import L4SkillHostPort, L4SkillVault
from xcsoa_runtime.memory.context_slot_registry import (
    EDITION_ENTERPRISE,
    EDITION_PERSONAL,
    GLOBAL_TURN_CONTEXT_SLOTS,
    PERSONA_STYLE_RESULT_TYPE,
    STYLE_PATCH_TOOL_SCHEMA,
    PersonaStyleMarkdownVault,
    TurnContextSlotSpec,
    auto_onboarding_enabled,
    resolve_edition_mode,
)
from xcsoa_runtime.memory.person_vault_ltm import PersonVaultLTM, embed_text_local_1234
from xcsoa_runtime.memory.personal_memory_md import (
    M03VaultIdentity,
    PersonalMemoryMarkdownVault,
    is_p2p_personal_memory_allowed,
    resolve_m03_personal_vault_identity,
)
from xcsoa_runtime.workspace.highlight_memory_pool import list_context_epochs, resolve_scope_episodic_root
from xcsoa_runtime.workspace.important_focus_bridge import mark_important_via_workspace_tool
try:
    from xcsoa_runtime.workspace.growth_and_progress_reports import (
        GrowthReportHostPort,
        emit_pending_growth_report_card,
    )
except ImportError:
    GrowthReportHostPort = None  # type: ignore[assignment,misc]

    def emit_pending_growth_report_card(*_args: Any, **_kwargs: Any) -> dict[str, Any] | None:
        return None
from xcsoa_runtime.workspace.observation_memory import ObservationMemory

STATE_TRIGGERS_RESULT_TYPE = "StateTriggerReceipt"
PERSONAL_MEMORY_RESULT_TYPE = "PersonalMemoryPatchReceipt"
CTX_DAILY_REVIEWS_SCHEMA = "CTX_DAILY_REVIEWS_V1"

_LOW_SIGNAL_ACK_SET = frozenset({
    "好", "好的", "好嘞", "收到", "谢谢", "多谢", "明白", "知道了", "可以", "行", "ok", "okay", "yes", "嗯", "嗯嗯",
})
_CLAUSE_SPLIT_RE = re.compile(r"[\n。！？!?；;]+")
_CLEAN_WS_RE = re.compile(r"\s+")


def _fallback_trigram_vector(text: str, dim: int = 64) -> list[float]:
    s = _CLEAN_WS_RE.sub(" ", (text or "").strip().lower())
    vec = [0.0] * dim
    if not s:
        vec[0] = 1.0
        return vec
    padded = f"^{s}$"
    grams = [padded[i : i + 3] for i in range(max(1, len(padded) - 2))]
    for g in grams:
        digest_bytes = hashlib.blake2b(g.encode("utf-8"), digest_size=8).digest()
        idx = int.from_bytes(digest_bytes[:4], "little") % dim
        sign = 1.0 if (digest_bytes[4] & 1) == 0 else -1.0
        vec[idx] += sign
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [v / norm for v in vec]


_EMBED_CIRCUIT_OPEN_UNTIL_MONO: list[float] = [0.0]


def safe_embed_768_or_fallback(text: str, embed_fn: Callable[[str], list[float]] | None = None) -> list[float]:
    now_m = time.monotonic()
    if embed_fn is None and now_m < _EMBED_CIRCUIT_OPEN_UNTIL_MONO[0]:
        return _fallback_trigram_vector(text, dim=64)
    fn = embed_fn or embed_text_local_1234
    try:
        vec = fn(text)
        if isinstance(vec, list) and len(vec) >= 4:
            norm = math.sqrt(sum(float(x) * float(x) for x in vec)) or 1.0
            return [float(x) / norm for x in vec]
    except Exception:
        if embed_fn is None:
            _EMBED_CIRCUIT_OPEN_UNTIL_MONO[0] = now_m + 30.0
    return _fallback_trigram_vector(text, dim=64)


def _cosine(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a)) or 1.0
    nb = math.sqrt(sum(y * y for y in b)) or 1.0
    return dot / (na * nb)


def _resolve_member_and_role(ctx: Any, m03_actor: Any = None) -> tuple[str, str]:
    role = str(getattr(ctx, "studio_role", None) or getattr(ctx, "role", None) or "MEMBER")
    go = getattr(m03_actor, "go", None) or {}
    db = getattr(m03_actor, "database", None)
    principal = str(getattr(ctx, "principal_id", None) or getattr(ctx, "member_id", None) or "").strip()
    if db is not None and go.get("app") and go.get("tenant") and principal:
        try:
            from m03_registration.canonical_registry import exact_registered_member
            exact = exact_registered_member(db, principal, app=go["app"], tenant=go["tenant"])
            return str(exact["internal_member_id"]), role
        except Exception:
            return "", role
    mid = str(
        getattr(ctx, "internal_member_id", None)
        or getattr(ctx, "member_id", None)
        or getattr(ctx, "principal_id", None)
        or "unknown"
    )
    return mid, role


def _resolve_p2p_m03_vault_identity(ctx: Any, m03_actor: Any = None) -> M03VaultIdentity | None:
    target = getattr(m03_actor, "target", None) if m03_actor is not None else None
    if not is_p2p_personal_memory_allowed(ctx, target=target):
        return None
    go = getattr(m03_actor, "go", None) or {}
    return resolve_m03_personal_vault_identity(
        ctx,
        db=getattr(m03_actor, "database", None),
        app=go.get("app"),
        tenant=go.get("tenant"),
        target=target,
        require_p2p=True,
    )


def _extract_work_deps(work: Mapping[str, Any] | None) -> list[dict[str, Any]]:
    if not isinstance(work, Mapping):
        return []
    deps: list[dict[str, Any]] = []
    for inp in work.get("inputs") or ():
        if isinstance(inp, Mapping) and inp.get("source_ref") and inp.get("message_ref"):
            deps.append({
                "source_ref": str(inp["source_ref"]),
                "message_ref": str(inp["message_ref"]),
                "message_revision": int(inp.get("message_revision") or 1),
                "content_sha256": str(inp.get("content_sha256") or ""),
            })
    return deps


class _LazyV1034StateContainer:
    """Zero-I/O container keeping WebSocket 20ms ingest (`directory_factory`) 100% free of synchronous SQLite/disk fsyncs."""

    def __init__(self, base_dir: Path, studio_id: str, embed_fn: Callable[[str], list[float]]) -> None:
        self.base_dir = base_dir
        self.studio_id = studio_id
        self.embed_fn = embed_fn
        self._store: StateTriggersStore | None = None
        self._checkin: CheckinAndRescueEngine | None = None
        self._ltm: PersonVaultLTM | None = None
        self._personal_md: PersonalMemoryMarkdownVault | None = None
        self._persona_style: PersonaStyleMarkdownVault | None = None
        self._obs: ObservationMemory | None = None

    @property
    def store(self) -> StateTriggersStore:
        if self._store is None:
            self._store = StateTriggersStore.for_workspace(self.base_dir)
        return self._store

    @property
    def checkin_engine(self) -> CheckinAndRescueEngine:
        if self._checkin is None:
            self._checkin = CheckinAndRescueEngine(self.store)
        return self._checkin

    @property
    def person_vault_ltm(self) -> PersonVaultLTM:
        if self._ltm is None:
            self._ltm = PersonVaultLTM(self.base_dir, embed_fn=self.embed_fn)
        return self._ltm

    @property
    def personal_memory_md(self) -> PersonalMemoryMarkdownVault:
        if self._personal_md is None:
            self._personal_md = PersonalMemoryMarkdownVault(self.base_dir, embed_fn=self.embed_fn)
        return self._personal_md

    @property
    def persona_style_md(self) -> PersonaStyleMarkdownVault:
        if self._persona_style is None:
            self._persona_style = PersonaStyleMarkdownVault(self.base_dir)
        return self._persona_style

    @property
    def observation_memory(self) -> ObservationMemory:
        if self._obs is None:
            self._obs = ObservationMemory(self.base_dir)
        return self._obs


class StateTriggersHostPort:
    """Host-bound instance port registering `important.mark` and `checkin.register_topic` on `RuntimeToolRegistry`."""

    def __init__(
        self,
        lazy_container: _LazyV1034StateContainer,
        *,
        studio_id: str = "studio_default",
        tessera_source: Any = None,
    ) -> None:
        self._lazy = lazy_container
        self.studio_id = studio_id
        self.tessera_source = tessera_source

    @property
    def store(self) -> StateTriggersStore:
        return self._lazy.store

    @property
    def checkin_engine(self) -> CheckinAndRescueEngine:
        return self._lazy.checkin_engine

    def authorize(self, ctx: Any, phase: str) -> bool:
        if phase not in ("metadata", "invoke"):
            return False
        mid, _ = _resolve_member_and_role(ctx)
        return bool(mid and mid != "unknown")

    def handle_important_mark(self, ctx: Any, arguments: dict[str, Any], work: dict[str, Any] | None = None) -> dict[str, Any]:
        mid, _ = _resolve_member_and_role(ctx)
        target = arguments.get("resolved_target")
        info = target if isinstance(target, Mapping) else {}
        mref = str(info.get("message_ref") or arguments.get("target_message_handle") or "msg_unknown")
        sref = str(info.get("source_ref") or getattr(ctx, "conversation_ref", None) or "chat_scope")
        sha = str(info.get("content_sha256") or info.get("sha256") or hashlib.sha256(mref.encode("utf-8")).hexdigest())
        cid = str(info.get("chat_id") or getattr(ctx, "conversation_ref", None) or "chat_default")
        author = str(info.get("author") or mid)
        mark = mark_important_via_workspace_tool(
            self.store,
            studio_id=self.studio_id,
            marked_by_internal_member_id=mid,
            author_internal_member_id=author,
            source_ref=sref,
            message_ref=mref,
            source_version=int(info.get("message_revision") or 1),
            content_sha256=sha,
            chat_id=cid,
        )
        payload = {
            "status": "FOUND",
            "action": "IMPORTANT_MARKED",
            "output_type": STATE_TRIGGERS_RESULT_TYPE,
            "temp_important_id": mark["temp_important_id"],
            "mark_channel": mark["mark_channel"],
            "target_message_ref": mref,
            "_dependencies": _extract_work_deps(work),
        }
        return self._seal_if_needed(ctx, payload)

    def handle_checkin_register_topic(self, ctx: Any, arguments: dict[str, Any], work: dict[str, Any] | None = None) -> dict[str, Any]:
        mid, _ = _resolve_member_and_role(ctx)
        week_key = str(arguments.get("week_key") or time.strftime("%Y-W%W"))
        cid = str(getattr(ctx, "conversation_ref", None) or arguments.get("group_chat_id") or "oc_group_default")
        tid = str(arguments.get("thread_id") or (work or {}).get("thread_ref") or f"omt_{week_key}_{mid}")
        root_mid = str(arguments.get("root_message_id") or f"om_root_{tid}")
        rec = self.checkin_engine.register_checkin_topic(
            week_key=week_key,
            internal_member_id=mid,
            group_chat_id=cid,
            p2p_chat_id=str(arguments.get("p2p_chat_id") or f"p2p_{mid}"),
            root_message_id=root_mid,
            thread_id=tid,
            subject_scope=str(arguments.get("subject_scope") or "GENERAL_CHECKIN"),
            parent_l3_task_id=str(arguments.get("parent_task_ref") or f"l3_checkin_{week_key}"),
        )
        payload = {
            "status": "FOUND",
            "action": "CHECKIN_TOPIC_REGISTERED",
            "output_type": STATE_TRIGGERS_RESULT_TYPE,
            "checkin_id": rec["checkin_id"],
            "week_key": week_key,
            "subject_scope": rec["subject_scope"],
            "_dependencies": _extract_work_deps(work),
        }
        return self._seal_if_needed(ctx, payload)

    def _seal_if_needed(self, ctx: Any, payload: dict[str, Any]) -> dict[str, Any]:
        if self.tessera_source is not None and hasattr(self.tessera_source, "seal_result"):
            return self.tessera_source.seal_result(ctx, payload)
        return payload

    def register_on_registry(self, registry: Any) -> tuple[str, str]:
        registry.register_result_type(STATE_TRIGGERS_RESULT_TYPE)
        ref_imp = registry.register_read(
            tool_key="state_triggers.important_mark",
            tool_ref="important.mark",
            description="为话题中指定的 L1 原消息或附件补打不可变重要烙印 IMP_*（仅建指针索引，零修改 L1 原文）",
            argument_contract={"target_message_handle": "str", "note": "str?"},
            input_type="ImportantMarkRequest",
            output_type=STATE_TRIGGERS_RESULT_TYPE,
            handler=self.handle_important_mark,
            authorize=self.authorize,
            dependencies=(self.authorize,),
            descriptor_version="v4",
        )
        ref_chk = registry.register_read(
            tool_key="state_triggers.checkin_register_topic",
            tool_ref="checkin.register_topic",
            description="将当前群话题登记为成员本周打卡话题并绑定同一 L3 母任务下的连续每日 work_id 血缘链",
            argument_contract={"subject_scope": "str", "parent_task_ref": "str?", "week_key": "str?"},
            input_type="CheckinRegisterRequest",
            output_type=STATE_TRIGGERS_RESULT_TYPE,
            handler=self.handle_checkin_register_topic,
            authorize=self.authorize,
            dependencies=(self.authorize,),
            descriptor_version="v4",
        )
        return ref_imp, ref_chk


def _is_bound_work_tainted(bound_sources: Any, work: Mapping[str, Any] | None) -> bool:
    pw_dec = getattr(bound_sources, "_public_web_decorator", None)
    guard = getattr(pw_dec, "taint_guard", None)
    if guard is None or not isinstance(work, Mapping):
        return False
    wid = str(work.get("id") or "")
    rev = int(work.get("revision") or 1)
    return bool(wid and guard.is_tainted(wid, rev, work_or_messages=work))


class PersonalMemoryHostPort:
    """M03-enforced P2P host port registering `memory.patch` for Agent `MEMORY.md` read & self-collection."""

    def __init__(self, lazy_container: _LazyV1034StateContainer, bound_sources: Any) -> None:
        self._lazy = lazy_container
        self._bound_sources = bound_sources

    @property
    def vault(self) -> PersonalMemoryMarkdownVault:
        return self._lazy.personal_memory_md

    def _m03_actor(self) -> Any:
        bundle = getattr(self._bound_sources, "_v1034_bundle", None)
        return bundle.get("m03_actor") if isinstance(bundle, dict) else None

    def authorize(self, ctx: Any, phase: str) -> bool:
        if phase not in ("metadata", "invoke"):
            return False
        try:
            return _resolve_p2p_m03_vault_identity(ctx, self._m03_actor()) is not None
        except PermissionError:
            return False

    def handle_memory_patch(self, ctx: Any, arguments: dict[str, Any], work: dict[str, Any] | None = None) -> dict[str, Any]:
        actor = self._m03_actor()
        ident = resolve_m03_personal_vault_identity(
            ctx,
            db=getattr(actor, "database", None),
            app=((getattr(actor, "go", None) or {}).get("app")),
            tenant=((getattr(actor, "go", None) or {}).get("tenant")),
            target=getattr(actor, "target", None),
            require_p2p=True,
        )
        tainted = _is_bound_work_tainted(self._bound_sources, work)
        try:
            res = self.vault.apply_agent_patch(
                caller_vault_key=ident.vault_key,
                target_vault_key=ident.vault_key,
                op=str(arguments.get("op") or "READ"),
                line_id=str(arguments.get("line_id") or ""),
                condition=str(arguments.get("condition") or ""),
                directive=str(arguments.get("directive") or ""),
                chat_type=ident.chat_type,
                tainted=tainted,
            )
            return dict(res, status="FOUND", output_type=PERSONAL_MEMORY_RESULT_TYPE, _dependencies=_extract_work_deps(work))
        except PermissionError as exc:
            if str(exc) == "USER_EDIT_SOVEREIGNTY_PROTECTED_USE_PREFERENCE_CARD":
                return {
                    "status": "USER_EDIT_LOCKED_REQUIRES_CARD",
                    "action": "PROPOSE_PREFERENCE_CARD_REQUIRED",
                    "output_type": PERSONAL_MEMORY_RESULT_TYPE,
                    "hint": "该偏好属于成员本人锁定的 USER_EDIT 条目，禁止直接覆盖回退；请调用 card.propose(card_kind='PERSONAL_PREFERENCES_FORM') 发送个人偏好卡片由成员本人点击确认。",
                    "_dependencies": _extract_work_deps(work),
                }
            raise

    def register_on_registry(self, registry: Any) -> str:
        registry.register_result_type(PERSONAL_MEMORY_RESULT_TYPE)
        return registry.register_read(
            tool_key="personal_memory.patch",
            tool_ref="memory.patch",
            description="在本人私聊（M03 隔离金库）中按行读取或增量维护个人 MEMORY.md 动态习得记忆（READ/ADD/REPLACE/DELETE；USER_EDIT 锁定项受主权保护不可直接覆盖）",
            argument_contract={"op": "str", "condition": "str?", "directive": "str?", "line_id": "str?"},
            input_type="PersonalMemoryPatchRequest",
            output_type=PERSONAL_MEMORY_RESULT_TYPE,
            handler=self.handle_memory_patch,
            authorize=self.authorize,
            dependencies=(self.authorize,),
            descriptor_version="v4",
        )


class PersonaStyleHostPort:
    """Pluggable Personal-Edition-only P2P host port registering `style.patch` (`STYLE.md`)."""

    def __init__(self, lazy_container: _LazyV1034StateContainer, bound_sources: Any) -> None:
        self._lazy = lazy_container
        self._bound_sources = bound_sources

    @property
    def vault(self) -> PersonaStyleMarkdownVault:
        return self._lazy.persona_style_md

    def _m03_actor(self) -> Any:
        bundle = getattr(self._bound_sources, "_v1034_bundle", None)
        return bundle.get("m03_actor") if isinstance(bundle, dict) else None

    def authorize(self, ctx: Any, phase: str) -> bool:
        if phase not in ("metadata", "invoke"):
            return False
        actor = self._m03_actor()
        if resolve_edition_mode(actor) != EDITION_PERSONAL:
            return False
        try:
            return _resolve_p2p_m03_vault_identity(ctx, actor) is not None
        except PermissionError:
            return False

    def handle_style_patch(self, ctx: Any, arguments: dict[str, Any], work: dict[str, Any] | None = None) -> dict[str, Any]:
        actor = self._m03_actor()
        edition = resolve_edition_mode(actor)
        if edition != EDITION_PERSONAL:
            raise PermissionError("EDITION_ENTERPRISE_FORBIDS_AI_STYLE_CUSTOMIZATION")
        ident = resolve_m03_personal_vault_identity(
            ctx,
            db=getattr(actor, "database", None),
            app=((getattr(actor, "go", None) or {}).get("app")),
            tenant=((getattr(actor, "go", None) or {}).get("tenant")),
            target=getattr(actor, "target", None),
            require_p2p=True,
        )
        tainted = _is_bound_work_tainted(self._bound_sources, work)
        res = self.vault.apply_style_patch(
            edition_mode=edition,
            caller_vault_key=ident.vault_key,
            target_vault_key=ident.vault_key,
            op=str(arguments.get("op") or "READ"),
            line_id=str(arguments.get("line_id") or ""),
            condition=str(arguments.get("condition") or ""),
            directive=str(arguments.get("directive") or ""),
            chat_type=ident.chat_type,
            tainted=tainted,
        )
        return dict(res, status="FOUND", output_type=PERSONA_STYLE_RESULT_TYPE, _dependencies=_extract_work_deps(work))

    def register_on_registry(self, registry: Any) -> str:
        registry.register_result_type(PERSONA_STYLE_RESULT_TYPE)
        return registry.register_read(
            tool_key="persona_style.patch",
            tool_ref="style.patch",
            description="个人版专属可插拔工具（仅限 PERSONAL 模式本人私聊）：读取或按主人要求增删改 STYLE.md 中的 AI 自身表达风格与语气规则（Harness 每轮自动注入）",
            argument_contract={"op": "str", "condition": "str?", "directive": "str?", "line_id": "str?"},
            input_type="PersonaStylePatchRequest",
            output_type=PERSONA_STYLE_RESULT_TYPE,
            handler=self.handle_style_patch,
            authorize=self.authorize,
            dependencies=(self.authorize,),
            descriptor_version="v4",
        )


def _sync_external_vault_mutation_to_l1(
    vault_obj: Any,
    vault_key: str,
    binding: Any,
    ctx: Any,
    event_prefix: str,
) -> None:
    ext_ev = vault_obj.pop_pending_external_l1_raw_event(vault_key)
    if ext_ev is None:
        return
    try:
        append_memory_mutation_to_p2p_l1_shard(
            binding,
            ctx,
            event_id=f"{event_prefix}_{vault_key}_{ext_ev['mutation_seq']}",
            mutation_text=ext_ev["l1_raw_text"],
            now_ms=int(time.time() * 1000),
        )
    except Exception:
        pass


class _LtmRevealHolder:
    def __init__(self, prior: list[str] | None = None) -> None:
        self._revealed_ltm_facets: set[str] = set(prior or ())

    def register_ltm_facet(self, facet_name: str, *, internal_member_id: str, score: float = 0.0) -> str:
        self._revealed_ltm_facets.add(facet_name)
        return f"LTM{len(self._revealed_ltm_facets)}"


def _slot_prepare_personal_memory_md(env: dict[str, Any]) -> None:
    pm_vault: PersonalMemoryMarkdownVault = env["bundle"]["lazy"].personal_memory_md
    vault_key: str = env["vault_key"]
    pm_vault.sync_external_disk_edits(vault_key)
    _sync_external_vault_mutation_to_l1(pm_vault, vault_key, env["binding"], env["ctx"], "disk_edit")
    compiled = pm_vault.compile_qwen_xml_tail_delta(
        vault_key=vault_key,
        user_prompt=env["user_text"] or "",
        edition_mode=env["edition"],
    )
    xml = compiled.get("tail_delta_xml") or ""
    if xml:
        env["work_obj"]["_v1035_personal_memory_tail_delta"] = xml
    else:
        env["work_obj"].pop("_v1035_personal_memory_tail_delta", None)


def _slot_persist_personal_memory_md(env: dict[str, Any]) -> list[dict[str, Any]]:
    pending = env["work_obj"].get("_pending_personal_md_patches")
    if not isinstance(pending, list) or not pending:
        return []
    pm_vault: PersonalMemoryMarkdownVault = env["bundle"]["lazy"].personal_memory_md
    vkey: str = env["vault_key"]
    out: list[dict[str, Any]] = []
    while pending:
        item = pending.pop(0)
        if isinstance(item, Mapping):
            out.append(
                pm_vault.apply_agent_patch(
                    caller_vault_key=vkey,
                    target_vault_key=vkey,
                    op=str(item.get("op") or "ADD"),
                    line_id=str(item.get("line_id") or ""),
                    condition=str(item.get("condition") or item.get("name") or "习得偏好"),
                    directive=str(item.get("directive") or item.get("body") or ""),
                    chat_type="p2p",
                    tainted=env["tainted"],
                )
            )
    return out


def _slot_prepare_persona_style_md(env: dict[str, Any]) -> None:
    ps_vault: PersonaStyleMarkdownVault = env["bundle"]["lazy"].persona_style_md
    vault_key: str = env["vault_key"]
    ps_vault.sync_external_disk_edits(vault_key)
    _sync_external_vault_mutation_to_l1(ps_vault, vault_key, env["binding"], env["ctx"], "style_disk_edit")
    compiled = ps_vault.compile_qwen_style_xml(edition_mode=env["edition"], vault_key=vault_key)
    xml = compiled.get("tail_delta_xml") or ""
    if xml:
        env["work_obj"]["_v1036_persona_style_tail_delta"] = xml
    else:
        env["work_obj"].pop("_v1036_persona_style_tail_delta", None)


def _slot_persist_persona_style_md(env: dict[str, Any]) -> list[dict[str, Any]]:
    pending = env["work_obj"].get("_pending_persona_style_patches")
    if not isinstance(pending, list) or not pending:
        return []
    ps_vault: PersonaStyleMarkdownVault = env["bundle"]["lazy"].persona_style_md
    vkey: str = env["vault_key"]
    out: list[dict[str, Any]] = []
    while pending:
        item = pending.pop(0)
        if isinstance(item, Mapping):
            out.append(
                ps_vault.apply_style_patch(
                    edition_mode=env["edition"],
                    caller_vault_key=vkey,
                    target_vault_key=vkey,
                    op=str(item.get("op") or "ADD"),
                    line_id=str(item.get("line_id") or ""),
                    condition=str(item.get("condition") or item.get("name") or "全局表达风格"),
                    directive=str(item.get("directive") or item.get("body") or ""),
                    chat_type="p2p",
                    tainted=env["tainted"],
                )
            )
    return out


def _slot_prepare_person_vault_ltm(env: dict[str, Any]) -> None:
    user_text: str = env["user_text"]
    if not user_text:
        return
    work_obj: dict[str, Any] = env["work_obj"]
    ltm: PersonVaultLTM = env["bundle"]["lazy"].person_vault_ltm
    dummy_reg = _LtmRevealHolder(work_obj.get("_revealed_ltm_facets_list"))
    rev_out = ltm.reveal_facets_for_turn(internal_member_id=env["vault_key"], user_prompt=user_text, registry=dummy_reg)
    work_obj["_revealed_ltm_facets_list"] = sorted(dummy_reg._revealed_ltm_facets)
    if rev_out.get("tail_delta_block"):
        work_obj["_v1034_ltm_tail_delta"] = rev_out["tail_delta_block"]
    work_obj["_v1034_cross_topic_tail_delta"] = build_cross_topic_f0_tail_cue(
        env["jpath"],
        user_text=user_text,
        active_ctx_id=str(work_obj.get("_active_ctx_id") or ""),
        embed_fn=env["bundle"].get("embed_fn"),
    )


def _slot_persist_person_vault_ltm(env: dict[str, Any]) -> list[dict[str, Any]]:
    pending = env["work_obj"].get("_pending_long_term_facets")
    if not isinstance(pending, list) or not pending:
        return []
    ltm: PersonVaultLTM = env["bundle"]["lazy"].person_vault_ltm
    vkey: str = env["vault_key"]
    out: list[dict[str, Any]] = []
    while pending:
        item = pending.pop(0)
        if isinstance(item, Mapping) and item.get("facet") and item.get("body"):
            out.append(
                ltm.write_facet(
                    caller_internal_member_id=vkey,
                    target_internal_member_id=vkey,
                    facet=str(item["facet"]),
                    content=str(item["body"]),
                    append=True,
                    tainted=env["tainted"],
                )
            )
    return out


def _slot_prepare_habit_cadence_hint(env: dict[str, Any]) -> None:
    """WP-42-6 + FIX-43.8-4: P2P-only <=240B habit cadence tail hint (`consume_cooldown=False` until turn settlement)."""
    work_obj: dict[str, Any] = env["work_obj"]
    if env.get("tainted") or not env.get("vault_key"):
        work_obj.pop("_v1042_habit_cadence_tail_delta", None)
        return
    from xcsoa_runtime.workspace.habit_cadence_engine import HabitCadenceEngine, MAX_HINT_BYTES
    vault_root = Path(env["bundle"]["vault_root"])
    eng = HabitCadenceEngine(vault_root / "PersonVault" / str(env["vault_key"]))
    res = eng.evaluate_habit_cadence_hint(
        now_ms=int(env.get("now_ms") or 0), chat_type="p2p", tainted=False, max_bytes=MAX_HINT_BYTES, consume_cooldown=False,
    )
    if res.get("eligible") and res.get("hint_block"):
        work_obj["_v1042_habit_cadence_tail_delta"] = str(res["hint_block"])
        work_obj["_v1042_habit_cadence_pattern_key"] = str(res.get("pattern_key") or "")
        work_obj["_v1042_habit_cadence_target_label"] = str(res.get("recurring_target_label") or "")
        return
    work_obj.pop("_v1042_habit_cadence_tail_delta", None)


def _extract_visible_turn_answer_text(work_obj: Mapping[str, Any], result: Any) -> str:
    if isinstance(result, Mapping):
        acc = result.get("accepted_visible_result")
        ans = result.get("answer") or (acc.get("answer") if isinstance(acc, Mapping) else "")
        if ans:
            return str(ans)
    w_res = work_obj.get("result")
    return str(w_res.get("answer") or "") if isinstance(w_res, Mapping) else ""


def _did_turn_actually_use_habit_hint(work_obj: Mapping[str, Any], result: Any, target_label: str) -> bool:
    status = str((result or {}).get("status") or "") if isinstance(result, Mapping) else ""
    if status in ("HOLD", "FAILED", "STOPPED"):
        return False
    if work_obj.get("_v1042_habit_hint_emitted"):
        return True
    ans = _extract_visible_turn_answer_text(work_obj, result)
    tokens = [seg for seg in re.findall(r"[一-鿿]{2,}|[A-Za-z0-9_]{3,}", str(target_label or "")) if len(seg) >= 2]
    return bool(ans and any(tok[:2] in ans for tok in tokens[:4]))


def _slot_persist_habit_cadence_hint(env: dict[str, Any]) -> list[dict[str, Any]]:
    """FIX-43.8-4: Consume daily 1/day habit cooldown ONLY when turn finished cleanly and answer referenced the hint."""
    work_obj: dict[str, Any] = env["work_obj"]
    pkey = str(work_obj.get("_v1042_habit_cadence_pattern_key") or "").strip()
    label = str(work_obj.get("_v1042_habit_cadence_target_label") or "").strip()
    if env.get("tainted") or not env.get("vault_key") or not pkey or not work_obj.get("_v1042_habit_cadence_tail_delta"):
        return []
    if not _did_turn_actually_use_habit_hint(work_obj, env.get("result"), label):
        return []
    from xcsoa_runtime.workspace.habit_cadence_engine import HabitCadenceEngine
    eng = HabitCadenceEngine(Path(env["bundle"]["vault_root"]) / "PersonVault" / str(env["vault_key"]))
    committed = eng.commit_triggered_hint(pkey, now_ms=int(env.get("now_ms") or 0))
    return [{"slot_id": "habit_cadence_hint", "pattern_key": pkey, "cooldown_committed": committed}] if committed else []


def _slot_prepare_upcoming_trigger_countdown_hint(env: dict[str, Any]) -> None:
    """FIX-43.1-8: P2P-only <=240B upcoming <=7d trigger countdown tail hint (0B in group or WEB_TAINTED)."""
    work_obj: dict[str, Any] = env["work_obj"]
    if env.get("tainted") or not env.get("vault_key"):
        work_obj.pop("_v1043_upcoming_countdown_tail_delta", None)
        return
    from xcsoa_runtime.workspace.upcoming_trigger_countdown import (
        MAX_COUNTDOWN_HINT_BYTES,
        evaluate_upcoming_trigger_countdown_hint,
    )
    vault_dir = Path(env["bundle"]["vault_root"]) / "PersonVault" / str(env["vault_key"])
    root_env = work_obj.get("_root_envelope")
    is_iso_personal = str(getattr(root_env, "scope_class", "") or "") == "P2P_ISOLATED_PERSONAL" or str(env["vault_key"]).endswith("__PERSONAL")
    res = evaluate_upcoming_trigger_countdown_hint(
        person_vault_dir=vault_dir,
        journal_root=env.get("jpath"),
        eff_actor=env.get("eff_actor"),
        binding=env.get("binding"),
        ctx=env.get("ctx"),
        bundle=env.get("bundle"),
        chat_type="p2p",
        tainted=False,
        isolated_personal=is_iso_personal,
        now_ms=int(env.get("now_ms") or 0),
        max_bytes=MAX_COUNTDOWN_HINT_BYTES,
    )
    if res.get("eligible") and res.get("hint_block"):
        work_obj["_v1043_upcoming_countdown_tail_delta"] = str(res["hint_block"])
        work_obj["_v1043_upcoming_countdown_item_id"] = str(res.get("item_id") or "")
        return
    work_obj.pop("_v1043_upcoming_countdown_tail_delta", None)


def _register_builtin_turn_context_slots() -> None:
    GLOBAL_TURN_CONTEXT_SLOTS.register(
        TurnContextSlotSpec(
            slot_id="personal_memory_md",
            tail_key="_v1035_personal_memory_tail_delta",
            pending_work_key="_pending_personal_md_patches",
            allowed_editions=frozenset({EDITION_ENTERPRISE, EDITION_PERSONAL}),
            allowed_chat_types=frozenset({"p2p"}),
            prepare_fn=_slot_prepare_personal_memory_md,
            persist_fn=_slot_persist_personal_memory_md,
        )
    )
    GLOBAL_TURN_CONTEXT_SLOTS.register(
        TurnContextSlotSpec(
            slot_id="persona_style_md",
            tail_key="_v1036_persona_style_tail_delta",
            pending_work_key="_pending_persona_style_patches",
            allowed_editions=frozenset({EDITION_PERSONAL}),
            allowed_chat_types=frozenset({"p2p"}),
            tool_schemas=(STYLE_PATCH_TOOL_SCHEMA,),
            prepare_fn=_slot_prepare_persona_style_md,
            persist_fn=_slot_persist_persona_style_md,
        )
    )
    GLOBAL_TURN_CONTEXT_SLOTS.register(
        TurnContextSlotSpec(
            slot_id="person_vault_ltm",
            tail_key="_v1034_ltm_tail_delta",
            pending_work_key="_pending_long_term_facets",
            extra_work_keys=("_revealed_ltm_facets_list",),
            allowed_editions=frozenset({EDITION_ENTERPRISE, EDITION_PERSONAL}),
            allowed_chat_types=frozenset({"p2p"}),
            prepare_fn=_slot_prepare_person_vault_ltm,
            persist_fn=_slot_persist_person_vault_ltm,
        )
    )
    GLOBAL_TURN_CONTEXT_SLOTS.register(
        TurnContextSlotSpec(
            slot_id="habit_cadence_hint",
            tail_key="_v1042_habit_cadence_tail_delta",
            extra_work_keys=("_v1042_habit_cadence_pattern_key", "_v1042_habit_cadence_target_label"),
            allowed_editions=frozenset({EDITION_ENTERPRISE, EDITION_PERSONAL}),
            allowed_chat_types=frozenset({"p2p"}),
            scope_policy="P2P_ONLY",
            max_bytes=240,
            allowed_phases=frozenset({"STEP_1_INITIAL"}),
            purge_on_web_taint=True,
            prepare_fn=_slot_prepare_habit_cadence_hint,
            persist_fn=_slot_persist_habit_cadence_hint,
        )
    )
    GLOBAL_TURN_CONTEXT_SLOTS.register(
        TurnContextSlotSpec(
            slot_id="upcoming_trigger_countdown_hint",
            tail_key="_v1043_upcoming_countdown_tail_delta",
            extra_work_keys=("_v1043_upcoming_countdown_item_id",),
            allowed_editions=frozenset({EDITION_ENTERPRISE, EDITION_PERSONAL}),
            allowed_chat_types=frozenset({"p2p"}),
            scope_policy="P2P_ONLY",
            max_bytes=240,
            allowed_phases=frozenset({"STEP_1_INITIAL"}),
            purge_on_web_taint=True,
            prepare_fn=_slot_prepare_upcoming_trigger_countdown_hint,
        )
    )


_register_builtin_turn_context_slots()


def _make_turn_memo_embed_fn(embed_fn: Callable[[str], list[float]] | None) -> Callable[[str], list[float]]:
    """Bounded 8-entry memoizing embedder so `:1234` is invoked at most once per unique query per turn."""
    memo: dict[str, list[float]] = {}

    def _memo_embed(text: str) -> list[float]:
        key = str(text or "")
        cached = memo.get(key)
        if cached is not None:
            return cached
        vec = safe_embed_768_or_fallback(key, embed_fn)
        if len(memo) >= 8:
            memo.pop(next(iter(memo)), None)
        memo[key] = vec
        return vec

    return _memo_embed


def install_v1034_ports_on_scope(
    bound_sources: Any,
    registry: Any,
    journal: Any,
    *,
    vault_root: Path | str | None,
    studio_id: str = "studio_default",
    embed_fn: Callable[[str], list[float]] | None = None,
) -> dict[str, Any]:
    """Single-call production installer wiring L4SkillHostPort, StateTriggersHostPort, PersonalMemoryHostPort, PersonaStyleHostPort, and LTM."""
    base_dir = Path(vault_root) if vault_root is not None else Path(journal.root).parent.parent
    eff_embed = _make_turn_memo_embed_fn(embed_fn)
    skill_vault = L4SkillVault(base_dir, studio_id=studio_id, embed_fn=eff_embed)
    bundle: dict[str, Any] = {
        "vault_root": base_dir,
        "skill_vault": skill_vault,
        "embed_fn": eff_embed,
        "m03_actor": None,
    }

    def _resolve_skill_member(ctx_obj: Any) -> tuple[str, str]:
        mid, role = _resolve_member_and_role(ctx_obj, bundle.get("m03_actor"))
        eff_role = "BOSS" if str(role or "").upper() in ("OWNER", "OWNER", "BOSS", "FOUNDER") else str(role or "MEMBER").upper()
        return mid, eff_role

    skill_port = L4SkillHostPort(skill_vault, resolve_member_fn=_resolve_skill_member)
    skill_port.register_on_registry(registry)

    lazy = _LazyV1034StateContainer(base_dir, studio_id, eff_embed)
    st_port = StateTriggersHostPort(lazy, studio_id=studio_id)
    st_port.register_on_registry(registry)

    pm_port = PersonalMemoryHostPort(lazy, bound_sources)
    pm_port.register_on_registry(registry)

    ps_port = PersonaStyleHostPort(lazy, bound_sources)
    ps_port.register_on_registry(registry)

    gr_port = GrowthReportHostPort(lazy, bound_sources, journal)
    gr_port.register_on_registry(registry)

    bundle.update({
        "skill_port": skill_port,
        "lazy": lazy,
        "state_triggers_port": st_port,
        "personal_memory_port": pm_port,
        "persona_style_port": ps_port,
        "growth_report_port": gr_port,
    })
    bound_sources._v1034_bundle = bundle
    _bind_f0_linkage_provider_if_present(bound_sources, bundle, journal)
    return bundle


def _bind_f0_linkage_provider_if_present(bound_sources: Any, bundle: dict[str, Any], journal: Any) -> None:
    prep_svc = getattr(bound_sources, "_preprocessing_service", None)
    if prep_svc is None:
        return
    prep_svc.f0_linkage_context_provider = lambda scope_ref, _b: _build_live_f0_linkage_context(bound_sources, bundle, journal, scope_ref)


def _build_live_f0_linkage_context(bound_sources: Any, bundle: dict[str, Any], journal: Any, scope_ref: Any) -> dict[str, Any]:
    from xcsoa_runtime.evaluation.laya_flywheel.shadow_tap import resolve_flywheel_root
    from xcsoa_runtime.workspace.habit_cadence_engine import HabitCadenceEngine
    eff_actor = bundle.get("m03_actor")
    ctx_fn = getattr(bound_sources, "context", None)
    ctx_obj = ctx_fn() if callable(ctx_fn) else None
    ident = _resolve_p2p_m03_vault_identity(ctx_obj, eff_actor) if ctx_obj is not None else None
    vroot = Path(bundle["vault_root"])
    habit_eng = HabitCadenceEngine(vroot / "PersonVault" / ident.vault_key) if ident is not None else None
    ctrl = getattr(getattr(journal, "_schema_runtime", None), "controller", None)
    return {
        "journal_root": getattr(journal, "root", None),
        "scope_ref": str(scope_ref or ""),
        "chat_type": "p2p" if ident is not None else "group",
        "habit_cadence_engine": habit_eng,
        "host_handle_registry": getattr(ctrl, "_active_handle_registry", None),
        "flywheel_root": resolve_flywheel_root(),
    }


def _mirror_known_epochs_to_work(work_obj: dict[str, Any], epochs: list[dict[str, Any]]) -> dict[str, Any]:
    active_ep = next((ep for ep in reversed(epochs) if ep.get("status") == "ACTIVE"), epochs[-1])
    work_obj["_known_context_epochs"] = [
        {
            "context_id": str(ep.get("context_id") or ""),
            "status": str(ep.get("status") or ""),
            "summary_brief": str(ep.get("summary_brief") or "")[:160],
            "turn_count": int(ep.get("turn_count") or 0),
        }
        for ep in epochs[-12:]
        if ep.get("context_id")
    ]
    work_obj["_active_context_summary"] = str(active_ep.get("summary_brief") or "")[:160]
    return active_ep


def sync_public_web_taint_across_ctx_epochs(
    journal_root: Path | str | None,
    work_id: str,
    work_obj: dict[str, Any] | None,
    pw_decorator: Any = None,
) -> bool:
    """Release inherited `WEB_TAINTED` lock cleanly when `1-Work-to-N-Contexts` folds/switches to a new `CTX_{k+1}`."""
    if not isinstance(work_obj, dict) or journal_root is None:
        return False
    epochs = list_context_epochs(Path(journal_root))
    if not epochs:
        return False
    active_ep = _mirror_known_epochs_to_work(work_obj, epochs)
    cur_ctx = str(active_ep.get("context_id") or "")
    folded_count = sum(1 for ep in epochs if ep.get("status") == "FOLDED")
    prev_ctx = str(work_obj.get("_active_ctx_id") or "")
    prev_folded = int(work_obj.get("_seen_folded_epoch_count") or 0)
    work_obj["_active_ctx_id"] = cur_ctx
    work_obj["_seen_folded_epoch_count"] = folded_count

    epoch_switched = (bool(prev_ctx) and cur_ctx != prev_ctx) or (folded_count > prev_folded)
    if not epoch_switched:
        return False
    cur_rev = int(work_obj.get("revision") or 1)
    work_obj["_taint_cleared_before_revision"] = cur_rev
    guard = getattr(pw_decorator, "taint_guard", None)
    if guard is not None and hasattr(guard, "clear_work_taint_on_clean_handoff"):
        guard.clear_work_taint_on_clean_handoff(work_id)
    return True


def build_cross_topic_f0_tail_cue(
    journal_root: Path | str | None,
    *,
    user_text: str,
    active_ctx_id: str = "",
    embed_fn: Callable[[str], list[float]] | None = None,
    min_similarity: float = 0.80,
) -> str:
    """Emit a lightweight `tail_delta` cue when a prior folded `CTX*` topic strongly matches (`sim >= 0.80`) current user_text."""
    q = (user_text or "").strip()
    if len(q) < 4 or journal_root is None:
        return ""
    epochs = [
        ep for ep in list_context_epochs(Path(journal_root))
        if ep.get("context_id") and str(ep.get("context_id")) != active_ctx_id and str(ep.get("summary_brief") or "").strip()
    ]
    if not epochs:
        return ""
    q_vec = safe_embed_768_or_fallback(q, embed_fn)
    scored: list[tuple[float, str, str]] = []
    for ep in epochs[-12:]:
        cid = str(ep["context_id"])
        brief = str(ep.get("summary_brief") or "").strip()
        sim = _cosine(q_vec, safe_embed_768_or_fallback(brief, embed_fn))
        if sim >= min_similarity:
            scored.append((sim, cid, brief[:72]))
    if not scored:
        return ""
    scored.sort(key=lambda x: x[0], reverse=True)
    top_lines = [f"{cid}（相关度={sim:.2f}）：{brief}" for sim, cid, brief in scored[:2]]
    return "[跨话题高相关历史线索提示｜可按需调用 context.search(expand_handles=[...]) 展开] " + "；".join(top_lines)


_DESENSITIZED_DOMAIN_SLOT_TABLE: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("fitness_training", "力量与体能训练打卡", ("训练", "健身", "力量", "有氧", "推拉", "深蹲", "跑步", "拉伸")),
    ("nutrition_diet", "饮食控糖与营养记录", ("饮食", "控糖", "蛋白", "晚餐", "午餐", "早餐", "热量", "鸡胸")),
    ("sleep_routine", "作息与睡眠节律", ("睡觉", "早睡", "起床", "午休", "作息", "熬夜")),
    ("weekly_reflection", "周报与阶段复盘", ("周报", "复盘", "总结", "规律", "进展")),
    ("document_reading", "文档与资料查阅", ("文档", "报告", "大纲", "预算", "合同", "pdf", "docx", "xlsx")),
    ("schedule_reminder", "日程与提醒安排", ("提醒", "日程", "日历", "开会", "截止", "打卡")),
)

_META_OR_EXPORT_TOOL_REFS: frozenset[str] = frozenset({
    "toolbox.unlock",
    "plan.map",
    "memory.save",
    "memory.patch",
    "style.patch",
    "controlled-document-export",
    "export-controlled-document",
})


def _match_desensitized_domain_slot(text: str) -> tuple[str, str]:
    low = str(text or "").casefold()
    matched = [(fam, lbl) for fam, lbl, kws in _DESENSITIZED_DOMAIN_SLOT_TABLE if low and any(k in low for k in kws)]
    return matched[0] if matched else ("", "")


def _derive_desensitized_cue_signature(user_text: str, work_obj: Mapping[str, Any], chat_type: str) -> tuple[str, str]:
    """Compute privacy-safe `(cue_signature, intent_cluster)` from grammar & domain slots without storing raw text."""
    from xcsoa_runtime.evaluation.laya_flywheel.shadow_tap import compute_cue_signature
    from xcsoa_runtime.tessera.grammar_manifest import get_compiled_pattern
    txt = str(user_text or "").strip()
    dom_fam, _dom_lbl = _match_desensitized_domain_slot(txt)
    slot_specs = (
        ("question", "self_contained_question_regex"),
        ("action", "underspecified_action_fragment_regex"),
        ("continuation", "cross_day_continuation_cues_regex"),
        ("topic_reset", "explicit_topic_reset_regex"),
    )
    slots = [
        tag for tag, key in slot_specs
        if txt and get_compiled_pattern("short_turn_grammar", key).search(txt)
    ]
    slots.extend([s for s in (dom_fam, f"chat:{chat_type}") if s])
    if any(isinstance(i, Mapping) and i.get("resources") for i in (work_obj.get("inputs") or ())):
        slots.append("has_resources")
    explicit_cluster = str(work_obj.get("_intent_cluster") or dom_fam or "").strip()
    intent_cluster = explicit_cluster or (slots[0] if len(slots) > 1 else "general_turn")
    return compute_cue_signature(intent_cluster, slots), intent_cluster


def _resolve_canonical_dream_scope(ctx: Any, work_obj: Mapping[str, Any], jpath: Any) -> str:
    return str(
        work_obj.get("_dream_scope_id")
        or getattr(ctx, "scope_id", "")
        or getattr(ctx, "conversation_ref", "")
        or getattr(ctx, "chat_id", "")
        or (Path(jpath).parent.name if jpath is not None else "")
        or work_obj.get("id")
        or ""
    )


def _cache_turn_query_vec_768_once(
    work_obj: dict[str, Any],
    user_text: str,
    embed_fn: Callable[[str], list[float]] | None,
) -> list[float]:
    txt = str(user_text or "").strip()
    if not txt:
        return []
    sig = hashlib.sha256(txt.encode("utf-8")).hexdigest()[:16]
    if work_obj.get("_turn_query_vec_text_sha") == sig and isinstance(work_obj.get("_turn_query_vec_768"), list):
        return work_obj["_turn_query_vec_768"]
    vec = embed_fn(txt) if callable(embed_fn) else safe_embed_768_or_fallback(txt)
    qvec = [round(float(x), 4) for x in vec] if isinstance(vec, (list, tuple)) else []
    work_obj["_turn_query_vec_768"] = qvec
    work_obj["_turn_query_vec_text_sha"] = sig
    return qvec


def _extract_work_lineage_spine_meta(work_obj: Mapping[str, Any]) -> dict[str, str]:
    existing = work_obj.get("_lineage_spine_meta") if isinstance(work_obj.get("_lineage_spine_meta"), Mapping) else {}
    wid = str(work_obj.get("id") or "")
    parent_wid = str(
        existing.get("parent_work_id")
        or work_obj.get("parent_work_id")
        or work_obj.get("derived_from_work_id")
        or work_obj.get("_l3_parent_work_id")
        or ""
    )
    origin_wid = str(
        existing.get("origin_work_id")
        or work_obj.get("_origin_work_id")
        or work_obj.get("_l3_origin_work_id")
        or work_obj.get("derived_from_origin_work_id")
        or parent_wid
        or wid
    )
    active_ctx = str(work_obj.get("_active_ctx_id") or existing.get("active_ctx_id") or "CTX1")
    return {"origin_work_id": origin_wid, "parent_work_id": parent_wid, "active_ctx_id": active_ctx}


def _attach_turn_cue_signature_and_dream_scope(
    work_obj: dict[str, Any],
    ctx: Any,
    user_text: str,
    jpath: Any,
    is_p2p: bool,
    now_ms: int | None,
    *,
    embed_fn: Callable[[str], list[float]] | None = None,
) -> int:
    chat_type = "p2p" if is_p2p else "group"
    cue_sig, intent_cluster = _derive_desensitized_cue_signature(user_text, work_obj, chat_type)
    work_obj["_cue_signature"] = cue_sig
    work_obj["_cue_intent_cluster"] = intent_cluster
    work_obj["_dream_scope_id"] = _resolve_canonical_dream_scope(ctx, work_obj, jpath)
    spine = _extract_work_lineage_spine_meta(work_obj)
    work_obj["_lineage_spine_meta"] = spine
    if spine["origin_work_id"]:
        work_obj["_origin_work_id"] = spine["origin_work_id"]
    if is_p2p and str(user_text or "").strip():
        _cache_turn_query_vec_768_once(work_obj, user_text, embed_fn)
    return int(now_ms if now_ms is not None else time.time() * 1000)


def _maybe_apply_habit_cadence_negative_feedback(
    bundle: Mapping[str, Any],
    ident: M03VaultIdentity | None,
    work_obj: dict[str, Any],
    user_text: str,
    *,
    tainted: bool,
    now_ms: int,
) -> bool:
    if ident is None or tainted or not str(user_text or "").strip():
        return False
    from xcsoa_runtime.tessera.grammar_manifest import get_compiled_pattern
    if not get_compiled_pattern("short_turn_grammar", "habit_cadence_decline_regex").search(str(user_text)):
        return False
    from xcsoa_runtime.workspace.habit_cadence_engine import HabitCadenceEngine
    eng = HabitCadenceEngine(Path(bundle["vault_root"]) / "PersonVault" / ident.vault_key)
    origin_wid = str((work_obj.get("_lineage_spine_meta") or {}).get("origin_work_id") or work_obj.get("_origin_work_id") or "")
    prev_pkey = str(work_obj.get("_v1042_habit_cadence_pattern_key") or "") or eng.find_recently_triggered_pattern_key(
        now_ms=now_ms, origin_work_id=origin_wid,
    )
    if not prev_pkey:
        return False
    eng.record_negative_feedback(prev_pkey, now_ms=now_ms)
    work_obj.pop("_v1042_habit_cadence_pattern_key", None)
    work_obj.pop("_v1042_habit_cadence_tail_delta", None)
    work_obj["_v1042_habit_declined_rev"] = int(work_obj.get("revision") or 1)
    return True


def _select_primary_substantive_observation(obs: list[Mapping[str, Any]]) -> tuple[Mapping[str, Any] | None, str]:
    for item in obs:
        tname = str(item.get("tool_ref") or item.get("tool_name") or "").strip()
        if tname and tname not in _META_OR_EXPORT_TOOL_REFS:
            return item, tname
    fallback = obs[0] if obs else None
    fb_name = str(fallback.get("tool_ref") or fallback.get("tool_name") or "").strip() if isinstance(fallback, Mapping) else ""
    return fallback, fb_name


def _infer_turn_domain_fallback(work_obj: Mapping[str, Any]) -> tuple[str, str]:
    inputs = [i for i in (work_obj.get("inputs") or ()) if isinstance(i, Mapping)]
    last_txt = str(inputs[-1].get("text") or "") if inputs else str(work_obj.get("goal") or "")
    return _match_desensitized_domain_slot(last_txt)


def _extract_desensitized_habit_bucket(work_obj: Mapping[str, Any]) -> tuple[str, str]:
    """FIX-43.8-3: Attribute habit bucket to first substantive tool hop or desensitized domain slot (never terminal export noise)."""
    obs = [o for o in (work_obj.get("observations") or ()) if isinstance(o, Mapping)]
    prim_obs, prim_tool = _select_primary_substantive_observation(obs)
    dom_fam, dom_lbl = _infer_turn_domain_fallback(work_obj)
    fam = prim_tool or dom_fam or str(work_obj.get("_cue_intent_cluster") or "general_turn")
    raw_label = str(work_obj.get("_habit_target_label") or "").strip()
    if not raw_label and isinstance(prim_obs, Mapping):
        args = prim_obs.get("arguments") if isinstance(prim_obs.get("arguments"), Mapping) else {}
        res = prim_obs.get("result") if isinstance(prim_obs.get("result"), Mapping) else {}
        raw_label = str(args.get("query") or res.get("representation") or res.get("scope") or prim_tool).strip()
    return fam[:48], (raw_label or dom_lbl or fam)[:48]


def _extract_turn_target_bridge_refs(work_obj: Mapping[str, Any], settled_dream: Mapping[str, Any] | None) -> list[str]:
    if isinstance(settled_dream, Mapping) and settled_dream.get("target_bridge_refs"):
        return [str(x) for x in settled_dream["target_bridge_refs"] if str(x).strip()][:16]
    refs: list[str] = []
    for ob in (work_obj.get("observations") or ()):
        if not isinstance(ob, Mapping):
            continue
        res = ob.get("result") if isinstance(ob.get("result"), Mapping) else {}
        for item in (res.get("items") or ())[:4]:
            if isinstance(item, Mapping):
                val = str(item.get("continuity_ref") or item.get("handle") or "").strip()
                if val and val not in refs:
                    refs.append(val)
    return refs[:16]


def _record_p2p_habit_cadence_observation_safe(
    bundle: Mapping[str, Any],
    ident: M03VaultIdentity | None,
    work_obj: dict[str, Any],
    *,
    tainted: bool,
    now_ms: int,
    settled_dream: Mapping[str, Any] | None = None,
) -> dict[str, Any] | None:
    cur_rev = int(work_obj.get("revision") or 1)
    if ident is None or tainted or work_obj.get("_v1042_habit_obs_recorded_rev") == cur_rev or work_obj.get("_v1042_habit_declined_rev") == cur_rev:
        return None
    has_substantive = bool(work_obj.get("observations") or work_obj.get("inputs") or str(work_obj.get("goal") or "").strip())
    if not has_substantive:
        return None
    from xcsoa_runtime.workspace.habit_cadence_engine import HabitCadenceEngine
    fam, label = _extract_desensitized_habit_bucket(work_obj)
    eng = HabitCadenceEngine(Path(bundle["vault_root"]) / "PersonVault" / ident.vault_key)
    origin_wid = str((work_obj.get("_lineage_spine_meta") or {}).get("origin_work_id") or work_obj.get("_origin_work_id") or "")
    rec = eng.record_observation(
        now_ms=now_ms,
        action_or_topic_family=fam,
        recurring_target_label=label,
        query_vec_768=work_obj.get("_turn_query_vec_768"),
        target_bridge_refs=_extract_turn_target_bridge_refs(work_obj, settled_dream),
        source_work_key=f"{work_obj.get('id') or ''}:{cur_rev}",
        origin_work_id=origin_wid,
    )
    work_obj["_v1042_habit_obs_recorded_rev"] = cur_rev
    return rec


def _record_dream_trajectory_from_turn_safe(
    binding: Any,
    bundle: Mapping[str, Any],
    ctx: Any,
    work_id: str,
    work_obj: dict[str, Any],
    eff_actor: Any,
    *,
    chat_type: str,
    result: Mapping[str, Any] | None = None,
    now_ms: int,
) -> dict[str, Any] | None:
    try:
        from xcsoa_runtime.evaluation.laya_flywheel.shadow_tap import (
            record_and_settle_work_dream_trajectory,
            resolve_dream_trajectory_root,
        )
        data_root = resolve_dream_trajectory_root(binding, bundle=bundle)
        if data_root is None:
            return None
        jpath = getattr(getattr(getattr(binding, "runtime", None), "controller", None), "journal", None)
        scope_id = _resolve_canonical_dream_scope(ctx, work_obj, getattr(jpath, "root", None))
        sel = getattr(getattr(binding, "runtime", None), "_selected_provider_profile", None)
        role = str(getattr(sel[2].config, "configured_role", "FAST")) if (sel and len(sel) >= 3) else "FAST"
        if not work_obj.get("_turn_query_vec_768"):
            raw_inputs = work_obj.get("inputs") or ()
            last_txt = str(raw_inputs[-1].get("text") or "") if (raw_inputs and isinstance(raw_inputs[-1], Mapping)) else str(work_obj.get("goal") or "")
            _cache_turn_query_vec_768_once(work_obj, last_txt, bundle.get("embed_fn"))
        settled = record_and_settle_work_dream_trajectory(
            data_root=data_root, scope_id=scope_id, work_id=work_id, work_obj=work_obj,
            chat_type=chat_type, model_role=role, result=result, outbound_sent_ok=True, now_ms=now_ms,
        )
        if settled is not None and eff_actor is not None:
            eff_actor._pending_dream_turn = work_obj.get("_pending_dream_turn_meta")
        return settled
    except Exception:
        return None


def prepare_v1034_turn_context(
    binding: Any,
    ctx: Any,
    work_id: str,
    work_obj: dict[str, Any] | None,
    user_text: str,
    *,
    pw_decorator: Any = None,
    m03_actor: Any = None,
    now_ms: int | None = None,
) -> None:
    """Zero-prefix-drift per-turn preparation driven by `GLOBAL_TURN_CONTEXT_SLOTS` table registry."""
    if not isinstance(work_obj, dict):
        return
    jroot = getattr(getattr(binding.runtime, "controller", None), "journal", None)
    jpath = getattr(jroot, "root", None)
    sync_public_web_taint_across_ctx_epochs(jpath, work_id, work_obj, pw_decorator)
    _ensure_base_work_root_envelope(binding, ctx, m03_actor, work_obj)
    from xcsoa_runtime.workspace.work_lifecycle_and_semantic_recall import prepare_post_commit_lineage_and_b2_radar
    prepare_post_commit_lineage_and_b2_radar(binding, ctx, work_id, work_obj, now_ms=now_ms)

    bundle = getattr(getattr(binding.runtime, "sources", None), "_v1034_bundle", None)
    if not isinstance(bundle, dict):
        return
    if m03_actor is not None:
        bundle["m03_actor"] = m03_actor
    eff_actor = m03_actor or bundle.get("m03_actor")
    edition = resolve_edition_mode(eff_actor)
    work_obj["_edition_mode"] = edition

    mid, _ = _resolve_member_and_role(ctx, eff_actor)
    if not mid or mid == "unknown":
        GLOBAL_TURN_CONTEXT_SLOTS.purge_disallowed_from_work(work_obj, edition=edition, chat_type="group")
        return

    is_p2p = is_p2p_personal_memory_allowed(ctx, target=getattr(eff_actor, "target", None))
    eff_now = _attach_turn_cue_signature_and_dream_scope(
        work_obj, ctx, user_text, jpath, is_p2p, now_ms, embed_fn=bundle.get("embed_fn"),
    )
    l0_md, skill_catalog = bundle["skill_vault"].render_l0_tail_catalog(
        internal_member_id=mid if is_p2p else "__group_shared_only__",
        query_text=user_text or "skill",
    )
    work_obj["_v1034_skill_l0_tail_delta"] = l0_md
    work_obj["_v1034_skill_catalog"] = list(skill_catalog or ())
    _dispatch_context_slots_prepare(bundle, binding, ctx, eff_actor, work_obj, user_text, jpath, edition, is_p2p, now_ms=eff_now)


def _extract_mounted_tool_refs_from_binding(binding: Any) -> set[str] | None:
    ctrl = getattr(getattr(binding, "runtime", None), "controller", None)
    directory = getattr(ctrl, "directory", None)
    if directory is None:
        return None
    for attr in ("handlers", "tool_refs", "tools", "_tools", "_reads"):
        raw = getattr(directory, attr, None)
        if isinstance(raw, (dict, set, frozenset, list, tuple)):
            return {str(x) for x in raw if str(x).strip()}
    return None


def _collect_m03_peer_groups_for_root_envelope(eff_actor: Any, binding: Any, ctx: Any, *, allow_cross_group: bool) -> list[str]:
    if not allow_cross_group or eff_actor is None:
        return []
    fn = getattr(eff_actor, "_collect_authorized_efile_roots", None)
    if not callable(fn):
        return []
    try:
        return [str(cid) for cid, _ in (fn(ctx, binding) or ()) if str(cid or "").strip()]
    except Exception:
        return []


def _detect_m03_dept_binding_for_actor(eff_actor: Any, eff_chat_type: str, binding: Any = None) -> tuple[bool, int, int]:
    go = getattr(eff_actor, "go", None) or {}
    epoch = int(go.get("policy_epoch") or getattr(binding, "policy_epoch", 0) or 0)
    src = getattr(eff_actor, "source", None) or {}
    tgt = getattr(binding, "target", None) or {}
    rev = int(src.get("binding_revision") or go.get("binding_revision") or epoch)
    has_dept = (eff_chat_type == "group") and (
        str(src.get("kind") or "").upper() == "DEPARTMENT" or bool(tgt.get("department_id"))
    )
    return has_dept, epoch, rev


def _get_active_contextvar_web_turn() -> Any:
    try:
        from xcsoa_ext_public_web_kb.route_gate_and_taint import get_active_public_web_turn
        return get_active_public_web_turn()
    except Exception:
        return None


def _is_guard_marking_work_tainted(guard: Any, work_obj: Mapping[str, Any]) -> bool:
    if guard is None or not hasattr(guard, "is_tainted"):
        return False
    wid = str(work_obj.get("id") or "")
    rev = int(work_obj.get("revision") or 1)
    try:
        return bool(wid and guard.is_tainted(wid, rev, work_or_messages=work_obj))
    except Exception:
        return False


def _resolve_live_work_tainted(binding: Any, work_obj: Mapping[str, Any], pw_dec: Any = None) -> bool:
    sources = getattr(getattr(binding, "runtime", None), "sources", None)
    if _is_bound_work_tainted(sources, work_obj) or bool(work_obj.get("_public_web_tainted")):
        return True
    active = _get_active_contextvar_web_turn()
    return _is_guard_marking_work_tainted(getattr(active, "taint_guard", None), work_obj) or _is_guard_marking_work_tainted(
        getattr(pw_dec, "taint_guard", None), work_obj,
    )


def _resolve_web_grant_mode_for_turn(work_obj: Mapping[str, Any], pw_dec: Any = None) -> str:
    """Distinguish FULL (`is_valid_for`) vs SNAPSHOT_ONLY (`is_valid_for_snapshot`) vs NONE (`0 elif`)."""
    wid = str(work_obj.get("id") or "")
    cur_rev = int(work_obj.get("revision") or 1)
    active = _get_active_contextvar_web_turn()
    grant = getattr(pw_dec, "grant", None) if pw_dec is not None else getattr(active, "grant", None)
    if grant is None:
        return "FULL" if (pw_dec is None and work_obj.get("_public_web_tier")) else "NONE"
    if wid and grant.is_valid_for(wid, cur_rev):
        return "FULL"
    if wid and grant.is_valid_for_snapshot(wid, cur_rev):
        return "SNAPSHOT_ONLY"
    return "NONE"


def _has_active_web_grant_for_turn(work_obj: Mapping[str, Any], pw_dec: Any = None) -> bool:
    return _resolve_web_grant_mode_for_turn(work_obj, pw_dec=pw_dec) != "NONE"


def _extract_directory_read_only_tool_refs(binding: Any, mounted_tool_refs: set[str]) -> set[str]:
    directory = getattr(getattr(getattr(binding, "runtime", None), "controller", None), "directory", None)
    registry = getattr(directory, "registry", None)
    records_fn = getattr(registry, "records", None)
    if callable(records_fn):
        return {
            str(r.tool_ref) for r in records_fn()
            if str(getattr(r, "effect", "")).upper() in ("READ", "READ_ONLY") and str(getattr(r, "tool_ref", ""))
        }
    return set(mounted_tool_refs)


def _load_overwatch_tool_names() -> tuple[str, ...]:
    try:
        from xcsoa_ext_overwatch.turn_decorator import ORDERED_OVERWATCH_TOOL_NAMES
        return tuple(ORDERED_OVERWATCH_TOOL_NAMES)
    except Exception:
        return ()


def _collect_extra_host_authorized_tool_refs(
    binding: Any,
    *,
    scope_class: str,
    mounted_tool_refs: set[str] | None,
    entered_ow: Any = None,
    tainted: bool = False,
) -> list[str]:
    """FIX-43.2-C: Allow host-authorized Overwatch tools & P2P_WORK_MEMBER non-drawer read ports safely."""
    if tainted or not mounted_tool_refs or scope_class != "P2P_WORK_MEMBER":
        return []
    from xcsoa_runtime.workspace.work_root_envelope import ALL_DRAWER_TOOL_REFS, WEB_TAINT_STRIPPED_TOOLS
    ow_names = set(_load_overwatch_tool_names())
    read_refs = _extract_directory_read_only_tool_refs(binding, mounted_tool_refs)
    extras = {
        ref for ref in (read_refs & mounted_tool_refs)
        if ref not in ALL_DRAWER_TOOL_REFS and ref not in WEB_TAINT_STRIPPED_TOOLS and ref not in ow_names and not ref.startswith("overwatch.")
    }
    if entered_ow is not None and bool(getattr(entered_ow, "authorized", False)) and bool(getattr(entered_ow, "explicit_intent", False)):
        extras.update(ow_names & mounted_tool_refs)
    return sorted(extras)


def _is_target_isolated_personal(eff_actor: Any, binding: Any = None) -> bool:
    for owner in (eff_actor, binding):
        tgt = getattr(owner, "target", None)
        mode = tgt.get("isolation_mode") if isinstance(tgt, Mapping) else getattr(tgt, "isolation_mode", None)
        if str(mode or "").upper() == "PERSONAL":
            return True
    return False


def _ensure_base_work_root_envelope(binding: Any, ctx: Any, m03_actor: Any, work_obj: dict[str, Any]) -> None:
    """Guarantee WorkRootEnvelope is minted even before _v1034_bundle or member resolution completes."""
    eff_chat = "p2p" if is_p2p_personal_memory_allowed(ctx, target=getattr(m03_actor, "target", None)) else "group"
    tainted = _resolve_live_work_tainted(binding, work_obj)
    iso = (eff_chat == "p2p") and _is_target_isolated_personal(m03_actor, binding)
    _refresh_work_root_envelope_for_turn_context(
        binding, ctx, m03_actor, work_obj, None, resolve_edition_mode(m03_actor), eff_chat, tainted,
        fallback_isolated_personal=iso,
    )


def _refresh_work_root_envelope_for_turn_context(
    binding: Any,
    ctx: Any,
    eff_actor: Any,
    work_obj: dict[str, Any],
    ident: M03VaultIdentity | None,
    edition: str,
    eff_chat_type: str,
    tainted: bool,
    *,
    web_grant_mode: str | None = None,
    entered_ow: Any = None,
    fallback_vault_key: str = "",
    fallback_isolated_personal: bool = False,
) -> None:
    from xcsoa_runtime.workspace.work_root_envelope import refresh_work_root_envelope_on_turn, resolve_work_root_scope_class
    vkey = ident.vault_key if ident is not None else fallback_vault_key
    is_iso_personal = bool(
        fallback_isolated_personal
        or vkey.endswith("__PERSONAL")
        or (eff_chat_type == "p2p" and (_is_target_isolated_personal(eff_actor, binding) or (edition == EDITION_PERSONAL and getattr(ident, "isolation_mode", "") == "PERSONAL")))
    )
    has_dept, epoch, bind_rev = _detect_m03_dept_binding_for_actor(eff_actor, eff_chat_type, binding=binding)
    own_chat = str(getattr(ctx, "conversation_ref", None) or getattr(ctx, "chat_id", None) or "")
    mounts = _extract_mounted_tool_refs_from_binding(binding)
    scope_class = resolve_work_root_scope_class(
        chat_type=eff_chat_type, is_isolated_personal_vault=is_iso_personal, has_m03_dept_binding=has_dept,
    )
    eff_web_mode = web_grant_mode or _resolve_web_grant_mode_for_turn(work_obj)
    explicit_target_lock = _is_target_isolated_personal(eff_actor, binding)
    peer_groups = _collect_m03_peer_groups_for_root_envelope(
        eff_actor, binding, ctx, allow_cross_group=(eff_chat_type == "p2p" and not is_iso_personal),
    )
    in_room_personal_groups = _collect_m03_peer_groups_for_root_envelope(
        eff_actor, binding, ctx, allow_cross_group=(eff_chat_type == "p2p" and is_iso_personal and not explicit_target_lock),
    )
    extra_tools = _collect_extra_host_authorized_tool_refs(
        binding, scope_class=scope_class, mounted_tool_refs=mounts, entered_ow=entered_ow, tainted=tainted,
    )
    refresh_work_root_envelope_on_turn(
        work_obj,
        chat_type=eff_chat_type,
        own_chat_id=own_chat,
        vault_key=vkey,
        policy_epoch=epoch,
        m03_binding_revision=bind_rev,
        is_isolated_personal_vault=is_iso_personal,
        has_m03_dept_binding=has_dept,
        mounted_tool_refs=mounts,
        authorized_peer_group_ids=peer_groups,
        in_room_personal_peer_group_ids=in_room_personal_groups,
        has_active_web_grant=(eff_web_mode != "NONE"),
        web_grant_mode=eff_web_mode,
        web_tainted=tainted,
        extra_host_authorized_tool_refs=extra_tools,
    )


def _resolve_eff_actor_for_sync(m03_actor: Any, binding: Any) -> Any:
    if m03_actor is not None:
        return m03_actor
    bundle = getattr(getattr(getattr(binding, "runtime", None), "sources", None), "_v1034_bundle", None)
    return bundle.get("m03_actor") if isinstance(bundle, Mapping) else None


def _resolve_sync_identity_and_chat_type(ctx: Any, eff_actor: Any, work_obj: Mapping[str, Any]) -> tuple[M03VaultIdentity | None, str, str, bool]:
    from xcsoa_runtime.workspace.work_root_envelope import get_work_root_envelope
    prior = get_work_root_envelope(work_obj)
    is_p2p = is_p2p_personal_memory_allowed(ctx, target=getattr(eff_actor, "target", None))
    ident = _resolve_p2p_m03_vault_identity(ctx, eff_actor) if is_p2p else None
    if ident is not None:
        return ident, "p2p", ident.vault_key, ident.vault_key.endswith("__PERSONAL")
    if is_p2p and prior is not None and prior.scope_class.startswith("P2P_"):
        return None, "p2p", prior.retrieval_mask.vault_key, (prior.scope_class == "P2P_ISOLATED_PERSONAL")
    return None, "group", "", False


def _maybe_refresh_spotlight_desk_md(work_obj: dict[str, Any]) -> None:
    if not work_obj.get("_spotlight_desk_md"):
        return
    from xcsoa_runtime.tessera.execution_loop import _refresh_v1043_spotlight_on_work
    _refresh_v1043_spotlight_on_work(work_obj)


def _maybe_resync_hinge_workbench_after_root_envelope(work_obj: dict[str, Any]) -> None:
    if not work_obj.get("_cognitive_hinge_workbench_md"):
        return
    from xcsoa_runtime.tessera.plugin_bus import CognitiveHingeWorkbench
    work_obj["_cognitive_hinge_workbench_md"] = CognitiveHingeWorkbench.render(
        work_obj,
        spotlight_summary=str(work_obj.get("_spotlight_desk_md") or ""),
    )


def _maybe_resync_spotlight_after_root_envelope(work_obj: dict[str, Any]) -> None:
    _maybe_refresh_spotlight_desk_md(work_obj)
    _maybe_resync_hinge_workbench_after_root_envelope(work_obj)


def sync_work_root_envelope_after_extension_mounts(
    m03_actor: Any,
    binding: Any,
    ctx: Any,
    work_obj: dict[str, Any] | None,
    *,
    pw_dec: Any = None,
    entered_ow: Any = None,
) -> None:
    """FIX-43.2-A/C: Re-sync WorkRootEnvelope inside `with pw_ctx, ow_ctx:` for both fresh & resumed steps."""
    if not isinstance(work_obj, dict):
        return
    eff_actor = _resolve_eff_actor_for_sync(m03_actor, binding)
    ident, eff_chat, fb_vkey, fb_iso = _resolve_sync_identity_and_chat_type(ctx, eff_actor, work_obj)
    tainted = _resolve_live_work_tainted(binding, work_obj, pw_dec=pw_dec)
    web_mode = _resolve_web_grant_mode_for_turn(work_obj, pw_dec=pw_dec)
    _refresh_work_root_envelope_for_turn_context(
        binding, ctx, eff_actor, work_obj, ident, resolve_edition_mode(eff_actor), eff_chat, tainted,
        web_grant_mode=web_mode, entered_ow=entered_ow,
        fallback_vault_key=fb_vkey, fallback_isolated_personal=fb_iso,
    )
    _maybe_resync_spotlight_after_root_envelope(work_obj)


def _dispatch_context_slots_prepare(
    bundle: dict[str, Any],
    binding: Any,
    ctx: Any,
    eff_actor: Any,
    work_obj: dict[str, Any],
    user_text: str,
    jpath: Any,
    edition: str,
    is_p2p: bool,
    *,
    now_ms: int | None = None,
) -> None:
    ident = _resolve_p2p_m03_vault_identity(ctx, eff_actor) if is_p2p else None
    eff_chat_type = "p2p" if ident is not None else "group"
    tainted = _is_bound_work_tainted(getattr(binding.runtime, "sources", None), work_obj)
    eff_now = int(now_ms if now_ms is not None else time.time() * 1000)
    _refresh_work_root_envelope_for_turn_context(binding, ctx, eff_actor, work_obj, ident, edition, eff_chat_type, tainted)
    _maybe_apply_habit_cadence_negative_feedback(bundle, ident, work_obj, user_text, tainted=tainted, now_ms=eff_now)
    slot_env = {
        "bundle": bundle,
        "binding": binding,
        "eff_actor": eff_actor,
        "ctx": ctx,
        "work_obj": work_obj,
        "vault_key": ident.vault_key if ident is not None else "",
        "user_text": user_text or "",
        "jpath": jpath,
        "edition": edition,
        "tainted": tainted,
        "phase": "STEP_1_INITIAL",
        "now_ms": eff_now,
    }
    GLOBAL_TURN_CONTEXT_SLOTS.run_prepare(slot_env, edition=edition, chat_type=eff_chat_type)


def persist_v1034_turn_artifacts(
    binding: Any,
    ctx: Any,
    work_id: str,
    work_obj: dict[str, Any] | None,
    *,
    pw_decorator: Any = None,
    m03_actor: Any = None,
    result: Mapping[str, Any] | None = None,
    now_ms: int | None = None,
) -> list[dict[str, Any]]:
    """Persist active slots strictly in M03-authenticated P2P scopes via `GLOBAL_TURN_CONTEXT_SLOTS`."""
    if not isinstance(work_obj, dict):
        return []
    bundle = getattr(getattr(binding.runtime, "sources", None), "_v1034_bundle", None)
    if not isinstance(bundle, dict):
        return []
    eff_actor = m03_actor or bundle.get("m03_actor")
    edition = resolve_edition_mode(eff_actor)
    ident = _resolve_p2p_m03_vault_identity(ctx, eff_actor)
    eff_now = int(now_ms if now_ms is not None else time.time() * 1000)
    settled_dream = _record_dream_trajectory_from_turn_safe(
        binding, bundle, ctx, work_id, work_obj, eff_actor,
        chat_type="p2p" if ident is not None else "group", result=result, now_ms=eff_now,
    )
    if ident is None:
        GLOBAL_TURN_CONTEXT_SLOTS.purge_disallowed_from_work(work_obj, edition=edition, chat_type="group", drain_pending=True)
        return []
    if edition != EDITION_PERSONAL and work_obj.pop("_pending_persona_style_patches", None):
        raise PermissionError("EDITION_ENTERPRISE_FORBIDS_AI_STYLE_CUSTOMIZATION")

    eff_pw = pw_decorator or getattr(getattr(binding.runtime, "sources", None), "_public_web_decorator", None)
    guard = getattr(eff_pw, "taint_guard", None)
    cur_rev = int(work_obj.get("revision") or 1)
    tainted = bool(guard is not None and guard.is_tainted(work_id, cur_rev, work_or_messages=work_obj))
    slot_env = {
        "bundle": bundle,
        "binding": binding,
        "eff_actor": eff_actor,
        "ctx": ctx,
        "work_obj": work_obj,
        "vault_key": ident.vault_key,
        "tainted": tainted,
        "edition": edition,
        "result": result,
        "now_ms": eff_now,
    }
    persisted = GLOBAL_TURN_CONTEXT_SLOTS.run_persist(slot_env, edition=edition, chat_type="p2p")
    _record_p2p_habit_cadence_observation_safe(
        bundle, ident, work_obj, tainted=tainted, now_ms=eff_now, settled_dream=settled_dream,
    )
    return persisted


def _select_preference_card_request(
    actor: Any,
    pm_vault: PersonalMemoryMarkdownVault,
    vault_key: str,
    explicit_req: Any,
    tainted: bool,
) -> tuple[Mapping[str, Any] | None, str]:
    if tainted:
        return None, ""
    if isinstance(explicit_req, Mapping):
        return explicit_req, "EXPLICIT_REQUEST"
    if auto_onboarding_enabled(actor) and pm_vault.should_auto_emit_onboarding_card(vault_key):
        return {"preference_form": {}, "intro_prompt": ""}, "ONBOARDING_ONCE"
    return None, ""


def emit_pending_personal_preference_card_if_p2p(
    actor: Any,
    binding: Any,
    ctx: Any,
    work_id: str,
    work_obj: dict[str, Any] | None,
    result: Mapping[str, Any] | None,
) -> dict[str, Any] | None:
    """Emit Feishu Schema 2.0 Personal Preference Card on explicit request OR per-account 1-shot onboarding."""
    if not isinstance(work_obj, dict) or not isinstance(result, Mapping) or result.get("status") != "DONE":
        return None
    explicit_req = work_obj.pop("_pending_preference_form_card", None)
    cur_rev = int(work_obj.get("revision") or 1)
    if isinstance(explicit_req, Mapping) and explicit_req.get("work_revision") is not None and int(explicit_req["work_revision"]) != cur_rev:
        explicit_req = None
    ident = _resolve_p2p_m03_vault_identity(ctx, actor)
    bundle = getattr(getattr(binding.runtime, "sources", None), "_v1034_bundle", None)
    if ident is None or not isinstance(bundle, dict):
        return None

    tainted = _is_bound_work_tainted(getattr(binding.runtime, "sources", None), work_obj)
    pm_vault: PersonalMemoryMarkdownVault = bundle["lazy"].personal_memory_md
    req, trigger_reason = _select_preference_card_request(actor, pm_vault, ident.vault_key, explicit_req, tainted)
    if req is None:
        return None

    pm_vault.mark_onboarding_card_emitted(ident.vault_key)
    return _build_and_send_p2p_preference_card(actor, binding, ctx, pm_vault, ident, work_id, work_obj, req, trigger_reason)


def _build_and_send_p2p_preference_card(
    actor: Any,
    binding: Any,
    ctx: Any,
    pm_vault: PersonalMemoryMarkdownVault,
    ident: M03VaultIdentity,
    work_id: str,
    work_obj: dict[str, Any],
    req: Mapping[str, Any],
    trigger_reason: str,
) -> dict[str, Any]:
    edition = resolve_edition_mode(actor)
    defaults = pm_vault.current_preference_form_defaults(ident.vault_key, edition_mode=edition)
    secret = str((getattr(actor, "options", None) or {}).get("personal_prefs_hmac_secret") or "xuanwu-personal-prefs-v1")
    nonce = f"{work_id}_r{work_obj.get('revision', 1)}_{uuid.uuid4().hex[:8]}"
    card = build_personal_preference_form_card(
        owner_vault_key=ident.vault_key,
        owner_open_id=ident.principal_open_id,
        chat_id=ident.conversation_ref,
        edition_mode=edition,
        current_defaults=defaults,
        proposed_overrides=req.get("preference_form") if isinstance(req.get("preference_form"), Mapping) else {},
        policy_epoch=ident.policy_epoch,
        work_id=work_id,
        nonce=nonce,
        hmac_secret=secret,
        intro_prompt=str(req.get("intro_prompt") or ""),
        trigger_reason=trigger_reason,
    )
    work_obj["_last_emitted_preference_form_card"] = card
    sent_ok = _send_p2p_interactive_card_reply(actor, binding, ctx, card, nonce)
    return {
        "card": card,
        "sent": sent_ok,
        "vault_key": ident.vault_key,
        "edition_mode": edition,
        "trigger_reason": trigger_reason,
    }


def _send_p2p_interactive_card_reply(actor: Any, binding: Any, ctx: Any, card: dict[str, Any], nonce: str) -> bool:
    from xcsoa_runtime.channels.feishu.card_scope_projector import project_and_send_scoped_interactive_card
    return project_and_send_scoped_interactive_card(
        actor, binding, ctx, card, nonce, card_family="PERSONAL_PREFERENCES_FORM",
    )


def _extract_substantive_clauses(texts: list[tuple[str, float]]) -> list[tuple[str, float]]:
    clauses: list[tuple[str, float]] = []
    seen: set[str] = set()
    for raw, weight in texts:
        for seg in _CLAUSE_SPLIT_RE.split(raw or ""):
            clean = _CLEAN_WS_RE.sub(" ", seg).strip(" ，,、：:—-·\"'“”‘’")
            norm_key = clean.lower()
            if not clean or norm_key in seen:
                continue
            seen.add(norm_key)
            is_ack = norm_key in _LOW_SIGNAL_ACK_SET or len(clean) <= 3
            clauses.append((clean, weight * (0.15 if is_ack else 1.0)))
    substantive = [(c, w) for c, w in clauses if w >= 0.5]
    return substantive if substantive else clauses


def synthesize_semantic_centroid_oneliner(
    utterances: list[tuple[str, float]],
    *,
    embed_fn: Callable[[str], list[float]] | None = None,
    polish_fn: Callable[[str], str] | None = None,
    max_chars: int = 24,
) -> tuple[str, float]:
    """Compute `:1234` 768-d Semantic Centroid (LexRank centrality) + MMR one-line topic review summary."""
    clauses = _extract_substantive_clauses(utterances)
    if not clauses:
        return "昨日沟通事项", 0.0
    vecs = [safe_embed_768_or_fallback(c, embed_fn) for c, _ in clauses]
    dim = len(vecs[0])
    centroid = [0.0] * dim
    for vec, (_, w) in zip(vecs, clauses):
        for d in range(dim):
            centroid[d] += vec[d] * w
    c_norm = math.sqrt(sum(x * x for x in centroid)) or 1.0
    centroid = [x / c_norm for x in centroid]

    scores = [_cosine(v, centroid) for v in vecs]
    best_idx = max(range(len(clauses)), key=lambda i: scores[i])
    primary = clauses[best_idx][0]
    best_score = round(float(scores[best_idx]), 4)

    summary = primary
    if len(primary) < 11 and len(clauses) > 1:
        mmr_idx = max(
            (i for i in range(len(clauses)) if i != best_idx),
            key=lambda j: 0.72 * scores[j] - 0.28 * _cosine(vecs[j], vecs[best_idx]),
        )
        secondary = clauses[mmr_idx][0]
        if secondary not in primary and scores[mmr_idx] >= 0.35:
            summary = f"{primary}·{secondary}"

    if callable(polish_fn):
        try:
            polished = _CLEAN_WS_RE.sub(" ", str(polish_fn(summary) or "")).strip()
            if 2 <= len(polished) <= max_chars:
                return polished, best_score
        except Exception:
            pass
    return summary[:max_chars], best_score


def _append_clean_work_utterance(utts: list[tuple[str, float]], raw_txt: Any, weight: float) -> None:
    from xcsoa_runtime.workspace.wire_payload_sanitizer import desensitize_wire_text_for_human_surface
    cleaned = desensitize_wire_text_for_human_surface(raw_txt, drop_pure_wire=True)
    if cleaned:
        utts.append((cleaned, weight))


def _collect_work_utterances(work: Mapping[str, Any]) -> list[tuple[str, float]]:
    utts: list[tuple[str, float]] = []
    _append_clean_work_utterance(utts, work.get("goal"), 1.25)
    for inp in work.get("inputs") or ():
        if isinstance(inp, Mapping):
            _append_clean_work_utterance(utts, inp.get("text"), 1.15)
    res_obj = work.get("result") if isinstance(work.get("result"), Mapping) else {}
    _append_clean_work_utterance(utts, str(res_obj.get("answer") or "")[:180], 1.05)
    for ob in work.get("observations") or ():
        res = ob.get("result") if isinstance(ob, Mapping) else None
        headline = str((res or {}).get("title") or (res or {}).get("skill_slug") or "") if isinstance(res, Mapping) else ""
        _append_clean_work_utterance(utts, headline, 0.85)
    return utts


_L5_PROMOTED_LEDGER_FILENAME = "f0_l5_promoted_hashes_v1.jsonl"


def _load_promoted_l5_pairs(flywheel_root: str | Path | None, scope_hash: str) -> set[tuple[str, str]]:
    if flywheel_root is None or not scope_hash:
        return set()
    ledger = Path(flywheel_root) / _L5_PROMOTED_LEDGER_FILENAME
    if not ledger.is_file():
        return set()
    seen: set[tuple[str, str]] = set()
    for ln in ledger.read_text(encoding="utf-8").splitlines():
        if not ln.strip():
            continue
        try:
            row = json.loads(ln)
        except ValueError:
            continue
        if isinstance(row, dict) and row.get("scope_hash") == scope_hash:
            seen.add((str(row.get("bundle_id") or ""), str(row.get("summary_hash") or "")))
    return seen


def _record_promoted_l5_pair(flywheel_root: str | Path | None, scope_hash: str, bundle_id: str, summary_hash: str) -> None:
    if flywheel_root is None:
        return
    ledger = Path(flywheel_root) / _L5_PROMOTED_LEDGER_FILENAME
    ledger.parent.mkdir(parents=True, exist_ok=True)
    with ledger.open("a", encoding="utf-8") as fh:
        fh.write(
            json.dumps(
                {"scope_hash": scope_hash, "bundle_id": bundle_id, "summary_hash": summary_hash},
                ensure_ascii=False,
                sort_keys=True,
            )
            + "\n"
        )


def _resolve_distilled_summary_for_l5(cand: Mapping[str, Any], derived_cache_db: str | Path | None) -> str:
    from xcsoa_runtime.workspace.progressive_recall_state_machine import (
        lookup_f0_bundle_summary_readonly,
        sanitize_distilled_f0_summary,
    )
    summary = sanitize_distilled_f0_summary(str(cand.get("summary_digest") or ""), max_chars=180)
    if summary:
        return summary
    from_cache = lookup_f0_bundle_summary_readonly(derived_cache_db, str(cand.get("bundle_id") or ""), max_chars=180)
    if from_cache:
        return from_cache
    return sanitize_distilled_f0_summary(str(cand.get("facet_tag") or cand.get("bundle_id") or ""), max_chars=180)


def _promote_p2p_high_recall_f0_to_l5(
    *,
    chat_type: str,
    scope_hash: str,
    flywheel_root: str | Path | None,
    person_vault: Any,
    vault_key: str,
    date_key: str,
    min_recall_count: int = 2,
    derived_cache_db: str | Path | None = None,
) -> list[dict[str, Any]]:
    """02:00 WP-5 Flywheel: promote high-recall P2P F0 distilled facts to personal L5 PersonVaultLTM (group=0 writes)."""
    if str(chat_type or "p2p").strip().lower() != "p2p" or not scope_hash or person_vault is None or not vault_key:
        return []
    from xcsoa_runtime.workspace.progressive_recall_state_machine import load_promotable_f0_facets_for_p2p_l5
    cands = load_promotable_f0_facets_for_p2p_l5(flywheel_root, scope_hash=scope_hash, min_recall_count=min_recall_count)
    already_promoted = _load_promoted_l5_pairs(flywheel_root, scope_hash)
    promoted: list[dict[str, Any]] = []
    for cand in cands:
        bid = str(cand["bundle_id"])
        distilled = _resolve_distilled_summary_for_l5(cand, derived_cache_db)
        shash = hashlib.sha256(f"{bid}|{distilled}".encode("utf-8")).hexdigest()[:16]
        if (bid, shash) in already_promoted:
            continue
        facet_tag_clean = str(cand["facet_tag"])[:24]
        facet_name = "projects_and_tasks"
        body = f"[{date_key}] [{facet_tag_clean}] 高频确证个人事项（累计正向召回 {cand['recall_count']} 次，锚点 {bid[:16]}）：{distilled}"
        person_vault.write_facet(
            caller_internal_member_id=vault_key,
            target_internal_member_id=vault_key,
            facet=facet_name,
            content=body,
            append=True,
            tainted=False,
        )
        already_promoted.add((bid, shash))
        _record_promoted_l5_pair(flywheel_root, scope_hash, bid, shash)
        promoted.append(
            {
                "facet": facet_name,
                "bundle_id": bid,
                "recall_count": cand["recall_count"],
                "distilled_summary": distilled,
                "summary_hash": shash,
            }
        )
    return promoted


promote_p2p_f0_facets_to_l5 = _promote_p2p_high_recall_f0_to_l5


_OVERNIGHT_DEEP_PROMPT_PATH = Path(__file__).resolve().parent.parent / "prompts" / "20_overnight_deep_ctx_summary_and_morning_lead_v1.md"


def load_overnight_deep_ctx_prompt() -> str:
    """Load declarative `02:00` `DEEP` 1-Work-N-CTX consolidation prompt (`20_*.md`) stripping YAML frontmatter."""
    if not _OVERNIGHT_DEEP_PROMPT_PATH.is_file():
        return ""
    raw = _OVERNIGHT_DEEP_PROMPT_PATH.read_text(encoding="utf-8").lstrip()
    if raw.startswith("---"):
        parts = raw.split("---", 2)
        return parts[2].strip() if len(parts) >= 3 else raw
    return raw


OVERNIGHT_CTX_CARDINALITY_TABLE: dict[tuple[bool, bool], str] = {
    (False, False): "EMPTY_NO_SUBSTANCE",
    (False, True): "EMPTY_NO_SUBSTANCE",
    (True, False): "SINGLE_OR_SPARSE_CTX",
    (True, True): "MULTI_CTX_LINKED",
}


def classify_overnight_work_ctx_cardinality(
    w_epochs: list[dict[str, Any]],
    work_utterances: list[tuple[str, float]],
) -> str:
    """Table-driven cardinality classifier: sparse or 1-CTX works collapse to 1 summary; >=2 substantive CTXs link 1-to-N."""
    total_chars = sum(len(t.strip()) for t, _ in work_utterances)
    has_substance = bool(work_utterances) and total_chars >= 2
    is_multi = len(w_epochs) >= 2 and total_chars >= 16
    return OVERNIGHT_CTX_CARDINALITY_TABLE[(has_substance, is_multi)]


def _select_epochs_for_cardinality(mode: str, w_epochs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if mode == "EMPTY_NO_SUBSTANCE":
        return []
    if mode == "SINGLE_OR_SPARSE_CTX":
        return w_epochs[-1:]
    return list(w_epochs)


def _extract_pin_ref_str(pin: Any) -> str:
    return str(pin.get("message_ref") if isinstance(pin, Mapping) else (pin or "")).strip()


def _resolve_epoch_allowed_refs_and_revs(wid: str, ep: Mapping[str, Any]) -> tuple[set[str], set[int]]:
    pins = {s for p in (ep.get("pinned_source_refs") or ()) if (s := _extract_pin_ref_str(p))}
    rev_map = ep.get("work_revisions")
    revs_raw = rev_map.get(wid) if isinstance(rev_map, Mapping) else None
    if isinstance(revs_raw, list) and revs_raw:
        return pins, {int(x) for x in revs_raw}
    span_map = ep.get("work_revision_spans")
    span = span_map.get(wid) if isinstance(span_map, Mapping) else None
    return pins, (set(range(int(span[0]), int(span[1]) + 1)) if (isinstance(span, list) and len(span) == 2) else set())


def _collect_epoch_scoped_utterances(
    wid: str,
    work: Mapping[str, Any],
    ep: Mapping[str, Any],
    fallback_utts: list[tuple[str, float]],
) -> list[tuple[str, float]]:
    pins, revs = _resolve_epoch_allowed_refs_and_revs(wid, ep)
    triage_revs = {int(x) for x in (work.get("_triage_clarify_revisions") or ()) if isinstance(x, int)}
    scoped: list[tuple[str, float]] = []
    for idx, inp in enumerate(work.get("inputs") or (), 1):
        if isinstance(inp, Mapping):
            irev = int(inp.get("work_revision") or inp.get("revision") or idx)
            mref = str(inp.get("message_ref") or "").strip()
            if (mref and mref in pins) or (irev in revs and irev not in triage_revs):
                _append_clean_work_utterance(scoped, inp.get("text"), 1.2)
    return scoped or list(fallback_utts)


def _invoke_deep_overnight_summarizer_safe(
    deep_summarize_fn: Callable[[dict[str, Any]], dict[str, Any]] | None,
    wid: str,
    work: Mapping[str, Any],
    selected_epochs: list[dict[str, Any]],
    work_utterances: list[tuple[str, float]],
) -> tuple[dict[str, str], str]:
    if not callable(deep_summarize_fn):
        return {}, ""
    from xcsoa_runtime.workspace.wire_payload_sanitizer import desensitize_wire_text_for_human_surface
    packet = {
        "work_id": wid,
        "contexts": [
            {
                "context_id": str(ep.get("context_id") or "CTX1"),
                "existing_brief": desensitize_wire_text_for_human_surface(ep.get("summary_brief") or "", drop_pure_wire=True)[:120],
                "turn_count": int(ep.get("turn_count") or 1),
                "utterances": [t[:160] for t, _ in _collect_epoch_scoped_utterances(wid, work, ep, work_utterances)[:6]],
            }
            for ep in selected_epochs
        ],
        "utterances": [t[:160] for t, _ in work_utterances[:8]],
    }
    try:
        out = deep_summarize_fn(packet) or {}
    except Exception:
        return {}, ""
    return _extract_clean_deep_overnight_map(out)


def _extract_clean_deep_overnight_map(out: Mapping[str, Any]) -> tuple[dict[str, str], str]:
    from xcsoa_runtime.workspace.wire_payload_sanitizer import desensitize_wire_text_for_human_surface
    by_cid: dict[str, str] = {}
    for item in (out.get("ctx_summaries") or ()):
        if isinstance(item, Mapping) and item.get("context_id") and item.get("one_line_summary"):
            clean_s = desensitize_wire_text_for_human_surface(item["one_line_summary"], drop_pure_wire=True)[:24]
            if clean_s:
                by_cid[str(item["context_id"]).strip()] = clean_s
    lead = desensitize_wire_text_for_human_surface(out.get("morning_greeting_lead") or "", drop_pure_wire=True)[:72]
    return by_cid, lead


def _summarize_single_epoch_record(
    jroot: Path,
    wid: str,
    work: Mapping[str, Any],
    ep: Mapping[str, Any],
    work_utterances: list[tuple[str, float]],
    deep_by_cid: Mapping[str, str],
    *,
    date_key: str,
    compact_date: str,
    embed_fn: Callable[[str], list[float]] | None,
    polish_fn: Callable[[str], str] | None,
) -> dict[str, Any]:
    from xcsoa_runtime.workspace.highlight_memory_pool import update_context_epoch_summary_brief
    from xcsoa_runtime.workspace.wire_payload_sanitizer import desensitize_wire_text_for_human_surface
    cid = str(ep.get("context_id") or "CTX1")
    rev_id = f"REV_{compact_date}_{cid}"
    ep_utts = _collect_epoch_scoped_utterances(wid, work, ep, work_utterances)
    clean_ep_brief = desensitize_wire_text_for_human_surface(ep.get("summary_brief") or "", drop_pure_wire=True)
    if clean_ep_brief:
        ep_utts.insert(0, (clean_ep_brief, 1.3))
    cent_line, cscore = synthesize_semantic_centroid_oneliner(
        ep_utts, embed_fn=embed_fn, polish_fn=polish_fn, max_chars=24,
    )
    deep_line = str(deep_by_cid.get(cid) or "").strip()
    one_liner = (deep_line or desensitize_wire_text_for_human_surface(cent_line, drop_pure_wire=True) or "昨日沟通事项")[:24]
    update_context_epoch_summary_brief(
        jroot,
        context_id=cid,
        summary_brief=one_liner,
        summary_source="OVERNIGHT_0200_DEEP" if deep_line else "OVERNIGHT_0200_CENTROID",
    )
    return {
        "review_id": rev_id,
        "context_id": cid,
        "work_id": wid,
        "date_key": date_key,
        "one_line_summary": one_liner,
        "centroid_score": cscore,
        "summary_source": "DEEP" if deep_line else "CENTROID_768D",
        "turns": int(ep.get("turn_count") or work.get("revision") or 1),
    }


def _consolidate_single_work_overnight(
    controller: Any,
    jroot: Path,
    wid: str,
    work: dict[str, Any],
    epoch_by_wid: Mapping[str, list[dict[str, Any]]],
    *,
    date_key: str,
    compact_date: str,
    embed_fn: Callable[[str], list[float]] | None,
    polish_fn: Callable[[str], str] | None,
    deep_summarize_fn: Callable[[dict[str, Any]], dict[str, Any]] | None,
) -> list[dict[str, Any]]:
    raw_epochs = epoch_by_wid.get(wid) or [
        {"context_id": str(work.get("_active_ctx_id") or "CTX1"), "turn_count": int(work.get("revision") or 1)}
    ]
    work_utterances = _collect_work_utterances(work)
    mode = classify_overnight_work_ctx_cardinality(raw_epochs, work_utterances)
    selected_epochs = _select_epochs_for_cardinality(mode, raw_epochs) or raw_epochs[-1:]
    deep_map, morning_lead = _invoke_deep_overnight_summarizer_safe(
        deep_summarize_fn, wid, work, selected_epochs, work_utterances,
    )
    work_reviews = [
        _summarize_single_epoch_record(
            jroot, wid, work, ep, work_utterances, deep_map,
            date_key=date_key, compact_date=compact_date, embed_fn=embed_fn, polish_fn=polish_fn,
        )
        for ep in selected_epochs
    ]
    _bind_overnight_work_summary_artifacts(controller, jroot, wid, work, work_reviews, mode, morning_lead, date_key)
    return work_reviews


def _bind_overnight_work_summary_artifacts(
    controller: Any,
    jroot: Path,
    wid: str,
    work: dict[str, Any],
    work_reviews: list[dict[str, Any]],
    cardinality_mode: str,
    morning_lead: str,
    date_key: str,
) -> None:
    latest = work_reviews[-1]
    latest_summary = str(latest["one_line_summary"])
    art = {
        "schema": "SESSION_ONELINER_V1",
        "work_id": wid,
        "context_id": latest["context_id"],
        "review_id": latest["review_id"],
        "date_key": date_key,
        "cardinality_mode": cardinality_mode,
        "one_line_summary": latest_summary[:20],
        "full_centroid_summary": latest_summary,
        "linked_contexts": [
            {"context_id": r["context_id"], "review_id": r["review_id"], "one_line_summary": r["one_line_summary"], "turns": r["turns"]}
            for r in work_reviews
        ],
        "morning_greeting_lead": morning_lead,
        "turns": int(work.get("revision") or 1),
    }
    rel_name = f"oneliners/{wid}-{date_key}.json"
    if not (jroot / rel_name).exists():
        controller.journal.artifact(rel_name, art, bind=True)
    work["_one_line_summary"] = latest_summary[:20]
    work["_full_centroid_summary"] = latest_summary
    work["_active_ctx_id"] = latest["context_id"]
    work["_review_id"] = latest["review_id"]
    work["_oneliner_date"] = date_key
    work["_linked_ctx_summaries"] = art["linked_contexts"]
    work["_overnight_cardinality_mode"] = cardinality_mode
    if morning_lead:
        work["_morning_greeting_lead"] = morning_lead


def consolidate_overnight_ctx_reviews(
    controller: Any,
    *,
    date_key: str,
    embed_fn: Callable[[str], list[float]] | None = None,
    polish_fn: Callable[[str], str] | None = None,
    deep_summarize_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    chat_type: str = "p2p",
    scope_hash: str = "",
    flywheel_root: str | Path | None = None,
    person_vault: Any = None,
    vault_key: str = "",
    derived_cache_db: str | Path | None = None,
) -> list[dict[str, Any]]:
    """02:00 overnight `1-Work <-> 1..N-Contexts` DEEP + `:1234` 768d Centroid consolidator (zero SQLite DDL)."""
    jroot = Path(controller.journal.root)
    compact_date = date_key.replace("-", "")
    epochs = list_context_epochs(jroot)
    reviews: list[dict[str, Any]] = []
    epoch_by_wid: dict[str, list[dict[str, Any]]] = {}
    for ep in epochs:
        for wid in ep.get("work_ids") or ():
            epoch_by_wid.setdefault(str(wid), []).append(ep)

    for wid, work in list(controller.works.items()):
        if work.get("_oneliner_date") == date_key:
            continue
        reviews.extend(
            _consolidate_single_work_overnight(
                controller, jroot, wid, work, epoch_by_wid,
                date_key=date_key, compact_date=compact_date,
                embed_fn=embed_fn, polish_fn=polish_fn, deep_summarize_fn=deep_summarize_fn,
            )
        )

    _promote_p2p_high_recall_f0_to_l5(
        chat_type=chat_type,
        scope_hash=scope_hash,
        flywheel_root=flywheel_root,
        person_vault=person_vault,
        vault_key=vault_key,
        date_key=date_key,
        derived_cache_db=derived_cache_db,
    )
    if reviews:
        rev_dir = resolve_scope_episodic_root(jroot) / "reviews"
        rev_dir.mkdir(parents=True, exist_ok=True)
        rev_file = rev_dir / f"{date_key}.json"
        rev_file.write_text(
            json.dumps({"schema": CTX_DAILY_REVIEWS_SCHEMA, "date_key": date_key, "reviews": reviews}, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    return reviews
