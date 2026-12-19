"""v1.0.36.0: Table-Driven State-Machine Context Slot Registry & Pluggable Personal Edition `STYLE.md` Engine.

SE12 R03 & Zero-`elif` Table-Driven Design:
1. `TurnContextSlotRegistry` (`GLOBAL_TURN_CONTEXT_SLOTS`): Declarative slot table replacing procedural
   `if / elif` chains across turn preparation, persistence, group-scope purging, and `tail_delta` compilation.
   Each slot declares `allowed_editions` (`{"ENTERPRISE", "PERSONAL"}` vs `{"PERSONAL"}`) and
   `allowed_chat_types` (`{"p2p"}`). Disallowed slots are automatically purged on every turn.
2. `PersonaStyleMarkdownVault` (`PersonVault/<vault_key>/STYLE.md`):
   - **Enterprise Edition (`ENTERPRISE`, default)**: Unmounted in state machine; enterprise employees have
     zero permission to customize Xuanwu's own AI expression style (`EDITION_ENTERPRISE_FORBIDS_AI_STYLE_CUSTOMIZATION`).
   - **Personal Edition (`PERSONAL`, pluggable state-machine slot)**: Same atomic line-tagged Markdown architecture
     as `MEMORY.md` (`[S01|USER_EDIT|YYYY-MM-DD]` / `[S02|AGENT_CURATED|YYYY-MM-DD]`), directly controllable
     by the LLM via `style.patch` (`READ`/`ADD`/`REPLACE`/`DELETE`) or `memory.save(scope='PERSONA_STYLE')`
     under `WEB_TAINTED` protection, with direct disk-edit L1 `raw` `USER_STYLE_MUTATION` + one-shot
     `<style_edit_signal>` and deterministic per-turn Harness `<assistant_expression_style>` XML injection
     (`0 bytes` `messages[0]` drift).
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
from typing import Any, Callable, Mapping

from xcsoa_runtime.memory.person_vault_ltm import _estimate_tokens
from xcsoa_runtime.memory.personal_memory_md import (
    MAX_LINE_DIRECTIVE_CHARS,
    _VAULT_KEY_RE,
    _atomic_write_utf8,
    _cross_platform_flock,
    _proc_lock,
    _today_iso,
    sanitize_for_qwen_xml,
)

EDITION_ENTERPRISE = "ENTERPRISE"
EDITION_PERSONAL = "PERSONAL"
SUPPORTED_EDITIONS = frozenset({EDITION_ENTERPRISE, EDITION_PERSONAL})

PERSONA_STYLE_SCHEMA = "XUANWU_PERSONA_STYLE_MD_V1"
PERSONA_STYLE_RESULT_TYPE = "PersonaStylePatchReceipt"
STYLE_DIRECTIVES_MAX_TOKENS = 240
MAX_STYLE_ENTRIES = 32

_STYLE_LINE_RE = re.compile(
    r"^\s*-\s*\[(?P<id>S\d{2,4})\|(?P<src>USER_EDIT|AGENT_CURATED)\|(?P<dt>\d{4}-\d{2}-\d{2})\]\s*"
    r"(?P<cond>[^-\n]{1,64}?)\s*->\s*(?P<dir>.+?)\s*$"
)
_STYLE_BULLET_RE = re.compile(r"^\s*[-*]\s+(?P<body>.+?)\s*$")
_STYLE_XML_STRIP_RE = re.compile(
    r"</?(?:assistant_expression_style|style_edit_signal)\b[^>]*>",
    flags=re.IGNORECASE,
)

STYLE_PATCH_TOOL_SCHEMA: dict[str, Any] = {
    "type": "function",
    "function": {
        "name": "style.patch",
        "description": "个人版专属可插拔工具（仅限 PERSONAL 模式本人私聊）：读取或按用户指令增删改 STYLE.md 中的 AI 自身表达风格与语气规则（READ/ADD/REPLACE/DELETE），修改后 Harness 每轮自动注入。",
        "parameters": {
            "type": "object",
            "properties": {
                "op": {"type": "string", "enum": ["READ", "ADD", "REPLACE", "DELETE"]},
                "line_id": {"type": "string", "description": "当 op 为 REPLACE 或 DELETE 时指定目标风格行号（如 S01）"},
                "condition": {"type": "string", "description": "适用场景或全局维度（如 全局语气 / 代码讲解风格）"},
                "directive": {"type": "string", "description": "对 AI 自身表达风格的具体要求"},
            },
            "required": ["op"],
            "additionalProperties": False,
        },
    },
}


def resolve_edition_mode(actor_or_options: Any = None) -> str:
    """Resolve active edition (`ENTERPRISE` default vs `PERSONAL`) via table lookup with zero `if/elif`."""
    opts = actor_or_options if isinstance(actor_or_options, Mapping) else (getattr(actor_or_options, "options", None) or {})
    raw = str((opts.get("edition_mode") if isinstance(opts, Mapping) else "") or os.environ.get("XUANWU_EDITION_MODE") or EDITION_ENTERPRISE).strip().upper()
    return raw if raw in SUPPORTED_EDITIONS else EDITION_ENTERPRISE


def auto_onboarding_enabled(actor: Any) -> bool:
    """True when per-account 1-shot P2P onboarding preference card is active."""
    opts = getattr(actor, "options", None)
    opts_map = opts if isinstance(opts, Mapping) else {}
    explicit = opts_map.get("auto_onboarding_preference_card")
    if isinstance(explicit, bool):
        return explicit
    if resolve_edition_mode(actor) == EDITION_PERSONAL:
        return True
    return bool(opts_map.get("enable_qwen_native_dual_track") and opts_map.get("all_omlx_single_slot_fast_35b"))


@dataclass(frozen=True)
class StyleLineEntry:
    line_id: str
    source: str
    updated_date: str
    condition: str
    directive: str

    def format_markdown_line(self) -> str:
        return f"- [{self.line_id}|{self.source}|{self.updated_date}] {self.condition} -> {self.directive}"

    def content_digest(self) -> str:
        raw = f"{self.condition.strip()}=>{self.directive.strip()}".encode("utf-8")
        return hashlib.sha256(raw).hexdigest()[:24]


def _sanitize_style_text(text: str, *, max_chars: int = MAX_LINE_DIRECTIVE_CHARS) -> str:
    stripped = _STYLE_XML_STRIP_RE.sub(" ", str(text or ""))
    return sanitize_for_qwen_xml(stripped, max_chars=max_chars)


def _next_style_id(entries: list[StyleLineEntry]) -> str:
    nums = [int(e.line_id[1:]) for e in entries if e.line_id[1:].isdigit()]
    return f"S{(max(nums) if nums else 0) + 1:02d}"


def _split_freeform_style_body(body: str) -> tuple[str, str]:
    for sep in ("->", "："):
        if sep in body:
            left, right = body.split(sep, 1)
            return (_sanitize_style_text(left, max_chars=48) or "全局表达风格"), _sanitize_style_text(right)
    return "全局表达风格", _sanitize_style_text(body)


def parse_style_markdown(raw_text: str, *, default_date: str = "2026-12-15") -> tuple[list[StyleLineEntry], bool]:
    """Parse canonical `[Sxx|SOURCE|YYYY-MM-DD] cond -> dir` lines and upgrade free-form user bullets."""
    entries: list[StyleLineEntry] = []
    upgraded = False
    for raw_ln in str(raw_text or "").splitlines():
        s = raw_ln.strip()
        if not s or s.startswith("#"):
            continue
        m = _STYLE_LINE_RE.match(s)
        if m:
            entries.append(
                StyleLineEntry(
                    line_id=m.group("id"),
                    source=m.group("src"),
                    updated_date=m.group("dt"),
                    condition=_sanitize_style_text(m.group("cond"), max_chars=48),
                    directive=_sanitize_style_text(m.group("dir"), max_chars=MAX_LINE_DIRECTIVE_CHARS),
                )
            )
            continue
        fb = _STYLE_BULLET_RE.match(s)
        if fb:
            cond, direc = _split_freeform_style_body(fb.group("body"))
            if direc:
                entries.append(StyleLineEntry(_next_style_id(entries), "USER_EDIT", default_date, cond, direc))
                upgraded = True
    return entries[:MAX_STYLE_ENTRIES], upgraded


def render_style_markdown(entries: list[StyleLineEntry], *, vault_key: str) -> str:
    lines = [
        f"# AI 表达风格账本（STYLE.md｜Personal Edition｜Vault: {vault_key}）",
        "",
        "## 生效中的表达风格指令（Harness 每轮自动注入，用户可改盘或指令 AI 通过 style.patch 更新）",
        *[e.format_markdown_line() for e in entries[:MAX_STYLE_ENTRIES]],
        "",
    ]
    return "\n".join(lines)


def _style_op_add(
    entries: list[StyleLineEntry],
    clean_id: str,
    clean_cond: str,
    clean_dir: str,
    today: str,
    actor_source: str,
) -> tuple[list[StyleLineEntry], str]:
    del clean_id
    if not clean_cond or not clean_dir:
        raise ValueError("STYLE_PATCH_ADD_REQUIRES_CONDITION_AND_DIRECTIVE")
    match_idx = next((i for i, e in enumerate(entries) if e.condition == clean_cond), -1)
    if match_idx >= 0:
        updated = list(entries)
        target_id = entries[match_idx].line_id
        updated[match_idx] = StyleLineEntry(target_id, actor_source, today, clean_cond, clean_dir)
        return updated[:MAX_STYLE_ENTRIES], target_id
    nid = _next_style_id(entries)
    return [*entries, StyleLineEntry(nid, actor_source, today, clean_cond, clean_dir)][:MAX_STYLE_ENTRIES], nid


def _style_op_replace(
    entries: list[StyleLineEntry],
    clean_id: str,
    clean_cond: str,
    clean_dir: str,
    today: str,
    actor_source: str,
) -> tuple[list[StyleLineEntry], str]:
    if not clean_dir:
        raise ValueError("STYLE_PATCH_REPLACE_REQUIRES_DIRECTIVE")
    idx = next((i for i, e in enumerate(entries) if e.line_id == clean_id), -1)
    if idx < 0:
        raise KeyError(f"STYLE_LINE_ID_NOT_FOUND:{clean_id}")
    updated = list(entries)
    eff_cond = clean_cond or entries[idx].condition
    updated[idx] = StyleLineEntry(clean_id, actor_source, today, eff_cond, clean_dir)
    return updated, clean_id


def _style_op_delete(
    entries: list[StyleLineEntry],
    clean_id: str,
    clean_cond: str,
    clean_dir: str,
    today: str,
    actor_source: str,
) -> tuple[list[StyleLineEntry], str]:
    del clean_cond, clean_dir, today, actor_source
    idx = next((i for i, e in enumerate(entries) if e.line_id == clean_id), -1)
    if idx < 0:
        raise KeyError(f"STYLE_LINE_ID_NOT_FOUND:{clean_id}")
    return [e for i, e in enumerate(entries) if i != idx], clean_id


_STYLE_WRITE_MUTATORS: dict[str, Callable[[list[StyleLineEntry], str, str, str, str, str], tuple[list[StyleLineEntry], str]]] = {
    "ADD": _style_op_add,
    "REPLACE": _style_op_replace,
    "DELETE": _style_op_delete,
}


class PersonaStyleMarkdownVault:
    """Pluggable Personal-Edition `STYLE.md` vault controllable by user or LLM and injected every turn by Harness."""

    def __init__(self, workspace_root: str | Path) -> None:
        self.workspace_root = Path(workspace_root)

    def member_dir(self, vault_key: str) -> Path:
        clean = str(vault_key or "").strip()
        if not _VAULT_KEY_RE.fullmatch(clean):
            raise PermissionError(f"INVALID_VAULT_KEY:{vault_key}")
        return self.workspace_root / "PersonVault" / clean

    def style_md_path(self, vault_key: str) -> Path:
        return self.member_dir(vault_key) / "STYLE.md"

    def _locked_dir(self, vault_key: str):
        from contextlib import contextmanager

        @contextmanager
        def _ctx():
            mdir = self.member_dir(vault_key)
            mdir.mkdir(parents=True, exist_ok=True)
            os.chmod(mdir, 0o700)
            lpath = mdir / "style_md.lock"
            with _proc_lock(str((mdir / "STYLE.md").resolve())), lpath.open("a+", encoding="utf-8") as fh, _cross_platform_flock(fh):
                yield mdir

        return _ctx()

    @staticmethod
    def _load_meta_locked(mdir: Path) -> dict[str, Any]:
        mp = mdir / "style_meta.json"
        default = {
            "schema": PERSONA_STYLE_SCHEMA,
            "mutation_seq": 0,
            "pending_signal_seq": 0,
            "last_signaled_seq": 0,
            "pending_l1_raw_seq": 0,
            "last_l1_raw_seq": 0,
            "last_sha256": "",
            "line_digests": {},
        }
        if not mp.is_file():
            return default
        try:
            loaded = json.loads(mp.read_text(encoding="utf-8"))
            return dict(default, **loaded) if isinstance(loaded, dict) else default
        except Exception:
            return default

    @staticmethod
    def _save_locked(mdir: Path, vault_key: str, entries: list[StyleLineEntry], meta: dict[str, Any]) -> str:
        rendered = render_style_markdown(entries, vault_key=vault_key)
        spath = mdir / "STYLE.md"
        _atomic_write_utf8(spath, rendered)
        os.chmod(spath, 0o600)
        sha = hashlib.sha256(rendered.encode("utf-8")).hexdigest()
        meta["last_sha256"] = sha
        meta["line_digests"] = {e.line_id: f"{e.condition} -> {e.directive}" for e in entries}
        _atomic_write_utf8(mdir / "style_meta.json", json.dumps(meta, ensure_ascii=False, indent=2) + "\n")
        return sha

    def sync_external_disk_edits(self, vault_key: str, *, now_ms: int | None = None) -> dict[str, Any]:
        today = _today_iso(now_ms)
        with self._locked_dir(vault_key) as mdir:
            spath = mdir / "STYLE.md"
            meta = self._load_meta_locked(mdir)
            if not spath.is_file():
                return {"entries": [], "meta": meta, "external_changed": False}
            raw = spath.read_text(encoding="utf-8")
            cur_sha = hashlib.sha256(raw.encode("utf-8")).hexdigest()
            entries, upgraded = parse_style_markdown(raw, default_date=today)
            prev_sha = str(meta.get("last_sha256") or "")
            if prev_sha == cur_sha and not upgraded:
                return {"entries": entries, "meta": meta, "external_changed": False}
            prev_map = dict(meta.get("line_digests") or {})
            cur_map = {e.line_id: f"{e.condition} -> {e.directive}" for e in entries}
            changed = [f"{k}: {v[:40]}" for k, v in cur_map.items() if prev_map.get(k) != v]
            removed = [k for k in prev_map if k not in cur_map]
            seq = int(meta.get("mutation_seq") or 0) + 1
            meta.update({
                "mutation_seq": seq,
                "pending_signal_seq": seq,
                "pending_l1_raw_seq": seq,
                "last_writer": "EXTERNAL_FILE_EDIT",
                "last_diff_summary": "；".join([*changed, *[f"移除 {r}" for r in removed]])[:200] or "用户直接更新了 STYLE.md",
            })
            self._save_locked(mdir, vault_key, entries, meta)
            return {"entries": entries, "meta": meta, "external_changed": True}

    def pop_pending_external_l1_raw_event(self, vault_key: str) -> dict[str, Any] | None:
        with self._locked_dir(vault_key) as mdir:
            meta = self._load_meta_locked(mdir)
            pend = int(meta.get("pending_l1_raw_seq") or 0)
            seen = int(meta.get("last_l1_raw_seq") or 0)
            if pend <= seen:
                return None
            meta["last_l1_raw_seq"] = pend
            _atomic_write_utf8(mdir / "style_meta.json", json.dumps(meta, ensure_ascii=False, indent=2) + "\n")
            summary = str(meta.get("last_diff_summary") or "用户更新了 STYLE.md")
            return {
                "mutation_seq": pend,
                "l1_raw_text": f"[用户风格变更记录｜USER_STYLE_MUTATION｜seq={pend}｜来源=直接修改STYLE.md] {summary}",
            }

    def read_entries(self, vault_key: str, *, now_ms: int | None = None) -> dict[str, Any]:
        synced = self.sync_external_disk_edits(vault_key, now_ms=now_ms)
        entries: list[StyleLineEntry] = synced["entries"]
        spath = self.style_md_path(vault_key)
        return {
            "vault_key": vault_key,
            "entries": [e.__dict__ for e in entries],
            "total_entries": len(entries),
            "markdown": spath.read_text(encoding="utf-8") if spath.is_file() else "",
        }

    def apply_style_patch(
        self,
        *,
        edition_mode: str,
        caller_vault_key: str,
        target_vault_key: str,
        op: str,
        line_id: str = "",
        condition: str = "",
        directive: str = "",
        chat_type: str = "p2p",
        tainted: bool = False,
        actor_source: str = "AGENT_CURATED",
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Table-driven `STYLE.md` read/mutation gated strictly to `PERSONAL` edition + P2P + clean untainted turns."""
        if str(edition_mode or "").strip().upper() != EDITION_PERSONAL:
            raise PermissionError("EDITION_ENTERPRISE_FORBIDS_AI_STYLE_CUSTOMIZATION")
        if str(chat_type or "").strip().lower() != "p2p" or str(caller_vault_key) != str(target_vault_key):
            raise PermissionError("M03_STYLE_P2P_OWNER_ONLY")
        norm_op = str(op or "READ").strip().upper()
        if norm_op == "READ":
            return dict(self.read_entries(target_vault_key, now_ms=now_ms), action="STYLE_READ_OK")
        if tainted:
            raise PermissionError("WEB_TAINTED_STYLE_WRITE_FORBIDDEN")
        mutator = _STYLE_WRITE_MUTATORS.get(norm_op)
        if mutator is None:
            raise ValueError(f"UNSUPPORTED_STYLE_PATCH_OP:{norm_op}")
        return self._execute_write_mutator(
            target_vault_key, mutator, norm_op, line_id, condition, directive, actor_source, now_ms
        )

    def _execute_write_mutator(
        self,
        vault_key: str,
        mutator: Callable[[list[StyleLineEntry], str, str, str, str, str], tuple[list[StyleLineEntry], str]],
        norm_op: str,
        line_id: str,
        condition: str,
        directive: str,
        actor_source: str,
        now_ms: int | None,
    ) -> dict[str, Any]:
        self.sync_external_disk_edits(vault_key, now_ms=now_ms)
        today = _today_iso(now_ms)
        clean_id = str(line_id or "").strip().upper()
        clean_cond = _sanitize_style_text(condition, max_chars=48)
        clean_dir = _sanitize_style_text(directive, max_chars=MAX_LINE_DIRECTIVE_CHARS)
        eff_src = "USER_EDIT" if actor_source == "USER_EDIT" else "AGENT_CURATED"
        with self._locked_dir(vault_key) as mdir:
            spath = mdir / "STYLE.md"
            raw = spath.read_text(encoding="utf-8") if spath.is_file() else ""
            entries, _ = parse_style_markdown(raw, default_date=today)
            meta = self._load_meta_locked(mdir)
            entries, affected_id = mutator(entries, clean_id, clean_cond, clean_dir, today, eff_src)
            meta["mutation_seq"] = int(meta.get("mutation_seq") or 0) + 1
            meta["last_writer"] = eff_src
            sha = self._save_locked(mdir, vault_key, entries, meta)
            return {
                "action": f"STYLE_{norm_op}_OK",
                "vault_key": vault_key,
                "line_id": affected_id,
                "sha256": sha,
                "total_entries": len(entries),
            }

    def compile_qwen_style_xml(
        self,
        *,
        edition_mode: str,
        vault_key: str,
        consume_edit_signal: bool = True,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Compile `STYLE.md` into `<assistant_expression_style>` for `PERSONAL` edition (`0 bytes` in `ENTERPRISE`)."""
        if str(edition_mode or "").strip().upper() != EDITION_PERSONAL:
            return {"tail_delta_xml": "", "entry_count": 0, "emitted_edit_signal": False}
        synced = self.sync_external_disk_edits(vault_key, now_ms=now_ms)
        entries: list[StyleLineEntry] = synced["entries"]
        with self._locked_dir(vault_key) as mdir:
            meta = self._load_meta_locked(mdir)
            signal_xml = self._consume_style_signal_locked(mdir, meta) if consume_edit_signal else ""
        style_xml = self._render_style_xml(entries)
        blocks = [b for b in (style_xml, signal_xml) if b]
        return {
            "tail_delta_xml": "\n\n".join(blocks),
            "entry_count": len(entries),
            "emitted_edit_signal": bool(signal_xml),
        }

    @staticmethod
    def _consume_style_signal_locked(mdir: Path, meta: dict[str, Any]) -> str:
        pend = int(meta.get("pending_signal_seq") or 0)
        seen = int(meta.get("last_signaled_seq") or 0)
        if pend <= seen:
            return ""
        meta["last_signaled_seq"] = pend
        _atomic_write_utf8(mdir / "style_meta.json", json.dumps(meta, ensure_ascii=False, indent=2) + "\n")
        summary = _sanitize_style_text(str(meta.get("last_diff_summary") or "用户更新了 STYLE.md"), max_chars=160)
        return (
            f'<style_edit_signal seq="{pend}" one_shot="true">\n'
            f"检测到主人刚刚直接更新了你的表达风格文件 STYLE.md（变更：{summary}），请从本轮起立即切换至新表达风格。\n"
            f"</style_edit_signal>"
        )

    @staticmethod
    def _render_style_xml(entries: list[StyleLineEntry]) -> str:
        if not entries:
            return ""
        body_lines: list[str] = []
        for ent in entries:
            cand = f"[{ent.line_id}|{ent.source}] {ent.condition} -> {ent.directive}"
            if _estimate_tokens("\n".join([*body_lines, cand])) > STYLE_DIRECTIVES_MAX_TOKENS:
                break
            body_lines.append(cand)
        if not body_lines:
            return ""
        return (
            '<assistant_expression_style edition="PERSONAL" m03_scope="P2P_ISOLATED" '
            'rule="以下为个人版主人定制的 AI 自身表达风格与语气规范，每轮作答请遵循；若主人要求调整你的表达风格，请调用 style.patch 更新 STYLE.md">\n'
            + "\n".join(body_lines)
            + "\n</assistant_expression_style>"
        )


@dataclass(frozen=True)
class TurnContextSlotSpec:
    """Declarative specification for one pluggable state-machine context facet slot (zero `if/elif` dispatch)."""

    slot_id: str
    tail_key: str
    pending_work_key: str = ""
    extra_work_keys: tuple[str, ...] = ()
    allowed_editions: frozenset[str] = frozenset({EDITION_ENTERPRISE, EDITION_PERSONAL})
    allowed_chat_types: frozenset[str] = frozenset({"p2p"})
    tool_schemas: tuple[dict[str, Any], ...] = ()
    prepare_fn: Callable[[dict[str, Any]], None] | None = None
    persist_fn: Callable[[dict[str, Any]], list[dict[str, Any]]] | None = None
    scope_policy: str = "P2P_ONLY"
    max_bytes: int = 0
    allowed_phases: frozenset[str] = frozenset({"STEP_1_INITIAL"})
    purge_on_web_taint: bool = False


class TurnContextSlotRegistry:
    """Table-driven registry governing which context/memory/style slots mount per `(edition, chat_type)`."""

    def __init__(self) -> None:
        self._slots: dict[str, TurnContextSlotSpec] = {}

    def register(self, spec: TurnContextSlotSpec) -> TurnContextSlotSpec:
        self._slots[spec.slot_id] = spec
        return spec

    def all_slots(self) -> tuple[TurnContextSlotSpec, ...]:
        return tuple(self._slots.values())

    def is_slot_active(self, slot_id: str, *, edition: str, chat_type: str = "p2p") -> bool:
        spec = self._slots.get(slot_id)
        if spec is None:
            return False
        norm_ed = str(edition or EDITION_ENTERPRISE).strip().upper()
        norm_ct = str(chat_type or "").strip().lower()
        return (norm_ed in spec.allowed_editions) and (norm_ct in spec.allowed_chat_types)

    def registered_tail_keys(self) -> tuple[str, ...]:
        slot_keys = [s.tail_key for s in self._slots.values() if s.tail_key]
        static_keys = [
            "_v1034_skill_l0_tail_delta",
            "_v1034_checkin_tail_delta",
            "_v1034_obs_private_slot",
            "_brainstorm_continuity_anchor_md",
            "_v1034_cross_topic_tail_delta",
            "_v1034_map_tail_hint",
            "_b2_precompile_red_radar_md",
            "_cognitive_hinge_workbench_md",
            "_spotlight_desk_md",
            "_overwatch_supervisor_tail_feedback",
        ]
        return tuple(dict.fromkeys([*slot_keys, *static_keys]))

    def copy_projection_hooks(self, work: Mapping[str, Any], projection: dict[str, Any]) -> None:
        for key in (*self.registered_tail_keys(), "_edition_mode"):
            val = work.get(key)
            if val:
                projection[key] = str(val)

    def active_tool_schemas(self, *, edition: str, chat_type: str = "p2p") -> list[dict[str, Any]]:
        norm_ed = str(edition or EDITION_ENTERPRISE).strip().upper()
        norm_ct = str(chat_type or "p2p").strip().lower()
        schemas: list[dict[str, Any]] = []
        for spec in self._slots.values():
            if (norm_ed in spec.allowed_editions) and (norm_ct in spec.allowed_chat_types):
                schemas.extend(spec.tool_schemas)
        return schemas

    def purge_disallowed_from_work(
        self,
        work_obj: dict[str, Any],
        *,
        edition: str,
        chat_type: str,
        drain_pending: bool = False,
        tainted: bool = False,
        phase: str = "STEP_1_INITIAL",
    ) -> None:
        norm_ed = str(edition or EDITION_ENTERPRISE).strip().upper()
        norm_ct = str(chat_type or "").strip().lower()
        for spec in self._slots.values():
            phase_ok = (not spec.allowed_phases) or (phase in spec.allowed_phases)
            taint_ok = not (tainted and spec.purge_on_web_taint)
            allowed = (norm_ed in spec.allowed_editions) and (norm_ct in spec.allowed_chat_types) and phase_ok and taint_ok
            if not allowed:
                self._clear_slot_keys_from_work(work_obj, spec, drain_pending=drain_pending)

    @staticmethod
    def _clear_slot_keys_from_work(work_obj: dict[str, Any], spec: TurnContextSlotSpec, *, drain_pending: bool) -> None:
        work_obj.pop(spec.tail_key, None)
        for ek in spec.extra_work_keys:
            work_obj.pop(ek, None)
        if drain_pending and spec.pending_work_key:
            work_obj.pop(spec.pending_work_key, None)

    def run_prepare(self, slot_env: dict[str, Any], *, edition: str, chat_type: str) -> None:
        work_obj = slot_env["work_obj"]
        tainted = bool(slot_env.get("tainted"))
        phase = str(slot_env.get("phase") or "STEP_1_INITIAL")
        self.purge_disallowed_from_work(work_obj, edition=edition, chat_type=chat_type, drain_pending=False, tainted=tainted, phase=phase)
        for spec in self._slots.values():
            if self.is_slot_active(spec.slot_id, edition=edition, chat_type=chat_type) and not (tainted and spec.purge_on_web_taint) and callable(spec.prepare_fn):
                spec.prepare_fn(slot_env)

    def run_persist(self, slot_env: dict[str, Any], *, edition: str, chat_type: str) -> list[dict[str, Any]]:
        work_obj = slot_env["work_obj"]
        self.purge_disallowed_from_work(work_obj, edition=edition, chat_type=chat_type, drain_pending=True)
        saved: list[dict[str, Any]] = []
        for spec in self._slots.values():
            if self.is_slot_active(spec.slot_id, edition=edition, chat_type=chat_type) and callable(spec.persist_fn):
                saved.extend(spec.persist_fn(slot_env))
        return saved


GLOBAL_TURN_CONTEXT_SLOTS = TurnContextSlotRegistry()
