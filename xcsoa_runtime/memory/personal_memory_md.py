"""v1.0.35.0 + v1.0.36.0: M03-Isolated Personal `MEMORY.md` Vault, Per-Account 1-Shot Onboarding & Qwen4-35B XML Compiler.

Architecture & M03 Isolation Invariants (SE12 R03 UM01-UM12 + 02/03 M03 Contracts):
- M03-ISO-01 (Audience Containment): Strictly P2P-only (`chat_type == 'p2p'`). Group chats (`chat_type == 'group'`)
  receive ZERO personal `MEMORY.md` reads, ZERO `<memory_edit_signal>` cues, and ZERO personal memory mutations.
- M03-ISO-02 (Canonical M03 & ISOLATED_PRINCIPAL): Resolves `open_id -> (internal_member_id, account_label)` via
  `m03_registration.canonical_registry.exact_registered_member`, physically separating `WORK` (`mem_xxx`) and
  `PERSONAL` (`mem_xxx__PERSONAL`) vaults while surviving `open_id` rebinds on the same account label.
- M03-ISO-03 (`[USER_EDIT]` Sovereignty & Anti-Revert): Lines written by the user via Feishu Preference Form Card
  or direct `MEMORY.md` disk edit carry `USER_EDIT` provenance; autonomous Agent `REPLACE`/`DELETE` on `USER_EDIT`
  is hard-rejected (`USER_EDIT_SOVEREIGNTY_PROTECTED_USE_PREFERENCE_CARD`).
- M03-ISO-04 (`WEB_TAINTED` & ChatML Special-Token Firewall): Blocks writes on `WEB_TAINTED` turns and strips Qwen
  special tokens (`<|im_start|>`, `<|im_end|>`, `<tool_call>`, `<think>`, etc.) to prevent prompt/turn injection.
- M03-ISO-05 (Qwen4-35B Compile-Time XML Adapter): Stores human-editable Markdown on disk under external `V1034Vault`
  (zero CAS `work_root` touch) and compiles `<user_locked_directives>`, `<recalled_personal_memory>` (`0.7*768d + 0.3*BM25`),
  and one-shot `<memory_edit_signal>` into `tail_delta` (`0 bytes` `messages[0]` prefix drift).
- v1.0.36.0 Per-Account 1-Shot Onboarding & Edition Split (`ENTERPRISE` objective preferences only vs `PERSONAL`
  AI style customization via pluggable `STYLE.md`, with zero-`elif` table-driven `_AGENT_PATCH_MUTATORS`).
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import re
import threading
import time
from typing import Any, Callable, Iterator, Mapping

from xcsoa_runtime.memory.person_vault_ltm import _estimate_tokens, embed_text_local_1234
from xcsoa_runtime.platform.file_lock_compat import acquire_file_lock, release_file_lock

PERSONAL_MEMORY_SCHEMA = "XUANWU_PERSONAL_MEMORY_MD_V1"
MAX_MEMORY_ENTRIES = 60
MAX_AGENT_CURATED_ENTRIES = 45
MAX_LINE_DIRECTIVE_CHARS = 220
LOCKED_DIRECTIVES_MAX_TOKENS = 160
RECALLED_MEMORY_MAX_TOKENS = 220
HYBRID_MIN_RELEVANCE = 0.12

EDITION_PREFERENCE_FORM_SLOTS: dict[str, tuple[tuple[str, str], ...]] = {
    "ENTERPRISE": (
        ("preferred_address", "称呼偏好"),
        ("focus_domains", "当前核心关注课题"),
        ("collab_context", "日常协作背景与交付习惯"),
        ("taboos_and_redlines", "禁忌与边界红线"),
        ("custom_directive", "自定义锁定指令"),
    ),
    "PERSONAL": (
        ("preferred_address", "称呼偏好"),
        ("response_style", "回复与汇报风格"),
        ("focus_domains", "当前核心关注课题"),
        ("collab_context", "日常协作背景与交付习惯"),
        ("taboos_and_redlines", "禁忌与边界红线"),
        ("custom_directive", "自定义锁定指令"),
    ),
}
EDITION_LOCKED_DIRECTIVES_RULES: dict[str, str] = {
    "ENTERPRISE": (
        "以下为企业版成员本人锁定的客观协作偏好（企业版统一保持玄武官方表达风格，不允许定制 AI 自身语气人格），"
        "优先级高于历史旧对话，严禁擅自回退覆盖；若成员要求修改锁定项，请调用 card.propose(card_kind='PERSONAL_PREFERENCES_FORM')"
    ),
    "PERSONAL": (
        "以下为个人版主人锁定的最高优先级交互偏好，优先级高于历史旧对话，严禁擅自回退覆盖；"
        "若主人要求修改锁定项，请调用 card.propose(card_kind='PERSONAL_PREFERENCES_FORM')"
    ),
}
PREFERENCE_FORM_SLOTS: tuple[tuple[str, str], ...] = EDITION_PREFERENCE_FORM_SLOTS["PERSONAL"]


def preference_slots_for_edition(edition_mode: str | None = "ENTERPRISE") -> tuple[tuple[str, str], ...]:
    """Table-driven slot lookup by edition (`ENTERPRISE` omits `response_style`; zero `if/elif`)."""
    norm = str(edition_mode or "ENTERPRISE").strip().upper()
    return EDITION_PREFERENCE_FORM_SLOTS.get(norm, EDITION_PREFERENCE_FORM_SLOTS["ENTERPRISE"])


_CLEAR_TOKENS = frozenset({"清空", "清除", "无", "删除", "clear", "none"})
_LINE_RE = re.compile(
    r"^\s*-\s*\[(?P<id>M\d{2,4})\|(?P<src>USER_EDIT|AGENT_CURATED)\|(?P<dt>\d{4}-\d{2}-\d{2})\]\s*"
    r"(?P<cond>[^-\n]{1,64}?)\s*->\s*(?P<dir>.+?)\s*$"
)
_BULLET_FALLBACK_RE = re.compile(r"^\s*[-*]\s+(?P<body>.+?)\s*$")
_QWEN_SPECIAL_TOKEN_RE = re.compile(
    r"<\|[^|]{1,48}\|>|</?(?:tool_call|tool_response|think|user_locked_directives|recalled_personal_memory|memory_edit_signal|assistant_expression_style|style_edit_signal)\b[^>]*>",
    flags=re.IGNORECASE,
)
_VAULT_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_PROC_LOCKS: dict[str, threading.RLock] = {}
_PROC_LOCKS_GUARD = threading.Lock()


@dataclass(frozen=True)
class M03VaultIdentity:
    vault_key: str
    internal_member_id: str
    account_label: str
    principal_open_id: str
    chat_type: str
    conversation_ref: str
    policy_epoch: int | None = None


@dataclass(frozen=True)
class MemoryLineEntry:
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


def _proc_lock(path_key: str) -> threading.RLock:
    with _PROC_LOCKS_GUARD:
        lk = _PROC_LOCKS.get(path_key)
        if lk is None:
            lk = threading.RLock()
            _PROC_LOCKS[path_key] = lk
        return lk


@contextmanager
def _cross_platform_flock(fh: Any) -> Iterator[None]:
    acquire_file_lock(fh.fileno())
    try:
        yield
    finally:
        release_file_lock(fh.fileno())


def _atomic_write_utf8(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}.{threading.get_ident()}")
    with tmp.open("w", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def sanitize_for_qwen_xml(text: str, *, max_chars: int = MAX_LINE_DIRECTIVE_CHARS) -> str:
    """Strip Qwen ChatML/tool control tokens and XML angle brackets to prevent prompt/turn injection."""
    cleaned = _QWEN_SPECIAL_TOKEN_RE.sub(" ", str(text or ""))
    cleaned = cleaned.replace("\r", " ").replace("\n", " ")
    cleaned = cleaned.replace("<", "＜").replace(">", "＞")
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:max_chars].rstrip()


def _today_iso(now_ms: int | None = None) -> str:
    ts = (int(now_ms) if now_ms is not None else int(time.time() * 1000)) / 1000.0
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")


def is_p2p_personal_memory_allowed(ctx: Any, *, target: Mapping[str, Any] | None = None) -> bool:
    """Enforce M03 Audience Containment (`03_SCOPE_ISOLATION_AND_CONTEXT_CONTAMINATION.md` §3)."""
    if ctx is None:
        return False
    chat_type = str(getattr(ctx, "chat_type", None) or (target or {}).get("kind") or "p2p").strip().lower()
    if chat_type != "p2p":
        return False
    if isinstance(target, Mapping) and str(target.get("kind") or "p2p").strip().lower() != "p2p":
        return False
    aud = getattr(ctx, "audience_ref", None)
    conv = getattr(ctx, "conversation_ref", None)
    if aud and conv and str(aud) != str(conv):
        return False
    t_sender = (target or {}).get("sender") if isinstance(target, Mapping) else None
    c_prin = getattr(ctx, "principal_id", None)
    if t_sender and c_prin and str(t_sender) != str(c_prin):
        return False
    return True


def _query_m03_policy_epoch(db: Any) -> int | None:
    try:
        row = db.execute("SELECT value FROM registration_meta WHERE key='policy_epoch' LIMIT 1").fetchone()
        return int(row[0]) if row is not None else None
    except Exception:
        return None


def _compose_vault_key(internal_member_id: str, account_label: str) -> str:
    clean_id = str(internal_member_id or "").strip()
    if not _VAULT_KEY_RE.fullmatch(clean_id):
        raise PermissionError(f"M03_INVALID_INTERNAL_MEMBER_ID:{internal_member_id}")
    acct = re.sub(r"[^A-Za-z0-9_]", "", str(account_label or "WORK").strip().upper())
    key = clean_id if acct in ("", "WORK") else f"{clean_id}__{acct}"
    if not _VAULT_KEY_RE.fullmatch(key):
        raise PermissionError("M03_INVALID_VAULT_KEY")
    return key


def resolve_m03_personal_vault_identity(
    ctx: Any,
    *,
    db: Any = None,
    app: str | None = None,
    tenant: str | None = None,
    target: Mapping[str, Any] | None = None,
    require_p2p: bool = True,
) -> M03VaultIdentity:
    """Resolve M03-authenticated `(internal_member_id, account_label)` obeying `ISOLATED_PRINCIPAL`."""
    if require_p2p and not is_p2p_personal_memory_allowed(ctx, target=target):
        raise PermissionError("M03_GROUP_SCOPE_PERSONAL_MEMORY_FORBIDDEN")
    chat_type = str(getattr(ctx, "chat_type", None) or (target or {}).get("kind") or "p2p").strip().lower()
    conv_ref = str(getattr(ctx, "conversation_ref", None) or (target or {}).get("chat_id") or "p2p_default")
    principal = str(getattr(ctx, "principal_id", None) or getattr(ctx, "member_id", None) or "").strip()

    if db is not None and app and tenant and principal:
        from m03_registration.canonical_registry import exact_registered_member
        exact = exact_registered_member(db, principal, app=app, tenant=tenant)
        internal_id = str(exact["internal_member_id"]).strip()
        acct = str(exact.get("account_label") or "WORK").strip().upper()
        epoch = _query_m03_policy_epoch(db)
        return M03VaultIdentity(
            vault_key=_compose_vault_key(internal_id, acct),
            internal_member_id=internal_id,
            account_label=acct,
            principal_open_id=principal,
            chat_type=chat_type,
            conversation_ref=conv_ref,
            policy_epoch=epoch,
        )

    fallback_id = str(getattr(ctx, "internal_member_id", None) or principal or "").strip()
    if not fallback_id or fallback_id == "unknown":
        raise PermissionError("M03_MEMBER_IDENTITY_REQUIRED")
    acct = str(getattr(ctx, "account_label", None) or "WORK").strip().upper()
    return M03VaultIdentity(
        vault_key=_compose_vault_key(fallback_id, acct),
        internal_member_id=fallback_id,
        account_label=acct,
        principal_open_id=principal or fallback_id,
        chat_type=chat_type,
        conversation_ref=conv_ref,
        policy_epoch=None,
    )


def _char_bigrams(text: str) -> set[str]:
    s = re.sub(r"\s+", "", str(text or "").lower())
    if len(s) < 2:
        return {s} if s else set()
    return {s[i : i + 2] for i in range(len(s) - 1)}


def _lexical_bm25_proxy(query: str, doc: str) -> float:
    q_grams = _char_bigrams(query)
    d_grams = _char_bigrams(doc)
    if not q_grams or not d_grams:
        return 0.0
    inter = len(q_grams & d_grams)
    denom = len(q_grams) + 0.35 * max(0, len(d_grams) - len(q_grams))
    return min(1.0, inter / max(1.0, denom))


def _cosine_sim(a: list[float], b: list[float]) -> float:
    if not a or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    return (dot / (na * nb)) if (na > 0.0 and nb > 0.0) else 0.0


def _next_line_id(entries: list[MemoryLineEntry]) -> str:
    max_num = 0
    for ent in entries:
        digits = ent.line_id[1:]
        if digits.isdigit():
            max_num = max(max_num, int(digits))
    return f"M{max_num + 1:02d}"


def _split_freeform_memory_body(body: str) -> tuple[str, str]:
    for sep in ("->", "："):
        if sep in body:
            left, right = body.split(sep, 1)
            return (sanitize_for_qwen_xml(left, max_chars=48) or "用户手写偏好"), sanitize_for_qwen_xml(right)
    return "用户手写偏好", sanitize_for_qwen_xml(body)


def parse_memory_markdown(raw_text: str, *, default_date: str = "2026-12-15") -> tuple[list[MemoryLineEntry], bool]:
    """Parse canonical `[Mxx|SOURCE|YYYY-MM-DD] cond -> dir` lines and upgrade any free-form user bullets."""
    entries: list[MemoryLineEntry] = []
    upgraded_untagged = False
    for raw_ln in str(raw_text or "").splitlines():
        s = raw_ln.strip()
        if not s or s.startswith("#"):
            continue
        m = _LINE_RE.match(s)
        if m:
            entries.append(
                MemoryLineEntry(
                    line_id=m.group("id"),
                    source=m.group("src"),
                    updated_date=m.group("dt"),
                    condition=sanitize_for_qwen_xml(m.group("cond"), max_chars=48),
                    directive=sanitize_for_qwen_xml(m.group("dir"), max_chars=MAX_LINE_DIRECTIVE_CHARS),
                )
            )
            continue
        fb = _BULLET_FALLBACK_RE.match(s)
        if fb:
            cond, direc = _split_freeform_memory_body(fb.group("body"))
            if direc:
                entries.append(MemoryLineEntry(_next_line_id(entries), "USER_EDIT", default_date, cond, direc))
                upgraded_untagged = True
    return entries[:MAX_MEMORY_ENTRIES], upgraded_untagged


def render_memory_markdown(vault_key: str, entries: list[MemoryLineEntry]) -> str:
    user_lines = [e.format_markdown_line() for e in entries if e.source == "USER_EDIT"]
    agent_lines = [e.format_markdown_line() for e in entries if e.source == "AGENT_CURATED"]
    sections = [
        f"# 个人记忆账本 (MEMORY.md｜{vault_key})",
        "",
        "## 核心锁定偏好 (USER_EDIT)",
        *(user_lines or ["# 暂无用户锁定偏好（可通过飞书个人偏好卡片或直接编辑本文件添加）"]),
        "",
        "## 动态习得记忆 (AGENT_CURATED)",
        *(agent_lines or ["# 暂无动态习得记忆"]),
        "",
    ]
    return "\n".join(sections)


def _agent_op_add(
    entries: list[MemoryLineEntry],
    clean_id: str,
    clean_cond: str,
    clean_dir: str,
    today: str,
) -> tuple[list[MemoryLineEntry], str]:
    del clean_id
    if not clean_cond or not clean_dir:
        raise ValueError("MEMORY_PATCH_ADD_REQUIRES_CONDITION_AND_DIRECTIVE")
    idx = next((i for i, e in enumerate(entries) if e.condition == clean_cond), -1)
    if idx >= 0:
        if entries[idx].source == "USER_EDIT":
            raise PermissionError("USER_EDIT_SOVEREIGNTY_PROTECTED_USE_PREFERENCE_CARD")
        updated = list(entries)
        updated[idx] = MemoryLineEntry(entries[idx].line_id, "AGENT_CURATED", today, clean_cond, clean_dir)
        return updated, entries[idx].line_id
    nid = _next_line_id(entries)
    return [*entries, MemoryLineEntry(nid, "AGENT_CURATED", today, clean_cond, clean_dir)], nid


def _locate_mutable_agent_line(entries: list[MemoryLineEntry], clean_id: str) -> int:
    idx = next((i for i, e in enumerate(entries) if e.line_id == clean_id), -1)
    if idx < 0:
        raise KeyError(f"MEMORY_LINE_ID_NOT_FOUND:{clean_id}")
    if entries[idx].source == "USER_EDIT":
        raise PermissionError("USER_EDIT_SOVEREIGNTY_PROTECTED_USE_PREFERENCE_CARD")
    return idx


def _agent_op_replace(
    entries: list[MemoryLineEntry],
    clean_id: str,
    clean_cond: str,
    clean_dir: str,
    today: str,
) -> tuple[list[MemoryLineEntry], str]:
    if not clean_dir:
        raise ValueError("MEMORY_PATCH_REPLACE_REQUIRES_DIRECTIVE")
    idx = _locate_mutable_agent_line(entries, clean_id)
    out = list(entries)
    eff_cond = clean_cond or entries[idx].condition
    out[idx] = MemoryLineEntry(clean_id, "AGENT_CURATED", today, eff_cond, clean_dir)
    return out, clean_id


def _agent_op_delete(
    entries: list[MemoryLineEntry],
    clean_id: str,
    clean_cond: str,
    clean_dir: str,
    today: str,
) -> tuple[list[MemoryLineEntry], str]:
    del clean_cond, clean_dir, today
    idx = _locate_mutable_agent_line(entries, clean_id)
    return [e for i, e in enumerate(entries) if i != idx], clean_id


_AGENT_PATCH_MUTATORS: dict[str, Callable[[list[MemoryLineEntry], str, str, str, str], tuple[list[MemoryLineEntry], str]]] = {
    "ADD": _agent_op_add,
    "REPLACE": _agent_op_replace,
    "DELETE": _agent_op_delete,
}


class PersonalMemoryMarkdownVault:
    """Atomic M03-isolated `MEMORY.md` manager with 1-shot onboarding tracker, file-edit watcher & Qwen XML compiler."""

    def __init__(
        self,
        workspace_root: str | Path,
        *,
        embed_fn: Callable[[str], list[float]] | None = None,
    ) -> None:
        self.workspace_root = Path(workspace_root)
        self._embed_fn = embed_fn or embed_text_local_1234

    def member_dir(self, vault_key: str) -> Path:
        clean = str(vault_key or "").strip()
        if not _VAULT_KEY_RE.fullmatch(clean):
            raise PermissionError(f"INVALID_VAULT_KEY:{vault_key}")
        return self.workspace_root / "PersonVault" / clean

    def memory_md_path(self, vault_key: str) -> Path:
        return self.member_dir(vault_key) / "MEMORY.md"

    @contextmanager
    def _locked_member_dir(self, vault_key: str) -> Iterator[Path]:
        mdir = self.member_dir(vault_key)
        mdir.mkdir(parents=True, exist_ok=True)
        lock_file = mdir / "memory_md.lock"
        plock = _proc_lock(str(mdir.resolve()))
        with plock, lock_file.open("a+", encoding="utf-8") as fh, _cross_platform_flock(fh):
            yield mdir

    def _load_meta_locked(self, mdir: Path) -> dict[str, Any]:
        mp = mdir / "memory_meta.json"
        if not mp.is_file():
            return {
                "schema": PERSONAL_MEMORY_SCHEMA,
                "mutation_seq": 0,
                "pending_signal_seq": 0,
                "last_signaled_seq": 0,
                "pending_l1_raw_seq": 0,
                "last_l1_raw_seq": 0,
                "onboarding_card_emitted": False,
                "line_digests": {},
            }
        try:
            data = json.loads(mp.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {"schema": PERSONAL_MEMORY_SCHEMA, "mutation_seq": 0}
        except Exception:
            return {"schema": PERSONAL_MEMORY_SCHEMA, "mutation_seq": 0}

    def _save_entries_and_meta_locked(
        self,
        mdir: Path,
        vault_key: str,
        entries: list[MemoryLineEntry],
        meta: dict[str, Any],
        *,
        now_ms: int | None = None,
    ) -> str:
        bounded = self._bound_entries(entries)
        md_text = render_memory_markdown(vault_key, bounded)
        sha = hashlib.sha256(md_text.encode("utf-8")).hexdigest()
        meta["schema"] = PERSONAL_MEMORY_SCHEMA
        meta["last_known_sha256"] = sha
        meta["updated_at_ms"] = int(now_ms) if now_ms is not None else int(time.time() * 1000)
        meta["line_digests"] = {e.line_id: e.content_digest() for e in bounded}
        _atomic_write_utf8(mdir / "MEMORY.md", md_text)
        _atomic_write_utf8(mdir / "memory_meta.json", json.dumps(meta, ensure_ascii=False, indent=2) + "\n")
        return sha

    @staticmethod
    def _bound_entries(entries: list[MemoryLineEntry]) -> list[MemoryLineEntry]:
        user_e = [e for e in entries if e.source == "USER_EDIT"]
        agent_e = [e for e in entries if e.source == "AGENT_CURATED"][-MAX_AGENT_CURATED_ENTRIES:]
        return (user_e + agent_e)[:MAX_MEMORY_ENTRIES]

    def ensure_initialized(self, vault_key: str, *, now_ms: int | None = None) -> Path:
        with self._locked_member_dir(vault_key) as mdir:
            md_p = mdir / "MEMORY.md"
            if not md_p.is_file():
                meta = self._load_meta_locked(mdir)
                meta["last_writer"] = "INIT"
                self._save_entries_and_meta_locked(mdir, vault_key, [], meta, now_ms=now_ms)
        return self.memory_md_path(vault_key)

    def should_auto_emit_onboarding_card(self, vault_key: str) -> bool:
        """True strictly once per `vault_key` when onboarding card has never popped and 0 `[USER_EDIT]` lines exist."""
        with self._locked_member_dir(vault_key) as mdir:
            meta = self._load_meta_locked(mdir)
            if bool(meta.get("onboarding_card_emitted")):
                return False
            md_p = mdir / "MEMORY.md"
            if not md_p.is_file():
                return True
            entries, _ = parse_memory_markdown(md_p.read_text(encoding="utf-8"))
            if any(e.source == "USER_EDIT" for e in entries):
                meta["onboarding_card_emitted"] = True
                _atomic_write_utf8(mdir / "memory_meta.json", json.dumps(meta, ensure_ascii=False, indent=2) + "\n")
                return False
            return True

    def mark_onboarding_card_emitted(self, vault_key: str, *, now_ms: int | None = None) -> None:
        """Atomically stamp `onboarding_card_emitted=True` in `memory_meta.json` WITHOUT touching `MEMORY.md`."""
        with self._locked_member_dir(vault_key) as mdir:
            meta = self._load_meta_locked(mdir)
            meta["schema"] = PERSONAL_MEMORY_SCHEMA
            meta["onboarding_card_emitted"] = True
            meta["onboarding_emitted_at_ms"] = int(now_ms) if now_ms is not None else int(time.time() * 1000)
            _atomic_write_utf8(mdir / "memory_meta.json", json.dumps(meta, ensure_ascii=False, indent=2) + "\n")

    def sync_external_disk_edits(self, vault_key: str, *, now_ms: int | None = None) -> dict[str, Any]:
        """Detect direct user edits to `MEMORY.md` on disk, upgrade modified lines to `USER_EDIT`, and arm Easter-egg signal."""
        self.ensure_initialized(vault_key, now_ms=now_ms)
        with self._locked_member_dir(vault_key) as mdir:
            md_p = mdir / "MEMORY.md"
            raw = md_p.read_text(encoding="utf-8")
            cur_sha = hashlib.sha256(raw.encode("utf-8")).hexdigest()
            meta = self._load_meta_locked(mdir)
            if meta.get("last_known_sha256") == cur_sha:
                entries, _ = parse_memory_markdown(raw, default_date=_today_iso(now_ms))
                return {"external_edit_detected": False, "entries": entries, "meta": meta}

            today = _today_iso(now_ms)
            parsed, _ = parse_memory_markdown(raw, default_date=today)
            old_digests: dict[str, str] = dict(meta.get("line_digests") or {})
            changed_previews: list[str] = []
            promoted: list[MemoryLineEntry] = []
            for ent in parsed:
                changed = old_digests.get(ent.line_id) != ent.content_digest()
                new_src = "USER_EDIT" if changed else ent.source
                new_dt = today if changed else ent.updated_date
                up_ent = MemoryLineEntry(ent.line_id, new_src, new_dt, ent.condition, ent.directive)
                promoted.append(up_ent)
                if changed:
                    changed_previews.append(f"{up_ent.condition} -> {up_ent.directive[:48]}")
            removed_ids = sorted(set(old_digests) - {e.line_id for e in promoted})
            if removed_ids:
                changed_previews.append("已移除条目:" + ",".join(removed_ids[:4]))

            seq = int(meta.get("mutation_seq") or 0) + 1
            summary = "；".join(changed_previews[:4]) or "用户直接编辑更新了 MEMORY.md"
            meta["mutation_seq"] = seq
            meta["pending_signal_seq"] = seq
            meta["pending_l1_raw_seq"] = seq
            meta["onboarding_card_emitted"] = True
            meta["last_writer"] = "EXTERNAL_FILE_EDIT"
            meta["last_diff_summary"] = summary
            self._save_entries_and_meta_locked(mdir, vault_key, promoted, meta, now_ms=now_ms)
            return {
                "external_edit_detected": True,
                "mutation_seq": seq,
                "diff_summary": summary,
                "entries": promoted,
                "meta": meta,
            }

    def pop_pending_external_l1_raw_event(self, vault_key: str) -> dict[str, Any] | None:
        """Pop unrecorded external disk-edit mutation text once so Host appends it to member's P2P L1 `raw` shard."""
        with self._locked_member_dir(vault_key) as mdir:
            meta = self._load_meta_locked(mdir)
            pend = int(meta.get("pending_l1_raw_seq") or 0)
            done = int(meta.get("last_l1_raw_seq") or 0)
            if pend <= done:
                return None
            meta["last_l1_raw_seq"] = pend
            _atomic_write_utf8(mdir / "memory_meta.json", json.dumps(meta, ensure_ascii=False, indent=2) + "\n")
            summary = str(meta.get("last_diff_summary") or "用户直接修改了 MEMORY.md")
            return {
                "mutation_seq": pend,
                "writer": str(meta.get("last_writer") or "EXTERNAL_FILE_EDIT"),
                "l1_raw_text": f"[用户记忆变更记录｜USER_MEMORY_MUTATION｜seq={pend}｜来源=直接修改MEMORY.md] {summary}",
            }

    def read_entries(self, vault_key: str, *, now_ms: int | None = None) -> dict[str, Any]:
        synced = self.sync_external_disk_edits(vault_key, now_ms=now_ms)
        entries: list[MemoryLineEntry] = synced["entries"]
        meta: dict[str, Any] = synced["meta"]
        return {
            "vault_key": vault_key,
            "mutation_seq": int(meta.get("mutation_seq") or 0),
            "onboarding_card_emitted": bool(meta.get("onboarding_card_emitted")),
            "last_writer": str(meta.get("last_writer") or "INIT"),
            "user_locked": [e.__dict__ for e in entries if e.source == "USER_EDIT"],
            "agent_curated": [e.__dict__ for e in entries if e.source == "AGENT_CURATED"],
            "markdown": self.memory_md_path(vault_key).read_text(encoding="utf-8"),
        }

    def current_preference_form_defaults(self, vault_key: str, *, edition_mode: str = "ENTERPRISE") -> dict[str, str]:
        """Extract current `[USER_EDIT]` slot values for the active edition's Feishu Preference Form Card."""
        info = self.read_entries(vault_key)
        by_cond = {str(item["condition"]): str(item["directive"]) for item in info["user_locked"]}
        slots = preference_slots_for_edition(edition_mode)
        return {field_key: by_cond.get(label, "") for field_key, label in slots}

    def apply_user_preference_form(
        self,
        *,
        vault_key: str,
        form_values: Mapping[str, Any],
        edition_mode: str = "ENTERPRISE",
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Apply authenticated Feishu Preference Form submission strictly over `preference_slots_for_edition(edition_mode)`."""
        self.sync_external_disk_edits(vault_key, now_ms=now_ms)
        today = _today_iso(now_ms)
        allowed_slots = preference_slots_for_edition(edition_mode)
        with self._locked_member_dir(vault_key) as mdir:
            raw = (mdir / "MEMORY.md").read_text(encoding="utf-8")
            entries, _ = parse_memory_markdown(raw, default_date=today)
            meta = self._load_meta_locked(mdir)
            meta["onboarding_card_emitted"] = True
            entries, changes = self._apply_allowed_form_slots(entries, allowed_slots, form_values, today)
            if not changes:
                _atomic_write_utf8(mdir / "memory_meta.json", json.dumps(meta, ensure_ascii=False, indent=2) + "\n")
                return {"updated": False, "mutation_seq": int(meta.get("mutation_seq") or 0), "changes": [], "l1_raw_text": ""}
            seq = int(meta.get("mutation_seq") or 0) + 1
            summary = "；".join(changes)
            meta.update({
                "mutation_seq": seq,
                "pending_signal_seq": seq,
                "last_l1_raw_seq": seq,
                "pending_l1_raw_seq": seq,
                "last_writer": "FEISHU_CARD",
                "last_diff_summary": summary,
            })
            sha = self._save_entries_and_meta_locked(mdir, vault_key, entries, meta, now_ms=now_ms)
            l1_text = f"[用户记忆变更记录｜USER_MEMORY_MUTATION｜seq={seq}｜来源=飞书个人偏好卡片] 用户本人已确认更新个人记忆偏好：{summary}"
            return {"updated": True, "mutation_seq": seq, "sha256": sha, "changes": changes, "l1_raw_text": l1_text}

    def _apply_allowed_form_slots(
        self,
        entries: list[MemoryLineEntry],
        allowed_slots: tuple[tuple[str, str], ...],
        form_values: Mapping[str, Any],
        today: str,
    ) -> tuple[list[MemoryLineEntry], list[str]]:
        changes: list[str] = []
        for field_key, slot_label in allowed_slots:
            if field_key not in form_values:
                continue
            val = sanitize_for_qwen_xml(str(form_values.get(field_key) or ""), max_chars=MAX_LINE_DIRECTIVE_CHARS)
            if not val:
                continue
            if val.lower() in _CLEAR_TOKENS:
                before_len = len(entries)
                entries = [e for e in entries if not (e.source == "USER_EDIT" and e.condition == slot_label)]
                if len(entries) < before_len:
                    changes.append(f"清空「{slot_label}」")
                continue
            entries, tag = self._upsert_user_slot(entries, slot_label, val, today)
            changes.append(f"{slot_label}({tag}) -> {val[:40]}")
        return entries, changes

    @staticmethod
    def _upsert_user_slot(
        entries: list[MemoryLineEntry],
        slot_label: str,
        directive: str,
        today: str,
    ) -> tuple[list[MemoryLineEntry], str]:
        out: list[MemoryLineEntry] = []
        matched_id = ""
        for ent in entries:
            if not matched_id and ent.condition == slot_label:
                matched_id = ent.line_id
                out.append(MemoryLineEntry(ent.line_id, "USER_EDIT", today, slot_label, directive))
            else:
                out.append(ent)
        if matched_id:
            return out, matched_id
        new_id = _next_line_id(out)
        out.append(MemoryLineEntry(new_id, "USER_EDIT", today, slot_label, directive))
        return out, new_id

    def apply_agent_patch(
        self,
        *,
        caller_vault_key: str,
        target_vault_key: str,
        op: str,
        line_id: str = "",
        condition: str = "",
        directive: str = "",
        chat_type: str = "p2p",
        tainted: bool = False,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Execute table-driven Agent `MEMORY.md` read/self-collection enforcing `[USER_EDIT]` anti-revert lock."""
        if str(chat_type or "p2p").strip().lower() != "p2p":
            raise PermissionError("M03_GROUP_SCOPE_PERSONAL_MEMORY_FORBIDDEN")
        if str(caller_vault_key) != str(target_vault_key):
            raise PermissionError("CROSS_MEMBER_PERSONAL_MEMORY_DENIED")
        norm_op = str(op or "READ").strip().upper()
        if norm_op == "READ":
            return dict(self.read_entries(target_vault_key, now_ms=now_ms), action="READ_OK")
        if tainted:
            raise PermissionError("WEB_TAINTED_PERSONAL_MEMORY_WRITE_FORBIDDEN")
        mutator = _AGENT_PATCH_MUTATORS.get(norm_op)
        if mutator is None:
            raise ValueError(f"UNSUPPORTED_MEMORY_PATCH_OP:{norm_op}")
        return self._execute_agent_mutator(target_vault_key, mutator, norm_op, line_id, condition, directive, now_ms)

    def _execute_agent_mutator(
        self,
        target_vault_key: str,
        mutator: Callable[[list[MemoryLineEntry], str, str, str, str], tuple[list[MemoryLineEntry], str]],
        norm_op: str,
        line_id: str,
        condition: str,
        directive: str,
        now_ms: int | None,
    ) -> dict[str, Any]:
        self.sync_external_disk_edits(target_vault_key, now_ms=now_ms)
        today = _today_iso(now_ms)
        clean_cond = sanitize_for_qwen_xml(condition, max_chars=48)
        clean_dir = sanitize_for_qwen_xml(directive, max_chars=MAX_LINE_DIRECTIVE_CHARS)
        clean_id = str(line_id or "").strip().upper()
        with self._locked_member_dir(target_vault_key) as mdir:
            entries, _ = parse_memory_markdown((mdir / "MEMORY.md").read_text(encoding="utf-8"), default_date=today)
            meta = self._load_meta_locked(mdir)
            entries, affected_id = mutator(entries, clean_id, clean_cond, clean_dir, today)
            meta["last_writer"] = "AGENT"
            sha = self._save_entries_and_meta_locked(mdir, target_vault_key, entries, meta, now_ms=now_ms)
            self._refresh_vectors_locked(mdir, entries)
            return {
                "action": f"AGENT_{norm_op}_OK",
                "vault_key": target_vault_key,
                "line_id": affected_id,
                "sha256": sha,
                "total_entries": len(entries),
            }

    def _refresh_vectors_locked(
        self,
        mdir: Path,
        entries: list[MemoryLineEntry],
        *,
        expected_dim: int | None = None,
    ) -> dict[str, Any]:
        vp = mdir / "memory_vectors.json"
        cache: dict[str, Any] = {}
        if vp.is_file():
            try:
                loaded = json.loads(vp.read_text(encoding="utf-8"))
                cache = dict(loaded.get("vectors") or {}) if isinstance(loaded, dict) else {}
            except Exception:
                cache = {}
        next_cache: dict[str, Any] = {}
        for ent in entries:
            if ent.source != "AGENT_CURATED":
                continue
            dig = ent.content_digest()
            prev = cache.get(ent.line_id)
            prev_vec = prev.get("vector") if isinstance(prev, dict) else None
            dim_ok = (expected_dim is None) or (isinstance(prev_vec, list) and len(prev_vec) == expected_dim)
            if isinstance(prev, dict) and prev.get("digest") == dig and prev_vec and dim_ok:
                next_cache[ent.line_id] = prev
                continue
            vec = self._embed_fn(f"{ent.condition}: {ent.directive}")
            next_cache[ent.line_id] = {"digest": dig, "dim": len(vec), "vector": vec}
        _atomic_write_utf8(vp, json.dumps({"vectors": next_cache}, ensure_ascii=False) + "\n")
        return next_cache

    def compile_qwen_xml_tail_delta(
        self,
        *,
        vault_key: str,
        user_prompt: str,
        edition_mode: str = "ENTERPRISE",
        top_k_curated: int = 3,
        consume_edit_signal: bool = True,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Compile `MEMORY.md` into Qwen4-35B optimized closed XML blocks for `tail_delta` (`0 bytes` `messages[0]` drift)."""
        synced = self.sync_external_disk_edits(vault_key, now_ms=now_ms)
        entries: list[MemoryLineEntry] = synced["entries"]
        curated = [e for e in entries if e.source == "AGENT_CURATED"]
        probe_dim = len(self._embed_fn(user_prompt)) if (curated and user_prompt) else None
        with self._locked_member_dir(vault_key) as mdir:
            meta = self._load_meta_locked(mdir)
            vec_map = self._refresh_vectors_locked(mdir, entries, expected_dim=probe_dim)
            signal_xml = self._consume_one_shot_signal_locked(mdir, meta) if consume_edit_signal else ""

        locked_xml = self._render_locked_xml([e for e in entries if e.source == "USER_EDIT"], edition_mode=edition_mode)
        recalled_xml, recalled_ids = self._render_recalled_xml(
            [e for e in entries if e.source == "AGENT_CURATED"],
            vec_map=vec_map,
            user_prompt=user_prompt,
            top_k=top_k_curated,
        )
        blocks = [b for b in (locked_xml, recalled_xml, signal_xml) if b]
        return {
            "tail_delta_xml": "\n\n".join(blocks),
            "has_locked_directives": bool(locked_xml),
            "recalled_line_ids": recalled_ids,
            "emitted_edit_signal": bool(signal_xml),
        }

    @staticmethod
    def _consume_one_shot_signal_locked(mdir: Path, meta: dict[str, Any]) -> str:
        pend = int(meta.get("pending_signal_seq") or 0)
        seen = int(meta.get("last_signaled_seq") or 0)
        if pend <= seen:
            return ""
        meta["last_signaled_seq"] = pend
        _atomic_write_utf8(mdir / "memory_meta.json", json.dumps(meta, ensure_ascii=False, indent=2) + "\n")
        writer = sanitize_for_qwen_xml(str(meta.get("last_writer") or "USER_EDIT"), max_chars=32)
        summary = sanitize_for_qwen_xml(str(meta.get("last_diff_summary") or "用户更新了个人偏好"), max_chars=180)
        return (
            f'<memory_edit_signal seq="{pend}" source="{writer}" one_shot="true">\n'
            f"检测到成员本人刚刚修改了你的个人记忆账本 MEMORY.md（变更摘要：{summary}）。"
            f"请立即严格按最新锁定偏好作答；若当前是轻松日常对话，可自然俏皮地顺口提一句你察觉到了记忆被更新，若正处理紧急严肃任务则直接执行新偏好不闲聊。\n"
            f"</memory_edit_signal>"
        )

    @staticmethod
    def _render_locked_xml(locked_entries: list[MemoryLineEntry], *, edition_mode: str = "ENTERPRISE") -> str:
        if not locked_entries:
            return ""
        norm_ed = str(edition_mode or "ENTERPRISE").strip().upper()
        eff_ed = norm_ed if norm_ed in EDITION_LOCKED_DIRECTIVES_RULES else "ENTERPRISE"
        rule_txt = EDITION_LOCKED_DIRECTIVES_RULES[eff_ed]
        allowed_labels = {lbl for _, lbl in preference_slots_for_edition(eff_ed)}
        body_lines: list[str] = []
        for ent in locked_entries:
            if eff_ed == "ENTERPRISE" and ent.condition == "回复与汇报风格" and ent.condition not in allowed_labels:
                continue
            candidate = f"[{ent.line_id}] {ent.condition} -> {ent.directive}"
            if _estimate_tokens("\n".join([*body_lines, candidate])) > LOCKED_DIRECTIVES_MAX_TOKENS:
                break
            body_lines.append(candidate)
        if not body_lines:
            return ""
        return (
            f'<user_locked_directives authority="USER_SOVEREIGN" edition="{eff_ed}" m03_scope="P2P_ISOLATED" '
            f'rule="{rule_txt}">\n'
            + "\n".join(body_lines)
            + "\n</user_locked_directives>"
        )

    def _render_recalled_xml(
        self,
        curated_entries: list[MemoryLineEntry],
        *,
        vec_map: dict[str, Any],
        user_prompt: str,
        top_k: int,
    ) -> tuple[str, list[str]]:
        q = str(user_prompt or "").strip()
        if not curated_entries or not q:
            return "", []
        q_vec = self._embed_fn(q)
        scored: list[tuple[float, MemoryLineEntry]] = []
        for ent in curated_entries:
            e_vec = (vec_map.get(ent.line_id) or {}).get("vector") or []
            dense = max(0.0, _cosine_sim(q_vec, e_vec))
            lex = _lexical_bm25_proxy(q, f"{ent.condition} {ent.directive}")
            hybrid = 0.70 * dense + 0.30 * lex
            if hybrid >= HYBRID_MIN_RELEVANCE:
                scored.append((hybrid, ent))
        scored.sort(key=lambda item: item[0], reverse=True)
        picked_lines: list[str] = []
        picked_ids: list[str] = []
        for sc, ent in scored[: max(1, min(4, int(top_k)))]:
            line = f"[{ent.line_id}|score={sc:.2f}] {ent.condition} -> {ent.directive}"
            if _estimate_tokens("\n".join([*picked_lines, line])) > RECALLED_MEMORY_MAX_TOKENS:
                break
            picked_lines.append(line)
            picked_ids.append(ent.line_id)
        if not picked_lines:
            return "", []
        return (
            '<recalled_personal_memory sampler="hybrid_768d_bm25" m03_scope="P2P_ISOLATED">\n'
            + "\n".join(picked_lines)
            + "\n</recalled_personal_memory>",
            picked_ids,
        )
