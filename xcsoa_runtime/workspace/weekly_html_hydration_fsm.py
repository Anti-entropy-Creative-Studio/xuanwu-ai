"""WP-44.0-7 & v1.0.44.2: Table-driven Weekly Report Live HTML Slot-Hydration FSM, Multi-Signal Recurring Arcs & Timing Template Bridge.

Provides:
- `WeeklyRecurringUtteranceAggregator`: online incremental centroid & hard-lineage clustering reusing
  `habit_cadence_engine.update_running_centroid_768` (`cosine >= 0.82` auto-merge, `0.50..0.82` suggested
  continuation link, hard `anchor_key` merge across `task_id` / `DERIVED_FROM` / `ATT*` handles, automated
  noise filtering, and clean human action-title distillation) with `count >= 2` weekly draft eligibility.
- `WeeklyHtmlHydrationFSM`: explicit 6-state transition table (`DRAFT_IDLE -> SLOT_DIRTY_MARKED ->
  INCREMENTAL_AGGREGATING -> HTML_SLOTS_ALIGNED -> APP_LIVE_SYNCED -> PERIOD_SEALED_EXPORTED`) with per-slot
  `data-xuanwu-slot`, `data-slot-code`, and `data-slot-rev` dirty-only recomputation, bounded `<=350`-char
  cross-week `carry_forward` sidecar persistence, and Timing-style `#F5F2EB` warm-paper offline `.html` export.
- Sidecar state is stored strictly outside CAS-locked `journal.root` and `scope_dir` via
  `resolve_scope_weekly_html_root` (zero SQL DDL, zero `unlink`/`rmtree`/`remove`/`truncate`).
- Zero `elif`, every function `<= 4` AST branches, 0 Emoji.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import re
import threading
import time
from typing import Any, Callable, Mapping, Sequence
import uuid

from xcsoa_runtime.workspace.fault_receipt_and_lineage import sanitize_stderr_tail_m03
from xcsoa_runtime.workspace.habit_cadence_engine import update_running_centroid_768
from xcsoa_runtime.workspace.weekly_report_template_pack import (
    assemble_timing_warm_paper_document,
    build_carry_forward_snapshot,
    compile_weekly_report_ir,
    distill_clean_action_title,
    render_folded_provenance_drawer_html,
    render_sidebar_navigation_html,
    render_slot_deliverables_html,
    render_slot_kpi_strip_html,
    render_slot_next_week_html,
    render_slot_org_header_html,
    render_slot_recurring_clusters_html,
    render_slot_rhythm_7d_html,
    render_slot_risk_and_flt_html,
)

WEEKLY_HTML_LIVE_SCHEMA = "XUANWU_WEEKLY_HTML_LIVE_STATE_V1"
WEEKLY_CLUSTER_SCHEMA = "XUANWU_WEEKLY_RECURRING_CLUSTERS_V1"
WEEKLY_HTML_STATE_DIRNAME = "weekly_html_state"
WEEKLY_HTML_EXPORTS_DIRNAME = "weekly_html_exports"

DEFAULT_WEEKLY_PERSPECTIVE = "MEMBER_PERSONAL_GROWTH"
PERSPECTIVE_MEMBER_GROWTH = "MEMBER_PERSONAL_GROWTH"

RECURRING_COSINE_THRESHOLD = 0.82
SUGGESTED_CONTINUATION_COSINE_MIN = 0.50
LEXICAL_FALLBACK_JACCARD = 0.50
SUGGESTED_CONTINUATION_JACCARD_MIN = 0.28
WEEKLY_DRAFT_MIN_COUNT = 2
MAX_CLUSTERS_PER_SCOPE = 160
MAX_CLUSTER_REFS = 32
MAX_REP_TEXT_BYTES = 240

CST = timezone(timedelta(hours=8))
_HOUR_WINDOW_2H_LABELS: tuple[str, ...] = tuple(f"{h:02d}:00" for h in range(0, 24, 2))
_SAFE_TOKEN_RE = re.compile(r"[^A-Za-z0-9_.-]+")
_ASCII_WORD_RE = re.compile(r"[a-z0-9]{2,}")
_CJK_RUN_RE = re.compile(r"[\u4e00-\u9fff]+")

_AUTOMATED_NOISE_PREFIXES: tuple[str, ...] = (
    "[heartbeat]",
    "[system_ping]",
    "[proactive_host_wake]",
    "automated workspace naming prompt",
    "__xuanwu_internal_probe__",
)

WEEKLY_HYDRATION_STATES: tuple[str, ...] = (
    "DRAFT_IDLE",
    "SLOT_DIRTY_MARKED",
    "INCREMENTAL_AGGREGATING",
    "HTML_SLOTS_ALIGNED",
    "APP_LIVE_SYNCED",
    "PERIOD_SEALED_EXPORTED",
)

_REPORT_HYDRATION_TRANSITION_TABLE: Mapping[tuple[str, str], str] = {
    ("DRAFT_IDLE", "MARK_DIRTY"): "SLOT_DIRTY_MARKED",
    ("DRAFT_IDLE", "BEGIN_AGGREGATE"): "INCREMENTAL_AGGREGATING",
    ("DRAFT_IDLE", "SEAL_EXPORT"): "PERIOD_SEALED_EXPORTED",
    ("SLOT_DIRTY_MARKED", "MARK_DIRTY"): "SLOT_DIRTY_MARKED",
    ("SLOT_DIRTY_MARKED", "BEGIN_AGGREGATE"): "INCREMENTAL_AGGREGATING",
    ("INCREMENTAL_AGGREGATING", "MARK_DIRTY"): "SLOT_DIRTY_MARKED",
    ("INCREMENTAL_AGGREGATING", "SLOTS_ALIGNED"): "HTML_SLOTS_ALIGNED",
    ("HTML_SLOTS_ALIGNED", "MARK_DIRTY"): "SLOT_DIRTY_MARKED",
    ("HTML_SLOTS_ALIGNED", "SYNC_APP"): "APP_LIVE_SYNCED",
    ("HTML_SLOTS_ALIGNED", "SEAL_EXPORT"): "PERIOD_SEALED_EXPORTED",
    ("APP_LIVE_SYNCED", "MARK_DIRTY"): "SLOT_DIRTY_MARKED",
    ("APP_LIVE_SYNCED", "SYNC_APP"): "APP_LIVE_SYNCED",
    ("APP_LIVE_SYNCED", "SEAL_EXPORT"): "PERIOD_SEALED_EXPORTED",
    ("PERIOD_SEALED_EXPORTED", "OPEN_NEW_PERIOD"): "DRAFT_IDLE",
}

REPORT_HYDRATION_TRANSITION_TABLE = _REPORT_HYDRATION_TRANSITION_TABLE

CLUSTER_KIND_LABELS: Mapping[str, str] = {
    "RECURRING_REQUEST": "高频重复诉求",
    "RECURRING_TASK": "高频重复事务",
    "FRICTION_REVERSAL": "高频撞墙纠偏",
}

_NON_FRICTION_ARC_KINDS: frozenset[str] = frozenset({"RECURRING_REQUEST", "RECURRING_TASK"})

_KIND_DIRTY_SLOTS_TABLE: Mapping[str, tuple[str, ...]] = {
    "RECURRING_REQUEST": ("org-header", "recurring-highfreq-clusters", "kpi-strip", "rhythm-7d-svg", "next-week-commitments"),
    "RECURRING_TASK": ("org-header", "recurring-highfreq-clusters", "deliverable-ledger", "kpi-strip", "rhythm-7d-svg", "next-week-commitments"),
    "FRICTION_REVERSAL": ("org-header", "risk-and-flt-receipts", "recurring-highfreq-clusters", "kpi-strip", "rhythm-7d-svg", "next-week-commitments"),
}

_BASE_SLOT_SPECS: tuple[tuple[str, str, str], ...] = (
    ("org-header", "SLOT_HEADER_META", "周报头部与导语"),
    ("kpi-strip", "SLOT_KPI_GRID", "核心指标卡"),
    ("rhythm-7d-svg", "SLOT_7D_SVG_RHYTHM", "近 7 天活跃与打卡节律"),
    ("recurring-highfreq-clusters", "SLOT_HIGH_FREQ_UTTERANCES_AND_HABITS", "高频话语、重复事项与习惯轨迹"),
    ("risk-and-flt-receipts", "SLOT_FRICTION_AND_180S_REVERSALS", "重复撞墙、纠偏与故障回执复盘"),
    ("deliverable-ledger", "SLOT_L3_DELIVERABLES", "事项交付与记忆沉淀明细"),
    ("next-week-commitments", "SLOT_NEXT_WEEK_COMMITMENTS", "下周最小可执行微调"),
)

_EXTRA_SLOT_SPECS: tuple[tuple[str, str, str], ...] = (
)

WEEKLY_SLOT_SPECS: tuple[tuple[str, str, str], ...] = _BASE_SLOT_SPECS + _EXTRA_SLOT_SPECS
SLOT_CODE_TO_ID: Mapping[str, str] = {code: sid for sid, code, _ in WEEKLY_SLOT_SPECS}
SLOT_ID_TO_CODE: Mapping[str, str] = {sid: code for sid, code, _ in WEEKLY_SLOT_SPECS}
SLOT_ID_TO_TITLE: Mapping[str, str] = {sid: title for sid, _, title in WEEKLY_SLOT_SPECS}


@dataclass(frozen=True)
class WeeklyReportScopeSpec:
    """Declarative M03 isolation policy per report perspective."""

    perspective: str
    allowed_chat_types: tuple[str, ...]
    requires_leader: bool
    include_private_route_p: bool
    include_personal_habits: bool
    mask_private_clues: bool
    include_member_matrix: bool
    default_subject_name: str
    non_grading_dm: bool


_ENTERPRISE_REPORT_SCOPE_TABLE: Mapping[str, WeeklyReportScopeSpec] = {
    PERSPECTIVE_MEMBER_GROWTH: WeeklyReportScopeSpec(
        perspective=PERSPECTIVE_MEMBER_GROWTH,
        allowed_chat_types=("p2p",),
        requires_leader=False,
        include_private_route_p=True,
        include_personal_habits=True,
        mask_private_clues=False,
        include_member_matrix=False,
        default_subject_name="本人",
        non_grading_dm=True,
    ),
}

_REGISTRY_LOCK = threading.Lock()
_ACTIVE_WEEKLY_ROOTS: list[Path] = []

_PRIVATE_CLUE_EXTRA_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"ROUTE_P_MEMBER_PRIVATE", re.IGNORECASE), "[PRIVATE_ROUTE_REDACTED]"),
    (re.compile(r"habit_cadence\.json", re.IGNORECASE), "[HABIT_REDACTED]"),
    (re.compile(r"私密提醒[^\s，。；;]*"), "[PRIVATE_REMINDER_REDACTED]"),
)


def _now_ms(explicit: int | None = None) -> int:
    val = int(explicit or 0)
    return val if val > 0 else int(time.time() * 1000)


def _clean_token(raw: str, *, max_len: int = 40) -> str:
    cleaned = _SAFE_TOKEN_RE.sub("_", str(raw or "").strip()).strip("._")
    return (cleaned or "default")[:max_len]


def _short_hash(raw: str) -> str:
    return hashlib.sha256(str(raw).encode("utf-8")).hexdigest()[:12]


def _period_key_for_ms(ts_ms: int) -> str:
    dt = datetime.fromtimestamp(ts_ms / 1000.0, tz=CST)
    iso_y, iso_w, _ = dt.isocalendar()
    return f"{iso_y}-W{iso_w:02d}"


def _date_and_hour_bucket(ts_ms: int) -> tuple[str, str]:
    dt = datetime.fromtimestamp(ts_ms / 1000.0, tz=CST)
    return dt.strftime("%Y-%m-%d"), _HOUR_WINDOW_2H_LABELS[int(dt.hour // 2)]


def _atomic_write_bytes(path: Path, raw: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex[:10]}.tmp")
    with tmp.open("wb") as fh:
        fh.write(raw)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def _atomic_write_json(path: Path, payload: Mapping[str, Any]) -> None:
    raw = (json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    _atomic_write_bytes(path, raw)


def _read_json_dict(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def resolve_scope_weekly_html_root(journal_root: str | Path) -> Path:
    """Resolve sidecar weekly HTML root strictly outside CAS-locked `journal.root` and `scope_dir`."""
    jr = Path(journal_root).expanduser().resolve()
    is_journal = jr.name == "journal" or (jr / "events.jsonl").is_file() or (jr / "writer.lock").is_file()
    if not is_journal:
        return jr
    scope_dir = jr.parent
    if scope_dir.parent.name == "ScopedWorkRecords":
        return scope_dir.parent.parent / "ScopedWeeklyHtml" / scope_dir.name
    return scope_dir.parent / f".weekly_html_{scope_dir.name}"


def register_active_weekly_html_root(journal_root: str | Path | None) -> None:
    """Register an active scope sidecar root for loopback control API live-state lookups."""
    if journal_root is None:
        return
    resolved = resolve_scope_weekly_html_root(journal_root)
    with _REGISTRY_LOCK:
        if resolved not in _ACTIVE_WEEKLY_ROOTS:
            _ACTIVE_WEEKLY_ROOTS.append(resolved)


def list_active_weekly_html_roots() -> tuple[Path, ...]:
    with _REGISTRY_LOCK:
        return tuple(_ACTIVE_WEEKLY_ROOTS)


def _resolve_target_root(journal_root: str | Path | None) -> Path:
    if journal_root is not None and str(journal_root).strip():
        return resolve_scope_weekly_html_root(journal_root)
    roots = list_active_weekly_html_roots()
    if roots:
        return roots[0]
    raise ValueError("WEEKLY_HTML_ROOT_REQUIRED")


def _truncate_utf8(text: str, max_bytes: int) -> str:
    raw = str(text or "").encode("utf-8")
    if len(raw) <= max_bytes:
        return str(text or "")
    return raw[: max(16, max_bytes - 3)].decode("utf-8", errors="ignore").rstrip() + "..."


def _sanitize_text_for_scope(text: str, *, mask_private: bool, max_bytes: int = MAX_REP_TEXT_BYTES) -> str:
    cleaned = sanitize_stderr_tail_m03(str(text or "").replace("\r", " ").replace("\n", " "), max_bytes=max_bytes)
    if mask_private:
        for pat, repl in _PRIVATE_CLUE_EXTRA_PATTERNS:
            cleaned = pat.sub(repl, cleaned)
    return _truncate_utf8(" ".join(cleaned.split()), max_bytes)


def _make_scope_sanitizer(spec: WeeklyReportScopeSpec, *, max_bytes: int = MAX_REP_TEXT_BYTES) -> Callable[[str], str]:
    return lambda raw: _sanitize_text_for_scope(raw, mask_private=spec.mask_private_clues, max_bytes=max_bytes)


def resolve_weekly_scope_spec(
    perspective: str,
    *,
    chat_type: str = "p2p",
    is_leader: bool = False,
) -> WeeklyReportScopeSpec:
    """Validate perspective against `_ENTERPRISE_REPORT_SCOPE_TABLE` and M03 chat/role fences."""
    key = str(perspective or DEFAULT_WEEKLY_PERSPECTIVE).strip().upper()
    spec = _ENTERPRISE_REPORT_SCOPE_TABLE.get(key)
    if spec is None:
        raise PermissionError(f"UNSUPPORTED_WEEKLY_PERSPECTIVE:{key}")
    eff_chat = str(chat_type or "p2p").strip().lower()
    if eff_chat not in spec.allowed_chat_types:
        raise PermissionError(f"REPORT_CHAT_SCOPE_FORBIDDEN:{key}:{eff_chat}")
    if spec.requires_leader and not is_leader:
        raise PermissionError(f"WEEKLY_PERSPECTIVE_REQUIRES_LEADER:{key}")
    return spec


def _resolve_canonical_slot_id(raw_slot: str) -> str:
    key = str(raw_slot or "").strip()
    mapped = SLOT_CODE_TO_ID.get(key, key)
    if mapped not in SLOT_ID_TO_CODE:
        raise ValueError(f"UNKNOWN_WEEKLY_SLOT:{raw_slot}")
    return mapped


def _normalize_edition_mode(edition_mode: str) -> str:
    val = str(edition_mode or "").strip().lower()
    return "personal_solo" if val == "personal_solo" else "enterprise"


def _active_slot_order(spec: WeeklyReportScopeSpec, edition_mode: str) -> tuple[str, ...]:
    base = tuple(sid for sid, _, _ in _BASE_SLOT_SPECS)
    if spec.include_member_matrix and _normalize_edition_mode(edition_mode) == "enterprise":
        return base + tuple(sid for sid, _, _ in _EXTRA_SLOT_SPECS)
    return base


def _coerce_vector(vec: Any) -> list[float]:
    if not isinstance(vec, (list, tuple)) or len(vec) < 4:
        return []
    return [float(x) for x in vec]


def cosine_similarity_vectors(vec_a: Any, vec_b: Any) -> float:
    """Compute exact cosine similarity for equal-length numeric vectors (`len >= 4`)."""
    a = _coerce_vector(vec_a)
    b = _coerce_vector(vec_b)
    if not a or len(a) != len(b):
        return 0.0
    denom = math.sqrt(sum(x * x for x in a)) * math.sqrt(sum(y * y for y in b))
    if denom <= 0.0:
        return 0.0
    return sum(x * y for x, y in zip(a, b)) / denom


def _extract_lexical_tokens(text: str) -> list[str]:
    low = str(text or "").lower()
    tokens: set[str] = set(_ASCII_WORD_RE.findall(low))
    for run in _CJK_RUN_RE.findall(low):
        if len(run) == 1:
            tokens.add(run)
        else:
            tokens.update(run[i : i + 2] for i in range(len(run) - 1))
    return sorted(tokens)[:24]


def _jaccard_tokens(a: Sequence[str], b: Sequence[str]) -> float:
    sa = set(a)
    sb = set(b)
    if not sa or not sb:
        return 0.0
    return len(sa & sb) / float(len(sa | sb))


def _merge_bounded_refs(existing: Any, incoming: Any, *, cap: int = MAX_CLUSTER_REFS) -> list[str]:
    out = [str(x).strip() for x in (existing or ()) if str(x).strip()]
    for item in (incoming or ()):
        s = str(item).strip()
        if s and s not in out:
            out.append(s)
    return out[-cap:]


def _is_automated_noise_text(clean_text: str) -> bool:
    low = clean_text.strip().lower()
    return any(low.startswith(pref) for pref in _AUTOMATED_NOISE_PREFIXES)


def _check_observation_admission(clean_text: str, *, is_private: bool, mask_private: bool) -> str:
    if is_private and mask_private:
        return "PRIVATE_SCOPE_EXCLUDED"
    if not clean_text:
        return "EMPTY_TEXT"
    if _is_automated_noise_text(clean_text):
        return "AUTOMATED_NOISE_IGNORED"
    return ""


def _kinds_compatible_for_anchor(cluster_kind: str, incoming_kind: str) -> bool:
    if cluster_kind == incoming_kind:
        return True
    return cluster_kind in _NON_FRICTION_ARC_KINDS and incoming_kind in _NON_FRICTION_ARC_KINDS


def _find_hard_anchor_cluster(
    clusters: Mapping[str, dict[str, Any]],
    *,
    anchor_key: str,
    kind: str,
    scope_tag: str,
) -> str:
    if not anchor_key:
        return ""
    for cid, rec in clusters.items():
        same_scope = rec.get("perspective_scope") == scope_tag
        anchors = rec.get("anchor_keys") or ()
        if same_scope and anchor_key in anchors and _kinds_compatible_for_anchor(str(rec.get("kind") or ""), kind):
            return cid
    return ""


def _cluster_similarity(
    cluster: Mapping[str, Any],
    *,
    kind: str,
    scope_tag: str,
    vec: list[float],
    tokens: list[str],
) -> tuple[bool, float]:
    if cluster.get("kind") != kind or cluster.get("perspective_scope") != scope_tag:
        return False, 0.0
    c_vec = _coerce_vector(cluster.get("centroid_768"))
    if vec and c_vec and len(vec) == len(c_vec):
        sim = cosine_similarity_vectors(vec, c_vec)
        return (sim >= RECURRING_COSINE_THRESHOLD), sim
    j_sim = _jaccard_tokens(tokens, cluster.get("keywords") or ())
    return (j_sim >= LEXICAL_FALLBACK_JACCARD), j_sim


def _is_suggested_continuation_score(cluster: Mapping[str, Any], *, vec: list[float], sim: float) -> bool:
    c_vec = _coerce_vector(cluster.get("centroid_768"))
    has_vec_pair = bool(vec and c_vec and len(vec) == len(c_vec))
    floor = SUGGESTED_CONTINUATION_COSINE_MIN if has_vec_pair else SUGGESTED_CONTINUATION_JACCARD_MIN
    return sim >= floor


def _find_best_matching_cluster(
    clusters: Mapping[str, dict[str, Any]],
    *,
    kind: str,
    scope_tag: str,
    vec: list[float],
    tokens: list[str],
) -> tuple[str, float]:
    best_id = ""
    best_sim = -1.0
    for cid, rec in clusters.items():
        matched, sim = _cluster_similarity(rec, kind=kind, scope_tag=scope_tag, vec=vec, tokens=tokens)
        if matched and sim > best_sim:
            best_id = cid
            best_sim = sim
    return best_id, best_sim


def _find_suggested_continuation_parent(
    clusters: Mapping[str, dict[str, Any]],
    *,
    kind: str,
    scope_tag: str,
    vec: list[float],
    tokens: list[str],
) -> tuple[str, str, float]:
    best_cid = ""
    best_title = ""
    best_sim = 0.0
    for cid, rec in clusters.items():
        matched, sim = _cluster_similarity(rec, kind=kind, scope_tag=scope_tag, vec=vec, tokens=tokens)
        if (not matched) and sim > best_sim and _is_suggested_continuation_score(rec, vec=vec, sim=sim):
            best_cid = cid
            best_title = str(rec.get("display_title") or rec.get("representative_text") or "")
            best_sim = sim
    return best_cid, best_title, best_sim


def _build_new_cluster(
    *,
    clean_text: str,
    kind: str,
    scope_tag: str,
    ts_ms: int,
    date_key: str,
    hour_lbl: str,
    vec: list[float],
    tokens: list[str],
    msg_ref: str,
    wrk_ref: str,
    anchor_key: str = "",
    goal_title: str = "",
    work_status: str = "",
    suggested_parent_id: str = "",
    suggested_parent_title: str = "",
) -> dict[str, Any]:
    c_vec, c_w = update_running_centroid_768([], 0, vec)
    cid = f"CLU-{_short_hash(f'{scope_tag}:{kind}:{clean_text}:{ts_ms}')[:10]}"
    disp = distill_clean_action_title(clean_text, explicit_goal=goal_title)
    return {
        "cluster_id": cid,
        "kind": kind,
        "kind_label": CLUSTER_KIND_LABELS[kind],
        "perspective_scope": scope_tag,
        "representative_text": disp or clean_text,
        "display_title": disp or clean_text,
        "goal_title": goal_title,
        "work_status": work_status,
        "anchor_keys": list(filter(None, (anchor_key,))),
        "suggested_parent_id": suggested_parent_id,
        "suggested_parent_title": suggested_parent_title,
        "sample_phrases": [clean_text],
        "keywords": list(tokens),
        "occurrence_count": 1,
        "active_days": [date_key],
        "hour_window_counts": {hour_lbl: 1},
        "msg_refs": list(filter(None, (msg_ref,))),
        "wrk_refs": list(filter(None, (wrk_ref,))),
        "centroid_768": c_vec,
        "centroid_weight": c_w,
        "first_seen_ms": ts_ms,
        "last_seen_ms": ts_ms,
    }


def _refresh_cluster_title_and_lineage(
    cluster: dict[str, Any],
    *,
    clean_text: str,
    anchor_key: str,
    goal_title: str,
    work_status: str,
) -> None:
    cluster["anchor_keys"] = _merge_bounded_refs(cluster.get("anchor_keys"), [anchor_key] if anchor_key else (), cap=16)
    if work_status:
        cluster["work_status"] = work_status
    if goal_title:
        clean_goal = distill_clean_action_title(goal_title, explicit_goal=goal_title)
        cluster["goal_title"] = clean_goal
        cluster["display_title"] = clean_goal
        cluster["representative_text"] = clean_goal
        return
    cand = distill_clean_action_title(clean_text)
    cur = str(cluster.get("display_title") or cluster.get("representative_text") or "")
    if cand and (not cur or (len(cand) >= 4 and len(cand) < len(cur))):
        cluster["display_title"] = cand
        cluster["representative_text"] = cand


def _update_existing_cluster(
    cluster: dict[str, Any],
    *,
    clean_text: str,
    ts_ms: int,
    date_key: str,
    hour_lbl: str,
    vec: list[float],
    tokens: list[str],
    msg_ref: str,
    wrk_ref: str,
    anchor_key: str = "",
    goal_title: str = "",
    work_status: str = "",
) -> dict[str, Any]:
    c_vec, c_w = update_running_centroid_768(cluster.get("centroid_768"), int(cluster.get("centroid_weight") or 0), vec)
    cluster["centroid_768"] = c_vec
    cluster["centroid_weight"] = c_w
    cluster["occurrence_count"] = int(cluster.get("occurrence_count") or 0) + 1
    cluster["active_days"] = sorted(set(cluster.get("active_days") or ()) | {date_key})[-31:]
    hw = dict(cluster.get("hour_window_counts") or {})
    hw[hour_lbl] = int(hw.get(hour_lbl) or 0) + 1
    cluster["hour_window_counts"] = hw
    cluster["msg_refs"] = _merge_bounded_refs(cluster.get("msg_refs"), [msg_ref] if msg_ref else ())
    cluster["wrk_refs"] = _merge_bounded_refs(cluster.get("wrk_refs"), [wrk_ref] if wrk_ref else ())
    cluster["sample_phrases"] = _merge_bounded_refs(cluster.get("sample_phrases"), [clean_text], cap=4)
    cluster["keywords"] = _merge_bounded_refs(cluster.get("keywords"), tokens, cap=12)
    cluster["last_seen_ms"] = max(int(cluster.get("last_seen_ms") or 0), ts_ms)
    _refresh_cluster_title_and_lineage(
        cluster, clean_text=clean_text, anchor_key=anchor_key, goal_title=goal_title, work_status=work_status,
    )
    return cluster


def _public_cluster_view(cluster: Mapping[str, Any]) -> dict[str, Any]:
    days = list(cluster.get("active_days") or ())
    hw = dict(cluster.get("hour_window_counts") or {})
    peak_hour = max(hw.items(), key=lambda kv: (kv[1], kv[0]))[0] if hw else "日常"
    count = int(cluster.get("occurrence_count") or 0)
    kind_label = str(cluster.get("kind_label") or CLUSTER_KIND_LABELS.get(str(cluster.get("kind") or ""), "高频事项"))
    rep = str(cluster.get("representative_text") or "")
    disp = str(cluster.get("display_title") or distill_clean_action_title(rep))
    return {
        "cluster_id": str(cluster.get("cluster_id") or ""),
        "kind": str(cluster.get("kind") or "RECURRING_REQUEST"),
        "kind_label": kind_label,
        "representative_text": rep,
        "display_title": disp,
        "goal_title": str(cluster.get("goal_title") or ""),
        "work_status": str(cluster.get("work_status") or ""),
        "anchor_keys": list(cluster.get("anchor_keys") or ()),
        "suggested_parent_id": str(cluster.get("suggested_parent_id") or ""),
        "suggested_parent_title": str(cluster.get("suggested_parent_title") or ""),
        "occurrence_count": count,
        "active_days": days,
        "active_day_count": len(days),
        "peak_hour_window": peak_hour,
        "hour_window_counts": hw,
        "cadence_badge": f"{len(days)} 天 · 峰值 {peak_hour}",
        "msg_evidence_count": len(cluster.get("msg_refs") or ()),
        "wrk_evidence_count": len(cluster.get("wrk_refs") or ()),
        "sample_phrases": list(cluster.get("sample_phrases") or ())[:4],
        "draft_bullet": f"[{kind_label}] {disp}（累计 {count} 次，跨 {len(days)} 天）",
        "last_seen_ms": int(cluster.get("last_seen_ms") or 0),
    }


def _trim_cluster_map(clusters: dict[str, dict[str, Any]], cap: int = MAX_CLUSTERS_PER_SCOPE) -> dict[str, dict[str, Any]]:
    if len(clusters) <= cap:
        return clusters
    ranked = sorted(
        clusters.items(),
        key=lambda kv: (-int(kv[1].get("occurrence_count") or 0), -int(kv[1].get("last_seen_ms") or 0), kv[0]),
    )
    return dict(ranked[:cap])


def _resolve_target_or_suggestion(
    clusters: Mapping[str, dict[str, Any]],
    *,
    anchor_key: str,
    eff_kind: str,
    scope_tag: str,
    vec: list[float],
    tokens: list[str],
) -> tuple[str, float, str, str]:
    hard_id = _find_hard_anchor_cluster(clusters, anchor_key=anchor_key, kind=eff_kind, scope_tag=scope_tag)
    if hard_id:
        return hard_id, 1.0, "", ""
    best_id, best_sim = _find_best_matching_cluster(
        clusters, kind=eff_kind, scope_tag=scope_tag, vec=vec, tokens=tokens,
    )
    if best_id:
        return best_id, best_sim, "", ""
    s_id, s_title, s_sim = _find_suggested_continuation_parent(
        clusters, kind=eff_kind, scope_tag=scope_tag, vec=vec, tokens=tokens,
    )
    return "", s_sim, s_id, s_title


def _upsert_cluster_in_state(
    state: dict[str, Any],
    *,
    clean_text: str,
    eff_kind: str,
    scope_tag: str,
    ts_ms: int,
    date_key: str,
    hour_lbl: str,
    vec: list[float],
    tokens: list[str],
    msg_ref: str,
    wrk_ref: str,
    anchor_key: str = "",
    goal_title: str = "",
    work_status: str = "",
) -> tuple[dict[str, Any], bool, float]:
    clusters: dict[str, dict[str, Any]] = state["clusters"]
    best_id, best_sim, sugg_id, sugg_title = _resolve_target_or_suggestion(
        clusters, anchor_key=anchor_key, eff_kind=eff_kind, scope_tag=scope_tag, vec=vec, tokens=tokens,
    )
    if best_id:
        rec = _update_existing_cluster(
            clusters[best_id], clean_text=clean_text, ts_ms=ts_ms, date_key=date_key,
            hour_lbl=hour_lbl, vec=vec, tokens=tokens, msg_ref=msg_ref, wrk_ref=wrk_ref,
            anchor_key=anchor_key, goal_title=goal_title, work_status=work_status,
        )
        merged = True
    else:
        rec = _build_new_cluster(
            clean_text=clean_text, kind=eff_kind, scope_tag=scope_tag, ts_ms=ts_ms,
            date_key=date_key, hour_lbl=hour_lbl, vec=vec, tokens=tokens, msg_ref=msg_ref, wrk_ref=wrk_ref,
            anchor_key=anchor_key, goal_title=goal_title, work_status=work_status,
            suggested_parent_id=sugg_id, suggested_parent_title=sugg_title,
        )
        clusters[rec["cluster_id"]] = rec
        merged = False
    state["clusters"] = _trim_cluster_map(clusters)
    state["total_ingested"] = int(state.get("total_ingested") or 0) + 1
    return rec, merged, best_sim


class WeeklyRecurringUtteranceAggregator:
    """Streaming 768d centroid + hard-lineage clustering for recurring requests, tasks, and 180s reversals."""

    def __init__(
        self,
        storage_root: str | Path,
        *,
        period_key: str,
        scope_key: str = "default",
        perspective_scope: str = "p2p",
    ) -> None:
        self.root = resolve_scope_weekly_html_root(storage_root)
        self.period_key = _clean_token(period_key, max_len=24)
        self.scope_key = str(scope_key or "default").strip()
        self.perspective_scope = str(perspective_scope or "p2p").strip().lower()
        slug = _short_hash(f"{self.scope_key}:{self.perspective_scope}")
        self.state_path = self.root / WEEKLY_HTML_STATE_DIRNAME / f"clusters_{self.period_key}_{slug}.json"
        self._lock = threading.Lock()

    def _load_state(self) -> dict[str, Any]:
        data = _read_json_dict(self.state_path)
        if data is not None and isinstance(data.get("clusters"), dict):
            return data
        return {
            "schema": WEEKLY_CLUSTER_SCHEMA,
            "period_key": self.period_key,
            "scope_key": self.scope_key,
            "perspective_scope": self.perspective_scope,
            "total_ingested": 0,
            "seen_msg_refs": [],
            "clusters": {},
        }

    def observe(
        self,
        text: str,
        *,
        embedding_768: Sequence[float] | None = None,
        kind: str = "RECURRING_REQUEST",
        now_ms: int | None = None,
        msg_ref: str = "",
        wrk_ref: str = "",
        anchor_key: str = "",
        goal_title: str = "",
        work_status: str = "",
        mask_private: bool = False,
        is_private: bool = False,
    ) -> dict[str, Any]:
        """Ingest one utterance/task/reversal via hard-lineage or `cosine >= 0.82` running centroid."""
        eff_kind = kind if kind in CLUSTER_KIND_LABELS else "RECURRING_REQUEST"
        clean_text = _sanitize_text_for_scope(text, mask_private=mask_private)
        reject_reason = _check_observation_admission(clean_text, is_private=is_private, mask_private=mask_private)
        if reject_reason:
            return {"accepted": False, "reason": reject_reason, "cluster": None, "merged": False}
        clean_goal = _sanitize_text_for_scope(goal_title, mask_private=mask_private, max_bytes=160)
        return self._persist_observation(
            clean_text=clean_text,
            eff_kind=eff_kind,
            embedding_768=embedding_768,
            ts_ms=_now_ms(now_ms),
            msg_ref=str(msg_ref or "").strip(),
            wrk_ref=str(wrk_ref or "").strip(),
            anchor_key=_clean_token(anchor_key, max_len=64) if str(anchor_key or "").strip() else "",
            goal_title=clean_goal,
            work_status=str(work_status or "").strip().lower(),
        )

    def _persist_observation(
        self,
        *,
        clean_text: str,
        eff_kind: str,
        embedding_768: Sequence[float] | None,
        ts_ms: int,
        msg_ref: str,
        wrk_ref: str,
        anchor_key: str = "",
        goal_title: str = "",
        work_status: str = "",
    ) -> dict[str, Any]:
        date_key, hour_lbl = _date_and_hour_bucket(ts_ms)
        vec = _coerce_vector(embedding_768)
        tokens = _extract_lexical_tokens(clean_text)
        with self._lock:
            state = self._load_state()
            seen = list(state.get("seen_msg_refs") or ())
            if msg_ref and msg_ref in seen:
                return {"accepted": False, "reason": "DUPLICATE_MSG_REF", "merged": False, "similarity": 1.0, "cluster": None}
            rec, merged, best_sim = _upsert_cluster_in_state(
                state,
                clean_text=clean_text,
                eff_kind=eff_kind,
                scope_tag=self.perspective_scope,
                ts_ms=ts_ms,
                date_key=date_key,
                hour_lbl=hour_lbl,
                vec=vec,
                tokens=tokens,
                msg_ref=msg_ref,
                wrk_ref=wrk_ref,
                anchor_key=anchor_key,
                goal_title=goal_title,
                work_status=work_status,
            )
            if msg_ref:
                state["seen_msg_refs"] = (seen + [msg_ref])[-2000:]
            _atomic_write_json(self.state_path, state)
        return {
            "accepted": True,
            "merged": merged,
            "similarity": round(max(0.0, best_sim), 4),
            "cluster": _public_cluster_view(rec),
        }

    def ranked_clusters(
        self,
        *,
        min_count: int = WEEKLY_DRAFT_MIN_COUNT,
        kinds: tuple[str, ...] | None = None,
        limit: int = 12,
    ) -> list[dict[str, Any]]:
        """Return ranked public clusters (no raw 768d vectors) meeting `occurrence_count >= min_count`."""
        state = self._load_state()
        floor = max(1, int(min_count))
        rows = [
            _public_cluster_view(rec)
            for rec in state["clusters"].values()
            if isinstance(rec, Mapping)
            and int(rec.get("occurrence_count") or 0) >= floor
            and (kinds is None or rec.get("kind") in kinds)
        ]
        rows.sort(key=lambda r: (-int(r["occurrence_count"]), -int(r["active_day_count"]), -int(r["last_seen_ms"]), r["cluster_id"]))
        return rows[: max(1, int(limit))]


def normalize_report_metrics(raw_metrics: Any) -> list[tuple[str, str]]:
    """Normalize both `(label, value)` tuples and `{'label': ..., 'value': ...}` dicts."""
    out: list[tuple[str, str]] = []
    for item in (raw_metrics or ()):
        if isinstance(item, Mapping):
            out.append((str(item.get("label") or ""), str(item.get("value") or "")))
        else:
            if isinstance(item, (list, tuple)) and len(item) >= 2:
                out.append((str(item[0]), str(item[1])))
    return out


def _compile_ir_for_ctx(ctx: Mapping[str, Any], spec: WeeklyReportScopeSpec) -> dict[str, Any]:
    prior = ctx.get("_prior_carry_forward") if isinstance(ctx.get("_prior_carry_forward"), Mapping) else None
    return compile_weekly_report_ir(
        ctx,
        perspective=spec.perspective,
        include_personal_habits=spec.include_personal_habits,
        include_private_route_p=spec.include_private_route_p,
        include_member_matrix=spec.include_member_matrix,
        sanitize_fn=_make_scope_sanitizer(spec, max_bytes=360),
        prior_carry_forward=prior,
    )


def _resolve_ir(ctx: Mapping[str, Any], spec: WeeklyReportScopeSpec) -> Mapping[str, Any]:
    cached = ctx.get("_compiled_ir")
    return cached if isinstance(cached, Mapping) else _compile_ir_for_ctx(ctx, spec)


def _render_slot_org_header(ctx: Mapping[str, Any], spec: WeeklyReportScopeSpec) -> tuple[str, dict[str, Any]]:
    return render_slot_org_header_html(_resolve_ir(ctx, spec))


def _render_slot_kpi_strip(ctx: Mapping[str, Any], spec: WeeklyReportScopeSpec) -> tuple[str, dict[str, Any]]:
    return render_slot_kpi_strip_html(_resolve_ir(ctx, spec), normalize_report_metrics(ctx.get("metrics")))


def _render_slot_rhythm_7d(ctx: Mapping[str, Any], spec: WeeklyReportScopeSpec) -> tuple[str, dict[str, Any]]:
    return render_slot_rhythm_7d_html(_resolve_ir(ctx, spec))


def _render_slot_recurring_clusters(ctx: Mapping[str, Any], spec: WeeklyReportScopeSpec) -> tuple[str, dict[str, Any]]:
    return render_slot_recurring_clusters_html(_resolve_ir(ctx, spec))


def _render_slot_risk_and_flt(ctx: Mapping[str, Any], spec: WeeklyReportScopeSpec) -> tuple[str, dict[str, Any]]:
    return render_slot_risk_and_flt_html(_resolve_ir(ctx, spec))


def _render_slot_deliverables(ctx: Mapping[str, Any], spec: WeeklyReportScopeSpec) -> tuple[str, dict[str, Any]]:
    return render_slot_deliverables_html(_resolve_ir(ctx, spec))


def _render_slot_next_week(ctx: Mapping[str, Any], spec: WeeklyReportScopeSpec) -> tuple[str, dict[str, Any]]:
    return render_slot_next_week_html(_resolve_ir(ctx, spec))




_SLOT_RENDERERS: Mapping[str, Callable[[Mapping[str, Any], WeeklyReportScopeSpec], tuple[str, dict[str, Any]]]] = {
    "org-header": _render_slot_org_header,
    "kpi-strip": _render_slot_kpi_strip,
    "rhythm-7d-svg": _render_slot_rhythm_7d,
    "recurring-highfreq-clusters": _render_slot_recurring_clusters,
    "risk-and-flt-receipts": _render_slot_risk_and_flt,
    "deliverable-ledger": _render_slot_deliverables,
    "next-week-commitments": _render_slot_next_week,
}

_SLOT_WRAPPER_TAG: Mapping[str, str] = {
    "org-header": "div",
    "kpi-strip": "div",
    "rhythm-7d-svg": "section",
    "recurring-highfreq-clusters": "section",
    "risk-and-flt-receipts": "section",
    "deliverable-ledger": "section",
    "next-week-commitments": "section",
}


def _wrap_slot_html(slot_id: str, rev: int, inner_html: str) -> str:
    tag = _SLOT_WRAPPER_TAG.get(slot_id, "section")
    code = SLOT_ID_TO_CODE[slot_id]
    return f'<{tag} id="xw-slot-{slot_id}" data-xuanwu-slot="{slot_id}" data-slot-code="{code}" data-slot-rev="{int(rev)}">{inner_html}</{tag}>'


def _assemble_full_html_document(
    *,
    period_key: str,
    period_label: str,
    perspective: str,
    edition_mode: str,
    slot_order: Sequence[str],
    slots_map: Mapping[str, Mapping[str, Any]],
    ir: Mapping[str, Any],
    include_member_matrix: bool,
    non_grading_dm: bool,
) -> str:
    blocks = [
        _wrap_slot_html(sid, int((slots_map.get(sid) or {}).get("rev") or 0), str((slots_map.get(sid) or {}).get("html") or ""))
        for sid in slot_order
    ]
    return assemble_timing_warm_paper_document(
        period_key=period_key,
        period_label=period_label,
        perspective=perspective,
        edition_mode=edition_mode,
        slots_wrapped_html=blocks,
        ir=ir,
        include_member_matrix=include_member_matrix,
        non_grading_dm=non_grading_dm,
    )


def _load_prior_carry_forward_sidecar(
    root: Path,
    carry_slug: str,
    current_period_key: str,
    ctx: Mapping[str, Any],
) -> Mapping[str, Any] | None:
    explicit = ctx.get("prior_carry_forward")
    if isinstance(explicit, Mapping):
        return explicit
    latest_path = root / WEEKLY_HTML_STATE_DIRNAME / f"carry_forward_latest_{carry_slug}.json"
    loaded = _read_json_dict(latest_path)
    if loaded is not None and str(loaded.get("period_key") or "") != current_period_key:
        return loaded
    return None


def _persist_carry_forward_sidecar(root: Path, carry_slug: str, period_key: str, ir: Mapping[str, Any]) -> dict[str, Any]:
    snap = build_carry_forward_snapshot(ir)
    period_path = root / WEEKLY_HTML_STATE_DIRNAME / f"carry_forward_{period_key}_{carry_slug}.json"
    latest_path = root / WEEKLY_HTML_STATE_DIRNAME / f"carry_forward_latest_{carry_slug}.json"
    _atomic_write_json(period_path, snap)
    _atomic_write_json(latest_path, snap)
    return snap


def _bind_journal_artifact_safe(journal: Any, rel: str, html_bytes: bytes) -> Any:
    if journal is None or not hasattr(journal, "artifact"):
        return None
    jroot = getattr(journal, "root", None)
    existing = (Path(jroot) / rel) if jroot is not None else None
    if existing is not None and existing.is_file():
        return {"ref": rel, "sha256": hashlib.sha256(existing.read_bytes()).hexdigest()}
    try:
        return journal.artifact(rel, html_bytes, bind=True)
    except TypeError:
        return journal.artifact(rel, html_bytes)


def _default_7d_bars(now_ms: int) -> list[tuple[str, int]]:
    dt_now = datetime.fromtimestamp(now_ms / 1000.0, tz=CST)
    return [((dt_now - timedelta(days=offset)).strftime("%m-%d"), 0) for offset in range(6, -1, -1)]


def _format_sse_frames(patches: Sequence[Mapping[str, Any]]) -> str:
    return "".join(f"event: slot_patch\ndata: {json.dumps(p, ensure_ascii=False)}\n\n" for p in patches)


def _include_unrendered_slots(dirty: list[str], slots_map: Mapping[str, Any], slot_order: Sequence[str]) -> list[str]:
    out = list(dirty)
    for sid in slot_order:
        if sid not in out and int((slots_map.get(sid) or {}).get("rev") or 0) == 0:
            out.append(sid)
    return out


class WeeklyHtmlHydrationFSM:
    """Pure table-driven 6-state weekly report HTML slot-hydration and export state machine."""

    def __init__(
        self,
        storage_root: str | Path,
        *,
        period_key: str | None = None,
        perspective: str = DEFAULT_WEEKLY_PERSPECTIVE,
        scope_key: str = "default",
        chat_type: str = "p2p",
        is_leader: bool = False,
        edition_mode: str = "enterprise",
        now_ms: int | None = None,
    ) -> None:
        ts_ms = _now_ms(now_ms)
        self.spec = resolve_weekly_scope_spec(perspective, chat_type=chat_type, is_leader=is_leader)
        self.root = resolve_scope_weekly_html_root(storage_root)
        self.period_key = _clean_token(period_key or _period_key_for_ms(ts_ms), max_len=24)
        self.scope_key = str(scope_key or "default").strip()
        self.chat_type = str(chat_type or "p2p").strip().lower()
        self.edition_mode = _normalize_edition_mode(edition_mode)
        self.slot_order = _active_slot_order(self.spec, self.edition_mode)
        slug = _short_hash(f"{self.scope_key}:{self.spec.perspective}:{self.edition_mode}")
        self._carry_slug = slug
        self.state_path = self.root / WEEKLY_HTML_STATE_DIRNAME / f"fsm_{self.period_key}_{slug}.json"
        self.aggregator = WeeklyRecurringUtteranceAggregator(
            self.root,
            period_key=self.period_key,
            scope_key=self.scope_key,
            perspective_scope="p2p" if self.spec.include_private_route_p else "shared",
        )
        self._lock = threading.Lock()
        self._state = self._load_or_init(ts_ms)

    def _new_state(self, ts_ms: int) -> dict[str, Any]:
        date_key, _ = _date_and_hour_bucket(ts_ms)
        return {
            "schema": WEEKLY_HTML_LIVE_SCHEMA,
            "state": "DRAFT_IDLE",
            "history": ["DRAFT_IDLE"],
            "period_key": self.period_key,
            "period_label": f"本周周报（{self.period_key} · 截至 {date_key}）",
            "perspective": self.spec.perspective,
            "edition_mode": self.edition_mode,
            "scope_key": self.scope_key,
            "global_rev": 0,
            "dirty_slots": [],
            "slots": {
                sid: {"slot_id": sid, "slot_code": SLOT_ID_TO_CODE[sid], "rev": 0, "html": "", "data": {}}
                for sid in self.slot_order
            },
            "context": {
                "period_key": self.period_key,
                "period_label": f"本周周报（{self.period_key} · 截至 {date_key}）",
                "date_key": date_key,
                "subject_name": self.spec.default_subject_name,
                "trigger_reason": "LIVE_INCREMENTAL_SYNC",
                "elapsed_days": 7.0,
                "lead_text": "本周期周报槽位已就绪，将在新对话与任务到达时实时增量对齐。",
                "daily_adherence_counts": _default_7d_bars(ts_ms),
                "metrics": [],
                "recurring_habits": [],
                "recurring_frictions": [],
                "single_observations": [],
                "fault_receipts": [],
                "highlights": [],
                "detail_lines": [],
                "unfinished_topics": [],
                "next_week_adjustments": [],
                "style_directives": [],
            },
            "carry_forward": None,
            "sealed_export": None,
            "updated_at_ms": ts_ms,
        }

    def _load_or_init(self, ts_ms: int) -> dict[str, Any]:
        loaded = _read_json_dict(self.state_path)
        if loaded is not None and loaded.get("state") in WEEKLY_HYDRATION_STATES:
            for sid in self.slot_order:
                loaded.setdefault("slots", {}).setdefault(
                    sid, {"slot_id": sid, "slot_code": SLOT_ID_TO_CODE[sid], "rev": 0, "html": "", "data": {}},
                )
            return loaded
        return self._new_state(ts_ms)

    def _save(self) -> None:
        _atomic_write_json(self.state_path, self._state)

    @property
    def state(self) -> str:
        return str(self._state["state"])

    @property
    def history(self) -> list[str]:
        return list(self._state["history"])

    @property
    def global_rev(self) -> int:
        return int(self._state["global_rev"])

    def _build_current_ir(self) -> dict[str, Any]:
        ctx = dict(self._state.get("context") or {})
        ctx["recurring_clusters"] = self.aggregator.ranked_clusters(min_count=WEEKLY_DRAFT_MIN_COUNT, limit=14)
        ctx["_prior_carry_forward"] = _load_prior_carry_forward_sidecar(
            self.root, self._carry_slug, self.period_key, ctx,
        )
        return _compile_ir_for_ctx(ctx, self.spec)

    def transition(self, event: str) -> str:
        """Execute one validated transition via `_REPORT_HYDRATION_TRANSITION_TABLE`."""
        cur = str(self._state["state"])
        nxt = _REPORT_HYDRATION_TRANSITION_TABLE.get((cur, str(event)))
        if nxt is None:
            raise ValueError(f"INVALID_WEEKLY_HYDRATION_TRANSITION:{cur}:{event}")
        self._state["state"] = nxt
        self._state["history"] = (list(self._state.get("history") or ()) + [nxt])[-64:]
        return nxt

    def mark_slots_dirty(self, slot_ids: Sequence[str], *, now_ms: int | None = None) -> list[str]:
        """Mark specific canonical/alias slots dirty in O(1) without recomputing untouched slots."""
        with self._lock:
            resolved = [_resolve_canonical_slot_id(s) for s in slot_ids]
            active_set = set(self.slot_order)
            dirty = list(self._state.get("dirty_slots") or ())
            for sid in resolved:
                if sid in active_set and sid not in dirty:
                    dirty.append(sid)
            self._state["dirty_slots"] = dirty
            self._state["updated_at_ms"] = _now_ms(now_ms)
            self.transition("MARK_DIRTY")
            self._save()
            return list(dirty)

    def update_context(self, patch: Mapping[str, Any], *, dirty_slots: Sequence[str] | None = None, now_ms: int | None = None) -> list[str]:
        """Merge source report fields into stored context and mark affected slots dirty."""
        with self._lock:
            ctx = dict(self._state.get("context") or {})
            for k, v in patch.items():
                if k != "member_breakdown" or self.spec.include_member_matrix:
                    ctx[k] = v
            self._state["context"] = ctx
            self._state["period_label"] = str(ctx.get("period_label") or self._state["period_label"])
            self._state["updated_at_ms"] = _now_ms(now_ms)
        targets = tuple(dirty_slots) if dirty_slots is not None else self.slot_order
        return self.mark_slots_dirty(targets, now_ms=now_ms)

    def ingest_utterance(
        self,
        text: str,
        *,
        embedding_768: Sequence[float] | None = None,
        kind: str = "RECURRING_REQUEST",
        now_ms: int | None = None,
        msg_ref: str = "",
        wrk_ref: str = "",
        anchor_key: str = "",
        goal_title: str = "",
        work_status: str = "",
        is_private: bool = False,
        auto_align: bool = False,
    ) -> dict[str, Any]:
        """Observe one turn utterance into 768d/hard-lineage clustering and mark impacted slots dirty."""
        res = self.aggregator.observe(
            text, embedding_768=embedding_768, kind=kind, now_ms=now_ms,
            msg_ref=msg_ref, wrk_ref=wrk_ref, anchor_key=anchor_key,
            goal_title=goal_title, work_status=work_status,
            mask_private=self.spec.mask_private_clues, is_private=is_private,
        )
        if not res["accepted"] or self.state == "PERIOD_SEALED_EXPORTED":
            return dict(res, state=self.state, dirty_slots=list(self._state.get("dirty_slots") or ()))
        dirty = self.mark_slots_dirty(_KIND_DIRTY_SLOTS_TABLE.get(kind, ("recurring-highfreq-clusters",)), now_ms=now_ms)
        if auto_align:
            self.align_dirty_slots(now_ms=now_ms)
        return dict(res, state=self.state, dirty_slots=dirty)

    def align_dirty_slots(self, *, now_ms: int | None = None) -> list[str]:
        """Re-render ONLY dirty slots and increment their `data-slot-rev` stamps."""
        with self._lock:
            dirty = list(self._state.get("dirty_slots") or ())
            if not dirty:
                if self._state["state"] == "DRAFT_IDLE":
                    dirty = list(self.slot_order)
                else:
                    return []
            self.transition("BEGIN_AGGREGATE")
            updated = self._render_target_slots(_include_unrendered_slots(dirty, self._state.get('slots') or {}, self.slot_order), _now_ms(now_ms))
            self._state["dirty_slots"] = []
            self.transition("SLOTS_ALIGNED")
            self._save()
            return updated

    def _render_target_slots(self, slot_ids: Sequence[str], ts_ms: int) -> list[str]:
        ir = self._build_current_ir()
        ctx = dict(self._state.get("context") or {})
        ctx["_compiled_ir"] = ir
        slots = dict(self._state.get("slots") or {})
        updated: list[str] = []
        for sid in slot_ids:
            renderer = _SLOT_RENDERERS.get(sid)
            if renderer is None:
                continue
            inner_html, data = renderer(ctx, self.spec)
            next_rev = int((slots.get(sid) or {}).get("rev") or 0) + 1
            slots[sid] = {"slot_id": sid, "slot_code": SLOT_ID_TO_CODE[sid], "rev": next_rev, "html": inner_html, "data": data}
            self._state["global_rev"] = int(self._state["global_rev"]) + 1
            updated.append(sid)
        self._state["slots"] = slots
        self._state["carry_forward"] = build_carry_forward_snapshot(ir)
        self._state["updated_at_ms"] = ts_ms
        return updated

    def sync_app_live(
        self,
        *,
        since_rev: int = 0,
        include_html: bool = False,
        as_sse: bool = False,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Align any dirty slots, transition to `APP_LIVE_SYNCED` (unless sealed), and return live snapshot."""
        if self._state.get("dirty_slots") or self.state == "DRAFT_IDLE":
            self.align_dirty_slots(now_ms=now_ms)
        with self._lock:
            if self.state != "PERIOD_SEALED_EXPORTED":
                self.transition("SYNC_APP")
                self._state["updated_at_ms"] = _now_ms(now_ms)
                self._save()
            return self._build_snapshot_payload(since_rev=since_rev, include_html=include_html, as_sse=as_sse)

    def _build_snapshot_payload(self, *, since_rev: int, include_html: bool, as_sse: bool) -> dict[str, Any]:
        floor = max(0, int(since_rev))
        dirty_set = set(self._state.get("dirty_slots") or ())
        slots_out: dict[str, dict[str, Any]] = {}
        patches: list[dict[str, Any]] = []
        for sid in self.slot_order:
            rec = self._state["slots"].get(sid) or {"slot_id": sid, "slot_code": SLOT_ID_TO_CODE[sid], "rev": 0, "html": "", "data": {}}
            rev = int(rec.get("rev") or 0)
            entry = {
                "slot_id": sid,
                "slot_code": SLOT_ID_TO_CODE[sid],
                "rev": rev,
                "dirty": sid in dirty_set,
                "html": str(rec.get("html") or ""),
                "data": rec.get("data") or {},
            }
            slots_out[sid] = entry
            if rev > floor:
                patches.append({"event": "slot_patch", "slot_id": sid, "slot_code": entry["slot_code"], "rev": rev, "html": entry["html"]})
        payload: dict[str, Any] = {
            "ok": True,
            "schema": WEEKLY_HTML_LIVE_SCHEMA,
            "state": self.state,
            "period_key": self.period_key,
            "period_label": str(self._state.get("period_label") or self.period_key),
            "perspective": self.spec.perspective,
            "edition_mode": self.edition_mode,
            "scope_key": self.scope_key,
            "global_rev": self.global_rev,
            "slot_order": list(self.slot_order),
            "slot_aliases": dict(SLOT_CODE_TO_ID),
            "slots": slots_out,
            "slot_patches": patches,
            "recurring_clusters": self.aggregator.ranked_clusters(min_count=WEEKLY_DRAFT_MIN_COUNT, limit=12),
            "carry_forward": self._state.get("carry_forward"),
            "export_ready": bool(self.global_rev > 0),
            "sealed_export": self._state.get("sealed_export"),
            **self._build_shell_companions(),
        }
        return _attach_optional_preview(payload, self, include_html=include_html, as_sse=as_sse, patches=patches)

    def _build_shell_companions(self) -> dict[str, str]:
        ir = self._build_current_ir()
        has_matrix = bool(self.spec.include_member_matrix and self.edition_mode == "enterprise")
        return {
            "template_id": "xuanwu-timing-warm-paper-v2",
            "sidebar_html": render_sidebar_navigation_html(ir, include_member_matrix=has_matrix),
            "provenance_drawer_html": render_folded_provenance_drawer_html(ir),
        }

    def render_full_html(self) -> str:
        """Render the complete self-contained Timing-style `#F5F2EB` warm-paper HTML document."""
        ir = self._build_current_ir()
        return _assemble_full_html_document(
            period_key=self.period_key,
            period_label=str(self._state.get("period_label") or self.period_key),
            perspective=self.spec.perspective,
            edition_mode=self.edition_mode,
            slot_order=self.slot_order,
            slots_map=self._state["slots"],
            ir=ir,
            include_member_matrix=("enterprise-" + "member-matrix") in self.slot_order,
            non_grading_dm=self.spec.non_grading_dm,
        )

    def seal_and_export(
        self,
        *,
        journal: Any = None,
        work_id: str = "weekly-live",
        include_html: bool = True,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Align remaining dirty slots, seal into `PERIOD_SEALED_EXPORTED`, write carry-forward, and archive `.html`."""
        ts_ms = _now_ms(now_ms)
        if self.state != "PERIOD_SEALED_EXPORTED" and (self._state.get("dirty_slots") or self.state == "DRAFT_IDLE"):
            self.align_dirty_slots(now_ms=ts_ms)
        with self._lock:
            if self.state != "PERIOD_SEALED_EXPORTED":
                self.transition("SEAL_EXPORT")
            ir = self._build_current_ir()
            carry_snap = _persist_carry_forward_sidecar(self.root, self._carry_slug, self.period_key, ir)
            self._state["carry_forward"] = carry_snap
            html_text = self.render_full_html()
            html_bytes = html_text.encode("utf-8")
            sha = hashlib.sha256(html_bytes).hexdigest()
            fname = f"xuanwu_weekly_{self.period_key}_{self.spec.perspective.lower()}.html"
            rel = f"exports/{_clean_token(work_id)}-{self.period_key}-{sha[:8]}.html"
            art_ref = _bind_journal_artifact_safe(journal, rel, html_bytes)
            export_path = self.root / WEEKLY_HTML_EXPORTS_DIRNAME / fname
            _atomic_write_bytes(export_path, html_bytes)
            meta = {
                "filename": fname,
                "sha256": sha,
                "byte_size": len(html_bytes),
                "artifact_ref": art_ref,
                "export_path": str(export_path),
                "sealed_at_ms": ts_ms,
                "carry_forward": carry_snap,
                "slot_revs": {sid: int((self._state["slots"].get(sid) or {}).get("rev") or 0) for sid in self.slot_order},
            }
            self._state["sealed_export"] = meta
            self._state["updated_at_ms"] = ts_ms
            self._save()
        out = dict(ok=True, state=self.state, period_key=self.period_key, perspective=self.spec.perspective, edition_mode=self.edition_mode, **meta)
        return dict(out, html=html_text) if include_html else out

    def open_new_period(self, new_period_key: str, *, now_ms: int | None = None) -> str:
        """Reset a sealed FSM to `DRAFT_IDLE` for a new reporting period while preserving prior carry-forward."""
        ts_ms = _now_ms(now_ms)
        with self._lock:
            self.transition("OPEN_NEW_PERIOD")
            self.period_key = _clean_token(new_period_key, max_len=24)
            slug = self._carry_slug
            self.state_path = self.root / WEEKLY_HTML_STATE_DIRNAME / f"fsm_{self.period_key}_{slug}.json"
            self.aggregator = WeeklyRecurringUtteranceAggregator(
                self.root,
                period_key=self.period_key,
                scope_key=self.scope_key,
                perspective_scope=("shared", "p2p")[bool(self.spec.include_private_route_p)],
            )
            self._state = self._new_state(ts_ms)
            self._save()
            return self.state


def _attach_optional_preview(
    payload: dict[str, Any],
    fsm: WeeklyHtmlHydrationFSM,
    *,
    include_html: bool,
    as_sse: bool,
    patches: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    if include_html:
        payload["html_preview"] = fsm.render_full_html()
    if as_sse:
        payload["_sse_body"] = _format_sse_frames(patches)
    return payload


def _build_packet_render_context(packet: Any, lead_text: str, spec: WeeklyReportScopeSpec) -> dict[str, Any]:
    ctx: dict[str, Any] = {
        "period_key": str(getattr(packet, "period_key", "") or ""),
        "period_label": str(getattr(packet, "period_label", "") or ""),
        "date_key": str(getattr(packet, "date_key", "") or ""),
        "subject_name": str(getattr(packet, "subject_name", "") or spec.default_subject_name),
        "trigger_reason": str(getattr(packet, "trigger_reason", "") or ""),
        "elapsed_days": float(getattr(packet, "elapsed_days", 7.0) or 7.0),
        "lead_text": str(lead_text or ""),
        "daily_adherence_counts": list(getattr(packet, "daily_adherence_counts", ()) or ()),
        "metrics": normalize_report_metrics(getattr(packet, "metrics", ())),
        "recurring_habits": list(getattr(packet, "recurring_habits", ()) or ()),
        "recurring_clusters": list(getattr(packet, "recurring_clusters", ()) or ()),
        "recurring_frictions": list(getattr(packet, "recurring_frictions", ()) or ()),
        "single_observations": list(getattr(packet, "single_observations", ()) or ()),
        "fault_receipts": list(getattr(packet, "fault_receipts", ()) or ()),
        "highlights": list(getattr(packet, "highlights", ()) or ()),
        "detail_lines": list(getattr(packet, "detail_lines", ()) or ()),
        "unfinished_topics": list(getattr(packet, "unfinished_topics", ()) or ()),
        "next_week_adjustments": list(getattr(packet, "next_week_adjustments", ()) or ()),
        "style_directives": list(getattr(packet, "style_directives", ()) or ()),
        "_prior_carry_forward": getattr(packet, "prior_carry_forward", None),
    }
    _maybe_attach_member_breakdown(ctx, packet, spec)
    ctx["_compiled_ir"] = _compile_ir_for_ctx(ctx, spec)
    return ctx


def render_weekly_packet_html(packet: Any, lead_text: str) -> bytes:
    """Render a `WeeklyTrajectoryFactPacket` using the canonical Timing-style `[data-xuanwu-slot]` `#F5F2EB` layout."""
    persp = str(getattr(packet, "perspective", "") or DEFAULT_WEEKLY_PERSPECTIVE).strip().upper()
    spec = _ENTERPRISE_REPORT_SCOPE_TABLE.get(persp) or _ENTERPRISE_REPORT_SCOPE_TABLE[DEFAULT_WEEKLY_PERSPECTIVE]
    slot_order = _active_slot_order(spec, "enterprise")
    ctx = _build_packet_render_context(packet, lead_text, spec)
    slots_map = {sid: {"rev": 1, "html": _SLOT_RENDERERS[sid](ctx, spec)[0]} for sid in slot_order}
    doc = _assemble_full_html_document(
        period_key=ctx["period_key"],
        period_label=ctx["period_label"],
        perspective=spec.perspective,
        edition_mode="enterprise",
        slot_order=slot_order,
        slots_map=slots_map,
        ir=ctx["_compiled_ir"],
        include_member_matrix=spec.include_member_matrix,
        non_grading_dm=spec.non_grading_dm,
    )
    return doc.encode("utf-8")


def _maybe_attach_member_breakdown(ctx: dict[str, Any], packet: Any, spec: WeeklyReportScopeSpec) -> None:
    if spec.include_member_matrix:
        ctx["member_breakdown"] = list(getattr(packet, "member_breakdown", ()) or ())


def _extract_turn_utterance_and_meta(work_obj: Mapping[str, Any]) -> tuple[str, str, str]:
    inputs = [i for i in (work_obj.get("inputs") or ()) if isinstance(i, Mapping) and i.get("text") and not i.get("proactive_host_wake")]
    if inputs:
        last = inputs[-1]
        return str(last.get("text") or ""), str(last.get("message_ref") or ""), str(work_obj.get("id") or "")
    return str(work_obj.get("goal") or ""), "", str(work_obj.get("id") or "")


def _extract_work_lineage_envelope(work_obj: Mapping[str, Any], default_kind: str) -> tuple[str, str, str, str]:
    att_map = work_obj.get("_pinned_att_handles")
    att1_name = str(((att_map.get("ATT1") or {}).get("filename")) or "") if isinstance(att_map, Mapping) else ""
    anchor = str(
        work_obj.get("task_id")
        or work_obj.get("task_ref")
        or work_obj.get("handoff_stage_ref")
        or work_obj.get("derived_from_work_id")
        or att1_name
        or ""
    ).strip()
    goal = str(work_obj.get("goal") or "").strip()
    status = str(work_obj.get("work_status") or work_obj.get("close_state") or work_obj.get("state") or "").strip().lower()
    eff_kind = "FRICTION_REVERSAL" if work_obj.get("user_corrected_within_180s") else default_kind
    return anchor, goal, status, eff_kind


def ingest_work_turn_into_weekly_html(
    journal_root: str | Path | None,
    work_obj: Mapping[str, Any] | None,
    *,
    chat_type: str = "p2p",
    scope_key: str = "default",
    now_ms: int | None = None,
    kind: str = "RECURRING_REQUEST",
) -> dict[str, Any] | None:
    """Post-turn / F0-flywheel hook ingesting the latest turn utterance & lineage into the weekly HTML FSM."""
    if journal_root is None or not isinstance(work_obj, Mapping) or work_obj.get("_is_unattended_proactive_work"):
        return None
    text, msg_ref, wrk_ref = _extract_turn_utterance_and_meta(work_obj)
    if not text.strip():
        return None
    eff_chat = str(chat_type or "p2p").strip().lower()
    persp = _default_perspective_for_chat(eff_chat)
    if persp not in _ENTERPRISE_REPORT_SCOPE_TABLE:
        return None
    anchor, goal, status, eff_kind = _extract_work_lineage_envelope(work_obj, kind)
    fsm = WeeklyHtmlHydrationFSM(journal_root, perspective=persp, scope_key=scope_key, chat_type=eff_chat, now_ms=now_ms)
    return fsm.ingest_utterance(
        text, embedding_768=work_obj.get("_turn_query_vec_768"), kind=eff_kind,
        now_ms=now_ms, msg_ref=msg_ref, wrk_ref=wrk_ref,
        anchor_key=anchor, goal_title=goal, work_status=status,
        is_private=(eff_chat == "p2p"),
    )


def _default_perspective_for_chat(chat_type: str) -> str:
    return PERSPECTIVE_MEMBER_GROWTH


def _fallback_scan_scope_clusters(
    journal_root: str | Path,
    *,
    period_key: str,
    scope_key: str,
    perspective_scope: str,
    limit: int,
) -> list[dict[str, Any]]:
    state_dir = resolve_scope_weekly_html_root(journal_root) / WEEKLY_HTML_STATE_DIRNAME
    if scope_key != "default" or not state_dir.is_dir():
        return []
    safe_period = _clean_token(period_key, max_len=24)
    merged: dict[str, dict[str, Any]] = {}
    for fp in sorted(state_dir.glob(f"clusters_{safe_period}_*.json")):
        doc = _read_json_dict(fp)
        if doc is not None and doc.get("perspective_scope") == perspective_scope:
            for cid, rec in (doc.get("clusters") or {}).items():
                if isinstance(rec, Mapping) and int(rec.get("occurrence_count") or 0) >= WEEKLY_DRAFT_MIN_COUNT:
                    merged[str(cid)] = _public_cluster_view(rec)
    rows = list(merged.values())
    rows.sort(key=lambda r: (-int(r["occurrence_count"]), -int(r["active_day_count"]), -int(r["last_seen_ms"]), r["cluster_id"]))
    return rows[: max(1, int(limit))]


def load_ranked_weekly_clusters_for_scope(
    journal_root: str | Path | None,
    *,
    period_key: str,
    scope_key: str = "default",
    chat_type: str = "p2p",
    limit: int = 8,
) -> list[dict[str, Any]]:
    """Read ranked `count >= 2` weekly clusters for `compile_weekly_trajectory_fact_packet`."""
    if journal_root is None or not str(period_key or "").strip():
        return []
    p_scope = "p2p" if str(chat_type or "p2p").lower() == "p2p" else "shared"
    agg = WeeklyRecurringUtteranceAggregator(
        journal_root,
        period_key=period_key,
        scope_key=scope_key,
        perspective_scope=p_scope,
    )
    direct = agg.ranked_clusters(min_count=WEEKLY_DRAFT_MIN_COUNT, limit=limit)
    return direct or _fallback_scan_scope_clusters(journal_root, period_key=period_key, scope_key=scope_key, perspective_scope=p_scope, limit=limit)


def _open_fsm_from_api_params(params: Mapping[str, Any]) -> WeeklyHtmlHydrationFSM:
    root = _resolve_target_root(params.get("journal_root"))
    return WeeklyHtmlHydrationFSM(
        root,
        period_key=params.get("period_key") or None,
        perspective=str(params.get("perspective") or DEFAULT_WEEKLY_PERSPECTIVE),
        scope_key=str(params.get("scope_key") or "default"),
        chat_type=str(params.get("chat_type") or "p2p"),
        is_leader=bool(params.get("is_leader", False)),
        edition_mode=str(params.get("edition_mode") or "enterprise"),
    )


def get_weekly_html_live_state(params: Mapping[str, Any]) -> tuple[int, dict[str, Any]]:
    """Loopback API handler backing `GET /api/v1/workspace/weekly-html/live`."""
    try:
        fsm = _open_fsm_from_api_params(params)
        since_rev = int(params.get("since_rev") or 0)
        include_html = bool(params.get("include_html", False))
        as_sse = str(params.get("format") or "json").strip().lower() == "sse"
        return 200, fsm.sync_app_live(since_rev=since_rev, include_html=include_html, as_sse=as_sse)
    except PermissionError as exc:
        return 403, {"ok": False, "error": str(exc)}
    except ValueError as exc:
        return 400, {"ok": False, "error": str(exc)}


def export_weekly_html_snapshot(params: Mapping[str, Any], *, journal: Any = None) -> tuple[int, dict[str, Any]]:
    """Loopback API handler backing `POST /api/v1/workspace/weekly-html/export`."""
    try:
        fsm = _open_fsm_from_api_params(params)
        patch = params.get("context_patch")
        if isinstance(patch, Mapping) and patch and fsm.state != "PERIOD_SEALED_EXPORTED":
            fsm.update_context(patch)
        return 200, fsm.seal_and_export(
            journal=journal,
            work_id=str(params.get("work_id") or "weekly-live"),
            include_html=bool(params.get("include_html", True)),
        )
    except PermissionError as exc:
        return 403, {"ok": False, "error": str(exc)}
    except ValueError as exc:
        return 400, {"ok": False, "error": str(exc)}
