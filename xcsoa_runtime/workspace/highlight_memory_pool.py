"""Per-scope Episodic Highlight Pool (Emoji-Memo + F0 HIGH_RED), Weekly Serendipitous Echo,
Daily Proactive Greeting Planner, and Multi-WorkID <-> Context ID (CTX*) Epoch Registry.

Architectural invariants (XCSOA R03 UM01-UM12 & E01/E02/E05/E08/E09/E11/E12/E16):
- Zero SQLite DDL mutations; 100% per-scope isolated under `<scope_journal_root>/`.
- Strictly separated from L3 deterministic deadline `registered_tasks` and single-Work `work_memory`.
- Dynamic echo cues attach ONLY to the Step-1 tail of `user_k` (zero prefix/system mutation -> 100% KV-Cache hit).
- Explicit `CTX1..CTXn` and `HL1..HLn` short handles integrate natively with `HostHandleRegistry` and `context.search`.
"""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from xcsoa_runtime.platform.file_lock_compat import acquire_file_lock, release_file_lock
import hashlib
import json
import os
import pathlib
import random
import re
import threading
import uuid
from typing import Any

from xcsoa_runtime.tessera.grammar_manifest import get_compiled_pattern, get_grammar_section
from xcsoa_runtime.workspace.storage import digest

HIGHLIGHT_SCHEMA = "XUANWU_EPISODIC_HIGHLIGHT_V1"
ECHO_STATE_SCHEMA = "XUANWU_HIGHLIGHT_ECHO_STATE_V1"
CONTEXT_EPOCH_SCHEMA = "XUANWU_CONTEXT_EPOCHS_V1"
PROACTIVE_GREETING_SCHEMA = "XUANWU_DAILY_PROACTIVE_GREETING_V1"

MAX_ACTIVE_HIGHLIGHTS = 256
DEFAULT_WEEKLY_MIN_ECHOES = 3
CST_TZ = timezone(timedelta(hours=8))

_CATEGORY_LABELS: dict[str, str] = {
    "EXPENSE": "开销账目",
    "MEMO": "随手备忘",
    "PREFERENCE": "偏好习惯",
    "IDEA": "灵感构思",
    "EMOTION": "近期状态",
    "GENERAL": "日常记录",
}

_TOKEN_SPLIT_RE = re.compile(r"[\u4e00-\u9fff]{2,6}|[A-Za-z0-9_.-]{2,24}")


def _cst_datetime(now_ms: int) -> datetime:
    ts = (now_ms / 1000.0) if (isinstance(now_ms, int) and now_ms > 0) else datetime.now(tz=CST_TZ).timestamp()
    return datetime.fromtimestamp(ts, tz=CST_TZ)


def _iso_week_key(now_ms: int) -> tuple[str, int, str]:
    dt = _cst_datetime(now_ms)
    iso_year, iso_week, iso_weekday = dt.isocalendar()
    return f"{iso_year}-W{iso_week:02d}", int(iso_weekday), dt.strftime("%Y-%m-%d")


_EPISODIC_LOCKS_GUARD = threading.Lock()
_EPISODIC_RLOCKS: dict[str, threading.RLock] = {}


def _get_episodic_rlock(ep_root: pathlib.Path) -> threading.RLock:
    key = str(ep_root.resolve())
    with _EPISODIC_LOCKS_GUARD:
        lk = _EPISODIC_RLOCKS.get(key)
        if lk is None:
            lk = threading.RLock()
            _EPISODIC_RLOCKS[key] = lk
        return lk


@contextmanager
def _episodic_exclusive_lock(journal_root: pathlib.Path):
    """WS-01: Per-scope process RLock + OS fcntl.flock protecting read-modify-write cycles."""
    ep_root = resolve_scope_episodic_root(journal_root)
    ep_root.mkdir(parents=True, exist_ok=True)
    rlock = _get_episodic_rlock(ep_root)
    lock_path = ep_root / ".episodic_pool.lock"
    with rlock:
        fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            acquire_file_lock(fd)
            yield ep_root
        finally:
            try:
                release_file_lock(fd)
            finally:
                os.close(fd)


def _atomic_write_json(path: pathlib.Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    raw = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    try:
        with tmp.open("wb") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass


def _atomic_write_jsonl(path: pathlib.Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    raw = "".join(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n" for r in rows).encode("utf-8")
    try:
        with tmp.open("wb") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass


def _read_json_or_default(path: pathlib.Path, default: dict[str, Any]) -> dict[str, Any]:
    if not path.is_file():
        return dict(default)
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
        return loaded if isinstance(loaded, dict) else dict(default)
    except (OSError, ValueError):
        return dict(default)



def resolve_scope_episodic_root(journal_root: pathlib.Path) -> pathlib.Path:
    """Resolve 100% per-scope isolated sidecar directory outside CAS-locked journal.root."""
    jr = pathlib.Path(journal_root).resolve()
    if jr.name == "journal":
        scope_dir = jr.parent
        return scope_dir.parent.parent / "ScopedEpisodicHighlights" / scope_dir.name if scope_dir.parent.name == "ScopedWorkRecords" else scope_dir.parent / f".episodic_{scope_dir.name}"
    return jr


def _read_highlights_raw(journal_root: pathlib.Path) -> list[dict[str, Any]]:
    path = resolve_scope_episodic_root(journal_root) / "recent_highlights.jsonl"
    if not path.is_file():
        return []
    rows: list[dict[str, Any]] = []
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if not s:
                continue
            obj = json.loads(s)
            if isinstance(obj, dict) and obj.get("schema") == HIGHLIGHT_SCHEMA:
                rows.append(obj)
    except (OSError, ValueError):
        return rows
    return rows


def classify_highlight_salience(
    text: str,
    *,
    has_saved_memory: bool = False,
    is_react_only_memo: bool = False,
    fast_salience_hint: str | None = None,
) -> tuple[str, str]:
    """Classify (salience_tier, category) using declarative highlight_salience_grammar."""
    sample = str(text or "").strip()
    checks = (
        ("EXPENSE", "expense_or_amount_regex"),
        ("MEMO", "memo_or_commitment_regex"),
        ("PREFERENCE", "preference_or_habit_regex"),
        ("IDEA", "idea_or_spark_regex"),
        ("EMOTION", "emotion_or_milestone_regex"),
    )
    matched_cat = "GENERAL"
    for cat, pattern_key in checks:
        try:
            if sample and get_compiled_pattern("highlight_salience_grammar", pattern_key).search(sample):
                matched_cat = cat
                break
        except KeyError:
            continue
    is_high_red = (
        matched_cat in ("EXPENSE", "MEMO", "PREFERENCE", "IDEA")
        or bool(has_saved_memory)
        or (is_react_only_memo and len(sample) >= 4)
        or (str(fast_salience_hint or "").upper() == "HIGH_RED")
    )
    if matched_cat == "GENERAL" and (has_saved_memory or is_react_only_memo):
        matched_cat = "MEMO"
    return ("HIGH_RED" if is_high_red else "NORMAL"), matched_cat


def _norm_highlight_core(text: str) -> str:
    return re.sub(r"[\s\W_]+", "", str(text or ""), flags=re.UNICODE).casefold()


def _is_transient_query_constraint(text: str) -> bool:
    sample = str(text or "").strip()
    if not sample:
        return False
    try:
        if not get_compiled_pattern("highlight_salience_grammar", "transient_query_constraint_regex").search(sample):
            return False
    except KeyError:
        return False
    for explicit_key in ("memo_or_commitment_regex", "preference_or_habit_regex"):
        try:
            if get_compiled_pattern("highlight_salience_grammar", explicit_key).search(sample):
                return False
        except KeyError:
            continue
    return True


def _recover_exact_message_text_from_journal(journal_root: pathlib.Path, work_id: str, message_ref: str) -> str:
    if not work_id or not message_ref:
        return ""
    ev_path = journal_root / "events.jsonl"
    if not ev_path.is_file():
        return ""
    try:
        size = ev_path.stat().st_size
        with ev_path.open("rb") as f:
            if size > 524_288:
                f.seek(size - 524_288)
                chunk = f.read().splitlines()[1:]
            else:
                chunk = f.read().splitlines()
        for raw_ln in reversed(chunk):
            if b'"checkpoint"' not in raw_ln or work_id.encode("utf-8") not in raw_ln:
                continue
            ev = json.loads(raw_ln.decode("utf-8"))
            if ev.get("kind") != "checkpoint" or ev.get("work_id") != work_id:
                continue
            ref = ev.get("ref") or (ev.get("checkpoint") or {}).get("ref") or (ev.get("artifact") or {}).get("ref")
            if isinstance(ref, str) and (journal_root / ref).is_file():
                ckpt = json.loads((journal_root / ref).read_text(encoding="utf-8"))
                w_obj = ckpt.get("work") if isinstance(ckpt.get("work"), dict) else ckpt
                for inp in (w_obj.get("inputs") or ()):
                    if isinstance(inp, dict) and str(inp.get("message_ref") or "") == message_ref:
                        txt = str(inp.get("text") or "").strip()
                        if txt:
                            return txt
                break
        mi_dir = journal_root / "model_inputs"
        if mi_dir.is_dir():
            cands = sorted(
                mi_dir.glob(f"{work_id}-*.json"),
                key=lambda p: p.stat().st_mtime_ns,
                reverse=True,
            )
            for mp in cands[:6]:
                doc = json.loads(mp.read_text(encoding="utf-8"))
                snap = doc.get("snapshot") if isinstance(doc.get("snapshot"), dict) else doc
                for inp in (snap.get("inputs") or ()):
                    if isinstance(inp, dict) and str(inp.get("message_ref") or "") == message_ref:
                        txt = str(inp.get("text") or "").strip()
                        if txt:
                            return txt
    except Exception:
        return ""
    return ""


def _maybe_heal_f0_topic_header_row(r: dict[str, Any]) -> bool:
    vq = str(r.get("verbatim_user_quote") or "").strip()
    sm = str(r.get("summary") or "").strip()
    needs_fix = (
        r.get("source_kind") == "F0_HIGH_RED"
        and sm.startswith("# Topic Segment Summary")
        and bool(vq)
        and not vq.startswith("# Topic Segment Summary")
    )
    if needs_fix:
        r["summary"] = vq[:220]
    return needs_fix


def _apply_recovered_emoji_memo_text(r: dict[str, Any], exact_txt: str) -> None:
    qp = str(r.get("quoted_parent_text") or "").strip()
    r["verbatim_user_quote"] = exact_txt[:280]
    r["summary"] = (f"{qp[:80]} -> {exact_txt[:120]}" if qp else exact_txt[:180])
    tier_new, cat_new = classify_highlight_salience(
        f"{exact_txt} {qp}".strip(),
        is_react_only_memo=(r.get("reply_mode") == "REACT_ONLY"),
    )
    r["salience_tier"] = tier_new
    r["category"] = cat_new
    r["category_label"] = _CATEGORY_LABELS.get(cat_new, "日常记录")


def _maybe_heal_emoji_memo_concat(
    journal_root: pathlib.Path,
    r: dict[str, Any],
    other_quotes: list[tuple[str, str]],
) -> bool:
    mref = str(r.get("message_ref") or "")
    eligible = r.get("source_kind") == "EMOJI_MEMO" and int(r.get("work_revision") or 1) > 1 and bool(mref)
    if not eligible:
        return False
    vq = str(r.get("verbatim_user_quote") or "").strip()
    contains_other = any(om != mref and oq in vq and len(vq) > len(oq) + 4 for om, oq in other_quotes)
    exact_txt = (
        _recover_exact_message_text_from_journal(journal_root, str(r.get("work_id") or ""), mref)
        if (contains_other or len(vq) > 45)
        else ""
    )
    if not exact_txt or exact_txt == vq:
        return False
    _apply_recovered_emoji_memo_text(r, exact_txt)
    return True


def _heal_single_highlight_row(
    journal_root: pathlib.Path,
    orig: dict[str, Any],
    other_quotes: list[tuple[str, str]],
) -> tuple[dict[str, Any] | None, bool]:
    from xcsoa_runtime.workspace.wire_payload_sanitizer import heal_poisoned_highlight_row, is_raw_feishu_wire_payload
    r = dict(orig)
    d1 = _maybe_heal_f0_topic_header_row(r)
    d2 = _maybe_heal_emoji_memo_concat(journal_root, r, other_quotes)
    vq_now = str(r.get("verbatim_user_quote") or "").strip()
    rec_txt = (
        _recover_exact_message_text_from_journal(journal_root, str(r.get("work_id") or ""), str(r.get("message_ref") or ""))
        if is_raw_feishu_wire_payload(vq_now)
        else ""
    )
    cleaned_row, d3 = heal_poisoned_highlight_row(r, recovered_text=rec_txt)
    return cleaned_row, bool(d1 or d2 or d3)


def _sanitize_highlight_rows(journal_root: pathlib.Path, raw_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    other_quotes = [
        (str(r.get("message_ref") or ""), str(r.get("verbatim_user_quote") or "").strip())
        for r in raw_rows
        if len(str(r.get("verbatim_user_quote") or "").strip()) >= 6
    ]
    healed: list[dict[str, Any]] = []
    dirty_disk = False
    for orig in raw_rows:
        cleaned_row, row_dirty = _heal_single_highlight_row(journal_root, orig, other_quotes)
        dirty_disk = dirty_disk or row_dirty
        if cleaned_row is not None:
            healed.append(cleaned_row)
    if dirty_disk:
        try:
            _atomic_write_jsonl(resolve_scope_episodic_root(journal_root) / "recent_highlights.jsonl", healed)
        except Exception:
            pass
    return healed


def _is_duplicate_highlight_content(prev: dict[str, Any], cand: dict[str, Any]) -> bool:
    p_ms = int(prev.get("created_at_ms") or 0)
    c_ms = int(cand.get("created_at_ms") or 0)
    if p_ms > 0 and c_ms > 0 and abs(c_ms - p_ms) > 7 * 86_400_000:
        return False
    p_mref = str(prev.get("message_ref") or "")
    c_mref = str(cand.get("message_ref") or "")
    diff_msg = bool(p_mref and c_mref and p_mref != c_mref)
    pq = _norm_highlight_core(prev.get("verbatim_user_quote"))
    ps = _norm_highlight_core(prev.get("summary"))
    cq = _norm_highlight_core(cand.get("verbatim_user_quote"))
    cs = _norm_highlight_core(cand.get("summary"))
    for a, b in ((cq, pq), (cq, ps), (cs, pq), (cs, ps)):
        if len(a) >= 6 and len(b) >= 6 and (a in b or b in a):
            if diff_msg and max(len(a), len(b)) > int(min(len(a), len(b)) * 1.6) + 10:
                continue
            return True
    p_toks = {t.casefold() for t in _TOKEN_SPLIT_RE.findall(f"{prev.get('verbatim_user_quote', '')} {prev.get('summary', '')}")}
    c_toks = {t.casefold() for t in _TOKEN_SPLIT_RE.findall(f"{cand.get('verbatim_user_quote', '')} {cand.get('summary', '')}")}
    min_len = min(len(p_toks), len(c_toks))
    max_len = max(len(p_toks), len(c_toks))
    if diff_msg and max_len > int(min_len * 1.8) + 3:
        return False
    if min_len >= 3 and (len(p_toks & c_toks) / float(min_len)) >= 0.80:
        return True
    return False


def _upsert_highlight_row(journal_root: pathlib.Path, candidate: dict[str, Any]) -> dict[str, Any]:
    root = pathlib.Path(journal_root)
    with _episodic_exclusive_lock(root):
        return _upsert_highlight_row_locked(root, candidate)


def _upsert_highlight_row_locked(root: pathlib.Path, candidate: dict[str, Any]) -> dict[str, Any]:
    rows = _sanitize_highlight_rows(root, _read_highlights_raw(root))
    anchor_key = str(candidate.get("anchor_key") or "")
    existing_idx = next(
        (i for i, r in enumerate(rows) if anchor_key and r.get("anchor_key") == anchor_key),
        None,
    )
    if existing_idx is None:
        existing_idx = next(
            (i for i, r in enumerate(rows) if _is_duplicate_highlight_content(r, candidate)),
            None,
        )
    if existing_idx is not None:
        prev = rows[existing_idx]
        if prev.get("source_kind") == "EMOJI_MEMO" and candidate.get("source_kind") == "F0_HIGH_RED":
            return prev
        candidate["handle"] = prev.get("handle") or candidate.get("handle")
        candidate["highlight_id"] = prev.get("highlight_id") or candidate["highlight_id"]
        if prev.get("source_kind") == candidate.get("source_kind") and prev.get("created_at_ms"):
            candidate["created_at_ms"] = prev["created_at_ms"]
        rows[existing_idx] = candidate
    else:
        max_num = 0
        for r in rows:
            h = str(r.get("handle") or "")
            if h.startswith("HL") and h[2:].isdigit():
                max_num = max(max_num, int(h[2:]))
        candidate["handle"] = f"HL{max_num + 1}"
        rows.append(candidate)
    if len(rows) > MAX_ACTIVE_HIGHLIGHTS:
        rows = rows[-MAX_ACTIVE_HIGHLIGHTS:]
    _atomic_write_jsonl(resolve_scope_episodic_root(root) / "recent_highlights.jsonl", rows)
    return candidate


def _parse_small_cn_int(raw: str, cn_digits: dict[str, Any]) -> int:
    s = str(raw or "").strip()
    if s.isdigit():
        return int(s)
    return int(cn_digits.get(s, 0) or 0)


def _date_to_cst_morning_ms(year: int, month: int, day: int) -> int | None:
    try:
        dt = datetime(int(year), int(month), int(day), 9, 0, 0, tzinfo=CST_TZ)
        return int(dt.timestamp() * 1000)
    except ValueError:
        return None


def _extract_explicit_calendar_ms(text: str, base_dt: datetime) -> int | None:
    m_iso = get_compiled_pattern("calendar_time_grammar", "iso_date_regex").search(text)
    if m_iso:
        return _date_to_cst_morning_ms(int(m_iso.group(1)), int(m_iso.group(2)), int(m_iso.group(3)))
    m_cn = get_compiled_pattern("calendar_time_grammar", "cn_month_day_regex").search(text)
    if not m_cn:
        return None
    year = int(m_cn.group(1)) if m_cn.group(1) else base_dt.year
    cand = _date_to_cst_morning_ms(year, int(m_cn.group(2)), int(m_cn.group(3)))
    if cand is not None and not m_cn.group(1) and cand < int(base_dt.timestamp() * 1000) - 86_400_000:
        return _date_to_cst_morning_ms(year + 1, int(m_cn.group(2)), int(m_cn.group(3)))
    return cand


def _extract_relative_days_ms(text: str, base_dt: datetime, gram: dict[str, Any]) -> int | None:
    m_days = get_compiled_pattern("calendar_time_grammar", "days_after_regex").search(text)
    if m_days:
        days = _parse_small_cn_int(m_days.group(1), gram.get("cn_digits") or {})
        if days > 0:
            return int((base_dt + timedelta(days=days)).timestamp() * 1000)
    rel_table = (
        (3, gram.get("two_days_after_tomorrow") or ()),
        (2, gram.get("day_after_tomorrow") or ()),
        (1, gram.get("tomorrow_tokens") or ()),
    )
    for offset, toks in rel_table:
        if any(str(tok) in text for tok in toks if tok):
            target = (base_dt + timedelta(days=offset)).replace(hour=9, minute=0, second=0, microsecond=0)
            return int(target.timestamp() * 1000)
    return None


def extract_future_target_trigger_ms(text: str, now_ms: int = 0) -> int | None:
    """Declaratively extract an explicit future trigger timestamp (ms) via `calendar_time_grammar`."""
    sample = str(text or "").strip()
    if not sample:
        return None
    base_dt = _cst_datetime(now_ms)
    eff_now = int(now_ms or int(base_dt.timestamp() * 1000))
    try:
        gram = get_grammar_section("calendar_time_grammar")
        cand = _extract_explicit_calendar_ms(sample, base_dt)
        if cand is None:
            cand = _extract_relative_days_ms(sample, base_dt, gram)
    except KeyError:
        return None
    return cand if (cand is not None and cand > eff_now) else None


def _attach_optional_target_trigger_ms(
    row: dict[str, Any],
    combined_text: str,
    created_ms: int,
    explicit_trigger_ms: int | None,
) -> None:
    eff = int(explicit_trigger_ms) if (isinstance(explicit_trigger_ms, int) and explicit_trigger_ms > 0) else extract_future_target_trigger_ms(combined_text, now_ms=created_ms)
    if eff is not None and eff > created_ms:
        row["target_trigger_ms"] = int(eff)


def record_emoji_memo_highlight(
    journal_root: pathlib.Path,
    *,
    work_id: str,
    work_revision: int,
    context_id: str = "",
    message_ref: str = "",
    emoji_type: str = "OK",
    reply_mode: str = "REACT_ONLY",
    user_text: str = "",
    quoted_parent_text: str = "",
    saved_memory_name: str = "",
    saved_memory_body: str = "",
    now_ms: int = 0,
    target_trigger_ms: int | None = None,
) -> dict[str, Any] | None:
    """Persist an emoji-confirmed memo (REACT_ONLY or memory.save + feishu.react) into per-scope highlight pool."""
    from xcsoa_runtime.workspace.wire_payload_sanitizer import sanitize_highlight_candidate_fields
    san = sanitize_highlight_candidate_fields(user_text, quoted_parent_text, saved_memory_body)
    clean_user, clean_quote, clean_mem, combined = san["clean_user"], san["clean_quote"], san["clean_mem"], san["combined"]
    if not combined:
        return None
    is_react_only = str(reply_mode or "") == "REACT_ONLY"
    if not is_react_only and not clean_mem:
        tier_probe, cat_probe = classify_highlight_salience(combined)
        if tier_probe != "HIGH_RED":
            return None
        tier, category = tier_probe, cat_probe
    else:
        tier, category = classify_highlight_salience(
            combined,
            has_saved_memory=bool(clean_mem),
            is_react_only_memo=is_react_only,
        )
    _, _, date_key = _iso_week_key(now_ms)
    summary_text = clean_mem[:200] if clean_mem else (
        f"{clean_quote[:80]} -> {clean_user[:120]}" if clean_quote else clean_user[:180]
    )
    anchor_key = f"EMOJI:{message_ref or work_id}:{work_revision}"
    hid = "hl_" + digest([anchor_key, summary_text])[:16]
    row = {
        "schema": HIGHLIGHT_SCHEMA,
        "highlight_id": hid,
        "anchor_key": anchor_key,
        "source_kind": "EMOJI_MEMO",
        "salience_tier": tier,
        "category": category,
        "category_label": _CATEGORY_LABELS.get(category, "日常记录"),
        "emoji_type": str(emoji_type or "OK"),
        "reply_mode": str(reply_mode or "REACT_ONLY"),
        "summary": summary_text,
        "verbatim_user_quote": clean_user[:280],
        "quoted_parent_text": clean_quote[:220],
        "saved_memory_name": str(saved_memory_name or "")[:80],
        "message_ref": str(message_ref or ""),
        "work_id": str(work_id or ""),
        "work_revision": int(work_revision or 1),
        "context_id": str(context_id or ""),
        "date_key": date_key,
        "created_at_ms": int(now_ms or int(_cst_datetime(0).timestamp() * 1000)),
    }
    _attach_optional_target_trigger_ms(row, combined, int(row["created_at_ms"]), target_trigger_ms)
    return _upsert_highlight_row(pathlib.Path(journal_root), row)


def record_f0_summary_highlight(
    journal_root: pathlib.Path,
    *,
    scope_ref: str,
    thread_ref: str,
    bundle_id: str,
    summary_text: str,
    anchor_quote: str = "",
    anchor_message_ref: str = "",
    fast_salience_hint: str | None = None,
    now_ms: int = 0,
    target_trigger_ms: int | None = None,
) -> dict[str, Any] | None:
    """Bidirectionally sync HIGH_RED F0 summaries into the scope's highlight pool."""
    from xcsoa_runtime.workspace.wire_payload_sanitizer import (
        desensitize_wire_text_for_human_surface,
        sanitize_f0_summary_for_highlight,
    )
    clean_sum = sanitize_f0_summary_for_highlight(summary_text)
    clean_quote = desensitize_wire_text_for_human_surface(anchor_quote, drop_pure_wire=True)
    combined = f"{clean_sum} {clean_quote}".strip()
    if len(combined) < 6:
        return None
    if _is_transient_query_constraint(clean_quote or clean_sum):
        return None
    tier, category = classify_highlight_salience(
        combined,
        fast_salience_hint=fast_salience_hint,
    )
    if tier != "HIGH_RED":
        return None
    _, _, date_key = _iso_week_key(now_ms)
    anchor_key = f"F0:{thread_ref}:{bundle_id[:24]}"
    hid = "hl_" + digest([scope_ref, anchor_key])[:16]
    row = {
        "schema": HIGHLIGHT_SCHEMA,
        "highlight_id": hid,
        "anchor_key": anchor_key,
        "source_kind": "F0_HIGH_RED",
        "salience_tier": "HIGH_RED",
        "category": category,
        "category_label": _CATEGORY_LABELS.get(category, "日常记录"),
        "summary": clean_sum[:220],
        "verbatim_user_quote": (clean_quote or clean_sum)[:280],
        "quoted_parent_text": "",
        "message_ref": str(anchor_message_ref or ""),
        "thread_ref": str(thread_ref or ""),
        "bundle_id": str(bundle_id or ""),
        "work_id": "",
        "work_revision": 1,
        "context_id": "",
        "date_key": date_key,
        "created_at_ms": int(now_ms or int(_cst_datetime(0).timestamp() * 1000)),
    }
    _attach_optional_target_trigger_ms(row, combined, int(row["created_at_ms"]), target_trigger_ms)
    return _upsert_highlight_row(pathlib.Path(journal_root), row)


def load_recent_highlights(
    journal_root: pathlib.Path,
    *,
    limit: int = 24,
    high_red_only: bool = False,
) -> list[dict[str, Any]]:
    raw_rows = _sanitize_highlight_rows(pathlib.Path(journal_root), _read_highlights_raw(pathlib.Path(journal_root)))
    deduped: list[dict[str, Any]] = []
    for r in raw_rows:
        if r.get("source_kind") == "F0_HIGH_RED" and _is_transient_query_constraint(
            str(r.get("verbatim_user_quote") or r.get("summary") or "")
        ):
            continue
        dup_idx = next((i for i, prev in enumerate(deduped) if _is_duplicate_highlight_content(prev, r)), None)
        if dup_idx is None:
            deduped.append(r)
        elif deduped[dup_idx].get("source_kind") != "EMOJI_MEMO" and r.get("source_kind") == "EMOJI_MEMO":
            deduped[dup_idx] = r
    if high_red_only:
        deduped = [r for r in deduped if r.get("salience_tier") == "HIGH_RED"]
    deduped.sort(key=lambda r: int(r.get("created_at_ms") or 0), reverse=True)
    return deduped[: max(1, int(limit))]


def _semantic_overlap_score(query_text: str, item: dict[str, Any]) -> float:
    q_tokens = {t.casefold() for t in _TOKEN_SPLIT_RE.findall(str(query_text or ""))}
    if not q_tokens:
        return 0.0
    blob = " ".join(
        str(item.get(k) or "") for k in ("summary", "verbatim_user_quote", "quoted_parent_text")
    )
    i_tokens = {t.casefold() for t in _TOKEN_SPLIT_RE.findall(blob)}
    overlap = len(q_tokens & i_tokens)
    return min(3.0, overlap * 1.1)


def format_serendipitous_echo_cue(item: dict[str, Any]) -> str:
    handle = str(item.get("handle") or "HL1")
    date_key = str(item.get("date_key") or "近期")
    cat_label = str(item.get("category_label") or "近期备忘")
    tier_tag = "重点标红" if item.get("salience_tier") == "HIGH_RED" else "近期表情备忘"
    from xcsoa_runtime.workspace.wire_payload_sanitizer import desensitize_wire_text_for_human_surface
    summary = desensitize_wire_text_for_human_surface(str(item.get("summary") or "").replace("\n", " "), drop_pure_wire=True)
    quote = desensitize_wire_text_for_human_surface(str(item.get("verbatim_user_quote") or "").replace("\n", " "), drop_pure_wire=True)
    parent_q = desensitize_wire_text_for_human_surface(str(item.get("quoted_parent_text") or "").replace("\n", " "), drop_pure_wire=True)
    lines = [
        "[近期记忆自然顺带提及提示（非强制任务：仅当本轮属于轻松日常交流或语境自然契合时，在回答完当前问题后顺口轻巧提一句并带上用户当时原话；若当前正在处理严肃故障或紧急指令则直接忽略）]",
        f"关联记录（{handle}｜{date_key}｜{tier_tag}·{cat_label}）：{summary}",
    ]
    if quote:
        if parent_q and parent_q not in quote:
            lines.append(f"用户当时原话：「{quote}」（当时关联前文：「{parent_q}」）")
        else:
            lines.append(f"用户当时原话：「{quote}」")
    return "\n".join(lines)


def maybe_draw_serendipitous_echo(
    journal_root: pathlib.Path,
    *,
    current_user_text: str,
    current_work_id: str,
    current_message_ref: str = "",
    now_ms: int = 0,
    weekly_min_target: int = DEFAULT_WEEKLY_MIN_ECHOES,
    cooldown_turns: int = 3,
    min_highlight_age_ms: int = 600_000,
    min_echo_interval_ms: int = 1_800_000,
    rng_float: float | None = None,
) -> dict[str, Any] | None:
    """Probabilistically draw 1 recent memo/F0 HIGH_RED highlight with weekly minimum hazard guarantee."""
    root = pathlib.Path(journal_root)
    clean_text = str(current_user_text or "").strip()
    if len(clean_text) < 2 or clean_text.startswith(("/", "{")):
        return None
    eff_now = int(now_ms or 0)
    age_floor = max(0, int(min_highlight_age_ms))
    week_key, iso_weekday, cur_date_key = _iso_week_key(now_ms)
    state_path = resolve_scope_episodic_root(root) / "highlight_echo_state.json"
    state = _read_json_or_default(
        state_path,
        {
            "schema": ECHO_STATE_SCHEMA,
            "week_key": week_key,
            "weekly_echo_count": 0,
            "weekly_turn_count": 0,
            "last_echo_turn_seq": -99,
            "last_echo_at_ms": 0,
            "echoed_counts": {},
            "last_echo_ms_by_id": {},
            "last_echo_date_by_id": {},
        },
    )
    if state.get("week_key") != week_key:
        state.update(
            week_key=week_key,
            weekly_echo_count=0,
            weekly_turn_count=0,
            last_echo_turn_seq=-99,
            echoed_counts={},
            last_echo_date_by_id={},
        )
    turn_seq = int(state.get("weekly_turn_count") or 0) + 1
    state["weekly_turn_count"] = turn_seq
    echo_count = int(state.get("weekly_echo_count") or 0)
    deficit = max(0, int(weekly_min_target) - echo_count)
    days_remaining = max(1, 8 - iso_weekday)
    turns_since_last = turn_seq - int(state.get("last_echo_turn_seq") or -99)
    req_turn_gap = max(2, int(cooldown_turns) - 1) if (deficit > 0 and iso_weekday >= 6) else max(1, int(cooldown_turns))
    last_echo_ms = int(state.get("last_echo_at_ms") or 0)
    if turns_since_last < req_turn_gap or (
        eff_now > 0 and last_echo_ms > 0 and (eff_now - last_echo_ms) < max(0, int(min_echo_interval_ms))
    ):
        _atomic_write_json(state_path, state)
        return None

    last_date_by_id = state.get("last_echo_date_by_id") if isinstance(state.get("last_echo_date_by_id"), dict) else {}
    candidates = [
        r for r in load_recent_highlights(root, limit=32)
        if r.get("message_ref") != current_message_ref
        and (eff_now <= 0 or int(r.get("created_at_ms") or 0) <= 0 or (eff_now - int(r.get("created_at_ms") or 0)) >= age_floor)
        and last_date_by_id.get(str(r.get("highlight_id") or "")) != cur_date_key
    ]
    if not candidates:
        _atomic_write_json(state_path, state)
        return None

    echoed_counts = state.get("echoed_counts") if isinstance(state.get("echoed_counts"), dict) else {}
    scored: list[tuple[float, dict[str, Any]]] = []
    for item in candidates:
        hid = str(item.get("highlight_id") or "")
        times_used = int(echoed_counts.get(hid) or 0)
        overlap = _semantic_overlap_score(clean_text, item)
        score = (
            (3.0 if item.get("salience_tier") == "HIGH_RED" else 1.0)
            + (2.5 if times_used == 0 else max(0.0, 1.2 - 0.6 * times_used))
            + overlap
        )
        scored.append((score, item))
    scored.sort(key=lambda pair: pair[0], reverse=True)
    top_score, chosen = scored[0]
    has_high_red = chosen.get("salience_tier") == "HIGH_RED"
    overlap_top = _semantic_overlap_score(clean_text, chosen)
    hazard_prob = (
        0.14
        + (deficit / max(1.0, days_remaining * 1.8)) * 0.42
        + (0.14 if has_high_red else 0.0)
        + (0.20 if overlap_top > 0 else 0.0)
    )
    trigger_prob = min(0.92, max(0.06, hazard_prob))
    draw_val = float(rng_float) if isinstance(rng_float, (int, float)) else random.SystemRandom().random()
    if draw_val >= trigger_prob:
        _atomic_write_json(state_path, state)
        return None

    chosen_id = str(chosen.get("highlight_id") or "")
    echoed_counts[chosen_id] = int(echoed_counts.get(chosen_id) or 0) + 1
    last_by_id = state.get("last_echo_ms_by_id") if isinstance(state.get("last_echo_ms_by_id"), dict) else {}
    last_by_id[chosen_id] = int(now_ms or 0)
    last_date_by_id[chosen_id] = cur_date_key
    state.update(
        weekly_echo_count=echo_count + 1,
        last_echo_turn_seq=turn_seq,
        last_echo_at_ms=int(now_ms or 0),
        echoed_counts=echoed_counts,
        last_echo_ms_by_id=last_by_id,
        last_echo_date_by_id=last_date_by_id,
    )
    _atomic_write_json(state_path, state)
    return {
        "highlight": chosen,
        "cue_text": format_serendipitous_echo_cue(chosen),
        "trigger_prob": round(trigger_prob, 4),
        "weekly_echo_count": echo_count + 1,
        "week_key": week_key,
        "score": round(top_score, 3),
    }


def _context_epochs_path(journal_root: pathlib.Path, topic_key: str = "") -> pathlib.Path:
    ep_root = resolve_scope_episodic_root(journal_root)
    clean_tk = str(topic_key or "").strip()
    if not clean_tk:
        return ep_root / "context_epochs.json"
    thash = hashlib.sha256(clean_tk.encode("utf-8")).hexdigest()[:16]
    return ep_root / f"context_epochs_topic_{thash}.json"


def _load_context_epochs_doc(journal_root: pathlib.Path, topic_key: str = "") -> dict[str, Any]:
    path = _context_epochs_path(journal_root, topic_key=topic_key)
    return _read_json_or_default(
        path,
        {"schema": CONTEXT_EPOCH_SCHEMA, "topic_key": str(topic_key or ""), "active_context_id": None, "next_seq": 1, "epochs": []},
    )


def _allocate_next_scope_ctx_seq_locked(journal_root: pathlib.Path, local_doc: dict[str, Any], local_epochs: list[dict[str, Any]]) -> int:
    """Allocate a scope-wide unique monotonic CTX{seq} integer across P2P and all group topic drawers."""
    ep_root = resolve_scope_episodic_root(journal_root)
    seq_file = ep_root / "context_epoch_global_seq.json"
    seq_doc = _read_json_or_default(seq_file, {"next_seq": 1})
    max_seen = max(int(seq_doc.get("next_seq") or 1) - 1, int(local_doc.get("next_seq") or 1) - 1, len(local_epochs))
    if ep_root.is_dir():
        for fp in ep_root.glob("context_epochs*.json"):
            fdoc = _read_json_or_default(fp, {})
            for e in (fdoc.get("epochs") or ()):
                cid = str((e or {}).get("context_id") or "")
                if cid.startswith("CTX") and cid[3:].isdigit():
                    max_seen = max(max_seen, int(cid[3:]))
    allocated = max_seen + 1
    _atomic_write_json(seq_file, {"next_seq": allocated + 1})
    return allocated


def ensure_active_context_epoch(
    journal_root: pathlib.Path,
    *,
    work_id: str,
    work_revision: int = 1,
    goal: str = "",
    message_refs: list[Any] | tuple[Any, ...] = (),
    force_new_epoch: bool = False,
    fold_reason: str = "",
    now_ms: int = 0,
    topic_key: str = "",
) -> dict[str, Any]:
    """Bind work_id/revision to the scope's (or group topic's) active CTX{n} under exclusive lock."""
    root = pathlib.Path(journal_root)
    with _episodic_exclusive_lock(root):
        return _ensure_active_context_epoch_locked(
            root,
            work_id=work_id,
            work_revision=work_revision,
            goal=goal,
            message_refs=message_refs,
            force_new_epoch=force_new_epoch,
            fold_reason=fold_reason,
            now_ms=now_ms,
            topic_key=topic_key,
        )


def _record_active_epoch_work_revision(active: dict[str, Any], wid: str, rev: int) -> None:
    wids = list(active.get("work_ids") or ())
    if wid not in wids:
        wids.append(wid)
    active["work_ids"] = wids
    rev_map = dict(active.get("work_revisions") or {})
    cur_list = sorted({*(int(x) for x in (rev_map.get(wid) or ()) if isinstance(x, int) or str(x).isdigit()), int(rev)})
    rev_map[wid] = cur_list
    active["work_revisions"] = rev_map
    spans = dict(active.get("work_revision_spans") or {})
    spans[wid] = [cur_list[0], cur_list[-1]]
    active["work_revision_spans"] = spans


def _ensure_active_context_epoch_locked(
    root: pathlib.Path,
    *,
    work_id: str,
    work_revision: int = 1,
    goal: str = "",
    message_refs: list[Any] | tuple[Any, ...] = (),
    force_new_epoch: bool = False,
    fold_reason: str = "",
    now_ms: int = 0,
    topic_key: str = "",
) -> dict[str, Any]:
    doc = _load_context_epochs_doc(root, topic_key=topic_key)
    epochs: list[dict[str, Any]] = [e for e in (doc.get("epochs") or ()) if isinstance(e, dict)]
    active_id = doc.get("active_context_id")
    active = next((e for e in epochs if e.get("context_id") == active_id and e.get("status") == "ACTIVE"), None)

    folded_ref: dict[str, Any] | None = None
    if active is not None and force_new_epoch:
        active["status"] = "FOLDED"
        active["folded_at_ms"] = int(now_ms or 0)
        active["fold_reason"] = str(fold_reason or "TOPIC_SWITCH")
        prev_id = active["context_id"]
        folded_ref = active
        active = None
    else:
        prev_id = epochs[-1]["context_id"] if epochs else None

    if active is None:
        seq = _allocate_next_scope_ctx_seq_locked(root, doc, epochs)
        cid = f"CTX{seq}"
        _mark_context_fold_divider_pending(folded_ref, cid)
        active = {
            "context_id": cid,
            "parent_context_id": prev_id,
            "status": "ACTIVE",
            "work_ids": [],
            "work_revisions": {},
            "work_revision_spans": {},
            "pinned_source_refs": [],
            "turn_count": 0,
            "summary_brief": str(goal or "")[:200],
            "created_at_ms": int(now_ms or 0),
            "updated_at_ms": int(now_ms or 0),
        }
        epochs.append(active)
        doc["next_seq"] = seq + 1
        doc["active_context_id"] = cid

    wid = str(work_id or "")
    rev = int(work_revision or 1)
    if wid:
        _record_active_epoch_work_revision(active, wid, rev)
    pins = list(active.get("pinned_source_refs") or ())
    seen_mrefs = {
        (p.get("message_ref") if isinstance(p, dict) else str(p))
        for p in pins
    }
    for mr in message_refs:
        mkey = mr.get("message_ref") if isinstance(mr, dict) else str(mr or "")
        if mkey and mkey not in seen_mrefs and len(pins) < 32:
            seen_mrefs.add(mkey)
            pins.append(mr if isinstance(mr, dict) else {"source_ref": "chat-current", "message_ref": mkey})
    active["pinned_source_refs"] = pins
    active["turn_count"] = max(int(active.get("turn_count") or 0), rev)
    if goal and not active.get("summary_brief"):
        active["summary_brief"] = str(goal)[:200]
    active["updated_at_ms"] = int(now_ms or 0)
    if topic_key:
        active["topic_key"] = str(topic_key)
    doc["epochs"] = epochs[-64:]
    _atomic_write_json(_context_epochs_path(root, topic_key=topic_key), doc)
    return dict(active)


def rollover_context_epoch_on_fold(
    journal_root: pathlib.Path,
    *,
    work_id: str,
    folded_up_to_revision: int,
    summary_brief: str,
    pinned_source_refs: list[dict[str, Any]],
    turn_count: int,
    now_ms: int = 0,
    topic_key: str = "",
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Seal current CTX{k} on handoff fold and mint successor CTX{k+1}, leaving CTX{k} handle for recompilation."""
    root = pathlib.Path(journal_root)
    with _episodic_exclusive_lock(root):
        return _rollover_context_epoch_locked(
            root,
            work_id=work_id,
            folded_up_to_revision=folded_up_to_revision,
            summary_brief=summary_brief,
            pinned_source_refs=pinned_source_refs,
            turn_count=turn_count,
            now_ms=now_ms,
            topic_key=topic_key,
        )


def _rollover_context_epoch_locked(
    root: pathlib.Path,
    *,
    work_id: str,
    folded_up_to_revision: int,
    summary_brief: str,
    pinned_source_refs: list[dict[str, Any]],
    turn_count: int,
    now_ms: int = 0,
    topic_key: str = "",
) -> tuple[dict[str, Any], dict[str, Any]]:
    cur = _ensure_active_context_epoch_locked(
        root,
        work_id=work_id,
        work_revision=folded_up_to_revision,
        goal=summary_brief,
        message_refs=pinned_source_refs,
        now_ms=now_ms,
        topic_key=topic_key,
    )
    doc = _load_context_epochs_doc(root, topic_key=topic_key)
    epochs: list[dict[str, Any]] = [e for e in (doc.get("epochs") or ()) if isinstance(e, dict)]
    folded_entry = next((e for e in epochs if e.get("context_id") == cur["context_id"]), cur)
    folded_entry["status"] = "FOLDED"
    folded_entry["folded_at_ms"] = int(now_ms or 0)
    folded_entry["fold_reason"] = "HANDOFF_COMPACTION"
    folded_entry["turn_count"] = max(int(folded_entry.get("turn_count") or 1), int(turn_count or 1))
    if summary_brief:
        folded_entry["summary_brief"] = str(summary_brief)[:240]
    if pinned_source_refs:
        folded_entry["pinned_source_refs"] = list(pinned_source_refs[:24])

    seq = _allocate_next_scope_ctx_seq_locked(root, doc, epochs)
    next_cid = f"CTX{seq}"
    _mark_context_fold_divider_pending(folded_entry, next_cid)
    next_entry = {
        "context_id": next_cid,
        "parent_context_id": folded_entry["context_id"],
        "status": "ACTIVE",
        "work_ids": [str(work_id)] if work_id else [],
        "work_revision_spans": {str(work_id): [folded_up_to_revision, folded_up_to_revision]} if work_id else {},
        "pinned_source_refs": [],
        "turn_count": 0,
        "summary_brief": str(summary_brief or "")[:200],
        "created_at_ms": int(now_ms or 0),
        "updated_at_ms": int(now_ms or 0),
    }
    epochs.append(next_entry)
    doc["next_seq"] = seq + 1
    if topic_key:
        next_entry["topic_key"] = str(topic_key)
    doc["active_context_id"] = next_cid
    doc["epochs"] = epochs[-64:]
    _atomic_write_json(_context_epochs_path(root, topic_key=topic_key), doc)
    return dict(folded_entry), dict(next_entry)


def _mark_context_fold_divider_pending(folded_entry: dict[str, Any] | None, successor_context_id: str) -> None:
    """v1.0.33.9 add-on: flag a freshly FOLDED CTX{k} so exactly one Feishu divider is emitted for it.

    Only epochs folded after this release carry an explicit ``divider_emitted: False``; historical
    FOLDED rows (key absent) are never claimed, so a hot cutover replays zero dividers.
    """
    if not isinstance(folded_entry, dict):
        return
    folded_entry["successor_context_id"] = str(successor_context_id or "")
    folded_entry["divider_emitted"] = False


def claim_pending_context_fold_divider(
    journal_root: pathlib.Path,
    *,
    topic_key: str = "",
    now_ms: int = 0,
) -> dict[str, Any] | None:
    """Atomically consume the pending CTX fold divider marker (RLock + flock double lock).

    Strict identity check ``divider_emitted is False`` guarantees zero back-fill of historical
    FOLDED epochs that pre-date the divider feature (their key reads as ``None``).
    """
    root = pathlib.Path(journal_root)
    with _episodic_exclusive_lock(root):
        path = _context_epochs_path(root, topic_key=topic_key)
        if not path.is_file():
            return None
        doc = _load_context_epochs_doc(root, topic_key=topic_key)
        epochs = [e for e in (doc.get("epochs") or ()) if isinstance(e, dict)]
        pending = [e for e in epochs if e.get("status") == "FOLDED" and e.get("divider_emitted") is False]
        if not pending:
            return None
        target = pending[-1]
        for e in pending:
            e["divider_emitted"] = True
            e["divider_claimed_at_ms"] = int(now_ms or 0)
        doc["epochs"] = epochs
        _atomic_write_json(path, doc)
        return {
            "folded_context_id": str(target.get("context_id") or ""),
            "active_context_id": str(target.get("successor_context_id") or doc.get("active_context_id") or ""),
            "fold_reason": str(target.get("fold_reason") or "HANDOFF_COMPACTION"),
            "turn_count": max(1, int(target.get("turn_count") or 1)),
            "summary_brief": str(target.get("summary_brief") or "").strip()[:180],
            "topic_key": str(topic_key or ""),
        }


def list_context_epochs(journal_root: pathlib.Path, *, topic_key: str = "") -> list[dict[str, Any]]:
    root = pathlib.Path(journal_root)
    with _episodic_exclusive_lock(root):
        doc = _load_context_epochs_doc(root, topic_key=topic_key)
        rows = [dict(e) for e in (doc.get("epochs") or ()) if isinstance(e, dict) and e.get("context_id")]
        if not topic_key:
            ep_root = resolve_scope_episodic_root(root)
            if ep_root.is_dir():
                seen = {r["context_id"] for r in rows}
                for tp in sorted(ep_root.glob("context_epochs_topic_*.json")):
                    tdoc = _read_json_or_default(tp, {})
                    for e in (tdoc.get("epochs") or ()):
                        if isinstance(e, dict) and e.get("context_id") and e["context_id"] not in seen:
                            seen.add(e["context_id"])
                            rows.append(dict(e))
        return rows


def update_context_epoch_summary_brief(
    journal_root: pathlib.Path,
    *,
    context_id: str,
    summary_brief: str,
    summary_source: str = "BG_F0_FAST",
    now_ms: int = 0,
    topic_key: str = "",
    continuity_ref: str = "",
    l3_task_ids: list[str] | tuple[str, ...] = (),
) -> dict[str, Any] | None:
    """Atomically write a model-generated concrete one-line topic summary and F0/L1/L3 index links onto `context_id`."""
    from xcsoa_runtime.workspace.wire_payload_sanitizer import desensitize_wire_text_for_human_surface
    clean_brief = desensitize_wire_text_for_human_surface(summary_brief, drop_pure_wire=True)[:200]
    cid = str(context_id or "").strip()
    if not cid or not clean_brief:
        return None
    root = pathlib.Path(journal_root)
    with _episodic_exclusive_lock(root):
        return _update_context_epoch_summary_locked(
            root, cid=cid, clean_brief=clean_brief, summary_source=summary_source,
            now_ms=now_ms, topic_key=topic_key, continuity_ref=continuity_ref, l3_task_ids=l3_task_ids,
        )


def _merge_epoch_index_links(target: dict[str, Any], continuity_ref: str, l3_task_ids: list[str] | tuple[str, ...]) -> None:
    cbr = str(continuity_ref or "").strip()
    if cbr:
        cbrs = list(dict.fromkeys([*(str(x) for x in (target.get("linked_cbr_refs") or ()) if x), cbr]))
        target["linked_cbr_refs"] = cbrs[-8:]
    tasks = [str(t).strip() for t in (l3_task_ids or ()) if str(t).strip()]
    if tasks:
        merged_t = list(dict.fromkeys([*(str(x) for x in (target.get("linked_l3_task_ids") or ()) if x), *tasks]))
        target["linked_l3_task_ids"] = merged_t[-8:]


def _update_context_epoch_summary_locked(
    root: pathlib.Path,
    *,
    cid: str,
    clean_brief: str,
    summary_source: str,
    now_ms: int,
    topic_key: str,
    continuity_ref: str = "",
    l3_task_ids: list[str] | tuple[str, ...] = (),
) -> dict[str, Any] | None:
    path = _context_epochs_path(root, topic_key=topic_key)
    doc = _load_context_epochs_doc(root, topic_key=topic_key)
    epochs: list[dict[str, Any]] = [e for e in (doc.get("epochs") or ()) if isinstance(e, dict)]
    target = next((e for e in epochs if str(e.get("context_id") or "") == cid), None)
    if target is None:
        return None
    target["summary_brief"] = clean_brief
    target["topic_summary_source"] = str(summary_source or "BG_F0_FAST")
    _merge_epoch_index_links(target, continuity_ref, l3_task_ids)
    if now_ms > 0:
        target["updated_at_ms"] = int(now_ms)
    doc["epochs"] = epochs[-64:]
    _atomic_write_json(path, doc)
    return dict(target)


def relock_historical_context_epoch(
    journal_root: pathlib.Path,
    *,
    target_context_id: str,
    work_id: str = "",
    work_revision: int = 1,
    target_summary: str = "",
    previous_summary: str = "",
    now_ms: int = 0,
    topic_key: str = "",
) -> dict[str, Any] | None:
    """Fold current active `CTX_k` (preserving short handles) and reactivate historical `CTX_m`."""
    target_cid = str(target_context_id or "").strip()
    if not target_cid:
        return None
    root = pathlib.Path(journal_root)
    with _episodic_exclusive_lock(root):
        return _relock_historical_context_epoch_locked(
            root,
            target_cid=target_cid,
            work_id=work_id,
            work_revision=work_revision,
            target_summary=target_summary,
            previous_summary=previous_summary,
            now_ms=now_ms,
            topic_key=topic_key,
        )


def _relock_historical_context_epoch_locked(
    root: pathlib.Path,
    *,
    target_cid: str,
    work_id: str,
    work_revision: int,
    target_summary: str,
    previous_summary: str,
    now_ms: int,
    topic_key: str,
) -> dict[str, Any] | None:
    from xcsoa_runtime.workspace.wire_payload_sanitizer import desensitize_wire_text_for_human_surface
    path = _context_epochs_path(root, topic_key=topic_key)
    doc = _load_context_epochs_doc(root, topic_key=topic_key)
    epochs: list[dict[str, Any]] = [e for e in (doc.get("epochs") or ()) if isinstance(e, dict)]
    target = next((e for e in epochs if str(e.get("context_id") or "") == target_cid), None)
    if target is None:
        return None
    _fold_non_target_active_epochs(
        epochs,
        target_cid=target_cid,
        clean_prev=desensitize_wire_text_for_human_surface(previous_summary, drop_pure_wire=True)[:200],
        now_ms=now_ms,
    )
    _activate_relocked_target_epoch(
        target,
        work_id=str(work_id or ""),
        rev=int(work_revision or 1),
        clean_target=desensitize_wire_text_for_human_surface(target_summary, drop_pure_wire=True)[:200],
        now_ms=now_ms,
    )
    doc["active_context_id"] = target_cid
    doc["epochs"] = epochs[-64:]
    _atomic_write_json(path, doc)
    return dict(target)


def _fold_non_target_active_epochs(
    epochs: list[dict[str, Any]],
    *,
    target_cid: str,
    clean_prev: str,
    now_ms: int,
) -> None:
    for ep in epochs:
        if ep.get("context_id") != target_cid and ep.get("status") == "ACTIVE":
            ep["status"] = "FOLDED"
            ep["fold_reason"] = "HISTORICAL_CTX_RELOCK"
            ep["folded_at_ms"] = int(now_ms or 0)
            ep["summary_brief"] = clean_prev or str(ep.get("summary_brief") or "")


def _activate_relocked_target_epoch(
    target: dict[str, Any],
    *,
    work_id: str,
    rev: int,
    clean_target: str,
    now_ms: int,
) -> None:
    target["status"] = "ACTIVE"
    target["relocked_at_ms"] = int(now_ms or 0)
    if clean_target:
        target["summary_brief"] = clean_target
    if work_id:
        _record_active_epoch_work_revision(target, work_id, max(1, int(rev or 1)))
    if now_ms > 0:
        target["updated_at_ms"] = int(now_ms)


def _resolve_active_ctx_id_from_epochs(epochs: list[dict[str, Any]]) -> str:
    active = next((e for e in reversed(epochs) if e.get("status") == "ACTIVE" and e.get("context_id")), None)
    chosen = active or (epochs[-1] if epochs else None)
    return str((chosen or {}).get("context_id") or "CTX1")


def _draw_optional_greeting_highlight(
    highlights: list[dict[str, Any]],
    high_red_items: list[dict[str, Any]],
    highlight_rng_float: float | None,
) -> dict[str, Any] | None:
    if not highlights:
        return None
    has_red = bool(high_red_items)
    hl_prob = (0.45, 0.85)[has_red]
    hl_draw = float(highlight_rng_float) if isinstance(highlight_rng_float, (int, float)) else random.SystemRandom().random()
    if hl_draw >= hl_prob:
        return None
    return (highlights, high_red_items)[has_red][0]


def _compose_daily_proactive_greeting_texts(
    topic_brief: str,
    picked_hl: dict[str, Any] | None,
    active_ctx_id: str,
) -> tuple[str, str, dict[str, Any] | None]:
    from xcsoa_runtime.workspace.wire_payload_sanitizer import desensitize_wire_text_for_human_surface
    clean_topic = desensitize_wire_text_for_human_surface(topic_brief, drop_pure_wire=True)[:48]
    raw_q = str((picked_hl or {}).get("verbatim_user_quote") or (picked_hl or {}).get("summary") or "")
    clean_quote = desensitize_wire_text_for_human_surface(raw_q, drop_pure_wire=True)[:88]
    eff_hl = picked_hl if clean_quote else None
    templates: dict[tuple[bool, bool], str] = {
        (True, True): (
            f"早呀，本小乌龟来打个招呼，咱们之前聊到「{clean_topic}」那边今天要接着往下推吗？"
            f"另外顺嘴提一嘴你之前让我记过一句「{clean_quote}」，还算数不，随时喊我就行。"
        ),
        (False, True): (
            f"嗨，本小乌龟路过冒个泡，突然想起你之前随手记过那句「{clean_quote}」，"
            "今天有啥后续或者别的新进展想接着聊的吗？"
        ),
        (True, False): f"早呀，本小乌龟上线啦，咱们上次聊到的「{clean_topic}」今天要接着推进还是有新安排？",
        (False, False): "",
    }
    greeting_text = templates[(bool(clean_topic), bool(eff_hl))]
    hl_clause = (
        f"，并自然顺带提起近期重点记忆「{desensitize_wire_text_for_human_surface((eff_hl or {}).get('summary', ''), drop_pure_wire=True)[:80]}」"
        f"（附上当时原话「{clean_quote[:80]}」）"
        if eff_hl
        else ""
    )
    builtin_prompt = (
        f"[每日固定主动问候内置提示词｜关联上下文 {active_ctx_id}] "
        f"请以逆熵工作室小乌龟的口吻用 1 到 2 句自然俏皮的中文主动跟成员打招呼，"
        f"顺着近期上下文（{clean_topic or '日常工作进展'}）接着聊"
        + hl_clause
        + "，全文禁止输出 Emoji、标题或列表。"
    )
    return greeting_text, builtin_prompt, eff_hl


def plan_daily_proactive_greeting(
    journal_root: pathlib.Path,
    *,
    member_id: str,
    date_key: str,
    recent_topics: list[dict[str, Any]],
    has_inbound_today: bool,
    now_ms: int = 0,
    base_probability: float = 0.58,
    rng_float: float | None = None,
    highlight_rng_float: float | None = None,
) -> dict[str, Any] | None:
    """Plan idempotent daily proactive P2P greeting continuing active CTX + probabilistic HIGH_RED F0/memo injection."""
    root = pathlib.Path(journal_root)
    lease_rel = resolve_scope_episodic_root(root) / "proactive_greetings" / f"{member_id}-{date_key}.json"
    if has_inbound_today or lease_rel.is_file():
        return None
    highlights = load_recent_highlights(root, limit=12)
    high_red_items = [h for h in highlights if h.get("salience_tier") == "HIGH_RED"]
    if not recent_topics and not highlights:
        return None
    trigger_prob = min(1.0, max(0.0, float(base_probability) + 0.22 * len(high_red_items[:2])))
    draw = float(rng_float) if isinstance(rng_float, (int, float)) else random.SystemRandom().random()
    if draw >= trigger_prob:
        skipped = {
            "schema": PROACTIVE_GREETING_SCHEMA,
            "status": "SKIPPED_BY_PROBABILITY",
            "member_id": member_id,
            "date_key": date_key,
            "trigger_prob": round(trigger_prob, 4),
            "created_at_ms": int(now_ms or 0),
        }
        _atomic_write_json(lease_rel, skipped)
        return None

    primary_topic = recent_topics[0] if recent_topics else None
    picked_hl = _draw_optional_greeting_highlight(highlights, high_red_items, highlight_rng_float)
    raw_topic_brief = str((primary_topic or {}).get("one_line_summary") or "").strip()
    active_ctx_id = _resolve_active_ctx_id_from_epochs(list_context_epochs(root))
    greeting_text, builtin_prompt, eff_hl = _compose_daily_proactive_greeting_texts(
        raw_topic_brief, picked_hl, active_ctx_id,
    )
    if not greeting_text:
        return None
    plan = {
        "schema": PROACTIVE_GREETING_SCHEMA,
        "status": "PLANNED",
        "member_id": member_id,
        "date_key": date_key,
        "context_id": active_ctx_id,
        "target_work_id": (primary_topic or {}).get("work_id"),
        "topic_brief": raw_topic_brief,
        "injected_highlight": eff_hl,
        "trigger_prob": round(trigger_prob, 4),
        "builtin_prompt": builtin_prompt,
        "greeting_text": greeting_text,
        "created_at_ms": int(now_ms or 0),
    }
    _atomic_write_json(lease_rel, plan)
    return plan
