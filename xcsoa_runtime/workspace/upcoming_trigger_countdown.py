"""FIX-43.1-8: P2P-only upcoming trigger countdown tail slot (`<= 7d` horizon, `24h` anti-nag cooldown).

Architectural invariants (XCSOA R03 UM01-UM12):
- Strictly `P2P_ONLY`, `purge_on_web_taint=True`, `max_bytes=240` UTF-8 bytes, `0` prefix drift.
- Zero SQLite DDL (`CREATE/ALTER/DROP`), strictly read-only inspection of `registered_schedule_sources`
  and `highlight_memory_pool` (`EMOJI_MEMO` / `F0_HIGH_RED`).
- Zero `elif` branches; all functions `If + IfExp + Match <= 6`; zero CJK regexes in Python.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import time
from typing import Any, Mapping
import uuid

from xcsoa_runtime.workspace.highlight_memory_pool import (
    extract_future_target_trigger_ms,
    load_recent_highlights,
)

COUNTDOWN_STATE_SCHEMA = "XUANWU_TRIGGER_COUNTDOWN_ECHO_STATE_V1"
COUNTDOWN_STATE_FILENAME = "trigger_countdown_echo_state.json"
UPCOMING_WINDOW_MS = 7 * 86_400_000
COOLDOWN_MS = 86_400_000
MAX_COUNTDOWN_HINT_BYTES = 240
TERMINAL_STATUSES = frozenset({"DONE", "CANCELLED", "SUPERSEDED", "COMPLETED", "REVOKED"})
CST_TZ = timezone(timedelta(hours=8))

_HINT_PREFIX = "[近期事项倒计时顺带一提（非强制：仅当日常交流语境自然时在答完后轻巧带一句）] 距离「"


def _read_state(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"schema": COUNTDOWN_STATE_SCHEMA, "last_echo_ms_by_item": {}}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict) and isinstance(raw.get("last_echo_ms_by_item"), dict):
            return raw
    except (OSError, ValueError):
        pass
    return {"schema": COUNTDOWN_STATE_SCHEMA, "last_echo_ms_by_item": {}}


def _atomic_write_state(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    raw = (json.dumps(state, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    try:
        with tmp.open("wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink(missing_ok=True)


def _clean_title(raw: str) -> str:
    return " ".join(str(raw or "").replace("「", "").replace("」", "").split()).strip()


def _resolve_task_title_and_status(
    shard_store: Any,
    ctx: Any,
    kind: str,
    subject: str,
) -> tuple[str, bool]:
    if str(kind or "").upper() != "TASK" or shard_store is None or ctx is None:
        return _clean_title(subject) or str(kind or "日程提醒"), True
    try:
        from xcsoa_runtime.business.coordination.registered_tasks import _snapshot
        task, _ = _snapshot(shard_store, ctx, subject)
        if not isinstance(task, Mapping):
            return _clean_title(subject), True
        if str(task.get("status") or "").upper() in TERMINAL_STATUSES:
            return "", False
        title = _clean_title(str(task.get("title") or task.get("summary") or task.get("subject") or subject))
        return title or subject, True
    except Exception:
        return _clean_title(subject), True


def _resolve_schedule_connection(eff_actor: Any, bundle: Mapping[str, Any] | None) -> Any:
    host = getattr(eff_actor, "host", None)
    outbox = getattr(host, "outbox", None)
    conn = getattr(outbox, "connection", None)
    if conn is not None:
        return conn
    if isinstance(bundle, Mapping):
        return bundle.get("schedule_db_conn")
    return None


def _collect_schedule_candidates(
    eff_actor: Any,
    binding: Any,
    ctx: Any,
    bundle: Mapping[str, Any] | None,
    now_ms: int,
    *,
    isolated_personal: bool = False,
) -> list[dict[str, Any]]:
    if isolated_personal:
        return []
    db = _resolve_schedule_connection(eff_actor, bundle)
    chat_id = str(getattr(ctx, "conversation_ref", None) or getattr(ctx, "chat_id", None) or "")
    principal = str(getattr(ctx, "principal_id", None) or getattr(ctx, "member_id", None) or "")
    if db is None or not chat_id or not principal:
        return []
    try:
        has_tbl = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='registered_schedule_sources'").fetchone()
        if not has_tbl:
            return []
        rows = db.execute(
            "SELECT kind, subject, next_check_ms FROM registered_schedule_sources "
            "WHERE chat=? AND principal=? AND next_check_ms > ? AND next_check_ms <= ? "
            "ORDER BY next_check_ms ASC LIMIT 16",
            (chat_id, principal, now_ms, now_ms + UPCOMING_WINDOW_MS),
        ).fetchall()
    except Exception:
        return []
    shard_store = getattr(getattr(getattr(binding, "runtime", None), "sources", None), "shard_store", None)
    return _hydrate_schedule_rows(rows, shard_store, ctx, now_ms)


def _hydrate_schedule_rows(
    rows: list[Any],
    shard_store: Any,
    ctx: Any,
    now_ms: int,
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for kind, subject, next_ms in rows:
        title, active = _resolve_task_title_and_status(shard_store, ctx, str(kind or ""), str(subject or ""))
        trig_ms = int(next_ms or 0)
        if active and title and 0 < (trig_ms - now_ms) <= UPCOMING_WINDOW_MS:
            out.append({
                "item_id": f"SCHED:{kind}:{subject}",
                "title": title,
                "trigger_ms": trig_ms,
                "source_kind": f"SCHEDULE_{str(kind or 'TASK').upper()}",
            })
    return out


def _extract_highlight_trigger_ms(item: Mapping[str, Any]) -> int:
    explicit = item.get("target_trigger_ms")
    if isinstance(explicit, int) and explicit > 0:
        return explicit
    text = f"{item.get('summary') or ''} {item.get('verbatim_user_quote') or ''}".strip()
    created = int(item.get("created_at_ms") or 0)
    parsed = extract_future_target_trigger_ms(text, now_ms=created)
    return int(parsed) if parsed else 0


def _collect_highlight_candidates(journal_root: Path | str | None, now_ms: int) -> list[dict[str, Any]]:
    if journal_root is None:
        return []
    out: list[dict[str, Any]] = []
    for row in load_recent_highlights(Path(journal_root), limit=32):
        sk = str(row.get("source_kind") or "")
        if sk not in ("EMOJI_MEMO", "F0_HIGH_RED"):
            continue
        if str(row.get("status") or "").upper() in TERMINAL_STATUSES:
            continue
        trig_ms = _extract_highlight_trigger_ms(row)
        if 0 < (trig_ms - now_ms) <= UPCOMING_WINDOW_MS:
            title = _clean_title(str(row.get("summary") or row.get("verbatim_user_quote") or ""))
            if title:
                out.append({
                    "item_id": f"HL:{row.get('highlight_id') or row.get('anchor_key') or title[:24]}",
                    "title": title,
                    "trigger_ms": trig_ms,
                    "source_kind": sk,
                })
    return out


def _format_countdown_phrase(delta_ms: int, now_ms: int, trigger_ms: int) -> str:
    if delta_ms >= 86_400_000:
        days = max(1, int((delta_ms + 43_200_000) // 86_400_000))
        return f"{days} 天"
    hours = max(1, int((delta_ms + 1_800_000) // 3_600_000))
    now_day = datetime.fromtimestamp(now_ms / 1000.0, tz=CST_TZ).date()
    trig_day = datetime.fromtimestamp(trigger_ms / 1000.0, tz=CST_TZ).date()
    return f"{hours} 小时（明天即将触发）" if trig_day > now_day else f"{hours} 小时"


def _fit_hint_to_utf8_budget(prefix: str, title: str, suffix: str, max_bytes: int) -> str:
    full = f"{prefix}{title}{suffix}"
    if len(full.encode("utf-8")) <= max_bytes:
        return full
    overhead = len(prefix.encode("utf-8")) + len(suffix.encode("utf-8"))
    avail = max(0, max_bytes - overhead - 3)
    kept: list[str] = []
    used = 0
    for ch in title:
        cb = len(ch.encode("utf-8"))
        if used + cb > avail:
            break
        kept.append(ch)
        used += cb
    trimmed = "".join(kept).rstrip() + ("…" if kept else "")
    return f"{prefix}{trimmed}{suffix}"


def _format_upcoming_hint(item: Mapping[str, Any], now_ms: int, max_bytes: int = MAX_COUNTDOWN_HINT_BYTES) -> tuple[str, str]:
    trig_ms = int(item["trigger_ms"])
    delta_ms = max(1, trig_ms - now_ms)
    target_date = datetime.fromtimestamp(trig_ms / 1000.0, tz=CST_TZ).strftime("%Y-%m-%d")
    countdown_str = _format_countdown_phrase(delta_ms, now_ms, trig_ms)
    suffix = f"」触发还有 {countdown_str}（目标时间：{target_date}）"
    return _fit_hint_to_utf8_budget(_HINT_PREFIX, str(item["title"]), suffix, max_bytes), target_date


def _pick_non_cooled_item(
    candidates: list[dict[str, Any]],
    last_echo_map: Mapping[str, Any],
    now_ms: int,
    cooldown_ms: int,
) -> dict[str, Any] | None:
    ordered = sorted(candidates, key=lambda x: (int(x["trigger_ms"]), str(x["item_id"])))
    for cand in ordered:
        last_ms = int(last_echo_map.get(str(cand["item_id"])) or 0)
        if last_ms <= 0 or (now_ms - last_ms) >= cooldown_ms:
            return cand
    return None


def evaluate_upcoming_trigger_countdown_hint(
    *,
    person_vault_dir: Path | str,
    journal_root: Path | str | None,
    eff_actor: Any = None,
    binding: Any = None,
    ctx: Any = None,
    bundle: Mapping[str, Any] | None = None,
    chat_type: str = "p2p",
    tainted: bool = False,
    isolated_personal: bool = False,
    now_ms: int = 0,
    max_bytes: int = MAX_COUNTDOWN_HINT_BYTES,
    cooldown_ms: int = COOLDOWN_MS,
) -> dict[str, Any]:
    """Read-only scan of <=7d pending schedules + highlights with 24h per-item anti-nag cooldown."""
    if str(chat_type or "").strip().lower() != "p2p" or tainted:
        return {"eligible": False, "hint_block": "", "item_id": "", "source_kind": ""}
    eff_now = int(now_ms if now_ms > 0 else time.time() * 1000)
    cands = [
        *_collect_schedule_candidates(eff_actor, binding, ctx, bundle, eff_now, isolated_personal=isolated_personal),
        *_collect_highlight_candidates(journal_root, eff_now),
    ]
    if not cands:
        return {"eligible": False, "hint_block": "", "item_id": "", "source_kind": ""}
    state_path = Path(person_vault_dir) / COUNTDOWN_STATE_FILENAME
    state = _read_state(state_path)
    last_map = dict(state.get("last_echo_ms_by_item") or {})
    chosen = _pick_non_cooled_item(cands, last_map, eff_now, cooldown_ms)
    if chosen is None:
        return {"eligible": False, "hint_block": "", "item_id": "", "source_kind": ""}
    hint_block, target_date = _format_upcoming_hint(chosen, eff_now, max_bytes=max_bytes)
    last_map[str(chosen["item_id"])] = eff_now
    state["schema"] = COUNTDOWN_STATE_SCHEMA
    state["last_echo_ms_by_item"] = last_map
    _atomic_write_state(state_path, state)
    return {
        "eligible": True,
        "item_id": str(chosen["item_id"]),
        "title": str(chosen["title"]),
        "source_kind": str(chosen["source_kind"]),
        "trigger_ms": int(chosen["trigger_ms"]),
        "delta_ms": int(chosen["trigger_ms"]) - eff_now,
        "target_date": target_date,
        "hint_block": hint_block,
        "hint_bytes": len(hint_block.encode("utf-8")),
    }
