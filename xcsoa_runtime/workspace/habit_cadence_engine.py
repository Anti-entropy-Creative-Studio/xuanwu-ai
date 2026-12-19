"""v1.0.42.0 WP-42-6: Floating-Life Dream Personal Habit Cadence Engine (`HabitCadenceEngine`).

Architecture invariants:
- Per-member isolated `<person_vault_dir>/habit_cadence.json` with atomic `os.replace` (zero SQLite DDL).
- Strict anti-overfit statistical promotion gate:
  `support_n >= 5`, `distinct_days >= 3`, raw hit rate `k / n >= 0.72`,
  and Laplace lower bound `(k + 1) / (n + 3) >= 0.65`.
- Zero-intrusion cooldown: max 1 trigger per pattern per 24h, max 1 total trigger per calendar day,
  and 72h silent backoff (+ `n += 1`) on ignore or explicit negative feedback.
- Strictly `P2P_ONLY`, `<= 240 B` `user_k` tail injection; `0 bytes` in group chat or `WEB_TAINTED`.
- Strictly ZERO `elif` and every function maintains AST `If + IfExp + Match <= 6`.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import math
import os
from pathlib import Path
import time
import uuid
from typing import Any


HABIT_CADENCE_SCHEMA = "XUANWU_HABIT_CADENCE_V1"
HABIT_CADENCE_FILENAME = "habit_cadence.json"

MIN_SUPPORT_N = 5
MIN_DISTINCT_DAYS = 3
MIN_RAW_HIT_RATE = 0.72
MIN_LAPLACE_LOWER_BOUND = 0.65

PATTERN_COOLDOWN_MS = 24 * 60 * 60 * 1000
NEGATIVE_BACKOFF_MS = 72 * 60 * 60 * 1000
MAX_HINT_BYTES = 240

_CST_TZ = timezone(timedelta(hours=8))
_WEEKDAY_BUCKETS = ("MON", "TUE", "WED", "THU", "FRI", "SAT", "SUN")


def _time_buckets(now_ms: int) -> tuple[str, str, int, str]:
    ts_s = (int(now_ms) / 1000.0) if int(now_ms or 0) > 0 else time.time()
    dt = datetime.fromtimestamp(ts_s, tz=_CST_TZ)
    wd = _WEEKDAY_BUCKETS[dt.weekday()]
    day_kind = "WEEKEND" if dt.weekday() >= 5 else "WORKDAY"
    return wd, day_kind, int(dt.hour // 2), dt.strftime("%Y-%m-%d")


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    raw = (json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    with tmp.open("wb") as fh:
        fh.write(raw)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def _compute_pattern_scores(rec: dict[str, Any]) -> tuple[int, int, float, float]:
    n = max(0, int(rec.get("n") or 0))
    k = max(0, min(n, int(rec.get("k") or 0)))
    raw_rate = (k / n) if n > 0 else 0.0
    laplace = (k + 1.0) / (n + 3.0)
    return n, k, round(raw_rate, 4), round(laplace, 4)


def _is_promoted_active_cadence(rec: dict[str, Any]) -> bool:
    n, _, raw_rate, laplace = _compute_pattern_scores(rec)
    distinct_days = len(set(rec.get("observed_days") or ()))
    return (
        n >= MIN_SUPPORT_N
        and distinct_days >= MIN_DISTINCT_DAYS
        and raw_rate >= MIN_RAW_HIT_RATE
        and laplace >= MIN_LAPLACE_LOWER_BOUND
    )


def _truncate_utf8_bytes(text: str, max_bytes: int) -> str:
    raw = str(text or "").encode("utf-8")
    if len(raw) <= max_bytes:
        return str(text or "")
    return raw[: max(16, max_bytes - 3)].decode("utf-8", errors="ignore").rstrip() + "…"


def update_running_centroid_768(
    old_vec: Any,
    old_weight: int,
    new_vec: Any,
    *,
    new_weight: int = 1,
) -> tuple[list[float], int]:
    """L2-normalized weighted running centroid quantized to 4 decimals (`elif == 0`, <=5 ifs)."""
    nv = [float(x) for x in new_vec] if isinstance(new_vec, (list, tuple)) and len(new_vec) >= 4 else []
    ov = [float(x) for x in old_vec] if isinstance(old_vec, (list, tuple)) and len(old_vec) >= 4 else []
    if not nv:
        return [round(x, 4) for x in ov], max(0, int(old_weight or 0))
    w_new = max(1, int(new_weight or 1))
    if not ov or len(ov) != len(nv) or int(old_weight or 0) <= 0:
        norm = math.sqrt(sum(x * x for x in nv)) or 1.0
        return [round(x / norm, 4) for x in nv], w_new
    w_old = max(1, int(old_weight))
    blended = [(a * w_old + b * w_new) for a, b in zip(ov, nv)]
    norm = math.sqrt(sum(x * x for x in blended)) or 1.0
    return [round(x / norm, 4) for x in blended], (w_old + w_new)


def _merge_bridge_ref_list(existing: Any, incoming: Any, cap: int = 16) -> list[str]:
    merged = [str(x).strip() for x in (existing or ()) if str(x).strip()]
    for x in (incoming or ()):
        s = str(x).strip()
        if s and s not in merged:
            merged.append(s)
    return merged[:cap]


def _format_bounded_habit_hint(rec: dict[str, Any], *, max_bytes: int = MAX_HINT_BYTES) -> str:
    label = str(rec.get("recurring_target_label") or rec.get("action_or_topic_family") or "常规事项").strip()[:48]
    body = f"主人常在此时间段处理「{label}」，答完当前问题后可用一句轻巧自然的口吻随手一提，切勿强行执行写操作。"
    prefix = f"<habit_cadence_hint pattern=\"{rec.get('pattern_key', '')[:40]}\">"
    suffix = "</habit_cadence_hint>"
    inner_cap = max(32, int(max_bytes) - len(prefix.encode("utf-8")) - len(suffix.encode("utf-8")))
    return f"{prefix}{_truncate_utf8_bytes(body, inner_cap)}{suffix}"


class HabitCadenceEngine:
    """Member-isolated personal cadence tracker and non-intrusive P2P tail-hint emitter."""

    def __init__(self, person_vault_dir: str | Path) -> None:
        self.person_vault_dir = Path(person_vault_dir)
        self.state_path = self.person_vault_dir / HABIT_CADENCE_FILENAME

    def _load_state(self) -> dict[str, Any]:
        if not self.state_path.is_file():
            return {"schema": HABIT_CADENCE_SCHEMA, "last_any_trigger_date": "", "patterns": {}}
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("patterns"), dict):
                return data
        except Exception:
            pass
        return {"schema": HABIT_CADENCE_SCHEMA, "last_any_trigger_date": "", "patterns": {}}

    def _save_state(self, state: dict[str, Any]) -> None:
        _atomic_write_json(self.state_path, state)

    def record_observation(
        self,
        *,
        now_ms: int,
        action_or_topic_family: str,
        recurring_target_label: str,
        hit: bool = True,
        use_day_kind: bool = True,
        query_vec_768: list[float] | tuple[float, ...] | None = None,
        target_bridge_refs: list[str] | tuple[str, ...] = (),
        source_work_key: str = "",
        origin_work_id: str = "",
    ) -> dict[str, Any]:
        """Record one cadence observation with running `centroid_768`, `target_bridge_refs`, & `lineage_origin_work_ids`."""
        wd, day_kind, hour_win, date_key = _time_buckets(now_ms)
        bucket = day_kind if use_day_kind else wd
        fam = str(action_or_topic_family or "general").strip()[:48]
        label = str(recurring_target_label or fam).strip()[:64]
        pkey = f"{bucket}:H{hour_win:02d}:{fam}:{label}"
        state = self._load_state()
        rec = dict(state["patterns"].get(pkey) or {
            "pattern_key": pkey, "weekday_bucket": bucket, "hour_window_2h": hour_win,
            "action_or_topic_family": fam, "recurring_target_label": label,
            "n": 0, "k": 0, "observed_days": [], "last_triggered_ms": 0, "backoff_until_ms": 0,
            "centroid_768": [], "centroid_weight": 0, "target_bridge_refs": [], "source_labels": [],
            "source_work_keys": [], "lineage_origin_work_ids": [],
        })
        rec["n"] = int(rec.get("n") or 0) + 1
        rec["k"] = int(rec.get("k") or 0) + (1 if hit else 0)
        rec["observed_days"] = sorted(set(rec.get("observed_days") or ()) | {date_key})[-30:]
        c_vec, c_w = update_running_centroid_768(rec.get("centroid_768"), int(rec.get("centroid_weight") or 0), query_vec_768)
        rec["centroid_768"] = c_vec
        rec["centroid_weight"] = c_w
        rec["target_bridge_refs"] = _merge_bridge_ref_list(rec.get("target_bridge_refs"), target_bridge_refs)
        rec["source_labels"] = _merge_bridge_ref_list(rec.get("source_labels"), [label], cap=12)
        rec["source_work_keys"] = _merge_bridge_ref_list(rec.get("source_work_keys"), [source_work_key], cap=30)
        rec["lineage_origin_work_ids"] = _merge_bridge_ref_list(rec.get("lineage_origin_work_ids"), [origin_work_id], cap=16)
        rec["status"] = "ACTIVE_HABIT_CADENCE" if _is_promoted_active_cadence(rec) else "OBSERVING"
        state["patterns"][pkey] = rec
        self._save_state(state)
        return rec

    def save_consolidated_patterns(self, merged_patterns: dict[str, dict[str, Any]]) -> dict[str, Any]:
        """Atomically persist 02:00 synonym-merged habit patterns and re-evaluate promotion gates."""
        state = self._load_state()
        recomputed: dict[str, dict[str, Any]] = {}
        for pkey, rec in merged_patterns.items():
            row = dict(rec)
            row["pattern_key"] = str(pkey)
            row["status"] = "ACTIVE_HABIT_CADENCE" if _is_promoted_active_cadence(row) else "OBSERVING"
            recomputed[str(pkey)] = row
        state["patterns"] = recomputed
        self._save_state(state)
        return state

    def find_recently_triggered_pattern_key(
        self,
        *,
        now_ms: int,
        within_ms: int = 30 * 60 * 1000,
        origin_work_id: str = "",
    ) -> str:
        """Return the most recently triggered pattern key within `within_ms` (preferring matching `origin_work_id`)."""
        state = self._load_state()
        cutoff = int(now_ms) - max(1, int(within_ms))
        recent = [
            (
                1 if (origin_work_id and origin_work_id in (rec.get("lineage_origin_work_ids") or ())) else 0,
                int(rec.get("last_triggered_ms") or 0),
                str(pkey),
            )
            for pkey, rec in state["patterns"].items()
            if isinstance(rec, dict) and int(rec.get("last_triggered_ms") or 0) >= cutoff
        ]
        return max(recent)[2] if recent else ""

    def record_negative_feedback(self, pattern_key: str, *, now_ms: int) -> dict[str, Any] | None:
        """Apply 72h silent backoff and increment `n += 1` when user ignores or declines a cadence hint."""
        state = self._load_state()
        rec = state["patterns"].get(str(pattern_key or ""))
        if not isinstance(rec, dict):
            return None
        rec["n"] = int(rec.get("n") or 0) + 1
        rec["backoff_until_ms"] = int(now_ms) + NEGATIVE_BACKOFF_MS
        rec["status"] = "ACTIVE_HABIT_CADENCE" if _is_promoted_active_cadence(rec) else "OBSERVING"
        state["patterns"][str(pattern_key)] = rec
        self._save_state(state)
        return rec

    def _pattern_eligible_now(self, rec: dict[str, Any], *, wd: str, day_kind: str, hour_win: int, now_ms: int) -> bool:
        if rec.get("status") != "ACTIVE_HABIT_CADENCE" or not _is_promoted_active_cadence(rec):
            return False
        if rec.get("weekday_bucket") not in (wd, day_kind) or int(rec.get("hour_window_2h", -1)) != hour_win:
            return False
        if int(now_ms) < int(rec.get("backoff_until_ms") or 0):
            return False
        last_trig = int(rec.get("last_triggered_ms") or 0)
        return last_trig <= 0 or (int(now_ms) - last_trig) >= PATTERN_COOLDOWN_MS

    def evaluate_habit_cadence_hint(
        self,
        *,
        now_ms: int,
        chat_type: str = "p2p",
        tainted: bool = False,
        max_bytes: int = MAX_HINT_BYTES,
        consume_cooldown: bool = True,
    ) -> dict[str, Any]:
        """Emit <=240B `<habit_cadence_hint>` strictly in untainted P2P turns outside 24h/72h cooldowns."""
        if str(chat_type or "").strip().lower() != "p2p" or tainted:
            return {"eligible": False, "hint_block": "", "pattern_key": "", "reason": "M03_OR_WEB_TAINT_BLOCKED"}
        wd, day_kind, hour_win, date_key = _time_buckets(now_ms)
        state = self._load_state()
        if state.get("last_any_trigger_date") == date_key:
            return {"eligible": False, "hint_block": "", "pattern_key": "", "reason": "DAILY_GLOBAL_COOLDOWN"}
        matched = [
            rec for rec in state["patterns"].values()
            if isinstance(rec, dict) and self._pattern_eligible_now(rec, wd=wd, day_kind=day_kind, hour_win=hour_win, now_ms=now_ms)
        ]
        if not matched:
            return {"eligible": False, "hint_block": "", "pattern_key": "", "reason": "NO_ACTIVE_PATTERN_IN_WINDOW"}
        best = max(matched, key=lambda r: _compute_pattern_scores(r)[3])
        if consume_cooldown:
            best["last_triggered_ms"] = int(now_ms)
            state["last_any_trigger_date"] = date_key
            self._save_state(state)
        return {
            "eligible": True,
            "hint_block": _format_bounded_habit_hint(best, max_bytes=max_bytes),
            "pattern_key": str(best.get("pattern_key") or ""),
            "recurring_target_label": str(best.get("recurring_target_label") or ""),
            "action_or_topic_family": str(best.get("action_or_topic_family") or ""),
            "reason": "ACTIVE_HABIT_CADENCE_MATCHED",
        }

    def commit_triggered_hint(self, pattern_key: str, *, now_ms: int) -> bool:
        """Commit daily 1/day cooldown ONLY when the outbound assistant turn actually used the hint (`E12` fact split)."""
        state = self._load_state()
        rec = state["patterns"].get(str(pattern_key or ""))
        if not isinstance(rec, dict):
            return False
        _, _, _, date_key = _time_buckets(now_ms)
        if state.get("last_any_trigger_date") == date_key:
            return False
        rec["last_triggered_ms"] = int(now_ms)
        state["last_any_trigger_date"] = date_key
        state["patterns"][str(pattern_key)] = rec
        self._save_state(state)
        return True
