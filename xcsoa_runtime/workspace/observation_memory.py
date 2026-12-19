"""C05: Workspace ObservationMemory & M03-isolated 14-day per-person dynamic memory (`PersonVault`).

Strict architectural invariants:
- Anchored strictly to `<workspace_root>/PersonVault/<internal_member_id>/dynamic_14d/` (never `ScopedWorkRecords`).
- Collects ONLY the 3 pure signal sources (`CHECKIN_CONTRAST`, `BOSS_L3_AND_IMPORTANT_F0`, `MEMBER_REGISTERED_STUDY_SCOPE`).
- Pure-function reuse of `xcsoa_ext_overwatch.minhash_lsh` for Jaccard > 0.85 near-dup filtering
  (ZERO reads of Overwatch lake files).
- Anti-self-excitation guard: skips any event carrying `NON_GRADING_OBSERVATION_DM=True`.
- Cross-member M03 isolation: strictly blocks cross-member reads/writes.
- All functions maintain AST `If` <= 10.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import http.client
import json
from pathlib import Path
import threading
import time
from typing import Any, Callable

try:
    from xcsoa_ext_overwatch.minhash_lsh import (
        compute_minhash128_and_lsh16x8,
        estimate_minhash_jaccard,
    )
except ImportError:
    def compute_minhash128_and_lsh16x8(text: str) -> tuple[tuple[int, ...], tuple[str, ...]]:
        clean = str(text or "").strip().lower()
        shingles = {clean[i : i + 3] for i in range(max(1, len(clean) - 2))} if clean else {""}
        sig = tuple(sorted(int(hashlib.blake2b(s.encode("utf-8"), digest_size=4).hexdigest(), 16) for s in shingles)[:16])
        bands = tuple(hashlib.blake2b(f"{idx}:{v}".encode("utf-8"), digest_size=4).hexdigest() for idx, v in enumerate(sig))
        return sig, bands

    def estimate_minhash_jaccard(sig_a: tuple[int, ...] | list[int], sig_b: tuple[int, ...] | list[int]) -> float:
        sa, sb = set(sig_a or ()), set(sig_b or ())
        union = len(sa | sb)
        return (len(sa & sb) / union) if union else 0.0


ALLOWED_OBSERVATION_SOURCES = frozenset({
    "CHECKIN_CONTRAST",
    "BOSS_L3_AND_IMPORTANT_F0",
    "MEMBER_REGISTERED_STUDY_SCOPE",
})
JACCARD_NEAR_DUP_THRESHOLD = 0.85
ROLLING_RETENTION_DAYS = 14
TRAJECTORY_FILENAME = "trajectory.jsonl"
ROLLING_ALIAS_FILENAME = "rolling_trajectories.jsonl"
SUMMARY_FILENAME = "dynamic_14d_summary.md"
HIGHLIGHTS_FILENAME = "highlights.jsonl"


def _now_ms(override: int | None = None) -> int:
    return int(override) if override is not None else int(time.time() * 1000)


def is_anti_feedback_dm(event: dict[str, Any]) -> bool:
    """Return True if event is Xuanwu's own weekly observation DM (must NEVER re-enter ObservationMemory)."""
    if event.get("NON_GRADING_OBSERVATION_DM") is True:
        return True
    meta = event.get("metadata") if isinstance(event.get("metadata"), dict) else {}
    tags = event.get("tags") if isinstance(event.get("tags"), dict) else {}
    return bool(meta.get("NON_GRADING_OBSERVATION_DM") is True or tags.get("NON_GRADING_OBSERVATION_DM") is True)


def call_local_omlx_json(
    prompt: str,
    *,
    system_prompt: str = "你是严谨的结构化轨迹分析助手，仅输出简洁中文或 JSON。",
    model_id: str = "Qwen4-35B-A3B-oQ4e-mtp",
    max_tokens: int = 320,
    timeout_s: float = 60.0,
) -> str:
    """Read-only HTTP client call to resident local oMLX `:8000` (never restarts/unloads models)."""
    from xcsoa_runtime.model_provider.omlx import resolve_api_key

    headers = {"Content-Type": "application/json"}
    api_key = resolve_api_key()
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    payload = {
        "model": model_id,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": prompt},
        ],
        "temperature": 0.1,
        "max_tokens": int(max_tokens),
        "chat_template_kwargs": {"enable_thinking": False},
        "stream": False,
    }
    conn = http.client.HTTPConnection("127.0.0.1", 8000, timeout=timeout_s)
    try:
        conn.request("POST", "/v1/chat/completions", body=json.dumps(payload, ensure_ascii=False).encode("utf-8"), headers=headers)
        resp = conn.getresponse()
        raw = resp.read(1_000_000)
        if resp.status != 200:
            raise RuntimeError(f"OMLX_HTTP_{resp.status}:{raw.decode('utf-8', errors='replace')[:200]}")
        data = json.loads(raw.decode("utf-8"))
        msg = (data.get("choices") or [{}])[0].get("message") or {}
        return str(msg.get("content") or msg.get("reasoning_content") or "").strip()
    finally:
        conn.close()


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{threading.get_ident()}")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    out: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        clean = line.strip()
        if clean:
            out.append(json.loads(clean))
    return out


class ObservationMemory:
    """M03-isolated per-person 14-day ObservationMemory backed by `<workspace_root>/PersonVault/<id>/dynamic_14d/`."""

    def __init__(self, workspace_root: str | Path) -> None:
        self.workspace_root = Path(workspace_root)
        self._lock = threading.RLock()

    def member_vault_dir(self, internal_member_id: str) -> Path:
        clean = str(internal_member_id or "").strip()
        if not clean or "/" in clean or ".." in clean:
            raise ValueError(f"INVALID_INTERNAL_MEMBER_ID:{internal_member_id}")
        return self.workspace_root / "PersonVault" / clean

    def dynamic_14d_dir(self, internal_member_id: str) -> Path:
        return self.member_vault_dir(internal_member_id) / "dynamic_14d"

    def _assert_member_access(self, caller_internal_member_id: str, target_internal_member_id: str) -> None:
        if str(caller_internal_member_id or "").strip() != str(target_internal_member_id or "").strip():
            raise PermissionError(
                f"CROSS_MEMBER_OBSERVATION_DENIED:caller={caller_internal_member_id},target={target_internal_member_id}"
            )

    def ingest_important_f0_highlight(
        self,
        *,
        temp_important_id: str,
        f0_summary_md: str,
        target_member_ids: list[str] | tuple[str, ...],
        now_ms: int | None = None,
    ) -> str:
        """Store F0 <=500 char highlight into each targeted member's isolated PersonVault."""
        ts = _now_ms(now_ms)
        hl_id = "OHL_" + hashlib.sha256(f"{temp_important_id}:{f0_summary_md}".encode("utf-8")).hexdigest()[:12]
        rec = {
            "obs_highlight_id": hl_id,
            "temp_important_id": temp_important_id,
            "source_kind": "BOSS_L3_AND_IMPORTANT_F0",
            "f0_summary_md": str(f0_summary_md).strip()[:500],
            "created_at_ms": ts,
        }
        with self._lock:
            for mid in target_member_ids:
                hl_path = self.dynamic_14d_dir(mid) / HIGHLIGHTS_FILENAME
                rows = [r for r in _read_jsonl(hl_path) if r.get("obs_highlight_id") != hl_id]
                rows.append(rec)
                _atomic_write_text(hl_path, "\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n")
        return hl_id

    def ingest_and_filter_signals(
        self,
        *,
        internal_member_id: str,
        raw_signals: list[dict[str, Any]],
        llm_screen_fn: Callable[[str], str] | None = None,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Filter 3 pure signal sources via MinHash Jaccard (>0.85) + 2-stage `:8000` distillation into `dynamic_14d`."""
        ts = _now_ms(now_ms)
        accepted, skipped_feedback, skipped_source = self._filter_signal_boundaries(raw_signals)
        deduped, near_dup_dropped = self._deduplicate_minhash(internal_member_id, accepted)
        if not deduped:
            return {
                "ingested_count": 0,
                "near_dup_dropped": near_dup_dropped,
                "skipped_anti_feedback_loop": skipped_feedback,
                "skipped_untrusted_source": skipped_source,
            }

        screened_cards = self._run_two_stage_screening(internal_member_id, deduped, llm_screen_fn, ts)
        self._persist_trajectory_cards(internal_member_id, screened_cards)
        return {
            "ingested_count": len(screened_cards),
            "near_dup_dropped": near_dup_dropped,
            "skipped_anti_feedback_loop": skipped_feedback,
            "skipped_untrusted_source": skipped_source,
            "cards": screened_cards,
        }

    def _filter_signal_boundaries(
        self,
        raw_signals: list[dict[str, Any]],
    ) -> tuple[list[dict[str, Any]], int, int]:
        accepted: list[dict[str, Any]] = []
        skipped_feedback = 0
        skipped_source = 0
        for ev in raw_signals:
            if not isinstance(ev, dict):
                continue
            if is_anti_feedback_dm(ev):
                skipped_feedback += 1
                continue
            if str(ev.get("source_kind") or "") not in ALLOWED_OBSERVATION_SOURCES:
                skipped_source += 1
                continue
            accepted.append(ev)
        return accepted, skipped_feedback, skipped_source

    def _deduplicate_minhash(
        self,
        internal_member_id: str,
        signals: list[dict[str, Any]],
    ) -> tuple[list[dict[str, Any]], int]:
        existing = _read_jsonl(self.dynamic_14d_dir(internal_member_id) / TRAJECTORY_FILENAME)
        known_sigs: list[list[int]] = [
            compute_minhash128_and_lsh16x8(str(r.get("raw_text") or r.get("summary") or ""))[0]
            for r in existing
        ]
        kept: list[dict[str, Any]] = []
        dropped = 0
        for ev in signals:
            txt = str(ev.get("text") or ev.get("summary") or "").strip()
            if not txt:
                continue
            sig, _ = compute_minhash128_and_lsh16x8(txt)
            is_dup = any(estimate_minhash_jaccard(sig, prev) > JACCARD_NEAR_DUP_THRESHOLD for prev in known_sigs)
            if is_dup:
                dropped += 1
                continue
            known_sigs.append(sig)
            kept.append(dict(ev, _normalized_text=txt))
        return kept, dropped

    def _run_two_stage_screening(
        self,
        internal_member_id: str,
        deduped: list[dict[str, Any]],
        llm_screen_fn: Callable[[str], str] | None,
        now_ms: int,
    ) -> list[dict[str, Any]]:
        runner = llm_screen_fn if callable(llm_screen_fn) else (lambda p: call_local_omlx_json(p, max_tokens=260))
        bullet_lines = "\n".join(
            f"- [{ev.get('source_kind')}|{ev.get('date', '')}] {ev['_normalized_text'][:220]}" for ev in deduped
        )
        stage1_out = runner(
            f"阶段1（去噪筛选）：以下是成员 {internal_member_id} 的结构化轨迹记录，请筛除偶发噪音，提炼连续或有价值的学习/任务变化要点：\n{bullet_lines}"
        )
        stage2_out = runner(
            f"阶段2（轨迹卡生成）：请基于阶段1要点生成简洁结构化中文轨迹卡片（指出主题、趋势[IMPROVING|STEADY|STRUGGLING]、观察天数与关键方法信号）：\n{stage1_out[:600]}"
        )
        cards: list[dict[str, Any]] = []
        for idx, ev in enumerate(deduped):
            card_id = "TRJ_" + hashlib.sha256(f"{internal_member_id}:{now_ms}:{idx}:{ev['_normalized_text']}".encode("utf-8")).hexdigest()[:12]
            cards.append({
                "trajectory_id": card_id,
                "internal_member_id": internal_member_id,
                "source_kind": ev["source_kind"],
                "topic": str(ev.get("topic") or ev.get("subject_scope") or "general"),
                "date": str(ev.get("date") or datetime.fromtimestamp(now_ms / 1000.0, tz=timezone.utc).strftime("%Y-%m-%d")),
                "metrics": dict(ev.get("metrics") or {}),
                "raw_text": ev["_normalized_text"][:400],
                "stage1_signal": stage1_out[:300],
                "summary": stage2_out[:360] if idx == len(deduped) - 1 else ev["_normalized_text"][:240],
                "created_at_ms": now_ms,
            })
        return cards

    def _persist_trajectory_cards(self, internal_member_id: str, new_cards: list[dict[str, Any]]) -> None:
        with self._lock:
            d_dir = self.dynamic_14d_dir(internal_member_id)
            traj_path = d_dir / TRAJECTORY_FILENAME
            alias_path = d_dir / ROLLING_ALIAS_FILENAME
            rows = _read_jsonl(traj_path) + list(new_cards)
            serialized = "\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n"
            _atomic_write_text(traj_path, serialized)
            _atomic_write_text(alias_path, serialized)
            _atomic_write_text(d_dir / SUMMARY_FILENAME, self._render_dynamic_summary_md(internal_member_id, rows))

    def _render_dynamic_summary_md(self, internal_member_id: str, rows: list[dict[str, Any]]) -> str:
        lines = [f"# 14天动态轨迹摘要（{internal_member_id}）", f"- 活跃轨迹条目数：{len(rows)}"]
        for row in rows[-12:]:
            lines.append(f"- [{row.get('date', '')}｜{row.get('source_kind', '')}｜{row.get('topic', '')}] {row.get('summary', '')[:160]}")
        return "\n".join(lines) + "\n"

    def read_member_dynamic_14d(
        self,
        *,
        caller_internal_member_id: str,
        target_internal_member_id: str,
    ) -> dict[str, Any]:
        """M03-isolated read of a member's 14-day dynamic trajectories and highlights."""
        self._assert_member_access(caller_internal_member_id, target_internal_member_id)
        d_dir = self.dynamic_14d_dir(target_internal_member_id)
        trajectories = _read_jsonl(d_dir / TRAJECTORY_FILENAME)
        highlights = _read_jsonl(d_dir / HIGHLIGHTS_FILENAME)
        summary_path = d_dir / SUMMARY_FILENAME
        summary_md = summary_path.read_text(encoding="utf-8") if summary_path.is_file() else ""
        return {
            "internal_member_id": target_internal_member_id,
            "trajectories": trajectories,
            "highlights": highlights,
            "summary_md": summary_md,
        }

    def build_weekly_sunday_private_dm(
        self,
        *,
        internal_member_id: str,
        p2p_chat_id: str,
        llm_compose_fn: Callable[[str], str] | None = None,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Compose Sunday-evening proactive P2P growth DM stamped with `NON_GRADING_OBSERVATION_DM=True`."""
        ts = _now_ms(now_ms)
        data = self.read_member_dynamic_14d(
            caller_internal_member_id=internal_member_id,
            target_internal_member_id=internal_member_id,
        )
        summary_md = data["summary_md"] or "本周暂无新增轨迹记录。"
        has_upward = self._detect_upward_trend(data["trajectories"])
        prompt = (
            f"请基于以下 14 天动态记忆为成员写一段简明真诚的周日晚私聊成长小结（<=220字）；"
            f"{'同时自然询问最近是否采用了新的阅读或记忆方法以便后续沉淀技能。' if has_upward else ''}\n{summary_md}"
        )
        body = llm_compose_fn(prompt).strip() if callable(llm_compose_fn) else self._fallback_weekly_dm(summary_md, has_upward)
        return {
            "p2p_chat_id": p2p_chat_id,
            "target_internal_member_id": internal_member_id,
            "text": body,
            "created_at_ms": ts,
            "NON_GRADING_OBSERVATION_DM": True,
            "metadata": {"NON_GRADING_OBSERVATION_DM": True, "kind": "WEEKLY_SUNDAY_OBSERVATION_DM"},
            "source_kind": "WEEKLY_OBSERVATION_DM",
            "upward_trend_detected": has_upward,
        }

    def _detect_upward_trend(self, trajectories: list[dict[str, Any]]) -> bool:
        ratios = [
            float(t["metrics"]["accuracy_ratio"])
            for t in trajectories
            if isinstance(t.get("metrics"), dict) and isinstance(t["metrics"].get("accuracy_ratio"), (int, float))
        ]
        return len(ratios) >= 2 and ratios[-1] > ratios[0] + 0.05

    def _fallback_weekly_dm(self, summary_md: str, has_upward: bool) -> str:
        ask = "\n检测到你最近打卡正确率和笔记节奏稳步提升，最近是采用了什么新的阅读或记忆方法吗？" if has_upward else ""
        return f"【本周成长小结】\n{summary_md[:260]}{ask}"

    def archive_consumed_entries(
        self,
        internal_member_id: str,
        *,
        consolidated_at_ms: int,
        retention_days: int = ROLLING_RETENTION_DAYS,
    ) -> dict[str, Any]:
        """Archive entries older than `retention_days` or consumed by biweekly LTM consolidation."""
        with self._lock:
            d_dir = self.dynamic_14d_dir(internal_member_id)
            traj_path = d_dir / TRAJECTORY_FILENAME
            rows = _read_jsonl(traj_path)
            cutoff_ms = int(consolidated_at_ms) - int(retention_days) * 86_400_000
            archived: list[dict[str, Any]] = []
            retained: list[dict[str, Any]] = []
            for row in rows:
                stamped = dict(row, consolidated_at_ms=int(consolidated_at_ms))
                if int(row.get("created_at_ms") or 0) <= int(consolidated_at_ms):
                    archived.append(stamped)
                if int(row.get("created_at_ms") or 0) > cutoff_ms and int(row.get("created_at_ms") or 0) > int(consolidated_at_ms):
                    retained.append(row)
            batch_path = d_dir / "archived_batches" / f"batch_{int(consolidated_at_ms)}.jsonl"
            if archived:
                _atomic_write_text(batch_path, "\n".join(json.dumps(r, ensure_ascii=False) for r in archived) + "\n")
            kept_txt = ("\n".join(json.dumps(r, ensure_ascii=False) for r in retained) + "\n") if retained else ""
            _atomic_write_text(traj_path, kept_txt)
            _atomic_write_text(d_dir / ROLLING_ALIAS_FILENAME, kept_txt)
            _atomic_write_text(d_dir / SUMMARY_FILENAME, self._render_dynamic_summary_md(internal_member_id, retained))
            return {"archived_count": len(archived), "retained_count": len(retained), "archive_path": str(batch_path)}
