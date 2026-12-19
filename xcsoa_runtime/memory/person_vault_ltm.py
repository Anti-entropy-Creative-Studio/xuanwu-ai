"""C08: Natural-person vault (`PersonVault/<internal_member_id>/long_term_memory/`) progressive multi-facet LTM.

Architecture invariants:
- Anchored strictly to M03 `registered_persons.internal_member_id` (zero migration on Feishu open_id rebind).
- 5 canonical facets (`profile`, `preferences`, `methods_and_skills`, `projects_and_tasks`, `growth_relations`)
  + `personal.md` (<= 250 tokens) + `facet_index.json` (768-dim `:1234` embedding cache).
- Dual-locked atomic writes (process `RLock` + `fcntl.flock(LOCK_EX)` on `writer.lock` + `os.replace`).
- Progressive multi-turn revelation: each turn reveals Top 1-2 newly matched facets into `tail_delta`
  via `HostHandleRegistry._revealed_ltm_facets` (`messages[0]` 0-byte drift).
- Biweekly cognitive consolidation following `system_ltm_cognitive_consolidation/SKILL.md`:
  `Observation Count >= 3` gate, evidence-backed beliefs, temporal belief revision, `<= 1200` chars/facet.
- All functions maintain AST `If` <= 10.
"""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
from xcsoa_runtime.model_provider.embedding_endpoint import (
    DEFAULT_EMBEDDING_MODEL as DEFAULT_EMBED_MODEL_ID,
    EmbeddingEndpointConfig,
    post_embeddings_v1,
    resolve_embedding_config,
)
from xcsoa_runtime.platform.file_lock_compat import acquire_file_lock, release_file_lock
import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import re
import threading
import time
from typing import Any, Callable, Iterator


FACET_NAMES: tuple[str, ...] = (
    "profile",
    "preferences",
    "methods_and_skills",
    "projects_and_tasks",
    "growth_relations",
)
FACET_DESCRIPTIONS: dict[str, str] = {
    "profile": "核心身份背景、学科/岗位角色与能力基线",
    "preferences": "沟通节奏、反馈颗粒度、排版与交互偏好",
    "methods_and_skills": "已验证有效的个人阅读法、背词法、解题习惯与自创 L4 Skill 索引",
    "projects_and_tasks": "长期负责课题、L3 周任务履约稳定性与里程碑",
    "growth_relations": "近阶段突破记录、常见卡点预警与协作配合脉络",
}
FACET_CHAR_LIMIT = 1200
FACET_MAX_BYTES = 3200
FACET_TARGET_WATERMARK_RATIO = 0.88
FACET_ARCHIVE_SCHEMA = "XUANWU_PERSON_VAULT_ARCHIVE_V1"
PERSONAL_INDEX_MAX_TOKENS = 250
FACET_REVEAL_MAX_TOKENS = 300
MIN_CONSOLIDATION_OBSERVATIONS = 3

_TS_PREFIX_RE = re.compile(r"^(?:\[\d{4}-\d{2}-\d{2}(?:[T\s]\d{2}:\d{2}(?::\d{2})?Z?)?\]\s*)+")
_MULTI_WS_RE = re.compile(r"\s+")

_PROCESS_LOCKS: dict[str, threading.RLock] = {}
_PROCESS_LOCKS_GUARD = threading.Lock()


def _proc_lock_for(path_key: str) -> threading.RLock:
    with _PROCESS_LOCKS_GUARD:
        lock = _PROCESS_LOCKS.get(path_key)
        if lock is None:
            lock = threading.RLock()
            _PROCESS_LOCKS[path_key] = lock
        return lock


def _estimate_tokens(text: str) -> int:
    cjk = sum(1 for ch in text if "\u4e00" <= ch <= "\u9fff")
    other = max(0, len(text) - cjk)
    return int(cjk * 1.15 + other / 3.8) + 1


def _cosine_similarity(a: list[float], b: list[float]) -> float:
    if not a or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    return (dot / (na * nb)) if (na > 0.0 and nb > 0.0) else 0.0


def embed_text_local_1234(
    text: str,
    *,
    model_id: str | None = None,
    timeout_s: float = 30.0,
) -> list[float]:
    """Read-only loopback HTTP call to configured 768-dim /v1/embeddings service."""
    base_cfg = resolve_embedding_config()
    cfg = EmbeddingEndpointConfig(
        host=base_cfg.host,
        port=base_cfg.port,
        model=model_id or base_cfg.model,
    )
    vectors = post_embeddings_v1(str(text or "")[:2000], config=cfg, timeout_s=timeout_s)
    return vectors[0] if vectors else []


embed_text_local = embed_text_local_1234


def _atomic_write_file(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}.{threading.get_ident()}")
    with tmp.open("w", encoding="utf-8") as fh:
        fh.write(content)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def _enforce_facet_limit(body: str) -> str:
    clean = str(body or "").strip()
    return clean if len(clean) <= FACET_CHAR_LIMIT else (clean[: FACET_CHAR_LIMIT - 1].rstrip() + "…")


def _normalize_bullet_dedup_key(line: str) -> str:
    body = str(line or "").strip()
    if body.startswith("- "):
        body = body[2:].strip()
    body = _TS_PREFIX_RE.sub("", body).strip()
    return _MULTI_WS_RE.sub(" ", body).casefold()


def _split_facet_header_and_bullets(facet_name: str, raw_text: str) -> tuple[list[str], list[str]]:
    title_line = f"# {facet_name}"
    duty_line = f"- 职责：{FACET_DESCRIPTIONS.get(facet_name, '')}"
    bullets: list[str] = []
    for raw in str(raw_text or "").splitlines():
        s = raw.strip()
        if not s:
            continue
        if s.startswith("# "):
            title_line = s
            continue
        if s.startswith("- 职责："):
            duty_line = s
            continue
        bullets.append(s if s.startswith("- ") else f"- {s}")
    return [title_line, duty_line], bullets


def _dedup_bullets_keep_latest(bullets: list[str]) -> list[str]:
    latest_idx: dict[str, int] = {}
    for idx, line in enumerate(bullets):
        latest_idx[_normalize_bullet_dedup_key(line)] = idx
    return [line for idx, line in enumerate(bullets) if latest_idx[_normalize_bullet_dedup_key(line)] == idx]


def _append_facet_archive_jsonl(
    vault_dir: Path,
    personal_id: str,
    facet_name: str,
    archived_bullets: list[str],
    now_ms: int,
    source_work_id: str,
) -> list[dict[str, Any]]:
    if not archived_bullets:
        return []
    archive_path = vault_dir / "facets_archive.jsonl"
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    records: list[dict[str, Any]] = []
    with archive_path.open("a", encoding="utf-8") as fh:
        for bullet in archived_bullets:
            bsha = hashlib.sha256(bullet.encode("utf-8")).hexdigest()
            rec = {
                "schema": FACET_ARCHIVE_SCHEMA,
                "archive_id": f"LTM_ARC_{bsha[:10]}",
                "personal_id": str(personal_id),
                "facet": str(facet_name),
                "bullet_text": bullet,
                "archived_at_ms": int(now_ms),
                "source_work_id": str(source_work_id or ""),
                "bullet_sha256": bsha,
            }
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
            records.append(rec)
        fh.flush()
        os.fsync(fh.fileno())
    return records


def _compact_and_archive_facet_lines(
    vault_dir: Path,
    personal_id: str,
    facet_name: str,
    raw_text: str,
    max_bytes: int,
    now_ms: int,
    *,
    source_work_id: str = "",
) -> tuple[str, list[dict[str, Any]]]:
    header, raw_bullets = _split_facet_header_and_bullets(facet_name, raw_text)
    bullets = _dedup_bullets_keep_latest(raw_bullets)
    target_bytes = max(256, int(max_bytes * FACET_TARGET_WATERMARK_RATIO))
    rendered = "\n".join(header + bullets) + "\n"
    popped: list[str] = []
    if len(rendered.encode("utf-8")) > max_bytes:
        while len(bullets) > 1 and len(rendered.encode("utf-8")) > target_bytes:
            popped.append(bullets.pop(0))
            rendered = "\n".join(header + bullets) + "\n"
    archived = _append_facet_archive_jsonl(vault_dir, personal_id, facet_name, popped, now_ms, source_work_id)
    return rendered, archived


def _compute_live_facet_fingerprints(base: Path) -> dict[str, tuple[int, str]]:
    out: dict[str, tuple[int, str]] = {}
    for fname in FACET_NAMES:
        fp = base / "facets" / f"{fname}.md"
        raw = fp.read_bytes() if fp.is_file() else b""
        out[fname] = (len(raw), hashlib.sha256(raw).hexdigest())
    return out


def _index_is_fresh_for_query(
    idx: dict[str, Any],
    live_fp: dict[str, tuple[int, str]],
    expected_dim: int | None,
) -> bool:
    fmap = idx.get("facets") if isinstance(idx, dict) else None
    if not isinstance(fmap, dict):
        return False
    for fname, (bsize, sha) in live_fp.items():
        ent = fmap.get(fname)
        if not isinstance(ent, dict) or ent.get("sha256") != sha:
            return False
        if ent.get("byte_size") is not None and int(ent["byte_size"]) != bsize:
            return False
        vec = ent.get("vector")
        if not isinstance(vec, list) or not vec:
            return False
        if expected_dim is not None and len(vec) != expected_dim:
            return False
    return True


def _validate_single_patch_line_budget(content: str, facet: str, max_bytes: int) -> None:
    for ln in str(content or "").splitlines():
        if len(ln.encode("utf-8")) > max_bytes:
            raise ValueError(f"PERSON_VAULT_SINGLE_LINE_EXCEEDS_BUDGET:{facet}")


class PersonVaultLTM:
    """Multi-facet progressive long-term memory anchored at `PersonVault/<internal_member_id>/long_term_memory/`."""

    def __init__(
        self,
        workspace_root: str | Path,
        *,
        embed_fn: Callable[[str], list[float]] | None = None,
    ) -> None:
        self.workspace_root = Path(workspace_root)
        self._embed_fn = embed_fn or embed_text_local_1234
        self.embed_call_count = 0
        self.lock_acquire_count = 0
        self.index_write_count = 0

    def ltm_dir(self, internal_member_id: str) -> Path:
        clean = str(internal_member_id or "").strip()
        if not clean or "/" in clean or ".." in clean:
            raise ValueError(f"INVALID_INTERNAL_MEMBER_ID:{internal_member_id}")
        return self.workspace_root / "PersonVault" / clean / "long_term_memory"

    @contextmanager
    def _dual_write_lock(self, internal_member_id: str) -> Iterator[Path]:
        base = self.ltm_dir(internal_member_id)
        base.mkdir(parents=True, exist_ok=True)
        lock_file = base / "writer.lock"
        plock = _proc_lock_for(str(base.resolve()))
        with plock, lock_file.open("a+", encoding="utf-8") as fh:
            acquire_file_lock(fh.fileno())
            self.lock_acquire_count += 1
            try:
                yield base
            finally:
                release_file_lock(fh.fileno())

    def _is_vault_initialized_unlocked(self, base: Path) -> bool:
        if not (base / "personal.md").is_file():
            return False
        return all((base / "facets" / f"{fname}.md").is_file() for fname in FACET_NAMES)

    def ensure_initialized(self, internal_member_id: str) -> Path:
        with self._dual_write_lock(internal_member_id) as base:
            facets_dir = base / "facets"
            facets_dir.mkdir(parents=True, exist_ok=True)
            for fname in FACET_NAMES:
                fp = facets_dir / f"{fname}.md"
                if not fp.is_file():
                    _atomic_write_file(fp, f"# {fname}\n- 职责：{FACET_DESCRIPTIONS[fname]}\n")
            if not (base / "personal.md").is_file():
                self._rebuild_personal_index_locked(base, internal_member_id, version=1)
        return self.ltm_dir(internal_member_id)

    def write_facet(
        self,
        *,
        caller_internal_member_id: str,
        target_internal_member_id: str,
        facet: str,
        content: str,
        append: bool = False,
        tainted: bool = False,
        now_ms: int | None = None,
        max_bytes: int = FACET_MAX_BYTES,
        source_work_id: str = "",
    ) -> dict[str, Any]:
        """Dual-locked atomic facet write with header-preserving dedup & FIFO line-level archiving."""
        if tainted:
            raise PermissionError("WEB_TAINTED_LTM_WRITE_FORBIDDEN")
        if str(caller_internal_member_id) != str(target_internal_member_id):
            raise PermissionError("CROSS_MEMBER_LTM_WRITE_DENIED")
        if facet not in FACET_NAMES:
            raise ValueError(f"UNKNOWN_LTM_FACET:{facet}")
        _validate_single_patch_line_budget(content, facet, max_bytes)
        ts = int(now_ms) if now_ms is not None else int(time.time() * 1000)
        base_unlocked = self.ltm_dir(target_internal_member_id)
        if not self._is_vault_initialized_unlocked(base_unlocked):
            self.ensure_initialized(target_internal_member_id)
        with self._dual_write_lock(target_internal_member_id) as base:
            fp = base / "facets" / f"{facet}.md"
            existing = fp.read_text(encoding="utf-8").strip() if fp.is_file() else ""
            merged = f"{existing}\n{content.strip()}".strip() if (append and existing) else str(content).strip()
            compacted, archived_recs = _compact_and_archive_facet_lines(
                base, target_internal_member_id, facet, merged, max_bytes=max_bytes, now_ms=ts, source_work_id=source_work_id,
            )
            _atomic_write_file(fp, compacted)
            idx = self._refresh_facet_index_locked(base, only_facets=(facet,))
            ver = int(idx.get("version", 0)) + 1
            idx["version"] = ver
            idx["updated_at_ms"] = ts
            _atomic_write_file(base / "facet_index.json", json.dumps(idx, ensure_ascii=False, indent=2) + "\n")
            self.index_write_count += 1
            self._rebuild_personal_index_locked(base, target_internal_member_id, version=ver, now_ms=ts)
        return {
            "internal_member_id": target_internal_member_id,
            "facet": facet,
            "char_length": len(compacted.rstrip("\n")),
            "byte_length": len(compacted.encode("utf-8")),
            "archived_count": len(archived_recs),
            "archived_ids": [r["archive_id"] for r in archived_recs],
            "sha256": hashlib.sha256(compacted.encode("utf-8")).hexdigest(),
            "version": ver,
        }

    def apply_curated_patch(
        self,
        *,
        caller_internal_member_id: str,
        target_internal_member_id: str,
        facet: str,
        patch_line: str,
        max_bytes: int = FACET_MAX_BYTES,
        tainted: bool = False,
        now_ms: int | None = None,
        source_work_id: str = "",
    ) -> dict[str, Any]:
        """Lossless curated patch append with FIFO archival to `facets_archive.jsonl` (0 budget crashes)."""
        return self.write_facet(
            caller_internal_member_id=caller_internal_member_id,
            target_internal_member_id=target_internal_member_id,
            facet=facet,
            content=str(patch_line or "").strip(),
            append=True,
            tainted=tainted,
            now_ms=now_ms,
            max_bytes=max_bytes,
            source_work_id=source_work_id,
        )

    def _load_index_locked(self, base: Path) -> dict[str, Any]:
        idx_path = base / "facet_index.json"
        if not idx_path.is_file():
            return {"version": 1, "facets": {}}
        try:
            data = json.loads(idx_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {"version": 1, "facets": {}}
        except Exception:
            return {"version": 1, "facets": {}}

    def _refresh_facet_index_locked(
        self,
        base: Path,
        *,
        only_facets: tuple[str, ...] = FACET_NAMES,
        expected_dim: int | None = None,
    ) -> dict[str, Any]:
        idx = self._load_index_locked(base)
        fmap = idx.setdefault("facets", {})
        for fname in only_facets:
            fp = base / "facets" / f"{fname}.md"
            raw_bytes = fp.read_bytes() if fp.is_file() else b""
            text = raw_bytes.decode("utf-8", errors="replace")
            sha = hashlib.sha256(raw_bytes).hexdigest()
            prev = fmap.get(fname)
            prev_vec = prev.get("vector") if isinstance(prev, dict) else None
            dim_ok = (expected_dim is None) or (isinstance(prev_vec, list) and len(prev_vec) == expected_dim)
            if isinstance(prev, dict) and prev.get("sha256") == sha and prev_vec and dim_ok:
                prev["byte_size"] = len(raw_bytes)
                continue
            vec = self._embed_fn(f"{fname} {FACET_DESCRIPTIONS[fname]}\n{text}")
            self.embed_call_count += 1
            fmap[fname] = {"sha256": sha, "byte_size": len(raw_bytes), "dim": len(vec), "vector": vec}
        return idx

    def _rebuild_personal_index_locked(
        self,
        base: Path,
        internal_member_id: str,
        *,
        version: int,
        now_ms: int | None = None,
    ) -> None:
        ts_iso = datetime.fromtimestamp((now_ms or int(time.time() * 1000)) / 1000.0, tz=timezone.utc).strftime("%Y-%m-%dT%H:%MZ")
        lines = [f"# 长期记忆总纲（{internal_member_id}｜v{version}｜{ts_iso}）"]
        for fname in FACET_NAMES:
            fp = base / "facets" / f"{fname}.md"
            raw = fp.read_text(encoding="utf-8").strip() if fp.is_file() else ""
            one_line = " ".join(ln.strip("- #") for ln in raw.splitlines()[1:3] if ln.strip())[:48] or FACET_DESCRIPTIONS[fname][:36]
            lines.append(f"- {fname}: {one_line}")
        text = "\n".join(lines) + "\n"
        while _estimate_tokens(text) > PERSONAL_INDEX_MAX_TOKENS and len(text) > 120:
            text = text[: int(len(text) * 0.9)].rstrip() + "\n"
        _atomic_write_file(base / "personal.md", text)

    def _load_or_refresh_index_for_read(self, internal_member_id: str, expected_dim: int | None) -> dict[str, Any]:
        base = self.ltm_dir(internal_member_id)
        if not self._is_vault_initialized_unlocked(base):
            self.ensure_initialized(internal_member_id)
        idx_path = base / "facet_index.json"
        if idx_path.is_file():
            live_fp = _compute_live_facet_fingerprints(base)
            idx = self._load_index_locked(base)
            if _index_is_fresh_for_query(idx, live_fp, expected_dim):
                return idx
        with self._dual_write_lock(internal_member_id) as locked_base:
            idx = self._refresh_facet_index_locked(locked_base, expected_dim=expected_dim)
            _atomic_write_file(locked_base / "facet_index.json", json.dumps(idx, ensure_ascii=False, indent=2) + "\n")
            self.index_write_count += 1
            return idx

    def reveal_facets_for_turn(
        self,
        *,
        internal_member_id: str,
        user_prompt: str,
        registry: Any,
        top_k: int = 2,
        min_similarity: float = 0.05,
    ) -> dict[str, Any]:
        """Progressively reveal Top 1-2 unrevealed facets via cosine similarity (0 LOCK_EX / 0 write in steady state)."""
        q_vec = self._embed_fn(user_prompt)
        self.embed_call_count += 1
        idx = self._load_or_refresh_index_for_read(internal_member_id, len(q_vec) if q_vec else None)

        revealed_set: set[str] = getattr(registry, "_revealed_ltm_facets", set())
        if not hasattr(registry, "_revealed_ltm_facets"):
            registry._revealed_ltm_facets = revealed_set
        scores = self._score_facets(idx.get("facets") or {}, q_vec)
        candidates = [(fname, sc) for fname, sc in scores if fname not in revealed_set and sc >= min_similarity]
        chosen = candidates[: max(1, min(2, int(top_k)))]

        base = self.ltm_dir(internal_member_id)
        blocks: list[str] = []
        newly_revealed: list[dict[str, Any]] = []
        for fname, sc in chosen:
            body = (base / "facets" / f"{fname}.md").read_text(encoding="utf-8").strip()
            trimmed = self._trim_reveal_tokens(body)
            revealed_set.add(fname)
            handle = registry.register_ltm_facet(fname, internal_member_id=internal_member_id, score=round(sc, 4)) if hasattr(registry, "register_ltm_facet") else f"LTM{len(revealed_set)}"
            newly_revealed.append({"handle": handle, "facet": fname, "score": round(sc, 4)})
            blocks.append(f"[{handle}｜长期记忆切面:{fname}｜sim={sc:.3f}]\n{trimmed}")

        unrevealed = [f"{fn}({FACET_DESCRIPTIONS[fn][:18]})" for fn in FACET_NAMES if fn not in revealed_set]
        if unrevealed and blocks:
            blocks.append("[未展开长期记忆切面目录] " + "；".join(unrevealed))
        return {
            "tail_delta_block": "\n\n".join(blocks),
            "newly_revealed": newly_revealed,
            "all_revealed_facets": sorted(revealed_set),
            "all_scores": {fn: round(sc, 4) for fn, sc in scores},
        }

    def _score_facets(self, fmap: dict[str, Any], q_vec: list[float]) -> list[tuple[str, float]]:
        scored = [
            (fname, _cosine_similarity(q_vec, (fmap.get(fname) or {}).get("vector") or []))
            for fname in FACET_NAMES
        ]
        scored.sort(key=lambda item: item[1], reverse=True)
        return scored

    def _trim_reveal_tokens(self, body: str) -> str:
        out = body
        while _estimate_tokens(out) > FACET_REVEAL_MAX_TOKENS and len(out) > 120:
            out = out[: int(len(out) * 0.85)].rstrip() + "…"
        return out

    def load_archive_entries(self, internal_member_id: str, *, facet: str | None = None, query: str = "", limit: int = 16) -> list[dict[str, Any]]:
        """Lock-free read of rolled-off `facets_archive.jsonl` bullets for LTM6..LTMn expansion."""
        archive_path = self.ltm_dir(internal_member_id) / "facets_archive.jsonl"
        if not archive_path.is_file():
            return []
        q_terms = [t.casefold() for t in str(query or "").split() if t.strip() and t.strip() != "*"]
        hits: list[dict[str, Any]] = []
        for raw in archive_path.read_text(encoding="utf-8", errors="replace").splitlines():
            rec = self._parse_archive_line(raw, facet=facet, q_terms=q_terms)
            if rec is not None:
                hits.append(rec)
        return list(reversed(hits))[: max(1, int(limit))]

    def _parse_archive_line(self, raw: str, *, facet: str | None, q_terms: list[str]) -> dict[str, Any] | None:
        s = raw.strip()
        if not s:
            return None
        try:
            rec = json.loads(s)
        except Exception:
            return None
        if not isinstance(rec, dict) or (facet and rec.get("facet") != facet):
            return None
        txt_cf = str(rec.get("bullet_text") or "").casefold()
        if q_terms and not any(t in txt_cf for t in q_terms):
            return None
        return rec

    def expand_ltm_entries_scoped(
        self,
        *,
        caller_internal_member_id: str,
        target_internal_member_id: str,
        chat_type: str,
        tainted: bool,
        entries: list[dict[str, Any]],
        max_bytes: int = 24_576,
    ) -> dict[str, Any]:
        """Expand active LTM1..5 facets & LTM6..n archives strictly under P2P + same-member + untainted M03 fence."""
        if str(chat_type or "").strip().lower() != "p2p" or tainted or str(caller_internal_member_id) != str(target_internal_member_id):
            return {"status": "DENIED", "items": [], "deferred_handles": [], "total_bytes": 0, "reason": "M03_P2P_LTM_FENCE"}
        base = self.ltm_dir(target_internal_member_id)
        archive_by_id = {str(r.get("archive_id") or ""): r for r in self.load_archive_entries(target_internal_member_id, limit=512)}
        items: list[dict[str, Any]] = []
        deferred: list[str] = []
        used_bytes = 0
        for ent in entries:
            item = self._materialize_one_ltm_entry(base, archive_by_id, ent)
            if item is None:
                continue
            b_len = len(str(item.get("body") or "").encode("utf-8"))
            if used_bytes + b_len > max_bytes and items:
                deferred.append(str(ent.get("handle") or ""))
                continue
            items.append(item)
            used_bytes += b_len
        return {"status": "FOUND" if items else "NOT_FOUND", "items": items, "deferred_handles": [h for h in deferred if h], "total_bytes": used_bytes}

    def _materialize_one_ltm_entry(self, base: Path, archive_by_id: dict[str, dict[str, Any]], ent: dict[str, Any]) -> dict[str, Any] | None:
        kind = str(ent.get("kind") or "")
        handle = str(ent.get("handle") or "")
        if kind == "LONG_TERM_MEMORY_FACET":
            facet = str(ent.get("facet") or "")
            fp = base / "facets" / f"{facet}.md"
            if facet not in FACET_NAMES or not fp.is_file():
                return None
            return {"handle": handle, "kind": kind, "facet": facet, "body": fp.read_text(encoding="utf-8").strip()}
        if kind == "LONG_TERM_MEMORY_ARCHIVE":
            rec = archive_by_id.get(str(ent.get("archive_id") or ""))
            if not isinstance(rec, dict):
                return None
            return {"handle": handle, "kind": kind, "facet": rec.get("facet", ""), "archive_id": rec.get("archive_id", ""), "body": str(rec.get("bullet_text") or "")}
        return None

    def consolidate_biweekly_ltm(
        self,
        *,
        internal_member_id: str,
        observation_memory: Any,
        l3_records: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
        checkin_summaries: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
        llm_distill_fn: Callable[[str], dict[str, list[dict[str, Any]]]] | None = None,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Biweekly cognitive consolidation obeying `system_ltm_cognitive_consolidation/SKILL.md`."""
        ts = int(now_ms) if now_ms is not None else int(time.time() * 1000)
        spec_path = Path(__file__).resolve().parents[1] / "l4" / "builtin_specs" / "system_ltm_cognitive_consolidation" / "SKILL.md"
        spec_text = spec_path.read_text(encoding="utf-8") if spec_path.is_file() else ""
        dyn = observation_memory.read_member_dynamic_14d(
            caller_internal_member_id=internal_member_id,
            target_internal_member_id=internal_member_id,
        )
        candidates = (
            llm_distill_fn(self._build_consolidation_prompt(spec_text, dyn["trajectories"], l3_records, checkin_summaries))
            if callable(llm_distill_fn)
            else self._deterministic_evidence_extract(dyn["trajectories"], l3_records, checkin_summaries)
        )
        updated_facets: dict[str, dict[str, Any]] = {}
        rejected_low_obs = 0
        for facet, items in (candidates or {}).items():
            if facet not in FACET_NAMES:
                continue
            qualified, dropped = self._apply_cognitive_gates(items)
            rejected_low_obs += dropped
            if qualified:
                updated_facets[facet] = self._revise_and_save_facet(internal_member_id, facet, qualified, ts)

        archive_receipt = observation_memory.archive_consumed_entries(internal_member_id, consolidated_at_ms=ts)
        return {
            "internal_member_id": internal_member_id,
            "spec_loaded": bool(spec_text),
            "updated_facets": updated_facets,
            "rejected_low_observation_count": rejected_low_obs,
            "archive_receipt": archive_receipt,
        }

    def _build_consolidation_prompt(
        self,
        spec_text: str,
        trajectories: list[dict[str, Any]],
        l3_records: Any,
        checkin_summaries: Any,
    ) -> str:
        return (
            f"{spec_text[:900]}\n\n"
            f"动态轨迹({len(trajectories)}): {json.dumps(trajectories[-12:], ensure_ascii=False)[:1200]}\n"
            f"L3任务({len(l3_records)}): {json.dumps(list(l3_records)[-8:], ensure_ascii=False)[:800]}\n"
            f"打卡曲线({len(checkin_summaries)}): {json.dumps(list(checkin_summaries)[-14:], ensure_ascii=False)[:800]}"
        )

    def _deterministic_evidence_extract(
        self,
        trajectories: list[dict[str, Any]],
        l3_records: Any,
        checkin_summaries: Any,
    ) -> dict[str, list[dict[str, Any]]]:
        out: dict[str, list[dict[str, Any]]] = {f: [] for f in FACET_NAMES}
        if len(checkin_summaries) >= MIN_CONSOLIDATION_OBSERVATIONS:
            ratios = [float(x.get("accuracy_ratio", 0.0)) for x in checkin_summaries if isinstance(x, dict)]
            if ratios:
                out["methods_and_skills"].append({
                    "belief": f"持续打卡方法稳定性：近期平均正确率 {sum(ratios)/len(ratios)*100:.0f}%（最新 {ratios[-1]*100:.0f}%）",
                    "evidence": f"连续 {len(ratios)} 天打卡曲线 {ratios[0]*100:.0f}%->{ratios[-1]*100:.0f}%",
                    "observation_count": len(ratios),
                })
        if len(l3_records) >= MIN_CONSOLIDATION_OBSERVATIONS:
            done = sum(1 for r in l3_records if isinstance(r, dict) and r.get("status") in ("COMPLETED", "CYCLE_PASSED", "DONE"))
            out["projects_and_tasks"].append({
                "belief": f"L3 周任务履约画像：本周期完成 {done}/{len(l3_records)} 项任务",
                "evidence": f"L3 状态账本 {len(l3_records)} 条记录实证",
                "observation_count": len(l3_records),
            })
        if len(trajectories) >= MIN_CONSOLIDATION_OBSERVATIONS:
            out["growth_relations"].append({
                "belief": f"阶段成长轨迹沉淀：{trajectories[-1].get('summary', '')[:120]}",
                "evidence": f"14 天动态轨迹 {len(trajectories)} 条跨日聚合",
                "observation_count": len(trajectories),
            })
        return out

    def _apply_cognitive_gates(self, items: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
        qualified: list[dict[str, Any]] = []
        dropped = 0
        for item in items:
            obs_cnt = int(item.get("observation_count") or 0)
            ev = str(item.get("evidence") or "").strip()
            belief = str(item.get("belief") or "").strip()
            if obs_cnt < MIN_CONSOLIDATION_OBSERVATIONS or not ev or not belief:
                dropped += 1
                continue
            qualified.append({"belief": belief, "evidence": ev, "supersedes": str(item.get("supersedes") or "").strip()})
        return qualified, dropped

    def _revise_and_save_facet(
        self,
        internal_member_id: str,
        facet: str,
        qualified: list[dict[str, Any]],
        now_ms: int,
    ) -> dict[str, Any]:
        self.ensure_initialized(internal_member_id)
        fp = self.ltm_dir(internal_member_id) / "facets" / f"{facet}.md"
        old_lines = [ln for ln in fp.read_text(encoding="utf-8").splitlines() if ln.strip()]
        history_notes: list[str] = []
        kept_lines = [old_lines[0] if old_lines else f"# {facet}"]
        supersede_keys = [q["supersedes"] for q in qualified if q["supersedes"]]
        for ln in old_lines[1:]:
            if any(sk in ln for sk in supersede_keys):
                history_notes.append(f"- 已演进历史注记：{ln.lstrip('- ')[:90]}")
            elif not ln.startswith("- 已演进历史注记："):
                kept_lines.append(ln)
        for q in qualified:
            kept_lines.append(f"- {q['belief']} [证据: {q['evidence']}]")
        final_body = _enforce_facet_limit("\n".join(kept_lines + history_notes[-2:]))
        return self.write_facet(
            caller_internal_member_id=internal_member_id,
            target_internal_member_id=internal_member_id,
            facet=facet,
            content=final_body,
            append=False,
            now_ms=now_ms,
        )
