"""Wave 2 execution guards: sortJsonValue duplicate tool-call interceptor,
Outbox settled idempotent flusher (MAX_HOPS=8), and 3-step progressive memory disclosure.

Zero elif, <= 4 AST branches per function, zero SQL DDL, zero Emoji.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from types import MappingProxyType
from typing import Any, Literal, Mapping, Sequence

MAX_OUTBOX_HOPS = 8
DisclosureStage = Literal[
    "STEP_1_INDEX_BADGES",
    "STEP_2_ANCHORED_EXCERPTS",
    "STEP_3_VERIFIED_RAW_SPAN",
]


def sort_json_value(val: Any) -> Any:
    """Recursively normalize dicts (sorted keys) and containers for deterministic JSON hashing."""
    if isinstance(val, Mapping):
        return {str(k): sort_json_value(val[k]) for k in sorted(val.keys(), key=str)}
    if isinstance(val, (list, tuple)):
        return [sort_json_value(item) for item in val]
    return val


def canonical_tool_call_fingerprint(tool_name: str, args: Any, *, retry_epoch: int = 0) -> str:
    payload = {
        "tool": str(tool_name or "").strip(),
        "args": sort_json_value(args),
        "retry_epoch": int(retry_epoch),
    }
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True, slots=True)
class DuplicateCallDecision:
    allowed: bool
    fingerprint: str
    reason: str
    prior_call_index: int | None


class DuplicateToolCallInterceptor:
    """Deterministic within-turn duplicate tool call blocker keyed on sort_json_value."""

    def __init__(self) -> None:
        self._seen: dict[str, int] = {}
        self._seq = 0

    def evaluate(self, tool_name: str, args: Any, *, retry_epoch: int = 0) -> DuplicateCallDecision:
        fp = canonical_tool_call_fingerprint(tool_name, args, retry_epoch=retry_epoch)
        prior = self._seen.get(fp)
        if prior is not None:
            return DuplicateCallDecision(False, fp, "DUPLICATE_TOOL_CALL_INTERCEPTED", prior)
        idx = self._seq
        self._seen[fp] = idx
        self._seq += 1
        return DuplicateCallDecision(True, fp, "ALLOW_UNIQUE_CALL", None)

    def reset_turn(self) -> None:
        self._seen.clear()
        self._seq = 0


@dataclass(frozen=True, slots=True)
class OutboxFlushReceipt:
    work_id: str
    hop_seq: int
    effect_digest: str
    status: Literal["SETTLED_NOW", "ALREADY_SETTLED_NOOP", "MAX_HOPS_BREAKER_TRIPPED"]


class OutboxSettledIdempotentFlusher:
    """Bounded LRU + 0o600 WAL idempotent outbox flusher enforcing MAX_HOPS=8 loop ceiling."""

    def __init__(self, max_hops: int = MAX_OUTBOX_HOPS, *, wal_path=None, max_entries: int = 2048) -> None:
        from xcsoa_runtime.channels.feishu.callback_security_ledger import PersistentOutboxFenceLedger
        self._max_hops = max(1, int(max_hops))
        self._fence = PersistentOutboxFenceLedger(wal_path=wal_path, max_entries=max_entries)

    def flush_step(self, work_id: str, hop_seq: int, payload: Mapping[str, Any]) -> OutboxFlushReceipt:
        digest = canonical_tool_call_fingerprint("outbox.effect", payload)
        wid = str(work_id)
        flat_key = f"{wid}:{int(hop_seq)}:{digest}"
        if self._fence.has_terminal_key(flat_key):
            return OutboxFlushReceipt(wid, int(hop_seq), digest, "ALREADY_SETTLED_NOOP")
        used = self._fence.hop_count(wid)
        if hop_seq > self._max_hops or used >= self._max_hops:
            return OutboxFlushReceipt(wid, int(hop_seq), digest, "MAX_HOPS_BREAKER_TRIPPED")
        self._fence.record_terminal_key(flat_key, work_id=wid, count_hop=True)
        return OutboxFlushReceipt(wid, int(hop_seq), digest, "SETTLED_NOW")


DISCLOSURE_STAGE_LIMITS: Mapping[DisclosureStage, Mapping[str, Any]] = MappingProxyType({
    "STEP_1_INDEX_BADGES": MappingProxyType({"max_chars": 120, "expose_raw": False, "requires_witness": False}),
    "STEP_2_ANCHORED_EXCERPTS": MappingProxyType({"max_chars": 420, "expose_raw": False, "requires_witness": True}),
    "STEP_3_VERIFIED_RAW_SPAN": MappingProxyType({"max_chars": 4096, "expose_raw": True, "requires_witness": True}),
})


@dataclass(frozen=True, slots=True)
class MemoryDisclosureFrame:
    stage: DisclosureStage
    items: tuple[dict[str, Any], ...]
    model_exposed_witnesses: tuple[str, ...]
    raw_bytes_suppressed: bool


def _project_single_memory_item(
    item: Mapping[str, Any],
    stage: DisclosureStage,
    policy: Mapping[str, Any],
) -> dict[str, Any]:
    ref = str(item.get("handle_id") or item.get("ref") or "")
    limit = int(policy["max_chars"])
    expose_raw = bool(policy["expose_raw"])
    body_key = {True: "raw_span", False: "excerpt"}[expose_raw]
    body_val = str(item.get(body_key) or item.get("title") or "")[:limit]
    return {
        "handle_id": ref,
        "title": str(item.get("title") or "")[:96],
        "stage": stage,
        "payload": {True: body_val, False: ""}[stage != "STEP_1_INDEX_BADGES"],
        "witness_verified": bool(item.get("model_exposed_witness")),
    }


class ThreeStepProgressiveMemoryDiscloser:
    """3-step progressive memory disclosure preventing raw dumps at Step 1 and requiring ModelExposed witnesses."""

    def disclose(
        self,
        stage: DisclosureStage,
        candidates: Sequence[Mapping[str, Any]],
    ) -> MemoryDisclosureFrame:
        policy = DISCLOSURE_STAGE_LIMITS[stage]
        req_witness = bool(policy["requires_witness"])
        filtered = [
            c for c in candidates
            if (not req_witness) or bool(c.get("model_exposed_witness"))
        ]
        projected = tuple(_project_single_memory_item(c, stage, policy) for c in filtered)
        witnesses = tuple(str(c.get("model_exposed_witness")) for c in filtered if c.get("model_exposed_witness"))
        return MemoryDisclosureFrame(
            stage=stage,
            items=projected,
            model_exposed_witnesses=witnesses,
            raw_bytes_suppressed=not bool(policy["expose_raw"]),
        )
