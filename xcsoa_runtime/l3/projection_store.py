"""L3 projection store: append-only JSONL event log + atomic snapshot (zero SQLite DDL).

Layout under ``<state_dir>``::

    l3_events.jsonl   append-only event stream guarded by ``fcntl.flock``
    l3_snapshot.json  ``tmp + os.replace`` atomic snapshot (fast reload)

The store is lazy: nothing is created on disk until the first event is appended, so an idle
production service performs zero writes. All state is a pure fold of the event stream.
"""
from __future__ import annotations

from contextlib import contextmanager
import copy
import json
import os
import pathlib
import threading
import uuid
from typing import Any, Iterator

from xcsoa_runtime.platform.file_lock_compat import acquire_file_lock, release_file_lock

STORE_SCHEMA = "XUANWU_L3_PROJECTION_STORE_V1"
EVENTS_FILE = "l3_events.jsonl"
SNAPSHOT_FILE = "l3_snapshot.json"

PENDING_EVIDENCE_STATES = frozenset({
    "DISPATCHED_AWAITING_ACK",
    "ACTIVE_IN_CYCLE",
    "IN_PROGRESS_WINDOW",
    "NUDGED_PENDING_EVIDENCE",
    "REVISION_REQUIRED",
})
LIVE_STATES = PENDING_EVIDENCE_STATES | frozenset({"AWAITING_LEADER_REVIEW", "CYCLE_PASSED"})
TERMINAL_STATES = frozenset({"COMPLETED", "CANCELLED"})


def _empty_state() -> dict[str, Any]:
    return {
        "schema": STORE_SCHEMA,
        "seq": 0,
        "drafts": {},
        "obligations": {},
        "episodes": {},
        "lineage_edges": [],
        "evidence_ocr_ledger": {},
        "casual_counters": {},
        "emitted_keys": {},
        "shared_meeting_events": {},
        "studio_shared_calendar": {},
        "group_board_cards": {},
    }


def _apply_draft(state: dict[str, Any], p: dict[str, Any]) -> None:
    state["drafts"][p["draft_id"]] = dict(p)


def _apply_draft_closed(state: dict[str, Any], p: dict[str, Any]) -> None:
    d = state["drafts"].get(p["draft_id"])
    if d is not None:
        d["status"] = p.get("status", "CLOSED")


def _apply_draft_card_delivered(state: dict[str, Any], p: dict[str, Any]) -> None:
    d = state["drafts"].get(p["draft_id"])
    if d is not None:
        d["card_delivered"] = True
        if p.get("message_id"):
            d["card_message_id"] = p["message_id"]


def _apply_obligation(state: dict[str, Any], p: dict[str, Any]) -> None:
    state["obligations"][p["obligation_id"]] = dict(p)


def _apply_obligation_update(state: dict[str, Any], p: dict[str, Any]) -> None:
    ob = state["obligations"].get(p["obligation_id"])
    if ob is not None:
        ob.update({k: v for k, v in p.items() if k != "obligation_id"})


def _apply_episode(state: dict[str, Any], p: dict[str, Any]) -> None:
    state["episodes"].setdefault(p["obligation_id"], []).append(dict(p))
    for edge in p.get("edges") or ():
        state["lineage_edges"].append(dict(edge))


def _apply_evidence(state: dict[str, Any], p: dict[str, Any]) -> None:
    state["evidence_ocr_ledger"].setdefault(p["obligation_id"], []).append(dict(p))


def _apply_casual(state: dict[str, Any], p: dict[str, Any]) -> None:
    key = p["counter_key"]
    state["casual_counters"][key] = int(state["casual_counters"].get(key, 0)) + 1


def _apply_emitted(state: dict[str, Any], p: dict[str, Any]) -> None:
    state["emitted_keys"][p["idem_key"]] = dict(p)


def _apply_meeting_event_bound(state: dict[str, Any], p: dict[str, Any]) -> None:
    mkey = str(p.get("meeting_merge_key") or "").strip()
    if not mkey:
        return
    bucket = state.setdefault("shared_meeting_events", {})
    row = bucket.setdefault(mkey, {"meeting_merge_key": mkey, "attendees": []})
    if p.get("event_id"):
        row["event_id"] = p["event_id"]
    if p.get("summary"):
        row["summary"] = p["summary"]
    merged = list(dict.fromkeys([*(row.get("attendees") or ()), *(p.get("attendees") or ())]))
    row["attendees"] = merged


def _apply_shared_calendar_bound(state: dict[str, Any], p: dict[str, Any]) -> None:
    cur = state.setdefault("studio_shared_calendar", {})
    if p.get("calendar_id"):
        cur["calendar_id"] = str(p["calendar_id"])
    if "permissions_public" in p:
        cur["permissions_public"] = bool(p["permissions_public"])
    acls = list(dict.fromkeys([*(cur.get("acl_synced_open_ids") or ()), *(p.get("acl_synced_open_ids") or ())]))
    cur["acl_synced_open_ids"] = acls


def _apply_group_board_synced(state: dict[str, Any], p: dict[str, Any]) -> None:
    cid = str(p.get("chat_id") or "").strip()
    dkey = str(p.get("date_key") or "").strip()
    if not (cid and dkey):
        return
    bucket = state.setdefault("group_board_cards", {})
    row = bucket.setdefault(f"{cid}:{dkey}", {"chat_id": cid, "date_key": dkey})
    if p.get("message_id"):
        row["message_id"] = str(p["message_id"])
    if p.get("updated_at_ms") is not None:
        row["updated_at_ms"] = int(p["updated_at_ms"])


_APPLIERS = {
    "draft_created": _apply_draft,
    "draft_closed": _apply_draft_closed,
    "draft_card_delivered": _apply_draft_card_delivered,
    "obligation_committed": _apply_obligation,
    "obligation_updated": _apply_obligation_update,
    "episode_recorded": _apply_episode,
    "evidence_recorded": _apply_evidence,
    "casual_counted": _apply_casual,
    "emission_recorded": _apply_emitted,
    "meeting_event_bound": _apply_meeting_event_bound,
    "shared_calendar_bound": _apply_shared_calendar_bound,
    "group_board_synced": _apply_group_board_synced,
}


class L3ProjectionStore:
    """Thread-safe (RLock) and process-safe (flock) append-only projection store."""

    def __init__(self, state_dir: pathlib.Path | str) -> None:
        self.root = pathlib.Path(state_dir)
        self._lock = threading.RLock()
        self._state = _empty_state()
        self._loaded = False

    # ------------------------------------------------------------------ io
    @contextmanager
    def _flock(self) -> Iterator[None]:
        self.root.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(self.root / ".l3_store.lock"), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            acquire_file_lock(fd, blocking=True)
            yield
        finally:
            try:
                release_file_lock(fd)
            finally:
                os.close(fd)

    def _load_locked(self) -> None:
        state = _empty_state()
        snap = self.root / SNAPSHOT_FILE
        if snap.is_file():
            try:
                loaded = json.loads(snap.read_text(encoding="utf-8"))
                if isinstance(loaded, dict) and loaded.get("schema") == STORE_SCHEMA:
                    state = loaded
                    state.setdefault("shared_meeting_events", {})
                    state.setdefault("studio_shared_calendar", {})
                    state.setdefault("group_board_cards", {})
            except (OSError, ValueError):
                state = _empty_state()
        events = self.root / EVENTS_FILE
        if events.is_file():
            for line in events.read_text(encoding="utf-8").splitlines():
                self._replay_line(state, line)
        self._state = state
        self._loaded = True

    @staticmethod
    def _replay_line(state: dict[str, Any], line: str) -> None:
        try:
            row = json.loads(line)
        except ValueError:
            return
        if not isinstance(row, dict) or int(row.get("seq") or 0) <= int(state.get("seq") or 0):
            return
        fn = _APPLIERS.get(row.get("kind"))
        if fn is not None:
            fn(state, row.get("payload") or {})
        state["seq"] = int(row["seq"])

    def _ensure_loaded(self) -> None:
        if not self._loaded:
            self._load_locked()

    def _write_snapshot_locked(self) -> None:
        tmp = self.root / f".{SNAPSHOT_FILE}.{uuid.uuid4().hex}.tmp"
        raw = (json.dumps(self._state, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
        with tmp.open("wb") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.root / SNAPSHOT_FILE)

    def append(self, kind: str, payload: dict[str, Any], *, now_ms: int = 0) -> dict[str, Any]:
        if kind not in _APPLIERS:
            raise ValueError(f"L3_EVENT_KIND_UNKNOWN:{kind}")
        with self._lock, self._flock():
            self._load_locked()
            seq = int(self._state.get("seq") or 0) + 1
            row = {"seq": seq, "kind": kind, "at_ms": int(now_ms or 0), "payload": payload}
            with (self.root / EVENTS_FILE).open("a", encoding="utf-8") as f:
                f.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
                f.flush()
                os.fsync(f.fileno())
            _APPLIERS[kind](self._state, payload)
            self._state["seq"] = seq
            self._write_snapshot_locked()
            return row

    # -------------------------------------------------------------- queries
    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            self._ensure_loaded()
            return copy.deepcopy(self._state)

    def reload(self) -> None:
        with self._lock:
            self._loaded = False
            self._ensure_loaded()

    def draft(self, draft_id: str) -> dict[str, Any] | None:
        with self._lock:
            self._ensure_loaded()
            d = self._state["drafts"].get(str(draft_id or ""))
            return copy.deepcopy(d) if d else None

    def obligation(self, obligation_id: str) -> dict[str, Any] | None:
        with self._lock:
            self._ensure_loaded()
            ob = self._state["obligations"].get(str(obligation_id or ""))
            return copy.deepcopy(ob) if ob else None

    def obligations(self, *, states: frozenset[str] | None = None) -> list[dict[str, Any]]:
        with self._lock:
            self._ensure_loaded()
            rows = [ob for ob in self._state["obligations"].values() if states is None or ob.get("state") in states]
            return copy.deepcopy(sorted(rows, key=lambda o: (int(o.get("committed_at_ms") or 0), o["obligation_id"])))

    def pending_obligations_for(self, assignee_open_id: str) -> list[dict[str, Any]]:
        return [ob for ob in self.obligations(states=PENDING_EVIDENCE_STATES)
                if ob.get("assignee_open_id") == assignee_open_id
                and ob.get("calendar_route") != "ROUTE_P_MEMBER_PRIVATE"]

    def episodes(self, obligation_id: str) -> list[dict[str, Any]]:
        with self._lock:
            self._ensure_loaded()
            return copy.deepcopy(self._state["episodes"].get(obligation_id, []))

    def evidence(self, obligation_id: str) -> list[dict[str, Any]]:
        with self._lock:
            self._ensure_loaded()
            return copy.deepcopy(self._state["evidence_ocr_ledger"].get(obligation_id, []))

    def lineage_edges(self) -> list[dict[str, Any]]:
        with self._lock:
            self._ensure_loaded()
            return copy.deepcopy(self._state["lineage_edges"])

    def shared_meeting_event(self, meeting_merge_key: str) -> dict[str, Any] | None:
        with self._lock:
            self._ensure_loaded()
            row = (self._state.get("shared_meeting_events") or {}).get(str(meeting_merge_key or ""))
            return copy.deepcopy(row) if row else None

    def studio_shared_calendar(self) -> dict[str, Any]:
        with self._lock:
            self._ensure_loaded()
            return copy.deepcopy(self._state.get("studio_shared_calendar") or {})

    def group_board_card(self, chat_id: str, date_key: str) -> dict[str, Any] | None:
        with self._lock:
            self._ensure_loaded()
            row = (self._state.get("group_board_cards") or {}).get(f"{str(chat_id or '').strip()}:{str(date_key or '').strip()}")
            return copy.deepcopy(row) if row else None

    def was_emitted(self, idem_key: str) -> bool:
        with self._lock:
            self._ensure_loaded()
            return idem_key in self._state["emitted_keys"]

    def casual_count(self, counter_key: str) -> int:
        with self._lock:
            self._ensure_loaded()
            return int(self._state["casual_counters"].get(counter_key, 0))

    def lineage_node(self, work_id: str) -> dict[str, Any] | None:
        """Return the obligation + role for a WorkID that belongs to an L3 lineage DAG."""
        wid = str(work_id or "")
        if not wid:
            return None
        with self._lock:
            self._ensure_loaded()
            for ob in self._state["obligations"].values():
                if ob.get("origin_work_id") == wid:
                    return {"obligation_id": ob["obligation_id"], "role": "origin_contract", "obligation": copy.deepcopy(ob)}
            for ob_id, eps in self._state["episodes"].items():
                for ep in eps:
                    if ep.get("work_id") == wid:
                        ob = self._state["obligations"].get(ob_id) or {}
                        return {"obligation_id": ob_id, "role": "prev_wake_episode", "obligation": copy.deepcopy(ob),
                                "episode": copy.deepcopy(ep)}
        return None
