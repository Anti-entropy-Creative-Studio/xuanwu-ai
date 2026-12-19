"""M03-isolated L3 formal submitted deliverable discovery & byte bridge (v1.0.37.0-turtle).

Allows a studio leader (or the submitting assignee) in P2P to discover, mount, and redeliver
formal L3 task/course deliverables submitted via P2P homework turns, while strictly excluding
``ROUTE_P_MEMBER_PRIVATE`` personal reminders and unrelated private P2P messages.
All functions maintain ``elif == 0`` and ``max_fn_if <= 6``.
"""
from __future__ import annotations

import hashlib
import os
import pathlib
import stat
from typing import Any

from xcsoa_runtime.l3.kernel import get_active_l3_kernel

ROUTE_P_MEMBER_PRIVATE = "ROUTE_P_MEMBER_PRIVATE"


def _read_verified_regular_bytes(path_str: str, *, max_bytes: int, expected_sha: str = "") -> bytes | None:
    p = pathlib.Path(str(path_str or "").strip())
    if not str(path_str or "").strip() or not p.is_file():
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(p, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or not 0 < st.st_size <= max_bytes:
            return None
        with os.fdopen(fd, "rb", closefd=False) as fp:
            raw = fp.read(max_bytes + 1)
    finally:
        os.close(fd)
    if not raw or len(raw) > max_bytes:
        return None
    if expected_sha and hashlib.sha256(raw).hexdigest() != expected_sha:
        return None
    return raw


def _is_requester_authorized_for_obligation(requester_open_id: str, ob: dict[str, Any]) -> bool:
    if not requester_open_id or ob.get("calendar_route") == ROUTE_P_MEMBER_PRIVATE:
        return False
    return requester_open_id in (str(ob.get("leader_open_id") or ""), str(ob.get("assignee_open_id") or ""))


def _evidence_match_tier(
    ev: dict[str, Any],
    ob: dict[str, Any],
    *,
    norm_exts: set[str],
    lowered_terms: list[str],
    author_cf: str,
    author_ids: frozenset[str] = frozenset(),
) -> str | None:
    """Two-stage structural-first recall classifier synced with v1.0.38.0 (`elif == 0`, `ROUTE_P` excluded upstream)."""
    from xcsoa_runtime.workspace.attachment_recall_state_machine import RECALL_STAGE_TRANSITIONS

    fname = str((ev.get("file_name") or ev.get("filename")) or "").strip()
    fext = pathlib.Path(fname).suffix.lower().lstrip(".") if fname else ""
    if norm_exts and fext not in norm_exts:
        return None
    assignee_nm = str(ob.get("assignee_name") or "").strip()
    assignee_oid = str(ob.get("assignee_open_id") or "").strip()
    author_match = (
        (not author_cf and not author_ids)
        or (bool(author_ids) and assignee_oid in author_ids)
        or (bool(author_cf) and author_cf in f"{assignee_nm} {assignee_oid}".casefold())
    )
    if not author_match:
        return None
    hay = f"{fname} {fext} {assignee_nm} {ob.get('playbook_title') or ''} {ob.get('task_title') or ''} {ev.get('ocr_text') or ''}".casefold()
    terms_hit = (not lowered_terms) or any(t in hay for t in lowered_terms)
    has_struct_anchor = bool(norm_exts or author_cf or author_ids)
    admitted, stage_label = RECALL_STAGE_TRANSITIONS[(has_struct_anchor, bool(lowered_terms), terms_hit)]
    return stage_label if admitted else None


def _evidence_matches_filters(
    ev: dict[str, Any],
    ob: dict[str, Any],
    *,
    norm_exts: set[str],
    lowered_terms: list[str],
    author_cf: str,
    author_ids: frozenset[str] = frozenset(),
) -> bool:
    return _evidence_match_tier(
        ev, ob, norm_exts=norm_exts, lowered_terms=lowered_terms, author_cf=author_cf, author_ids=author_ids
    ) is not None


def discover_authorized_l3_deliverables(
    requester_ctx: Any,
    *,
    shard_terms: tuple[str, ...] | list[str] = (),
    req_exts: tuple[str, ...] | list[str] = (),
    author_filter: str | None = None,
    author_ids: frozenset[str] | set[str] | tuple[str, ...] = (),
    limit: int = 8,
) -> list[dict[str, Any]]:
    """Return metadata-only ATTACHMENT_OCCURRENCE candidates for authorized L3 submitted deliverables (2-stage recall)."""
    from xcsoa_runtime.workspace.attachment_recall_state_machine import select_ranked_attachment_entries

    kernel = get_active_l3_kernel()
    req_oid = str(getattr(requester_ctx, "principal_id", "") or "").strip()
    if kernel is None or getattr(requester_ctx, "chat_type", None) != "p2p" or not req_oid:
        return []
    norm_exts = {str(e).strip().lstrip(".").casefold() for e in (req_exts or ()) if str(e).strip()}
    author_cf = str(author_filter or "").strip().casefold()
    norm_aids = frozenset(str(x).strip() for x in (author_ids or ()) if str(x).strip())
    lowered_terms = [
        t.casefold()
        for t in (shard_terms or ())
        if isinstance(t, str) and t.strip() and t.strip() != "*" and t.casefold() != author_cf
    ]
    staged: list[tuple[tuple[int, int, int], dict[str, Any], Any]] = []
    snap = kernel.store.snapshot()
    for ob in snap.get("obligations", {}).values():
        if not _is_requester_authorized_for_obligation(req_oid, ob):
            continue
        for idx, ev in enumerate(reversed(kernel.store.evidence(ob["obligation_id"]))):
            tier = _evidence_match_tier(
                ev, ob, norm_exts=norm_exts, lowered_terms=lowered_terms, author_cf=author_cf, author_ids=norm_aids
            )
            if tier is None:
                continue
            mid = str(ev.get("message_id") or f"om_l3ev_{ob['obligation_id']}_{idx}")
            fname = str((ev.get("file_name") or ev.get("filename")) or f"deliverable_{idx}.bin")
            ev_ts = int(ev.get("recorded_at_ms") or ob.get("committed_at_ms") or 0)
            rank_tier = 0 if tier == "EXACT_STRUCTURAL_AND_TERM" else 1
            cand = {
                "candidate_kind": "ATTACHMENT_OCCURRENCE",
                "occurrence_ref": f"attachment:{mid}:0",
                "resource_ordinal": 0,
                "filename": fname,
                "file_ext": pathlib.Path(fname).suffix.lower().lstrip("."),
                "resource_type": "file",
                "message_ref": mid,
                "version": 1,
                "sha256": str(ev.get("sha256") or "") or None,
                "author": str(ob.get("assignee_open_id") or ""),
                "author_name": str(ob.get("assignee_name") or ""),
                "event_time_ms": ev_ts,
                "is_l3_deliverable": True,
                "l3_obligation_id": ob["obligation_id"],
                "body_injected": False,
                "recall_stage": tier,
            }
            staged.append(((rank_tier, -ev_ts, len(staged)), cand, None))
    selected = select_ranked_attachment_entries(staged, max(1, int(limit or 8)))
    return [entry[1] for entry in selected]


def resolve_authorized_l3_deliverable_bytes(
    requester_ctx: Any,
    message_id: str,
    ordinal: int = 0,
    *,
    max_bytes: int = 30_000_000,
) -> dict[str, Any] | None:
    """Read raw bytes of an authorized L3 submitted deliverable for mount-native-document or REDELIVER_FILE."""
    kernel = get_active_l3_kernel()
    req_oid = str(getattr(requester_ctx, "principal_id", "") or "").strip()
    target_mid = str(message_id or "").strip()
    if kernel is None or getattr(requester_ctx, "chat_type", None) != "p2p" or not req_oid or not target_mid or int(ordinal or 0) != 0:
        return None
    snap = kernel.store.snapshot()
    for ob in snap.get("obligations", {}).values():
        if not _is_requester_authorized_for_obligation(req_oid, ob):
            continue
        for idx, ev in enumerate(reversed(kernel.store.evidence(ob["obligation_id"]))):
            mid = str(ev.get("message_id") or f"om_l3ev_{ob['obligation_id']}_{idx}")
            if mid != target_mid:
                continue
            exp_sha = str(ev.get("sha256") or "").strip()
            raw = _read_verified_regular_bytes(str((ev.get("path") or ev.get("staged_path")) or ""), max_bytes=max_bytes, expected_sha=exp_sha)
            if raw is None:
                continue
            actual_sha = hashlib.sha256(raw).hexdigest()
            return {
                "chat_id": str(getattr(requester_ctx, "conversation_ref", "") or ""),
                "is_private_scope": False,
                "is_l3_deliverable": True,
                "l3_obligation_id": ob["obligation_id"],
                "author": str(ob.get("assignee_open_id") or ""),
                "version": 1,
                "file_name": str((ev.get("file_name") or ev.get("filename")) or "deliverable.bin"),
                "resource_type": "file",
                "raw_bytes": raw,
                "sha256": actual_sha,
            }
    return None
