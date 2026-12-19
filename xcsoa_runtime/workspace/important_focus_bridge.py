"""C04: Dual-path importance marking, F0 <=500 char gateway, and weekly zero-@ silent focus topic.

Zero SQLite DDL in `xcsoa_runtime/` (delegates storage to `xcsoa_ext_state_triggers.StateTriggersStore`).
Zero L1 raw mutation (immutable pointer-only marking).
All functions keep AST `If` <= 10.
"""
from __future__ import annotations

import os

import hashlib
import json
import re
from typing import Any, Callable

from xcsoa_ext_state_triggers.schema_and_store import StateTriggersStore


F0_SUMMARY_MAX_CHARS = 500
DEFAULT_STUDY_GROUP_CHAT_ID = os.environ.get("XUANWU_STUDY_GROUP_CHAT_ID", "")
BOSS_ROLE_SET = frozenset({"OWNER", "CREATIVE_SYSTEMS_DIRECTOR", "OWNER"})
_SILENT_FORBIDDEN_RE = re.compile(r"(<at\b|@所有人|@all\b)", re.IGNORECASE)


def assert_silent_focus_payload(payload: dict[str, Any]) -> None:
    """Hard invariant: weekly focus topic MUST have 0 `<at` tags, 0 `@所有人`, and 0 buzz/urgent flags."""
    if payload.get("urgent") or payload.get("buzz") or payload.get("mentions"):
        raise ValueError("WEEKLY_FOCUS_SILENT_VIOLATION:NON_SILENT_FLAG")
    text = str(payload.get("text") or "") + " " + str(payload.get("title") or "")
    if _SILENT_FORBIDDEN_RE.search(text):
        raise ValueError("WEEKLY_FOCUS_SILENT_VIOLATION:MENTION_TAG_FORBIDDEN")


def enforce_f0_summary_limit(raw_summary: str) -> str:
    """Ensure F0 summary is non-empty Markdown with strict `len <= 500` chars."""
    clean = str(raw_summary or "").strip()
    if not clean:
        raise ValueError("F0_SUMMARY_EMPTY")
    return clean if len(clean) <= F0_SUMMARY_MAX_CHARS else (clean[: F0_SUMMARY_MAX_CHARS - 1].rstrip() + "…")


def should_auto_mark_boss_message(
    *,
    sender_role: str,
    message_text: str,
    attachments: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    is_meeting_or_task_topic: bool = False,
) -> bool:
    """Structural M03 pre-L1 filter for Boss attachments or substantive method/task deployments."""
    if str(sender_role or "").strip().upper() not in BOSS_ROLE_SET:
        return False
    if attachments and (is_meeting_or_task_topic or len(attachments) >= 1):
        return True
    stripped = str(message_text or "").strip()
    return len(stripped) >= 24


def pre_l1_boss_important_hook(
    store: StateTriggersStore,
    *,
    studio_id: str,
    sender_role: str,
    sender_internal_member_id: str,
    source_ref: str,
    message_ref: str,
    source_version: int,
    content_sha256: str,
    chat_id: str,
    message_text: str,
    thread_id: str | None = None,
    root_id: str | None = None,
    attachments: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    is_meeting_or_task_topic: bool = False,
    created_at_ms: int | None = None,
) -> dict[str, Any] | None:
    """Path A (`M03_PRE_L1_BOSS`): assign immutable pointer `IMP_*` without altering L1 raw."""
    if not should_auto_mark_boss_message(
        sender_role=sender_role,
        message_text=message_text,
        attachments=attachments,
        is_meeting_or_task_topic=is_meeting_or_task_topic,
    ):
        return None
    return store.upsert_important_mark(
        studio_id=studio_id,
        author_internal_member_id=sender_internal_member_id,
        marked_by_internal_member_id=sender_internal_member_id,
        mark_channel="M03_PRE_L1_BOSS",
        source_ref=source_ref,
        message_ref=message_ref,
        source_version=source_version,
        content_sha256=content_sha256,
        chat_id=chat_id,
        thread_id=thread_id,
        root_id=root_id,
        attachment_refs=list(attachments),
        created_at_ms=created_at_ms,
    )


def mark_important_via_workspace_tool(
    store: StateTriggersStore,
    *,
    studio_id: str,
    marked_by_internal_member_id: str,
    author_internal_member_id: str,
    source_ref: str,
    message_ref: str,
    source_version: int,
    content_sha256: str,
    chat_id: str,
    thread_id: str | None = None,
    root_id: str | None = None,
    attachments: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    created_at_ms: int | None = None,
) -> dict[str, Any]:
    """Path B (`WORKSPACE_AT_XUANWU_TOOL`): `@玄武 important.mark` backfills `IMP_*` on target L1 message."""
    return store.upsert_important_mark(
        studio_id=studio_id,
        author_internal_member_id=author_internal_member_id,
        marked_by_internal_member_id=marked_by_internal_member_id,
        mark_channel="WORKSPACE_AT_XUANWU_TOOL",
        source_ref=source_ref,
        message_ref=message_ref,
        source_version=source_version,
        content_sha256=content_sha256,
        chat_id=chat_id,
        thread_id=thread_id,
        root_id=root_id,
        attachment_refs=list(attachments),
        created_at_ms=created_at_ms,
    )


def run_f0_summary_gateway(
    store: StateTriggersStore,
    *,
    temp_important_id: str,
    raw_text: str,
    attachment_excerpts: list[str] | tuple[str, ...] = (),
    llm_summarize_fn: Callable[[str], str] | None = None,
    observation_memory: Any = None,
    target_member_ids: list[str] | tuple[str, ...] = (),
    now_ms: int | None = None,
) -> dict[str, Any]:
    """Compress marked raw message/attachments via F0 gateway (`<= 500` chars) and notify ObservationMemory."""
    combined = "\n".join(x.strip() for x in (raw_text, *attachment_excerpts) if str(x or "").strip())
    generated = llm_summarize_fn(combined) if callable(llm_summarize_fn) else _deterministic_f0_fallback(combined)
    f0_md = enforce_f0_summary_limit(generated)
    obs_hl_id = None
    if observation_memory is not None and hasattr(observation_memory, "ingest_important_f0_highlight"):
        obs_hl_id = observation_memory.ingest_important_f0_highlight(
            temp_important_id=temp_important_id,
            f0_summary_md=f0_md,
            target_member_ids=list(target_member_ids),
            now_ms=now_ms,
        )
    return store.attach_f0_summary(temp_important_id, f0_summary_md=f0_md, obs_highlight_id=obs_hl_id)


def _deterministic_f0_fallback(combined: str) -> str:
    clean = re.sub(r"\s+", " ", combined).strip()
    return f"**重点摘要**\n- 核心内容：{clean[:460]}"


class WeeklySilentFocusBridge:
    """Maintains one zero-@ silent focus topic per week with SHA-256 deduplicated files & 1-digest-per-member."""

    def __init__(self, store: StateTriggersStore, *, default_group_chat_id: str = DEFAULT_STUDY_GROUP_CHAT_ID) -> None:
        self.store = store
        self.default_group_chat_id = default_group_chat_id

    def ensure_weekly_topic(
        self,
        *,
        studio_id: str,
        week_key: str,
        create_post_fn: Callable[[dict[str, Any]], dict[str, Any]],
        group_chat_id: str | None = None,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        existing = self.store.get_weekly_focus_topic(studio_id, week_key)
        if existing is not None:
            return existing
        gid = group_chat_id or self.default_group_chat_id
        payload = {
            "chat_id": gid,
            "title": f"【本周重点归档｜{week_key}】主理人任务与会议资料汇总",
            "text": f"【本周重点归档｜{week_key}】本帖仅静默归档主理人会议资料与按人合并重点摘要，随时查阅下载。",
            "mentions": [],
            "urgent": False,
            "buzz": False,
        }
        assert_silent_focus_payload(payload)
        receipt = create_post_fn(payload)
        root_id = str(receipt.get("root_message_id") or receipt.get("message_id") or "")
        thread_id = str(receipt.get("thread_id") or root_id)
        return self.store.upsert_weekly_focus_topic(
            studio_id=studio_id,
            week_key=week_key,
            group_chat_id=gid,
            root_message_id=root_id,
            thread_id=thread_id,
            updated_at_ms=now_ms,
        )

    def sync_week_marks(
        self,
        *,
        studio_id: str,
        week_key: str,
        marks_with_targets: list[tuple[dict[str, Any], list[str]]],
        create_post_fn: Callable[[dict[str, Any]], dict[str, Any]],
        forward_file_fn: Callable[[dict[str, Any]], dict[str, Any]],
        upsert_member_card_fn: Callable[[dict[str, Any]], dict[str, Any]],
        group_chat_id: str | None = None,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Deduplicate attachments by SHA-256 and maintain exactly 1 merged F0 digest per member."""
        topic = self.ensure_weekly_topic(
            studio_id=studio_id,
            week_key=week_key,
            create_post_fn=create_post_fn,
            group_chat_id=group_chat_id,
            now_ms=now_ms,
        )
        forwarded_hashes = set(json.loads(topic.get("forwarded_file_hashes_json") or "[]"))
        member_digests = dict(json.loads(topic.get("member_merged_digest_json") or "{}"))
        forwarded_now: list[dict[str, Any]] = []
        updated_members: dict[str, dict[str, Any]] = {}

        for mark, target_members in marks_with_targets:
            f0 = str(mark.get("f0_summary_md") or "").strip()
            if not f0:
                continue
            forwarded_now.extend(self._forward_new_files(topic, mark, forwarded_hashes, forward_file_fn))
            self._accumulate_member_digests(member_digests, mark, f0, target_members)
            self.store.mark_weekly_focus_merged(str(mark["temp_important_id"]), week_key)

        for member_id, entry in member_digests.items():
            updated_members[member_id] = self._publish_single_member_digest(
                topic, week_key, member_id, entry, upsert_member_card_fn
            )

        saved = self.store.upsert_weekly_focus_topic(
            studio_id=studio_id,
            week_key=week_key,
            group_chat_id=topic["group_chat_id"],
            root_message_id=topic["root_message_id"],
            thread_id=topic.get("thread_id"),
            forwarded_file_hashes=sorted(forwarded_hashes),
            member_merged_digest=member_digests,
            updated_at_ms=now_ms,
        )
        return {
            "topic": saved,
            "forwarded_files_count": len(forwarded_now),
            "member_digest_updates": updated_members,
        }

    def _forward_new_files(
        self,
        topic: dict[str, Any],
        mark: dict[str, Any],
        forwarded_hashes: set[str],
        forward_file_fn: Callable[[dict[str, Any]], dict[str, Any]],
    ) -> list[dict[str, Any]]:
        sent: list[dict[str, Any]] = []
        for att in json.loads(mark.get("attachment_refs_json") or "[]"):
            fsha = str(att.get("file_sha256") or att.get("sha256") or "")
            if not fsha:
                fsha = hashlib.sha256(json.dumps(att, sort_keys=True).encode("utf-8")).hexdigest()
            if fsha in forwarded_hashes:
                continue
            payload = {
                "chat_id": topic["group_chat_id"],
                "root_message_id": topic["root_message_id"],
                "thread_id": topic.get("thread_id"),
                "file_key": att.get("file_key") or "",
                "filename": att.get("filename") or "meeting_file",
                "file_sha256": fsha,
                "text": f"会议资料归档：{att.get('filename') or 'meeting_file'}",
                "mentions": [],
                "urgent": False,
                "buzz": False,
            }
            assert_silent_focus_payload(payload)
            forward_file_fn(payload)
            forwarded_hashes.add(fsha)
            sent.append(payload)
        return sent

    def _accumulate_member_digests(
        self,
        member_digests: dict[str, Any],
        mark: dict[str, Any],
        f0_summary: str,
        target_members: list[str],
    ) -> None:
        mark_id = str(mark["temp_important_id"])
        for mid in target_members:
            entry = member_digests.setdefault(mid, {"mark_ids": [], "snippets": [], "card_message_id": None})
            if mark_id not in entry["mark_ids"]:
                entry["mark_ids"].append(mark_id)
                entry["snippets"].append(f0_summary)

    def _publish_single_member_digest(
        self,
        topic: dict[str, Any],
        week_key: str,
        member_id: str,
        entry: dict[str, Any],
        upsert_member_card_fn: Callable[[dict[str, Any]], dict[str, Any]],
    ) -> dict[str, Any]:
        merged = enforce_f0_summary_limit(
            f"【{week_key} 专属重点合并摘要｜{member_id}｜共 {len(entry['mark_ids'])} 项】\n"
            + "\n".join(f"- {s[:140]}" for s in entry["snippets"])
        )
        payload = {
            "chat_id": topic["group_chat_id"],
            "root_message_id": topic["root_message_id"],
            "thread_id": topic.get("thread_id"),
            "internal_member_id": member_id,
            "existing_message_id": entry.get("card_message_id"),
            "merged_count": len(entry["mark_ids"]),
            "text": merged,
            "mentions": [],
            "urgent": False,
            "buzz": False,
        }
        assert_silent_focus_payload(payload)
        receipt = upsert_member_card_fn(payload)
        entry["card_message_id"] = str(receipt.get("message_id") or entry.get("card_message_id") or "")
        entry["merged_text"] = merged
        return {"payload": payload, "receipt": receipt}
