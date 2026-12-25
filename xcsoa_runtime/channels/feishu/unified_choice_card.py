"""Unified Feishu Schema 2.0 one-click choice card for Morning Continuity, Disambiguation & Clarify.

Zero external links, zero unverified source titles in shared chats, max 1 card per turn.
"""
from __future__ import annotations

from typing import Any, Callable
from xcsoa_runtime.auth import identifier

UNIFIED_CARD_SCHEMA = "XUANWU_UNIFIED_CHOICE_CARD_V1"
STAGES = frozenset({"MORNING_CONTINUITY", "DISAMBIGUATION", "MODEL_CLARIFY"})

MORNING_OPTIONS = (
    ("继续昨天的话题", "CONTINUE_SAME_WORK"),
    ("按昨天结论开启新阶段", "HANDOFF_NEW_STAGE"),
    ("开启全新话题", "START_FRESH_WORK"),
    ("稍后再说", "DEFER_MORNING"),
)


def can_emit_choice_card_for_turn(work: dict[str, Any]) -> bool:
    """Enforce OD-03 & E16 invariant: at most 1 choice card per (work_id, work_revision)."""
    rev = work.get("revision", 1)
    return work.get("_choice_card_emitted_rev") != rev


def mark_choice_card_emitted(work: dict[str, Any]) -> None:
    work["_choice_card_emitted_rev"] = work.get("revision", 1)


def build_morning_card_request(*, work_id: str, work_revision: int, brief_topic: str, date_key: str) -> dict[str, Any]:
    clean_topic = (brief_topic or "昨日未完事项").strip().replace("\n", " ")[:72]
    return {
        "schema": UNIFIED_CARD_SCHEMA,
        "stage": "MORNING_CONTINUITY",
        "work_id": work_id,
        "work_revision": work_revision,
        "idempotency_tag": f"morning:{work_id}:{date_key}",
        "title": "早上好，昨天还有一件事没完全收尾",
        "prompt": f"昨日进展：{clean_topic}\n请选择今天怎么接着处理（直接打字也会自动按你的意思推进）：",
        "options": [
            {"option_id": code, "label": label, "target_work_id": work_id, "target_ref": work_id}
            for label, code in MORNING_OPTIONS
        ],
    }


CARD_AUDIENCE_MASK_TABLE: dict[str, dict[str, Any]] = {
    "p2p": {
        "reply_in_thread": False,
        "mask_private_titles": False,
        "include_summary_clue": True,
        "clue_max_chars": 36,
        "title": "找到多个相近的历史话题，请点选你要参考的那一个",
        "prompt": "点选后我将直接按对应主题继续回答，或直接穿透原始记录重查：",
    },
    "group": {
        "reply_in_thread": True,
        "mask_private_titles": True,
        "include_summary_clue": False,
        "clue_max_chars": 0,
        "title": "本群找到多个相近话题，请点选确认",
        "prompt": "为遵守隐私隔离，本卡仅展示本群已授权话题切面标签；点选后在当前话题楼层继续回复：",
    },
}


def _format_topic_disambig_option(
    idx: int,
    cand: dict[str, Any],
    policy: dict[str, Any],
) -> dict[str, Any]:
    bid = str(cand.get("bundle_id") or cand.get("thread_ref") or f"cand_{idx}").strip()
    is_private_src = str(cand.get("scope_kind") or "").upper() == "P2P_PRIVATE" or bool(cand.get("is_private_source"))
    raw_facet = str(cand.get("facet_tag") or cand.get("thread_ref") or f"话题{idx}").strip().replace("\n", " ")
    facet = f"本群话题#{idx}" if (policy["mask_private_titles"] and is_private_src) else raw_facet[:22]
    clue = ""
    if policy["include_summary_clue"] and not is_private_src:
        raw_clue = str(cand.get("pulse_brief") or cand.get("evidence_hint") or cand.get("f0_candidate_line") or "").strip().replace("\n", " ")
        clue = f"｜{raw_clue[:policy['clue_max_chars']]}" if raw_clue else ""
    return {
        "option_id": f"PICK:F0:{bid}",
        "label": f"{idx}. {facet}{clue}"[:64],
        "target_ref": bid,
        "action_hint": f"PICK_F0_BUNDLE:{bid}",
    }


def build_unified_topic_disambiguation_card_request(
    *,
    work_id: str,
    work_revision: int,
    candidates: list[dict[str, Any]],
    chat_type: str = "p2p",
) -> dict[str, Any]:
    """Unified Group & P2P Schema 2.0 topic disambiguation card with M03 audience masking (`elif == 0`)."""
    audience = "group" if str(chat_type or "p2p").strip().lower() == "group" else "p2p"
    policy = CARD_AUDIENCE_MASK_TABLE[audience]
    options = [
        _format_topic_disambig_option(idx, cand, policy)
        for idx, cand in enumerate(candidates[:4], 1)
        if isinstance(cand, dict)
    ]
    options.append(
        {
            "option_id": "PICK:BYPASS_F0_RECHECK",
            "label": "都不是，直接穿透原始记录重查",
            "target_ref": None,
            "action_hint": "BYPASS_F0_RECHECK",
        }
    )
    return {
        "schema": UNIFIED_CARD_SCHEMA,
        "stage": "DISAMBIGUATION",
        "work_id": work_id,
        "work_revision": int(work_revision or 1),
        "chat_type": audience,
        "reply_in_thread": bool(policy["reply_in_thread"]),
        "audience_mask_applied": bool(policy["mask_private_titles"]),
        "title": policy["title"],
        "prompt": policy["prompt"],
        "options": options[:5],
    }


def build_disambiguation_card_request(
    *, work_id: str, work_revision: int, candidates: list[dict[str, Any]]
) -> dict[str, Any]:
    options = []
    for idx, cand in enumerate(candidates[:3], 1):
        cid = str(cand.get("work_id") or cand.get("thread_ref") or f"cand_{idx}")
        title = str(cand.get("title") or cand.get("summary") or cid).strip().replace("\n", " ")[:40]
        options.append({"option_id": f"PICK:{cid}", "label": f"{idx}. {title}", "target_ref": cid})
    options.append({"option_id": "PICK_NONE_NEW", "label": "都不是，按当前新话题处理", "target_ref": None})
    return {
        "schema": UNIFIED_CARD_SCHEMA,
        "stage": "DISAMBIGUATION",
        "work_id": work_id,
        "work_revision": work_revision,
        "title": "找到多个相近的历史讨论，请点选你要参考的那一个",
        "prompt": "点选后我将直接读取对应记录继续回答，无需重复打字：",
        "options": options,
    }


def build_clarify_card_request(
    *,
    work_id: str,
    work_revision: int,
    question: str,
    choices: list[str],
    allow_free_text_input: bool = True,
    input_placeholder: str | None = None,
    action_options: list[dict[str, Any]] | None = None,
    title: str | None = None,
) -> dict[str, Any]:
    if isinstance(action_options, list) and action_options:
        options = [dict(opt) for opt in action_options[:5] if isinstance(opt, dict)]
    else:
        bounded = [str(c).strip()[:48] for c in choices if str(c).strip()][:4]
        options = [
            {"option_id": f"CLARIFY:{i}", "label": label, "reply_text": label}
            for i, label in enumerate(bounded, 1)
        ]
        if not allow_free_text_input:
            options.append({"option_id": "CLARIFY_FREE_TEXT", "label": "其他（我直接打字说明）", "reply_text": None})
    req: dict[str, Any] = {
        "schema": UNIFIED_CARD_SCHEMA,
        "stage": "MODEL_CLARIFY",
        "work_id": work_id,
        "work_revision": work_revision,
        "title": (title or ("请补充说明或点选确认方向" if allow_free_text_input else "需要你点选确认一下方向"))[:80],
        "prompt": question.strip()[:1200],
        "options": options,
    }
    if allow_free_text_input:
        req["allow_free_text_input"] = True
        req["input_placeholder"] = (
            str(input_placeholder).strip()[:120]
            if input_placeholder
            else "可直接在此输入补充要求、指定文件名或修正方向…"
        )
    return req


def encode_feishu_v2_choice_card(request: dict[str, Any], *, outbox_id: str) -> dict[str, Any]:
    allow_input = bool(isinstance(request, dict) and request.get("allow_free_text_input"))
    min_opts = 0 if allow_input else 2
    if (
        type(request) is not dict
        or request.get("schema") != UNIFIED_CARD_SCHEMA
        or request.get("stage") not in STAGES
        or not identifier(outbox_id)
        or not identifier(request.get("work_id", ""))
        or type(request.get("work_revision")) is not int
        or request["work_revision"] < 1
        or type(request.get("options")) is not list
        or not min_opts <= len(request["options"]) <= 5
    ):
        raise ValueError("VALID_UNIFIED_CHOICE_CARD_REQUIRED")

    buttons = []
    for opt in request["options"]:
        label = str(opt.get("label") or "").strip()
        oid = str(opt.get("option_id") or "").strip()
        if not label or not oid or len(label) > 64:
            raise ValueError("CHOICE_CARD_OPTION_INVALID")
        target_wid = opt.get("target_work_id")
        target_ref = opt.get("target_ref") if opt.get("target_ref") is not None else target_wid
        btn_wid = str(target_wid) if isinstance(target_wid, str) and target_wid else request["work_id"]
        cb_val = {
            "kind": "XUANWU_UNIFIED_CHOICE",
            "stage": request["stage"],
            "work_id": btn_wid,
            "work_revision": request["work_revision"],
            "outbox_id": outbox_id,
            "option_id": oid,
            "label": label,
        }
        if target_ref is not None:
            cb_val["target_ref"] = target_ref
        if isinstance(target_wid, str) and target_wid:
            cb_val["target_work_id"] = target_wid
        if opt.get("reply_text") is not None:
            cb_val["reply_text"] = opt["reply_text"]
        for extra_k in ("date_key", "hmac_sig", "action_hint", "file_key", "domain", "target_context_id"):
            if opt.get(extra_k) is not None:
                cb_val[extra_k] = opt[extra_k]
            elif request.get(extra_k) is not None and extra_k in ("date_key", "domain"):
                cb_val[extra_k] = request[extra_k]
        buttons.append(
            {
                "tag": "button",
                "text": {"tag": "plain_text", "content": label},
                "type": "primary" if len(buttons) == 0 else "default",
                "behaviors": [
                    {
                        "type": "callback",
                        "value": cb_val,
                    }
                ],
            }
        )

    body_elements: list[dict[str, Any]] = [
        {"tag": "div", "text": {"tag": "plain_text", "content": request["prompt"][:1500]}},
        *buttons,
    ]
    if allow_input:
        placeholder_txt = str(
            request.get("input_placeholder") or "可直接在此输入补充要求、指定文件名或修正方向…"
        )[:120]
        submit_cb = {
            "kind": "XUANWU_UNIFIED_CHOICE",
            "stage": request["stage"],
            "work_id": request["work_id"],
            "work_revision": request["work_revision"],
            "outbox_id": outbox_id,
            "option_id": "CLARIFY:SUPPLEMENT",
            "label": "提交补充说明",
            "target_ref": None,
            "reply_text": None,
        }
        for extra_k in ("date_key", "domain"):
            if request.get(extra_k) is not None:
                submit_cb[extra_k] = request[extra_k]
        body_elements.append(
            {
                "tag": "form",
                "name": "supplement_form",
                "elements": [
                    {
                        "tag": "input",
                        "name": "supplement_text",
                        "required": False,
                        "placeholder": {"tag": "plain_text", "content": placeholder_txt},
                    },
                    {
                        "tag": "button",
                        "name": "submit_supplement",
                        "form_action_type": "submit",
                        "type": "primary" if not buttons else "default",
                        "text": {"tag": "plain_text", "content": "提交补充说明"},
                        "behaviors": [{"type": "callback", "value": submit_cb}],
                    },
                ],
            }
        )

    template = "wathet" if request["stage"] == "MORNING_CONTINUITY" else "blue"
    return {
        "schema": "2.0",
        "header": {"template": template, "title": {"tag": "plain_text", "content": request["title"][:80]}},
        "body": {"elements": body_elements},
    }


def select_morning_continuity_candidate(
    *,
    works_in_order: list[dict[str, Any]],
    is_closed_fn: Callable[[str], bool],
    has_inbound_today: bool,
    already_enqueued_fn: Callable[[str], bool],
    date_key: str,
) -> dict[str, Any] | None:
    """Select at most 1 open/unfinished prior-day work for 08:30 idempotent card delivery."""
    if has_inbound_today:
        return None
    for work in reversed(works_in_order):
        wid = work.get("id")
        if not isinstance(wid, str) or not wid:
            continue
        state = work.get("state")
        if (
            state in ("CLOSED", "STOPPED", "MERGED")
            or work.get("close_state") == "CLOSED"
            or is_closed_fn(wid)
        ):
            continue
        if state not in ("NEW", "READY", "RUNNING", "WINDOW", "PAUSED", "DONE"):
            continue
        tag = f"morning:{wid}:{date_key}"
        if already_enqueued_fn(tag):
            return None
        topic = work.get("goal") or ((work.get("inputs") or [{}])[-1].get("text") or "昨日未完事项")
        return build_morning_card_request(
            work_id=wid,
            work_revision=int(work.get("revision", 1)),
            brief_topic=str(topic),
            date_key=date_key,
        )
    return None


def sign_morning_token(*, secret: str, member_id: str, work_id: str, date_key: str) -> str:
    """Mint HMAC-SHA256 signature for cross-day Morning Top-4 card actions (never CALLBACK_NOT_CURRENT)."""
    import hashlib
    import hmac
    msg = f"{member_id}|{work_id}|{date_key}".encode("utf-8")
    return hmac.new((secret or "xuanwu-morning-v2").encode("utf-8"), msg, hashlib.sha256).hexdigest()[:32]


def verify_morning_token(*, secret: str, member_id: str, work_id: str, date_key: str, sig: str) -> bool:
    import hmac
    expected = sign_morning_token(secret=secret, member_id=member_id, work_id=work_id, date_key=date_key)
    return isinstance(sig, str) and hmac.compare_digest(expected, sig)


def build_file_disambiguation_card_request(
    *,
    work_id: str,
    work_revision: int,
    files: list[dict[str, Any]],
    is_shared_chat: bool = False,
) -> dict[str, Any]:
    """Build 4-axis explicit file disambiguation card (filename | sender+time | sha8 | accompanying note)."""
    options = []
    for idx, f in enumerate(files[:4], 1):
        fname = str(f.get("file_name") or f.get("filename") or f.get("file_key") or f"file_{idx}").strip()
        if is_shared_chat and f.get("scope_kind") == "P2P_PRIVATE":
            fname = "[私聊受控附件]"
        sender = str(f.get("sender") or f.get("author") or "成员").strip()
        ts_label = str(f.get("time_label") or f.get("relative_time") or "近期").strip()
        sha8 = str(f.get("sha256") or f.get("content_sha256") or "")[:8] or "pending"
        note = str(f.get("accompanying_note") or f.get("note") or "无附言").strip().replace("\n", " ")[:18]
        mref = str(f.get("message_ref") or f.get("file_key") or f"file_{idx}")
        label = f"{idx}. {fname[:22]}｜{sender} {ts_label}｜{sha8}｜{note}"[:64]
        options.append(
            {
                "option_id": f"PICK:{mref}",
                "label": label,
                "target_ref": mref,
                "action_hint": f"PICK:{mref}",
                "file_key": f.get("file_key"),
                "four_axis": {
                    "filename": fname,
                    "sender_or_time": f"{sender} {ts_label}",
                    "sha8": sha8,
                    "accompanying_note": note,
                },
            }
        )
    if len(options) < 2:
        options.append({"option_id": "PICK_NONE_NEW", "label": "取消（按当前新话题处理）", "target_ref": None})
    return {
        "schema": UNIFIED_CARD_SCHEMA,
        "stage": "DISAMBIGUATION",
        "work_id": work_id,
        "work_revision": work_revision,
        "title": "检测到多份同名异哈希文件，请按四维铭牌点选",
        "prompt": "以下展示文件名｜发送人与时间｜SHA256前8位｜伴随附言，点选后立即绑定分析：",
        "options": options[:5],
    }


def _compose_unified_morning_card_prompt(greeting_lead: str) -> str:
    from xcsoa_runtime.workspace.wire_payload_sanitizer import desensitize_wire_text_for_human_surface
    clean_lead = desensitize_wire_text_for_human_surface(greeting_lead, drop_pure_wire=True)[:140]
    base_nav = "点选任一昨日话题直接锁定对应上下文续聊，或按昨晚结论压缩开启新阶段（直接打字也会自动推进）："
    return f"{clean_lead}\n{base_nav}" if clean_lead else "点选任一昨日话题直接续聊，或按昨晚结论压缩开启新阶段（直接打字也会自动推进）："


def build_morning_top4_card_request(
    *,
    member_id: str,
    topics: list[dict[str, Any]],
    date_key: str,
    hmac_secret: str = "xuanwu-morning-v2",
    greeting_lead: str = "",
) -> dict[str, Any]:
    """Build 08:30 Morning Top-4 navigation card with <=20-char one-line summaries and HMAC tokens."""
    bounded = list(topics[:4])
    primary_wid = str(bounded[0]["work_id"]) if bounded else "work_morning"
    primary_rev = int(bounded[0].get("work_revision", 1)) if bounded else 1
    options = []
    for idx, item in enumerate(bounded, 1):
        wid = str(item["work_id"])
        from xcsoa_runtime.workspace.wire_payload_sanitizer import desensitize_wire_text_for_human_surface
        raw_sum = str(item.get("one_line_summary") or item.get("goal") or "昨日未完事项").strip().replace("\n", " ")
        summary = (desensitize_wire_text_for_human_surface(raw_sum, drop_pure_wire=True) or "昨日未完事项")[:20]
        turns = int(item.get("turns") or item.get("work_revision") or 1)
        sig = sign_morning_token(secret=hmac_secret, member_id=member_id, work_id=wid, date_key=date_key)
        opt_entry: dict[str, Any] = {
            "option_id": f"CONTINUE_TOP:{idx}",
            "label": f"{idx}. {summary}（{turns}轮）"[:64],
            "target_work_id": wid,
            "target_ref": wid,
            "date_key": date_key,
            "hmac_sig": sig,
        }
        if item.get("context_id"):
            opt_entry["target_context_id"] = str(item["context_id"])
        if item.get("review_id"):
            opt_entry["review_id"] = str(item["review_id"])
        options.append(opt_entry)
    handoff_sig = sign_morning_token(secret=hmac_secret, member_id=member_id, work_id=primary_wid, date_key=date_key)
    options.append(
        {
            "option_id": "HANDOFF_NEW_STAGE",
            "label": "按昨晚结论压缩开启新阶段",
            "target_work_id": primary_wid,
            "target_ref": primary_wid,
            "date_key": date_key,
            "hmac_sig": handoff_sig,
        }
    )
    if len(options) < 5:
        options.append(
            {
                "option_id": "START_FRESH_WORK",
                "label": "+ 开启全新话题",
                "target_work_id": primary_wid,
                "target_ref": None,
                "date_key": date_key,
                "hmac_sig": handoff_sig,
            }
        )
    return {
        "schema": UNIFIED_CARD_SCHEMA,
        "stage": "MORNING_CONTINUITY",
        "work_id": primary_wid,
        "work_revision": primary_rev,
        "idempotency_tag": f"morning:{member_id}:{date_key}",
        "title": f"早上好｜昨日活跃话题导航（{date_key}）",
        "prompt": _compose_unified_morning_card_prompt(greeting_lead),
        "options": options[:5],
    }


def _safe_shanghai_tz() -> Any:
    from datetime import timedelta, timezone
    from zoneinfo import ZoneInfo

    try:
        return ZoneInfo("Asia/Shanghai")
    except Exception:
        return timezone(timedelta(hours=8))


def build_greyed_out_patch_card(
    *,
    original_title: str,
    chosen_label: str,
    body_text: str | None = None,
    now_ms: int | None = None,
    template: str = "grey",
) -> dict[str, Any]:
    """Build Schema 2.0 CARD_PATCH / WS callback card replacing buttons with completed status line."""
    from datetime import datetime
    import time as _time

    ms = now_ms if isinstance(now_ms, int) and now_ms > 0 else int(_time.time() * 1000)
    hhmm = datetime.fromtimestamp(ms / 1000, _safe_shanghai_tz()).strftime("%H:%M")
    elements: list[dict[str, Any]] = []
    clean_body = str(body_text or "").strip()
    if clean_body:
        elements.append({"tag": "div", "text": {"tag": "plain_text", "content": clean_body[:1500]}})
    elements.append(
        {
            "tag": "div",
            "text": {"tag": "plain_text", "content": f"已完成选择：{chosen_label[:120]}（{hhmm}）"},
        }
    )
    return {
        "schema": "2.0",
        "config": {"update_multi": True},
        "header": {"template": template, "title": {"tag": "plain_text", "content": (original_title or "已确认")[:80]}},
        "body": {"elements": elements},
    }


def supersede_pending_choice_card(work: dict[str, Any], *, reason: str = "SUPERSEDED_BY_TEXT") -> bool:
    """When user types directly while a choice card is pending, mark it superseded without deadlocking."""
    if not isinstance(work, dict):
        return False
    pending = work.get("pending_choice_card")
    if not isinstance(pending, dict):
        return False
    cur_status = pending.get("status")
    if cur_status not in (None, "", "PENDING", "OPEN", "SENT") or cur_status == reason:
        return False
    pending["status"] = reason
    work["pending_choice_card_superseded"] = True
    # Preserve PAUSED/CLARIFY so ingress routing (replying_to_question / unified_clarify_resume)
    # and Controller.prepare_input_action atomically advance revision and resume the Work.
    if work.get("state") == "PAUSED" and work.get("wait_reason") == "CARD_CONFIRMATION":
        work["state"] = "READY"
        work.pop("wait_reason", None)
    return True

def build_cold_start_continuity_guess_card_request(
    *,
    member_id: str,
    topics: list[dict[str, Any]],
    date_key: str,
    hmac_secret: str = "xuanwu-morning-v2",
) -> dict[str, Any]:
    """Build non-blocking cross-day cold-start 'Guess What You Want to Chat About' card reusing MORNING_CONTINUITY."""
    req = build_morning_top4_card_request(
        member_id=member_id,
        topics=topics,
        date_key=date_key,
        hmac_secret=hmac_secret,
    )
    req["domain"] = "COLD_START_CONTINUITY_GUESS"
    req["idempotency_tag"] = f"cold_start_guess:{member_id}:{date_key}"
    req["title"] = "好久不见，猜你想接着聊哪件事？"
    lines = [
        str(opt.get("label") or "")
        for opt in (req.get("options") or ())
        if str(opt.get("option_id") or "").startswith("CONTINUE_TOP:")
    ]
    nl = chr(10)
    req["prompt"] = (
        "今天咱们还没激活具体上下文，我猜你是不是想聊下面这几件近期事项：" + nl
        + nl.join(lines) + nl
        + "点选即可切回对应脉络，直接继续打字也会自动按你新说的推进："
    )
    return req


def build_semantic_route_choice_card_request(
    *,
    work_id: str,
    work_revision: int,
    candidates: list[dict[str, Any]],
    query_brief: str = "",
    chat_ref: str = "",
    topic_ref: str | None = None,
    thread_ref: str | None = None,
) -> dict[str, Any]:
    """Build P2P & Group-Topic unified Schema 2.0 proactive choice card for low-confidence (<90%) semantic routing."""
    options: list[dict[str, Any]] = []
    for idx, cand in enumerate(candidates[:3], 1):
        did = str(cand.get("drawer_id") or f"DRAWER_{idx}").strip()
        title_zh = str(cand.get("display_title_zh") or did).strip()
        rate_pct = int(round(float(cand.get("hit_rate") or 0.0) * 100))
        label = f"{idx}. 启用{title_zh}（匹配度 {rate_pct}%）"[:60]
        options.append(
            {
                "option_id": f"CLARIFY:UNLOCK:{did}",
                "label": label,
                "reply_text": f"请按【{title_zh}】（{did}）方向继续处理刚才的请求",
                "action_hint": f"UNLOCK:{did}",
                "domain": "SEMANTIC_INITIAL_ROUTING",
            }
        )
    options.append(
        {
            "option_id": "CLARIFY:DIRECT_CHAT",
            "label": "直接对话回答（无需额外业务抽屉）",
            "reply_text": "无需额外工具抽屉，请直接按当前对话上下文回答",
            "domain": "SEMANTIC_INITIAL_ROUTING",
        }
    )
    q_clean = str(query_brief or "").strip().replace("\n", " ")[:72]
    scope_tag = "当前群话题" if (topic_ref or thread_ref) else "当前会话"
    prompt_prefix = f"针对你在{scope_tag}提到的「{q_clean}」，" if q_clean else f"在{scope_tag}中，"
    req = build_clarify_card_request(
        work_id=work_id,
        work_revision=work_revision,
        question=f"{prompt_prefix}语义路由检测到多个可选业务工具方向（置信度未达 90% 自动直连阈值），请点选确认或补充说明：",
        choices=[],
        allow_free_text_input=True,
        input_placeholder="也可直接补充具体要求、文件名或期望输出格式…",
        action_options=options,
        title="请选择处理方向（群聊话题与私聊通用卡片）",
    )
    req["domain"] = "SEMANTIC_INITIAL_ROUTING"
    if chat_ref:
        req["chat_ref"] = chat_ref
    if topic_ref:
        req["topic_ref"] = topic_ref
    if thread_ref:
        req["thread_ref"] = thread_ref
    return req


# ---------------------------------------------------------------------------
# v1.0.33.9: Schema 2.0 generic form-container primitives (P2P / group isomorphic reuse).
# L3 commit card, member ack card, leader review card, 22:00 group rollup card and the dual-score
# feedback card all reuse the same ``form`` + ``input`` + ``select_static`` + submit-button atoms.
# ---------------------------------------------------------------------------
L3_CARD_ACTION_KIND = "L3_CARD_ACTION"


def schema2_input(name: str, *, placeholder: str, default_value: str = "", required: bool = False,
                  label: str = "", max_length: int = 1000) -> dict[str, Any]:
    el: dict[str, Any] = {
        "tag": "input",
        "name": str(name),
        "required": bool(required),
        "max_length": int(max_length),
        "placeholder": {"tag": "plain_text", "content": str(placeholder)[:120]},
    }
    if default_value:
        el["default_value"] = str(default_value)[:max_length]
    if label:
        el["label"] = {"tag": "plain_text", "content": str(label)[:60]}
    return el


def schema2_select_static(name: str, *, options: list[tuple[str, str]], initial: str = "",
                          placeholder: str = "") -> dict[str, Any]:
    el: dict[str, Any] = {
        "tag": "select_static",
        "name": str(name),
        "placeholder": {"tag": "plain_text", "content": str(placeholder or name)[:60]},
        "options": [{"text": {"tag": "plain_text", "content": str(t)[:60]}, "value": str(v)} for t, v in options],
    }
    if initial:
        el["initial_option"] = str(initial)
    return el


def schema2_submit_button(name: str, *, text: str, value: dict[str, Any], primary: bool = True) -> dict[str, Any]:
    return {
        "tag": "button",
        "name": str(name),
        "form_action_type": "submit",
        "type": "primary" if primary else "default",
        "text": {"tag": "plain_text", "content": str(text)[:40]},
        "behaviors": [{"type": "callback", "value": dict(value)}],
    }


def schema2_callback_button(text: str, *, value: dict[str, Any], primary: bool = False) -> dict[str, Any]:
    return {
        "tag": "button",
        "type": "primary" if primary else "default",
        "text": {"tag": "plain_text", "content": str(text)[:40]},
        "behaviors": [{"type": "callback", "value": dict(value)}],
    }


def build_schema2_form_card(*, title: str, intro_markdown: str, form_name: str, fields: list[dict[str, Any]],
                            buttons: list[dict[str, Any]], template: str = "blue",
                            extra_elements: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Generic Schema 2.0 card: header + markdown intro + one ``form`` holding inputs/selects/submits."""
    elements: list[dict[str, Any]] = []
    if intro_markdown:
        elements.append({"tag": "markdown", "content": str(intro_markdown)[:2800]})
    elements.extend(extra_elements or ())
    if fields or buttons:
        elements.append({"tag": "form", "name": str(form_name), "elements": [*fields, *buttons]})
    return {
        "schema": "2.0",
        "config": {"update_multi": True},
        "header": {"template": template, "title": {"tag": "plain_text", "content": str(title)[:80]}},
        "body": {"elements": elements},
    }


def l3_action_value(action_kind: str, **refs: Any) -> dict[str, Any]:
    value = {"kind": L3_CARD_ACTION_KIND, "action_kind": str(action_kind)}
    value.update({k: v for k, v in refs.items() if v is not None})
    return value


def schema2_capsule_columns(pairs: list[tuple[str, str]], *, flex_mode: str = "bisect") -> dict[str, Any]:
    cols = [
        {
            "tag": "column",
            "width": "weighted",
            "weight": 1,
            "elements": [{"tag": "markdown", "content": f"<font color='grey'>{lbl}</font>\n**{val or '—'}**"}],
        }
        for lbl, val in pairs
    ]
    return {
        "tag": "column_set",
        "flex_mode": flex_mode,
        "background_style": "grey",
        "horizontal_spacing": "small",
        "columns": cols,
    }


def schema2_collapsible_drawer(title: str, markdown_body: str, *, element_id: str = "detail_drawer") -> dict[str, Any]:
    return {
        "tag": "collapsible_panel",
        "element_id": element_id,
        "expanded": False,
        "background_color": "grey",
        "padding": "6px 10px 6px 10px",
        "header": {"title": {"tag": "markdown", "content": title[:120]}, "background_color": "grey"},
        "elements": [{"tag": "markdown", "content": str(markdown_body or "")[:2600]}],
    }


_JARGON_TITLE_MAP: dict[str, str] = {
    "每日持续打卡督学契约": "每日学习打卡",
    "截止期课时/文件回执履约契约": "阶段课时与材料交付",
    "履约督办契约": "阶段任务安排",
}


def _humanize_card_title(raw_title: Any, fallback: str = "阶段任务安排") -> str:
    s = str(raw_title or fallback).strip() or fallback
    return _JARGON_TITLE_MAP.get(s, s)


_NOISY_SCHEDULE_TOKENS: tuple[str, ...] = (
    " 定时督办",
    "（支持提前预警 + 到点催办）",
    " (支持提前预警 + 到点催办)",
    "(支持提前预警 + 到点催办)",
    "（开始提醒 + 结束跟进）",
    " (开始提醒 + 结束跟进)",
    "(开始提醒 + 结束跟进)",
)


def _friendly_schedule_label(raw_brief: Any) -> str:
    s = str(raw_brief or "按约定时间").strip()
    for noisy in _NOISY_SCHEDULE_TOKENS:
        s = s.replace(noisy, "")
    return s.replace("每日 ", "每天 ").strip()


def build_l3_private_reminder_card(*, draft: dict[str, Any], messages: dict[str, Any] | None = None) -> dict[str, Any]:
    """Minimal 2-line Schema 2.0 capsule card for ROUTE_P_MEMBER_PRIVATE personal reminders (zero jargon)."""
    del messages
    badge = str(draft.get("scene_badge") or "私密提醒").strip()[:12] or "私密提醒"
    headline = str(draft.get("headline") or draft.get("task_title") or draft.get("playbook_title") or "个人提醒").strip()[:60]
    sched = _friendly_schedule_label(draft.get("schedule_brief"))
    summary = str(draft.get("human_summary") or "").strip()[:200]
    elements: list[dict[str, Any]] = [
        schema2_capsule_columns([("提醒事项", headline), ("提醒时间", sched)], flex_mode="bisect"),
    ]
    if summary and summary != headline:
        elements.append({"tag": "markdown", "content": summary})
    elements.append({"tag": "markdown", "content": "<font color='grey'>仅写入你的个人私密日程并私聊提醒 · 主理人与群内不可见</font>"})
    buttons = [
        schema2_submit_button("confirm_l3_commit", text="开启提醒",
                              value=l3_action_value("l3_commit_obligation", draft_id=draft["draft_id"])),
        schema2_submit_button("cancel_l3_commit", text="取消", primary=False,
                              value=l3_action_value("l3_cancel_draft", draft_id=draft["draft_id"])),
    ]
    elements.append({"tag": "form", "name": "l3_private_reminder_form", "elements": buttons})
    return {
        "schema": "2.0",
        "header": {"template": "wathet", "title": {"tag": "plain_text", "content": f"{badge}｜{headline}"[:80]}},
        "body": {"elements": elements},
    }


def build_l3_private_reminder_committed_card(
    obligation: dict[str, Any],
    *,
    sync_line: str = "",
    template: str = "green",
) -> dict[str, Any]:
    """Read-only 2-line Schema 2.0 receipt card for committed ROUTE_P_MEMBER_PRIVATE personal reminders."""
    ob = obligation if isinstance(obligation, dict) else {}
    headline = str(ob.get("task_title") or ob.get("playbook_title") or "个人提醒").strip()[:60]
    sched = _friendly_schedule_label(ob.get("schedule_brief"))
    elements: list[dict[str, Any]] = [
        schema2_capsule_columns([("提醒事项", headline), ("提醒时间", sched)], flex_mode="bisect"),
    ]
    note = str(sync_line or "✓ 已写入个人私密日程并开启私聊到点提醒（主理人与他人不可见）")
    elements.append({"tag": "markdown", "content": f"<font color='grey'>{note}</font>"})
    ob_id = str(ob.get("obligation_id") or "").strip()
    if ob_id and ob.get("state") not in ("COMPLETED", "CANCELLED"):
        elements.append(
            schema2_callback_button(
                "关闭提醒并清除日程",
                primary=False,
                value=l3_action_value("l3_cancel_obligation", obligation_id=ob_id),
            )
        )
    return {
        "schema": "2.0",
        "header": {"template": template, "title": {"tag": "plain_text", "content": f"✓ 已开启私密提醒｜{headline}"[:80]}},
        "body": {"elements": elements},
    }


def build_l3_commit_obligation_card(*, draft: dict[str, Any], playbook: dict[str, Any],
                                    messages: dict[str, Any]) -> dict[str, Any]:
    """Polyphonic Schema 2.0 task confirmation card (routes ROUTE_P_MEMBER_PRIVATE to 2-line minimal card)."""
    if draft.get("calendar_route") == "ROUTE_P_MEMBER_PRIVATE":
        return build_l3_private_reminder_card(draft=draft, messages=messages)
    review_default = "true" if playbook.get("default_requires_leader_review") else "false"
    fields = [
        schema2_input("pass_standard_text", placeholder=playbook.get("default_standard_prompt_hint", ""),
                      default_value=str(draft.get("extracted_standard") or ""),
                      label=messages.get("commit_input_standard_label", "验收要求")),
        schema2_select_static("requires_leader_review", options=[
            (messages.get("commit_review_auto", "AI 核验达标后直接结项"), "false"),
            (messages.get("commit_review_leader", "初验达标后呈报给我过目"), "true"),
        ], initial=review_default, placeholder=messages.get("commit_select_review_label", "核验方式")),
        schema2_input("schedule_override_text", placeholder=messages.get("commit_schedule_placeholder", "")),
    ]
    buttons = [
        schema2_submit_button("confirm_l3_commit", text=messages.get("commit_submit", "确认安排"),
                              value=l3_action_value("l3_commit_obligation", draft_id=draft["draft_id"])),
        schema2_submit_button("cancel_l3_commit", text=messages.get("commit_cancel", "取消"), primary=False,
                              value=l3_action_value("l3_cancel_draft", draft_id=draft["draft_id"])),
    ]
    assignee = str(draft.get("assignee_name") or draft.get("assignee_open_id") or "")
    sched = _friendly_schedule_label(draft.get("schedule_brief"))
    route_lbl = str(draft.get("calendar_route_label") or "共享总览可见 · 仅本人响铃（空闲免冲突）")
    raw_t = draft.get("headline") or draft.get("task_title") or draft.get("playbook_title") or playbook.get("title", "")
    eff_title = _humanize_card_title(raw_t)
    badge = str(draft.get("scene_badge") or "").strip()
    card_title = f"{badge}｜{eff_title}" if badge else messages.get("commit_card_title", "任务安排确认｜{playbook_title}").format(playbook_title=eff_title)
    summary = str(draft.get("human_summary") or "").strip()
    lead_lines = [f"- **负责人**：{assignee}", f"- **时间安排**：{sched}"]
    if summary:
        lead_lines.append(f"- **说明**：{summary[:220]}")
    extras: list[dict[str, Any]] = [
        schema2_collapsible_drawer(
            "日程与提醒规则（点击展开）",
            f"- 日历策略：{route_lbl}\n- 原始时段：{draft.get('schedule_brief') or sched}",
            element_id="l3_route_drawer",
        )
    ]
    return build_schema2_form_card(
        title=card_title, intro_markdown="\n".join(lead_lines), form_name="l3_commit_form",
        fields=fields, buttons=buttons, template="wathet", extra_elements=extras)


def build_l3_member_dispatch_card(*, obligation: dict[str, Any], messages: dict[str, Any]) -> dict[str, Any]:
    title_pb = _humanize_card_title(obligation.get("task_title") or obligation.get("playbook_title") or "任务安排", "任务安排")
    goal = str(obligation.get("goal") or title_pb).strip()
    sched = _friendly_schedule_label(obligation.get("schedule_brief") or "按约定时间执行")
    std = str(obligation.get("pass_standard_text") or "").strip()
    ack = schema2_callback_button(messages.get("member_ack_button", "确认收到"), primary=True,
                                  value=l3_action_value("l3_member_ack", obligation_id=obligation["obligation_id"]))
    intro = "\n".join([
        f"- **事项内容**：{title_pb}",
        f"- **时间安排**：{sched}",
        f"- **完成要求**：{std or goal}",
    ])
    return build_schema2_form_card(
        title=messages.get("member_card_title", "新的任务安排｜{playbook_title}").format(playbook_title=title_pb),
        intro_markdown=intro, form_name="l3_member_form", fields=[], buttons=[], template="wathet",
        extra_elements=[ack])


def build_l3_committed_receipt_card(
    obligation: dict[str, Any],
    *,
    sync_line: str = "",
    template: str = "green",
    cancel_button_text: str = "撤销任务并清除日程",
) -> dict[str, Any]:
    """Form-free Schema 2.0 green receipt card (<100ms) with clean bullets & collapsed technical sync drawer."""
    ob = obligation if isinstance(obligation, dict) else {}
    if ob.get("calendar_route") == "ROUTE_P_MEMBER_PRIVATE":
        return build_l3_private_reminder_committed_card(ob, sync_line=sync_line, template=template)
    title_pb = _humanize_card_title(ob.get("task_title") or ob.get("playbook_title") or "阶段任务安排")
    assignee = str(ob.get("assignee_name") or ob.get("assignee_open_id") or "")
    standard = str(ob.get("pass_standard_text") or "")
    review_label = "主理人过目拍板" if ob.get("requires_leader_review") else "AI 核验直通"
    schedule = _friendly_schedule_label(ob.get("schedule_brief") or ob.get("schedule_override_text") or ob.get("schedule_mode") or "")
    route_lbl = str(ob.get("calendar_route_label") or ob.get("calendar_route") or "")
    intro = "\n".join([
        f"- **负责人**：{assignee}",
        f"- **时间安排**：{schedule}",
        f"- **验收要求**：{standard}　<font color='grey'>（{review_label}）</font>",
    ])
    extras: list[dict[str, Any]] = []
    drawer_lines = [ln for ln in (f"日程策略：{route_lbl}" if route_lbl else "", str(sync_line or "")) if ln]
    if drawer_lines:
        drawer_title = "⏳ 正在后台同步日程与通知…" if "⏳" in str(sync_line) else "✓ 日程与提醒已就绪（点击查看明细）"
        extras.append(schema2_collapsible_drawer(drawer_title, "\n".join(drawer_lines), element_id="l3_sync_drawer"))
    ob_id = str(ob.get("obligation_id") or "").strip()
    if ob_id and ob.get("state") not in ("COMPLETED", "CANCELLED"):
        extras.append(
            schema2_callback_button(
                cancel_button_text,
                primary=False,
                value=l3_action_value("l3_cancel_obligation", obligation_id=ob_id),
            )
        )
    return build_schema2_form_card(
        title=f"✓ L3 已立项｜{title_pb}",
        intro_markdown=intro,
        form_name="l3_committed_readonly",
        fields=[],
        buttons=[],
        template=template,
        extra_elements=extras,
    )


def build_polyphonic_growth_report_card(
    *,
    title: str,
    subtitle: str,
    metrics: list[tuple[str, str]],
    highlights: list[str],
    detail_markdown: str = "",
    template: str = "wathet",
) -> dict[str, Any]:
    """Schema 2.0 Polyphonic 3-layer report card: trisect metric capsule + highlights + collapsed evidence drawer."""
    elements: list[dict[str, Any]] = []
    if subtitle:
        elements.append({"tag": "markdown", "content": f"<font color='grey'>{subtitle[:180]}</font>"})
    if metrics:
        mode = "trisect" if len(metrics) >= 3 else "bisect"
        elements.append(schema2_capsule_columns(list(metrics[:3]), flex_mode=mode))
    clean_hl = [f"- {h.lstrip('-• ').strip()}" for h in highlights if str(h or "").strip()]
    if clean_hl:
        elements.append({"tag": "markdown", "content": "\n".join(clean_hl)[:2400]})
    if str(detail_markdown or "").strip():
        elements.append(schema2_collapsible_drawer("展开逐项轨迹与记忆依据", detail_markdown, element_id="report_evidence_drawer"))
    return {
        "schema": "2.0",
        "header": {"template": template, "title": {"tag": "plain_text", "content": str(title)[:80]}},
        "body": {"elements": elements},
    }


def build_l3_cancelled_receipt_card(draft: dict[str, Any], *, template: str = "grey") -> dict[str, Any]:
    """Read-only grey card confirming cancellation of an L3 draft."""
    d = draft if isinstance(draft, dict) else {}
    title_pb = str(d.get("playbook_title") or "履约督办契约")
    assignee = str(d.get("assignee_name") or d.get("assignee_open_id") or "")
    intro = f"- **执行成员**：{assignee}\n- **当前状态**：已取消该立项草案，不会向成员下发任务或创建日程。"
    return build_schema2_form_card(
        title=f"已取消立项｜{title_pb}",
        intro_markdown=intro,
        form_name="l3_cancelled_readonly",
        fields=[],
        buttons=[],
        template=template,
    )


def build_l3_obligation_cancelled_card(
    obligation: dict[str, Any],
    *,
    sync_line: str = "",
    template: str = "grey",
) -> dict[str, Any]:
    """Read-only grey card confirming cancellation of a committed L3 obligation and Feishu calendar cleanup."""
    ob = obligation if isinstance(obligation, dict) else {}
    title_pb = str(ob.get("task_title") or ob.get("playbook_title") or "履约督办契约")
    assignee = str(ob.get("assignee_name") or ob.get("assignee_open_id") or "")
    schedule = str(ob.get("schedule_brief") or ob.get("schedule_mode") or "")
    lines = [
        f"- **执行成员**：{assignee}",
        f"- **原定时间**：{schedule}",
        "- **当前状态**：已撤销事项，状态机已停止后续唤醒催办",
    ]
    if sync_line:
        lines.append("")
        lines.append(str(sync_line))
    return build_schema2_form_card(
        title=f"已撤销事项｜{title_pb}",
        intro_markdown="\n".join(lines),
        form_name="l3_obligation_cancelled_readonly",
        fields=[],
        buttons=[],
        template=template,
    )


def build_l3_member_acked_card(
    obligation: dict[str, Any],
    *,
    sync_line: str = "",
    template: str = "green",
) -> dict[str, Any]:
    """Read-only green card confirming member receipt of an L3 obligation (iOS-safe bullet rows)."""
    ob = obligation if isinstance(obligation, dict) else {}
    title_pb = str(ob.get("playbook_title") or "履约任务")
    lines = [
        f"- **任务目标**：{str(ob.get('goal') or title_pb)}",
        f"- **时间安排**：{str(ob.get('schedule_brief') or '按约定时间执行')}",
        f"- **通关标准**：{str(ob.get('pass_standard_text') or '')}",
    ]
    if sync_line:
        lines.append("")
        lines.append(str(sync_line))
    return build_schema2_form_card(
        title=f"✓ 已确认收到任务标准｜{title_pb}",
        intro_markdown="\n".join(lines),
        form_name="l3_member_acked_readonly",
        fields=[],
        buttons=[],
        template=template,
    )


def build_l3_review_decided_card(
    obligation: dict[str, Any],
    *,
    approved: bool,
    note: str = "",
    sync_line: str = "",
) -> dict[str, Any]:
    """Read-only green/orange card recording the leader's PassGate review decision."""
    ob = obligation if isinstance(obligation, dict) else {}
    assignee = str(ob.get("assignee_name") or ob.get("assignee_open_id") or "")
    title = f"✓ 已批准通关｜{assignee}" if approved else f"已退回要求补交｜{assignee}"
    lines = [f"- **任务**：{str(ob.get('playbook_title') or '')}"]
    if str(note or "").strip():
        lines.append(f"- **审批说明**：{str(note).strip()[:400]}")
    if sync_line:
        lines.append("")
        lines.append(str(sync_line))
    return build_schema2_form_card(
        title=title,
        intro_markdown="\n".join(lines),
        form_name="l3_review_decided_readonly",
        fields=[],
        buttons=[],
        template="green" if approved else "orange",
    )


def build_redeliver_saved_reply_card(*, work_id: str, work_revision: int) -> dict[str, Any]:
    """Orange recovery card offering zero-recompute one-click redelivery of a locally saved M11 reply."""
    btn = schema2_callback_button(
        "重新投递本条回答（无需重算）",
        primary=True,
        value={
            "kind": "REDELIVER_SAVED_REPLY",
            "work_id": str(work_id),
            "work_revision": int(work_revision),
        },
    )
    return build_schema2_form_card(
        title="回答已保存 · 可直接补发",
        intro_markdown=(
            "刚才推送回复时遇到短暂网络波动，本条回答已完整保存在本地账本中，无需重新推理。\n"
            "点击下方按钮即可直接补发原回答："
        ),
        form_name="redeliver_saved_reply_form",
        fields=[],
        buttons=[],
        template="orange",
        extra_elements=[btn],
    )


def build_l3_leader_review_card(*, obligation: dict[str, Any], body_text: str, messages: dict[str, Any],
                                episode_work_id: str) -> dict[str, Any]:
    fields = [schema2_input("review_note", placeholder=messages.get("review_return", ""), max_length=800)]
    buttons = [
        schema2_submit_button("l3_review_approve", text=messages.get("review_approve", "OK"),
                              value=l3_action_value("l3_leader_approve", obligation_id=obligation["obligation_id"],
                                                    episode_work_id=episode_work_id)),
        schema2_submit_button("l3_review_return", text=messages.get("review_return", "Return"), primary=False,
                              value=l3_action_value("l3_leader_return", obligation_id=obligation["obligation_id"],
                                                    episode_work_id=episode_work_id)),
    ]
    return build_schema2_form_card(
        title=messages.get("review_card_title", "").format(assignee_name=obligation.get("assignee_name") or "",
                                                           playbook_title=obligation.get("playbook_title") or ""),
        intro_markdown=body_text, form_name="l3_review_form", fields=fields, buttons=buttons, template="purple")


def build_l3_group_rollup_card(*, title: str, lines: list[str]) -> dict[str, Any]:
    formatted = [ln if ln.lstrip().startswith(("-", "*")) else f"- {ln}" for ln in lines if str(ln or "").strip()]
    return build_schema2_form_card(title=title, intro_markdown="\n".join(formatted), form_name="l3_rollup_form",
                                   fields=[], buttons=[], template="green")


def build_l3_team_schedule_board_card(
    *,
    title: str,
    today_key: str,
    tomorrow_key: str,
    today_lines: list[str],
    tomorrow_lines: list[str],
    updated_hhmm: str,
    refresh_label: str = "刷新今日/明日看板",
    detail_markdown: str = "",
) -> dict[str, Any]:
    """Strategy C single daily in-place CARD_PATCH study-group dashboard grouped by member without noisy symbols."""
    t_rows = today_lines or ["- 今日暂无待执行的任务安排"]
    m_rows = tomorrow_lines or ["- 明日暂无已排期的课程、会议或打卡预告"]
    sections = [
        f"**今日任务与日程（{today_key}）**",
        *t_rows,
        "",
        f"**明日日程预告（{tomorrow_key}）**",
        *m_rows,
        "",
        f"最近同步：{updated_hhmm}（全天同卡原地刷新，飞书工作室共享日历已同步）",
    ]
    board_id = "l3b_" + str(today_key).replace("-", "")
    detail_txt = str(detail_markdown or "").strip()
    drawers = [schema2_collapsible_drawer("展开原始排期台账", detail_txt, element_id="l3_board_ledger_drawer")] * bool(detail_txt)
    btn = schema2_callback_button(
        refresh_label,
        primary=False,
        value=l3_action_value("l3_refresh_group_board", board_id=board_id),
    )
    return build_schema2_form_card(
        title=title,
        intro_markdown="\n".join(sections),
        form_name="l3_team_schedule_board",
        fields=[],
        buttons=[],
        template="wathet",
        extra_elements=[*drawers, btn],
    )


def build_feedback_supplement_form(*, work_id: str, work_revision: int, outbox_id: str,
                                   labels: tuple[str, ...] | list[str], placeholder: str) -> dict[str, Any]:
    """DEF-01: dual-score feedback ``form`` with ``feedback_supplement`` input and submit rating buttons."""
    buttons = [
        schema2_submit_button(f"feedback_submit_{idx}", text=label, primary=idx == 0, value={
            "kind": "REGISTERED_WORK_FEEDBACK", "work_id": work_id, "work_revision": int(work_revision),
            "outbox_id": outbox_id, "feedback": label})
        for idx, label in enumerate(labels)
    ]
    return {"tag": "form", "name": "feedback_detail_form",
            "elements": [schema2_input("feedback_supplement", placeholder=placeholder, max_length=1000), *buttons]}


L3_BATCH_CANCEL_CARD_KIND = "L3_BATCH_CANCEL_OBLIGATIONS"


def _format_batch_cancel_item_line(idx: int, item: dict[str, Any]) -> str:
    who = str(item.get("assignee_name") or item.get("target_name") or "本人").strip()
    title = str(item.get("title") or item.get("task_title") or item.get("playbook_title") or "提醒日程").strip()
    sched = str(item.get("schedule_brief") or item.get("schedule_mode") or "活跃提醒").strip()
    has_cal = bool(str(item.get("calendar_event_id") or "").strip())
    cal_tag = "已关联飞书日历（将同步删除）" if has_cal else "仅本地督办/提醒（将同步停止）"
    return f"{idx}. **{who}** ｜ {title} ｜ 原定：{sched} ｜ {cal_tag}"


def build_l3_batch_cancel_confirm_card(
    *,
    items: list[dict[str, Any]],
    obligation_ids: list[str] | tuple[str, ...],
    draft_ids: list[str] | tuple[str, ...] = (),
    reminder_ids: list[str] | tuple[str, ...] = (),
    operator_open_id: str = "",
    target_names: list[str] | tuple[str, ...] = (),
) -> dict[str, Any]:
    """Build Schema 2.0 batch schedule/reminder clear confirmation card (sole primary button, zero emoji)."""
    ob_ids = [str(x).strip() for x in obligation_ids if str(x).strip()]
    dr_ids = [str(x).strip() for x in draft_ids if str(x).strip()]
    rem_ids = [str(x).strip() for x in reminder_ids if str(x).strip()]
    total = len(ob_ids) + len(dr_ids) + len(rem_ids)
    who_line = "、".join([str(n).strip() for n in target_names if str(n).strip()]) or "相关成员"
    detail_rows = [_format_batch_cancel_item_line(i + 1, row) for i, row in enumerate(items[:20])]
    if len(items) > 20:
        detail_rows.append(f"... 另有 {len(items) - 20} 项活跃提醒与日程将一并清除关闭。")
    intro = "\n".join([
        f"已检索到 **{who_line}** 名下共 **{total}** 项待清除的活跃提醒与日程：",
        "",
        *(detail_rows or ["- 共计待清除活跃事项"]),
        "",
        "点击下方确认按钮后，将立即调用飞书日历删除接口并停止后续督办提醒：",
    ])
    base_val = {
        "kind": L3_BATCH_CANCEL_CARD_KIND,
        "obligation_ids": ob_ids,
        "draft_ids": dr_ids,
        "reminder_ids": rem_ids,
        "operator_open_id": str(operator_open_id or "").strip(),
    }
    btn_confirm = schema2_callback_button(
        "确认全部清除关闭",
        primary=True,
        value=dict(base_val, action_kind="l3_batch_cancel_confirm"),
    )
    btn_abort = schema2_callback_button(
        "暂不清除",
        primary=False,
        value=dict(base_val, action_kind="l3_batch_cancel_abort"),
    )
    return build_schema2_form_card(
        title=f"批量清除飞书提醒与日程确认（共 {total} 项）",
        intro_markdown=intro,
        form_name="l3_batch_cancel_confirm",
        fields=[],
        buttons=[],
        template="orange",
        extra_elements=[btn_confirm, btn_abort],
    )


def build_l3_batch_cancelled_receipt_card(
    *,
    cancelled_count: int,
    calendar_cancelled_count: int = 0,
    cancelled_titles: list[str] | tuple[str, ...] = (),
    aborted: bool = False,
    now_ms: int | None = None,
) -> dict[str, Any]:
    """Build greyed read-only Schema 2.0 PATCH receipt after batch cancel confirmation or abort."""
    if aborted:
        return build_greyed_out_patch_card(
            original_title="已暂不清除提醒与飞书日程",
            chosen_label="暂不清除（保持现有提醒与日程不变）",
            now_ms=now_ms,
            template="grey",
        )
    summary = f"已全部清除关闭 {int(cancelled_count)} 项提醒与飞书日程"
    cal_note = f"（其中 {int(calendar_cancelled_count)} 项已同步删除飞书日历日程）" if int(calendar_cancelled_count) > 0 else "（已停止全部本地督办与定时提醒）"
    titles_txt = "；".join([str(t).strip() for t in cancelled_titles[:12] if str(t).strip()])
    body = f"{summary}{cal_note}" + (f"\n已清除清单：{titles_txt}" if titles_txt else "")
    return build_greyed_out_patch_card(
        original_title=summary,
        chosen_label=summary,
        body_text=body,
        now_ms=now_ms,
        template="grey",
    )
