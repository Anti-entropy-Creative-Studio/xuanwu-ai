"""Human-readable, zero-ID-leak live Feishu Processing Status Card trace formatter.

Captures sanitized tool action names, target filenames, and human-readable information
scope/owner attribution during `ExecutionLoop` tool execution so Feishu `处理状态` cards
transparently display:
  1. Which tool is being called (`调用了什么工具`)
  2. Which file(s) are being mounted/read (`读取了什么文件`)
  3. Whose information scope/archive is being accessed (`读取了谁的信息库`)
while strictly stripping raw internal identifiers (`mem_`, `ou_`, `om_`, `oc_`, `raw-`, `work-`, paths).
"""
from __future__ import annotations

import json
import pathlib
import re
from typing import Any

_RAW_ID_OR_PATH_RE = re.compile(
    r"(?:\b(?:mem|ou|om|oc|omt|ev|outbox|model|tool|obs06|raw|work)[-_][A-Za-z0-9_-]{4,}\b"
    r"|/Users/\S+|/tmp/\S+|[0-9a-f]{32,64})"
)
_ROLE_SUFFIX_RE = re.compile(r"\s*[\(（]\s*(?:WORK|PERSONAL|MEMBER|BOSS)\s*[\)）]", re.IGNORECASE)

_STATIC_TOOL_LABELS: dict[str, str] = {
    "read-work-archive": "读取历史工作记录",
    "read-work-map": "读取当前任务计划",
    "read-work-memory": "读取工作记忆阶段稿",
    "tool-retrieve-candidates": "混合语义检索话题记忆",
    "tool-retrieve-candidates-hinted": "混合语义检索话题记忆",
    "f0-retrieve-candidates": "混合语义检索话题记忆",
    "f0-retrieve-candidates-hinted": "混合语义检索话题记忆",
    "tool-search": "检索 F0 话题摘要",
    "f0-search": "检索 F0 话题摘要",
    "tool-retrieve": "读取 F0 话题摘要投影",
    "f0-retrieve": "读取 F0 话题摘要投影",
    "tool-raw": "读取原始发言记录",
    "f0-expand-raw": "读取原始发言记录",
    "tool-read-direct-raw": "直读原始发言记录",
    "f0-direct-raw": "直读原始发言记录",
    "tool-read-next-raw-page": "翻页读取原始发言记录",
    "f0-next-raw-page": "翻页读取原始发言记录",
    "search-file-knowledge": "检索文件知识库",
    "mount-native-document": "挂载原生文档并生成粗图",
    "read-document-method": "加载学科精读方法卡",
    "search-native-documents": "跨文档关键词与页码定位",
    "run-current-source": "运行受控沙箱代码校验",
    "read-code-attachment": "读取代码附件源码",
    "read-run-output": "读取沙箱运行输出",
    "export-controlled-document": "生成并导出正式交付文档",
    "read-registered-dashboard": "读取系统运行与人员监控面板",
    "tutor.read_context": "读取教学上下文与作业档案",
    "tutor.read_feedback": "读取历史教学批改反馈",
    "learning.read_state": "读取学员阶段掌握状态",
    "plan": "编排多步认知执行地图（MAP）",
    "work_memory": "归档阶段工作记忆并折叠已完成节点",
    "clock.reveal_timeline": "显影话题时间轴",
    "subtasks.split": "拆解多步执行子任务",
    "public_web.search": "公网隔离沙箱多源检索与切片重排",
    "query-public-knowledge-commons": "公网隔离沙箱多源检索与切片重排",
    "search-public-knowledge": "公网隔离沙箱多源检索与切片重排",
    "public_web.read_snapshot": "分页精读公网隔离缓存切片",
    "read-public-knowledge-snapshot": "分页精读公网隔离缓存切片",
    "archive.read": "读取历史工作与原始发言明细",
    "doc.mount": "挂载原生文档并建立章节粗图",
    "doc.search": "文档内跨页关键词定位",
    "file.redeliver": "提取并重发历史原件附件",
    "export.deliver_file": "生成并导出正式交付文档",
    "memory.save": "归档阶段工作记忆并折叠已完成节点",
    "memory.patch": "更新个人长期记忆档案",
    "memory.patch_personal": "更新个人长期记忆档案",
    "style.patch": "更新模型输出口吻偏好",
    "style.patch_persona": "更新模型输出口吻偏好",
    "plan.propose": "编排多步认知执行地图（MAP）",
    "plan.map": "编排多步认知执行地图（MAP）",
    "plan.control": "调整多步任务节点状态",
    "card.propose": "生成交互确认卡片",
    "feishu.react": "添加飞书表情回执",
    "tutor.submit": "执行教学批改与依据核验",
    "sandbox.run_python": "运行受控沙箱计算校验",
    "dashboard.inspect": "读取系统运行监控面板",
    "dashboard.read": "读取系统运行监控面板",
    "hinge.calibrate": "校准认知铰链与后续调用计划",
    "context.search": "检索话题摘要与历史讨论",
    "toolbox.unlock": "解锁并挂载业务工具抽屉",
    "skill.load": "渐进加载工作室技能规范",
    "skill.create": "编写并保存受控技能规范",
    "important.mark": "标记当前话题关键重要线索",
    "checkin.register_topic": "登记本周成员打卡话题",
    "report.generate": "生成多视角进度播报卡片",
    "knowledge.search": "检索工作室长期知识库",
}

_DOC_OP_LABELS: dict[str, str] = {
    "source_span": "按章节片段精读文档",
    "read": "按章节片段精读文档",
    "span": "按章节片段精读文档",
    "preview": "预览文档结构概览",
    "find": "文档内关键词定位",
    "pdf_block": "精读 PDF 页面版块",
    "aggregate": "汇总表格数值",
    "recalculate": "复算表格公式",
    "layout": "读取表格版面结构",
}


def _clean_person_name(raw_name: Any) -> str:
    if not isinstance(raw_name, str) or not raw_name.strip():
        return ""
    cleaned = _ROLE_SUFFIX_RE.sub("", raw_name).strip()
    cleaned = _RAW_ID_OR_PATH_RE.sub("", cleaned).strip(" ()（）·-:")
    if cleaned in ("WORK", "PERSONAL", "MEMBER", "MODEL", "UNKNOWN"):
        return ""
    return cleaned[:24]


def _clean_filename(raw_filename: Any) -> str:
    if not isinstance(raw_filename, str) or not raw_filename.strip():
        return ""
    base = pathlib.Path(raw_filename.strip()).name
    base = _RAW_ID_OR_PATH_RE.sub("", base).strip()
    if not base or len(base) < 2:
        return ""
    return base[:64]


def _resolve_member_name(controller: Any, work: dict[str, Any], member_id: Any) -> str:
    if not isinstance(member_id, str) or not member_id.strip():
        return ""
    mid = member_id.strip()
    for entry in (work.get("studio_roster") or ()):
        if not isinstance(entry, dict):
            continue
        if mid in (entry.get("internal_member_id"), entry.get("open_id"), entry.get("member_id")):
            nm = _clean_person_name(entry.get("canonical_name") or entry.get("display_name"))
            if nm:
                return nm
    sources = getattr(controller, "sources", None)
    resolver = getattr(sources, "_resolve_member_name", None)
    if callable(resolver):
        try:
            nm = _clean_person_name(resolver(mid))
            if nm:
                return nm
        except Exception:
            pass
    return ""


def _resolve_context_search_status_label(args: dict[str, Any]) -> str:
    exp = [str(x).strip().upper() for x in (args.get("expand_handles") or ()) if str(x).strip()]
    has_past_handle = any(h.startswith(("CTX", "HL", "SUM", "CBR", "WRK")) for h in exp)
    if has_past_handle or bool(args.get("raw_only")):
        return "正在寻找过往的信息，以便更好回答你"
    sc = str(args.get("scope") or "TOPICS").upper()
    mapping = {
        "ATTACHMENTS": "检索会话附件目录",
        "WORKS": "检索历史工作归档",
        "CURRENT_TOPIC": "检索当前话题多人上下文",
        "TOPICS": "正在寻找过往的信息，以便更好回答你",
    }
    return mapping.get(sc, "正在寻找过往的信息，以便更好回答你")


def _resolve_tool_label(tool_ref: str, args: dict[str, Any]) -> str:
    if tool_ref in ("find-work-archive", "archive.search", "context.search"):
        return _resolve_context_search_status_label(args)
    if tool_ref in ("tool-expand-candidate", "f0-expand-candidate", "tool-expand-evidence", "f0-expand-evidence"):
        mode = str(args.get("mode") or "SUMMARY").upper()
        return "核对原始发言记录" if "RAW" in mode else "展开 F0 派生摘要"
    if tool_ref in ("read-native-document", "doc.read"):
        op = str(args.get("operation") or "source_span").lower()
        return _DOC_OP_LABELS.get(op, "精读原生文档")
    if tool_ref in _STATIC_TOOL_LABELS:
        return _STATIC_TOOL_LABELS[tool_ref]
    short = _RAW_ID_OR_PATH_RE.sub("", tool_ref.replace("_", ".")).strip(".")
    return f"调用能力（{short[:28]}）" if short else "调用工具"


def _resolve_bank_label(controller: Any, ctx: Any, target_chat_id: str | None, *, author_id: str | None = None) -> tuple[str, bool]:
    chat_type = getattr(ctx, "chat_type", "") if ctx is not None else ""
    cur_cid = str(getattr(ctx, "conversation_ref", "") or "") if ctx is not None else ""
    cur_mid = str(getattr(ctx, "member_id", "") or "") if ctx is not None else ""
    tcid = str(target_chat_id or "").strip()
    sources = getattr(controller, "sources", None)
    label_fn = getattr(sources, "resolve_scope_display_label", None)
    is_cross_group = bool((tcid and cur_cid and tcid != cur_cid) or (chat_type == "p2p" and author_id and cur_mid and author_id != cur_mid))
    if callable(label_fn) and (tcid or cur_cid):
        try:
            resolved = _RAW_ID_OR_PATH_RE.sub("", str(label_fn(tcid or cur_cid) or "")).strip()
            if resolved:
                is_group_bank = "群" in resolved or is_cross_group or chat_type == "group"
                return resolved, is_group_bank
        except Exception:
            pass
    if is_cross_group:
        return "已授权群共享文件库", True
    if chat_type == "group":
        return "当前群共享信息库", True
    return "当前个人会话信息库", False


def _format_owner_and_bank(owner_name: str, bank_label: str, is_group_bank: bool) -> str:
    if not owner_name:
        return bank_label
    if is_group_bank:
        return f"{owner_name}（{bank_label}）"
    if "的个人会话" in bank_label:
        return bank_label
    return f"{owner_name}的个人会话信息库"


def _lookup_message_file_author_and_chat(
    controller: Any,
    ctx: Any,
    work: dict[str, Any],
    message_id: str,
    ordinal: int | None = None,
) -> tuple[list[str], str, str, str]:
    files: list[str] = []
    author_name = ""
    author_id = ""
    item_chat_id = ""
    for ob in reversed(work.get("observations") or ()):
        if not isinstance(ob, dict) or not isinstance(ob.get("result"), dict):
            continue
        res = ob["result"]
        for doc in (res.get("documents") or ()):
            if isinstance(doc, dict) and str(doc.get("artifact_id") or "").startswith(f"attachment:{message_id}:"):
                fn = _clean_filename(doc.get("filename"))
                if fn and fn not in files:
                    files.append(fn)
                item_chat_id = item_chat_id or str(doc.get("chat_id") or "")
        for item in (res.get("items") or ()):
            if isinstance(item, dict) and item.get("message_ref") == message_id:
                fn = _clean_filename(item.get("filename") or item.get("resource_name") or item.get("title"))
                if fn and "." in fn and fn not in files:
                    files.append(fn)
                author_id = author_id or str(item.get("author") or item.get("member_id") or "")
                author_name = author_name or _clean_person_name(item.get("author_name")) or _resolve_member_name(controller, work, author_id)
                item_chat_id = item_chat_id or str(item.get("chat_id") or "")
    sources = getattr(controller, "sources", None)
    read_msg = getattr(sources, "_read_current_message", None)
    if callable(read_msg) and ctx is not None:
        try:
            row = read_msg(ctx, "chat-current", message_id)
            if isinstance(row, dict):
                author_id = author_id or str(row.get("member_id") or "")
                author_name = author_name or _resolve_member_name(controller, work, author_id)
                item_chat_id = item_chat_id or str(row.get("chat_id") or "")
                resources = ((row.get("origin") or {}).get("resources") or ())
                targets = [resources[ordinal]] if (isinstance(ordinal, int) and 0 <= ordinal < len(resources)) else list(resources)
                for r in targets:
                    if isinstance(r, dict):
                        fn = _clean_filename(r.get("file_name") or r.get("filename"))
                        if fn and fn not in files:
                            files.append(fn)
        except Exception:
            pass
    return files, author_name, author_id, item_chat_id


def _lookup_message_file_and_author(
    controller: Any,
    ctx: Any,
    work: dict[str, Any],
    message_id: str,
    ordinal: int | None = None,
) -> tuple[list[str], str]:
    files, author_name, _, _ = _lookup_message_file_author_and_chat(controller, ctx, work, message_id, ordinal)
    return files, author_name


def _infer_cross_scope_search_label(controller: Any, ctx: Any, args: dict[str, Any]) -> str:
    sources = getattr(controller, "sources", None)
    list_fn = getattr(sources, "list_authorized_peer_scope_labels", None)
    peer_labels: list[str] = []
    if callable(list_fn) and ctx is not None:
        try:
            for lb in (list_fn(ctx) or ()):
                clean = _RAW_ID_OR_PATH_RE.sub("", str(lb or "")).strip()
                if clean and clean not in peer_labels:
                    peer_labels.append(clean)
        except Exception:
            pass
    if peer_labels:
        shown = "、".join(peer_labels[:2])
        peer_part = f"{shown}等 {len(peer_labels)} 个群文件库" if len(peer_labels) > 2 else shown
    else:
        peer_part = "已授权群共享文件库"
    base = f"个人会话文件库 + {peer_part}"
    req_author = _clean_person_name(args.get("author"))
    return f"{base}（筛选发送人：{req_author}）" if req_author else base


def _infer_pre_files_and_scope(
    controller: Any,
    ctx: Any,
    work: dict[str, Any],
    tool_ref: str,
    args: dict[str, Any],
) -> tuple[list[str], str]:
    if "public_web" in tool_ref or "public-knowledge" in tool_ref:
        return [], "外部公开网络（隔离沙箱）"
    chat_type = getattr(ctx, "chat_type", "") if ctx is not None else ""
    if tool_ref == "find-work-archive" and chat_type == "p2p" and (args.get("expand_all") or args.get("scope") == "ATTACHMENTS" and args.get("topic_scope") != "CURRENT_TOPIC"):
        return [], _infer_cross_scope_search_label(controller, ctx, args)

    files: list[str] = []
    owner_name = ""
    author_id = ""
    target_chat_id = ""

    art_id = _extract_primary_artifact_id(args)
    msg_id = str(args.get("message_id") or args.get("message_ref") or "")
    if art_id.startswith("attachment:"):
        parts = art_id.split(":")
        if len(parts) == 3 and parts[2].isdigit():
            f_list, owner_name, author_id, target_chat_id = _lookup_message_file_author_and_chat(
                controller, ctx, work, parts[1], int(parts[2])
            )
            files.extend(f_list)
    elif msg_id:
        f_list, owner_name, author_id, target_chat_id = _lookup_message_file_author_and_chat(
            controller, ctx, work, msg_id
        )
        files.extend(f_list)

    if not owner_name and args.get("work_id"):
        target_wid = str(args["work_id"])
        for ob in reversed(work.get("observations") or ()):
            res = ob.get("result") if isinstance(ob, dict) else None
            for it in ((res or {}).get("items") or () if isinstance(res, dict) else ()):
                if isinstance(it, dict) and it.get("work_id") == target_wid:
                    author_id = str(it.get("author") or "")
                    owner_name = _clean_person_name(it.get("author_name")) or _resolve_member_name(controller, work, author_id)
                    target_chat_id = str(it.get("chat_id") or "")
                    break

    bank_label, is_group_bank = _resolve_bank_label(controller, ctx, target_chat_id, author_id=author_id)
    if not owner_name and not is_group_bank and chat_type == "p2p" and ctx is not None:
        owner_name = _resolve_member_name(controller, work, getattr(ctx, "member_id", None))

    scope_label = _format_owner_and_bank(owner_name, bank_label, is_group_bank)
    return files[:3], scope_label


def _ensure_trace_container(work: dict[str, Any]) -> dict[str, Any]:
    rev = int(work.get("revision", 1))
    cur = work.get("_live_tool_status_trace")
    if not isinstance(cur, dict) or cur.get("revision") != rev:
        cur = {
            "revision": rev,
            "step_count": 0,
            "current_tool": "",
            "current_files": [],
            "current_scope": "",
            "tools": [],
            "files": [],
            "scopes": [],
        }
        work["_live_tool_status_trace"] = cur
    return cur


def _append_unique(target: list[str], items: list[str], *, limit: int = 6) -> None:
    for it in items:
        clean = _RAW_ID_OR_PATH_RE.sub("", str(it or "")).strip()
        if clean and clean not in target and len(target) < limit:
            target.append(clean)


def _extract_primary_artifact_id(args: dict[str, Any]) -> str:
    direct = str(args.get("artifact_id") or "").strip()
    if direct:
        return direct
    aids = args.get("artifact_ids")
    return str(aids[0]).strip() if isinstance(aids, (list, tuple)) and aids else ""


def _resolve_trace_step_cap(work: dict[str, Any], tool_ref: str) -> int:
    from xcsoa_runtime.tessera.execution_loop import resolve_turn_step_budget
    base = resolve_turn_step_budget(work)
    return max(base, 8) if tool_ref in ("plan", "plan.map", "work_memory", "memory.save") else base


def _apply_pre_trace_update(work: dict[str, Any], tool_label: str, files: list[str], scope_label: str, max_steps: int) -> None:
    trace = _ensure_trace_container(work)
    trace["step_count"] = int(trace.get("step_count", 0)) + 1
    trace["max_steps"] = max(int(trace.get("max_steps") or 0), int(max_steps or 6))
    trace["current_tool"] = tool_label
    trace["current_files"] = list(files)
    trace["current_scope"] = scope_label
    _append_unique(trace["tools"], [tool_label], limit=8)
    _append_unique(trace["files"], files, limit=6)
    _append_unique(trace["scopes"], [scope_label], limit=4)


def record_pre_tool_status_trace(controller: Any, ctx: Any, work: Any, decision: Any) -> None:
    """Record human-readable tool/file/scope metadata on `work` right before status card PATCH."""
    if not isinstance(work, dict) or not isinstance(decision, dict):
        return
    try:
        tool_ref = "plan" if decision.get("_ephemeral_map_activated") else str(decision.get("tool_ref") or decision.get("kind") or "")
        raw_args = decision.get("arguments")
        args = json.loads(raw_args) if isinstance(raw_args, str) else (raw_args if isinstance(raw_args, dict) else {})
        args = args if isinstance(args, dict) else {}
        tool_label = _resolve_tool_label(tool_ref, args)
        files, scope_label = _infer_pre_files_and_scope(controller, ctx, work, tool_ref, args)
        max_steps = _resolve_trace_step_cap(work, tool_ref)
        lock = getattr(controller, "lock", None)
        if lock is not None:
            with lock:
                _apply_pre_trace_update(work, tool_label, files, scope_label, max_steps)
        else:
            _apply_pre_trace_update(work, tool_label, files, scope_label, max_steps)
    except Exception:
        return


def record_post_tool_status_trace(controller: Any, ctx: Any, work: Any, decision: Any, observation: Any) -> None:
    """Enrich current tool trace with discovered filenames and owners after tool execution."""
    if not isinstance(work, dict) or not isinstance(observation, dict):
        return
    try:
        res = observation.get("result")
        if not isinstance(res, dict):
            return
        chat_type = getattr(ctx, "chat_type", "") if ctx is not None else ""
        base_bank = "当前群共享信息库" if chat_type == "group" else "当前个人会话信息库"
        found_files: list[str] = []
        found_scopes: list[str] = []

        for doc in (res.get("documents") or ()):
            if isinstance(doc, dict):
                fn = _clean_filename(doc.get("filename"))
                if fn:
                    found_files.append(fn)
                aid = str(doc.get("artifact_id") or "")
                if aid.startswith("attachment:"):
                    parts = aid.split(":")
                    if len(parts) == 3:
                        _, owner, a_id, t_cid = _lookup_message_file_author_and_chat(controller, ctx, work, parts[1])
                        t_cid = str(doc.get("chat_id") or t_cid or "")
                        bank, is_grp = _resolve_bank_label(controller, ctx, t_cid, author_id=a_id)
                        if owner or is_grp:
                            found_scopes.append(_format_owner_and_bank(owner, bank, is_grp))

        for item in (res.get("items") or res.get("candidates") or ()):
            if not isinstance(item, dict):
                continue
            fn = _clean_filename(item.get("filename") or item.get("resource_name"))
            if fn:
                found_files.append(fn)
            if item.get("candidate_kind") == "SHARED_STUDIO_ASSET":
                found_scopes.append("工作室正式共享资产库")
                continue
            a_id = str(item.get("author") or item.get("member_id") or "")
            t_cid = str(item.get("chat_id") or "")
            owner = _clean_person_name(item.get("author_name")) or _resolve_member_name(controller, work, a_id)
            bank, is_grp = _resolve_bank_label(controller, ctx, t_cid, author_id=a_id)
            if owner or (t_cid and is_grp):
                found_scopes.append(_format_owner_and_bank(owner, bank, is_grp))

        lock = getattr(controller, "lock", None)
        if lock is not None:
            with lock:
                trace = _ensure_trace_container(work)
                _append_unique(trace["current_files"], found_files, limit=3)
                _append_unique(trace["files"], found_files, limit=6)
                if found_scopes:
                    trace["current_scope"] = found_scopes[0]
                    if trace["scopes"] == [base_bank]:
                        trace["scopes"].clear()
                    _append_unique(trace["scopes"], found_scopes, limit=4)
        else:
            trace = _ensure_trace_container(work)
            _append_unique(trace["current_files"], found_files, limit=3)
            _append_unique(trace["files"], found_files, limit=6)
            if found_scopes:
                trace["current_scope"] = found_scopes[0]
                if trace["scopes"] == [base_bank]:
                    trace["scopes"].clear()
                _append_unique(trace["scopes"], found_scopes, limit=4)
    except Exception:
        return


def _format_files_inline(files: list[str], *, max_show: int = 2) -> str:
    clean = [f"《{f}》" for f in files if f]
    if not clean:
        return ""
    shown = "、".join(clean[:max_show])
    if len(clean) > max_show:
        return f"{shown} 等 {len(clean)} 份文件"
    return shown


def render_enriched_stage_text(stage: str, *, work: Any = None, default_text: str = "") -> str:
    """Render live tool/file/scope details onto Feishu status card when trace metadata exists."""
    if not isinstance(work, dict):
        return default_text
    trace = work.get("_live_tool_status_trace")
    if not isinstance(trace, dict) or trace.get("revision") != int(work.get("revision", 1)):
        return default_text
    step_no = int(trace.get("step_count") or 0)
    if step_no <= 0:
        return default_text

    cur_tool = _RAW_ID_OR_PATH_RE.sub("", str(trace.get("current_tool") or "")).strip() or "调用工具"
    cur_files = _format_files_inline(list(trace.get("current_files") or ()))
    cur_scope = _RAW_ID_OR_PATH_RE.sub("", str(trace.get("current_scope") or "")).strip()

    if stage in ("tool", "retrieval"):
        head = "正在检索资料" if stage == "retrieval" else "正在调用工具"
        parts = [f"{head}（第 {step_no} 步）：{cur_tool}"]
        if cur_files:
            parts.append(f"文件：{cur_files}")
        if cur_scope:
            parts.append(f"信息库：{cur_scope}")
        return " · ".join(parts)

    if stage == "organizing":
        parts = [f"第 {step_no} 步：{cur_tool}"]
        if cur_files:
            parts.append(f"文件：{cur_files}")
        if cur_scope:
            parts.append(f"信息库：{cur_scope}")
        return f"工具已返回（{' · '.join(parts)}），正在整理回答。"

    if stage == "model":
        return f"已完成前 {step_no} 步取证（最近：{cur_tool}），正在等待模型回答。"

    if stage == "DONE":
        custom_summary = str(work.get("_terminal_status_card_summary") or "").strip() if isinstance(work, dict) else ""
        tools = [_RAW_ID_OR_PATH_RE.sub("", str(t)).strip() for t in (trace.get("tools") or ()) if str(t).strip()]
        if not tools:
            return custom_summary or default_text
        lines = [custom_summary or "已完成处理。", f"• 调用工具：{' → '.join(tools)}"]
        all_files = _format_files_inline(list(trace.get("files") or ()), max_show=3)
        if all_files:
            lines.append(f"• 读取文件：{all_files}")
        scopes = [_RAW_ID_OR_PATH_RE.sub("", str(s)).strip() for s in (trace.get("scopes") or ()) if str(s).strip()]
        if scopes:
            lines.append(f"• 信息库：{'、'.join(scopes)}")
        return "\n".join(lines)

    return default_text


def _build_done_status_trace_card(tools: list[str], all_files: str, scopes: list[str]) -> dict[str, Any]:
    suffix = f" · 查阅 {all_files}" if all_files else " · 点击展开轨迹"
    drawer_title = f"已完成 {len(tools)} 步深度取证{suffix}"
    detail_lines = [f"- **取证步骤**：{' → '.join(tools)}"]
    if all_files:
        detail_lines.append(f"- **查阅文档**：{all_files}")
    if scopes:
        detail_lines.append(f"- **信息范围**：{'、'.join(scopes)}")
    return {
        "schema": "2.0",
        "header": {"template": "grey", "title": {"tag": "plain_text", "content": "思考完成"}},
        "body": {
            "elements": [
                {
                    "tag": "collapsible_panel",
                    "element_id": "deep_trace_drawer",
                    "expanded": False,
                    "background_color": "grey",
                    "padding": "6px 10px 6px 10px",
                    "header": {"title": {"tag": "markdown", "content": drawer_title[:120]}, "background_color": "grey"},
                    "elements": [{"tag": "markdown", "content": "\n".join(detail_lines)[:2200]}],
                }
            ]
        },
    }


def _running_trace_headline(stage: str, step_no: int, cur_tool: str, cur_files: str) -> str:
    file_tail = f" · {cur_files}" if cur_files else ""
    stage_table = {
        "organizing": f"**正在汇整证据并组织回答**{file_tail}",
        "model": f"**已完成前 {step_no} 步取证，正在深入推演回答…**",
    }
    return stage_table.get(stage, f"**{cur_tool}**{file_tail}")


def build_schema2_status_trace_card(request: dict[str, Any]) -> dict[str, Any]:
    """Render Schema 2.0 polyphonic 2-layer progress card (bold primary + notation secondary + DONE drawer)."""
    from xcsoa_runtime.channels.feishu.card_scope_projector import project_processing_status_card_v2
    trace = request.get("status_trace") if isinstance(request.get("status_trace"), dict) else {}
    stage = str(request.get("stage") or "")
    chat_type = str(request.get("chat_type") or "p2p")
    tools = [_RAW_ID_OR_PATH_RE.sub("", str(t)).strip() for t in (trace.get("tools") or ()) if str(t).strip()]
    all_files = _format_files_inline(list(trace.get("files") or ()), max_show=2)
    scopes = [_RAW_ID_OR_PATH_RE.sub("", str(s)).strip() for s in (trace.get("scopes") or ()) if str(s).strip()]
    cur_tool = _RAW_ID_OR_PATH_RE.sub("", str(trace.get("current_tool") or "调用工具")).strip()
    cur_files = _format_files_inline(list(trace.get("current_files") or ()))
    cur_scope = _RAW_ID_OR_PATH_RE.sub("", str(trace.get("current_scope") or "")).strip()
    return project_processing_status_card_v2(
        chat_type=chat_type,
        stage=stage,
        step_no=int(trace.get("step_count") or 0),
        max_steps=int(trace.get("max_steps") or 6),
        current_tool=cur_tool,
        current_files=cur_files,
        current_scope=cur_scope,
        completed_steps=tools,
        all_files=all_files,
        all_scopes=scopes,
        model_role=str(trace.get("model_role") or ""),
        fallback_text=str(request.get("text") or ""),
    )
