"""DSH-Aligned Micro-Kernel Plugin Bus, Panoramic Toolbench, ToolBatchExecutor & HandleBus.

Cleanly separates:
1. `HARNESS_CORE`: 6 built-in cognitive primitives (`context.search`, `memory.save`,
   `toolbox.unlock`, `plan.map`, `clock.reveal_timeline`, `subtasks.split`).
2. `HARNESS_CHANNEL_UX`: 2 channel/P2P/Group interaction plugins (`feishu.react`, `card.propose`).
3. `WORKSPACE_BUSINESS`: Encapsulated business drawer plugins (`DOC_READER`, `KNOWLEDGE_BASE`,
   `PYTHON_SANDBOX`, `STUDIO_DASHBOARD`, `TUTOR`, `OFFICE_EXPORT`), each bundling its own
   tool refs, prompt guide, result types, and semantic exemplars for the Panoramic Toolbench.
4. `ToolBatchExecutor`: Tier-ordered (`TIER_1_STATE_SAVE -> TIER_2_DRAWER_UNLOCK -> TIER_4_CHANNEL_TERMINAL`)
   single-turn atomic execution so `[feishu.react, memory.save]` and `[memory.save, feishu.react]`
   never drop `memory.save` or trigger a cache-busting second 35B pass.
5. `HandleBus` (`HANDLE_CONTRACT_TABLE`): Unified contract across all 10 short handle families
   (`CTX`, `HL`, `SUM`, `MSG`, `OUT`, `WM:`, `E`, `ATT`, `ASSET`, `WRK`).
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import pathlib
import re
from typing import Any, Callable


PLUGIN_BUS_SCHEMA = "XUANWU_HARNESS_PLUGIN_BUS_V1"

LAYER_HARNESS_CORE = "HARNESS_CORE"
LAYER_HARNESS_CHANNEL_UX = "HARNESS_CHANNEL_UX"
LAYER_WORKSPACE_BUSINESS = "WORKSPACE_BUSINESS"
LAYER_L3_KERNEL = "L3_KERNEL"
LAYER_L4_SKILL = "L4_SKILL"
LAYER_STATE_TRIGGERS = "STATE_TRIGGERS"
LAYER_PERSONAL_MEMORY = "PERSONAL_MEMORY"

TIER_1_STATE_SAVE = 10
TIER_2_DRAWER_UNLOCK = 20
TIER_3_READ_OR_PLAN = 30
TIER_4_CHANNEL_TERMINAL = 40


@dataclass(frozen=True)
class HandleFamilyContract:
    """Single source of truth for one short handle prefix across Registry, Desk, Receipts & Pinning."""

    prefix: str
    kind: str
    pin_mode: str  # "NATIVE_NEXT_CALL" | "CONTEXT_RETAIN" | "DESK_ONLY"
    expandable_in_search: bool
    badge_group: str = ""  # "FILE" | "WORK" | "ARCHIVE" | ""
    description_zh: str = ""


HANDLE_CONTRACT_TABLE: dict[str, HandleFamilyContract] = {
    "E": HandleFamilyContract("E", "OBSERVATION", "NATIVE_NEXT_CALL", True, "", "已执行工具观测回执"),
    "WM:": HandleFamilyContract("WM:", "WORK_MEMORY", "NATIVE_NEXT_CALL", False, "", "当前工单持久化工作记忆"),
    "MSG": HandleFamilyContract("MSG", "RAW_MESSAGE", "NATIVE_NEXT_CALL", True, "ARCHIVE", "L1 历史原始消息短号牌"),
    "CTX": HandleFamilyContract("CTX", "CONTEXT_EPOCH", "CONTEXT_RETAIN", True, "ARCHIVE", "上下文纪元留号（双侧问答回编译）"),
    "HL": HandleFamilyContract("HL", "EPISODIC_HIGHLIGHT", "CONTEXT_RETAIN", True, "ARCHIVE", "近期高光/表情备忘留号"),
    "SUM": HandleFamilyContract("SUM", "F0_SUMMARY", "CONTEXT_RETAIN", True, "ARCHIVE", "F0 话题派生摘要短号牌"),
    "OUT": HandleFamilyContract("OUT", "MODEL_OUTPUT", "CONTEXT_RETAIN", True, "ARCHIVE", "玄武历史回复原文短号牌"),
    "ATT": HandleFamilyContract("ATT", "ATTACHMENT_OCCURRENCE", "CONTEXT_RETAIN", True, "FILE", "聊天历史附件短号牌（L3 新旧凭证 OCR 留号）"),
    "ASSET": HandleFamilyContract("ASSET", "SHARED_ASSET", "DESK_ONLY", True, "FILE", "工作室共享资产文件短号牌"),
    "WRK": HandleFamilyContract("WRK", "RELATED_WORK", "CONTEXT_RETAIN", True, "WORK", "关联工单档案短号牌（L3 跨代血缘留号）"),
    "SKL": HandleFamilyContract("SKL", "L4_SKILL_CATALOG", "CONTEXT_RETAIN", True, "", "L4 渐进技能目录短号牌（skill.load 展开 L1/L2）"),
    "LTM": HandleFamilyContract("LTM", "LONG_TERM_MEMORY_FACET", "CONTEXT_RETAIN", True, "", "自然人金库渐进长期记忆切面短号牌"),
    "CBR": HandleFamilyContract("CBR", "CONTINUITY_BRIDGE", "CONTEXT_RETAIN", True, "ARCHIVE", "F0 跨层拓扑连续桥短号牌"),
    "MCP": HandleFamilyContract("MCP", "EXTERNAL_MCP_EVIDENCE", "CONTEXT_RETAIN", True, "ARCHIVE", "外部 MCP 插件受控切片短号牌（污点隔离态）"),
    "FLT": HandleFamilyContract("FLT", "FAULT_RECEIPT", "CONTEXT_RETAIN", True, "ARCHIVE", "内核防爆舱壁故障回执短号牌"),
}


@dataclass(frozen=True)
class DrawerPluginSpec:
    """Self-contained Workspace Business Drawer Plugin mounted onto the Panoramic Toolbench."""

    drawer_id: str
    title_zh: str
    summary_zh: str
    tool_refs: tuple[str, ...]
    prompt_facet_file: str = ""
    fallback_guide_zh: str = ""
    semantic_exemplars: tuple[str, ...] = ()
    result_types: tuple[str, ...] = ()
    layer: str = LAYER_WORKSPACE_BUSINESS


@dataclass(frozen=True)
class BuiltinToolSpec:
    """Metadata for a Harness built-in primitive or channel UX plugin tool."""

    tool_name: str
    layer: str
    execution_tier: int
    summary_zh: str
    is_terminal_action: bool = False


HARNESS_BUILTIN_TOOLS: dict[str, BuiltinToolSpec] = {
    "context.search": BuiltinToolSpec("context.search", LAYER_HARNESS_CORE, TIER_3_READ_OR_PLAN, "检索/回编译上下文纪元 CTX*、高光 HL*、F0 摘要 SUM*、原话 MSG*/OUT*、工单 WRK* 与附件 ATT*"),
    "memory.save": BuiltinToolSpec("memory.save", LAYER_HARNESS_CORE, TIER_1_STATE_SAVE, "将阶段结论、关键参数或随手备忘持久化保存为 WM:* 工作记忆"),
    "toolbox.unlock": BuiltinToolSpec("toolbox.unlock", LAYER_HARNESS_CORE, TIER_2_DRAWER_UNLOCK, "从全景工具台按需解锁并挂载 Workspace 业务工具抽屉"),
    "plan.map": BuiltinToolSpec("plan.map", LAYER_HARNESS_CORE, TIER_3_READ_OR_PLAN, "为多文档或多阶段复杂推理建立受托管的 MAP 执行地图"),
    "clock.reveal_timeline": BuiltinToolSpec("clock.reveal_timeline", LAYER_HARNESS_CORE, TIER_3_READ_OR_PLAN, "零副作用显影当前工单或话题精确时间轴"),
    "subtasks.split": BuiltinToolSpec("subtasks.split", LAYER_HARNESS_CORE, TIER_3_READ_OR_PLAN, "将单轮复合多问拆解为有序微步逐一核验"),
    "feishu.react": BuiltinToolSpec("feishu.react", LAYER_HARNESS_CHANNEL_UX, TIER_4_CHANNEL_TERMINAL, "在飞书原消息贴表情（OK/THUMBSUP/HEART 等）轻量确认或配合备忘收口", is_terminal_action=True),
    "card.propose": BuiltinToolSpec("card.propose", LAYER_HARNESS_CHANNEL_UX, TIER_4_CHANNEL_TERMINAL, "发起飞书交互卡片（任务提醒确认卡、重发历史文件下载卡、消歧选择卡）", is_terminal_action=True),
    "skill.load": BuiltinToolSpec("skill.load", LAYER_L4_SKILL, TIER_3_READ_OR_PLAN, "三层渐进加载个人/工作室/内置 L4 SKILL.md（L0->L1<=900t->L2切片）"),
    "skill.create": BuiltinToolSpec("skill.create", LAYER_L4_SKILL, TIER_1_STATE_SAVE, "遵循 system_skill_creator_spec 创建个人或工作室共享 L4 SKILL.md（受 Gate 4 与公网污点拦截）"),
    "important.mark": BuiltinToolSpec("important.mark", LAYER_STATE_TRIGGERS, TIER_1_STATE_SAVE, "为话题内目标 L1 消息或附件补打临时重要烙印 IMP_*（L1 raw 原文零篡改）"),
    "checkin.register_topic": BuiltinToolSpec("checkin.register_topic", LAYER_STATE_TRIGGERS, TIER_1_STATE_SAVE, "将当前群话题登记为成员本周打卡话题并绑定母 L3 任务血缘"),
    "memory.patch": BuiltinToolSpec("memory.patch", LAYER_PERSONAL_MEMORY, TIER_1_STATE_SAVE, "在本人私聊（M03 隔离金库）中按行读取或维护个人 MEMORY.md 动态习得记忆（USER_EDIT 锁定项受主权保护）"),
    "style.patch": BuiltinToolSpec("style.patch", LAYER_PERSONAL_MEMORY, TIER_1_STATE_SAVE, "个人版专属可插拔工具（仅 PERSONAL 模式本人私聊）：按指令读取或维护 STYLE.md 中的 AI 自身表达风格（企业版禁用）"),
    "report.generate": BuiltinToolSpec("report.generate", LAYER_STATE_TRIGGERS, TIER_3_READ_OR_PLAN, "多视角生成个人成长日报/周报、群内公开协同进度播报或主理人全员逐人周报并投递 Schema 2.0 复调报告卡"),
}


WORKSPACE_BUSINESS_DRAWERS: dict[str, DrawerPluginSpec] = {
    "DOC_READER": DrawerPluginSpec(
        drawer_id="DOC_READER",
        title_zh="原生文档精读台",
        summary_zh="挂载并精读 PDF/Word/Excel/PPT/Markdown/曲谱/音频附件（mount-native-document -> read-native-document）",
        tool_refs=("mount-native-document", "read-document-method", "search-native-documents", "read-native-document"),
        prompt_facet_file="07_doc_progressive_reading_v2.md",
        fallback_guide_zh="先用 mount-native-document 挂载附件获取结构骨架，再用 read-native-document 按页/行/工作表区间精读，严禁未读正文臆造数据。",
        semantic_exemplars=(
            "帮我打开阅读这份PDF文档、Word合同、Excel表格或PPT报告里的具体章节和数据",
            "精读刚才上传的附件文件内容，核对里面的条款、公式和表格数字",
            "查看曲谱小节、音频波形或Markdown技术文档的具体段落",
        ),
        result_types=("DocumentMount", "DocumentEvidence", "TextSnapshot", "StructureReport"),
    ),
    "KNOWLEDGE_BASE": DrawerPluginSpec(
        drawer_id="KNOWLEDGE_BASE",
        title_zh="工作室长期知识库",
        summary_zh="跨项目检索逆熵工作室已入库的规章规范、历史沉淀资料与参考库（search-file-knowledge / context.search(lane='KNOWLEDGE')）",
        tool_refs=("search-file-knowledge",),
        prompt_facet_file="",
        fallback_guide_zh="通过 search-file-knowledge 或 context.search(lane='KNOWLEDGE', query=...) 检索长期知识库，命中附件后可进一步解锁 DOC_READER 精读或用 card.propose 重发下载。",
        semantic_exemplars=(
            "查一下工作室知识库里的架构规范、规章制度和参考手册",
            "搜索以前归档在知识库里的技术文档和沉淀标准",
        ),
        result_types=("WorkArchiveDirectory",),
    ),
    "PYTHON_SANDBOX": DrawerPluginSpec(
        drawer_id="PYTHON_SANDBOX",
        title_zh="受控代码计算沙盒",
        summary_zh="执行确定性数学统计、复杂公式验算与结构化数据处理（run-current-source / read-code-attachment / read-run-output）",
        tool_refs=("run-current-source", "read-code-attachment", "read-run-output"),
        prompt_facet_file="10_sandbox_and_office_delivery_v2.md",
        fallback_guide_zh="调用 run-current-source / read-code-attachment 运行受控 Python 脚本验算数值与统计指标，将精确输出作为回答依据。",
        semantic_exemplars=(
            "用Python代码沙盒帮我精确计算这组财务数据、回归统计、矩阵或复杂数学公式",
            "跑一段Python脚本验证算法输出、数据汇总或批量核算结果",
        ),
        result_types=("CodeLocators", "TextSnapshot"),
    ),
    "STUDIO_DASHBOARD": DrawerPluginSpec(
        drawer_id="STUDIO_DASHBOARD",
        title_zh="工作室任务与项目看板",
        summary_zh="只读查询工作室成员活跃任务、待办进度、截止时间与部门看板（read-registered-dashboard）",
        tool_refs=("read-registered-dashboard",),
        prompt_facet_file="",
        fallback_guide_zh="调用 read-registered-dashboard 查看当前活跃任务与项目进度；如需新建/指派任务或提醒，请先用 memory.save 记录草案再调 card.propose(TASK_OR_REMINDER)。",
        semantic_exemplars=(
            "查看逆熵工作室现在的任务看板、项目进度和大家手头的待办事项",
            "查一下目前有哪些未完成的指派任务、截止日期和周报排期",
        ),
        result_types=("TextSnapshot",),
    ),
    "TUTOR": DrawerPluginSpec(
        drawer_id="TUTOR",
        title_zh="个性化教学与学情辅导台",
        summary_zh="读取学员课程上下文、历史错题反馈与学习掌握度状态（tutor.read_context / tutor.read_feedback / learning.read_state）",
        tool_refs=("tutor.read_context", "tutor.read_feedback", "learning.read_state"),
        prompt_facet_file="09_tutor_and_eval_redlines_v2.md",
        fallback_guide_zh="先调用 tutor.read_context / learning.read_state 读取学员当前课时与薄弱点，再循序渐进给出针对性讲解与练习反馈。",
        semantic_exemplars=(
            "查看学员的Python或A-Level学习进度、课时上下文、历史作业反馈与掌握情况",
            "进入教学辅导模式，结合之前的学情记录讲解这道题",
        ),
        result_types=("TutorContext", "TutorFeedback"),
    ),
    "OFFICE_EXPORT": DrawerPluginSpec(
        drawer_id="OFFICE_EXPORT",
        title_zh="正式文档导出交付台",
        summary_zh="将核验完毕的报告、表格或方案排版导出为正式 PDF/DOCX/XLSX/MD 文件并投递飞书（export-controlled-document）",
        tool_refs=("export-controlled-document",),
        prompt_facet_file="10_sandbox_and_office_delivery_v2.md",
        fallback_guide_zh="确认正文或表格数据完整无误后调用 export-controlled-document(format=..., title=..., body_markdown=...) 生成正式文件并直接发至当前会话。",
        semantic_exemplars=(
            "把整理好的这份方案、报表或清单导出生成正式的PDF、Word docx或Excel xlsx文件发给我下载",
            "打包生成一份可下载的Markdown或Office正式交付文档",
        ),
        result_types=("TextSnapshot",),
    ),
}


_STRIP_FRONTMATTER_RE = re.compile(r"\A---\s*\n.*?\n---\s*\n", re.DOTALL)


class HarnessPluginRegistry:
    """Runtime plugin registry uniting Harness primitives, Channel UX & Workspace Business Drawers.

    v1.0.33.9: kernel-layer plugins (``LAYER_L3_KERNEL``) such as ``L3_OBLIGATION`` are registered in a
    separate lane: they resolve via ``get_drawer``/``drawer_map`` and tail guides, while ``all_drawers``
    keeps returning only Workspace business drawers shown on the Panoramic Toolbench.
    """

    def __init__(self) -> None:
        self._builtins: dict[str, BuiltinToolSpec] = dict(HARNESS_BUILTIN_TOOLS)
        self._drawers: dict[str, DrawerPluginSpec] = dict(WORKSPACE_BUSINESS_DRAWERS)
        self._kernel_plugins: dict[str, DrawerPluginSpec] = {}
        self._hooks: dict[str, list[Callable[..., Any]]] = {}
        self._facet_cache: dict[str, str] = {}

    def register_drawer(self, spec: DrawerPluginSpec) -> DrawerPluginSpec:
        if not isinstance(spec, DrawerPluginSpec) or not spec.drawer_id:
            raise ValueError("DRAWER_PLUGIN_SPEC_REQUIRED")
        lane = self._kernel_plugins if spec.layer == LAYER_L3_KERNEL else self._drawers
        lane[spec.drawer_id] = spec
        return spec

    def kernel_plugins(self) -> tuple[DrawerPluginSpec, ...]:
        return tuple(self._kernel_plugins.values())

    def all_plugins(self) -> tuple[DrawerPluginSpec, ...]:
        return (*self._drawers.values(), *self._kernel_plugins.values())

    def register_hook(self, event_name: str, callback: Callable[..., Any]) -> None:
        if event_name and callable(callback):
            self._hooks.setdefault(event_name, []).append(callback)

    def emit_hook(self, event_name: str, **payload: Any) -> list[Any]:
        results: list[Any] = []
        for cb in self._hooks.get(event_name, ()):
            try:
                results.append(cb(**payload))
            except Exception:
                continue
        return results

    def drawer_map(self) -> dict[str, tuple[str, ...]]:
        return {did: spec.tool_refs for did, spec in (*self._drawers.items(), *self._kernel_plugins.items())}

    def get_drawer(self, drawer_id: str) -> DrawerPluginSpec | None:
        key = str(drawer_id or "").strip()
        return self._drawers.get(key) or self._kernel_plugins.get(key)

    def all_drawers(self) -> tuple[DrawerPluginSpec, ...]:
        return tuple(self._drawers.values())

    def load_drawer_prompt_guide(self, drawer_id: str, prompts_dir: pathlib.Path | None = None) -> str:
        spec = self.get_drawer(drawer_id)
        if spec is None:
            return ""
        if not spec.prompt_facet_file:
            return f"[{spec.drawer_id}｜{spec.title_zh}操作规程] {spec.fallback_guide_zh}"
        cache_key = spec.prompt_facet_file
        if cache_key not in self._facet_cache:
            pdir = prompts_dir or (pathlib.Path(__file__).resolve().parents[1] / "prompts")
            fpath = pdir / spec.prompt_facet_file
            if fpath.is_file():
                raw = fpath.read_text(encoding="utf-8")
                self._facet_cache[cache_key] = _STRIP_FRONTMATTER_RE.sub("", raw, count=1).strip()
            else:
                self._facet_cache[cache_key] = f"[{spec.drawer_id}｜{spec.title_zh}操作规程] {spec.fallback_guide_zh}"
        return self._facet_cache[cache_key]


GLOBAL_PLUGIN_REGISTRY = HarnessPluginRegistry()

L3_OBLIGATION_DRAWER = DrawerPluginSpec(
    drawer_id="L3_OBLIGATION",
    title_zh="L3 履约盯办与凭证验真台",
    summary_zh="跨代血缘还原源头契约单 WRK1/前序督办单 WRK2，核对新旧双语 OCR 凭证 ATT1/ATT2 并执行硬文件 PassGate",
    tool_refs=("read-work-archive",),
    prompt_facet_file="15_l3_lineage_and_passgate_v2.md",
    fallback_guide_zh="按 WRK1 源头标准核对 ATT2 本轮新凭证，对照 ATT1 旧凭证防重放，口头声称完成一律不判通关。",
    semantic_exemplars=(),
    result_types=("WorkArchiveDirectory",),
    layer=LAYER_L3_KERNEL,
)
GLOBAL_PLUGIN_REGISTRY.register_drawer(L3_OBLIGATION_DRAWER)

L4_SKILL_KERNEL_PLUGIN = DrawerPluginSpec(
    drawer_id="L4_SKILL_VAULT",
    title_zh="L4 技能渐进加载与头脑风暴共创台",
    summary_zh="按 L0->L1->L2 渐进展开个人/工作室/内置 SKILL.md，并在头脑风暴后经 Gate 4 校验热生效新技能",
    tool_refs=("skill.load", "skill.create"),
    fallback_guide_zh="先从 tail_delta 的 SKL* L0 目录按需调用 skill.load(level='L1'|'L2')；创建新技能前先加载 system_skill_creator_spec。",
    result_types=("L4SkillTrajectoryObservation",),
    layer=LAYER_L3_KERNEL,
)
STATE_TRIGGERS_KERNEL_PLUGIN = DrawerPluginSpec(
    drawer_id="STATE_TRIGGERS_BRIDGE",
    title_zh="重要消息双路烙印与周打卡状态桥",
    summary_zh="通过 important.mark 补打不可变 L1 指针烙印，通过 checkin.register_topic 登记周打卡话题",
    tool_refs=("important.mark", "checkin.register_topic"),
    fallback_guide_zh="仅存不可变 L1 指针，严禁修改原始消息；每周重点归档话题严禁包含任何 @ 提醒。",
    result_types=("TextSnapshot",),
    layer=LAYER_L3_KERNEL,
)
PERSONAL_MEMORY_KERNEL_PLUGIN = DrawerPluginSpec(
    drawer_id="PERSONAL_MEMORY_VAULT",
    title_zh="M03 隔离个人记忆账本（MEMORY.md）",
    summary_zh="通过 memory.patch 在本人私聊中按行维护动态习得记忆，或通过 card.propose(card_kind='PERSONAL_PREFERENCES_FORM') 发起偏好锁定卡片",
    tool_refs=("memory.patch",),
    fallback_guide_zh="仅限 P2P 私聊生效，群聊物理隔离零注入；USER_EDIT 锁定项仅限成员本人通过偏好卡片或改盘修改。",
    result_types=("PersonalMemoryPatchReceipt",),
    layer=LAYER_L3_KERNEL,
)
GLOBAL_PLUGIN_REGISTRY.register_drawer(L4_SKILL_KERNEL_PLUGIN)
GLOBAL_PLUGIN_REGISTRY.register_drawer(STATE_TRIGGERS_KERNEL_PLUGIN)
GROWTH_PROGRESS_REPORT_KERNEL_PLUGIN = DrawerPluginSpec(
    drawer_id="GROWTH_PROGRESS_REPORTS",
    title_zh="多视角个人成长与工作室进度报告状态机",
    summary_zh="通过 report.generate 生成成员私聊个人成长日报/周报、群内协同进度或主理人工作室全员逐人周报",
    tool_refs=("report.generate",),
    prompt_facet_file="17_multi_perspective_growth_and_progress_reports_v1.md",
    fallback_guide_zh="严格遵守 M03 隐私边界：个人成长报告仅限本人私聊，团队与主理人周报物理排除全部 ROUTE_P_MEMBER_PRIVATE 成员私密提醒。",
    result_types=("GrowthProgressReportReceipt",),
    layer=LAYER_L3_KERNEL,
)
GLOBAL_PLUGIN_REGISTRY.register_drawer(PERSONAL_MEMORY_KERNEL_PLUGIN)
GLOBAL_PLUGIN_REGISTRY.register_drawer(GROWTH_PROGRESS_REPORT_KERNEL_PLUGIN)


def load_l3_handle_role_badges() -> dict[str, str]:
    """Chinese role badges for numeric WRK*/ATT* handles, loaded from ``l3_playbooks_v1.json``."""
    path = pathlib.Path(__file__).resolve().parents[1] / "prompts" / "l3_playbooks_v1.json"
    try:
        return dict(json.loads(path.read_text(encoding="utf-8")).get("handle_role_badges") or {})
    except (OSError, ValueError):
        return {}


def format_l3_numeric_handle_badges(items: list[dict[str, Any]]) -> list[str]:
    """Render ``WRK1【…】`` / ``ATT1【…】`` badges for archive items carrying ``l3_role`` metadata.

    Physical handles keep a pure decimal suffix (``HostHandleRegistry`` invariant); only the
    bracketed Chinese role label is added for the model.
    """
    roles = load_l3_handle_role_badges()
    out: list[str] = []
    wrk_idx = att_idx = 0
    for item in items:
        role = str(item.get("l3_role") or "") if isinstance(item, dict) else ""
        if role in ("origin_contract", "prev_wake_episode"):
            wrk_idx += 1
            out.append(f"WRK{wrk_idx}【{roles.get(role, role)}】={str(item.get('work_id') or '')[:16]}")
        for ev in (item.get("l3_evidence") or ()) if isinstance(item, dict) else ():
            att_idx += 1
            ev_role = str(ev.get("role") or "curr_evidence_ocr")
            out.append(f"ATT{att_idx}【{roles.get(ev_role, ev_role)}】={str(ev.get('sha256_prefix') or '')[:12]}")
    return out


def render_panoramic_toolbench_overview(
    unlocked_drawers: list[str] | tuple[str, ...] | None = (),
    allowed_drawers: frozenset[str] | set[str] | list[str] | tuple[str, ...] | None = None,
) -> str:
    """Render compact bird's-eye Panoramic Toolbench overview bounded by WorkRootEnvelope `allowed_drawers`."""
    unlocked_set = {str(d) for d in (unlocked_drawers or ()) if d}
    allow_set = {str(d).strip().upper() for d in allowed_drawers if str(d).strip()} if allowed_drawers is not None else None
    entries: list[str] = []
    for spec in GLOBAL_PLUGIN_REGISTRY.all_drawers():
        if allow_set is not None and spec.drawer_id.upper() not in allow_set:
            continue
        state_tag = "已挂载桌面" if spec.drawer_id in unlocked_set else "待解锁"
        entries.append(f"{spec.drawer_id}（{spec.title_zh}·{state_tag}：{spec.summary_zh}）")
    return (
        "[全景工具台｜Workspace 业务抽屉总览（可自由组合路径：先 context.search 定位 -> toolbox.unlock 解锁抽屉 -> 调业务工具 -> memory.save 存结论）]\n"
        + "；".join(entries)
    )


def render_unlocked_drawer_tail_guides(
    unlocked_drawers: list[str] | tuple[str, ...] | None = (),
    already_in_system_facets: set[str] | frozenset[str] | tuple[str, ...] = (),
) -> str:
    """Render operational prompt guides for unlocked drawers at message tail (preserving 100% messages[0] KV-Cache)."""
    exposed = {str(x) for x in (already_in_system_facets or ())}
    blocks: list[str] = []
    seen_files: set[str] = set()
    for did in dict.fromkeys(str(d) for d in (unlocked_drawers or ()) if d):
        spec = GLOBAL_PLUGIN_REGISTRY.get_drawer(did)
        if spec is None:
            continue
        stem = spec.prompt_facet_file.replace(".md", "")
        stem_no_num = re.sub(r"^\d+_", "", stem)
        if stem in exposed or stem_no_num in exposed:
            continue
        dedup_key = spec.prompt_facet_file or spec.drawer_id
        if dedup_key in seen_files:
            continue
        seen_files.add(dedup_key)
        guide = GLOBAL_PLUGIN_REGISTRY.load_drawer_prompt_guide(did)
        if guide:
            blocks.append(guide)
    if not blocks:
        return ""
    return "[已解锁 Workspace 业务抽屉操作规程]\n" + "\n\n".join(blocks)


def _resolve_handle_family_key(handle: str) -> str:
    if handle.startswith("WM:"):
        return "WM:"
    if handle.startswith("CBR_"):
        return "CBR"
    return re.sub(r"\d+$", "", handle)


def normalize_pinned_handles_for_next_call(
    raw_pinned: list[str] | tuple[str, ...],
    registry: Any,
) -> tuple[list[str], list[str]]:
    """Classify `pin_for_next` handles via `HANDLE_CONTRACT_TABLE` so `CTX*`/`HL*`/`SUM*`/`OUT*` never crash."""
    native_pins: list[str] = []
    retained_pins: list[str] = []
    by_h = getattr(registry, "_by_handle", {}) or {}
    latest_e = next((k for k in reversed(list(by_h.keys())) if str(k).startswith("E")), None)

    resolve_fn = getattr(registry, "resolve", None)
    for raw_h in raw_pinned:
        h = str(raw_h or "").strip()
        if not h:
            continue
        if callable(resolve_fn):
            entry = resolve_fn(h)
        else:
            entry = by_h.get(h)
        family_key = _resolve_handle_family_key(h)
        contract = HANDLE_CONTRACT_TABLE.get(family_key)
        if contract is None:
            if h in by_h and h.startswith(("E", "WM:", "MSG")) and h not in native_pins:
                native_pins.append(h)
            continue
        if contract.pin_mode == "DESK_ONLY":
            continue
        if contract.pin_mode == "NATIVE_NEXT_CALL":
            if h in by_h and h not in native_pins:
                native_pins.append(h)
            continue
        if h not in retained_pins:
            retained_pins.append(h)
        if isinstance(entry, dict):
            mrefs = entry.get("message_refs") or ([entry["message_ref"]] if entry.get("message_ref") else [])
            matched_msg = next(
                (mk for mk, ment in by_h.items() if str(mk).startswith("MSG") and isinstance(ment, dict) and ment.get("message_ref") in mrefs),
                None,
            )
            if matched_msg and matched_msg not in native_pins:
                native_pins.append(matched_msg)
            elif latest_e and latest_e not in native_pins:
                native_pins.append(latest_e)
    if registry is not None:
        existing_ret = list(getattr(registry, 'retained_context_pins', None) or ())
        for rp in retained_pins[:6]:
            if rp not in existing_ret:
                existing_ret.append(rp)
        registry.retained_context_pins = existing_ret[:6]
    return native_pins[:3], retained_pins[:6]


def _join_archive_and_recall_badges(badges: list[str], res: dict[str, Any]) -> str:
    from xcsoa_runtime.workspace.progressive_recall_state_machine import format_recall_state_machine_badge
    notice = str(res.get("fallback_notice") or "").strip() if isinstance(res, dict) else ""
    parts = [p for p in (notice, ("[可展开归档短号牌: " + ", ".join(badges[:18]) + "]") if badges else "", format_recall_state_machine_badge(res)) if p]
    return ("\n" + "\n".join(parts)) if parts else ""


def format_archive_observation_handle_badges(ob: dict[str, Any]) -> str:
    """Format explicit `[可展开归档短号牌: SUM1=..., MSG1=..., OUT1=...]` badges for `WorkArchiveDirectory` receipts."""
    res = ob.get("result")
    if not isinstance(res, dict) or res.get("archive_schema") != "WORK_ARCHIVE_READ_V1":
        return ""
    items = res.get("items")
    if not isinstance(items, list) or not items:
        return ""
    sum_idx = 0
    msg_idx = 0
    out_idx = 0
    seen_msgs: set[str] = set()
    seen_outs: set[str] = set()
    badges: list[str] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        bid = str(item.get("bundle_id") or "").strip()
        if bid:
            sum_idx += 1
            tag = str(item.get("facet_tag") or item.get("thread_ref") or bid[:12]).strip()[:24]
            badges.append(f"SUM{sum_idx}={tag}")
        mrefs = [str(x) for x in (item.get("message_refs") or ()) if isinstance(x, str) and x]
        single_m = str(item.get("message_ref") or "").strip()
        if single_m and single_m not in mrefs:
            mrefs.append(single_m)
        for mr in mrefs:
            if mr not in seen_msgs:
                seen_msgs.add(mr)
                msg_idx += 1
                if len(badges) < 10:
                    badges.append(f"MSG{msg_idx}={mr[:18]}")
        oids = [str(x) for x in (item.get("assistant_output_ids") or item.get("output_ids") or ()) if isinstance(x, str) and x]
        single_o = str(item.get("expanded_output_id") or item.get("output_id") or "").strip()
        if single_o and single_o not in oids:
            oids.append(single_o)
        for oid in oids:
            if oid not in seen_outs:
                seen_outs.add(oid)
                out_idx += 1
                if len(badges) < 12:
                    badges.append(f"OUT{out_idx}={oid[:16]}")
    badges = badges[:12] + format_l3_numeric_handle_badges(items)[:6]
    return _join_archive_and_recall_badges(badges, res)


COGNITIVE_HINGE_SCHEMA = "XUANWU_COGNITIVE_HINGE_WORKBENCH_V1"


def _normalize_future_call_entry(item: Any, idx: int) -> dict[str, str]:
    if isinstance(item, dict):
        cid = str(item.get("id") or item.get("call_id") or f"F{idx}").strip()
        tool = str(item.get("tool") or item.get("tool_name") or "").strip()
        goal = str(item.get("goal") or item.get("purpose") or item.get("desc") or "").strip()
        return {"id": cid[:32], "tool": tool[:48], "goal": goal[:120]}
    raw = str(item or "").strip()
    return {"id": f"F{idx}", "tool": "", "goal": raw[:120]}


def _hinge_op_plan(state: dict[str, Any], future_calls: list[Any] | None, erase_ids: list[str] | None) -> None:
    del erase_ids
    planned: list[dict[str, str]] = list(state.get("planned_future_calls") or ())
    seen = {str(x.get("id") or "") for x in planned if isinstance(x, dict)}
    for idx, raw in enumerate(future_calls or (), len(planned) + 1):
        entry = _normalize_future_call_entry(raw, idx)
        if entry["id"] not in seen and (entry["tool"] or entry["goal"]):
            planned.append(entry)
            seen.add(entry["id"])
    state["planned_future_calls"] = planned[:8]


def _hinge_op_erase(state: dict[str, Any], future_calls: list[Any] | None, erase_ids: list[str] | None) -> None:
    del future_calls
    targets = {str(x).strip() for x in (erase_ids or ()) if str(x).strip()}
    if not targets:
        return
    kept = [x for x in (state.get("planned_future_calls") or ()) if str(x.get("id") or "") not in targets]
    erased = list(dict.fromkeys([*(state.get("erased_future_ids") or ()), *sorted(targets)]))
    state["planned_future_calls"] = kept
    state["erased_future_ids"] = erased[-16:]


def _hinge_op_sync(state: dict[str, Any], future_calls: list[Any] | None, erase_ids: list[str] | None) -> None:
    if future_calls:
        _hinge_op_plan(state, future_calls, None)
    if erase_ids:
        _hinge_op_erase(state, None, erase_ids)


_HINGE_CALIBRATE_OPS: dict[str, Callable[[dict[str, Any], list[Any] | None, list[str] | None], None]] = {
    "plan": _hinge_op_plan,
    "erase": _hinge_op_erase,
    "sync": _hinge_op_sync,
}


def apply_hinge_calibration(
    work: dict[str, Any],
    *,
    op: str = "sync",
    future_calls: list[Any] | None = None,
    erase_future_ids: list[str] | None = None,
    spotlight_drawers: list[str] | None = None,
    focus_label: str = "",
) -> dict[str, Any]:
    """Pure in-memory <2ms CognitiveHingeWorkbench mutation (plan/erase/sync, 0 elif)."""
    state = work.setdefault(
        "_cognitive_hinge_state",
        {"schema": COGNITIVE_HINGE_SCHEMA, "planned_future_calls": [], "erased_future_ids": [], "spotlight_drawers": [], "focus_label": ""},
    )
    fn = _HINGE_CALIBRATE_OPS.get(str(op or "sync").strip().lower(), _hinge_op_sync)
    fn(state, future_calls, erase_future_ids)
    if spotlight_drawers:
        state["spotlight_drawers"] = list(dict.fromkeys(str(d).strip() for d in spotlight_drawers if str(d).strip()))[:8]
    if focus_label:
        state["focus_label"] = str(focus_label).strip()[:160]
    return state


def _format_hinge_future_queue(state: dict[str, Any]) -> str:
    planned = state.get("planned_future_calls") or ()
    erased = state.get("erased_future_ids") or ()
    items = [
        f"[{x.get('id')}] {(x.get('tool') + ': ' if x.get('tool') else '')}{x.get('goal') or ''}".strip()
        for x in planned if isinstance(x, dict)
    ]
    queue_txt = " -> ".join(items) if items else "无待办预排调用"
    erased_txt = f"（已自我抹除：{','.join(str(e) for e in erased[-4:])}）" if erased else ""
    return f"{queue_txt}{erased_txt}"


def _format_hinge_past_line(w: dict[str, Any]) -> str:
    from xcsoa_runtime.workspace.progressive_recall_state_machine import get_exhausted_recall_channels_for_work
    hist = w.get("_v1043_tool_history") or ()
    past_items = [f"Step{idx}:{h.get('tool', '?')}" for idx, h in enumerate(hist[-5:], 1) if isinstance(h, dict)]
    exhausted = get_exhausted_recall_channels_for_work(w)
    base = " -> ".join(past_items) if past_items else "首步尚未调用工具"
    return base + (f"｜已穷尽通道:{','.join(exhausted)}" if exhausted else "")


def _format_hinge_desk_line(w: dict[str, Any], spotlight_summary: str) -> str:
    from xcsoa_runtime.workspace.progressive_recall_state_machine import get_grayed_tools_for_work
    grayed = get_grayed_tools_for_work(w)
    base = spotlight_summary or "核心底座 archive.search, archive.read"
    return base + (f"｜[⚪已消费置灰·本轮禁重调]:{','.join(grayed)}" if grayed else "")


class CognitiveHingeWorkbench:
    """In-memory <2ms 4-line micro-calibration index workbench rendered into Slot-4."""

    @staticmethod
    def calibrate(
        work: dict[str, Any],
        *,
        op: str = "sync",
        future_calls: list[Any] | None = None,
        erase_future_ids: list[str] | None = None,
        spotlight_drawers: list[str] | None = None,
        focus_label: str = "",
    ) -> dict[str, Any]:
        return apply_hinge_calibration(
            work,
            op=op,
            future_calls=future_calls,
            erase_future_ids=erase_future_ids,
            spotlight_drawers=spotlight_drawers,
            focus_label=focus_label,
        )

    @staticmethod
    def render(
        work: dict[str, Any] | None,
        *,
        spotlight_summary: str = "",
        map_focus: str = "",
        radar_handles: tuple[str, ...] | list[str] = (),
    ) -> str:
        w = work if isinstance(work, dict) else {}
        state = w.get("_cognitive_hinge_state") if isinstance(w.get("_cognitive_hinge_state"), dict) else {}
        focus_base = map_focus or str(state.get("focus_label") or "当前主线")
        focus_txt = focus_base + (f"｜红标句柄:{','.join(str(h) for h in radar_handles[:4])}" if radar_handles else "")
        lines = [
            "[认知铰链微工作台]",
            f"1.【过往轨迹】{_format_hinge_past_line(w)}",
            f"2.【当前焦点 & 宏观粗图】{focus_txt}",
            f"3.【当前短码工具台】{_format_hinge_desk_line(w, spotlight_summary)}",
            f"4.【未来调用队列（可写/可抹）】{_format_hinge_future_queue(state)}",
        ]
        return "\n".join(lines)


class ToolBatchExecutor:
    """Tier-ordered single-turn multi-tool atomic merger (`TIER_1_STATE_SAVE` + `TIER_4_CHANNEL_TERMINAL`)."""

    @classmethod
    def can_batch_atomically(cls, raw_tcs: list[Any]) -> bool:
        if not raw_tcs or len(raw_tcs) < 2:
            return False
        names = {cls._parse_call_args(tc)[0] for tc in raw_tcs if cls._parse_call_args(tc)[0]}
        return ({"memory.save", "feishu.react"} <= names) and (names <= {"memory.save", "feishu.react"})

    @classmethod
    def execute_atomic_pair(
        cls,
        *,
        content_markdown: str,
        raw_tcs: list[Any],
        normalize_single_fn: Callable[[list[Any]], dict[str, Any]] | None = None,
        live_work: dict[str, Any] | None = None,
        wrev: int = 1,
        obs_refs: list[str] | None = None,
    ) -> dict[str, Any] | None:
        from xcsoa_runtime.channels.feishu.feishu_emoji_catalog import normalize_official_feishu_emoji as normalize_feishu_reaction_emoji
        raw_json = cls.try_execute_memory_and_react_batch(
            raw_tcs,
            msg_text=content_markdown,
            proj={},
            live_work=live_work,
            wrev=wrev,
            obs_refs=list(obs_refs or ()),
            sanitize_mem_fn=lambda s: re.sub(r"[^\w\u4e00-\u9fff._-]+", "_", str(s or "").strip())[:64] or "quick_memo",
            normalize_emoji_fn=normalize_feishu_reaction_emoji,
        )
        if raw_json is None:
            return None
        return {"ok": True, "handler_called": True, "decision": json.loads(raw_json)}

    @staticmethod
    def _parse_call_args(tc: Any) -> tuple[str, dict[str, Any]]:
        if not isinstance(tc, dict):
            return "", {}
        fn = tc.get("function") or {}
        name = str(fn.get("name") or "").strip()
        raw = fn.get("arguments") or "{}"
        try:
            parsed = json.loads(raw) if isinstance(raw, str) else dict(raw)
        except Exception:
            parsed = {}
        return name, (parsed if isinstance(parsed, dict) else {})

    @classmethod
    def try_execute_memory_and_react_batch(
        cls,
        raw_tcs: list[Any],
        *,
        msg_text: str,
        proj: dict[str, Any],
        live_work: dict[str, Any] | None,
        wrev: int,
        obs_refs: list[str],
        sanitize_mem_fn: Callable[[str], str],
        normalize_emoji_fn: Callable[[Any], str],
    ) -> str | None:
        if not raw_tcs or len(raw_tcs) < 2:
            return None
        parsed_calls = [cls._parse_call_args(tc) for tc in raw_tcs]
        names = {n for n, _ in parsed_calls if n}
        if not ({"memory.save", "feishu.react"} <= names) or not (names <= {"memory.save", "feishu.react"}):
            return None

        mem_entries: list[tuple[str, str]] = []
        react_args: dict[str, Any] | None = None
        for name, pargs in parsed_calls:
            if name == "memory.save":
                mname = sanitize_mem_fn(str(pargs.get("name") or pargs.get("key") or "quick_memo"))
                raw_body = pargs.get("content") or pargs.get("body") or pargs.get("text") or ""
                mbody = json.dumps(raw_body, ensure_ascii=False) if isinstance(raw_body, (dict, list)) else str(raw_body).strip()
                if mname and mbody:
                    mem_entries.append((mname, mbody))
            elif name == "feishu.react" and react_args is None:
                react_args = pargs

        if not mem_entries or react_args is None:
            return None

        last_name, last_body = mem_entries[-1]
        if isinstance(live_work, dict):
            wm_bodies = live_work.setdefault("_dual_track_wm_bodies", {})
            batched_list = live_work.setdefault("_batched_work_memories", [])
            for mname, mbody in mem_entries:
                wm_bodies[mname] = mbody
                prev_ver = max(
                    (int(item.get("version") or 1) for item in batched_list if isinstance(item, dict) and item.get("name") == mname),
                    default=0,
                )
                batched_list.append({"name": mname, "version": prev_ver + 1, "body": mbody, "work_revision": int(wrev)})
            live_work.setdefault("_batched_emoji_memo_by_rev", {})[str(int(wrev))] = {
                "name": last_name,
                "body": last_body,
                "saved_memory_name": last_name,
                "saved_memory_body": last_body,
            }
            live_work.pop("_dual_track_turn_steps", None)
            live_work.pop("_dual_track_frozen_user_by_rev", None)

        emoji = normalize_emoji_fn(react_args.get("emoji_type"))
        raw_mode = str(react_args.get("reply_mode") or "").strip().upper()
        inline_reply = str(react_args.get("reply_text") or msg_text or "").strip()
        if raw_mode == "REACT_AND_REPLY" and inline_reply:
            eff_mode, ans_body = "REACT_AND_REPLY", inline_reply
        elif raw_mode == "REACT_ONLY" or not inline_reply:
            eff_mode, ans_body = "REACT_ONLY", f"（已记入工作记忆 WM:{last_name} 并通过飞书表情 [{emoji}] 确认记录）"
        else:
            eff_mode, ans_body = "REACT_AND_REPLY", inline_reply

        merged_dec: dict[str, Any] = {
            "kind": "final",
            "answer": ans_body,
            "observation_refs": list(dict.fromkeys(obs_refs)),
            "feishu_reaction": {"emoji_type": emoji, "reply_mode": eff_mode},
        }
        if proj.get("purpose_candidates"):
            merged_dec["purpose_resolution"] = "SELF_CONTAINED" if not merged_dec["observation_refs"] else "CLEAR"
        return json.dumps(merged_dec, ensure_ascii=False)
