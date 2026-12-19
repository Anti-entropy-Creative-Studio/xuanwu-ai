"""Triage-Nurse dual-track protocol adapter (<=3 decisions, <=3 constraints).

Projects a 4-line Markdown Work Ledger + 1-line tool feedback receipt badge,
exposes 4 core drawer tools by default, and normalizes Qwen3.8 native
(content_markdown + tool_calls) 1:1 into internal DECISION_SCHEMA_V3 objects.
"""
from __future__ import annotations

import copy
import json
import re
from typing import Any
from xcsoa_runtime.tessera.host_handle_registry import HostHandleRegistry, TriageHandleError, _handle_prefix_of

_VALID_NATIVE_DOC_OPERATIONS = frozenset({
    "preview", "read", "find", "objects", "render", "corroborate", "glyphs",
    "aggregate", "recalculate", "notes", "layout", "source_span", "pdf_block", "candidate_object",
})


def _is_sha256_hex(val: Any) -> bool:
    return isinstance(val, str) and len(val) == 64 and all(c in "0123456789abcdef" for c in val)

# Verified production tool_ref mappings across RuntimeToolRegistry owners (D-03 fix):
DRAWER_MAP: dict[str, tuple[str, ...]] = {
    "DOC_READER": (
        "mount-native-document",
        "read-document-method",
        "search-native-documents",
        "read-native-document",
    ),
    "KNOWLEDGE_BASE": ("search-file-knowledge",),
    "PYTHON_SANDBOX": (
        "run-current-source",
        "read-code-attachment",
        "read-run-output",
    ),
    "STUDIO_DASHBOARD": ("read-registered-dashboard",),
    "TUTOR": (
        "tutor.read_context",
        "tutor.read_feedback",
        "learning.read_state",
    ),
    "OFFICE_EXPORT": ("export-controlled-document",),
}

FEISHU_REACTION_EMOJI_TYPES: tuple[str, ...] = (
    "THUMBSUP", "OK", "DONE", "Get", "SALUTE", "JIAYI", "CheckMark",
    "SMILE", "LAUGH", "APPLAUSE", "PRAISE", "HEART", "HUG", "COMFORT",
    "CRY", "SOB", "WRONGED", "HEARTBROKEN",
    "ANGRY", "SCOWL", "FACEPALM", "SPEECHLESS", "SWEAT", "THINKING", "SHOCKED",
)

_FEISHU_REACTION_ALIASES: dict[str, str] = {
    "thumbsup": "THUMBSUP", "thumbs_up": "THUMBSUP", "like": "THUMBSUP", "点赞": "THUMBSUP", "赞": "THUMBSUP",
    "ok": "OK", "okay": "OK", "好的": "OK", "阅": "OK",
    "done": "DONE", "完成": "DONE", "搞定": "DONE",
    "get": "Get", "收到": "Get",
    "salute": "SALUTE", "敬礼": "SALUTE",
    "jiayi": "JIAYI", "+1": "JIAYI", "加一": "JIAYI",
    "checkmark": "CheckMark",
    "smile": "SMILE", "微笑": "SMILE",
    "laugh": "LAUGH", "大笑": "LAUGH", "哈哈": "LAUGH",
    "applause": "APPLAUSE", "鼓掌": "APPLAUSE",
    "praise": "PRAISE", "夸奖": "PRAISE",
    "heart": "HEART", "love": "HEART", "比心": "HEART", "爱心": "HEART",
    "hug": "HUG", "抱抱": "HUG",
    "comfort": "COMFORT", "摸头": "COMFORT", "安慰": "COMFORT",
    "cry": "CRY", "哭": "CRY", "哭泣": "CRY", "流泪": "CRY",
    "sob": "SOB", "大哭": "SOB", "痛哭": "SOB",
    "wronged": "WRONGED", "委屈": "WRONGED",
    "heartbroken": "HEARTBROKEN", "心碎": "HEARTBROKEN",
    "angry": "ANGRY", "愤怒": "ANGRY", "生气": "ANGRY",
    "scowl": "SCOWL", "皱眉": "SCOWL",
    "facepalm": "FACEPALM", "捂脸": "FACEPALM",
    "speechless": "SPEECHLESS", "无语": "SPEECHLESS",
    "sweat": "SWEAT", "流汗": "SWEAT", "汗": "SWEAT",
    "thinking": "THINKING", "思考": "THINKING",
    "shocked": "SHOCKED", "震惊": "SHOCKED",
}


def normalize_feishu_reaction_emoji(raw: Any) -> str:
    s = str(raw or "").strip()
    if not s:
        return "OK"
    if s in FEISHU_REACTION_EMOJI_TYPES:
        return s
    for canonical_name in FEISHU_REACTION_EMOJI_TYPES:
        if canonical_name.casefold() == s.casefold():
            return canonical_name
    mapped = _FEISHU_REACTION_ALIASES.get(s.casefold()) or _FEISHU_REACTION_ALIASES.get(s)
    return mapped or "OK"


from xcsoa_runtime.tessera.prompt_facet_compiler import compile_full_foreground_reference_prompt

QWEN_DUAL_TRACK_STATIC_SYSTEM_PROMPT: str = compile_full_foreground_reference_prompt()

DOMAIN_TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    "mount-native-document": {
        "type": "function",
        "function": {
            "name": "mount-native-document",
            "description": "挂载当前或同群话题历史附件/获准资料，支持 artifact_ids 批量挂载（<=4份）与 prefetch_chunks=['C1','C2'] 内联预取（<=24KB直返章节正文），返回文件名、artifact_id、64位 sha256 版次及无损切片索引（C1..CK）。切勿传 edition；图片已直接视觉传入无需挂载。",
            "parameters": {
                "type": "object",
                "properties": {
                    "message_id": {"type": "string"},
                    "artifact_id": {"type": "string"},
                    "artifact_ids": {"type": "array", "items": {"type": "string"}, "maxItems": 4},
                    "prefetch_chunks": {"type": "array", "items": {"type": "string"}, "maxItems": 6},
                },
                "additionalProperties": False,
            },
        },
    },
    "read-document-method": {
        "type": "function",
        "function": {
            "name": "read-document-method",
            "description": "按学科与阅读目的加载专业阅读方法卡（Reading Skill）；仅当需要复杂全篇学科规范时调用，直接读附件请用 mount-native-document + read-native-document。",
            "parameters": {
                "type": "object",
                "properties": {
                    "profile": {
                        "type": "string",
                        "enum": [
                            "common", "math", "experiment", "systems", "dsp", "electronics", "protocol",
                            "textbook", "sop", "history", "literature", "visual-art", "music", "design-space",
                            "film-animation", "games", "philosophy", "social-cultural", "behavioral-measurement",
                            "education-outcomes",
                        ],
                    },
                    "purpose": {"type": "string", "enum": ["locate", "verify", "compare", "teach", "review"]},
                    "format": {"type": "string", "enum": ["source", "pdf", "workbook", "filing", "score", "office"]},
                },
                "required": ["profile", "purpose", "format"],
                "additionalProperties": False,
            },
        },
    },
    "search-native-documents": {
        "type": "function",
        "function": {
            "name": "search-native-documents",
            "description": "仅限已挂载 PDF 文件内按关键词定位页码与结构块（.md/.txt 等纯文本文档不支持此工具，请直接用 read-native-document operation='read'）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "artifact_id": {"type": "string"},
                    "query": {"type": "string"},
                    "page": {"type": "integer"},
                },
                "required": ["query"],
                "additionalProperties": False,
            },
        },
    },
    "read-native-document": {
        "type": "function",
        "function": {
            "name": "read-native-document",
            "description": "读取已挂载文档原件。先调 mount-native-document 取得 artifact_id 和 64位 sha256 作 edition。支持 chunk_id='C1'、批量 chunk_ids=['C1','C2','C3'] 或 PDF 批量 pages=[1,2,3]（单次验权内存聚合最高32KB，超预算自动返回 continuation_locators）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "artifact_id": {"type": "string"},
                    "edition": {"type": "string"},
                    "operation": {
                        "type": "string",
                        "enum": [
                            "preview", "read", "find", "objects", "render", "corroborate", "glyphs",
                            "aggregate", "recalculate", "notes", "layout", "source_span", "pdf_block", "candidate_object",
                        ],
                    },
                    "chunk_id": {
                        "type": "string",
                        "description": "可选：传入 mount-native-document 粗读返回的切片号（如 C1、C2），一步无损精读该章节完整字节区间",
                    },
                    "chunk_ids": {
                        "type": "array",
                        "items": {"type": "string"},
                        "maxItems": 8,
                        "description": "可选：批量精读多个切片号（如 ['C1','C2','C3']），单次验权内存聚合<=32KB",
                    },
                    "pages": {
                        "type": "array",
                        "items": {"type": "integer"},
                        "maxItems": 6,
                        "description": "可选：PDF 批量精读多页页码（单次最多6页，内存聚合<=32KB）",
                    },
                    "arguments": {"type": "string"},
                },
                "required": ["artifact_id", "edition", "operation"],
                "additionalProperties": False,
            },
        },
    },
    "run-current-source": {
        "type": "function",
        "function": {
            "name": "run-current-source",
            "description": "在隔离 Python 沙箱中执行源码或已挂载脚本并返回 stdout/stderr。",
            "parameters": {
                "type": "object",
                "properties": {
                    "source": {"type": "string"},
                    "source_ref": {"type": "string"},
                    "artifact_id": {"type": "string"},
                },
                "additionalProperties": False,
            },
        },
    },
    "read-code-attachment": {
        "type": "function",
        "function": {
            "name": "read-code-attachment",
            "description": "只读查看代码附件正文并保留缩进。",
            "parameters": {
                "type": "object",
                "properties": {
                    "source_ref": {"type": "string"},
                    "offset": {"type": "integer"},
                },
                "required": ["source_ref", "offset"],
                "additionalProperties": False,
            },
        },
    },
    "read-run-output": {
        "type": "function",
        "function": {
            "name": "read-run-output",
            "description": "分页读取 Python 沙箱运行产物或终端输出。",
            "parameters": {
                "type": "object",
                "properties": {
                    "artifact_id": {"type": "string"},
                    "offset": {"type": "integer"},
                },
                "required": ["artifact_id", "offset"],
                "additionalProperties": False,
            },
        },
    },
    "read-registered-dashboard": {
        "type": "function",
        "function": {
            "name": "read-registered-dashboard",
            "description": "读取获准工作室进度、任务与双评分统计看板数据。",
            "parameters": {"type": "object", "properties": {}, "additionalProperties": False},
        },
    },
    "tutor.read_context": {
        "type": "function",
        "function": {
            "name": "tutor.read_context",
            "description": "读取编程/英语一对一辅导课程材料与真实学习状态。",
            "parameters": {
                "type": "object",
                "properties": {
                    "lesson_ref": {"type": "string"},
                    "material_ref": {"type": "string"},
                    "material_sha256": {"type": "string"},
                },
                "required": ["lesson_ref", "material_ref", "material_sha256"],
                "additionalProperties": False,
            },
        },
    },
    "tutor.read_feedback": {
        "type": "function",
        "function": {
            "name": "tutor.read_feedback",
            "description": "核对学员练习反馈并生成规则批改记录。",
            "parameters": {
                "type": "object",
                "properties": {
                    "context_ref": {"type": "string"},
                    "message_ref": {"type": "string"},
                },
                "required": ["context_ref", "message_ref"],
                "additionalProperties": False,
            },
        },
    },
    "learning.read_state": {
        "type": "function",
        "function": {
            "name": "learning.read_state",
            "description": "读取成员在指定课程下的已验证学习状态记录。",
            "parameters": {
                "type": "object",
                "properties": {"lesson_ref": {"type": "string"}},
                "required": ["lesson_ref"],
                "additionalProperties": False,
            },
        },
    },
    "export-controlled-document": {
        "type": "function",
        "function": {
            "name": "export-controlled-document",
            "description": "将已存工作记忆或结构化内容导出为受控办公文档（docx/xlsx/pdf/md）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "format": {"type": "string", "enum": ["docx", "xlsx", "pdf", "md"]},
                    "title": {"type": "string"},
                    "memory_handle": {"type": "string"},
                },
                "required": ["format", "title"],
                "additionalProperties": False,
            },
        },
    },
    "search-file-knowledge": {
        "type": "function",
        "function": {
            "name": "search-file-knowledge",
            "description": "按关键词检索工作室已批准知识库（.md/.txt/.py 正式版段落与精确行号及 sha256 版次）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "知识库检索关键词"},
                },
                "required": ["query"],
                "additionalProperties": False,
            },
        },
    },
    "mcp.call": {
        "type": "function",
        "function": {
            "name": "mcp.call",
            "description": "Invoke one tool inside an unlocked isolated external MCP plugin drawer.",
            "parameters": {
                "type": "object",
                "properties": {
                    "plugin_id": {"type": "string"},
                    "tool_name": {"type": "string"},
                    "arguments": {"type": "object"},
                },
                "required": ["plugin_id", "tool_name"],
                "additionalProperties": False,
            },
        },
    },
    "mcp.read_chunk": {
        "type": "function",
        "function": {
            "name": "mcp.read_chunk",
            "description": "Read a lossless spilled chunk (C1..CK) from a registered MCP* short handle.",
            "parameters": {
                "type": "object",
                "properties": {
                    "handle": {"type": "string"},
                    "chunk": {"type": "string"},
                },
                "required": ["handle", "chunk"],
                "additionalProperties": False,
            },
        },
    },
}


EXTENDED_TRIAGE_TOOLS_SCHEMA: tuple[dict[str, Any], ...] = (
    {
        "type": "function",
        "function": {
            "name": "clock.reveal_timeline",
            "description": "零副作用只读工具：当需要核对精确发送时刻或消息时间间隔时，要求 L2 在末条只追加《L2 时间轴显影对照单》，不改写前序 KV Cache。",
            "parameters": {
                "type": "object",
                "properties": {
                    "scope": {
                        "type": "string",
                        "enum": ["CURRENT_WORK", "CURRENT_TOPIC"],
                    },
                },
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "subtasks.split",
            "description": "仅当单轮输入包含>=3个独立高耦合跨模块子任务且本轮尚未拆解时调用一次（<=5步）；普通单步问答或已拆解过严禁调用，拆解后立即推进解答切勿重复拆解。",
            "parameters": {
                "type": "object",
                "properties": {
                    "subtasks": {
                        "type": "array",
                        "items": {"type": "string"},
                        "maxItems": 5,
                    },
                },
                "required": ["subtasks"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "plan.map",
            "description": "多文件或超长高密度长文（recommended_mode='MAP_CHUNKS' 或 >=2 份重度文档交叉对比）专用执行地图规划工具：将精读任务规划为 2~4 个阶段节点交由 Harness 状态机托管（自动附加末步汇总节点）。每读完一个节点调用 memory.save 存入该节点的 memory_name 即可自动勾选折叠已完成节点并推进下一节点；单篇短文档（SINGLE_PASS）直接读取即可，无需建 MAP。",
            "parameters": {
                "type": "object",
                "properties": {
                    "steps": {
                        "type": "array",
                        "maxItems": 4,
                        "items": {
                            "type": "object",
                            "properties": {
                                "goal": {"type": "string", "description": "本节点要精读的目标文件/切片号（如 C1）与核验目标"},
                                "memory_name": {"type": "string", "description": "本节点完成后调用 memory.save 保存阶段结论的记忆名称（如 u08_notes）"},
                            },
                            "required": ["goal"],
                            "additionalProperties": False,
                        },
                    },
                    "replace_active": {
                        "type": "boolean",
                        "description": "可选：当已有活跃 MAP 因证据冲突或用户改需求失效时设为 true，撤销未执行旧节点并由新 MAP 继任",
                    },
                    "escalate_to_deep": {
                        "type": "boolean",
                        "description": "可选：当前 FAST 模型遇到深层跨文件推理瓶颈时设为 true，请求在同一工单内切换 DEEP 模型接力",
                    },
                    "escalate_reason": {"type": "string"},
                    "pin_for_next": {
                        "type": "array",
                        "items": {"type": "string"},
                        "maxItems": 3,
                    },
                },
                "required": ["steps"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "feishu.react",
            "description": "在成员当前飞书消息上贴官方动态表情回应（如点赞 THUMBSUP、OK、哭泣 CRY/SOB、愤怒 ANGRY、抱抱 HUG、比心 HEART、捂脸 FACEPALM）。当成员仅做备忘记录无需文字回复时用 reply_mode='REACT_ONLY' 静默结单；需贴表情同时回话时用 reply_mode='REACT_AND_REPLY' 并填 reply_text。",
            "parameters": {
                "type": "object",
                "properties": {
                    "emoji_type": {
                        "type": "string",
                        "enum": list(FEISHU_REACTION_EMOJI_TYPES),
                        "description": "飞书官方表情代号，如 THUMBSUP、OK、DONE、Get、CRY、SOB、ANGRY、HUG、HEART、LAUGH、FACEPALM、THINKING",
                    },
                    "reply_mode": {
                        "type": "string",
                        "enum": ["REACT_ONLY", "REACT_AND_REPLY"],
                        "description": "REACT_ONLY=仅贴表情不发文字消息（适合纯备忘/记录/无需回复）；REACT_AND_REPLY=贴表情并同时发送 reply_text 文字回复",
                    },
                    "reply_text": {
                        "type": "string",
                        "description": "当 reply_mode='REACT_AND_REPLY' 时要同步发送给成员的简短中文回复正文（全文禁带 Emoji 字符）",
                    },
                },
                "required": ["emoji_type"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "skill.load",
            "description": "三层渐进加载 L4 SKILL.md（L0 目录 -> L1 主规程 <=900t -> L2 切片/references）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "skill_ref": {"type": "string", "description": "SKL* 短号牌或 skill_slug"},
                    "level": {"type": "string", "enum": ["L0", "L1", "L2"]},
                    "section": {"type": "string", "description": "当 level='L2' 时指定子章节名或 references/... 路径"},
                },
                "required": ["skill_ref"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "skill.create",
            "description": "遵循 system_skill_creator_spec 创建/更新 L4 SKILL.md 并免重启热生效（受 Gate 4 与公网污点守卫约束）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "skill_slug": {"type": "string"},
                    "trigger_summary": {"type": "string"},
                    "protocol_markdown": {"type": "string"},
                    "target_domain": {"type": "string", "enum": ["PERSONAL", "STUDIO_SHARED"]},
                    "from_observation_refs": {"type": "array", "items": {"type": "string"}, "maxItems": 6},
                },
                "required": ["skill_slug", "trigger_summary", "protocol_markdown"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "important.mark",
            "description": "为话题中指定的 L1 原消息或附件补打不可变重要烙印 IMP_*（仅建指针索引，零修改 L1 原文）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "target_message_handle": {"type": "string", "description": "MSG* 或 ATT* 短号牌"},
                    "note": {"type": "string"},
                },
                "required": ["target_message_handle"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "checkin.register_topic",
            "description": "将当前群话题登记为成员本周打卡话题，建立同一 L3 母任务下的连续每日 work_id 血缘链。",
            "parameters": {
                "type": "object",
                "properties": {
                    "subject_scope": {"type": "string"},
                    "parent_task_ref": {"type": "string"},
                    "week_key": {"type": "string"},
                },
                "required": ["subject_scope"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "memory.patch",
            "description": "仅限本人私聊（M03 隔离金库）：按行读取或增量自我收集个人 MEMORY.md 动态习得记忆（READ/ADD/REPLACE/DELETE；USER_EDIT 锁定项受主权保护不可直接覆盖，如需修改请调用 card.propose 弹出偏好卡片）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "op": {"type": "string", "enum": ["READ", "ADD", "REPLACE", "DELETE"]},
                    "line_id": {"type": "string", "description": "当 op 为 REPLACE 或 DELETE 时指定目标行号（如 M03）"},
                    "condition": {"type": "string", "description": "偏好或习惯维度短标题（如 代码审查习惯）"},
                    "directive": {"type": "string", "description": "具体偏好指令或习得事实"},
                },
                "required": ["op"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "report.generate",
            "description": "生成多视角个人成长日报/周报、群内团队协同进度播报或主理人工作室全景周报（含每人本周进展明细），并自动投递高可读飞书 Schema 2.0 复调报告卡片。成员私聊查自己用 MEMBER_PERSONAL_GROWTH；查群内公开任务进度用 MEMBER_PERSONAL_GROWTH；主理人私聊查工作室全员与每人本周明细用 MEMBER_PERSONAL_GROWTH（成员个人私密提醒自动物理隔离不外泄）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "perspective": {
                        "type": "string",
                        "enum": ["AUTO", "MEMBER_PERSONAL_GROWTH"],
                        "description": "报告视角：AUTO=按当前会话与角色自动匹配；MEMBER_PERSONAL_GROWTH=本人个人成长；MEMBER_PERSONAL_GROWTH=团队公开协同进度；MEMBER_PERSONAL_GROWTH=主理人全员逐人总览",
                    },
                    "cadence": {
                        "type": "string",
                        "enum": ["AUTO", "DAILY", "WEEKLY"],
                        "description": "时间跨度：DAILY=今日日报；WEEKLY=本周周报；AUTO=自动识别",
                    },
                    "target_member": {
                        "type": "string",
                        "description": "可选：仅当校验本人边界时填写（个人成长视角严禁跨人查询）",
                    },
                },
                "additionalProperties": False,
            },
        },
    },
)


def core_triage_tools_schema(*, include_extended: bool = False) -> list[dict[str, Any]]:
    """Default 4 tools on the triage desk; domain/extended tools appear when opted in."""
    base = [
        {
            "type": "function",
            "function": {
                "name": "context.search",
                "description": "统一检索与上下文回编译入口：支持传入 expand_handles=['CTX1'] 双侧回编译已折叠前序上下文纪元、传入 ['HL1'] 展开近期高光/表情备忘、传入 ['SUM1'/'MSG1'/'OUT1'] 展开 F0 摘要与原话、传入 ['WRK1'] 读取同话题或同群关联工单成果，或检索历史附件 ATT*/共享资产 ASSET*。",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "query": {"type": "string", "description": "简短语义检索词或文件名关键词（传 expand_handles 或 scope='CURRENT_TOPIC' 时可省略）"},
                        "lane": {
                            "type": "string",
                            "enum": ["AUTO", "SUMMARIES", "ATTACHMENTS", "WORKS", "KNOWLEDGE", "PERSON_LTM"],
                            "description": "WORKS=查同话题或历史关联工单及L3反向时间线；AUTO/SUMMARIES=查F0摘要与拓扑连续桥；ATTACHMENTS=查聊天旧文件及伴随对话浮桥；KNOWLEDGE=查已批准知识库；PERSON_LTM=仅私聊查本人长期记忆切面与归档 LTM*",
                        },
                        "scope": {
                            "type": "string",
                            "enum": ["AUTO", "CURRENT_TOPIC", "SUMMARY_FIRST", "ATTACHMENTS"],
                            "description": "可选：CURRENT_TOPIC=仅限定当前群话题（默认遵循 work_scope != retrieval_scope 可跨话题检索）；SUMMARY_FIRST=查F0预评分摘要；ATTACHMENTS=查历史文件与共享资产",
                        },
                        "author": {
                            "type": "string",
                            "description": "可选：按发送人真名或成员标识过滤（专门查某人发过的含附件/消息记录）",
                        },
                        "file_type": {
                            "type": "string",
                            "description": "可选：按文件后缀或类型比对过滤（如 md, pdf, docx, xlsx, pptx, zip, image, code, csv, json）",
                        },
                        "expand_all": {
                            "type": "boolean",
                            "description": "可选：检索附件时跨历史话题与已授权共享域全量检索（遵循 work_scope != retrieval_scope，默认开启）",
                        },
                        "show_timestamps": {
                            "type": "boolean",
                            "description": "可选：需要核对精确发送时刻或间隔时设为 true，返回证据附精确时间",
                        },
                        "raw_only": {
                            "type": "boolean",
                            "description": "可选：纠偏重查或核对精确字句时设为 true，强制跳过派生摘要直读 L1 原始消息与原文",
                        },
                        "expand_handles": {
                            "type": "array",
                            "items": {"type": "string"},
                            "maxItems": 8,
                            "description": "可选：批量展开最多8个短号牌（<=24KB预算门控），支持 CTX*、HL*、WRK*、SUM*/MSG*/OUT*、ATT*/ASSET* 及私聊专属 LTM*",
                        },
                        "pin_for_next": {
                            "type": "array",
                            "items": {"type": "string"},
                            "maxItems": 3,
                            "description": "可选：顺手勾选最多3个需在下一轮调用记忆台继续保留的短号牌（如 E1, WM:草案）",
                        },
                        "escalate_to_deep": {
                            "type": "boolean",
                            "description": "可选：若检出复杂多文档/高约束材料需在下一步切换 DEEP 模型接力推理，设为 true",
                        },
                        "escalate_reason": {"type": "string"},
                    },
                    "additionalProperties": False,
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "toolbox.unlock",
                "description": "当需要 PDF/学科精读、Python 沙箱验算、工作室看板、编程/英语辅导或导出办公文档时，解锁对应专业工具抽屉。",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "drawer": {
                            "type": "string",
                            "enum": list(DRAWER_MAP.keys()),
                        },
                        "goal": {"type": "string"},
                        "pin_for_next": {
                            "type": "array",
                            "items": {"type": "string"},
                            "maxItems": 3,
                            "description": "可选：仅填写工单账本中已登记的旧短号牌（如 E1）；本次新保存的记忆会自动登记，无需在此重复填入",
                        },
                        "escalate_to_deep": {
                            "type": "boolean",
                            "description": "可选：若解锁抽屉后需直接切换 DEEP 模型接力精读推理，设为 true",
                        },
                        "escalate_reason": {"type": "string"},
                    },
                    "required": ["drawer"],
                    "additionalProperties": False,
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "memory.save",
                "description": "将阶段成果（方案、代码、任务/提醒结构化 JSON 草案）存入当前工单的工作记忆库，自动递增版本。",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string", "description": "工作记忆短名称，如 方案初稿"},
                        "content": {
                            "type": "string",
                            "description": "可选：要存入工作记忆的完整正文或结构化 JSON（如未传则默认取本轮正文）",
                        },
                        "scope": {
                            "type": "string",
                            "enum": ["WORK", "LONG_TERM", "PERSONAL_MD", "PERSONA_STYLE"],
                            "description": "可选：WORK=当前工单工作记忆（默认）；LONG_TERM=五切面长期记忆；PERSONAL_MD=写入本人私聊 MEMORY.md；PERSONA_STYLE=仅个人版写入 STYLE.md",
                        },
                        "condition": {"type": "string", "description": "当 scope='PERSONAL_MD' 时指定记忆维度标题"},
                        "directive": {"type": "string", "description": "当 scope='PERSONAL_MD' 时指定具体偏好或习惯内容"},
                        "facet": {
                            "type": "string",
                            "enum": ["profile", "preferences", "methods_and_skills", "projects_and_tasks", "growth_relations"],
                            "description": "当 scope='LONG_TERM' 时指定目标切面",
                        },
                        "escalate_to_deep": {
                            "type": "boolean",
                            "description": "可选：保存阶段成果后若需在同一工单切换 DEEP 模型接力复杂推理，设为 true",
                        },
                        "escalate_reason": {"type": "string"},
                        "pin_for_next": {
                            "type": "array",
                            "items": {"type": "string"},
                            "maxItems": 3,
                            "description": "可选：仅填写工单账本中已登记的旧短号牌（如 E1）；本次新保存的记忆会自动登记，无需在此重复填入",
                        },
                    },
                    "required": ["name"],
                    "additionalProperties": False,
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "card.propose",
                "description": "向成员递交一键确认按钮卡片：重发历史旧文件/正式资产供下载（REDELIVER_FILE）、创建任务或定时提醒（TASK_OR_REMINDER）、归档草案（ARCHIVE_DRAFT）或不超过4项的澄清选择（CLARIFY_CHOICE）。",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "card_kind": {
                            "type": "string",
                            "enum": ["REDELIVER_FILE", "TASK_OR_REMINDER", "ARCHIVE_DRAFT", "CLARIFY_CHOICE", "PERSONAL_PREFERENCES_FORM"],
                        },
                        "preference_form": {
                            "type": "object",
                            "description": "当 card_kind='PERSONAL_PREFERENCES_FORM' 时可选预填个人偏好卡片字段（仅私聊生效）",
                            "properties": {
                                "preferred_address": {"type": "string"},
                                "response_style": {"type": "string"},
                                "focus_domains": {"type": "string"},
                                "collab_context": {"type": "string"},
                                "taboos_and_redlines": {"type": "string"},
                                "custom_directive": {"type": "string"},
                                "intro_prompt": {"type": "string"},
                            },
                            "additionalProperties": False,
                        },
                        "task_draft": {
                            "type": "object",
                            "description": "推荐一步直出：当 card_kind='TASK_OR_REMINDER' 时直接传任务或个人提醒对象（优先填入 scene_badge、headline、human_summary 三个自然中文展示槽位，禁止出现内部工程术语；成员给自己设睡觉/生活等私聊提醒免填 deliverables，系统自动走个人私密日程且主理人与群内不可见）",
                            "properties": {
                                "scene_badge": {
                                    "type": "string",
                                    "description": "4字以内自然场景短词（如 私密提醒、课程排期、材料交付、会议协同），禁填 L3/通路A/拓扑 等内部代号",
                                },
                                "headline": {
                                    "type": "string",
                                    "description": "18字以内清爽卡片主标题（如 晚上休息提醒、提交一辩稿初稿），直白易读",
                                },
                                "human_summary": {
                                    "type": "string",
                                    "description": "一句温和自然的口语化补充说明（可选，不重复时间与标题）",
                                },
                                "title": {"type": "string", "description": "事项简短标题"},
                                "objective": {"type": "string", "description": "事项具体目标或提醒内容"},
                                "assignee_name": {
                                    "type": "string",
                                    "description": "目标执行成员姓名（责任人名称请严格取自 [Session Anchor Context] 中的当前会话成员名册；成员给自己设个人提醒时可省略或填本人姓名），无需内部编号",
                                },
                                "deliverables": {
                                    "type": "array",
                                    "items": {"type": "string"},
                                    "description": "可选：仅正式团队任务有明确交付要求时填写；个人生活或作息提醒请勿填写",
                                },
                                "due_at": {"type": "string", "description": "可选：提醒或截止时间（如 23:30、ISO 时间或自然时间）"},
                                "create_feishu_calendar": {"type": "boolean"},
                            },
                            "additionalProperties": True,
                        },
                        "target_handle": {
                            "type": "string",
                            "description": "单文件/单对象短号牌：发旧文件传 ATT*，发正式资产传 ASSET*，归档或两步任务传 WM:*",
                        },
                        "target_handles": {
                            "type": "array",
                            "items": {"type": "string"},
                            "maxItems": 8,
                            "description": "多文件顺序重发短号牌数组：当用户明确要求发送多份或全部文件供下载时，一次性传入 ['ATT1', 'ATT2', ...]（宿主将逐份串行发齐并远端核验大小与 SHA-256）",
                        },
                        "expected_slot": {
                            "type": "string",
                            "enum": ["ATT", "ASSET", "WM:"],
                            "description": "可选：显式指定目标槽位前缀以执行正交前缀防撞车校验",
                        },
                        "question": {"type": "string"},
                        "options": {
                            "type": "array",
                            "items": {"type": "string"},
                            "maxItems": 4,
                        },
                    },
                    "required": ["card_kind"],
                    "additionalProperties": False,
                },
            },
        },
    ]
    if include_extended:
        base.extend(EXTENDED_TRIAGE_TOOLS_SCHEMA)
    return base


def infer_unlocked_drawers(
    existing_drawers: list[str] | tuple[str, ...] | None = (),
    schemas: dict[str, Any] | None = None,
) -> list[str]:
    """Derive unlocked drawers in fixed DRAWER_MAP declaration order from explicit list + expanded schemas."""
    unlocked_set = {d for d in (existing_drawers or ()) if d in DRAWER_MAP}
    if isinstance(schemas, dict) and schemas:
        schema_keys = set(schemas.keys())
        for drawer, refs in DRAWER_MAP.items():
            if drawer == "KNOWLEDGE_BASE":
                continue
            if any(ref in schema_keys for ref in refs):
                unlocked_set.add(drawer)
    return [drawer for drawer in DRAWER_MAP if drawer in unlocked_set]


_MD_HEADING_RE = re.compile(r"^(\s*)#{1,6}\s+(.+?)\s*#*\s*$")
_MD_UNORDERED_BULLET_RE = re.compile(r"^\s*[-*•]\s+(.+?)\s*$")
_NUMBERED_PREFIX_RE = re.compile(r"^\d+[.、)]\s+")
_TRAILING_DANGLING_EN_RE = re.compile(
    r"\s+(?:without|with|from|into|onto|upon|about|for|and|or|but|the|of|to|in|on|at|by|as)\s*$"
)
_CJK_CHAR_RE = re.compile(r"[\u4e00-\u9fff]")


_MENTION_PREFIX_RE = re.compile(r"^(?:@_user_\d+\s*)+")


def is_ambiguous_short_deictic_request(text: str) -> bool:
    """Detect short underspecified deictic requests via Laya System-1 (when warm) or declarative grammar manifest."""
    if not isinstance(text, str):
        return False
    cleaned = re.sub(r"\s+", "", text.strip())
    if not cleaned or len(cleaned) > 18:
        return False
    from xcsoa_runtime.tessera.grammar_manifest import get_compiled_pattern, get_grammar_section
    sec = get_grammar_section("short_turn_grammar")
    if get_compiled_pattern("short_turn_grammar", "ambiguous_deictic_regex").match(cleaned):
        return True
    has_deictic = any(tok in cleaned for tok in sec.get("deictic_pronouns", ()))
    has_vague_verb = any(tok in cleaned for tok in sec.get("vague_action_verbs", ()))
    if has_deictic and has_vague_verb:
        return True
    bare_prefixes = tuple(sec.get("bare_action_prefixes", ()))
    return bool(len(cleaned) <= 10 and bare_prefixes and cleaned.startswith(bare_prefixes))


def is_underspecified_ultra_short_request(text: str) -> bool:
    """Detect ultra-short (<= 8 chars) underspecified action fragments lacking target/material."""
    if not isinstance(text, str):
        return False
    stripped = _MENTION_PREFIX_RE.sub("", text.strip()).strip()
    if not stripped or len(stripped) > 8:
        return False
    core = re.sub(r"[\s。！!~～?？,，、.…]+", "", stripped).lower()
    if not core:
        return False
    from xcsoa_runtime.tessera.grammar_manifest import get_compiled_pattern, get_grammar_section
    sec = get_grammar_section("short_turn_grammar")
    social_tokens = frozenset(sec.get("social_ack_tokens", ()))
    if core in social_tokens or get_compiled_pattern("short_turn_grammar", "choice_or_punct_only_regex").match(core):
        return False
    if stripped.endswith(("?", "？")) or get_compiled_pattern("short_turn_grammar", "self_contained_question_regex").search(core):
        return False
    from xcsoa_runtime.context.derived.laya_decision_port import get_default_laya_decision_port
    laya_dec = get_default_laya_decision_port().evaluate_stage1_turn(stripped, allow_text_cache_reuse=True)
    if laya_dec is not None and laya_dec.gate_state == "passed":
        return laya_dec.is_underspecified
    return bool(get_compiled_pattern("short_turn_grammar", "underspecified_action_fragment_regex").search(core))


def ensure_underspecified_short_clarify(answer: str) -> str:
    """Append a general numbered clarification prompt if an underspecified short reply lacks one."""
    if not isinstance(answer, str):
        return answer
    if "?" in answer or "？" in answer or "1." in answer:
        return answer
    suffix = (
        "为了更准确地协助你，请先确认具体方向：\n"
        "1. 补充需要处理的具体对象、背景或原文材料；\n"
        "2. 说明本次期望的交付形式与关键约束；\n"
        "3. 如需结合历史讨论或文件，请指明对应主题或范围。\n"
        "请问你希望先按哪一项推进？"
    )
    base = answer.strip()
    return f"{base}\n\n{suffix}" if base else suffix


def extract_json_object_from_text(text: str) -> dict[str, Any] | None:
    """Parse a JSON object from raw text, fenced ```json blocks, or prose-wrapped JSON."""
    if not isinstance(text, str):
        return None
    raw = text.strip()
    if not raw:
        return None
    try:
        obj = json.loads(raw)
        if isinstance(obj, dict):
            return obj
    except ValueError:
        pass
    for fence_m in re.finditer(r"```(?:json)?\s*\n?([\s\S]*?)```", raw, re.IGNORECASE):
        inner = fence_m.group(1).strip()
        if not inner:
            continue
        try:
            obj = json.loads(inner)
            if isinstance(obj, dict):
                return obj
        except ValueError:
            pass
    decoder = json.JSONDecoder()
    pos = 0
    while True:
        idx = raw.find("{", pos)
        if idx < 0:
            break
        try:
            obj, end = decoder.raw_decode(raw, idx)
            if isinstance(obj, dict):
                return obj
            pos = end
        except ValueError:
            pos = idx + 1
    return None


from xcsoa_runtime.workspace.business_task_plugin import (
    TASK_PROPOSAL_PENDING_CONFIRM_ANSWER,
    coerce_aware_iso as _coerce_aware_iso,
    enforce_unapproved_task_proposal_answer,
    looks_like_task_interaction_draft,
    normalize_task_interaction_draft,
    parse_chinese_natural_due as _parse_chinese_natural_due,
    parse_cn_int as _parse_cn_int,
    resolve_day_offset_and_period as _resolve_day_offset_and_period,
    resolve_registered_member_id as _resolve_registered_member_id,
    strip_account_suffix as _strip_account_suffix,
)

_INTERNAL_MEM_ID_LABELED_RE = re.compile(
    r"(?:[，,；;\s]*)(?:member_id|internal_member_id|assignee_member_id|reviewer_member_id|id)\s*(?:[=：:]|是|为)\s*`?mem_[0-9a-fA-F]{16,64}`?",
    re.IGNORECASE,
)
_INTERNAL_MEM_ID_PAREN_RE = re.compile(r"\s*[（(]\s*`?mem_[0-9a-fA-F]{16,64}`?\s*[）)]")
_INTERNAL_MEM_ID_BARE_RE = re.compile(r"`?\bmem_[0-9a-fA-F]{16,64}\b`?")


def enforce_unapproved_task_proposal_answer(dec: dict[str, Any], *, is_task_followup: bool = False) -> dict[str, Any]:
    """Host-level hard guard: unapproved TASK_OR_REMINDER proposals never emit premature-sent claims."""
    if (isinstance(dec, dict) and dec.get("kind") == "final"
            and isinstance(dec.get("task_interaction"), dict) and not is_task_followup):
        dec["answer"] = TASK_PROPOSAL_PENDING_CONFIRM_ANSWER
    return dec


def _strip_leaked_internal_member_ids(text: str, roster: list[dict[str, Any]] | None = None) -> str:
    if not isinstance(text, str) or "mem_" not in text:
        return text
    id_to_name: dict[str, str] = {}
    if isinstance(roster, list):
        for m in roster:
            if not isinstance(m, dict):
                continue
            mid = str(m.get("internal_member_id") or "").strip()
            nm = str(m.get("canonical_name") or m.get("display_name") or "").strip()
            nm = re.sub(r"(?:\s*[（(]\s*(?:WORK|PERSONAL)\s*[）)])+", "", nm, flags=re.IGNORECASE).strip()
            if mid and nm:
                id_to_name[mid] = nm
    out = _INTERNAL_MEM_ID_PAREN_RE.sub("", text)
    out = _INTERNAL_MEM_ID_LABELED_RE.sub("", out)

    def _replace_bare(match: re.Match[str]) -> str:
        raw = match.group(0).strip("`")
        mapped = id_to_name.get(raw)
        if mapped and mapped not in out:
            return mapped
        return ""

    out = _INTERNAL_MEM_ID_BARE_RE.sub(_replace_bare, out)
    out = re.sub(r"[（(]\s*[）)]", "", out)
    out = re.sub(r"([，,；;])\s*([，,；;。！？])", r"\2", out)
    out = re.sub(r"[ \t]{2,}", " ", out)
    return out.strip()


def sanitize_dual_track_final_markdown(text: str, *, roster: list[dict[str, Any]] | None = None) -> str:
    """Losslessly polish outbound final replies: strip leaked #/##/### headings, unordered bullets (outside fences), mem_xxx IDs & dangling EN tails."""
    if not isinstance(text, str) or not text:
        return text
    in_fence = False
    cleaned_lines: list[str] = []
    bullet_buf: list[str] = []

    def _flush_bullets() -> None:
        if not bullet_buf:
            return
        joined = "；".join(item.rstrip("；;。") for item in bullet_buf if item)
        if joined:
            cleaned_lines.append(joined if joined.endswith(("。", "？", "！", ".", "?", "!")) else joined + "。")
        bullet_buf.clear()

    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if stripped.startswith("```"):
            _flush_bullets()
            in_fence = not in_fence
            cleaned_lines.append(raw_line)
            continue
        if in_fence:
            cleaned_lines.append(raw_line)
            continue
        m = _MD_HEADING_RE.match(raw_line)
        if m:
            _flush_bullets()
            indent, heading = m.group(1), m.group(2).strip()
            cleaned_lines.append(f"{indent}{heading}")
            continue
        bm = _MD_UNORDERED_BULLET_RE.match(raw_line)
        if bm and not raw_line.strip().startswith("---"):
            bullet_buf.append(bm.group(1).strip())
            continue
        _flush_bullets()
        cleaned_lines.append(raw_line)
    _flush_bullets()
    out = "\n".join(cleaned_lines)
    if not in_fence and out:
        lines = out.splitlines()
        # Trim trailing dangling incomplete English preposition/conjunction at end of CJK reply (e.g. "... without")
        for idx in range(len(lines) - 1, -1, -1):
            if lines[idx].strip():
                ln = lines[idx]
                if not ln.strip().startswith("```") and _CJK_CHAR_RE.search(ln) and not ln.rstrip().endswith("`"):
                    trimmed = _TRAILING_DANGLING_EN_RE.sub("", ln)
                    if trimmed != ln and trimmed.strip():
                        lines[idx] = trimmed.rstrip()
                break
        out = "\n".join(lines)
    out = _strip_leaked_internal_member_ids(out, roster=roster)
    return out


FROZEN_TOOL_SCHEMA_ENVELOPE_TABLE: dict[tuple[str, str], tuple[dict[str, Any], ...]] = {}


def _apply_roster_names_to_card_propose_schema(
    tools: list[dict[str, Any]],
    active_member_names: list[str] | tuple[str, ...] | None,
) -> list[dict[str, Any]]:
    """Token-0 KV-Cache invariant: never mutate `card.propose` JSON Schema with dynamic member names."""
    del active_member_names
    return tools


def _append_edition_slot_tools(
    tools: list[dict[str, Any]],
    seen: set[str],
    edition_mode: str | None,
    *,
    chat_type: str = "p2p",
) -> None:
    if not edition_mode:
        return
    from xcsoa_runtime.memory.context_slot_registry import GLOBAL_TURN_CONTEXT_SLOTS
    import xcsoa_runtime.workspace.ctx_review_and_v1034_bridge  # noqa: F401
    for schema in GLOBAL_TURN_CONTEXT_SLOTS.active_tool_schemas(edition=edition_mode, chat_type=chat_type):
        nm = schema["function"]["name"]
        if nm not in seen:
            tools.append(schema)
            seen.add(nm)


def _normalize_envelope_key(edition_mode: str | None, chat_type: str) -> tuple[str, str]:
    ed = str(edition_mode or "DEFAULT").strip().upper() or "DEFAULT"
    ct = "group" if str(chat_type or "p2p").strip().lower() == "group" else "p2p"
    return ed, ct


def get_frozen_tool_schema_envelope(
    edition_mode: str | None = None,
    chat_type: str = "p2p",
) -> tuple[dict[str, Any], ...]:
    """Return byte-frozen Token-0 tool schema envelope for `(edition_mode, chat_type)`."""
    key = _normalize_envelope_key(edition_mode, chat_type)
    cached = FROZEN_TOOL_SCHEMA_ENVELOPE_TABLE.get(key)
    if cached is not None:
        return cached
    tools = list(core_triage_tools_schema(include_extended=True))
    seen = {t["function"]["name"] for t in tools}
    _append_edition_slot_tools(tools, seen, None if key[0] == "DEFAULT" else key[0], chat_type=key[1])
    for refs in DRAWER_MAP.values():
        for ref in refs:
            if ref not in seen and ref in DOMAIN_TOOL_SCHEMAS:
                tools.append(DOMAIN_TOOL_SCHEMAS[ref])
                seen.add(ref)
    frozen = tuple(copy.deepcopy(tools))
    FROZEN_TOOL_SCHEMA_ENVELOPE_TABLE[key] = frozen
    return frozen


def append_unlocked_mcp_proxy_tools(
    tools: list[dict[str, Any]],
    unlocked_drawers: set[str] | list[str] | tuple[str, ...],
    *,
    seen: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Dynamically append `mcp.call` / `mcp.read_chunk` only after unlocking `MCP:*` (Slot-0 untouched)."""
    if not any(str(d).startswith("MCP:") for d in (unlocked_drawers or ())):
        return tools
    track = seen if seen is not None else {t["function"]["name"] for t in tools if isinstance(t, dict) and "function" in t}
    for ref in ("mcp.call", "mcp.read_chunk"):
        if ref not in track and ref in DOMAIN_TOOL_SCHEMAS:
            tools.append(copy.deepcopy(DOMAIN_TOOL_SCHEMAS[ref]))
            track.add(ref)
    return tools


def build_desk_tools_for_drawers(
    unlocked_drawers: list[str] | tuple[str, ...] = (),
    *,
    include_extended: bool = False,
    active_member_names: list[str] | tuple[str, ...] | None = None,
    edition_mode: str | None = None,
    chat_type: str = "p2p",
) -> list[dict[str, Any]]:
    """Return Token-0 frozen tool envelope when `include_extended=True`, or 4 core + unlocked drawers when False."""
    del active_member_names
    if include_extended:
        return [copy.deepcopy(t) for t in get_frozen_tool_schema_envelope(edition_mode=edition_mode, chat_type=chat_type)]
    tools = list(core_triage_tools_schema(include_extended=False))
    seen = {t["function"]["name"] for t in tools}
    unlocked_set = set(unlocked_drawers or ())
    for drawer, refs in DRAWER_MAP.items():
        if drawer not in unlocked_set:
            continue
        for ref in refs:
            if ref not in seen and ref in DOMAIN_TOOL_SCHEMAS:
                tools.append(DOMAIN_TOOL_SCHEMAS[ref])
                seen.add(ref)
    return append_unlocked_mcp_proxy_tools(tools, unlocked_set, seen=seen)


def active_tool_names_from_schemas(tools: list[dict[str, Any]]) -> list[str]:
    return [t["function"]["name"] for t in tools if isinstance(t, dict) and "function" in t]


def format_active_map_progress(
    active_plan: dict[str, Any] | None,
    plan_node_states: dict[str, str] | None = None,
    ready_plan_nodes: list[str] | None = None,
) -> str:
    """Fold COMPLETED MAP units to checkmarks and highlight the active READY unit."""
    if not isinstance(active_plan, dict) or not active_plan.get("nodes"):
        return ""
    states = plan_node_states if isinstance(plan_node_states, dict) else {}
    ready_list = [str(x) for x in (ready_plan_nodes or ())]
    cur_ready = ready_list[0] if ready_list else None
    folded_parts: list[str] = []
    active_detail = ""
    for node in active_plan.get("nodes") or ():
        if not isinstance(node, dict) or not node.get("node_id"):
            continue
        nid = str(node["node_id"])
        st = states.get(nid, "READY" if nid == cur_ready else "PENDING")
        exp = node.get("expected_result")
        if st == "COMPLETED":
            tag = f"✓ {nid}" + (f"->WM:{exp}(已折叠)" if exp else "(已折叠)")
            folded_parts.append(tag)
        elif nid == cur_ready or st == "READY":
            folded_parts.append(f"▶ {nid}(当前)")
            if not active_detail:
                body = str(node.get("body") or "").strip()
                hint = f"（完成后请调 memory.save(name='{exp}', content=...) 归档并自动推进下一节点）" if exp else "（各前置节点记忆已齐备，请汇总输出最终结论）"
                active_detail = f" ｜ 当前节点 {nid}：{body[:180]}{hint}"
        elif st == "INVALIDATED":
            folded_parts.append(f"✗ {nid}(已失效)")
        else:
            folded_parts.append(f"○ {nid}")
    if not folded_parts:
        return ""
    return f"[MAP 执行地图] {' -> '.join(folded_parts)}{active_detail}"


SPOTLIGHT_MAX_BUSINESS_TOOLS = 5
CORE_PERMANENT_RETRIEVAL_TOOLS: tuple[str, ...] = ("context.search",)

DRAWER_TO_SHORTCODE_TOOLS: dict[str, tuple[str, ...]] = {
    "DOC_READER": ("mount-native-document", "read-native-document", "search-native-documents"),
    "TASK_PLANNING": ("plan.map", "memory.save", "card.propose"),
    "PUBLIC_WEB": ("query-public-knowledge-commons", "read-public-knowledge-snapshot"),
    "PYTHON_SANDBOX": ("run-current-source", "read-code-attachment", "read-run-output"),
    "OFFICE_EXPORT": ("export-controlled-document", "card.propose"),
    "KNOWLEDGE_BASE": ("search-file-knowledge",),
    "STUDIO_DASHBOARD": ("read-registered-dashboard",),
    "TUTOR": ("tutor.read_context", "tutor.read_feedback", "learning.read_state"),
    "PERSONAL_MEMORY": ("memory.save", "memory.patch", "style.patch"),
}

_ACTIVE_MAP_OR_DOC_DRAWER_BOOST: dict[str, float] = {
    "DOC_READER": 1.25,
    "TASK_PLANNING": 1.15,
}

_ACTIVE_WEB_DRAWER_BOOST: dict[str, float] = {
    "PUBLIC_WEB": 1.35,
    "TASK_PLANNING": 1.20,
}


def _active_map_or_doc_boost(
    drawer: str,
    has_active_map: bool,
    mounted_doc_chunks: int,
    has_public_web_active: bool = False,
) -> float:
    web_b = float(_ACTIVE_WEB_DRAWER_BOOST.get(drawer, 0.0)) if has_public_web_active else 0.0
    doc_b = float(_ACTIVE_MAP_OR_DOC_DRAWER_BOOST.get(drawer, 0.0)) if (has_active_map or int(mounted_doc_chunks or 0) >= 2) else 0.0
    return max(web_b, doc_b)


def _spotlight_cosine(vec_a: Any, vec_b: Any) -> float:
    if not isinstance(vec_a, (list, tuple)) or not isinstance(vec_b, (list, tuple)):
        return 0.0
    if len(vec_a) < 4 or len(vec_a) != len(vec_b):
        return 0.0
    dot = sum(float(a) * float(b) for a, b in zip(vec_a, vec_b))
    na = sum(float(a) * float(a) for a in vec_a) ** 0.5
    nb = sum(float(b) * float(b) for b in vec_b) ** 0.5
    return round(dot / (na * nb), 6) if (na > 0.0 and nb > 0.0) else 0.0


def _b2_radar_drawer_affinity(drawer: str, b2_radar_meta: dict[str, Any] | None) -> float:
    if not isinstance(b2_radar_meta, dict):
        return 0.0
    has_red_files = int(b2_radar_meta.get("red_7d_with_file_count") or 0) > 0 or int(b2_radar_meta.get("red_7d_group_f0_count") or 0) > 0
    if has_red_files and drawer in ("DOC_READER", "OFFICE_EXPORT", "KNOWLEDGE_BASE"):
        return 1.0
    return 0.35 if int(b2_radar_meta.get("red_7d_count") or 0) > 0 and drawer in ("PERSONAL_MEMORY", "TASK_PLANNING") else 0.0


def _score_one_spotlight_drawer(
    drawer: str,
    *,
    main_set: set[str],
    turn_query_vec: Any,
    priors: dict[str, Any],
    b2_radar_meta: dict[str, Any] | None,
    laya_verified: bool,
    laya_scores: dict[str, float],
    has_active_map: bool = False,
    mounted_doc_chunks: int = 0,
    has_public_web_active: bool = False,
) -> float:
    if drawer == "PUBLIC_WEB" and not has_public_web_active and drawer not in main_set:
        return -1.0
    main_boost = 1.0 if drawer in main_set else 0.0
    prior_entry = priors.get(drawer) if isinstance(priors.get(drawer), dict) else {}
    cos_sim = max(0.0, _spotlight_cosine(turn_query_vec, prior_entry.get("centroid_768")))
    radar_aff = _b2_radar_drawer_affinity(drawer, b2_radar_meta)
    laya_bonus = 0.15 * float(laya_scores.get(drawer) or 0.0) if laya_verified else 0.0
    map_doc_bonus = _active_map_or_doc_boost(drawer, has_active_map, mounted_doc_chunks, has_public_web_active)
    return round(0.55 * main_boost + 0.30 * cos_sim + 0.15 * radar_aff + laya_bonus + map_doc_bonus, 6)


def _filter_spotlight_drawer_keys(allowed_drawers: Any) -> tuple[str, ...]:
    if allowed_drawers is None:
        return tuple(DRAWER_TO_SHORTCODE_TOOLS.keys())
    allow_set = {str(d).strip().upper() for d in allowed_drawers if str(d).strip()}
    return tuple(d for d in DRAWER_TO_SHORTCODE_TOOLS if d.upper() in allow_set)


def _normalize_allowed_tools_set(allowed_tools: Any) -> set[str] | None:
    if allowed_tools is None:
        return None
    return {str(t).strip() for t in allowed_tools if str(t).strip()}


def _is_shortcode_tool_eligible(tname: str, seen_tools: set[str], gray_set: set[str], allow_tools: set[str] | None) -> bool:
    if tname in seen_tools or tname in gray_set:
        return False
    return allow_tools is None or tname in allow_tools


def _select_top_shortcode_tools(
    ranked_drawers: list[tuple[str, float]],
    gray_set: set[str],
    cap: int,
    allowed_tools: set[str] | None = None,
) -> list[dict[str, Any]]:
    chosen: list[dict[str, Any]] = []
    seen_tools: set[str] = set()
    for drawer, score in ranked_drawers:
        for tname in DRAWER_TO_SHORTCODE_TOOLS.get(drawer, ()):
            if not _is_shortcode_tool_eligible(tname, seen_tools, gray_set, allowed_tools):
                continue
            seen_tools.add(tname)
            chosen.append({"code": f"#T{len(chosen) + 1}", "tool": tname, "drawer": drawer, "score": score})
            if len(chosen) >= cap:
                return chosen
    return chosen


def project_spotlight_desk(
    *,
    turn_query_vec: Any = None,
    main_llm_drawers: list[str] | tuple[str, ...] = (),
    b2_radar_meta: dict[str, Any] | None = None,
    drawer_vector_priors: dict[str, Any] | None = None,
    laya_gate_state: str = "SHADOW_LOG_ONLY",
    laya_drawer_scores: dict[str, float] | None = None,
    grayed_tools: list[str] | tuple[str, ...] = (),
    exhausted_lanes: list[str] | tuple[str, ...] = (),
    max_business_tools: int = SPOTLIGHT_MAX_BUSINESS_TOOLS,
    has_active_map: bool = False,
    mounted_doc_chunks: int = 0,
    has_public_web_active: bool = False,
    allowed_drawers: frozenset[str] | set[str] | list[str] | tuple[str, ...] | None = None,
    allowed_tools: frozenset[str] | set[str] | list[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """FSM-6 B4 768d vector-driven <=5 short-code spotlight projector bounded by WorkRootEnvelope."""
    from xcsoa_runtime.context.derived.f0_rag_flywheel_bridge import get_cached_drawer_vector_priors
    priors = drawer_vector_priors if isinstance(drawer_vector_priors, dict) else get_cached_drawer_vector_priors()
    main_set = {str(d).strip().upper() for d in (main_llm_drawers or ()) if str(d).strip()}
    laya_verified = str(laya_gate_state or "") == "VERIFIED_FASTPATH"
    laya_map = dict(laya_drawer_scores or {})
    eligible_drawers = _filter_spotlight_drawer_keys(allowed_drawers)
    scores = {
        d: _score_one_spotlight_drawer(
            d, main_set=main_set, turn_query_vec=turn_query_vec, priors=priors,
            b2_radar_meta=b2_radar_meta, laya_verified=laya_verified, laya_scores=laya_map,
            has_active_map=bool(has_active_map), mounted_doc_chunks=int(mounted_doc_chunks or 0),
            has_public_web_active=bool(has_public_web_active),
        )
        for d in eligible_drawers
    }
    ranked = [(d, sc) for d, sc in sorted(scores.items(), key=lambda kv: (-kv[1], kv[0])) if sc >= 0.0]
    cap = max(1, min(SPOTLIGHT_MAX_BUSINESS_TOOLS, int(max_business_tools)))
    gray_set = {str(g).strip() for g in (grayed_tools or ()) if str(g).strip()}
    spotlight_items = _select_top_shortcode_tools(ranked, gray_set, cap, _normalize_allowed_tools_set(allowed_tools))
    spot_str = " ".join(f"{it['code']}:{it['tool']}" for it in spotlight_items)
    gray_str = f" ｜ [⚪已消费置灰·本轮禁重调] {','.join(sorted(gray_set))}" if gray_set else ""
    exh_str = f" ｜ [已穷尽通道] {','.join(exhausted_lanes)}" if exhausted_lanes else ""
    md = f"[B4向量分诊短码台] 核心底座：{', '.join(CORE_PERMANENT_RETRIEVAL_TOOLS)} ｜ 业务聚光灯({len(spotlight_items)}/{cap})：{spot_str}{gray_str}{exh_str}"
    return {
        "core_tools": list(CORE_PERMANENT_RETRIEVAL_TOOLS),
        "spotlight_items": spotlight_items,
        "drawer_scores": scores,
        "grayed_tools": sorted(gray_set),
        "exhausted_lanes": list(exhausted_lanes or ()),
        "laya_gate_state": "VERIFIED_FASTPATH" if laya_verified else "SHADOW_LOG_ONLY",
        "markdown": md,
    }


class SpotlightDeskProjector:
    """Stateful facade over `project_spotlight_desk` keeping Token-0 `tools[]` 100% immutable."""

    @staticmethod
    def project(**kwargs: Any) -> dict[str, Any]:
        return project_spotlight_desk(**kwargs)


def _append_optional_ledger_line(lines: list[str], line: str) -> None:
    clean = str(line or "").strip()
    if clean:
        lines.append(clean)


def render_work_ledger_header(
    *,
    work_id: str,
    work_revision: int,
    tools_used: int,
    tools_limit: int = 12,
    completed_badges: list[str],
    work_memories: list[str],
    pinned_handles: list[str],
    active_tool_names: list[str],
    active_plan_summary: str = "",
    active_context_id: str = "",
    folded_context_ids: list[str] | None = None,
    highlight_badges: list[str] | None = None,
    unlocked_drawers: list[str] | None = None,
    include_toolbench: bool = False,
    lineage_triage_status: str = "",
    hinge_workbench_md: str = "",
    spotlight_desk_md: str = "",
    allowed_drawers: frozenset[str] | set[str] | list[str] | tuple[str, ...] | None = None,
) -> str:
    """Render the Markdown Work Ledger + Context/Highlight Handle Desk + Panoramic Toolbench."""
    done_str = " ｜ ".join(completed_badges[-4:]) if completed_badges else "尚无工具调用"
    dedup_wms: list[str] = []
    for raw_wm in (work_memories or ()):
        clean_wm = str(raw_wm or "").strip()
        if not clean_wm:
            continue
        prefixed = clean_wm if clean_wm.startswith("WM:") else f"WM:{clean_wm}"
        if prefixed not in dedup_wms:
            dedup_wms.append(prefixed)
    wm_str = ", ".join(dedup_wms) if dedup_wms else "空"
    pin_str = ", ".join(dict.fromkeys(str(p) for p in (pinned_handles or ()) if p)) if pinned_handles else "默认自动续接最新回执"
    desk_str = ", ".join(active_tool_names)
    lines = [
        f"[工单账本] 工单 {work_id[:12]}（第 {work_revision} 轮上下文）｜工具调用：已用 {tools_used}/{tools_limit} 次",
        f"[已办事项] {done_str}",
        f"[工作记忆库] {wm_str} ｜ [调用记忆台] {pin_str}",
    ]
    if active_context_id or folded_context_ids or highlight_badges:
        ctx_part = f"当前活跃纪元：{active_context_id or 'CTX1'}"
        if folded_context_ids:
            ctx_part += f"（已折叠可回编译：{', '.join(folded_context_ids[-6:])}）"
        hl_part = f"近期高光备忘：{', '.join(highlight_badges[:6])}" if highlight_badges else "近期高光备忘：暂无"
        lines.append(f"[上下文留号台] {ctx_part} ｜ {hl_part}")
    if active_plan_summary:
        lines.append(active_plan_summary)
    _append_optional_ledger_line(lines, lineage_triage_status)
    _append_optional_ledger_line(lines, spotlight_desk_md)
    _append_optional_ledger_line(lines, hinge_workbench_md)
    if include_toolbench:
        from xcsoa_runtime.tessera.plugin_bus import render_panoramic_toolbench_overview
        lines.append(render_panoramic_toolbench_overview(unlocked_drawers, allowed_drawers=allowed_drawers))
    lines.append(
        f"[当前桌面工具] {desk_str} ｜ [排版约束] 结论先行，飞书纯文本严禁输出 **加粗星号**、#标题或 -/* 子项，最多仅允许一组平级 1./2./3.（总数不超过3条）"
    )
    _hdr = "\n".join(lines)
    try:
        from xcsoa_ext_overwatch.tap_emitter import emit_overwatch_tap as _ow_tap
        _ow_tap(tap_id=4, layer_enum=4, origin_db_family="WORKSPACE_TRIAGE_DESK", origin_db_relpath="workspace/journal/events.jsonl", origin_table_or_stream="triage_ledger_snapshot", origin_primary_key=f"{work_id}:r{work_revision}", origin_revision_or_gen=int(work_revision), primary_keys={"work_id": str(work_id), "work_revision": int(work_revision)}, numeric_telemetry={"tools_used": int(tools_used), "tools_limit": int(tools_limit)}, payload={"active_tool_names": list(active_tool_names), "pinned_handles": list(pinned_handles)}, fact_plane_bitmap=0b11000)
    except Exception:
        pass
    return _hdr


def format_tool_receipt_badge(
    *,
    ok: bool,
    handle: str | None,
    tool_name: str,
    headline: str,
    body_markdown: str = "",
) -> str:
    """Deterministic positive/negative 1-line feedback badge at top of role='tool'."""
    if ok:
        tag = f"✓ [执行成功 -> 记入工单账本 {handle}｜{tool_name}｜M03 已验权] {headline}"
    else:
        tag = f"✗ [未执行拦截｜{tool_name}｜零外部副作用] {headline}"
    return f"{tag}\n{body_markdown}".strip()


_COLON_HANDLE_RE = re.compile(r"^(SUM|MSG|OUT|E|ATT|ASSET|WEB|IMG|CTX|HL|LTM|CBR):(\d+)$")


def _normalize_colon_handle(h: str, registry: HostHandleRegistry) -> str:
    """Fix occasional model colon typos like 'OUT:5' -> 'OUT5' when valid/registered."""
    m = _COLON_HANDLE_RE.match(h)
    if m:
        candidate = f"{m.group(1)}{m.group(2)}"
        if candidate in registry._by_handle:
            return candidate
    return h


def _sanitize_memory_name(raw: str) -> str:
    """Normalize a model-supplied memory.save name to satisfy work_records._memory_name."""
    s = (raw or "").strip()
    if not s:
        return ""
    if s.casefold() in ("map", "map.md"):
        s = "work_plan_note"
    if len(s) <= 80 and re.fullmatch(r"[^\W_][\w-]*(?:\.[\w-]+)*", s):
        return s
    # Replace disallowed chars (spaces, colons, slashes, parens, etc.) with '_' and clean edges.
    cleaned = re.sub(r"[^\w.-]+", "_", s)
    cleaned = re.sub(r"\.{2,}", ".", cleaned)
    cleaned = re.sub(r"_{2,}", "_", cleaned)
    cleaned = cleaned.strip("_.-")
    # Ensure each dot-separated segment is non-empty and starts with word/hyphen char.
    segs = [seg.strip("_-") for seg in cleaned.split(".") if seg.strip("_-")]
    cleaned = ".".join(segs)[:72]
    if not cleaned or cleaned[0] in ("_", "-", ".") or cleaned.casefold() in ("map", "map.md"):
        cleaned = f"note_{cleaned}" if cleaned else "work_note"
    if not re.fullmatch(r"[^\W_][\w-]*(?:\.[\w-]+)*", cleaned):
        cleaned = "work_note"
    return cleaned


def _coerce_str_list(raw: Any, *, allow_numbers: bool = False) -> list[str]:
    """Coerce model tool arguments that should be string lists (handles JSON-encoded strings like '[]')."""
    if raw is None:
        return []
    if isinstance(raw, str):
        s = raw.strip()
        if not s:
            return []
        if s.startswith("["):
            try:
                parsed = json.loads(s)
            except ValueError:
                return []
            if isinstance(parsed, list):
                raw = parsed
            else:
                return []
        else:
            return [s]
    if isinstance(raw, (list, tuple)):
        out: list[str] = []
        for item in raw:
            if isinstance(item, str):
                s = item.strip()
                if s:
                    out.append(s)
            elif allow_numbers and isinstance(item, (int, float)) and not isinstance(item, bool):
                out.append(str(item).strip())
        return out
    return []


_BUILTIN_TRIAGE_TOOLS = frozenset({
    "context.search",
    "clock.reveal_timeline",
    "subtasks.split",
    "plan.map",
    "feishu.react",
    "toolbox.unlock",
    "memory.save",
    "card.propose",
    "skill.load",
    "skill.create",
    "important.mark",
    "checkin.register_topic",
    "memory.patch",
    "style.patch",
    "report.generate",
})


_KNOWN_COLON_TO_CANONICAL_TOOL_MAP: dict[str, str] = {
    "doc.mount": "mount-native-document",
    "doc.read": "read-native-document",
    "doc.search": "search-native-documents",
    "plan.propose": "plan.map",
    "archive.search": "context.search",
    "sandbox.run_python": "run-current-source",
    "export.deliver_file": "export-controlled-document",
    "dashboard.inspect": "read-registered-dashboard",
    "knowledge.search": "search-file-knowledge",
}


def _resolve_direct_or_alias_tool_name(
    raw: str,
    available_tool_refs: set[str] | list[str] | tuple[str, ...] | None,
) -> tuple[str | None, set[str]]:
    avail_set = set(available_tool_refs) if available_tool_refs is not None else set()
    if not raw or raw in _BUILTIN_TRIAGE_TOOLS or raw in avail_set:
        return raw, avail_set
    mapped = _KNOWN_COLON_TO_CANONICAL_TOOL_MAP.get(raw, "")
    if mapped and (mapped in _BUILTIN_TRIAGE_TOOLS or mapped in avail_set):
        return mapped, avail_set
    return (raw, avail_set) if available_tool_refs is None else (None, avail_set)


def canonicalize_dual_track_tool_name(
    name: str,
    available_tool_refs: set[str] | list[str] | tuple[str, ...] | None,
) -> str:
    """Recover XML-spliced, exact-whitelist alias, or slightly misspelled tool names against authorized refs."""
    raw = str(name or "").strip()
    direct, avail_set = _resolve_direct_or_alias_tool_name(raw, available_tool_refs)
    if direct is not None:
        return direct
    prefix = re.split(r"[=:\s(]+", raw, maxsplit=1)[0].strip()
    if prefix in _BUILTIN_TRIAGE_TOOLS or prefix in avail_set:
        return prefix
    if len(prefix) >= 8:
        pref_matches = [ref for ref in avail_set if ref.startswith(prefix)]
        if len(pref_matches) == 1:
            return pref_matches[0]
    import difflib
    close = difflib.get_close_matches(prefix or raw, sorted(avail_set), n=2, cutoff=0.82)
    if len(close) == 1:
        return close[0]
    return raw


def _prepare_memory_save_plan_transition(
    args: dict[str, Any],
    md: str,
    pinned: list[str],
    registry: HostHandleRegistry,
    work_memory_versions: dict[str, int],
) -> tuple[str, list[str], str | None, list[str]]:
    raw_saving_name = (args.get("name") or "").strip()
    saving_name = _sanitize_memory_name(raw_saving_name)
    if (
        saving_name
        and isinstance(registry.active_plan, dict)
        and registry.active_plan.get("mode") == "MAP"
        and registry.ready_plan_nodes
    ):
        cur_nid = registry.ready_plan_nodes[0]
        plan_nodes = [n for n in (registry.active_plan.get("nodes") or ()) if isinstance(n, dict)]
        other_exp = {str(n.get("expected_result")) for n in plan_nodes if n.get("node_id") != cur_nid and n.get("expected_result")}
        cur_node = next((n for n in plan_nodes if n.get("node_id") == cur_nid), None)
        exp_name = str((cur_node or {}).get("expected_result") or "")
        if exp_name and exp_name not in work_memory_versions and saving_name != exp_name and saving_name not in other_exp:
            probe_body = str(args.get("content") or args.get("body") or md or "")
            if not looks_like_task_interaction_draft(extract_json_object_from_text(probe_body)):
                saving_name = exp_name
    if not saving_name:
        return "", pinned, None, []
    raw_self_handle = f"WM:{raw_saving_name}"
    self_handle = f"WM:{saving_name}"
    updated_pinned = [self_handle if h in (raw_self_handle, self_handle) else h for h in pinned]
    if registry._by_handle.get(self_handle) is None:
        registry.register_work_memory(saving_name, version=int(work_memory_versions.get(saving_name, 0)) + 1)
    next_nid, auto_wm = registry.resolve_plan_transition_on_memory_save(saving_name)
    cur_ready = registry.ready_plan_nodes[0] if registry.ready_plan_nodes else None
    if self_handle not in auto_wm and next_nid and next_nid != cur_ready:
        auto_wm.append(self_handle)
    return saving_name, updated_pinned, next_nid, auto_wm


def _intersect_available_tools_with_root_envelope(
    available_tool_refs: set[str] | list[str] | tuple[str, ...] | None,
    live_work: dict[str, Any] | None,
) -> set[str] | None:
    base = set(available_tool_refs) if available_tool_refs is not None else None
    if not isinstance(live_work, dict):
        return base
    auth = live_work.get("_session_authorized_tool_refs")
    if not isinstance(auth, (set, frozenset, list, tuple)):
        return base
    auth_set = {str(x) for x in auth if str(x).strip()}
    return (base & auth_set) if base is not None else auth_set


def normalize_qwen_dual_track_to_v3(
    *,
    content_markdown: str | None,
    tool_calls: list[dict[str, Any]] | None,
    registry: HostHandleRegistry,
    visible_observation_Refs: list[str],
    work_memory_versions: dict[str, int],
    step_seq: int,
    auto_latest_observation_handle: str | None = None,
    active_plan_ref: dict[str, Any] | None = None,
    plan_revision: int | None = None,
    available_tool_refs: set[str] | list[str] | tuple[str, ...] | None = None,
    mounted_documents: dict[str, dict[str, Any]] | None = None,
    live_work: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compile Qwen native (content + tool_calls) 1:1 into DECISION_SCHEMA_V3 via DualTrackAdapterSpec."""
    from xcsoa_runtime.workspace.dual_track_adapters import (
        DualTrackNormalizeContext,
        dispatch_dual_track_adapter,
    )

    md = (content_markdown or "").strip()
    calls = list(tool_calls or ())
    if not calls:
        return {
            "kind": "final",
            "answer": md or "（空回复）",
            "observation_refs": list(dict.fromkeys(visible_observation_Refs)),
        }

    fn = calls[0].get("function") or {}
    name = canonicalize_dual_track_tool_name(fn.get("name") or "", available_tool_refs)
    raw_args = fn.get("arguments") or "{}"
    args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)

    from xcsoa_runtime.tessera.plugin_bus import normalize_pinned_handles_for_next_call
    raw_pinned = [_normalize_colon_handle(h, registry) for h in _coerce_str_list(args.get("pin_for_next"))[:6]]
    pinned, _retained_ctx_pins = normalize_pinned_handles_for_next_call(raw_pinned, registry)
    registry.retained_context_pins = _retained_ctx_pins

    resolved_saving_name = ""
    plan_next_node_id: str | None = None
    plan_auto_wm_handles: list[str] = []
    if name == "memory.save":
        resolved_saving_name, pinned, plan_next_node_id, plan_auto_wm_handles = _prepare_memory_save_plan_transition(
            args, md, pinned, registry, work_memory_versions
        )

    cur_ready_nid = registry.ready_plan_nodes[0] if registry.ready_plan_nodes else None
    fold_completed_obs = bool(name == "memory.save" and plan_next_node_id and plan_next_node_id != cur_ready_nid)
    forced_deep = isinstance(live_work, dict) and live_work.get("_forced_next_model_role") == "DEEP"
    req_role = "DEEP" if (args.get("escalate_to_deep") is True or forced_deep) else None
    req_purpose = str(args.get("escalate_reason") or "CONTINUE_CURRENT_TASK")[:256]

    next_call = registry.build_next_call_v2(
        request_id=f"triage-step-{step_seq}",
        purpose=req_purpose,
        pinned_handles=pinned,
        auto_latest_observation_handle=None if fold_completed_obs else auto_latest_observation_handle,
        active_plan_ref=active_plan_ref,
        plan_revision=plan_revision,
        node_id=plan_next_node_id,
        extra_wm_handles=plan_auto_wm_handles,
        model_role=req_role,
        tool_name=name,
    )

    clean_args = {
        k: v for k, v in args.items()
        if k not in ("pin_for_next", "escalate_to_deep", "escalate_reason", "replace_active")
    }
    ctx = DualTrackNormalizeContext(
        tool_name=name,
        args=args,
        clean_args=clean_args,
        md=md,
        registry=registry,
        visible_observation_refs=visible_observation_Refs,
        work_memory_versions=work_memory_versions,
        step_seq=step_seq,
        pinned=pinned,
        resolved_saving_name=resolved_saving_name,
        auto_latest_observation_handle=auto_latest_observation_handle,
        active_plan_ref=active_plan_ref,
        plan_revision=plan_revision,
        available_tool_refs=_intersect_available_tools_with_root_envelope(available_tool_refs, live_work),
        mounted_documents=mounted_documents,
        next_call=next_call,
        helpers={
            "DRAWER_MAP": DRAWER_MAP,
            "VALID_NATIVE_DOC_OPERATIONS": _VALID_NATIVE_DOC_OPERATIONS,
            "TASK_PROPOSAL_PENDING_CONFIRM_ANSWER": TASK_PROPOSAL_PENDING_CONFIRM_ANSWER,
            "is_sha256_hex": _is_sha256_hex,
            "coerce_str_list": _coerce_str_list,
            "normalize_colon_handle": _normalize_colon_handle,
            "sanitize_memory_name": _sanitize_memory_name,
            "extract_json_object_from_text": extract_json_object_from_text,
            "looks_like_task_interaction_draft": looks_like_task_interaction_draft,
            "normalize_feishu_reaction_emoji": normalize_feishu_reaction_emoji,
        },
        work=live_work,
    )
    return dispatch_dual_track_adapter(ctx)


def _emit_drawer_exposure_tap(
    *,
    available_tool_refs: Any,
    selected_tool: str | None,
    rejected_code: str | None = None,
    step_seq: int = 0,
) -> None:
    try:
        from xcsoa_ext_overwatch.tap_emitter import emit_overwatch_tap as _ow_tap
        avail_list = sorted(str(x) for x in (available_tool_refs or ()))
        _ow_tap(
            tap_id=7,
            layer_enum=4,
            origin_db_family="WORKSPACE_TRIAGE_DESK",
            origin_db_relpath="workspace/journal/events.jsonl",
            origin_table_or_stream="tool_drawer_exposure_vs_selection",
            origin_primary_key=f"step:{step_seq}:{selected_tool or 'final'}",
            origin_revision_or_gen=int(step_seq or 1),
            primary_keys={"step_seq": int(step_seq or 0), "selected_tool": str(selected_tool or "")},
            numeric_telemetry={"exposed_tool_count": len(avail_list)},
            payload={
                "exposed_tool_refs": avail_list[:32],
                "selected_tool": selected_tool,
                "rejected_error_code": rejected_code,
            },
            fact_plane_bitmap=0b111000,
        )
    except Exception:
        pass


def guard_normalize_qwen_dual_track(**kwargs: Any) -> dict[str, Any]:
    """Safe wrapper that converts any TriageHandleError into a zero-side-effect ✗ receipt."""
    raw_calls = kwargs.get("tool_calls") or ()
    first_fn = ((raw_calls[0].get("function") or {}).get("name") if raw_calls and isinstance(raw_calls[0], dict) else None)
    try:
        decision = normalize_qwen_dual_track_to_v3(**kwargs)
        _emit_drawer_exposure_tap(
            available_tool_refs=kwargs.get("available_tool_refs"),
            selected_tool=first_fn,
            rejected_code=None,
            step_seq=int(kwargs.get("step_seq") or 0),
        )
        return {"ok": True, "handler_called": True, "decision": decision, "receipt_badge": None}
    except TriageHandleError as err:
        _emit_drawer_exposure_tap(
            available_tool_refs=kwargs.get("available_tool_refs"),
            selected_tool=err.tool_name or first_fn,
            rejected_code=err.code,
            step_seq=int(kwargs.get("step_seq") or 0),
        )
        badge = format_tool_receipt_badge(
            ok=False,
            handle=None,
            tool_name=err.tool_name or "triage_desk",
            headline=err.detail,
        )
        return {
            "ok": False,
            "handler_called": False,
            "error_code": err.code,
            "decision": None,
            "receipt_badge": badge,
        }
