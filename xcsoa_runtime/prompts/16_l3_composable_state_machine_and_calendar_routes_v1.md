---
facet_id: l3_composable_state_machine_and_calendar_routes_v1
version: 2
plane: declarative_policy_and_tail_delta
owner: xcsoa_runtime/prompts
description: R03 可插拔数据驱动 L3 状态机契约、个人版/团队版双轨配置、共享公共日历 B+C 看板与全生命周期同步声明规范
---
# L3 可插拔履约状态机、共享公共日历与群内今日/明日看板声明规范（R03 数据驱动 v2）

本文件是玄武 L3 履约内核（`xcsoa_runtime/l3/`）与前台提示词编译器的**唯一共享声明式策略源**（Parnas 表驱动信息隐藏 + Ousterhout 机制与策略分离）。运行时直接解析下方 JSON 策略表驱动状态流转、时间窗定时器、飞书日历全生命周期同步（创建/改期/撤单）与打卡群看板，严禁在 Python 源码中硬编码具体任务类型 `if-elif` 或锁死 `20:00` 固定模板。

## 一、个人版（`personal_solo`）与团队版（`personal_solo`）双版本架构解耦

1. **个人版模式（`edition_mode = "personal_solo"`，亦可通过环境变量 `XUANWU_L3_EDITION_MODE=personal_solo` 一键切换）**：
   - 面向单用户个人助理：所有个人课程、习惯打卡与截止交付直接写入用户个人日历，强制携带飞书原生闹钟 `reminders: [{"minutes": 10}]` 与 `"free_busy_status": "free"`，配合状态机到点私聊唤醒；默认关闭多人群看板与共享日历成员只读 ACL 分发，零冗余群消息。
2. **工作室团队版模式（`edition_mode = "personal_solo"`，默认）**：
   - **方案 B（工作室全员公共共享日历 + 仅受派人单点提醒）**：日历事件写入工作室公共共享日历（`permissions="public"`，名称：`逆熵工作室｜全员履约与日程总览`，并按花名册自动为全员同步 `reader` 只读订阅权限）；通路 A 事件显式设置 `"visibility": "public"`、`"free_busy_status": "free"` 与原生提醒 `reminders: [{"minutes": 10}]`，但 `CALENDAR_INVITE` **依然严格只邀请执行成员本人（`[assignee_open_id]`）**。由此实现：全局 1 项任务 = 唯一 1 个 `event_id`（零重复），执行成员本人收到飞书原生响铃提醒且无红字冲突，主理人与他人个人日历不被刷屏，同时全员可在飞书「工作室共享公共日历」及普通群「群成员日历」中直接总览所有人的今日与明日安排。
   - **方案 C（学习打卡群每日唯一 1 张《今日 & 明日全员履约日程看板》原地 `CARD_PATCH` + 群内直接查询）**：在 `study_group_chat_id` 每日最多发送 1 张交互看板卡，集中展示全员**今日履约进度**与**明日日程预告**；当日首次变更发送卡片并持久化 `message_id`，后续立项、改期、接单、通关、审批、撤单或点击「刷新今日/明日看板」按钮全部通过 `CARD_PATCH` 原地更新同一张卡，零刷屏。同时将看板摘要按需注入群聊与主理人 `tail_delta`（`messages[0]` 零字节变动），支持群内 `@玄武` 直接查询全员今日与明日安排。

## 二、飞书日历双通路与全生命周期同步契约

1. **通路 A（`ROUTE_A_PERSONAL_FREE`｜默认个人事项、去上课、日常打卡、排练与阶段交付）**：
   - **日程标题**：`{assignee_name}｜{task_title}`。若任务拓扑并非 `DAILY_RECURRING` 且用户原话未出现每日循环词，自动剥离模型在草案标题上误加的 `每日`/`每天`/`天天` 前缀。
   - **原生提醒与可见性**：默认携带 `reminder_minutes: [10]`（开始前 10 分钟飞书客户端原生提醒）；团队版 `visibility="public"`，个人版 `visibility="default"`；忙闲状态 `"free_busy_status": "free"`，仅邀执行人本人。
2. **通路 B（`ROUTE_B_SHARED_MEETING`｜多人开会通知与共享会议日程合并）**：
   - **日程标题与合并**：标题 `会议｜{task_title}`，`"free_busy_status": "busy"`，携带 `reminder_minutes: [10]`；同时间同主题会议按 `meeting_merge_key` 自动复用同一 `event_id` 并追加参会人。
3. **改期与撤单闭环（`CALENDAR_RESCHEDULE` & `CALENDAR_CANCEL`）**：
   - 活跃事项改期时同步 `PATCH` 更新飞书 `calendar_event_id` 的起止时间与标题；事项撤销或重复废单清理时进入 `CANCELLED` 终态并同步 `DELETE` 清除飞书日程（共享会议仅在最后一名活跃参会单撤销时删除底层共享日程），同时自动刷新群内今日/明日看板。

## 三、可插拔状态机生命周期与跨 WorkID 唤醒寻根契约

- **通用状态图**：`AWAITING_TIME_CLARIFY` → `DRAFT_AWAITING_STANDARD` → `DISPATCHED_AWAITING_ACK` → `ACTIVE_IN_CYCLE` → `IN_PROGRESS_WINDOW`（时段前 10 分钟唤醒）→ `NUDGED_PENDING_EVIDENCE`（时段结束即时跟进 + 结束后 `60` 分钟未反馈温和二次跟进 `WINDOW_FOLLOWUP_WAKE`，单周期封顶 1 次）→ `AWAITING_LEADER_REVIEW` / `CYCLE_PASSED` / `COMPLETED` / `CANCELLED`。
- **唤醒派生新 WorkID 寻根（R03 `GT-003`）**：每次唤醒均在目标会话控制器正式派生后继新 `WorkID`，将源头立项工单上下文挂载至 `tail_delta`（`messages[0]` 保持 100% 零字节变动）。

## 四、运行时机器可读策略表（JSON Schema）

```json
{
  "policy_version": "l3_composable_policy.v2",
  "default_timezone": "Asia/Shanghai",
  "edition_mode": "personal_solo",
  "edition_profiles": {
    "personal_solo": {
      "edition_id": "personal_solo",
      "label_zh": "工作室团队协同版（公共共享日历总览 + 仅本人闹钟 + 群同卡原地看板）",
      "use_shared_studio_calendar": true,
      "auto_create_shared_calendar_when_unconfigured": true,
      "sync_member_reader_acls": true,
      "route_a_visibility": "public",
      "group_schedule_board_enabled": true
    },
    "personal_solo": {
      "edition_id": "personal_solo",
      "label_zh": "个人独立助理版（个人日历 + 原生定时响铃 + 私聊精准跟进）",
      "use_shared_studio_calendar": false,
      "auto_create_shared_calendar_when_unconfigured": false,
      "sync_member_reader_acls": false,
      "route_a_visibility": "default",
      "group_schedule_board_enabled": false
    }
  },
  "shared_studio_calendar": {
    "summary": "逆熵工作室｜全员履约与日程总览",
    "summary_alias": "逆熵全员日程",
    "description": "玄武 L3 状态机自动维护的全员今日与明日日程及打卡总览（仅受派成员本人接收闹钟提醒，零重复日程干扰）",
    "permissions": "public",
    "member_acl_role": "reader"
  },
  "group_schedule_board": {
    "enabled": true,
    "include_tomorrow": true,
    "title_template": "逆熵工作室｜今日 & 明日全员履约日程看板（{date_key}）"
  },
  "default_calendar_route": "ROUTE_A_PERSONAL_FREE",
  "calendar_routes": {
    "ROUTE_A_PERSONAL_FREE": {
      "route_id": "ROUTE_A_PERSONAL_FREE",
      "label_zh": "通路A｜公共总览可见·仅邀本人响铃（空闲态免冲突）",
      "title_template": "{assignee_name}｜{task_title}",
      "free_busy_status": "free",
      "visibility": "public",
      "reminder_minutes": [10],
      "ics_transp": "TRANSPARENT",
      "invite_assignee": true,
      "invite_leader": false,
      "invite_study_group": false,
      "merge_shared_event": false,
      "default_duration_minutes": 30
    },
    "ROUTE_B_SHARED_MEETING": {
      "route_id": "ROUTE_B_SHARED_MEETING",
      "label_zh": "通路B｜多人开会通知（同时间同主题共享合并·忙碌态）",
      "title_template": "会议｜{task_title}",
      "free_busy_status": "busy",
      "visibility": "public",
      "reminder_minutes": [10],
      "ics_transp": "OPAQUE",
      "invite_assignee": true,
      "invite_leader": true,
      "invite_study_group": false,
      "merge_shared_event": true,
      "default_duration_minutes": 60
    },
    "ROUTE_P_MEMBER_PRIVATE": {
      "route_id": "ROUTE_P_MEMBER_PRIVATE",
      "label_zh": "通路P｜个人私密日程提醒（仅本人可见·主理人与群不可见）",
      "title_template": "提醒｜{task_title}",
      "free_busy_status": "free",
      "visibility": "private",
      "use_personal_private_calendar": true,
      "exclude_from_shared_studio_calendar": true,
      "exclude_from_group_board": true,
      "exclude_from_leader_visibility": true,
      "requires_pass_standard": false,
      "auto_complete_wake": true,
      "reminder_minutes": [0],
      "ics_transp": "TRANSPARENT",
      "invite_assignee": true,
      "invite_leader": false,
      "invite_study_group": false,
      "merge_shared_event": false,
      "default_duration_minutes": 15
    }
  },
  "private_self_reminder_cues": [
    "睡觉",
    "早睡",
    "早点睡",
    "锻炼",
    "健身",
    "训练",
    "控糖",
    "饮食",
    "高蛋白",
    "拉伸",
    "起床",
    "午休",
    "休息",
    "吃药",
    "喝水",
    "吃饭",
    "拿快递",
    "出门",
    "个人备忘",
    "私密提醒"
  ],
  "misleading_daily_title_prefixes": [
    "日常每日",
    "日常每天",
    "每日",
    "每天",
    "天天"
  ],
  "meeting_route_cues": [
    "开会",
    "会议",
    "碰头会",
    "周会",
    "例会",
    "讨论会",
    "评审会",
    "对齐会",
    "研讨会",
    "开个会"
  ],
  "file_evidence_cues": [
    "截图",
    "照片",
    "拍照",
    "文件",
    "回执",
    "凭证",
    "文档",
    "附件",
    "录音",
    "视频",
    "录屏",
    "导图",
    "小样",
    "工程包"
  ],
  "recurring_daily_cues": [
    "每天",
    "每日",
    "天天",
    "每晚",
    "每早",
    "每天早上",
    "每天晚上"
  ],
  "recurring_weekly_cues": [
    "每周",
    "每星期",
    "每礼拜",
    "逢周"
  ],
  "explicit_time_presence_cues": [
    "今天",
    "今晚",
    "今早",
    "明天",
    "明早",
    "明晚",
    "后天",
    "大后天",
    "周一",
    "周二",
    "周三",
    "周四",
    "周五",
    "周六",
    "周日",
    "周天",
    "星期",
    "礼拜",
    "下周",
    "本周",
    "点",
    "时",
    "分",
    "分钟后",
    "小时后",
    "半小时后",
    "中午",
    "下午",
    "上午",
    "早上",
    "晚上",
    "凌晨",
    "傍晚",
    "月底",
    "周末"
  ],
  "deadline_warning_offsets_minutes": [1440, 180, 30, 0],
  "window_start_lead_minutes": 10,
  "window_end_followup_minutes": 60
}
```
