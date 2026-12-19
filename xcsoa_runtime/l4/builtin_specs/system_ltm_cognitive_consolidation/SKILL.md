---
skill_slug: system_ltm_cognitive_consolidation
version: 1
domain: BUILTIN_READONLY
trigger_summary: 双周消费 14 天动态记忆、L3 任务日程与打卡曲线，按认知科学原则蒸馏更新个人五切面长期记忆
---
# 系统元规范：双周长期记忆认知科学蒸馏规程

## 1. 触发情境（When to Trigger）
- 每 14 天周期执行 `consolidate_biweekly_ltm(internal_member_id)`，统一消费该自然人的 14 天动态轨迹、L3 任务日程完成态与每日打卡一句话总结曲线。

## 2. 认知科学蒸馏四准则
1. **情景转图式（Episodic-to-Semantic Consolidation）**：严禁将单日流水账（如“某日背了几个词”）堆入长期记忆；仅当同类行为模式、有效方法或稳定短板具备 `Observation Count >= 3` 次重复实证时，方允许升格进入五切面长期记忆。
2. **证据溯源（Evidence-Backed Belief）**：每条长期记忆信念必须附带简明证据注记（格式 `[证据: 周期/指标变化/方法来源]`），无观测证据支撑的臆断一律丢弃。
3. **时序信念修正（Temporal Belief Revision）**：当新 2 周的实证表现推翻旧判断（例如原本单词薄弱，现连续高正确率稳定通关），将旧信念折叠至该切面底部的 1 行“已演进历史注记”，以最新实证状态覆盖主条目，防止信息膨胀。
4. **体积约束与消费归档**：总纲 `personal.md` 保持 `<= 250 tokens`，单个切面正文严格 `<= 1200` 字符；原子写入并校验 SHA-256 成功后，将已消费的 14 天动态轨迹打上 `consolidated_at_ms` 移入归档批次。

## 3. 五大切面职责边界
- `profile`：核心身份背景、学科或岗位角色与能力基线；
- `preferences`：沟通节奏、反馈颗粒度、排版与交互偏好；
- `methods_and_skills`：经验证有效的学习/工作方法与个人 L4 技能索引；
- `projects_and_tasks`：长期负责课题、L3 周任务履约稳定性与里程碑；
- `growth_relations`：阶段突破记录、卡点预警与协作配合脉络。
