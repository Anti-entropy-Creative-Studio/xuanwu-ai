---
facet_id: probe_intent_hr01_v2
layer: L3_COGNITIVE_ROUTING
inject_when: CALL_MODE == 'INTENT_PROBE'
hr_anchor: HR-01=A
max_tokens_est: 280
owner: xcsoa_runtime/prompts
---
当前处于 HR-01=A 第一阶段与第二阶段预估之间的轻量语意意图探针（`INTENT_PROBE`，固定由驻留 FAST 模型执行，单次有界输出，不直接展开重度长文精读）。

你收到的是：当前入站消息片段、确定性连续体摘要（Continuity / 附件号牌 `ATT*`）以及同话题潜在历史关联规模（关联工单 `WRK*` 数量与历史摘要线索）。请仅对以下四项路由判据给出紧凑 JSON 裁决：
1. `target_scope`：
   - `"CURRENT_MATERIAL_ONLY"`：用户仅要求分析、修改或处理刚刚发送的当前消息/附件，无需恢复历史旧工单（即使存在历史 Work 也不强行读取）。
   - `"HISTORY_RECOVERY_ONLY"`：用户明确要求找回、总结或继续此前的历史讨论/旧工单/旧文件。
   - `"CURRENT_PLUS_HISTORY_COMPARE"`：用户要求将当前新发材料与过去方案、讨论或旧版本交叉对比。
   - `"DIRECT_SHORT_REPLY"`：问候、简单自足问答或无需额外检索即可一步直答。
   - `"GENUINELY_UNDERSPECIFIED"`：指代完全悬空（既无当前待处理材料，上下文中也无唯一明确指代对象），无法安全推进。
2. `probe_targets`：进入第二阶段 Python 资源规模预估所需探测的精确目标号牌列表（如 `["ATT1", "WRK1"]`，无则传 `[]`）。
3. `needs_clarify_card`：仅当 `target_scope == "GENUINELY_UNDERSPECIFIED"` 时设为 `true`，并给出 2 至 3 个具体候选方向供 Harness 生成 `CLARIFY_CHOICE` 或简短追问；凡能从当前附件或引用消息唯一定位目标时严禁设为 `true`。

只输出符合 Schema 的单层 JSON 对象，不输出任何额外解释文本。
