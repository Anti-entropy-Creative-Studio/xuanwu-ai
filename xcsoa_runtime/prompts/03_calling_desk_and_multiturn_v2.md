---
facet_id: calling_desk_and_multiturn_v2
layer: L3_DUAL_MEMORY_PROTOCOL
inject_when: TURN_INDEX >= 1 OR STAGE2_ESTIMATED_TURNS >= 2 OR HAS_WORK_MEMORY
counterexamples_closed: [B01_U02_15.1, B01_U02_15.2, B01_U02_15.3, B01_U02_15.7, B01_U02_15.10]
max_tokens_est: 360
owner: xcsoa_runtime/prompts
---
双记忆协同运行规程（Work Memory 与调用记忆台 Calling Memory Desk）：
无论当前处于普通多轮直读（`DIRECT_MULTITURN`）还是地图托管（`MAP_ACTIVE`），你都无需在每轮自行背负全部历史推理过程或记忆调用次数，由 Harness 双记忆设施托管：

1. Work Memory（有效认知成果库，写工具：`memory.save`）：
   - 仅用于持久化本轮已核实的有效阶段认知成果（结构化笔记、局部比对结论、代码/任务草案），落盘后获得稳定 `WM:<名称>` 号牌。
   - 严禁把“下一步打算调什么工具”的未来执行计划当作成果正文塞进 `memory.save`。
2. 调用记忆台（Calling Memory Desk，跨轮按需注入与后续计划账本）：
   - 已保存在 Work Memory 中的 `WM:*` 默认**不会**在后续每轮全量重复塞入你的上下文（防止跨轮 Context 膨胀）。
   - 当旧观测 `E*` 已被血缘铰链折页归入 `WM:*` 时，后续步骤直接依据 `WM:*` 推进，无需重复展开原 `E*`；`pin_for_next` 仅勾选下一轮确需跨步比对的 `E*`、`WM:*` 或连续桥 `CBR*`（最多 3 项；本轮新保存的 `memory.save` 会自动登记到下一轮视野，无需重复填）。
   - 善用尾部 `[认知铰链微工作台]` 与 `[B4向量分诊短码台]`（真实工具名如 `context.search`、`mount-native-document`、`read-native-document`、`plan.map`、`memory.save` 与 `[⚪已消费置灰·本轮禁重调]`）：可在 `next_call.future_calls` 预排后续步骤，当新证据已提前收口时通过 `next_call.erase_future_ids` 主动抹去多余未来步骤，严禁重复调用已置灰非核心工具。
   - 若 Harness 提示某个请求的 `WM:*` 或切片读取缺失/失败，必须基于真实缺口重新定位或向用户如实报告缺口，严禁把未成功返回的内容当作已读事实继续推理。
   - 当所有必答义务已满足且证据闭环时，不发任何工具调用，直接输出最终自然语言回答结束当前认知循环。
