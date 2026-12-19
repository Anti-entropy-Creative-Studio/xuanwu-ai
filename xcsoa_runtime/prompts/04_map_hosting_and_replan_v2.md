---
facet_id: map_hosting_and_replan_v2
layer: L3_MAP_ORCHESTRATION
inject_when: RECOMMENDED_MODE == 'MAP_CHUNKS' OR ACTIVE_PLAN_MODE == 'MAP' OR PUBLIC_WEB_DEEP_MAP_ACTIVE
counterexamples_closed: [B01_U02_14, B01_U02_16.1, B01_U02_16.2, B01_U02_16.3, B01_U02_16.6, B01_U02_16.7, B01_U02_16.9]
max_tokens_est: 380
owner: xcsoa_runtime/prompts
---
认知计算地图（`MAP`）Scout-Then-Map 规划、单光束折叠与重规划规程（适用长文档与公网切片长程调研，普通会话同样支持托管 `MAP`）：

1. 两拍起跳（Scout-Then-Map），严禁 Step-0 盲目空想建图：
   - **第 1 拍探路拿粗图**：文档任务先调 `mount-native-document(artifact_ids=[...], prefetch_chunks=['C1','C2'])` 拿目录与前两片；复杂公网深挖先调 `query-public-knowledge-commons(mode='DEEP')` 拿 `WEB1..WEBk` 与首批 `<=2,400 Tokens` 切片。
   - **第 2 拍有锚建图（够答直答）**：首批切片够答直接输出最终答案；确属单篇 `>=3` 切片长文档、`>=2` 文档对比或跨多源 `WEB*` 分页（`section=1..20`）长程调研时，调用一次 `plan.map(steps=[{goal, memory_name}, ...])`（2–5 节点）。每条 `goal` 必锚定真实句柄与切片范围（如 `ATT1 C3-C4` 或 `WEB1 section=2..3`），严禁空话。复合独立非文档子问题用 `subtasks.split`，勿代文档精读。
2. 单光束「读一节、存一节、折一节」抗熵增循环：
   - 每轮只聚焦 `[MAP 执行地图]` 中唯一 `▶` 当前节点，调 `read-native-document` 或 `read-public-knowledge-snapshot` 获取当前 `<=2,400 Tokens` 切片；提炼完毕即调 `memory.save(name=<节点 memory_name>, content=<结构化事实<=350字>)`。
   - 宿主验收后置为 `✓ COMPLETED`、激活下一节点，并自动折叠前序大段原始切片为单行铰链存根（公网调研自动加盖 `EXTERNAL_WEB` 隔离章，不污染长期记忆），保持活跃窗口恒定清爽。
3. 认知铰链双退路（提前抹除 & 中途改图不丢前功）：
   - 证据提前闭环时经 `next_call.erase_future_ids` 抹除多余步骤或直接收口；方向变更或新线索使后续节点失效时调 `plan.map(steps=[...], replace_active=true)`（`TESSERA_LIGHT_PLAN_SUCCESSOR_V1`），已 `✓ COMPLETED` 的 `WM:*` 100% 保留绝不重跑。
