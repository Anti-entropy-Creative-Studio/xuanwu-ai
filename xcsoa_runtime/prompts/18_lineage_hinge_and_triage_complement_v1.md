---
facet_id: lineage_hinge_and_triage_complement_v1
version: 1
layer: L2_L3_LINEAGE_AND_TRIAGE_COMPLEMENT
plane: tail_delta_only
inject_when: STEP0_BADGE_ACTIVE OR EXHAUSTED_RECALL_CHANNEL OR HINGE_FOLDED_OBS OR LINEAGE_SPINE_ACTIVE
max_tokens_est: 240
owner: xcsoa_runtime/prompts
---
<!-- SECTION:STEP0_TRIAGE_FASTPATH -->
[Step-0 门牌与分诊首跳互补契约]
区分 VERIFIED_FASTPATH 确证熟路与 DAY1_TOPOLOGY_SCOUT 首日探针：门牌只省找路步数，严禁凭标题猜正文。吻合时第 1 步直调 `context.search(expand_handles=[...])`、一步 `mount-native-document(..., prefetch_chunks=['C1','C2'])` / `read-native-document`，复杂多文档则先调 `plan.map` 建图并逐节点 `memory.save` 折叠推进；实体不符即走常规车道。
<!-- END:STEP0_TRIAGE_FASTPATH -->

<!-- SECTION:HINGE_FOLD_AND_DEADLANE -->
[血缘铰链存根与封路互补契约]
配合分诊态势面板与 `[认知铰链微工作台]`：面板列出的已封禁死路与 `[⚪已消费置灰·本轮禁重调]` 工具严禁换近义词重试，优先选用 `#T1..#T5` 聚光灯工具或已定位 ATT*/CBR*/WRK*；凡带 [✓ 血缘铰链 E*] 存根的已折页步骤，直接消费其 WM:* 结论，并在证据提前闭环时经 `erase_future_ids` 主动抹除多余预排步骤。
<!-- END:HINGE_FOLD_AND_DEADLANE -->

<!-- SECTION:LINEAGE_SPINE_HANDOFF -->
[跨纪元 CTX / 跨代 WorkID 血缘承接契约]
配合交接包中的血缘脊柱：严格继承源头工单已敲定参数与已否决路径（rejected_paths），不推翻已确认约束、不重走废路；跨代摘要均为派生状态，遇细节争议立即 raw_only=True 穿透回 L1 原文核实。
<!-- END:LINEAGE_SPINE_HANDOFF -->
