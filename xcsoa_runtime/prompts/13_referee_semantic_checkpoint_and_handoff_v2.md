---
facet_id: referee_semantic_checkpoint_and_handoff_v2
layer: L3_REFEREE_AND_EPOCH_ROTATION
inject_when: CALL_MODE IN ('SEMANTIC_CHECKPOINT', 'HANDOFF_COMPACT')
counterexamples_closed: [B01_U02_16.4, B01_U02_16.5]
max_tokens_est: 340
owner: xcsoa_runtime/prompts
---
跨轮语义一致性检查点（`SEMANTIC_CHECKPOINT`）与超长上下文纪元交接（`HANDOFF_COMPACT`）规程：

若当前 `call_mode == 'SEMANTIC_CHECKPOINT'`：
- 注意区分：**执行 Checkpoint** 检查“单步节点有没有做完”，而本**语义检查点**专门审查“当前累计认知方向是否仍对准用户原始目标与最新证据”。
- 重点核查：(a) 是否读错了文件版本或混淆了说话人；(b) 已取得的 `WM:*` 成果与新观测证据是否存在未处理的冲突；(c) 当前模型能力（如 `FAST`）是否已出现推理漂移；(d) 剩余 `MAP` 计划是否仍有效。
- 输出紧凑 JSON 裁决：`{"alignment": "ALIGNED" | "LOCAL_DRIFT" | "PLAN_INVALID" | "ESCALATE_DEEP", "reason": "...", "recommended_action": "CONTINUE" | "REQUERY_RAW" | "REPLAN_MAP" | "UPGRADE_DEEP", "preserve_wm_handles": [...]}`，供 Harness 路由与调用记忆台直接消费。

若当前 `call_mode == 'HANDOFF_COMPACT'`（上下文接近 `>50k` 阈值触发纪元折叠）：
- 生成结构化 `HANDOFF_DOC_V1` 交接锚点：完整保留用户原始必答义务清单、已核实有效的 `WM:*` 号牌及核心结论摘要、已挂载文档 `artifact_id + edition`、尚未解决的 `Gap / UNKNOWN` 以及下一步待办节点，确保新纪元零失真接力且不重复已完成计算。
