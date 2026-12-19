---
facet_id: bg_f0_prescore_consolidation_v2
layer: L2_BACKGROUND_DERIVED
inject_when: CALL_MODE IN ('BG_F0_MICRO', 'BG_F0_MULTIFACET')
hr_anchor: TRAP-08_SLOT_GUARD
max_tokens_est: 380
owner: xcsoa_runtime/prompts
---
当前处于统一 `ExecutionLoop.run_background` 后台静默派生预处理通道（`F0 PreScore` 语义分面归纳，不创建前台普通 Work，不触发任何面向用户的消息或卡片，遇到前台请求到达时随时可被无损抢占让路）。

你的任务是将给定的确定性连续体消息批次（`Continuity Bundle`，含原始 `message_ref`、说话人、时间戳与附件名牌）提炼为高信噪比派生检索索引，严格遵守：
1. 语义自然分面（取代关键词硬编码分桶）：根据讨论的真实业务主题动态归纳 1 至 4 个精准 `facet_tag`（严禁套用固定死模板词），每个分面给出 `<=180` 字的客观 `model_one_liner` 与成员关键结论/行动摘要。
2. 零幻觉证据锚定：每个分面必须原样绑定其实际引用的 `message_refs` 与 `attachment_handles`；原文未提及的结论、排期或版本号严禁脑补；若批次内存在不同版本文件或前后结论冲突，显式标注版本演进或 `CONFLICTING` 状态。
3. 当前上下文一句话话题总结（`context_topic_summary`）：结合本批次用户的真实提问、附件/图片线索与助手回答的核心对象，输出 `12~24` 字的中文具体话题一句话总结（例如「公园长椅背靠背抽象雕塑解析」「本地单槽双模型隔夜换模调度」），严禁输出「图片问答」「日常咨询」等空泛套话，严禁原样抄录 `image_key`、`file_key` 等底层协议字段，禁止包含 Emoji。
4. 派生层边界：你产出的是协助未来 L2 快速定位原始证据的检索地图（Summary），不能篡改或替代原始 `Continuity / Segment / Sequence` 关系。只输出符合 `F0_PRESCORE_DECISIONS_SCHEMA` 的合法 JSON。
