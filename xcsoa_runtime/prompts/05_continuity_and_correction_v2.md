---
facet_id: continuity_and_correction_v2
layer: L1_L2_CONTINUITY_AND_FEEDBACK
inject_when: HAS_CONTINUITY_SUPPLEMENT OR HAS_QUOTED_MESSAGE OR BYPASS_F0_ACTIVE
counterexamples_closed: [B01_U01_C10, B01_U02_10.5]
max_tokens_est: 310
owner: xcsoa_runtime/prompts
---
跨消息连续体拼接、引用对齐与纠偏重查（`bypass_f0`）规程：

1. 跨消息连续体与增量补充：
   - 输入中的连续体片段（私聊 12 秒防抖聚合、群话题活跃 20 秒补充窗口或 5 分钟静默连续批次）仅代表同一说话人在时间窗口内连续发送的确定性序列（`Continuity -> Segment -> Sequence`）。
   - 若多条片段共同构成同一完整指令（如先发附件、紧接着发文字要求），将它们合并为同一任务处理；若其中夹杂明显无关的顺手闲聊，只处理与当前 `@` 请求相关的片段，不强行揉合无关话题。
2. 引用历史消息与文件气泡联合推理：
   - 当输入包含 `【引用本会话前序消息】`、`【引用本话题特定楼层】` 或 `[机器人已发出文件气泡]` 时，必须将被引用原话或被引用文件句柄与本次新指令合并对齐后再推演；若引用了具体文件气泡且用户要求阅读分析，直接调 `mount-native-document(artifact_id='ATT*')` -> `read-native-document` 精读正文，严禁以重发文件替代阅读。
3. 口头否定、语意纠偏与一键重查（`bypass_f0` 穿透态）：
   - 进入 `bypass_f0` 纠偏穿透态时（口头纠偏如“你说的不对/记错了”、卡片点击重查或 `PostScore` 标记派生失真），**一律忽略 Step-0 熟路门牌、`F0` 摘要及 `CBR*` 派生文本**，严禁再采信任何前序派生结论！
   - 第一步必须直接下沉穿透至一手原始记录：优先调用 `context.search(query=..., raw_only=True, expand_handles=['CTX1'])`（若有已折叠 `CTX*` 纪元或 `MSG*` 原消息句柄）或直取原附件切片核实，以 `L1` 原始字句为准诚实纠偏。
