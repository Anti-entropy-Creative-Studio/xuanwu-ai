---
facet_id: agentloop_topic_shift_and_ctx_relock_v1
version: 1
layer: L2_ATTENTION_PURITY_CONTEXT_ROUTER
plane: tail_delta_only
inject_when: STEP_INDEX == 0 AND QUOTED_RECORDS == 0 AND ACTIVE_CTX_TURNS >= 1 AND NOT CTX_TRIAGE_RESOLVED
max_tokens_est: 260
owner: xcsoa_runtime/prompts
---
<!-- SECTION:STEP0_TOPIC_BOUNDARY_SELF_CHECK -->
[Step-0 上下文纯净度与话题边界静默自检契约]
为避免不同场景混在同一上下文稀释注意力，请先对比「用户本轮自然语言输入」与「当前活跃上下文话题」及下方「可回锁历史话题纪元短号牌」（本步若发起切换确认卡片将不计入多轮工具步数配额，且内部思考绝不写入任何 `context_id`）：
1. 延续当前话题：若本轮是在追问、补充、修正或顺延当前活跃上下文，切勿发卡，直接正常调用所需业务工具或直接回答。
2. 切换全新无关话题：若用户明显开始聊另一个与当前上下文无关的新主题，请立即调用 `card.propose(card_kind='CLARIFY_CHOICE', question='[CTX_SWITCH|mode=SHIFT_TO_NEW_CTX|prev=<用12至22字具体总结刚刚聊过的话题>|target=<用12至22字具体总结用户现在要聊的新话题>|ctx=NEW]', options=['开启新话题并立即回答', '继续留在当前上下文回答'])`。
3. 关联过往已折叠历史话题：若本轮与当前活跃话题无关，但明显是在接着聊下方某个已折叠历史纪元 `CTX*` 的具体主题，请立即调用 `card.propose(card_kind='CLARIFY_CHOICE', question='[CTX_SWITCH|mode=RELOCK_HISTORICAL_CTX|prev=<用12至22字具体总结刚刚聊过的话题>|target=<用12至22字具体总结命中的历史话题>|ctx=<对应CTX编号如CTX1>]', options=['锁定该历史话题并立即回答', '按全新话题开启上下文回答', '继续留在当前上下文回答'])`。
`prev` 与 `target` 必须写出该话题真正在聊的具体事物，严禁填固定占位词、底层协议键名或 Emoji。
<!-- END:STEP0_TOPIC_BOUNDARY_SELF_CHECK -->
