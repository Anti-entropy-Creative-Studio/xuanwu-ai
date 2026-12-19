/**
 * Xuanwu AI Portal v3.1 — Top-Left Unlocked Global Plain-Chinese Guide & Glossary Controller
 * - 100% decoupled from the 6-branch paper-ribbon single-slot physical lock (z-index: 60..63).
 * - Built-in 7 sections / 67 plain-Chinese term entries with live cross-section search (#guideSearchInput),
 *   single-slot-aware direct subpage jump (#guideJumpSubpageBtn), subpage shortcut (#spGuideMiniBtn),
 *   and capture-phase Escape priority close.
 */

import { XuanwuDockFlight } from './v34_tactile_dock.js';

export const GUIDE_SECTIONS = [
  {
    "id": "overview",
    "tab": "全局玩法",
    "title": "主界面与整体交互怎么用？",
    "intro": "整个玄武工作台就像一张一次只摊开一卷手稿的素描书桌：飞书负责实时聊天办事，这里负责安安静静看清它脑子里的每一步状态。",
    "items": [
      {
        "term": "左上角 · 全站导览",
        "role": "全局常驻 · 不受锁",
        "plain": "就是你现在点开的这本「大白话词典与总导航」。它独立悬浮在折纸层上方，哪怕下方的五线谱纸带正把别的按钮缠住锁死，这里也永远敞开可查。",
        "arch": "独立顶层悬浮轨 (z-index: 60) · 与单槽纸带物理锁解耦"
      },
      {
        "term": "五线谱纸带顺旋包裹",
        "role": "单槽防打架机制",
        "plain": "鼠标靠近或点开某一个板块时，另外 5 个按钮会长出浅折五线谱纸条轻轻裹住——意思是「桌面一次只专注一件事」，避免手滑同时点开好几个面板互相抢状态。点中心六芒星或从子页返回就会自动松开。",
        "arch": "Single-Slot Physical Ribbon Lock (≤ 4 折原画同源谱纸)"
      },
      {
        "term": "为什么这里没有聊天发送框？",
        "role": "飞书与桌面端分工",
        "plain": "为了保证所有聊天账本绝对不撞车、不乱序，发消息和点确认卡片统一在「飞书」里完成；这个桌面门户是 100% 纯只读透视镜（仅「记忆」页可整理本地偏好草稿），绝不跟后台抢写数据库。",
        "arch": "Feishu 唯一写入面 + 本地 SQLite ?mode=ro&immutable=1"
      },
      {
        "term": "← 收卷返回门户",
        "role": "子页左上角退出键",
        "plain": "进到任何一个子页后，顶部没有跨页乱跳的标签栏；看完想换另一个板块时，点左上角「收卷返回门户」（或按键盘 Esc），纸带平滑回卷归位后再选下一个按钮。",
        "arch": "680ms 原地空间回退仪式 · 保持 ≥ 70% 素描绵纸留白"
      },
      {
        "term": "左 4 静轨 · 右 5 动弧",
        "role": "全站统一排布规律",
        "plain": "所有 6 个子页都按同一种音乐对位逻辑排布：左边竖着 4 颗胶囊，代表「立好的规矩、边界和底账」；右边弯成一道连音弧线的 5 颗胶囊，代表「每句话或每个任务活生生流转的 5 个步骤」。点任意胶囊都会浮出实时明细。",
        "arch": "巴赫多声部对位排布 · 右弧底衬三层消融丝雾与卡农铅笔丝线"
      },
      {
        "term": "静伴 · 20 首原创配乐与 6x30.000s 无缝自然声景",
        "role": "右上角音乐与声景舱",
        "plain": "内置主理人用 Sibelius 创作的 20 首原创器乐曲目（夜间 20:00–04:59 自动拉高悬疑悲凉与夜思主题权重），并配齐 7 类纯 CC0 自然与山居店旗帆布白噪音（支持 3.5s 等功率无缝循环及离线物理滤波合成回退）；翻页不中断，点右上角「静伴」半秒柔和静音。",
        "arch": "20-Track Day/Night Weighted Sampler + 7 CC0 Dual-Buffer Ambience Cabin"
      }
    ]
  },
  {
    "id": "architecture_glossary",
    "tab": "核心架构词典",
    "title": "核心架构词典：玄武 AI 7 大底层工程概念白话对照",
    "intro": "将玄武内部五层架构与关键子系统名翻译成主流 AI 工程通用语言，方便团队研发、审计与开源协作对齐（支持顶部实时关键词检索）。",
    "items": [
      {
        "term": "L1 – L5 五层认知架构",
        "role": "Five-Layer Cognitive Stack",
        "plain": "玄武的核心分层底座：L1 是不可篡改的原始防伪事件底账（Raw Event Log）；L2 负责上下文编译与 RAG 混合检索；L3 管理 Agent 任务状态与跨天 WorkID 追踪；L4 是按需渐进加载的 Skills 技能与工具调用层；L5 是私聊物理隔离的五维长期记忆画像。",
        "arch": "L1 Raw Event Log → L2 Context/RAG → L3 Agent State/WorkID → L4 Progressive Skills → L5 P2P Long-Term Memory"
      },
      {
        "term": "Workspace（AI 会话工作空间）",
        "role": "Scoped Session Workspace",
        "plain": "管理每个聊天窗口独立的话题（Topic）、工单版本（Work / Revision）、上下文 Token 预算与文稿从草稿、评审到定稿（Draft / Review / Approved）的完整生命周期；虽然共享统一容器框架，但由 M03 门禁严格物理隔离每位成员的数据边界。",
        "arch": "Topic + Work/Revision + Token Budget + Draft/Review/Approved Lifecycle (M03 Isolated)"
      },
      {
        "term": "Tessera（多步认知编排与证据镶嵌内核）",
        "role": "Deterministic Agent Orchestrator",
        "plain": "驱动模型按「思考 → 调用工具 → 核验回执 → 收口回答」稳定运转的确定性状态机控制器。它绝不让模型裸读任意数据库，而是只把经过 M03 权限核验与 L1/F0 防伪验证的结构化证据块精准拼装进上下文。",
        "arch": "Think → Tool Call → Receipt Verify → Finalize State Machine (Zero Raw SQLite Exposure)"
      },
      {
        "term": "浮海桥（前向连续体串联与四层 KV-Cache 命中桥）",
        "role": "Continuum & 4-Tier KV-Cache Bridge",
        "plain": "打通 L1 原始消息前后文与同批附件邻域、支持 <= 32KB 多切片批量精读；同时将提示词按「第 0 层永冻系统与工具包络 → 第 1 层会话半静态锚点 → 第 2 层只增守恒历史轮次 → 第 3 层当轮动态检索尾部」四层排布，最大化跨轮 1D KV-Cache 缓存命中率。",
        "arch": "L1 Forward Continuum + <=32KB Multi-Slice Read + 4-Tier Prefix-Stable 1D KV-Cache Layout"
      },
      {
        "term": "浮生梦（反向习惯节律沉淀与 Laya 轨迹进化闭环）",
        "role": "Habit Cadence & Laya Trajectory Loop",
        "plain": "个体维度每晚 02:00 从私聊近 14 天记录提炼重复 >= 3 次的时间窗、连带主题与未闭环挂念节律（habit_cadence.json），实现 12 小时冷却零检索的「随手一提」；系统维度记录 LAYA_STEP_TRAJECTORY_V1 单步正负工具轨迹，离线导出最短路径 SFT 与撞墙改道 Step-DPO 样本，在线驱动 Laya 在 Step 0 以 <= 15ms 主动预取高概率文档句柄。",
        "arch": "02:00 Habit Cadence (12h Cooldown) + LAYA_STEP_TRAJECTORY_V1 (SFT/Step-DPO & <=15ms Step-0 Prefetch)"
      },
      {
        "term": "飞书长连接（Outbound WebSocket Long Connection）",
        "role": "Zero-Public-IP Outbound WS",
        "plain": "由本机主动向外向飞书开放平台网关发起加密长连接，不需要购买公网 IP，也不需要在路由器暴露任何本地端口；内置心跳自动重连、游标断点续传，以及电脑休眠或断网恢复后 24 小时增量消息去重回补。",
        "arch": "Outbound Encrypted WS + Heartbeat Self-Heal + Cursor Resume + 24h Deduplicated Catch-up"
      },
      {
        "term": "内核可插拔（Pluggable Inference & Runtime Kernel）",
        "role": "Model-Agnostic Routing Kernel",
        "plain": "把「记忆、技能与编排大脑」和「底层大模型算力」彻底解耦：通过 FAST / DEEP / VISION / EMBEDDING 四类角色路由，可随时无缝切换或混用本地 oMLX (:8000)、LM Studio (:1234) 与外部 DeepSeek / OpenAI / Kimi / Gemini 云端 API，换模型完全不丢记忆与技能。",
        "arch": "FAST / DEEP / VISION / EMBEDDING Role Router (Local oMLX/LM Studio + Cloud OpenAI-Compatible APIs)"
      }
    ]
  },
  {
    "id": "chat",
    "tab": "对话",
    "subpageId": "chat",
    "title": "对话：玄武怎么听懂并处理每一句话？",
    "intro": "这里不发聊天消息，而是像透明机芯一样展示：你在飞书发出一句话后，玄武是怎么验真伪、分轻重、查旧账并给出靠谱回答的。",
    "items": [
      {
        "term": "我的私聊话题 | 授权群重点话题",
        "role": "顶部分栏切换",
        "plain": "切换查看你和玄武一对一私聊的话题状态，或是已授权工作室群聊里被标记为重点的讨论脉络，两边严格分家不串味。",
        "arch": "M03 P2P 独立作用域 vs 授权群白名单作用域"
      },
      {
        "term": "消息验签入库",
        "role": "左轨 1 · 消息防伪",
        "plain": "飞书每进来一条消息，先核对数字防伪签名并盖章登记到原始底账里，确保没有假冒消息、也不会半路丢消息。",
        "arch": "L1 · FiveTypeStorage / SourceReceipt HMAC 验签"
      },
      {
        "term": "防注入安全围栏",
        "role": "左轨 2 · 外网防毒",
        "plain": "如果这一轮对话去搜了外部公开网页，立刻自动拉起安全隔离围栏——严禁外网网页里可能藏着的诱导指令偷偷篡改你的私人记忆或技能库。",
        "arch": "L1 · WebTaintGuard (WEB_TAINTED 轮次硬锁死写权限)"
      },
      {
        "term": "上下文自动摘要",
        "role": "左轨 3 · 自动分段",
        "plain": "长聊天换了新话题时，自动把聊完的旧段落打包成干净的摘要收好，既不占着眼前空间让模型分心，回头引用旧消息时又能随时翻出来。",
        "arch": "L1/L2 · CTX* 跨话题折叠边界与位置感知引用重贴"
      },
      {
        "term": "会话只读归档",
        "role": "左轨 4 · 结案封存",
        "plain": "话题聊完或隔夜闭合后，整串来龙去脉自动封存进只读档案柜，账目清晰可查，谁也不能事后悄悄涂改历史记录。",
        "arch": "L3 · ScopedWorkRecords 只读归档与 0 HELD 核销"
      },
      {
        "term": "意图分流路由",
        "role": "右弧 1 · 第一眼判断",
        "plain": "收到话先做分诊：你是随口记个备忘（贴个表情确认就行，不打扰你）、随手问件小事，还是要调工具查资料、派正式任务？先分清轻重再动手。",
        "arch": "L2 · TriageDeskProtocol / 本地 :8000 Qwen4-35B"
      },
      {
        "term": "多步推理规划",
        "role": "右弧 2 · 分步拆解",
        "plain": "遇到需要好几步才能办成的复杂问题，先在脑子里画好第 1 步、第 2 步、第 3 步路线图稳步推进，不走到一半忘掉初衷。",
        "arch": "L2 · plan.map N1 → N2 → N3 步进锚点"
      },
      {
        "term": "混合检索召回",
        "role": "右弧 3 · 翻找旧账",
        "plain": "同时用「意思相近」和「关键词精准匹配」两把尺子，去历史摘要和授权档案里把真正相关的前因后果找出来垫在手边。",
        "arch": "L2 · F0 摘要 + 本地 :1234 768维向量 & BM25 混合检索"
      },
      {
        "term": "工具结果核验",
        "role": "右弧 4 · 事实把关",
        "plain": "把「只是打算查」和「真查到了实锤结果」严格区分开——没拿到真凭实据前绝不瞎编乱认，过了核验关才准许写进正式答复。",
        "arch": "L2 · Attempt 拦截 vs Verified 观测防伪封印校验"
      },
      {
        "term": "回复审计归档",
        "role": "右弧 5 · 回复留痕",
        "plain": "最终发回飞书的每张卡片或每句回复都带编号封存留底，同时保证底层系统提示词一个字节都不乱动，让本机模型下一次回答依然秒速响应。",
        "arch": "L3/M11 · 出站回执审计 & messages[0] 0B 零漂移"
      }
    ]
  },
  {
    "id": "memory",
    "tab": "记忆",
    "subpageId": "memory",
    "title": "记忆：玄武记住了什么，怎么调它的说话口吻？",
    "intro": "管理你对玄武立下的规矩（怎么称呼你、什么汇报口吻）以及它从日常相处里慢慢攒下的长期了解。",
    "items": [
      {
        "term": "工作私聊金库 | 个人私聊金库",
        "role": "顶部分栏切换",
        "plain": "你的工作号和个人号各自拥有完全独立的私人记忆保险箱——工作上的严谨汇报习惯和私下聊天的个人偏好互不混杂，而且绝不会泄露到群聊里。",
        "arch": "M03 双金库物理隔离 (mem_xxx vs mem_xxx__PERSONAL)"
      },
      {
        "term": "偏好与自身记忆 · 近期轨迹",
        "role": "顶部两枚功能胶囊",
        "plain": "点「偏好与自身记忆」可以直接打字记下你喜欢的口吻或自身近况并导出 MEMORY.md；点「近期轨迹」能看到玄武最近观察到你重复了 3 次以上的习惯，点一下「复制词条」就能直接贴进记忆账本里，简单省心。",
        "arch": "USER_EDIT 主权直编 + L3 - L4 - L5 重复习惯一键复制"
      },
      {
        "term": "私域记忆隔离",
        "role": "左轨 1 · 隐私铁律",
        "plain": "私人记忆只在你本人一对一私聊时才准读取和更新；只要进到任何多人大群或别人提问，私人金库直接物理断连，实现群聊零私人信息泄露。",
        "arch": "L5 · M03-ISO-01/02 P2P-Only 零群聊注入保证"
      },
      {
        "term": "人设与风格锁定",
        "role": "左轨 2 · 你的最高指令",
        "plain": "你自己定下的称呼、说话风格（仅个人版开放自定义 AI 语气，企业版保持统一规范）和禁忌红线拥有最高主权，玄武只能严格照办，绝不能自作主张覆盖掉你手写的规矩。",
        "arch": "L5 · [USER_EDIT] 主权防篡改锁 & STYLE.md 插槽"
      },
      {
        "term": "偏好自动同步",
        "role": "左轨 3 · 默契积累",
        "plain": "平时私聊里自然流露出的新习惯，或是你直接打开本地 MEMORY.md 文件手改保存的内容，玄武都会自动察觉并温和同步进来。",
        "arch": "L5 · [AGENT_CURATED] & sync_external_disk_edits 监听"
      },
      {
        "term": "五维长期画像",
        "role": "左轨 4 · 五张分类卡片",
        "plain": "把对你的长期了解整整齐齐分成五小页：基本背景、沟通偏好、趁手方法与技能、长期推进的课题、阶段成长变化，每页精炼不臃肿。",
        "arch": "L5 · PersonVaultLTM 五大分面 .md + 250t 核心摘要"
      },
      {
        "term": "多源记忆提取",
        "role": "右弧 1 · 收集日常闪光点",
        "plain": "只从三处干净来源攒线索：日常任务的完成情况、被标记的重点话题摘要、以及每日学习打卡的正确率对比，自动滤掉重复水话。",
        "arch": "L3 - L5 · observation_memory 三路采集 & MinHash 去重"
      },
      {
        "term": "两段式记忆提纯",
        "role": "右弧 2 · 筛掉偶然噪音",
        "plain": "由本机大模型分两遍过筛子：第一遍剔除偶尔一次的随口闲聊，第二遍提炼出最近 14 天里真正连续的变化趋势。",
        "arch": "L5 · :8000 两阶段去噪 → dynamic_14d/trajectory.jsonl"
      },
      {
        "term": "高频习惯确证",
        "role": "右弧 3 · 原「三复证据门禁」",
        "plain": "偶尔做一次不算习惯！只有跨天观察到至少重复出现 3 次以上、并且找得到真实记录佐证的规律，才有资格被推荐写进长期记忆。",
        "arch": "L3 - L4 - L5 · MIN_CONSOLIDATION_OBSERVATIONS = 3"
      },
      {
        "term": "按需记忆注入",
        "role": "右弧 4 · 按需递小纸条",
        "plain": "聊到什么话题，才把最相关的 1 到 2 页长期记忆轻轻附在当前对话末尾递给模型——既省内存，又绝不改动开头的系统底稿。",
        "arch": "L5 · :1234 向量匹配揭示至 tail_delta（前缀 0B 漂移）"
      },
      {
        "term": "长期记忆迭代",
        "role": "右弧 5 · 老印象随你成长",
        "plain": "每两周做一次温和复盘：如果你换了新做法或有了新进展，就把旧印象标上日期退居历史注记，不拿老眼光框住现在的你。",
        "arch": "L5 · consolidate_biweekly_ltm 时间信念修正与归档"
      }
    ]
  },
  {
    "id": "task",
    "tab": "任务",
    "subpageId": "task",
    "title": "任务：派出去的事、跨天打卡与飞书日历怎么联动？",
    "intro": "追踪所有立过项的待办、排练、会议和每日打卡——昨天定下的事今天怎么自动接力、日历怎么不刷屏，全在这里看清。",
    "items": [
      {
        "term": "进行中履约 | 已闭环归档 · ◷ 今日明日板",
        "role": "顶部分栏与总览板",
        "plain": "一键切换看「正在盯办的事」和「已经交卷结案的事」；点「今日明日板」直接拉出今明两天的待办清单与工单接力关系，还能一键复制周复盘摘要。",
        "arch": "L3 Strategy C 履约投影只读视图"
      },
      {
        "term": "任务结构化解析",
        "role": "左轨 1 · 原「可组合约编译」",
        "plain": "不管你说的是「明天下午两点去排练」「周五开碰头会」还是「每天背单词」，自动把执行人、时间段、提醒频率和交作业标准拆解清楚；没说具体时间就先追问，绝不瞎编默认时间。",
        "arch": "L3 · ComposableObligationSpec 纯表驱动规格拆解"
      },
      {
        "term": "跨天任务追踪",
        "role": "左轨 2 · WorkID 跨天接力",
        "plain": "跨好几天或每天循环的长期任务，每次到点唤醒新工单时都会自动连着最初那张母工单的「族谱（WorkID 血缘）」——前几天约好的验收标准一脉相承，绝不会隔夜失忆。",
        "arch": "L3 · origin_work_id / DERIVED_FROM 跨天血缘寻根"
      },
      {
        "term": "飞书日历同步",
        "role": "左轨 3 · 日历聪明分流",
        "plain": "自动分两条路写飞书日历：个人上课打卡标为「空闲态」只提醒执行人自己（不刷屏老板日历、不弹红字冲突警告）；真正的多人开会才标为「忙碌态」把参会人拉进同一场日程。",
        "arch": "L3 · 声明式飞书日历通路 A (个人免冲突) / 通路 B (共享会议)"
      },
      {
        "term": "交付物验收门禁",
        "role": "左轨 4 · 交卷标准把关",
        "plain": "立项时约好要交截图/文件才算过关的任务，只发一句口头「做完了」不会稀里糊涂放行，收到对应凭证或审核拍板后才正式销账。",
        "arch": "L3 · FILE_OR_IMAGE_REQUIRED vs TEXT_OR_FILE_ACK"
      },
      {
        "term": "本地定时唤醒",
        "role": "右弧 1 · 准点闹钟",
        "plain": "由本机高精度时钟守着时间窗：开课/开会前准点提醒准备，截止期临近前自动按倒计时节点温和预警。",
        "arch": "L3 · WINDOW_START_WAKE / DEADLINE_MILESTONE"
      },
      {
        "term": "逾期温和跟进",
        "role": "右弧 2 · 原「窗口跟进轻催」",
        "plain": "过了约定时间如果还没收到回执，隔一段合理时间轻轻私聊跟进一下，既不漏事，也绝不夺命连环催。",
        "arch": "L3 · +60m WINDOW_FOLLOWUP_WAKE 节制催办"
      },
      {
        "term": "飞书卡片原位更新",
        "role": "右弧 3 · 同一张卡变状态",
        "plain": "任务确认、签收、交作业时，直接在飞书原来那张卡片上秒级刷新状态变灰收口，不在聊天窗口里连发三四张重复卡片刷屏。",
        "arch": "L3 · <80ms 秒回刷卡 + HTTP CARD_PATCH 原位更新"
      },
      {
        "term": "改期自动同步",
        "role": "右弧 4 · 改时间联动日历",
        "plain": "临时说一句「改到明天下午三点」或取消任务，底层闹钟和飞书日历上的日程会同步跟着挪位或撤下，不留过期的僵尸提醒。",
        "arch": "L3 · reschedule_active_obligation & 日历双向同步"
      },
      {
        "term": "打卡进度复盘",
        "role": "右弧 5 · 进步曲线回喂",
        "plain": "每天打卡批改完不仅记下当天完成情况，还会和昨天的正确率做对比；如果连续几天卡壳会自动触发私聊找资料帮忙，持续进步则会沉淀进记忆轨迹。",
        "arch": "L3 - L5 · CHECKIN_CONTRAST 闭环落账与救援联动"
      }
    ]
  },
  {
    "id": "skill",
    "tab": "技能",
    "subpageId": "skill",
    "title": "技能：目前装了哪些本领，好方法怎么变成新技能？",
    "intro": "查看系统内置、工作室共享、以及你个人专属的技能手册（SKILL.md），需要用哪本才翻开哪本，平时绝不占脑容量。",
    "items": [
      {
        "term": "技能清册 · 模式晋升池",
        "role": "顶部两枚功能胶囊",
        "plain": "点「技能清册」能一览当前已挂载的所有技能目录和标准模板；点「模式晋升池」能看到近两周你反复用了 3 次以上的好方法草案，随时复制出来变成正式新技能。",
        "arch": "L4 已挂载技能清册 & scan_biweekly_skill_patterns"
      },
      {
        "term": "三级技能仓库",
        "role": "左轨 1 · 三层书架分明",
        "plain": "技能手册分三个独立书架存放：「系统出厂自带（只读防误删）」「工作室全员共享（主理人把关）」「个人私藏技能（自己随心打磨）」，权限井水不犯河水。",
        "arch": "L4 · Builtin / PersonVault / PersonVault"
      },
      {
        "term": "技能摘要常驻",
        "role": "左轨 2 · 平时只揣薄目录",
        "plain": "平时玄武兜里只揣着每项技能的一句话超薄目录（不到 45 个词），知道自己有哪些本事就行，绝不把几十页说明书硬塞进每一轮对话拖慢速度。",
        "arch": "L4 · L0 目录索引 (≤ 45 tokens/项)"
      },
      {
        "term": "技能安全校验",
        "role": "左轨 3 · 新技能体检",
        "plain": "新写或更新任何技能手册前都要过一道格式与安全安检：字数不能超标臃肿，更不能夹带破坏系统稳定性的违禁指令词，体检合格才准上架。",
        "arch": "L4 · validate_skill_markdown_gate4 (L1 ≤ 900t)"
      },
      {
        "term": "联网禁写技能锁",
        "role": "左轨 4 · 防外网偷装技能",
        "plain": "凡是刚浏览过外部网页的那一轮对话，一律锁死「创建/修改技能」开关，彻底杜绝恶意网页偷偷往你的技能库里塞木马规程。",
        "arch": "L4 · WEB_TAINTED 写锁 & _tessera_view HMAC 封印"
      },
      {
        "term": "意图按需唤起",
        "role": "右弧 1 · 对上暗号才出手",
        "plain": "只有当你要办的事正好对上某项技能的擅长领域时，才会精准点名唤起它，日常普通聊天完全零干扰。",
        "arch": "L4 · trigger_summary 语义匹配按需加载"
      },
      {
        "term": "按需加载指令",
        "role": "右弧 2 · 翻开核心操作步骤",
        "plain": "点名用到某项技能时，才把它的核心操作步骤（一阶正文）展开递到对话末尾，开头的系统缓存依然稳如泰山。",
        "arch": "L4 · skill.load(level='L1') 尾帧按需揭示"
      },
      {
        "term": "参考模板挂载",
        "role": "右弧 3 · 细看长篇范例模板",
        "plain": "只有真正需要参考长篇模板、代码脚本或复杂案例时，才进一步翻开二阶参考附件，用多少拿多少。",
        "arch": "L4 · skill.load(level='L2') 切片与附件按需挂载"
      },
      {
        "term": "共创防压缩锁定",
        "role": "右弧 4 · 原「脑暴抗折锚定」",
        "plain": "当你和玄武连续聊二三十轮一起头脑风暴打磨一个新技能时，正在捏的技能草稿会被钉在「免折叠保护席」上，聊再久也不会被常规历史压缩给切丢。",
        "arch": "L4 · BrainstormContinuityAnchor (≤ 320t 折叠免疫槽)"
      },
      {
        "term": "高频工作流晋升",
        "role": "右弧 5 · 好习惯升格成技能",
        "plain": "每两周自动扫描你的高效工作轨迹：发现某套做法连续帮到你 3 次以上，就会放进晋升池问你要不要把它正式沉淀成一项专属技能。",
        "arch": "L4 · ≥ 3 次正向实证轨迹晋升头脑风暴邀请"
      }
    ]
  },
  {
    "id": "observe",
    "tab": "观测",
    "subpageId": "observe",
    "title": "观测：本机算力、运行速度与健康度怎么样？",
    "intro": "不画花里胡哨的仪表盘折线图，只安静核对最关键的几条硬指标：本机模型稳不稳、有没有偷跑耗电、日志有没有漏记。",
    "items": [
      {
        "term": "实时运行脉搏 | 十四天轨迹湖 · ◉ 体检快照",
        "role": "顶部分栏与一键体检",
        "plain": "看当下的服务心跳或过去 14 天的轨迹沉淀情况；点「体检快照」直接拉出核心健康单，而且检查全程纯看现成账本，绝不额外发请求去烦正在工作的大模型。",
        "arch": "Overwatch V2 零干扰只读体检 (port_8000_requests == 0)"
      },
      {
        "term": "本地算力保护舱",
        "role": "左轨 1 · 本地模型保护罩",
        "plain": "守护你 Mac 上的两个常驻引擎（8000 端口主推理模型与 1234 端口向量模型）：前端看板绝不向它们乱发测试请求，保证好钢100%用在真实飞书回答上。",
        "arch": "OW · oMLX :8000 & LM Studio :1234 物理守护舱壁"
      },
      {
        "term": "无锁异步日志",
        "role": "左轨 2 · 原「内核队列零丢」",
        "plain": "运行探针走系统底层无锁高速通道异步落盘，既不拖慢前台聊天回复一毫秒，哪怕消息再密集也保证零卡顿、零漏记。",
        "arch": "OW · SPSC mmap 环形队列 + BackgroundKqueueSpooler"
      },
      {
        "term": "敏感信息脱敏墙",
        "role": "左轨 3 · 密码自动打码",
        "plain": "任何运行日志在写进磁盘之前，就已经先把 API 密钥、飞书密码令牌和敏感编号全部脱敏抹净，从源头杜绝日志泄密。",
        "arch": "OW · Pre-ring M03 脱敏防火墙"
      },
      {
        "term": "只读训练数据湖",
        "role": "左轨 4 · 历史轨迹铁柜",
        "plain": "封存好的历史运行轨迹全部锁上最高只读权限，供以后复盘和提炼高分样本用，谁也不能误删或改坏原始记录。",
        "arch": "OW · 0700 / O_NOFOLLOW / immutable=1 只读轨迹湖"
      },
      {
        "term": "KV 缓存零漂移",
        "role": "右弧 1 · 秒回不重读的秘密",
        "plain": "把发给大模型最开头的系统底稿钉死成一字不差（0 字节变动）——这样本机模型每次回答都能直接复用现成脑内缓存，不用把几千字规矩重新啃一遍，又快又省电。",
        "arch": "1D KV-Cache · messages[0] 0 Bytes 漂移守恒"
      },
      {
        "term": "推理版本溯源",
        "role": "右弧 2 · 版本真身核对",
        "plain": "每一次推理回执都能精确对上当时跑的是哪一版代码和配置指纹，出了任何怪现象都能一秒追查到根源。",
        "arch": "OW-P1-A/B · TAP-06 body_sha256 跨库反验"
      },
      {
        "term": "十四天观测滑窗",
        "role": "右弧 3 · 两周成长滑窗",
        "plain": "保持一个自动向前滚动的 14 天观察窗口，把新鲜的成长变化留在手边，消化完的旧批次自动归档。",
        "arch": "L5 · dynamic_14d/trajectory.jsonl 14天滚动窗口"
      },
      {
        "term": "统一内存零拷贝",
        "role": "右弧 4 · 原「统一内存零拷」",
        "plain": "充分发挥 Apple M 系列芯片统一内存优势，模型数据原地直通不来回搬运；而且只要你鼠标停下超过 2.2 秒，这个网页就会彻底停掉动画刷新，实现静止零耗电。",
        "arch": "Apple Silicon MLX 零拷贝 & 前端静止 idleDeltaFrames == 0"
      },
      {
        "term": "管理员诊断入口",
        "role": "右弧 5 · 老板专属深查开关",
        "plain": "深度观测和语料封箱工具平时完全隐身（占 0 字空间），只有主理人在本人私聊里明确开口召唤时才会开门响应，普通成员和群聊完全碰不到。",
        "arch": "OW · owner_isolation_gate 主理人私聊显式唤醒"
      }
    ]
  },
  {
    "id": "connect",
    "tab": "连接",
    "subpageId": "connect",
    "title": "连接：目前接入了哪些飞书通道、插件与权限护栏？",
    "intro": "查看飞书长连接通不通、哪些人和群有权限用、企业版与个人版分权规则，以及已挂载的宿主插件状态。",
    "items": [
      {
        "term": "飞书与成员域 | 模型与插件连接 · ⟡ 授权清册",
        "role": "顶部分栏与插件/授权表",
        "plain": "切换查看「成员角色与群白名单」或「飞书通道与本地宿主插件挂载情况」；点「授权清册」可展开全量脱敏后的接入边界与插件清单。",
        "arch": "organization.sqlite + PluginBus 只读脱敏总览"
      },
      {
        "term": "账号换绑继承",
        "role": "左轨 1 · 原「成员内码抗绑」",
        "plain": "每位成员在玄武内部都有一个终身不变的「自然人身份证」。就算以后换了新飞书号重新绑定，他攒下的所有长期记忆和专属技能也一字不差原地继承，绝不会丢失变孤儿。",
        "arch": "M03 · internal_member_id 锚定 PersonVault 换绑零迁移"
      },
      {
        "term": "管理员准入审批",
        "role": "左轨 2 · 谁能进门老板说了算",
        "plain": "新成员启用、停用、换绑飞书号以及哪些群允许玄武接话，全部由主理人审批链拍板生效，陌生人或未授权群一律礼貌拒之门外。",
        "arch": "M03 · RegistrationConsoleService 审批事务与群白名单"
      },
      {
        "term": "个人与企业隔离",
        "role": "左轨 3 · 企业版 vs 个人版",
        "plain": "v1.0.36.0 新增分权：企业版默认锁死 AI 官方稳重语气（禁止成员乱改模型说话人格）；切换到个人版则自动解锁 STYLE.md 插槽，主人可随时调教专属口吻。",
        "arch": "v1.0.36.0 · TurnContextSlotRegistry 企业/个人双版型分权"
      },
      {
        "term": "本地隐私零外泄",
        "role": "左轨 4 · 核心数据不出本机",
        "plain": "大脑推理、向量检索、任务账本和个人记忆金库 100% 驻留在你自己的 Mac 本机硬盘上，没有任何明文隐私账本上传第三方服务器。",
        "arch": "Local-First Privacy · 本机推理与本机账本闭环"
      },
      {
        "term": "飞书长连接护航",
        "role": "右弧 1 · 飞书免公网直连",
        "plain": "不用买公网 IP 也不用开路由器端口，通过飞书官方加密长连接实时收发消息；遇到网络抖动自动重连并顺着上次的游标无缝接上。",
        "arch": "Feishu · WebSocket 长连接心跳自愈与游标续传"
      },
      {
        "term": "断线消息回补",
        "role": "右弧 2 · 断网重启不漏消息",
        "plain": "万一电脑合盖休眠或网络断了一小会儿，重连后会自动把期间漏掉的授权会话消息补齐入账，并且严格去重绝不重复回复。",
        "arch": "Feishu · history_backfill_host 24h 巡检零重复回补"
      },
      {
        "term": "新成员单次引导",
        "role": "右弧 3 · 原「入职引导单次」",
        "plain": "每个新账号第一次来私聊时，自动递上一张清爽的个人偏好填写卡；就算点「暂不填写」或直接忽略，以后也绝不再烦人重弹，想改时随时开口唤出即可。",
        "arch": "v1.0.36.0 · ONBOARDING_ONCE 账号级单次引导（忽略 0 写库）"
      },
      {
        "term": "卡片毫秒级回调",
        "role": "右弧 4 · 点飞书按钮秒响应",
        "plain": "你在飞书里点「确认立项」「偏好保存」或「早安话题切换」按钮时，本地毫秒级验签并先把卡片丝滑变灰确认，后台异步同步日历，告别飞书 3 秒超时报错。",
        "arch": "Feishu Schema 2.0 · <80ms Fast-ACK + 独立线程 CARD_PATCH"
      },
      {
        "term": "消息幂等防重发",
        "role": "右弧 5 · 发信防重保险箱",
        "plain": "每一条发往飞书的回复和表情都经过出站邮局唯一编号核对——就算飞书网络重试，也绝不会给你连发两条一模一样的重复消息。",
        "arch": "M11_OUTBOX · 幂等出站围栏与确定性回执封存"
      }
    ]
  }
];

export function initGlobalGuide({ audioFoley } = {}) {
  const btn = document.getElementById('globalGuideBtn');
  const backdrop = document.getElementById('globalGuideBackdrop');
  const sheet = document.getElementById('globalGuideSheet');
  if (!btn || !backdrop || !sheet) return null;

  let isOpen = false;
  let activeTab = 'overview';
  let searchQuery = '';

  function escHtml(s) {
    return String(s || '').replace(/[&<>"']/g, (c) => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[c]));
  }

  function playTap(rustle = false) {
    if (!audioFoley) return;
    try {
      audioFoley.ensureContext();
      if (rustle) audioFoley.playPaperRustle(0.32);
      else audioFoley.playPressDown();
    } catch {
      // AudioContext unavailable in restricted mode
    }
  }

  function getPortalSnap() {
    try {
      return window.__XW_V28_DEBUG ? window.__XW_V28_DEBUG.getSnapshot() : null;
    } catch {
      return null;
    }
  }

  function renderGuideContent() {
    const snap = getPortalSnap();
    const q = searchQuery.trim().toLowerCase();
    const sec = GUIDE_SECTIONS.find((s) => s.id === activeTab) || GUIDE_SECTIONS[0];

    let rowsHtml = '';
    let totalMatched = 0;
    if (q) {
      const matchedRows = [];
      GUIDE_SECTIONS.forEach((section) => {
        section.items.forEach((it) => {
          const hay = `${section.tab} ${it.term} ${it.role} ${it.plain} ${it.arch}`.toLowerCase();
          if (hay.includes(q)) {
            totalMatched++;
            matchedRows.push(`
              <div class="gg-row">
                <div class="gg-term-col">
                  <div class="gg-term-main">${escHtml(it.term)}</div>
                  <div class="gg-term-meta">
                    <span class="gg-role-tag">${escHtml(section.tab)}</span>
                    <span>${escHtml(it.role)}</span>
                  </div>
                </div>
                <div class="gg-plain-col">
                  ${escHtml(it.plain)}
                  <span class="gg-arch-hint">对应底座：${escHtml(it.arch)}</span>
                </div>
              </div>
            `);
          }
        });
      });
      rowsHtml = matchedRows.length > 0
        ? matchedRows.join('')
        : `<div class="sp-habit-empty">没有搜到含「${escHtml(searchQuery)}」的词条，试试搜“纸带”、“口吻”、“血缘”、“缓存”或“换号”？</div>`;
    } else {
      totalMatched = sec.items.length;
      rowsHtml = sec.items.map((it) => `
        <div class="gg-row">
          <div class="gg-term-col">
            <div class="gg-term-main">${escHtml(it.term)}</div>
            <div class="gg-term-meta">
              <span class="gg-role-tag">${escHtml(it.role)}</span>
            </div>
          </div>
          <div class="gg-plain-col">
            ${escHtml(it.plain)}
            <span class="gg-arch-hint">对应底座：${escHtml(it.arch)}</span>
          </div>
        </div>
      `).join('');
    }

    let jumpHtml = '';
    if (!q && sec.subpageId) {
      const inSub = Boolean(snap && snap.inSubpage);
      const curMod = snap && snap.subpageState ? snap.subpageState.moduleId : null;
      const lockedId = snap ? snap.activeId : null;
      const nameMap = { chat: '对话', memory: '记忆', task: '任务', skill: '技能', observe: '观测', connect: '连接' };
      const targetName = nameMap[sec.subpageId] || sec.tab;

      if (inSub) {
        if (curMod === sec.subpageId) {
          jumpHtml = `<button type="button" class="gg-jump-pill" data-guide-close-only="1">当前正在「${escHtml(targetName)}」页 · 收起继续看</button>`;
        } else {
          jumpHtml = `<span class="gg-jump-pill is-locked-hint" title="单槽物理退回原则：请先从左上角收卷返回门户，再进入其他板块">请先收卷返回门户再切换</span>`;
        }
      } else if (lockedId && lockedId !== sec.subpageId) {
        const lockedName = nameMap[lockedId] || lockedId;
        jumpHtml = `<span class="gg-jump-pill is-locked-hint" title="首页纸带正保护单槽状态，点中心六芒星释放后即可直达">纸带正锁「${escHtml(lockedName)}」· 解锁后可直达</span>`;
      } else {
        jumpHtml = `<button type="button" id="guideJumpSubpageBtn" class="gg-jump-pill" data-jump-subpage="${escHtml(sec.subpageId)}">直接进入「${escHtml(targetName)}」板块 →</button>`;
      }
    }

    const bodyEl = sheet.querySelector('#ggBodyList');
    const bannerEl = sheet.querySelector('#ggSectionBanner');
    const footCountEl = sheet.querySelector('#ggFootStat');
    const clearBtn = sheet.querySelector('#guideSearchClearBtn');

    if (clearBtn) clearBtn.classList.toggle('is-hidden', !q);
    sheet.querySelectorAll('[data-gg-tab]').forEach((el) => {
      const active = !q && el.getAttribute('data-gg-tab') === activeTab;
      el.classList.toggle('is-active', active);
      el.setAttribute('aria-selected', active ? 'true' : 'false');
    });

    if (bannerEl) {
      if (q) {
        bannerEl.innerHTML = `<div class="gg-banner-desc">全站检索「${escHtml(searchQuery)}」：共找到 <strong>${totalMatched}</strong> 条大白话释义</div>`;
      } else {
        bannerEl.innerHTML = `<div class="gg-banner-desc">${escHtml(sec.intro)}</div>${jumpHtml}`;
      }
    }
    if (bodyEl) bodyEl.innerHTML = rowsHtml;
    if (footCountEl) {
      footCountEl.textContent = q
        ? `跨 7 大分区检索到 ${totalMatched} 项 · 按 Esc 或点空白处随时收起`
        : `当前分区：${sec.title}（共 ${totalMatched} 项词条）· 独立无锁导览层，随时可查`;
    }

    const jumpBtn = sheet.querySelector('#guideJumpSubpageBtn');
    if (jumpBtn) {
      jumpBtn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        playTap(false);
        const targetId = jumpBtn.getAttribute('data-jump-subpage');
        closeGuide(true);
        if (targetId && window.__XW_V28_DEBUG && window.__XW_V28_DEBUG.triggerPortalModule) {
          window.__XW_V28_DEBUG.triggerPortalModule(targetId);
        } else if (targetId && window.__XW_V28_DEBUG && window.__XW_V28_DEBUG.openSubpage) {
          window.__XW_V28_DEBUG.openSubpage(targetId);
        }
      });
    }
    const closeOnlyBtn = sheet.querySelector('[data-guide-close-only]');
    if (closeOnlyBtn) {
      closeOnlyBtn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        playTap(false);
        closeGuide();
      });
    }
  }

  function buildShellOnce() {
    if (sheet.dataset.built === '1') return;
    sheet.dataset.built = '1';
    const tabsHtml = GUIDE_SECTIONS.map((s) =>
      `<button type="button" class="gg-tab-btn ${s.id === activeTab ? 'is-active' : ''}" role="tab" data-gg-tab="${escHtml(s.id)}">${escHtml(s.tab)}</button>`
    ).join('');

    sheet.innerHTML = `
      <div class="gg-header">
        <div>
          <div class="gg-eyebrow">玄武 AI 全站总导航 · 术语与大白话对照词典（不受折纸单槽锁限制）</div>
          <div class="gg-title">每个名字到底在替你干什么？</div>
        </div>
        <button type="button" id="globalGuideCloseBtn" class="sp-habit-close" aria-label="收起全站导览">×</button>
      </div>
      <div class="gg-toolbar">
        <div class="gg-tabs" role="tablist" aria-label="导览分区">${tabsHtml}</div>
        <div class="gg-search-wrap">
          <input id="guideSearchInput" type="text" class="gg-search-input" maxlength="40" placeholder="搜任意词条：纸带、口吻、血缘、缓存…" aria-label="搜索全站词条白话解释" />
          <button type="button" id="guideSearchClearBtn" class="gg-search-clear is-hidden" title="清空搜索" aria-label="清空搜索">×</button>
        </div>
      </div>
      <div id="ggSectionBanner" class="gg-section-banner"></div>
      <div id="ggBodyList" class="gg-body"></div>
      <div class="gg-footer">
        <span id="ggFootStat"></span>
        <span>提示：点开子页里的任意胶囊，还能看到本机实时只读账本数据</span>
      </div>
    `;

    sheet.querySelector('#globalGuideCloseBtn').addEventListener('click', (ev) => {
      ev.stopPropagation();
      playTap(false);
      closeGuide();
    });
    sheet.querySelectorAll('[data-gg-tab]').forEach((tabEl) => {
      tabEl.addEventListener('click', (ev) => {
        ev.stopPropagation();
        playTap(false);
        activeTab = tabEl.getAttribute('data-gg-tab') || 'overview';
        if (searchQuery) {
          searchQuery = '';
          const inp = sheet.querySelector('#guideSearchInput');
          if (inp) inp.value = '';
        }
        renderGuideContent();
        const b = sheet.querySelector('#ggBodyList');
        if (b) b.scrollTop = 0;
      });
    });
    const inp = sheet.querySelector('#guideSearchInput');
    const clr = sheet.querySelector('#guideSearchClearBtn');
    inp.addEventListener('input', () => {
      searchQuery = inp.value || '';
      renderGuideContent();
    });
    clr.addEventListener('click', (ev) => {
      ev.stopPropagation();
      searchQuery = '';
      inp.value = '';
      renderGuideContent();
      inp.focus();
    });
  }

  function openGuide(preferredTab, triggerEl = null) {
    buildShellOnce();
    if (preferredTab && GUIDE_SECTIONS.some((s) => s.id === preferredTab)) {
      activeTab = preferredTab;
    } else {
      const snap = getPortalSnap();
      const curMod = snap && snap.inSubpage && snap.subpageState ? snap.subpageState.moduleId : null;
      if (curMod && GUIDE_SECTIONS.some((s) => s.id === curMod)) {
        activeTab = curMod;
      }
    }
    isOpen = true;
    btn.classList.add('is-open');
    btn.setAttribute('aria-expanded', 'true');
    backdrop.classList.remove('is-hidden');
    sheet.setAttribute('aria-hidden', 'false');
    renderGuideContent();
    const origin = triggerEl || document.getElementById('spGuideMiniBtn') || btn;
    XuanwuDockFlight.openFromOrigin(sheet, origin, {
      openDurationMs: 380,
      closeDurationMs: 250,
      fallbackTriggerSelector: '#globalGuideBtn'
    });
  }

  function closeGuide(immediate = false) {
    if (!isOpen && !immediate) return;
    isOpen = false;
    btn.classList.remove('is-open');
    btn.setAttribute('aria-expanded', 'false');
    backdrop.classList.add('is-hidden');
    XuanwuDockFlight.closeToOrigin(sheet, null, immediate);
  }

  btn.addEventListener('click', (ev) => {
    ev.stopPropagation();
    playTap(true);
    if (isOpen) closeGuide();
    else openGuide('overview', btn);
  });
  backdrop.addEventListener('click', (ev) => {
    ev.stopPropagation();
    playTap(false);
    closeGuide();
  });
  sheet.addEventListener('click', (ev) => {
    ev.stopPropagation();
  });

  // Capture-phase Escape handler so Escape closes the guide FIRST without leaving active subpage!
  window.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape' && isOpen) {
      ev.stopPropagation();
      ev.stopImmediatePropagation();
      playTap(false);
      closeGuide();
    }
  }, true);

  const api = {
    open: openGuide,
    close: closeGuide,
    isOpen: () => isOpen,
    getState: () => ({
      isOpen,
      activeTab,
      searchQuery,
      sectionCount: GUIDE_SECTIONS.length,
      entryCount: GUIDE_SECTIONS.reduce((acc, s) => acc + s.items.length, 0)
    })
  };
  window.__XW_GLOBAL_GUIDE = api;
  return api;
}
