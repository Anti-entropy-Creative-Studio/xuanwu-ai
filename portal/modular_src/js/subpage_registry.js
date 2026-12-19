/**
 * Declarative Subpage Registry (SUBPAGE_REGISTRY) — Gate-2 Table-Driven Architecture (v3.0)
 * Powers ALL 6 Xuanwu AI Portal modules with unified spatial grammar:
 *   1. chat    (对话 · 523.25 Hz) — Pure read-only L1-L2-L3 dialogue state machine (zero input)
 *   2. memory  (记忆 · 659.25 Hz) — M03 isolated vault + L3-L4-L5 loop + dual USER_EDIT editor + 近期轨迹
 *   3. task    (任务 · 783.99 Hz) — L3Kernel composable obligations, WorkID lineage, Strategy B/C calendar + 今日明日板
 *   4. skill   (技能 · 987.77 Hz) — L4 3-domain progressive SKILL.md vault (L0/L1/L2) + 技能清册 + 模式晋升池
 *   5. observe (观测 · 1046.50 Hz) — Overwatch V2 tamper-proof lake, kqueue 0-drop, 1D KV-Cache + 体检快照
 *   6. connect (连接 · 1174.66 Hz) — Feishu Schema 2.0, M03 rebind sovereignty, v1.0.36.0 dual-edition + 授权清册
 */

export const SUBPAGE_REGISTRY = {
  chat: {
    id: 'chat',
    title: '玄武AI · 对话',
    returnLabel: '收卷返回门户',
    endpoint: '/api/readonly/dialogue-state',
    defaultScope: 'p2p',
    segments: [
      { id: 'p2p', label: '我的私聊话题' },
      { id: 'personal', label: '个人号私聊' },
      { id: 'group', label: '授权群重点话题' }
    ],
    dotAccent: { day: '#7D958B', night: '#A5C7B8' },
    featheredSheets: [
      {
        id: 'chat_live_messages',
        icon: '◎',
        label: '实时消息流',
        countSuffix: '条',
        quietLabel: '实时消息流 · 暂无记录',
        dataKey: 'liveMessageItems',
        copyAllKey: 'messagesMarkdown',
        eyebrow: 'L1 Raw + output.sqlite · 1:1 真实对话回合（mode=ro&immutable=1）',
        headline: '当前作用域实时消息流（om_* <-> 回复对）',
        footNote: '已通过 wire_payload_sanitizer 清洗，图文显示干净中文与 [图片/附件]；M03 域严格隔离',
        copyAllLabel: '复制最近 30 条记录',
        itemCopyLabel: '复制该轮',
        title: '查看当前作用域 1:1 真实飞书消息与助手回复对（只读）'
      },
      {
        id: 'chat_ctx_epochs',
        icon: '◇',
        label: '话题纪元清册 (CTX*)',
        countSuffix: '个',
        quietLabel: '话题纪元 · 暂无 CTX',
        dataKey: 'ctxEpochItems',
        copyAllKey: 'epochsMarkdown',
        eyebrow: 'v1.0.44.4 1-Work-N-CTX · context_epochs.json 只读直出',
        headline: '话题纪元清册 (CTX*) 与轮次区间',
        footNote: '直接读取 ScopedEpisodicHighlights 对应作用域的 context_epochs.json',
        copyAllLabel: '复制纪元清册',
        itemCopyLabel: '复制摘要',
        title: '查看当前作用域全部活跃与折叠 CTX 话题纪元（只读）'
      }
    ],
    // Exact canonical 1344x756 layout matching xuanwu_v2_8_subpage_master_visual_target.jpg
    leftTrack: [
      {
        id: 'receipt_ledger',
        label: '消息验签入库',
        cx: 222, cy: 212,
        stageTag: 'L1 · FiveTypeStorage / SourceReceipt',
        pulseRole: 'verified'
      },
      {
        id: 'taint_fence',
        label: '防注入安全围栏',
        cx: 222, cy: 326,
        stageTag: 'L1 · WebTaintGuard 隔离护栏',
        pulseRole: 'active'
      },
      {
        id: 'topic_fold',
        label: '上下文自动摘要',
        cx: 222, cy: 440,
        stageTag: 'L1 · CTX 跨话题折叠边界',
        pulseRole: 'verified'
      },
      {
        id: 'readonly_archive',
        label: '会话只读归档',
        cx: 222, cy: 554,
        stageTag: 'L3 · ScopedWorkRecords 只读归档',
        pulseRole: 'verified'
      }
    ],
    rightTrack: [
      {
        id: 'intent_triage',
        label: '意图分流路由',
        cx: 994, cy: 168,
        stageTag: 'L2 · TriageDeskProtocol / :8000 Qwen4-35B',
        pulseRole: 'active'
      },
      {
        id: 'cog_map_step',
        label: '多步推理规划',
        cx: 1094, cy: 274,
        stageTag: 'L2 · plan.map N1 → N2 → N3',
        pulseRole: 'active'
      },
      {
        id: 'clue_recall',
        label: '混合检索召回',
        cx: 1134, cy: 380,
        stageTag: 'L2 · F0 摘要 + :1234 768d & BM25',
        pulseRole: 'verified'
      },
      {
        id: 'truth_gate',
        label: '工具结果核验',
        cx: 1094, cy: 486,
        stageTag: 'L2 · Attempt 拦截 vs Verified 核准',
        pulseRole: 'verified'
      },
      {
        id: 'receipt_seal',
        label: '回复审计归档',
        cx: 994, cy: 592,
        stageTag: 'L3 · 出卡回执 & messages[0] 0B 零漂移',
        pulseRole: 'verified'
      }
    ],
    // Authentic redacted offline read-only structured fallback snapshots (M03 p2p / group strictly isolated!)
    // Grounded in real local read-only SQLite/service metrics; automatically superseded when HTTP API responds.
    fallbackData: {
      p2p: {
        source: 'offline-snapshot',
        scope: 'p2p',
        scopeLabel: '我的私聊话题 · M03 P2P 独立作用域',
        servicePhase: 'LISTENING',
        heldCount: 0,
        observedAt: '2026-12-15 13:16',
        nodes: {
          receipt_ledger: {
            state: 'verified',
            headline: 'HMAC-SHA256 收据全部验签入账',
            metrics: [
              { k: '已落账事件', v: '0 条（离线待连接）' },
              { k: '收据签名校验', v: '100% 通过' },
              { k: '服务监听状态', v: 'LISTENING · 0 挂起' }
            ],
            summary: 'L1 FiveTypeStorage 顺序追加私聊文本、图文与文件回执，最新入账链路已完成时间戳与来源哈希双重锁定。'
          },
          taint_fence: {
            state: 'active',
            headline: '当前私聊话题处于洁净态（CLEAN）',
            metrics: [
              { k: 'WebTaintGuard', v: '洁净态 · 放行只读' },
              { k: 'WEB_TAINTED 阻断', v: '0 次越权写入' },
              { k: 'M03 域隔离', v: 'P2P 独享不串群' }
            ],
            summary: '未检测到外网非信任载荷污染上下文，所有状态查询均通过只读快照通道隔离执行，严禁跨作用域写入。'
          },
          topic_fold: {
            state: 'verified',
            headline: 'CTX 跨话题折叠边界已切分封口',
            metrics: [
              { k: '已折叠 CTX 段', v: '24 个活跃工作脉络' },
              { k: '污点锁自动释放', v: '100% 按边界释放' },
              { k: '最新只读摘要', v: '玄武单页三层光学与对话子页定稿' }
            ],
            summary: '前序对话已按语义边界完成 CTX 折叠与 F0 蒸馏，保留纯净意图脉络并避免超长窗口稀释当前话题重心。'
          },
          readonly_archive: {
            state: 'verified',
            headline: 'ScopedWorkRecords 会话只读归档健康',
            metrics: [
              { k: '归档就绪比', v: '8/8 PREPARED · 0 HELD' },
              { k: '有效反馈分布', v: '离线待连接' },
              { k: '账本只读锁', v: 'immutable=1 零争抢' }
            ],
            summary: '私聊工作记录与只读索引完全对齐，未出现任何 consumer_lock 冲突或账本 HELD 阻塞。'
          },
          intent_triage: {
            state: 'active',
            headline: 'TriageDeskProtocol 分诊通道就绪',
            metrics: [
              { k: '本地主推理 :8000', v: 'Qwen4-35B-A3B 在线' },
              { k: '路由判定通道', v: '只读状态追踪 / 创作协助' },
              { k: '系统前缀稳定度', v: '1D KV-Cache 命中' }
            ],
            summary: '私聊请求由 TriageDeskProtocol 分类为轻量直接回复或复杂规划步进，不惊扰常驻大模型推理队列。'
          },
          cog_map_step: {
            state: 'active',
            headline: '复杂任务多步推理规划顺畅',
            metrics: [
              { k: '当前推进序列', v: 'N1 审视 → N2 验证 → N3 封存' },
              { k: '未完成分叉点', v: '0 悬空待决' },
              { k: '单槽并发防护', v: '1/1 独占聚焦' }
            ],
            summary: '每次复杂推演先写入结构化 plan.map 节点再按序步进，杜绝跳步与上下文飘移。'
          },
          clue_recall: {
            state: 'verified',
            headline: '双路混合召回精准命中私聊线索',
            metrics: [
              { k: '本地嵌入 :1234', v: '768d EmbeddingGemma 就绪' },
              { k: '混合检索策略', v: '768d 稠密向量 + BM25' },
              { k: '跨话题 F0 命中', v: '3 条高相关只读线索' }
            ],
            summary: '在私聊作用域内联合 F0 历史摘要与词法倒排索引召回背景事实，严格屏蔽其他成员及未授权群记录。'
          },
          truth_gate: {
            state: 'verified',
            headline: '真值门禁严格区分企图与已落账',
            metrics: [
              { k: 'Attempt 拦截校验', v: '仅展示已确认事实' },
              { k: 'Verified 核准记录', v: '521 条出站回执可溯' },
              { k: '未落账猜测过滤', v: '100% 拦截' }
            ],
            summary: '任何工具调用企图（Attempt）未获账本提交回执前绝不宣称完成，所有状态仅呈报已核准真值（Verified）。'
          },
          receipt_seal: {
            state: 'verified',
            headline: '终态出卡回执与前缀零漂移封存',
            metrics: [
              { k: 'messages[0] 漂移', v: '0 B（字节级零漂移）' },
              { k: '执行轨迹事件', v: '2,570 条完整落盘' },
              { k: '飞书 Schema 2.0', v: '回执封存一致' }
            ],
            summary: '终态输出与系统提示前缀字节哈希保持严格 0B 零漂移，确保长程对话缓存命中率与可追溯审计一致。'
          }
        }
      },
      group: {
        source: 'offline-snapshot',
        scope: 'group',
        scopeLabel: '授权群重点话题 · M03 授权群独立作用域',
        servicePhase: 'LISTENING',
        heldCount: 0,
        observedAt: '2026-12-15 13:16',
        nodes: {
          receipt_ledger: {
            state: 'verified',
            headline: '授权群收据验签与多成员来源入账',
            metrics: [
              { k: '已扫描作用域', v: '76 个历史窗口' },
              { k: '去重重复事件', v: '0 条脏重复' },
              { k: '服务状态', v: 'LISTENING · 0 HELD' }
            ],
            summary: '仅采集白名单授权群聊的显式提及与重点讨论收据，自动滤除无关闲聊噪声。'
          },
          taint_fence: {
            state: 'active',
            headline: '群聊多源输入污点围栏强隔离',
            metrics: [
              { k: 'WebTaintGuard', v: '群外链自动标污隔离' },
              { k: '写操作阻断策略', v: 'WEB_TAINTED 严禁自动落库' },
              { k: '私聊隔离校验', v: '0 字节跨入 P2P' }
            ],
            summary: '群内第三方链接与转发附件自动加挂污点标记，严禁反向渗透至个人私聊金库或触发未授权写操作。'
          },
          topic_fold: {
            state: 'verified',
            headline: '群重点议题 CTX 多线程切分',
            metrics: [
              { k: '已收敛群议题', v: '6 条授权协作主线' },
              { k: '污点锁释放计数', v: '全部随议题封口释放' },
              { k: '历史回补窗口', v: '24h 增量巡检正常' }
            ],
            summary: '将群内交错发言按议题锚点自动切分为独立 CTX 折叠块，避免不同项目讨论互相污染。'
          },
          readonly_archive: {
            state: 'verified',
            headline: '群只读归档与决议反馈已同步',
            metrics: [
              { k: '工作记录态', v: 'PREPARED · 0 HELD' },
              { k: '群决议反馈', v: '已解决 91% · 找错了 9%' },
              { k: '只读账本模式', v: 'mode=ro&immutable=1' }
            ],
            summary: '授权群协作决议与任务关联状态以纯只读快照归档，确保与现网 solo 守护进程零锁冲突。'
          },
          intent_triage: {
            state: 'active',
            headline: '群聊分诊按成员角色与权限路由',
            metrics: [
              { k: '主推理节点 :8000', v: 'Qwen4-35B-A3B 待命' },
              { k: '权限白名单校验', v: '6 位登记成员核验' },
              { k: '静默旁听策略', v: '非重点议题零打扰' }
            ],
            summary: '优先识别授权群内的主理人指令与重点项目里程碑，普通讨论保持低功耗静默记录。'
          },
          cog_map_step: {
            state: 'verified',
            headline: '群协作 plan.map 跨人步进对齐',
            metrics: [
              { k: '协作节点状态', v: 'N1 汇总 → N2 审校 → N3 确认' },
              { k: '阻塞挂起数', v: '0 项阻塞' },
              { k: '责任人映射', v: '按组织架构表只读关联' }
            ],
            summary: '群内多阶段交付按 plan.map 节点清晰呈现推进边界，所有变更均需人类明确确认。'
          },
          clue_recall: {
            state: 'verified',
            headline: '群域 F0 摘要与共享检索召回',
            metrics: [
              { k: '共享检索库 :1234', v: '768d + BM25 就绪' },
              { k: '召回隔离边界', v: '仅限当前授权群范围' },
              { k: '命中重点线索', v: '5 条历史里程碑摘要' }
            ],
            summary: '仅在当前授权群可见的 F0 摘要与共享知识库内检索历史线索，严格杜绝跨群越权曝光。'
          },
          truth_gate: {
            state: 'verified',
            headline: '群内动作真值门禁与双重确认',
            metrics: [
              { k: 'Attempt 拦截', v: '草稿态不直接改账' },
              { k: 'Verified 出站', v: '521 条全链路已验签' },
              { k: '高危动作保护', v: '需主理人独立二次确认' }
            ],
            summary: '群内讨论产生的任务或状态变更提案均在工具结果核验后才允许落账，未核准企图仅停留为待审态。'
          },
          receipt_seal: {
            state: 'verified',
            headline: '群卡片回执封存与零漂移审计',
            metrics: [
              { k: 'messages[0] 校验', v: '0 B 零漂移' },
              { k: '出站回执审计', v: '2,570 条事件完整留痕' },
              { k: '卡片体积合规', v: '< 28 KB Schema 2.0' }
            ],
            summary: '每次群卡片回复均附带可审计回执编号并封存于只读账本，保障前后端状态完全一致。'
          }
        }
      }
    }
  },

  // =========================================================================
  // MODULE #2 ('memory' · 玄武AI · 记忆) — M03 Isolated Vault + L3-L4-L5 Loop + ◎ 近期轨迹 One-Click Copy
  // =========================================================================
  memory: {
    id: 'memory',
    title: '玄武AI · 记忆',
    returnLabel: '收卷返回门户',
    endpoint: '/api/readonly/memory-state',
    defaultScope: 'work',
    hasHabitDigest: true,
    hasMemoryEditor: true,
    segments: [
      { id: 'work', label: '工作私聊金库' },
      { id: 'personal', label: '个人私聊金库' }
    ],
    dotAccent: { day: '#A78B67', night: '#D5B88E' },
    featheredSheets: [
      {
        id: 'memory_vault_catalog',
        icon: '◇',
        label: '高光与五维记忆清册',
        countSuffix: '条',
        quietLabel: '记忆清册 · 暂无条目',
        dataKey: 'vaultItems',
        copyAllKey: 'vaultMarkdown',
        eyebrow: 'PersonVault · MEMORY.md / 5 维 LTM / 14 天轨迹 / recent_highlights.jsonl',
        headline: '高光与五维长期记忆清册',
        footNote: '直连真盘金库只读直出，已过滤原始媒体协议键',
        copyAllLabel: '复制全部清册',
        itemCopyLabel: '复制词条',
        title: '查看真盘 personal.md、五维分面、USER_EDIT 与高光记忆 HL*（只读）'
      }
    ],
    // Left 4 vertical nodes (Static Sovereignty & Tone Shaping)
    leftTrack: [
      {
        id: 'vault_isolation',
        label: '私域记忆隔离',
        cx: 222, cy: 212,
        stageTag: 'L5 · M03-ISO-01/02 物理隔离边界',
        pulseRole: 'verified'
      },
      {
        id: 'tone_sovereignty',
        label: '人设与风格锁定',
        cx: 222, cy: 326,
        stageTag: 'L5 · M03-ISO-03 [USER_EDIT] 主权锁',
        pulseRole: 'active'
      },
      {
        id: 'curated_prefs',
        label: '偏好自动同步',
        cx: 222, cy: 440,
        stageTag: 'L5 · AGENT_CURATED & sync_external_disk_edits',
        pulseRole: 'active'
      },
      {
        id: 'ltm_five_facets',
        label: '五维长期画像',
        cx: 222, cy: 554,
        stageTag: 'L5 · PersonVaultLTM 5 分面 + 250t 核心摘要',
        pulseRole: 'verified'
      }
    ],
    // Right 5 Bach S-slur curved nodes (L3-L4-L5 Memory Breathing & Biweekly Consolidation Loop)
    rightTrack: [
      {
        id: 'tri_signal_harvest',
        label: '多源记忆提取',
        cx: 994, cy: 168,
        stageTag: 'L3 - L5 · observation_memory 三路采集 & MinHash',
        pulseRole: 'active'
      },
      {
        id: 'dual_denoise_distill',
        label: '两段式记忆提纯',
        cx: 1094, cy: 274,
        stageTag: 'L5 · :8000 两阶段去噪 → dynamic_14d/trajectory.jsonl',
        pulseRole: 'active'
      },
      {
        id: 'triple_evidence_gate',
        label: '高频习惯确证',
        cx: 1134, cy: 380,
        stageTag: 'L3 - L4 - L5 · MIN_CONSOLIDATION_OBSERVATIONS = 3',
        pulseRole: 'verified'
      },
      {
        id: 'tail_delta_recall',
        label: '按需记忆注入',
        cx: 1094, cy: 486,
        stageTag: 'L5 · :1234 768d+BM25 → tail_delta（前缀 0B 漂移）',
        pulseRole: 'verified'
      },
      {
        id: 'biweekly_evolution',
        label: '长期记忆迭代',
        cx: 994, cy: 592,
        stageTag: 'L5 · consolidate_biweekly_ltm 时间注记与归档',
        pulseRole: 'verified'
      }
    ],
    fallbackData: {
      work: {
        source: 'offline-snapshot',
        scope: 'work',
        scopeLabel: '工作私聊金库 · M03 WORK P2P 独立金库',
        servicePhase: 'LISTENING',
        heldCount: 0,
        observedAt: '2026-12-15 14:04',
        // Pure read-only L3-L4-L5 >=3 repeated habits ready for 1-click copy into MEMORY.md / Feishu Preference Card
        repeatedHabits: [
          {
            id: 'hb_work_tone_audit',
            category: '口吻偏好变化',
            repeatCount: 4,
            sourceLabel: '近 14 天重复 4 次 · 源自 L3 交付与重点话题',
            insight: '审校架构与前端改动时，偏好先给精炼结论与实证指标表，省去客套寒暄并附源码行号与字节哈希。',
            bulletLine: '- 架构汇报与审校口吻 -> 直给结论与实证表格，省去寒暄客套并对齐源码行号'
          },
          {
            id: 'hb_work_visual_proof',
            category: '高频行事方法',
            repeatCount: 5,
            sourceLabel: '近 14 天重复 5 次 · 源自 L3 视觉迭代与 L4 方法信号',
            insight: '界面精修交付前必须真机或无头浏览器截多态图与 2× 局部特写自审，拒绝仅凭代码猜测交差。',
            bulletLine: '- 前端视觉迭代验收 -> 交付前必截日夜多态与局部特写自审，确认无瑕疵后再打包上传'
          },
          {
            id: 'hb_work_readonly_fence',
            category: '高频行事方法',
            repeatCount: 3,
            sourceLabel: '近 14 天重复 3 次 · 源自 L3 沙箱施工与打卡复盘',
            insight: '联调现网状态时坚持纯只读与隔离沙箱，绝不触碰常驻模型进程与生产账本写锁。',
            bulletLine: '- 现网联调安全习惯 -> 默认纯只读与独立沙箱施工，零触碰常驻推理进程与生产写锁'
          }
        ],
        nodes: {
          vault_isolation: {
            state: 'verified',
            headline: 'M03 工作私聊金库物理隔离零串味',
            metrics: [
              { k: 'M03-ISO-01 群聊注入', v: '0 字节（群聊严格禁读）' },
              { k: 'M03-ISO-02 金库锚点', v: 'WORK (mem_xxx) 独立目录' },
              { k: '换绑抗迁移校验', v: '随 internal_member_id 稳定' }
            ],
            summary: '严格执行 M03-ISO-01/02：群聊通道零读取、零注入个人 MEMORY.md，工作号与个人号物理分库且换绑 open_id 零迁移。'
          },
          tone_sovereignty: {
            state: 'active',
            headline: '[USER_EDIT] 称呼、口吻与红线主权锁定',
            metrics: [
              { k: '主权保护策略', v: 'Agent 严禁覆写 USER_EDIT' },
              { k: '外改自动升格', v: '_BULLET_FALLBACK_RE 就绪' },
              { k: '核心锁定上限', v: '≤ 160 tokens 置顶编译' }
            ],
            summary: '凡经飞书偏好卡或手动粘贴至本地 MEMORY.md 的词条均标记为 [Mxx|USER_EDIT]，Agent 自主整理严禁回退或删除。'
          },
          curated_prefs: {
            state: 'active',
            headline: '偏好自动同步与磁盘外改双向感知',
            metrics: [
              { k: 'AGENT_CURATED 配额', v: '≤ 45 条上限 · 总计 ≤ 60 条' },
              { k: '外改监听机制', v: 'sync_external_disk_edits' },
              { k: 'ChatML 防注入', v: '特殊控制符 100% 清洗' }
            ],
            summary: '自动提炼日常协作中的细微习惯；当你将「◎ 近期轨迹」词条粘贴保存进 MEMORY.md 时，监听器自动升格并在下次私聊轻声感知。'
          },
          ltm_five_facets: {
            state: 'verified',
            headline: 'PersonVaultLTM 五维长期画像与 250t 摘要',
            metrics: [
              { k: '五大规范分面', v: '身份 / 偏好 / 方法 / 课题 / 成长' },
              { k: '核心总览上限', v: 'personal.md ≤ 250 tokens' },
              { k: '单分面容量上限', v: '≤ 1,200 字符 · 双锁原子写' }
            ],
            summary: '围绕 profile、preferences、methods_and_skills、projects_and_tasks、growth_relations 五大分面沉淀结构化长期记忆。'
          },
          tri_signal_harvest: {
            state: 'active',
            headline: '三路纯净信号采集与 MinHash 去重',
            metrics: [
              { k: '三源白名单', v: 'L3 交付 / 重点 F0 / 打卡对比' },
              { k: '闲聊噪声隔离', v: '非重点闲聊 0 采入' },
              { k: '局部去重算法', v: 'MinHash 语义指纹去重' }
            ],
            summary: 'observation_memory.py 仅从 BOSS_L3_AND_IMPORTANT_F0、CHECKIN_CONTRAST 与注册学习域三路纯信号采撷行为证据。'
          },
          dual_denoise_distill: {
            state: 'active',
            headline: ':8000 两阶段去噪凝练 14 天 TRJ 轨迹卡',
            metrics: [
              { k: '本地提纯引擎 :8000', v: 'Qwen4-35B 两阶段去噪' },
              { k: '滚动轨迹存储', v: 'dynamic_14d/trajectory.jsonl' },
              { k: '偶发情绪过滤', v: '单次临时偏好自动滤除' }
            ],
            summary: '两阶段筛选剥离偶发波动与单轮上下文噪音，仅保留具有跨轮复现潜力的结构化 TRJ_* 轨迹卡片。'
          },
          triple_evidence_gate: {
            state: 'verified',
            headline: '高频习惯确证（>= 3 次重复观测准入）',
            metrics: [
              { k: '重复门槛常量', v: 'MIN_CONSOLIDATION_OBSERVATIONS = 3' },
              { k: '当前跨源命中', v: '3 项待沉淀重复习惯（可复制）' },
              { k: '双引擎联动', v: 'LTM 巩固 & L4 Skill 模式同源' }
            ],
            summary: '只有跨越 L3 履约、14 天轨迹与 L4 方法信号累计观测 >= 3 次的模式才会点亮顶部「◎ 近期轨迹」，彻底杜绝臆断固化。'
          },
          tail_delta_recall: {
            state: 'verified',
            headline: '渐进尾帧按需揭示与前缀 0B 零漂移',
            metrics: [
              { k: '混合检索权重', v: '0.7 × 768d (:1234) + 0.3 × BM25' },
              { k: '按需揭示通道', v: 'tail_delta Top 1–2 分面' },
              { k: 'messages[0] 漂移', v: '0 B（KV-Cache 零失效）' }
            ],
            summary: '对话中按相关性仅将命中的 XML 偏好与 LTM 分面注入 tail_delta，绝不改写系统首帧前缀，守住本地推理缓存命中率。'
          },
          biweekly_evolution: {
            state: 'verified',
            headline: '双周认知巩固、时间注记与旧轨迹归档',
            metrics: [
              { k: '巩固调度入口', v: 'consolidate_biweekly_ltm' },
              { k: '信念演进留痕', v: '历史条目加时间注记而非粗暴覆盖' },
              { k: '超窗轨迹归档', v: '14 天窗口外只读冷归档' }
            ],
            summary: '每两周对照真实履约证据审视既有画像信念：新习惯获实证升格，过时假设留时间戳演化记录，保持记忆轻盈常青。'
          }
        }
      },
      personal: {
        source: 'offline-snapshot',
        scope: 'personal',
        scopeLabel: '个人私聊金库 · M03 PERSONAL 物理隔离金库',
        servicePhase: 'LISTENING',
        heldCount: 0,
        observedAt: '2026-12-15 14:04',
        repeatedHabits: [
          {
            id: 'hb_personal_study_pace',
            category: '口吻偏好变化',
            repeatCount: 4,
            sourceLabel: '近 14 天重复 4 次 · 源自个人学习域与打卡对比',
            insight: '晚间复盘音乐创作或英语表达时，偏好轻声循序渐进的同伴式对话，每次只给 1–2 个精准提纯建议。',
            bulletLine: '- 个人学习与创作复盘口吻 -> 保持温和陪伴感，每次聚焦 1 到 2 个最核心改进点而非长篇说教'
          },
          {
            id: 'hb_personal_aesthetic_ref',
            category: '高频行事方法',
            repeatCount: 3,
            sourceLabel: '近 14 天重复 3 次 · 源自个人灵感摘录与 14 天轨迹',
            insight: '视觉与声音构思习惯先对齐真实手绘底稿或实体材质参照，再做极简克制的留白收口。',
            bulletLine: '- 个人视觉构思方法 -> 先锚定手绘底稿与真实材质光影，严守高留白与低饱和克制美学'
          }
        ],
        nodes: {
          vault_isolation: {
            state: 'verified',
            headline: '个人私聊金库与工作号物理分库隔离',
            metrics: [
              { k: 'M03-ISO-02 金库键', v: 'mem_xxx__PERSONAL 独享' },
              { k: '工作群跨库渗透', v: '0 字节（严格隔离）' },
              { k: '外网污点阻断', v: 'WEB_TAINTED 禁止写金库' }
            ],
            summary: '个人学习、创作审美与生活节奏全部独立落盘在 PERSONAL 专属金库，与工作私聊和授权群聊保持绝对物理隔离。'
          },
          tone_sovereignty: {
            state: 'active',
            headline: '个人私聊称呼与温和陪伴口吻锁定',
            metrics: [
              { k: '主权标签', v: '[Mxx|USER_EDIT] 最高优先级' },
              { k: '飞书偏好卡同步', v: '5 槽位只读对齐' },
              { k: '防回退校验', v: '100% 拒绝 Agent 擅改' }
            ],
            summary: '个人私聊中的称呼习惯、边界红线与创作语感均由你亲手锁定，粘贴新词条至个人 MEMORY.md 即可即时接管。'
          },
          curated_prefs: {
            state: 'active',
            headline: '个人习得习惯与外改文件实时监听',
            metrics: [
              { k: '动态条数上限', v: 'AGENT_CURATED ≤ 45 条' },
              { k: '磁盘外改监听', v: 'sync_external_disk_edits 就绪' },
              { k: '单条长度护栏', v: '≤ 220 字符纯文本清洗' }
            ],
            summary: '温和记录个人创作与学习中的自然节奏变化，所有写入均经只读审视或显式复制粘贴后由你拍板。'
          },
          ltm_five_facets: {
            state: 'verified',
            headline: '个人五维长期画像与创作审美脉络',
            metrics: [
              { k: '分面结构', v: '5 份独立 Markdown 切面' },
              { k: '总览索引预算', v: 'personal.md ≤ 250 tokens' },
              { k: '嵌入索引文件', v: 'facet_index.json (768d)' }
            ],
            summary: '长周期沉淀个人音乐配器、视觉留白美学与英语表达成长记录，不混入任何团队行政工单噪音。'
          },
          tri_signal_harvest: {
            state: 'active',
            headline: '注册学习域与个人打卡信号纯净采集',
            metrics: [
              { k: '个人信号源', v: 'MEMBER_REGISTERED_STUDY_SCOPE' },
              { k: '对比信号源', v: 'CHECKIN_CONTRAST 打卡复盘' },
              { k: '去重机制', v: 'MinHash 相似轨迹合并' }
            ],
            summary: '仅采撷个人注册学习域与自愿打卡复盘信号，保持个人轨迹干净低扰、尊重隐私边界。'
          },
          dual_denoise_distill: {
            state: 'active',
            headline: '本地 :8000 双阶去噪凝练个人轨迹卡',
            metrics: [
              { k: '本地推理隐私', v: '100% 本地 M4 Max 零出网' },
              { k: '轨迹存储', v: 'PERSONAL/dynamic_14d/trajectory.jsonl' },
              { k: '噪音剔除', v: '偶发感叹不进入长期轨迹' }
            ],
            summary: '全程在本地 :8000 完成两阶段语义提纯，个人学习与创作轨迹数据绝不离开本机磁盘。'
          },
          triple_evidence_gate: {
            state: 'verified',
            headline: '个人三复门槛过滤偶发念头',
            metrics: [
              { k: '准入门槛', v: '>= 3 次跨天重复实证' },
              { k: '当前可沉淀项', v: '2 项待确认个人习惯（可复制）' },
              { k: '零自动强写', v: '人工复制粘贴后才升格锁定' }
            ],
            summary: '只有连续多次自然浮现的个人偏好与创作方法才会呈现在顶部「◎ 近期轨迹」，供你挑选复制。'
          },
          tail_delta_recall: {
            state: 'verified',
            headline: '个人分面尾帧轻盈召回（0 漂移）',
            metrics: [
              { k: '混合检索 :1234', v: '0.7 向量 + 0.3 BM25' },
              { k: '召回预算', v: '≤ 220 tokens 尾帧按需揭示' },
              { k: '系统前缀校验', v: 'messages[0] 0 B 漂移' }
            ],
            summary: '仅在聊到相关主题时由尾帧轻柔唤起对应个人切面，平时静默休眠，不增加多余提示词负担。'
          },
          biweekly_evolution: {
            state: 'verified',
            headline: '个人双周成长回顾与信念自然更迭',
            metrics: [
              { k: '双周巩固', v: 'consolidate_biweekly_ltm' },
              { k: '历史轨迹保留', v: '带日期演进注记，可回溯成长' },
              { k: '账本安全锁', v: '只读观测 · 0 HELD' }
            ],
            summary: '按双周节律记录个人审美与学习习惯的自然演进，让旧阶段的偏好留痕而不束缚当下的新灵感。'
          }
        }
      }
    }
  },

  // =========================================================================
  // MODULE #3 ('task' · 玄武AI · 任务) — L3Kernel Composable Obligations & WorkID Lineage
  // =========================================================================
  task: {
    id: 'task',
    title: '玄武AI · 任务',
    returnLabel: '收卷返回门户',
    endpoint: '/api/readonly/task-state',
    defaultScope: 'active',
    dotAccent: { day: '#C9A46E', night: '#DFC293' },
    segments: [
      { id: 'active', label: '进行中履约' },
      { id: 'closed', label: '已闭环归档' }
    ],
    featheredSheets: [
      {
        id: 'today_board',
        icon: '◷',
        label: '今日明日板',
        countSuffix: '项履约',
        quietLabel: '今日明日板 · 暂无挂起',
        dataKey: 'boardItems',
        copyAllKey: 'boardMarkdown',
        eyebrow: 'L3 Strategy C · 每日原位单卡 & WorkID 跨天血缘只读视图',
        headline: '今日 / 明日履约总览',
        footNote: '纯只读映射 L3Kernel 投影与 work_records.sqlite（mode=ro&immutable=1），零写锁零刷屏',
        copyAllLabel: '复制周复盘摘要',
        itemCopyLabel: '复制血缘项',
        title: '展开今日/明日履约总览与 WorkID 跨天血缘摘要（纯只读）'
      }
    ],
    leftTrack: [
      {
        id: 'obligation_compile',
        label: '任务结构化解析',
        cx: 222, cy: 212,
        stageTag: 'L3 · ComposableObligationSpec / 去幻觉每日清洗',
        pulseRole: 'active'
      },
      {
        id: 'workid_lineage',
        label: '跨天任务追踪',
        cx: 222, cy: 326,
        stageTag: 'L3 · WorkID 跨天血缘 & 四类 WorkRecord 状态机',
        pulseRole: 'verified'
      },
      {
        id: 'shared_calendar',
        label: '飞书日历同步',
        cx: 222, cy: 440,
        stageTag: 'L3 · Strategy B 工作室公共日历 & Route A/B 隔离',
        pulseRole: 'verified'
      },
      {
        id: 'evidence_gate',
        label: '交付物验收门禁',
        cx: 222, cy: 554,
        stageTag: 'L3 · pass_gate / TEXT_OR_FILE & FILE_REQUIRED',
        pulseRole: 'verified'
      }
    ],
    rightTrack: [
      {
        id: 'local_clock_wake',
        label: '本地定时唤醒',
        cx: 994, cy: 168,
        stageTag: 'L3 · WINDOW_START_WAKE / DEADLINE_WARNING',
        pulseRole: 'active'
      },
      {
        id: 'followup_nudge',
        label: '逾期温和跟进',
        cx: 1094, cy: 274,
        stageTag: 'L3 · +60m WINDOW_FOLLOWUP_WAKE / 节制提醒',
        pulseRole: 'active'
      },
      {
        id: 'inplace_board',
        label: '飞书卡片原位更新',
        cx: 1134, cy: 380,
        stageTag: 'L3 · Strategy C 每日单卡 CARD_PATCH 零刷屏',
        pulseRole: 'verified'
      },
      {
        id: 'reschedule_sync',
        label: '改期自动同步',
        cx: 1094, cy: 486,
        stageTag: 'L3 · CALENDAR_RESCHEDULE / DELETE & <50ms 灰卡',
        pulseRole: 'verified'
      },
      {
        id: 'checkin_ledger',
        label: '打卡进度复盘',
        cx: 994, cy: 592,
        stageTag: 'L3 - L5 · CHECKIN_CONTRAST 闭环入账并回喂轨迹',
        pulseRole: 'verified'
      }
    ],
    fallbackData: {
      active: {
        source: 'offline-snapshot',
        scope: 'active',
        scopeLabel: '进行中履约 · L3Kernel 活跃只读视图',
        servicePhase: 'LISTENING',
        heldCount: 0,
        observedAt: '2026-12-15 15:18',
        boardItems: [
          {
            id: 'tsk_portal_v3',
            badge: '进行中 · Route A',
            meta: 'WorkID 跨天血缘 · 10 项活跃脉络',
            title: '玄武 AI 六大子页统一视觉收口与真鼠标实机核验',
            detail: 'evidence=FILE_REQUIRED · 关联 15 张已登记任务卡绑定 · 无阻塞挂起',
            copyText: '- [L3 进行中] 玄武 AI 六大子页收口 -> 交付前完成真鼠标全量核验与昼夜截图审校'
          },
          {
            id: 'tsk_study_board',
            badge: 'Strategy C · 群原位卡',
            meta: 'CARD_PATCH 原位刷新 · 今日/明日',
            title: '学习打卡群今日/明日单卡自动投影与 +60m 窗口跟进',
            detail: '1 组获批周期规则 · 3 组提醒实例绑定 · 仅执行人受邀 (free_busy=free)',
            copyText: '- [L3 周期板] 学习打卡群今日/明日单卡 -> 维持每日最多 1 卡原位刷新与 10 分钟原生提醒'
          },
          {
            id: 'tsk_calendar_acl',
            badge: 'Strategy B · 日历同步',
            meta: 'personal_solo / personal_solo 双版型',
            title: '工作室公共共享日历 reader ACL 绑定与去重护栏',
            detail: 'deduplicate_member_obligations 已生效 · Route B 共享会议防误删护栏开启',
            copyText: '- [L3 日历同步] 工作室共享日历 -> Route A 单邀执行人，Route B 会议取消走二次确认'
          }
        ],
        boardMarkdown: '# 玄武 L3 任务履约周复盘摘要（进行中）\n\n- 活跃 WorkID 脉络：离线待连接\n- Strategy B 共享日历：公开只读 ACL 就绪，10 分钟原生提醒与 ICS VALARM 对齐\n- Strategy C 群履约板：每日单卡原位 CARD_PATCH，0 刷屏，messages[0] 0B 零漂移\n',
        nodes: {
          obligation_compile: {
            state: 'active',
            headline: '任意自然语言排期即时编译为可组合履约规格',
            metrics: [
              { k: '核心协议', v: 'ComposableObligationSpec' },
              { k: '标题洁净度', v: '自动剥离非周期「每日」幻觉前缀' },
              { k: '实时重编译', v: 'schedule_override_text 即改即生效' }
            ],
            summary: '不再锁死固定 20:00 模板，按自然语言编译时间窗、截止日与周期拓扑，并确保非周期任务绝不误加「每日」前缀。'
          },
          workid_lineage: {
            state: 'verified',
            headline: 'WorkID 跨天血缘树与四类 WorkRecord 对齐',
            metrics: [
              { k: '进行中脉络', v: '10 条 OPEN · 14 条 CLOSED' },
              { k: '累计账本事件', v: '0 条（离线待连接）' },
              { k: '只读账本锁', v: 'mode=ro&immutable=1 · 0 HELD' }
            ],
            summary: '跨天推进的交付物、复盘与改期全部锚定在同一 WorkID 血缘链下，冷重启后由 lineage_recompiler 完整回溯。'
          },
          shared_calendar: {
            state: 'verified',
            headline: 'Strategy B 工作室共享日历与双版型隔离就绪',
            metrics: [
              { k: 'personal_solo', v: '公共共享日历 + 成员 reader ACL' },
              { k: 'Route A 邀请', v: '仅邀执行人 · free_busy=free · 10m 提醒' },
              { k: 'personal_solo', v: '个人日历独享，零群板越界' }
            ],
            summary: '共享日历对成员保持透明只读可见，单人任务不打扰他人日程，共享会议（Route B）取消时受严格防误删门禁保护。'
          },
          evidence_gate: {
            state: 'verified',
            headline: '交付证据门禁清晰区分文本打卡与文件交付',
            metrics: [
              { k: '双模判准', v: 'TEXT_OR_FILE / FILE_REQUIRED' },
              { k: '已绑任务卡', v: '15 组 registered_task_card_bindings' },
              { k: '归档核准数', v: '6 条 archive_approvals 全部核销' }
            ],
            summary: 'pass_gate 依据履约类型自动判定是否必须提交实体文件或链接证据，杜绝未交付空口销账。'
          },
          local_clock_wake: {
            state: 'active',
            headline: '多拓扑本地定时唤醒引擎稳态待命',
            metrics: [
              { k: '唤醒类型', v: 'WINDOW_START / DEADLINE_WARNING' },
              { k: '提醒绑定数', v: '3 组 reminder_occurrence_bindings' },
              { k: '周期规则', v: '1 组 approved_member_recurrences' }
            ],
            summary: '基于本机单调时钟触发开窗、临期与截止唤醒，断网恢复或重启后自动幂等补齐且不重复轰炸。'
          },
          followup_nudge: {
            state: 'active',
            headline: '+60m 窗口跟进与节制轻催通道就绪',
            metrics: [
              { k: '窗口跟进', v: '+60m WINDOW_FOLLOWUP_WAKE' },
              { k: '节制策略', v: '已提交证据自动静默免催' },
              { k: '出站幂等', v: 'M11_OUTBOX fencing_token 护航' }
            ],
            summary: '窗口结束后若尚未提交证据，延迟 60 分钟发送一次温和跟进提示，避免高频催促造成压迫感。'
          },
          inplace_board: {
            state: 'verified',
            headline: 'Strategy C 每日原位单卡零刷屏实时投影',
            metrics: [
              { k: '更新方式', v: 'SEND 一次 + 原位 CARD_PATCH' },
              { k: '前缀零漂移', v: 'tail_delta 按需水合 · 0 B 漂移' },
              { k: '卡片格式', v: 'iOS 移动端友好项目符号排版' }
            ],
            summary: '学习群每日最多维护一张今日/明日全景履约板，成员状态每次变动都在原卡片原地更新，群聊保持清净。'
          },
          reschedule_sync: {
            state: 'verified',
            headline: '一键改期、取消灰卡与重复义务去重',
            metrics: [
              { k: '一键取消延迟', v: '< 50ms 立即灰卡 + DELETE 日历' },
              { k: '自然语言改期', v: 'CALENDAR_RESCHEDULE (PATCH)' },
              { k: '去重护栏', v: 'deduplicate_member_obligations' }
            ],
            summary: '支持按钮一键或口语自然改期与取消，卡片毫秒级置灰并同步清理底层飞书日历，杜绝僵尸日程残留。'
          },
          checkin_ledger: {
            state: 'verified',
            headline: '周打卡对比闭环入账并回喂 L5 长期轨迹',
            metrics: [
              { k: '回喂信号源', v: 'CHECKIN_CONTRAST 写入 L5 轨迹' },
              { k: '服务状态', v: 'LISTENING · 0 HELD' },
              { k: '闭环占比', v: '14 / 24 条已完成闭环归档' }
            ],
            summary: '每次打卡完成或逾期复盘都会形成结构化对比记录，沉淀至只读账本并作为 L5 记忆与 L4 技能进化的真实依据。'
          }
        }
      },
      closed: {
        source: 'offline-snapshot',
        scope: 'closed',
        scopeLabel: '已闭环归档 · L3 WorkRecords 终态只读回溯',
        servicePhase: 'LISTENING',
        heldCount: 0,
        observedAt: '2026-12-15 15:18',
        boardItems: [
          {
            id: 'tsk_closed_v1036',
            badge: '已闭环 · VERIFIED',
            meta: 'v1.0.36.0-turtle · 325/325 PASS',
            title: 'Zero-elif 架构治理、企业 1-shot Onboarding 与个人热插拔 STYLE.md 上线',
            detail: '4/4 云盘回执 SHA-256 复验通过 · 8/8 账本 PREPARED · 0 HELD',
            copyText: '- [L3 已闭环] v1.0.36.0-turtle 上线 -> 325/325 测试通过，4/4 云盘回执哈希对齐'
          },
          {
            id: 'tsk_closed_v103313',
            badge: '已闭环 · VERIFIED',
            meta: 'Strategy B & C · 生产验证',
            title: '工作室公共共享日历与学习群今日/明日原位单卡联调闭环',
            detail: 'cancel_phase1 0.36ms · refresh_cb 0.08ms · 重复义务已清理归档',
            copyText: '- [L3 已闭环] Strategy B/C 日历与单卡 -> 原位 CARD_PATCH 与一键取消灰卡验收完成'
          }
        ],
        boardMarkdown: '# 玄武 L3 任务履约归档回溯（已闭环）\n\n- 已闭环 WorkID：14 条终态归档，全部携带不可变关闭快照（closed_snapshot_json）\n- 归档审批核销：6 / 6 条 archive_approvals 一致消费，0 悬空\n- 打卡与交付实证已同步回喂至 dynamic_14d/trajectory.jsonl\n',
        nodes: {
          obligation_compile: {
            state: 'verified',
            headline: '历史履约规格已随终态快照不可变封存',
            metrics: [
              { k: '已封存脉络', v: '14 条 CLOSED 终态记录' },
              { k: '快照完整性', v: 'closed_snapshot_json 100% 留痕' },
              { k: '只读防篡改', v: '终态只允许只读审计，严禁回改' }
            ],
            summary: '所有已闭环任务的原始时间窗、排期改期历史与履行口径均封存于只读终态快照，支持随时回溯复盘。'
          },
          workid_lineage: {
            state: 'verified',
            headline: '跨天血缘链完整封口，零悬空子任务',
            metrics: [
              { k: '历史总脉络', v: '24 条 WorkID 全链可查' },
              { k: '事件序列校验', v: '离线待连接' },
              { k: '账本健康度', v: '8/8 PREPARED · 0 HELD' }
            ],
            summary: '每条已关闭 WorkID 均完整串联起初始承诺、过程改期、证据提交与最终结案回执。'
          },
          shared_calendar: {
            state: 'verified',
            headline: '已结案日程同步清理或保留历史完结态',
            metrics: [
              { k: '取消清理率', v: '100% 同步 DELETE 飞书日程' },
              { k: '去重核销', v: '历史重复义务已优雅退场' },
              { k: '权限边界', v: '成员只读 ACL 零越权残留' }
            ],
            summary: '被取消的义务已彻底从共享日历摘除，已完成里程碑在日历与账本中保持双向一致。'
          },
          evidence_gate: {
            state: 'verified',
            headline: '全部闭环任务均经证据门禁与核准封存',
            metrics: [
              { k: '归档核准消费', v: '6 / 6 条 archive_approvals 已核销' },
              { k: '核准审计事件', v: '18 条 archive_approval_events' },
              { k: '空口结案拦截', v: '0 例未经证据放行' }
            ],
            summary: '归档审批与交付证据一一对应绑定哈希，确保每一条「已完成」背后都有真实可验证的产出来源。'
          },
          local_clock_wake: {
            state: 'verified',
            headline: '终态任务唤醒时钟已全部优雅摘除',
            metrics: [
              { k: '僵尸唤醒数', v: '0 条残留定时触发' },
              { k: '冷重启幂等', v: '重启后不重发旧过期提醒' },
              { k: '服务相位', v: 'LISTENING · 稳态运行' }
            ],
            summary: '一旦 WorkID 进入 CLOSED 或 CANCELLED，关联的本地时钟与窗口唤醒立即退订，永不惊扰成员。'
          },
          followup_nudge: {
            state: 'verified',
            headline: '历史跟进记录归档用于优化提醒节律',
            metrics: [
              { k: '过扰事件', v: '0 次重复跟进轰炸' },
              { k: '响应延迟', v: '已核销跟进自动收敛' },
              { k: 'M11 幂等', v: '536 条出站全量去重' }
            ],
            summary: '沉淀成员对 +60m 轻催的真实响应节奏，持续保持玄武提醒克制而准点。'
          },
          inplace_board: {
            state: 'verified',
            headline: '历史群履约板按日封卷留存可追溯',
            metrics: [
              { k: '单日单卡率', v: '100% 原位更新无刷屏' },
              { k: '任务卡绑定', v: '15 组绑定记录完整留档' },
              { k: '零前缀漂移', v: '历史水合 0 B 漂移' }
            ],
            summary: '往日群履约板定格为当日完结态，不产生冗余消息瀑布，随时可在飞书或本地只读回看。'
          },
          reschedule_sync: {
            state: 'verified',
            headline: '所有改期与撤销操作均已完成最终对账',
            metrics: [
              { k: '撤销响应', v: '< 50ms 灰卡锁止连点' },
              { k: '冲突回滚', v: '0 例日历与账本失步' },
              { k: '事件审计', v: '2,645 条执行轨迹可验' }
            ],
            summary: '每一次改期 PATCH 与取消 DELETE 均经 M11 Outbox 闭环核验，账本与飞书端零分叉。'
          },
          checkin_ledger: {
            state: 'verified',
            headline: '闭环实证已汇入 L5 长期画像与 L4 技能扫描',
            metrics: [
              { k: '有效反馈比', v: '高信噪比实证沉淀' },
              { k: '三复扫描联动', v: '向 L4 输送连续正向跃迁信号' },
              { k: '只读隔离', v: '0 HELD · 零触碰现网写锁' }
            ],
            summary: '已闭环任务的周打卡曲线与交付复盘成为双周认知巩固与技能晋升最可信的一手依据。'
          }
        }
      }
    }
  },

  // =========================================================================
  // MODULE #4 ('skill' · 玄武AI · 技能) — L4 3-Domain Progressive SKILL.md Vault
  // =========================================================================
  skill: {
    id: 'skill',
    title: '玄武AI · 技能',
    returnLabel: '收卷返回门户',
    endpoint: '/api/readonly/skill-state',
    defaultScope: 'builtin',
    dotAccent: { day: '#8FA9AD', night: '#B4D6DC' },
    segments: [
      { id: 'builtin', label: '系统内置规范' },
      { id: 'studio', label: '工作室技能库' },
      { id: 'personal', label: '个人私域技能' }
    ],
    featheredSheets: [
      {
        id: 'skill_catalog',
        icon: '◇',
        label: '技能清册',
        countSuffix: '项',
        quietLabel: '技能清册 · 仅内置',
        dataKey: 'catalogItems',
        copyAllKey: 'catalogTemplateMd',
        eyebrow: 'L4 SKILL.md 三域渐进加载清册 · L0 ≤ 45t / L1 ≤ 900t',
        headline: '已挂载技能与系统元规范清册',
        footNote: '只读扫描 builtin_specs / PersonVault / PersonVault，支持一键复制合规 SKILL.md Frontmatter 模板',
        copyAllLabel: '复制规范 SKILL.md 模板',
        itemCopyLabel: '复制 L0 摘要',
        title: '查看已挂载技能 L0 目录与内置元规范（只读）'
      },
      {
        id: 'skill_patterns',
        icon: '◎',
        label: '模式晋升池',
        countSuffix: '项候选',
        quietLabel: '模式晋升池 · 暂无候选',
        dataKey: 'patternItems',
        copyAllKey: 'patternsMarkdown',
        eyebrow: 'L4 scan_biweekly_skill_patterns · ≥ 3 次实证晋升门禁 & Gate 4 体检',
        headline: '双周可晋升技能模式候选',
        footNote: '仅跨 14 天重复 ≥ 3 次且无 WEB_TAINTED 污染的工作法可进入候选池，经人工头脑风暴确认后方可 skill.create',
        copyAllLabel: '复制全部草案',
        itemCopyLabel: '复制草案',
        title: '查看双周 ≥3 次重复工作法候选（可一键复制合规 SKILL.md 草案）'
      }
    ],
    leftTrack: [
      {
        id: 'three_domain_vault',
        label: '三级技能仓库',
        cx: 222, cy: 212,
        stageTag: 'L4 · BUILTIN_READONLY / PersonVault / PersonVault',
        pulseRole: 'verified'
      },
      {
        id: 'l0_index_resident',
        label: '技能摘要常驻',
        cx: 222, cy: 326,
        stageTag: 'L4 · L0_LINE_MAX_TOKENS = 45 轻盈索引',
        pulseRole: 'verified'
      },
      {
        id: 'gate4_protocol_check',
        label: '技能安全校验',
        cx: 222, cy: 440,
        stageTag: 'L4 · validate_skill_markdown_gate4 / L1 ≤ 900t',
        pulseRole: 'active'
      },
      {
        id: 'taint_write_guard',
        label: '联网禁写技能锁',
        cx: 222, cy: 554,
        stageTag: 'L4 · WEB_TAINTED 写锁 & _tessera_view HMAC',
        pulseRole: 'verified'
      }
    ],
    rightTrack: [
      {
        id: 'semantic_trigger',
        label: '意图按需唤起',
        cx: 994, cy: 168,
        stageTag: 'L4 · trigger_summary 精准匹配，日常零干扰',
        pulseRole: 'active'
      },
      {
        id: 'l1_protocol_expand',
        label: '按需加载指令',
        cx: 1094, cy: 274,
        stageTag: 'L4 · L1 SKILL.md 正文尾帧揭示 · 前缀 0B 漂移',
        pulseRole: 'active'
      },
      {
        id: 'l2_asset_mount',
        label: '参考模板挂载',
        cx: 1134, cy: 380,
        stageTag: 'L4 · L2 范例/模板与 native_readers 按需挂载',
        pulseRole: 'verified'
      },
      {
        id: 'brainstorm_anchor',
        label: '共创防压缩锁定',
        cx: 1094, cy: 486,
        stageTag: 'L4 · BrainstormContinuityAnchor (≤ 320t 折叠免疫)',
        pulseRole: 'verified'
      },
      {
        id: 'biweekly_skill_promote',
        label: '高频工作流晋升',
        cx: 994, cy: 592,
        stageTag: 'L4 · scan_biweekly_skill_patterns (≥ 3 次重复准入)',
        pulseRole: 'verified'
      }
    ],
    fallbackData: {
      studio: {
        source: 'offline-snapshot',
        scope: 'studio',
        scopeLabel: '工作室技能库 · PersonVault & 内置元规范',
        servicePhase: 'LISTENING',
        heldCount: 0,
        observedAt: '2026-12-15 15:18',
        catalogItems: [
          {
            id: 'sk_builtin_ltm',
            badge: 'BUILTIN_READONLY · v1',
            meta: 'system_ltm_cognitive_consolidation · L0 39t',
            title: '双周长期记忆认知科学蒸馏规程',
            detail: '每 14 天消费 14 天动态轨迹、L3 任务日程与打卡曲线，按情景转图式原则蒸馏更新五切面长期记忆。',
            copyText: '- [L0] system_ltm_cognitive_consolidation: 双周消费 14 天动态记忆、L3 任务日程与打卡曲线，蒸馏更新五切面长期记忆'
          },
          {
            id: 'sk_builtin_creator',
            badge: 'BUILTIN_READONLY · v1',
            meta: 'system_skill_creator_spec · L0 41t',
            title: 'L4 Skill 认知提取与共创创建规程',
            detail: '在头脑风暴共创或调用 skill.create 前必载的七级实证提取规范，严守 Gate 4 零禁词与 900t 上限。',
            copyText: '- [L0] system_skill_creator_spec: 头脑风暴共创或 skill.create 前加载的认知提取与结构规范'
          },
          {
            id: 'sk_mcp_readonly_map',
            badge: 'MCP 外部工具映射 · 只读',
            meta: 'XuanwuMcpBridge · M03 沙箱 & WEB_TAINTED 护栏',
            title: 'MCP 外部工具映射（经「连接 → MCP 插件舱」统一注册）',
            detail: '当前预留飞书只读文档检索、本地代码仓检索与自定义 Streamable HTTP/stdio MCP 槽位；外网 MCP 返回自动打标 WEB_TAINTED 禁写记忆与技能。',
            copyText: '- [MCP 外部工具映射] 通过 window.XuanwuMcpBridge 管理（stdio / Streamable HTTP / SSE · M03 只读沙箱）'
          }
        ],
        catalogTemplateMd: '---\nskill_slug: studio_visual_delivery_audit\nversion: 1\ndomain: STUDIO_SHARED\ntrigger_summary: 交付前端光学界面或视觉精修前，按真机实拍、字形子集与零空闲帧完成验收\n---\n# 工作室规范：视觉交付自检规程\n\n## 1. 触发情境\n- 前端门户或子页完成构建并准备打包回执前。\n\n## 2. 执行步骤\n1. 先补齐 LXGW WenKai 字形子集再打包。\n2. 跑通无头 Chromium 真鼠标坐标点击与昼夜多态截屏。\n3. 核验 idleDeltaFrames === 0 与只读服务端 POST 405。\n',
        patternItems: [
          {
            id: 'pat_visual_audit',
            badge: '重复 5 次 · Gate 4 洁净',
            meta: '源自 L3 前端交付与 L4 方法信号',
            title: '前端光学子页「字体子集 → 真鼠标核验 → 昼夜截图自审」闭环',
            detail: 'slug 建议：studio_optical_subpage_delivery · 预计 L1 420 tokens · 零 WEB_TAINTED',
            copyText: '---\nskill_slug: studio_optical_subpage_delivery\nversion: 1\ndomain: STUDIO_SHARED\ntrigger_summary: 交付玄武光学子页前执行字体子集补齐、真鼠标命中测试、昼夜截屏自审与零帧休眠验收\n---\n'
          },
          {
            id: 'pat_readonly_cutover',
            badge: '重复 4 次 · Gate 4 洁净',
            meta: '源自 R03 发版与沙箱隔离联调',
            title: '现网零触碰沙箱施工 + 4/4 云盘哈希回执验证流程',
            detail: 'slug 建议：studio_safe_sandbox_release · 预计 L1 380 tokens · BOSS 写权',
            copyText: '---\nskill_slug: studio_safe_sandbox_release\nversion: 1\ndomain: STUDIO_SHARED\ntrigger_summary: 在独立临时隔离沙箱施工并保持生产账本 0 HELD 与常驻模型零触碰，交付附 SHA-256 回执\n---\n'
          }
        ],
        patternsMarkdown: '# 工作室 L4 技能模式晋升候选清单\n\n1. `studio_optical_subpage_delivery`（重复 5 次 · Gate 4 洁净）：字形子集 → 真鼠标命中测试 → 昼夜截图自审 → `idleDeltaFrames === 0`\n2. `studio_safe_sandbox_release`（重复 4 次 · Gate 4 洁净）：隔离沙箱施工 → `mode=ro&immutable=1` → 生产零触碰与哈希回执\n',
        nodes: {
          three_domain_vault: {
            state: 'verified',
            headline: '系统内置、工作室共享与个人私域物理三分库',
            metrics: [
              { k: '系统内置只读', v: '2 份 builtin_specs 元规范' },
              { k: '工作室写权限', v: '仅 OWNER / OWNER 可写' },
              { k: '个人私域隔离', v: 'PersonVault/l4_skills 互不可见' }
            ],
            summary: '严格区分 BUILTIN_READONLY、PersonVault 与 PersonVault 三级目录，成员私域技能绝不泄露给团队或群聊。'
          },
          l0_index_resident: {
            state: 'verified',
            headline: 'L0 一行触发目录极低开销常驻检索',
            metrics: [
              { k: 'L0 单条预算', v: 'L0_LINE_MAX_TOKENS ≤ 45' },
              { k: 'Slug 语法约束', v: '^[a-z0-9][a-z0-9_-]{1,63}$' },
              { k: '上下文占用', v: '仅暴露目录索引，不预塞正文' }
            ],
            summary: '平时只以极精炼的一行 trigger_summary 感知可用技能，彻底避免几十份长文档常驻拖慢本地推理与稀释注意力。'
          },
          gate4_protocol_check: {
            state: 'active',
            headline: 'Gate 4 协议门禁严防脏指令与体积失控',
            metrics: [
              { k: 'YAML 头校验', v: 'skill_slug / version / trigger_summary' },
              { k: 'L1 正文上限', v: 'L1_PROTOCOL_MAX_TOKENS ≤ 900' },
              { k: '禁词扫描', v: '0 违规内部调度词泄露' }
            ],
            summary: '所有新创建或修订的 SKILL.md 都必须通过 validate_skill_markdown_gate4，确保格式规范、精炼且无越权指令。'
          },
          taint_write_guard: {
            state: 'verified',
            headline: '外网污点写锁与 Tessera HMAC 视图验签',
            metrics: [
              { k: '外网写锁', v: 'WEB_TAINTED 严禁自动沉淀为技能' },
              { k: 'HostPort 验签', v: '_tessera_view HMAC 强校验' },
              { k: '无执行风险', v: '前端仅只读展示，零动态脚本执行' }
            ],
            summary: '外网抓取内容带污点标记时禁止直接写入技能库；所有宿主端口读取均经 TesseraSource 验签与权限门控。'
          },
          semantic_trigger: {
            state: 'active',
            headline: '按任务语义精准唤起对应工作法技能',
            metrics: [
              { k: '日常干扰度', v: '未命中场景 0 字节注入' },
              { k: '匹配信号', v: '任务意图 + L0 trigger_summary' },
              { k: '共创前置', v: '创建前自动唤起 skill_creator_spec' }
            ],
            summary: '仅当成员当前课题与某项技能的触发情境高度重合时才唤醒 L1 协议，保持普通闲聊与轻量问答极度清爽。'
          },
          l1_protocol_expand: {
            state: 'active',
            headline: 'L1 协议正文按需尾帧展开且首帧零漂移',
            metrics: [
              { k: '注入通道', v: 'tail_delta 按需揭示' },
              { k: 'messages[0] 漂移', v: '0 B（1D KV-Cache 零失效）' },
              { k: '体积上限', v: '单份 ≤ 900 tokens 精炼规程' }
            ],
            summary: '命中的 SKILL.md 正文只注入当轮 tail_delta，绝不改写系统提示首帧，兼顾专业深度与 M4 Max 缓存命中率。'
          },
          l2_asset_mount: {
            state: 'verified',
            headline: 'L2 范例附件与原生文档阅读器延迟按需挂载',
            metrics: [
              { k: '原生阅读器', v: 'PDF / Office / 财务 / 资产专用解析' },
              { k: '延迟加载', v: '仅步骤明确引用时才读 L2 附件' },
              { k: '只读安全', v: '零写入工作区原始文件' }
            ],
            summary: '将大体积模板、核验样例与原生阅读工具留在 L2 按需层，主推理链只拿最小充分上下文。'
          },
          brainstorm_anchor: {
            state: 'verified',
            headline: '脑暴共创抗折叠锚点守护长对话灵感不丢',
            metrics: [
              { k: '锚点工作槽', v: 'brainstorm_skill_spec (≤ 320t)' },
              { k: 'CTX 折叠免疫', v: 'fold-exempt 长程保真' },
              { k: '共创体验', v: '多轮推敲后一键收口为规范草案' }
            ],
            summary: '在共创打磨新技能的长对话里，BrainstormContinuityAnchor 防止 CTX 话题折叠冲散尚未定稿的关键方法步骤。'
          },
          biweekly_skill_promote: {
            state: 'verified',
            headline: '双周三复模式扫描驱动真实工作法自然升格',
            metrics: [
              { k: '扫描入口', v: 'scan_biweekly_skill_patterns' },
              { k: '准入门槛', v: '≥ 3 次跨天实证重复命中' },
              { k: '当前候选', v: '2 项可沉淀工作室工作法' }
            ],
            summary: '拒绝拍脑袋堆砌空洞提示词，只把团队真实跑通 ≥ 3 次的高效工作法提纯进「◎ 模式晋升池」待主理人拍板。'
          }
        }
      },
      personal: {
        source: 'offline-snapshot',
        scope: 'personal',
        scopeLabel: '个人私域技能 · PersonVault/l4_skills 独享域',
        servicePhase: 'LISTENING',
        heldCount: 0,
        observedAt: '2026-12-15 15:18',
        catalogItems: [
          {
            id: 'sk_pers_builtin_ltm',
            badge: 'BUILTIN_READONLY · v1',
            meta: 'system_ltm_cognitive_consolidation · L0 39t',
            title: '个人双周长期记忆蒸馏元规范',
            detail: '仅消费当前自然人私域 14 天轨迹与个人学习打卡曲线，与团队群聊物理零交集。',
            copyText: '- [L0] system_ltm_cognitive_consolidation: 个人私域双周认知蒸馏元规范'
          },
          {
            id: 'sk_pers_builtin_creator',
            badge: 'BUILTIN_READONLY · v1',
            meta: 'system_skill_creator_spec · L0 41t',
            title: '个人专属技能头脑风暴提取规范',
            detail: '将个人英语练习、音乐配器或视觉审美习惯提纯为私有 SKILL.md 的结构化七级指南。',
            copyText: '- [L0] system_skill_creator_spec: 个人专属技能头脑风暴与结构提取规范'
          },
          {
            id: 'sk_pers_mcp_map',
            badge: 'MCP 外部工具映射 · 个人版',
            meta: 'XuanwuMcpBridge · 本地 stdio / SSE 只读映射',
            title: 'MCP 外部工具映射（个人私域本地工具预留槽）',
            detail: '个人版可于「连接 → MCP 插件舱」自由挂载本地笔记、日历或外部只读 MCP Server，受 M03 沙箱与防注入围栏保护。',
            copyText: '- [MCP 外部工具映射·个人版] 由 window.XuanwuMcpBridge 按只读沙箱挂载'
          }
        ],
        catalogTemplateMd: '---\nskill_slug: personal_english_speaking_coach\nversion: 1\ndomain: PERSONAL_PRIVATE\ntrigger_summary: 晚间英语口语或创作复盘时，保持同伴式温和节奏并每次聚焦 1 到 2 个最核心润色点\n---\n# 个人私域技能：温和同伴式口语精进\n\n## 1. 触发情境\n- 个人私聊中发起日常英语对话、影视音乐讨论或口语复盘。\n\n## 2. 执行准则\n1. 先自然接住话题内容，再给 1–2 个高价值地道表达替换。\n2. 严禁长篇说教，严禁泄露至任何工作群。\n',
        patternItems: [
          {
            id: 'pat_pers_companion_coach',
            badge: '重复 4 次 · Gate 4 洁净',
            meta: '源自个人注册学习域与打卡复盘',
            title: '个人学习与创作复盘「温和同伴 + 单次 1–2 点精修」节奏',
            detail: 'slug 建议：personal_gentle_review_pace · 预计 L1 290 tokens · 仅个人可见',
            copyText: '---\nskill_slug: personal_gentle_review_pace\nversion: 1\ndomain: PERSONAL_PRIVATE\ntrigger_summary: 个人学习与创作复盘时保持同伴式克制节奏，每次聚焦 1 到 2 个核心建议\n---\n'
          }
        ],
        patternsMarkdown: '# 个人私域 L4 技能模式候选清单\n\n1. `personal_gentle_review_pace`（重复 4 次 · 个人独享）：同伴式温和复盘，每次聚焦 1–2 个核心润色点\n',
        nodes: {
          three_domain_vault: {
            state: 'verified',
            headline: '个人私域技能库与工作室、群聊彻底物理隔离',
            metrics: [
              { k: '存储锚点', v: 'PersonVault/<internal_id>/l4_skills' },
              { k: '群聊可见性', v: '0 字节（群聊严格禁读私域技能）' },
              { k: '换绑抗迁移', v: '锚定 internal_member_id 不丢库' }
            ],
            summary: '你的个人学习法、写作节奏与创作习惯完全留在私域目录，即使在工作群对话也绝不会被越权调用。'
          },
          l0_index_resident: {
            state: 'verified',
            headline: '私域 L0 轻目录随私聊按需感知',
            metrics: [
              { k: '单条预算', v: '≤ 45 tokens 极简索引' },
              { k: '内置兜底', v: '2 份系统元规范只读共享' },
              { k: '私域扩展', v: '支持随时通过脑暴共创追加' }
            ],
            summary: '仅在你的个人私聊会话内加载私域 L0 索引，轻盈无感且绝不干扰工作模式。'
          },
          gate4_protocol_check: {
            state: 'active',
            headline: '私域技能同样享受 Gate 4 结构与字数护栏',
            metrics: [
              { k: 'Frontmatter 校验', v: '100% 强制元数据规范' },
              { k: 'L1 上限', v: '≤ 900 tokens 防止过长稀释' },
              { k: '禁词拦截', v: '自动阻断内部调度注入词' }
            ],
            summary: '帮助个人技能保持清晰精炼，避免写成冗长杂乱的提示词段落而拖慢本地响应速度。'
          },
          taint_write_guard: {
            state: 'verified',
            headline: '外网非信任文本严禁自动写入个人技能库',
            metrics: [
              { k: '污点护栏', v: 'WEB_TAINTED 自动拒绝落库' },
              { k: '权限归属', v: '仅本人显式确认方可创建/修订' },
              { k: '本地驻留', v: '100% 存储在 M4 Max 本地磁盘' }
            ],
            summary: '浏览网页或外部文章时不会把外部提示词误沉淀进你的个人技能库，所有私域方法都留在本地。'
          },
          semantic_trigger: {
            state: 'active',
            headline: '仅在匹配个人学习或创作场景时悄然唤起',
            metrics: [
              { k: '精准唤起', v: '按 trigger_summary 语义命中' },
              { k: '静默保底', v: '日常普通聊天 0 字节打扰' },
              { k: '与 STYLE.md 协同', v: '方法走 L4，语感走个人 STYLE.md' }
            ],
            summary: '与 v1.0.36.0 个人热插拔 STYLE.md 分工清晰：STYLE 管说话气韵，L4 Skill 管具体做事章法。'
          },
          l1_protocol_expand: {
            state: 'active',
            headline: '私域 L1 规程尾帧展开，零缓存失效',
            metrics: [
              { k: '尾帧揭示', v: 'tail_delta 按需注入' },
              { k: '前缀守恒', v: 'messages[0] 0 B 零漂移' },
              { k: '本地推理', v: ':8000 Qwen4-35B 零出网执行' }
            ],
            summary: '只在需要时把对应的个人方法步骤编入尾帧，保持本机推理首字响应迅捷顺滑。'
          },
          l2_asset_mount: {
            state: 'verified',
            headline: '个人范例与参考素材按需挂接不占常驻窗口',
            metrics: [
              { k: '延迟读取', v: '仅显式引用时挂载 L2 附件' },
              { k: '多格式兼容', v: '文本 / 乐谱参考 / 笔记原生只读' },
              { k: '隐私边界', v: '零上传云端，100% 本地只读' }
            ],
            summary: '需要对照个人参考稿或旧笔记时按需唤起 L2 附件，用完即收，保持上下文始终通透。'
          },
          brainstorm_anchor: {
            state: 'verified',
            headline: '个人灵感脑暴防折叠锚点保驾护航',
            metrics: [
              { k: '锚点预算', v: '≤ 320 tokens 折叠免疫' },
              { k: '连续推演', v: '多轮磨合个人工作法不断线' },
              { k: '无缝落稿', v: '定型后可一键转成 SKILL.md' }
            ],
            summary: '与玄武反复推敲个人学习或创作方法时，中间结论受折叠免疫槽保护，随时收束为正式技能。'
          },
          biweekly_skill_promote: {
            state: 'verified',
            headline: '每两周轻声提示已稳定浮现的个人好习惯',
            metrics: [
              { k: '当前候选', v: '1 项私域高复现方法待审' },
              { k: '准入门槛', v: '≥ 3 次跨天实证复现' },
              { k: '零强加写入', v: '由你自主决定是否沉淀' }
            ],
            summary: '只把连续多次帮你取得正向进展的个人做法放入「◎ 模式晋升池」，绝不自作主张替你立规矩。'
          }
        }
      }
    }
  },

  // =========================================================================
  // MODULE #5 ('observe' · 玄武AI · 观测) — Overwatch V2 Tamper-Proof Lake & Local Bulkhead
  // =========================================================================
  observe: {
    id: 'observe',
    title: '玄武AI · 观测',
    returnLabel: '收卷返回门户',
    endpoint: '/api/readonly/observe-state',
    defaultScope: 'live',
    dotAccent: { day: '#8E9E97', night: '#B8CCC3' },
    segments: [
      { id: 'live', label: '实时运行脉搏' },
      { id: 'lake', label: '十四天轨迹湖' }
    ],
    featheredSheets: [
      {
        id: 'health_snapshot',
        icon: '◉',
        label: '体检快照',
        countSuffix: '项守恒',
        quietLabel: '体检快照 · 就绪',
        dataKey: 'healthItems',
        copyAllKey: 'healthMarkdown',
        eyebrow: 'Overwatch V2 & M4 Max 零干扰只读体检单 · 无图表喧闹',
        headline: '核心红线与零漂移守恒快照',
        footNote: '纯只读聚合服务状态与 Overwatch 守恒指标，绝不向 :8000 / :1234 发送任何探针请求',
        copyAllLabel: '复制只读巡检简报',
        itemCopyLabel: '复制指标',
        title: '展开核心运行红线与防篡改只读体检简报'
      }
    ],
    leftTrack: [
      {
        id: 'compute_bulkhead',
        label: '本地算力保护舱',
        cx: 222, cy: 212,
        stageTag: 'OW · :8000 / :1234 物理守护 (port_8000_requests == 0)',
        pulseRole: 'verified'
      },
      {
        id: 'kqueue_zero_drop',
        label: '无锁异步日志',
        cx: 222, cy: 326,
        stageTag: 'OW · BackgroundKqueueSpoolerDaemon (0 背压丢帧)',
        pulseRole: 'active'
      },
      {
        id: 'secret_zero_wall',
        label: '敏感信息脱敏墙',
        cx: 222, cy: 440,
        stageTag: 'OW · Pre-ring M03 脱敏墙 & revoked tombstones',
        pulseRole: 'verified'
      },
      {
        id: 'immutable_lake',
        label: '只读训练数据湖',
        cx: 222, cy: 554,
        stageTag: 'OW · 0700 / O_NOFOLLOW / uchg 封存 & immutable=1',
        pulseRole: 'verified'
      }
    ],
    rightTrack: [
      {
        id: 'kv_cache_guard',
        label: 'KV 缓存零漂移',
        cx: 994, cy: 168,
        stageTag: '1D KV-Cache · messages[0] 0 B 字节级零漂移',
        pulseRole: 'active'
      },
      {
        id: 'source_lineage_audit',
        label: '推理版本溯源',
        cx: 1094, cy: 274,
        stageTag: 'OW-P1-A/B · TAP-06 body_sha256 跨 12 库反验',
        pulseRole: 'verified'
      },
      {
        id: 'dynamic_14d_stream',
        label: '十四天观测滑窗',
        cx: 1134, cy: 380,
        stageTag: 'L5 · dynamic_14d/trajectory.jsonl (TRJ_*) 滚动窗',
        pulseRole: 'active'
      },
      {
        id: 'unified_mem_zero_copy',
        label: '统一内存零拷贝',
        cx: 1094, cy: 486,
        stageTag: 'Apple Silicon · MLX DLPack 零拷贝 & GPU 空闲 0 帧',
        pulseRole: 'verified'
      },
      {
        id: 'owner_wakeup_gate',
        label: '管理员诊断入口',
        cx: 994, cy: 592,
        stageTag: 'OW · owner_isolation_gate (日常 0 B 注入 · 显式唤醒)',
        pulseRole: 'verified'
      }
    ],
    fallbackData: {
      live: {
        source: 'offline-snapshot',
        scope: 'live',
        scopeLabel: '实时运行脉搏 · M4 Max 常驻舱壁与零漂移观测',
        servicePhase: 'LISTENING',
        heldCount: 0,
        observedAt: '2026-12-15 15:18',
        healthItems: [
          {
            id: 'obs_solo_health',
            badge: 'LISTENING · 0 HELD',
            meta: 'v1.0.36.0-turtle · 8/8 PREPARED',
            title: '生产 solo 守护进程稳态监听，账本零挂起锁死',
            detail: 'HISTORY_CATCHUP_STATE held=0 · service.err=0 B · 325/325 回归全绿',
            copyText: '- [观测·运行] solo 稳态 LISTENING，8/8 账本 PREPARED，0 HELD，service.err 0 字节'
          },
          {
            id: 'obs_resident_models',
            badge: '零触碰舱壁 · READY',
            meta: 'oMLX :8000 · LM Studio :1234',
            title: '本机常驻大模型与 768d 嵌入引擎零扰动在线',
            detail: 'Qwen4-35B-A3B (:8000) & EmbeddingGemma (:1234) · port_8000_requests_made=0',
            copyText: '- [观测·算力] :8000 与 :1234 常驻就绪，观测链路物理禁连 8000 端口零发压'
          },
          {
            id: 'obs_prefix_gpu',
            badge: '0 B 漂移 · 0 帧休眠',
            meta: '1D KV-Cache & E10 Nygard 舱壁',
            title: '系统首帧前缀字节级零漂移，门户静止后 GPU 零帧休眠',
            detail: 'messages[0] SHA-256 守恒 · 前端静止后 requestAnimationFrame 彻底停止',
            copyText: '- [观测·守恒] messages[0] 0B 零漂移，门户空闲 idleDeltaFrames === 0'
          }
        ],
        healthMarkdown: '# 玄武 AI 只读运行体检简报（实时运行脉搏）\n\n- 生产基线：v1.0.36.0-turtle · `LISTENING` · `0 HELD` · `8/8 PREPARED`\n- 常驻推理：`oMLX :8000` & `LM Studio :1234` 零触碰就绪（观测层 `port_8000_requests_made == 0`）\n- 前缀与 GPU 守恒：`messages[0]` `0 B` 漂移 · 前端静止 `idleDeltaFrames === 0`\n',
        nodes: {
          compute_bulkhead: {
            state: 'verified',
            headline: '常驻 :8000 / :1234 推理进程享有物理级免打扰舱壁',
            metrics: [
              { k: '8000 隔离红线', v: 'port_8000_requests_made == 0' },
              { k: '主推理节点', v: 'oMLX :8000 (Qwen4-35B READY)' },
              { k: '嵌入节点', v: 'LM Studio :1234 (768d READY)' }
            ],
            summary: 'Overwatch 与前端只读预览层物理禁止向 :8000 发送探针或压测请求，绝不与线上对话争抢 M4 Max 算力。'
          },
          kqueue_zero_drop: {
            state: 'active',
            headline: 'Darwin kqueue 内核异步采流实现 20,480 帧零丢失',
            metrics: [
              { k: '采流引擎', v: 'BackgroundKqueueSpoolerDaemon' },
              { k: '实测吞吐', v: '16,516 events/s · 0 背压丢帧' },
              { k: '未读尾槽', v: 'trailing_unread_slots == 0' }
            ],
            summary: '借助 macOS 原生 select.kqueue() 旁路采集事件环，既零阻塞主业务线程，又保证高并发下零丢帧。'
          },
          secret_zero_wall: {
            state: 'verified',
            headline: '入环前 M03 密钥脱敏墙确保观测湖零明文泄露',
            metrics: [
              { k: '脱敏时机', v: 'Pre-ring 入环前实时清洗' },
              { k: '撤销机制', v: 'M03 revoked tombstones 即时墓碑化' },
              { k: '明文残留', v: '0 字节凭据/密钥进入观测湖' }
            ],
            summary: '一切令牌、私钥与敏感凭据在进入环形缓冲区前已被彻底剥离，即便历史条目撤销也可通过墓碑精准摘除。'
          },
          immutable_lake: {
            state: 'verified',
            headline: '0700 权限、uchg 不可变标志与冷导入零 WAL 污染',
            metrics: [
              { k: '目录防护', v: '0700 + O_NOFOLLOW 防符号链接穿越' },
              { k: '不可变封存', v: 'macOS uchg (tamper errno=1)' },
              { k: '冷导入隔离', v: 'wal_shm_created == 0 (immutable=1)' }
            ],
            summary: '数据湖根目录严守单用户权限与内核防篡改标志，冷导入全程使用只读不可变模式，绝不在源目录生成 WAL/SHM。'
          },
          kv_cache_guard: {
            state: 'active',
            headline: '1D KV-Cache 前缀守恒锁死 0 字节漂移',
            metrics: [
              { k: '首帧校验', v: 'messages[0] 0 B 字节级一致' },
              { k: '动态注入位', v: '统一经 tail_delta 尾帧按需揭示' },
              { k: '缓存收益', v: '长程连续对话免重算系统前缀' }
            ],
            summary: '记忆、技能与任务板更新全部绕开 messages[0] 走尾帧通道，守住本地大模型极速首字延迟。'
          },
          source_lineage_audit: {
            state: 'verified',
            headline: 'OW-P1-A/B 跨 12 库源码血缘哈希逐行可反验',
            metrics: [
              { k: 'TAP-06 对齐', v: 'output_parts.body_sha256 精确一致' },
              { k: '兼容范围', v: '12 组真实宿主 SQLite DDL 全通' },
              { k: '回归门禁', v: 'tests/overwatch 71/71 全绿' }
            ],
            summary: '每条进入观测湖的出站内容都可按 UTF-8 原始哈希反查回宿主机 SQLite 源行，杜绝幻觉统计与错账。'
          },
          dynamic_14d_stream: {
            state: 'active',
            headline: '14 天动态观察轨迹滚动吐纳行为证据',
            metrics: [
              { k: '轨迹存储', v: 'dynamic_14d/trajectory.jsonl' },
              { k: '运行态账本', v: '2,645 条执行事件持续留痕' },
              { k: '服务状态', v: 'LISTENING · 0 HELD' }
            ],
            summary: '以 14 天为呼吸周期滚动沉淀高信噪比行为轨迹，为 L5 双周记忆巩固与 L4 技能晋升提供纯净燃料。'
          },
          unified_mem_zero_copy: {
            state: 'verified',
            headline: 'Apple Silicon 统一内存零拷贝与前端空闲零帧',
            metrics: [
              { k: '张量通道', v: 'MLX DLPack 零拷贝验证通过' },
              { k: '前端 GPU 舱壁', v: '静止后 idleDeltaFrames === 0' },
              { k: '带宽守恒', v: '零后台空转动画抢占 M4 Max 内存' }
            ],
            summary: '底层 MLX 走统一内存零拷贝，前端门户静止 2.2s 即彻底停掉 RAF，把全部带宽留给本地模型推理。'
          },
          owner_wakeup_gate: {
            state: 'verified',
            headline: '日常对话零感知零注入，仅响应主理人显式唤醒',
            metrics: [
              { k: '日常开销', v: '0 B 系统上下文污染' },
              { k: '口语唤醒', v: '识别数据湖/冷导入/封箱等主理人口语' },
              { k: '非主理人隔离', v: 'fail-closed 100% 严禁群聊与访客访问' }
            ],
            summary: '平时完全隐身于幕后不占一字节提示词；只有主理人私聊点名查阅数据湖或语料封箱时才悄然现身。'
          }
        }
      },
      lake: {
        source: 'offline-snapshot',
        scope: 'lake',
        scopeLabel: '十四天轨迹湖 · Overwatch V2 审计封箱与血缘对账',
        servicePhase: 'LISTENING',
        heldCount: 0,
        observedAt: '2026-12-15 15:18',
        healthItems: [
          {
            id: 'lake_lineage',
            badge: 'OW-P1-B · 12 库对齐',
            meta: 'TAP-06 pre-NFC UTF-8 SHA-256',
            title: '全量宿主 SQLite DDL 血缘反验与 BLOB 校验一致',
            detail: 'output_parts / l1_chat_shards / five_type_storage / work_records / M11_OUTBOX',
            copyText: '- [观测·轨迹湖] OW-P1-A/B 跨 12 宿主表只读血缘反验通过，0 WAL/SHM 污染'
          },
          {
            id: 'lake_seal',
            badge: 'uchg 不可变 · 71/71',
            meta: 'DPO / KTO / SFT / ATIF / VERL 就绪',
            title: '防篡改语料封箱与墓碑撤销机制全门禁通过',
            detail: 'all_uchg_applied=true · uchg_tamper_errno=1 · 零明文密钥入湖',
            copyText: '- [观测·封箱] Overwatch V2 71/71 全绿，uchg 不可变封存与 M03 墓碑机制就绪'
          }
        ],
        healthMarkdown: '# 玄武 AI 十四天轨迹湖与 Overwatch V2 审计简报\n\n- 血缘校验：`OW-P1-A/B` `TAP-06` 与 12 组真实宿主表只读反验通过\n- 不可变安全：`0700 / O_NOFOLLOW / uchg` 全量加锁，`cold_import_wal_shm_created == 0`\n- 测试基线：`tests/overwatch` `71/71 PASS` · `owner_isolation_gate` 日常 `0 B` 注入\n',
        nodes: {
          compute_bulkhead: {
            state: 'verified',
            headline: '冷导入与轨迹归档全程与 :8000 推理物理断连',
            metrics: [
              { k: '物理拦截开关', v: 'XUANWU_OVERWATCH_FORBID_PORT_8000=1' },
              { k: '拦截实测', v: '越权探测 100% 物理阻断' },
              { k: '生产影响', v: '0 ms 推理延迟抖动' }
            ],
            summary: '离线对账、冷导入与语料整理在物理网络层阻断 8000 端口访问，彻底消除对现网服务的任何副作用。'
          },
          kqueue_zero_drop: {
            state: 'verified',
            headline: '历史滚动批次经 kqueue 顺序落盘无乱序',
            metrics: [
              { k: '批次压测', v: '20,480 帧顺序入湖 0 丢帧' },
              { k: '背压指标', v: 'ring_drops_backpressure == 0' },
              { k: '断点续采', v: '游标持久化断电不丢账' }
            ],
            summary: '持续运行中将事件流平滑归拢进不可变分片，为后续 14 天行为模式分析提供无缺口的时间轴。'
          },
          secret_zero_wall: {
            state: 'verified',
            headline: '历史撤销记录经 M03 墓碑精确摘除不留痕',
            metrics: [
              { k: '墓碑治理', v: 'M03 revoked tombstones 即时生效' },
              { k: '隐私合规', v: '291-QA & GC-04 治理红线对齐' },
              { k: '脱敏审计', v: '0 明文凭据残留湖内' }
            ],
            summary: '成员撤回或权限变更后，对应历史语料立即挂接墓碑标记，后续语料导出与评估自动剔除。'
          },
          immutable_lake: {
            state: 'verified',
            headline: '封箱批次加挂 macOS uchg 不可变只读护甲',
            metrics: [
              { k: '防改验证', v: '尝试改写立即返回 errno=1 (EPERM)' },
              { k: '只读冷导', v: '全链 ?mode=ro&immutable=1' },
              { k: '目录隔离', v: '0700 仅主理人宿主账号可读' }
            ],
            summary: '已封存的评估与训练语料在文件系统层面锁定为不可变，确保历史基线可重复复现与审计。'
          },
          kv_cache_guard: {
            state: 'verified',
            headline: '回放验证长程对话首帧前缀哈希零漂移',
            metrics: [
              { k: '多轮校验', v: 'v1.0.36.0 实机 4 场景 0B 漂移' },
              { k: '热插拔隔离', v: '个人 STYLE.md 走尾帧不碰首帧' },
              { k: '缓存稳定性', v: '长窗口复用率持续高位' }
            ],
            summary: '每次新版本发版均在 14 天湖与 Stage B 干跑中逐字节比对 messages[0] SHA-256，防止回归破坏缓存。'
          },
          source_lineage_audit: {
            state: 'verified',
            headline: '出站文本与执行事件双向哈希闭环溯源',
            metrics: [
              { k: '编码对齐', v: 'pre-NFC 原始 UTF-8 哈希比对' },
              { k: '可见性过滤', v: '仅纳入 VISIBLE 非删除真实记录' },
              { k: '覆盖账本', v: '8 组活跃作用域 324,468 行复验' }
            ],
            summary: '跨越 32 万行真实历史账本完成只读冷重开与血缘回溯校验，确保语料真值与线上完全一致。'
          },
          dynamic_14d_stream: {
            state: 'active',
            headline: 'TRJ_* 滚动轨迹支撑三源提纯与超窗冷归档',
            metrics: [
              { k: '窗口跨度', v: '近 14 天动态滑动窗' },
              { k: '三路来源', v: 'L3 交付 / 重点 F0 / 打卡对比' },
              { k: '超窗处置', v: '14 天外转入只读冷归档' }
            ],
            summary: '让近期真实行为保持高灵敏度，同时将陈旧上下文优雅沉降为只读冷档，保持长期记忆轻盈。'
          },
          unified_mem_zero_copy: {
            state: 'verified',
            headline: '本地 MLX 零拷贝就绪，支撑未来原生本地微调评估',
            metrics: [
              { k: '零拷贝后端', v: 'mlx_unified_memory (DLPack True)' },
              { k: '导出协议', v: 'DPO / KTO / SFT / ATIF / VERL' },
              { k: '算力留白', v: '按需窗口期调度，平时零占卡' }
            ],
            summary: '为未来本地高质量个人化迭代预留标准数据协议与零拷贝张量桥，平时严格静默零资源占用。'
          },
          owner_wakeup_gate: {
            state: 'verified',
            headline: '主理人专属只读审阅通道，零越权曝光',
            metrics: [
              { k: '身份门禁', v: '仅核验主理人私聊身份放行' },
              { k: '群聊防护', v: '任何授权群严禁触发观测湖工具' },
              { k: '审计留痕', v: '全部唤醒查询可追溯' }
            ],
            summary: '数据湖与语料封箱操作仅对主理人私聊口语唤醒开放，对普通成员与群聊 100% 静默封闭。'
          }
        }
      }
    }
  },

  // =========================================================================
  // MODULE #6 ('connect' · 玄武AI · 连接) — Feishu Schema 2.0, M03 Sovereignty & Dual-Host
  // =========================================================================
  connect: {
    id: 'connect',
    title: '玄武AI · 连接',
    returnLabel: '收卷返回门户',
    endpoint: '/api/readonly/connect-state',
    defaultScope: 'feishu',
    dotAccent: { day: '#B8947A', night: '#D9BCA6' },
    segments: [
      { id: 'feishu', label: '飞书与成员域' },
      { id: 'host', label: '模型与插件连接' }
    ],
    featheredSheets: [
      {
        id: 'auth_registry',
        icon: '⟡',
        label: '授权清册',
        countSuffix: '项边界',
        quietLabel: '授权清册 · 就绪',
        dataKey: 'authItems',
        copyAllKey: 'authMarkdown',
        eyebrow: 'M03 成员主权、飞书 Schema 2.0 与双端宿主边界（全量脱敏只读）',
        headline: '接入授权与安全边界总览',
        footNote: '纯只读聚合 organization.sqlite 与通道健康状态，零明文 open_id / 令牌曝光',
        copyAllLabel: '复制接入自检清单',
        itemCopyLabel: '复制边界项',
        title: '查看脱敏成员角色分布、授权群边界与双端宿主状态'
      }
    ],
    leftTrack: [
      {
        id: 'member_rebind_sovereignty',
        label: '账号换绑继承',
        cx: 222, cy: 212,
        stageTag: 'M03 · internal_member_id 换绑 open_id 零迁移',
        pulseRole: 'verified'
      },
      {
        id: 'owner_auth_lock',
        label: '管理员准入审批',
        cx: 222, cy: 326,
        stageTag: 'M03 · OWNER / OWNER 审批与群白名单',
        pulseRole: 'verified'
      },
      {
        id: 'dual_edition_wall',
        label: '个人与企业隔离',
        cx: 222, cy: 440,
        stageTag: 'v1.0.36.0 · 企业禁改 style.patch vs 个人 STYLE.md',
        pulseRole: 'active'
      },
      {
        id: 'local_privacy_shield',
        label: '本地隐私零外泄',
        cx: 222, cy: 554,
        stageTag: 'Privacy · 推理与账本 100% 驻留本地 · 零明文出网',
        pulseRole: 'verified'
      }
    ],
    rightTrack: [
      {
        id: 'ws_heartbeat',
        label: '飞书长连接护航',
        cx: 994, cy: 168,
        stageTag: 'Feishu · feishu_ws_transport 长连自愈与游标续传',
        pulseRole: 'active'
      },
      {
        id: 'history_catchup',
        label: '断线消息回补',
        cx: 1094, cy: 274,
        stageTag: 'Feishu · history_backfill_host (24h 巡检 · 0 重复)',
        pulseRole: 'verified'
      },
      {
        id: 'onboarding_once',
        label: '新成员单次引导',
        cx: 1134, cy: 380,
        stageTag: 'v1.0.36.0 · 企业 1-shot Onboarding 卡 (忽略 0 写库)',
        pulseRole: 'verified'
      },
      {
        id: 'card_callback',
        label: '卡片毫秒级回调',
        cx: 1094, cy: 486,
        stageTag: 'Feishu Schema 2.0 · card.action.trigger (< 28 KB)',
        pulseRole: 'active'
      },
      {
        id: 'outbox_receipt_sign',
        label: '消息幂等防重发',
        cx: 994, cy: 592,
        stageTag: 'M11_OUTBOX · 幂等出站与 feishu_reply_gate 封存',
        pulseRole: 'verified'
      }
    ],
    fallbackData: {
      feishu: {
        source: 'offline-snapshot',
        scope: 'feishu',
        scopeLabel: '飞书与成员域 · Schema 2.0 & M03 组织主权',
        servicePhase: 'LISTENING',
        heldCount: 0,
        observedAt: '2026-12-15 15:18',
        authItems: [
          {
            id: 'conn_members_m03',
            badge: 'M03 成员域 · 6 位登记',
            meta: '6 组外部绑定 · 8 条换绑审计',
            title: '全员锚定 internal_member_id，飞书换绑零迁移不断链',
            detail: '33 次注册修订 · 65 份审批核验 · 8,091 条治理放行日志（零明文 open_id）',
            copyText: '- [连接·M03] 6 位登记成员与 6 组身份绑定正常，换绑 open_id 零迁移'
          },
          {
            id: 'conn_chats_schema',
            badge: 'Schema 2.0 · 8 作用域',
            meta: 'WS 长连健康 · 0 HELD',
            title: '授权私聊与群聊白名单目录完备，Schema 2.0 卡片回调畅通',
            detail: '8 组已登记聊天作用域 · 76 组历史窗口回补完成 · 0 脏重复事件',
            copyText: '- [连接·飞书] 8 组授权作用域与 WS 长连正常，Schema 2.0 卡片 <28KB 合规'
          },
          {
            id: 'conn_v1036_edition',
            badge: 'v1.0.36.0 · 双版型护栏',
            meta: 'Enterprise 封禁 style.patch / Personal 热插拔',
            title: '企业 1-shot 入职引导卡与个人热插拔 STYLE.md 边界清晰隔离',
            detail: '企业端 100% 拦截 style.patch 与 response_style 漂移；忽略引导卡 0 字节写库',
            copyText: '- [连接·版型] v1.0.36.0 企业端严禁样式漂移，个人端独享热插拔 STYLE.md'
          }
        ],
        authMarkdown: '# 玄武 AI 飞书与 M03 接入自检清单\n\n- 飞书通道：WS 长连 `CONNECTED`，Schema 2.0 回调就绪，历史回补 `76` 窗口 `0 HELD`\n- M03 组织治理：`6` 位登记成员、`8` 组聊天作用域、`65` 份注册审批、`8,091` 条治理放行留痕\n- v1.0.36.0 双版型边界：企业端 `100%` 封禁 `style.patch` 与 1-shot 无扰引导；个人端独享 `STYLE.md`\n',
        nodes: {
          member_rebind_sovereignty: {
            state: 'verified',
            headline: 'M03 内部成员主键彻底免疫飞书账号换绑',
            metrics: [
              { k: '登记成员数', v: '6 位在册成员（脱敏计数）' },
              { k: '身份绑定记录', v: '6 组有效绑定 · 8 条变迁审计' },
              { k: '换绑迁移成本', v: '0 字节搬迁（记忆/任务自动延续）' }
            ],
            summary: '所有记忆金库、L3 履约与 L4 技能均锚定 internal_member_id，成员更换飞书账号时只需更新映射无需搬迁数据。'
          },
          owner_auth_lock: {
            state: 'verified',
            headline: '管理员准入审批与治理放行日志全链可审',
            metrics: [
              { k: '授权审批记录', v: '65 份 m03_registration_approvals' },
              { k: '组织修订版次', v: '33 次可回滚注册快照' },
              { k: '治理放行日志', v: '8,091 条 permit 审计留痕' }
            ],
            summary: '成员入册、群白名单变更与高危归档动作均须主理人独立审批并留存前后快照，支持随时回滚。'
          },
          dual_edition_wall: {
            state: 'active',
            headline: 'v1.0.36.0 企业稳重口径与个人热插拔 STYLE.md 严格分治',
            metrics: [
              { k: '企业端护栏', v: '100% 阻断 style.patch / PERSONA_STYLE' },
              { k: '个人端特性', v: 'STYLE.md 尾帧热插拔（0B 首帧漂移）' },
              { k: '跨版渗透', v: '0 字节越权串味' }
            ],
            summary: '工作协作保持严谨统一的专业表达，绝不被个别指令带偏画风；个人私聊则允许你自由定制玄武的对话语感。'
          },
          local_privacy_shield: {
            state: 'verified',
            headline: '本地优先架构确保敏感数据零明文离开宿主机',
            metrics: [
              { k: '推理驻留', v: '100% 本地 Apple M4 Max 执行' },
              { k: '只读预览服务', v: '仅监听 127.0.0.1 · POST 405 封禁' },
              { k: '脱敏展示', v: '前端零暴露 open_id / App Secret' }
            ],
            summary: '聊天原文、个人金库与本地模型全部运行在本地受控环境，飞书通道仅收发必要的授权消息与卡片回执。'
          },
          ws_heartbeat: {
            state: 'active',
            headline: '飞书 WebSocket 长连接持续在线且支持断线无损续传',
            metrics: [
              { k: 'WS 健康态', v: 'CONNECTED · scan_pending=false' },
              { k: '最近断链记录', v: '无未恢复断链（disconnect=null）' },
              { k: '游标保护', v: 'history_cursor_store 断线续接' }
            ],
            summary: '通过原生飞书长连接接收实时消息与卡片回调，免公网暴露回调端口，网络波动恢复后自动无缝续传。'
          },
          history_catchup: {
            state: 'verified',
            headline: '24 小时断线消息回补守住零漏消息与零重复',
            metrics: [
              { k: '已登记聊天域', v: '8 组 chat_registration_catalog' },
              { k: '已完成回补窗', v: '76 组窗口 · 0 条脏重复' },
              { k: '账本挂起数', v: 'held: 0（零阻塞）' }
            ],
            summary: '停机维护或短暂离线重连后，自动在 24 小时回溯窗内增量补齐遗漏消息并严格幂等去重。'
          },
          onboarding_once: {
            state: 'verified',
            headline: 'v1.0.36.0 企业单次入职引导卡温和无打扰',
            metrics: [
              { k: '触发策略', v: '1-shot 仅首次交互轻声引导' },
              { k: '忽略零写库', v: '未点击交互 0 字节账本变动' },
              { k: '代码纯净度', v: 'AST elif == 0 表驱动路由' }
            ],
            summary: '新成员首次私聊时仅递出一次轻柔引导卡，若成员选择直接忽略则零写库、零二次弹窗打扰。'
          },
          card_callback: {
            state: 'active',
            headline: '飞书 Schema 2.0 卡片体积护栏与秒级回调响应',
            metrics: [
              { k: '卡片协议', v: 'Schema 2.0 · card.action.trigger' },
              { k: '体积护栏', v: '严格 < 28 KB 防飞书截断' },
              { k: '动作闭环', v: '偏好卡 / 取消灰卡 / 原位刷新全通' }
            ],
            summary: '统一使用 Schema 2.0 声明式交互卡承载偏好设置与履约状态变更，回调无 chat_type 兼容缺陷已彻底修复。'
          },
          outbox_receipt_sign: {
            state: 'verified',
            headline: 'M11_OUTBOX 幂等出站与终态回执全量封存',
            metrics: [
              { k: '出站记录', v: '536 条 outbox_records 全量验签' },
              { k: '执行轨迹', v: '2,645 条 execution_events' },
              { k: '重复发送防线', v: 'idempotency_key + fencing_token' }
            ],
            summary: '所有对外发出的消息、提醒与卡片刷新都经 M11 Outbox 幂等调度与回执留痕，彻底杜绝重复刷屏。'
          }
        }
      },
      host: {
        source: 'offline-snapshot',
        scope: 'host',
        scopeLabel: '模型与插件连接 · 本机 M4 Max 生产栈 & GCP 试用节点边界',
        servicePhase: 'LISTENING',
        heldCount: 0,
        observedAt: '2026-12-15 15:18',
        authItems: [
          {
            id: 'host_mac_prod',
            badge: '本机生产主栈 · M4 Max',
            meta: 'solo LISTENING · 0 HELD',
            title: 'Apple M4 Max 本地常驻全栈零触碰稳态运行',
            detail: 'oMLX :8000 · LM Studio :1234 · solo v1.0.41.1-turtle · 本地只读预览 :8765 (POST 405)',
            copyText: '- [连接·本机宿主] M4 Max 生产栈 v1.0.41.1-turtle 运行中，oMLX :8000 / LM Studio :1234 / solo 0 HELD'
          },
          {
            id: 'host_mcp_slots',
            badge: 'MCP 插件挂载槽位 · 预留',
            meta: 'stdio / Streamable HTTP / SSE · M03 沙箱',
            title: 'MCP 插件预留槽位（已挂载 window.XuanwuMcpBridge）',
            detail: '支持按个人版 / 企业版隔离配置外部 MCP Server，强制启用 M03 只读沙箱与 WEB_TAINTED 外网污点标记；点击顶栏「MCP 插件舱 · 预留」管理。',
            copyText: '- [连接·MCP 插件舱] 预留 stdio / Streamable HTTP / SSE 协议挂载槽，遵循 M03 只读沙箱与外网污点隔离'
          },
          {
            id: 'host_gcp_trial',
            badge: '云端试用宿主 · 零域名 HTTPS',
            meta: 'asia-east1-b · 免费试用隔离',
            title: 'GCP 台湾节点零域名 IP HTTPS 与零信任容器防火墙就绪',
            detail: 'Caddy 2.10 IP 绿锁证书 · 内部 768d ONNX :1234 · 元数据与横向流量 100% DROP',
            copyText: '- [连接·云端试用] GCP asia-east1-b 零域名 IP HTTPS 与零信任防火墙就绪（待主理人选定上游模型密钥）'
          }
        ],
        authMarkdown: '# 玄武 AI 双端宿主与安全通道自检清单\n\n- 本机主栈（Apple M4 Max）：`v1.0.36.0-turtle` `solo` 守护监听、`oMLX :8000` & `LM Studio :1234` 常驻零触碰、`serve_local_readonly.mjs` 纯 GET 只读\n- 云端试用栈（GCP `asia-east1-b`）：零域名 IP 绿锁 HTTPS、LiteLLM 预算熔断、`169.254.169.254` 与租户横向流量 `100% DROP`\n',
        nodes: {
          member_rebind_sovereignty: {
            state: 'verified',
            headline: '多宿主部署共享同一 M03 成员与版型契约',
            metrics: [
              { k: '本机生产库', v: '6 位登记成员 · 8 组聊天作用域' },
              { k: '云端试用仓', v: 'UID 10001 非特权最小权限隔离' },
              { k: '横向阻断', v: '跨租户流量 100% 防火墙 DROP' }
            ],
            summary: '无论运行在本机 M4 Max 还是 Linux 试用容器，身份隔离与最小权限边界始终保持一致。'
          },
          owner_auth_lock: {
            state: 'verified',
            headline: '宿主机密钥文件严格 0600 隔离，仅主理人可控',
            metrics: [
              { k: '本机只读墙', v: '前端严禁写 XuanwuAI-Personal' },
              { k: '云端密钥', v: '0600 宿主机隔离 · 零入镜像' },
              { k: '回滚锚点', v: '3 级 Git Tag + 桌面 HTML 锚点完备' }
            ],
            summary: '所有生产配置与密钥严格收口在受保护目录，且具备毫秒级可切换的多级回滚锚点。'
          },
          dual_edition_wall: {
            state: 'active',
            headline: '本机工作室全功能栈与云端轻量试用栈物理解耦',
            metrics: [
              { k: '本机主力', v: 'personal_solo + 个人金库完整能力' },
              { k: '云端试用', v: '23.9 MiB 轻量沙箱，免费额度零升级' },
              { k: '账本互不交叉', v: '0 字节生产数据上云' }
            ],
            summary: '云端试用节点完全独立于本机工作室生产账本，用于外部体验验证而不触及任何本地机密数据。'
          },
          local_privacy_shield: {
            state: 'verified',
            headline: '零信任防火墙与只读预览服务双重护航',
            metrics: [
              { k: '本机预览端口', v: '127.0.0.1 纯 GET/HEAD (POST 405)' },
              { k: 'SQLite 访问', v: '强制 ?mode=ro&immutable=1' },
              { k: '云端防护', v: 'CapEff=0 · NoNewPrivs=1 · 禁访问元数据' }
            ],
            summary: '本地只读服务不碰写锁、云端容器零特权并封死元数据地址，端到端贯彻纵深防御。'
          },
          ws_heartbeat: {
            state: 'active',
            headline: '本机守护与外部通道心跳均处健康监听态',
            metrics: [
              { k: 'solo 守护', v: 'LISTENING · reason=null · 0 HELD' },
              { k: '本地推理', v: 'oMLX :8000 & LM Studio :1234 常驻' },
              { k: '云端接入', v: 'Caddy 2.10 IP 绿锁 HTTPS 就绪' }
            ],
            summary: '本机主栈与云端试验网关均保持健康静默运行，随时按需承接业务与体验流量。'
          },
          history_catchup: {
            state: 'verified',
            headline: '本机 8 组活跃作用域冷重开 324,468 行零异常',
            metrics: [
              { k: '冷重开检验', v: '8/8 PREPARED · 0 HELD' },
              { k: '账本规模', v: '324,468 行完整只读复验' },
              { k: '文件完整性', v: '3,868 份生产账本文件 0 字节变动' }
            ],
            summary: '发版前在独立干跑沙箱验证全量历史账本冷重开，确认现网持久态零损坏、零漂移。'
          },
          onboarding_once: {
            state: 'verified',
            headline: '新节点接入遵循最小打扰与单命令平滑配置',
            metrics: [
              { k: '云端配置口', v: 'xuanwu_trial_ctl set-upstream 待命' },
              { k: '前端离线态', v: '双击本地 HTML 零依赖即开即用' },
              { k: '音频静伴', v: '15 首 Sibelius 离线/本地双模无缝' }
            ],
            summary: '桌面单文件离线双击即可完整浏览 6 大模块，连接本地只读服务后则自动无缝切入实时真值数据。'
          },
          card_callback: {
            state: 'active',
            headline: '端到端通信采用确定性表驱动路由，零分支隐患',
            metrics: [
              { k: '后端架构', v: 'R03 5-Gates 全过 · AST elif == 0' },
              { k: '前端路由', v: 'SUBPAGE_REGISTRY 六模块全表驱动' },
              { k: '传输安全', v: 'HTTPS TLS + 本地回环隔离' }
            ],
            summary: '前后端统一遵循表驱动设计与关注点分离，新增模块与通道能力无需堆叠脆弱条件分支。'
          },
          outbox_receipt_sign: {
            state: 'verified',
            headline: '每次交付与出站均附 64 位 SHA-256 哈希回执',
            metrics: [
              { k: '发版回执', v: '4/4 云盘回执下载回验 SHA-256 一致' },
              { k: '前端归档', v: '单文件 + 源码包 + 实机截图闭环' },
              { k: '可追溯性', v: '每一字节皆可对账复验' }
            ],
            summary: '从后端出站消息到前端发版产物，全部执行哈希回验与多级回滚锚点锁定，交付底气十足。'
          }
        }
      }
    }
  }
};
