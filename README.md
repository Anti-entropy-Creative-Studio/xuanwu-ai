# 玄武 AI 个人版 (Xuanwu AI Personal Solo `v1.0.6.4-personal-solo` · Apache-2.0)

本地优先、零写锁、单主理人专享的个人 AI 认知、情境主动管家与飞书私聊工作台。  
Local-first, zero-write-lock, single-owner personal AI workbench with contextual proactive steward and Feishu P2P bot integration.

## v1.0.6.4 内测残余缺陷断根、撤回反应与个人飞书日历提醒清除闭环 / What's New in v1.0.6.4

- **纯环境变量国际版 Lark / Linux 部署补齐与纯文本模型本地文字识别（`WP-SOLO-01`）**：`load_daemon_runtime_context` 补齐 `XUANWU_FEISHU_APP_ID` 与双模参数环境变量回退，细分 `im:resource` `403` 权限引导与受控本地 CLI 文字识别回退；入站 `sk-*` 明文密钥在落盘与上云前自动遮蔽。
- **长期记忆指令必返可撤销确认卡与撤回消息 3 秒分界反应（`WP-SOLO-02` / `WP-SOLO-03`）**：当轮含 `memory_receipt` 等结构化回执时贴表情绝不吞没正式确认卡；接入 `im.message.recalled_v1`，3 秒内打错字秒撤零打扰、超 3 秒首次撤回点 `EYES` 表情并轻松回应，被撤回内容同步从上下文、附件缓存、引用查询与夜间做梦扫描集中实时吊销。
- **自适应惰性思考状态卡、空壳富文本硬阻断与送达后再记高光（`WP-SOLO-04` / `WP-SOLO-05`）**：短寒暄零预发闪卡、工具链第 1 步懒加载补挂状态卡；空壳 `post` 整理请求在宿主层直接拦截绝不误总结历史闲聊；飞书送达确认后才写入 `highlights.jsonl`；钥匙串写后读回指纹锁与 `DEGRADED_OUTBOUND_BLOCKED` 真实心跳状态防假绿灯。
- **个人提醒与飞书多日历桶孤儿日程端到端清除（`WP-SOLO-06`）**：覆盖 `OPEN / ARMED / PENDING_CONFIRM` 全活跃态提醒与飞书云端全量日历桶，移除二次错种重签，按云端 `DELETE` 真实成功条数生成诚实补丁卡回执。

## v1.0.5 「小乌龟」人设、多声部 Schema 2.0 交互卡片与回调全闭环 / What's New in v1.0.5

- **「小乌龟（Turtle）」个人版人设与 8 项双槽零漂移工具**：升级单主理人专属静态系统提示词，保持 FAST / DEEP 双槽 `messages[0] + PERSONAL_STATIC_TOOLS` 0 B 前缀漂移，尾部动态注入本地日期星期锚点。
- **纯正 Schema 2.0 富文本卡片 + 全档位秒弹思考跳步卡 + 橙色一键重试**：弃用纯文本卡片，统一采用浅天青 `wathet` 真 `markdown` 与折叠参考依据抽屉（零裸星号/井号、零中文斜杠误伤、零 `AUTO_FAST_DEFAULT` 工程码）；FAST 与 DEEP 全档位 `<200ms` 秒弹实时思考与工具跳步状态卡（带单调终态锁），异常超时自动弹出橙色「一键重试本条消息」签名按钮卡。
- **长连接 SDK 对象回调无损拆包与 `<100ms` 快回包**：兼容 `lark_oapi` 真机 `CallBackAction` 类实例与字典载荷，同步验签回传 `P2CardActionTriggerResponse`，后台线程池异步 PATCH 置灰与模型续跑。
- **私密提醒胶囊卡 + 5s 心跳主动推送 + 记忆一键撤销 + 意图澄清/08:30 早安接续卡 + 飞书贴表情**：支持双列胶囊提醒确认卡与 `ProactiveOutboxSagaFSM` 幂等主动提醒、`personal_memory_save` 落盘与一键撤销按钮、多选项/升档深查选择卡、单主理人 08:30 昨日未完话题接续卡、飞书原生贴表情（向导 6 项最小权限 JSON 纳入 `im:message.reactions:write_only`，未开权限时自动降级文字回应）、私聊引用原话接续、视觉多模态直传 HTTP 400 自动回退及 `XUANWU_FEISHU_OPEN_BASE_URL` 国际版 Lark 兼容。

## v1.0.4 Windows 启动修复与安全加固 / What's New in v1.0.4

- **修复 Windows 启动闪退 P0（`WIN-BOOT-06`）与主线程防假死**：双 Tauri 配置（`tauri.conf.json` 与 `tauri.windows.conf.json`）强制锁死 `app.windows[0].create = false` 与 `app.security = {"capabilities": ["default"], "csp": null}`，消除 `a webview with label 'main' already exists (exit 101)`；9 项 I/O 宿主命令升级为 `#[tauri::command(async)]`（保留 `xuanwu_export_file` 原生文件对话框）防止阻塞 Win32 主事件循环；`bound_capability` 补齐无尾部斜杠 `http://127.0.0.1:<port>` Origin ACL。
- **建窗优先、NSIS 覆盖安装加固与云端真机冒烟**：`setup_desktop` 将后台向量与守护线程派生后移至主窗 `.build()?` 成功之后，消除建窗失败时的孤儿后台线程；NSIS 预安装与预卸载钩子补齐 `xuanwu_ai_personal_desktop.exe` 进程回收（100% 保留 `ledger.db` 与 `MEMORY.md`），并由 GitHub Actions Windows 真机冷启动 `:48776` 冒烟门禁把关，兼容从 `v1.0.1 / v1.0.2 / v1.0.3` 直接覆盖升级。
- **飞书个人版内核 8 项实测修复**：净室无 `xcsoa_ext_public_web_kb` 时公网检索优雅降级 `OFFLINE_DEGRADED`；新增 `personal_memory_write` 工具 0o600 原子写入 `MEMORY.md` 动态习得记忆区；待办支持 `remind_at` 到期时间与 15 秒心跳状态优先主动提醒；当轮尾部注入本地壁钟时间锚点（`messages[0]` 0 字节漂移）；开启飞书附件实时拉取与视觉模型 `image_url` 多模态透传（纯文本模型诚实提示）；收紧 `code_card` 路径脱敏正则避免误伤中文斜杠词组；FAST 槽支持 1 次冷启动超时重试；支持飞书/Lark 国际版域名表切换与 Linux 环境变量密钥只读兜底。

## v1.0.3 核心升级 / What's New in v1.0.3

- **情境主动管家内核 (`xcsoa_runtime/steward/`)**：
  - **双路触发器 (`ProactiveTriggerMux`)**：支持任务/背词/学习打卡完成零等待即刻关怀（`PATH_INSTANT_TASK_COMPLETION`），以及 F0 凝结推进与早安/饭点定时窗口（`PATH_F0_CONDENSED_AND_CADENCE`）；全程只读已凝结 F0、L3 任务、L4 习惯与 L5 `MEMORY.md`（`0 B` 散 Raw 扫描）。
  - **动态侧车具体建议（零硬编码死菜单）**：结合个人口味记忆与上下文，由后台只读侧车实时生成具体可感的菜品、饮品或休息建议；未来 20 分钟内有日程或无高价值建议时静默保持安静。
  - **四路免打扰合流篮子 (`ProactiveCoalescingBasket`)**：统一编排周报、早安问好、饭点/任务管家与顽皮小孩冒泡（单日总上限 `<= 3` 次、非即时最小间隔 `>= 150` 分钟、`22:30-08:30` 免打扰黑窗、连续 `>= 2` 次未回复退避静默、午间提前关怀自动核销当日午餐槽位、私密自提醒 `ROUTE_P_MEMBER_PRIVATE` 五不物理隔离）。
- **守护进程减耦与 SSD 护盘心跳**：拆离多态附件解析（`personal_solo_attachments.py`：原生 PDF/DOCX/XLSX/PNG 清洗与路径穿越拦截）与安全账本（`personal_solo_security.py`：每实例 `0o600` 随机双密钥 Fail-Closed 卡片签名与防重放）；主动心跳改为 60s 内存检查 + 300s/状态变更原子落盘，日磁盘写入降幅 98.3%。
- **四路混合记忆召回 (`UnifiedHybridOrchestrator`) & 零漂移工具循环**：`512` 条目向量 LRU 缓存 + 四路 RRF 召回 + 滑窗溢出无损锚点；`0ms` AUTO FAST/DEEP 路由 + 有界 AST 算术求值 + `PERSONAL_SYSTEM_PREFIX` `0 B` KV-Cache 锁定。
- **Windows Tauri 2.13 完整 ACL 支持 & 3 秒热更**：十项桌面宿主命令 ACL 完整签发，旧版 `v1.0.1/v1.0.2` Windows 壳可通过 `min_shell_version: "1.0.3"` 一次性升级安装包，macOS 与 `v1.0.3+` 壳直享 3 秒热覆盖更新与一键回滚。

## 核心特性 / Highlights

- **物理隔离的个人版内核**：完全移除多成员组织治理、多部门白名单与企业数据湖，单主理人直连 `PersonVault/owner/`（`MEMORY.md`、五维长期记忆 `long_term_memory/`、高光记忆池与个人 L4 技能仓），无需组织数据库。
- **跨平台底座 (`xcsoa_runtime/platform/`)**：
  - `platform_paths.py`：macOS (`~/Library/Application Support/XuanwuAI-Personal`)、Windows (`%LOCALAPPDATA%\XuanwuAI-Personal`)、Linux (`~/.local/share/xuanwu-ai-personal`)，支持 `XUANWU_DATA_DIR` 覆盖。
  - `file_lock_compat.py`：POSIX `fcntl.flock` 与 Windows `msvcrt.locking` 统一封装。
  - `single_instance_lock.py`：同机防双开锁与飞书 `App ID` 并发冲突守护。
- **内置 768 维本地向量服务 (`127.0.0.1:11234`)**：通过 `embedding_endpoint.py` 与 `bundled_runtime_supervisor.py` 独立监管本地 `/v1/embeddings`（默认 `embeddinggemma-300m-qat`），退出时按进程组干净回收，绝不干扰外部 `:8000` / `:1234` 端口。
- **首次启动三步开箱引导（Onboarding Wizard）**：
  1. Step 1：主推理模型双模配置（内置 **通义千问 DashScope API · 与本地同构双模**，单把钥匙串 `model_api_key` 自动配齐 `FAST = qwen4-35b-a3b` 白昼/微摘要与 `DEEP = qwen3.8-flash` 重度推理/02:00 浮生梦，同步支持本地 oMLX、Ollama 及通用 OpenAI 兼容端点）+ 768 维向量健康绿灯。
  2. Step 2：内置 Retina 2K（2560x1600）实录脱敏飞书接入引导视频（支持一键全屏/放大超清查看）+「一键复制飞书最小权限 JSON」+ 宿主原生免代理/系统根证书直连 `/callback/ws/endpoint` 真实 WebSocket 预握手。
  3. Step 3：四项全链路连通性一键自检，通过后平滑交接至内置便携 Python 守护进程 `xcsoa_runtime/personal_solo_daemon.py`（`NO_PROXY` 直连 + `truststore.inject_into_ssl()`）常驻响应飞书单聊。
- **顶栏一键检查更新、GitHub 热覆盖与自动回滚 (`release_updater.py`)**：出厂 `.app` / 安装目录始终只读不动，热更补丁严格校验 SHA-256 后解压至用户目录 `releases/<tag>/`（0 字节触碰 `PersonVault`、账本与系统钥匙串），支持 `Stable` 稳定通道与 `Canary` 内测预发布通道、15 秒健康探针失败自动回滚及一键回滚上一版本。
- **同机并存设计**：独立 Bundle ID (`ai.xuanwu.personal.desktop`)、独立资源端口 (`127.0.0.1:48776`)、独立向量端口 (`127.0.0.1:11234`) 与独立数据目录，与企业版零冲突并存。

> **重要提示 / Single-Device Feishu Notice**：同一个飞书 `App ID` 同一时刻仅允许一台设备保持长连接；若在两台电脑同时开启，飞书官方 WebSocket 网关会对入站消息做随机负载均衡分流导致丢消息。

## 飞书接入排障：长连接入站与出站令牌（错误码 21001） / Feishu Troubleshooting

玄武 AI 个人版严格区分四个独立运行态：**长连接入站在线（WebSocket `CONNECTED`）**、**出站令牌签发（`tenant_access_token`）**、**本地模型生成落盘（`output.sqlite`）**与**飞书平台送达确认（`Workspace/delivery_receipts.jsonl`）**。

- **症状**：飞书自检或日志显示长连接已收消息、本地模型已生成回复，但飞书对话框收不到机器人回复，或启动预检/顶栏告警提示 **错误码 `21001`（`Access denied due to platform policy`）**。
- **根因**：飞书开放平台对豆包关联账号或部分个人模式飞书号实施应用级出站管控——允许建立 WebSocket 接收入站消息，但在换取 `tenant_access_token` 时以 `21001` 拒绝机器人出站发送。
- **30 秒自助解决**：
  1. 在飞书客户端或飞书管理后台**免费新建或切换为一个「团队 / 企业组织」身份**；
  2. 在该团队组织下的飞书开放平台重新创建自建应用，启用机器人能力并导入向导提供的 6 项最小权限 JSON 后发布版本；
  3. 在向导 Step 2 填入新的 `App ID` 与 `App Secret`，重新完成握手与四项自检即可正常收发。

> **English Note (Feishu Error `21001`)**: Inbound WebSocket connectivity (`CONNECTED`) and outbound `tenant_access_token` issuance / platform delivery confirmation (`Workspace/delivery_receipts.jsonl`) are distinct states. Doubao-linked or restricted personal Feishu accounts may allow WebSocket ingress while blocking outbound bot token issuance with `21001`. Creating or switching to a free Feishu Team / Enterprise Organization tenant and recreating the custom app resolves `21001` within 30 seconds. Undelivered replies are isolated from model history and hybrid recall so subsequent turns never hallucinate previously sent answers.

## 技术白皮书与架构图 / Technical Whitepaper & Architecture Diagrams

- [玄武 AI 技术白皮书（公开脱敏版 v1.1 final · PDF）](./docs/whitepaper/玄武_AI_技术白皮书_公开脱敏版_v1.1_final.pdf)
- 矢量架构图（SVG）：
  - [图 1：浮海桥跨端协议与只读桥接](./docs/whitepaper/fig01_floating_sea_bridge.svg)
  - [图 2：昼夜双态认知代谢（FAST / DEEP 与凌晨 02:00 浮生梦）](./docs/whitepaper/fig02_day_night_cognitive_metabolism.svg)
  - [图 3：隔离舱防线与 MCP 生态](./docs/whitepaper/fig03_bulkhead_and_mcp_ecosystem.svg)
  - [图 4：复调无头双界面架构](./docs/whitepaper/fig04_polyphonic_headless_dual_surface.svg)
  - [图 5：个人开源核与企业扩展边界](./docs/whitepaper/fig05_open_core_architecture_boundary.svg)

## 快速运行契约证明测试 / Run Cleanroom Contract Tests

```bash
PYTHONPATH=. python3 -B -m unittest discover -s tests -p "test_*.py" -v
```

## CLI / Linux 最小运行依赖与环境变量 / CLI & Linux Dependencies

桌面安装包已内置便携 Python 3.11 运行时；在无桌面 Linux 或源码 CLI 模式下直接运行飞书守护进程时，安装以下依赖即可：

```bash
pip install -r requirements.txt
# 等价于：pip install lark-oapi truststore
```

- **飞书国际版（Lark）切换**：在 `onboarding_config.json` 中设置 `"feishu_domain": "lark"` 或 `"feishu_open_base_url": "https://open.larksuite.com"`，或启动时注入环境变量 `XUANWU_FEISHU_OPEN_BASE_URL=https://open.larksuite.com` / `XUANWU_FEISHU_DOMAIN=lark`。
- **Linux 无桌面钥匙串只读兜底**：当系统钥匙串/凭据库不可用时，可通过环境变量 `XUANWU_MODEL_API_KEY` 与 `XUANWU_FEISHU_APP_SECRET` 仅在内存注入密钥（绝不回写明文 JSON）。
- **时区偏移覆盖**：可通过 `XUANWU_TZ_OFFSET_HOURS`（如 `8`）或配置项 `tz_offset_hours` 显式指定本地壁钟时区（Linux 裸 UTC 主机未显式配置时默认使用 `UTC+08:00`）。

## 开源协议与双层版权声明 / Dual Licensing & Legal Notices

本项目采用**代码开源 + 艺术与音频资产专有版权**的双层授权模式：

| 资产类别 / Scope | 适用协议 / License | 约束说明 / Terms |
| --- | --- | --- |
| 软件源代码（Python / Swift / Rust / JS / HTML / CSS / 构建与测试脚本） | [Apache License 2.0](./LICENSE) | 允许按 Apache-2.0 使用、修改、商用与再分发，须保留 [LICENSE](./LICENSE) 与 [NOTICE](./NOTICE) |
| 内置音乐音轨（含 40 首音频轨道）、环境声场、美术视觉、雕塑渲染、应用图标、实录引导视频及品牌商标（“玄武 AI” / “Xuanwu AI” / “逆熵工作室” / “Anti-Entropy Studio”） | **Proprietary / All Rights Reserved**（见 [LICENSE-ASSETS](./LICENSE-ASSETS)） | **不属于开源内容，明确排除在 Apache-2.0 之外**；仅限官方原版软件运行期正常播放与显示；严禁提取、单独分发、在第三方 Fork 中重新打包分发、外部配乐商用或用于 AI/ML 训练 |
| 法定归属声明与第三方开源组件 | [NOTICE](./NOTICE) · [THIRD_PARTY_NOTICES.txt](./THIRD_PARTY_NOTICES.txt) | 任何基于 Apache-2.0 分发派生代码的下游项目须完整保留 `NOTICE` 并先行移除或替换全部专有音乐、美术、视频与品牌资产 |

- 模型权重（`*.gguf`）与离线音频轨道不提交进 Git 仓库，仅在构建官方安装包（macOS `.dmg` / Windows `.exe`）时注入应用资源目录。

## Acknowledgements

- Thanks to @az342 for live end-to-end Feishu interaction testing, uncovering kernel multi-turn continuity bottlenecks, and refining reminder and interactive card UX.
- Thanks to @uwenyu for diagnosing onboarding four-stage self-check false-red states, hot-updater ACL rejection feedback, and tutorial video playback and download receipt UX.
- Thanks to @lyrapetal for cross-version Windows 10/11 beta testing across v1.0.0 to v1.0.5, identifying single-instance boot guards, attachment summary grounding (`WIN-FS-08`), and multi-source resilient web search (`WIN-WEB-09`).
