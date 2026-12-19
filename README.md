# 玄武 AI 个人版 (Xuanwu AI Personal Solo · Apache-2.0)

本地优先、零写锁、单主理人专享的个人 AI 认知与飞书私聊工作台。  
Local-first, zero-write-lock, single-owner personal AI workbench with Feishu P2P bot integration.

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
  2. 在该团队组织下的飞书开放平台重新创建自建应用，启用机器人能力并导入向导提供的 5 项最小权限 JSON 后发布版本；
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

## 快速运行 16 项契约测试 / Contract Tests

```bash
python3 -m unittest discover -s tests -p "test_*.py" -v
```

## 开源协议与双层版权声明 / Dual Licensing & Legal Notices

本项目采用**代码开源 + 艺术与音频资产专有版权**的双层授权模式：

| 资产类别 / Scope | 适用协议 / License | 约束说明 / Terms |
| --- | --- | --- |
| 软件源代码（Python / Swift / Rust / JS / HTML / CSS / 构建与测试脚本） | [Apache License 2.0](./LICENSE) | 允许按 Apache-2.0 使用、修改、商用与再分发，须保留 [LICENSE](./LICENSE) 与 [NOTICE](./NOTICE) |
| 内置音乐音轨（含 40 首音频轨道）、环境声场、美术视觉、雕塑渲染、应用图标、实录引导视频及品牌商标（“玄武 AI” / “Xuanwu AI” / “逆熵工作室” / “Anti-Entropy Studio”） | **Proprietary / All Rights Reserved**（见 [LICENSE-ASSETS](./LICENSE-ASSETS)） | **不属于开源内容，明确排除在 Apache-2.0 之外**；仅限官方原版软件运行期正常播放与显示；严禁提取、单独分发、在第三方 Fork 中重新打包分发、外部配乐商用或用于 AI/ML 训练 |
| 法定归属声明与第三方开源组件 | [NOTICE](./NOTICE) · [THIRD_PARTY_NOTICES.txt](./THIRD_PARTY_NOTICES.txt) | 任何基于 Apache-2.0 分发派生代码的下游项目须完整保留 `NOTICE` 并先行移除或替换全部专有音乐、美术、视频与品牌资产 |

- 模型权重（`*.gguf`）与离线音频轨道不提交进 Git 仓库，仅在构建官方安装包（macOS `.dmg` / Windows `.exe`）时注入应用资源目录。
