# Feishu Channel / Message Resources

[返回功能地图](../../../docs/ENGINEERING_SOURCE_MAP.md)

<!-- Generated from docs/MODULE_REGISTRY.json; edit the registry then render. -->

## Purpose / 用途

把可信Host提供的飞书入站、历史消息和资源SDK转换为原Owner可消费的事件与字节。

## Responsibility / 负责什么

认证入站适配、平台metadata/history/resource协议、受控资源下载和发送transport；automatic_inbound_host仅显式组装入口。

## Non-Responsibility / 不负责什么

不拥有M03组织/权限、Raw持久来源、Receipt签发或durable发送状态；PDF下载字节发布归L1，发送意图归Outbox。

## Maintainer / 维护职责

具体人类维护者：**UNASSIGNED**。角色与源码逐路径对应；角色不是人名，历史Agent或Git Author不自动成为维护者。

| 修改位置 | 唯一维护角色 | 当前性质 |
|---|---|---|
| [xcsoa_runtime/channels/feishu](.) | `CORE-CHANNEL-FEISHU` | Candidate |
| [integration/business_b/automatic_inbound_host.py](../../../integration/business_b/automatic_inbound_host.py) | `CORE-CHANNEL-FEISHU` | Candidate assembly；默认关闭的签名webhook→已有B消费者。 |

## Source Identity / 来源与版本

上表路径是本隔离候选的实际维护入口，Legacy已另作标注。继承结构版本 `81c6138bd13292c94386f952130976b6b5dc576b`，原R1基线 `5379285358e370240bb0837470e8d3a32f17db89`。当前Commit/Tree执行 `git rev-parse HEAD HEAD^{tree}`，工作区查看 `git status --porcelain=v1 -uall`；父Commit不冒充当前版本。

Implementation Provenance：**UNKNOWN**；继承冻结R1源码及81结构候选；历史目录/代码注释/Git Author不自动证明真实执行者。按旧入口→canonical映射和Git对象追溯。

Reviewer / Qualification：81既有结构有独立范围结论；本后继候选须重新审查，业务/Live资格未随移动提升；独立AI审查角色；具体证据见根导航的验证入口，不等同真人验收。真人Human Acceptance：**NOT_RUN**。

历史import到canonical的实际关系查 [兼容与Legacy对照](../../../docs/LEGACY_AND_COMPATIBILITY.md)，机器权威仍是 [xcsoa_runtime/_module_aliases.py](../../_module_aliases.py)。不要在兼容symlink处复制实现。

## Dependencies / 上下游

[M03 Identity / Governance](../../../m03_registration/README.md), [L1 Evidence / Raw / 五类型存储](../../evidence/l1/README.md), [Workspace / Work Runtime](../../workspace/README.md), [Tool / Execution / Outbox](../../execution/README.md)

## Entry Points / 修改与调试入口

| 入口 | 用途 |
|---|---|
| [xcsoa_runtime/channels/feishu/feishu_runtime_adapter.py](feishu_runtime_adapter.py) · `FeishuCaptureAdapter` | 签名原始请求入站 |
| [xcsoa_runtime/channels/feishu/message_resources/resource_downloader.py](message_resources/resource_downloader.py) · `FeishuResourceDownloader` | 平台资源下载，调用已有Raw/P4边界 |
| [xcsoa_runtime/channels/feishu/feishu_attachment.py](feishu_attachment.py) · `FeishuThreadSDKTransport` | Outbox借用的注入式发送transport |

## Tests / 测试与范围

使用已安装的Python 3.14，在隔离临时根和禁网sandbox内运行。下列是套件选择；完整环境/路径与实际退出码见 [验证记录](../../../docs/VALIDATION_STATUS.md)。`<…>`必须换成显式隔离路径，不指向正式数据。

- [tests/r1_automatic_ingress/run_offline.py](../../../tests/r1_automatic_ingress/run_offline.py)：原129离线SDK/Host用例，不接真实飞书
  选择命令：`python3.14 -B tests/r1_automatic_ingress/run_offline.py --run-root <隔离临时根> --sdk-site <已安装SDK目录> --suite all`。

- [tests/r1_thread_pdf/run_offline.py](../../../tests/r1_thread_pdf/run_offline.py)：原139项PDF链；传输为显式double
  选择命令：`python3.14 -B tests/r1_thread_pdf/run_offline.py --run-root <隔离临时根> --suite all`。

## Status / 当前状态

Candidate；Host显式opt-in，Live未由本任务验证。目录归位和离线通过不会自动成为业务上线、Installed或Live资格。

## Known Issues / 已知限制

- 不在import时创建凭据、SDK session或listener；现场真实PDF下载与发送另需当前授权。
- WebSocket callback与原始签名webhook不能混当同一种认证证据。

继续阅读：[docs/C07_FEISHU_CONNECTOR_E2E.md](../../../docs/C07_FEISHU_CONNECTOR_E2E.md)。
