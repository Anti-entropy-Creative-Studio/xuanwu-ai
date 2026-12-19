# Tool / Execution / Outbox

[返回功能地图](../../docs/ENGINEERING_SOURCE_MAP.md)

<!-- Generated from docs/MODULE_REGISTRY.json; edit the registry then render. -->

## Purpose / 用途

记录既有发送意图、attempt、lease与结果；把外部提交交给明确注入的transport。

## Responsibility / 负责什么

OutboxOwner、审批receipt、attachment DTO、scheduler投影及archive执行组装；以原CORE-EXEC连接持久化。

## Non-Responsibility / 不负责什么

不创建第二Task/queue/权限库，不把Provider ACK猜成送达，不负责Feishu SDK本身。

## Maintainer / 维护职责

具体人类维护者：**UNASSIGNED**。角色与源码逐路径对应；角色不是人名，历史Agent或Git Author不自动成为维护者。

| 修改位置 | 唯一维护角色 | 当前性质 |
|---|---|---|
| [xcsoa_runtime/execution](.) | `CORE-EXEC` | Candidate |
| [integration/business_b/thread_pdf_delivery.py](../../integration/business_b/thread_pdf_delivery.py) | `CORE-EXEC` | Candidate composition；消费L1原PDF和M03 scope，调用唯一durable attachment owner。 |
| [integration/business_b/member_pdf_request_adapter.py](../../integration/business_b/member_pdf_request_adapter.py) | `CORE-EXEC` | Candidate adapter；默认关闭的精确scope请求消费者，不签发context/receipt。 |

## Source Identity / 来源与版本

上表路径是本隔离候选的实际维护入口，Legacy已另作标注。继承结构版本 `81c6138bd13292c94386f952130976b6b5dc576b`，原R1基线 `5379285358e370240bb0837470e8d3a32f17db89`。当前Commit/Tree执行 `git rev-parse HEAD HEAD^{tree}`，工作区查看 `git status --porcelain=v1 -uall`；父Commit不冒充当前版本。

Implementation Provenance：**UNKNOWN**；继承冻结R1源码及81结构候选；历史目录/代码注释/Git Author不自动证明真实执行者。按旧入口→canonical映射和Git对象追溯。

Reviewer / Qualification：81既有结构有独立范围结论；本后继候选须重新审查，业务/Live资格未随移动提升；独立AI审查角色；具体证据见根导航的验证入口，不等同真人验收。真人Human Acceptance：**NOT_RUN**。

历史import到canonical的实际关系查 [兼容与Legacy对照](../../docs/LEGACY_AND_COMPATIBILITY.md)，机器权威仍是 [xcsoa_runtime/_module_aliases.py](../_module_aliases.py)。不要在兼容symlink处复制实现。

## Dependencies / 上下游

[M03 Identity / Governance](../../m03_registration/README.md), [L1 Evidence / Raw / 五类型存储](../evidence/l1/README.md), [Feishu Channel / Message Resources](../channels/feishu/README.md), [Artifact / 文档制品](../artifacts/README.md)

## Entry Points / 修改与调试入口

| 入口 | 用途 |
|---|---|
| [xcsoa_runtime/execution/outbox.py](outbox.py) · `OutboxOwner` | durable intent/attempt/lease |
| [xcsoa_runtime/execution/archive_approvals.py](archive_approvals.py) · `SQLiteArchiveApprovalOwner` | 原执行库的审批receipt |
| [integration/business_b/thread_pdf_delivery.py](../../integration/business_b/thread_pdf_delivery.py) · `ThreadPDFDelivery` | 原PDF→原Thread→既有Outbox |

## Tests / 测试与范围

使用已安装的Python 3.14，在隔离临时根和禁网sandbox内运行。下列是套件选择；完整环境/路径与实际退出码见 [验证记录](../../docs/VALIDATION_STATUS.md)。`<…>`必须换成显式隔离路径，不指向正式数据。

- [tests/r1_thread_pdf/run_offline.py](../../tests/r1_thread_pdf/run_offline.py)：原139离线PDF链；不真实发送
  选择命令：`python3.14 -B tests/r1_thread_pdf/run_offline.py --run-root <隔离临时根> --suite all`。

- [tests/c13](../../tests/c13)：既有Outbox与故障/重开范围
  选择命令：`python3.14 -B -m unittest discover -s tests/c13 -v`。

## Status / 当前状态

Candidate / 原durable owner接口。目录归位和离线通过不会自动成为业务上线、Installed或Live资格。

## Known Issues / 已知限制

- UNKNOWN/NEEDS_RECONCILIATION不能盲重发；SENT不等于用户ACK。
- 旧workers目录仅兼容入口；不能建立第二sender。
