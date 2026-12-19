# Workspace / Work Runtime

[返回功能地图](../../docs/ENGINEERING_SOURCE_MAP.md)

<!-- Generated from docs/MODULE_REGISTRY.json; edit the registry then render. -->

## Purpose / 用途

接收已经认证的请求，维护一次Work的执行现实、revision和Journal，并把允许的READ调用交给已有执行口。

## Responsibility / 负责什么

Controller的Work转换、运行装配、当前READ目录与结果展示；已有Journal是该Work的记录，不是新的Source或正式L3任务库。

## Non-Responsibility / 不负责什么

不授予M03权限，不拥有L1原始数据，不负责模型传输或最终Outbox发送。

## Maintainer / 维护职责

具体人类维护者：**UNASSIGNED**。角色与源码逐路径对应；角色不是人名，历史Agent或Git Author不自动成为维护者。

| 修改位置 | 唯一维护角色 | 当前性质 |
|---|---|---|
| [xcsoa_runtime/workspace](.) | `CORE-WORKSPACE` | Candidate |
| [integration/business_b/workspace_fence.py](../../integration/business_b/workspace_fence.py) | `CORE-WORKSPACE` | Candidate assembly；Business1B最终Context释放边界；保留跨Owner组装位置。 |

## Source Identity / 来源与版本

上表路径是本隔离候选的实际维护入口，Legacy已另作标注。继承结构版本 `81c6138bd13292c94386f952130976b6b5dc576b`，原R1基线 `5379285358e370240bb0837470e8d3a32f17db89`。当前Commit/Tree执行 `git rev-parse HEAD HEAD^{tree}`，工作区查看 `git status --porcelain=v1 -uall`；父Commit不冒充当前版本。

Implementation Provenance：**UNKNOWN**；继承冻结R1源码及81结构候选；历史目录/代码注释/Git Author不自动证明真实执行者。按旧入口→canonical映射和Git对象追溯。

Reviewer / Qualification：81既有结构有独立范围结论；本后继候选须重新审查，业务/Live资格未随移动提升；独立AI审查角色；具体证据见根导航的验证入口，不等同真人验收。真人Human Acceptance：**NOT_RUN**。

历史import到canonical的实际关系查 [兼容与Legacy对照](../../docs/LEGACY_AND_COMPATIBILITY.md)，机器权威仍是 [xcsoa_runtime/_module_aliases.py](../_module_aliases.py)。不要在兼容symlink处复制实现。

## Dependencies / 上下游

[M03 Identity / Governance](../../m03_registration/README.md), [L1 Evidence / Raw / 五类型存储](../evidence/l1/README.md), [L2 Context Runtime](../context/README.md), [Tessera / Model Loop](../tessera/README.md), [ModelProvider / Inference](../model_provider/README.md), [Tool / Execution / Outbox](../execution/README.md)

## Entry Points / 修改与调试入口

| 入口 | 用途 |
|---|---|
| [xcsoa_runtime/workspace/controller.py](controller.py) · `Controller` | Work/revision和决策循环 |
| [xcsoa_runtime/workspace/runtime_assembly.py](runtime_assembly.py) · `make_runtime` | 显式注入Source、P4和Provider |
| [xcsoa_runtime/workspace/runtime_registry.py](runtime_registry.py) · `RuntimeToolRegistry` | 受控Host注册READ能力 |

## Tests / 测试与范围

使用已安装的Python 3.14，在隔离临时根和禁网sandbox内运行。下列是套件选择；完整环境/路径与实际退出码见 [验证记录](../../docs/VALIDATION_STATUS.md)。`<…>`必须换成显式隔离路径，不指向正式数据。

- [tests/workspace_v0](../../tests/workspace_v0)：81对照498项：既有P2B06单一FAIL，不能写全绿
  选择命令：`python3.14 -B -m unittest discover -s tests/workspace_v0 -v`。

## Status / 当前状态

Candidate；含默认关闭的实验端口。目录归位和离线通过不会自动成为业务上线、Installed或Live资格。

## Known Issues / 已知限制

- 既有P2B06 message_revision断言RED保持；实验READ菜单和fixture目录不等于正式Tool Registry。
- 新source身份不自动签发旧Frozen Profile。

继续阅读：[docs/tessera/API.md](../../docs/tessera/API.md)。
