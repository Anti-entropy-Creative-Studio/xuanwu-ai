# Tessera / Model Loop

[返回功能地图](../../docs/ENGINEERING_SOURCE_MAP.md)

<!-- Generated from docs/MODULE_REGISTRY.json; edit the registry then render. -->

## Purpose / 用途

在一次请求内缩小Source用途、选择上下文，并证明送给Provider的字节与受权来源一致。

## Responsibility / 负责什么

SourcePurposeGate、ContextCompiler和wire绑定；消费原Source/P4重新验证接口。

## Non-Responsibility / 不负责什么

不持有Work生命周期、Source持久库、权限库、Outbox或Provider传输。

## Maintainer / 维护职责

具体人类维护者：**UNASSIGNED**。角色与源码逐路径对应；角色不是人名，历史Agent或Git Author不自动成为维护者。

| 修改位置 | 唯一维护角色 | 当前性质 |
|---|---|---|
| [xcsoa_runtime/tessera](.) | `CORE-TESSERA` | Candidate |

## Source Identity / 来源与版本

上表路径是本隔离候选的实际维护入口，Legacy已另作标注。继承结构版本 `81c6138bd13292c94386f952130976b6b5dc576b`，原R1基线 `5379285358e370240bb0837470e8d3a32f17db89`。当前Commit/Tree执行 `git rev-parse HEAD HEAD^{tree}`，工作区查看 `git status --porcelain=v1 -uall`；父Commit不冒充当前版本。

Implementation Provenance：**UNKNOWN**；继承冻结R1源码及81结构候选；历史目录/代码注释/Git Author不自动证明真实执行者。按旧入口→canonical映射和Git对象追溯。

Reviewer / Qualification：81既有结构有独立范围结论；本后继候选须重新审查，业务/Live资格未随移动提升；独立AI审查角色；具体证据见根导航的验证入口，不等同真人验收。真人Human Acceptance：**NOT_RUN**。

历史import到canonical的实际关系查 [兼容与Legacy对照](../../docs/LEGACY_AND_COMPATIBILITY.md)，机器权威仍是 [xcsoa_runtime/_module_aliases.py](../_module_aliases.py)。不要在兼容symlink处复制实现。

## Dependencies / 上下游

[M03 Identity / Governance](../../m03_registration/README.md), [L1 Evidence / Raw / 五类型存储](../evidence/l1/README.md), [L2 Context Runtime](../context/README.md), [ModelProvider / Inference](../model_provider/README.md)

## Entry Points / 修改与调试入口

| 入口 | 用途 |
|---|---|
| [xcsoa_runtime/tessera/tessera_source.py](tessera_source.py) · `SourcePurposeGate` | 用途缩小 |
| [xcsoa_runtime/tessera/tessera_context.py](tessera_context.py) · `ContextCompiler` | 请求期上下文选择 |
| [xcsoa_runtime/tessera/tessera_wire.py](tessera_wire.py) · `WireBinding` | Provider边界字节与lineage绑定 |

## Tests / 测试与范围

使用已安装的Python 3.14，在隔离临时根和禁网sandbox内运行。下列是套件选择；完整环境/路径与实际退出码见 [验证记录](../../docs/VALIDATION_STATUS.md)。`<…>`必须换成显式隔离路径，不指向正式数据。

- [tests/tessera](../../tests/tessera)：81对照85项离线通过；不代表Native/live运行
  选择命令：`python3.14 -B -m unittest discover -s tests/tessera -v`。

## Status / 当前状态

Candidate；请求期受控组件。目录归位和离线通过不会自动成为业务上线、Installed或Live资格。

## Known Issues / 已知限制

- Native admission、真实模型调用和安装资格须由各自Owner另核；本任务不启动模型。

继续阅读：[docs/tessera/CANONICAL_SERVICE_RUNBOOK.md](../../docs/tessera/CANONICAL_SERVICE_RUNBOOK.md)。
