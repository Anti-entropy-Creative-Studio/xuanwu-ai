# L2 Context Runtime

[返回功能地图](../../docs/ENGINEERING_SOURCE_MAP.md)

<!-- Generated from docs/MODULE_REGISTRY.json; edit the registry then render. -->

## Purpose / 用途

按当前请求、scope和Source版本读取所需上下文，让已有Workspace得到受权的有限视图。

## Responsibility / 负责什么

ContextRetrieval、RuntimeSources、预处理到L2的投影和已有L4 scope/retrieval facade；F0子包有单独维护说明。

## Non-Responsibility / 不负责什么

不拥有L1来源、身份授权、F0缓存真相或Work生命周期；locators只是定位信息，不是READ grant。

## Maintainer / 维护职责

具体人类维护者：**UNASSIGNED**。角色与源码逐路径对应；角色不是人名，历史Agent或Git Author不自动成为维护者。

| 修改位置 | 唯一维护角色 | 当前性质 |
|---|---|---|
| [xcsoa_runtime/context](.) | `CORE-L2` | Candidate |
| [skill_context.py](../../skill_context.py) | `CORE-L2` | Legacy bounded implementation；保留现有L4 scope/retrieval facade与原store配对。 |

## Source Identity / 来源与版本

上表路径是本隔离候选的实际维护入口，Legacy已另作标注。继承结构版本 `81c6138bd13292c94386f952130976b6b5dc576b`，原R1基线 `5379285358e370240bb0837470e8d3a32f17db89`。当前Commit/Tree执行 `git rev-parse HEAD HEAD^{tree}`，工作区查看 `git status --porcelain=v1 -uall`；父Commit不冒充当前版本。

Implementation Provenance：**UNKNOWN**；继承冻结R1源码及81结构候选；历史目录/代码注释/Git Author不自动证明真实执行者。按旧入口→canonical映射和Git对象追溯。

Reviewer / Qualification：81既有结构有独立范围结论；本后继候选须重新审查，业务/Live资格未随移动提升；独立AI审查角色；具体证据见根导航的验证入口，不等同真人验收。真人Human Acceptance：**NOT_RUN**。

历史import到canonical的实际关系查 [兼容与Legacy对照](../../docs/LEGACY_AND_COMPATIBILITY.md)，机器权威仍是 [xcsoa_runtime/_module_aliases.py](../_module_aliases.py)。不要在兼容symlink处复制实现。

## Dependencies / 上下游

[M03 Identity / Governance](../../m03_registration/README.md), [L1 Evidence / Raw / 五类型存储](../evidence/l1/README.md), [F0 Derived Context / Summary](derived/README.md)

## Entry Points / 修改与调试入口

| 入口 | 用途 |
|---|---|
| [xcsoa_runtime/context/context_retrieval.py](context_retrieval.py) · `ContextRetrieval` | 按SourceReadPort检索 |
| [xcsoa_runtime/context/runtime_sources.py](runtime_sources.py) · `RuntimeSources` | L1/P4到Runtime的SourceReadPort |
| [xcsoa_runtime/context/preprocessing.py](preprocessing.py) · `WorkspacePreprocessing` | F0到Workspace/L2的受限投影 |

## Tests / 测试与范围

使用已安装的Python 3.14，在隔离临时根和禁网sandbox内运行。下列是套件选择；完整环境/路径与实际退出码见 [验证记录](../../docs/VALIDATION_STATUS.md)。`<…>`必须换成显式隔离路径，不指向正式数据。

- [tests/test_c10_context_retrieval.py](../../tests/test_c10_context_retrieval.py)：原22项C10离线通过；旧其他C10 receipt-free反例单列
  选择命令：`python3.14 -B -m unittest tests.test_c10_context_retrieval -v`。

- [tests/r1_preprocess](../../tests/r1_preprocess)：原96项，保留3个既有skip而不扩大含义
  选择命令：`python3.14 -B -m unittest discover -s tests/r1_preprocess -v`。

## Status / 当前状态

Candidate / 受限READ；含既有Legacy facade。目录归位和离线通过不会自动成为业务上线、Installed或Live资格。

## Known Issues / 已知限制

- L2不扩大检索权限；缺来源或覆盖不足不能自动宣称完整Context。
- 旧R2独立C10 receipt-free反例未由导航修复。

继续阅读：[docs/c10/CONTEXT_RETRIEVAL_E2E.md](../../docs/c10/CONTEXT_RETRIEVAL_E2E.md)。
