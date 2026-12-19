# Evaluation / Qualification

[返回功能地图](../../docs/ENGINEERING_SOURCE_MAP.md)

<!-- Generated from docs/MODULE_REGISTRY.json; edit the registry then render. -->

## Purpose / 用途

提供离线场景、原Oracle、qualification和实验helper，记录观察而不自行授予产品资格。

## Responsibility / 负责什么

已有CLI/demo、real_read_tools资格READ探针、shadow评估；tests目录仍保存原测试Oracle。

## Non-Responsibility / 不负责什么

不授予运行权限、Source或live身份；E3 receipt-consumer-proof是正式L1消费者接口，不能归评估夹具。

## Maintainer / 维护职责

具体人类维护者：**UNASSIGNED**。角色与源码逐路径对应；角色不是人名，历史Agent或Git Author不自动成为维护者。

| 修改位置 | 唯一维护角色 | 当前性质 |
|---|---|---|
| [xcsoa_runtime/evaluation](.) | `CORE-EVAL` | Candidate |
| [integration/business_b/harness.py](../../integration/business_b/harness.py) | `CORE-EVAL` | Evaluation；B01–B20组合测试入口，不是生产业务服务。 |
| [integration/business_b/worker.py](../../integration/business_b/worker.py) | `CORE-EVAL` | Evaluation；第二进程sealed anchor/visibility反例检查。 |
| [scripts/run_raw_landing_regression.py](../../scripts/run_raw_landing_regression.py) | `CORE-EVAL` | Evaluation；原Raw24 Oracle单一位置wrapper；只写新隔离fixture，不拥有L1权限或真相。 |
| [integration/regression_inputs](../../integration/regression_inputs) | `CORE-EVAL` | Fixture identity metadata；原回归输入身份投影，不是SourcePin或第二L1权威。 |

## Source Identity / 来源与版本

上表路径是本隔离候选的实际维护入口，Legacy已另作标注。继承结构版本 `81c6138bd13292c94386f952130976b6b5dc576b`，原R1基线 `5379285358e370240bb0837470e8d3a32f17db89`。当前Commit/Tree执行 `git rev-parse HEAD HEAD^{tree}`，工作区查看 `git status --porcelain=v1 -uall`；父Commit不冒充当前版本。

Implementation Provenance：**UNKNOWN**；继承冻结R1源码及81结构候选；历史目录/代码注释/Git Author不自动证明真实执行者。按旧入口→canonical映射和Git对象追溯。

Reviewer / Qualification：81既有结构有独立范围结论；本后继候选须重新审查，业务/Live资格未随移动提升；独立AI审查角色；具体证据见根导航的验证入口，不等同真人验收。真人Human Acceptance：**NOT_RUN**。

历史import到canonical的实际关系查 [兼容与Legacy对照](../../docs/LEGACY_AND_COMPATIBILITY.md)，机器权威仍是 [xcsoa_runtime/_module_aliases.py](../_module_aliases.py)。不要在兼容symlink处复制实现。

## Dependencies / 上下游

[Workspace / Work Runtime](../workspace/README.md), [L1 Evidence / Raw / 五类型存储](../evidence/l1/README.md), [F0 Derived Context / Summary](../context/derived/README.md)

## Entry Points / 修改与调试入口

| 入口 | 用途 |
|---|---|
| [integration/business_b/harness.py](../../integration/business_b/harness.py) · `main` | B01–B20联合harness |
| [xcsoa_runtime/evaluation/workspace/real_read_tools.py](workspace/real_read_tools.py) · `CodeReadDirectory` | 原Source/工程读取资格工具，非正式通用Source服务 |
| [scripts/run_raw_landing_regression.py](../../scripts/run_raw_landing_regression.py) · `main` | 迁位后的原Raw24输入核验/隔离副本运行，缺件HOLD |

## Tests / 测试与范围

使用已安装的Python 3.14，在隔离临时根和禁网sandbox内运行。下列是套件选择；完整环境/路径与实际退出码见 [验证记录](../../docs/VALIDATION_STATUS.md)。`<…>`必须换成显式隔离路径，不指向正式数据。

- [tests/test_module_ownership_compatibility.py](../../tests/test_module_ownership_compatibility.py)：alias/import/reload/pickle/-m/resource原边界
  选择命令：`python3.14 -B -m unittest tests.test_module_ownership_compatibility -v`。

- [tests/r1_security](../../tests/r1_security)：原RED逐case保留，不能修改Oracle凑绿
  选择命令：`python3.14 -B -m unittest discover -s tests/r1_security -v`。

## Status / 当前状态

Qualification tooling / 含Legacy与缺件HOLD。目录归位和离线通过不会自动成为业务上线、Installed或Live资格。

## Known Issues / 已知限制

- B17原默认依赖外部F0_R5路径，缺件可能仍返回PASS_SYNTHETIC；ACTIVE_TEST_DEPENDENCY/缺测风险保留。
- demo缺tests.f0_topology是显式未提供输入，不是skip式PASS。
- AI离线导航和真人Human Acceptance必须分列。
- 三项p14_g5历史手动工具只接受原lanes/<lane>/worktree/scripts结构；main/source与flat task副本在外部fixture、SDK导入及RPC/输出前显式HOLD，不把迁位当历史工具可用。

继续阅读：[docs/REGRESSION_INPUT_LOCATORS.md](../../docs/REGRESSION_INPUT_LOCATORS.md)。
