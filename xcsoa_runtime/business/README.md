# Teaching / Studio / Coordination

[返回功能地图](../../docs/ENGINEERING_SOURCE_MAP.md)

<!-- Generated from docs/MODULE_REGISTRY.json; edit the registry then render. -->

## Purpose / 用途

在既有Source、Work、State与执行Owner上组合教学、工作室报告和协同场景。

## Responsibility / 负责什么

Teaching负责Tutor/词汇/材料视图；Studio负责报告投影与使用观察；Coordination负责Task/Calendar/会议proposal组合，L3持久事实仍在原StudioStateStore。

## Non-Responsibility / 不负责什么

不另建权限/Source/Task/Outbox；Calendar和报告是投影，不能反写成第二deadline或事实库。

## Maintainer / 维护职责

具体人类维护者：**UNASSIGNED**。角色与源码逐路径对应；角色不是人名，历史Agent或Git Author不自动成为维护者。

| 修改位置 | 唯一维护角色 | 当前性质 |
|---|---|---|
| [xcsoa_runtime/business/teaching](teaching) | `BUSINESS-TEACHING` | Candidate |
| [xcsoa_runtime/business/studio](studio) | `BUSINESS-STUDIO` | Candidate |
| [xcsoa_runtime/business/coordination](coordination) | `BUSINESS-COORDINATION` | Candidate |
| [business_a](../../business_a) | `BUSINESS-APPLICATION` | Candidate composition；已存在的BusinessA组装，独立接受状态不被本任务重判。 |
| [studio_state.py](../../studio_state.py) | `CORE-L3` | Legacy bounded implementation；现有member/project当前状态持久接口。 |
| [state_commands.py](../../state_commands.py) | `CORE-L3` | Legacy bounded implementation；纯/state解析和格式化。 |
| [state_confirmation.py](../../state_confirmation.py) | `CORE-L3` | Legacy bounded implementation；原bounded pending-confirmation状态。 |

## Source Identity / 来源与版本

上表路径是本隔离候选的实际维护入口，Legacy已另作标注。继承结构版本 `81c6138bd13292c94386f952130976b6b5dc576b`，原R1基线 `5379285358e370240bb0837470e8d3a32f17db89`。当前Commit/Tree执行 `git rev-parse HEAD HEAD^{tree}`，工作区查看 `git status --porcelain=v1 -uall`；父Commit不冒充当前版本。

Implementation Provenance：**UNKNOWN**；继承冻结R1源码及81结构候选；历史目录/代码注释/Git Author不自动证明真实执行者。按旧入口→canonical映射和Git对象追溯。

Reviewer / Qualification：81既有结构有独立范围结论；本后继候选须重新审查，业务/Live资格未随移动提升；独立AI审查角色；具体证据见根导航的验证入口，不等同真人验收。真人Human Acceptance：**NOT_RUN**。

历史import到canonical的实际关系查 [兼容与Legacy对照](../../docs/LEGACY_AND_COMPATIBILITY.md)，机器权威仍是 [xcsoa_runtime/_module_aliases.py](../_module_aliases.py)。不要在兼容symlink处复制实现。

## Dependencies / 上下游

[Workspace / Work Runtime](../workspace/README.md), [Tessera / Model Loop](../tessera/README.md), [L1 Evidence / Raw / 五类型存储](../evidence/l1/README.md), [L2 Context Runtime](../context/README.md), [Tool / Execution / Outbox](../execution/README.md)

## Entry Points / 修改与调试入口

| 入口 | 用途 |
|---|---|
| [xcsoa_runtime/business/teaching/p4_tutor.py](teaching/p4_tutor.py) · `LearningStateReader` | 教学有限状态读取 |
| [xcsoa_runtime/business/studio/studio_reporting.py](studio/studio_reporting.py) · `StudioReportProjection` | 工作室报告投影 |
| [xcsoa_runtime/business/coordination/task_coordination.py](coordination/task_coordination.py) · `TaskCoordination` | 既有L3和Outbox上的协同 |
| [studio_state.py](../../studio_state.py) · `StudioStateStore` | 保持原L3持久接口 |

## Tests / 测试与范围

使用已安装的Python 3.14，在隔离临时根和禁网sandbox内运行。下列是套件选择；完整环境/路径与实际退出码见 [验证记录](../../docs/VALIDATION_STATUS.md)。`<…>`必须换成显式隔离路径，不指向正式数据。

- [tests/c17](../../tests/c17)：报告使用观察/证据范围
  选择命令：`python3.14 -B -m unittest discover -s tests/c17 -v`。

- [tests/c16](../../tests/c16)：任务/日历一致性范围
  选择命令：`python3.14 -B -m unittest discover -s tests/c16 -v`。

- [tests/workspace_v0](../../tests/workspace_v0)：教学组合和原Workspace Known RED分列
  选择命令：`python3.14 -B -m unittest discover -s tests/workspace_v0 -v`。

## Status / 当前状态

Candidate business composition / 原Legacy State保留。目录归位和离线通过不会自动成为业务上线、Installed或Live资格。

## Known Issues / 已知限制

- 报告或synthetic业务脚本通过不等于首批真实业务验收。
- 正式周报DOCX、暂停的旧Markdown P0与其他L3/L5候选保持各自状态。
