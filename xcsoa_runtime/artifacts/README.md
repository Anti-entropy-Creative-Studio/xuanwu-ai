# Artifact / 文档制品

[返回功能地图](../../docs/ENGINEERING_SOURCE_MAP.md)

<!-- Generated from docs/MODULE_REGISTRY.json; edit the registry then render. -->

## Purpose / 用途

从当前受权Source产生可重开、可校验的文档rendition，并交由原Registry与发送Owner处理。

## Responsibility / 负责什么

CurrentArtifactReader、DocumentArtifactAdapter、受控Host/recovery、document_artifacts.schema.json与document_xlsx.mjs资源。

## Non-Responsibility / 不负责什么

不拥有CURRENT/权限/Source history，不把周报Markdown当已导出的DOCX/PDF，不自己发送。

## Maintainer / 维护职责

具体人类维护者：**UNASSIGNED**。角色与源码逐路径对应；角色不是人名，历史Agent或Git Author不自动成为维护者。

| 修改位置 | 唯一维护角色 | 当前性质 |
|---|---|---|
| [xcsoa_runtime/artifacts](.) | `CORE-ARTIFACT` | Candidate |

## Source Identity / 来源与版本

上表路径是本隔离候选的实际维护入口，Legacy已另作标注。继承结构版本 `81c6138bd13292c94386f952130976b6b5dc576b`，原R1基线 `5379285358e370240bb0837470e8d3a32f17db89`。当前Commit/Tree执行 `git rev-parse HEAD HEAD^{tree}`，工作区查看 `git status --porcelain=v1 -uall`；父Commit不冒充当前版本。

Implementation Provenance：**UNKNOWN**；继承冻结R1源码及81结构候选；历史目录/代码注释/Git Author不自动证明真实执行者。按旧入口→canonical映射和Git对象追溯。

Reviewer / Qualification：81既有结构有独立范围结论；本后继候选须重新审查，业务/Live资格未随移动提升；独立AI审查角色；具体证据见根导航的验证入口，不等同真人验收。真人Human Acceptance：**NOT_RUN**。

历史import到canonical的实际关系查 [兼容与Legacy对照](../../docs/LEGACY_AND_COMPATIBILITY.md)，机器权威仍是 [xcsoa_runtime/_module_aliases.py](../_module_aliases.py)。不要在兼容symlink处复制实现。

## Dependencies / 上下游

[M03 Identity / Governance](../../m03_registration/README.md), [L1 Evidence / Raw / 五类型存储](../evidence/l1/README.md), [Tool / Execution / Outbox](../execution/README.md)

## Entry Points / 修改与调试入口

| 入口 | 用途 |
|---|---|
| [xcsoa_runtime/artifacts/current_artifact_read.py](current_artifact_read.py) · `CurrentArtifactReader` | CURRENT文件按原owner复核 |
| [xcsoa_runtime/artifacts/document_artifacts.py](document_artifacts.py) · `DocumentArtifactAdapter` | 原注册口的格式适配 |
| [xcsoa_runtime/artifacts/studio_artifact_host.py](studio_artifact_host.py) · `ControlledArtifactHost` | 原Source/approval/Outbox组装 |

## Tests / 测试与范围

使用已安装的Python 3.14，在隔离临时根和禁网sandbox内运行。下列是套件选择；完整环境/路径与实际退出码见 [验证记录](../../docs/VALIDATION_STATUS.md)。`<…>`必须换成显式隔离路径，不指向正式数据。

- [tests/c11](../../tests/c11)：原CURRENT/source catalog和文件读取边界
  选择命令：`python3.14 -B -m unittest discover -s tests/c11 -v`。

- [tests/test_module_ownership_compatibility.py](../../tests/test_module_ownership_compatibility.py)：实际同目录Schema/mjs资源及clone-tracked检查
  选择命令：`python3.14 -B -m unittest tests.test_module_ownership_compatibility -v`。

## Status / 当前状态

Candidate / 受控Artifact接口。目录归位和离线通过不会自动成为业务上线、Installed或Live资格。

## Known Issues / 已知限制

- 格式可生成不等于发布/使用资格；受控原receipt和Source pin仍必须通过。
- ce2ed96曾修复被.gitignore漏跟踪的canonical资源；clone检查继续保留。

继续阅读：[xcsoa_runtime/artifacts/document_artifacts.schema.json](document_artifacts.schema.json), [xcsoa_runtime/artifacts/document_xlsx.mjs](document_xlsx.mjs)。
