# F0 Derived Context / Summary

[返回功能地图](../../../docs/ENGINEERING_SOURCE_MAP.md)

<!-- Generated from docs/MODULE_REGISTRY.json; edit the registry then render. -->

## Purpose / 用途

把已有L1的关联、观察与来源版本组织为可重建bundle、摘要和缓存，供L2按需使用。

## Responsibility / 负责什么

DerivedEvidenceService、关联、summary、Markdown/cache投影、source receipt消费者与当前失效检查；只保存派生结果。

## Non-Responsibility / 不负责什么

不拥有Raw/Receipt/权限，不把摘要当原事实，不替代L2请求期选择或Workspace状态。

## Maintainer / 维护职责

具体人类维护者：**UNASSIGNED**。角色与源码逐路径对应；角色不是人名，历史Agent或Git Author不自动成为维护者。

| 修改位置 | 唯一维护角色 | 当前性质 |
|---|---|---|
| [xcsoa_runtime/context/derived](.) | `CORE-L2-DERIVED` | Candidate |

## Source Identity / 来源与版本

上表路径是本隔离候选的实际维护入口，Legacy已另作标注。继承结构版本 `81c6138bd13292c94386f952130976b6b5dc576b`，原R1基线 `5379285358e370240bb0837470e8d3a32f17db89`。当前Commit/Tree执行 `git rev-parse HEAD HEAD^{tree}`，工作区查看 `git status --porcelain=v1 -uall`；父Commit不冒充当前版本。

Implementation Provenance：**UNKNOWN**；继承冻结R1源码及81结构候选；历史目录/代码注释/Git Author不自动证明真实执行者。按旧入口→canonical映射和Git对象追溯。

Reviewer / Qualification：81既有结构有独立范围结论；本后继候选须重新审查，业务/Live资格未随移动提升；独立AI审查角色；具体证据见根导航的验证入口，不等同真人验收。真人Human Acceptance：**NOT_RUN**。

历史import到canonical的实际关系查 [兼容与Legacy对照](../../../docs/LEGACY_AND_COMPATIBILITY.md)，机器权威仍是 [xcsoa_runtime/_module_aliases.py](../../_module_aliases.py)。不要在兼容symlink处复制实现。

## Dependencies / 上下游

[M03 Identity / Governance](../../../m03_registration/README.md), [L1 Evidence / Raw / 五类型存储](../../evidence/l1/README.md), [L2 Context Runtime](../README.md)

## Entry Points / 修改与调试入口

| 入口 | 用途 |
|---|---|
| [xcsoa_runtime/context/derived/service.py](service.py) · `DerivedEvidenceService` | 创建和重验派生bundle |
| [xcsoa_runtime/context/derived/observed_source_reader.py](observed_source_reader.py) · `RegistryObservedEvidenceReader` | 消费原L1五型观察 |
| [xcsoa_runtime/context/derived/source_receipt.py](source_receipt.py) · `SourceReceiptResolver` | 消费当前原Source证明 |

## Tests / 测试与范围

使用已安装的Python 3.14，在隔离临时根和禁网sandbox内运行。下列是套件选择；完整环境/路径与实际退出码见 [验证记录](../../../docs/VALIDATION_STATUS.md)。`<…>`必须换成显式隔离路径，不指向正式数据。

- [tests/r1_preprocess](../../../tests/r1_preprocess)：原96项含3既有skip
  选择命令：`python3.14 -B -m unittest discover -s tests/r1_preprocess -v`。

- [tests/f0_r11_g4_security_repair](../../../tests/f0_r11_g4_security_repair)：扩展58项有原3FAIL；原例不修改
  选择命令：`python3.14 -B -m unittest tests.f0_r10_g3_security_repair.test_f10_g3_reader_and_m03 tests.f0_r10_g3_security_repair.test_f10_g3_real_positive tests.f0_r11_g4_security_repair.test_f11_g4_l1_trust -v`。

## Status / 当前状态

Candidate / Derived only；既有安全RED保留。目录归位和离线通过不会自动成为业务上线、Installed或Live资格。

## Known Issues / 已知限制

- f0_evidence_r2是历史兼容名；修改实现进入本目录。
- demo需要原本缺失的tests.f0_topology，保留显式缺件错误。
- Shared source release fence的物理实现已归L1；原import字面名为source-pin字节兼容保留。
