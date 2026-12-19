# L1 Evidence / Raw / 五类型存储

[返回功能地图](../../../docs/ENGINEERING_SOURCE_MAP.md)

<!-- Generated from docs/MODULE_REGISTRY.json; edit the registry then render. -->

## Purpose / 用途

保存可重验的原始来源和Raw字节；以原Receipt Owner证明消息、资源revision、hash与当前可见性。

## Responsibility / 负责什么

ChatShardStore、Raw物理发布和可见性、keyed Receipt、E3消费者校验；五类型SQLite及recovery是可重建持久索引，Source/Raw/Receipt仍是唯一来源Owner。

## Non-Responsibility / 不负责什么

不授予M03权限、不把索引或F0摘要提升为原始Source、不拥有Outbox发送。

## Maintainer / 维护职责

具体人类维护者：**UNASSIGNED**。角色与源码逐路径对应；角色不是人名，历史Agent或Git Author不自动成为维护者。

| 修改位置 | 唯一维护角色 | 当前性质 |
|---|---|---|
| [xcsoa_runtime/evidence/l1](.) | `CORE-L1` | Candidate |
| [integration/business_b/core.py](../../../integration/business_b/core.py) | `CORE-L1` | Candidate composition；跨M03/L1的release proof消费者；不是新的权限或Receipt签发者。 |
| [integration/business_b/l1_service.py](../../../integration/business_b/l1_service.py) | `CORE-L1` | Candidate composition；原Owner构造/调用和PDF发布pipeline；不是五类型DDL所在地。 |
| [studio_archive.py](../../../studio_archive.py) | `CORE-L1` | Legacy bounded implementation；被现有M03复用的原archive持久接口，保留原路径和有限资格。 |

## Source Identity / 来源与版本

上表路径是本隔离候选的实际维护入口，Legacy已另作标注。继承结构版本 `81c6138bd13292c94386f952130976b6b5dc576b`，原R1基线 `5379285358e370240bb0837470e8d3a32f17db89`。当前Commit/Tree执行 `git rev-parse HEAD HEAD^{tree}`，工作区查看 `git status --porcelain=v1 -uall`；父Commit不冒充当前版本。

Implementation Provenance：**UNKNOWN**；继承冻结R1源码及81结构候选；历史目录/代码注释/Git Author不自动证明真实执行者。按旧入口→canonical映射和Git对象追溯。

Reviewer / Qualification：81既有结构有独立范围结论；本后继候选须重新审查，业务/Live资格未随移动提升；独立AI审查角色；具体证据见根导航的验证入口，不等同真人验收。真人Human Acceptance：**NOT_RUN**。

历史import到canonical的实际关系查 [兼容与Legacy对照](../../../docs/LEGACY_AND_COMPATIBILITY.md)，机器权威仍是 [xcsoa_runtime/_module_aliases.py](../../_module_aliases.py)。不要在兼容symlink处复制实现。

## Dependencies / 上下游

[M03 Identity / Governance](../../../m03_registration/README.md), [Feishu Channel / Message Resources](../../channels/feishu/README.md)

## Entry Points / 修改与调试入口

| 入口 | 用途 |
|---|---|
| [xcsoa_runtime/evidence/l1/five_type_storage.py](five_type_storage.py) · `FiveTypeStorage` | A_Text/B_Image/C_Video/D_Voice/E_File.sqlite、recovery.sqlite和layout.json |
| [xcsoa_runtime/evidence/l1/five_type_storage.py](five_type_storage.py) · `FiveTypeStorage._initialize` | 内嵌SQLite Schema与显式新布局初始化 |
| [xcsoa_runtime/evidence/l1/source_serialization.py](source_serialization.py) · `original_source_release_fence` | 仅保留原Source/Raw writer reservation直至M03提交 |
| [xcsoa_runtime/evidence/l1/l1_source_receipt.py](l1_source_receipt.py) · `L1ReceiptAuthority` | 唯一原sealed receipt接口 |
| [integration/business_b/l1_service.py](../../../integration/business_b/l1_service.py) · `L1ResourceService` | Business1B对原Owner的资源流程组装 |

## Tests / 测试与范围

使用已安装的Python 3.14，在隔离临时根和禁网sandbox内运行。下列是套件选择；完整环境/路径与实际退出码见 [验证记录](../../../docs/VALIDATION_STATUS.md)。`<…>`必须换成显式隔离路径，不指向正式数据。

- [tests/r1_storage](../../../tests/r1_storage)：原71项五型持久、恢复、冲突、资源proof
  选择命令：`python3.14 -B -m unittest discover -s tests/r1_storage -v`。

- [tests/r1_security](../../../tests/r1_security)：原138项；保留visibility单一旧FAIL
  选择命令：`python3.14 -B -m unittest discover -s tests/r1_security -v`。

- [tests/r1_thread_pdf/run_offline.py](../../../tests/r1_thread_pdf/run_offline.py)：139项PDF资源→原Thread→Outbox链
  选择命令：`python3.14 -B tests/r1_thread_pdf/run_offline.py --run-root <隔离临时根> --suite all`。

## Status / 当前状态

Candidate；原Source接口保持唯一，五型为持久派生索引。目录归位和离线通过不会自动成为业务上线、Installed或Live资格。

## Known Issues / 已知限制

- 五型数据库不是轻量adapter，也不是第二Source；DDL在_initialize内，layout1/2/3 opt-in边界不变。
- 旧visibility撤回断言RED及原单artifact_ref多资源限制保留；不得借整理修原Oracle。
- 新布局create与原Source初始化是显式测试/Host操作，本任务不执行正式数据迁移。

继续阅读：[integration/business_b/README.md](../../../integration/business_b/README.md), [integration/business_b/RESOURCE_RECEIPTS.md](../../../integration/business_b/RESOURCE_RECEIPTS.md)。
