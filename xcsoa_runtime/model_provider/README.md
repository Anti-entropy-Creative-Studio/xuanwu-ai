# ModelProvider / Inference

[返回功能地图](../../docs/ENGINEERING_SOURCE_MAP.md)

<!-- Generated from docs/MODULE_REGISTRY.json; edit the registry then render. -->

## Purpose / 用途

用显式配置与身份约束连接已有本地推理服务，处理健康、预算和传输结果。

## Responsibility / 负责什么

Provider配置、admission、resource guard、health和native transport。

## Non-Responsibility / 不负责什么

不选择用户权限或查询Source，不替代Workspace决策，不自动下载、加载或启用模型。

## Maintainer / 维护职责

具体人类维护者：**UNASSIGNED**。角色与源码逐路径对应；角色不是人名，历史Agent或Git Author不自动成为维护者。

| 修改位置 | 唯一维护角色 | 当前性质 |
|---|---|---|
| [xcsoa_runtime/model_provider](.) | `CORE-INFERENCE` | Candidate |

## Source Identity / 来源与版本

上表路径是本隔离候选的实际维护入口，Legacy已另作标注。继承结构版本 `81c6138bd13292c94386f952130976b6b5dc576b`，原R1基线 `5379285358e370240bb0837470e8d3a32f17db89`。当前Commit/Tree执行 `git rev-parse HEAD HEAD^{tree}`，工作区查看 `git status --porcelain=v1 -uall`；父Commit不冒充当前版本。

Implementation Provenance：**UNKNOWN**；继承冻结R1源码及81结构候选；历史目录/代码注释/Git Author不自动证明真实执行者。按旧入口→canonical映射和Git对象追溯。

Reviewer / Qualification：81既有结构有独立范围结论；本后继候选须重新审查，业务/Live资格未随移动提升；独立AI审查角色；具体证据见根导航的验证入口，不等同真人验收。真人Human Acceptance：**NOT_RUN**。

历史import到canonical的实际关系查 [兼容与Legacy对照](../../docs/LEGACY_AND_COMPATIBILITY.md)，机器权威仍是 [xcsoa_runtime/_module_aliases.py](../_module_aliases.py)。不要在兼容symlink处复制实现。

## Dependencies / 上下游

[Workspace / Work Runtime](../workspace/README.md), [Tessera / Model Loop](../tessera/README.md)

## Entry Points / 修改与调试入口

| 入口 | 用途 |
|---|---|
| [xcsoa_runtime/model_provider/model_provider_config.py](model_provider_config.py) · `ModelProviderConfig` | 显式配置和磁盘身份 |
| [xcsoa_runtime/model_provider/provider.py](provider.py) · `NativeProvider` | 受控模型调用端口 |
| [xcsoa_runtime/model_provider/provider_health.py](provider_health.py) · `ManagedNativeProvider` | 已有Provider健康与资源约束 |

## Tests / 测试与范围

使用已安装的Python 3.14，在隔离临时根和禁网sandbox内运行。下列是套件选择；完整环境/路径与实际退出码见 [验证记录](../../docs/VALIDATION_STATUS.md)。`<…>`必须换成显式隔离路径，不指向正式数据。

- [tests/r1_model_window](../../tests/r1_model_window)：离线窗口/预算验证；不把供应商实例存在当入场通过
  选择命令：`python3.14 -B -m unittest discover -s tests/r1_model_window -v`。

- [tests/workspace_v0](../../tests/workspace_v0)：Provider边界随原Workspace用例验证，Known RED分列
  选择命令：`python3.14 -B -m unittest discover -s tests/workspace_v0 -v`。

## Status / 当前状态

Candidate / Native qualification HOLD。目录归位和离线通过不会自动成为业务上线、Installed或Live资格。

## Known Issues / 已知限制

- R2 TrustedInvoker旧57分进程case存在14个旧失败；旧Profile不重签。
- existing_instance_read.py是只读实例helper，路径与配置必须显式绑定。
