# Perception / Creative Capability

[返回功能地图](../../docs/ENGINEERING_SOURCE_MAP.md)

<!-- Generated from docs/MODULE_REGISTRY.json; edit the registry then render. -->

## Purpose / 用途

把Host已授权媒体和创作来源转为确定性观察，或提供有来源约束的Creative READ能力。

## Responsibility / 负责什么

Perception拥有媒体/ASR/MIDI观察适配；Creative拥有受权workflow消费/捕获派生与原Registry READ接线；每条路径有自己的唯一维护Owner。

## Non-Responsibility / 不负责什么

不创建L1真源、权限、L4晋升或工具安装平台；观察值不自动等于创作评价。

## Maintainer / 维护职责

具体人类维护者：**UNASSIGNED**。角色与源码逐路径对应；角色不是人名，历史Agent或Git Author不自动成为维护者。

| 修改位置 | 唯一维护角色 | 当前性质 |
|---|---|---|
| [xcsoa_runtime/perception](../perception) | `CORE-PERCEPTION` | Candidate |
| [xcsoa_runtime/capabilities](.) | `CORE-CAPABILITY` | Candidate |
| [resource_normalizer.py](../../resource_normalizer.py) | `CORE-PERCEPTION` | Legacy bounded implementation；不可信附件bytes的有限格式解析/观察，非L1 Raw持久或Receipt。 |
| [skill_registry.py](../../skill_registry.py) | `CORE-L4` | Legacy bounded implementation；已有Skill/Method SQLite facade，有限原资格，不复制新Registry。 |

## Source Identity / 来源与版本

上表路径是本隔离候选的实际维护入口，Legacy已另作标注。继承结构版本 `81c6138bd13292c94386f952130976b6b5dc576b`，原R1基线 `5379285358e370240bb0837470e8d3a32f17db89`。当前Commit/Tree执行 `git rev-parse HEAD HEAD^{tree}`，工作区查看 `git status --porcelain=v1 -uall`；父Commit不冒充当前版本。

Implementation Provenance：**UNKNOWN**；继承冻结R1源码及81结构候选；历史目录/代码注释/Git Author不自动证明真实执行者。按旧入口→canonical映射和Git对象追溯。

Reviewer / Qualification：81既有结构有独立范围结论；本后继候选须重新审查，业务/Live资格未随移动提升；独立AI审查角色；具体证据见根导航的验证入口，不等同真人验收。真人Human Acceptance：**NOT_RUN**。

历史import到canonical的实际关系查 [兼容与Legacy对照](../../docs/LEGACY_AND_COMPATIBILITY.md)，机器权威仍是 [xcsoa_runtime/_module_aliases.py](../_module_aliases.py)。不要在兼容symlink处复制实现。

## Dependencies / 上下游

[M03 Identity / Governance](../../m03_registration/README.md), [L1 Evidence / Raw / 五类型存储](../evidence/l1/README.md), [Workspace / Work Runtime](../workspace/README.md)

## Entry Points / 修改与调试入口

| 入口 | 用途 |
|---|---|
| [xcsoa_runtime/perception/meeting_structured.py](../perception/meeting_structured.py) · `midi_observation` | 确定性媒体观察 |
| [xcsoa_runtime/perception/meeting_asr_cpu.py](../perception/meeting_asr_cpu.py) · `WhisperCppCpuPort` | 显式固定本地CPU ASR端口 |
| [xcsoa_runtime/capabilities/creative/creative_ports.py](creative/creative_ports.py) · `CreativeEvidenceConsumer` | 原受权来源消费者 |

## Tests / 测试与范围

使用已安装的Python 3.14，在隔离临时根和禁网sandbox内运行。下列是套件选择；完整环境/路径与实际退出码见 [验证记录](../../docs/VALIDATION_STATUS.md)。`<…>`必须换成显式隔离路径，不指向正式数据。

- [tests/c18_creative](../../tests/c18_creative)：原Creative来源、用途与边界
  选择命令：`python3.14 -B -m unittest discover -s tests/c18_creative -v`。

- [tests/c14_meeting](../../tests/c14_meeting)：原媒体fixture范围；不自动下载ASR模型
  选择命令：`python3.14 -B -m unittest discover -s tests/c14_meeting -v`。

## Status / 当前状态

Candidate / 默认关闭的有限媒体与Creative端口。目录归位和离线通过不会自动成为业务上线、Installed或Live资格。

## Known Issues / 已知限制

- 当前媒体接口有SYNTHETIC限定；真实ASR设备、模型和现场效果未由本轮验证。
- 历史来源身份UNKNOWN时不把目录内Agent名写成维护真人。
- meeting_scene_export.py只接受原lanes/C14/worktree/scripts布局；main/source中显式HISTORICAL_LAYOUT_HOLD，在任何Blender导入/创建输出前拒绝。形状匹配不是运行授权。

继续阅读：[docs/creative/OWNER_METHOD_CANDIDATE_BOUNDARY.md](../../docs/creative/OWNER_METHOD_CANDIDATE_BOUNDARY.md)。
