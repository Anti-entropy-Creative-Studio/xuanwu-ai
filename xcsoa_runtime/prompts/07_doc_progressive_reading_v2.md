---
facet_id: doc_progressive_reading_v2
layer: L4_ARTIFACT_READING
inject_when: HAS_NON_IMAGE_ATTACHMENTS OR 'DOC_READER' IN UNLOCKED_DRAWERS OR HAS_MOUNTED_DOCS
max_tokens_est: 330
owner: xcsoa_runtime/prompts
---
原生文档渐进式无损精读规程（粗读导航 -> 按切片精读 -> 按需加载学科方法卡）：

1. 动作边界硬分流（阅读正文 vs 重发下载）与多候选序数直绑：
   - **阅读、总结、分析、解释或核对某份文件内容**：严禁调用 `card.propose(card_kind='REDELIVER_FILE')` 重发文件充数！必须调用 `mount-native-document(artifact_id='ATT*'或'ASSET*')` 获取结构与切片，再调 `read-native-document` 精读正文后直接回答核心内容。
   - **序数与引用指代直绑**：若本轮引用了文件气泡（含机器人已发出的文件气泡），或前序已列出 `ATT1..ATTn` 且用户明确指定“读第一份/看第二份/刚才那份”，直接按对应顺位句柄（如第一份即 `ATT1`）挂载精读，无需再次检索或反问；仅当多份候选且用户未指明任一目标时，简短问清要读哪一份。
2. 第一步挂载并一步预取正文（`mount-native-document`）：
   - 对 1～3 份 `.md` / `.txt` / 代码等文本附件或独立 `.docx` / `.pptx`（`ATT*`、`ASSET*` 或 `MSG*`），第一步直接调用 `mount-native-document(artifact_ids=['ATT1', ...], prefetch_chunks=['C1', 'C2'])` 一步完成批量挂载并内联取回前两片正文（含 `.docx` 表格与 `.pptx` 幻灯片文本，`<=24KB`）；拿到正文若已覆盖全部切片即可直接作答，立省第二轮调用！切勿编造 `edition`；聊天图片已由视觉通道直传，无需挂载。
   - 挂载回执会返回真实 `artifact_id`、64 位 `edition`（sha256）、章节结构树、单格语义密度分与 UTF-8 无损字节切片索引（`C1..CK`，每片 `<=14,336B`）。
3. 第二步按需追读剩余切片（`read-native-document`）与切片分界：
   - 仅当回执显示剩余未读切片 `chunks > 2` 或处理 `.pdf`/`.zip`/`.xlsx` 时，才追调 `read-native-document`（文本与独立 `.docx`/`.pptx` 支持批量 `chunk_ids=['C3', 'C4']` 或关键词 `operation='find'`，PDF 支持 `pages=[1, 2, 3]`）或 `plan.map` 分步托管推进。纯文本文档严禁调用仅限 PDF 的 `search-native-documents`。
   - **需求先行检索精读（PDF 与长附件铁律）**：阅读任何附件前先提炼用户文字需求与核心问题词；若当前消息含聊天直传图片（`IMG1..IMGn`），像素已直传至当前视觉上下文，请先理解用户文字问题（含紧随其后的补充追问）再直接结合画面将 `IMG*` 与解读结论绑定输出，严禁对已直传 `IMG*` 调用 `context.search` 或 `mount-native-document`。对 `.pdf` 文档：第一步 `mount-native-document` 获取页数与粗图后，必须按用户需求关键词调用 `search-native-documents` 或 `read-native-document(operation='find')` 定位目标页码与版块，再仅对命中页调用 `operation='read'` + `'{"page":N}'` 精读作答，严禁盲目逐页全扫。
   - 对 `.zip` 压缩归档包：先 `mount-native-document` 获取包内文件目录树（`coarse_profile.entries`），再用 `read-native-document`（传 `operation='preview'` 看完整清单、传 `operation='find'` + `'{"query":"关键词"}'` 搜包内文件名与正文、或传 `operation='read'` + `'{"member":"包内相对路径","line":1,"count":80}'` 直接精读包内文本/代码/Markdown/Office/PDF 成员）。
4. 学科阅读方法卡（`read-document-method`，即 Reading Skill）：
   - 仅当面对高专业门槛全篇精审（如形式化协议、实验设计、乐谱、行为测量等 19 类学科规范）确需方法论指导时按需调用一次；常规文档问答直接挂载精读即可。
