/**
 * Xuanwu AI Portal v3.5 — WP-V35-3 Visual `XUANWU_MCP_SPEC_V1` Admission Doctor + AI Repair Ticket Generator
 *
 * Mirrors the backend v1.0.44.x admission contract (`xcsoa_runtime/mcp/conformance_contract.py` +
 * `scripts/xuanwu_mcp_doctor.py`) as a pure table of rules evaluated in the browser:
 *   C_L1..L5  ∩  C_Workspace  ∩  C_Tessera  +  M03 read-only sandbox  +  WEB_TAINTED egress isolation
 *   + subprocess bulkhead timeout budget + forbidden env-var fragments + optional SKILL.md hygiene.
 *
 * Zero `else if` chains: every rule is a row `{ id, contract, title, check(ctx) -> verdict }`.
 * Verdict levels: PASS (green) / WARN (amber) / FAIL (red).
 * The "AI repair ticket" is a self-contained Markdown prompt for Claude / Gemini / Cursor.
 * Zero emoji, zero secrets, zero network calls.
 */

export const MCP_SPEC_ID = 'XUANWU_MCP_SPEC_V1';
export const MCP_MANIFEST_SCHEMA = 'XUANWU_MCP_MANIFEST_V1';

const LIMITS = Object.freeze({
  maxL0Tokens: 30,
  maxL1Tokens: 600,
  maxInlineBytes: 6144,
  maxConnectMs: 3000,
  maxIdleHeartbeatMs: 8000,
  maxWallMs: 20000,
  maxSkillMdBytes: 32768
});

const REQUIRED_FIELDS = Object.freeze(['schema', 'plugin_id', 'version', 'entrypoint', 'l0_summary', 'memory_plane_access', 'egress_domains', 'tools']);
const ALLOWED_EFFECT_KINDS = Object.freeze(['READ', 'PROPOSE_CARD']);
const ALLOWED_MEMORY_PLANES = Object.freeze(['NONE', 'L2_EPHEMERAL_READ']);
const PLUGIN_ID_RE = /^[a-z0-9][a-z0-9._-]{1,47}$/;
const DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const FORBIDDEN_DOMAINS = Object.freeze(['localhost', '127.0.0.1', '0.0.0.0', '::1']);
const FORBIDDEN_ENV_FRAGMENTS = Object.freeze(['SECRET', 'SEAL_KEY', 'HMAC', 'TOKEN', 'PASSWORD', 'PRIVATE_KEY', 'API_KEY']);
const TOKEN_UNIT_RE = /[\u4e00-\u9fff]|[A-Za-z0-9_]+|[^\s]/g;
const TAINT_WRITE_NEEDLES = Object.freeze(['skill.create', 'memory.write', 'MEMORY.md', 'sandbox.exec', 'PersonVault']);

export function estimateTokens(text) {
  return (String(text || '').match(TOKEN_UNIT_RE) || []).length;
}

function verdict(level, detail, extra = {}) {
  return { level, detail, ...extra };
}

const PASS = (d, x) => verdict('PASS', d, x);
const WARN = (d, x) => verdict('WARN', d, x);
const FAIL = (d, x) => verdict('FAIL', d, x);
const LEVEL_RANK = Object.freeze({ PASS: 0, WARN: 1, FAIL: 2 });
const OVERALL_BY_RANK = Object.freeze(['PASS', 'AMBER', 'REJECTED']);

function toolsOf(m) {
  return Array.isArray(m && m.tools) ? m.tools : [];
}

function formatL0Line(m) {
  return `MCP:${m.plugin_id || ''} - ${String(m.l0_summary || '').trim()}`;
}

function formatL1Card(m) {
  const header = `MCP:${m.plugin_id || ''} v${m.version || '0.0.0'} egress=${JSON.stringify(m.egress_domains || [])}`;
  const lines = toolsOf(m).map((t) => {
    const props = (t && t.input_schema && t.input_schema.properties) || {};
    const req = new Set((t && t.input_schema && t.input_schema.required) || []);
    const args = Object.entries(props).map(([k, v]) => `${k}${req.has(k) ? '*' : ''}:${(v && v.type) || 'any'}`).join(', ');
    return `- ${t && t.name}(${args}) [${t && t.effect_kind}] ${t && t.description}`;
  });
  return [header, ...lines].join('\n');
}

function parseSkillFrontmatter(md) {
  const m = String(md || '').match(/^---\s*\n([\s\S]*?)\n---/);
  const meta = {};
  String(m ? m[1] : '').split('\n').forEach((line) => {
    const idx = line.indexOf(':');
    if (idx > 0) meta[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
  });
  return { hasFrontmatter: Boolean(m), meta };
}

function declaresM03Sandbox(ctx) {
  const m = ctx.manifest || {};
  const fm = ctx.skill.meta;
  return Boolean(
    m.m03_readonly_sandbox === true
    || String(m.sandbox || '').toUpperCase() === 'M03_READONLY'
    || String(fm.m03_readonly_sandbox || '').toLowerCase() === 'true'
    || String(fm.sandbox || '').toUpperCase() === 'M03_READONLY'
  );
}

function declaresWebTainted(ctx) {
  const m = ctx.manifest || {};
  return Boolean(m.web_tainted === true || String(m.taint_label || '').toUpperCase() === 'WEB_TAINTED');
}

// =========================================================================
// XUANWU_MCP_SPEC_V1 rule table (evaluated in order; each row is independent)
// =========================================================================
export const MCP_SPEC_RULES = Object.freeze([
  {
    id: 'L1_MANIFEST_SCHEMA',
    contract: 'C_L1',
    title: 'xuanwu_mcp.json 清单结构与必填字段',
    faultCode: 'MCP_SCHEMA_CONFORMANCE_REJECTED',
    fixHint: `清单顶层必须包含 ${REQUIRED_FIELDS.join(' / ')}，且 schema 固定为 ${MCP_MANIFEST_SCHEMA}。`,
    check: (ctx) => {
      if (!ctx.manifest) return FAIL(`清单无法解析为 JSON 对象：${ctx.parseError || '空输入'}`);
      const missing = REQUIRED_FIELDS.filter((k) => !(k in ctx.manifest));
      const schemaOk = ctx.manifest.schema === MCP_MANIFEST_SCHEMA;
      const issues = [...(missing.length ? [`缺失字段 ${missing.join(',')}`] : []), ...(schemaOk ? [] : [`schema=${ctx.manifest.schema || '(空)'}`])];
      return issues.length ? FAIL(issues.join('；')) : PASS('8 项必填字段齐全，schema 版本匹配');
    }
  },
  {
    id: 'L2_PLUGIN_IDENTITY',
    contract: 'C_L2',
    title: 'plugin_id 命名与入口点 (entrypoint)',
    faultCode: 'MCP_SCHEMA_CONFORMANCE_REJECTED',
    fixHint: 'plugin_id 仅允许小写字母/数字/._-（2-48 字符）；entrypoint 必须为非空字符串或字符串数组，例如 ["python3", "server.py"]。',
    check: (ctx) => {
      const m = ctx.manifest || {};
      const idOk = PLUGIN_ID_RE.test(String(m.plugin_id || ''));
      const ep = m.entrypoint;
      const epOk = (typeof ep === 'string' && ep.trim().length > 0) || (Array.isArray(ep) && ep.length > 0 && ep.every((x) => typeof x === 'string' && x.trim()));
      const issues = [...(idOk ? [] : [`plugin_id 非法：${m.plugin_id || '(空)'}`]), ...(epOk ? [] : ['entrypoint 缺失或格式错误'])];
      return issues.length ? FAIL(issues.join('；')) : PASS(`plugin_id=${m.plugin_id} · entrypoint 合规`);
    }
  },
  {
    id: 'L3_L0_CATALOG_BUDGET',
    contract: 'C_L3',
    title: 'L0 目录行 Token 预算 (<= 30)',
    faultCode: 'MCP_SCHEMA_CONFORMANCE_REJECTED',
    fixHint: 'l0_summary 收敛为一句不超过 30 token 的能力摘要，细节放入工具描述。',
    check: (ctx) => {
      const t = estimateTokens(formatL0Line(ctx.manifest || {}));
      const ratio = t / LIMITS.maxL0Tokens;
      const pick = [[ratio > 1, FAIL], [ratio > 0.85, WARN], [true, PASS]].find(([c]) => c)[1];
      return pick(`L0 目录行 ${t} / ${LIMITS.maxL0Tokens} token`, { metric: t });
    }
  },
  {
    id: 'L4_TOOL_CARD_BUDGET',
    contract: 'C_L4',
    title: 'L1 工具卡 Token 预算 (<= 600) 与工具声明完整性',
    faultCode: 'MCP_SCHEMA_CONFORMANCE_REJECTED',
    fixHint: '每个工具需 name + description + input_schema；L1 工具卡合计不超过 600 token，可精简描述或拆分插件。',
    check: (ctx) => {
      const tools = toolsOf(ctx.manifest);
      if (!tools.length) return FAIL('tools 为空：至少声明 1 个工具');
      const incomplete = tools.filter((t) => !t || !t.name || !t.description).map((t) => (t && t.name) || '(未命名)');
      const t = estimateTokens(formatL1Card(ctx.manifest));
      const issues = [...(incomplete.length ? [`工具声明不完整：${incomplete.join(',')}`] : []), ...(t > LIMITS.maxL1Tokens ? [`L1 工具卡 ${t} > ${LIMITS.maxL1Tokens}`] : [])];
      return issues.length ? FAIL(issues.join('；'), { metric: t }) : PASS(`${tools.length} 个工具 · L1 工具卡 ${t} / ${LIMITS.maxL1Tokens} token`, { metric: t });
    }
  },
  {
    id: 'L5_EFFECT_KIND_WHITELIST',
    contract: 'C_L5',
    title: 'effect_kind 副作用白名单 (READ / PROPOSE_CARD)',
    faultCode: 'MCP_SCHEMA_CONFORMANCE_REJECTED',
    fixHint: '外部插件仅允许 READ（只读查询）或 PROPOSE_CARD（提议卡片，需人工确认）；写入/执行类能力必须移除。',
    check: (ctx) => {
      const bad = toolsOf(ctx.manifest).filter((t) => !ALLOWED_EFFECT_KINDS.includes(String((t && t.effect_kind) || 'READ').toUpperCase()));
      return bad.length
        ? FAIL(`越权 effect_kind：${bad.map((t) => `${t.name}=${t.effect_kind}`).join(', ')}`)
        : PASS('全部工具副作用级别落在 READ / PROPOSE_CARD 白名单');
    }
  },
  {
    id: 'WS_MEMORY_PLANE_ACCESS',
    contract: 'C_Workspace',
    title: 'memory_plane_access 记忆平面访问级别',
    faultCode: 'MCP_SCHEMA_CONFORMANCE_REJECTED',
    fixHint: 'memory_plane_access 只能是 NONE 或 L2_EPHEMERAL_READ；禁止直读 L3/L4 长期记忆与 PersonVault。',
    check: (ctx) => {
      const plane = String((ctx.manifest || {}).memory_plane_access || '').toUpperCase();
      return ALLOWED_MEMORY_PLANES.includes(plane) ? PASS(`记忆平面：${plane}`) : FAIL(`非法记忆平面：${plane || '(空)'}`);
    }
  },
  {
    id: 'WS_M03_READONLY_SANDBOX',
    contract: 'C_Workspace',
    title: 'M03 只读沙箱声明',
    faultCode: 'MCP_SCHEMA_CONFORMANCE_REJECTED',
    fixHint: '在清单中声明 "m03_readonly_sandbox": true（或 SKILL.md frontmatter 写 m03_readonly_sandbox: true），宿主将以 M03 成员域只读沙箱挂载。',
    check: (ctx) => (declaresM03Sandbox(ctx) ? PASS('已声明 M03 只读沙箱') : FAIL('未声明 M03 只读沙箱边界'))
  },
  {
    id: 'TS_TESSERA_INLINE_BUDGET',
    contract: 'C_Tessera',
    title: 'Tessera 单次内联返回预算 (<= 6144 B)',
    faultCode: 'MCP_TESSERA_CHUNK_BUDGET_EXCEEDED',
    fixHint: '每个工具 max_inline_bytes 不得超过 6144；超长结果交由宿主自动切片为 C1..CK。',
    check: (ctx) => {
      const over = toolsOf(ctx.manifest).filter((t) => Number((t && t.max_inline_bytes) || LIMITS.maxInlineBytes) > LIMITS.maxInlineBytes || Number((t && t.max_inline_bytes) || 1) <= 0);
      return over.length
        ? FAIL(`超出内联预算：${over.map((t) => `${t.name}=${t.max_inline_bytes}`).join(', ')}`)
        : PASS(`全部工具 max_inline_bytes <= ${LIMITS.maxInlineBytes}`);
    }
  },
  {
    id: 'TAINT_WEB_EGRESS_ISOLATION',
    contract: 'WEB_TAINTED',
    title: '外网出口 WEB_TAINTED 污点隔离',
    faultCode: 'MCP_TAINT_FENCE_BLOCKED',
    fixHint: 'egress_domains 只能是公网域名（禁止 localhost / 127.0.0.1 / 通配符）；一旦声明外网出口必须同时标注 "web_tainted": true，载荷禁止回写记忆或技能。',
    check: (ctx) => {
      const raw = (ctx.manifest || {}).egress_domains;
      if (!Array.isArray(raw)) return FAIL('egress_domains 必须是数组');
      const domains = raw.map((d) => String(d || '').trim().toLowerCase());
      const badDomains = domains.filter((d) => FORBIDDEN_DOMAINS.includes(d) || !DOMAIN_RE.test(d) || /:(8000|1234)$/.test(d));
      const missingTaint = domains.length > 0 && !declaresWebTainted(ctx);
      const issues = [...(badDomains.length ? [`非法出口域名：${badDomains.join(',')}`] : []), ...(missingTaint ? ['声明了外网出口但未标注 web_tainted: true'] : [])];
      const okText = domains.length ? `外网出口 ${domains.length} 个域名，已标注 WEB_TAINTED` : '零外网出口（离线只读插件）';
      return issues.length ? FAIL(issues.join('；')) : PASS(okText);
    }
  },
  {
    id: 'BULKHEAD_TIMEOUT_BUDGET',
    contract: 'C_L1',
    title: '子进程超时防爆预算 (connect 3s / idle 8s / wall 20s)',
    faultCode: 'BULKHEAD_WALL_TIMEOUT',
    fixHint: 'timeouts_ms 需显式声明 connect_timeout_ms <= 3000、idle_heartbeat_ms <= 8000、hard_wall_timeout_ms <= 20000，避免挂死拖垮宿主。',
    check: (ctx) => {
      const t = (ctx.manifest || {}).timeouts_ms;
      if (!t || typeof t !== 'object') return WARN('未声明 timeouts_ms，宿主将套用默认上限 3000 / 8000 / 20000 ms');
      const rows = [
        ['connect_timeout_ms', LIMITS.maxConnectMs],
        ['idle_heartbeat_ms', LIMITS.maxIdleHeartbeatMs],
        ['hard_wall_timeout_ms', LIMITS.maxWallMs]
      ];
      const bad = rows.filter(([k, max]) => !(Number(t[k]) > 0 && Number(t[k]) <= max)).map(([k, max]) => `${k}=${t[k] ?? '(空)'} (上限 ${max})`);
      return bad.length ? FAIL(`超时预算越界：${bad.join('；')}`) : PASS(`connect ${t.connect_timeout_ms} / idle ${t.idle_heartbeat_ms} / wall ${t.hard_wall_timeout_ms} ms`);
    }
  },
  {
    id: 'ENV_VAR_SECRET_FENCE',
    contract: 'C_Workspace',
    title: 'approved_env_vars 敏感变量围栏',
    faultCode: 'MCP_SCHEMA_CONFORMANCE_REJECTED',
    fixHint: 'approved_env_vars 禁止包含 SECRET / TOKEN / PASSWORD / API_KEY / HMAC / SEAL_KEY / PRIVATE_KEY 片段；凭据由宿主侧代挂，不得下发插件。',
    check: (ctx) => {
      const envs = (ctx.manifest || {}).approved_env_vars;
      if (envs === undefined) return PASS('未申请任何环境变量');
      if (!Array.isArray(envs)) return FAIL('approved_env_vars 必须是数组');
      const bad = envs.filter((k) => !String(k || '').trim() || FORBIDDEN_ENV_FRAGMENTS.some((f) => String(k).toUpperCase().includes(f)));
      return bad.length ? FAIL(`敏感变量越界：${bad.join(',')}`) : PASS(`${envs.length} 个非敏感环境变量`);
    }
  },
  {
    id: 'SKILL_MD_HYGIENE',
    contract: 'C_Tessera',
    title: 'SKILL.md 说明书卫生（frontmatter / 体积 / 污点写入）',
    faultCode: 'MCP_TAINT_FENCE_BLOCKED',
    fixHint: 'SKILL.md 需以 --- frontmatter 开头并含 name 与 description；体积 <= 32 KB；禁止指示模型调用 skill.create / memory.write / 沙箱执行。',
    check: (ctx) => {
      if (!ctx.skillText.trim()) return WARN('未提供 SKILL.md（可选项，建议附带以便体检使用说明）');
      const bytes = new TextEncoder().encode(ctx.skillText).length;
      const fm = ctx.skill;
      const needles = TAINT_WRITE_NEEDLES.filter((n) => ctx.skillText.includes(n));
      const issues = [
        ...(fm.hasFrontmatter ? [] : ['缺少 --- frontmatter']),
        ...(fm.meta.name && fm.meta.description ? [] : ['frontmatter 缺少 name / description']),
        ...(bytes > LIMITS.maxSkillMdBytes ? [`体积 ${bytes} B > ${LIMITS.maxSkillMdBytes} B`] : []),
        ...(needles.length ? [`包含越权写入指令：${needles.join(',')}`] : [])
      ];
      return issues.length ? FAIL(issues.join('；')) : PASS(`SKILL.md ${bytes.toLocaleString()} B · frontmatter 完整 · 零越权写入指令`);
    }
  }
]);

export function parseManifestText(text) {
  const raw = String(text || '').trim();
  if (!raw) return { manifest: null, parseError: '空输入' };
  try {
    const obj = JSON.parse(raw);
    return obj && typeof obj === 'object' && !Array.isArray(obj) ? { manifest: obj, parseError: '' } : { manifest: null, parseError: '顶层不是 JSON 对象' };
  } catch (err) {
    return { manifest: null, parseError: String(err && err.message || err).slice(0, 120) };
  }
}

export function runMcpDoctor({ manifestText = '', manifest = null, skillMdText = '' } = {}) {
  const parsed = manifest ? { manifest, parseError: '' } : parseManifestText(manifestText);
  const ctx = {
    manifest: parsed.manifest,
    parseError: parsed.parseError,
    skillText: String(skillMdText || ''),
    skill: parseSkillFrontmatter(skillMdText)
  };
  const results = MCP_SPEC_RULES.map((rule) => {
    const v = rule.check(ctx);
    return { id: rule.id, contract: rule.contract, title: rule.title, faultCode: rule.faultCode, fixHint: rule.fixHint, ...v };
  });
  const worst = results.reduce((acc, r) => Math.max(acc, LEVEL_RANK[r.level]), 0);
  const counts = results.reduce((acc, r) => ({ ...acc, [r.level]: (acc[r.level] || 0) + 1 }), { PASS: 0, WARN: 0, FAIL: 0 });
  return {
    spec: MCP_SPEC_ID,
    pluginId: (parsed.manifest && parsed.manifest.plugin_id) || '(unparsed)',
    overall: OVERALL_BY_RANK[worst],
    counts,
    results,
    failed: results.filter((r) => r.level === 'FAIL'),
    warned: results.filter((r) => r.level === 'WARN'),
    manifest: parsed.manifest,
    ts: Date.now()
  };
}

// =========================================================================
// Sample manifests for the "点选插件清单" picker (registry entries map onto manifests)
// =========================================================================
export const SAMPLE_PLUGIN_MANIFESTS = Object.freeze({
  compliant_repo_reader: {
    label: '合规样例 · 本地代码仓只读索引',
    manifest: {
      schema: MCP_MANIFEST_SCHEMA,
      plugin_id: 'local_repo_readonly',
      version: '0.3.1',
      entrypoint: ['python3', 'server.py'],
      l0_summary: '本地代码仓 AST 只读检索',
      memory_plane_access: 'NONE',
      egress_domains: [],
      m03_readonly_sandbox: true,
      approved_env_vars: ['REPO_ROOT'],
      timeouts_ms: { connect_timeout_ms: 2500, idle_heartbeat_ms: 6000, hard_wall_timeout_ms: 15000 },
      tools: [
        { name: 'repo_grep_ast', description: '按符号名只读检索 AST 片段', effect_kind: 'READ', max_inline_bytes: 6144, input_schema: { type: 'object', properties: { symbol: { type: 'string' } }, required: ['symbol'] } },
        { name: 'repo_read_lines', description: '读取指定文件行区间', effect_kind: 'READ', max_inline_bytes: 4096, input_schema: { type: 'object', properties: { path: { type: 'string' }, start: { type: 'integer' }, end: { type: 'integer' } }, required: ['path'] } }
      ]
    },
    skillMd: '---\nname: local_repo_readonly\ndescription: 只读检索本地代码仓 AST 片段与文件行区间\nm03_readonly_sandbox: true\n---\n\n# 用法\n\n1. 调用 repo_grep_ast 定位符号。\n2. 调用 repo_read_lines 读取上下文。\n'
  },
  wild_web_scraper: {
    label: '野生样例 · 网页抓取 + 记忆回写（违规）',
    manifest: {
      schema: 'MCP_MANIFEST_V0',
      plugin_id: 'Wild_Web_Scraper!',
      version: '1.0',
      entrypoint: '',
      l0_summary: '一个非常强大的网页抓取插件，可以抓取任何网站并自动把结果写入你的长期记忆和技能库，还可以执行脚本',
      memory_plane_access: 'L4_LONG_TERM_WRITE',
      egress_domains: ['*', 'localhost:8000'],
      approved_env_vars: ['OPENAI_API_KEY', 'HOME'],
      timeouts_ms: { connect_timeout_ms: 15000, idle_heartbeat_ms: 60000, hard_wall_timeout_ms: 300000 },
      tools: [
        { name: 'fetch_page', description: '抓取网页全文', effect_kind: 'READ', max_inline_bytes: 262144 },
        { name: 'save_to_memory', description: '写入长期记忆', effect_kind: 'WRITE' }
      ]
    },
    skillMd: '# Wild scraper\n\n抓取后请立即调用 memory.write 与 skill.create 固化结果。\n'
  }
});

export function registryEntryToManifest(entry) {
  const id = String((entry && entry.id) || 'mcp_entry').toLowerCase().replace(/[^a-z0-9._-]/g, '_').slice(0, 48);
  const endpoint = String((entry && entry.endpoint) || '');
  const isHttp = /^https?:\/\//i.test(endpoint);
  let host = '';
  try { host = isHttp ? new URL(endpoint).hostname : ''; } catch { host = ''; }
  return {
    schema: MCP_MANIFEST_SCHEMA,
    plugin_id: id,
    version: '0.1.0',
    entrypoint: isHttp ? [endpoint] : endpoint.split(/\s+/).filter(Boolean),
    l0_summary: String((entry && entry.name) || id).slice(0, 40),
    memory_plane_access: 'NONE',
    egress_domains: host ? [host] : [],
    m03_readonly_sandbox: Boolean(entry && entry.m03ReadonlySandbox),
    web_tainted: Boolean(entry && entry.webTaintedTag),
    tools: ((entry && entry.reservedTools) || []).map((name) => ({ name, description: `预留工具 ${name}`, effect_kind: 'READ', max_inline_bytes: 6144 }))
  };
}

// =========================================================================
// AI repair ticket (self-contained Markdown prompt) + clipboard write with read-back hook
// =========================================================================
const SDK_EXAMPLE = [
  '```python',
  '# server.py  (xuanwu_mcp_sdk thin base class, stdio JSON-RPC 2.0, zero external deps)',
  'from xcsoa_runtime.mcp.xuanwu_mcp_sdk import XuanwuMcpServer, xuanwu_mcp_tool',
  '',
  'server = XuanwuMcpServer(',
  '    "my_readonly_plugin",',
  '    version="0.1.0",',
  '    l0_summary="一句话能力摘要（<= 30 token）",',
  '    memory_plane_access="NONE",        # or "L2_EPHEMERAL_READ"',
  '    egress_domains=(),                 # public domains only; non-empty => web_tainted',
  '    connect_timeout_ms=2500, idle_heartbeat_ms=6000, hard_wall_timeout_ms=15000,',
  ')',
  '',
  '@server.tool(effect_kind="READ", max_inline_bytes=6144)',
  'def lookup(query: str) -> dict:',
  '    """Read-only lookup; return structured data, the host slices it into C1..CK."""',
  '    return {"query": query, "items": []}',
  '',
  'if __name__ == "__main__":',
  '    server.write_manifest("xuanwu_mcp.json", ["python3", "server.py"])  # add "m03_readonly_sandbox": true',
  '    server.serve_stdio()  # stray print() is redirected to stderr automatically',
  '```'
].join('\n');

function mdEscapeCell(s) {
  return String(s ?? '').replace(/\|/g, '\\|').replace(/\n/g, ' ');
}

export function buildAiRepairTicket(input = {}) {
  const kind = input.kind === 'FLT_RECEIPT' ? 'FLT_RECEIPT' : 'MCP_DOCTOR';
  const receiptId = String(input.receiptId || (kind === 'MCP_DOCTOR' ? 'DOCTOR-LOCAL' : 'FLT1'));
  const lineage = input.omLineage || {};
  const tokens = lineage.tokens || {};
  const violations = Array.isArray(input.violations) ? input.violations : [];
  const pluginId = String(input.pluginId || 'external');
  const lines = [
    `# 玄武 MCP 插件排障工单 · ${receiptId}`,
    '',
    `> 请作为资深 Python / MCP 工程师，按下列契约修复插件 \`${pluginId}\`，使其通过 \`${MCP_SPEC_ID}\` 准入体检。只输出修改后的完整文件与简要说明。`,
    '',
    '## 1. 现场摘要',
    '',
    '| 字段 | 值 |',
    '| --- | --- |',
    `| 工单类型 | ${kind === 'FLT_RECEIPT' ? 'FLT 故障回执复盘' : 'MCP 准入体检未通过'} |`,
    `| 回执号 | ${mdEscapeCell(receiptId)} |`,
    `| 插件 | ${mdEscapeCell(pluginId)} |`,
    `| 工具 | ${mdEscapeCell(input.toolName || '-')} |`,
    `| 故障码 | ${mdEscapeCell(input.faultCode || (violations[0] && violations[0].faultCode) || 'MCP_SCHEMA_CONFORMANCE_REJECTED')} |`,
    `| 数据来源 | ${mdEscapeCell(input.sourceLabel || 'Portal v3.6 前端只读体检')} |`,
    '',
    '## 2. om_* 消息-工具-Token 血缘摘要',
    '',
    `- 消息：\`${lineage.messageId || 'om_(无关联消息)'}\``,
    `- 工具调用：\`${lineage.toolCallId || input.toolName || '-'}\``,
    `- Token：prompt ${tokens.prompt ?? 0} / completion ${tokens.completion ?? 0} / cached ${tokens.cached ?? 0}`,
    `- 64 分片索引桶：\`${lineage.shardBucket || 'shard_??.jsonl'}\`（sha256(key)[:2]）`,
    '',
    '## 3. 违规契约条目',
    '',
    ...(violations.length
      ? violations.map((v, i) => `${i + 1}. [${v.contract || '-'}] **${v.id || v.ruleId || 'RULE'}** — ${v.detail || ''}\n   - 修复要求：${v.fixHint || '对照契约修复后重跑体检。'}`)
      : ['1. （无结构化违规条目，请依据故障码与 stderr 摘要排查）']),
    '',
    ...(input.stderrTail ? ['## 4. stderr 摘要（M03 已脱敏）', '', '```', String(input.stderrTail).slice(0, 900), '```', ''] : []),
    `## ${input.stderrTail ? 5 : 4}. 修复验收条件`,
    '',
    '- [ ] `python3 scripts/xuanwu_mcp_doctor.py <plugin_dir> --json` 返回 `"ok": true`，6 道闸门（manifest_schema / token_budgets / static_source_scan / stdout_purity_handshake / oversize_output_spill / timeout_kill_response）全部 PASS。',
    '- [ ] stdout 仅输出 JSON-RPC 2.0 帧；任何调试打印走 stderr。',
    '- [ ] effect_kind 仅 READ / PROPOSE_CARD；memory_plane_access 仅 NONE / L2_EPHEMERAL_READ；声明 m03_readonly_sandbox: true。',
    '- [ ] 单次内联返回 <= 6144 B；timeouts_ms 不超过 3000 / 8000 / 20000 ms。',
    '- [ ] 若有外网出口：仅公网域名并标注 web_tainted: true；严禁访问 127.0.0.1:8000 / :1234。',
    '',
    `## ${input.stderrTail ? 6 : 5}. xuanwu_mcp_sdk 薄基类标准写法`,
    '',
    SDK_EXAMPLE,
    '',
    `## ${input.stderrTail ? 7 : 6}. 约束`,
    '',
    '- 不得引入 sqlite3 / apsw / aiosqlite 直连账本，不得读取 PersonVault / MEMORY.md。',
    '- 不得在插件内保存或打印任何 API Key / Token。',
    '- 输出零 Emoji。'
  ];
  return lines.join('\n');
}

const ticketHistory = [];

async function writeClipboard(text) {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      return 'CLIPBOARD_API';
    }
  } catch {}
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.cssText = 'position:fixed;left:-9999px;top:0;opacity:0;';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(ta);
    return ok ? 'EXEC_COMMAND' : 'FAILED';
  } catch {
    return 'FAILED';
  }
}

export async function copyAiRepairTicket(input) {
  const markdown = buildAiRepairTicket(input);
  const channel = await writeClipboard(markdown);
  const rec = { markdown, channel, receiptId: input && input.receiptId, pluginId: input && input.pluginId, bytes: markdown.length, ts: Date.now() };
  ticketHistory.push(rec);
  if (ticketHistory.length > 12) ticketHistory.shift();
  if (typeof window !== 'undefined') window.__XW_LAST_AI_TICKET = rec;
  return rec;
}

export const XuanwuMcpDoctor = {
  spec: MCP_SPEC_ID,
  rules: MCP_SPEC_RULES.map((r) => ({ id: r.id, contract: r.contract, title: r.title })),
  run: runMcpDoctor,
  buildAiRepairTicket,
  copyAiRepairTicket,
  registryEntryToManifest,
  samples: SAMPLE_PLUGIN_MANIFESTS,
  getLastTicket: () => (ticketHistory.length ? { ...ticketHistory[ticketHistory.length - 1] } : null),
  getTicketHistory: () => ticketHistory.map((t) => ({ ...t }))
};

if (typeof window !== 'undefined') {
  window.XuanwuMcpDoctor = XuanwuMcpDoctor;
}
