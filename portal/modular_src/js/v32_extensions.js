/**
 * Xuanwu AI Portal v3.3 Modular Extensions Engine:
 *   1. window.XuanwuApiBridge + Formal Personal / Enterprise Edition Split (`#editionSwitchPill` + `#apiKeyModalSheet`)
 *   2. 20-Track Soundtrack Selector + 7-Scene CC0 Natural & Mountain-Inn-Flag Ambience Cabin (`#musicNavDrawer`)
 *   3. MCP Plugin Pre-Reserved Cabin (`#spMcpCabinBtn` + `#mcpConfigModalSheet` + `window.XuanwuMcpBridge`)
 *   4. Enterprise Full-Viewport Warm-Paper Data Lake Entry (`#spDataLakeBtn` -> `#enterpriseDataLakePage`)
 *   5. 09:08 / 21:08 Anti-Entropy Turtle Worldview Lore Easter Egg (`#spTurtleLoreZone` + `#sim908LoreBtn`)
 */
import {
  TRACK_TAGLINES,
  TURTLE_WORLDVIEW_META,
  TURTLE_LORE_FRAGMENTS
} from './v32_data.js';
import { iconSvg } from './v34_icons.js';
import { XuanwuDockFlight } from './v34_tactile_dock.js';
import { XuanwuHostTransport } from './host_transport.js';
import { XuanwuMcpDoctor, SAMPLE_PLUGIN_MANIFESTS } from './mcp_doctor.js';

// Compile-time edition constant injected by build_v3_5.py (`--define:__XUANWU_EDITION__`)
// eslint-disable-next-line no-undef
const BUILD_EDITION = typeof __XUANWU_EDITION__ !== 'undefined' ? __XUANWU_EDITION__ : 'enterprise';
const IS_PERSONAL_BUILD = BUILD_EDITION === 'personal_solo';

function esc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function fmtSec(sec) {
  const s = Math.max(0, Math.round(Number(sec) || 0));
  const m = Math.floor(s / 60);
  const r = s % 60;
  return `${String(m).padStart(2, '0')}:${String(r).padStart(2, '0')}`;
}

async function copyTextSafe(txt) {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(txt);
      return true;
    }
  } catch {}
  try {
    const ta = document.createElement('textarea');
    ta.value = txt;
    ta.style.cssText = 'position:fixed;opacity:0;pointer-events:none;';
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    document.body.removeChild(ta);
    return true;
  } catch {
    return false;
  }
}

const PRESET_ALIASES = Object.freeze({
  local_readonly: 'local_omlx',
  local: 'local_omlx',
  dashscope: 'qwen_dashscope'
});

const ROUTE_MODES = Object.freeze({
  local_only: { label: 'local_only [默认] · 本地常驻独占', short: 'local_only [默认]' },
  local_with_cloud_fallback: { label: 'local_with_cloud_fallback · 本地优先+云端兜底', short: 'local_with_cloud_fallback' },
  cloud_primary: { label: 'cloud_primary · 云端优先', short: 'cloud_primary' }
});

function normalizePresetId(id) {
  const key = String(id || 'local_omlx').trim();
  return PRESET_ALIASES[key] || key;
}

const PRESETS = {
  local_omlx: { label: 'Local oMLX 常驻 (默认)', baseUrl: '', model: 'Qwen4-35B-A3B-oQ4e-mtp', defaultModel: 'Qwen4-35B-A3B-oQ4e-mtp', localOnly: true },
  deepseek: { label: 'DeepSeek 官方', baseUrl: 'https://api.deepseek.com/v1', model: 'deepseek-chat', defaultModel: 'deepseek-chat' },
  qwen_dashscope: { label: '通义千问 (DashScope OpenAI 兼容)', baseUrl: 'https://dashscope.aliyuncs.com/compatible-mode/v1', model: 'qwen-max', defaultModel: 'qwen-max' },
  openai: { label: 'OpenAI 兼容', baseUrl: 'https://api.openai.com/v1', model: 'gpt-4o', defaultModel: 'gpt-4o' },
  anthropic: { label: 'Anthropic 兼容', baseUrl: 'https://api.anthropic.com/v1', model: 'claude-sonnet-4-20250514', defaultModel: 'claude-sonnet-4-20250514' },
  kimi: { label: 'Kimi Moonshot', baseUrl: 'https://api.moonshot.cn/v1', model: 'moonshot-v1-8k', defaultModel: 'moonshot-v1-8k' },
  gemini: { label: 'Gemini 兼容', baseUrl: 'https://generativelanguage.googleapis.com/v1beta/openai', model: 'gemini-2.5-pro', defaultModel: 'gemini-2.5-pro' },
  custom: { label: '自定义网关', baseUrl: '', model: '', defaultModel: '' }
};
window.__XW_V34_PRESETS = PRESETS;
window.__XW_V34_PRESET_ALIASES = PRESET_ALIASES;
window.__XW_V36_ROUTE_MODES = ROUTE_MODES;

const MOOD_BADGES = {
  eerie_tragic: { text: '悬疑悲凉 · 夜间高权', cls: 'is-eerie' },
  nocturnal_dream: { text: '夜思微光 · 夜间加成', cls: 'is-nocturnal' },
  sacred_warm: { text: '明澈温暖 · 日间主权', cls: 'is-warm' },
  neutral_chamber: { text: '室内乐 · 昼夜均衡', cls: 'is-neutral' },
  stem_archive_only: { text: '纯分轨 · 仅手动点播', cls: 'is-stem' }
};

const DEFAULT_MCP_SERVERS = [
  {
    id: 'mcp_feishu_readonly_docs',
    name: '飞书知识库只读检索 (Feishu Docs)',
    transport: 'Streamable HTTP',
    endpoint: 'https://127.0.0.1:9443/mcp/feishu-readonly',
    edition: 'ENTERPRISE',
    m03ReadonlySandbox: true,
    webTaintedTag: false,
    enabled: false,
    reservedTools: ['feishu.doc.search_readonly', 'feishu.wiki.read_slice_32kb']
  },
  {
    id: 'mcp_local_codebase_index',
    name: '本地代码仓语义索引 (Workspace Repo)',
    transport: 'stdio',
    endpoint: 'npx -y @xuanwu/mcp-local-repo-readonly --ro',
    edition: 'BOTH',
    m03ReadonlySandbox: true,
    webTaintedTag: false,
    enabled: false,
    reservedTools: ['repo.grep_ast', 'repo.read_file_lines']
  },
  {
    id: 'mcp_personal_notes_sse',
    name: '个人笔记与日程助手 (Personal Vault)',
    transport: 'SSE',
    endpoint: 'http://127.0.0.1:9460/sse/personal-notes',
    edition: 'PERSONAL',
    m03ReadonlySandbox: true,
    webTaintedTag: true,
    enabled: false,
    reservedTools: ['notes.search_local', 'calendar.list_upcoming']
  }
];

export function initV32Extensions({ audioFoley, companionAudio }) {
  // =========================================================================
  // 1. PRE-RESERVED API BRIDGE + FORMAL PERSONAL / ENTERPRISE EDITION SPLIT
  // =========================================================================
  // WP-V35-4: API keys live ONLY in this closure's session memory by default.
  //   - Non-secret routing config (provider / baseUrl / model / persist flag) -> localStorage `xuanwu_api_bridge_cfg_v35`
  //   - The key itself -> never localStorage unless the user explicitly ticks "记住密钥" (then host secret store:
  //     Tauri Keychain inside the desktop shell, opt-in browser storage otherwise).
  const LEGACY_API_STORAGE_KEY = 'xuanwu_api_bridge_cfg_v32';
  const API_STORAGE_KEY = 'xuanwu_api_bridge_cfg_v35';
  const API_SECRET_ACCOUNT = 'api_key';
  const EDITION_STORAGE_KEY = 'xuanwu_edition_mode_v32';
  const MCP_STORAGE_KEY = 'xuanwu_mcp_servers_v33';
  const NON_SECRET_CFG_FIELDS = ['provider', 'baseUrl', 'model', 'routeMode', 'persistLocal'];

  let editionMode = IS_PERSONAL_BUILD ? 'PERSONAL' : 'ENTERPRISE'; // 'ENTERPRISE' (企业版) | 'PERSONAL' (个人版)
  let apiCfg = {
    provider: 'local_omlx',
    baseUrl: '',
    model: 'Qwen4-35B-A3B-oQ4e-mtp',
    routeMode: 'local_only',
    apiKey: '',
    persistLocal: false
  };
  let remoteRouteNote = '';
  let legacyKeyMigrated = false;
  const callableHooks = new Map();
  const editionListeners = new Set();

  function pickNonSecret(cfg) {
    return NON_SECRET_CFG_FIELDS.reduce((acc, k) => ({ ...acc, [k]: cfg[k] }), {});
  }

  try {
    const savedEd = localStorage.getItem(EDITION_STORAGE_KEY);
    if (!IS_PERSONAL_BUILD && (savedEd === 'PERSONAL' || savedEd === 'ENTERPRISE')) editionMode = savedEd;
    const savedRaw = localStorage.getItem(API_STORAGE_KEY);
    if (savedRaw) {
      const parsed = JSON.parse(savedRaw);
      if (parsed && typeof parsed === 'object') {
        apiCfg = { ...apiCfg, ...pickNonSecret({ ...apiCfg, ...parsed }) };
        apiCfg.provider = normalizePresetId(apiCfg.provider);
        apiCfg.routeMode = ROUTE_MODES[apiCfg.routeMode] ? apiCfg.routeMode : 'local_only';
      }
    }
    // One-way migration: legacy v3.2-v3.4 plaintext key -> session memory only, legacy record scrubbed.
    const legacyRaw = localStorage.getItem(LEGACY_API_STORAGE_KEY);
    if (legacyRaw) {
      const legacy = JSON.parse(legacyRaw) || {};
      apiCfg = { ...apiCfg, ...pickNonSecret({ ...apiCfg, ...legacy }), persistLocal: false, apiKey: String(legacy.apiKey || '') };
      apiCfg.provider = normalizePresetId(apiCfg.provider);
      apiCfg.routeMode = ROUTE_MODES[apiCfg.routeMode] ? apiCfg.routeMode : 'local_only';
      legacyKeyMigrated = Boolean(legacy.apiKey);
      localStorage.removeItem(LEGACY_API_STORAGE_KEY);
      localStorage.setItem(API_STORAGE_KEY, JSON.stringify(pickNonSecret(apiCfg)));
    }
  } catch {}

  // Opt-in persisted key (only when the user previously ticked "记住密钥")
  if (apiCfg.persistLocal) {
    Promise.resolve(XuanwuHostTransport.secrets.get(API_SECRET_ACCOUNT)).then((k) => {
      if (k && !apiCfg.apiKey) {
        apiCfg.apiKey = String(k);
        syncEditionChromeUi();
      }
    }).catch(() => {});
  }

  function maskKey(k) {
    if (!k) return '';
    const s = String(k).trim();
    if (s.length <= 8) return `${s.slice(0, 2)}••••`;
    return `${s.slice(0, 5)}••••${s.slice(-3)}`;
  }

  function saveApiCfg() {
    try {
      localStorage.setItem(EDITION_STORAGE_KEY, editionMode);
      localStorage.setItem(API_STORAGE_KEY, JSON.stringify(pickNonSecret(apiCfg)));
    } catch {}
    const secretAction = (apiCfg.persistLocal && apiCfg.apiKey) ? 'set' : 'remove';
    ({
      set: () => XuanwuHostTransport.secrets.set(API_SECRET_ACCOUNT, apiCfg.apiKey.trim()),
      remove: () => XuanwuHostTransport.secrets.remove(API_SECRET_ACCOUNT)
    })[secretAction]();
  }

  function scrubSecrets(text) {
    const key = String(apiCfg.apiKey || '').trim();
    const src = String(text ?? '');
    if (!key || key.length < 6) return { text: src, redactions: 0 };
    const parts = src.split(key);
    return { text: parts.join('[REDACTED_API_KEY]'), redactions: parts.length - 1 };
  }

  let dataLakeBridge = null;

  const apiBridge = {
    version: 'v3.3-pre-reserved-sdk',
    getEditionMode: () => editionMode,
    setEditionMode(mode) {
      const next = (IS_PERSONAL_BUILD || String(mode || '').toUpperCase() === 'PERSONAL') ? 'PERSONAL' : 'ENTERPRISE';
      editionMode = next;
      saveApiCfg();
      if (editionMode !== 'ENTERPRISE' && dataLakeBridge && dataLakeBridge.isOpen()) {
        dataLakeBridge.close();
      }
      editionListeners.forEach((fn) => { try { fn(editionMode); } catch {} });
      syncEditionChromeUi();
      syncSubpageDynamicButtons();
      return editionMode;
    },
    toggleEditionMode() {
      return this.setEditionMode(editionMode === 'ENTERPRISE' ? 'PERSONAL' : 'ENTERPRISE');
    },
    onEditionChange(fn) {
      editionListeners.add(fn);
      return () => editionListeners.delete(fn);
    },
    hasApiKey: () => Boolean(apiCfg.apiKey && apiCfg.apiKey.trim().length > 0),
    getConfig() {
      return {
        provider: normalizePresetId(apiCfg.provider),
        baseUrl: apiCfg.baseUrl,
        model: apiCfg.model,
        routeMode: ROUTE_MODES[apiCfg.routeMode] ? apiCfg.routeMode : 'local_only',
        routeModes: Object.keys(ROUTE_MODES),
        persistLocal: apiCfg.persistLocal,
        keyStorage: apiCfg.persistLocal ? XuanwuHostTransport.secrets.capability : 'SESSION_MEMORY_ONLY',
        legacyKeyMigrated,
        buildEdition: BUILD_EDITION,
        editionMode,
        editionLabel: editionMode === 'ENTERPRISE' ? '企业版' : '个人版',
        hasKey: Boolean(apiCfg.apiKey && apiCfg.apiKey.trim().length > 0),
        maskedKey: maskKey(apiCfg.apiKey)
      };
    },
    setConfig(partial) {
      if (partial && typeof partial === 'object') {
        apiCfg = { ...apiCfg, ...partial };
        apiCfg.provider = normalizePresetId(apiCfg.provider);
        apiCfg.routeMode = ROUTE_MODES[apiCfg.routeMode] ? apiCfg.routeMode : 'local_only';
        if (partial.editionMode) this.setEditionMode(partial.editionMode);
        else saveApiCfg();
        syncEditionChromeUi();
      }
      return this.getConfig();
    },
    scrubSecrets,
    clearApiKey() {
      apiCfg.apiKey = '';
      apiCfg.persistLocal = false;
      saveApiCfg();
      syncEditionChromeUi();
      return this.getConfig();
    },
    registerCallableHook(name, handler) {
      if (typeof name === 'string' && typeof handler === 'function') {
        callableHooks.set(name, handler);
        return true;
      }
      return false;
    },
    async invokeHook(name, payload = {}) {
      const fn = callableHooks.get(name);
      if (!fn) return { ok: false, error: 'HOOK_NOT_FOUND', name };
      return fn(payload, this.getConfig());
    },
    async probeConnection() {
      const pid = normalizePresetId(apiCfg.provider);
      if (pid === 'local_omlx') {
        return { ok: false, status: 0, error: 'LOCAL_PROBE_BLOCKED', message: '本地常驻模式严禁向 :8000 / :1234 发起 HTTP 探测。' };
      }
      if (!apiCfg.apiKey || !apiCfg.apiKey.trim()) {
        return { ok: false, status: 0, error: 'API_KEY_NOT_SET', message: '请先填写 API Key 后再测试外部模型连通性（不会触碰本机 :8000 / :1234）。' };
      }
      if (!apiCfg.baseUrl || !/^https?:\/\//i.test(apiCfg.baseUrl.trim())) {
        return { ok: false, status: 0, error: 'INVALID_BASE_URL', message: 'API Base URL 格式不合法，需以 https:// 开头。' };
      }
      if (/^https?:\/\/(127\.0\.0\.1|localhost):(8000|1234)(\/|$)/i.test(apiCfg.baseUrl.trim())) {
        return { ok: false, status: 0, error: 'FORBIDDEN_LOCAL_PORT', message: '安全护栏已拦截：严禁探测本机 :8000 / :1234 常驻推理端口。' };
      }
      const url = `${apiCfg.baseUrl.replace(/\/$/, '')}/models`;
      try {
        const resp = await fetch(url, {
          method: 'GET',
          headers: { Authorization: `Bearer ${apiCfg.apiKey.trim()}` }
        });
        return {
          ok: resp.ok,
          status: resp.status,
          message: resp.ok ? `外部网关连通正常 (HTTP ${resp.status})` : `网关返回 HTTP ${resp.status}，请核对 Key 或端点。`
        };
      } catch (err) {
        return { ok: false, status: 0, error: 'NETWORK_OR_CORS', message: `请求受网络或浏览器 CORS 限制：${err?.message || err}` };
      }
    },
    async invokeChatCompletion(opts = {}) {
      if (!apiCfg.apiKey || !apiCfg.apiKey.trim()) {
        return { ok: false, status: 0, error: 'API_KEY_NOT_SET', message: '尚未填写 API 密钥，请先在顶部扶梯「API 密钥」面板配置。' };
      }
      const baseUrl = (opts.baseUrl || apiCfg.baseUrl || '').replace(/\/$/, '');
      if (!baseUrl) {
        return { ok: false, status: 0, error: 'BASE_URL_NOT_SET', message: '尚未填写 API Base URL。' };
      }
      if (/^https?:\/\/(127\.0\.0\.1|localhost):(8000|1234)(\/|$)/i.test(baseUrl)) {
        return { ok: false, status: 0, error: 'FORBIDDEN_LOCAL_PORT', message: '安全护栏已拦截：严禁请求本机 :8000 / :1234 常驻推理端口。' };
      }
      const model = opts.model || apiCfg.model || 'deepseek-chat';
      const messages = Array.isArray(opts.messages) && opts.messages.length
        ? opts.messages
        : [
            ...(opts.system ? [{ role: 'system', content: String(opts.system) }] : []),
            { role: 'user', content: String(opts.prompt || '') }
          ];
      const stream = Boolean(opts.stream);
      const resp = await fetch(`${baseUrl}/chat/completions`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${apiCfg.apiKey.trim()}`
        },
        body: JSON.stringify({
          model,
          messages,
          temperature: opts.temperature ?? 0.4,
          stream
        })
      });
      if (!resp.ok) {
        const text = await resp.text().catch(() => '');
        return { ok: false, status: resp.status, error: 'HTTP_ERROR', message: text.slice(0, 260) };
      }
      if (stream && resp.body && typeof resp.body.getReader === 'function') {
        const reader = resp.body.getReader();
        const dec = new TextDecoder('utf-8');
        let fullText = '';
        let buf = '';
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          buf += dec.decode(value, { stream: true });
          const lines = buf.split('\n');
          buf = lines.pop() || '';
          for (const line of lines) {
            const trimmed = line.trim();
            if (!trimmed.startsWith('data:')) continue;
            const dataStr = trimmed.slice(5).trim();
            if (dataStr === '[DONE]') continue;
            try {
              const obj = JSON.parse(dataStr);
              const delta = obj.choices?.[0]?.delta?.content || '';
              if (delta) {
                fullText += delta;
                if (typeof opts.onDelta === 'function') opts.onDelta(delta, fullText);
              }
            } catch {}
          }
        }
        return { ok: true, status: resp.status, text: fullText, stream: true };
      }
      const data = await resp.json();
      const text = data.choices?.[0]?.message?.content || '';
      return { ok: true, status: resp.status, text, raw: data };
    }
  };
  apiBridge.getPresets = () => JSON.parse(JSON.stringify(PRESETS));
  apiBridge.setProviderConfig = apiBridge.setConfig;
  apiBridge.getProviderConfig = apiBridge.getConfig;
  apiBridge.registerHook = apiBridge.registerCallableHook;
  window.XuanwuApiBridge = apiBridge;

  // =========================================================================
  // 2. MCP PLUGIN PRE-RESERVED BRIDGE (`window.XuanwuMcpBridge` — WP-V33-3)
  // =========================================================================
  let mcpServers = JSON.parse(JSON.stringify(DEFAULT_MCP_SERVERS));
  try {
    const rawMcp = localStorage.getItem(MCP_STORAGE_KEY);
    if (rawMcp) {
      const parsed = JSON.parse(rawMcp);
      if (Array.isArray(parsed) && parsed.length) mcpServers = parsed;
    }
  } catch {}

  function saveMcpServers() {
    try { localStorage.setItem(MCP_STORAGE_KEY, JSON.stringify(mcpServers)); } catch {}
  }

  const mcpBridge = {
    version: 'v3.3-mcp-cabin-reserved',
    listServers: (filterEdition = null) => {
      if (!filterEdition) return mcpServers.map((s) => ({ ...s }));
      const ed = String(filterEdition).toUpperCase();
      return mcpServers.filter((s) => s.edition === 'BOTH' || s.edition === ed).map((s) => ({ ...s }));
    },
    registerServer(cfg) {
      if (!cfg || !cfg.name || !cfg.endpoint) {
        return { ok: false, error: 'NAME_AND_ENDPOINT_REQUIRED' };
      }
      const id = cfg.id || `mcp_custom_${Date.now().toString(36)}`;
      const entry = {
        id,
        name: String(cfg.name).trim(),
        transport: ['stdio', 'Streamable HTTP', 'SSE'].includes(cfg.transport) ? cfg.transport : 'stdio',
        endpoint: String(cfg.endpoint).trim(),
        edition: ['PERSONAL', 'ENTERPRISE', 'BOTH'].includes(cfg.edition) ? cfg.edition : editionMode,
        m03ReadonlySandbox: cfg.m03ReadonlySandbox !== false,
        webTaintedTag: Boolean(cfg.webTaintedTag),
        enabled: Boolean(cfg.enabled),
        reservedTools: Array.isArray(cfg.reservedTools) && cfg.reservedTools.length ? cfg.reservedTools : ['mcp.tool.reserved_slot']
      };
      const idx = mcpServers.findIndex((s) => s.id === id);
      if (idx >= 0) mcpServers[idx] = entry;
      else mcpServers.unshift(entry);
      saveMcpServers();
      if (activeModal === 'mcp') renderMcpModal(`已注册 MCP 预留槽位：${entry.name}`);
      return { ok: true, server: { ...entry } };
    },
    toggleServer(id) {
      const target = mcpServers.find((s) => s.id === id);
      if (!target) return { ok: false, error: 'SERVER_NOT_FOUND' };
      target.enabled = !target.enabled;
      saveMcpServers();
      if (activeModal === 'mcp') renderMcpModal(`${target.name} 已切换为「${target.enabled ? '已预挂载' : '休眠待命'}」`);
      return { ok: true, server: { ...target } };
    },
    removeServer(id) {
      const before = mcpServers.length;
      mcpServers = mcpServers.filter((s) => s.id !== id);
      if (mcpServers.length === before) return { ok: false, error: 'SERVER_NOT_FOUND' };
      saveMcpServers();
      if (activeModal === 'mcp') renderMcpModal('已移除指定 MCP 预留配置');
      return { ok: true };
    },
    async probeTools(id) {
      const target = mcpServers.find((s) => s.id === id);
      if (!target) return { ok: false, error: 'SERVER_NOT_FOUND' };
      const report = XuanwuMcpDoctor.run({ manifest: XuanwuMcpDoctor.registryEntryToManifest(target) });
      return {
        ok: report.overall !== 'REJECTED',
        dryRun: false,
        spec: report.spec,
        serverId: target.id,
        overall: report.overall,
        counts: report.counts,
        failedRules: report.failed.map((r) => r.id),
        tools: target.reservedTools,
        note: '前端表驱动 XUANWU_MCP_SPEC_V1 静态体检：不拉起子进程、不触碰本机 :8000 / :1234。'
      };
    },
    runDoctor: (opts) => XuanwuMcpDoctor.run(opts || {}),
    copyAiTicketForServer: (id) => copyTicketForServer(id),
    getSnapshot: () => ({
      count: mcpServers.length,
      enabledCount: mcpServers.filter((s) => s.enabled).length,
      editionMode,
      servers: mcpServers.map((s) => ({ ...s }))
    })
  };
  window.XuanwuMcpBridge = mcpBridge;

  // =========================================================================
  // 3. SHARED V3.3 MODAL BACKDROP & CLOSE STACK
  // =========================================================================
  const backdrop = document.getElementById('v32ModalBackdrop');
  const musicModal = document.getElementById('musicNavDrawer');
  const apiModal = document.getElementById('apiKeyModalSheet');
  const mcpModal = document.getElementById('mcpConfigModalSheet');
  const musicTopBtn = document.getElementById('musicNavToggleBtn');
  const apiTopBtn = document.getElementById('apiKeyToggleBtn');
  const editionTopBtn = document.getElementById('editionSwitchPill');

  let activeModal = null; // null | 'music' | 'api' | 'mcp'

  function closeAllV32Modals(immediate = false) {
    if (!activeModal && !immediate) return false;
    const wasOpen = Boolean(activeModal);
    activeModal = null;
    if (backdrop && !window.XuanwuWeeklyReportCabin?.isOpen?.() && !window.XuanwuLadderDock?.isFltOpen?.()) {
      backdrop.classList.add('is-hidden');
    }
    [musicModal, apiModal, mcpModal].forEach((el) => {
      if (el) XuanwuDockFlight.closeToOrigin(el, null, immediate);
    });
    if (musicTopBtn) musicTopBtn.classList.remove('is-on');
    if (apiTopBtn) apiTopBtn.classList.remove('is-on');
    const mcpBtn = document.getElementById('spMcpCabinBtn');
    if (mcpBtn) mcpBtn.classList.remove('is-open');
    return wasOpen;
  }

  function openV32Modal(kind, triggerEl = null) {
    if (window.__XW_GLOBAL_GUIDE && window.__XW_GLOBAL_GUIDE.isOpen()) {
      window.__XW_GLOBAL_GUIDE.close(true);
    }
    if (dataLakeBridge && dataLakeBridge.isOpen()) {
      dataLakeBridge.close(true);
    }
    if (window.XuanwuWeeklyReportCabin?.isOpen?.()) window.XuanwuWeeklyReportCabin.close(true);
    if (window.XuanwuLadderDock?.isFltOpen?.()) window.XuanwuLadderDock.closeFltModal(true);
    closeAllV32Modals(true);
    activeModal = kind;
    if (backdrop) backdrop.classList.remove('is-hidden');
    const fallbackTrigger = document.getElementById('xw-ladder-toggle-btn');
    // WP-V35-5: zero else-if modal routing table
    const MODAL_OPEN_TABLE = {
      music: { el: musicModal, render: () => renderMusicDrawer(), pill: musicTopBtn, pillClass: 'is-on' },
      api: { el: apiModal, render: () => renderApiModal(), pill: apiTopBtn, pillClass: 'is-on' },
      mcp: { el: mcpModal, render: () => renderMcpModal(), pill: document.getElementById('spMcpCabinBtn'), pillClass: 'is-open' }
    };
    const spec = MODAL_OPEN_TABLE[kind];
    if (!spec || !spec.el) return;
    spec.render();
    spec.el.setAttribute('aria-hidden', 'false');
    if (spec.pill) spec.pill.classList.add(spec.pillClass);
    XuanwuDockFlight.openFromOrigin(spec.el, triggerEl || spec.pill || fallbackTrigger);
  }

  if (backdrop) {
    backdrop.addEventListener('click', (ev) => {
      ev.stopPropagation();
      closeAllV32Modals();
    });
  }
  [musicModal, apiModal, mcpModal].forEach((el) => {
    if (el) el.addEventListener('click', (ev) => ev.stopPropagation());
  });

  window.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape' && activeModal) {
      ev.stopPropagation();
      ev.stopImmediatePropagation();
      closeAllV32Modals();
    }
  }, true);

  // =========================================================================
  // 4. 20-TRACK SOUNDTRACK SELECTOR + 7-SCENE CC0 AMBIENCE CABIN
  // =========================================================================
  function getSampler() {
    return companionAudio || window.__XW_COMPANION_AUDIO || null;
  }

  function renderMusicDrawer() {
    const sampler = getSampler();
    if (!musicModal || !sampler) return;
    const snap = sampler.getSnapshot();
    const amb = snap.ambience || { scene: 'auto_tod', mode: 'continuous', volume: 0.58, scenes: [] };
    const tracks = sampler.manifest.tracks || [];
    const pct = snap.effectiveDurationSec > 0
      ? Math.min(100, (snap.currentTimeSec / snap.effectiveDurationSec) * 100).toFixed(1)
      : '0';

    const ambBtnsHtml = [
      `<button type="button" class="amb-chip ${amb.scene === 'auto_tod' ? 'is-active' : ''}" data-amb-scene="auto_tod">◐ 随昼夜轮换</button>`,
      ...(amb.scenes || []).map((sc) =>
        `<button type="button" class="amb-chip ${amb.scene === sc.id ? 'is-active' : ''}" data-amb-scene="${esc(sc.id)}" title="${esc(sc.desc)} (${esc(sc.license)})">${esc(sc.title)}</button>`
      )
    ].join('');

    const ambEngineLbl = amb.active
      ? (amb.engineKind === 'webaudio-hardware-loop'
        ? `● WebAudio 硬件无缝循环 (loop=true${amb.ducked ? ' · 播乐 -4.0 dB 闪避' : ''})`
        : `● 离线 12s 环形等功率物理合成${amb.ducked ? ' · -4.0 dB 闪避' : ''}`)
      : '○ 待命（默认连续常驻 · 播音乐平滑闪避 -4.0 dB）';

    const listHtml = tracks.map((tr, idx) => {
      const eff = sampler.getEffectiveEndSec(tr);
      const trimmed = Math.max(0, Number(tr.file_total_duration_sec || eff) - eff);
      const isCur = snap.currentTrackId === tr.id && !snap.muted;
      const tagline = tr.tagline || TRACK_TAGLINES[tr.id] || tr.cue_windows?.[0]?.label || '';
      const mb = MOOD_BADGES[tr.mood_category] || MOOD_BADGES.neutral_chamber;
      return `
        <button type="button" class="mn-track-item ${isCur ? 'is-playing' : ''}" data-play-track="${esc(tr.id)}">
          <div class="mn-t-main">
            <div class="mn-t-title-row">
              <span class="mn-t-idx">${String(idx + 1).padStart(2, '0')}</span>
              <strong>${esc(tr.title)}</strong>
              <span class="mn-mood-pill ${mb.cls}">${mb.text}</span>
            </div>
            <div class="mn-t-tagline">“${esc(tagline)}”</div>
          </div>
          <div class="mn-t-meta">
            <span>${isCur ? `${iconSvg('play', 10)} 正在播放 · ` : ''}${fmtSec(eff)}</span>
            ${trimmed >= 1.5
              ? `<span class="mn-trim-tag">已截尾段静音 ${Math.round(trimmed)}s</span>`
              : '<span class="mn-trim-tag">-23.5dB · 足本</span>'}
          </div>
        </button>
      `;
    }).join('');

    musicModal.innerHTML = `
      <div class="gg-header">
        <div>
          <div class="gg-eyebrow">Anti-Entropy Studio (yidewen) 原创 20 首 Sibelius 曲库 · ${esc(snap.timeWindowLabel || '昼夜自适应加权')}</div>
          <div class="gg-title">20 首空间配乐选曲台 &amp; 6×30.000s 无缝立体声自然声景舱</div>
        </div>
        <button type="button" id="mnCloseBtn" class="sp-habit-close" aria-label="关闭选曲台">${iconSvg('close', 13)}</button>
      </div>

      <div id="ambienceCabinPanel" class="amb-cabin-box">
        <div class="amb-head-row">
          <span class="amb-head-title">${iconSvg('leaf', 13)} 自然声景陪伴舱（6 轨 30.000s 48kHz 立体声无缝 + 3 轨保留 · CC0 1.0）</span>
          <span class="amb-engine-stat">${esc(ambEngineLbl)}</span>
        </div>
        <div class="amb-scenes-row">${ambBtnsHtml}</div>
        <div class="amb-ctrl-row">
          <div class="gg-tabs" style="gap:8px">
            <button type="button" class="gg-tab-btn ${amb.mode === 'interlude' ? 'is-active' : ''}" data-amb-mode="interlude">曲间过渡铺底</button>
            <button type="button" class="gg-tab-btn ${amb.mode === 'continuous' ? 'is-active' : ''}" data-amb-mode="continuous">纯白噪音常驻</button>
            <button type="button" class="gg-tab-btn ${amb.mode === 'off' ? 'is-active' : ''}" data-amb-mode="off">关闭白噪音</button>
          </div>
          <label class="amb-vol-wrap">
            <span>白噪音音量</span>
            <input id="ambVolSlider" type="range" min="0" max="100" value="${Math.round((amb.volume ?? 0.55) * 100)}" />
            <span id="ambVolText" style="min-width:30px;text-align:right">${Math.round((amb.volume ?? 0.55) * 100)}%</span>
          </label>
        </div>
      </div>

      <div class="mn-controls-bar">
        <div class="gg-tabs">
          <button type="button" id="mnAutoModeBtn" class="gg-tab-btn ${snap.mode === 'auto' ? 'is-active' : ''}">
            ● 随缘静伴（夜间拉高悬疑悲凉权）
          </button>
          <button type="button" id="mnWaveToggleBtn" class="gg-tab-btn ${snap.lowFreqWaveEnabled ? 'is-active' : ''}">
            ${iconSvg('waves', 12)} 前30s低频暖波：${snap.lowFreqWaveEnabled ? '开启' : '关闭'}
          </button>
          <button type="button" id="mnLoopBtn" class="gg-tab-btn ${snap.loopSingle ? 'is-active' : ''}">
            ↻ 单曲循环：${snap.loopSingle ? '开' : '关'}
          </button>
        </div>
        <button type="button" id="mnMuteQuickBtn" class="sp-copy-pill">
          ${snap.muted ? `${iconSvg('musicOff', 12)} 当前静音 · 点击恢复` : `${iconSvg('note', 12)} 正在开启 · 500ms柔和静音`}
        </button>
      </div>

      <div class="mn-progress-wrap">
        <span id="mnNowLabel" style="min-width:170px;opacity:0.86">
          ${snap.currentTrackTitle ? `当前：${esc(snap.currentTrackTitle)}` : (snap.lowFreqWaveActive ? '当前：低频暖波过渡陪伴中…' : '等待点播或交互渐入')}
        </span>
        <div id="mnScrubBar" class="mn-progress-track" title="点击进度条可跳转（尾段静音已自动截断）">
          <div id="mnScrubFill" class="mn-progress-fill" style="width:${pct}%"></div>
        </div>
        <span id="mnTimeStat" style="font-family:ui-monospace,monospace;font-size:11px;opacity:0.75">
          ${fmtSec(snap.currentTimeSec)} / ${fmtSec(snap.effectiveDurationSec)}
        </span>
      </div>

      <div class="mn-track-list">${listHtml}</div>

      <div class="gg-footer">
        <span>20:00–04:59 自动拉高《魅影恨叹》《无标题的算计》《无人生还》《亡灵归途》《来生予你》等悬疑悲凉权（≥50%）</span>
        <span>全 20 首 -23.50dB 对齐</span>
      </div>
    `;

    musicModal.querySelector('#mnCloseBtn').addEventListener('click', () => closeAllV32Modals());
    musicModal.querySelectorAll('[data-amb-scene]').forEach((b) => {
      b.addEventListener('click', () => {
        audioFoley?.playPressDown();
        sampler.setAmbienceScene(b.getAttribute('data-amb-scene'));
        renderMusicDrawer();
      });
    });
    musicModal.querySelectorAll('[data-amb-mode]').forEach((b) => {
      b.addEventListener('click', () => {
        audioFoley?.playPressDown();
        sampler.setAmbienceMode(b.getAttribute('data-amb-mode'));
        renderMusicDrawer();
      });
    });
    const volSlider = musicModal.querySelector('#ambVolSlider');
    if (volSlider) {
      volSlider.addEventListener('input', () => {
        const val = Number(volSlider.value) / 100;
        sampler.setAmbienceVolume(val);
        const vt = musicModal.querySelector('#ambVolText');
        if (vt) vt.textContent = `${Math.round(val * 100)}%`;
      });
    }
    musicModal.querySelector('#mnAutoModeBtn').addEventListener('click', () => {
      audioFoley?.playPressDown();
      sampler.returnToAutoCompanion();
      renderMusicDrawer();
    });
    musicModal.querySelector('#mnWaveToggleBtn').addEventListener('click', () => {
      audioFoley?.playPressDown();
      sampler.toggleLowFreqWave();
      renderMusicDrawer();
    });
    musicModal.querySelector('#mnLoopBtn').addEventListener('click', () => {
      audioFoley?.playPressDown();
      sampler.toggleLoopSingle();
      renderMusicDrawer();
    });
    musicModal.querySelector('#mnMuteQuickBtn').addEventListener('click', () => {
      audioFoley?.playPressDown();
      sampler.toggleMute();
      renderMusicDrawer();
    });
    const scrub = musicModal.querySelector('#mnScrubBar');
    if (scrub) {
      scrub.addEventListener('click', (ev) => {
        const rect = scrub.getBoundingClientRect();
        if (rect.width > 0) {
          sampler.seekToRatio((ev.clientX - rect.left) / rect.width);
          renderMusicDrawer();
        }
      });
    }
    musicModal.querySelectorAll('[data-play-track]').forEach((btnEl) => {
      btnEl.addEventListener('click', () => {
        audioFoley?.playPressDown();
        sampler.playTrackById(btnEl.getAttribute('data-play-track'));
        renderMusicDrawer();
      });
    });
  }

  const samplerRef = getSampler();
  if (samplerRef) {
    samplerRef.subscribe((snap) => {
      if (activeModal === 'music' && musicModal) {
        const fill = musicModal.querySelector('#mnScrubFill');
        const stat = musicModal.querySelector('#mnTimeStat');
        const nowLbl = musicModal.querySelector('#mnNowLabel');
        if (fill && snap.effectiveDurationSec > 0) {
          fill.style.width = `${Math.min(100, (snap.currentTimeSec / snap.effectiveDurationSec) * 100).toFixed(1)}%`;
        }
        if (stat) stat.textContent = `${fmtSec(snap.currentTimeSec)} / ${fmtSec(snap.effectiveDurationSec)}`;
        if (nowLbl) {
          nowLbl.textContent = snap.currentTrackTitle
            ? `当前：${snap.currentTrackTitle}`
            : (snap.lowFreqWaveActive ? '当前：低频暖波过渡陪伴中…' : '等待点播或交互渐入');
        }
      }
      if (musicTopBtn) {
        const label = snap.mode === 'direct' && snap.currentTrackTitle
          ? snap.currentTrackTitle.slice(0, 7)
          : '20首曲库';
        if (musicTopBtn.dataset.htmlKey !== label) {
          musicTopBtn.dataset.htmlKey = label;
          musicTopBtn.innerHTML = `${iconSvg('music', 12)} <span>${esc(label)}</span>`;
        }
      }
    });
  }

  if (musicTopBtn) {
    musicTopBtn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      audioFoley?.ensureContext();
      audioFoley?.playPressDown(246.94);
      activeModal === 'music' ? closeAllV32Modals() : openV32Modal('music', musicTopBtn);
    });
  }

  // =========================================================================
  // 5. TOPBAR EDITION PILL & API KEY CONFIG MODAL (`个人版 / 企业版`)
  // =========================================================================
  function syncEditionChromeUi() {
    const cfg = apiBridge.getConfig();
    const isEnt = cfg.editionMode === 'ENTERPRISE';
    if (editionTopBtn) {
      editionTopBtn.innerHTML = isEnt
        ? `${iconSvg('building', 12)} <span>企业版</span>`
        : `${iconSvg('leaf', 12)} <span>个人版</span>`;
      editionTopBtn.classList.toggle('is-on', isEnt);
      editionTopBtn.title = isEnt
        ? '当前为企业版（已开放「观测」全页数据湖、WorkID 账单与 M03 录入对齐台；点击切换为个人版）'
        : '当前为个人版（极简自用 · 隐藏企业数据湖与团队账单 · 开放 STYLE.md 语气自定义；点击切换为企业版）';
    }
    if (apiTopBtn) {
      apiTopBtn.innerHTML = cfg.hasKey
        ? `${iconSvg('key', 12)} <span>API 已配</span>`
        : `${iconSvg('key', 12)} <span>API 密钥</span>`;
    }
    document.body.dataset.edition = cfg.editionMode;
    if (window.XuanwuLadderDock?.syncPresetChips) window.XuanwuLadderDock.syncPresetChips();
  }

  if (editionTopBtn) {
    editionTopBtn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      audioFoley?.ensureContext();
      audioFoley?.playPressDown();
      apiBridge.toggleEditionMode();
    });
  }

  function renderApiModal(statusMsg = '') {
    if (!apiModal) return;
    const cfg = apiBridge.getConfig();
    const presetBtns = Object.entries(PRESETS).map(([k, p]) =>
      `<button type="button" class="gg-tab-btn ${cfg.provider === k ? 'is-active' : ''}" data-ak-preset="${k}">${esc(p.label)}</button>`
    ).join('');

    apiModal.innerHTML = `
      <div class="gg-header">
        <div>
          <div class="gg-eyebrow">外部云端模型密钥预留舱 &amp; 个人版 / 企业版正式分立（零明文外传 · 预留 SDK 已挂载）</div>
          <div class="gg-title">API 密钥填写与预留调用函数面板</div>
        </div>
        <button type="button" id="akCloseBtn" class="sp-habit-close" aria-label="关闭API配置">${iconSvg('close', 13)}</button>
      </div>

      <div class="ak-grid">
        <div class="ak-field">
          <div class="ak-label">
            <span>一 · 个人版 / 企业版视图分立（切换后「观测」全页数据湖入口实时显隐）</span>
          </div>
          <div class="gg-tabs">
            <button type="button" class="gg-tab-btn ${cfg.editionMode === 'ENTERPRISE' ? 'is-active' : ''}" data-ak-edition="ENTERPRISE">
              ${iconSvg('building', 12)} 企业版（全页数据湖 · WorkID 账单 · M03 对齐 · 统一专业语气）
            </button>
            <button type="button" class="gg-tab-btn ${cfg.editionMode === 'PERSONAL' ? 'is-active' : ''}" data-ak-edition="PERSONAL">
              ${iconSvg('leaf', 12)} 个人版（极简自用 · 隐藏企业数据湖 · 开放 STYLE.md 人设自定义）
            </button>
          </div>
        </div>

        <div class="ak-field">
          <div class="ak-label"><span>二 · 模型服务商快捷预设（默认 local_omlx，兼容 local_readonly）</span></div>
          <div class="gg-tabs">${presetBtns}</div>
          <div class="ak-label" style="margin-top:8px"><span>路由模式（与后端 cloud_route_presets.py 三档对齐）</span></div>
          <div class="gg-tabs" role="group" aria-label="模型路由模式">
            ${Object.entries(ROUTE_MODES).map(([rk, rm]) => `<button type="button" class="gg-tab-btn ${cfg.routeMode === rk ? 'is-active' : ''}" data-ak-route-mode="${rk}">${esc(rm.short)}</button>`).join('')}
          </div>
          ${remoteRouteNote ? `<div id="akRemoteRouteNote" style="font-size:11.5px;margin-top:6px;opacity:0.84">${esc(remoteRouteNote)}</div>` : '<div id="akRemoteRouteNote" style="font-size:11.5px;margin-top:6px;opacity:0.78">默认走本机常驻 local_omlx · Slot-0 零漂移（严禁浏览器直探 :8000 / :1234）</div>'}
        </div>

        <div class="ak-field">
          <div class="ak-label">
            <span>API Base URL（OpenAI 兼容网关地址）</span>
            <span style="opacity:0.58;font-size:11px">需 https://</span>
          </div>
          <input id="akBaseUrlInput" type="text" class="ak-input" value="${esc(cfg.baseUrl)}" placeholder="例如 https://api.deepseek.com/v1" />
        </div>

        <div class="ak-field">
          <div class="ak-label">
            <span>API Key（默认仅驻留当前页面会话内存 · 不写 localStorage）</span>
            <span style="opacity:0.65;font-size:11px">${cfg.hasKey ? `当前：${esc(cfg.maskedKey)} · ${esc(cfg.keyStorage)}` : '当前未填写'}</span>
          </div>
          <div class="ak-input-row">
            <input id="akKeyInput" type="password" class="ak-input" value="${esc(apiCfg.apiKey)}" placeholder="sk-..." autocomplete="off" />
            <button type="button" id="akToggleMaskBtn" class="sp-copy-pill">显/隐</button>
            <button type="button" id="akClearKeyBtn" class="sp-copy-pill">清空</button>
          </div>
        </div>

        <div class="ak-field">
          <div class="ak-label">
            <span>默认模型标识 (Model ID)</span>
            <label style="font-size:11px;cursor:pointer" title="默认关闭：密钥只在本页会话内存中，关闭页面即清除。勾选后：桌面壳写入系统 Keychain，浏览器写入本机存储。">
              <input id="akPersistChk" type="checkbox" ${cfg.persistLocal ? 'checked' : ''} /> 记住密钥到本机存储 / Tauri Keychain
            </label>
          </div>
          <input id="akModelInput" type="text" class="ak-input" value="${esc(cfg.model)}" placeholder="例如 deepseek-chat / gpt-4o / kimi-k2" />
          <div id="akKeyStorageNote" style="font-size:11.5px;margin-top:6px;opacity:0.86">密钥存放：${cfg.persistLocal ? `已显式记住（${esc(XuanwuHostTransport.secrets.capability)}）` : '仅当前会话内存（关闭页面即清除 · 任何导出文件零密钥残留）'}${cfg.legacyKeyMigrated ? ' · 已将旧版明文密钥移出 localStorage' : ''}</div>
        </div>

        <div class="ak-field">
          <div class="ak-label"><span>三 · 已预留全局前端调用接口（XuanwuApiBridge / XuanwuMcpBridge / XuanwuDataLakeBridge）</span></div>
          <div class="ak-code-preview">await window.XuanwuApiBridge.invokeChatCompletion({<br/>  prompt: "生成本周 L1-L5 训练飞轮摘要", stream: true, onDelta: (chunk) =&gt; {}<br/>}); // 另已预留 registerCallableHook / invokeHook / probeConnection</div>
        </div>
      </div>

      <div class="bd-pager-footer">
        <span id="akStatusText" style="font-size:11.5px;opacity:0.82">${esc(statusMsg || '填写后点击「保存配置」，即可供全局预留函数随时调用')}</span>
        <div style="display:flex;gap:8px">
          <button type="button" id="akProbeBtn" class="sp-copy-pill">测试预留函数</button>
          <button type="button" id="akSaveBtn" class="sp-confirm-btn" style="height:30px;padding:0 14px;font-size:12px">保存配置</button>
        </div>
      </div>
    `;

    apiModal.querySelector('#akCloseBtn').addEventListener('click', () => closeAllV32Modals());
    apiModal.querySelectorAll('[data-ak-edition]').forEach((b) => {
      b.addEventListener('click', () => {
        audioFoley?.playPressDown();
        apiBridge.setEditionMode(b.getAttribute('data-ak-edition'));
        renderApiModal(`已切换为「${apiBridge.getEditionMode() === 'ENTERPRISE' ? '企业版（观测页已开启全页数据湖）' : '个人版（已隐藏企业数据湖 · 开放 STYLE.md 自定义）'}」`);
      });
    });
    apiModal.querySelectorAll('[data-ak-preset]').forEach((b) => {
      b.addEventListener('click', () => {
        audioFoley?.playPressDown();
        const pk = normalizePresetId(b.getAttribute('data-ak-preset'));
        const pr = PRESETS[pk] || PRESETS.custom;
        apiBridge.setConfig({
          provider: pk,
          baseUrl: pr.localOnly ? '' : (pr.baseUrl || apiModal.querySelector('#akBaseUrlInput').value),
          model: pr.model || apiModal.querySelector('#akModelInput').value,
          apiKey: apiModal.querySelector('#akKeyInput').value,
          persistLocal: apiModal.querySelector('#akPersistChk').checked
        });
        renderApiModal(`已载入 ${pr.label} 默认端点与模型名`);
      });
    });
    apiModal.querySelectorAll('[data-ak-route-mode]').forEach((b) => {
      b.addEventListener('click', () => {
        audioFoley?.playPressDown();
        const rk = b.getAttribute('data-ak-route-mode');
        apiBridge.setConfig({ routeMode: rk });
        renderApiModal(`已切换路由模式为 ${rk}`);
      });
    });
    if (!remoteRouteNote && XuanwuHostTransport.mode !== 'FILE_OFFLINE_SNAPSHOT') {
      void XuanwuHostTransport.request('modelRoutePresets', { preset_id: cfg.provider, route_mode: cfg.routeMode }).then((res) => {
        if (!res.ok || !res.data || !res.data.resolved_route) return;
        const rr = res.data.resolved_route;
        remoteRouteNote = `后端路由桥接（${res.data.bridge_source || 'live'}）：${rr.active_preset_id} · ${rr.model || 'Qwen4-35B-A3B-oQ4e-mtp'} · Slot-0 ${rr.slot0_prefix_preserved ? '零漂移' : '已检查'}`;
        const el = document.getElementById('akRemoteRouteNote');
        if (el) el.textContent = remoteRouteNote;
      });
    }
    const keyInp = apiModal.querySelector('#akKeyInput');
    apiModal.querySelector('#akToggleMaskBtn').addEventListener('click', () => {
      keyInp.type = keyInp.type === 'password' ? 'text' : 'password';
    });
    apiModal.querySelector('#akClearKeyBtn').addEventListener('click', () => {
      audioFoley?.playPressDown();
      apiBridge.clearApiKey();
      renderApiModal('已从本机彻底清空 API 密钥');
    });
    apiModal.querySelector('#akSaveBtn').addEventListener('click', () => {
      audioFoley?.playPressDown();
      apiBridge.setConfig({
        baseUrl: apiModal.querySelector('#akBaseUrlInput').value.trim(),
        apiKey: keyInp.value.trim(),
        model: apiModal.querySelector('#akModelInput').value.trim(),
        persistLocal: apiModal.querySelector('#akPersistChk').checked
      });
      renderApiModal(apiCfg.persistLocal ? `已保存：密钥已显式记住至 ${XuanwuHostTransport.secrets.capability}` : '已保存：密钥仅驻留当前会话内存（未写入 localStorage）');
    });
    apiModal.querySelector('#akProbeBtn').addEventListener('click', async () => {
      audioFoley?.playPressDown();
      const statusEl = apiModal.querySelector('#akStatusText');
      if (statusEl) statusEl.textContent = '正在调用 XuanwuApiBridge.probeConnection()…';
      const r = await apiBridge.probeConnection();
      if (statusEl) statusEl.textContent = r.message || JSON.stringify(r);
    });
  }

  if (apiTopBtn) {
    apiTopBtn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      audioFoley?.ensureContext();
      audioFoley?.playPressDown(261.63);
      activeModal === 'api' ? closeAllV32Modals() : openV32Modal('api', apiTopBtn);
    });
  }

  // =========================================================================
  // 6. WP-V35-3: XUANWU_MCP_SPEC_V1 VISUAL ADMISSION DOCTOR (`#mcpConfigModalSheet`)
  // =========================================================================
  const DOCTOR_LAMP_TABLE = Object.freeze({
    PASS: { label: '通过', cls: 'is-green', tagCls: 'is-safe' },
    AMBER: { label: '琥珀待补', cls: 'is-amber', tagCls: 'is-taint' },
    REJECTED: { label: '拒绝挂载', cls: 'is-red', tagCls: 'is-danger' }
  });
  const DOCTOR_RULE_LAMP_TABLE = Object.freeze({
    PASS: { label: 'PASS', cls: 'is-green', rowCls: 'is-pass' },
    WARN: { label: 'WARN', cls: 'is-amber', rowCls: 'is-warn' },
    FAIL: { label: 'FAIL', cls: 'is-red', rowCls: 'is-fail' }
  });
  const mcpDoctorState = {
    source: 'sample:wild_web_scraper',
    manifestText: JSON.stringify(SAMPLE_PLUGIN_MANIFESTS.wild_web_scraper.manifest, null, 2),
    skillText: SAMPLE_PLUGIN_MANIFESTS.wild_web_scraper.skillMd,
    lastReport: null,
    ticketsCopied: 0
  };

  function doctorReportForServer(server) {
    return XuanwuMcpDoctor.run({ manifest: XuanwuMcpDoctor.registryEntryToManifest(server), skillMdText: '' });
  }

  function loadDoctorSample(key) {
    const sample = SAMPLE_PLUGIN_MANIFESTS[key] || SAMPLE_PLUGIN_MANIFESTS.compliant_repo_reader;
    mcpDoctorState.source = `sample:${key}`;
    mcpDoctorState.manifestText = JSON.stringify(sample.manifest, null, 2);
    mcpDoctorState.skillText = sample.skillMd || '';
  }

  function loadDoctorRegistry(id) {
    const target = mcpServers.find((s) => s.id === id);
    if (!target) return;
    mcpDoctorState.source = `registry:${id}`;
    mcpDoctorState.manifestText = JSON.stringify(XuanwuMcpDoctor.registryEntryToManifest(target), null, 2);
    mcpDoctorState.skillText = '';
  }

  function runDoctorFromState() {
    mcpDoctorState.lastReport = XuanwuMcpDoctor.run({ manifestText: mcpDoctorState.manifestText, skillMdText: mcpDoctorState.skillText });
    return mcpDoctorState.lastReport;
  }

  function ticketInputFromReport(report, extra = {}) {
    const problems = [...report.failed, ...report.warned];
    return {
      kind: 'MCP_DOCTOR',
      receiptId: extra.receiptId || `DOCTOR-${String(report.pluginId).toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 16) || 'LOCAL'}`,
      pluginId: report.pluginId,
      toolName: extra.toolName || ((report.manifest && report.manifest.tools && report.manifest.tools[0] && report.manifest.tools[0].name) || '-'),
      faultCode: (report.failed[0] && report.failed[0].faultCode) || 'MCP_SCHEMA_CONFORMANCE_REJECTED',
      sourceLabel: extra.sourceLabel || `Portal v3.6 前端 ${XuanwuMcpDoctor.spec} 体检（${report.counts.FAIL} 红 / ${report.counts.WARN} 琥珀）`,
      omLineage: { messageId: 'om_(体检未关联消息)', toolCallId: extra.toolName || '-', tokens: { prompt: 0, completion: 0, cached: 0 } },
      violations: problems.map((r) => ({ id: r.id, contract: r.contract, detail: r.detail, fixHint: r.fixHint, faultCode: r.faultCode }))
    };
  }

  async function copyTicketForCurrentReport() {
    const report = mcpDoctorState.lastReport || runDoctorFromState();
    const rec = await XuanwuMcpDoctor.copyAiRepairTicket(ticketInputFromReport(report));
    mcpDoctorState.ticketsCopied += 1;
    return rec;
  }

  async function copyTicketForServer(id) {
    const target = mcpServers.find((s) => s.id === id);
    const report = doctorReportForServer(target || {});
    const rec = await XuanwuMcpDoctor.copyAiRepairTicket(ticketInputFromReport(report, { sourceLabel: `已登记插件 ${target ? target.name : id}` }));
    mcpDoctorState.ticketsCopied += 1;
    return rec;
  }

  runDoctorFromState();

  function renderMcpModal(statusMsg = '') {
    if (!mcpModal) return;
    const list = mcpBridge.listServers();
    const listHtml = list.map((s) => {
      const edLbl = { BOTH: '个人版 + 企业版', ENTERPRISE: '仅企业版', PERSONAL: '仅个人版' }[s.edition] || '个人版 + 企业版';
      const rep = doctorReportForServer(s);
      const lamp = DOCTOR_LAMP_TABLE[rep.overall];
      return `
        <div class="mcp-row-card ${s.enabled ? 'is-enabled' : ''}" data-mcp-row="${esc(s.id)}" data-doctor-overall="${rep.overall}">
          <div class="mcp-row-main">
            <div class="mcp-row-top">
              <span class="xw-doc-lamp ${lamp.cls}" aria-hidden="true"></span>
              <strong>${esc(s.name)}</strong>
              <span class="mcp-tag">${esc(s.transport)}</span>
              <span class="mcp-tag">${edLbl}</span>
              ${s.m03ReadonlySandbox ? '<span class="mcp-tag is-safe">M03 只读沙箱</span>' : ''}
              ${s.webTaintedTag ? '<span class="mcp-tag is-taint">WEB_TAINTED 标记</span>' : ''}
              <span class="mcp-tag ${lamp.tagCls}">体检 ${lamp.label} · ${rep.counts.FAIL} 红 / ${rep.counts.WARN} 琥珀</span>
            </div>
            <div class="mcp-row-ep">${esc(s.endpoint)}</div>
            <div class="mcp-row-tools">预留工具映射：${esc((s.reservedTools || []).join(' · '))}</div>
          </div>
          <div class="mcp-row-actions">
            <button type="button" class="sp-copy-pill" data-mcp-toggle="${esc(s.id)}">${s.enabled ? '已预挂载' : '休眠待命'}</button>
            <button type="button" class="sp-copy-pill" data-mcp-doctor="${esc(s.id)}">载入体检</button>
            ${rep.overall === 'REJECTED' ? `<button type="button" class="sp-copy-pill xw-ai-ticket-btn" data-mcp-ticket="${esc(s.id)}">${iconSvg('copy', 11)} 一键复制 AI 排障工单</button>` : ''}
          </div>
        </div>
      `;
    }).join('');

    const report = mcpDoctorState.lastReport;
    const overallLamp = report ? DOCTOR_LAMP_TABLE[report.overall] : null;
    const resultsHtml = report
      ? report.results.map((r) => {
        const lp = DOCTOR_RULE_LAMP_TABLE[r.level];
        return `
          <div class="xw-doc-rule ${lp.rowCls}" data-rule-id="${esc(r.id)}" data-rule-level="${r.level}">
            <span class="xw-doc-lamp ${lp.cls}" aria-hidden="true"></span>
            <span class="xw-doc-contract">${esc(r.contract)}</span>
            <div class="xw-doc-rule-main">
              <div class="xw-doc-rule-title">${esc(r.title)} <span class="xw-doc-rule-lv">${lp.label}</span></div>
              <div class="xw-doc-rule-detail">${esc(r.detail)}</div>
            </div>
          </div>`;
      }).join('')
      : '<div class="xw-doc-empty">点选上方插件清单或粘贴 xuanwu_mcp.json / SKILL.md 后点击「运行契约体检」，逐项核验 XUANWU_MCP_SPEC_V1。</div>';

    const sourceChips = [
      ...Object.entries(SAMPLE_PLUGIN_MANIFESTS).map(([k, v]) => `<button type="button" class="gg-tab-btn ${mcpDoctorState.source === `sample:${k}` ? 'is-active' : ''}" data-doctor-sample="${esc(k)}">${esc(v.label)}</button>`),
      ...list.map((s) => `<button type="button" class="gg-tab-btn ${mcpDoctorState.source === `registry:${s.id}` ? 'is-active' : ''}" data-mcp-doctor="${esc(s.id)}">${esc(s.name.split(' (')[0])}</button>`)
    ].join('');

    mcpModal.innerHTML = `
      <div class="gg-header">
        <div>
          <div class="gg-eyebrow">WP-V35-3 · XUANWU_MCP_SPEC_V1 准入体检台 · C_L1..L5 ∩ C_Workspace ∩ C_Tessera · M03 只读沙箱 · WEB_TAINTED 隔离</div>
          <div class="gg-title">MCP 协议准入与 SKILL.md 可视化体检器</div>
        </div>
        <button type="button" id="mcpCloseBtn" class="sp-habit-close" aria-label="关闭MCP配置舱">${iconSvg('close', 13)}</button>
      </div>

      <div class="xw-doc-console">
        <div class="ak-label" style="margin-bottom:6px"><span>一 · 点选插件清单或粘贴文本</span><span style="font-size:11.5px">规则 ${XuanwuMcpDoctor.rules.length} 条 · 纯前端表驱动 · 零子进程</span></div>
        <div class="gg-tabs xw-doc-sources">${sourceChips}</div>
        <div class="xw-doc-inputs">
          <label class="xw-doc-field">
            <span>xuanwu_mcp.json 清单</span>
            <textarea id="mcpDoctorManifestInput" class="ak-input xw-doc-textarea" spellcheck="false" placeholder='{"schema": "XUANWU_MCP_MANIFEST_V1", "plugin_id": "...", ...}'>${esc(mcpDoctorState.manifestText)}</textarea>
          </label>
          <label class="xw-doc-field">
            <span>SKILL.md（可选）</span>
            <textarea id="mcpDoctorSkillInput" class="ak-input xw-doc-textarea" spellcheck="false" placeholder="---&#10;name: my_plugin&#10;description: ...&#10;m03_readonly_sandbox: true&#10;---">${esc(mcpDoctorState.skillText)}</textarea>
          </label>
        </div>
        <div class="xw-doc-actions">
          <span id="mcpDoctorOverall" class="mcp-tag ${overallLamp ? overallLamp.tagCls : ''}" data-overall="${report ? report.overall : 'IDLE'}">${report ? `${esc(report.pluginId)} · 总评 ${overallLamp.label} · ${report.counts.PASS} 绿 / ${report.counts.WARN} 琥珀 / ${report.counts.FAIL} 红` : '待体检'}</span>
          <div style="display:flex;gap:8px;margin-left:auto">
            ${report && report.overall !== 'PASS' ? `<button type="button" id="mcpDoctorCopyTicketBtn" class="sp-copy-pill xw-ai-ticket-btn">${iconSvg('copy', 12)} 一键复制 AI 排障工单</button>` : ''}
            <button type="button" id="mcpDoctorRunBtn" class="sp-confirm-btn" style="height:30px;padding:0 14px;font-size:12.5px">运行契约体检</button>
          </div>
        </div>
        <div id="mcpDoctorResults" class="xw-doc-results">${resultsHtml}</div>
      </div>

      <div class="ak-label" style="margin:12px 0 6px"><span>二 · 已登记 MCP 插件（逐个体检 · 未通过可一键生成排障工单）</span></div>
      <div class="mcp-list-wrap">${listHtml}</div>

      <details class="mcp-add-box">
        <summary class="ak-label" style="cursor:pointer"><span>新增预留 MCP Server 槽位</span><span style="font-size:11.5px">支持 stdio / Streamable HTTP / SSE</span></summary>
        <div class="mcp-form-grid" style="margin-top:6px">
          <input id="mcpNameInput" type="text" class="ak-input" placeholder="名称（如：Notion 只读知识库）" />
          <select id="mcpTransportSelect" class="ak-input">
            <option value="stdio">stdio（本地子进程）</option>
            <option value="Streamable HTTP">Streamable HTTP</option>
            <option value="SSE">SSE（事件流）</option>
          </select>
          <select id="mcpEditionSelect" class="ak-input">
            <option value="BOTH">适用：个人版 + 企业版</option>
            <option value="ENTERPRISE">适用：仅企业版</option>
            <option value="PERSONAL">适用：仅个人版</option>
          </select>
          <input id="mcpEndpointInput" type="text" class="ak-input" style="grid-column:1 / -1" placeholder="启动命令或 URL（如：https://mcp.example.com/v1 或 npx -y ...）" />
        </div>
        <div class="mcp-form-foot">
          <div style="display:flex;gap:14px;font-size:12px;flex-wrap:wrap">
            <label style="cursor:pointer"><input id="mcpSandboxChk" type="checkbox" checked /> 强制 M03 只读沙箱</label>
            <label style="cursor:pointer"><input id="mcpTaintChk" type="checkbox" checked /> 外网返回打标 WEB_TAINTED（禁写记忆/技能）</label>
          </div>
          <button type="button" id="mcpRegisterBtn" class="sp-copy-pill">+ 登记预留槽位</button>
        </div>
      </details>

      <div class="bd-pager-footer">
        <span id="mcpStatusText" style="font-size:12px">${esc(statusMsg || `当前已登记 ${list.length} 个 MCP 插件 · 体检规则对齐后端 xuanwu_mcp_doctor.py（零触碰本机 :8000 / :1234）`)}</span>
        <span style="font-size:11.5px">SDK：listServers / registerServer / runDoctor / copyAiTicket</span>
      </div>
    `;

    mcpModal.querySelector('#mcpCloseBtn').addEventListener('click', () => closeAllV32Modals());
    mcpModal.querySelectorAll('[data-mcp-toggle]').forEach((b) => {
      b.addEventListener('click', () => {
        audioFoley?.playPressDown();
        mcpBridge.toggleServer(b.getAttribute('data-mcp-toggle'));
      });
    });
    mcpModal.querySelectorAll('[data-doctor-sample]').forEach((b) => {
      b.addEventListener('click', () => {
        audioFoley?.playPressDown(261.63);
        loadDoctorSample(b.getAttribute('data-doctor-sample'));
        runDoctorFromState();
        renderMcpModal(`已载入样例并完成体检：${mcpDoctorState.lastReport.pluginId}`);
      });
    });
    mcpModal.querySelectorAll('[data-mcp-doctor]').forEach((b) => {
      b.addEventListener('click', () => {
        audioFoley?.playPressDown(293.66);
        loadDoctorRegistry(b.getAttribute('data-mcp-doctor'));
        runDoctorFromState();
        renderMcpModal(`已载入登记插件并完成体检：${mcpDoctorState.lastReport.pluginId}`);
      });
    });
    mcpModal.querySelectorAll('[data-mcp-ticket]').forEach((b) => {
      b.addEventListener('click', async () => {
        audioFoley?.playPressDown(329.63);
        const rec = await copyTicketForServer(b.getAttribute('data-mcp-ticket'));
        const st = mcpModal.querySelector('#mcpStatusText');
        if (st) st.textContent = `已复制 AI 排障工单（${rec.bytes.toLocaleString()} 字符 · ${rec.channel}）· 可直接粘贴给 Claude / Gemini / Cursor`;
      });
    });
    mcpModal.querySelector('#mcpDoctorRunBtn').addEventListener('click', () => {
      audioFoley?.playPressDown(246.94);
      mcpDoctorState.manifestText = mcpModal.querySelector('#mcpDoctorManifestInput').value;
      mcpDoctorState.skillText = mcpModal.querySelector('#mcpDoctorSkillInput').value;
      mcpDoctorState.source = 'manual';
      runDoctorFromState();
      renderMcpModal(`体检完成：${mcpDoctorState.lastReport.pluginId} · 总评 ${DOCTOR_LAMP_TABLE[mcpDoctorState.lastReport.overall].label}`);
    });
    mcpModal.querySelector('#mcpDoctorCopyTicketBtn')?.addEventListener('click', async () => {
      audioFoley?.playPressDown(329.63);
      const rec = await copyTicketForCurrentReport();
      const st = mcpModal.querySelector('#mcpStatusText');
      if (st) st.textContent = `已复制 AI 排障工单（${rec.bytes.toLocaleString()} 字符 · ${rec.channel}）· 可直接粘贴给 Claude / Gemini / Cursor`;
    });
    mcpModal.querySelector('#mcpRegisterBtn').addEventListener('click', () => {
      audioFoley?.playPressDown();
      const r = mcpBridge.registerServer({
        name: mcpModal.querySelector('#mcpNameInput').value,
        transport: mcpModal.querySelector('#mcpTransportSelect').value,
        edition: mcpModal.querySelector('#mcpEditionSelect').value,
        endpoint: mcpModal.querySelector('#mcpEndpointInput').value,
        m03ReadonlySandbox: mcpModal.querySelector('#mcpSandboxChk').checked,
        webTaintedTag: mcpModal.querySelector('#mcpTaintChk').checked,
        enabled: true
      });
      if (!r.ok) {
        const st = mcpModal.querySelector('#mcpStatusText');
        if (st) st.textContent = '请填写 MCP Server 名称与启动命令/URL 后再登记';
      }
    });
  }

  // =========================================================================
  // 7. SUBPAGE DYNAMIC CONTROLS (`20首选曲`, `数据湖全页`, `MCP 插件舱`)
  // =========================================================================
  function applyObserveLiveMetrics(liveObj) {
    if (!liveObj || typeof liveObj !== 'object' || !dataLakeBridge) return;
    dataLakeBridge.ingestSnapshot({
      observedAt: liveObj.observedAt || new Date().toTimeString().slice(0, 8),
      sourceMode: 'live-readonly',
      servicePhase: liveObj.servicePhase || 'LISTENING',
      heldCount: liveObj.heldCount ?? 0,
      shardCount: liveObj.shardCount ?? 37,
      appliedEvents: liveObj.appliedEvents ?? 0,
      executionEvents: liveObj.executionEvents ?? 2763
    });
  }

  function syncSubpageDynamicButtons() {
    const snap = window.__XW_V28_DEBUG ? window.__XW_V28_DEBUG.getSnapshot() : null;
    const modId = snap && snap.inSubpage && snap.subpageState ? snap.subpageState.moduleId : null;
    const centerControls = document.querySelector('#subpageOverlay .sp-center-controls');
    const topRight = document.querySelector('#subpageOverlay .sp-top-right');

    // A. Mount `20首选曲` in every subpage top-right bar
    if (modId && topRight && !topRight.querySelector('#spMusicSelectorMiniBtn')) {
      const mBtn = document.createElement('button');
      mBtn.id = 'spMusicSelectorMiniBtn';
      mBtn.type = 'button';
      mBtn.className = 'sp-glass-pill sp-mini-util-pill';
      mBtn.title = '打开 20 首原创配乐选曲台与 6x30.000s 无缝自然声景舱';
      mBtn.innerHTML = `${iconSvg('music', 12)} <span>20首选曲</span>`;
      mBtn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        audioFoley?.ensureContext();
        audioFoley?.playPressDown(246.94);
        activeModal === 'music' ? closeAllV32Modals() : openV32Modal('music', mBtn);
      });
      const compBtn = topRight.querySelector('#spCompanionBtn');
      topRight.insertBefore(mBtn, compBtn || topRight.firstChild);
    }

    if (!centerControls) return;

    // WP-V35-5: zero else-if dynamic pill table -> { wanted(), build() }; reconcile = mount | unmount | keep
    const DYNAMIC_PILL_TABLE = [
      {
        id: 'spMcpCabinBtn',
        wanted: () => modId === 'connect',
        build: () => {
          const btn = document.createElement('button');
          btn.id = 'spMcpCabinBtn';
          btn.type = 'button';
          btn.className = 'sp-glass-pill sp-habit-pill';
          btn.title = '打开 MCP 协议准入体检台（XUANWU_MCP_SPEC_V1 · M03 只读沙箱与外网污点护栏 · 一键复制 AI 排障工单）';
          btn.innerHTML = `
            <span class="sp-habit-ring" aria-hidden="true">${iconSvg('stethoscope', 12)}</span>
            <span>MCP 体检台</span>
            <span class="sp-pearl-dot" aria-hidden="true"></span>
          `;
          btn.addEventListener('click', (ev) => {
            ev.stopPropagation();
            audioFoley?.ensureContext();
            audioFoley?.playPressDown(293.66);
            activeModal === 'mcp' ? closeAllV32Modals() : openV32Modal('mcp', btn);
          });
          return btn;
        }
      }
    ];
    const RECONCILE_ACTIONS = {
      mount: (row) => centerControls.appendChild(row.build()),
      unmount: (row, existing) => existing.remove(),
      keep: () => {}
    };
    DYNAMIC_PILL_TABLE.forEach((row) => {
      const existing = centerControls.querySelector(`#${row.id}`);
      const want = row.wanted();
      const action = (want && !existing) ? 'mount' : ((!want && existing) ? 'unmount' : 'keep');
      RECONCILE_ACTIONS[action](row, existing);
    });
  }

  // =========================================================================
  // 8. 09:08 / 21:08 TURTLE WORLDVIEW LORE EASTER EGG (`记忆` BOTTOM — 100% VERBATIM PRESERVED)
  // =========================================================================
  const loreZone = document.getElementById('spTurtleLoreZone');
  const sim908Btn = document.getElementById('sim908LoreBtn');
  let simulate908 = false;
  let lorePinned = false;
  let loreGliding = false;
  let loreGlideFadeTimer = null;
  let currentFragIdx = Math.floor(Math.random() * TURTLE_LORE_FRAGMENTS.length);
  let wasInMemoryWindow = false;

  function isNineOhEightNow() {
    if (simulate908) return true;
    const d = new Date();
    const h = d.getHours();
    const m = d.getMinutes();
    return (h === 9 || h === 21) && m === 8;
  }

  function pickRandomFragment(excludeCurrent = false) {
    if (TURTLE_LORE_FRAGMENTS.length <= 1) return 0;
    let next = Math.floor(Math.random() * TURTLE_LORE_FRAGMENTS.length);
    if (excludeCurrent && next === currentFragIdx) {
      next = (next + 1) % TURTLE_LORE_FRAGMENTS.length;
    }
    currentFragIdx = next;
    return currentFragIdx;
  }

  function syncSim908BtnUi() {
    if (!sim908Btn) return;
    sim908Btn.innerHTML = simulate908
      ? `${iconSvg('turtle', 12)} 9:08 逆熵彩蛋时辰模拟：已开启（去「记忆」页滑动鼠标体验）`
      : `${iconSvg('turtle', 12)} 模拟 09:08 / 21:08 逆熵小乌龟彩蛋时辰`;
    sim908Btn.classList.toggle('is-selected', simulate908);
  }

  function renderLoreCard() {
    if (!loreZone) return;
    const frag = TURTLE_LORE_FRAGMENTS[currentFragIdx] || TURTLE_LORE_FRAGMENTS[0];
    const parasHtml = frag.paragraphs.map((p) => `<p>${esc(p)}</p>`).join('');
    const clockTag = simulate908 ? '09:08 / 21:08 时辰预览已唤醒' : '9:08 逆熵时辰记忆共鸣';

    loreZone.innerHTML = `
      <div class="tl-whisper-seed">${iconSvg('turtle', 12)} ${esc(clockTag)} · 滑动鼠标浮现逆熵残章</div>
      <div class="tl-scroll-card" id="tlScrollCard">
        <div class="tl-worldview-bar">
          <span>${esc(TURTLE_WORLDVIEW_META.badge)} · ${esc(TURTLE_WORLDVIEW_META.inscription)}</span>
          <div style="display:flex;gap:6px;align-items:center">
            <button type="button" id="tlNextFragBtn" class="sp-copy-pill" style="height:22px;padding:0 9px;font-size:10.5px">↻ 换一段残章</button>
            ${lorePinned ? '<button type="button" id="tlUnpinBtn" class="sp-copy-pill" style="height:22px;padding:0 9px;font-size:10.5px">释回纸底</button>' : ''}
          </div>
        </div>
        <div class="tl-title-row">
          <strong class="tl-frag-title">${esc(frag.title)}</strong>
          <span class="tl-recorder">${esc(frag.recorder)}</span>
        </div>
        <div class="tl-novel-body">${parasHtml}</div>
        <div class="tl-foot-bar">
          <span id="tlPinHintText">${esc(lorePinned ? TURTLE_WORLDVIEW_META.hint_pinned : TURTLE_WORLDVIEW_META.hint_sliding)}</span>
          <span>随机残章 ${currentFragIdx + 1} / ${TURTLE_LORE_FRAGMENTS.length}</span>
        </div>
      </div>
    `;

    const nextBtn = loreZone.querySelector('#tlNextFragBtn');
    if (nextBtn) {
      nextBtn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        audioFoley?.playPressDown();
        pickRandomFragment(true);
        renderLoreCard();
      });
    }
    const unpinBtn = loreZone.querySelector('#tlUnpinBtn');
    if (unpinBtn) {
      unpinBtn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        audioFoley?.playPressDown();
        lorePinned = false;
        loreGliding = false;
        syncLoreZoneState();
      });
    }
  }

  function syncLoreZoneState() {
    if (!loreZone) return;
    const snap = window.__XW_V28_DEBUG ? window.__XW_V28_DEBUG.getSnapshot() : null;
    const inMemory = Boolean(snap && snap.inSubpage && snap.subpageState && snap.subpageState.moduleId === 'memory');
    const activeWindow = inMemory && (isNineOhEightNow() || lorePinned);

    if (!inMemory) {
      lorePinned = false;
      loreGliding = false;
      if (loreGlideFadeTimer !== null) {
        clearTimeout(loreGlideFadeTimer);
        loreGlideFadeTimer = null;
      }
    }
    if (activeWindow && !wasInMemoryWindow) {
      pickRandomFragment(false);
      renderLoreCard();
    }
    wasInMemoryWindow = activeWindow;

    loreZone.classList.toggle('is-dormant-clock', !activeWindow);
    loreZone.classList.toggle('is-gliding', activeWindow && loreGliding && !lorePinned);
    loreZone.classList.toggle('is-pinned', activeWindow && lorePinned);
    const hintEl = loreZone.querySelector('#tlPinHintText');
    if (hintEl) hintEl.textContent = lorePinned ? TURTLE_WORLDVIEW_META.hint_pinned : TURTLE_WORLDVIEW_META.hint_sliding;
  }

  window.addEventListener('pointermove', () => {
    const snap = window.__XW_V28_DEBUG ? window.__XW_V28_DEBUG.getSnapshot() : null;
    const inMemory = Boolean(snap && snap.inSubpage && snap.subpageState && snap.subpageState.moduleId === 'memory');
    if (!inMemory || (!isNineOhEightNow() && !lorePinned)) return;
    if (loreZone && !loreZone.innerHTML.trim()) renderLoreCard();
    if (!lorePinned) {
      loreGliding = true;
      syncLoreZoneState();
      if (loreGlideFadeTimer !== null) clearTimeout(loreGlideFadeTimer);
      loreGlideFadeTimer = window.setTimeout(() => {
        if (!lorePinned) {
          loreGliding = false;
          syncLoreZoneState();
        }
      }, 2800);
    }
  }, { passive: true });

  function toggleLorePinOnDblClick(ev) {
    const snap = window.__XW_V28_DEBUG ? window.__XW_V28_DEBUG.getSnapshot() : null;
    const inMemory = Boolean(snap && snap.inSubpage && snap.subpageState && snap.subpageState.moduleId === 'memory');
    if (!inMemory || (!isNineOhEightNow() && !lorePinned)) return;
    if (ev.target && ev.target.closest && ev.target.closest('button')) return;
    if (loreZone && !loreZone.innerHTML.trim()) renderLoreCard();
    lorePinned = !lorePinned;
    loreGliding = lorePinned;
    if (loreGlideFadeTimer !== null) {
      clearTimeout(loreGlideFadeTimer);
      loreGlideFadeTimer = null;
    }
    audioFoley?.playPressDown();
    renderLoreCard();
    syncLoreZoneState();
  }

  if (loreZone) loreZone.addEventListener('dblclick', toggleLorePinOnDblClick);
  window.addEventListener('dblclick', (ev) => {
    if (loreZone && !loreZone.contains(ev.target)) {
      if (ev.clientY >= window.innerHeight * 0.56) toggleLorePinOnDblClick(ev);
    }
  });

  if (sim908Btn) {
    sim908Btn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      audioFoley?.playPressDown();
      simulate908 = !simulate908;
      syncSim908BtnUi();
      syncLoreZoneState();
    });
  }

  syncEditionChromeUi();
  syncSim908BtnUi();
  renderLoreCard();
  syncLoreZoneState();

  // Observe BOTH `#subpageOverlay` AND `.sp-topbar` so async readonly refreshes never wipe dynamic pills!
  const subOverlay = document.getElementById('subpageOverlay');
  if (subOverlay) {
    const mo = new MutationObserver(() => {
      syncSubpageDynamicButtons();
      syncLoreZoneState();
    });
    mo.observe(subOverlay, { childList: true, attributes: true, attributeFilter: ['class'] });
    const topBarNode = subOverlay.querySelector('.sp-topbar');
    if (topBarNode) mo.observe(topBarNode, { childList: true });
  }

  window.setInterval(() => {
    syncLoreZoneState();
  }, 15000);

  if (window.__XW_V28_DEBUG) {
    Object.assign(window.__XW_V28_DEBUG, {
      openMusicSelector: (trEl = null) => { openV32Modal('music', trEl); return true; },
      openApiConfig: (trEl = null) => { openV32Modal('api', trEl); return true; },
      openMcpCabin: (trEl = null) => { openV32Modal('mcp', trEl); return true; },
      openDataLake: (tab = 'overview', trEl = null) => dataLakeBridge ? dataLakeBridge.open(tab, trEl) : false,
      closeDataLake: (immediate = false) => dataLakeBridge ? dataLakeBridge.close(immediate) : false,
      closeV32Modals: closeAllV32Modals,
      applyObserveLiveMetrics,
      runMcpDoctorSample: (key = 'wild_web_scraper') => {
        loadDoctorSample(key);
        const rep = runDoctorFromState();
        if (activeModal === 'mcp') renderMcpModal(`体检完成：${rep.pluginId}`);
        return { overall: rep.overall, counts: rep.counts, failed: rep.failed.map((r) => r.id), warned: rep.warned.map((r) => r.id) };
      },
      copyMcpDoctorTicket: async () => {
        const rec = await copyTicketForCurrentReport();
        return { bytes: rec.bytes, channel: rec.channel, markdown: rec.markdown };
      },
      copyMcpServerTicket: async (id) => {
        const rec = await copyTicketForServer(id);
        return { bytes: rec.bytes, channel: rec.channel, markdown: rec.markdown };
      },
      getMcpDoctorState: () => ({
        source: mcpDoctorState.source,
        overall: mcpDoctorState.lastReport ? mcpDoctorState.lastReport.overall : null,
        counts: mcpDoctorState.lastReport ? mcpDoctorState.lastReport.counts : null,
        ruleCount: XuanwuMcpDoctor.rules.length,
        ticketsCopied: mcpDoctorState.ticketsCopied,
        serverVerdicts: mcpServers.map((s) => ({ id: s.id, overall: doctorReportForServer(s).overall }))
      }),
      setSimulate908: (val) => {
        simulate908 = Boolean(val);
        syncSim908BtnUi();
        syncLoreZoneState();
        return simulate908;
      },
      getV32State: () => ({
        activeModal,
        dataLakeOpen: Boolean(dataLakeBridge && dataLakeBridge.isOpen()),
        editionMode,
        hasMcpBtnInConnect: Boolean(document.getElementById('spMcpCabinBtn')),
        simulate908,
        isNineOhEight: isNineOhEightNow(),
        lorePinned,
        loreGliding,
        loreVisible: Boolean(loreZone && !loreZone.classList.contains('is-dormant-clock')),
        currentLoreFragmentId: TURTLE_LORE_FRAGMENTS[currentFragIdx]?.id || null,
        apiBridge: apiBridge.getConfig(),
        mcp: mcpBridge.getSnapshot(),
        audio: getSampler() ? getSampler().getSnapshot() : null
      })
    });
  }
}
