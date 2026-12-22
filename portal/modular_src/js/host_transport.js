/**
 * Xuanwu AI Portal v3.5 — WP-V35-5 Zero-elif Table-Driven Host Transport (`XuanwuHostTransport`)
 *
 * One adapter table unifies every data request, secret read/write and export action across the
 * three runtime hosts the portal can live in:
 *
 *   1. TAURI_IPC              -> Tauri v2 desktop shell (`window.__TAURI_INTERNALS__.invoke`)
 *   2. HTTP_LOOPBACK_BRIDGE   -> same-origin read-only preview server (`serve_local_readonly.mjs`, :8765)
 *   3. FILE_OFFLINE_SNAPSHOT  -> standalone offline single-file HTML opened via `file://`
 *
 * Invariants:
 *   - GET-only data plane (the loopback server answers POST with 405 anyway).
 *   - Hard block on any URL that targets the resident inference ports :8000 / :1234.
 *   - Zero branch chains: mode detection, routing and actions are pure table lookups.
 *   - No secrets ever leave this module except through the explicit `secrets.*` API.
 */

export const HOST_MODES = Object.freeze({
  TAURI_IPC: 'TAURI_IPC',
  HTTP_LOOPBACK_BRIDGE: 'HTTP_LOOPBACK_BRIDGE',
  FILE_OFFLINE_SNAPSHOT: 'FILE_OFFLINE_SNAPSHOT'
});

const FORBIDDEN_RESIDENT_PORT_RE = /^(?:[a-z]+:)?\/\/(?:127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\])(?::(?:8000|1234))(?:[/?#]|$)/i;

// Ordered detector table: first truthy test wins (last row is the unconditional offline catch-all).
const MODE_DETECTOR_TABLE = Object.freeze([
  { mode: HOST_MODES.TAURI_IPC, test: (w) => Boolean(w && w.__TAURI_INTERNALS__ && typeof w.__TAURI_INTERNALS__.invoke === 'function') },
  { mode: HOST_MODES.HTTP_LOOPBACK_BRIDGE, test: (w) => Boolean(w && w.location && /^https?:$/.test(w.location.protocol)) },
  { mode: HOST_MODES.FILE_OFFLINE_SNAPSHOT, test: () => true }
]);

// Generated from host_commands_v1.json. build.rs rejects any projection drift.
const hostSchema = {"schema":1,"window":"main","frame":"main","host":"127.0.0.1","port":"active_listener","navigation":["/index.html"],"ipc":["/index.html"],"unknown":"reject","commands":[{"key":"readonlyGet","name":"xuanwu_readonly_get","permission":"allow-xuanwu-readonly-get","args":{"route":"string","params":"object?"},"success":"route","failure":["reject","object.ok=false"],"handler":"xuanwu_readonly_get","effect":"route"},{"key":"keychainGet","name":"xuanwu_keychain_get","permission":"allow-xuanwu-keychain-get","args":{"service":"string","account":"string"},"success":"string","failure":["reject","empty_string"],"handler":"xuanwu_keychain_get","effect":"read"},{"key":"keychainSet","name":"xuanwu_keychain_set","permission":"allow-xuanwu-keychain-set","args":{"service":"string","account":"string","value":"string"},"success":"true","failure":["reject","false"],"handler":"xuanwu_keychain_set","effect":"write"},{"key":"keychainDelete","name":"xuanwu_keychain_delete","permission":"allow-xuanwu-keychain-delete","args":{"service":"string","account":"string"},"success":"true","failure":["reject","false"],"handler":"xuanwu_keychain_delete","effect":"write"},{"key":"exportFile","name":"xuanwu_export_file","permission":"allow-xuanwu-export-file","args":{"filename":"string","content":"string","mime":"string?"},"success":"object","failure":["reject","object.ok=false"],"handler":"xuanwu_export_file","effect":"write"},{"key":"subscribeLiveState","name":"xuanwu_live_state_subscribe","permission":"allow-xuanwu-live-state-subscribe","args":{"params":"object?"},"success":"object","failure":["reject","object.ok=false"],"handler":"xuanwu_live_state_subscribe","effect":"read"},{"key":"updaterCheck","name":"xuanwu_updater_check","permission":"allow-xuanwu-updater-check","args":{"payload":"object"},"success":"object","failure":["reject","object.ok=false"],"handler":"xuanwu_updater_check","effect":"read"},{"key":"updaterApplyFast","name":"xuanwu_updater_apply_fast","permission":"allow-xuanwu-updater-apply-fast","args":{"payload":"object"},"success":"object","failure":["reject","object.ok=false"],"handler":"xuanwu_updater_apply_fast","effect":"write"},{"key":"updaterRollback","name":"xuanwu_updater_rollback","permission":"allow-xuanwu-updater-rollback","args":{"payload":"object"},"success":"object","failure":["reject","object.ok=false"],"handler":"xuanwu_updater_rollback","effect":"write"},{"key":"memoryMdSaveUserEdit","name":"xuanwu_memory_md_save_user_edit","permission":"allow-xuanwu-memory-md-save-user-edit","args":{"payload":"object"},"success":"object","failure":["reject","object.ok=false"],"handler":"xuanwu_memory_md_save_user_edit","effect":"write"}],"routes":[{"key":"liveCursor","path":"/api/readonly/live-cursor","effect":"read","handler":"bridge_or_index"},{"key":"dialogueState","path":"/api/readonly/dialogue-state","effect":"read","handler":"bridge_or_index"},{"key":"memoryState","path":"/api/readonly/memory-state","effect":"read","handler":"bridge_or_index"},{"key":"taskState","path":"/api/readonly/task-state","effect":"read","handler":"bridge_or_index"},{"key":"skillState","path":"/api/readonly/skill-state","effect":"read","handler":"bridge_or_index"},{"key":"observeState","path":"/api/readonly/observe-state","effect":"read","handler":"bridge_or_index"},{"key":"connectState","path":"/api/readonly/connect-state","effect":"read","handler":"bridge_or_index"},{"key":"weeklyReportState","path":"/api/readonly/weekly-report-state","effect":"read","handler":"bridge_or_index"},{"key":"fltLineage","path":"/api/readonly/flt-lineage","effect":"read","handler":"bridge_or_index"},{"key":"weeklyHtmlLive","path":"/api/bridge/v1/workspace/weekly-html/live","effect":"read","handler":"bridge_or_index"},{"key":"weeklyLiveStateSse","path":"/api/bridge/v1/reports/live-state","effect":"read","handler":"bridge_or_index"},{"key":"updaterStatus","path":"/api/bridge/v1/system/update/status","effect":"read","handler":"native"},{"key":"modelRoutePresets","path":"/api/bridge/v1/system/model-routes/presets","effect":"read","handler":"bridge_or_index"},{"key":"personalEmbeddingHealth","path":"/api/personal/embedding-health","effect":"read","handler":"native"},{"key":"personalSaveOnboarding","path":"/api/personal/onboarding-save","effect":"write","handler":"native"},{"key":"personalFeishuHandshake","path":"/api/personal/feishu-handshake","effect":"control","handler":"native"},{"key":"personalSelfCheck","path":"/api/personal/selfcheck","effect":"control","handler":"native"},{"key":"personalOnboardingState","path":"/api/personal/onboarding-state","effect":"read","handler":"native"},{"key":"personalResetCache","path":"/api/personal/reset-cache","effect":"control","handler":"native","params":{"mode":"reset-keep-ledger"}}],"envelope":{"reject":"IPC rejected, invalid arguments, unknown command or route, or untrusted origin","object":"ok=true on success, ok=false on failure","route":"native returns a business object, bridge returns the original object or array; no fabricated response","failure":"ok=false and reason or cancelled for business failures","optional":"type? may be omitted","request":"transport.ok records delivery, data.ok records native business outcome"},"credentials":{"service":"ai.xuanwu.personal.credentials","accounts":["feishu_app_secret","model_api_key"]},"transport_origin":"http://127.0.0.1:<bound_port>","aliases":{"personalResetEnv":"personalResetCache"},"route_effect_table":{"READ_ROUTES":["liveCursor","dialogueState","memoryState","taskState","skillState","observeState","connectState","weeklyReportState","fltLineage","weeklyHtmlLive","weeklyLiveStateSse","updaterStatus","modelRoutePresets","personalEmbeddingHealth","personalOnboardingState"],"MUTATE_MAIN_WINDOW_ROUTES":["personalSaveOnboarding","personalFeishuHandshake","personalSelfCheck","personalResetCache"]}};
export const HOST_ROUTE_TABLE = Object.freeze(Object.fromEntries(hostSchema.routes.map(row => [row.key, row.path])));
export const TAURI_COMMAND_TABLE = Object.freeze(Object.fromEntries(hostSchema.commands.map(row => [row.key, row.name])));
const desktopActions = new Set(hostSchema.route_effect_table.MUTATE_MAIN_WINDOW_ROUTES);

function routeKey(name) {
  return typeof name === 'string' && Object.hasOwn(hostSchema.aliases, name) ? hostSchema.aliases[name] : name;
}

function validField(kind, value) {
  if (value === undefined) return kind.endsWith('?');
  if (kind.startsWith('string')) return typeof value === 'string';
  return Boolean(value && typeof value === 'object' && !Array.isArray(value));
}

function verifyInvocation(command, args) {
  const row = hostSchema.commands.find(c => c.name === command);
  if (!row || Object.keys(args).some(key => !Object.hasOwn(row.args, key))) throw new Error('INVALID_HOST_COMMAND');
  if (!Object.entries(row.args).every(([key, kind]) => validField(kind, args[key]))) throw new Error('INVALID_ARGS');
  if (row.success === 'route' && !Object.values(HOST_ROUTE_TABLE).includes(args.route)) throw new Error('UNKNOWN_ROUTE');
  return row;
}

function verifyReply(row, data) {
  const checks = {
    string: () => typeof data === 'string',
    true: () => typeof data === 'boolean',
    object: () => typeof data?.ok === 'boolean' && (data.ok === false || !Object.hasOwn(data, 'exit') || data.exit === 0),
    route: () => Array.isArray(data) || Boolean(data && typeof data === 'object' && Object.keys(data).length)
  };
  if (!checks[row.success]?.()) throw new Error('INVALID_HOST_RESPONSE');
  return data;
}

function activeDocument() {
  const info = window.__XUANWU_PAGE__;
  if (window.top !== window || !info || typeof info.id !== 'string' || !info.id || window.location.href !== info.href
      || !/^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}\/index\.html$/.test(info.href)) throw new Error('UNTRUSTED_ASSET_ORIGIN');
  return info;
}

async function currentDocument() {
  if (window.__XUANWU_PAGE__) return activeDocument();
  await new Promise((resolve, reject) => {
    const timeout = window.setTimeout(() => reject(new Error('HOST_DOCUMENT_UNAVAILABLE')), 5000);
    window.addEventListener('xuanwu-page-ready', () => {
      window.clearTimeout(timeout);
      resolve();
    }, { once: true });
  });
  return activeDocument();
}

const stats = { requests: 0, okResponses: 0, offlineFallbacks: 0, blockedForbidden: 0, exports: 0, streamsOpened: 0 };

function buildQuery(params) {
  const entries = Object.entries(params || {}).filter(([, v]) => v !== undefined && v !== null && v !== '');
  return entries.length ? `?${entries.map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(String(v))}`).join('&')}` : '';
}

function isForbiddenTarget(url) {
  return FORBIDDEN_RESIDENT_PORT_RE.test(String(url || ''));
}

function resolveRoutePath(routeName) {
  return lookupRegisteredRoute(routeKey(routeName));
}

function lookupRegisteredRoute(routeName) {
  return typeof routeName === 'string' && Object.hasOwn(HOST_ROUTE_TABLE, routeName) ? HOST_ROUTE_TABLE[routeName] : null;
}

function offlineResult(routeName, reason) {
  stats.offlineFallbacks += 1;
  return { ok: false, offline: true, route: routeName, reason, data: null };
}

function blobDownload(filename, content, mime) {
  try {
    const blob = new Blob([content], { type: mime || 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.setTimeout(() => URL.revokeObjectURL(url), 4000);
    return { ok: true, channel: 'BLOB_DOWNLOAD', filename, bytes: String(content).length };
  } catch (err) {
    return { ok: false, channel: 'BLOB_DOWNLOAD', error: String(err && err.message || err) };
  }
}

const desktopSecretsOnly = Object.freeze({
  capability: 'KEYCHAIN_DESKTOP_ONLY',
  async get() { throw new Error('KEYCHAIN_DESKTOP_ONLY'); },
  async set() { return false; },
  async remove() { return false; }
});

function previewPath(routeName) {
  return desktopActions.has(routeKey(routeName)) ? null : resolveRoutePath(routeName);
}

function rejectedBusiness(data) {
  const reasons = [data.reason, data.error, data.message, data.status];
  return reasons.some(value => typeof value === 'string' && value.trim()) || data.cancelled === true
    || Boolean(data.steps && Object.values(data.steps).some(step => step?.ok === false)) || data.marker_ok === false;
}

function nativeOutcome(name, data) {
  if (typeof data.ok !== 'boolean') return false;
  if (!data.ok) return rejectedBusiness(data);
  if (data.reason || data.error || data.cancelled) return false;
  if (name === 'personalSelfCheck') return validSelfCheck(data);
  return true;
}

function validSelfCheck(data) {
  const keys = ['1_paths_and_single_instance', '2_embedding_768d', '3_primary_model', '4_feishu_handshake'];
  return data.marker_ok === true && keys.every(key => data.steps?.[key]?.ok === true);
}

function validRouteData(row, data) {
  if (!row || !data || typeof data !== 'object') return false;
  if (Array.isArray(data)) return row.handler === 'bridge_or_index';
  if (!Object.keys(data).length || (Object.hasOwn(data, 'exit') && data.exit !== 0)) return false;
  if (row.handler === 'native') return nativeOutcome(row.key, data);
  return !Object.hasOwn(data, 'ok') || typeof data.ok === 'boolean';
}

function desktopResult(routeName, data) {
  const row = hostSchema.routes.find(item => item.key === routeKey(routeName));
  if (data?.ok === false && ['UNKNOWN_ROUTE', 'READONLY_UNAVAILABLE', 'INVALID_RESET_MODE',
      'INVALID_HOST_RESPONSE'].includes(data.reason)) return offlineResult(routeName, data.reason);
  if (!validRouteData(row, data)) return offlineResult(routeName, 'INVALID_HOST_RESPONSE');
  return { ok: true, offline: false, route: routeName, data };
}

function outcomeConfirmed(response) {
  return response?.ok === true && response.data != null
    && (!Object.hasOwn(response.data, 'ok') || response.data.ok === true);
}

const EXPORT_RECEIPT_DISPOSITION_TABLE = Object.freeze({
  invalid: Object.freeze({ ok: false, cancelled: false, reason: 'INVALID_HOST_RECEIPT' }),
  cancelled: Object.freeze({ ok: false, cancelled: true, reason: 'EXPORT_CANCELLED' }),
  incomplete: Object.freeze({ ok: false, cancelled: false, reason: 'EXPORT_INCOMPLETE' })
});

function validExportReceipt(data) {
  return !Array.isArray(data) && Object.hasOwn(data, 'ok') && typeof data.ok === 'boolean';
}

function savedExport(data) {
  const complete = Number.isSafeInteger(data.bytes) && data.bytes >= 0
    && typeof data.path === 'string' && data.path.trim() && !data.cancelled
    && !Object.hasOwn(data, 'reason') && !Object.hasOwn(data, 'error')
    && (!Object.hasOwn(data, 'exit') || data.exit === 0);
  return complete ? data : EXPORT_RECEIPT_DISPOSITION_TABLE.incomplete;
}

function exportReceipt(data) {
  const outcomes = EXPORT_RECEIPT_DISPOSITION_TABLE;
  if (!data || typeof data !== 'object') return outcomes.invalid;
  if (!validExportReceipt(data)) return outcomes.invalid;
  if (data.ok) return savedExport(data);
  return failedExport(data);
}

function failedExport(data) {
  return data.cancelled === true ? EXPORT_RECEIPT_DISPOSITION_TABLE.cancelled : rejectedExport(data.reason);
}

function rejectedExport(reason) {
  const known = ['EXPORT_FAILED', 'EXPORT_WRITE_FAILED', 'WRITE_FAILED', 'READONLY_UNAVAILABLE',
    'INVALID_ARGS', 'INVALID_HOST_COMMAND', 'HOST_ACL_DENIED'];
  return { ok: false, cancelled: false, reason: known.includes(reason) ? reason : safeHostError(reason) };
}

function updaterFailure(error) {
  const reason = String(error?.message || error);
  if (/not allowed by ACL|HOST_ACL_DENIED/i.test(reason)) return 'HOST_ACL_DENIED';
  if (/UPDATER_(?:LAUNCH|BAD_OUTPUT|EXIT|RUNTIME|IO)/.test(reason)) return 'UPDATER_CLI_FAILED';
  return localUpdateFailure(reason);
}

function localUpdateFailure(reason) {
  const code = reason.match(/POINTER_UNREADABLE|POINTER_SNAPSHOT_FAILED|UNSAFE_RELEASE_TARGET|RELEASE_UNREADABLE|RECOVERY_HEARTBEAT_TIMEOUT|DAEMON_OWNER_UNKNOWN|DAEMON_STATE_UNKNOWN|DAEMON_EXIT_UNCONFIRMED/);
  return code?.[0] || 'HOST_INVOKE_FAILED';
}

function confirmedSwitch(action, data, payload) {
  if (data.reload_required !== true) return false;
  if (['reason', 'error', 'recovery'].some(key => Object.hasOwn(data, key))) return false;
  const status = action === 'applyFast' ? 'ACTIVATED' : 'ROLLED_BACK';
  if (data.status !== status || typeof data.active_tag !== 'string' || !data.active_tag.trim()) return false;
  return action !== 'applyFast' || data.active_tag === payload.tag;
}

function consistentUpdate(action, data, payload) {
  if (data.ok !== true || (Object.hasOwn(data, 'exit') && data.exit !== 0)) return false;
  if (['reason', 'error', 'recovery'].some(key => Object.hasOwn(data, key))) return false;
  return action === 'check' || confirmedSwitch(action, data, payload);
}

function checkedUpdate(action, data, payload) {
  if (data.ok === false || consistentUpdate(action, data, payload)) return data;
  return { ok: false, reason: invalidUpdateReason(action) };
}

function invalidUpdateReason(action) {
  return action === 'check' ? 'UPDATER_BAD_OUTPUT' : 'SWITCH_UNCONFIRMED';
}

function updaterReceipt(action, data, payload) {
  if (typeof data?.ok !== 'boolean') return { ok: false, action, reason: 'UPDATER_BAD_OUTPUT' };
  return { ok: true, readonly: false, action, data: checkedUpdate(action, data, payload) };
}

function safeHostError(error) {
  const reason = String(error?.message || error);
  if (/not allowed by ACL|HOST_ACL_DENIED/i.test(reason)) return 'HOST_ACL_DENIED';
  const known = reason.match(/READONLY_UNAVAILABLE|UNKNOWN_ROUTE|INVALID_RESET_MODE|INVALID_HOST_RESPONSE|HOST_DOCUMENT_UNAVAILABLE|STALE_HOST_REPLY|UNTRUSTED_ASSET_ORIGIN/);
  if (known) return known[0];
  return 'HOST_INVOKE_FAILED';
}

async function tauriInvoke(cmd, args) {
  const rule = verifyInvocation(cmd, args || {});
  const page = await currentDocument();
  const data = await window.__TAURI_INTERNALS__.invoke(cmd, args || {}, { headers: { 'x-xuanwu-page': page.id } });
  return acceptCurrentReply(page, rule, data);
}

function acceptCurrentReply(page, rule, data) {
  if (activeDocument() !== page) throw new Error('STALE_HOST_REPLY');
  return verifyReply(rule, data);
}

// =========================================================================
// Adapter table: every host implements the same 4 verbs (request / stream / secrets / export)
// =========================================================================
const HOST_ADAPTER_TABLE = Object.freeze({
  [HOST_MODES.TAURI_IPC]: {
    label: 'Tauri v2 IPC (Rust invoke)',
    async request(routeName, params) {
      const path = resolveRoutePath(routeName);
      if (!path) return offlineResult(routeName, 'UNKNOWN_ROUTE');
      const data = await tauriInvoke(TAURI_COMMAND_TABLE.readonlyGet, { route: path, params: params || {} });
      return desktopResult(routeName, data);
    },
    openStream() {
      return null; // Desktop shell pushes `slot_patch` through Tauri events (xuanwu_live_state_subscribe).
    },
    secrets: {
      capability: 'TAURI_KEYCHAIN',
      get: (account) => tauriInvoke(TAURI_COMMAND_TABLE.keychainGet, { service: 'ai.xuanwu.personal.credentials', account }),
      set: (account, value) => tauriInvoke(TAURI_COMMAND_TABLE.keychainSet, { service: 'ai.xuanwu.personal.credentials', account, value }),
      remove: (account) => tauriInvoke(TAURI_COMMAND_TABLE.keychainDelete, { service: 'ai.xuanwu.personal.credentials', account })
    },
    async exportFile(filename, content, mime) {
      try {
        return exportReceipt(await tauriInvoke(TAURI_COMMAND_TABLE.exportFile, { filename, content, mime }));
      } catch (error) {
        return rejectedExport(error?.message || error);
      }
    }
  },
  [HOST_MODES.HTTP_LOOPBACK_BRIDGE]: {
    label: 'HTTP Loopback Bridge (:8765 same-origin, GET only)',
    async request(routeName, params) {
      const path = previewPath(routeName);
      if (!path) return offlineResult(routeName, 'UNKNOWN_ROUTE');
      const url = `.${path}${buildQuery(params)}`;
      const resp = await fetch(url, { method: 'GET', cache: 'no-store' });
      if (!resp.ok) return offlineResult(routeName, `HTTP_${resp.status}`);
      const data = await resp.json();
      return desktopResult(routeName, data);
    },
    openStream(routeName, params, handlers) {
      const path = previewPath(routeName);
      if (!path || typeof EventSource !== 'function') return null;
      const es = new EventSource(`.${path}${buildQuery(params)}`);
      Object.entries(handlers || {}).forEach(([evName, fn]) => {
        es.addEventListener(evName, (ev) => {
          let payload = null;
          try { payload = JSON.parse(ev.data); } catch { payload = ev.data; }
          fn(payload, ev);
        });
      });
      return es;
    },
    secrets: desktopSecretsOnly,
    async exportFile(filename, content, mime) {
      return blobDownload(filename, content, mime);
    }
  },
  [HOST_MODES.FILE_OFFLINE_SNAPSHOT]: {
    label: 'File Offline Snapshot (file:// single HTML)',
    async request(routeName) {
      return offlineResult(routeName, 'FILE_PROTOCOL_OFFLINE_SNAPSHOT');
    },
    openStream() {
      return null;
    },
    secrets: desktopSecretsOnly,
    async exportFile(filename, content, mime) {
      return blobDownload(filename, content, mime);
    }
  }
});

export function detectHostMode(win = (typeof window !== 'undefined' ? window : null)) {
  return MODE_DETECTOR_TABLE.find((row) => row.test(win)).mode;
}

function currentAdapter() {
  return HOST_ADAPTER_TABLE[detectHostMode()];
}

export const XuanwuHostTransport = {
  version: 'v3.7-host-transport',
  MODES: HOST_MODES,
  get mode() {
    return detectHostMode();
  },
  getRouteTable: () => ({ ...HOST_ROUTE_TABLE }),
  getAdapterModes: () => Object.keys(HOST_ADAPTER_TABLE),
  isForbiddenTarget,

  async request(routeName, params = {}) {
    stats.requests += 1;
    const path = resolveRoutePath(routeName) || '';
    if (isForbiddenTarget(path)) {
      stats.blockedForbidden += 1;
      return { ok: false, offline: true, route: routeName, reason: 'FORBIDDEN_RESIDENT_PORT', data: null };
    }
    try {
      const res = await currentAdapter().request(routeName, params);
      stats.okResponses += outcomeConfirmed(res) ? 1 : 0;
      return res;
    } catch (err) {
      return offlineResult(routeName, `TRANSPORT_ERROR:${safeHostError(err)}`);
    }
  },

  openEventStream(routeName, params = {}, handlers = {}) {
    const es = currentAdapter().openStream(routeName, params, handlers);
    stats.streamsOpened += es ? 1 : 0;
    return es;
  },

  secrets: {
    get capability() {
      return currentAdapter().secrets.capability;
    },
    get: (account) => currentAdapter().secrets.get(account),
    set: (account, value) => currentAdapter().secrets.set(account, value),
    remove: (account) => currentAdapter().secrets.remove(account)
  },

  async exportFile(filename, content, mime = 'text/html;charset=utf-8') {
    stats.exports += 1;
    return currentAdapter().exportFile(filename, content, mime);
  },

  async invokeUpdaterAction(action, payload = {}) {
    const cmdMap = {
      check: TAURI_COMMAND_TABLE.updaterCheck,
      applyFast: TAURI_COMMAND_TABLE.updaterApplyFast,
      rollback: TAURI_COMMAND_TABLE.updaterRollback
    };
    const cmd = typeof action === 'string' && Object.hasOwn(cmdMap, action) && cmdMap[action];
    if (!cmd) return { ok: false, readonly: true, reason: 'UNKNOWN_UPDATER_ACTION', action };
    if (detectHostMode() !== HOST_MODES.TAURI_IPC) {
      return { ok: false, readonly: true, reason: 'READONLY_PREVIEW_MODE', action, message: '只读预览态 · 升级/回滚由桌面壳或 AGY 执行' };
    }
    try {
      const data = await tauriInvoke(cmd, { payload });
      return updaterReceipt(action, data, payload);
    } catch (err) {
      return { ok: false, readonly: false, action, reason: updaterFailure(err) };
    }
  },

  async saveMemoryUserEdit(scope, entries) {
    if (detectHostMode() !== HOST_MODES.TAURI_IPC) {
      return { ok: false, readonly: true, reason: 'READONLY_PREVIEW_MODE', message: '只读预览态 · 写回 MEMORY.md 请在桌面应用内执行' };
    }
    try {
      const data = await tauriInvoke(TAURI_COMMAND_TABLE.memoryMdSaveUserEdit, { payload: { scope, entries } });
      return (data && typeof data === 'object') ? data : { ok: false, reason: 'INVALID_HOST_RESPONSE' };
    } catch (err) {
      return { ok: false, reason: `TAURI_INVOKE_ERROR:${safeHostError(err)}` };
    }
  },

  async setSecret(service, account, value) {
    if (detectHostMode() !== HOST_MODES.TAURI_IPC) {
      return { ok: false, readonly: true, reason: 'KEYCHAIN_DESKTOP_ONLY' };
    }
    try {
      const ok = await tauriInvoke(TAURI_COMMAND_TABLE.keychainSet, { service, account, value });
      return { ok: ok === true, capability: 'TAURI_KEYCHAIN' };
    } catch (err) {
      return { ok: false, reason: 'KEYCHAIN_ERROR' };
    }
  },

  startLedgerPulse(intervalMs = 2500) {
    if (typeof window === 'undefined' || window.__XW_LEDGER_PULSE_STARTED) return;
    window.__XW_LEDGER_PULSE_STARTED = true;
    if (detectHostMode() !== HOST_MODES.HTTP_LOOPBACK_BRIDGE) return;
    let lastCursor = '';
    const tick = async () => {
      if (typeof document !== 'undefined' && document.hidden) return;
      try {
        const res = await this.request('liveCursor');
        const cur = res && res.ok && res.data ? String(res.data.cursor_digest || '') : '';
        if (cur && lastCursor && cur !== lastCursor) {
          window.dispatchEvent(new CustomEvent('xuanwu:ledger-updated', { detail: { cursor: cur, ts: Date.now(), source: 'http-cursor' } }));
        }
        if (cur) lastCursor = cur;
      } catch {
        // Ignore transient poll errors
      }
    };
    void tick();
    window.setInterval(tick, Math.max(1500, intervalMs));
  },

  getSnapshot() {
    const mode = detectHostMode();
    return {
      version: this.version,
      mode,
      adapterLabel: HOST_ADAPTER_TABLE[mode].label,
      secretCapability: HOST_ADAPTER_TABLE[mode].secrets.capability,
      routes: Object.keys(HOST_ROUTE_TABLE),
      adapterModes: Object.keys(HOST_ADAPTER_TABLE),
      tauriCommands: { ...TAURI_COMMAND_TABLE },
      stats: { ...stats }
    };
  }
};

if (typeof window !== 'undefined') {
  window.XuanwuHostTransport = XuanwuHostTransport;
  window.setTimeout(() => XuanwuHostTransport.startLedgerPulse(2500), 600);
}
