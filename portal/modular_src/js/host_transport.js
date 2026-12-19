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

// Logical route name -> same-origin GET path (also forwarded verbatim to the Tauri readonly command).
export const HOST_ROUTE_TABLE = Object.freeze({
  liveCursor: '/api/readonly/live-cursor',
  dialogueState: '/api/readonly/dialogue-state',
  memoryState: '/api/readonly/memory-state',
  taskState: '/api/readonly/task-state',
  skillState: '/api/readonly/skill-state',
  observeState: '/api/readonly/observe-state',
  connectState: '/api/readonly/connect-state',
  weeklyReportState: '/api/readonly/weekly-report-state',
  fltLineage: '/api/readonly/flt-lineage',
  weeklyHtmlLive: '/api/bridge/v1/workspace/weekly-html/live',
  weeklyLiveStateSse: '/api/bridge/v1/reports/live-state',
  updaterStatus: '/api/bridge/v1/system/update/status',
  modelRoutePresets: '/api/bridge/v1/system/model-routes/presets',
  personalEmbeddingHealth: '/api/personal/embedding-health',
  personalSaveOnboarding: '/api/personal/onboarding-save',
  personalFeishuHandshake: '/api/personal/feishu-handshake',
  personalSelfCheck: '/api/personal/selfcheck',
  personalOnboardingState: '/api/personal/onboarding-state',
  personalResetCache: '/api/personal/reset-cache'
});

// Tauri v2 command names reserved for the Stage-4 desktop shell (Rust side registers these handlers).
export const TAURI_COMMAND_TABLE = Object.freeze({
  readonlyGet: 'xuanwu_readonly_get',
  keychainGet: 'xuanwu_keychain_get',
  keychainSet: 'xuanwu_keychain_set',
  keychainDelete: 'xuanwu_keychain_delete',
  exportFile: 'xuanwu_export_file',
  subscribeLiveState: 'xuanwu_live_state_subscribe',
  updaterCheck: 'xuanwu_updater_check',
  updaterApplyFast: 'xuanwu_updater_apply_fast',
  updaterRollback: 'xuanwu_updater_rollback',
  memoryMdSaveUserEdit: 'xuanwu_memory_md_save_user_edit'
});

const SECRET_LOCAL_PREFIX = 'xuanwu_v35_secret::';
const stats = { requests: 0, okResponses: 0, offlineFallbacks: 0, blockedForbidden: 0, exports: 0, streamsOpened: 0 };

function buildQuery(params) {
  const entries = Object.entries(params || {}).filter(([, v]) => v !== undefined && v !== null && v !== '');
  return entries.length ? `?${entries.map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(String(v))}`).join('&')}` : '';
}

function isForbiddenTarget(url) {
  return FORBIDDEN_RESIDENT_PORT_RE.test(String(url || ''));
}

function resolveRoutePath(routeName) {
  return HOST_ROUTE_TABLE[routeName] || null;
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

function localSecretStore() {
  return {
    capability: 'LOCAL_STORAGE_OPT_IN',
    async get(account) {
      try { return localStorage.getItem(SECRET_LOCAL_PREFIX + account) || ''; } catch { return ''; }
    },
    async set(account, value) {
      try { localStorage.setItem(SECRET_LOCAL_PREFIX + account, String(value || '')); return true; } catch { return false; }
    },
    async remove(account) {
      try { localStorage.removeItem(SECRET_LOCAL_PREFIX + account); return true; } catch { return false; }
    }
  };
}

function tauriInvoke(cmd, args) {
  return window.__TAURI_INTERNALS__.invoke(cmd, args || {});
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
      return { ok: true, offline: false, route: routeName, data };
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
      await tauriInvoke(TAURI_COMMAND_TABLE.exportFile, { filename, content, mime });
      return { ok: true, channel: 'TAURI_SAVE_DIALOG', filename, bytes: String(content).length };
    }
  },
  [HOST_MODES.HTTP_LOOPBACK_BRIDGE]: {
    label: 'HTTP Loopback Bridge (:8765 same-origin, GET only)',
    async request(routeName, params) {
      const path = resolveRoutePath(routeName);
      if (!path) return offlineResult(routeName, 'UNKNOWN_ROUTE');
      const url = `.${path}${buildQuery(params)}`;
      const resp = await fetch(url, { method: 'GET', cache: 'no-store' });
      if (!resp.ok) return offlineResult(routeName, `HTTP_${resp.status}`);
      const data = await resp.json();
      return { ok: true, offline: false, route: routeName, data };
    },
    openStream(routeName, params, handlers) {
      const path = resolveRoutePath(routeName);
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
    secrets: localSecretStore(),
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
    secrets: localSecretStore(),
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
      stats.okResponses += res.ok ? 1 : 0;
      return res;
    } catch (err) {
      return offlineResult(routeName, `TRANSPORT_ERROR:${String(err && err.message || err).slice(0, 80)}`);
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
    const cmd = cmdMap[action];
    if (!cmd) return { ok: false, readonly: true, reason: 'UNKNOWN_UPDATER_ACTION', action };
    if (detectHostMode() !== HOST_MODES.TAURI_IPC) {
      return { ok: false, readonly: true, reason: 'READONLY_PREVIEW_MODE', action, message: '只读预览态 · 升级/回滚由桌面壳或 AGY 执行' };
    }
    try {
      const data = await tauriInvoke(cmd, { payload });
      return { ok: true, readonly: false, action, data };
    } catch (err) {
      return { ok: false, readonly: false, action, reason: `TAURI_INVOKE_ERROR:${String(err && err.message || err).slice(0, 80)}` };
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
      return { ok: false, reason: `TAURI_INVOKE_ERROR:${String(err && err.message || err).slice(0, 80)}` };
    }
  },

  async setSecret(service, account, value) {
    if (detectHostMode() !== HOST_MODES.TAURI_IPC) {
      return { ok: false, readonly: true, reason: 'KEYCHAIN_DESKTOP_ONLY' };
    }
    try {
      const ok = await tauriInvoke(TAURI_COMMAND_TABLE.keychainSet, { service, account, value });
      return { ok: Boolean(ok), capability: 'TAURI_KEYCHAIN' };
    } catch (err) {
      return { ok: false, reason: `KEYCHAIN_ERROR:${String(err && err.message || err).slice(0, 80)}` };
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
