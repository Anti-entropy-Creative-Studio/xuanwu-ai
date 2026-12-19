/**
 * Xuanwu AI Personal Solo — Strict Read-Only Local Preview Bridge (Apache-2.0)
 * Zero `else if`, zero Emoji, zero enterprise/multi-member routes.
 */
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import os from 'node:os';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createLiveLedgerBridge } from './readonly_live_payload_builders.mjs';

const __dir = path.dirname(fileURLToPath(import.meta.url));
const port = Number(process.argv[2] || process.env.XUANWU_PERSONAL_BRIDGE_PORT || 8775);
const DEFAULT_APP_DIR = process.platform === 'darwin'
  ? path.join(os.homedir(), 'Library', 'Application Support', 'XuanwuAI-Personal')
  : (process.platform === 'win32'
    ? path.join(process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local'), 'XuanwuAI-Personal')
    : path.join(process.env.XDG_DATA_HOME || path.join(os.homedir(), '.local', 'share'), 'xuanwu-ai-personal'));
const DATA_DIR = process.env.XUANWU_DATA_DIR || DEFAULT_APP_DIR;
const SERVICE_DIR = process.env.XUANWU_SERVICE_DIR || path.join(DATA_DIR, 'service');
const BUNDLED_PY = process.platform === 'win32'
  ? path.join(__dir, '..', 'runtime', 'python', 'python.exe')
  : path.join(__dir, '..', 'runtime', 'python', 'bin', 'python3');
const PY_BIN = process.env.XUANWU_PYTHON_BIN || (fs.existsSync(BUNDLED_PY) ? BUNDLED_PY : 'python3');

const htmlCandidates = [
  'dist/xuanwu_portal_v3_8_personal_solo_apache2.html',
  'xuanwu_portal_v3_8_personal_solo_apache2.html'
];
const htmlPath = htmlCandidates.map((r) => path.join(__dir, r)).find((fp) => fs.existsSync(fp)) || path.join(__dir, htmlCandidates[0]);
const { SUBPAGE_REGISTRY } = await import(pathToFileURL(path.join(__dir, 'modular_src/js/subpage_registry.js')).href);

const liveBridge = createLiveLedgerBridge({
  studioData: DATA_DIR,
  serviceDir: SERVICE_DIR,
  pyBin: PY_BIN,
  indexerPath: path.join(__dir, 'readonly_full_ledger_indexer.py'),
  subpageRegistry: SUBPAGE_REGISTRY
});

function sendJson(res, status, obj) {
  const body = Buffer.from(JSON.stringify(obj), 'utf8');
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': body.length, 'Cache-Control': 'no-cache' });
  res.end(body);
}

const server = http.createServer(async (req, res) => {
  const u = new URL(req.url || '/', `http://127.0.0.1:${port}`);
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    sendJson(res, 405, { ok: false, error: 'READONLY_GET_ONLY' });
    return;
  }
  if (u.pathname === '/' || u.pathname === '/index.html') {
    if (!fs.existsSync(htmlPath)) { sendJson(res, 404, { ok: false, error: 'PORTAL_HTML_MISSING' }); return; }
    const buf = fs.readFileSync(htmlPath);
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Length': buf.length, 'Cache-Control': 'no-cache' });
    res.end(req.method === 'HEAD' ? undefined : buf);
    return;
  }
  const routeTable = {
    '/api/readonly/live-cursor': async () => ({ ok: true, ...liveBridge.computeLiveCursor() }),
    '/api/readonly/dialogue-state': () => liveBridge.buildDialoguePayload('personal'),
    '/api/readonly/memory-state': () => liveBridge.buildMemoryPayload('personal'),
    '/api/readonly/task-state': () => liveBridge.buildTaskPayload(u.searchParams.get('scope') || 'active'),
    '/api/readonly/skill-state': () => liveBridge.buildSkillPayload(u.searchParams.get('scope') || 'builtin'),
    '/api/readonly/observe-state': () => liveBridge.buildObservePayload(),
    '/api/readonly/connect-state': () => liveBridge.buildConnectPayload(),
    '/api/readonly/weekly-report-state': () => liveBridge.buildWeeklyReportPayload('PERSONAL_SOLO_WEEKLY')
  };
  const handler = routeTable[u.pathname];
  if (handler) {
    try {
      sendJson(res, 200, await handler());
    } catch (err) {
      sendJson(res, 500, { ok: false, error: String(err && err.message || err).slice(0, 160) });
    }
    return;
  }
  sendJson(res, 404, { ok: false, error: 'NOT_FOUND' });
});

server.listen(port, '127.0.0.1', () => {
  console.log(`Xuanwu Personal Solo Read-Only Bridge listening at http://127.0.0.1:${port}/`);
});
