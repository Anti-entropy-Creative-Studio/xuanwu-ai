/**
 * Xuanwu AI Personal Solo — First-Run 3-Step Onboarding Wizard (WP-UI-2 / Stage-5.1).
 * Pure warm-paper aesthetic, table-driven state, zero branch chains, ZERO Emoji, ZERO honorifics.
 * Stores sensitive keys strictly in native OS Keychain (`ai.xuanwu.personal.credentials`).
 */

import { XuanwuHostTransport } from './host_transport.js';

const KEYCHAIN_SERVICE = 'ai.xuanwu.personal.credentials';
const FEISHU_PERMISSIONS_JSON = JSON.stringify(
  {
    scopes: {
      tenant: [
        'im:message',
        'im:message.p2p_msg:readonly',
        'im:message:send_as_bot',
        'im:resource'
      ],
      user: []
    }
  },
  null,
  2
);

const MODEL_PRESETS = {
  qwen_dashscope: {
    label: '通义千问 (DashScope API · 与本地同构双模)',
    baseUrl: 'https://dashscope.aliyuncs.com/compatible-mode/v1',
    fastModel: 'qwen4-35b-a3b',
    deepModel: 'qwen3.8-flash',
    needsKey: true
  },
  local_omlx: {
    label: '本地 oMLX (OpenAI 兼容 · 单槽双模)',
    baseUrl: 'http://127.0.0.1:8000/v1',
    fastModel: 'Qwen4-35B-A3B-oQ4e-mtp',
    deepModel: 'Qwen3.8-Flash-Next-oQ4e-mtp',
    needsKey: false
  },
  local_ollama: {
    label: '本地 Ollama (OpenAI 兼容 · 双模)',
    baseUrl: 'http://127.0.0.1:11434/v1',
    fastModel: 'qwen3:14b',
    deepModel: 'qwen3:32b',
    needsKey: false
  },
  cloud_openai_compat: {
    label: '云端 OpenAI 兼容 API',
    baseUrl: 'https://api.openai.com/v1',
    fastModel: 'gpt-4.1-mini',
    deepModel: 'gpt-4.1',
    needsKey: true
  }
};

const SINGLE_DEVICE_NOTICE =
  '同一飞书 App ID 请勿在两台电脑同时开启，以免飞书官方 WebSocket 网关对消息做随机负载均衡分流导致丢消息。';

function esc(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function humanizeFeishuStatus(item, fallbackReady) {
  const raw = String((item && (item.message || item.ws || item.error)) || '').trim();
  if (!raw || /^[A-Z0-9_]+$/.test(raw)) {
    return fallbackReady ? '飞书网关长连接已在线' : '尚未配置飞书应用凭证';
  }
  return raw;
}

function injectWizardStyles() {
  if (document.getElementById('xw-personal-onboard-css')) return;
  const st = document.createElement('style');
  st.id = 'xw-personal-onboard-css';
  st.textContent = `
    .xw-ob-backdrop {
      position: fixed; inset: 0; z-index: 9200;
      display: flex; align-items: center; justify-content: center;
      background: rgba(34, 30, 24, 0.36);
      backdrop-filter: blur(12px);
      -webkit-backdrop-filter: blur(12px);
      font-family: "LXGW WenKai Subset", "PingFang SC", sans-serif;
    }
    .xw-ob-backdrop.is-hidden { display: none; }
    .xw-ob-card {
      width: min(880px, 92vw); max-height: 90vh; overflow-y: auto;
      background: #FBF8F1; color: #2B2620;
      border: 1px solid rgba(168, 154, 132, 0.45);
      border-radius: 22px; padding: 22px 26px 20px;
      box-shadow: 0 26px 70px rgba(32, 26, 18, 0.22);
    }
    body.theme-night .xw-ob-card {
      background: #141923; color: #EAE4D8; border-color: rgba(190, 212, 240, 0.22);
    }
    .xw-ob-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; margin-bottom: 14px; }
    .xw-ob-eyebrow { font-size: 12px; opacity: 0.72; letter-spacing: 0.06em; }
    .xw-ob-title { font-size: 22px; font-weight: 600; margin-top: 2px; }
    .xw-ob-close {
      border: 1px solid rgba(150, 138, 118, 0.36); background: transparent; color: inherit;
      border-radius: 999px; padding: 5px 13px; cursor: pointer; font-size: 12.5px;
    }
    .xw-ob-steps { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; margin-bottom: 14px; }
    .xw-ob-step-tab {
      border: 1px solid rgba(164, 148, 124, 0.34); border-radius: 12px; padding: 9px 12px;
      background: rgba(255, 255, 255, 0.52); color: inherit; text-align: left; cursor: pointer; font-size: 13px;
    }
    body.theme-night .xw-ob-step-tab { background: rgba(255, 255, 255, 0.05); }
    .xw-ob-step-tab.is-active {
      background: #EFE7D6; border-color: #A68452; font-weight: 600;
    }
    body.theme-night .xw-ob-step-tab.is-active { background: rgba(146, 184, 226, 0.18); border-color: #8FB8E6; }
    .xw-ob-panel { display: flex; flex-direction: column; gap: 11px; }
    .xw-ob-row { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
    .xw-ob-field { display: flex; flex-direction: column; gap: 5px; font-size: 13px; }
    .xw-ob-hint { font-size: 11.5px; opacity: 0.72; }
    .xw-ob-input, .xw-ob-select {
      border: 1px solid rgba(156, 142, 120, 0.45); border-radius: 10px; padding: 8px 11px;
      background: rgba(255, 255, 255, 0.85); color: #24201C; font-size: 13px;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    }
    body.theme-night .xw-ob-input, body.theme-night .xw-ob-select {
      background: rgba(10, 14, 22, 0.72); color: #F0EAE0; border-color: rgba(190, 212, 240, 0.28);
    }
    .xw-ob-status-box {
      display: flex; align-items: center; justify-content: space-between; gap: 12px;
      padding: 10px 14px; border-radius: 12px;
      background: rgba(238, 232, 218, 0.65); border: 1px solid rgba(164, 148, 124, 0.32);
      font-size: 13px;
    }
    body.theme-night .xw-ob-status-box { background: rgba(255, 255, 255, 0.06); }
    .xw-ob-lamp { display: inline-flex; align-items: center; gap: 7px; font-weight: 600; }
    .xw-ob-dot { width: 9px; height: 9px; border-radius: 50%; background: #B89352; display: inline-block; flex-shrink: 0; }
    .xw-ob-dot.is-ok { background: #3E8B5B; box-shadow: 0 0 8px rgba(62, 139, 91, 0.45); }
    .xw-ob-dot.is-err { background: #B84A39; box-shadow: 0 0 8px rgba(184, 74, 57, 0.35); }
    .xw-ob-video-wrap {
      border-radius: 14px; overflow: hidden; border: 1px solid rgba(164, 148, 124, 0.36);
      background: #F9F5ED; position: relative;
    }
    .xw-ob-video-bar {
      display: flex; align-items: center; justify-content: space-between; gap: 10px;
      padding: 7px 12px; font-size: 12px;
      background: rgba(238, 232, 218, 0.78);
      border-bottom: 1px solid rgba(164, 148, 124, 0.26);
    }
    body.theme-night .xw-ob-video-bar { background: rgba(24, 30, 42, 0.88); }
    .xw-ob-video {
      width: 100%; max-height: 268px; aspect-ratio: 16 / 10; display: block;
      object-fit: contain; background: #F9F5ED; image-rendering: auto;
    }
    .xw-ob-lightbox {
      position: fixed; inset: 0; z-index: 9800;
      display: flex; align-items: center; justify-content: center;
      background: rgba(18, 16, 13, 0.84);
      backdrop-filter: blur(10px); -webkit-backdrop-filter: blur(10px);
    }
    .xw-ob-lightbox.is-hidden { display: none; }
    .xw-ob-lightbox-inner {
      width: min(1340px, 95vw); max-height: 92vh;
      background: #FBF8F1; color: #2B2620; border-radius: 18px;
      border: 1px solid rgba(186, 170, 146, 0.48);
      box-shadow: 0 32px 90px rgba(0, 0, 0, 0.5);
      overflow: hidden; display: flex; flex-direction: column;
    }
    body.theme-night .xw-ob-lightbox-inner { background: #141923; color: #EAE4D8; }
    .xw-ob-lightbox-head {
      display: flex; align-items: center; justify-content: space-between; gap: 10px;
      padding: 10px 16px; border-bottom: 1px solid rgba(164, 148, 124, 0.28); font-size: 13px;
    }
    .xw-ob-lightbox-video {
      width: 100%; max-height: 82vh; aspect-ratio: 16 / 10;
      display: block; object-fit: contain; background: #F9F5ED;
    }
    .xw-ob-btn-primary {
      border: none; border-radius: 999px; padding: 8px 18px; cursor: pointer;
      background: #3B332A; color: #FAF7F0; font-size: 13px; font-weight: 500;
    }
    body.theme-night .xw-ob-btn-primary { background: #9BC0E8; color: #0F141D; }
    .xw-ob-btn-soft {
      border: 1px solid rgba(154, 140, 118, 0.48); border-radius: 999px; padding: 7px 14px;
      cursor: pointer; background: rgba(255, 255, 255, 0.72); color: inherit; font-size: 12.5px;
    }
    body.theme-night .xw-ob-btn-soft { background: rgba(255, 255, 255, 0.08); }
    .xw-ob-notice {
      padding: 9px 12px; border-radius: 10px; font-size: 12.2px; line-height: 1.55;
      background: rgba(196, 152, 86, 0.14); border: 1px solid rgba(182, 138, 72, 0.34);
    }
    .xw-ob-checklist { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
    .xw-ob-check-item {
      padding: 11px 13px; border-radius: 12px;
      border: 1px solid rgba(164, 148, 124, 0.32); background: rgba(255, 255, 255, 0.56);
      font-size: 12.8px; line-height: 1.5;
    }
    body.theme-night .xw-ob-check-item { background: rgba(255, 255, 255, 0.05); }
    .xw-ob-foot {
      display: flex; justify-content: space-between; align-items: center; margin-top: 14px;
      padding-top: 12px; border-top: 1px solid rgba(164, 148, 124, 0.28);
    }
    .xw-ob-reopen-pill {
      pointer-events: auto; border: 1px solid rgba(255, 255, 255, 0.82);
      border-radius: 999px; padding: 0 13px; height: 32px; cursor: pointer;
      background: linear-gradient(180deg, rgba(255,255,255,0.68) 0%, rgba(248,246,241,0.44) 100%);
      color: #2B2620; font-size: 12.5px; font-family: "LXGW WenKai Subset", "PingFang SC", sans-serif;
      backdrop-filter: blur(12px); -webkit-backdrop-filter: blur(12px);
      display: inline-flex; align-items: center; gap: 6px;
    }
    body.theme-night .xw-ob-reopen-pill {
      background: rgba(24, 30, 42, 0.62); color: #EAE4D8; border-color: rgba(220, 232, 248, 0.24);
    }
    .xw-ob-reopen-pill.is-update-ready {
      background: #3B332A; color: #FAF7F0; border-color: #A68452; font-weight: 600;
      box-shadow: 0 6px 18px rgba(59, 51, 42, 0.22);
    }
    body.theme-night .xw-ob-reopen-pill.is-update-ready {
      background: #9BC0E8; color: #0F141D; border-color: #C7DFF6;
    }
    .xw-upd-pill-dot {
      width: 7px; height: 7px; border-radius: 50%; background: #3E8B5B; display: inline-block;
    }
    .xw-upd-notes {
      padding: 10px 12px; border-radius: 10px; font-size: 12.2px; line-height: 1.55;
      background: rgba(255, 255, 255, 0.62); border: 1px solid rgba(164, 148, 124, 0.3);
      max-height: 130px; overflow-y: auto; white-space: pre-wrap;
    }
    body.theme-night .xw-upd-notes { background: rgba(255, 255, 255, 0.05); }
  `;
  document.head.appendChild(st);
}

async function copyTextSafe(text) {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch (_) {}
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.select();
  const ok = document.execCommand('copy');
  document.body.removeChild(ta);
  return ok;
}

export function initPersonalOnboardingWizard() {
  injectWizardStyles();

  const state = {
    open: false,
    step: 1,
    completed: false,
    preset: 'qwen_dashscope',
    modelBaseUrl: MODEL_PRESETS.qwen_dashscope.baseUrl,
    fastModelName: MODEL_PRESETS.qwen_dashscope.fastModel,
    deepModelName: MODEL_PRESETS.qwen_dashscope.deepModel,
    modelApiKey: '',
    feishuAppId: '',
    feishuAppSecret: '',
    copiedPerms: false,
    embedding: { ok: false, dim: 0, endpoint: 'http://127.0.0.1:11234/v1/embeddings', detail: '等待检测本地 768 维向量服务...' },
    handshake: { attempted: false, ready: false, detail: '尚未启动本地飞书长连接握手' },
    selfcheck: {
      ran: false,
      allOk: false,
      steps: {
        paths: { ok: false, detail: '待检：跨平台数据目录与单实例锁' },
        embedding: { ok: false, detail: '待检：768 维本地向量 /v1/embeddings' },
        model: { ok: false, detail: '待检：FAST / DEEP 主推理模型配置' },
        feishu: { ok: false, detail: '待检：飞书凭据与网关长连接握手状态' }
      }
    }
  };

  const backdrop = document.createElement('div');
  backdrop.id = 'xwPersonalOnboardingBackdrop';
  backdrop.className = 'xw-ob-backdrop is-hidden';
  document.body.appendChild(backdrop);

  const lightbox = document.createElement('div');
  lightbox.id = 'xwPersonalVideoLightbox';
  lightbox.className = 'xw-ob-lightbox is-hidden';
  lightbox.innerHTML = `
    <div class="xw-ob-lightbox-inner" role="dialog" aria-modal="true" aria-label="飞书接入引导超清全屏播放器">
      <div class="xw-ob-lightbox-head">
        <strong>飞书开放平台 90 秒接入引导 · Retina 2K 超清全屏视图 (2560x1600)</strong>
        <div style="display:flex;gap:8px;align-items:center;">
          <button id="xwObNativeFsBtn" type="button" class="xw-ob-btn-soft">系统全屏</button>
          <button id="xwObCloseLightboxBtn" type="button" class="xw-ob-btn-primary">关闭放大视图</button>
        </div>
      </div>
      <video id="xwOnboardingLightboxVideo" class="xw-ob-lightbox-video" controls playsinline preload="metadata"
        poster="./onboarding/onboarding_poster.png"
        src="./onboarding/feishu_bot_setup.mp4"></video>
    </div>
  `;
  document.body.appendChild(lightbox);

  function closeLightbox() {
    const lbVid = lightbox.querySelector('#xwOnboardingLightboxVideo');
    const inlineVid = backdrop.querySelector('#xwOnboardingVideo');
    if (lbVid && inlineVid) {
      inlineVid.currentTime = lbVid.currentTime || 0;
    }
    if (lbVid) lbVid.pause();
    lightbox.classList.add('is-hidden');
  }

  function openLightbox() {
    const inlineVid = backdrop.querySelector('#xwOnboardingVideo');
    const lbVid = lightbox.querySelector('#xwOnboardingLightboxVideo');
    const resumeTime = inlineVid ? inlineVid.currentTime || 0 : 0;
    if (inlineVid) inlineVid.pause();
    lightbox.classList.remove('is-hidden');
    if (lbVid) {
      try { lbVid.currentTime = resumeTime; } catch (_) {}
      void lbVid.play().catch(() => {});
    }
  }

  const closeLbBtn = lightbox.querySelector('#xwObCloseLightboxBtn');
  if (closeLbBtn) closeLbBtn.addEventListener('click', closeLightbox);
  const nativeFsBtn = lightbox.querySelector('#xwObNativeFsBtn');
  if (nativeFsBtn) {
    nativeFsBtn.addEventListener('click', () => {
      const lbVid = lightbox.querySelector('#xwOnboardingLightboxVideo');
      if (!lbVid) return;
      if (lbVid.requestFullscreen) {
        void lbVid.requestFullscreen().catch(() => {});
        return;
      }
      if (lbVid.webkitEnterFullscreen) {
        lbVid.webkitEnterFullscreen();
      }
    });
  }
  lightbox.addEventListener('click', (ev) => {
    if (ev.target === lightbox) closeLightbox();
  });
  window.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape' && !lightbox.classList.contains('is-hidden')) {
      closeLightbox();
    }
  });

  function mountReopenButton() {
    const host = document.querySelector('.top-chrome-bar') || document.querySelector('.sp-top-left') || document.body;
    if (!document.getElementById('xwOnboardingReopenBtn')) {
      const btn = document.createElement('button');
      btn.id = 'xwOnboardingReopenBtn';
      btn.type = 'button';
      btn.className = 'xw-ob-reopen-pill';
      btn.textContent = '配置向导';
      btn.title = '打开玄武 AI 个人版三步开箱配置向导';
      btn.addEventListener('click', () => open(1));
      if (host === document.body) {
        btn.style.position = 'fixed';
        btn.style.top = '15px';
        btn.style.left = '296px';
        btn.style.zIndex = '60';
      }
      host.appendChild(btn);
    }
    if (!document.getElementById('xwUpdaterTopbarBtn')) {
      const ubtn = document.createElement('button');
      ubtn.id = 'xwUpdaterTopbarBtn';
      ubtn.type = 'button';
      ubtn.className = 'xw-ob-reopen-pill';
      ubtn.textContent = '检查更新';
      ubtn.title = '检查 GitHub 热覆盖更新与一键回滚';
      ubtn.addEventListener('click', () => updaterApi.open());
      if (host === document.body) {
        ubtn.style.position = 'fixed';
        ubtn.style.top = '15px';
        ubtn.style.left = '386px';
        ubtn.style.zIndex = '60';
      }
      host.appendChild(ubtn);
    }
  }

  const updaterState = {
    open: false,
    busy: false,
    channel: 'stable',
    githubRepo: 'Anti-entropy-Creative-Studio/xuanwu-ai',
    currentVersion: '1.0.0-personal-solo',
    latestVersion: '',
    activeTag: 'builtin',
    previousTag: '',
    updateAvailable: false,
    requiresShellInstaller: false,
    archiveUrl: '',
    archiveSha256: '',
    installerUrl: '',
    notes: '',
    statusMessage: '支持 Stable 稳定通道与 Canary 内测热更，3 秒生效，不触碰本地记忆与钥匙串。'
  };

  const updaterBackdrop = document.createElement('div');
  updaterBackdrop.id = 'xwUpdaterModalBackdrop';
  updaterBackdrop.className = 'xw-ob-backdrop is-hidden';
  document.body.appendChild(updaterBackdrop);

  function syncUpdaterTopbarPill() {
    const ubtn = document.getElementById('xwUpdaterTopbarBtn');
    if (!ubtn) return;
    ubtn.classList.toggle('is-update-ready', Boolean(updaterState.updateAvailable));
    if (updaterState.updateAvailable && updaterState.latestVersion) {
      ubtn.innerHTML = `<span class="xw-upd-pill-dot"></span><span>发现新版本 ${esc(updaterState.latestVersion)} · 一键更新</span>`;
      ubtn.title = `检测到 ${updaterState.channel} 通道新版本 ${updaterState.latestVersion}，点击一键热更覆盖`;
      return;
    }
    ubtn.textContent = '检查更新';
    ubtn.title = `当前版本 ${updaterState.currentVersion}（点击检查 GitHub 热覆盖更新或回滚）`;
  }

  function renderUpdaterModal() {
    if (!updaterState.open) return;
    const actionBtnHtml = updaterState.requiresShellInstaller
      ? `<button id="xwUpdOpenInstallerBtn" type="button" class="xw-ob-btn-primary">下载完整安装包 (${esc(updaterState.latestVersion)})</button>`
      : `<button id="xwUpdApplyBtn" type="button" class="${updaterState.updateAvailable ? 'xw-ob-btn-primary' : 'xw-ob-btn-soft'}" ${updaterState.busy || !updaterState.updateAvailable ? 'disabled' : ''}>${updaterState.busy ? '正在拉取热更包...' : '一键热更覆盖（3 秒生效）'}</button>`;
    const checkBtnClass = updaterState.updateAvailable ? 'xw-ob-btn-soft' : 'xw-ob-btn-primary';
    updaterBackdrop.innerHTML = `
      <div class="xw-ob-card" role="dialog" aria-modal="true" aria-label="玄武 AI 个人版双通道热更与一键回滚">
        <div class="xw-ob-head">
          <div>
            <div class="xw-ob-eyebrow">GITHUB RELEASES HOTPATCH OVERLAY · 代码与用户账本物理分离</div>
            <div class="xw-ob-title">检查更新与一键回滚</div>
          </div>
          <button id="xwUpdCloseBtn" type="button" class="xw-ob-close">关闭</button>
        </div>
        <div class="xw-ob-panel">
          <div class="xw-ob-row">
            <label class="xw-ob-field">
              <span>更新通道 (Stable / Canary 内测)</span>
              <select id="xwUpdChannel" class="xw-ob-select">
                <option value="stable" ${updaterState.channel === 'stable' ? 'selected' : ''}>Stable 稳定发布通道</option>
                <option value="canary" ${updaterState.channel === 'canary' ? 'selected' : ''}>Canary 内测热更通道 (prerelease)</option>
              </select>
            </label>
            <label class="xw-ob-field">
              <span>GitHub 仓库 (owner/repo)</span>
              <input id="xwUpdRepo" class="xw-ob-input" value="${esc(updaterState.githubRepo)}" placeholder="Anti-entropy-Creative-Studio/xuanwu-ai" />
            </label>
          </div>
          <div class="xw-ob-status-box">
            <div>
              <div><strong>当前版本：</strong>${esc(updaterState.currentVersion)}（热更层：<code>${esc(updaterState.activeTag)}</code>）</div>
              <div style="font-size:12px;opacity:0.8;margin-top:3px;">${esc(updaterState.statusMessage)}</div>
            </div>
            <button id="xwUpdCheckBtn" type="button" class="${checkBtnClass}" ${updaterState.busy ? 'disabled' : ''}>立即检查更新</button>
          </div>
          ${updaterState.notes ? `<div class="xw-upd-notes">${esc(updaterState.notes)}</div>` : ''}
        </div>
        <div class="xw-ob-foot">
          <div style="font-size:12px;opacity:0.74;">热更仅写入用户目录 releases/，0 字节触碰 PersonVault、账本与钥匙串 · 15 秒健康探针失败自动回滚</div>
          <div style="display:flex;gap:8px;">
            <button id="xwUpdRollbackBtn" type="button" class="xw-ob-btn-soft" ${updaterState.busy ? 'disabled' : ''}>一键回滚上一版本</button>
            ${actionBtnHtml}
          </div>
        </div>
      </div>
    `;
    const closeBtn = updaterBackdrop.querySelector('#xwUpdCloseBtn');
    if (closeBtn) closeBtn.addEventListener('click', () => updaterApi.close());
    const chEl = updaterBackdrop.querySelector('#xwUpdChannel');
    if (chEl) chEl.addEventListener('change', (ev) => { updaterState.channel = ev.target.value; });
    const repoEl = updaterBackdrop.querySelector('#xwUpdRepo');
    if (repoEl) repoEl.addEventListener('input', (ev) => { updaterState.githubRepo = ev.target.value.trim(); });
    const chkBtn = updaterBackdrop.querySelector('#xwUpdCheckBtn');
    if (chkBtn) chkBtn.addEventListener('click', () => { void updaterApi.check(false); });
    const applyBtn = updaterBackdrop.querySelector('#xwUpdApplyBtn');
    if (applyBtn) applyBtn.addEventListener('click', () => { void updaterApi.applyFast(); });
    const rbBtn = updaterBackdrop.querySelector('#xwUpdRollbackBtn');
    if (rbBtn) rbBtn.addEventListener('click', () => { void updaterApi.rollback(); });
    const dlBtn = updaterBackdrop.querySelector('#xwUpdOpenInstallerBtn');
    if (dlBtn) {
      dlBtn.addEventListener('click', () => {
        if (updaterState.installerUrl) window.open(updaterState.installerUrl, '_blank', 'noopener');
      });
    }
  }

  const updaterApi = {
    open() {
      updaterState.open = true;
      updaterBackdrop.classList.remove('is-hidden');
      renderUpdaterModal();
      void updaterApi.check(true);
    },
    close() {
      updaterState.open = false;
      updaterBackdrop.classList.add('is-hidden');
    },
    async check(silent = false) {
      if (!silent) {
        updaterState.busy = true;
        updaterState.statusMessage = `正在检测 ${updaterState.githubRepo} (${updaterState.channel})...`;
        renderUpdaterModal();
      }
      const res = await XuanwuHostTransport.invokeUpdaterAction('check', {
        channel: updaterState.channel,
        github_repo: updaterState.githubRepo
      });
      const d = (res && res.data) || res || {};
      updaterState.busy = false;
      if (d.ok) {
        updaterState.currentVersion = String(d.current_version || updaterState.currentVersion);
        updaterState.latestVersion = String(d.latest_version || '');
        updaterState.activeTag = String(d.active_tag || updaterState.activeTag);
        updaterState.previousTag = String(d.previous_tag || updaterState.previousTag);
        updaterState.updateAvailable = Boolean(d.update_available);
        updaterState.requiresShellInstaller = Boolean(d.requires_shell_installer);
        updaterState.archiveUrl = String(d.archive_url || '');
        updaterState.archiveSha256 = String(d.archive_sha256 || '');
        updaterState.installerUrl = String(d.installer_url || '');
        updaterState.notes = String(d.notes || '');
        updaterState.statusMessage = updaterState.updateAvailable
          ? `发现新版本 ${updaterState.latestVersion}（通道：${updaterState.channel}），可一键热更覆盖。`
          : `当前已是最新版本 (${updaterState.currentVersion})。`;
      }
      if (!d.ok && !silent) {
        updaterState.statusMessage = `暂未获取到新版本信息：${String(d.reason || res.reason || '网络不可达或尚未发布 Release')}`;
      }
      syncUpdaterTopbarPill();
      renderUpdaterModal();
      return d;
    },
    async applyFast() {
      updaterState.busy = true;
      updaterState.statusMessage = `正在下载并校验 ${updaterState.latestVersion} 热更包，完成后 3 秒内重启守护并刷新界面...`;
      renderUpdaterModal();
      const res = await XuanwuHostTransport.invokeUpdaterAction('applyFast', {
        tag: updaterState.latestVersion,
        archive_url: updaterState.archiveUrl,
        expected_sha256: updaterState.archiveSha256,
        channel: updaterState.channel,
        github_repo: updaterState.githubRepo
      });
      const d = (res && res.data) || res || {};
      updaterState.busy = false;
      updaterState.statusMessage = d.ok
        ? `热更 ${updaterState.latestVersion} 已校验生效，正在刷新界面并重启后台守护...`
        : `热更未生效（已自动保持安全基线）：${String(d.reason || d.status || 'UNKNOWN')}`;
      syncUpdaterTopbarPill();
      renderUpdaterModal();
      return d;
    },
    async rollback() {
      updaterState.busy = true;
      updaterState.statusMessage = '正在执行一键回滚并重载守护进程与界面...';
      renderUpdaterModal();
      const res = await XuanwuHostTransport.invokeUpdaterAction('rollback', {
        github_repo: updaterState.githubRepo
      });
      const d = (res && res.data) || res || {};
      updaterState.busy = false;
      updaterState.statusMessage = d.ok
        ? String(d.message || `已回滚至 ${d.active_tag || 'builtin'}，正在刷新界面...`)
        : `回滚未执行：${String(d.reason || 'UNKNOWN')}`;
      syncUpdaterTopbarPill();
      renderUpdaterModal();
      return d;
    },
    getState: () => JSON.parse(JSON.stringify(updaterState))
  };
  window.XuanwuPersonalUpdater = updaterApi;

  async function probeEmbedding() {
    const res = await XuanwuHostTransport.request('personalEmbeddingHealth', { port: 11234 });
    const d = (res && res.data) || res || {};
    state.embedding = {
      ok: Boolean(d.ok && Number(d.dim) === 768),
      dim: Number(d.dim || 0),
      endpoint: String(d.endpoint || 'http://127.0.0.1:11234/v1/embeddings'),
      detail: d.ok
        ? `768 维本地向量服务已就绪 (${d.endpoint || '127.0.0.1:11234'})`
        : `未检测到 127.0.0.1:11234 向量响应 (${d.error || '待拉起内置 llama-server'})`
    };
    if (state.open) render();
    return state.embedding;
  }

  async function persistStepInputs() {
    if (state.modelApiKey) {
      await XuanwuHostTransport.setSecret(KEYCHAIN_SERVICE, 'model_api_key', state.modelApiKey);
    }
    if (state.feishuAppSecret) {
      await XuanwuHostTransport.setSecret(KEYCHAIN_SERVICE, 'feishu_app_secret', state.feishuAppSecret);
    }
    const fastName = String(state.fastModelName || '').trim();
    const deepName = String(state.deepModelName || fastName).trim();
    await XuanwuHostTransport.request('personalSaveOnboarding', {
      preset: state.preset,
      model_base_url: state.modelBaseUrl,
      model_name: fastName,
      fast_model_name: fastName,
      deep_model_name: deepName,
      feishu_app_id: state.feishuAppId,
      embedding_port: 11234
    });
  }

  async function triggerHandshake() {
    await persistStepInputs();
    state.handshake = { attempted: true, ready: false, detail: '正在绕过代理直连飞书网关进行真实 WebSocket 握手...' };
    if (state.open) render();
    const res = await XuanwuHostTransport.request('personalFeishuHandshake', {
      feishu_app_id: state.feishuAppId
    });
    const d = (res && res.data) || res || {};
    const ok = Boolean(d.ok === true);
    state.handshake = {
      attempted: true,
      ready: ok,
      detail: ok
        ? String(d.message || '本地长连接已与飞书网关握手连通，请回飞书后台保存事件与回调')
        : String(d.message || d.error || '飞书长连接握手未通过，请核对 App ID、App Secret 与直连网络')
    };
    if (state.open) render();
    return state.handshake;
  }

  async function runSelfCheck() {
    await persistStepInputs();
    const emb = await probeEmbedding();
    const fastName = String(state.fastModelName || '').trim();
    const deepName = String(state.deepModelName || fastName).trim();
    const res = await XuanwuHostTransport.request('personalSelfCheck', {
      preset: state.preset,
      model_base_url: state.modelBaseUrl,
      model_name: fastName,
      fast_model_name: fastName,
      deep_model_name: deepName,
      feishu_app_id: state.feishuAppId,
      embedding_port: 11234
    });
    const d = (res && res.data) || res || {};
    const st = d.steps || {};
    const feishuStep = st['4_feishu_handshake'] || {};
    const feishuOk = Boolean(feishuStep.ok === true);
    state.handshake.ready = feishuOk;
    state.selfcheck = {
      ran: true,
      allOk: Boolean(d.ok === true),
      steps: {
        paths: {
          ok: Boolean(st['1_paths_and_single_instance'] ? st['1_paths_and_single_instance'].ok : true),
          detail: (st['1_paths_and_single_instance'] && st['1_paths_and_single_instance'].data_root) || '跨平台数据根与单实例锁已就绪'
        },
        embedding: {
          ok: Boolean(st['2_embedding_768d'] ? st['2_embedding_768d'].ok : emb.ok),
          detail: emb.ok ? '768 维本地向量 /v1/embeddings 实测通过' : emb.detail
        },
        model: {
          ok: Boolean(st['3_primary_model'] && st['3_primary_model'].ok),
          detail: `${state.modelBaseUrl} · FAST=${fastName} / DEEP=${deepName}`
        },
        feishu: {
          ok: feishuOk,
          detail: humanizeFeishuStatus(feishuStep, feishuOk)
        }
      }
    };
    if (state.selfcheck.allOk) {
      state.completed = true;
      try { localStorage.setItem('xuanwu_personal_onboarding_done_v1', '1'); } catch (_) {}
    }
    if (state.open) render();
    return state.selfcheck;
  }

  function renderStep1() {
    const presetOpts = Object.entries(MODEL_PRESETS)
      .map(([k, v]) => `<option value="${esc(k)}" ${state.preset === k ? 'selected' : ''}>${esc(v.label)}</option>`)
      .join('');
    return `
      <div class="xw-ob-panel">
        <div class="xw-ob-row">
          <label class="xw-ob-field">
            <span>主推理模型预设</span>
            <select id="xwObPreset" class="xw-ob-select">${presetOpts}</select>
          </label>
          <label class="xw-ob-field">
            <span>OpenAI 兼容 Base URL</span>
            <input id="xwObBaseUrl" class="xw-ob-input" value="${esc(state.modelBaseUrl)}" placeholder="https://dashscope.aliyuncs.com/compatible-mode/v1" />
          </label>
        </div>
        <div class="xw-ob-row">
          <label class="xw-ob-field">
            <span>FAST 快档模型（日常低延迟响应与微摘要）</span>
            <input id="xwObFastModel" class="xw-ob-input" value="${esc(state.fastModelName)}" placeholder="例如 qwen4-35b-a3b" />
          </label>
          <label class="xw-ob-field">
            <span>DEEP 深档模型（复杂推理与 02:00 浮生梦复盘）</span>
            <input id="xwObDeepModel" class="xw-ob-input" value="${esc(state.deepModelName)}" placeholder="例如 qwen3.8-flash 或 qwen4-max" />
          </label>
        </div>
        <label class="xw-ob-field">
          <span>API Key（仅写入系统钥匙串 ${KEYCHAIN_SERVICE}，单把密钥同时驱动 FAST / DEEP 双档）</span>
          <input id="xwObApiKey" type="password" class="xw-ob-input" value="${esc(state.modelApiKey)}" placeholder="通义千问 / 云端 API 必填；本地 oMLX / Ollama 免密可留空" />
        </label>
        <div class="xw-ob-status-box">
          <div class="xw-ob-lamp">
            <span class="xw-ob-dot ${state.embedding.ok ? 'is-ok' : ''}"></span>
            <span>内置 768 维向量引擎 (embeddinggemma-300m-qat @ :11234)</span>
          </div>
          <div style="display:flex;align-items:center;gap:10px;">
            <span id="xwObEmbDetail" style="font-size:12px;opacity:0.86;">${esc(state.embedding.detail)}</span>
            <button id="xwObProbeEmbBtn" type="button" class="xw-ob-btn-soft">重新检测</button>
          </div>
        </div>
      </div>
    `;
  }

  function renderStep2() {
    const hsDotClass = state.handshake.ready ? 'is-ok' : (state.handshake.attempted ? 'is-err' : '');
    return `
      <div class="xw-ob-panel">
        <div class="xw-ob-video-wrap">
          <div class="xw-ob-video-bar">
            <span>飞书开放平台 90 秒 2K 实录引导（Retina 2560x1600 · 关键操作零压缩）</span>
            <button id="xwObZoomVideoBtn" type="button" class="xw-ob-btn-soft">放大全屏超清查看</button>
          </div>
          <video id="xwOnboardingVideo" class="xw-ob-video" controls playsinline preload="metadata"
            poster="./onboarding/onboarding_poster.png"
            src="./onboarding/feishu_bot_setup.mp4"></video>
        </div>
        <div class="xw-ob-status-box">
          <div>
            <strong>飞书开放平台最小权限集（仅个人私聊 4 项）</strong>
            <div style="font-size:11.8px;opacity:0.78;margin-top:2px;">im:message · im:message.p2p_msg:readonly · im:message:send_as_bot · im:resource</div>
          </div>
          <button id="xwObCopyPermsBtn" type="button" class="xw-ob-btn-primary">
            ${state.copiedPerms ? '已复制飞书最小权限 JSON' : '一键复制飞书最小权限 JSON'}
          </button>
        </div>
        <div class="xw-ob-row">
          <label class="xw-ob-field">
            <span>飞书自建应用 App ID</span>
            <input id="xwObFeishuId" class="xw-ob-input" value="${esc(state.feishuAppId)}" placeholder="cli_xxxxxxxxxxxxxxxx" />
          </label>
          <label class="xw-ob-field">
            <span>App Secret（仅存系统钥匙串，不落明文）</span>
            <input id="xwObFeishuSecret" type="password" class="xw-ob-input" value="${esc(state.feishuAppSecret)}" placeholder="输入飞书 App Secret" />
          </label>
        </div>
        <div class="xw-ob-status-box">
          <div class="xw-ob-lamp">
            <span class="xw-ob-dot ${hsDotClass}"></span>
            <span id="xwObHandshakeDetail" style="font-weight:500;">${esc(state.handshake.detail)}</span>
          </div>
          <button id="xwObHandshakeBtn" type="button" class="xw-ob-btn-soft">第一步：启动本地长连接握手</button>
        </div>
        <div class="xw-ob-notice">${esc(SINGLE_DEVICE_NOTICE)}</div>
      </div>
    `;
  }

  function renderStep3() {
    const s = state.selfcheck.steps;
    const rows = [
      ['1. 跨平台数据目录与单实例锁', s.paths],
      ['2. 768 维本地向量 /v1/embeddings', s.embedding],
      ['3. FAST / DEEP 主推理模型配置', s.model],
      ['4. 飞书令牌与 WebSocket 握手', s.feishu]
    ];
    const cards = rows
      .map(([title, item]) => `
        <div class="xw-ob-check-item">
          <div class="xw-ob-lamp">
            <span class="xw-ob-dot ${item.ok ? 'is-ok' : (state.selfcheck.ran ? 'is-err' : '')}"></span>
            <span>${esc(title)}</span>
          </div>
          <div style="margin-top:6px;font-size:12px;opacity:0.82;word-break:break-all;">${esc(item.detail)}</div>
        </div>
      `)
      .join('');
    const checkBtnClass = state.selfcheck.allOk ? 'xw-ob-btn-soft' : 'xw-ob-btn-primary';
    const checkBtnLabel = state.selfcheck.ran ? '重新自检' : '开始全链路自检';
    return `
      <div class="xw-ob-panel">
        <div class="xw-ob-checklist">${cards}</div>
        <div class="xw-ob-status-box">
          <span>自检四项全绿后将自动写入 <code>onboarding_completed.json</code> 并平滑交接后台飞书守护进程。</span>
          <button id="xwObRunSelfCheckBtn" type="button" class="${checkBtnClass}">${checkBtnLabel}</button>
        </div>
      </div>
    `;
  }

  const STEP_RENDERERS = { 1: renderStep1, 2: renderStep2, 3: renderStep3 };

  function bindStepHandlers() {
    const presetEl = backdrop.querySelector('#xwObPreset');
    if (presetEl) {
      presetEl.addEventListener('change', (ev) => {
        const key = ev.target.value;
        const p = MODEL_PRESETS[key] || MODEL_PRESETS.cloud_openai_compat;
        state.preset = key;
        state.modelBaseUrl = p.baseUrl;
        state.fastModelName = p.fastModel;
        state.deepModelName = p.deepModel;
        render();
      });
    }
    const bindInput = (sel, key) => {
      const el = backdrop.querySelector(sel);
      if (el) el.addEventListener('input', (ev) => { state[key] = ev.target.value; });
    };
    bindInput('#xwObFastModel', 'fastModelName');
    bindInput('#xwObDeepModel', 'deepModelName');
    bindInput('#xwObBaseUrl', 'modelBaseUrl');
    bindInput('#xwObApiKey', 'modelApiKey');
    bindInput('#xwObFeishuId', 'feishuAppId');
    bindInput('#xwObFeishuSecret', 'feishuAppSecret');

    const embBtn = backdrop.querySelector('#xwObProbeEmbBtn');
    if (embBtn) embBtn.addEventListener('click', () => { void probeEmbedding(); });

    const zoomBtn = backdrop.querySelector('#xwObZoomVideoBtn');
    if (zoomBtn) zoomBtn.addEventListener('click', openLightbox);

    const copyBtn = backdrop.querySelector('#xwObCopyPermsBtn');
    if (copyBtn) {
      copyBtn.addEventListener('click', async () => {
        await copyTextSafe(FEISHU_PERMISSIONS_JSON);
        state.copiedPerms = true;
        render();
      });
    }
    const hsBtn = backdrop.querySelector('#xwObHandshakeBtn');
    if (hsBtn) hsBtn.addEventListener('click', () => { void triggerHandshake(); });

    const scBtn = backdrop.querySelector('#xwObRunSelfCheckBtn');
    if (scBtn) scBtn.addEventListener('click', () => { void runSelfCheck(); });
  }

  function render() {
    const bodyHtml = (STEP_RENDERERS[state.step] || renderStep1)();
    const enterBtnClass = state.selfcheck.allOk ? 'xw-ob-btn-primary' : 'xw-ob-btn-soft';
    const nextActionHtml = state.step < 3
      ? '<button id="xwObNextBtn" type="button" class="xw-ob-btn-primary">下一步</button>'
      : `<button id="xwObEnterBtn" type="button" class="${enterBtnClass}">进入玄武 AI 个人版</button>`;
    backdrop.innerHTML = `
      <div class="xw-ob-card" role="dialog" aria-modal="true" aria-label="玄武 AI 个人版首次启动引导">
        <div class="xw-ob-head">
          <div>
            <div class="xw-ob-eyebrow">XUANWU AI PERSONAL SOLO (APACHE-2.0) · 首次开箱配置</div>
            <div class="xw-ob-title">玄武 AI 个人版 · 三步极速启程</div>
          </div>
          <button id="xwObCloseBtn" type="button" class="xw-ob-close">稍后配置</button>
        </div>
        <div class="xw-ob-steps">
          <button type="button" class="xw-ob-step-tab ${state.step === 1 ? 'is-active' : ''}" data-ob-step="1">Step 1 · 双模主模型与向量</button>
          <button type="button" class="xw-ob-step-tab ${state.step === 2 ? 'is-active' : ''}" data-ob-step="2">Step 2 · 飞书 90 秒接入</button>
          <button type="button" class="xw-ob-step-tab ${state.step === 3 ? 'is-active' : ''}" data-ob-step="3">Step 3 · 四项全链路自检</button>
        </div>
        ${bodyHtml}
        <div class="xw-ob-foot">
          <div style="font-size:12px;opacity:0.74;">所有密钥仅写入系统钥匙串，本地仅留脱敏端点 · 端口 :48776 / :11234 物理隔离</div>
          <div style="display:flex;gap:8px;">
            ${state.step > 1 ? '<button id="xwObPrevBtn" type="button" class="xw-ob-btn-soft">上一步</button>' : ''}
            ${nextActionHtml}
          </div>
        </div>
      </div>
    `;
    backdrop.querySelectorAll('[data-ob-step]').forEach((btn) => {
      btn.addEventListener('click', () => setStep(Number(btn.getAttribute('data-ob-step'))));
    });
    const closeBtn = backdrop.querySelector('#xwObCloseBtn');
    if (closeBtn) closeBtn.addEventListener('click', close);
    const prevBtn = backdrop.querySelector('#xwObPrevBtn');
    if (prevBtn) prevBtn.addEventListener('click', () => setStep(state.step - 1));
    const nextBtn = backdrop.querySelector('#xwObNextBtn');
    if (nextBtn) nextBtn.addEventListener('click', async () => { await persistStepInputs(); setStep(state.step + 1); });
    const enterBtn = backdrop.querySelector('#xwObEnterBtn');
    if (enterBtn) enterBtn.addEventListener('click', () => { state.completed = true; close(); });
    bindStepHandlers();
  }

  function open(step = 1) {
    state.step = [1, 2, 3].includes(Number(step)) ? Number(step) : 1;
    state.open = true;
    backdrop.classList.remove('is-hidden');
    render();
    void probeEmbedding();
  }

  function close() {
    closeLightbox();
    state.open = false;
    backdrop.classList.add('is-hidden');
  }

  function setStep(step) {
    state.step = [1, 2, 3].includes(Number(step)) ? Number(step) : 1;
    if (state.open) render();
  }

  mountReopenButton();
  window.setTimeout(() => { void updaterApi.check(true); }, 1800);
  let alreadyDone = false;
  try { alreadyDone = localStorage.getItem('xuanwu_personal_onboarding_done_v1') === '1'; } catch (_) {}
  if (!alreadyDone) {
    window.setTimeout(() => open(1), 650);
  }

  const api = {
    open,
    close,
    setStep,
    openLightbox,
    closeLightbox,
    probeEmbedding,
    triggerHandshake,
    runSelfCheck,
    copyPermissionsJson: () => copyTextSafe(FEISHU_PERMISSIONS_JSON),
    getPermissionsJson: () => FEISHU_PERMISSIONS_JSON,
    getState: () => JSON.parse(JSON.stringify(state))
  };
  window.XuanwuPersonalOnboarding = api;
  return api;
}
