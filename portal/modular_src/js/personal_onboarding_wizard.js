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
        'im:message:update',
        'im:resource',
        'im:message.reactions:write_only'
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
const FEISHU_TENANT_21001_NOTICE =
  '重要提示：请使用飞书「团队/企业组织」身份创建自建应用；豆包关联账号或部分个人身份飞书号会触发飞书平台策略（错误码 21001：可收消息但禁止机器人发回复），只需在飞书免费新建一个团队组织即可正常收发。';

function extractOutboundAlert(payload) {
  const doc = payload && typeof payload === 'object' ? payload : {};
  const daemon = doc.daemon && typeof doc.daemon === 'object' ? doc.daemon : {};
  const errObj = (doc.last_outbound_error && typeof doc.last_outbound_error === 'object')
    ? doc.last_outbound_error
    : ((daemon.last_outbound_error && typeof daemon.last_outbound_error === 'object') ? daemon.last_outbound_error : null);
  if (errObj && (errObj.code || errObj.human_hint)) {
    return {
      code: String(errObj.code || 'UNKNOWN'),
      stage: String(errObj.stage || 'reply'),
      status: String(errObj.status || 'DENIED_POLICY'),
      logId: String(errObj.log_id || 'NONE'),
      humanHint: String(errObj.human_hint || FEISHU_TENANT_21001_NOTICE)
    };
  }
  const stopCode = String(daemon.outbound_error_code || '').trim();
  if (stopCode) {
    return {
      code: stopCode,
      stage: 'startup_token_probe',
      status: 'DENIED_POLICY',
      logId: 'NONE',
      humanHint: String(daemon.last_error || FEISHU_TENANT_21001_NOTICE)
    };
  }
  return null;
}

function detectStep3OutboundAlert(feishuDetail, handshakeDetail, outboundError) {
  if (outboundError && outboundError.code) return outboundError;
  const combined = `${String(feishuDetail || '')} ${String(handshakeDetail || '')}`;
  if (combined.includes('21001')) {
    return {
      code: '21001',
      stage: 'startup_token_probe',
      status: 'DENIED_POLICY',
      logId: 'NONE',
      humanHint: FEISHU_TENANT_21001_NOTICE
    };
  }
  return null;
}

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
  // Styles are statically precompiled into `<style id="xw-personal-onboard-css">` in <head>.
  return Boolean(document.getElementById('xw-personal-onboard-css'));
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

function disableStaleActions(updaterBackdrop) {
  for (const id of ['#xwUpdApplyBtn', '#xwUpdOpenInstallerBtn']) {
    const stale = updaterBackdrop.querySelector(id);
    if (stale) stale.disabled = true;
  }
}

function validReleaseLink(value) {
  return typeof value === 'string' && /^https:\/\/[^/\s?#@]+\/[^\s]+$/i.test(value);
}

function verifySwitch(action, payload, result, updaterState) {
  if (result.ok === false) return result;
  const status = action === 'applyFast' ? 'ACTIVATED' : 'ROLLED_BACK';
  const target = action === 'applyFast' ? payload.tag : updaterState.previousTag;
  const tag = result.active_tag;
  const clean = !['error', 'reason', 'recovery'].some(k => Object.hasOwn(result, k));
  if (result.ok === true && clean && result.status === status && result.reload_required === true
      && typeof tag === 'string' && tag.trim() && (!target || tag === target)
      && (!Object.hasOwn(result, 'exit') || result.exit === 0)) return result;
  return { ok: false, reason: 'SWITCH_UNCONFIRMED' };
}

function sourceOrPointerMessage(result) {
  if (/POINTER|RELEASE_UNREADABLE|UNSAFE_RELEASE_TARGET/.test(result.reason)) return '本地版本指针或目标校验失败，未确认切换。';
  if (result.reason === 'RELEASE_SOURCE_UNAVAILABLE') return '发布源异常或离线，未取得可用更新。';
  return daemonFailureMessage(result.reason);
}

function daemonFailureMessage(reason) {
  if (/DAEMON_(?:EXIT_UNCONFIRMED|STATE_UNKNOWN|OWNER_UNKNOWN)/.test(reason))
    return '未确认原守护进程身份或退出状态，已阻止切换。';
  return '未能确认版本操作，请核对本地版本和守护状态。';
}

function recoveryMessage(result) {
  const first = result.switch_failure || result.reason;
  if (/POINTER|RELEASE_UNREADABLE|UNSAFE_RELEASE_TARGET/.test(first)) return sourceOrPointerMessage({ reason: first });
  if (/UPDATER_/.test(first)) return '更新 CLI 执行失败。';
  if (result.activation === 'RECOVERY_HEARTBEAT_TIMEOUT') return '新版本守护心跳超时，版本切换未完成。';
  return '版本切换未完成，请核对恢复结果。';
}

function recoveryDetail(recovery) {
  const status = {
    connected: '已核实恢复心跳', not_running: '原先已停止，保持停止',
    RECOVERY_HEARTBEAT_TIMEOUT: '恢复心跳超时，未确认恢复', restart_failed: '重启失败',
    exit_unconfirmed: '未确认守护退出，已阻止重复启动',
    unsafe_pointer: '指针未能还原，未重启'
  };
  const label = Object.hasOwn(status, recovery.daemon) ? status[recovery.daemon] : '未确认恢复';
  return (recovery.pointer_restored === true ? ' 原指针已回读。' : ' 原指针未确认。') + label;
}


export function initPersonalOnboardingWizard() {
  injectWizardStyles();
  return new PersonalOnboardingWizard().mount();
}

class PersonalOnboardingWizard {
  mount() {
    this.state = this.initialState();
    this.backdrop = this.createBackdrop();
    this.lightbox = this.createLightbox();
    this.mountLightbox();
    this.updaterState = this.initialUpdaterState();
    this.updaterBackdrop = this.createUpdaterBackdrop();
    this.updateEpoch = 0;
    this.switching = false;
    this.updaterApi = this.createUpdaterApi();
    window.XuanwuPersonalUpdater = this.updaterApi;
    this.STEP_RENDERERS = { 1: this.renderStep1, 2: this.renderStep2, 3: this.renderStep3 };
    this.mountReopenButton();
    this.scheduleChecks();
    const api = this.onboardingApi();
    window.XuanwuPersonalOnboarding = api;
    return api;
  }

  aclWarning = '桌面端权限阻止了检查更新，尚未查询 GitHub 发布源。请前往 GitHub 开源发布页下载新版 Windows 桌面安装包（v1.0.5 .exe）覆盖升级，零损本地账本与系统钥匙串。';

  stepNames = ['paths', 'embedding', 'model', 'feishu'];
  expected = ['1_paths_and_single_instance', '2_embedding_768d', '3_primary_model', '4_feishu_handshake'];

  initialState() {
    const state = {
      open: false,
      openEpoch: 0,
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
      resetStatus: '',
      embedding: { ok: false, dim: 0, endpoint: 'http://127.0.0.1:11234/v1/embeddings', detail: '等待检测本地 768 维向量服务...' },
      handshake: { attempted: false, ready: false, detail: '尚未启动本地飞书长连接握手' },
      outboundError: null,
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
    return state;
  }

  createBackdrop() {
    const backdrop = document.createElement('div');
    backdrop.id = 'xwPersonalOnboardingBackdrop';
    backdrop.className = 'xw-ob-backdrop is-hidden';
    backdrop.hidden = true;
    document.body.appendChild(backdrop);
    return backdrop;
  }

  createLightbox() {
    const lightbox = document.createElement('div');
    lightbox.id = 'xwPersonalVideoLightbox';
    lightbox.className = 'xw-ob-lightbox is-hidden';
    lightbox.hidden = true;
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
    return lightbox;
  }

  initialUpdaterState() {
    const updaterState = {
      open: false,
      busy: false,
      channel: 'stable',
      githubRepo: 'Anti-entropy-Creative-Studio/xuanwu-ai',
      currentVersion: '1.0.5-personal-solo',
      latestVersion: '',
      activeTag: 'builtin',
      previousTag: '',
      updateAvailable: false,
      requiresShellInstaller: false,
      archiveUrl: '',
      archiveSha256: '',
      installerUrl: '',
      notes: '',
      statusMessage: '选择发布通道后检查更新。',
      warning: ''
    };
    return updaterState;
  }

  createUpdaterBackdrop() {
    const updaterBackdrop = document.createElement('div');
    updaterBackdrop.id = 'xwPersonalUpdaterBackdrop';
    updaterBackdrop.className = 'xw-ob-backdrop is-hidden';
    updaterBackdrop.hidden = true;
    document.body.appendChild(updaterBackdrop);
    return updaterBackdrop;
  }

  closeLightbox = () => {
    const { lightbox, backdrop, state } = this;
    const lbVid = lightbox.querySelector('#xwOnboardingLightboxVideo');
    const inlineVid = backdrop.querySelector('#xwOnboardingVideo');
    const snap = state.videoSnapshot || { paused: true, playbackRate: 1 };
    const rate = (lbVid && lbVid.playbackRate) || snap.playbackRate || 1;
    const wasPaused = lbVid ? Boolean(lbVid.paused) : Boolean(snap.paused);
    state.videoSnapshot = { paused: wasPaused, playbackRate: rate };
    if (lbVid && inlineVid) {
      try { inlineVid.currentTime = lbVid.currentTime || 0; } catch (_) {}
      inlineVid.playbackRate = rate;
    }
    if (lbVid) lbVid.pause();
    lightbox.classList.add('is-hidden');
    lightbox.hidden = true;
    if (inlineVid && !wasPaused) {
      void inlineVid.play?.().catch?.(() => {});
    }
  };

  openLightbox = () => {
    const { lightbox, backdrop, state } = this;
    const inlineVid = backdrop.querySelector('#xwOnboardingVideo');
    const lbVid = lightbox.querySelector('#xwOnboardingLightboxVideo');
    const resumeTime = inlineVid?.currentTime || 0;
    const wasPaused = inlineVid ? Boolean(inlineVid.paused) : true;
    const rate = (inlineVid && inlineVid.playbackRate) || 1;
    state.videoSnapshot = { paused: wasPaused, playbackRate: rate };
    if (inlineVid) inlineVid.pause();
    lightbox.hidden = false;
    lightbox.classList.remove('is-hidden');
    if (lbVid) {
      try { lbVid.currentTime = resumeTime; } catch (_) {}
      lbVid.playbackRate = rate;
      if (!wasPaused) {
        void lbVid.play?.().catch?.(() => {});
      }
    }
  };

  patchStep2StatusSlots = () => {
    const { state, backdrop } = this;
    const mountedVideo = backdrop?.querySelector?.('#xwOnboardingVideo');
    if (state.step !== 2 || !mountedVideo) return false;
    const copyBtn = backdrop.querySelector('#xwObCopyPermsBtn');
    if (copyBtn) {
      copyBtn.textContent = state.copiedPerms ? '已复制飞书最小权限 JSON' : '一键复制飞书最小权限 JSON';
    }
    const detailEl = backdrop.querySelector('#xwObHandshakeDetail');
    if (detailEl) {
      detailEl.textContent = String(state.handshake.detail || '');
    }
    const dotEl = backdrop.querySelector('.xw-ob-lamp .xw-ob-dot');
    if (dotEl) {
      const hsDotClass = state.handshake.ready ? 'is-ok' : (state.handshake.attempted ? 'is-err' : '');
      dotEl.className = `xw-ob-dot ${hsDotClass}`.trim();
    }
    return true;
  };

  mountReopenButton = () => {
    const { updaterApi, openOutboundAlertGuide, open } = this;
    const host = document.querySelector('.top-left-guide-bar') || document.querySelector('.top-chrome-bar') || document.body;
    if (!document.getElementById('xwOnboardingReopenBtn')) {
      const btn = document.createElement('button');
      btn.id = 'xwOnboardingReopenBtn';
      btn.type = 'button';
      btn.className = 'xw-ob-reopen-pill';
      btn.textContent = '配置向导';
      btn.title = '打开玄武 AI 个人版三步开箱配置向导';
      btn.addEventListener('click', () => open(1));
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
      host.appendChild(ubtn);
    }
    if (!document.getElementById('xwOutboundAlertBar')) {
      const abtn = document.createElement('button');
      abtn.id = 'xwOutboundAlertBar';
      abtn.type = 'button';
      abtn.className = 'xw-outbound-alert-bar is-hidden';
      abtn.hidden = true;
      abtn.addEventListener('click', () => openOutboundAlertGuide());
      host.appendChild(abtn);
    }
    this.bindLadderButtons();
  };

  sourceToken = () => {
    const { updaterState } = this;
    return JSON.stringify([updaterState.githubRepo, updaterState.channel, this.updateEpoch]);
  };

  clearOffer = () => {
    const { updaterState, updaterBackdrop } = this;
    updaterState.warning = '';
    updaterState.offerToken = '';
    disableStaleActions(updaterBackdrop);
    Object.assign(updaterState, {
      updateAvailable: false, latestVersion: '', requiresShellInstaller: false,
      archiveSha256: '', archiveUrl: '', notes: '', installerUrl: ''
    });
  };

  switchWarning = (result) => {
    if (result.reason === 'SWITCH_UNCONFIRMED') return '版本切换未获确认，请核对当前版本和守护状态。';
    if (result.recovery) return recoveryMessage(result);
    return sourceOrPointerMessage(result);
  };

  updateWarning = (result) => {
    const { aclWarning, switchWarning } = this;
    const reason = String(result.reason || result.status || '');
    if (/not allowed by ACL|HOST_ACL_DENIED/i.test(reason))
      return aclWarning;
    if (/UPDATER_(?:CLI|EXIT|BAD_OUTPUT|RUNTIME|LAUNCH|IO)/.test(reason))
      return '更新 CLI 子进程失败，未取得有效结果。';
    if (/HOST_|TAURI_|PREVIEW|TRANSPORT/.test(reason)) return '桌面通信失败，更新状态未知。';
    return switchWarning(result);
  };

  reportUpdateFailure = (result) => {
    const { updaterState, updaterBackdrop, aclWarning, clearOffer, updateWarning } = this;
    clearOffer();
    const recovery = result.recovery;
    const detail = recovery
      ? recoveryDetail(recovery)
      : '';
    updaterState.statusMessage = updateWarning(result) + detail;
    updaterState.warning = updaterState.statusMessage;
    if (!updaterState.open && updaterState.warning === aclWarning) {
      updaterState.open = true;
      updaterBackdrop.hidden = false;
      updaterBackdrop.classList.remove('is-hidden');
    }
  };

  resetUpdateSource = (field, value) => {
    const { updaterState, clearOffer, refreshSourceDom } = this;
    if (this.switching || updaterState[field] === value) return;
    updaterState[field] = value;
    this.updateEpoch += 1;
    clearOffer();
    updaterState.busy = false;
    updaterState.statusMessage = '发布源已变更，请重新检查。';
    refreshSourceDom();
  };

  refreshSourceDom = () => {
    const { updaterBackdrop, syncUpdaterTopbarPill, renderUpdaterModal } = this;
    const field = updaterBackdrop.querySelector('#xwUpdRepo');
    const focused = field && document.activeElement === field;
    const caret = field?.selectionStart;
    syncUpdaterTopbarPill();
    renderUpdaterModal();
    const next = updaterBackdrop.querySelector('#xwUpdRepo');
    if (focused && next) {
      next.focus();
      next.setSelectionRange(caret, caret);
    }
  };

  invokeUpdate = async (action, payload) => {
    try {
      const response = await XuanwuHostTransport.invokeUpdaterAction(action, payload);
      if (response?.ok !== true || response.error || response.reason || (Object.hasOwn(response, 'exit') && response.exit !== 0))
        return { ok: false, reason: response?.reason || 'HOST_INVOKE_FAILED' };
      if (typeof response.data?.ok !== 'boolean') return { ok: false, reason: 'UPDATER_BAD_OUTPUT' };
      return response.data;
    } catch (error) {
      const denied = /not allowed by ACL|HOST_ACL_DENIED/i.test(String(error));
      return { ok: false, reason: denied ? 'HOST_ACL_DENIED' : 'HOST_INVOKE_FAILED' };
    }
  };

  consistentOffer = (data) => {
    const { updaterState } = this;
    return data?.ok === true && typeof data.update_available === 'boolean'
      && typeof data.requires_shell_installer === 'boolean' && typeof data.latest_version === 'string'
      && (!Object.hasOwn(data, 'current_version') || (typeof data.current_version === 'string' && Boolean(data.current_version.trim())))
      && (!Object.hasOwn(data, 'channel') || data.channel === updaterState.channel) && !['error', 'reason', 'recovery'].some(k => Object.hasOwn(data, k))
      && (!Object.hasOwn(data, 'github_repo') || data.github_repo === updaterState.githubRepo)
      && (!Object.hasOwn(data, 'exit') || data.exit === 0);
  };

  validOffer = (data) => {
    const { consistentOffer } = this;
    if (!consistentOffer(data)) return false;
    if (!data.update_available) return Boolean(data.latest_version.trim());
    if (!data.latest_version.trim()) return false;
    if (data.requires_shell_installer) return validReleaseLink(data.installer_url);
    return validReleaseLink(data.archive_url) && typeof data.archive_sha256 === 'string' && /^[0-9a-f]{64}$/i.test(data.archive_sha256);
  };

  syncUpdaterTopbarPill = () => {
    const { updaterState, showUpdateWarning } = this;
    const ubtn = document.getElementById('xwUpdaterTopbarBtn');
    if (!ubtn || showUpdateWarning(ubtn)) return;
    ubtn.classList.toggle('is-update-ready', Boolean(updaterState.updateAvailable));
    if (updaterState.updateAvailable && updaterState.latestVersion) {
      ubtn.innerHTML = `<span class="xw-upd-pill-dot"></span><span>发现新版本 ${esc(updaterState.latestVersion)} · 一键更新</span>`;
      ubtn.title = `检测到 ${updaterState.channel} 通道新版本 ${updaterState.latestVersion}，点击一键热更覆盖`;
      return;
    }
    ubtn.textContent = '检查更新';
    ubtn.title = `当前版本 ${updaterState.currentVersion}（点击检查 GitHub 热覆盖更新或回滚）`;
  };

  showUpdateWarning = (button) => {
    const { updaterState } = this;
    if (!updaterState.warning) return;
    button.textContent = updaterState.warning;
    button.title = updaterState.warning;
    button.classList.remove('is-update-ready');
    return true;
  };

  switchControlState = () => {
    return this.switching ? 'disabled' : '';
  };

  updaterActionButton = () => {
    const { updaterState } = this;
    return updaterState.requiresShellInstaller
      ? `<button id="xwUpdOpenInstallerBtn" type="button" class="xw-ob-btn-primary">下载完整安装包 (${esc(updaterState.latestVersion)})</button>`
      : `<button id="xwUpdApplyBtn" type="button" class="${updaterState.updateAvailable ? 'xw-ob-btn-primary' : 'xw-ob-btn-soft'}" ${updaterState.busy || !updaterState.updateAvailable ? 'disabled' : ''}>${updaterState.busy ? '正在拉取热更包...' : '一键热更覆盖'}</button>`;
  };

  updaterChannelSelection = (channel) => {
    const { updaterState } = this;
    return updaterState.channel === channel ? 'selected' : '';
  };

  updaterBusyState = () => {
    const { updaterState } = this;
    return updaterState.busy ? 'disabled' : '';
  };

  bindUpdaterSource = () => {
    const { updaterBackdrop, updaterApi, resetUpdateSource } = this;
    const closeBtn = updaterBackdrop.querySelector('#xwUpdCloseBtn');
    if (closeBtn) closeBtn.addEventListener('click', () => updaterApi.close());
    const chEl = updaterBackdrop.querySelector('#xwUpdChannel');
    if (chEl) chEl.addEventListener('change', (ev) => { resetUpdateSource('channel', ev.target.value); });
    const repoEl = updaterBackdrop.querySelector('#xwUpdRepo');
    if (repoEl) repoEl.addEventListener('input', (ev) => { resetUpdateSource('githubRepo', ev.target.value.trim()); });
    const chkBtn = updaterBackdrop.querySelector('#xwUpdCheckBtn');
    if (chkBtn) chkBtn.addEventListener('click', () => { void updaterApi.check(false); });
  };

  runBoundAction = (token, action) => {
    const { sourceToken } = this;
    if (token === sourceToken()) return action();
  };

  bindUpdaterActions = () => {
    const { updaterState, updaterBackdrop, updaterApi, sourceToken, runBoundAction } = this;
    const token = sourceToken();
    const applyBtn = updaterBackdrop.querySelector('#xwUpdApplyBtn');
    if (applyBtn) applyBtn.addEventListener('click', () => { void runBoundAction(token, updaterApi.applyFast); });
    const rbBtn = updaterBackdrop.querySelector('#xwUpdRollbackBtn');
    if (rbBtn) rbBtn.addEventListener('click', () => { void runBoundAction(token, updaterApi.rollback); });
    const dlBtn = updaterBackdrop.querySelector('#xwUpdOpenInstallerBtn');
    if (dlBtn) {
      dlBtn.addEventListener('click', () => {
        if (token === updaterState.offerToken && token === sourceToken() && updaterState.installerUrl) window.open(updaterState.installerUrl, '_blank', 'noopener');
      });
    }
  };

  renderUpdaterModal = () => {
    const { updaterState, updaterBackdrop, switchControlState, updaterActionButton, updaterChannelSelection,
      updaterBusyState, bindUpdaterSource, bindUpdaterActions } = this;
    if (!updaterState.open) return;
    const actionBtnHtml = updaterActionButton();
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
              <select id="xwUpdChannel" ${switchControlState()} class="xw-ob-select">
                <option value="stable" ${updaterChannelSelection('stable')}>Stable 稳定发布通道</option>
                <option value="canary" ${updaterChannelSelection('canary')}>Canary 内测热更通道 (prerelease)</option>
              </select>
            </label>
            <label class="xw-ob-field">
              <span>GitHub 仓库 (owner/repo)</span>
              <input id="xwUpdRepo" ${switchControlState()} class="xw-ob-input" value="${esc(updaterState.githubRepo)}" placeholder="Anti-entropy-Creative-Studio/xuanwu-ai" />
            </label>
          </div>
          <div class="xw-ob-status-box">
            <div>
              <div><strong>当前版本：</strong>${esc(updaterState.currentVersion)}（热更层：<code>${esc(updaterState.activeTag)}</code>）</div>
              <div style="font-size:12px;opacity:0.8;margin-top:3px;">${esc(updaterState.statusMessage)}</div>
            </div>
            <button id="xwUpdCheckBtn" type="button" class="${checkBtnClass}" ${updaterBusyState()}>立即检查更新</button>
          </div>
          ${updaterState.notes ? `<div class="xw-upd-notes">${esc(updaterState.notes)}</div>` : ''}
        </div>
        <div class="xw-ob-foot">
          <div style="font-size:12px;opacity:0.74;">热更仅写入用户目录 releases/，0 字节触碰 PersonVault、账本与钥匙串 · 每次最多等待 12 秒，心跳须在过去 15 秒内。切换失败后核对恢复结果</div>
          <div style="display:flex;gap:8px;">
            <button id="xwUpdRollbackBtn" type="button" class="xw-ob-btn-soft" ${updaterBusyState()}>一键回滚上一版本</button>
            ${actionBtnHtml}
          </div>
        </div>
      </div>
    `;
    bindUpdaterSource();
    bindUpdaterActions();
  };

  recordOffer = (d) => {
    const { updaterState, sourceToken, clearOffer } = this;
    updaterState.warning = '';
    updaterState.currentVersion = String(d.current_version || updaterState.currentVersion);
    updaterState.latestVersion = d.latest_version.trim();
    updaterState.activeTag = String(d.active_tag || updaterState.activeTag);
    updaterState.previousTag = String(d.previous_tag || '');
    updaterState.offerToken = sourceToken();
    updaterState.updateAvailable = Boolean(d.update_available);
    updaterState.requiresShellInstaller = Boolean(d.requires_shell_installer);
    updaterState.archiveUrl = String(d.archive_url || '');
    updaterState.archiveSha256 = String(d.archive_sha256 || '');
    updaterState.installerUrl = String(d.installer_url || '');
    updaterState.notes = String(d.notes || '');
    updaterState.statusMessage = updaterState.updateAvailable
      ? `发现新版本 ${updaterState.latestVersion}（通道：${updaterState.channel}），可一键热更覆盖。`
      : `当前已是最新版本 (${updaterState.currentVersion})。`;
    if (!d.update_available) clearOffer();
  };

  receiveOffer = (data) => {
    const { reportUpdateFailure, validOffer, syncUpdaterTopbarPill, renderUpdaterModal, recordOffer } = this;
    const result = data?.ok !== false && !validOffer(data) ? { ok: false, reason: 'UPDATER_BAD_OUTPUT' } : data;
    if (result.ok === true) recordOffer(result);
    if (!result.ok) reportUpdateFailure(result);
    syncUpdaterTopbarPill();
    renderUpdaterModal();
    return result;
  };

  switchRelease = async (action, payload) => {
    const { updaterState, clearOffer, reportUpdateFailure, invokeUpdate, syncUpdaterTopbarPill,
      renderUpdaterModal } = this;
    if (this.switching || updaterState.busy) return { ok: false, reason: 'UPDATE_BUSY' };
    this.switching = true;
    this.updateEpoch += 1;
    clearOffer();
    updaterState.busy = true;
    updaterState.warning = '';
    updaterState.statusMessage = '正在切换版本并核对守护状态…';
    syncUpdaterTopbarPill();
    renderUpdaterModal();
    const result = verifySwitch(action, payload, await invokeUpdate(action, payload), updaterState);
    this.switching = false;
    updaterState.busy = false;
    if (result.ok === true) updaterState.statusMessage = '版本操作已完成。';
    if (!result.ok) reportUpdateFailure(result);
    syncUpdaterTopbarPill();
    renderUpdaterModal();
    return result;
  };

  patchEmbeddingStatusDom = () => {
    const { state, backdrop } = this;
    const box = backdrop.querySelector('#xwObEmbeddingStatusBox');
    if (!box) return;
    const dot = box.querySelector('#xwObEmbDot');
    const detail = box.querySelector('#xwObEmbDetail');
    if (dot) dot.className = `xw-ob-dot ${state.embedding.ok ? 'is-ok' : ''}`;
    if (detail) detail.textContent = state.embedding.detail;
  };

  receiveEmbedding = (res, epoch) => {
    const { state, patchEmbeddingStatusDom } = this;
    const d = res?.ok === true && res.data || {};
    state.embedding = {
      ok: Boolean(d.ok && Number(d.dim) === 768),
      dim: Number(d.dim || 0),
      endpoint: String(d.endpoint || 'http://127.0.0.1:11234/v1/embeddings'),
      detail: d.ok
        ? `768 维本地向量服务已就绪 (${d.endpoint || '127.0.0.1:11234'})`
        : `未检测到 127.0.0.1:11234 向量响应 (${d.error || '待拉起内置 llama-server'})`
    };
    if (state.open && epoch === state.openEpoch) patchEmbeddingStatusDom();
    return state.embedding;
  };

  probeEmbedding = async () => {
    const { state, receiveEmbedding, hostReceipt } = this;
    const epoch = state.openEpoch;
    const res = await hostReceipt('personalEmbeddingHealth', { port: 11234 });
    if (epoch !== state.openEpoch) return false;
    return receiveEmbedding(res, epoch);
  };

  payload = () => {
    const { state } = this;
    const fastName = String(state.fastModelName || '').trim();
    const deepName = String(state.deepModelName || fastName).trim();
    return {
      preset: state.preset,
      model_base_url: state.modelBaseUrl,
      model_name: fastName,
      fast_model_name: fastName,
      deep_model_name: deepName,
      feishu_app_id: state.feishuAppId,
      embedding_port: 11234
    };
  };

  invalidateCheck = () => {
    const { state, stepNames } = this;
    state.openEpoch += 1;
    state.completed = false;
    state.selfcheck = {
      ran: false, allOk: false,
      steps: Object.fromEntries(stepNames.map(name => [name, {
        ok: false, detail: '未确认，请检查桌面端连接后重试'
      }]))
    };
    return state.openEpoch;
  };

  onboardingFailure = (message) => {
    const { state, invalidateCheck, render } = this;
    invalidateCheck();
    state.resetStatus = message;
    state.handshake = { attempted: true, ready: false, detail: message };
    try { localStorage.removeItem('xuanwu_personal_onboarding_done_v1'); } catch (_) {}
    if (state.open) render();
    return false;
  };

  hostReceipt = async (route, params) => {
    try { return await XuanwuHostTransport.request(route, params); }
    catch (_) { return null; }
  };

  secretSaved = (saved, epoch) => {
    const { state, onboardingFailure } = this;
    if (epoch !== state.openEpoch) return false;
    if (saved?.ok !== true) return onboardingFailure('系统凭据未保存，请检查桌面端连接及权限后重试');
    return true;
  };

  receiveSavedConfig = (result, epoch) => {
    const { state, onboardingFailure } = this;
    if (epoch !== state.openEpoch) return false;
    if (result?.ok !== true || result.data?.ok !== true) {
      return onboardingFailure('未收到配置文件落盘回执，请检查桌面端连接及目录写入权限');
    }
    state.resetStatus = '';
    return true;
  };

  persistStepInputs = async () => {
    const { state, payload, hostReceipt, secretSaved, receiveSavedConfig } = this;
    const epoch = state.openEpoch;
    const keys = [['model_api_key', state.modelApiKey], ['feishu_app_secret', state.feishuAppSecret]];
    for (const [account, value] of keys) {
      if (!value) continue;
      let saved;
      try { saved = await XuanwuHostTransport.setSecret(KEYCHAIN_SERVICE, account, value); }
      catch (_) { saved = null; }
      if (!secretSaved(saved, epoch)) return false;
    }
    const result = await hostReceipt('personalSaveOnboarding', payload());
    return receiveSavedConfig(result, epoch);
  };

  receiveHandshake = (res, reqEpoch) => {
    const { state, onboardingFailure, render, patchStep2StatusSlots } = this;
    if (reqEpoch !== state.openEpoch) return false;
    if (res?.ok !== true || typeof res.data?.ok !== 'boolean') return onboardingFailure('未收到完整握手回执');
    state.handshake = { attempted: true, ready: res.data.ok, detail: humanizeFeishuStatus(res.data, res.data.ok) };
    if (state.open && !patchStep2StatusSlots()) render();
    return state.handshake;
  };

  triggerHandshake = async () => {
    const { state, invalidateCheck, hostReceipt, persistStepInputs, receiveHandshake,
      render, patchStep2StatusSlots } = this;
    const reqEpoch = invalidateCheck();
    if (!(await persistStepInputs()) || reqEpoch !== state.openEpoch) return false;
    state.handshake = { attempted: true, ready: false, detail: '正在连接飞书网关…' };
    if (state.open && !patchStep2StatusSlots()) render();
    const res = await hostReceipt('personalFeishuHandshake', { feishu_app_id: state.feishuAppId });
    return receiveHandshake(res, reqEpoch);
  };

  checkDetails = (paths, embedding, model, feishu) => {
    return [
      paths.ok ? '配置目录读写正常' : '目录创建或写入探测失败',
      embedding.ok ? '768 维向量服务已就绪' : '向量服务未通过自检',
      model.ok ? '主模型端点已配置' : '主模型端点未配置',
      humanizeFeishuStatus(feishu, feishu.ok)
    ];
  };

  completeCheck = (allOk) => {
    const { state, render } = this;
    state.completed = allOk;
    state.resetStatus = allOk ? '' : '自检或完成标记未确认，请检查后重试';
    try {
      const operation = allOk ? 'setItem' : 'removeItem';
      localStorage[operation]('xuanwu_personal_onboarding_done_v1', '1');
    } catch (_) {}
    if (state.open) render();
    return state.selfcheck;
  };

  receiveCheck = (res) => {
    const { state, stepNames, expected, onboardingFailure, checkDetails,
      completeCheck } = this;
    const d = res?.data;
    const st = d?.steps;
    if (res?.ok !== true || typeof d?.ok !== 'boolean' ||
        !expected.every(k => typeof st?.[k]?.ok === 'boolean')) {
      return onboardingFailure('未收到完整桌面端自检回执，无法判定飞书或向量状态');
    }
    const [paths, embedding, model, feishu] = expected.map(k => st[k]);
    const allOk = d.ok === true && d.marker_ok === true && expected.every(k => st[k].ok === true);
    const details = checkDetails(paths, embedding, model, feishu);
    state.handshake = { attempted: true, ready: feishu.ok, detail: details[3] };
    state.selfcheck = { ran: true, allOk, steps: Object.fromEntries(stepNames.map((name, i) =>
      [name, { ok: st[expected[i]].ok === true, detail: details[i] }])) };
    return completeCheck(allOk);
  };

  runSelfCheck = async () => {
    const { state, payload, invalidateCheck, hostReceipt, persistStepInputs,
      receiveCheck, render } = this;
    const reqEpoch = invalidateCheck();
    if (state.open) render();
    if (!(await persistStepInputs()) || reqEpoch !== state.openEpoch) return false;
    const res = await hostReceipt('personalSelfCheck', payload());
    if (reqEpoch !== state.openEpoch) return false;
    return receiveCheck(res);
  };

  nextStep = async () => {
    const { state, invalidateCheck, persistStepInputs, setStep } = this;
    const epoch = invalidateCheck();
    if (!(await persistStepInputs()) || epoch !== state.openEpoch) return false;
    setStep(state.step + 1);
    return true;
  };

  renderStep1 = () => {
    const { state } = this;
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
        <div id="xwObEmbeddingStatusBox" class="xw-ob-status-box">
          <div class="xw-ob-lamp">
            <span id="xwObEmbDot" class="xw-ob-dot ${state.embedding.ok ? 'is-ok' : ''}"></span>
            <span>内置 768 维向量引擎 (embeddinggemma-300m-qat @ :11234)</span>
          </div>
          <div style="display:flex;align-items:center;gap:10px;">
            <span id="xwObEmbDetail" style="font-size:12px;opacity:0.86;">${esc(state.embedding.detail)}</span>
            <button id="xwObProbeEmbBtn" type="button" class="xw-ob-btn-soft">重新检测</button>
          </div>
        </div>
      </div>
    `;
  };

  renderConnectOutboundCard = () => {
    const { state } = this;
    const host = document.querySelector('#subpageOverlay .sp-canvas-body') || document.querySelector('#subpageOverlay .sp-shell-body');
    const existing = document.getElementById('xwConnectOutboundAlertCard');
    const err = state.outboundError;
    if (!err) {
      if (existing) existing.remove();
      return;
    }
    if (!host) return;
    const card = existing || document.createElement('div');
    card.id = 'xwConnectOutboundAlertCard';
    card.className = 'xw-connect-outbound-card';
    card.innerHTML = `
      <div><strong>已生成回复，飞书未授权发送（错误码 ${esc(err.code)}）</strong></div>
      <div style="margin-top:4px;">${esc(err.humanHint)}</div>
      <div style="margin-top:4px;font-size:11.5px;opacity:0.8;">阶段：${esc(err.stage)} · 状态：${esc(err.status)} · log_id：${esc(err.logId)}</div>
    `;
    if (!existing) host.insertBefore(card, host.firstChild);
  };

  syncOutboundAlertDom = () => {
    const { state, renderConnectOutboundCard } = this;
    const bar = document.getElementById('xwOutboundAlertBar');
    const err = state.outboundError;
    if (bar) {
      if (err) {
        bar.hidden = false;
        bar.classList.remove('is-hidden');
        bar.innerHTML = `<span class="xw-outbound-alert-dot"></span><span>已生成回复，飞书未授权发送（错误码 ${esc(err.code)}）· 请点击查看连接舱排障指引</span>`;
        bar.title = err.humanHint;
      }
      if (!err) {
        bar.hidden = true;
        bar.classList.add('is-hidden');
      }
    }
    renderConnectOutboundCard();
  };

  openOutboundAlertGuide = () => {
    const { renderConnectOutboundCard, open } = this;
    const connectNode = document.querySelector('[data-subpage-id="connect"], [data-module-id="connect"]');
    if (connectNode && typeof connectNode.click === 'function') {
      connectNode.click();
      window.setTimeout(() => renderConnectOutboundCard(), 280);
      return;
    }
    open(3);
  };

  refreshOutboundAlertState = async () => {
    const { state, syncOutboundAlertDom, render } = this;
    try {
      const res = await XuanwuHostTransport.request('connectState', { scope: 'feishu' });
      const data = res && res.ok ? res.data : null;
      state.outboundError = extractOutboundAlert(data);
      syncOutboundAlertDom();
      if (state.open && state.step === 3) render();
    } catch (_) {}
    return state.outboundError;
  };

  renderStep2 = () => {
    const { state } = this;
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
            <strong>飞书开放平台最小权限集（仅个人私聊、实时卡片与表情回应 6 项）</strong>
            <div style="font-size:11.8px;opacity:0.78;margin-top:2px;">im:message · im:message.p2p_msg:readonly · im:message:send_as_bot · im:message:update · im:resource · im:message.reactions:write_only</div>
            <div style="font-size:11.5px;opacity:0.74;margin-top:2px;">长连接事件与回调请同时勾选：im.message.receive_v1（接收消息）与 card.action.trigger（卡片交互回调）</div>
          </div>
          <button id="xwObCopyPermsBtn" type="button" class="xw-ob-btn-primary">
            ${state.copiedPerms ? '已复制飞书最小权限 JSON' : '一键复制飞书最小权限 JSON'}
          </button>
        </div>
        <div id="xwObFeishuTenantNotice" class="xw-ob-amber-alert">${esc(FEISHU_TENANT_21001_NOTICE)}</div>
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
  };

  renderStep3 = () => {
    const { state } = this;
    const s = state.selfcheck.steps;
    const rows = [
      ['1. 跨平台数据目录与单实例锁', s.paths],
      ['2. 768 维本地向量 /v1/embeddings', s.embedding],
      ['3. FAST / DEEP 主推理模型配置', s.model],
      ['4. 飞书令牌与 WebSocket 握手', s.feishu]
    ];
    const cards = rows.map(this.checkItem).join('');
    const alertInfo = detectStep3OutboundAlert(s.feishu.detail, state.handshake.detail, state.outboundError);
    const alertHtml = alertInfo
      ? `<div id="xwObStep3OutboundAlert" class="xw-ob-amber-alert"><strong>飞书出站令牌拦截提醒（错误码 ${esc(alertInfo.code)}）：</strong>${esc(alertInfo.humanHint)}</div>`
      : '';
    const checkBtnClass = state.selfcheck.allOk ? 'xw-ob-btn-soft' : 'xw-ob-btn-primary';
    const checkBtnLabel = state.selfcheck.ran ? '重新自检' : '开始全链路自检';
    return `
      <div class="xw-ob-panel">
        <div class="xw-ob-checklist">${cards}</div>
        ${alertHtml}
        <div class="xw-ob-status-box">
          <span>自检四项全绿后将自动写入 <code>onboarding_completed.json</code> 并平滑交接后台飞书守护进程。</span>
          <button id="xwObRunSelfCheckBtn" type="button" class="${checkBtnClass}">${checkBtnLabel}</button>
        </div>
      </div>
    `;
  };

  bindModelFields = () => {
    const { state, backdrop, invalidateCheck, render } = this;
    const presetEl = backdrop.querySelector('#xwObPreset');
    if (presetEl) {
      presetEl.addEventListener('change', (ev) => {
        const key = ev.target.value;
        const p = MODEL_PRESETS[key] || MODEL_PRESETS.cloud_openai_compat;
        invalidateCheck();
        state.preset = key;
        state.modelBaseUrl = p.baseUrl;
        state.fastModelName = p.fastModel;
        state.deepModelName = p.deepModel;
        render();
      });
    }
    const bindInput = (sel, key) => {
      const el = backdrop.querySelector(sel);
      if (el) el.addEventListener('input', (ev) => { invalidateCheck(); state[key] = ev.target.value; });
    };
    bindInput('#xwObFastModel', 'fastModelName');
    bindInput('#xwObDeepModel', 'deepModelName');
    bindInput('#xwObBaseUrl', 'modelBaseUrl');
    bindInput('#xwObApiKey', 'modelApiKey');
    bindInput('#xwObFeishuId', 'feishuAppId');
    bindInput('#xwObFeishuSecret', 'feishuAppSecret');
  };

  bindSetupTools = () => {
    const { state, backdrop, openLightbox, probeEmbedding, render } = this;
    const embBtn = backdrop.querySelector('#xwObProbeEmbBtn');
    if (embBtn) embBtn.addEventListener('click', () => { void probeEmbedding(); });

    const zoomBtn = backdrop.querySelector('#xwObZoomVideoBtn');
    if (zoomBtn) zoomBtn.addEventListener('click', openLightbox);

    const copyBtn = backdrop.querySelector('#xwObCopyPermsBtn');
    if (copyBtn) {
      copyBtn.addEventListener('click', async () => {
        await copyTextSafe(FEISHU_PERMISSIONS_JSON);
        state.copiedPerms = true;
        if (!this.patchStep2StatusSlots()) render();
      });
    }
  };

  bindStepHandlers = () => {
    const { backdrop, triggerHandshake, runSelfCheck, bindModelFields, bindSetupTools } = this;
    bindModelFields();
    bindSetupTools();
    const hsBtn = backdrop.querySelector('#xwObHandshakeBtn');
    if (hsBtn) hsBtn.addEventListener('click', () => { void triggerHandshake(); });

    const scBtn = backdrop.querySelector('#xwObRunSelfCheckBtn');
    if (scBtn) scBtn.addEventListener('click', () => { void runSelfCheck(); });
  };

  nextAction = () => {
    const { state } = this;
    const enterBtnClass = state.selfcheck.allOk ? 'xw-ob-btn-primary' : 'xw-ob-btn-soft';
    return state.step < 3
      ? '<button id="xwObNextBtn" type="button" class="xw-ob-btn-primary">下一步</button>'
      : `<button id="xwObEnterBtn" ${state.selfcheck.allOk ? '' : 'disabled'} type="button" class="${enterBtnClass}">进入玄武 AI 个人版</button>`;
  };

  stepClass = (step) => {
    const { state } = this;
    return state.step === step ? 'is-active' : '';
  };

  enterWhenReady = () => {
    const { state, close } = this;
    if (!state.selfcheck.allOk) return;
    close();
  };

  bindWizardControls = () => {
    const { state, backdrop, resetCacheAndConnection, close, setStep } = this;
    backdrop.querySelectorAll('[data-ob-step]').forEach((btn) => {
      btn.addEventListener('click', () => setStep(Number(btn.getAttribute('data-ob-step'))));
    });
    const closeBtn = backdrop.querySelector('#xwObCloseBtn');
    if (closeBtn) closeBtn.addEventListener('click', close);
    const resetBtn = backdrop.querySelector('#xwObResetCacheBtn');
    if (resetBtn) resetBtn.addEventListener('click', () => { void resetCacheAndConnection(); });
    const prevBtn = backdrop.querySelector('#xwObPrevBtn');
    if (prevBtn) prevBtn.addEventListener('click', () => setStep(state.step - 1));
  };

  bindWizardEntry = () => {
    const { backdrop, nextStep, enterWhenReady } = this;
    const nextBtn = backdrop.querySelector('#xwObNextBtn');
    if (nextBtn) nextBtn.addEventListener('click', nextStep);
    const enterBtn = backdrop.querySelector('#xwObEnterBtn');
    if (enterBtn) enterBtn.addEventListener('click', enterWhenReady);
  };

  render = () => {
    const { state, backdrop, STEP_RENDERERS, renderStep1, bindStepHandlers,
      nextAction, stepClass, bindWizardControls, bindWizardEntry } = this;
    const bodyHtml = (STEP_RENDERERS[state.step] || renderStep1)();
    const nextActionHtml = nextAction();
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
          <button type="button" class="xw-ob-step-tab ${stepClass(1)}" data-ob-step="1">Step 1 · 双模主模型与向量</button>
          <button type="button" class="xw-ob-step-tab ${stepClass(2)}" data-ob-step="2">Step 2 · 飞书 90 秒接入</button>
          <button type="button" class="xw-ob-step-tab ${stepClass(3)}" data-ob-step="3">Step 3 · 四项全链路自检</button>
        </div>
        ${bodyHtml}
        <div class="xw-ob-foot">
          <div style="display:flex;flex-direction:column;gap:4px;min-width:0;">
            <div style="font-size:12px;opacity:0.74;">所有密钥仅写入系统钥匙串，本地仅留脱敏端点 · 端口 :48776 / :11234 物理隔离</div>
            ${state.resetStatus ? `<div id="xwObResetStatusMsg" style="font-size:11.5px;color:#0f5132;">${esc(state.resetStatus)}</div>` : ''}
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
            <button id="xwObResetCacheBtn" type="button" class="xw-ob-btn-soft" title="停守护、清旧锁与旧覆盖层，100% 保留本地账本与 MEMORY.md">清理旧缓存并重置连接环境（保留本地账本与记忆）</button>
            ${state.step > 1 ? '<button id="xwObPrevBtn" type="button" class="xw-ob-btn-soft">上一步</button>' : ''}
            ${nextActionHtml}
          </div>
        </div>
      </div>
    `;
    bindWizardControls();
    bindWizardEntry();
    bindStepHandlers();
  };

  receiveReset = (res) => {
    const { state } = this;
    try { localStorage.removeItem('xuanwu_personal_onboarding_done_v1'); } catch (_) {}
    state.completed = false;
    state.handshake = { attempted: false, ready: false, detail: '连接环境已重置，请重新粘贴密钥并测试握手' };
    const ok = Boolean(res?.ok === true && res.data?.ok === true);
    state.resetStatus = ok
      ? '已清理旧缓存、旧热更层与陈旧锁，对话账本与 MEMORY.md 100% 完好。请重新粘贴密钥验证握手。'
      : '本机清理接口未返回就绪（可能处于离线只读预览态），已清理前端完成标记。';
  };

  receiveResetError = (epoch) => {
    const { state, finishReset } = this;
    if (epoch !== state.openEpoch) return;
    state.resetStatus = '未收到清理回执';
    finishReset();
  };

  finishReset = () => {
    const { state, render } = this;
    state.step = 1;
    render();
  };

  resetCacheAndConnection = async () => {
    const { state, invalidateCheck, render, receiveReset, receiveResetError,
      finishReset } = this;
    const epoch = invalidateCheck();
    state.resetStatus = '正在清理运行缓存、旧热更层与陈旧锁（本地账本与 MEMORY.md 保持不动）...';
    render();
    try {
      const res = await XuanwuHostTransport.request('personalResetCache', { mode: 'reset-keep-ledger' });
      if (epoch !== state.openEpoch) return;
      receiveReset(res);
    } catch (err) {
      receiveResetError(epoch);
      return;
    }
    finishReset();
  };

  restoreModelFields = (cfg) => {
    const { state } = this;
    if (cfg.feishu_app_id) state.feishuAppId = String(cfg.feishu_app_id);
    if (cfg.model_route_id && MODEL_PRESETS[cfg.model_route_id]) state.preset = String(cfg.model_route_id);
    if (cfg.model_base_url) state.modelBaseUrl = String(cfg.model_base_url);
  };

  restoreHostConfig = (data) => {
    const { state, restoreModelFields } = this;
    const cfg = data.config && typeof data.config === 'object' ? data.config : {};
    restoreModelFields(cfg);
    if (cfg.fast_model_name) state.fastModelName = String(cfg.fast_model_name);
    if (cfg.deep_model_name) state.deepModelName = String(cfg.deep_model_name);
    if (data.onboarding_healed) {
      state.resetStatus = '升级自愈已自动清理 v1.0.0 旧缓存与失效标记，原 App ID 与本地账本已完整保留，请重新填入密钥完成真握手。';
    }
  };

  restoreCompletion = (data) => {
    const { state, open } = this;
    if (data.completed === false) {
      try { localStorage.removeItem('xuanwu_personal_onboarding_done_v1'); } catch (_) {}
      open(1);
      return true;
    }
    if (data.completed === true) {
      try { localStorage.setItem('xuanwu_personal_onboarding_done_v1', '1'); } catch (_) {}
      state.completed = true;
      return true;
    }
    return false;
  };

  restoreOnboarding = (data) => {
    if (data?.ok !== true) return false;
    this.restoreHostConfig(data);
    return this.restoreCompletion(data);
  };

  syncHostOnboardingState = async () => {
    const { state, hostReceipt, open } = this;
    if (state.openEpoch !== 0) return;
    try {
      const res = await hostReceipt('personalOnboardingState', {});
      if (state.openEpoch !== 0) return;
      const data = res?.ok === true && res.data;
      if (this.restoreOnboarding(data)) return;
    } catch (_) {}
    open(1);
  };

  open = (step = 1) => {
    const { state, backdrop, probeEmbedding, invalidateCheck, render } = this;
    state.step = [1, 2, 3].includes(Number(step)) ? Number(step) : 1;
    invalidateCheck();
    state.open = true;
    backdrop.hidden = false;
    backdrop.classList.remove('is-hidden');
    render();
    void probeEmbedding();
  };

  close = () => {
    const { state, backdrop, closeLightbox } = this;
    closeLightbox();
    state.openEpoch += 1;
    state.open = false;
    backdrop.classList.add('is-hidden');
    backdrop.hidden = true;
  };

  setStep = (step) => {
    const { state, render } = this;
    state.step = [1, 2, 3].includes(Number(step)) ? Number(step) : 1;
    state.openEpoch += 1;
    if (state.open) render();
  };

  bindLadderButtons = () => {
    const { updaterApi, open } = this;
    const ladderOnboardBtn = document.getElementById('ladderOpenOnboardingBtn');
    if (ladderOnboardBtn && !ladderOnboardBtn.dataset.xwBound) {
      ladderOnboardBtn.dataset.xwBound = '1';
      ladderOnboardBtn.addEventListener('click', () => open(1));
    }
    const ladderUpdateBtn = document.getElementById('ladderUpdateStatusBtn');
    if (ladderUpdateBtn && !ladderUpdateBtn.dataset.xwUpdaterBound) {
      ladderUpdateBtn.dataset.xwUpdaterBound = '1';
      ladderUpdateBtn.addEventListener('click', () => updaterApi.open());
    }
  };

  checkItem = ([title, item]) => {
    const { state } = this;
    return `
        <div class="xw-ob-check-item">
          <div class="xw-ob-lamp">
            <span class="xw-ob-dot ${item.ok ? 'is-ok' : (state.selfcheck.ran ? 'is-err' : '')}"></span>
            <span>${esc(title)}</span>
          </div>
          <div style="margin-top:6px;font-size:12px;opacity:0.82;word-break:break-all;">${esc(item.detail)}</div>
        </div>
      `;
  };

  mountLightbox = () => {
    const { lightbox, closeLightbox } = this;
    const closeLbBtn = lightbox.querySelector('#xwObCloseLightboxBtn');
    if (closeLbBtn) closeLbBtn.addEventListener('click', closeLightbox);
    const nativeFsBtn = lightbox.querySelector('#xwObNativeFsBtn');
    if (nativeFsBtn) {
      nativeFsBtn.addEventListener('click', () => {
        this.fullscreenVideo();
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
  };

  fullscreenVideo = () => {
    const { lightbox } = this;
    const lbVid = lightbox.querySelector('#xwOnboardingLightboxVideo');
    if (!lbVid) return;
    if (lbVid.requestFullscreen) {
      void lbVid.requestFullscreen().catch(() => {});
      return;
    }
    if (lbVid.webkitEnterFullscreen) {
      lbVid.webkitEnterFullscreen();
    }
  };

  createUpdaterApi() {
    const { updaterState, updaterBackdrop, sourceToken, clearOffer, invokeUpdate,
      syncUpdaterTopbarPill, renderUpdaterModal, receiveOffer, switchRelease } = this;
    const session = this;
    const updaterApi = {
      open() {
        updaterState.open = true;
        updaterBackdrop.hidden = false;
        updaterBackdrop.classList.remove('is-hidden');
        renderUpdaterModal();
        void updaterApi.check(true);
      },
      close() {
        updaterState.open = false;
        updaterBackdrop.classList.add('is-hidden');
        updaterBackdrop.hidden = true;
      },
      async check(silent = false) {
        if (session.switching) return { ok: false, reason: 'UPDATE_BUSY' };
        session.updateEpoch += 1;
        const epoch = sourceToken();
        clearOffer();
        updaterState.busy = true;
        updaterState.statusMessage = '正在检查更新…';
        syncUpdaterTopbarPill();
        renderUpdaterModal();
        const result = await invokeUpdate('check', {
          channel: updaterState.channel, github_repo: updaterState.githubRepo
        });
        if (epoch !== sourceToken()) return { ok: false, reason: 'STALE_CHECK' };
        updaterState.busy = false;
        return receiveOffer(result);
      },
      async applyFast() {
        if (updaterState.offerToken !== sourceToken() || !updaterState.updateAvailable || updaterState.requiresShellInstaller)
          return { ok: false, reason: 'CHECK_REQUIRED' };
        return switchRelease('applyFast', {
          tag: updaterState.latestVersion, archive_url: updaterState.archiveUrl,
          expected_sha256: updaterState.archiveSha256, channel: updaterState.channel,
          github_repo: updaterState.githubRepo
        });
      },
      async rollback() {
        return switchRelease('rollback', { github_repo: updaterState.githubRepo });
      },
      getState: () => JSON.parse(JSON.stringify(updaterState))
    };
    return updaterApi;
  }

  scheduleChecks() {
    const { updaterApi, refreshOutboundAlertState, syncHostOnboardingState } = this;
    window.setTimeout(() => { void updaterApi.check(true); }, 1800);
    window.setTimeout(() => { void syncHostOnboardingState(); }, 650);
    window.setTimeout(() => { void refreshOutboundAlertState(); }, 2200);
    window.addEventListener('xuanwu:ledger-updated', () => { void refreshOutboundAlertState(); });
  }

  onboardingApi() {
    const { state, closeLightbox, openLightbox, patchStep2StatusSlots, probeEmbedding, triggerHandshake,
      runSelfCheck, refreshOutboundAlertState, resetCacheAndConnection, syncHostOnboardingState, open,
      close, setStep } = this;
    const api = {
      open,
      close,
      setStep,
      openLightbox,
      closeLightbox,
      patchStep2StatusSlots,
      probeEmbedding,
      triggerHandshake,
      runSelfCheck,
      resetCacheAndConnection,
      syncHostOnboardingState,
      refreshOutboundAlertState,
      copyPermissionsJson: () => copyTextSafe(FEISHU_PERMISSIONS_JSON),
      getPermissionsJson: () => FEISHU_PERMISSIONS_JSON,
      getState: () => JSON.parse(JSON.stringify(state))
    };
    return api;
  }
}
