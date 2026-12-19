/**
 * Declarative Subpage Controller (v2.8 — Single-Slot In-Place Spatial Transition)
 * Drives any module registered in SUBPAGE_REGISTRY (starting with 'chat' · 玄武AI · 对话):
 *   - Smooth 680ms in-place transition: portal fades out while v2.7 sculpture recedes to 17% shallow fog relief!
 *   - Top 3 colorless Apple Liquid Glass control groups:
 *       Left:   ← 收卷返回门户 (single-slot return & auto-release paper lock!)
 *       Center: 玄武AI · 对话 + segmented switch (我的私聊话题 | 授权群重点话题)
 *       Right:  静伴 · 开启 (shared Sibelius companion sampler) + whisper day/night toggle
 *   - Left vertical 4-node state machine + Right Bach S-slur curved 5-node state machine
 *   - Whole-sentence colorless Apple Liquid Glass capsules (LXGW WenKai, weight 400, letter-spacing 0.15cm, #3E3933)
 *   - Clicking any capsule reveals an unframed feathered parchment read-only detail popover (zero chat input box!)
 *   - Live read-only fetch from /api/readonly/dialogue-state with seamless offline snapshot fallback
 */
import { SUBPAGE_REGISTRY } from './subpage_registry.js';
import { createRightArcSculptureEngine } from './right_arc_sculpture.js';
import { iconSvg } from './v34_icons.js';
import { XuanwuDockFlight, MAGNETIC_TACTILE } from './v34_tactile_dock.js';
import { XuanwuHostTransport } from './host_transport.js';

const MODULE_WARMTH_BASE = {
  chat: 0.06,
  memory: 0.14,
  task: 0.04,
  skill: 0.08,
  observe: 0.02,
  connect: 0.05
};

const CAPSULE_BASE_HZ = [196.0, 220.0, 246.94, 261.63, 293.66, 329.63, 261.63, 293.66, 220.0];

export function createSubpageController({
  overlayEl,
  sculptureCanvasEl,
  pencilImgEl,
  bodyImgEl,
  audioFoley,
  companionAudio,
  onReturnToPortal,
  onToggleTheme,
  onWakeLoop,
  onEnterSubpageSleep
}) {
  const rightArcSculpture = createRightArcSculptureEngine(sculptureCanvasEl, pencilImgEl, bodyImgEl);
  void rightArcSculpture.initAssets();

  let currentModuleId = null;
  let currentScope = 'p2p';
  let activePeekNodeId = null;
  let habitDigestOpen = false;
  let memoryEditorOpen = false;
  let activeSheetId = null;
  let selectedPrefTag = '回复口吻';
  let selectedSelfTag = '当前课题';
  let liveSnapshotCache = {};
  let isNight = false;
  let openSeq = 0;
  let cleanupTimer = null;

  overlayEl.inert = true;
  overlayEl.setAttribute('aria-hidden', 'true');

  const PREF_TAGS = ['称呼偏好', '回复口吻', '汇报格式', '边界红线'];
  const SELF_TAGS = ['身份背景', '当前课题', '习惯方法', '个人事实'];

  const DEFAULT_VAULT_RECORDS = {
    work: { modelPrefs: [], selfMemories: [] },
    personal: { modelPrefs: [], selfMemories: [] }
  };
  let lastMemorySaveMessage = '';

  function getFallback(spec, scope) {
    if (!spec || !spec.fallbackData) return { nodes: {} };
    return spec.fallbackData[scope] || spec.fallbackData[spec.defaultScope] || Object.values(spec.fallbackData)[0] || { nodes: {} };
  }

  function getVaultStorageKey(scope) {
    return `xuanwu_v29_memory_vault_${scope === 'personal' ? 'personal' : 'work'}`;
  }

  function todayStr() {
    const d = new Date();
    const mm = String(d.getMonth() + 1).padStart(2, '0');
    const dd = String(d.getDate()).padStart(2, '0');
    return `${d.getFullYear()}-${mm}-${dd}`;
  }

  function loadVaultRecords(scope) {
    const safeScope = scope === 'personal' ? 'personal' : 'work';
    const liveMem = liveSnapshotCache[`memory:${safeScope}`];
    if (liveMem && liveMem.source === 'live-readonly' && liveMem.diskVault) {
      return {
        modelPrefs: Array.isArray(liveMem.diskVault.modelPrefs) ? liveMem.diskVault.modelPrefs.map((x) => ({ ...x })) : [],
        selfMemories: Array.isArray(liveMem.diskVault.selfMemories) ? liveMem.diskVault.selfMemories.map((x) => ({ ...x })) : [],
        fromDisk: true,
        vaultId: liveMem.diskVault.vaultId || '',
        memoryMdPath: liveMem.diskVault.memoryMdPath || ''
      };
    }
    try {
      const raw = window.localStorage.getItem(getVaultStorageKey(safeScope));
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && Array.isArray(parsed.modelPrefs) && Array.isArray(parsed.selfMemories)) {
          return { ...parsed, fromDisk: false };
        }
      }
    } catch {
      // Ignore storage restrictions
    }
    return { ...JSON.parse(JSON.stringify(DEFAULT_VAULT_RECORDS[safeScope])), fromDisk: false };
  }

  async function saveVaultRecords(scope, data) {
    const safeScope = scope === 'personal' ? 'personal' : 'work';
    const clean = { modelPrefs: data.modelPrefs || [], selfMemories: data.selfMemories || [] };
    const liveMem = liveSnapshotCache[`memory:${safeScope}`];
    if (liveMem && liveMem.diskVault) {
      liveMem.diskVault = { ...liveMem.diskVault, modelPrefs: clean.modelPrefs.map((x) => ({ ...x })), selfMemories: clean.selfMemories.map((x) => ({ ...x })) };
    }
    try {
      window.localStorage.setItem(getVaultStorageKey(safeScope), JSON.stringify(clean));
    } catch {
      // Ignore storage quota errors
    }
    const combined = [
      ...clean.modelPrefs.map((it) => ({ tag: it.tag, text: it.text, date: it.date || todayStr() })),
      ...clean.selfMemories.map((it) => ({ tag: `自身记忆·${it.tag}`, text: it.text, date: it.date || todayStr() }))
    ];
    if (typeof XuanwuHostTransport.saveMemoryUserEdit === 'function') {
      const res = await XuanwuHostTransport.saveMemoryUserEdit(safeScope, combined);
      if (res && res.ok) {
        lastMemorySaveMessage = `已原子写回真盘 MEMORY.md（${res.vault_id} · ${res.entry_count} 条 USER_EDIT），下轮对话自动生效`;
        return res;
      }
      if (res && res.readonly) {
        lastMemorySaveMessage = '当前为只读预览态（仅缓存在浏览器），请点击复制整份 MEMORY.md 或在桌面 App 内保存';
        return res;
      }
      lastMemorySaveMessage = `真盘写回未完成（${res && res.reason ? res.reason : (res && res.error ? res.error : 'UNKNOWN')}），已保留在本地缓冲`;
      return res;
    }
    lastMemorySaveMessage = '更改已保存至本地缓冲（支持一键复制整份 MEMORY.md）';
    return { ok: true, localOnly: true };
  }

  function escapeHtml(str) {
    return String(str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function buildCanonicalMemoryMarkdown(scope, vault) {
    const label = scope === 'personal' ? 'PERSONAL' : 'WORK';
    const lines = [
      `# 个人记忆账本 (MEMORY.md｜${label})`,
      '',
      '## 核心锁定偏好：对模型的偏好 (USER_EDIT)'
    ];
    vault.modelPrefs.forEach((item, idx) => {
      const id = `M${String(idx + 1).padStart(2, '0')}`;
      lines.push(`- [${id}|USER_EDIT|${item.date || todayStr()}] ${item.tag} -> ${item.text}`);
    });
    lines.push('', '## 自身记忆与个人事实 (USER_EDIT)');
    vault.selfMemories.forEach((item, idx) => {
      const id = `M${String(vault.modelPrefs.length + idx + 1).padStart(2, '0')}`;
      lines.push(`- [${id}|USER_EDIT|${item.date || todayStr()}] 自身记忆·${item.tag} -> ${item.text}`);
    });
    return lines.join('\n') + '\n';
  }

  // Safe clipboard helper that works on both http://127.0.0.1 and offline file:// double-click!
  async function copyTextSafe(text) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch {
      // Fallback to synchronous temporary textarea below
    }
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', 'true');
    ta.style.cssText = 'position:fixed;top:-9999px;left:-9999px;opacity:0;';
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand('copy');
    } catch {
      ok = false;
    } finally {
      ta.remove();
    }
    return ok;
  }

  // Build subpage DOM containers inside #subpageOverlay
  const topBarEl = document.createElement('div');
  topBarEl.className = 'sp-topbar';

  const tracksSvg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  tracksSvg.setAttribute('class', 'sp-tracks-svg');
  tracksSvg.setAttribute('viewBox', '0 0 1344 756');
  tracksSvg.setAttribute('preserveAspectRatio', 'xMidYMid meet');
  tracksSvg.setAttribute('aria-hidden', 'true');

  const nodesLayerEl = document.createElement('div');
  nodesLayerEl.className = 'sp-nodes-layer';
  let hoverWarmSide = null;
  let hoverWarmIdx = -1;
  nodesLayerEl.addEventListener('pointerover', (ev) => {
    const cap = ev.target && ev.target.closest ? ev.target.closest('.sp-node-capsule') : null;
    if (cap && currentModuleId) {
      hoverWarmSide = cap.getAttribute('data-track-side');
      hoverWarmIdx = Number(cap.getAttribute('data-track-idx'));
      applyCapsuleWarmthField(currentModuleId, hoverWarmSide, hoverWarmIdx);
    }
  });
  nodesLayerEl.addEventListener('pointermove', (ev) => {
    const cap = ev.target && ev.target.closest ? ev.target.closest('.sp-node-capsule') : null;
    if (cap && currentModuleId) {
      const s = cap.getAttribute('data-track-side');
      const i = Number(cap.getAttribute('data-track-idx'));
      if (s !== hoverWarmSide || i !== hoverWarmIdx) {
        hoverWarmSide = s;
        hoverWarmIdx = i;
        applyCapsuleWarmthField(currentModuleId, s, i);
      }
    }
  }, { passive: true });

  const peekPopoverEl = document.createElement('div');
  peekPopoverEl.className = 'sp-peek-popover is-hidden';
  peekPopoverEl.setAttribute('role', 'dialog');
  peekPopoverEl.setAttribute('aria-live', 'polite');

  const habitPopoverEl = document.createElement('div');
  habitPopoverEl.className = 'sp-habit-popover is-hidden';
  habitPopoverEl.setAttribute('role', 'dialog');
  habitPopoverEl.setAttribute('aria-label', '近期轨迹重复习惯检测与一键复制');

  const memoryEditorEl = document.createElement('div');
  memoryEditorEl.className = 'sp-memory-editor is-hidden';
  memoryEditorEl.setAttribute('role', 'dialog');
  memoryEditorEl.setAttribute('aria-label', '对模型的偏好与自身记忆输入框');

  const sheetPopoverEl = document.createElement('div');
  sheetPopoverEl.className = 'sp-habit-popover sp-sheet-popover is-hidden';
  sheetPopoverEl.setAttribute('role', 'dialog');
  sheetPopoverEl.setAttribute('aria-label', '玄武子页无框羽化清单浮层');

  overlayEl.appendChild(tracksSvg);
  overlayEl.appendChild(nodesLayerEl);
  overlayEl.appendChild(peekPopoverEl);
  overlayEl.appendChild(habitPopoverEl);
  overlayEl.appendChild(memoryEditorEl);
  overlayEl.appendChild(sheetPopoverEl);
  overlayEl.appendChild(topBarEl);

  // Clicking empty background space inside subpage softly closes any open detail peek, habit digest, sheet, or memory editor
  overlayEl.addEventListener('click', (ev) => {
    if (!ev.target.closest('.sp-node-capsule') && !ev.target.closest('.sp-peek-popover')) {
      closePeek();
    }
    if (!ev.target.closest('#spHabitDigestBtn') && !ev.target.closest('.sp-habit-popover:not(.sp-sheet-popover)')) {
      closeHabitDigest();
    }
    if (!ev.target.closest('[data-sp-sheet-id]') && !ev.target.closest('.sp-sheet-popover')) {
      closeSheet();
    }
    if (!ev.target.closest('#spMemoryEditorBtn') && !ev.target.closest('.sp-memory-editor') && !ev.target.closest('[data-open-mem-editor]')) {
      closeMemoryEditor();
    }
  });

  // Fetch read-only live backend state from local serve_local_readonly.mjs (pure GET, graceful offline fallback)
  // WP-V35-5: every read goes through XuanwuHostTransport (TAURI_IPC -> HTTP_LOOPBACK_BRIDGE -> FILE_OFFLINE_SNAPSHOT)
  async function fetchReadonlyState(spec, scope) {
    const cacheKey = `${spec.id}:${scope}`;
    const routeTable = XuanwuHostTransport.getRouteTable();
    const routeName = Object.keys(routeTable).find((k) => String(spec.endpoint || '').endsWith(routeTable[k]));
    const timeout = new Promise((resolve) => window.setTimeout(() => resolve({ ok: false, offline: true, reason: 'TIMEOUT_7000MS' }), 7000));
    const res = routeName ? await Promise.race([XuanwuHostTransport.request(routeName, { scope }), timeout]) : { ok: false };
    const json = res && res.ok ? res.data : null;
    if (json && json.nodes) {
      liveSnapshotCache[cacheKey] = json;
      if (spec.id === 'observe' && json.bossDeckLive && window.__XW_V28_DEBUG?.applyObserveLiveMetrics) {
        window.__XW_V28_DEBUG.applyObserveLiveMetrics(json.bossDeckLive);
      }
      return json;
    }
    return liveSnapshotCache[cacheKey] || getFallback(spec, scope);
  }

  function getActiveSnapshot() {
    if (!currentModuleId) return null;
    const spec = SUBPAGE_REGISTRY[currentModuleId];
    return liveSnapshotCache[`${spec.id}:${currentScope}`] || getFallback(spec, currentScope);
  }

  // Render exact Left vertical connectors + Right Bach S-slur curved connectors with hollow open circles!
  function renderConnectorsSvg(spec) {
    const parts = [];
    const capHalfH = 22;

    // 1. Left Track: crisp 0.85px vertical graphite lines + 4.5px hollow circle above nodes 2..4
    for (let i = 0; i < spec.leftTrack.length - 1; i++) {
      const a = spec.leftTrack[i];
      const b = spec.leftTrack[i + 1];
      const y1 = a.cy + capHalfH + 3;
      const y2 = b.cy - capHalfH - 9;
      parts.push(`<line class="sp-conn-line" x1="${a.cx}" y1="${y1}" x2="${b.cx}" y2="${y2 - 2.6}" />`);
      parts.push(`<circle class="sp-conn-dot" cx="${b.cx}" cy="${y2}" r="2.6" />`);
    }

    // 2. Right Track: lyrical Bach musical S-slur cubic Bezier curves + 4.5px hollow circles!
    //    Matches exact sweeping S-slur geometry of xuanwu_v2_8_subpage_capsules_clean_ref.jpg
    for (let i = 0; i < spec.rightTrack.length - 1; i++) {
      const a = spec.rightTrack[i];
      const b = spec.rightTrack[i + 1];
      // Anchor start subtly right/left along the convex right arc
      const startX = a.cx + (b.cx - a.cx) * 0.08;
      const startY = a.cy + capHalfH + 3;
      const endX = b.cx - (b.cx - a.cx) * 0.08;
      const endY = b.cy - capHalfH - 9;

      // Graceful musical S-slur control points sweeping gently across the gap
      const dy = endY - startY;
      const bow = i < 2 ? 32 : -30;
      const cp1x = startX + bow * 0.45;
      const cp1y = startY + dy * 0.48;
      const cp2x = endX + bow * 0.35;
      const cp2y = endY - dy * 0.44;

      parts.push(`<path class="sp-conn-line" d="M ${startX.toFixed(1)} ${startY.toFixed(1)} C ${cp1x.toFixed(1)} ${cp1y.toFixed(1)}, ${cp2x.toFixed(1)} ${cp2y.toFixed(1)}, ${endX.toFixed(1)} ${(endY - 2.6).toFixed(1)}" />`);
      parts.push(`<circle class="sp-conn-dot" cx="${endX.toFixed(1)}" cy="${endY.toFixed(1)}" r="2.6" />`);
    }

    tracksSvg.innerHTML = parts.join('');
  }

  function renderTopBar(spec) {
    const compSnap = companionAudio.getSnapshot();
    const musicMuted = compSnap.muted;
    const snap = getActiveSnapshot();
    const habits = (snap && Array.isArray(snap.repeatedHabits)) ? snap.repeatedHabits : [];
    const habitCount = habits.length;

    const segButtons = spec.segments.map(seg => `
      <button type="button" class="sp-seg-btn ${seg.id === currentScope ? 'is-active' : ''}" data-sp-scope="${seg.id}">
        ${seg.label}
      </button>
    `).join('');

    const editorPillHtml = spec.hasMemoryEditor ? `
      <button id="spMemoryEditorBtn" type="button" class="sp-glass-pill sp-editor-pill ${memoryEditorOpen ? 'is-open' : ''}" aria-expanded="${memoryEditorOpen ? 'true' : 'false'}" title="输入对模型的偏好与自身记忆，并点击确定更改保存">
        <span class="sp-edit-nib" aria-hidden="true">${iconSvg('edit', 12)}</span>
        <span>偏好与自身记忆</span>
      </button>
    ` : '';

    const habitPillHtml = spec.hasHabitDigest ? `
      <button id="spHabitDigestBtn" type="button" class="sp-glass-pill sp-habit-pill ${habitCount === 0 ? 'is-quiet' : ''} ${habitDigestOpen ? 'is-open' : ''}" aria-expanded="${habitDigestOpen ? 'true' : 'false'}" title="只读检测 L3-L4-L5 ≥3 次重复习惯，点击展开并一键复制或收入偏好">
        <span class="sp-habit-ring" aria-hidden="true">◎</span>
        <span>${habitCount > 0 ? `近期轨迹 · ${habitCount} 项待沉淀` : '近期轨迹 · 暂无待沉淀项'}</span>
        ${habitCount > 0 ? '<span class="sp-pearl-dot" aria-hidden="true"></span>' : ''}
      </button>
    ` : '';

    const sheetPillsHtml = Array.isArray(spec.featheredSheets)
      ? spec.featheredSheets.map((sh) => {
          const items = (snap && Array.isArray(snap[sh.dataKey])) ? snap[sh.dataKey] : [];
          const cnt = items.length;
          const isOpen = activeSheetId === sh.id;
          const dotStyle = spec.dotAccent
            ? ` style="--sp-dot-day:${spec.dotAccent.day};--sp-dot-night:${spec.dotAccent.night};"`
            : '';
          const text = cnt > 0
            ? `${sh.label} · ${cnt} ${sh.countSuffix || '项'}`
            : (sh.quietLabel || sh.label);
          return `
            <button type="button" class="sp-glass-pill sp-habit-pill sp-sheet-pill ${cnt === 0 ? 'is-quiet' : ''} ${isOpen ? 'is-open' : ''}" data-sp-sheet-id="${sh.id}" aria-expanded="${isOpen ? 'true' : 'false'}" title="${escapeHtml(sh.title || sh.headline || sh.label)}">
              <span class="sp-habit-ring" aria-hidden="true">${sh.icon || '◎'}</span>
              <span>${escapeHtml(text)}</span>
              ${cnt > 0 ? `<span class="sp-pearl-dot" aria-hidden="true"${dotStyle}></span>` : ''}
            </button>
          `;
        }).join('')
      : '';

    topBarEl.innerHTML = `
      <div class="sp-top-left">
        <button id="spReturnPortalBtn" type="button" class="sp-glass-pill sp-return-pill">
          <span class="sp-arrow" aria-hidden="true">←</span>
          <span>${spec.returnLabel}</span>
        </button>
      </div>
      <div class="sp-top-center">
        <div class="sp-title">${spec.title}</div>
        <div class="sp-center-controls">
          <div class="sp-segmented-track" role="tablist" aria-label="${spec.title}作用域切换">
            ${segButtons}
          </div>
          ${editorPillHtml}
          ${habitPillHtml}
          ${sheetPillsHtml}
        </div>
      </div>
      <div class="sp-top-right">
        <button id="spGuideMiniBtn" type="button" class="sp-glass-pill sp-guide-mini-pill" title="打开本板块各胶囊的大白话对照解释">
          <span>◎ 白话释义</span>
        </button>
        <button id="spCompanionBtn" type="button" class="sp-glass-pill sp-music-pill ${musicMuted ? 'is-muted' : ''}" title="与门户共享 15 首原创 Sibelius 静伴（点击 500ms 淡出静音/恢复）">
          <span>${musicMuted ? '静伴 · 静音' : '静伴 · 开启'}</span>
          <span class="sp-warm-dot ${musicMuted ? 'is-off' : ''}" aria-hidden="true"></span>
        </button>
        <button id="spThemeMiniBtn" type="button" class="sp-glass-pill sp-theme-mini" title="切换暖白素描日间 / 夜间深炭纸" aria-label="切换日夜主题">
          ${isNight ? iconSvg('moon', 13) : iconSvg('sun', 13)}
        </button>
      </div>
    `;

    topBarEl.querySelector('#spReturnPortalBtn').addEventListener('click', (ev) => {
      ev.stopPropagation();
      audioFoley.ensureContext();
      audioFoley.playPressDown();
      closeSubpage();
    });

    topBarEl.querySelectorAll('[data-sp-scope]').forEach(btn => {
      btn.addEventListener('click', async (ev) => {
        ev.stopPropagation();
        const nextScope = btn.getAttribute('data-sp-scope');
        if (nextScope === currentScope) return;
        audioFoley.ensureContext();
        audioFoley.playPressDown();
        currentScope = nextScope;
        closePeek();
        closeHabitDigest();
        const prevSheetId = activeSheetId;
        closeSheet();
        const wasEditorOpen = memoryEditorOpen;
        if (wasEditorOpen) renderMemoryEditor(spec);
        renderTopBar(spec);
        await fetchReadonlyState(spec, currentScope);
        renderTopBar(spec);
        renderNodes(spec);
        if (wasEditorOpen && memoryEditorOpen) renderMemoryEditor(spec);
        if (prevSheetId && Array.isArray(spec.featheredSheets)) {
          const sh = spec.featheredSheets.find(s => s.id === prevSheetId);
          if (sh) openSheet(spec, sh);
        }
      });
    });

    topBarEl.querySelectorAll('[data-sp-sheet-id]').forEach(btn => {
      btn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        audioFoley.ensureContext();
        audioFoley.playPressDown();
        const shId = btn.getAttribute('data-sp-sheet-id');
        if (activeSheetId === shId) {
          closeSheet();
          return;
        }
        if (Array.isArray(spec.featheredSheets)) {
          const sh = spec.featheredSheets.find(s => s.id === shId);
          if (sh) openSheet(spec, sh, btn);
        }
      });
    });

    const editorBtn = topBarEl.querySelector('#spMemoryEditorBtn');
    if (editorBtn) {
      editorBtn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        audioFoley.ensureContext();
        audioFoley.playPressDown();
        if (memoryEditorOpen) closeMemoryEditor();
        else openMemoryEditor(spec, null, editorBtn);
      });
    }

    const habitBtn = topBarEl.querySelector('#spHabitDigestBtn');
    if (habitBtn) {
      habitBtn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        audioFoley.ensureContext();
        audioFoley.playPressDown();
        if (habitDigestOpen) closeHabitDigest();
        else openHabitDigest(spec, habitBtn);
      });
    }

    const guideMiniBtn = topBarEl.querySelector('#spGuideMiniBtn');
    if (guideMiniBtn) {
      guideMiniBtn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        audioFoley.ensureContext();
        audioFoley.playPressDown();
        if (window.__XW_GLOBAL_GUIDE) {
          window.__XW_GLOBAL_GUIDE.open(spec.id, guideMiniBtn);
        }
      });
    }

    topBarEl.querySelector('#spCompanionBtn').addEventListener('click', (ev) => {
      ev.stopPropagation();
      audioFoley.ensureContext();
      audioFoley.playPressDown();
      companionAudio.toggleMute();
    });

    topBarEl.querySelector('#spThemeMiniBtn').addEventListener('click', (ev) => {
      ev.stopPropagation();
      if (onToggleTheme) onToggleTheme();
    });
  }

  function renderNodes(spec) {
    const snap = getActiveSnapshot();
    nodesLayerEl.innerHTML = '';

    const allNodes = [
      ...spec.leftTrack.map(n => ({ ...n, side: 'left' })),
      ...spec.rightTrack.map(n => ({ ...n, side: 'right' }))
    ];

    allNodes.forEach((node, idx) => {
      const nodeData = snap && snap.nodes ? snap.nodes[node.id] : null;
      const stateKind = nodeData ? nodeData.state : node.pulseRole;

      const wrap = document.createElement('div');
      wrap.className = `sp-node-slot sp-side-${node.side}`;
      wrap.style.left = ((node.cx / 1344) * 100).toFixed(3) + '%';
      wrap.style.top = ((node.cy / 756) * 100).toFixed(3) + '%';
      wrap.style.setProperty('--enter-delay', `${idx * 42}ms`);

      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = `sp-node-capsule is-${stateKind}`;
      if (activePeekNodeId === node.id) btn.classList.add('is-peeked');
      btn.setAttribute('data-node-id', node.id);
      btn.setAttribute('data-track-side', node.side);
      const trackIdx = node.side === 'left' ? idx : (idx - spec.leftTrack.length);
      btn.setAttribute('data-track-idx', String(trackIdx));
      const baseW = MODULE_WARMTH_BASE[spec.id] ?? 0.05;
      btn.style.setProperty('--sp-kelvin-warmth', String(activePeekNodeId === node.id ? 1 : baseW));
      btn.dataset.warmth = String(activePeekNodeId === node.id ? 1 : baseW);
      btn.setAttribute('aria-expanded', activePeekNodeId === node.id ? 'true' : 'false');
      // Whole 6-character sentence held by ONE single continuous colorless Apple Liquid Glass capsule!
      btn.innerHTML = `<span class="sp-node-text">${node.label}</span>`;

      const setHot = () => {
        hoverWarmSide = node.side;
        hoverWarmIdx = trackIdx;
        applyCapsuleWarmthField(spec.id, node.side, trackIdx);
      };
      const clearHot = () => {
        if (hoverWarmSide === node.side && hoverWarmIdx === trackIdx) {
          hoverWarmSide = null;
          hoverWarmIdx = -1;
        }
        applyCapsuleWarmthField(spec.id, hoverWarmSide, hoverWarmIdx);
      };
      btn.addEventListener('pointerenter', setHot);
      btn.addEventListener('focus', setHot);
      btn.addEventListener('pointerleave', clearHot);
      btn.addEventListener('blur', clearHot);

      btn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        audioFoley.ensureContext();
        audioFoley.playPressDown(CAPSULE_BASE_HZ[idx % CAPSULE_BASE_HZ.length]);
        if (activePeekNodeId === node.id) {
          closePeek();
        } else {
          openPeek(spec, node, btn);
        }
      });

      wrap.appendChild(btn);
      nodesLayerEl.appendChild(wrap);
      MAGNETIC_TACTILE.register(btn);
    });
    applyCapsuleWarmthField(spec.id, hoverWarmSide, hoverWarmIdx);
  }

  function applyCapsuleWarmthField(moduleId, hotSide, hotIdx) {
    const baseW = MODULE_WARMTH_BASE[moduleId] ?? 0.05;
    const capsules = Array.from(nodesLayerEl.querySelectorAll('.sp-node-capsule'));
    const peekedEl = activePeekNodeId
      ? capsules.find((c) => c.getAttribute('data-node-id') === activePeekNodeId)
      : null;
    const pSide = peekedEl ? peekedEl.getAttribute('data-track-side') : null;
    const pIdx = peekedEl ? Number(peekedEl.getAttribute('data-track-idx')) : -1;

    capsules.forEach((el) => {
      const side = el.getAttribute('data-track-side');
      const idx = Number(el.getAttribute('data-track-idx'));
      let warmth = baseW;
      let isHot = false;
      let isNeighbor = false;
      if (hotSide && side === hotSide && idx === hotIdx) {
        warmth = 1;
        isHot = true;
      }
      if (!isHot && hotSide && side === hotSide && Math.abs(idx - hotIdx) === 1) {
        warmth = Math.max(warmth, 0.32);
        isNeighbor = true;
      }
      if (pSide && side === pSide && idx === pIdx) {
        warmth = 1;
        isHot = true;
      }
      if (pSide && side === pSide && Math.abs(idx - pIdx) === 1 && warmth < 0.32) {
        warmth = 0.32;
        isNeighbor = true;
      }
      el.style.setProperty('--sp-kelvin-warmth', String(warmth));
      el.dataset.warmth = String(warmth);
      el.classList.toggle('is-warm-hot', isHot);
      el.classList.toggle('is-warm-neighbor', isNeighbor && !isHot);
    });
  }

  // Open unframed feathered parchment read-only detail popover beside clicked capsule (Dock spatial origin flight)
  function openPeek(spec, node, triggerEl = null, silentRefresh = false) {
    if (!silentRefresh) {
      closeHabitDigest();
      closeMemoryEditor();
      closeSheet();
    }
    activePeekNodeId = node.id;
    const snap = getActiveSnapshot();
    const info = snap && snap.nodes ? snap.nodes[node.id] : null;
    if (!info) return;

    nodesLayerEl.querySelectorAll('.sp-node-capsule').forEach(el => {
      const isMe = el.getAttribute('data-node-id') === node.id;
      el.classList.toggle('is-peeked', isMe);
      el.setAttribute('aria-expanded', isMe ? 'true' : 'false');
    });

    const metricsHtml = (info.metrics || []).map(m => `
      <div class="sp-peek-metric">
        <span class="sp-peek-mk">${escapeHtml(m.k)}</span>
        <span class="sp-peek-mv">${escapeHtml(m.v)}</span>
      </div>
    `).join('');

    const sourceTag = snap.source === 'live-readonly'
      ? `实时只读 · ${snap.observedAt || ''}`
      : `离线只读快照 · ${snap.observedAt || ''}`;

    const editorJumpHtml = (spec.hasMemoryEditor && (node.id === 'tone_sovereignty' || node.id === 'curated_prefs' || node.id === 'ltm_five_facets'))
      ? `<div class="sp-peek-action-row">
           <button type="button" class="sp-copy-pill" data-open-mem-editor="${node.id === 'ltm_five_facets' ? 'self' : 'pref'}">
             ${iconSvg('edit', 12)} ${node.id === 'ltm_five_facets' ? '去输入 / 修改自身记忆 →' : '去输入 / 修改对模型的偏好 →'}
           </button>
         </div>`
      : '';

    peekPopoverEl.innerHTML = `
      <div class="sp-peek-eyebrow">${escapeHtml(node.stageTag)}</div>
      <div class="sp-peek-headline">${escapeHtml(info.headline)}</div>
      <div class="sp-peek-metrics">${metricsHtml}</div>
      <div class="sp-peek-summary">${escapeHtml(info.summary)}</div>
      ${editorJumpHtml}
      <div class="sp-peek-foot">${escapeHtml(snap.scopeLabel || '')} · ${escapeHtml(sourceTag)}</div>
    `;

    const jumpBtn = peekPopoverEl.querySelector('[data-open-mem-editor]');
    if (jumpBtn) {
      jumpBtn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        audioFoley.ensureContext();
        audioFoley.playPressDown();
        const section = jumpBtn.getAttribute('data-open-mem-editor');
        openMemoryEditor(spec, section, jumpBtn);
      });
    }

    // Position gracefully beside the capsule (towards open center-side without crowding center void!)
    const isLeft = node.side === 'left';
    const xPct = isLeft
      ? ((node.cx + 148) / 1344) * 100
      : ((node.cx - 432) / 1344) * 100;
    const clampedY = Math.max(132, Math.min(542, node.cy - 68));
    const yPct = (clampedY / 756) * 100;

    // WP-V35 typography: snap to whole CSS pixels (fractional % offsets resample text blurry on DPR-1 displays)
    const hostEl = peekPopoverEl.offsetParent || peekPopoverEl.parentElement;
    const hostW = hostEl ? hostEl.clientWidth : 0;
    const hostH = hostEl ? hostEl.clientHeight : 0;
    peekPopoverEl.style.left = hostW > 0 ? `${Math.round((xPct / 100) * hostW)}px` : `${xPct.toFixed(2)}%`;
    peekPopoverEl.style.top = hostH > 0 ? `${Math.round((yPct / 100) * hostH)}px` : `${yPct.toFixed(2)}%`;
    if (!silentRefresh) {
      const originEl = triggerEl || nodesLayerEl.querySelector(`.sp-node-capsule[data-node-id="${node.id}"]`);
      XuanwuDockFlight.openFromOrigin(peekPopoverEl, originEl, { openDurationMs: 360, closeDurationMs: 240 });
    }
    applyCapsuleWarmthField(spec.id, null, -1);
  }

  function closePeek(immediate = false) {
    activePeekNodeId = null;
    XuanwuDockFlight.closeToOrigin(peekPopoverEl, null, immediate);
    nodesLayerEl.querySelectorAll('.sp-node-capsule').forEach(el => {
      el.classList.remove('is-peeked');
      el.setAttribute('aria-expanded', 'false');
    });
    if (currentModuleId) applyCapsuleWarmthField(currentModuleId, null, -1);
  }

  // Open unframed feathered parchment「◎ 近期轨迹」Repeated Habit Digest with 1-click copy OR direct import!
  function openHabitDigest(spec, triggerEl = null, silentRefresh = false) {
    const prevScroll = silentRefresh ? (habitPopoverEl.querySelector('.sp-habit-list')?.scrollTop || 0) : 0;
    if (!silentRefresh) {
      closePeek();
      closeMemoryEditor();
      closeSheet();
    }
    habitDigestOpen = true;
    const snap = getActiveSnapshot();
    const habits = (snap && Array.isArray(snap.repeatedHabits)) ? snap.repeatedHabits : [];
    const habitBtn = topBarEl.querySelector('#spHabitDigestBtn');
    if (habitBtn) {
      habitBtn.classList.add('is-open');
      habitBtn.setAttribute('aria-expanded', 'true');
    }

    const sourceTag = snap && snap.source === 'live-readonly'
      ? `实时只读 · ${snap.observedAt || ''}`
      : `离线只读快照 · ${snap ? (snap.observedAt || '') : ''}`;

    const itemsHtml = habits.length > 0
      ? habits.map((hb, idx) => `
          <div class="sp-habit-item" data-habit-idx="${idx}">
            <div class="sp-habit-meta">
              <span class="sp-habit-cat">${escapeHtml(hb.category)}</span>
              <span class="sp-habit-src">${escapeHtml(hb.sourceLabel)}</span>
            </div>
            <div class="sp-habit-insight">${escapeHtml(hb.insight)}</div>
            <div class="sp-habit-bullet-row">
              <code class="sp-habit-bullet">${escapeHtml(hb.bulletLine)}</code>
              <div class="sp-habit-btns">
                ${spec.hasMemoryEditor ? `<button type="button" class="sp-copy-pill" data-import-idx="${idx}" title="直接收入对模型的偏好并保存">收入偏好</button>` : ''}
                <button type="button" class="sp-copy-pill" data-copy-idx="${idx}">复制词条</button>
              </div>
            </div>
          </div>
        `).join('')
      : `<div class="sp-habit-empty">近 14 天跨 L3 任务、轨迹与 L4 方法信号中暂未达到 ≥ 3 次重复沉淀门槛。</div>`;

    habitPopoverEl.innerHTML = `
      <div class="sp-habit-head">
        <div>
          <div class="sp-peek-eyebrow">L3 - L4 - L5 · ≥ 3 次重复准入门槛 · 100% 纯只读检测</div>
          <div class="sp-peek-headline">近期轨迹重复习惯提纯（${habits.length} 项待沉淀）</div>
        </div>
        <button type="button" class="sp-habit-close" aria-label="收起近期轨迹">${iconSvg('close', 13)}</button>
      </div>
      <div class="sp-habit-list">${itemsHtml}</div>
      <div class="sp-peek-foot">复制后直接粘贴至本地 MEMORY.md 保存，sync_external_disk_edits 将自动升格为 [USER_EDIT] 主权锁定项，亦通用飞书偏好卡 · ${sourceTag}</div>
    `;

    const closeBtn = habitPopoverEl.querySelector('.sp-habit-close');
    if (closeBtn) {
      closeBtn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        audioFoley.ensureContext();
        audioFoley.playPressDown();
        closeHabitDigest();
      });
    }

    habitPopoverEl.querySelectorAll('.sp-copy-pill').forEach(btn => {
      btn.addEventListener('click', async (ev) => {
        ev.stopPropagation();
        const idx = Number(btn.getAttribute('data-copy-idx'));
        const hb = habits[idx];
        if (!hb) return;
        audioFoley.ensureContext();
        audioFoley.playPressDown();
        await copyTextSafe(hb.bulletLine);
        btn.classList.add('is-copied');
        btn.textContent = '已复制';
        window.setTimeout(() => {
          if (btn.isConnected) {
            btn.classList.remove('is-copied');
            btn.textContent = '复制词条';
          }
        }, 2200);
      });
    });

    habitPopoverEl.querySelectorAll('.sp-copy-pill[data-import-idx]').forEach(btn => {
      btn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        const idx = Number(btn.getAttribute('data-import-idx'));
        const hb = habits[idx];
        if (!hb) return;
        audioFoley.ensureContext();
        audioFoley.playLatchConfirm(659.25, true);
        const vault = loadVaultRecords(currentScope);
        const rawBody = hb.bulletLine.replace(/^\s*-\s*/, '');
        const parts = rawBody.split('->');
        const tag = (parts[0] || hb.category || '回复口吻').trim().slice(0, 12);
        const text = (parts[1] || hb.insight || rawBody).trim();
        if (!vault.modelPrefs.some(p => p.text === text)) {
          vault.modelPrefs.unshift({
            id: `M${String(vault.modelPrefs.length + 1).padStart(2, '0')}`,
            tag,
            text,
            date: todayStr()
          });
          saveVaultRecords(currentScope, vault);
        }
        btn.classList.add('is-copied');
        btn.textContent = '已收入';
      });
    });

    if (silentRefresh) {
      const nextList = habitPopoverEl.querySelector('.sp-habit-list');
      if (nextList) nextList.scrollTop = prevScroll;
      return;
    }
    XuanwuDockFlight.openFromOrigin(habitPopoverEl, triggerEl || habitBtn || topBarEl, {
      openDurationMs: 360,
      closeDurationMs: 240,
      fallbackTriggerSelector: '#spHabitDigestBtn'
    });
  }

  function closeHabitDigest(immediate = false) {
    habitDigestOpen = false;
    XuanwuDockFlight.closeToOrigin(habitPopoverEl, null, immediate);
    const habitBtn = topBarEl.querySelector('#spHabitDigestBtn');
    if (habitBtn) {
      habitBtn.classList.remove('is-open');
      habitBtn.setAttribute('aria-expanded', 'false');
    }
  }

  // ==================== V2.9.1 INTERACTIVE MODEL-PREFERENCE & SELF-MEMORY INPUT PANEL ====================
  function renderMemoryEditor(spec, focusSection = null, feedbackBanner = null) {
    const vault = loadVaultRecords(currentScope);
    const scopeName = currentScope === 'personal' ? '个人私聊金库（PERSONAL）' : '工作私聊金库（WORK）';

    const prefTagChips = PREF_TAGS.map(t => `
      <button type="button" class="sp-tag-chip ${t === selectedPrefTag ? 'is-selected' : ''}" data-pref-tag="${t}">${t}</button>
    `).join('');

    const selfTagChips = SELF_TAGS.map(t => `
      <button type="button" class="sp-tag-chip ${t === selectedSelfTag ? 'is-selected' : ''}" data-self-tag="${t}">${t}</button>
    `).join('');

    const prefListHtml = vault.modelPrefs.length > 0
      ? vault.modelPrefs.map((item, idx) => `
          <div class="sp-mem-entry">
            <span class="sp-mem-badge">${escapeHtml(item.tag)}</span>
            <span class="sp-mem-text">${escapeHtml(item.text)}</span>
            <button type="button" class="sp-mem-del" data-del-pref="${idx}" title="移除该偏好" aria-label="移除该偏好">×</button>
          </div>
        `).join('')
      : `<div class="sp-mem-empty">暂未添加对模型的偏好，可在下方输入并点击「确定更改」。</div>`;

    const selfListHtml = vault.selfMemories.length > 0
      ? vault.selfMemories.map((item, idx) => `
          <div class="sp-mem-entry">
            <span class="sp-mem-badge is-self">${escapeHtml(item.tag)}</span>
            <span class="sp-mem-text">${escapeHtml(item.text)}</span>
            <button type="button" class="sp-mem-del" data-del-self="${idx}" title="移除该记忆" aria-label="移除该记忆">×</button>
          </div>
        `).join('')
      : `<div class="sp-mem-empty">暂未记录自身记忆，可在下方输入并点击「确定更改」。</div>`;

    memoryEditorEl.innerHTML = `
      <div class="sp-habit-head">
        <div>
          <div class="sp-peek-eyebrow">M03 ${escapeHtml(scopeName)} · ${vault.fromDisk ? `真盘 MEMORY.md 直连 (${escapeHtml(vault.vaultId)})` : '离线本地缓冲'} · USER_EDIT 主权直编</div>
          <div class="sp-peek-headline">对模型的偏好与自身记忆编辑</div>
        </div>
        <button type="button" class="sp-habit-close" aria-label="收起记忆编辑器">${iconSvg('close', 13)}</button>
      </div>

      <div class="sp-mem-sections">
        <!-- Section 1: Preferences for the Model -->
        <div class="sp-mem-block">
          <div class="sp-mem-block-head">
            <span class="sp-mem-block-title">一 · 对模型的偏好（称呼 / 回复口吻 / 禁忌红线）</span>
            <span class="sp-mem-count">${vault.modelPrefs.length} 条已锁定</span>
          </div>
          <div class="sp-mem-list" id="spModelPrefList">${prefListHtml}</div>
          <div class="sp-tag-row">${prefTagChips}</div>
          <div class="sp-input-compose">
            <textarea id="spModelPrefInput" class="sp-mem-textarea" rows="2" maxlength="200" placeholder="打字输入你对玄武模型的偏好，例如：回答直接给结论与源码行号，不要客套寒暄…"></textarea>
            <button id="spConfirmModelPrefBtn" type="button" class="sp-confirm-btn ${feedbackBanner === 'pref' ? 'is-saved' : ''}">
              ${feedbackBanner === 'pref' ? '已确定更改' : '确定更改'}
            </button>
          </div>
        </div>

        <!-- Section 2: Self Memory -->
        <div class="sp-mem-block">
          <div class="sp-mem-block-head">
            <span class="sp-mem-block-title">二 · 自身记忆（个人背景 / 正在推进的事 / 创作习惯）</span>
            <span class="sp-mem-count">${vault.selfMemories.length} 条已记录</span>
          </div>
          <div class="sp-mem-list" id="spSelfMemList">${selfListHtml}</div>
          <div class="sp-tag-row">${selfTagChips}</div>
          <div class="sp-input-compose">
            <textarea id="spSelfMemInput" class="sp-mem-textarea" rows="2" maxlength="200" placeholder="打字输入想让玄武记住的自身情况，例如：我在 Apple M4 Max 本地开发玄武，偏好极简留白…"></textarea>
            <button id="spConfirmSelfMemBtn" type="button" class="sp-confirm-btn ${feedbackBanner === 'self' ? 'is-saved' : ''}">
              ${feedbackBanner === 'self' ? '已确定更改' : '确定更改'}
            </button>
          </div>
        </div>
      </div>

      <div class="sp-mem-footer">
        <span class="sp-mem-status" id="spMemSaveStatus">
          ${escapeHtml(lastMemorySaveMessage || (feedbackBanner ? '更改已提交' : '按 Cmd/Ctrl + Enter 或点击「确定更改」保存至真盘 MEMORY.md (USER_EDIT)'))}
        </span>
        <button id="spCopyAllMdBtn" type="button" class="sp-copy-pill">复制整份 MEMORY.md</button>
      </div>
    `;

    memoryEditorEl.querySelector('.sp-habit-close').addEventListener('click', (ev) => {
      ev.stopPropagation();
      audioFoley.ensureContext();
      audioFoley.playPressDown();
      closeMemoryEditor();
    });

    // Tag chips
    memoryEditorEl.querySelectorAll('[data-pref-tag]').forEach(btn => {
      btn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        selectedPrefTag = btn.getAttribute('data-pref-tag');
        memoryEditorEl.querySelectorAll('[data-pref-tag]').forEach(b => b.classList.toggle('is-selected', b === btn));
      });
    });
    memoryEditorEl.querySelectorAll('[data-self-tag]').forEach(btn => {
      btn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        selectedSelfTag = btn.getAttribute('data-self-tag');
        memoryEditorEl.querySelectorAll('[data-self-tag]').forEach(b => b.classList.toggle('is-selected', b === btn));
      });
    });

    // Delete handlers
    memoryEditorEl.querySelectorAll('[data-del-pref]').forEach(btn => {
      btn.addEventListener('click', async (ev) => {
        ev.stopPropagation();
        const idx = Number(btn.getAttribute('data-del-pref'));
        const cur = loadVaultRecords(currentScope);
        cur.modelPrefs.splice(idx, 1);
        await saveVaultRecords(currentScope, cur);
        audioFoley.ensureContext();
        audioFoley.playPressDown();
        renderMemoryEditor(spec, null, 'pref');
      });
    });
    memoryEditorEl.querySelectorAll('[data-del-self]').forEach(btn => {
      btn.addEventListener('click', async (ev) => {
        ev.stopPropagation();
        const idx = Number(btn.getAttribute('data-del-self'));
        const cur = loadVaultRecords(currentScope);
        cur.selfMemories.splice(idx, 1);
        await saveVaultRecords(currentScope, cur);
        audioFoley.ensureContext();
        audioFoley.playPressDown();
        renderMemoryEditor(spec, null, 'self');
      });
    });

    // Confirm handlers for BOTH input boxes!
    const prefInput = memoryEditorEl.querySelector('#spModelPrefInput');
    const selfInput = memoryEditorEl.querySelector('#spSelfMemInput');
    const prefBtn = memoryEditorEl.querySelector('#spConfirmModelPrefBtn');
    const selfBtn = memoryEditorEl.querySelector('#spConfirmSelfMemBtn');

    async function commitModelPref() {
      const val = (prefInput.value || '').trim();
      if (!val) {
        prefInput.focus();
        prefInput.classList.add('is-shake');
        setTimeout(() => prefInput.classList.remove('is-shake'), 240);
        return;
      }
      const cur = loadVaultRecords(currentScope);
      cur.modelPrefs.unshift({
        id: `M${String(cur.modelPrefs.length + 1).padStart(2, '0')}`,
        tag: selectedPrefTag,
        text: val,
        date: todayStr()
      });
      await saveVaultRecords(currentScope, cur);
      audioFoley.ensureContext();
      audioFoley.playLatchConfirm(659.25, true);
      renderMemoryEditor(spec, 'pref', 'pref');
    }

    async function commitSelfMem() {
      const val = (selfInput.value || '').trim();
      if (!val) {
        selfInput.focus();
        selfInput.classList.add('is-shake');
        setTimeout(() => selfInput.classList.remove('is-shake'), 240);
        return;
      }
      const cur = loadVaultRecords(currentScope);
      cur.selfMemories.unshift({
        id: `S${String(cur.selfMemories.length + 1).padStart(2, '0')}`,
        tag: selectedSelfTag,
        text: val,
        date: todayStr()
      });
      await saveVaultRecords(currentScope, cur);
      audioFoley.ensureContext();
      audioFoley.playLatchConfirm(783.99, true);
      renderMemoryEditor(spec, 'self', 'self');
    }

    prefBtn.addEventListener('click', (ev) => { ev.stopPropagation(); commitModelPref(); });
    selfBtn.addEventListener('click', (ev) => { ev.stopPropagation(); commitSelfMem(); });

    prefInput.addEventListener('keydown', (ev) => {
      if ((ev.metaKey || ev.ctrlKey) && ev.key === 'Enter') { ev.preventDefault(); commitModelPref(); }
    });
    selfInput.addEventListener('keydown', (ev) => {
      if ((ev.metaKey || ev.ctrlKey) && ev.key === 'Enter') { ev.preventDefault(); commitSelfMem(); }
    });

    // Export / copy full canonical MEMORY.md
    const copyAllBtn = memoryEditorEl.querySelector('#spCopyAllMdBtn');
    copyAllBtn.addEventListener('click', async (ev) => {
      ev.stopPropagation();
      audioFoley.ensureContext();
      audioFoley.playPressDown();
      const md = buildCanonicalMemoryMarkdown(currentScope, loadVaultRecords(currentScope));
      await copyTextSafe(md);
      copyAllBtn.classList.add('is-copied');
      copyAllBtn.textContent = '已复制整份 MEMORY.md';
      setTimeout(() => {
        if (copyAllBtn.isConnected) {
          copyAllBtn.classList.remove('is-copied');
          copyAllBtn.textContent = '复制整份 MEMORY.md';
        }
      }, 2200);
    });

    if (focusSection === 'pref' && prefInput) prefInput.focus();
    if (focusSection === 'self' && selfInput) selfInput.focus();
  }

  function openMemoryEditor(spec, focusSection = null, triggerEl = null) {
    closePeek();
    closeHabitDigest();
    closeSheet();
    memoryEditorOpen = true;
    const editorBtn = topBarEl.querySelector('#spMemoryEditorBtn');
    if (editorBtn) {
      editorBtn.classList.add('is-open');
      editorBtn.setAttribute('aria-expanded', 'true');
    }
    renderMemoryEditor(spec, focusSection, null);
    XuanwuDockFlight.openFromOrigin(memoryEditorEl, triggerEl || editorBtn || topBarEl, {
      openDurationMs: 380,
      closeDurationMs: 250,
      fallbackTriggerSelector: '#spMemoryEditorBtn'
    });
  }

  function closeMemoryEditor(immediate = false) {
    memoryEditorOpen = false;
    XuanwuDockFlight.closeToOrigin(memoryEditorEl, null, immediate);
    const editorBtn = topBarEl.querySelector('#spMemoryEditorBtn');
    if (editorBtn) {
      editorBtn.classList.remove('is-open');
      editorBtn.setAttribute('aria-expanded', 'false');
    }
  }

  // ==================== V3.0 GENERIC UNFRAMED FEATHERED SHEET ENGINE (TASK / SKILL / OBSERVE / CONNECT) ====================
  function openSheet(spec, sheetDef, triggerEl = null, silentRefresh = false) {
    const prevScroll = silentRefresh ? (sheetPopoverEl.querySelector('.sp-habit-list')?.scrollTop || 0) : 0;
    if (!silentRefresh) {
      closePeek();
      closeHabitDigest();
      closeMemoryEditor();
    }
    activeSheetId = sheetDef.id;
    topBarEl.querySelectorAll('[data-sp-sheet-id]').forEach(btn => {
      const isMe = btn.getAttribute('data-sp-sheet-id') === sheetDef.id;
      btn.classList.toggle('is-open', isMe);
      btn.setAttribute('aria-expanded', isMe ? 'true' : 'false');
    });

    const snap = getActiveSnapshot() || {};
    const items = Array.isArray(snap[sheetDef.dataKey]) ? snap[sheetDef.dataKey] : [];
    const sourceTag = snap.source === 'live-readonly'
      ? `实时只读 · ${snap.observedAt || ''}`
      : `离线只读快照 · ${snap.observedAt || ''}`;

    const itemsHtml = items.length > 0
      ? items.map((it, idx) => `
          <div class="sp-habit-item" data-sheet-item-idx="${idx}">
            <div class="sp-habit-meta">
              ${it.badge ? `<span class="sp-habit-cat">${escapeHtml(it.badge)}</span>` : ''}
              ${it.meta ? `<span class="sp-habit-src">${escapeHtml(it.meta)}</span>` : ''}
            </div>
            <div class="sp-habit-insight">${escapeHtml(it.title)}</div>
            ${(it.detail || it.copyText) ? `
              <div class="sp-habit-bullet-row">
                <code class="sp-habit-bullet">${escapeHtml(it.detail || it.copyText)}</code>
                ${it.copyText ? `
                  <div class="sp-habit-btns">
                    <button type="button" class="sp-copy-pill" data-sheet-copy-idx="${idx}">${escapeHtml(sheetDef.itemCopyLabel || '复制条目')}</button>
                  </div>
                ` : ''}
              </div>
            ` : ''}
          </div>
        `).join('')
      : `<div class="sp-habit-empty">当前作用域暂无待呈报条目，账本保持纯只读静默。</div>`;

    const copyAllPayload = (sheetDef.copyAllKey && snap[sheetDef.copyAllKey])
      ? snap[sheetDef.copyAllKey]
      : items.map(it => it.copyText || `- ${it.title}`).join('\n');

    sheetPopoverEl.innerHTML = `
      <div class="sp-habit-head">
        <div>
          <div class="sp-peek-eyebrow">${escapeHtml(sheetDef.eyebrow || spec.title)}</div>
          <div class="sp-peek-headline">${escapeHtml(sheetDef.headline || sheetDef.label)}（${items.length} ${escapeHtml(sheetDef.countSuffix || '项')}）</div>
        </div>
        <button type="button" class="sp-habit-close" aria-label="收起浮层">${iconSvg('close', 13)}</button>
      </div>
      <div class="sp-habit-list">${itemsHtml}</div>
      <div class="sp-mem-footer">
        <span class="sp-mem-status">${escapeHtml(sheetDef.footNote || '')} · ${escapeHtml(sourceTag)}</span>
        ${sheetDef.copyAllLabel && copyAllPayload ? `<button id="spSheetCopyAllBtn" type="button" class="sp-copy-pill">${escapeHtml(sheetDef.copyAllLabel)}</button>` : ''}
      </div>
    `;

    const closeBtn = sheetPopoverEl.querySelector('.sp-habit-close');
    if (closeBtn) {
      closeBtn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        audioFoley.ensureContext();
        audioFoley.playPressDown();
        closeSheet();
      });
    }

    sheetPopoverEl.querySelectorAll('[data-sheet-copy-idx]').forEach(btn => {
      btn.addEventListener('click', async (ev) => {
        ev.stopPropagation();
        const idx = Number(btn.getAttribute('data-sheet-copy-idx'));
        const it = items[idx];
        if (!it || !it.copyText) return;
        audioFoley.ensureContext();
        audioFoley.playPressDown();
        await copyTextSafe(it.copyText);
        btn.classList.add('is-copied');
        const origLabel = sheetDef.itemCopyLabel || '复制条目';
        btn.textContent = '已复制';
        window.setTimeout(() => {
          if (btn.isConnected) {
            btn.classList.remove('is-copied');
            btn.textContent = origLabel;
          }
        }, 2200);
      });
    });

    const copyAllBtn = sheetPopoverEl.querySelector('#spSheetCopyAllBtn');
    if (copyAllBtn && copyAllPayload) {
      copyAllBtn.addEventListener('click', async (ev) => {
        ev.stopPropagation();
        audioFoley.ensureContext();
        audioFoley.playPressDown();
        await copyTextSafe(copyAllPayload);
        copyAllBtn.classList.add('is-copied');
        const orig = sheetDef.copyAllLabel;
        copyAllBtn.textContent = '已复制';
        window.setTimeout(() => {
          if (copyAllBtn.isConnected) {
            copyAllBtn.classList.remove('is-copied');
            copyAllBtn.textContent = orig;
          }
        }, 2200);
      });
    }

    if (silentRefresh) {
      const nextList = sheetPopoverEl.querySelector('.sp-habit-list');
      if (nextList) nextList.scrollTop = prevScroll;
      return;
    }
    const sheetTrigger = triggerEl || topBarEl.querySelector(`[data-sp-sheet-id="${sheetDef.id}"]`);
    XuanwuDockFlight.openFromOrigin(sheetPopoverEl, sheetTrigger || topBarEl, {
      openDurationMs: 360,
      closeDurationMs: 240,
      fallbackTriggerSelector: `[data-sp-sheet-id="${sheetDef.id}"]`
    });
  }

  function closeSheet(immediate = false) {
    activeSheetId = null;
    XuanwuDockFlight.closeToOrigin(sheetPopoverEl, null, immediate);
    topBarEl.querySelectorAll('[data-sp-sheet-id]').forEach(btn => {
      btn.classList.remove('is-open');
      btn.setAttribute('aria-expanded', 'false');
    });
  }

  function handleEscape() {
    if (memoryEditorOpen) { closeMemoryEditor(); return true; }
    if (habitDigestOpen) { closeHabitDigest(); return true; }
    if (activeSheetId) { closeSheet(); return true; }
    if (activePeekNodeId) { closePeek(); return true; }
    return false;
  }

  async function openSubpage(moduleId, triggerEl = null) {
    const spec = SUBPAGE_REGISTRY[moduleId];
    if (!spec) return false;
    const seq = ++openSeq;
    if (cleanupTimer !== null) {
      window.clearTimeout(cleanupTimer);
      cleanupTimer = null;
    }
    currentModuleId = moduleId;
    currentScope = spec.defaultScope;
    activePeekNodeId = null;
    habitDigestOpen = false;
    memoryEditorOpen = false;
    activeSheetId = null;
    XuanwuDockFlight.closeToOrigin(peekPopoverEl, null, true);
    XuanwuDockFlight.closeToOrigin(habitPopoverEl, null, true);
    XuanwuDockFlight.closeToOrigin(memoryEditorEl, null, true);
    XuanwuDockFlight.closeToOrigin(sheetPopoverEl, null, true);
    memoryEditorEl.innerHTML = '';
    sheetPopoverEl.innerHTML = '';

    renderTopBar(spec);
    renderConnectorsSvg(spec);
    renderNodes(spec);

    const originEl = triggerEl
      || document.querySelector(`.portal-slot[data-portal-id="${moduleId}"] .xw-liquid-btn`)
      || document.querySelector(`.xw-liquid-btn[data-portal-id="${moduleId}"]`);

    overlayEl.inert = false;
    overlayEl.setAttribute('data-sp-module', moduleId);
    document.body.classList.add('in-subpage');
    overlayEl.setAttribute('aria-hidden', 'false');
    XuanwuDockFlight.openFromOrigin(overlayEl, originEl, {
      openClass: 'is-open',
      hiddenClass: null,
      snap: false,
      openDurationMs: 420,
      closeDurationMs: 280,
      fallbackTriggerSelector: `.portal-slot[data-portal-id="${moduleId}"] .xw-liquid-btn`
    });
    rightArcSculpture.setActive(true);
    rightArcSculpture.step(0.016);
    if (onEnterSubpageSleep) onEnterSubpageSleep();

    // Hydrate from local read-only HTTP API asynchronously without delaying transition
    await fetchReadonlyState(spec, currentScope);
    if (openSeq === seq && currentModuleId === moduleId) {
      renderTopBar(spec);
      renderNodes(spec);
      if (memoryEditorOpen) renderMemoryEditor(spec, null, null);
    }
    return true;
  }

  function closeSubpage(immediate = false) {
    if (!currentModuleId) return;
    const seq = ++openSeq;
    currentModuleId = null;
    hoverWarmSide = null;
    hoverWarmIdx = -1;
    closePeek(true);
    closeHabitDigest(true);
    closeMemoryEditor(true);
    closeSheet(true);
    memoryEditorEl.innerHTML = '';
    sheetPopoverEl.innerHTML = '';
    rightArcSculpture.setActive(false);
    overlayEl.inert = true;
    document.body.classList.remove('in-subpage');
    if (cleanupTimer !== null) {
      window.clearTimeout(cleanupTimer);
      cleanupTimer = null;
    }
    XuanwuDockFlight.closeToOrigin(overlayEl, () => {
      if (openSeq === seq && !currentModuleId) {
        nodesLayerEl.innerHTML = '';
        topBarEl.innerHTML = '';
        tracksSvg.innerHTML = '';
      }
    }, immediate, { openClass: 'is-open', hiddenClass: null, closeDurationMs: 280 });
    if (onReturnToPortal) onReturnToPortal();
  }

  // Keep shared Sibelius music pill synchronized between portal and subpage
  companionAudio.subscribe(() => {
    if (currentModuleId) {
      const spec = SUBPAGE_REGISTRY[currentModuleId];
      const musicBtn = topBarEl.querySelector('#spCompanionBtn');
      if (musicBtn && spec) {
        const muted = companionAudio.getSnapshot().muted;
        musicBtn.classList.toggle('is-muted', muted);
        const nextKey = muted ? 'muted' : 'on';
        if (musicBtn.dataset.htmlKey !== nextKey) {
          musicBtn.dataset.htmlKey = nextKey;
          musicBtn.innerHTML = `
            <span>${muted ? '静伴 · 静音' : '静伴 · 开启'}</span>
            <span class="sp-warm-dot ${muted ? 'is-off' : ''}" aria-hidden="true"></span>
          `;
        }
      }
    }
  });

  // WP-BIND-6: seamless incremental live refresh without closing drawers or waking Three.js RAF
  let ledgerRefreshBusy = false;
  async function refreshActiveSubpageSilent() {
    if (!currentModuleId || ledgerRefreshBusy) return;
    ledgerRefreshBusy = true;
    const modId = currentModuleId;
    const sc = currentScope;
    const spec = SUBPAGE_REGISTRY[modId];
    try {
      await fetchReadonlyState(spec, sc);
      if (currentModuleId !== modId || currentScope !== sc) return;
      renderTopBar(spec);
      renderNodes(spec);
      if (activeSheetId && Array.isArray(spec.featheredSheets)) {
        const sh = spec.featheredSheets.find((s) => s.id === activeSheetId);
        if (sh) openSheet(spec, sh, null, true);
      }
      if (activePeekNodeId) {
        const all = [...spec.leftTrack.map((n) => ({ ...n, side: 'left' })), ...spec.rightTrack.map((n) => ({ ...n, side: 'right' }))];
        const found = all.find((n) => n.id === activePeekNodeId);
        if (found) openPeek(spec, found, null, true);
      }
      if (habitDigestOpen) openHabitDigest(spec, null, true);
      if (memoryEditorOpen) {
        const pDraft = memoryEditorEl.querySelector('#spModelPrefInput')?.value || '';
        const sDraft = memoryEditorEl.querySelector('#spSelfMemInput')?.value || '';
        if (!pDraft && !sDraft) renderMemoryEditor(spec, null, null);
      }
    } finally {
      ledgerRefreshBusy = false;
    }
  }
  window.addEventListener('xuanwu:ledger-updated', () => {
    if (currentModuleId) void refreshActiveSubpageSilent();
  });

  function setNight(night) {
    isNight = Boolean(night);
    rightArcSculpture.setNight(isNight);
    const tBtn = topBarEl.querySelector('#spThemeMiniBtn');
    if (tBtn) tBtn.innerHTML = isNight ? iconSvg('moon', 13) : iconSvg('sun', 13);
  }

  return {
    openSubpage,
    closeSubpage,
    handleEscape,
    setNight,
    step: (dt) => rightArcSculpture.step(dt),
    onPointerMoveStage: (sx, sy) => {
      if (currentModuleId) rightArcSculpture.onPointerMoveStage(sx, sy);
    },
    onPointerLeave: () => {
      if (currentModuleId) rightArcSculpture.onPointerLeave();
    },
    isOpen: () => Boolean(currentModuleId),
    getCurrentModuleId: () => currentModuleId,
    // Verification hooks for deterministic 5-shot Chrome audit
    debug: {
      setDrift: (opts) => rightArcSculpture.setDeterministicDrift(opts),
      openPeekById: (nodeId) => {
        if (!currentModuleId) return false;
        const spec = SUBPAGE_REGISTRY[currentModuleId];
        const all = [
          ...spec.leftTrack.map(n => ({ ...n, side: 'left' })),
          ...spec.rightTrack.map(n => ({ ...n, side: 'right' }))
        ];
        const found = all.find(n => n.id === nodeId);
        if (found) { openPeek(spec, found); return true; }
        return false;
      },
      closePeek,
      openMemoryEditor: (focusSection) => {
        if (!currentModuleId) return false;
        const spec = SUBPAGE_REGISTRY[currentModuleId];
        if (!spec || !spec.hasMemoryEditor) return false;
        openMemoryEditor(spec, focusSection);
        return true;
      },
      closeMemoryEditor,
      openHabitDigest: () => {
        if (!currentModuleId) return false;
        const spec = SUBPAGE_REGISTRY[currentModuleId];
        if (!spec || !spec.hasHabitDigest) return false;
        openHabitDigest(spec);
        return true;
      },
      closeHabitDigest,
      openSheetById: (sheetId) => {
        if (!currentModuleId) return false;
        const spec = SUBPAGE_REGISTRY[currentModuleId];
        if (!spec || !Array.isArray(spec.featheredSheets)) return false;
        const sh = spec.featheredSheets.find(s => s.id === sheetId) || spec.featheredSheets[0];
        if (sh) { openSheet(spec, sh); return true; }
        return false;
      },
      closeSheet,
      copyHabitByIndex: (idx) => {
        const btn = habitPopoverEl.querySelector(`.sp-copy-pill[data-copy-idx="${idx}"]`);
        if (btn) { btn.click(); return true; }
        return false;
      },
      switchScope: async (scope) => {
        if (!currentModuleId) return;
        const spec = SUBPAGE_REGISTRY[currentModuleId];
        currentScope = scope;
        closePeek();
        closeHabitDigest();
        closeSheet();
        if (memoryEditorOpen) renderMemoryEditor(spec);
        renderTopBar(spec);
        await fetchReadonlyState(spec, scope);
        renderTopBar(spec);
        renderNodes(spec);
      },
      getSnapshot: getActiveSnapshot,
      refreshSilent: refreshActiveSubpageSilent,
      getState: () => ({
        moduleId: currentModuleId,
        scope: currentScope,
        activePeekNodeId,
        habitDigestOpen,
        memoryEditorOpen,
        activeSheetId,
        habitCount: (getActiveSnapshot()?.repeatedHabits || []).length,
        vaultCounts: currentModuleId === 'memory'
          ? (() => { const v = loadVaultRecords(currentScope); return { modelPrefs: v.modelPrefs.length, selfMemories: v.selfMemories.length }; })()
          : null,
        sculpture: rightArcSculpture.getState(),
        hasChatInput: currentModuleId === 'chat'
          ? Boolean(overlayEl.querySelector('input[type="text"], textarea'))
          : false,
        hasAnyInput: Boolean(overlayEl.querySelector('input[type="text"], textarea'))
      })
    }
  };
}
