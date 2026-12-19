/**
 * Xuanwu AI Portal v3.4 — Tactile Physics, Dock Spatial Origin Flight & Win-QQ Helicopter Boarding-Ladder
 *   - WP-V34-2: XuanwuMagneticTactile (60px halo +-7px X / +-5px Y pull + 75ms Z-detent press + Anime.js spring rebound)
 *   - WP-V34-3: XuanwuDockFlight (macOS Dock button-origin modal/popover flight & suck-back using WeakRef trigger tracking)
 *   - WP-V34-4: Top-docked pull-tab (#xw-top-ladder-dock) + twin 1.5px forged-iron suspension cables + 6-rung 3D rotateX cascade
 *   - WP-V34-6: Read-only FLT* FaultReceipt lineage & dual-tier Stable/Canary Auto-Update modal (#fltLineageModalSheet)
 * Zero external CDN dependencies (uses local bundled MIT window.anime v3.2.2) and zero emoji.
 */
import { iconSvg } from './v34_icons.js';
import { XuanwuHostTransport } from './host_transport.js';
import { XuanwuMcpDoctor } from './mcp_doctor.js';

function getAnime() {
  return typeof window !== 'undefined' && typeof window.anime === 'function' ? window.anime : null;
}

function prefersReducedMotion() {
  return Boolean(typeof window !== 'undefined' && window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
}

function clamp(v, lo, hi) {
  return Math.max(lo, Math.min(hi, v));
}

function esc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

// =========================================================================
// 1. WP-V34-2: MAGNETIC PROXIMITY ATTRACTION + MECHANICAL DETENT DEPRESSION
// =========================================================================
export class XuanwuMagneticTactile {
  constructor() {
    this.targets = new Set();
    this.state = new WeakMap(); // el -> { tx, ty, inside, pressed }
    this.haloPx = 60;
    this.maxX = 7;
    this.maxY = 5;
    this.gain = 0.22;
    this._boundMove = this._onPointerMove.bind(this);
    this._boundLeaveDoc = this._onDocLeave.bind(this);
    this._rafScheduled = false;
    this._lastX = -9999;
    this._lastY = -9999;
    this._observer = null;
    this.attached = false;
  }

  init() {
    if (this.attached) return;
    this.attached = true;
    window.addEventListener('pointermove', this._boundMove, { passive: true });
    document.addEventListener('pointerleave', this._boundLeaveDoc, { passive: true });
    window.addEventListener('pointerup', () => this._releaseAllPressed(), { passive: true });
    window.addEventListener('pointercancel', () => this._releaseAllPressed(), { passive: true });
    this.scan();
    this._scanScheduled = false;
    this._observer = new MutationObserver((mutations) => {
      if (this._scanScheduled) return;
      const needsScan = mutations.some((m) => m.addedNodes.length > 0 && Array.from(m.addedNodes).some((n) => (
        n.nodeType === 1 && (n.matches?.('.xw-liquid-btn, .sp-node-capsule') || n.querySelector?.('.xw-liquid-btn, .sp-node-capsule'))
      )));
      if (!needsScan) return;
      this._scanScheduled = true;
      window.requestAnimationFrame(() => {
        this._scanScheduled = false;
        this.scan();
      });
    });
    this._observer.observe(document.body, { childList: true, subtree: true });
    window.XuanwuMagneticTactile = this;
  }

  scan(root = document) {
    // Exclude compact .xw-ladder-btn buttons: 60px magnetic XY pull inside a 5px-gap rung causes
    // adjacent buttons to slide over each other and drop/hijack clicks between pointerdown & pointerup.
    const selector = '.xw-liquid-btn, .sp-node-capsule';
    root.querySelectorAll(selector).forEach((el) => this.register(el));
  }

  register(el) {
    if (!el || this.state.has(el)) return;
    const st = { tx: 0, ty: 0, inside: false, pressed: false };
    this.state.set(el, st);
    this.targets.add(el);
    el.classList.add('xw-mag-target');

    el.addEventListener('pointerdown', (ev) => {
      if (ev.pointerType === 'mouse' && ev.button !== 0) return;
      if (prefersReducedMotion()) return;
      st.pressed = true;
      el.classList.add('is-detent-pressed');
      const anime = getAnime();
      if (anime) {
        anime.remove(el);
        anime({
          targets: el,
          translateX: st.tx,
          translateY: st.ty + 2.5,
          scale: 0.945,
          duration: 75,
          easing: 'easeOutQuad'
        });
      } else {
        el.style.transform = `translate3d(${st.tx}px, ${st.ty + 2.5}px, 0) scale(0.945)`;
      }
    });

    el.addEventListener('pointerup', () => this._reboundEl(el));
    el.addEventListener('pointercancel', () => this._reboundEl(el));
  }

  _reboundEl(el) {
    const st = this.state.get(el);
    if (!st || !st.pressed) return;
    st.pressed = false;
    el.classList.remove('is-detent-pressed');
    if (prefersReducedMotion()) return;
    const anime = getAnime();
    const targetX = st.inside ? st.tx : 0;
    const targetY = st.inside ? st.ty : 0;
    if (!st.inside) {
      st.tx = 0;
      st.ty = 0;
    }
    if (anime) {
      anime.remove(el);
      anime({
        targets: el,
        translateX: targetX,
        translateY: targetY,
        scale: 1,
        duration: 460,
        easing: 'spring(1, 90, 11, 0)',
        complete: () => {
          if (!st.inside && !st.pressed) el.style.transform = '';
        }
      });
    } else {
      el.style.transform = st.inside ? `translate3d(${targetX}px, ${targetY}px, 0)` : '';
    }
  }

  _releaseAllPressed() {
    this.targets.forEach((el) => {
      const st = this.state.get(el);
      if (st && st.pressed) this._reboundEl(el);
    });
  }

  _onPointerMove(ev) {
    if (prefersReducedMotion()) return;
    this._lastX = ev.clientX;
    this._lastY = ev.clientY;
    if (!this._rafScheduled) {
      this._rafScheduled = true;
      window.requestAnimationFrame(() => {
        this._rafScheduled = false;
        this._updateField(this._lastX, this._lastY);
      });
    }
  }

  _isEligible(el) {
    if (!el.isConnected) return false;
    if (el.offsetParent === null && getComputedStyle(el).position !== 'fixed') return false;
    if (document.querySelector('#v32ModalBackdrop:not(.is-hidden), #globalGuideBackdrop:not(.is-hidden), #xw-ladder-body.is-open:not(.is-closing)')) {
      return false;
    }
    const subOverlay = el.closest('#subpageOverlay');
    if (subOverlay && !subOverlay.classList.contains('is-open')) return false;
    if (el.classList.contains('xw-liquid-btn') && document.body.classList.contains('in-subpage')) return false;
    return true;
  }

  _updateField(px, py) {
    const anime = getAnime();
    this.targets.forEach((el) => {
      if (!el.isConnected) {
        this.targets.delete(el);
        return;
      }
      const st = this.state.get(el);
      if (!st || st.pressed) return;
      if (!this._isEligible(el)) {
        if (st.inside) this._springBack(el, st, anime);
        return;
      }
      const r = el.getBoundingClientRect();
      if (r.width <= 0 || r.height <= 0) return;
      // Subtract current translation to measure stable rest bounds (prevents boundary oscillation)
      const restLeft = r.left - st.tx;
      const restTop = r.top - st.ty;
      const restRight = restLeft + r.width;
      const restBottom = restTop + r.height;
      const nearX = clamp(px, restLeft, restRight);
      const nearY = clamp(py, restTop, restBottom);
      const edgeDist = Math.hypot(px - nearX, py - nearY);

      if (edgeDist <= this.haloPx) {
        const cx = restLeft + r.width * 0.5;
        const cy = restTop + r.height * 0.5;
        const falloff = 1 - (edgeDist / this.haloPx) * 0.45;
        // WP-V35 typography: snap magnetic pull to whole CSS pixels so capsule text never resamples blurry
        const tx = Math.round(clamp((px - cx) * this.gain * falloff, -this.maxX, this.maxX));
        const ty = Math.round(clamp((py - cy) * this.gain * falloff, -this.maxY, this.maxY));
        const mxPct = clamp(((px - restLeft) / r.width) * 100, 0, 100);
        const myPct = clamp(((py - restTop) / r.height) * 100, 0, 100);
        el.style.setProperty('--mag-x', `${mxPct.toFixed(1)}%`);
        el.style.setProperty('--mag-y', `${myPct.toFixed(1)}%`);
        st.tx = tx;
        st.ty = ty;
        st.inside = true;
        if (anime) {
          anime.remove(el);
          anime.set(el, { translateX: tx, translateY: ty, scale: 1 });
        } else {
          el.style.transform = `translate3d(${tx.toFixed(2)}px, ${ty.toFixed(2)}px, 0)`;
        }
      } else {
        if (st.inside) this._springBack(el, st, anime);
      }
    });
  }

  _springBack(el, st, anime) {
    st.inside = false;
    st.tx = 0;
    st.ty = 0;
    el.style.setProperty('--mag-x', '50%');
    el.style.setProperty('--mag-y', '50%');
    if (anime) {
      anime.remove(el);
      anime({
        targets: el,
        translateX: 0,
        translateY: 0,
        scale: 1,
        duration: 520,
        easing: 'spring(1, 84, 13, 0)',
        complete: () => {
          if (!st.inside && !st.pressed) el.style.transform = '';
        }
      });
    } else {
      el.style.transform = '';
    }
  }

  _onDocLeave() {
    const anime = getAnime();
    this.targets.forEach((el) => {
      const st = this.state.get(el);
      if (st && st.inside && !st.pressed) this._springBack(el, st, anime);
    });
  }

  getDebugState() {
    let activeCount = 0;
    this.targets.forEach((el) => {
      const st = this.state.get(el);
      if (st && st.inside) activeCount++;
    });
    return {
      registeredCount: this.targets.size,
      activeCount,
      haloPx: this.haloPx,
      maxX: this.maxX,
      maxY: this.maxY,
      animeLoaded: Boolean(getAnime())
    };
  }
}

export const MAGNETIC_TACTILE = new XuanwuMagneticTactile();

// =========================================================================
// 2. WP-V34-3: APPLE MACOS DOCK SPATIAL ORIGIN FLIGHT FOR MODALS & POPOVERS
// =========================================================================
const triggerRefs = new WeakMap();
const fallbackRects = new WeakMap();
const flightSeqs = new WeakMap();
const flightOpts = new WeakMap();

const DOCK_FLIGHT_DEFAULTS = Object.freeze({
  openClass: null,
  hiddenClass: 'is-hidden',
  snap: true,
  openDurationMs: 380,
  closeDurationMs: 250,
  fallbackTriggerSelector: null
});

function nextFlightSeq(el) {
  const s = (flightSeqs.get(el) || 0) + 1;
  flightSeqs.set(el, s);
  return s;
}

function toRectInfo(r, id) {
  return { left: r.left, top: r.top, width: r.width, height: r.height, cx: r.left + r.width / 2, cy: r.top + r.height / 2, id: id || '' };
}

function resolveRedirectedTrigger(el, opts) {
  const ladderBody = el.closest && el.closest('#xw-ladder-body');
  if (ladderBody && !ladderBody.classList.contains('is-open')) {
    return document.getElementById('xw-ladder-toggle-btn');
  }
  const r = el.getBoundingClientRect();
  const cs = window.getComputedStyle(el);
  const collapsed = r.width <= 0 || r.height <= 0 || cs.display === 'none' || cs.visibility === 'hidden';
  if (!collapsed) return el;
  if (el.closest && el.closest('#xw-top-ladder-dock')) {
    return document.getElementById('xw-ladder-toggle-btn');
  }
  if (opts && opts.fallbackTriggerSelector) {
    return document.querySelector(opts.fallbackTriggerSelector);
  }
  return null;
}

function getLiveTriggerRect(modalEl, opts) {
  const ref = triggerRefs.get(modalEl);
  const rawEl = ref ? (typeof ref.deref === 'function' ? ref.deref() : ref) : null;
  const candidate = rawEl && rawEl.isConnected
    ? resolveRedirectedTrigger(rawEl, opts)
    : (opts && opts.fallbackTriggerSelector ? document.querySelector(opts.fallbackTriggerSelector) : null);
  if (candidate && candidate.isConnected) {
    // Do NOT reject solely on opacity: 0 (portal buttons stay in-flow at opacity: 0 while in-subpage,
    // and #xw-ladder-toggle-btn stays in-flow at opacity: 0 while the Data Lake covers the viewport).
    const r = candidate.getBoundingClientRect();
    const cs = window.getComputedStyle(candidate);
    if (r.width > 0 && r.height > 0 && cs.display !== 'none' && cs.visibility !== 'hidden') {
      return toRectInfo(r, candidate.id || candidate.getAttribute('data-node-id') || candidate.getAttribute('data-portal-id') || candidate.tagName);
    }
  }
  return fallbackRects.get(modalEl) || null;
}

function computeOriginPose(src, dstRect) {
  const dstW = Math.max(1, dstRect.width);
  const dstH = Math.max(1, dstRect.height);
  const dstCx = dstRect.left + dstW * 0.5;
  const dstCy = dstRect.top + dstH * 0.5;
  const dx = Number((src.cx - dstCx).toFixed(2));
  const dy = Number((src.cy - dstCy).toFixed(2));
  const sx = Number(clamp((src.width || 40) / dstW, 0.06, 0.40).toFixed(3));
  const sy = Number(clamp((src.height || 28) / dstH, 0.05, 0.36).toFixed(3));
  const rx = dy < 0 ? 10 : -8;
  return { dx, dy, sx, sy, rx, dstCx, dstCy };
}

// WP-V35 typography: snap a settled overlay onto the device-pixel grid so its text is never resampled
// (centered `translate: -50%` / percentage offsets otherwise land on half pixels and blur on DPR-1 screens).
export function snapToDevicePixels(el) {
  if (!el || !el.isConnected) return { dx: 0, dy: 0 };
  el.style.marginLeft = '';
  el.style.marginTop = '';
  const dpr = window.devicePixelRatio || 1;
  const r = el.getBoundingClientRect();
  const dx = Math.round(r.left * dpr) / dpr - r.left;
  const dy = Math.round(r.top * dpr) / dpr - r.top;
  if (Math.abs(dx) > 0.001) el.style.marginLeft = `${dx.toFixed(3)}px`;
  if (Math.abs(dy) > 0.001) el.style.marginTop = `${dy.toFixed(3)}px`;
  return { dx, dy };
}
if (typeof window !== 'undefined') window.__XW_SNAP_TO_PIXELS = snapToDevicePixels;

export const XuanwuDockFlight = {
  openFromOrigin(modalEl, triggerEl = null, opts = {}) {
    if (!modalEl) return null;
    const cfg = { ...DOCK_FLIGHT_DEFAULTS, ...(opts || {}) };
    flightOpts.set(modalEl, cfg);
    const seq = nextFlightSeq(modalEl);
    const anime = getAnime();
    if (anime) anime.remove(modalEl);

    if (triggerEl && triggerEl instanceof Element) {
      const trRef = typeof WeakRef === 'function' ? new WeakRef(triggerEl) : triggerEl;
      triggerRefs.set(modalEl, trRef);
      const sr = triggerEl.getBoundingClientRect();
      if (sr.width > 0 && sr.height > 0) {
        fallbackRects.set(modalEl, toRectInfo(sr, triggerEl.id || triggerEl.getAttribute('data-node-id') || triggerEl.getAttribute('data-portal-id') || triggerEl.tagName));
      }
    }

    // Reveal element at rest transform to measure accurate dstRect (standalone CSS `translate` preserves centering)
    if (cfg.hiddenClass) modalEl.classList.remove(cfg.hiddenClass);
    modalEl.classList.remove('is-dock-closing');
    if (cfg.openClass) modalEl.classList.add(cfg.openClass);
    modalEl.classList.add('is-dock-flying');
    modalEl.style.visibility = 'visible';
    modalEl.style.transform = 'none';
    modalEl.style.opacity = '1';
    modalEl.style.marginLeft = '';
    modalEl.style.marginTop = '';
    const dstRect = modalEl.getBoundingClientRect();

    const src = getLiveTriggerRect(modalEl, cfg) || {
      cx: window.innerWidth * 0.5,
      cy: 24,
      left: window.innerWidth * 0.5 - 20,
      top: 10,
      width: 40,
      height: 28,
      id: 'viewport-top'
    };

    const { dx, dy, sx, sy, rx, dstCx, dstCy } = computeOriginPose(src, dstRect);
    const initialTransform = `perspective(1100px) translateX(${dx}px) translateY(${dy}px) scaleX(${sx}) scaleY(${sy}) rotateX(${rx}deg)`;

    modalEl.dataset.dockOriginDx = String(dx);
    modalEl.dataset.dockOriginDy = String(dy);
    modalEl.dataset.dockInitialTransform = initialTransform;
    modalEl.dataset.dockTriggerId = src.id || '';

    const record = {
      phase: 'open',
      modalId: modalEl.id || modalEl.className.split(' ')[0],
      triggerId: src.id || '',
      srcRect: toRectInfo(src, src.id),
      dstRect: toRectInfo(dstRect, modalEl.id),
      dx,
      dy,
      sx,
      sy,
      rx,
      initialTransform,
      ts: Date.now()
    };
    window.__XW_DOCK_FLIGHT_LAST = record;

    let completed = false;
    const finishOpen = () => {
      if (completed || flightSeqs.get(modalEl) !== seq) return;
      completed = true;
      modalEl.classList.remove('is-dock-flying');
      modalEl.style.transform = '';
      modalEl.style.opacity = '';
      modalEl.style.visibility = '';
      modalEl.style.willChange = '';
      if (cfg.snap !== false) snapToDevicePixels(modalEl);
      if (typeof cfg.onComplete === 'function') cfg.onComplete();
    };

    // Reduced-motion or missing Anime.js: crisp opacity-only reveal
    if (prefersReducedMotion() || !anime) {
      modalEl.style.transform = '';
      if (anime) {
        anime({
          targets: modalEl,
          opacity: [0, 1],
          duration: 140,
          easing: 'easeOutQuad',
          complete: finishOpen
        });
        window.setTimeout(finishOpen, 320);
        return record;
      }
      finishOpen();
      return record;
    }

    // Apply initial transform immediately so synchronous frame-0 inspection matches source delta
    modalEl.style.transformOrigin = '50% 50%';
    modalEl.style.willChange = 'transform, opacity';
    modalEl.style.transform = initialTransform;
    modalEl.style.opacity = '0.18';

    anime({
      targets: modalEl,
      perspective: [1100, 1100],
      translateX: [dx, 0],
      translateY: [dy, 0],
      scaleX: [sx, 1],
      scaleY: [sy, 1],
      rotateX: [rx, 0],
      opacity: [0.18, 1],
      duration: cfg.openDurationMs,
      easing: 'cubicBezier(0.16, 1, 0.3, 1)',
      complete: finishOpen
    });
    window.setTimeout(finishOpen, cfg.openDurationMs + 220);
    return record;
  },

  closeToOrigin(modalEl, onDone = null, immediate = false, overrideOpts = null) {
    if (!modalEl) {
      if (onDone) onDone();
      return null;
    }
    const cfg = { ...DOCK_FLIGHT_DEFAULTS, ...(flightOpts.get(modalEl) || {}), ...(overrideOpts || {}) };
    const seq = nextFlightSeq(modalEl);
    const anime = getAnime();
    if (anime) anime.remove(modalEl);

    let finalized = false;
    const finalize = () => {
      if (finalized || flightSeqs.get(modalEl) !== seq) return;
      finalized = true;
      if (cfg.openClass) modalEl.classList.remove(cfg.openClass);
      if (cfg.hiddenClass) modalEl.classList.add(cfg.hiddenClass);
      modalEl.classList.remove('is-dock-flying', 'is-dock-closing');
      modalEl.setAttribute('aria-hidden', 'true');
      modalEl.style.transform = '';
      modalEl.style.opacity = '';
      modalEl.style.visibility = '';
      modalEl.style.marginLeft = '';
      modalEl.style.marginTop = '';
      modalEl.style.willChange = '';
      if (typeof onDone === 'function') onDone();
    };

    const alreadyClosed = cfg.openClass
      ? !modalEl.classList.contains(cfg.openClass)
      : (cfg.hiddenClass ? modalEl.classList.contains(cfg.hiddenClass) : false);
    if (immediate || alreadyClosed || !anime) {
      finalize();
      return null;
    }

    modalEl.classList.add('is-dock-flying', 'is-dock-closing');
    if (prefersReducedMotion()) {
      anime({
        targets: modalEl,
        opacity: [parseFloat(getComputedStyle(modalEl).opacity) || 1, 0],
        duration: 140,
        easing: 'easeInQuad',
        complete: finalize
      });
      window.setTimeout(finalize, 320);
      return null;
    }

    modalEl.style.transform = 'none';
    const dstRect = modalEl.getBoundingClientRect();
    const src = getLiveTriggerRect(modalEl, cfg) || {
      cx: dstRect.left + dstRect.width * 0.5,
      cy: Math.max(16, dstRect.top - 48),
      left: dstRect.left + dstRect.width * 0.5 - 20,
      top: Math.max(8, dstRect.top - 60),
      width: 40,
      height: 24,
      id: ''
    };
    const { dx, dy, sx, sy, rx } = computeOriginPose(src, dstRect);

    const record = {
      phase: 'close',
      modalId: modalEl.id || modalEl.className.split(' ')[0],
      triggerId: src.id || '',
      dx,
      dy,
      sx,
      sy,
      rx,
      ts: Date.now()
    };
    window.__XW_DOCK_FLIGHT_LAST = record;

    modalEl.style.transformOrigin = '50% 50%';
    modalEl.style.willChange = 'transform, opacity';
    anime({
      targets: modalEl,
      perspective: [1100, 1100],
      translateX: [0, dx],
      translateY: [0, dy],
      scaleX: [1, sx],
      scaleY: [1, sy],
      rotateX: [0, rx],
      opacity: [1, 0],
      duration: cfg.closeDurationMs,
      easing: 'cubicBezier(0.4, 0, 0.85, 0.18)',
      complete: finalize
    });
    window.setTimeout(finalize, cfg.closeDurationMs + 180);
    return record;
  }
};

window.XuanwuDockFlight = XuanwuDockFlight;

// =========================================================================
// 3. WP-V34-6: FLT* FAULT LINEAGE & DUAL-TIER AUTO-UPDATE CONTROLLER
// =========================================================================
const UPDATE_CHANNEL_KEY = 'xuanwu_v34_update_channel';
// Demo-only repair samples (rendered with an explicit "演示排障样本" badge; never presented as live faults)
const DEFAULT_FLT_RECEIPTS = [
  {
    receiptId: 'FLT-DEMO-0001',
    demo: true,
    scope: 'demo-mcp-bulkhead',
    pluginId: 'wild_web_scraper',
    toolName: 'fetch_page',
    faultClass: 'BULKHEAD_WALL_TIMEOUT',
    faultCode: 'BULKHEAD_WALL_TIMEOUT',
    clause: 'WP-44.0-1 hard_wall_timeout_ms (<= 20000 ms)',
    fixHint: '将单次调用耗时收敛在 20 秒硬上限内；排查死循环、未设超时的远端请求或遗留孙进程。',
    status: 'DEMO_SAMPLE',
    omRef: 'om_demo_7f31a2',
    tokens: { prompt: 1842, completion: 0, cached: 1536 },
    stderrTail: 'TimeoutError: fetch_page exceeded hard wall 20000 ms (requests.get without timeout=)',
    summary: '演示：野生抓取插件 fetch_page 未设置请求超时，触发 20s 硬墙熔断并在 SIGKILL 前封存回执。'
  },
  {
    receiptId: 'FLT-DEMO-0002',
    demo: true,
    scope: 'demo-mcp-tessera',
    pluginId: 'wild_web_scraper',
    toolName: 'fetch_page',
    faultClass: 'MCP_TESSERA_CHUNK_BUDGET_EXCEEDED',
    faultCode: 'MCP_TESSERA_CHUNK_BUDGET_EXCEEDED',
    clause: 'WP-44.0-4 Tessera inline budget (<= 6144 B / 1500 tokens)',
    fixHint: '单次内联文本上限 6144 字节；请通过 xuanwu_mcp_sdk.py 返回结构化数据交由宿主自动切片为 C1..CK。',
    status: 'DEMO_SAMPLE',
    omRef: 'om_demo_9c14e8',
    tokens: { prompt: 920, completion: 0, cached: 768 },
    stderrTail: 'inline payload 262144 B > 6144 B; host spilled to C1..C43',
    summary: '演示：插件单次返回 256 KB 原文，超出 Tessera 6144 B 内联预算，被宿主强制切片并记录回执。'
  },
  {
    receiptId: 'FLT-DEMO-0003',
    demo: true,
    scope: 'demo-mcp-taint',
    pluginId: 'personal_notes_sse',
    toolName: 'notes.search_local',
    faultClass: 'MCP_TAINT_FENCE_BLOCKED',
    faultCode: 'MCP_TAINT_FENCE_BLOCKED',
    clause: 'WP-44.0-4 EXTERNAL_MCP taint & exfil diode',
    fixHint: '外部 MCP 载荷处于污点隔离态，禁止与私域读取串联外带，禁止调用 skill.create、沙箱执行或未经确认的记忆写入。',
    status: 'DEMO_SAMPLE',
    omRef: 'om_demo_4a82d1',
    tokens: { prompt: 640, completion: 112, cached: 512 },
    stderrTail: 'exfil diode: [private_read, egress_mcp] pair blocked in same batch',
    summary: '演示：同一批次内私域读取与外网出口工具串联，被外带二极管拦截。'
  }
];

function createUpdateAndFltState() {
  let channel = 'Stable';
  try {
    const saved = localStorage.getItem(UPDATE_CHANNEL_KEY);
    if (saved === 'Stable' || saved === 'Canary') channel = saved;
  } catch {}
  return {
    channel,
    currentVersion: 'v3.7.0-portal / v1.0.44.4-turtle',
    latestTag: channel === 'Canary' ? 'v1.0.44.4-canary.20261219' : 'v1.0.44.4-turtle',
    githubRepo: 'Anti-entropy-Creative-Studio/xuanwu-ai',
    updaterSource: 'offline-snapshot',
    channels: ['stable', 'canary'],
    fsmState: 'IDLE',
    signatureStatus: 'SHA-256 + Ed25519 Verified',
    fastPathReady: true,
    shellVersion: 'Tauri v2 Ready (Slow Path Standby)',
    receipts: DEFAULT_FLT_RECEIPTS.slice(),
    liveFaultCount: null,
    showingDemo: true,
    searchQuery: '',
    searchResult: null,
    lineageMeta: {
      source: 'offline-snapshot',
      lineageRootExists: false,
      scannedRoots: 0,
      shardCount: 64,
      heldCount: 0,
      servicePhase: 'LISTENING',
      recallLatencyMs: { fltP50: 0.169, fltP99: 0.222, omP50: 0.115, omP99: 0.153 }
    }
  };
}

// =========================================================================
// 4. WP-V34-4: CLASSIC WIN-QQ TOP-DOCKED PULL-TAB & HELICOPTER LADDER DRAWER
// =========================================================================
const PRIMARY_AMBIENCE_META = [
  { id: 'ocean', label: '海浪', icon: 'waves' },
  { id: 'forest', label: '森林', icon: 'forest' },
  { id: 'birds', label: '鸟叫', icon: 'bird' },
  { id: 'campfire', label: '篝火', icon: 'fire' },
  { id: 'insects', label: '虫鸣', icon: 'insects' },
  { id: 'wind', label: '风声', icon: 'wind' }
];

const RUNG_BASE_HZ = [196.0, 220.0, 246.94, 261.63, 293.66, 329.63];

export function initTopLadderDock({ audioFoley, companionAudio }) {
  const dockEl = document.getElementById('xw-top-ladder-dock');
  if (!dockEl) return null;

  const toggleBtn = dockEl.querySelector('#xw-ladder-toggle-btn');
  const bodyEl = dockEl.querySelector('#xw-ladder-body');
  const railLeft = dockEl.querySelector('#xw-ladder-rail-left');
  const railRight = dockEl.querySelector('#xw-ladder-rail-right');
  const retractBtn = dockEl.querySelector('#xw-ladder-retract-btn');
  const rungs = Array.from(dockEl.querySelectorAll('.xw-ladder-rung'));
  const fltModal = document.getElementById('fltLineageModalSheet');
  const backdrop = document.getElementById('v32ModalBackdrop');

  const fltState = createUpdateAndFltState();
  let isOpen = false;
  let fltOpen = false;
  let ladderSeq = 0;
  let lastUnfoldMeta = null;
  let lastFoldMeta = null;
  let tickTimers = [];

  function clearTickTimers() {
    tickTimers.forEach((t) => clearTimeout(t));
    tickTimers = [];
  }

  function openLadder() {
    if (isOpen) return;
    isOpen = true;
    const seq = ++ladderSeq;
    clearTickTimers();
    const studioDrawer = document.getElementById('studioDrawer');
    if (studioDrawer && !studioDrawer.classList.contains('is-hidden')) {
      XuanwuDockFlight.closeToOrigin(studioDrawer, null, true);
    }
    dockEl.classList.add('is-open');
    bodyEl.classList.remove('is-closing', 'is-settled');
    bodyEl.classList.add('is-open');
    bodyEl.setAttribute('aria-hidden', 'false');
    if (toggleBtn) toggleBtn.setAttribute('aria-expanded', 'true');

    const anime = getAnime();
    if (anime) {
      anime.remove([railLeft, railRight, ...rungs, retractBtn]);
    }

    lastUnfoldMeta = {
      seq,
      rungCount: rungs.length,
      staggerMs: 36,
      direction: 'top-to-bottom',
      rotateXFrom: -62,
      rotateXTo: 0,
      cableDurationMs: 180,
      ts: Date.now()
    };

    const settleOpen = () => {
      if (ladderSeq !== seq || !isOpen) return;
      [railLeft, railRight].forEach((r) => { if (r) r.style.transform = 'scaleY(1)'; });
      rungs.forEach((r) => { r.style.transform = ''; r.style.opacity = '1'; });
      if (retractBtn) { retractBtn.style.transform = ''; retractBtn.style.opacity = '1'; }
      bodyEl.classList.add('is-settled');
    };

    if (prefersReducedMotion() || !anime) {
      settleOpen();
      return;
    }

    // 1. Twin 1.5px forged-iron suspension cables drop first
    [railLeft, railRight].forEach((r) => {
      if (r) {
        r.style.transformOrigin = '50% 0%';
        r.style.transform = 'scaleY(0)';
      }
    });
    rungs.forEach((r) => {
      r.style.transformOrigin = '50% 0%';
      r.style.opacity = '0';
      r.style.transform = 'perspective(900px) rotateX(-62deg) translateY(-12px)';
    });
    if (retractBtn) retractBtn.style.opacity = '0';

    anime({
      targets: [railLeft, railRight].filter(Boolean),
      scaleY: [0, 1],
      duration: 180,
      easing: 'easeOutCubic'
    });

    // 2. Six modular rungs hinge open top-to-bottom (snappy cubicBezier instead of 2s spring so hit-testing flattens in ~560ms)
    anime({
      targets: rungs,
      perspective: [900, 900],
      rotateX: [-62, 0],
      translateY: [-12, 0],
      opacity: [0, 1],
      duration: 320,
      delay: anime.stagger(36, { start: 45 }),
      easing: 'cubicBezier(0.16, 1, 0.3, 1)',
      complete: settleOpen
    });
    window.setTimeout(settleOpen, 45 + rungs.length * 36 + 380);

    if (retractBtn) {
      anime({
        targets: retractBtn,
        opacity: [0, 1],
        translateY: [-6, 0],
        delay: 45 + rungs.length * 36,
        duration: 150,
        easing: 'easeOutQuad'
      });
    }

    // 3. Ascending subtle mechanical latch click per rung
    if (audioFoley && audioFoley.enabled) {
      audioFoley.ensureContext();
      rungs.forEach((_, idx) => {
        const tid = window.setTimeout(() => {
          if (ladderSeq !== seq || !isOpen) return;
          if (typeof audioFoley.playLadderTick === 'function') {
            audioFoley.playLadderTick(RUNG_BASE_HZ[idx] || 220);
          } else {
            audioFoley.playPressDown(RUNG_BASE_HZ[idx] || 220);
          }
        }, 45 + idx * 36);
        tickTimers.push(tid);
      });
    }
  }

  function closeLadder(immediate = false) {
    if (!isOpen && !immediate) return;
    isOpen = false;
    const seq = ++ladderSeq;
    clearTickTimers();
    if (toggleBtn) toggleBtn.setAttribute('aria-expanded', 'false');
    // Immediately drop pointer-events so a folding ladder can never swallow clicks aimed behind it
    bodyEl.classList.add('is-closing');
    bodyEl.classList.remove('is-settled');

    const finalize = () => {
      if (ladderSeq !== seq) return;
      dockEl.classList.remove('is-open');
      bodyEl.classList.remove('is-open', 'is-closing', 'is-settled');
      bodyEl.setAttribute('aria-hidden', 'true');
    };

    lastFoldMeta = {
      seq,
      rungCount: rungs.length,
      staggerMs: 24,
      direction: 'bottom-to-top',
      rotateXFrom: 0,
      rotateXTo: -62,
      ts: Date.now()
    };

    const anime = getAnime();
    if (immediate || prefersReducedMotion() || !anime) {
      finalize();
      return;
    }

    anime.remove([railLeft, railRight, ...rungs, retractBtn]);
    if (retractBtn) {
      anime({ targets: retractBtn, opacity: 0, duration: 80, easing: 'easeInQuad' });
    }
    anime({
      targets: rungs,
      perspective: [900, 900],
      rotateX: [0, -62],
      translateY: [0, -10],
      opacity: [1, 0],
      duration: 180,
      delay: anime.stagger(24, { from: 'last' }),
      easing: 'easeInQuad'
    });
    anime({
      targets: [railLeft, railRight].filter(Boolean),
      scaleY: [1, 0],
      duration: 160,
      delay: 110,
      easing: 'easeInCubic',
      complete: finalize
    });
    window.setTimeout(finalize, 420);
  }

  function toggleLadder() {
    if (isOpen) closeLadder(false);
    else openLadder();
  }

  if (toggleBtn) {
    toggleBtn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      audioFoley?.ensureContext();
      audioFoley?.playPressDown(220);
      toggleLadder();
    });
  }
  if (retractBtn) {
    retractBtn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      audioFoley?.playPressDown(196);
      closeLadder(false);
    });
  }

  // Click outside closes ladder (check composedPath so innerHTML swaps on a child <span> never look "outside")
  document.addEventListener('click', (ev) => {
    if (!isOpen) return;
    const path = typeof ev.composedPath === 'function' ? ev.composedPath() : [];
    if (dockEl.contains(ev.target) || path.includes(dockEl)) return;
    closeLadder(false);
  });

  // Escape closes FLT modal first, then ladder
  window.addEventListener('keydown', (ev) => {
    if (ev.key !== 'Escape') return;
    if (fltOpen) {
      ev.stopPropagation();
      ev.stopImmediatePropagation();
      closeFltModal();
      return;
    }
    if (isOpen && !(window.__XW_V28_DEBUG?.getV32State?.().activeModal)) {
      ev.stopPropagation();
      closeLadder(false);
    }
  }, true);

  // =========================================================================
  // Bind Rung 1: Companion Music Controls
  // =========================================================================
  const prevBtn = dockEl.querySelector('#xwLadderPrevBtn');
  const nextBtn = dockEl.querySelector('#xwLadderNextBtn');
  const musicVolSlider = dockEl.querySelector('#xwMusicVolSlider');
  const musicVolVal = dockEl.querySelector('#xwMusicVolVal');
  const musicTitleEl = dockEl.querySelector('#xwLadderTrackTitle');
  const musicFillEl = dockEl.querySelector('#xwLadderTrackFill');
  const dockWaveEl = dockEl.querySelector('#xwDockWaveIndicator');
  const dockAmbDot = dockEl.querySelector('#xwDockAmbDot');
  const dockStatusTxt = dockEl.querySelector('#xwDockStatusText');

  if (prevBtn) {
    prevBtn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      audioFoley?.ensureContext();
      audioFoley?.playPressDown(196);
      companionAudio?.unlockOnFirstGesture?.();
      companionAudio?.prevTrack();
    });
  }
  if (nextBtn) {
    nextBtn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      audioFoley?.ensureContext();
      audioFoley?.playPressDown(246.94);
      companionAudio?.unlockOnFirstGesture?.();
      companionAudio?.nextTrack();
    });
  }
  if (musicVolSlider) {
    musicVolSlider.addEventListener('click', (ev) => ev.stopPropagation());
    musicVolSlider.addEventListener('input', () => {
      const v = Number(musicVolSlider.value) / 100;
      companionAudio?.setMusicVolume(v);
      if (musicVolVal) musicVolVal.textContent = `${Math.round(v * 100)}%`;
    });
  }

  // =========================================================================
  // Bind Rung 2: 6 x 30.000s Continuous Ambience Multi-Channel Faders
  // =========================================================================
  const ambGrid = dockEl.querySelector('#xwLadderAmbGrid');
  const ambBadge = dockEl.querySelector('#xwLadderAmbBadge');
  if (ambGrid) {
    ambGrid.innerHTML = PRIMARY_AMBIENCE_META.map((sc) => `
      <div class="xw-lamb-row" data-lamb-id="${sc.id}">
        <button type="button" class="xw-lamb-toggle" data-lamb-toggle="${sc.id}" title="切换 ${sc.label} 30.000s 无缝循环">
          ${iconSvg(sc.icon, 12)}
          <span>${sc.label}</span>
        </button>
        <input type="range" class="xw-lamb-slider" data-ladder-amb-slider="${sc.id}" min="0" max="100" value="0" aria-label="${sc.label} 音量推子" />
        <span class="xw-lamb-pct" data-lamb-pct="${sc.id}">0%</span>
      </div>
    `).join('');

    ambGrid.querySelectorAll('[data-lamb-toggle]').forEach((btn, idx) => {
      btn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        if (!companionAudio) return;
        audioFoley?.ensureContext();
        audioFoley?.playPressDown(220 + idx * 14);
        companionAudio.unlockOnFirstGesture?.();
        const id = btn.getAttribute('data-lamb-toggle');
        const cur = companionAudio._ambChannelLevels?.[id] || 0;
        const next = cur > 0.01 ? 0 : 0.72;
        void companionAudio.setAmbienceChannelLevel(id, next);
      });
    });

    ambGrid.querySelectorAll('[data-ladder-amb-slider]').forEach((slider) => {
      slider.addEventListener('click', (ev) => ev.stopPropagation());
      slider.addEventListener('input', () => {
        if (!companionAudio) return;
        const id = slider.getAttribute('data-ladder-amb-slider');
        const lv = Number(slider.value) / 100;
        void companionAudio.setAmbienceChannelLevel(id, lv);
      });
    });
  }

  // Subscribe to companionAudio for live dock/rung sync
  if (companionAudio) {
    companionAudio.subscribe((snap) => {
      if (musicTitleEl) {
        musicTitleEl.textContent = snap.currentTrackTitle || (snap.muted ? '静伴已静音' : '20 首原创曲库就绪');
      }
      if (musicFillEl) {
        const pct = snap.effectiveDurationSec > 0 ? Math.min(100, (snap.currentTimeSec / snap.effectiveDurationSec) * 100) : 0;
        musicFillEl.style.width = `${pct.toFixed(1)}%`;
      }
      if (musicVolSlider && document.activeElement !== musicVolSlider) {
        musicVolSlider.value = String(Math.round((snap.musicVolume ?? 0.78) * 100));
      }
      if (musicVolVal) {
        musicVolVal.textContent = `${Math.round((snap.musicVolume ?? 0.78) * 100)}%`;
      }
      if (dockWaveEl) {
        dockWaveEl.classList.toggle('is-playing', Boolean(snap.mediaPlaying));
      }
      if (dockAmbDot) {
        dockAmbDot.classList.toggle('is-active', Boolean(snap.isAmbiencePlaying));
        dockAmbDot.classList.toggle('is-ducked', Boolean(snap.ambience && snap.ambience.ducked));
      }
      if (dockStatusTxt) {
        dockStatusTxt.textContent = snap.muted
          ? '静音'
          : (snap.currentTrackTitle ? snap.currentTrackTitle.slice(0, 5) : '静伴');
      }
      if (ambBadge) {
        const amb = snap.ambience || {};
        ambBadge.textContent = amb.active
          ? (amb.ducked ? '混音中 · -4.0 dB 闪避' : '混音中 · loop=true')
          : '30.000s 连续常驻';
      }
      const channels = (snap.ambience && snap.ambience.channels) || {};
      PRIMARY_AMBIENCE_META.forEach((sc) => {
        const lv = Math.round((channels[sc.id] || 0) * 100);
        const sl = dockEl.querySelector(`[data-ladder-amb-slider="${sc.id}"]`);
        const pc = dockEl.querySelector(`[data-lamb-pct="${sc.id}"]`);
        const row = dockEl.querySelector(`[data-lamb-id="${sc.id}"]`);
        if (sl && document.activeElement !== sl) sl.value = String(lv);
        if (pc) pc.textContent = `${lv}%`;
        if (row) row.classList.toggle('is-on', lv > 0);
      });
    });
  }

  // =========================================================================
  // Bind Rung 3: Weekly Report Live HTML Cabin
  // =========================================================================
  const weeklyOpenBtn = dockEl.querySelector('#weeklyCabinOpenBtn');
  const weeklyExportBtn = dockEl.querySelector('#weeklyQuickExportBtn');
  if (weeklyOpenBtn) {
    weeklyOpenBtn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      audioFoley?.playPressDown(246.94);
      closeLadder(false);
      if (window.XuanwuWeeklyReportCabin) {
        window.XuanwuWeeklyReportCabin.open(weeklyOpenBtn);
      }
    });
  }
  if (weeklyExportBtn) {
    weeklyExportBtn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      audioFoley?.playPressDown(261.63);
      if (window.XuanwuWeeklyReportCabin) {
        window.XuanwuWeeklyReportCabin.exportStandaloneHtml();
      }
    });
  }

  // =========================================================================
  // Bind Rung 4: Model Routing & Qwen DashScope Preset Chips
  // =========================================================================
  dockEl.querySelectorAll('[data-ladder-preset]').forEach((btn) => {
    btn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      audioFoley?.playPressDown(261.63);
      const rawPk = btn.getAttribute('data-ladder-preset');
      const aliases = window.__XW_V34_PRESET_ALIASES || {};
      const pk = aliases[rawPk] || rawPk;
      const presets = window.__XW_V34_PRESETS || {};
      const pr = presets[pk];
      if (pr && window.XuanwuApiBridge) {
        window.XuanwuApiBridge.setConfig({
          provider: pk,
          baseUrl: pr.localOnly ? '' : (pr.baseUrl || ''),
          model: pr.defaultModel || pr.model || ''
        });
      }
      syncPresetChips();
    });
  });

  function syncPresetChips() {
    const aliases = window.__XW_V34_PRESET_ALIASES || {};
    const rawCur = window.XuanwuApiBridge ? window.XuanwuApiBridge.getConfig().provider : 'local_omlx';
    const cur = aliases[rawCur] || rawCur || 'local_omlx';
    dockEl.querySelectorAll('[data-ladder-preset]').forEach((b) => {
      const bKey = aliases[b.getAttribute('data-ladder-preset')] || b.getAttribute('data-ladder-preset');
      b.classList.toggle('is-active', bKey === cur);
    });
  }
  syncPresetChips();

  // =========================================================================
  // Bind Rung 5 & Rung 6: MCP, FLT*, DataLake, Auto-Update
  // =========================================================================
  const ladderMcpBtn = dockEl.querySelector('#ladderMcpOpenBtn');
  if (ladderMcpBtn) {
    ladderMcpBtn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      audioFoley?.playPressDown(293.66);
      closeLadder(false);
      if (window.__XW_V28_DEBUG?.openMcpCabin) window.__XW_V28_DEBUG.openMcpCabin(ladderMcpBtn);
    });
  }

  const ladderFltBtn = dockEl.querySelector('#ladderFltOpenBtn');
  if (ladderFltBtn) {
    ladderFltBtn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      audioFoley?.playPressDown(293.66);
      closeLadder(false);
      openFltModal(ladderFltBtn);
    });
  }


  const ladderUpdateBtn = dockEl.querySelector('#ladderUpdateStatusBtn');
  if (ladderUpdateBtn) {
    ladderUpdateBtn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      audioFoley?.playPressDown(329.63);
      closeLadder(false);
      openFltModal(ladderUpdateBtn);
    });
  }

  // Close ladder when existing buttons inside rungs open modals (guard with seq so a reopen is never canceled)
  ['musicNavToggleBtn', 'apiKeyToggleBtn', 'studioToggleBtn'].forEach((id) => {
    const b = dockEl.querySelector(`#${id}`);
    if (b) {
      b.addEventListener('click', () => {
        const seqAtClick = ladderSeq;
        window.setTimeout(() => {
          if (ladderSeq === seqAtClick && isOpen) closeLadder(false);
        }, 0);
      });
    }
  });

  function syncUpdatePill() {
    if (ladderUpdateBtn) {
      ladderUpdateBtn.innerHTML = `${iconSvg('shield', 12)} <span>${esc(fltState.channel)} · v3.6</span>`;
    }
  }
  syncUpdatePill();

  async function refreshUpdaterStatus() {
    const res = await XuanwuHostTransport.request('updaterStatus');
    if (!res.ok || !res.data || typeof res.data !== 'object') return null;
    const d = res.data;
    const rawVer = String(d.current_version || '1.0.44.4-turtle');
    const ver = rawVer.startsWith('v') ? rawVer : `v${rawVer}`;
    fltState.currentVersion = `v3.6.0-portal / ${ver}`;
    fltState.fsmState = String(d.updater_state || 'IDLE');
    fltState.githubRepo = String(d.github_repo || 'Anti-entropy-Creative-Studio/xuanwu-ai');
    fltState.updaterSource = String(d.bridge_source || 'local-readonly-snapshot');
    fltState.latestTag = fltState.channel === 'Canary' ? 'v1.0.44.4-canary.20261219' : ver;
    if (Array.isArray(d.channels) && d.channels.length) fltState.channels = d.channels;
    if (d.current_shell_version) fltState.shellVersion = `Tauri v2 (${d.current_shell_version})`;
    syncUpdatePill();
    if (fltOpen) renderFltModal();
    return d;
  }

  // WP-V35-3: live/demo-aware FLT lineage source table (honest labelling, never pass demo as live)
  const FLT_SOURCE_LABEL_TABLE = {
    live_with_faults: (n) => ({ text: `LIVE ${n} FAULTS · 64 分片实时回执`, cls: 'is-danger' }),
    live_zero: () => ({ text: 'LIVE 0 FAULTS · 演示排障样本', cls: 'is-safe' }),
    offline: () => ({ text: 'OFFLINE SNAPSHOT · 演示排障样本', cls: 'is-taint' })
  };

  function fltSourceKey() {
    const live = fltState.lineageMeta.source === 'live-readonly';
    const n = Number(fltState.liveFaultCount || 0);
    return live ? (n > 0 ? 'live_with_faults' : 'live_zero') : 'offline';
  }

  async function refreshFltLive(query = '') {
    const res = await XuanwuHostTransport.request('fltLineage', query ? { q: query } : {});
    if (!res.ok || !res.data || typeof res.data !== 'object') {
      if (fltOpen) renderFltModal();
      return null;
    }
    const data = res.data;
    const liveReceipts = Array.isArray(data.receipts) ? data.receipts : [];
    fltState.lineageMeta = {
      source: data.source || 'live-readonly',
      shardCount: data.shardCount || 64,
      heldCount: data.heldCount ?? 0,
      servicePhase: data.servicePhase || 'LISTENING',
      lineageRootExists: Boolean(data.lineageRootExists),
      scannedRoots: data.scannedRoots || 0,
      recallLatencyMs: data.recallLatencyMs || fltState.lineageMeta.recallLatencyMs
    };
    fltState.liveFaultCount = Number(data.liveFaultCount ?? liveReceipts.length);
    fltState.showingDemo = liveReceipts.length === 0;
    fltState.receipts = liveReceipts.length ? liveReceipts : DEFAULT_FLT_RECEIPTS.slice();
    fltState.searchResult = data.search || null;
    if (data.runtimeVersion && fltState.updaterSource !== 'control-plane') fltState.currentVersion = `v3.6.0-portal / ${data.runtimeVersion}`;
    if (fltOpen) renderFltModal();
    return data;
  }

  function filteredReceipts() {
    const q = String(fltState.searchQuery || '').trim().toLowerCase();
    if (!q) return fltState.receipts;
    return fltState.receipts.filter((r) => [r.receiptId, r.omRef, r.scope, r.faultClass].some((v) => String(v || '').toLowerCase().includes(q)));
  }

  function receiptTicketInput(r) {
    return {
      kind: 'FLT_RECEIPT',
      receiptId: r.receiptId,
      pluginId: r.pluginId || r.scope || 'external',
      toolName: r.toolName || '-',
      faultCode: r.faultCode || r.faultClass,
      sourceLabel: r.demo ? '演示排障样本（非实时故障，仅用于演练修复流程）' : `LIVE ScopedFaultLineage · ${fltState.lineageMeta.servicePhase}`,
      omLineage: { messageId: r.omRef || 'om_(未记录)', toolCallId: r.toolName || '-', tokens: r.tokens || {}, shardBucket: r.shardBucket || '' },
      stderrTail: r.stderrTail || '',
      violations: [{ id: r.faultCode || r.faultClass, contract: r.clause || 'WP-44.0-1/4 Xuanwu bulkhead contract', detail: r.summary || '', fixHint: r.fixHint || '对照 stderr 摘要与玄武 MCP 协议规范修复后重跑体检。', faultCode: r.faultCode || r.faultClass }]
    };
  }

  async function copyReceiptTicket(receiptId) {
    const r = fltState.receipts.find((x) => x.receiptId === receiptId);
    if (!r) return null;
    return XuanwuMcpDoctor.copyAiRepairTicket(receiptTicketInput(r));
  }

  function renderFltModal(statusMsg = '') {
    if (!fltModal) return;
    const m = fltState.lineageMeta;
    const srcLabel = FLT_SOURCE_LABEL_TABLE[fltSourceKey()](fltState.liveFaultCount || 0);
    const list = filteredReceipts();
    const rows = list.map((r) => `
      <div class="mcp-row-card" data-flt-row="${esc(r.receiptId)}" data-flt-demo="${r.demo ? '1' : '0'}">
        <div class="mcp-row-main">
          <div class="mcp-row-top">
            <strong>${esc(r.receiptId)}</strong>
            ${r.demo ? '<span class="mcp-tag is-taint">演示样本</span>' : '<span class="mcp-tag is-danger">LIVE</span>'}
            <span class="mcp-tag">${esc(r.scope)}</span>
            <span class="mcp-tag">${esc(r.faultClass)}</span>
            <span class="mcp-tag is-safe">${esc(r.status)}</span>
          </div>
          <div class="mcp-row-tools">${esc(r.summary)}</div>
          <div class="mcp-row-ep">${esc(r.omRef || 'om_-')} · ${esc(r.toolName || '-')} · ${esc(r.pluginId || '-')}</div>
        </div>
        <div class="mcp-row-actions">
          <button type="button" class="sp-copy-pill xw-ai-ticket-btn" data-flt-ticket="${esc(r.receiptId)}">${iconSvg('copy', 11)} 一键复制 AI 排障工单</button>
        </div>
      </div>
    `).join('') || '<div class="xw-doc-empty">未检索到匹配的 FLT* / om_* 回执。</div>';

    const sr = fltState.searchResult;
    const searchLine = sr
      ? `检索 ${esc(sr.query)} → 桶 ${esc(sr.shardFile || '-')} · 扫描 ${sr.scannedShards} 个分片 · 命中 ${sr.hits.length} 条 · ${sr.elapsedMs} ms`
      : `本地过滤：${list.length} / ${fltState.receipts.length} 条`;

    fltModal.innerHTML = `
      <div class="gg-header">
        <div>
          <div class="gg-eyebrow">WP-V35-3 · 64 分片只读故障血缘 (ScopedFaultLineage) · ${esc(m.servicePhase)} · ${m.heldCount} HELD</div>
          <div class="gg-title">FLT 故障回执检索 · AI 排障工单 · 双通道更新状态</div>
        </div>
        <button type="button" id="fltCloseBtn" class="sp-habit-close" aria-label="关闭FLT与更新面板">${iconSvg('close', 13)}</button>
      </div>

      <div class="xw-flt-update-card">
        <div class="xw-flt-u-head">
          <div>
            <div class="xw-flt-u-title">${iconSvg('shield', 14)} 双轨自动更新引擎（WP-V36-4 · ${XuanwuHostTransport.mode === 'TAURI_IPC' ? '桌面壳受控动作' : '只读预览挂钩 · 零自动写入'}）</div>
            <div class="xw-flt-u-sub" id="fltUpdaterVersionLine">当前基线：${esc(fltState.currentVersion)} · 目标标签：${esc(fltState.latestTag)}</div>
            <div class="xw-flt-u-sub" id="fltUpdaterRepoLine">组织仓：${esc(fltState.githubRepo)} · 来源：${esc(fltState.updaterSource)}</div>
          </div>
          <span class="mcp-tag is-safe" id="fltSigBadge">${esc(fltState.signatureStatus)}</span>
        </div>
        <div class="xw-flt-u-row">
          <div class="gg-tabs" role="group" aria-label="更新通道选择">
            <button type="button" class="gg-tab-btn ${fltState.channel === 'Stable' ? 'is-active' : ''}" data-upd-channel="Stable">Stable 稳定通道</button>
            <button type="button" class="gg-tab-btn ${fltState.channel === 'Canary' ? 'is-active' : ''}" data-upd-channel="Canary">Canary 内测通道</button>
          </div>
          <span class="mcp-tag" id="fltUpdaterFsmTag">FSM: ${esc(fltState.fsmState)}</span>
          <span class="mcp-tag">慢路径: ${esc(fltState.shellVersion)}</span>
        </div>
        <div class="xw-flt-u-row" style="margin-top:8px">
          ${XuanwuHostTransport.mode === 'TAURI_IPC'
            ? '<button type="button" class="sp-copy-pill" data-upd-action="check">检查更新</button><button type="button" class="sp-copy-pill" data-upd-action="applyFast">快路径热切</button><button type="button" class="sp-copy-pill" data-upd-action="rollback">一键回滚</button>'
            : '<button type="button" class="sp-copy-pill" disabled>检查更新</button><button type="button" class="sp-copy-pill" disabled>快路径热切</button><button type="button" class="sp-copy-pill" disabled>一键回滚</button><span id="fltReadonlyUpdateNote" style="font-size:12px;opacity:0.82">只读预览态 · 升级/回滚由桌面壳或 AGY 执行</span>'}
        </div>
      </div>

      <div class="ak-label" style="margin:10px 0 6px">
        <span>FLT* / om_* O(1) 血缘回执检索（${m.shardCount} 分片）</span>
        <span id="fltSourceBadge" class="mcp-tag ${srcLabel.cls}" data-live-fault-count="${fltState.liveFaultCount ?? ''}" data-showing-demo="${fltState.showingDemo ? '1' : '0'}">${esc(srcLabel.text)}</span>
      </div>
      <div class="xw-flt-search-row">
        <input id="fltSearchInput" type="text" class="ak-input" value="${esc(fltState.searchQuery)}" placeholder="输入 FLT-... 或 om_... 毫秒级检索" spellcheck="false" />
        <button type="button" id="fltSearchBtn" class="sp-copy-pill">${iconSvg('search', 12)} 检索</button>
      </div>
      <div class="xw-flt-search-meta" id="fltSearchMeta">${searchLine} · FLT p50 ${m.recallLatencyMs.fltP50}ms / om p50 ${m.recallLatencyMs.omP50}ms</div>
      <div class="mcp-list-wrap" style="max-height:236px">${rows}</div>

      <div class="bd-pager-footer">
        <span id="fltStatusText" style="font-size:12px">${esc(statusMsg || `数据源：${m.source}${m.lineageRootExists ? '' : '（本机尚无 ScopedFaultLineage 目录）'} · 严守只读与零 :8000/:1234 探测`)}</span>
        <button type="button" id="fltRefreshBtn" class="sp-copy-pill">${iconSvg('refresh', 12)} 刷新只读快照</button>
      </div>
    `;

    fltModal.querySelector('#fltCloseBtn')?.addEventListener('click', () => closeFltModal());
    fltModal.querySelectorAll('[data-upd-channel]').forEach((b) => {
      b.addEventListener('click', () => {
        audioFoley?.playPressDown(261.63);
        api.setUpdateChannel(b.getAttribute('data-upd-channel'));
      });
    });
    fltModal.querySelectorAll('[data-upd-action]').forEach((b) => {
      b.addEventListener('click', async () => {
        audioFoley?.playPressDown(293.66);
        const res = await XuanwuHostTransport.invokeUpdaterAction(b.getAttribute('data-upd-action'), { channel: fltState.channel.toLowerCase() });
        const st = fltModal.querySelector('#fltStatusText');
        if (st) st.textContent = res.ok ? `已触发 ${res.action} 受控指令` : (res.message || res.reason || '操作未执行');
        if (res.ok) void refreshUpdaterStatus();
      });
    });
    const runSearch = () => {
      const inp = fltModal.querySelector('#fltSearchInput');
      fltState.searchQuery = inp ? inp.value.trim() : '';
      fltState.searchResult = null;
      renderFltModal();
      if (fltState.searchQuery) void refreshFltLive(fltState.searchQuery);
    };
    fltModal.querySelector('#fltSearchBtn')?.addEventListener('click', () => {
      audioFoley?.playPressDown(246.94);
      runSearch();
    });
    fltModal.querySelector('#fltSearchInput')?.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter') runSearch();
    });
    fltModal.querySelectorAll('[data-flt-ticket]').forEach((b) => {
      b.addEventListener('click', async () => {
        audioFoley?.playPressDown(329.63);
        const rec = await copyReceiptTicket(b.getAttribute('data-flt-ticket'));
        const st = fltModal.querySelector('#fltStatusText');
        if (st && rec) st.textContent = `已复制 ${rec.receiptId} AI 排障工单（${rec.bytes.toLocaleString()} 字符 · ${rec.channel}）`;
      });
    });
    fltModal.querySelector('#fltRefreshBtn')?.addEventListener('click', () => {
      audioFoley?.playPressDown(220);
      void refreshFltLive(fltState.searchQuery);
      void refreshUpdaterStatus();
    });
  }

  function openFltModal(triggerEl = null) {
    if (!fltModal) return;
    if (window.__XW_V28_DEBUG?.closeV32Modals) window.__XW_V28_DEBUG.closeV32Modals(true);
    if (window.XuanwuWeeklyReportCabin?.close) window.XuanwuWeeklyReportCabin.close(true);
    fltOpen = true;
    renderFltModal();
    if (backdrop) backdrop.classList.remove('is-hidden');
    fltModal.setAttribute('aria-hidden', 'false');
    XuanwuDockFlight.openFromOrigin(fltModal, triggerEl || ladderFltBtn || toggleBtn);
    void refreshFltLive();
    void refreshUpdaterStatus();
  }

  function closeFltModal(immediate = false) {
    if (!fltOpen && !immediate) return false;
    const wasOpen = fltOpen;
    fltOpen = false;
    if (backdrop && !(window.__XW_V28_DEBUG?.getV32State?.().activeModal) && !window.XuanwuWeeklyReportCabin?.isOpen?.()) {
      backdrop.classList.add('is-hidden');
    }
    XuanwuDockFlight.closeToOrigin(fltModal, null, immediate);
    return wasOpen;
  }

  if (backdrop) {
    backdrop.addEventListener('click', () => {
      if (fltOpen) closeFltModal();
    });
  }
  if (fltModal) {
    fltModal.addEventListener('click', (ev) => ev.stopPropagation());
  }

  window.addEventListener('xuanwu:ledger-updated', () => {
    if (fltOpen) {
      void refreshFltLive(fltState.searchQuery).then(() => { if (fltOpen) renderFltModal(); });
      void refreshUpdaterStatus();
      return;
    }
    if (isOpen) void refreshUpdaterStatus();
  });

  const api = {
    open: openLadder,
    close: closeLadder,
    toggle: toggleLadder,
    isOpen: () => isOpen,
    openFltModal,
    closeFltModal,
    isFltOpen: () => fltOpen,
    getUpdateState: () => ({ ...fltState, receiptsCount: fltState.receipts.length, sourceLabel: FLT_SOURCE_LABEL_TABLE[fltSourceKey()](fltState.liveFaultCount || 0).text }),
    refreshFltLive,
    copyReceiptTicket,
    searchFlt: async (q) => {
      fltState.searchQuery = String(q || '');
      const data = await refreshFltLive(fltState.searchQuery);
      if (fltOpen) renderFltModal();
      return { query: fltState.searchQuery, filtered: filteredReceipts().map((r) => r.receiptId), server: data ? data.search || null : null };
    },
    setUpdateChannel: (ch) => {
      fltState.channel = ch === 'Canary' ? 'Canary' : 'Stable';
      fltState.latestTag = fltState.channel === 'Canary' ? 'v1.0.44.4-canary.20261219' : 'v1.0.44.4-turtle';
      try { localStorage.setItem(UPDATE_CHANNEL_KEY, fltState.channel); } catch {}
      syncUpdatePill();
      if (fltOpen) renderFltModal();
      return fltState.channel;
    },
    syncPresetChips,
    getDebugState: () => ({
      isOpen,
      rungCount: rungs.length,
      hasRails: Boolean(railLeft && railRight),
      dockRect: dockEl.getBoundingClientRect ? {
        top: dockEl.getBoundingClientRect().top,
        right: window.innerWidth - dockEl.getBoundingClientRect().right
      } : null,
      lastUnfoldMeta,
      lastFoldMeta,
      fltOpen,
      updateChannel: fltState.channel
    })
  };
  window.XuanwuLadderDock = api;
  return api;
}
