/**
 * Xuanwu AI Portal v3.4 — Three-Tier Connected-Branch Portal + Tactile Dock, Boarding Ladder,
 * Slow Color-Temperature Drift, 6x30.000s Seamless Ambience & Weekly Live HTML Cabin.
 */
import * as THREE from 'three';
import { extractArtworkAssets } from './artwork_extractor.js';
import { createTier1ReliefBaseScene } from './tier1_relief_base.js';
import { createConnectedBranchRibbonScenes } from './connected_branch_ribbons.js';
import { XuanwuCompanionAudioSampler } from './companion_audio.js';
import { createSubpageController } from './subpage_controller.js';
import { SUBPAGE_REGISTRY } from './subpage_registry.js';
import { initGlobalGuide } from './global_guide.js';
import { initV32Extensions } from './v32_extensions.js';
import { iconSvg } from './v34_icons.js';
import { MAGNETIC_TACTILE, XuanwuDockFlight, initTopLadderDock } from './v34_tactile_dock.js';
import { initWeeklyHtmlCabin } from './weekly_html_cabin.js';
import { XuanwuHostTransport } from './host_transport.js';
import { initPersonalOnboardingWizard } from './personal_onboarding_wizard.js';

// eslint-disable-next-line no-undef
const BUILD_EDITION = typeof __XUANWU_EDITION__ !== 'undefined' ? __XUANWU_EDITION__ : 'enterprise';

// WP-V35-1: 3-tier breathing amplitude micro-control (zero else-if lookup table)
const BREATH_MODE_TABLE = Object.freeze({
  calm: { scale: 1.0, label: '静谧呼吸', note: '1.0x 默认' },
  breeze: { scale: 0.45, label: '微风轻拂', note: '0.45x' },
  still: { scale: 0.0, label: '完全静置', note: '0x · GPU 休眠' }
});
const BREATH_MODE_STORAGE_KEY = 'xuanwu_v35_breath_mode';

(() => {
  // =========================================================================
  // 1. ORIGINAL V2 WEB AUDIO PHYSICAL FOLEY & BACH BWV 846 HARMONIC ENGINE
  // =========================================================================
  class XuanwuTactileAudio {
    constructor() {
      this.enabled = true;
      this.ctx = null;
      this.noiseBuf = null;
      this.lastRustleAt = 0;
      this.lastHoverId = null;
      this._step = 0;
      this._recentPressSamples = [];
      this.defaultBaseHz = 220.0;
    }

    ensureContext() {
      if (!this.enabled) return null;
      if (!this.ctx) {
        const AC = window.AudioContext || window.webkitAudioContext;
        if (!AC) return null;
        this.ctx = new AC();
        this._buildPaperNoiseBuffer();
      }
      if (this.ctx.state === 'suspended') {
        this.ctx.resume().catch(() => {});
      }
      return this.ctx;
    }

    _buildPaperNoiseBuffer() {
      const sr = this.ctx.sampleRate;
      const len = Math.floor(sr * 0.45);
      const buf = this.ctx.createBuffer(1, len, sr);
      const data = buf.getChannelData(0);
      let b0 = 0, b1 = 0, b2 = 0;
      for (let i = 0; i < len; i++) {
        const white = Math.random() * 2 - 1;
        b0 = 0.997 * b0 + white * 0.029;
        b1 = 0.985 * b1 + white * 0.032;
        b2 = 0.950 * b2 + white * 0.048;
        const grain = (i % 97 < 6) ? (Math.random() * 0.38) : 0;
        data[i] = (b0 + b1 + b2 + white * 0.16 + grain) * 0.65;
      }
      this.noiseBuf = buf;
    }

    playPaperRustle(intensity = 0.5) {
      const ctx = this.ensureContext();
      if (!ctx || !this.noiseBuf) return;
      const now = ctx.currentTime;
      if (now - this.lastRustleAt < 0.075) return;
      this.lastRustleAt = now;

      const src = ctx.createBufferSource();
      src.buffer = this.noiseBuf;
      src.playbackRate.value = 0.88 + Math.random() * 0.30;

      const bp = ctx.createBiquadFilter();
      bp.type = 'bandpass';
      bp.frequency.setValueAtTime(1480 + intensity * 980, now);
      bp.Q.value = 1.35;

      const hp = ctx.createBiquadFilter();
      hp.type = 'highpass';
      hp.frequency.value = 600;

      const gain = ctx.createGain();
      const peak = Math.min(0.10, 0.02 + intensity * 0.075);
      gain.gain.setValueAtTime(0.0001, now);
      gain.gain.exponentialRampToValueAtTime(peak, now + 0.02);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.12);

      src.connect(bp);
      bp.connect(hp);
      hp.connect(gain);
      gain.connect(ctx.destination);
      src.start(now, Math.random() * 0.15, 0.13);
    }

    playPortalHover(portalId, freqHz) {
      if (this.lastHoverId === portalId) return;
      this.lastHoverId = portalId;
      const ctx = this.ensureContext();
      if (!ctx) return;
      const now = ctx.currentTime;

      const osc = ctx.createOscillator();
      const sub = ctx.createOscillator();
      const gain = ctx.createGain();

      osc.type = 'sine';
      osc.frequency.setValueAtTime(freqHz, now);
      sub.type = 'triangle';
      sub.frequency.setValueAtTime(freqHz * 1.5, now);

      gain.gain.setValueAtTime(0.0001, now);
      gain.gain.exponentialRampToValueAtTime(0.036, now + 0.014);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.21);

      const subGain = ctx.createGain();
      subGain.gain.value = 0.22;

      osc.connect(gain);
      sub.connect(subGain);
      subGain.connect(gain);
      gain.connect(ctx.destination);

      osc.start(now);
      sub.start(now);
      osc.stop(now + 0.22);
      sub.stop(now + 0.22);
    }

    _nextOrganicPitch(baseHz = this.defaultBaseHz) {
      const b = (typeof baseHz === 'number' && Number.isFinite(baseHz) && baseHz > 40) ? baseHz : this.defaultBaseHz;
      const step = this._step++;
      const rawDelta = 1 + Math.floor(((step * 0.61803398875) % 1) * 29);
      const deltaHz = Math.max(1, Math.min(29, rawDelta));
      const freqHz = Number((b + deltaHz).toFixed(2));
      const sample = { baseHz: b, deltaHz, freqHz, partialHz: Number((freqHz + 1.8).toFixed(2)), step, ts: Date.now() };
      this._recentPressSamples.push(sample);
      if (this._recentPressSamples.length > 64) this._recentPressSamples.shift();
      return sample;
    }

    getRecentPressSamples() {
      return this._recentPressSamples.slice();
    }

    clearPressSamples() {
      this._recentPressSamples = [];
    }

    playPressDown(baseHz = this.defaultBaseHz) {
      const sample = this._nextOrganicPitch(baseHz);
      const ctx = this.ensureContext();
      if (!ctx) return sample;
      const now = ctx.currentTime;

      // Semantic fundamental with golden-ratio 1..29 Hz organic micro-variation + 42ms exponential decay
      const bodyOsc = ctx.createOscillator();
      const bodyGain = ctx.createGain();
      bodyOsc.type = 'sine';
      bodyOsc.frequency.setValueAtTime(sample.freqHz, now);
      bodyOsc.frequency.exponentialRampToValueAtTime(Math.max(48, sample.freqHz * 0.86), now + 0.042);

      const peak = 0.14;
      bodyGain.gain.setValueAtTime(0.0008, now);
      bodyGain.gain.linearRampToValueAtTime(peak, now + 0.004);
      bodyGain.gain.exponentialRampToValueAtTime(0.0001, now + 0.046);

      bodyOsc.connect(bodyGain);
      bodyGain.connect(ctx.destination);
      bodyOsc.start(now);
      bodyOsc.stop(now + 0.052);

      // Warm detuned partial (-14 dB ~ 0.1995x, +1.8 Hz triangle/sine warmth)
      const partialOsc = ctx.createOscillator();
      const partialGain = ctx.createGain();
      partialOsc.type = 'triangle';
      partialOsc.frequency.setValueAtTime(sample.partialHz, now);
      const partialPeak = peak * Math.pow(10, -14 / 20);
      partialGain.gain.setValueAtTime(0.0001, now);
      partialGain.gain.linearRampToValueAtTime(partialPeak, now + 0.005);
      partialGain.gain.exponentialRampToValueAtTime(0.0001, now + 0.047);

      partialOsc.connect(partialGain);
      partialGain.connect(ctx.destination);
      partialOsc.start(now);
      partialOsc.stop(now + 0.052);

      // Subtle mechanical switch click transient
      const click = ctx.createOscillator();
      const clickGain = ctx.createGain();
      click.type = 'triangle';
      click.frequency.setValueAtTime(2150 + sample.deltaHz * 14, now);
      click.frequency.exponentialRampToValueAtTime(920, now + 0.015);
      clickGain.gain.setValueAtTime(0.048, now);
      clickGain.gain.exponentialRampToValueAtTime(0.0001, now + 0.018);

      click.connect(clickGain);
      clickGain.connect(ctx.destination);
      click.start(now);
      click.stop(now + 0.02);
      return sample;
    }

    playLadderTick(baseHz = 220.0) {
      const sample = this._nextOrganicPitch(baseHz);
      const ctx = this.ensureContext();
      if (!ctx) return sample;
      const now = ctx.currentTime;
      const osc = ctx.createOscillator();
      const g = ctx.createGain();
      osc.type = 'triangle';
      osc.frequency.setValueAtTime(sample.freqHz, now);
      g.gain.setValueAtTime(0.0001, now);
      g.gain.linearRampToValueAtTime(0.042, now + 0.004);
      g.gain.exponentialRampToValueAtTime(0.0001, now + 0.042);
      osc.connect(g);
      g.connect(ctx.destination);
      osc.start(now);
      osc.stop(now + 0.048);
      return sample;
    }

    playLatchConfirm(freqHz, isOpening = true) {
      const ctx = this.ensureContext();
      if (!ctx) return;
      const now = ctx.currentTime;

      const notes = isOpening ? [freqHz, freqHz * 1.25] : [freqHz * 1.12, freqHz * 0.75];
      notes.forEach((f, idx) => {
        const osc = ctx.createOscillator();
        const g = ctx.createGain();
        osc.type = idx === 0 ? 'triangle' : 'sine';
        const t0 = now + idx * 0.032;
        osc.frequency.setValueAtTime(f, t0);

        g.gain.setValueAtTime(0.0001, t0);
        g.gain.exponentialRampToValueAtTime(0.068, t0 + 0.012);
        g.gain.exponentialRampToValueAtTime(0.0001, t0 + 0.30);

        osc.connect(g);
        g.connect(ctx.destination);
        osc.start(t0);
        osc.stop(t0 + 0.32);
      });
      this.playPaperRustle(0.75);
    }

    playWrappedReject() {
      const ctx = this.ensureContext();
      if (!ctx) return;
      const now = ctx.currentTime;

      if (this.noiseBuf) {
        const src = ctx.createBufferSource();
        src.buffer = this.noiseBuf;
        const lp = ctx.createBiquadFilter();
        lp.type = 'bandpass';
        lp.frequency.value = 920;
        lp.Q.value = 2.1;
        const ng = ctx.createGain();
        ng.gain.setValueAtTime(0.13, now);
        ng.gain.exponentialRampToValueAtTime(0.0001, now + 0.095);
        src.connect(lp);
        lp.connect(ng);
        ng.connect(ctx.destination);
        src.start(now, 0, 0.10);
      }

      [0, 0.055].forEach((offset, idx) => {
        const osc = ctx.createOscillator();
        const g = ctx.createGain();
        osc.type = 'sine';
        const t0 = now + offset;
        osc.frequency.setValueAtTime(idx === 0 ? 104 : 84, t0);
        osc.frequency.exponentialRampToValueAtTime(46, t0 + 0.06);
        g.gain.setValueAtTime(0.14, t0);
        g.gain.exponentialRampToValueAtTime(0.0001, t0 + 0.07);
        osc.connect(g);
        g.connect(ctx.destination);
        osc.start(t0);
        osc.stop(t0 + 0.075);
      });
    }
  }

  const AUDIO = new XuanwuTactileAudio();
  window.__XW_TACTILE_AUDIO = AUDIO;
  const COMPANION_AUDIO = new XuanwuCompanionAudioSampler('./audio/tracks');

  // =========================================================================
  // 2. SIX EXACT ORIGINAL V2 HEXAGRAM-ANCHORED PORTALS (1344 x 756)
  // =========================================================================
  const PORTALS = [
    {
      id: 'chat', label: '对话', desc: 'L1 多声部对话流', noteHz: 523.25, baseHz: 196.0,
      hexStart: [615, 254], knot: [501, 209], btn: [360, 157],
      sideX: -1, wrapTopY: 1, pleatSign: 1,
      sheenDelay: '0s',
      icon: '<path d="M3 4h14v10H8l-5 4V4zm3 4h2v2H6V8zm3 0h2v2H9V8zm3 0h2v2h-2V8z" fill="currentColor"/>'
    },
    {
      id: 'memory', label: '记忆', desc: 'L5 PersonVault 五切面记忆金库', noteHz: 659.25, baseHz: 220.0,
      hexStart: [724, 252], knot: [841, 204], btn: [984, 157],
      sideX: 1, wrapTopY: 1, pleatSign: -1,
      sheenDelay: '0.9s',
      icon: '<path d="M2 4h7v12H2V4zm9 0h7v12h-7V4zm-7 2v8h3V6H4zm9 0v8h3V6h-3z" fill="currentColor"/>'
    },
    {
      id: 'task', label: '任务', desc: 'L3 WorkRecord 任务血缘树', noteHz: 783.99, baseHz: 261.6,
      hexStart: [518, 314], knot: [414, 379], btn: [258, 378],
      sideX: -1, wrapTopY: 1, pleatSign: -1,
      sheenDelay: '1.8s',
      icon: '<path d="M3 5h3v3H3V5zm5 0h9v3H8V5zM3 10h3v3H3v-3zm5 0h9v3H8v-3zM3 15h3v2H3v-2zm5 0h9v2H8v-2z" fill="currentColor"/>'
    },
    {
      id: 'skill', label: '技能', desc: 'L4 PersonVault 渐进技能库', noteHz: 987.77, baseHz: 293.7,
      hexStart: [824, 312], knot: [930, 376], btn: [1086, 378],
      sideX: 1, wrapTopY: 1, pleatSign: 1,
      sheenDelay: '2.7s',
      icon: '<path d="M10 2l2 5 5 2-5 2-2 5-2-5-5-2 5-2 2-5zm6 11l1 2 2 1-2 1-1 2-1-2-2-1 2-1 1-2z" fill="currentColor"/>'
    },
    {
      id: 'observe', label: '观测', desc: 'Overwatch & 14天动态观察轨迹', noteHz: 1046.50, baseHz: 329.6,
      hexStart: [500, 434], knot: [497, 550], btn: [360, 599],
      sideX: -1, wrapTopY: -1, pleatSign: -1,
      sheenDelay: '3.6s',
      icon: '<path d="M10 4C5 4 2 10 2 10s3 6 8 6 8-6 8-6-3-6-8-6zm0 9a3 3 0 110-6 3 3 0 010 6z" fill="currentColor"/>'
    },
    {
      id: 'connect', label: '连接', desc: '飞书 Schema 2.0 & 主理人授权', noteHz: 1174.66, baseHz: 246.9,
      hexStart: [845, 434], knot: [851, 550], btn: [984, 599],
      sideX: 1, wrapTopY: -1, pleatSign: 1,
      sheenDelay: '4.5s',
      icon: '<path d="M8 13l-2 2a3 3 0 01-4-4l3-3a3 3 0 014 0l1 1-2 1-1-1a1 1 0 00-1 0l-3 3a1 1 0 001 1l2-2 2 2zm4-6l2-2a3 3 0 014 4l-3 3a3 3 0 01-4 0l-1-1 2-1 1 1a1 1 0 001 0l3-3a1 1 0 00-1-1l-2 2-2-2z" fill="currentColor"/>'
    }
  ];

  const STATE = {
    breathMode: (() => { try { const m = localStorage.getItem(BREATH_MODE_STORAGE_KEY); return BREATH_MODE_TABLE[m] ? m : 'calm'; } catch { return 'calm'; } })(),
    forcedIdle: false,
    themeMode: 'day',
    isNight: false,
    clipPreviewMode: 'live',
    scrubValue: 0,
    useScorePaper: true,
    shadowDepth: 1.0,
    radianceGain: 1.0,
    creepSpeedScale: 1.0,
    activeId: null,
    nearestId: null,
    focusStrength: 0,
    inCooldown: false,
    cooldownTimer: null,
    lightX: 0.22,
    lightY: 0.18,
    targetLightX: 0.22,
    targetLightY: 0.18,
    wrap: {},
    targetWrap: {},
    bloom: {},
    targetBloom: {},
    cinch: {},
    delayOffset: {},
    els: new Map(),
    rafId: null,
    lastFrameTime: 0,
    simTimeSec: 0,
    lastActivityMs: performance.now(),
    renderCount: 0,
    webglReady: false,
    contextLost: false,
    openingSubpageId: null
  };

  PORTALS.forEach(p => {
    STATE.wrap[p.id] = 0;
    STATE.targetWrap[p.id] = 0;
    STATE.bloom[p.id] = 0;
    STATE.targetBloom[p.id] = 0;
    STATE.cinch[p.id] = 0;
    STATE.delayOffset[p.id] = 0;
  });

  const stage = document.getElementById('opticalStage');
  const buttonsLayer = document.getElementById('buttonsLayer');
  const baseCanvas = document.getElementById('sculpture3dCanvas');
  const underCanvas = document.getElementById('ribbonUnderCanvas');
  const overCanvas = document.getElementById('ribbonOverCanvas');
  const telemetryPill = document.getElementById('telemetryPill');
  const slotStatusBadge = document.getElementById('slotStatusBadge');
  const dayImgEl = document.querySelector('.sculpture-day');
  const nightImgEl = document.querySelector('.sculpture-night');

  const subpageOverlayEl = document.getElementById('subpageOverlay');
  const subpageSculptureCanvasEl = document.getElementById('subpageSculptureCanvas');
  const rightPencilImgEl = document.getElementById('rightSculpturePencilAsset');
  const rightBodyImgEl = document.getElementById('rightSculptureBodyAsset');

  const baseCtx2d = baseCanvas.getContext('2d');
  const underCtx2d = underCanvas.getContext('2d');
  const overCtx2d = overCanvas.getContext('2d');

  const R_DETECT = 24.5;
  const R_FULL = 7.2;
  const COOLDOWN_MS = 380;

  function clamp(x, lo, hi) { return Math.max(lo, Math.min(hi, x)); }
  function smoothstep(e0, e1, x) {
    const t = clamp((x - e0) / (e1 - e0), 0, 1);
    return t * t * (3 - 2 * t);
  }

  // Initialize declarative subpage controller (currently powers Module #1 'chat' · 玄武AI · 对话!)
  const SUBPAGE = createSubpageController({
    overlayEl: subpageOverlayEl,
    sculptureCanvasEl: subpageSculptureCanvasEl,
    pencilImgEl: rightPencilImgEl,
    bodyImgEl: rightBodyImgEl,
    audioFoley: AUDIO,
    companionAudio: COMPANION_AUDIO,
    onReturnToPortal: () => {
      // Single-slot return rule: auto-release active lock & prevent stale high-wrap from blocking next click!
      const prev = STATE.activeId ? PORTALS.find(p => p.id === STATE.activeId) : null;
      STATE.activeId = null;
      STATE.openingSubpageId = null;
      STATE.nearestId = null;
      STATE.focusStrength = 0;
      STATE.inCooldown = false;
      clearTimeout(STATE.cooldownTimer);
      // Cap residual frozen wrap to <=0.38 so ribbons still visibly unwind smoothly to 0
      // WITHOUT ever tripping the wrapped-lock threshold or blocking an immediate click on「记忆」/「对话」!
      PORTALS.forEach(p => {
        STATE.wrap[p.id] = Math.min(STATE.wrap[p.id], 0.38);
        STATE.targetWrap[p.id] = 0;
        STATE.targetBloom[p.id] = 0;
      });
      AUDIO.playLatchConfirm(prev ? prev.noteHz : 523.25, false);
      recomputeTargets();
      syncButtonVisuals();
      resumeMainPortalWebGL();
      setTelemetry('已收卷返回门户 · 6 支浅折纸带正平滑回卷至原画六芒星底座', 'normal');
    },
    onToggleTheme: () => {
      AUDIO.ensureContext();
      AUDIO.playPressDown();
      const next = STATE.isNight ? 'day' : 'night';
      applyTheme(next);
    },
    onWakeLoop: () => markActivity(),
    onEnterSubpageSleep: () => pauseMainPortalWebGL()
  });

  // =========================================================================
  // 3. SINGLE SHARED RAW-SRGB THREE.JS RENDERER -> 3 Z-ORDERED OPTICAL TIERS
  // =========================================================================
  const STAGE_W = 1344;
  const STAGE_H = 756;
  const RENDER_DPR = Math.min(window.devicePixelRatio || 1, 2);

  [baseCanvas, underCanvas, overCanvas].forEach(c => {
    c.width = Math.round(STAGE_W * RENDER_DPR);
    c.height = Math.round(STAGE_H * RENDER_DPR);
  });

  const FOV_DEG = 34;
  const CAM_Z = (STAGE_H * 0.5) / Math.tan((FOV_DEG * 0.5 * Math.PI) / 180);
  const camera = new THREE.PerspectiveCamera(FOV_DEG, STAGE_W / STAGE_H, 50, 3200);
  camera.position.set(0, 0, CAM_Z);
  camera.lookAt(0, 0, 0);

  let renderer = null;
  let reliefBase = null;
  let branchRibbons = null;

  async function initThreePipeline() {
    try {
      renderer = new THREE.WebGLRenderer({
        alpha: true,
        antialias: true,
        powerPreference: 'default',
        preserveDrawingBuffer: true
      });
      renderer.setPixelRatio(RENDER_DPR);
      renderer.setSize(STAGE_W, STAGE_H, false);
      renderer.toneMapping = THREE.NoToneMapping;
      renderer.setClearColor(0x000000, 0);

      renderer.domElement.addEventListener('webglcontextlost', (ev) => {
        ev.preventDefault();
        STATE.webglReady = false;
        STATE.contextLost = true;
        document.body.classList.remove('webgl-relief-ready');
        document.body.classList.add('webgl-fallback');
      });
      renderer.domElement.addEventListener('webglcontextrestored', () => {
        STATE.webglReady = true;
        STATE.contextLost = false;
        document.body.classList.remove('webgl-fallback');
        document.body.classList.add('webgl-relief-ready');
        markActivity();
      });

      const maxAniso = renderer.capabilities.getMaxAnisotropy();
      const assets = await extractArtworkAssets(dayImgEl, nightImgEl, PORTALS, maxAniso);
      reliefBase = createTier1ReliefBaseScene(assets, PORTALS, CAM_Z);
      branchRibbons = createConnectedBranchRibbonScenes(assets, PORTALS);

      reliefBase.setNightImmediate(STATE.isNight);
      branchRibbons.setNightImmediate(STATE.isNight);
      branchRibbons.setPaperTextureMode(STATE.useScorePaper);

      STATE.webglReady = true;
      renderThreeTiers(0.016, 0);
      document.body.classList.add('webgl-relief-ready');
      markActivity();
    } catch (err) {
      console.warn('Three.js v2.8 WebGL fallback:', err);
      document.body.classList.remove('webgl-relief-ready');
      document.body.classList.add('webgl-fallback');
    }
  }

  function renderThreeTiers(dt, audioEnergy = 0) {
    if (!STATE.webglReady || !renderer || !reliefBase || !branchRibbons) return;

    const rw = renderer.domElement.width;
    const rh = renderer.domElement.height;
    const reducedMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    // 1. Tier 1: 2.5D Artwork Relief Base (remains softly alive as 17% misty center relief in subpage!)
    reliefBase.update(dt, STATE.simTimeSec, STATE.lightX, STATE.lightY, STATE.radianceGain, audioEnergy, PORTALS, STATE.wrap, reducedMotion, BREATH_MODE_TABLE[STATE.breathMode].scale);
    renderer.clear();
    renderer.render(reliefBase.scene, camera);
    baseCtx2d.clearRect(0, 0, baseCanvas.width, baseCanvas.height);
    baseCtx2d.drawImage(renderer.domElement, 0, 0, rw, rh, 0, 0, baseCanvas.width, baseCanvas.height);

    // Skip ribbon passes when fully hidden inside subpage to save GPU cycles
    if (!SUBPAGE.isOpen()) {
      branchRibbons.update(dt, PORTALS, STATE.wrap, STATE.bloom, STATE.cinch, STATE.lightX, STATE.lightY, STATE.shadowDepth, reliefBase.uniforms.uTilt.value);
      renderer.clear();
      renderer.render(branchRibbons.underScene, camera);
      underCtx2d.clearRect(0, 0, underCanvas.width, underCanvas.height);
      underCtx2d.drawImage(renderer.domElement, 0, 0, rw, rh, 0, 0, underCanvas.width, underCanvas.height);

      renderer.clear();
      renderer.render(branchRibbons.overScene, camera);
      overCtx2d.clearRect(0, 0, overCanvas.width, overCanvas.height);
      overCtx2d.drawImage(renderer.domElement, 0, 0, rw, rh, 0, 0, overCanvas.width, overCanvas.height);
    }

    STATE.renderCount++;
  }

  // =========================================================================
  // 4. MOUNT 6 EXACT ORIGINAL V2 PIXEL-NOTCHED LIQUID GLASS BUTTONS
  // =========================================================================
  PORTALS.forEach((portal) => {
    const slot = document.createElement('div');
    slot.className = 'portal-slot';
    slot.dataset.portalId = portal.id;
    slot.style.left = ((portal.btn[0] / STAGE_W) * 100).toFixed(3) + '%';
    slot.style.top = ((portal.btn[1] / STAGE_H) * 100).toFixed(3) + '%';

    const castShadow = document.createElement('div');
    castShadow.className = 'btn-cast-shadow';

    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'xw-liquid-btn';
    btn.dataset.portalId = portal.id;
    btn.style.setProperty('--sheen-delay', portal.sheenDelay);
    btn.innerHTML = `
      <svg width="17" height="17" viewBox="0 0 20 20" aria-hidden="true">${portal.icon}</svg>
      <span>${portal.label}</span>
    `;

    let pressMeta = null;
    let handledOnPointerAt = 0;

    btn.addEventListener('pointerdown', (ev) => {
      ev.stopPropagation();
      if (ev.pointerType === 'mouse' && ev.button !== 0) return;
      if (SUBPAGE.isOpen() || STATE.openingSubpageId) return;
      AUDIO.ensureContext();
      COMPANION_AUDIO.unlockOnFirstGesture();
      markActivity();
      // Only treat as wrapped-locked when ANOTHER portal is actively latched!
      // When no portal is latched (STATE.activeId === null), clicking directly on a button ALWAYS targets it
      // even if the pointer swept quickly from another button while residual ribbons were still unwinding!
      const isOtherLatched = Boolean(STATE.activeId && STATE.activeId !== portal.id);
      if (isOtherLatched) {
        handledOnPointerAt = performance.now();
        triggerWrappedRejection(portal);
        return;
      }
      // Snapshot pre-press button bounds BEFORE .is-pressing shifts the button down +4px & scales 0.948,
      // and capture the pointer so clicking the upper ~8px rim never loses pointerup / click!
      const r = btn.getBoundingClientRect();
      pressMeta = {
        pointerId: ev.pointerId,
        left: r.left - 8,
        right: r.right + 8,
        top: r.top - 8,
        bottom: r.bottom + 8
      };
      try { btn.setPointerCapture(ev.pointerId); } catch {}
      STATE.nearestId = portal.id;
      STATE.focusStrength = 1;
      slot.classList.add('is-pressing');
      AUDIO.playPressDown(portal.baseHz || 220.0);
    });

    btn.addEventListener('pointerup', (ev) => {
      ev.stopPropagation();
      const meta = pressMeta;
      pressMeta = null;
      try {
        if (btn.hasPointerCapture && btn.hasPointerCapture(ev.pointerId)) {
          btn.releasePointerCapture(ev.pointerId);
        }
      } catch {}
      slot.classList.remove('is-pressing');
      if (!meta || meta.pointerId !== ev.pointerId) return;
      if (SUBPAGE.isOpen() || STATE.openingSubpageId) return;
      const inBounds = ev.clientX >= meta.left && ev.clientX <= meta.right
        && ev.clientY >= meta.top && ev.clientY <= meta.bottom;
      if (!inBounds) return;
      handledOnPointerAt = performance.now();
      handlePortalActivate(portal);
    });

    const clearPress = () => {
      if (!pressMeta) slot.classList.remove('is-pressing');
    };
    btn.addEventListener('pointerleave', clearPress);
    btn.addEventListener('pointercancel', (ev) => {
      pressMeta = null;
      try {
        if (btn.hasPointerCapture && btn.hasPointerCapture(ev.pointerId)) {
          btn.releasePointerCapture(ev.pointerId);
        }
      } catch {}
      slot.classList.remove('is-pressing');
    });

    btn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      pressMeta = null;
      slot.classList.remove('is-pressing');
      if (ev.detail > 0 && performance.now() - handledOnPointerAt < 400) return;
      if (SUBPAGE.isOpen() || STATE.openingSubpageId) return;
      handlePortalActivate(portal);
    });

    slot.appendChild(castShadow);
    slot.appendChild(btn);
    buttonsLayer.appendChild(slot);

    const reticle = document.getElementById(`reticle-${portal.id}`);
    STATE.els.set(portal.id, { slot, btn, reticle });
  });

  function spawnOpticalRipple(slotEl) {
    const rip = document.createElement('div');
    rip.className = 'optical-ripple';
    slotEl.appendChild(rip);
    setTimeout(() => rip.remove(), 480);
  }

  function triggerWrappedRejection(portal) {
    STATE.cinch[portal.id] = 1.0;
    AUDIO.playWrappedReject();
    const ref = STATE.els.get(portal.id);
    ref.slot.classList.remove('is-rejected');
    void ref.slot.offsetWidth;
    ref.slot.classList.add('is-rejected');
    ref.reticle.classList.add('is-reject-ring');
    setTimeout(() => {
      ref.slot.classList.remove('is-rejected');
      ref.reticle.classList.remove('is-reject-ring');
    }, 260);

    const holder = STATE.activeId ? PORTALS.find(p => p.id === STATE.activeId) : null;
    const reason = holder ? `[${holder.label}] 独占运行中` : '浅折纸带正在轻柔缠绕保护中';
    setTelemetry(`已拦截 [${portal.label}] · ${reason}，纸带微收紧防并发过载`, 'warn');
    markActivity();
  }

  function handlePortalActivate(portal) {
    COMPANION_AUDIO.unlockOnFirstGesture();
    if (STATE.openingSubpageId) return;
    if (STATE.clipPreviewMode !== 'live') {
      setClipMode('live');
    }
    // Single-slot concurrency guard: reject ONLY when ANOTHER portal is actively latched!
    // Never falsely reject an explicit click when STATE.activeId === null due to stale hover wrap or cooldown!
    const isOtherLatched = Boolean(STATE.activeId && STATE.activeId !== portal.id);
    if (isOtherLatched) {
      triggerWrappedRejection(portal);
      return;
    }

    const ref = STATE.els.get(portal.id);

    // Declarative table-driven subpage entry (all 6 modules):
    // tactile latch confirm + portal harmonic chord + paper rustle -> smooth 680ms in-place subpage entry
    if (SUBPAGE_REGISTRY[portal.id]) {
      const openToken = `${portal.id}:${performance.now()}`;
      STATE.activeId = portal.id;
      STATE.openingSubpageId = openToken;
      STATE.nearestId = portal.id;
      STATE.inCooldown = false;
      clearTimeout(STATE.cooldownTimer);
      spawnOpticalRipple(ref.slot);
      AUDIO.playLatchConfirm(portal.noteHz, true); // 523.25Hz for chat, 659.25Hz for memory!
      XuanwuDockFlight.closeToOrigin(studioDrawer, null, true);
      recomputeTargets();
      // Brief 110ms tactile latch beat before macOS Dock spatial origin flight into subpage
      window.setTimeout(() => {
        if (STATE.openingSubpageId === openToken) {
          STATE.openingSubpageId = null;
          void SUBPAGE.openSubpage(portal.id, ref ? ref.btn : null);
        }
      }, 110);
      return;
    }

    // Remaining 5 buttons preserve 100% of v2.7 portal toggle behavior
    if (STATE.activeId === portal.id) {
      STATE.activeId = null;
      startCooldown();
      AUDIO.playLatchConfirm(portal.noteHz, false);
      recomputeTargets();
      setTelemetry(`已释放 [${portal.label}] · 其余 5 支浅折纸带正平缓回卷至原画六芒星底座`, 'normal');
      return;
    }

    STATE.activeId = portal.id;
    startCooldown();
    spawnOpticalRipple(ref.slot);
    AUDIO.playLatchConfirm(portal.noteHz, true);
    recomputeTargets();
    setTelemetry(`已按下激活 [${portal.label}]（${portal.desc}）· 其余 5 支同源谱纸正由底座铁丝下缓慢长出轻裹`, 'focus');
  }

  function startCooldown() {
    STATE.inCooldown = true;
    clearTimeout(STATE.cooldownTimer);
    STATE.cooldownTimer = setTimeout(() => {
      STATE.inCooldown = false;
    }, COOLDOWN_MS);
  }

  function setTelemetry(text, kind = 'normal') {
    telemetryPill.textContent = text;
    telemetryPill.classList.toggle('is-focus', kind === 'focus');
    telemetryPill.classList.toggle('is-warn', kind === 'warn');
  }

  function assignBranchStagger(openId) {
    let rank = 0;
    PORTALS.forEach(p => {
      if (p.id === openId) STATE.delayOffset[p.id] = 0;
      else { STATE.delayOffset[p.id] = rank * 0.055; rank++; }
    });
  }

  function recomputeTargets() {
    if (STATE.clipPreviewMode === 'clip1') {
      assignBranchStagger(null);
      PORTALS.forEach(p => { STATE.targetWrap[p.id] = 0; STATE.targetBloom[p.id] = 0; });
      slotStatusBadge.textContent = '预览 ① 原画静息底座';
    } else if (STATE.clipPreviewMode === 'clip2') {
      assignBranchStagger('chat');
      PORTALS.forEach((p, idx) => {
        STATE.targetWrap[p.id] = idx === 0 ? 0 : 1;
        STATE.targetBloom[p.id] = idx === 0 ? 1 : 0;
      });
      slotStatusBadge.textContent = '预览 ② 连气同枝轻裹5支';
    } else if (STATE.clipPreviewMode === 'clip3') {
      assignBranchStagger(null);
      PORTALS.forEach(p => { STATE.targetWrap[p.id] = 0; STATE.targetBloom[p.id] = 1; });
      slotStatusBadge.textContent = '预览 ③ 退卷完全敞开';
    } else if (STATE.clipPreviewMode === 'clip4') {
      assignBranchStagger('chat');
      PORTALS.forEach((p, idx) => {
        STATE.targetWrap[p.id] = idx === 0 ? 0 : 1;
        STATE.targetBloom[p.id] = idx === 0 ? 1 : 0;
        if (idx !== 0) STATE.cinch[p.id] = 0.92;
      });
      slotStatusBadge.textContent = '预览 ④ 锁扣微紧态';
    } else if (STATE.clipPreviewMode === 'scrub') {
      assignBranchStagger('chat');
      PORTALS.forEach((p, idx) => {
        STATE.targetWrap[p.id] = idx === 0 ? 0 : STATE.scrubValue;
        STATE.targetBloom[p.id] = idx === 0 ? STATE.scrubValue : 0;
      });
      slotStatusBadge.textContent = `生长进度 · ${Math.round(STATE.scrubValue * 100)}%`;
    } else if (STATE.activeId) {
      assignBranchStagger(STATE.activeId);
      PORTALS.forEach(p => {
        const isTarget = p.id === STATE.activeId;
        STATE.targetWrap[p.id] = isTarget ? 0 : 1;
        STATE.targetBloom[p.id] = isTarget ? 1 : 0;
      });
      const act = PORTALS.find(x => x.id === STATE.activeId);
      slotStatusBadge.textContent = `独占:${act.label} · 1/1`;
    } else if (STATE.nearestId && STATE.focusStrength > 0.015) {
      assignBranchStagger(STATE.nearestId);
      PORTALS.forEach(p => {
        const isTarget = p.id === STATE.nearestId;
        STATE.targetWrap[p.id] = isTarget ? 0 : STATE.focusStrength;
        STATE.targetBloom[p.id] = isTarget ? STATE.focusStrength : 0;
      });
      const near = PORTALS.find(x => x.id === STATE.nearestId);
      slotStatusBadge.textContent = `靠近:${near.label} · 缠绕${Math.round(STATE.focusStrength * 100)}%`;
    } else {
      assignBranchStagger(null);
      PORTALS.forEach(p => {
        STATE.targetWrap[p.id] = 0;
        STATE.targetBloom[p.id] = 0;
      });
      slotStatusBadge.textContent = '原画静息 · 0/1';
    }
    markActivity();
  }

  function syncButtonVisuals() {
    PORTALS.forEach(p => {
      const ref = STATE.els.get(p.id);
      const w = STATE.wrap[p.id];
      const isActive = STATE.activeId === p.id;
      const isOpenReady = !STATE.activeId && STATE.nearestId === p.id && STATE.focusStrength > 0.14 && STATE.clipPreviewMode === 'live';
      const isWrappedShut = Boolean(STATE.activeId && !isActive);

      ref.btn.classList.toggle('is-active', isActive);
      ref.btn.classList.toggle('is-open-ready', isOpenReady);
      ref.btn.classList.toggle('is-wrapped-shut', isWrappedShut);
      ref.reticle.classList.toggle('is-open-ring', isActive || isOpenReady);

      if (!isActive) {
        ref.btn.style.opacity = (1 - w * 0.14).toFixed(3);
        ref.btn.style.filter = w > 0.08 ? `saturate(${(1 - w * 0.22).toFixed(2)})` : '';
      } else {
        ref.btn.style.opacity = '1';
        ref.btn.style.filter = '';
      }
    });
  }

  // =========================================================================
  // 5. UNIFIED DEMAND-DRIVEN ANIMATION LOOP + 0% IDLE GPU SLEEP BULKHEAD
  // =========================================================================
  // WP-V35-1: visible main portal keeps breathing continuously (no 4.5s half-breath freeze); only a short
  // settle grace is kept for 'still' mode / reduced-motion so transitions finish before the GPU sleeps.
  const IDLE_BREATH_GRACE_MS = 1200;
  let webglPausedByOverlay = false;

  function prefersReducedMotionNow() {
    return Boolean(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  }

  function effectiveBreathScale() {
    return prefersReducedMotionNow() ? 0 : BREATH_MODE_TABLE[STATE.breathMode].scale;
  }

  function isDataLakeCovering() {
    return Boolean(window.XuanwuDataLakeBridge && window.XuanwuDataLakeBridge.isOpen());
  }

  function isOverlaySleepingWebGL() {
    return Boolean(webglPausedByOverlay || isDataLakeCovering() || SUBPAGE.isOpen());
  }

  function pauseMainPortalWebGL() {
    webglPausedByOverlay = true;
    if (STATE.rafId !== null) {
      cancelAnimationFrame(STATE.rafId);
      STATE.rafId = null;
      STATE.lastFrameTime = 0;
    }
  }

  function resumeMainPortalWebGL() {
    if (isDataLakeCovering() || SUBPAGE.isOpen()) return;
    webglPausedByOverlay = false;
    markActivity({ user: true });
  }

  window.pauseMainPortalWebGL = pauseMainPortalWebGL;
  window.resumeMainPortalWebGL = resumeMainPortalWebGL;

  function markActivity(opts = {}) {
    if (isOverlaySleepingWebGL()) return;
    if (STATE.forcedIdle && !opts.user) return;
    STATE.forcedIdle = false;
    STATE.lastActivityMs = performance.now();
    ensureLoop();
  }

  // Real user input is the only thing allowed to lift a forceIdleSleep() latch.
  ['pointerdown', 'keydown', 'wheel', 'pointermove'].forEach((evName) => {
    window.addEventListener(evName, () => {
      if (STATE.forcedIdle) markActivity({ user: true });
    }, { passive: true, capture: true });
  });

  function tick(now) {
    if (isOverlaySleepingWebGL()) {
      STATE.rafId = null;
      STATE.lastFrameTime = 0;
      return;
    }
    if (!STATE.lastFrameTime) STATE.lastFrameTime = now;
    const rawDt = (now - STATE.lastFrameTime) / 1000;
    const dt = clamp(rawDt, 0.004, 0.05);
    STATE.lastFrameTime = now;
    // WP-V35-1: the 7.8s breathing clock follows wall time even on low-FPS machines (physics keeps the 50ms clamp)
    STATE.simTimeSec += clamp(rawDt, 0.004, 0.25);

    let hasMotion = false;
    let maxWrapVel = 0;

    const dlx = STATE.targetLightX - STATE.lightX;
    const dly = STATE.targetLightY - STATE.lightY;
    if (Math.abs(dlx) > 0.0015 || Math.abs(dly) > 0.0015) {
      const lLerp = 1 - Math.exp(-8.0 * dt);
      STATE.lightX += dlx * lLerp;
      STATE.lightY += dly * lLerp;
      document.documentElement.style.setProperty('--lx', STATE.lightX.toFixed(4));
      document.documentElement.style.setProperty('--ly', STATE.lightY.toFixed(4));
      hasMotion = true;
    }

    if (!SUBPAGE.isOpen()) {
      const pace = STATE.creepSpeedScale;
      PORTALS.forEach(p => {
        const targetW = STATE.targetWrap[p.id];
        const curW = STATE.wrap[p.id];
        const dw = targetW - curW;

        if (Math.abs(dw) > 0.0012) {
          const isGrowing = dw > 0;
          const stagger = isGrowing ? (1 / (1 + STATE.delayOffset[p.id] * 1.4)) : 1.0;
          const k = (isGrowing ? 3.05 : 3.65) * pace * stagger;
          const maxRate = (isGrowing ? 0.86 : 1.02) * pace * stagger;

          let step = dw * (1 - Math.exp(-k * dt));
          const cap = maxRate * dt;
          if (Math.abs(step) > cap) step = Math.sign(step) * cap;
          if (Math.abs(step) > Math.abs(dw)) step = dw;

          STATE.wrap[p.id] = clamp(curW + step, 0, 1);
          maxWrapVel = Math.max(maxWrapVel, Math.abs(step) / dt);
          hasMotion = true;
        } else {
          STATE.wrap[p.id] = targetW;
        }

        const db = STATE.targetBloom[p.id] - STATE.bloom[p.id];
        if (Math.abs(db) > 0.0018) {
          STATE.bloom[p.id] += db * (1 - Math.exp(-5.0 * pace * dt));
          hasMotion = true;
        } else {
          STATE.bloom[p.id] = STATE.targetBloom[p.id];
        }

        if (STATE.cinch[p.id] > 0.004) {
          STATE.cinch[p.id] *= Math.exp(-9.2 * dt);
          hasMotion = true;
        } else {
          STATE.cinch[p.id] = 0;
        }
      });

      syncButtonVisuals();
      if (maxWrapVel > 0.25) {
        AUDIO.playPaperRustle(clamp(maxWrapVel * 0.45, 0.14, 0.65));
      }
    } else {
      // Step right-arc drifting silk-mist pearl glow engine cleanly!
      if (SUBPAGE.step(dt)) {
        hasMotion = true;
      }
    }

    if (reliefBase) {
      const targetN = STATE.isNight ? 1.0 : 0.0;
      if (Math.abs(targetN - reliefBase.uniforms.uNightMix.value) > 0.002) {
        hasMotion = true;
      }
    }

    const audioSnap = COMPANION_AUDIO.getSnapshot();
    const audioEnergy = audioSnap.playing ? audioSnap.lowFreqEnergy : 0;
    renderThreeTiers(dt, audioEnergy);

    const withinGrace = (now - STATE.lastActivityMs) < IDLE_BREATH_GRACE_MS;
    const breathAlive = effectiveBreathScale() > 0;
    const keepRunning = !document.hidden && !STATE.forcedIdle && (hasMotion || breathAlive || withinGrace || (audioSnap.playing && breathAlive));
    // 'still' (0x) / reduced-motion: audio-reactive glow no longer keeps the GPU awake
    STATE.loopReason = { hasMotion, breathAlive, withinGrace, audio: Boolean(audioSnap.playing), subStep: SUBPAGE.isOpen() };

    if (keepRunning) {
      STATE.rafId = requestAnimationFrame(tick);
    } else {
      STATE.rafId = null;
      STATE.lastFrameTime = 0;
    }
  }

  function ensureLoop() {
    if (!STATE.rafId && !document.hidden && !STATE.forcedIdle && !isOverlaySleepingWebGL()) {
      STATE.lastFrameTime = 0;
      STATE.rafId = requestAnimationFrame(tick);
    }
  }

  const VISIBILITY_ACTIONS = {
    hidden: () => {
      if (STATE.rafId) cancelAnimationFrame(STATE.rafId);
      STATE.rafId = null;
      STATE.lastFrameTime = 0;
    },
    visible: () => markActivity({ user: true })
  };
  document.addEventListener('visibilitychange', () => {
    VISIBILITY_ACTIONS[document.hidden ? 'hidden' : 'visible']();
  });

  // =========================================================================
  // 5b. WP-V35-1: BREATH AMPLITUDE MICRO-CONTROL (ladder rung 6) + prefers-reduced-motion linkage
  // =========================================================================
  function syncBreathControlUi() {
    const reduced = prefersReducedMotionNow();
    document.querySelectorAll('[data-breath-mode]').forEach((btn) => {
      const mode = btn.getAttribute('data-breath-mode');
      const active = reduced ? mode === 'still' : mode === STATE.breathMode;
      btn.classList.toggle('is-active', active);
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
      btn.disabled = reduced && mode !== 'still';
      btn.title = reduced
        ? '系统已开启「减少动态效果」：中心标志强制完全静置'
        : `${BREATH_MODE_TABLE[mode].label} · ${BREATH_MODE_TABLE[mode].note}`;
    });
    const tag = document.getElementById('xwBreathModeTag');
    if (tag) {
      tag.textContent = reduced
        ? '系统减少动态 · 0x'
        : `${BREATH_MODE_TABLE[STATE.breathMode].label} · ${BREATH_MODE_TABLE[STATE.breathMode].scale}x · 7.8s`;
    }
    document.body.dataset.xwBreath = reduced ? 'still' : STATE.breathMode;
  }

  function setBreathMode(mode) {
    if (!BREATH_MODE_TABLE[mode]) return STATE.breathMode;
    STATE.breathMode = mode;
    try { localStorage.setItem(BREATH_MODE_STORAGE_KEY, mode); } catch {}
    syncBreathControlUi();
    markActivity({ user: true });
    return STATE.breathMode;
  }

  document.querySelectorAll('[data-breath-mode]').forEach((btn) => {
    btn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      AUDIO.ensureContext();
      AUDIO.playPressDown(196 + Object.keys(BREATH_MODE_TABLE).indexOf(btn.getAttribute('data-breath-mode')) * 24.5);
      setBreathMode(btn.getAttribute('data-breath-mode'));
    });
  });
  if (window.matchMedia) {
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    const onMq = () => { syncBreathControlUi(); markActivity({ user: true }); };
    if (typeof mq.addEventListener === 'function') mq.addEventListener('change', onMq);
  }
  window.XuanwuBreathControl = {
    modes: Object.keys(BREATH_MODE_TABLE),
    setMode: setBreathMode,
    getState: () => ({ mode: STATE.breathMode, scale: BREATH_MODE_TABLE[STATE.breathMode].scale, effectiveScale: effectiveBreathScale(), reducedMotion: prefersReducedMotionNow() })
  };

  // =========================================================================
  // 6. POINTER MONITOR (ROUTED CLEANLY BETWEEN PORTAL & SUBPAGE RIGHT-ARC)
  // =========================================================================
  function isOverlayCoveringPointer(target) {
    if (isDataLakeCovering()) return true;
    if (document.querySelector('#v32ModalBackdrop:not(.is-hidden), #globalGuideBackdrop:not(.is-hidden)')) return true;
    if (target && typeof target.closest === 'function' && target.closest('#xw-top-ladder-dock, #studioDrawer:not(.is-hidden), #globalGuideSheet:not(.is-hidden), .v32-feathered-modal:not(.is-hidden)')) {
      return true;
    }
    return false;
  }

  window.addEventListener('pointermove', (e) => {
    if (isOverlayCoveringPointer(e.target)) return;
    const rect = stage.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;

    const px = ((e.clientX - rect.left) / rect.width) * 100;
    const py = ((e.clientY - rect.top) / rect.height) * 100;
    const cx = clamp(px, 0, 100);
    const cy = clamp(py, 0, 100);

    document.documentElement.style.setProperty('--mx', cx.toFixed(1) + '%');
    document.documentElement.style.setProperty('--my', cy.toFixed(1) + '%');

    STATE.targetLightX = (cx - 50) / 50;
    STATE.targetLightY = (cy - 50) / 50;

    if (isDataLakeCovering()) return;

    if (SUBPAGE.isOpen()) {
      const stageX = (px / 100) * STAGE_W;
      const stageY = (py / 100) * STAGE_H;
      SUBPAGE.onPointerMoveStage(stageX, stageY);
      // Step 2D right-arc silk canvas on demand without waking main portal WebGL RAF (keeps rafRunning === false)
      SUBPAGE.step(0.016);
      return;
    }

    if (STATE.clipPreviewMode !== 'live') {
      markActivity();
      return;
    }

    let minD = Infinity;
    let closestPortal = null;
    PORTALS.forEach(p => {
      const bxPct = (p.btn[0] / STAGE_W) * 100;
      const byPct = (p.btn[1] / STAGE_H) * 100;
      const d = Math.hypot(px - bxPct, (py - byPct) * (9 / 16));
      if (d < minD) {
        minD = d;
        closestPortal = p;
      }
    });

    if (minD < R_DETECT && closestPortal) {
      STATE.nearestId = closestPortal.id;
      STATE.focusStrength = smoothstep(R_DETECT, R_FULL, minD);
      if (!STATE.activeId && STATE.focusStrength > 0.35) {
        AUDIO.playPortalHover(closestPortal.id, closestPortal.noteHz);
      }
      if (!STATE.activeId) {
        setTelemetry(
          `监控到靠近 [${closestPortal.label}] · 该支保持敞开，其余 5 支原画同源谱纸正由铁丝下顺旋长出 (${Math.round(STATE.focusStrength * 100)}%)`,
          'focus'
        );
      }
    } else {
      STATE.nearestId = null;
      STATE.focusStrength = 0;
      AUDIO.lastHoverId = null;
      if (!STATE.activeId) {
        setTelemetry('静息态：三层光学浮雕原画底座与 6 枚按钮全开 · 移动鼠标靠近任一按钮体验同源谱纸顺旋生长包裹', 'normal');
      }
    }

    recomputeTargets();
  }, { passive: true });

  document.addEventListener('pointerleave', () => {
    SUBPAGE.onPointerLeave();
    STATE.nearestId = null;
    STATE.focusStrength = 0;
    STATE.targetLightX = 0.22;
    STATE.targetLightY = 0.18;
    recomputeTargets();
  });

  const unlockOnce = () => {
    COMPANION_AUDIO.unlockOnFirstGesture();
    window.removeEventListener('pointerdown', unlockOnce);
    window.removeEventListener('keydown', unlockOnce);
  };
  window.addEventListener('pointerdown', unlockOnce, { passive: true });
  window.addEventListener('keydown', unlockOnce, { passive: true });

  // Escape key gently closes open popovers first, or returns gracefully from subpage to portal
  window.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape' && SUBPAGE.isOpen()) {
      if (SUBPAGE.handleEscape && SUBPAGE.handleEscape()) return;
      SUBPAGE.closeSubpage();
    }
  });

  document.getElementById('centerResetBtn').addEventListener('click', () => {
    if (SUBPAGE.isOpen()) return;
    AUDIO.ensureContext();
    COMPANION_AUDIO.unlockOnFirstGesture();
    STATE.clipPreviewMode = 'live';
    syncClipButtons();
    if (scrubProgressRange) {
      scrubProgressRange.value = '0';
      scrubValLabel.textContent = '实时';
    }
    if (STATE.activeId) {
      const prev = PORTALS.find(p => p.id === STATE.activeId);
      STATE.activeId = null;
      STATE.inCooldown = false;
      AUDIO.playLatchConfirm(prev ? prev.noteHz : 523.25, false);
      recomputeTargets();
      setTelemetry('已点击中心逆熵标志释放 · 6 支浅折纸带全部平滑回卷融回原画底座', 'normal');
    } else {
      AUDIO.playPaperRustle(0.5);
      markActivity();
    }
  });

  const companionMusicBtn = document.getElementById('companionMusicBtn');
  const companionTrackStatus = document.getElementById('companionTrackStatus');
  if (companionMusicBtn) {
    COMPANION_AUDIO.subscribe((snap) => {
      companionMusicBtn.classList.toggle('is-on', !snap.muted);
      const nextKey = snap.muted ? 'muted' : 'on';
      if (companionMusicBtn.dataset.htmlKey !== nextKey) {
        companionMusicBtn.dataset.htmlKey = nextKey;
        companionMusicBtn.innerHTML = snap.muted
          ? `${iconSvg('musicOff', 12)} <span>静音</span>`
          : `${iconSvg('note', 12)} <span>静伴</span>`;
      }
      const nextTitle = snap.currentTrackTitle
        ? `20首原创 Sibelius 静伴 · 当前：${snap.currentTrackTitle}（点击 500ms 淡出静音）`
        : '20首原创 Sibelius 配乐静伴采样器（点击 500ms 淡出静音/恢复）';
      if (companionMusicBtn.title !== nextTitle) companionMusicBtn.title = nextTitle;
      if (companionTrackStatus) {
        const nextStatus = snap.muted
          ? '已静音（500ms 淡出记忆）'
          : (snap.currentTrackTitle ? `轻伴中：${snap.currentTrackTitle}` : `就绪（${snap.trackCount} 首原创已载入，首次交互渐入）`);
        if (companionTrackStatus.textContent !== nextStatus) companionTrackStatus.textContent = nextStatus;
      }
      if (snap.playing && effectiveBreathScale() > 0) markActivity();
    });

    companionMusicBtn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      AUDIO.ensureContext();
      AUDIO.playPressDown();
      COMPANION_AUDIO.toggleMute();
    });
  }

  const soundToggleBtn = document.getElementById('soundToggleBtn');
  soundToggleBtn.addEventListener('click', (ev) => {
    ev.stopPropagation();
    AUDIO.enabled = !AUDIO.enabled;
    soundToggleBtn.classList.toggle('is-on', AUDIO.enabled);
    soundToggleBtn.innerHTML = AUDIO.enabled
      ? `${iconSvg('volume', 12)} <span>音效：开</span>`
      : `${iconSvg('volumeOff', 12)} <span>音效：关</span>`;
    if (AUDIO.enabled) {
      AUDIO.ensureContext();
      AUDIO.playLatchConfirm(523.25, true);
    }
  });

  const studioDrawer = document.getElementById('studioDrawer');
  const studioToggleBtn = document.getElementById('studioToggleBtn');
  studioToggleBtn.addEventListener('click', (ev) => {
    ev.stopPropagation();
    AUDIO.ensureContext();
    AUDIO.playPressDown();
    const isClosed = studioDrawer.classList.contains('is-hidden');
    if (isClosed) {
      studioDrawer.setAttribute('aria-hidden', 'false');
      XuanwuDockFlight.openFromOrigin(studioDrawer, studioToggleBtn, {
        openDurationMs: 340,
        closeDurationMs: 220,
        fallbackTriggerSelector: '#xw-ladder-toggle-btn'
      });
      return;
    }
    XuanwuDockFlight.closeToOrigin(studioDrawer, null, false);
  });

  const paperTexToggleBtn = document.getElementById('paperTexToggleBtn');
  if (paperTexToggleBtn) {
    paperTexToggleBtn.addEventListener('click', () => {
      AUDIO.ensureContext();
      AUDIO.playPaperRustle(0.5);
      STATE.useScorePaper = !STATE.useScorePaper;
      paperTexToggleBtn.textContent = STATE.useScorePaper ? '纸带材质：五线谱宣纸（原画同源）' : '纸带材质：纯净统一宣纸（原画亮部）';
      if (branchRibbons) branchRibbons.setPaperTextureMode(STATE.useScorePaper);
      markActivity();
    });
  }

  const scrubProgressRange = document.getElementById('scrubProgressRange');
  const scrubValLabel = document.getElementById('scrubValLabel');

  function setClipMode(mode) {
    STATE.clipPreviewMode = mode;
    if (mode !== 'live') STATE.activeId = null;
    if (scrubProgressRange && scrubValLabel) {
      if (mode === 'live') { scrubProgressRange.value = '0'; scrubValLabel.textContent = '实时'; }
      else if (mode === 'clip1' || mode === 'clip3') { scrubProgressRange.value = '0'; scrubValLabel.textContent = '0%'; }
      else if (mode === 'clip2' || mode === 'clip4') { scrubProgressRange.value = '100'; scrubValLabel.textContent = '100%'; }
    }
    syncClipButtons();
    AUDIO.playPaperRustle(0.58);
    recomputeTargets();
  }

  function syncClipButtons() {
    document.querySelectorAll('[data-clip-mode]').forEach(b => {
      b.classList.toggle('is-selected', b.getAttribute('data-clip-mode') === STATE.clipPreviewMode);
    });
  }

  document.querySelectorAll('[data-clip-mode]').forEach(btn => {
    btn.addEventListener('click', () => {
      AUDIO.ensureContext();
      const mode = btn.getAttribute('data-clip-mode');
      setClipMode(mode);
      const clipNames = {
        live: '实时鼠标监控已恢复 · 三层光学原画静息，靠近任一按钮长出同源谱纸',
        clip1: '正在演示 CLIP_01：原画底座静息态（6 枚液态玻璃按钮完全干净无遮挡）',
        clip2: '正在演示 CLIP_02：连气同枝轻裹态（5 支同源谱纸从锻铁丝下顺旋长出、穿玻璃底面翻折覆顶）',
        clip3: '正在演示 CLIP_03：目标退卷敞开态（纸带平缓回卷融回原画漩涡底座）',
        clip4: '正在演示 CLIP_04：锁扣微紧拒收态（纸带柔和收紧，阻断并发点击过载）'
      };
      setTelemetry(clipNames[mode] || '', mode === 'clip4' ? 'warn' : 'focus');
    });
  });

  if (scrubProgressRange) {
    scrubProgressRange.addEventListener('input', (e) => {
      const pct = Number(e.target.value);
      STATE.scrubValue = pct / 100;
      STATE.clipPreviewMode = 'scrub';
      STATE.activeId = null;
      scrubValLabel.textContent = pct + '%';
      syncClipButtons();
      recomputeTargets();
      setTelemetry(`正在检视连气同枝渐进生长帧：${pct}%（顺旋铁丝下钻出 → 中层玻璃折射 → 跃上高层覆顶）`, 'focus');
    });
  }

  const shadowRange = document.getElementById('shadowRange');
  const shadowValLabel = document.getElementById('shadowValLabel');
  shadowRange.addEventListener('input', (e) => {
    const v = Number(e.target.value);
    shadowValLabel.textContent = v + '%';
    STATE.shadowDepth = v / 100;
    document.documentElement.style.setProperty('--shadow-depth', STATE.shadowDepth.toFixed(2));
    markActivity();
  });

  const radianceRange = document.getElementById('radianceRange');
  const radianceValLabel = document.getElementById('radianceValLabel');
  radianceRange.addEventListener('input', (e) => {
    const v = Number(e.target.value);
    radianceValLabel.textContent = v + '%';
    STATE.radianceGain = v / 100;
    document.documentElement.style.setProperty('--radiance-gain', STATE.radianceGain.toFixed(2));
    markActivity();
  });

  const foldTurnsRange = document.getElementById('foldTurnsRange');
  const foldValLabel = document.getElementById('foldValLabel');
  foldTurnsRange.addEventListener('input', (e) => {
    const mult = Number(e.target.value) / 10;
    STATE.creepSpeedScale = mult;
    const mood = mult <= 0.75 ? '极缓' : (mult <= 1.15 ? '舒缓' : '轻快');
    foldValLabel.textContent = `${mult.toFixed(1)}× ${mood}`;
    markActivity();
  });

  const stressTestBtn = document.getElementById('stressTestBtn');
  stressTestBtn.addEventListener('click', (ev) => {
    ev.stopPropagation();
    AUDIO.ensureContext();
    if (SUBPAGE.isOpen()) {
      AUDIO.playWrappedReject();
      const prev = stressTestBtn.textContent;
      stressTestBtn.textContent = '仅主门户';
      window.setTimeout(() => { if (stressTestBtn.textContent === '仅主门户') stressTestBtn.textContent = prev || '压测'; }, 1000);
      return;
    }
    COMPANION_AUDIO.unlockOnFirstGesture();
    STATE.clipPreviewMode = 'live';
    syncClipButtons();
    STATE.activeId = null;
    STATE.inCooldown = false;
    PORTALS.forEach((p, idx) => {
      setTimeout(() => {
        if (idx === 2) {
          // Latch 'task' in-place on portal to demonstrate CLIP_04 single-slot rejection without leaving portal
          const ref = STATE.els.get(p.id);
          STATE.activeId = p.id;
          spawnOpticalRipple(ref.slot);
          AUDIO.playLatchConfirm(p.noteHz, true);
          recomputeTargets();
          setTelemetry(`并发压测演示：[${p.label}] 独占锁定中，其余 5 支浅折纸带顺旋轻裹防并发过载 · 点中心逆熵标志释放`, 'focus');
        } else {
          triggerWrappedRejection(p);
        }
      }, idx * 55);
    });
  });

  const themeToggleBtn = document.getElementById('themeToggleBtn');
  function applyTheme(mode) {
    STATE.themeMode = mode;
    const hr = new Date().getHours();
    if (mode === 'night') {
      STATE.isNight = true;
      themeToggleBtn.innerHTML = `${iconSvg('moon', 12)} <span>夜间</span>`;
    } else if (mode === 'day') {
      STATE.isNight = false;
      themeToggleBtn.innerHTML = `${iconSvg('sun', 12)} <span>日间</span>`;
    } else {
      STATE.isNight = (hr < 6 || hr >= 19);
      themeToggleBtn.innerHTML = STATE.isNight
        ? `${iconSvg('moon', 12)} <span>自动·夜</span>`
        : `${iconSvg('sun', 12)} <span>自动·昼</span>`;
    }
    document.body.classList.toggle('theme-night', STATE.isNight);
    document.body.classList.toggle('theme-day', !STATE.isNight);
    if (reliefBase) reliefBase.applyTheme(STATE.isNight);
    if (branchRibbons) branchRibbons.applyTheme(STATE.isNight);
    SUBPAGE.setNight(STATE.isNight);
    markActivity();
  }

  themeToggleBtn.addEventListener('click', (ev) => {
    ev.stopPropagation();
    AUDIO.ensureContext();
    AUDIO.playPressDown();
    const order = ['day', 'night', 'auto'];
    applyTheme(order[(order.indexOf(STATE.themeMode) + 1) % order.length]);
  });

  // Deterministic inspection hook for automated 5-shot headless Chromium audit
  window.__XW_V28_DEBUG = {
    getSnapshot() {
      return {
        version: `v3.6-${BUILD_EDITION}-pure-breathing-timing-weekly-v2-8766-bridge`,
        buildEdition: BUILD_EDITION,
        forcedIdle: STATE.forcedIdle,
        loopReason: STATE.loopReason || null,
        breath: {
          mode: STATE.breathMode,
          scale: BREATH_MODE_TABLE[STATE.breathMode].scale,
          effectiveScale: effectiveBreathScale(),
          reducedMotion: prefersReducedMotionNow(),
          uBreathAmp: reliefBase ? Number(reliefBase.uniforms.uBreathAmp.value.toFixed(4)) : null,
          spec: reliefBase ? reliefBase.breathSpec : null
        },
        hostTransport: XuanwuHostTransport.getSnapshot(),
        guideState: window.__XW_GLOBAL_GUIDE ? window.__XW_GLOBAL_GUIDE.getState() : null,
        webglReady: STATE.webglReady,
        reliefHandoffActive: document.body.classList.contains('webgl-relief-ready'),
        inSubpage: SUBPAGE.isOpen(),
        subpageState: SUBPAGE.debug.getState(),
        isNight: STATE.isNight,
        activeId: STATE.activeId,
        rafRunning: STATE.rafId !== null,
        webglPausedByOverlay,
        renderCount: STATE.renderCount,
        u_time: reliefBase ? reliefBase.uniforms.uTime.value : 0,
        heartbeatEnv: reliefBase ? {
          breath: Number(reliefBase.uniforms.uHeartbeatEnv.value.x.toFixed(4)),
          pulse: Number(reliefBase.uniforms.uHeartbeatEnv.value.y.toFixed(4)),
          combined: Number(reliefBase.uniforms.uHeartbeatEnv.value.z.toFixed(4))
        } : null,
        creaseCount: branchRibbons ? branchRibbons.creaseCount : 0,
        companionAudio: COMPANION_AUDIO.getSnapshot(),
        tactileAudioSamples: AUDIO.getRecentPressSamples(),
        magnetic: MAGNETIC_TACTILE.getDebugState(),
        ladderDock: window.XuanwuLadderDock ? window.XuanwuLadderDock.getDebugState() : null,
        weeklyCabin: window.XuanwuWeeklyReportCabin ? window.XuanwuWeeklyReportCabin.getSnapshot() : null,
        wraps: { ...STATE.wrap }
      };
    },
    triggerPortalModule(moduleId) {
      const target = PORTALS.find((p) => p.id === moduleId);
      if (!target) return false;
      handlePortalActivate(target);
      return true;
    },
    async openChatSubpage(triggerEl = null) {
      STATE.activeId = 'chat';
      const ref = STATE.els.get('chat');
      await SUBPAGE.openSubpage('chat', triggerEl || (ref && ref.btn) || null);
      renderThreeTiers(0.016, 0);
      pauseMainPortalWebGL();
    },
    async openSubpage(moduleId, triggerEl = null) {
      STATE.activeId = moduleId;
      const ref = STATE.els.get(moduleId);
      await SUBPAGE.openSubpage(moduleId, triggerEl || (ref && ref.btn) || null);
      renderThreeTiers(0.016, 0);
      pauseMainPortalWebGL();
    },
    pauseMainPortalWebGL,
    resumeMainPortalWebGL,
    closeSubpage(immediate = false) {
      SUBPAGE.closeSubpage(immediate);
    },
    openMemoryEditor(focusSection) {
      return SUBPAGE.debug.openMemoryEditor(focusSection);
    },
    closeMemoryEditor() {
      SUBPAGE.debug.closeMemoryEditor();
    },
    openHabitDigest() {
      return SUBPAGE.debug.openHabitDigest();
    },
    closeHabitDigest() {
      SUBPAGE.debug.closeHabitDigest();
    },
    openSheet(sheetId) {
      return SUBPAGE.debug.openSheetById(sheetId);
    },
    closeSheet() {
      SUBPAGE.debug.closeSheet();
    },
    copyHabit(idx) {
      return SUBPAGE.debug.copyHabitByIndex(idx);
    },
    setThemeImmediate(isNight) {
      applyTheme(isNight ? 'night' : 'day');
      if (reliefBase) reliefBase.setNightImmediate(isNight);
      if (branchRibbons) branchRibbons.setNightImmediate(isNight);
      SUBPAGE.setNight(isNight);
      renderThreeTiers(0.016, 0);
    },
    setDrift(opts) {
      SUBPAGE.debug.setDrift(opts);
    },
    openPeek(nodeId) {
      return SUBPAGE.debug.openPeekById(nodeId);
    },
    closePeek() {
      SUBPAGE.debug.closePeek();
    },
    async switchScope(scope) {
      await SUBPAGE.debug.switchScope(scope);
    },
    setBreathMode,
    measureIdleFrames(ms = 1500) {
      const start = STATE.renderCount;
      const rafAtStart = STATE.rafId !== null;
      return new Promise((resolve) => {
        window.setTimeout(() => resolve({ idleDeltaFrames: STATE.renderCount - start, rafRunningAtStart: rafAtStart, rafRunning: STATE.rafId !== null, windowMs: ms }), ms);
      });
    },
    forceIdleSleep() {
      STATE.forcedIdle = true;
      STATE.lastActivityMs = performance.now() - IDLE_BREATH_GRACE_MS - 500;
      SUBPAGE.onPointerLeave();
      SUBPAGE.debug.setDrift({ energy: 0 });
      if (STATE.rafId) {
        cancelAnimationFrame(STATE.rafId);
        STATE.rafId = null;
        STATE.lastFrameTime = 0;
      }
    }
  };

  initGlobalGuide({ audioFoley: AUDIO });
  initV32Extensions({ audioFoley: AUDIO, companionAudio: COMPANION_AUDIO });
  initWeeklyHtmlCabin({ audioFoley: AUDIO });
  initTopLadderDock({ audioFoley: AUDIO, companionAudio: COMPANION_AUDIO });
  initPersonalOnboardingWizard();
  MAGNETIC_TACTILE.init();
  syncBreathControlUi();
  applyTheme('day');
  recomputeTargets();
  syncButtonVisuals();
  void initThreePipeline();
})();
