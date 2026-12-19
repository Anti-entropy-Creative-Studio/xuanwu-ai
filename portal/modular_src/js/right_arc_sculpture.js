/**
 * Xuanwu AI Portal v2.8.1 — Right-Arc 3-Layer Dissolved Gossamer Silk-Mist, Canon Filaments & Pearl Stream Engine
 * Placed strictly underneath the 5 right-track colorless Apple Liquid Glass capsules (z-index: 36 < capsules z:40),
 * leaving the left track 100% serene warm cotton sketch paper!
 *
 * Strictly zero literal cotton swabs or spiky rod clusters! Decomposed into 3 micro-parallax optical layers:
 *   Layer 1 (Deep,  parallax -3.5px): Dissolved Gossamer Silk-Mist (build-time anisotropic flow-dissolved relief
 *                                      modulated into sheer overlapping water-ink organza veil folds).
 *   Layer 2 (Mid,   parallax  0.0px): Hand-Drawn Canon Filaments (cleaned & cropped calligraphic wispy side-strokes
 *                                      with ZERO "正面" + 18 native-DPR elongated calligraphic silver-graphite arcs).
 *                                      At rest (pointer away), ONLY this delicate contour floats at 14.5% opacity.
 *   Layer 3 (Front, parallax +2.5px): Pearl Caustic Stream & Dissolved Light Motes (2 intertwining warm champagne-pearl
 *                                      soft-focus luminous streams in Day / cool moonlight silver-cyan in Night +
 *                                      20 softly breathing & slowly drifting bokeh light motes, r = 1.2..3.2px).
 *
 * Interaction & GPU Bulkhead:
 *   - 3 spring-damped staggered elliptical mist-blobs form a fluid calligraphic mouse-drift reveal field.
 *   - On drift over the right arc, all 3 layers emerge with cohesive micro-parallax cradling the 5 glass capsules.
 *   - On pointer leave, smoothly dissolves back to quiet 14.5% pencil filaments over ~1.8s and sleeps RAF (0% idle GPU).
 */

function clamp(x, lo, hi) { return Math.max(lo, Math.min(hi, x)); }

// Smooth cubic evaluation helpers for sweeping calligraphic S-filaments & pearl streams
function evalCubic(p0, p1, p2, p3, t) {
  const mt = 1 - t;
  const mt2 = mt * mt;
  const t2 = t * t;
  return [
    mt2 * mt * p0[0] + 3 * mt2 * t * p1[0] + 3 * mt * t2 * p2[0] + t2 * t * p3[0],
    mt2 * mt * p0[1] + 3 * mt2 * t * p1[1] + 3 * mt * t2 * p2[1] + t2 * t * p3[1]
  ];
}

// Draw a variable-taper calligraphic graphite filament with graceful fade at both ends
function strokeTaperedFilament(ctx, p0, p1, p2, p3, maxW, peakAlpha, colorRGB, steps = 38) {
  let prev = evalCubic(p0, p1, p2, p3, 0);
  for (let i = 1; i <= steps; i++) {
    const t = i / steps;
    const pt = evalCubic(p0, p1, p2, p3, t);
    const midT = (i - 0.5) / steps;
    // Graceful pointed needle taper at both tips: sin(pi * t)^0.85
    const env = Math.pow(Math.sin(Math.PI * midT), 0.85);
    const w = Math.max(0.22, maxW * env);
    const a = peakAlpha * Math.pow(Math.sin(Math.PI * midT), 0.65);
    if (a > 0.006) {
      ctx.beginPath();
      ctx.moveTo(prev[0], prev[1]);
      ctx.lineTo(pt[0], pt[1]);
      ctx.lineWidth = w;
      ctx.strokeStyle = `rgba(${colorRGB}, ${a.toFixed(3)})`;
      ctx.stroke();
    }
    prev = pt;
  }
}

// 18 elongated, airy calligraphic Canon pencil filaments (stage coords, lyrical S-bend curves matching v2.8.1 target!)
// Gracefully arc outward like harp strings / willow plumes, weave through the silk spine, and taper to needle tips.
const CANON_FILAMENTS = [
  // Upper crown airy S-arcs sweeping above & through「意图分诊路由」->「认知地图步进」
  { p0: [1014,  48], p1: [ 998, 126], p2: [1048, 188], p3: [1106, 256], w: 0.95, a: 0.76 },
  { p0: [ 956, 156], p1: [ 998, 218], p2: [1062, 232], p3: [1112, 258], w: 1.08, a: 0.82 },
  { p0: [ 976, 174], p1: [1024, 232], p2: [1072, 248], p3: [1124, 294], w: 0.82, a: 0.68 },
  { p0: [1044, 114], p1: [1036, 186], p2: [1076, 238], p3: [1118, 298], w: 0.90, a: 0.72 },
  // Outward-flaring lyrical right-crown calligraphic willow plumes (graceful concave-to-convex S-bend!)
  { p0: [1126,  92], p1: [1162, 162], p2: [1148, 238], p3: [1128, 322], w: 0.78, a: 0.62 },
  { p0: [1174, 118], p1: [1192, 194], p2: [1152, 258], p3: [1126, 338], w: 0.84, a: 0.68 },
  { p0: [1222, 136], p1: [1202, 218], p2: [1156, 286], p3: [1118, 368], w: 0.90, a: 0.72 },
  { p0: [1270, 162], p1: [1228, 232], p2: [1180, 294], p3: [1142, 358], w: 0.72, a: 0.56 },
  { p0: [1268, 236], p1: [1218, 286], p2: [1192, 338], p3: [1150, 404], w: 0.70, a: 0.54 },
  // Mid-spine intertwining S-curves weaving gracefully behind「认知地图步进」->「历史线索召回」->「真值门禁核准」
  { p0: [1058, 246], p1: [1136, 294], p2: [1170, 364], p3: [1102, 444], w: 1.15, a: 0.86 },
  { p0: [1086, 266], p1: [1150, 326], p2: [1146, 394], p3: [1074, 472], w: 0.98, a: 0.78 },
  { p0: [1202, 262], p1: [1212, 344], p2: [1176, 408], p3: [1098, 468], w: 0.88, a: 0.72 },
  { p0: [1182, 324], p1: [1166, 398], p2: [1112, 450], p3: [1042, 504], w: 0.94, a: 0.76 },
  // Left-sweeping calligraphic tendril curving around「真值门禁核准」(signature delicate flourish from target!)
  { p0: [1146, 370], p1: [1084, 408], p2: [1016, 454], p3: [1012, 534], w: 0.90, a: 0.74 },
  // Lower sweeping filaments trailing smoothly past「真值门禁核准」and「落账回执封存」
  { p0: [1126, 404], p1: [1058, 458], p2: [1038, 520], p3: [1088, 610], w: 1.04, a: 0.80 },
  { p0: [1074, 458], p1: [1048, 514], p2: [1072, 580], p3: [1118, 658], w: 0.92, a: 0.74 },
  { p0: [1088, 496], p1: [1064, 548], p2: [1096, 608], p3: [1112, 680], w: 0.76, a: 0.62 },
  { p0: [1042, 488], p1: [1034, 550], p2: [1078, 602], p3: [1096, 686], w: 0.68, a: 0.54 }
];

// 2 intertwining luminous Pearl Caustic Streams gliding continuously down the S-arc spine (Layer 3!)
const PEARL_STREAMS = [
  // Primary refined warm champagne-pearl caustic ribbon (sculpted & crisp so silver folds keep contrast!)
  {
    pts: [
      [1018, 128], [1054, 198], [1106, 266], [1142, 336],
      [1132, 396], [1084, 464], [1066, 536], [1098, 614], [1078, 676]
    ],
    coreW: 5.4,
    bloomW: 24.0,
    phase: 0.0
  },
  // Secondary counterpoint gossamer pearl shimmer thread
  {
    pts: [
      [1046, 152], [1084, 224], [1132, 294], [1152, 368],
      [1106, 434], [1062, 498], [1088, 570], [1082, 646]
    ],
    coreW: 3.4,
    bloomW: 16.0,
    phase: 1.85
  }
];

// 20 dissolved soft-focus bokeh light motes nestled gracefully inside the silk mist & caustic streams (Layer 3!)
const DISSOLVED_MOTES = [
  { x: 1034, y: 146, r: 2.1, ph: 0.2, spd: 0.62, ampX: 3.2, ampY: 4.5, warm: 1.0 },
  { x: 1054, y: 196, r: 2.8, ph: 1.1, spd: 0.54, ampX: 4.0, ampY: 3.6, warm: 0.8 },
  { x: 1020, y: 214, r: 1.6, ph: 2.4, spd: 0.70, ampX: 2.8, ampY: 3.2, warm: 0.6 },
  { x: 1084, y: 236, r: 2.4, ph: 0.8, spd: 0.48, ampX: 3.4, ampY: 4.2, warm: 1.0 },
  { x: 1126, y: 250, r: 1.5, ph: 3.5, spd: 0.66, ampX: 2.6, ampY: 3.8, warm: 0.7 },
  { x: 1106, y: 294, r: 2.2, ph: 1.9, spd: 0.58, ampX: 3.6, ampY: 3.4, warm: 1.0 },
  { x: 1148, y: 316, r: 2.9, ph: 4.2, spd: 0.46, ampX: 4.2, ampY: 4.6, warm: 0.9 },
  { x: 1122, y: 344, r: 1.7, ph: 2.8, spd: 0.74, ampX: 2.5, ampY: 3.0, warm: 0.5 },
  { x: 1158, y: 368, r: 2.0, ph: 5.1, spd: 0.52, ampX: 3.0, ampY: 4.0, warm: 0.8 },
  { x: 1114, y: 398, r: 3.1, ph: 0.5, spd: 0.44, ampX: 3.8, ampY: 4.8, warm: 1.0 },
  { x: 1134, y: 416, r: 1.4, ph: 3.9, spd: 0.68, ampX: 2.4, ampY: 3.2, warm: 0.7 },
  { x: 1094, y: 438, r: 2.5, ph: 1.6, spd: 0.56, ampX: 3.5, ampY: 3.8, warm: 1.0 },
  { x: 1072, y: 462, r: 1.8, ph: 4.8, spd: 0.60, ampX: 2.8, ampY: 4.2, warm: 0.8 },
  { x: 1108, y: 492, r: 2.3, ph: 2.1, spd: 0.50, ampX: 3.6, ampY: 3.5, warm: 0.9 },
  { x: 1068, y: 518, r: 2.7, ph: 5.6, spd: 0.48, ampX: 4.0, ampY: 4.4, warm: 1.0 },
  { x: 1092, y: 544, r: 1.5, ph: 0.9, spd: 0.72, ampX: 2.6, ampY: 3.2, warm: 0.6 },
  { x: 1074, y: 568, r: 2.6, ph: 3.2, spd: 0.54, ampX: 3.4, ampY: 4.0, warm: 1.0 },
  { x: 1102, y: 598, r: 1.9, ph: 1.4, spd: 0.64, ampX: 3.0, ampY: 3.6, warm: 0.8 },
  { x: 1084, y: 632, r: 2.2, ph: 4.5, spd: 0.52, ampX: 3.2, ampY: 4.2, warm: 0.9 },
  { x: 1070, y: 662, r: 1.4, ph: 2.7, spd: 0.60, ampX: 2.4, ampY: 3.0, warm: 0.7 }
];

function drawSmoothPolyline(ctx, pts) {
  if (pts.length < 2) return;
  ctx.beginPath();
  ctx.moveTo(pts[0][0], pts[0][1]);
  for (let i = 1; i < pts.length - 1; i++) {
    const mx = (pts[i][0] + pts[i + 1][0]) * 0.5;
    const my = (pts[i][1] + pts[i + 1][1]) * 0.5;
    ctx.quadraticCurveTo(pts[i][0], pts[i][1], mx, my);
  }
  const last = pts[pts.length - 1];
  ctx.lineTo(last[0], last[1]);
}

export function createRightArcSculptureEngine(canvasEl, pencilImgEl, bodyImgEl) {
  const STAGE_W = 1344;
  const STAGE_H = 756;
  const DPR = Math.min(window.devicePixelRatio || 1, 2);

  canvasEl.width = Math.round(STAGE_W * DPR);
  canvasEl.height = Math.round(STAGE_H * DPR);
  const ctx = canvasEl.getContext('2d');

  // Unified right-arc canvas bounds inside 1344x756 stage (cradles all 5 right capsules cleanly!)
  const RECT = { x: 854, y: 18, w: 460, h: 720 };

  // Offscreen high-res buffers for silky drift masking & pre-tinted night organza/filaments
  const maskCanvas = document.createElement('canvas');
  maskCanvas.width = RECT.w;
  maskCanvas.height = RECT.h;
  const maskCtx = maskCanvas.getContext('2d');

  const layerBuf = document.createElement('canvas');
  layerBuf.width = Math.round(RECT.w * DPR);
  layerBuf.height = Math.round(RECT.h * DPR);
  const layerCtx = layerBuf.getContext('2d');

  const nightPencilCanvas = document.createElement('canvas');
  nightPencilCanvas.width = RECT.w;
  nightPencilCanvas.height = RECT.h;
  const nightPencilCtx = nightPencilCanvas.getContext('2d');

  const nightSilkCanvas = document.createElement('canvas');
  nightSilkCanvas.width = RECT.w;
  nightSilkCanvas.height = RECT.h;
  const nightSilkCtx = nightSilkCanvas.getContext('2d');

  // Pre-rendered native-DPR Layer-2 Canon Filaments (Day + Night) for silky 60fps composition
  const filDayCanvas = document.createElement('canvas');
  filDayCanvas.width = Math.round(RECT.w * DPR);
  filDayCanvas.height = Math.round(RECT.h * DPR);
  const filDayCtx = filDayCanvas.getContext('2d');

  const filNightCanvas = document.createElement('canvas');
  filNightCanvas.width = Math.round(RECT.w * DPR);
  filNightCanvas.height = Math.round(RECT.h * DPR);
  const filNightCtx = filNightCanvas.getContext('2d');

  function bakeVectorFilaments(targetCtx, rgbStr) {
    targetCtx.setTransform(DPR, 0, 0, DPR, 0, 0);
    targetCtx.clearRect(0, 0, RECT.w, RECT.h);
    targetCtx.lineCap = 'round';
    targetCtx.lineJoin = 'round';
    for (const f of CANON_FILAMENTS) {
      const p0 = [f.p0[0] - RECT.x, f.p0[1] - RECT.y];
      const p1 = [f.p1[0] - RECT.x, f.p1[1] - RECT.y];
      const p2 = [f.p2[0] - RECT.x, f.p2[1] - RECT.y];
      const p3 = [f.p3[0] - RECT.x, f.p3[1] - RECT.y];
      strokeTaperedFilament(targetCtx, p0, p1, p2, p3, f.w, f.a, rgbStr, 42);
    }
  }
  bakeVectorFilaments(filDayCtx, '76, 72, 66');
  bakeVectorFilaments(filNightCtx, '214, 228, 246');

  let assetsReady = false;
  let isNight = false;
  let active = false;

  // 3 spring-damped staggered mist-blobs for fluid painterly mouse-drift reveal
  const trails = [
    { x: 1088, y: 378, vx: 0, vy: 0, k: 8.2, rx: 185, ry: 275, w: 1.00 },
    { x: 1088, y: 378, vx: 0, vy: 0, k: 4.1, rx: 204, ry: 300, w: 0.80 },
    { x: 1088, y: 378, vx: 0, vy: 0, k: 2.1, rx: 222, ry: 326, w: 0.60 }
  ];

  let pointerX = 1088;
  let pointerY = 378;
  let pxNorm = 0;
  let pyNorm = 0;
  let pointerInRightZone = false;
  let revealEnergy = 0; // 0 = pure quiet 14.5% pencil filaments; 1 = full 3-layer parallax silk-mist + filaments + pearl stream!
  let simTime = 0;

  async function initAssets() {
    await Promise.all([
      pencilImgEl.decode ? pencilImgEl.decode().catch(() => {}) : Promise.resolve(),
      bodyImgEl.decode ? bodyImgEl.decode().catch(() => {}) : Promise.resolve()
    ]);

    // Pre-tint Night calligraphic wispy side-strokes (cool moonlight silver graphite)
    nightPencilCtx.clearRect(0, 0, RECT.w, RECT.h);
    nightPencilCtx.drawImage(pencilImgEl, 0, 0, RECT.w, RECT.h);
    nightPencilCtx.globalCompositeOperation = 'source-in';
    nightPencilCtx.fillStyle = '#CFDDF0';
    nightPencilCtx.fillRect(0, 0, RECT.w, RECT.h);
    nightPencilCtx.globalCompositeOperation = 'source-over';

    // Pre-transform Layer-1 Dissolved Silk-Mist for Night charcoal paper:
    // Translucent moonlight silver organza (bright silky veil creases, airy mist core, zero flat opaque blocks!)
    nightSilkCtx.clearRect(0, 0, RECT.w, RECT.h);
    nightSilkCtx.drawImage(bodyImgEl, 0, 0, RECT.w, RECT.h);
    const ns = nightSilkCtx.getImageData(0, 0, RECT.w, RECT.h);
    const d = ns.data;
    for (let i = 0; i < d.length; i += 4) {
      if (d[i + 3] === 0) continue;
      // Day ink fold edges are darker (~155) and mist interiors lighter (~246);
      // Invert ridge contrast gracefully so silk fold crests gleam silver-moonlight on dark charcoal!
      const gNorm = clamp((d[i] - 148) / 102, 0, 1);
      const edgeGleam = 1.0 - gNorm;
      const nl = 148 + edgeGleam * 94;
      d[i]     = Math.round(clamp(nl * 0.90, 0, 255));
      d[i + 1] = Math.round(clamp(nl * 0.96, 0, 255));
      d[i + 2] = Math.round(clamp(nl * 1.05, 0, 255));
      d[i + 3] = Math.round(clamp(d[i + 3] * 0.84, 0, 255));
    }
    nightSilkCtx.putImageData(ns, 0, 0);

    assetsReady = true;
    render();
  }

  function setNight(night) {
    isNight = Boolean(night);
    render();
  }

  function setActive(flag) {
    active = Boolean(flag);
    if (!active) {
      pointerInRightZone = false;
      revealEnergy = 0;
    }
    render();
  }

  function onPointerMoveStage(sx, sy) {
    pointerX = sx;
    pointerY = sy;
    pointerInRightZone = sx >= 760 && sx <= 1340 && sy >= 24 && sy <= 734;
  }

  function onPointerLeave() {
    pointerInRightZone = false;
  }

  function setDeterministicDrift({ sx = 1096, sy = 378, energy = 0.0 } = {}) {
    pointerX = sx;
    pointerY = sy;
    pxNorm = clamp((sx - 1088) / 220, -1, 1);
    pyNorm = clamp((sy - 378) / 310, -1, 1);
    pointerInRightZone = energy > 0.01;
    revealEnergy = clamp(energy, 0, 1);
    // Flowing diagonal calligraphic comet trail hugging the right S-arc
    trails[0].x = sx;       trails[0].y = sy;        trails[0].vx = 24;  trails[0].vy = 48;
    trails[1].x = sx - 24;  trails[1].y = sy - 118;  trails[1].vx = 18;  trails[1].vy = 36;
    trails[2].x = sx - 16;  trails[2].y = sy + 126;  trails[2].vx = -14; trails[2].vy = 32;
    render();
  }

  function step(dt) {
    if (!active) return false;
    simTime += dt;
    let moving = false;

    const targetEnergy = pointerInRightZone ? 1.0 : 0.0;
    const dE = targetEnergy - revealEnergy;
    if (Math.abs(dE) > 0.0025) {
      // Smooth ~0.42s rise on hover; tranquil 1.8s breathing decay back to quiet resting pencil filaments!
      const tau = dE > 0 ? 0.22 : 0.62;
      revealEnergy += dE * (1 - Math.exp(-dt / tau));
      moving = true;
    } else {
      revealEnergy = targetEnergy;
    }

    // Smooth micro-parallax pointer vector
    const tPx = pointerInRightZone ? clamp((pointerX - 1088) / 220, -1, 1) : 0;
    const tPy = pointerInRightZone ? clamp((pointerY - 378) / 310, -1, 1) : 0;
    const pLerp = 1 - Math.exp(-5.0 * dt);
    if (Math.abs(tPx - pxNorm) > 0.002 || Math.abs(tPy - pyNorm) > 0.002) {
      pxNorm += (tPx - pxNorm) * pLerp;
      pyNorm += (tPy - pyNorm) * pLerp;
      moving = true;
    }

    // Update 3 staggered spring-damped mist blobs
    for (let i = 0; i < trails.length; i++) {
      const tr = trails[i];
      const tx = i === 0 ? pointerX : trails[i - 1].x;
      const ty = i === 0 ? pointerY : trails[i - 1].y;
      const dx = tx - tr.x;
      const dy = ty - tr.y;
      if (Math.hypot(dx, dy) > 0.35) {
        const lerp = 1 - Math.exp(-tr.k * dt);
        tr.vx = (dx * lerp) / Math.max(dt, 0.008);
        tr.vy = (dy * lerp) / Math.max(dt, 0.008);
        tr.x += dx * lerp;
        tr.y += dy * lerp;
        moving = true;
      } else {
        tr.vx *= 0.7;
        tr.vy *= 0.7;
      }
    }

    render();
    // Keep alive while moving or glowing (for soft mote breathing); sleep cleanly at rest (0% idle GPU!)
    return moving || revealEnergy > 0.003;
  }

  function buildDriftMask(dxShift, dyShift) {
    maskCtx.clearRect(0, 0, RECT.w, RECT.h);
    for (let i = 0; i < trails.length; i++) {
      const tr = trails[i];
      const lx = tr.x - RECT.x - dxShift;
      const ly = tr.y - RECT.y - dyShift;
      const speed = Math.hypot(tr.vx, tr.vy);
      const angle = speed > 15 ? Math.atan2(tr.vy, tr.vx) : -0.14;
      const stretch = 1 + clamp(speed / 950, 0, 0.34);

      maskCtx.save();
      maskCtx.translate(lx, ly);
      maskCtx.rotate(angle);
      maskCtx.scale(stretch, 1 / Math.sqrt(stretch));

      const rad = tr.ry;
      const rg = maskCtx.createRadialGradient(0, 0, rad * 0.08, 0, 0, rad);
      const peakA = clamp(revealEnergy * tr.w * 0.96, 0, 1);
      rg.addColorStop(0.00, `rgba(255,255,255,${peakA.toFixed(3)})`);
      rg.addColorStop(0.48, `rgba(255,255,255,${(peakA * 0.82).toFixed(3)})`);
      rg.addColorStop(0.78, `rgba(255,255,255,${(peakA * 0.34).toFixed(3)})`);
      rg.addColorStop(1.00, 'rgba(255,255,255,0)');

      maskCtx.fillStyle = rg;
      maskCtx.beginPath();
      maskCtx.ellipse(0, 0, tr.rx, tr.ry, 0, 0, Math.PI * 2);
      maskCtx.fill();
      maskCtx.restore();
    }
  }

  function render() {
    ctx.setTransform(DPR, 0, 0, DPR, 0, 0);
    ctx.clearRect(0, 0, STAGE_W, STAGE_H);
    if (!assetsReady) return;

    const pencilSrc = isNight ? nightPencilCanvas : pencilImgEl;
    const filSrc = isNight ? filNightCanvas : filDayCanvas;
    const silkSrc = isNight ? nightSilkCanvas : bodyImgEl;

    // 3-layer micro-parallax offsets: Deep Silk (-3.5px), Mid Filaments (0px), Front Pearl Stream (+2.5px)
    const p1x = -3.5 * pxNorm * revealEnergy;
    const p1y = -2.4 * pyNorm * revealEnergy;
    const p3x =  2.5 * pxNorm * revealEnergy;
    const p3y =  1.8 * pyNorm * revealEnergy;

    // =========================================================================
    // RESTING BASELINE: Quiet 14.5% Hand-Drawn Canon Filaments (Layer 2 at rest!)
    // Clean, sparse, airy silver-graphite contour when mouse is away from right arc.
    // =========================================================================
    ctx.save();
    const restAlpha = isNight ? 0.165 : 0.145;
    const quietFade = 1 - revealEnergy * 0.25;
    ctx.globalAlpha = restAlpha * quietFade;
    ctx.drawImage(filSrc, RECT.x, RECT.y, RECT.w, RECT.h);
    ctx.globalAlpha = restAlpha * 0.42 * quietFade;
    ctx.drawImage(pencilSrc, RECT.x, RECT.y, RECT.w, RECT.h);
    ctx.restore();

    if (revealEnergy <= 0.004) return;

    // Soft ambient warm champagne / moonlight radiance lifting the right arc subtly behind Layer 1
    ctx.save();
    for (let i = 0; i < 2; i++) {
      const tr = trails[i];
      const rad = i === 0 ? 250 : 300;
      const gGlow = ctx.createRadialGradient(tr.x + p3x * 0.5, tr.y + p3y * 0.5, 10, tr.x + p3x * 0.5, tr.y + p3y * 0.5, rad);
      const e = revealEnergy * (i === 0 ? 1.0 : 0.65);
      if (isNight) {
        gGlow.addColorStop(0.00, `rgba(210, 234, 255, ${(0.20 * e).toFixed(3)})`);
        gGlow.addColorStop(0.45, `rgba(156, 200, 246, ${(0.10 * e).toFixed(3)})`);
        gGlow.addColorStop(1.00, 'rgba(0, 0, 0, 0)');
      } else {
        gGlow.addColorStop(0.00, `rgba(255, 249, 234, ${(0.76 * e).toFixed(3)})`);
        gGlow.addColorStop(0.42, `rgba(255, 244, 222, ${(0.44 * e).toFixed(3)})`);
        gGlow.addColorStop(0.75, `rgba(244, 246, 252, ${(0.14 * e).toFixed(3)})`);
        gGlow.addColorStop(1.00, 'rgba(255, 255, 255, 0)');
      }
      ctx.fillStyle = gGlow;
      ctx.beginPath();
      ctx.arc(tr.x + p3x * 0.5, tr.y + p3y * 0.5, rad, 0, Math.PI * 2);
      ctx.fill();
    }
    ctx.restore();

    // =========================================================================
    // LAYER 1 (Deep, parallax -3.5px): Dissolved Gossamer Silk-Mist (Zero cotton swabs!)
    // =========================================================================
    buildDriftMask(p1x, p1y);
    layerCtx.setTransform(1, 0, 0, 1, 0, 0);
    layerCtx.clearRect(0, 0, layerBuf.width, layerBuf.height);
    layerCtx.globalCompositeOperation = 'source-over';
    layerCtx.drawImage(silkSrc, 0, 0, layerBuf.width, layerBuf.height);
    layerCtx.globalCompositeOperation = 'destination-in';
    layerCtx.drawImage(maskCanvas, 0, 0, layerBuf.width, layerBuf.height);
    layerCtx.globalCompositeOperation = 'source-over';

    ctx.save();
    const silkBreathY = Math.sin(simTime * 1.15) * 1.4 * revealEnergy;
    ctx.globalAlpha = isNight ? 0.84 : 0.88;
    ctx.drawImage(layerBuf, RECT.x + p1x, RECT.y + p1y + silkBreathY, RECT.w, RECT.h);
    ctx.restore();

    // =========================================================================
    // LAYER 2 (Mid, parallax 0px): Hand-Drawn Canon Filaments (rises to ~58%-62% on drift!)
    // =========================================================================
    buildDriftMask(0, 0);
    layerCtx.setTransform(1, 0, 0, 1, 0, 0);
    layerCtx.clearRect(0, 0, layerBuf.width, layerBuf.height);
    layerCtx.globalCompositeOperation = 'source-over';
    // Gentle cropped calligraphic wispy side-shading (delicate hand-drawn breath) + crisp calligraphic filaments
    layerCtx.globalAlpha = isNight ? 0.34 : 0.30;
    layerCtx.drawImage(pencilSrc, 0, 0, layerBuf.width, layerBuf.height);
    layerCtx.globalAlpha = 1.0;
    layerCtx.drawImage(filSrc, 0, 0, layerBuf.width, layerBuf.height);
    layerCtx.globalCompositeOperation = 'destination-in';
    layerCtx.drawImage(maskCanvas, 0, 0, layerBuf.width, layerBuf.height);
    layerCtx.globalCompositeOperation = 'source-over';

    ctx.save();
    ctx.globalAlpha = (isNight ? 0.66 : 0.65) * revealEnergy;
    ctx.drawImage(layerBuf, RECT.x, RECT.y, RECT.w, RECT.h);
    ctx.restore();

    // =========================================================================
    // LAYER 3 (Front, parallax +2.5px): Pearl Caustic Stream & 20 Dissolved Light Motes
    // =========================================================================
    buildDriftMask(p3x, p3y);
    layerCtx.setTransform(DPR, 0, 0, DPR, 0, 0);
    layerCtx.clearRect(0, 0, RECT.w, RECT.h);
    layerCtx.globalCompositeOperation = 'source-over';
    layerCtx.lineCap = 'round';
    layerCtx.lineJoin = 'round';

    // 3A. Two intertwining soft-focus luminous Pearl Caustic Ribbons gliding down the spine
    for (const stream of PEARL_STREAMS) {
      const localPts = stream.pts.map(([sx, sy], idx) => {
        const wave = Math.sin(simTime * 0.9 + stream.phase + idx * 0.65) * 2.2 * revealEnergy;
        return [sx - RECT.x + wave, sy - RECT.y];
      });

      // Wide outer champagne-pearl / moonlight caustic bloom
      layerCtx.save();
      drawSmoothPolyline(layerCtx, localPts);
      layerCtx.lineWidth = stream.bloomW;
      layerCtx.strokeStyle = isNight
        ? 'rgba(176, 218, 255, 0.20)'
        : 'rgba(255, 240, 206, 0.42)';
      layerCtx.filter = 'blur(9px)';
      layerCtx.stroke();
      layerCtx.restore();

      // Mid silky luminous pearl band
      layerCtx.save();
      drawSmoothPolyline(layerCtx, localPts);
      layerCtx.lineWidth = stream.coreW * 2.1;
      layerCtx.strokeStyle = isNight
        ? 'rgba(218, 238, 255, 0.36)'
        : 'rgba(255, 248, 228, 0.68)';
      layerCtx.filter = 'blur(4px)';
      layerCtx.stroke();
      layerCtx.restore();

      // Inner razor-soft incandescent pearl filament core
      layerCtx.save();
      drawSmoothPolyline(layerCtx, localPts);
      layerCtx.lineWidth = stream.coreW * 0.72;
      layerCtx.strokeStyle = isNight
        ? 'rgba(240, 248, 255, 0.62)'
        : 'rgba(255, 253, 244, 0.86)';
      layerCtx.filter = 'blur(1.5px)';
      layerCtx.stroke();
      layerCtx.restore();
    }

    // 3B. 20 Soft-Focus Dissolved Bokeh Light Motes (r = 1.2..3.2px, crisp jewel-like pearl core + champagne halo!)
    for (const m of DISSOLVED_MOTES) {
      const mx = (m.x - RECT.x) + Math.sin(simTime * m.spd + m.ph) * m.ampX;
      const my = (m.y - RECT.y) + Math.cos(simTime * (m.spd * 0.82) + m.ph * 1.3) * m.ampY;
      const breath = 0.72 + 0.28 * Math.sin(simTime * (m.spd * 1.6) + m.ph * 2.0);
      const outerR = m.r * 3.6;
      const mg = layerCtx.createRadialGradient(mx, my, 0, mx, my, outerR);

      if (isNight) {
        mg.addColorStop(0.00, `rgba(250, 253, 255, ${(0.96 * breath).toFixed(3)})`);
        mg.addColorStop(0.28, `rgba(202, 232, 255, ${(0.62 * breath).toFixed(3)})`);
        mg.addColorStop(1.00, 'rgba(150, 200, 255, 0)');
      } else {
        // Pure incandescent pearl-white star core with warm champagne soft bokeh halo so motes visibly twinkle over silver silk!
        mg.addColorStop(0.00, `rgba(255, 255, 255, ${(1.00 * breath).toFixed(3)})`);
        mg.addColorStop(0.26, `rgba(255, 250, 232, ${(0.92 * breath).toFixed(3)})`);
        mg.addColorStop(0.54, `rgba(255, 230, 174, ${(0.48 * breath).toFixed(3)})`);
        mg.addColorStop(1.00, 'rgba(255, 236, 194, 0)');
      }

      layerCtx.fillStyle = mg;
      layerCtx.beginPath();
      layerCtx.arc(mx, my, outerR, 0, Math.PI * 2);
      layerCtx.fill();
    }

    // Apply drifting mist mask to Layer 3
    layerCtx.setTransform(1, 0, 0, 1, 0, 0);
    layerCtx.globalCompositeOperation = 'destination-in';
    layerCtx.drawImage(maskCanvas, 0, 0, layerBuf.width, layerBuf.height);
    layerCtx.globalCompositeOperation = 'source-over';

    ctx.save();
    ctx.globalCompositeOperation = isNight ? 'screen' : 'source-over';
    ctx.globalAlpha = (isNight ? 0.90 : 0.94) * revealEnergy;
    ctx.drawImage(layerBuf, RECT.x + p3x, RECT.y + p3y, RECT.w, RECT.h);
    ctx.restore();
  }

  return {
    initAssets,
    setNight,
    setActive,
    onPointerMoveStage,
    onPointerLeave,
    setDeterministicDrift,
    step,
    render,
    getState() {
      return {
        assetsReady,
        active,
        layers: 3,
        parallaxPx: { layer1: -3.5, layer2: 0, layer3: 2.5 },
        filamentCount: CANON_FILAMENTS.length,
        moteCount: DISSOLVED_MOTES.length,
        revealEnergy: Number(revealEnergy.toFixed(3)),
        pointerInRightZone
      };
    }
  };
}
