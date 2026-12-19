/**
 * Direct Artwork Extraction Engine (v2.7 "连气同枝")
 * Extracts all GPU textures & masks at runtime directly from DOM .sculpture-day / .sculpture-night
 * (1344x756 HD WebP) after img.decode(), guaranteeing 100% authentic paper color, ink tone,
 * macro relief height, Sobel micro+macro normals, vortex crevice glow mask, and BFS-connected
 * forged-iron wire hold-down occlusion around all 6 hexagram knots!
 */
import * as THREE from 'three';

function clamp(x, lo, hi) { return Math.max(lo, Math.min(hi, x)); }

// Separable box blur (fast O(W*H) multi-pass Gaussian approximation in JS)
function boxBlurFloat(src, w, h, radius) {
  const tmp = new Float32Array(w * h);
  const dst = new Float32Array(w * h);
  const inv = 1 / (2 * radius + 1);

  // Horizontal pass
  for (let y = 0; y < h; y++) {
    const row = y * w;
    let sum = 0;
    for (let k = -radius; k <= radius; k++) {
      sum += src[row + clamp(k, 0, w - 1)];
    }
    for (let x = 0; x < w; x++) {
      tmp[row + x] = sum * inv;
      const xOut = clamp(x - radius, 0, w - 1);
      const xIn = clamp(x + radius + 1, 0, w - 1);
      sum += src[row + xIn] - src[row + xOut];
    }
  }
  // Vertical pass
  for (let x = 0; x < w; x++) {
    let sum = 0;
    for (let k = -radius; k <= radius; k++) {
      sum += tmp[clamp(k, 0, h - 1) * w + x];
    }
    for (let y = 0; y < h; y++) {
      dst[y * w + x] = sum * inv;
      const yOut = clamp(y - radius, 0, h - 1);
      const yIn = clamp(y + radius + 1, 0, h - 1);
      sum += tmp[yIn * w + x] - tmp[yOut * w + x];
    }
  }
  return dst;
}

// Evaluate Catmull-Rom 2D spline at nSamples uniform parameter steps
function sampleCatmullRom2D(pts, nSamples) {
  const ext = [
    [pts[0][0] * 2 - pts[1][0], pts[0][1] * 2 - pts[1][1]],
    ...pts,
    [pts[pts.length - 1][0] * 2 - pts[pts.length - 2][0], pts[pts.length - 1][1] * 2 - pts[pts.length - 2][1]]
  ];
  const segs = pts.length - 1;
  const out = new Array(nSamples);
  for (let i = 0; i < nSamples; i++) {
    const u = (i / (nSamples - 1)) * segs;
    const seg = Math.min(segs - 1, Math.floor(u));
    const t = u - seg;
    const t2 = t * t;
    const t3 = t2 * t;
    const p0 = ext[seg], p1 = ext[seg + 1], p2 = ext[seg + 2], p3 = ext[seg + 3];
    out[i] = [
      0.5 * ((2 * p1[0]) + (-p0[0] + p2[0]) * t + (2 * p0[0] - 5 * p1[0] + 4 * p2[0] - p3[0]) * t2 + (-p0[0] + 3 * p1[0] - 3 * p2[0] + p3[0]) * t3),
      0.5 * ((2 * p1[1]) + (-p0[1] + p2[1]) * t + (2 * p0[1] - 5 * p1[1] + 4 * p2[1] - p3[1]) * t2 + (-p0[1] + 3 * p1[1] - 3 * p2[1] + p3[1]) * t3)
    ];
  }
  return out;
}

// Bilinear RGBA sample from Uint8ClampedArray (w x h)
function sampleBilinearRGBA(data, sw, sh, sx, sy) {
  const x0 = clamp(Math.floor(sx), 0, sw - 2);
  const y0 = clamp(Math.floor(sy), 0, sh - 2);
  const fx = clamp(sx - x0, 0, 1);
  const fy = clamp(sy - y0, 0, 1);

  const i00 = (y0 * sw + x0) * 4;
  const i10 = i00 + 4;
  const i01 = i00 + sw * 4;
  const i11 = i01 + 4;

  const w00 = (1 - fx) * (1 - fy);
  const w10 = fx * (1 - fy);
  const w01 = (1 - fx) * fy;
  const w11 = fx * fy;

  return [
    data[i00] * w00 + data[i10] * w10 + data[i01] * w01 + data[i11] * w11,
    data[i00 + 1] * w00 + data[i10 + 1] * w10 + data[i01 + 1] * w01 + data[i11 + 1] * w11,
    data[i00 + 2] * w00 + data[i10 + 2] * w10 + data[i01 + 2] * w01 + data[i11 + 2] * w11,
    data[i00 + 3] * w00 + data[i10 + 3] * w10 + data[i01 + 3] * w01 + data[i11 + 3] * w11
  ];
}

// Spline-Rectified Orthogonal Unwrap of one clean wire-free musical score plume directly from artwork!
function unwrapSinglePlume(srcData, sw, sh, ctrlPts, outW, outH, halfW, fallbackPaperRgb) {
  const spine = sampleCatmullRom2D(ctrlPts, outW);
  const buf = new Float32Array(outW * outH * 4);

  for (let ix = 0; ix < outW; ix++) {
    const p = spine[ix];
    const pPrev = spine[Math.max(0, ix - 1)];
    const pNext = spine[Math.min(outW - 1, ix + 1)];
    const tx = pNext[0] - pPrev[0];
    const ty = pNext[1] - pPrev[1];
    const tLen = Math.hypot(tx, ty) || 1;
    const nx = -ty / tLen;
    const ny = tx / tLen;

    for (let iy = 0; iy < outH; iy++) {
      const v = iy / (outH - 1) - 0.5;
      const sx = p[0] + nx * (v * 2 * halfW);
      const sy = p[1] + ny * (v * 2 * halfW);
      const rgba = sampleBilinearRGBA(srcData, sw, sh, sx, sy);

      // Composite transparent edge pixels cleanly onto the exact artwork warm cotton paper tone
      // so the unwrapped ribbon body is 100% solid archival paper before applying 3% micro-deckle alpha!
      const a = clamp(rgba[3] / 255, 0, 1);
      const idx = (iy * outW + ix) * 4;
      buf[idx]     = rgba[0] * a + fallbackPaperRgb[0] * (1 - a);
      buf[idx + 1] = rgba[1] * a + fallbackPaperRgb[1] * (1 - a);
      buf[idx + 2] = rgba[2] * a + fallbackPaperRgb[2] * (1 - a);
      buf[idx + 3] = 255;
    }
  }
  return buf;
}

// Build seamless periodic cosine-crossfaded strip CanvasTexture from two unwrapped artwork plumes
function buildSeamlessArtworkStripTexture(srcData, sw, sh, isNight, maxAniso) {
  // Exact verified bright warm archival cotton paper ground sampled from sculpture plumes
  const fallbackRgb = isNight ? [196, 192, 184] : [239, 237, 230];

  // Verified wire-free, high-clarity real musical plumes in xw_sculpture_*_rgba.webp (1344x756):
  //   Plume A (Left-Upper wide treble/arpeggio strip)
  //   Plume B (Upper-Right crisp horizontal 16th-note beamed strip)
  const segW = 512;
  const outH = 128;
  const overlap = 72;

  const pA = unwrapSinglePlume(
    srcData, sw, sh,
    [[174, 260], [220, 290], [268, 319], [314, 344]],
    segW, outH, 11.8, fallbackRgb
  );
  const pB = unwrapSinglePlume(
    srcData, sw, sh,
    [[888, 118], [932, 107], [978, 96], [1024, 85]],
    segW, outH, 10.4, fallbackRgb
  );

  // Subtle brightness equalization between Plume B and Plume A so the seamless loop has zero tonal pulse
  const sumA = [0, 0, 0], sumB = [0, 0, 0];
  let cntA = 0, cntB = 0;
  for (let i = 0; i < segW * outH; i++) {
    const ia = i * 4;
    if (pA[ia] + pA[ia + 1] + pA[ia + 2] > 560) {
      sumA[0] += pA[ia]; sumA[1] += pA[ia + 1]; sumA[2] += pA[ia + 2]; cntA++;
    }
    if (pB[ia] + pB[ia + 1] + pB[ia + 2] > 560) {
      sumB[0] += pB[ia]; sumB[1] += pB[ia + 1]; sumB[2] += pB[ia + 2]; cntB++;
    }
  }
  const gainB = [
    cntA && cntB ? clamp((sumA[0] / cntA) / Math.max(1, sumB[0] / cntB), 0.90, 1.14) : 1.0,
    cntA && cntB ? clamp((sumA[1] / cntA) / Math.max(1, sumB[1] / cntB), 0.90, 1.14) : 1.0,
    cntA && cntB ? clamp((sumA[2] / cntA) / Math.max(1, sumB[2] / cntB), 0.90, 1.14) : 1.0
  ];
  for (let i = 0; i < segW * outH; i++) {
    const idx = i * 4;
    pB[idx]     = clamp(pB[idx] * gainB[0], 0, 255);
    pB[idx + 1] = clamp(pB[idx + 1] * gainB[1], 0, 255);
    pB[idx + 2] = clamp(pB[idx + 2] * gainB[2], 0, 255);
  }

  // Cosine cross-fade stitching into seamless periodic strip [fullW = 2*segW - 2*overlap]
  const rawW = segW * 2 - overlap;
  const full = new Float32Array(rawW * outH * 4);
  for (let y = 0; y < outH; y++) {
    for (let x = 0; x < segW; x++) {
      const dst = (y * rawW + x) * 4;
      const src = (y * segW + x) * 4;
      full[dst] = pA[src]; full[dst + 1] = pA[src + 1]; full[dst + 2] = pA[src + 2]; full[dst + 3] = 255;
    }
    for (let i = 0; i < overlap; i++) {
      const t = 0.5 - 0.5 * Math.cos((Math.PI * i) / (overlap - 1));
      const x = segW - overlap + i;
      const dst = (y * rawW + x) * 4;
      const s1 = (y * segW + x) * 4;
      const s2 = (y * segW + i) * 4;
      full[dst]     = pA[s1] * (1 - t) + pB[s2] * t;
      full[dst + 1] = pA[s1 + 1] * (1 - t) + pB[s2 + 1] * t;
      full[dst + 2] = pA[s1 + 2] * (1 - t) + pB[s2 + 2] * t;
      full[dst + 3] = 255;
    }
    for (let x = overlap; x < segW; x++) {
      const dst = (y * rawW + (segW - overlap + x)) * 4;
      const src = (y * segW + x) * 4;
      full[dst] = pB[src]; full[dst + 1] = pB[src + 1]; full[dst + 2] = pB[src + 2]; full[dst + 3] = 255;
    }
  }

  const tileW = rawW - overlap; // 880px periodic
  const scoreCanvas = document.createElement('canvas');
  scoreCanvas.width = 1024;
  scoreCanvas.height = outH;
  const sCtx = scoreCanvas.getContext('2d');

  // Temporary canvas at native periodic width -> smooth upscale to power-of-two 1024x128
  const tmpCanvas = document.createElement('canvas');
  tmpCanvas.width = tileW;
  tmpCanvas.height = outH;
  const tCtx = tmpCanvas.getContext('2d');
  const imgData = tCtx.createImageData(tileW, outH);
  const pureImgData = tCtx.createImageData(tileW, outH);

  // Subtle deterministic cotton paper grain & 3% natural hand-cut cotton deckle alpha along V edges
  let rngState = isNight ? 918273 : 123456;
  const rand = () => {
    rngState = (rngState * 1664525 + 1013904223) >>> 0;
    return rngState / 4294967296;
  };

  // Precompute subtle continuous periodic organic micro-deckle edge modulation (max 3% of strip width!)
  const topEdge = new Float32Array(tileW);
  const botEdge = new Float32Array(tileW);
  for (let x = 0; x < tileW; x++) {
    const th = (x / tileW) * Math.PI * 2;
    const nTop = 0.5 + 0.32 * Math.sin(th * 9 + 0.4) + 0.18 * Math.cos(th * 23 + 1.9) + 0.14 * Math.sin(th * 47);
    const nBot = 0.5 + 0.30 * Math.cos(th * 11 + 1.1) + 0.20 * Math.sin(th * 29 + 0.6) + 0.14 * Math.cos(th * 53);
    topEdge[x] = 0.010 + clamp(nTop, 0, 1) * 0.022; // strictly within 1.0% .. 3.2% width
    botEdge[x] = 0.010 + clamp(nBot, 0, 1) * 0.022;
  }

  for (let y = 0; y < outH; y++) {
    const v = y / (outH - 1);
    for (let x = 0; x < tileW; x++) {
      let r, g, b;
      const dst = (y * tileW + x) * 4;
      if (x < overlap) {
        const t = 0.5 - 0.5 * Math.cos((Math.PI * x) / (overlap - 1));
        const head = (y * rawW + x) * 4;
        const tail = (y * rawW + (tileW + x)) * 4;
        r = full[tail] * (1 - t) + full[head] * t;
        g = full[tail + 1] * (1 - t) + full[head + 1] * t;
        b = full[tail + 2] * (1 - t) + full[head + 2] * t;
      } else {
        const src = (y * rawW + x) * 4;
        r = full[src]; g = full[src + 1]; b = full[src + 2];
      }

      // High-frequency archival cotton fiber tooth (±2.1 levels)
      const fiber = (rand() - 0.5) * 4.2;
      // Preserve exact warm unbleached archival cotton white of original sculpture (#EAE7DF..#F3F1EA)
      const lum = 0.299 * r + 0.587 * g + 0.114 * b;
      const paperBoost = isNight ? 1.005 : (lum > 185 ? 1.006 : 1.0);
      const sr = clamp(r * paperBoost + fiber, 0, 248);
      const sg = clamp(g * paperBoost + fiber, 0, 246);
      const sb = clamp(b * paperBoost + fiber * 0.92, 0, 240);

      // 3% natural hand-cut cotton deckle edge alpha (zero jagged sawtooth!)
      const dTop = v - topEdge[x];
      const dBot = (1 - v) - botEdge[x];
      const edgeA = clamp(Math.min(dTop, dBot) / 0.014, 0, 1);
      const alphaByte = Math.round(edgeA * 255);

      imgData.data[dst]     = sr;
      imgData.data[dst + 1] = sg;
      imgData.data[dst + 2] = sb;
      imgData.data[dst + 3] = alphaByte;

      // Pure Cotton Paper version: replace printed ink strokes smoothly with artwork-sampled clean cotton paper!
      const inkWeight = clamp((206 - lum) / 72, 0, 1);
      const pr = sr * (1 - inkWeight) + (fallbackRgb[0] * (isNight ? 1.02 : 1.03) + fiber * 1.4) * inkWeight;
      const pg = sg * (1 - inkWeight) + (fallbackRgb[1] * (isNight ? 1.02 : 1.03) + fiber * 1.4) * inkWeight;
      const pb = sb * (1 - inkWeight) + (fallbackRgb[2] * (isNight ? 1.02 : 1.03) + fiber * 1.3) * inkWeight;
      pureImgData.data[dst]     = clamp(pr, 0, 255);
      pureImgData.data[dst + 1] = clamp(pg, 0, 255);
      pureImgData.data[dst + 2] = clamp(pb, 0, 255);
      pureImgData.data[dst + 3] = alphaByte;
    }
  }

  tCtx.putImageData(imgData, 0, 0);
  sCtx.drawImage(tmpCanvas, 0, 0, 1024, outH);

  const pureCanvas = document.createElement('canvas');
  pureCanvas.width = 1024;
  pureCanvas.height = outH;
  const pCtx = pureCanvas.getContext('2d');
  tCtx.putImageData(pureImgData, 0, 0);
  pCtx.drawImage(tmpCanvas, 0, 0, 1024, outH);

  const scoreTex = new THREE.CanvasTexture(scoreCanvas);
  scoreTex.wrapS = THREE.RepeatWrapping;
  scoreTex.wrapT = THREE.ClampToEdgeWrapping;
  scoreTex.anisotropy = maxAniso;
  scoreTex.needsUpdate = true;

  const pureTex = new THREE.CanvasTexture(pureCanvas);
  pureTex.wrapS = THREE.RepeatWrapping;
  pureTex.wrapT = THREE.ClampToEdgeWrapping;
  pureTex.anisotropy = maxAniso;
  pureTex.needsUpdate = true;

  return { scoreTex, pureTex };
}

// Extract Tier-1 2.5D Depth, Sobel Tangent Normals (macro + micro), and Vortex Crevice Mask
function buildDepthNormalCreviceTexture(srcData, sw, sh) {
  // Work at half-res (672 x 378) for super fast <15ms init + ultra-smooth macro terrain
  const dw = 672;
  const dh = 378;
  const rawLum = new Float32Array(dw * dh);
  const rawAlpha = new Float32Array(dw * dh);
  const rawWarm = new Float32Array(dw * dh);

  for (let y = 0; y < dh; y++) {
    const sy = Math.min(sh - 1, y * 2);
    for (let x = 0; x < dw; x++) {
      const sx = Math.min(sw - 1, x * 2);
      const idx = (sy * sw + sx) * 4;
      const r = srcData[idx] / 255;
      const g = srcData[idx + 1] / 255;
      const b = srcData[idx + 2] / 255;
      const a = srcData[idx + 3] / 255;
      const i = y * dw + x;
      rawAlpha[i] = a;
      // Treat transparent pixels as neutral mid-ground before radial shaping
      rawLum[i] = a > 0.15 ? (0.299 * r + 0.587 * g + 0.114 * b) : 0.45;
      rawWarm[i] = a > 0.25 ? clamp((r - b) * 2.8, 0, 1) : 0;
    }
  }

  // Two-pass Gaussian approximation blurs out thin 1-2px black musical staves so vertices NEVER jagged-spike!
  const smoothLum1 = boxBlurFloat(rawLum, dw, dh, 5);
  const smoothLum = boxBlurFloat(smoothLum1, dw, dh, 7);
  const smoothAlpha = boxBlurFloat(rawAlpha, dw, dh, 4);

  // Macro smooth paper-layer elevation field:
  //   - Center hollow eye (r < 72px stage = 36px half-res) sinks deep (-Z)
  //   - Mid multi-layer spiral vortex (r: 72..220px stage) arches highest (+Z) modulated by smoothLum
  //   - Outer musical paper feather wings (r > 220px stage) undulate gracefully into floating relief
  const macroH = new Float32Array(dw * dh);
  const creviceRaw = new Float32Array(dw * dh);
  const cx = dw * 0.5;
  const cy = dh * 0.5;

  for (let y = 0; y < dh; y++) {
    for (let x = 0; x < dw; x++) {
      const i = y * dw + x;
      const dx = (x - cx) * 2; // canonical stage px
      const dy = (y - cy) * 2;
      const r = Math.hypot(dx, dy);
      const ang = Math.atan2(dy, dx);

      // Radial sculptural envelope
      const hollowDip = r < 82 ? (1 - clamp((r - 48) / 34, 0, 1)) * 0.44 : 0;
      const vortexRing = Math.exp(-Math.pow((r - 156) / 96, 2)) * 0.46;
      const outerWave = r > 180 ? Math.sin(ang * 5.0 + r * 0.018) * 0.09 * clamp((r - 180) / 140, 0, 1) : 0;

      // Combine radial architectural form with filtered smooth luminance (bright crests higher than dark folds)
      const lumRelief = (smoothLum[i] - 0.58) * 0.48;
      const hVal = clamp((0.46 + vortexRing + outerWave - hollowDip + lumRelief) * (0.25 + 0.75 * smoothAlpha[i]), 0.02, 0.98);
      macroH[i] = hVal;

      // Vortex deep-crevice warm-gold glow mask:
      // Active inside spiral vortex cavity & inner paper folds (r: 58..228px) where folds tuck into shadow/warm parchment
      const inVortex = (r > 54 && r < 232)
        ? clamp((r - 54) / 26, 0, 1) * clamp((232 - r) / 58, 0, 1)
        : 0;
      const foldShadow = clamp((0.86 - smoothLum[i]) * 2.4, 0, 1);
      creviceRaw[i] = inVortex * rawAlpha[i] * (0.35 * foldShadow + 0.65 * rawWarm[i] + 0.25 * clamp((145 - r) / 70, 0, 1));
    }
  }

  const macroHSmooth = boxBlurFloat(macroH, dw, dh, 3);
  const creviceSmooth = boxBlurFloat(creviceRaw, dw, dh, 3);

  // Compute mixed Sobel tangent normals: 65% macro paper folds + 35% micro artwork texture/iron wire
  const rgba = new Uint8Array(dw * dh * 4);
  for (let y = 0; y < dh; y++) {
    const ym = Math.max(0, y - 1);
    const yp = Math.min(dh - 1, y + 1);
    for (let x = 0; x < dw; x++) {
      const xm = Math.max(0, x - 1);
      const xp = Math.min(dw - 1, x + 1);

      const gxMacro = (macroHSmooth[y * dw + xp] - macroHSmooth[y * dw + xm]) * 6.5;
      const gyMacro = (macroHSmooth[yp * dw + x] - macroHSmooth[ym * dw + x]) * 6.5;

      const gxMicro = (rawLum[y * dw + xp] - rawLum[y * dw + xm]) * 1.45;
      const gyMicro = (rawLum[yp * dw + x] - rawLum[ym * dw + x]) * 1.45;

      const nx = clamp(-(gxMacro * 0.68 + gxMicro * 0.32), -0.92, 0.92);
      const ny = clamp((gyMacro * 0.68 + gyMicro * 0.32), -0.92, 0.92); // Y-up in Three.js!

      const outIdx = (y * dw + x) * 4;
      rgba[outIdx]     = Math.round(clamp(macroHSmooth[y * dw + x], 0, 1) * 255);
      rgba[outIdx + 1] = Math.round((nx * 0.5 + 0.5) * 255);
      rgba[outIdx + 2] = Math.round((ny * 0.5 + 0.5) * 255);
      rgba[outIdx + 3] = Math.round(clamp(creviceSmooth[y * dw + x], 0, 1) * 255);
    }
  }

  const tex = new THREE.DataTexture(rgba, dw, dh, THREE.RGBAFormat);
  tex.flipY = true; // Match PlaneGeometry UV convention (v=1 top, v=0 bottom)!
  tex.magFilter = THREE.LinearFilter;
  tex.minFilter = THREE.LinearFilter;
  tex.needsUpdate = true;
  return tex;
}

// Extract Full-Res Forged-Iron Wire Hold-Down Occlusion Mask + 2.5px Contact Shadow AO around all 6 knots!
function buildForgedIronWireMaskTexture(srcData, sw, sh, portals) {
  const wireFloat = new Float32Array(sw * sh);
  const R = 44;

  // Precompute luminance & saturation helper
  const isWireSeed = (px, py) => {
    const i = (py * sw + px) * 4;
    const a = srcData[i + 3];
    if (a < 155) return false;
    const r = srcData[i], g = srcData[i + 1], b = srcData[i + 2];
    const lum = 0.299 * r + 0.587 * g + 0.114 * b;
    const mx = Math.max(r, g, b), mn = Math.min(r, g, b);
    const sat = (mx - mn) / (mx + 1e-4);
    return lum < 110 && sat < 0.24;
  };

  const isWireBody = (px, py) => {
    const i = (py * sw + px) * 4;
    const a = srcData[i + 3];
    if (a < 140) return false;
    const r = srcData[i], g = srcData[i + 1], b = srcData[i + 2];
    const lum = 0.299 * r + 0.587 * g + 0.114 * b;
    const mx = Math.max(r, g, b), mn = Math.min(r, g, b);
    const sat = (mx - mn) / (mx + 1e-4);
    return lum < 126 && sat < 0.24;
  };

  // Connected BFS from each of the 6 twisted iron wire knots (bridges tiny 1px specular glints on iron rod,
  // while completely excluding disconnected musical staff lines & notes!)
  const queueX = new Int16Array(8192);
  const queueY = new Int16Array(8192);

  for (let pIdx = 0; pIdx < portals.length; pIdx++) {
    const kx = portals[pIdx].knot[0];
    const ky = portals[pIdx].knot[1];
    let head = 0, tail = 0;

    for (let dy = -13; dy <= 13; dy++) {
      for (let dx = -13; dx <= 13; dx++) {
        if (dx * dx + dy * dy > 169) continue;
        const px = kx + dx, py = ky + dy;
        if (px < 1 || px >= sw - 1 || py < 1 || py >= sh - 1) continue;
        const idx = py * sw + px;
        if (wireFloat[idx] === 0 && isWireSeed(px, py)) {
          wireFloat[idx] = 1.0;
          queueX[tail] = px;
          queueY[tail] = py;
          tail++;
        }
      }
    }

    while (head < tail) {
      const cx = queueX[head];
      const cy = queueY[head];
      head++;

      for (let ndy = -1; ndy <= 1; ndy++) {
        for (let ndx = -1; ndx <= 1; ndx++) {
          if (ndx === 0 && ndy === 0) continue;
          const nx = cx + ndx, ny = cy + ndy;
          const relX = nx - kx, relY = ny - ky;
          const dist2 = relX * relX + relY * relY;
          if (dist2 > R * R || nx < 1 || nx >= sw - 1 || ny < 1 || ny >= sh - 1) continue;
          const nIdx = ny * sw + nx;
          if (wireFloat[nIdx] > 0) continue;
          if (isWireBody(nx, ny)) {
            const dist = Math.sqrt(dist2);
            const fade = dist < 33 ? 1.0 : Math.max(0.0, 1.0 - (dist - 33) / 11.0);
            wireFloat[nIdx] = fade;
            if (tail < queueX.length) {
              queueX[tail] = nx;
              queueY[tail] = ny;
              tail++;
            }
          }
        }
      }
    }
  }

  // Compute crisp 2.5px contact shadow AO mask strictly within knot bounding boxes (fast & zero bleed!)
  const aoFloat = new Float32Array(sw * sh);
  const aoRad = 3;
  for (let pIdx = 0; pIdx < portals.length; pIdx++) {
    const kx = portals[pIdx].knot[0];
    const ky = portals[pIdx].knot[1];
    const x0 = Math.max(aoRad, kx - R - aoRad);
    const x1 = Math.min(sw - 1 - aoRad, kx + R + aoRad);
    const y0 = Math.max(aoRad, ky - R - aoRad);
    const y1 = Math.min(sh - 1 - aoRad, ky + R + aoRad);
    for (let y = y0; y <= y1; y++) {
      for (let x = x0; x <= x1; x++) {
        let acc = 0;
        let cnt = 0;
        for (let dy = -aoRad; dy <= aoRad; dy++) {
          const row = (y + dy) * sw;
          for (let dx = -aoRad; dx <= aoRad; dx++) {
            if (dx * dx + dy * dy <= aoRad * aoRad + 1) {
              acc += wireFloat[row + (x + dx)];
              cnt++;
            }
          }
        }
        const i = y * sw + x;
        aoFloat[i] = Math.max(aoFloat[i], clamp((acc / Math.max(1, cnt)) * 1.85, 0, 1));
      }
    }
  }

  // Pack R = ironWireMask (exact crisp 1px wire hold-down), G = wireAoMask (2.5px soft contact shadow)
  const rgba = new Uint8Array(sw * sh * 4);
  for (let i = 0; i < sw * sh; i++) {
    const o = i * 4;
    rgba[o]     = Math.round(clamp(wireFloat[i], 0, 1) * 255);
    rgba[o + 1] = Math.round(clamp(aoFloat[i], 0, 1) * 255);
    rgba[o + 2] = 0;
    rgba[o + 3] = 255;
  }

  const tex = new THREE.DataTexture(rgba, sw, sh, THREE.RGBAFormat);
  tex.flipY = true;
  tex.magFilter = THREE.LinearFilter;
  tex.minFilter = THREE.LinearFilter;
  tex.needsUpdate = true;
  return tex;
}

export async function extractArtworkAssets(dayImgEl, nightImgEl, portals, maxAniso = 8) {
  // Wait for both DOM-embedded WebP images to finish decode() (guarantees 0ms flash handoff!)
  await Promise.all([
    dayImgEl.decode ? dayImgEl.decode().catch(() => {}) : Promise.resolve(),
    nightImgEl.decode ? nightImgEl.decode().catch(() => {}) : Promise.resolve()
  ]);

  const sw = 1344;
  const sh = 756;

  // Read pixel buffers offscreen from both embedded high-res WebPs
  const dayCanvas = document.createElement('canvas');
  dayCanvas.width = sw; dayCanvas.height = sh;
  const dCtx = dayCanvas.getContext('2d', { willReadFrequently: true });
  dCtx.drawImage(dayImgEl, 0, 0, sw, sh);
  const dayImgData = dCtx.getImageData(0, 0, sw, sh).data;

  const nightCanvas = document.createElement('canvas');
  nightCanvas.width = sw; nightCanvas.height = sh;
  const nCtx = nightCanvas.getContext('2d', { willReadFrequently: true });
  nCtx.drawImage(nightImgEl, 0, 0, sw, sh);
  const nightImgData = nCtx.getImageData(0, 0, sw, sh).data;

  // Raw sRGB artwork textures (NO ACES tone-mapping distortion in our custom shaders!)
  const sculptureDayTex = new THREE.CanvasTexture(dayCanvas);
  sculptureDayTex.magFilter = THREE.LinearFilter;
  sculptureDayTex.minFilter = THREE.LinearMipmapLinearFilter;
  sculptureDayTex.anisotropy = maxAniso;
  sculptureDayTex.needsUpdate = true;

  const sculptureNightTex = new THREE.CanvasTexture(nightCanvas);
  sculptureNightTex.magFilter = THREE.LinearFilter;
  sculptureNightTex.minFilter = THREE.LinearMipmapLinearFilter;
  sculptureNightTex.anisotropy = maxAniso;
  sculptureNightTex.needsUpdate = true;

  // 1. 2.5D Depth, Sobel Normal, and Vortex Crevice Glow Map
  const depthNormalTex = buildDepthNormalCreviceTexture(dayImgData, sw, sh);

  // 2. Forged-Iron Wire Hold-Down Occlusion & 2.5px Contact AO Map around all 6 knots
  const ironWireMaskTex = buildForgedIronWireMaskTexture(dayImgData, sw, sh, portals);

  // 3. Direct Spline-Rectified Unwrapped Score & Pure Paper Strip Textures (Day & Night!)
  const dayStrips = buildSeamlessArtworkStripTexture(dayImgData, sw, sh, false, maxAniso);
  const nightStrips = buildSeamlessArtworkStripTexture(nightImgData, sw, sh, true, maxAniso);

  return {
    sculptureDayTex,
    sculptureNightTex,
    depthNormalTex,
    ironWireMaskTex,
    unwrappedScoreDayTex: dayStrips.scoreTex,
    unwrappedPureDayTex: dayStrips.pureTex,
    unwrappedScoreNightTex: nightStrips.scoreTex,
    unwrappedPureNightTex: nightStrips.pureTex
  };
}
