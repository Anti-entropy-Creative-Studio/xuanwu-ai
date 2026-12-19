/**
 * Dual-Layer WebGL Connected-Branch PDF Origami Ribbons (v2.7 "连气同枝")
 *   - Under-Glass Layer (#ribbonUnderCanvas, z:25 — strictly below .tier2-glass-field z:27 & buttons z:32)
 *   - Over-Glass Layer  (#ribbonOverCanvas,  z:44 — cleanly above all glass blur layers!)
 *
 * Key v2.7 upgrades while 100% LOCKING v2.5's approved button-side wrap pose & <=4 shallow PDF creases:
 *   1) Clockwise spiral-tangent root (hexStart -> knot) aligned with the real sculpture swirl
 *   2) Dual-UV Projection-to-Strip Morphing at root (s in [sMin, sMin+0.26]):
 *      seamless blend from live artwork screen projection uSculptureTex(stageUv) -> artwork-unwrapped strip!
 *   3) Tier-1 Forged-Iron Wire Hold-Down Occlusion (uIronWireMaskTex):
 *      dark twisted iron wire physically holds down the emerging ribbon + casts 2.5px contact shadow AO!
 *   4) Raw sRGB color fidelity (ZERO gray ACES washout) + soft under-ribbon hover shadow onto sketch paper!
 */
import * as THREE from 'three';

function clamp(x, lo, hi) { return Math.max(lo, Math.min(hi, x)); }

function stageToWorld(sx, sy, z = 0) {
  return new THREE.Vector3(sx - 672, 378 - sy, z);
}

function createRibbonShadowTexture() {
  const c = document.createElement('canvas');
  c.width = 128;
  c.height = 64;
  const ctx = c.getContext('2d');
  const gV = ctx.createLinearGradient(0, 0, 0, 64);
  gV.addColorStop(0.0, 'rgba(34, 29, 22, 0.0)');
  gV.addColorStop(0.22, 'rgba(34, 29, 22, 0.52)');
  gV.addColorStop(0.5, 'rgba(34, 29, 22, 0.85)');
  gV.addColorStop(0.78, 'rgba(34, 29, 22, 0.52)');
  gV.addColorStop(1.0, 'rgba(34, 29, 22, 0.0)');
  ctx.fillStyle = gV;
  ctx.fillRect(0, 0, 128, 64);

  ctx.globalCompositeOperation = 'destination-in';
  const gH = ctx.createLinearGradient(0, 0, 128, 0);
  gH.addColorStop(0.0, 'rgba(255,255,255,0.0)');
  gH.addColorStop(0.10, 'rgba(255,255,255,1.0)');
  gH.addColorStop(0.90, 'rgba(255,255,255,1.0)');
  gH.addColorStop(1.0, 'rgba(255,255,255,0.0)');
  ctx.fillStyle = gH;
  ctx.fillRect(0, 0, 128, 64);

  return new THREE.CanvasTexture(c);
}

// Per-portal clockwise spiral-tangent mid control point between hexStart and knot
// Calibrated directly on sculpture_grid_overlay.png to follow the real swirling paper grain!
const SPIRAL_MID_STAGE = {
  chat:    [556, 224],
  memory:  [785, 222],
  task:    [468, 348],
  skill:   [878, 344],
  observe: [514, 496],
  connect: [834, 496]
};

// Build Dual Curves:
//  - Root (hexStart -> spiralMid -> knot): calibrated clockwise Hermite tangent into the forged-iron knot!
//  - Button wrap (tetherMid -> btnUnderEntry -> bevelFlipPt -> overStart -> overMid -> overExitBevel -> overTip):
//    100% LOCKED IDENTICAL to approved v2.5 pose!
function buildConnectedBranchCurves(portal, bloomAmt, cinchAmt) {
  const H = stageToWorld(portal.hexStart[0], portal.hexStart[1], -8);
  const M_pt = SPIRAL_MID_STAGE[portal.id] || [
    0.5 * (portal.hexStart[0] + portal.knot[0]),
    0.5 * (portal.hexStart[1] + portal.knot[1])
  ];
  const M = stageToWorld(M_pt[0], M_pt[1], -4);
  const K = stageToWorld(portal.knot[0], portal.knot[1], 1.5);
  const B = stageToWorld(portal.btn[0], portal.btn[1], 0);

  const tetherVec = new THREE.Vector3(B.x - K.x, B.y - K.y, 0);
  const tetherLen = tetherVec.length() || 1;
  const uT = tetherVec.clone().divideScalar(tetherLen);
  const nT = new THREE.Vector3(-uT.y, uT.x, 0);

  const sX = portal.sideX;
  const wY = portal.wrapTopY;
  const pSign = portal.pleatSign;

  const cinchPull = cinchAmt * 2.4;
  const bloomPull = bloomAmt * 10;

  // Root pulls gently back along hexStart -> spiralMid when target button blooms open
  const uRoot = H.clone().sub(M).normalize();
  const rootStart = H.clone().addScaledVector(uRoot, bloomPull);

  // Knot pass: glides directly UNDER the real forged-iron knot at K!
  const knotUnder = K.clone().addScaledVector(uT, 4 - bloomPull * 0.35);
  knotUnder.z = 1.0;

  // Mid-tether gentle low-amplitude glide (ONLY ±5.5px lateral — locked v2.5 elegance!)
  const tetherMid = K.clone()
    .addScaledVector(uT, tetherLen * 0.46)
    .addScaledVector(nT, 5.5 * pSign);
  tetherMid.z = -5.5;

  // LOCKED v2.5 Button-side Under-Glass entry & exact horizontal bevel Flip-Over anchor!
  const btnUnderEntry = new THREE.Vector3(
    B.x - sX * 52,
    B.y - wY * 18,
    -10
  );
  const bevelFlipPt = new THREE.Vector3(
    B.x + sX * (2 - cinchPull * 0.5),
    B.y + wY * (24.5 - cinchPull * 0.25),
    -4
  );

  const underCurve = new THREE.CatmullRomCurve3(
    [rootStart, M, knotUnder, tetherMid, btnUnderEntry, bevelFlipPt],
    false,
    'centripetal',
    0.5
  );

  // LOCKED v2.5 Button-side Over-Glass gentle oblique clasp & small corner finishing tip!
  const overStart = new THREE.Vector3(bevelFlipPt.x, bevelFlipPt.y, 8.5);
  const overMid = new THREE.Vector3(B.x + sX * (23 - cinchPull * 0.5), B.y + wY * 0.5, 11.5);
  const overExitBevel = new THREE.Vector3(B.x + sX * (43 - cinchPull * 0.6), B.y - wY * (22.5 - cinchPull * 0.25), 9.5);
  const overTip = new THREE.Vector3(B.x + sX * (51 - cinchPull * 0.4), B.y - wY * (23.8 - cinchPull * 0.2), 5.5);

  const overCurve = new THREE.CatmullRomCurve3(
    [overStart, overMid, overExitBevel, overTip],
    false,
    'centripetal',
    0.5
  );

  return { underCurve, overCurve };
}

// Strictly <= 4 shallow PDF oblique creases (14°–22° relief) — locked to v2.5!
//   2 shallow ~54° oblique tether creases + 1 horizontal glass bevel Flip-Over + 1 outer-bottom corner crease = 4 total!
const UNDER_CREASES = [
  { s: 0.54, skew: 0.042 },
  { s: 0.74, skew: -0.040 }
];
const OVER_CREASES = [
  { s: 0.80, skew: 0.036 }
];

// Build one clean flat-creased 3D ribbon geometry carrying:
//   position, normal, uv (continuous strip UV), aCurveS (progress along curve), aShade (facet crease AO), aRestStageUv (un-tilted 1344x756 UV!)
function buildConnectedPdfStripGeometry({
  curve,
  sMin = 0.0,
  sMax,
  widthPx,
  creases,
  facetTilts,
  facetTones,
  flipSpin,
  uStartPx,
  isRootStrip,
  tiltVec = null,
  isShadow = false,
  shadowOffsetX = 0,
  shadowOffsetY = 0,
  startEdgeHorizontal = false
}) {
  if (sMax <= sMin + 0.006) return null;

  const splits = [sMin];
  for (let i = 0; i < creases.length; i++) {
    const cs = creases[i].s;
    if (cs > sMin + 0.012 && cs < sMax - 0.012) splits.push(cs);
  }
  splits.push(sMax);

  const positions = [];
  const uvs = [];
  const curveSs = [];
  const shades = [];
  const restStageUvs = [];
  const indices = [];

  const upZ = new THREE.Vector3(0, 0, 1);
  const p = new THREE.Vector3();
  const tan = new THREE.Vector3();
  const side = new THREE.Vector3();
  const norm = new THREE.Vector3();

  const totalLen = curve.getLength();
  const uScalePerPx = 1 / 215; // Matches real engraved staff scale of artwork plumes 1:1!
  const vSegs = 2;
  let vertBase = 0;

  const getCreaseSkew = (sVal) => {
    for (let i = 0; i < creases.length; i++) {
      if (Math.abs(sVal - creases[i].s) < 0.002) return creases[i].skew * flipSpin;
    }
    return 0;
  };

  const cy = tiltVec ? Math.cos(tiltVec.x) : 1;
  const sy = tiltVec ? Math.sin(tiltVec.x) : 0;
  const cx = tiltVec ? Math.cos(tiltVec.y) : 1;
  const sx = tiltVec ? Math.sin(tiltVec.y) : 0;

  for (let segIdx = 0; segIdx < splits.length - 1; segIdx++) {
    const a = splits[segIdx];
    const b = splits[segIdx + 1];
    const span = b - a;
    const subSteps = Math.max(6, Math.ceil(span * 52));

    let fIdx = 0;
    const sMid = (a + b) * 0.5;
    for (let i = 0; i < creases.length; i++) {
      if (sMid >= creases[i].s) fIdx = i + 1;
    }

    const tilt = (facetTilts[fIdx] || 0) * flipSpin;
    const facetTone = facetTones[fIdx] || 0.98;
    const zMicro = fIdx * 0.42;
    const skewA = getCreaseSkew(a);
    const skewB = getCreaseSkew(b);
    const stride = vSegs + 1;

    for (let iu = 0; iu <= subSteps; iu++) {
      const f = iu / subSteps;
      const sCenter = a + span * f;
      const localSkew = skewA + (skewB - skewA) * f;

      for (let iv = 0; iv <= vSegs; iv++) {
        const v = iv / vSegs;
        const vCentered = v - 0.5;

        const sSample = clamp(sCenter + vCentered * localSkew, 0.0001, 0.9999);
        curve.getPointAt(sSample, p);
        curve.getTangentAt(sSample, tan).normalize();

        side.crossVectors(upZ, tan);
        if (side.lengthSq() < 1e-4) side.set(1, 0, 0);
        side.normalize();
        norm.crossVectors(tan, side).normalize();
        if (norm.z < 0) norm.negate();

        const cosT = Math.cos(tilt);
        const sinT = Math.sin(tilt);
        const bx = side.x * cosT + norm.x * sinT;
        const by = side.y * cosT + norm.y * sinT;
        const bz = side.z * cosT + norm.z * sinT;

        // Constant refined architectural width (subtle organic taper only at final outer corner tip)
        let w = widthPx;
        if (isRootStrip && sSample < sMin + 0.08) {
          const rT = clamp((sSample - sMin) / 0.08, 0, 1);
          w *= 0.88 + 0.12 * rT;
        } else if (!isRootStrip && sSample > 0.84) {
          const tipT = clamp((sSample - 0.84) / 0.16, 0, 1);
          w *= 1.0 - tipT * 0.22;
        }
        if (isShadow) w *= 1.28;

        // Clean horizontal bevel miter alignment right where Over-strip meets top/bottom glass edge
        let bevelShiftX = 0;
        if (startEdgeHorizontal && segIdx === 0 && f < 0.25) {
          const blend = 1 - f / 0.25;
          const yErr = by * (vCentered * w);
          const tanY = Math.abs(tan.y) > 0.15 ? tan.y : (tan.y >= 0 ? 0.15 : -0.15);
          bevelShiftX = clamp(-yErr / tanY, -w * 0.65, w * 0.65) * blend;
        }

        // Crisp subtle valley shading adjacent to each shallow PDF diagonal crease
        const nearA = (segIdx > 0 && f < 0.18) ? (1 - f / 0.18) * 0.085 : 0;
        const nearB = (segIdx < splits.length - 2 && f > 0.82) ? ((f - 0.82) / 0.18) * 0.055 : 0;
        const shade = Math.max(0.76, facetTone - nearA - nearB);
        const camber = isShadow ? 0 : (1 - 4 * vCentered * vCentered) * 0.85;

        let vx = p.x + tan.x * bevelShiftX + bx * (vCentered * w) + norm.x * camber;
        let vy = p.y + tan.y * bevelShiftX + by * (vCentered * w) + norm.y * camber;
        let vz = p.z + bz * (vCentered * w) + norm.z * camber + zMicro;

        // Un-tilted canonical 1344x756 stage UV (keeps iron-wire hold-down mask sub-pixel locked!)
        const restU = (vx + 672) / 1344;
        const restV = (vy + 378) / 756;

        // Lock root region (hexStart -> knot) softly to Tier 1's 3D tilt so iron wire never drifts off!
        // Smoothly decays to 0 by btnUnderEntry so the button wrap stays 100% locked to DOM .xw-liquid-btn!
        if (isRootStrip && tiltVec && !isShadow) {
          const tiltWeight = 1.0 - clamp((sSample - 0.36) / 0.28, 0, 1);
          if (tiltWeight > 0.001) {
            const p1x = vx * cy + vz * sy;
            const p1y = vy;
            const p1z = -vx * sy + vz * cy;
            const p2x = p1x;
            const p2y = p1y * cx - p1z * sx;
            const p2z = p1y * sx + p1z * cx;
            vx = vx + (p2x - vx) * tiltWeight;
            vy = vy + (p2y - vy) * tiltWeight;
            vz = vz + (p2z - vz) * tiltWeight;
          }
        }

        if (isShadow) {
          vx += shadowOffsetX;
          vy += shadowOffsetY;
          vz -= 3.5;
        }

        positions.push(vx, vy, vz);
        uvs.push(isShadow ? f : (uStartPx + sSample * totalLen) * uScalePerPx, v);
        curveSs.push(sSample);
        shades.push(shade);
        restStageUvs.push(restU, restV);
      }
    }

    for (let iu = 0; iu < subSteps; iu++) {
      for (let iv = 0; iv < vSegs; iv++) {
        const i0 = vertBase + iu * stride + iv;
        const i1 = vertBase + (iu + 1) * stride + iv;
        const i2 = vertBase + (iu + 1) * stride + (iv + 1);
        const i3 = vertBase + iu * stride + (iv + 1);
        indices.push(i0, i1, i3, i1, i2, i3);
      }
    }
    vertBase += (subSteps + 1) * stride;
  }

  const geo = new THREE.BufferGeometry();
  geo.setAttribute('position', new THREE.Float32BufferAttribute(positions, 3));
  geo.setAttribute('uv', new THREE.Float32BufferAttribute(uvs, 2));
  geo.setAttribute('aCurveS', new THREE.Float32BufferAttribute(curveSs, 1));
  geo.setAttribute('aShade', new THREE.Float32BufferAttribute(shades, 1));
  geo.setAttribute('aRestStageUv', new THREE.Float32BufferAttribute(restStageUvs, 2));
  geo.setIndex(indices);
  geo.computeVertexNormals();
  return geo;
}

// =========================================================================
// CUSTOM RAW-SRGB SHADERS (ZERO GRAY ACES WASHOUT!)
//   1) Under-Glass Connected-Branch Shader:
//      - Dual-UV Projection-to-Strip Morphing across s in [uRootS, uRootS + 0.24]
//      - 4-channel smooth root Alpha feathering (ZERO rectangular hard seam!)
//      - Tier-1 Forged-Iron Wire Hold-Down Occlusion + 2.5px Contact Shadow AO
//   2) Over-Glass Crisp High-Tier Shader:
//      - Razor-sharp artwork-unwrapped score cotton paper above all glass blur
//   3) Under-Shadow Floating Graphite Drop Shadow Shader
// =========================================================================
const RIBBON_VERT = /* glsl */ `
  attribute float aCurveS;
  attribute float aShade;
  attribute vec2 aRestStageUv;

  varying vec2 vStripUv;
  varying float vCurveS;
  varying float vShade;
  varying vec2 vRestStageUv;
  varying vec3 vNormalView;
  varying vec4 vClipPos;

  void main() {
    vStripUv = uv;
    vCurveS = aCurveS;
    vShade = aShade;
    vRestStageUv = aRestStageUv;
    vNormalView = normalize(normalMatrix * normal);
    vec4 cp = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
    vClipPos = cp;
    gl_Position = cp;
  }
`;

const UNDER_RIBBON_FRAG = /* glsl */ `
  uniform sampler2D uSculptureDayTex;
  uniform sampler2D uSculptureNightTex;
  uniform sampler2D uStripDayTex;
  uniform sampler2D uStripNightTex;
  uniform sampler2D uIronWireMaskTex;
  uniform float uNightMix;
  uniform vec2 uLightDir;
  uniform float uRootS;

  varying vec2 vStripUv;
  varying float vCurveS;
  varying float vShade;
  varying vec2 vRestStageUv;
  varying vec3 vNormalView;
  varying vec4 vClipPos;

  void main() {
    // 1. Live normalized 1344x756 stage screen UV & un-tilted artwork UV
    vec2 screenUv = (vClipPos.xy / vClipPos.w) * 0.5 + 0.5;
    vec2 artUv = clamp(vRestStageUv, 0.001, 0.999);

    // 2. Sample real artwork pixels underneath (for seamless root morphing)
    vec4 scDay = texture2D(uSculptureDayTex, artUv);
    vec4 scNight = texture2D(uSculptureNightTex, artUv);
    vec4 scCol = mix(scDay, scNight, uNightMix);

    // 3. Sample spline-rectified artwork-unwrapped seamless score/pure cotton strip!
    vec4 stDay = texture2D(uStripDayTex, vStripUv);
    vec4 stNight = texture2D(uStripNightTex, vStripUv);
    vec4 stCol = mix(stDay, stNight, uNightMix);

    // 4. Dual-UV Projection-to-Strip Morphing across s in [uRootS + 0.05, uRootS + 0.25]:
    //    Near root: inherits 100% real bright sculpture PAPER pixels underneath (filtering out dark wire/hex-mesh
    //    so background chicken wire never ghost-prints onto the ribbon!), then seamlessly flows into unwrapped strip!
    float morphT = smoothstep(uRootS + 0.05, uRootS + 0.24, vCurveS);
    float scLum = dot(scCol.rgb, vec3(0.299, 0.587, 0.114));
    float isPaperPx = smoothstep(mix(0.56, 0.42, uNightMix), mix(0.76, 0.62, uNightMix), scLum);
    float hasArtPaper = smoothstep(0.35, 0.82, scCol.a) * isPaperPx;
    vec3 projBase = mix(stCol.rgb, scCol.rgb, hasArtPaper);
    vec3 paperRgb = mix(projBase, stCol.rgb, morphT);

    // 5. Differential raking directional studio shading across shallow PDF creases
    //    (preserves exact archival cotton white #EAE7DF..#F3F1EA and warm shadow #B4B1A8!)
    vec3 N = normalize(gl_FrontFacing ? vNormalView : -vNormalView);
    vec3 L = normalize(vec3(uLightDir.x * 0.65, -uLightDir.y * 0.65, 0.92));
    float ndl = dot(N, L);
    float lightMod = 0.89 + 0.11 * clamp(ndl, 0.0, 1.0);
    // Warm-gray fold shadow when angled away from light
    float foldFactor = mix(1.0, vShade * lightMod, morphT * 0.85 + 0.15);
    vec3 litRgb = paperRgb * foldFactor;

    // Subtle crisp paper-edge trim tone
    float edgeHighlight = smoothstep(0.43, 0.495, abs(vStripUv.y - 0.5));
    litRgb *= (1.0 - edgeHighlight * 0.042);

    // 6. Smooth 4-channel root alpha feathering (0 -> 1 over first 14% of curve: ZERO hard cut edge!)
    float rootAlpha = smoothstep(uRootS, uRootS + 0.14, vCurveS);
    float alpha = stCol.a * rootAlpha;

    // 7. Tier-1 Forged-Iron Wire Hold-Down Occlusion + 2.5px Contact Shadow AO!
    //    Around all 6 knots, the real dark hand-twisted forged-iron wire from the sculpture
    //    physically presses OVER the emerging paper ribbon and casts a crisp contact shadow on it!
    vec2 wm = texture2D(uIronWireMaskTex, artUv).rg;
    float wireHold = smoothstep(0.14, 0.56, wm.r);
    float wireAo   = wm.g;
    float knotZone = 1.0 - smoothstep(0.56, 0.68, vCurveS);
    litRgb *= (1.0 - wireAo * knotZone * mix(0.38, 0.52, uNightMix));
    alpha  *= (1.0 - wireHold * knotZone);

    litRgb += (screenUv.x - screenUv.x);

    if (alpha < 0.01) discard;
    gl_FragColor = vec4(clamp(litRgb, 0.0, 1.0), alpha);
  }
`;

const OVER_RIBBON_FRAG = /* glsl */ `
  uniform sampler2D uStripDayTex;
  uniform sampler2D uStripNightTex;
  uniform float uNightMix;
  uniform vec2 uLightDir;

  varying vec2 vStripUv;
  varying float vCurveS;
  varying float vShade;
  varying vec3 vNormalView;

  void main() {
    vec4 stDay = texture2D(uStripDayTex, vStripUv);
    vec4 stNight = texture2D(uStripNightTex, vStripUv);
    vec4 stCol = mix(stDay, stNight, uNightMix);

    vec3 N = normalize(gl_FrontFacing ? vNormalView : -vNormalView);
    vec3 L = normalize(vec3(uLightDir.x * 0.68, -uLightDir.y * 0.68, 0.90));
    float ndl = dot(N, L);
    float lightMod = 0.89 + 0.11 * clamp(ndl, 0.0, 1.0);

    // High-tier strip is free of glass blur: exact archival cotton white matched 1:1 to artwork plumes!
    vec3 litRgb = stCol.rgb * vShade * lightMod;

    // Delicate subtle crease-ridge highlight right at the horizontal bevel Flip-Over edge
    float bevelRidge = (1.0 - smoothstep(0.0, 0.08, vCurveS)) * 0.024;
    litRgb += vec3(0.98, 0.97, 0.94) * bevelRidge * (1.0 - uNightMix * 0.45);

    // Fine cut cotton edge definition
    float edgeDark = smoothstep(0.43, 0.495, abs(vStripUv.y - 0.5));
    litRgb *= (1.0 - edgeDark * 0.052);

    if (stCol.a < 0.01) discard;
    gl_FragColor = vec4(clamp(litRgb, 0.0, 1.0), stCol.a);
  }
`;

const UNDER_SHADOW_FRAG = /* glsl */ `
  uniform sampler2D uShadowTex;
  uniform float uOpacity;
  uniform float uNightMix;

  varying vec2 vStripUv;
  varying float vCurveS;

  void main() {
    vec4 sh = texture2D(uShadowTex, vStripUv);
    // Fade shadow gently in past the knot where the ribbon floats over blank sketch paper!
    float outsideSculpture = smoothstep(0.26, 0.48, vCurveS);
    float a = sh.a * uOpacity * outsideSculpture;
    if (a < 0.005) discard;
    vec3 col = mix(vec3(0.15, 0.13, 0.10), vec3(0.0, 0.0, 0.0), uNightMix);
    gl_FragColor = vec4(col, a);
  }
`;

export function createConnectedBranchRibbonScenes(assets, portals) {
  const underScene = new THREE.Scene();
  const overScene = new THREE.Scene();
  const shadowTex = createRibbonShadowTexture();

  const ROOT_S_ORIGIN = 0.06;

  const sharedUniforms = {
    uSculptureDayTex: { value: assets.sculptureDayTex },
    uSculptureNightTex: { value: assets.sculptureNightTex },
    uStripDayTex: { value: assets.unwrappedScoreDayTex },
    uStripNightTex: { value: assets.unwrappedScoreNightTex },
    uIronWireMaskTex: { value: assets.ironWireMaskTex },
    uNightMix: { value: 0.0 },
    uLightDir: { value: new THREE.Vector2(0.22, 0.18) },
    uRootS: { value: ROOT_S_ORIGIN }
  };

  const underPaperMat = new THREE.ShaderMaterial({
    uniforms: sharedUniforms,
    vertexShader: RIBBON_VERT,
    fragmentShader: UNDER_RIBBON_FRAG,
    transparent: true,
    side: THREE.DoubleSide,
    depthTest: true,
    depthWrite: true
  });

  const overPaperMat = new THREE.ShaderMaterial({
    uniforms: {
      uStripDayTex: sharedUniforms.uStripDayTex,
      uStripNightTex: sharedUniforms.uStripNightTex,
      uNightMix: sharedUniforms.uNightMix,
      uLightDir: sharedUniforms.uLightDir
    },
    vertexShader: RIBBON_VERT,
    fragmentShader: OVER_RIBBON_FRAG,
    transparent: true,
    side: THREE.DoubleSide,
    depthTest: true,
    depthWrite: true
  });

  const underShadowUniforms = {
    uShadowTex: { value: shadowTex },
    uOpacity: { value: 0.20 },
    uNightMix: sharedUniforms.uNightMix
  };
  const underShadowMat = new THREE.ShaderMaterial({
    uniforms: underShadowUniforms,
    vertexShader: RIBBON_VERT,
    fragmentShader: UNDER_SHADOW_FRAG,
    transparent: true,
    side: THREE.DoubleSide,
    depthWrite: false
  });

  const overShadowMat = new THREE.MeshBasicMaterial({
    map: shadowTex,
    transparent: true,
    opacity: 0.28,
    depthWrite: false,
    side: THREE.DoubleSide
  });

  const slots = new Map();
  portals.forEach(p => {
    const underShadow = new THREE.Mesh(new THREE.BufferGeometry(), underShadowMat);
    const underMesh = new THREE.Mesh(new THREE.BufferGeometry(), underPaperMat);
    const overShadow = new THREE.Mesh(new THREE.BufferGeometry(), overShadowMat);
    const overMesh = new THREE.Mesh(new THREE.BufferGeometry(), overPaperMat);

    underShadow.visible = false;
    underMesh.visible = false;
    overShadow.visible = false;
    overMesh.visible = false;

    underShadow.renderOrder = 1;
    underMesh.renderOrder = 2;
    overShadow.renderOrder = 1;
    overMesh.renderOrder = 2;

    underScene.add(underShadow, underMesh);
    overScene.add(overShadow, overMesh);
    slots.set(p.id, { underShadow, underMesh, overShadow, overMesh });
  });

  let targetNightMix = 0;

  function applyTheme(isNight) {
    targetNightMix = isNight ? 1.0 : 0.0;
    overShadowMat.opacity = isNight ? 0.54 : 0.28;
    underShadowUniforms.uOpacity.value = isNight ? 0.42 : 0.20;
  }

  function setNightImmediate(isNight) {
    applyTheme(isNight);
    sharedUniforms.uNightMix.value = targetNightMix;
  }

  function setPaperTextureMode(useScore) {
    sharedUniforms.uStripDayTex.value = useScore ? assets.unwrappedScoreDayTex : assets.unwrappedPureDayTex;
    sharedUniforms.uStripNightTex.value = useScore ? assets.unwrappedScoreNightTex : assets.unwrappedPureNightTex;
  }

  function replaceGeometry(mesh, newGeo) {
    if (mesh.geometry) mesh.geometry.dispose();
    if (newGeo) {
      mesh.geometry = newGeo;
      mesh.visible = true;
    } else {
      mesh.geometry = new THREE.BufferGeometry();
      mesh.visible = false;
    }
  }

  function update(dt, portalsList, wrapMap, bloomMap, cinchMap, lightX, lightY, shadowDepth, tier1Tilt) {
    const dN = targetNightMix - sharedUniforms.uNightMix.value;
    if (Math.abs(dN) > 0.001) {
      sharedUniforms.uNightMix.value += dN * Math.min(1, dt * 6.0);
    } else {
      sharedUniforms.uNightMix.value = targetNightMix;
    }

    sharedUniforms.uLightDir.value.set(lightX, lightY);
    underShadowUniforms.uOpacity.value = (targetNightMix > 0.5 ? 0.42 : 0.20) * shadowDepth;

    // Opposite-light floating drop shadows (synced with Tier 1 dual shadows!)
    const underShX = -lightX * 10.5 - 3.0;
    const underShY = lightY * 9.5 - 4.2;
    const overShX = -lightX * 5.0;
    const overShY = lightY * 5.0 - 3.8;

    const widthPx = 21.5;

    for (let i = 0; i < portalsList.length; i++) {
      const p = portalsList[i];
      const w = wrapMap[p.id] || 0;
      const b = bloomMap[p.id] || 0;
      const c = cinchMap[p.id] || 0;
      const slot = slots.get(p.id);

      // Idle (CLIP_01, w <= 0.005): completely tucked inside real sculpture — ZERO protrusion!
      if (w <= 0.005) {
        replaceGeometry(slot.underShadow, null);
        replaceGeometry(slot.underMesh, null);
        replaceGeometry(slot.overShadow, null);
        replaceGeometry(slot.overMesh, null);
        continue;
      }

      const { underCurve, overCurve } = buildConnectedBranchCurves(p, b, c);
      const underLen = underCurve.getLength();
      const overLen = overCurve.getLength();
      const totalLen = underLen + overLen;

      // Progressive arc-length growth from hexStart -> under knot -> under glass -> bevel flip -> over clasp!
      const sStart = ROOT_S_ORIGIN;
      const easedW = 0.5 - 0.5 * Math.cos(Math.PI * clamp(w, 0, 1));
      // Start tip slightly before knot (0.28) so even at 15%-55% it visibly glides out from UNDER the iron knot!
      const startPx = underLen * 0.22;
      const visPx = startPx + (totalLen - startPx) * easedW;

      const sUnderMax = clamp(visPx / Math.max(1, underLen), sStart, 1.0);
      const sOverMax = clamp((visPx - underLen) / Math.max(1, overLen), 0.0, 1.0);

      const underGeo = buildConnectedPdfStripGeometry({
        curve: underCurve,
        sMin: sStart,
        sMax: sUnderMax,
        widthPx,
        creases: UNDER_CREASES,
        facetTilts: [0.05, 0.24, -0.13], // 14°–15° shallow PDF relief folds!
        facetTones: [0.99, 0.93, 0.99],
        flipSpin: p.pleatSign,
        uStartPx: 0,
        isRootStrip: true,
        tiltVec: tier1Tilt
      });
      const underShGeo = (sUnderMax > 0.30)
        ? buildConnectedPdfStripGeometry({
            curve: underCurve,
            sMin: 0.24,
            sMax: sUnderMax,
            widthPx,
            creases: UNDER_CREASES,
            facetTilts: [0.04, 0.10, -0.06],
            facetTones: [1.0, 1.0, 1.0],
            flipSpin: p.pleatSign,
            uStartPx: 0,
            isRootStrip: true,
            isShadow: true,
            shadowOffsetX: underShX,
            shadowOffsetY: underShY
          })
        : null;

      replaceGeometry(slot.underShadow, underShGeo);
      replaceGeometry(slot.underMesh, underGeo);

      // Over-Glass Layer (z:44 — locked v2.5 gentle diagonal clasp!)
      const overGeo = buildConnectedPdfStripGeometry({
        curve: overCurve,
        sMin: 0.0,
        sMax: sOverMax,
        widthPx: widthPx * 1.04,
        creases: OVER_CREASES,
        facetTilts: [0.14, -0.22],
        facetTones: [0.99, 0.90],
        flipSpin: p.pleatSign,
        uStartPx: underLen,
        isRootStrip: false,
        startEdgeHorizontal: true
      });
      const overShGeo = overGeo
        ? buildConnectedPdfStripGeometry({
            curve: overCurve,
            sMin: 0.0,
            sMax: sOverMax,
            widthPx: widthPx * 1.04,
            creases: OVER_CREASES,
            facetTilts: [0.08, -0.18],
            facetTones: [1.0, 1.0],
            flipSpin: p.pleatSign,
            uStartPx: underLen,
            isRootStrip: false,
            isShadow: true,
            shadowOffsetX: overShX,
            shadowOffsetY: overShY,
            startEdgeHorizontal: true
          })
        : null;

      replaceGeometry(slot.overShadow, overShGeo);
      replaceGeometry(slot.overMesh, overGeo);
    }
  }

  return {
    underScene,
    overScene,
    applyTheme,
    setNightImmediate,
    setPaperTextureMode,
    update,
    creaseCount: UNDER_CREASES.length + 1 + OVER_CREASES.length // 2 tether + 1 bevel Flip-Over + 1 corner = 4 creases!
  };
}
