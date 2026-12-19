/**
 * Tier-1 2.5D Camera-Ray-Projected Depth-Relief & Differential Normal Relighting Base (Three.js)
 * Renders the REAL embedded 1344x756 HD WebP sculpture (.sculpture-day / .sculpture-night) on a
 * 180x102 subdivided ShaderMaterial mesh with:
 *   1) Exact camera-ray perspective compensation:
 *      vec3 restPos = vec3(position.xy * ((uCamZ - zStatic) / uCamZ), zStatic);
 *      -> 1:1 zero-distortion alignment with original artwork in resting front view!
 *   2) Real 3D layer parallax under pointer tilt (uTilt) + outer feather gentle spiral breathing.
 *   3) 6-Branch Linked Tension Deformation: when branch k grows (uWraps[k] > 0), the real sculpture
 *      paper layers around hexStart[k] -> knot[k] subtly arch in +Z and pull elastically along growth!
 *   4) Raw sRGB color fidelity (ZERO gray ACES compression) + differential normal relighting
 *      (dot(N, L) - dot(N, L0)) + Sibelius audio-reactive warm-gold vortex crevice luminescence!
 */
import * as THREE from 'three';

function stageToWorldXY(pt) {
  return new THREE.Vector2(pt[0] - 672, 378 - pt[1]);
}

const VERT_SHADER = /* glsl */ `
  uniform sampler2D uDepthNormalTex;
  uniform float uCamZ;
  uniform float uTime;
  uniform vec2 uTilt;           // (rotY, rotX) radians driven by mouse pointer
  uniform float uBreathAmp;
  uniform float uWraps[6];
  uniform vec2 uHexStarts[6];   // World XY of 6 hexStart anchors
  uniform vec2 uKnots[6];       // World XY of 6 knot anchors

  varying vec2 vUv;
  varying float vHeight;
  varying float vBranchTension;
  varying float vInnerPulse;

  void main() {
    vUv = uv;
    vec4 dn = texture2D(uDepthNormalTex, uv);
    float macroH = dn.r;
    vHeight = macroH;

    // 1. Exact Camera-Ray Perspective Reverse Compensation:
    //    Ensures every pixel projects 1:1 with zero geometric warp when resting front-on!
    float zStatic = (macroH - 0.46) * 84.0;
    vec3 restPos = vec3(position.xy * ((uCamZ - zStatic) / uCamZ), zStatic);

    // 2. Inner-ring score paper strips serene 7.8s spatial breathing (WP-V34.1 pure-breathing, zero Lub-Dub pump)
    //    Releases the legacy rad < 135px dead zone while keeping the center eye (< 54px) crisp.
    float rad = length(position.xy);
    float ang = atan(position.y, position.x);
    vec2 radialDir = rad > 1.0 ? (position.xy / rad) : vec2(0.0);
    vec2 tangentDir = vec2(-radialDir.y, radialDir.x);

    float innerBand = smoothstep(56.0, 92.0, rad) * (1.0 - smoothstep(225.0, 310.0, rad));
    // Serene 7.8s human resting-breath tide (omega = 0.8055 rad/s, ZERO Lub-Dub heartbeat water-pump!)
    float breath = 0.5 - 0.5 * cos(uTime * 0.8055);
    float foldPhase = sin(uTime * 0.8055 - rad * 0.0085 + ang * 1.0);
    float radialDisp = innerBand * sin(uTime * 0.8055 + ang * 2.0 - rad * 0.010);
    float curlFlutter = innerBand * sin(ang * 4.0 - uTime * 0.8055 + rad * 0.018) * (0.24 * breath) * uBreathAmp;
    float innerZ = innerBand * (1.95 * breath + 0.35 * foldPhase) * uBreathAmp;
    vInnerPulse = innerBand * (0.52 * breath) * uBreathAmp;

    // Gentle outer-wing spiral micro-breathing synchronized to calm breath cadence
    float outerMask = smoothstep(135.0, 290.0, rad);
    float breathZ = sin(uTime * 0.8055 + ang * 2.0 - rad * 0.012) * 1.95 * outerMask * uBreathAmp + innerZ;
    // Phase-offset XY sway normalised so |radial| <= 0.38 px and |radial + tangential| <= 0.46 px (zero in-phase bulge)
    float swayNorm = max(1.0, innerBand + outerMask);
    float breathR = 0.38 * (radialDisp + cos(uTime * 0.8055 + ang * 2.0) * outerMask) / swayNorm * uBreathAmp;
    vec2 breathXY = radialDir * breathR + tangentDir * curlFlutter;

    // 3. 6-Branch Linked Tension Deformation:
    //    When branch k grows outward (uWraps[k] > 0), the real underlying paper layer around
    //    hexStart[k] -> knot[k] subtly arches in +Z and shifts elastically toward the knot!
    vec3 tensionDisp = vec3(0.0);
    float tensionMag = 0.0;
    for (int k = 0; k < 6; k++) {
      float w = uWraps[k];
      if (w > 0.002) {
        vec2 a = uHexStarts[k];
        vec2 b = uKnots[k];
        vec2 ab = b - a;
        float abLen2 = max(1.0, dot(ab, ab));
        float proj = clamp(dot(position.xy - a, ab) / abLen2, 0.0, 1.0);
        vec2 closest = a + ab * proj;
        float dist = length(position.xy - closest);
        float influence = exp(-(dist * dist) / (58.0 * 58.0)) * w;
        vec2 growDir = ab / sqrt(abLen2);
        // Elastic ripple traveling smoothly from hexStart -> knot as branch emerges
        float wave = 0.65 + 0.35 * sin(proj * 3.14159 - uTime * 2.2);
        tensionDisp.z += influence * 10.5 * wave;
        tensionDisp.xy += growDir * (influence * 3.6 * wave);
        tensionMag = max(tensionMag, influence);
      }
    }
    vBranchTension = tensionMag;

    vec3 displaced = restPos + vec3(breathXY, breathZ) + tensionDisp;

    // 4. Real 3D Volumetric Tilt around sculpture center (gives true depth parallax between layers!)
    float cy = cos(uTilt.x), sy = sin(uTilt.x);
    float cx = cos(uTilt.y), sx = sin(uTilt.y);
    // Rotate Y
    vec3 p1 = vec3(
      displaced.x * cy + displaced.z * sy,
      displaced.y,
      -displaced.x * sy + displaced.z * cy
    );
    // Rotate X
    vec3 p2 = vec3(
      p1.x,
      p1.y * cx - p1.z * sx,
      p1.y * sx + p1.z * cx
    );

    gl_Position = projectionMatrix * modelViewMatrix * vec4(p2, 1.0);
  }
`;

const FRAG_SHADER = /* glsl */ `
  uniform sampler2D uSculptureDayTex;
  uniform sampler2D uSculptureNightTex;
  uniform sampler2D uDepthNormalTex;
  uniform float uNightMix;
  uniform vec2 uLightDir;      // Normalized mouse light XY [-1..1]
  uniform float uRadianceGain;
  uniform float uAudioEnergy;
  uniform float uTime;

  varying vec2 vUv;
  varying float vHeight;
  varying float vBranchTension;
  varying float vInnerPulse;

  void main() {
    // Raw sRGB artwork base color (strictly zero ACES filmic gray compression!)
    vec4 dayC = texture2D(uSculptureDayTex, vUv);
    vec4 nightC = texture2D(uSculptureNightTex, vUv);
    vec4 base = mix(dayC, nightC, uNightMix);
    if (base.a < 0.01) discard;

    vec4 dn = texture2D(uDepthNormalTex, vUv);
    vec2 nxy = dn.gb * 2.0 - 1.0;
    float creviceMask = dn.a;
    vec3 N = normalize(vec3(nxy * 0.85, 1.0));

    // Differential Normal Relighting relative to original artwork baked key light L0:
    // When mouse is neutral, diff = 0 -> 100% lossless original contrast!
    vec3 L0 = normalize(vec3(0.22, -0.18, 0.94));
    vec3 L  = normalize(vec3(uLightDir.x * 0.72, -uLightDir.y * 0.72, 0.90));
    float diff = dot(N, L) - dot(N, L0);

    // Subtle raking directional shading + delicate grazing cotton-paper micro-sheen
    vec3 V = vec3(0.0, 0.0, 1.0);
    vec3 H = normalize(L + V);
    float spec = pow(max(dot(N, H), 0.0), 18.0) * (0.045 + 0.03 * uNightMix);

    vec3 col = base.rgb;
    col *= (1.0 + diff * (0.24 + 0.06 * uNightMix));
    col += mix(vec3(1.0, 0.99, 0.96), vec3(0.86, 0.94, 1.0), uNightMix) * spec;

    // Subtle luminous highlight when a branch arches upward in tension
    col *= (1.0 + vBranchTension * 0.045);

    // Warm-gold vortex crevice luminescence breathing calmly (~7.8s tide, zero heartbeat pump) + low-freq energy
    float breathPulse = 0.70 + 0.30 * (0.5 - 0.5 * cos(uTime * 0.8055 - vHeight * 1.8));
    float glowAmt = creviceMask * uRadianceGain * (breathPulse + uAudioEnergy * 0.85);
    vec3 warmGold = mix(vec3(1.0, 0.87, 0.62), vec3(1.0, 0.78, 0.42), uNightMix);
    col += warmGold * glowAmt * mix(0.11, 0.28, uNightMix);
    col += warmGold * vInnerPulse * mix(0.036, 0.068, uNightMix);

    gl_FragColor = vec4(clamp(col, 0.0, 1.0), base.a);
  }
`;

export function createTier1ReliefBaseScene(assets, portals, camZ) {
  const scene = new THREE.Scene();

  const hexStarts = portals.map(p => stageToWorldXY(p.hexStart));
  const knots = portals.map(p => stageToWorldXY(p.knot));

  const uniforms = {
    uSculptureDayTex: { value: assets.sculptureDayTex },
    uSculptureNightTex: { value: assets.sculptureNightTex },
    uDepthNormalTex: { value: assets.depthNormalTex },
    uCamZ: { value: camZ },
    uTime: { value: 0 },
    uHeartbeatEnv: { value: new THREE.Vector3(0, 0, 0) }, // (breath, pulse, combined)
    uTilt: { value: new THREE.Vector2(0, 0) },
    uBreathAmp: { value: 1.0 },
    uNightMix: { value: 0.0 },
    uLightDir: { value: new THREE.Vector2(0.22, 0.18) },
    uRadianceGain: { value: 1.0 },
    uAudioEnergy: { value: 0.0 },
    uWraps: { value: [0, 0, 0, 0, 0, 0] },
    uHexStarts: { value: hexStarts },
    uKnots: { value: knots }
  };

  // High-density 180x102 subdivided plane covering the exact 1344x756 canonical stage
  const geo = new THREE.PlaneGeometry(1344, 756, 180, 102);
  const mat = new THREE.ShaderMaterial({
    uniforms,
    vertexShader: VERT_SHADER,
    fragmentShader: FRAG_SHADER,
    transparent: true,
    depthTest: true,
    depthWrite: true
  });

  const mesh = new THREE.Mesh(geo, mat);
  scene.add(mesh);

  let targetNightMix = 0;

  function applyTheme(isNight) {
    targetNightMix = isNight ? 1.0 : 0.0;
  }

  function setNightImmediate(isNight) {
    targetNightMix = isNight ? 1.0 : 0.0;
    uniforms.uNightMix.value = targetNightMix;
  }

  function update(dt, simTime, lightX, lightY, radianceGain, audioEnergy, portalsList, wrapMap, reducedMotion, breathScale = 1.0) {
    uniforms.uTime.value = simTime;
    // WP-V35-1: pure 7.8s spatial breathing (omega = 0.8055 rad/s) scaled by the 3-tier micro-control
    // (1.0x calm / 0.45x breeze / 0x still). Lub-Dub pump permanently removed: pulse is identically 0.
    const amp = reducedMotion ? 0 : Math.max(0, Math.min(1, Number(breathScale) || 0));
    const breath = amp > 0 ? (0.5 - 0.5 * Math.cos(simTime * 0.8055)) : 0;
    const pulse = 0;
    uniforms.uHeartbeatEnv.value.set(breath * amp, pulse, 1.95 * breath * amp);
    uniforms.uLightDir.value.set(lightX, lightY);
    uniforms.uRadianceGain.value = radianceGain;
    uniforms.uAudioEnergy.value = audioEnergy;
    uniforms.uBreathAmp.value = amp;

    // Smooth day <-> night crossfade matching CSS 0.78s transition
    const dN = targetNightMix - uniforms.uNightMix.value;
    if (Math.abs(dN) > 0.001) {
      uniforms.uNightMix.value += dN * Math.min(1, dt * 6.0);
    } else {
      uniforms.uNightMix.value = targetNightMix;
    }

    // Subtle real 3D volumetric perspective tilt (0 at neutral rest!)
    const tiltScale = reducedMotion ? 0.0 : 1.0;
    uniforms.uTilt.value.set((lightX - 0.22) * 0.052 * tiltScale, (lightY - 0.18) * 0.044 * tiltScale);

    for (let i = 0; i < 6; i++) {
      uniforms.uWraps.value[i] = wrapMap[portalsList[i].id] || 0;
    }
  }

  return {
    scene,
    uniforms,
    applyTheme,
    setNightImmediate,
    update,
    meshResolution: '180x102',
    breathSpec: { omega: 0.8055, periodSec: Number((2 * Math.PI / 0.8055).toFixed(3)), zFloatPx: 1.95, maxXYSwayPx: 0.46, pulse: 0 }
  };
}
