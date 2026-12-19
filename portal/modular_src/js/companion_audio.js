/**
 * Xuanwu Studio 20-Track Original Sibelius Companion Audio Sampler & 6x30.000s Zero-Seam Ambience Cabin (v3.4)
 *   - Deterministic ASCII track resolution (`track_01.mp3 .. track_20.mp3`) — zero /private/tmp or punctuation URL bugs
 *   - Protocol-aware CORS (`crossOrigin = 'anonymous'` strictly on http/https, never on file://)
 *   - Safe seek gating (never writes currentTime before readyState >= 1 / loadedmetadata)
 *   - Monotonic `_playSeq` guards rapid track switching (ignores AbortError, never latches cloudFallbackNote)
 *   - Anchored WebAudio gain ramps (`cancelScheduledValues` + `setValueAtTime` before `exponentialRampToValueAtTime`)
 *   - Continuous default ambience (`ambienceMode = 'continuous'`) with smooth -4.0 dB (0.631x) ducking during music
 *   - Hardware-clock sample-accurate looping (`AudioBufferSourceNode.loop = true`), OGG Vorbis preferred -> MP3 trimmed fallback
 *   - Multi-channel independent fader mixing for the 6 primary 30.000s scenes + 3 retained scenes (rain/stream/mountain_inn_flag)
 *   - 12.0s circularly wrapped equal-power offline file:// physical ambience synth fallback (zero 4s seam dip)
 */
import MANIFEST from '../audio/xuanwu_20tracks_soundtrack_manifest.json';
import AMBIENCE_MANIFEST from '../audio/ambience_manifest.json';
import LOCAL_PATHS from '../audio/local_track_paths.json';
import SLUG_MAP from '../audio/track_slug_map.json';
import { TRACK_TAGLINES } from './v32_data.js';

const PERSISTENT_TRACKS_DIR = './audio/tracks';
const DUCK_DB = -4.0;
const DUCK_LINEAR = Math.pow(10, DUCK_DB / 20); // ~0.630957
const AMB_MASTER_SCALE = 0.42;

// WP-V35-5: zero else-if routing tables (first matching time window wins; last row is the dusk catch-all)
const TIME_WINDOW_TABLE = Object.freeze([
  { phase: 'day', label: '日间明澈权重（07:00–17:59）', match: (h) => h >= 7 && h < 18, alpha: () => 0 },
  { phase: 'night', label: '夜间悬疑悲凉高权（20:00–04:59）', match: (h) => h >= 20 || h < 5, alpha: () => 1 },
  { phase: 'dawn', label: '破晓线性过渡（05:00–06:59）', match: (h) => h >= 5 && h < 7, alpha: (h) => 1 - (h - 5) / 2 },
  { phase: 'dusk', label: '暮色线性过渡（18:00–19:59）', match: () => true, alpha: (h) => (h - 18) / 2 }
]);

// makeLayer(type, freq, q, gain, lfoRate, lfoDepth, lfoTarget) recipes per scene for the 12.0s file:// synth fallback
const AMBIENCE_SYNTH_LAYER_TABLE = Object.freeze({
  ocean: [['lowpass', 300, 0.72, 0.68, 0.105, 160, 'freq'], ['bandpass', 610, 0.78, 0.24, 0.105, 0.14, 'gain']],
  forest: [['bandpass', 390, 0.85, 0.56, 0.08, 120, 'freq'], ['lowpass', 210, 0.65, 0.40, 0.055, 50, 'freq']],
  wind: [['bandpass', 430, 0.95, 0.60, 0.11, 145, 'freq'], ['lowpass', 240, 0.68, 0.42, 0.07, 65, 'freq']],
  campfire: [['lowpass', 185, 0.85, 0.62, 0.22, 55, 'freq'], ['bandpass', 1240, 2.2, 0.22, 0.65, 380, 'freq']],
  insects: [['bandpass', 4400, 4.5, 0.14, 0.35, 320, 'freq'], ['bandpass', 5800, 5.2, 0.10, 0.21, 0.06, 'gain']],
  mountain_inn_flag: [['lowpass', 140, 0.85, 0.72, 0.08, 36, 'freq'], ['bandpass', 480, 2.2, 0.42, 0.23, 180, 'freq'], ['bandpass', 390, 2.8, 0.24, 0.14, 0.16, 'gain']],
  rain: [['bandpass', 1550, 0.55, 0.44, 0.17, 240, 'freq'], ['lowpass', 420, 0.6, 0.32, 0.07, 65, 'freq']],
  stream: [['bandpass', 920, 1.1, 0.48, 0.31, 220, 'freq'], ['bandpass', 1820, 1.6, 0.24, 0.43, 310, 'freq']]
});
const AMBIENCE_SYNTH_FALLBACK_LAYERS = Object.freeze([['bandpass', 460, 0.8, 0.34, 0.08, 95, 'freq']]);

function detectOggVorbisSupport() {
  try {
    if (typeof document === 'undefined') return false;
    const probe = document.createElement('audio');
    if (!probe || typeof probe.canPlayType !== 'function') return false;
    const res = probe.canPlayType('audio/ogg; codecs="vorbis"');
    return res === 'probably' || res === 'maybe';
  } catch {
    return false;
  }
}

export class XuanwuCompanionAudioSampler {
  constructor(audioBaseUrl = './audio/tracks') {
    this.manifest = MANIFEST;
    this.ambienceManifest = AMBIENCE_MANIFEST;
    this.localPaths = LOCAL_PATHS;
    this.slugMap = SLUG_MAP;
    this.filenameToSlug = (SLUG_MAP && SLUG_MAP.filename_to_slug) || {};
    this.taglines = TRACK_TAGLINES;
    this.audioBaseUrl = audioBaseUrl.replace(/\/$/, '');
    this.ambienceBaseUrl = './audio/ambience';
    this.supportsOggVorbis = detectOggVorbisSupport();

    this.ctx = null;
    this.gainNode = null;
    this.analyser = null;
    this.freqBins = null;
    this.mediaEl = null;
    this.sourceNode = null;
    this.useWebAudioGraph = true;

    this.muted = false;
    this.unlocked = false;
    this.mode = 'auto'; // 'auto' | 'direct'
    this.loopSingle = false;
    this.lowFreqWaveEnabled = true;
    this.lowFreqWaveActive = false;
    this.preludeDurationSec = 22;
    this.musicVolume = 0.78;

    // v3.4 Continuous Zero-Seam Ambience Cabin State
    this.ambienceScene = 'auto_tod'; // 'auto_tod' | scene.id
    this.ambienceMode = 'continuous'; // WP-V34-1 default: 'continuous' | 'interlude' | 'off'
    this.ambienceVolume = 0.58;
    this.ambienceDuckDb = DUCK_DB;
    this.ambienceDuckLinear = DUCK_LINEAR;
    this.isMusicDucking = false;
    this.ambienceActive = false;
    this.ambienceActiveSceneId = null;
    this.ambienceEngineKind = 'idle'; // 'idle' | 'webaudio-hardware-loop' | 'physical-synth'
    this._ambBufferCache = new Map(); // sceneId -> { buffer, format, duration, trimmed }
    this._ambChannelLevels = {}; // sceneId -> 0..1 independent mix fader
    this._ambChannels = new Map(); // sceneId -> { src, gain, buffer, nodes, cleanup, kind, format, duration }
    this._ambMasterGain = null;
    this._ambSynthNoiseBuf = null;
    this._ambSessionSeq = 0;

    (this.ambienceManifest.scenes || []).forEach((sc) => {
      this._ambChannelLevels[sc.id] = 0;
    });

    this.waveCtx = null;
    this.waveNodes = null;
    this.waveStopTimerId = null;
    this.cueTimerId = null;
    this.restTimerId = null;
    this.fadeIntervalId = null;
    this.progressTimerId = null;
    this.fadingOutTail = false;
    this.cloudFallbackNote = false;
    this._pendingSeekSec = null;
    this._handlingEnd = false;
    this._playSeq = 0;
    this._loadedMetaHandler = null;
    this.unhandledAbortErrors = 0;
    this.ignoredAbortErrors = 0;
    this.lastPlayError = null;
    this.lastResolvedTrackUrl = null;
    this.lastGainRampAnchor = null;

    this.lastCueIds = [];
    this.currentTrack = null;
    this.currentCue = null;
    this.listeners = new Set();

    try {
      if (localStorage.getItem(this.manifest.sampler_defaults.persist_mute_key) === 'true') {
        this.muted = true;
      }
      if (localStorage.getItem('xuanwu_lowfreq_wave_v32') === 'false') {
        this.lowFreqWaveEnabled = false;
      }
      const savedMusicVol = parseFloat(localStorage.getItem('xuanwu_v34_music_vol') || '');
      if (!Number.isNaN(savedMusicVol) && savedMusicVol >= 0 && savedMusicVol <= 1) {
        this.musicVolume = savedMusicVol;
      }
      const savedAmbScene = localStorage.getItem('xuanwu_v34_amb_scene');
      if (savedAmbScene && (savedAmbScene === 'auto_tod' || this.ambienceManifest.scenes.some((s) => s.id === savedAmbScene))) {
        this.ambienceScene = savedAmbScene;
      }
      // Use dedicated v34 key so legacy v33 'interlude' does not override the v34 'continuous' default
      const savedAmbMode = localStorage.getItem('xuanwu_v34_amb_mode');
      if (savedAmbMode === 'off' || savedAmbMode === 'interlude' || savedAmbMode === 'continuous') {
        this.ambienceMode = savedAmbMode;
      }
      const savedAmbVol = parseFloat(localStorage.getItem('xuanwu_v34_amb_vol') || '');
      if (!Number.isNaN(savedAmbVol) && savedAmbVol >= 0 && savedAmbVol <= 1) {
        this.ambienceVolume = savedAmbVol;
      }
    } catch {
      // Sandboxed storage guard
    }
    window.__XW_COMPANION_AUDIO = this;
  }

  get musicGain() {
    return this.gainNode;
  }

  set musicGain(node) {
    this.gainNode = node;
  }

  get ambienceMasterGain() {
    return this._ambMasterGain;
  }

  get isAmbiencePlaying() {
    return this.ambienceActive;
  }

  subscribe(fn) {
    this.listeners.add(fn);
    fn(this.getSnapshot());
    return () => this.listeners.delete(fn);
  }

  getEffectiveEndSec(tr) {
    if (!tr) return 0;
    const active = Number(tr.active_audio_end_sec || 0);
    const total = Number(tr.file_total_duration_sec || 0);
    return active > 0.5 ? active : total;
  }

  _computeMasterAmbTargetGain() {
    const duckMult = this.isMusicDucking ? this.ambienceDuckLinear : 1.0;
    return Math.max(0.0001, this.ambienceVolume * AMB_MASTER_SCALE * duckMult);
  }

  getActiveAmbienceLoops() {
    const out = [];
    this._ambChannels.forEach((ch, id) => {
      out.push({
        id,
        level: Number((this._ambChannelLevels[id] || 0).toFixed(3)),
        engineKind: ch.kind,
        format: ch.format || 'synth',
        duration: ch.duration || 0,
        loop: Boolean(ch.src ? ch.src.loop : true),
        loopStart: ch.src ? Number(ch.src.loopStart || 0) : 0,
        loopEnd: ch.src ? Number(ch.src.loopEnd || 0) : 0
      });
    });
    return out;
  }

  getAmbienceDebugState() {
    const cached = {};
    this._ambBufferCache.forEach((v, k) => {
      cached[k] = { format: v.format, duration: v.duration, sampleRate: v.buffer.sampleRate, channels: v.buffer.numberOfChannels, length: v.buffer.length, trimmed: Boolean(v.trimmed) };
    });
    return {
      mode: this.ambienceMode,
      scene: this.ambienceScene,
      resolvedSceneId: this.ambienceActiveSceneId || this.resolveAmbienceSceneId(),
      active: this.ambienceActive,
      isAmbiencePlaying: this.ambienceActive,
      engineKind: this.ambienceEngineKind,
      volume: this.ambienceVolume,
      ducked: this.isMusicDucking,
      duckDb: this.isMusicDucking ? this.ambienceDuckDb : 0,
      duckLinear: this.isMusicDucking ? Number(this.ambienceDuckLinear.toFixed(4)) : 1.0,
      masterGainTarget: Number(this._computeMasterAmbTargetGain().toFixed(6)),
      masterGainCurrent: this._ambMasterGain ? Number(this._ambMasterGain.gain.value.toFixed(6)) : 0,
      supportsOggVorbis: this.supportsOggVorbis,
      channelLevels: { ...this._ambChannelLevels },
      activeLoops: this.getActiveAmbienceLoops(),
      cachedBuffers: cached
    };
  }

  getSnapshot() {
    const tr = this.currentTrack;
    const effEnd = this.getEffectiveEndSec(tr);
    const curSec = this.mediaEl ? Number(this.mediaEl.currentTime || 0) : 0;
    const totalRaw = tr ? Number(tr.file_total_duration_sec || effEnd) : 0;
    const mediaPlaying = Boolean(this.mediaEl && !this.mediaEl.paused && !this.muted);
    return {
      muted: this.muted,
      unlocked: this.unlocked,
      mode: this.mode,
      loopSingle: this.loopSingle,
      musicVolume: this.musicVolume,
      lowFreqWaveEnabled: this.lowFreqWaveEnabled,
      lowFreqWaveActive: this.lowFreqWaveActive,
      cloudFallbackNote: this.cloudFallbackNote,
      playing: Boolean(mediaPlaying || (this.lowFreqWaveActive && !this.muted)),
      mediaPlaying,
      isAmbiencePlaying: this.ambienceActive,
      ambienceMode: this.ambienceMode,
      currentTrackId: tr ? tr.id : null,
      currentTrackTitle: tr ? tr.title : null,
      currentTrackSlug: tr ? this.getTrackSlug(tr.filename) : null,
      currentTrackTagline: tr ? (this.taglines[tr.id] || '') : null,
      currentCueLabel: this.mode === 'direct'
        ? '全曲直播（尾段静音自动截断）'
        : (this.currentCue
          ? this.currentCue.label
          : (this.lowFreqWaveActive ? '低频暖波过渡陪伴中 (<30s)' : null)),
      currentTimeSec: Math.min(effEnd || curSec, curSec),
      effectiveDurationSec: effEnd,
      trimmedTailSec: Math.max(0, totalRaw - effEnd),
      trackCount: this.manifest.tracks.length,
      lowFreqEnergy: this.sampleLowFreqEnergy(),
      timeWindowLabel: this.getTimeWindowMeta().label,
      playSeq: this._playSeq,
      unhandledAbortErrors: this.unhandledAbortErrors,
      ignoredAbortErrors: this.ignoredAbortErrors,
      lastResolvedTrackUrl: this.lastResolvedTrackUrl,
      ambience: {
        scene: this.ambienceScene,
        resolvedSceneId: this.ambienceActiveSceneId || this.resolveAmbienceSceneId(),
        mode: this.ambienceMode,
        volume: this.ambienceVolume,
        active: this.ambienceActive,
        ducked: this.isMusicDucking,
        duckDb: this.isMusicDucking ? this.ambienceDuckDb : 0,
        engineKind: this.ambienceEngineKind,
        channels: { ...this._ambChannelLevels },
        activeLoops: this.getActiveAmbienceLoops(),
        scenes: this.ambienceManifest.scenes
      }
    };
  }

  getTimeWindowMeta(overrideHourFloat = null) {
    let hFloat;
    if (typeof overrideHourFloat === 'number' && Number.isFinite(overrideHourFloat)) {
      hFloat = ((overrideHourFloat % 24) + 24) % 24;
    } else {
      const now = new Date();
      hFloat = now.getHours() + now.getMinutes() / 60;
    }
    // WP-V35-5: zero else-if table-driven time-window lookup (first matching row wins)
    const row = TIME_WINDOW_TABLE.find((w) => w.match(hFloat)) || TIME_WINDOW_TABLE[TIME_WINDOW_TABLE.length - 1];
    const nightAlpha = Math.max(0, Math.min(1, row.alpha(hFloat)));
    return { hourFloat: hFloat, nightAlpha, phase: row.phase, label: row.label };
  }

  getTrackTimeWeight(track, overrideHourFloat = null) {
    if (!track || !track.auto_trigger_in_companion) return 0;
    const dw = Number(track.day_weight ?? 1.0);
    const nw = Number(track.night_weight ?? dw);
    const { nightAlpha } = this.getTimeWindowMeta(overrideHourFloat);
    return Math.max(0, dw * (1 - nightAlpha) + nw * nightAlpha);
  }

  resolveAmbienceSceneId(overrideHourFloat = null) {
    if (this.ambienceScene && this.ambienceScene !== 'auto_tod') {
      return this.ambienceScene;
    }
    const { phase } = this.getTimeWindowMeta(overrideHourFloat);
    if (phase === 'night') return 'ocean';
    if (phase === 'dusk') return 'wind';
    if (phase === 'dawn') return 'birds';
    return 'forest';
  }

  _ensureAmbienceMasterGain(c) {
    if (this._ambMasterGain && this._ambMasterGain.context === c) {
      return this._ambMasterGain;
    }
    const masterGain = c.createGain();
    const target = this._computeMasterAmbTargetGain();
    masterGain.gain.setValueAtTime(Math.max(0.0001, target), c.currentTime);
    masterGain.connect(c.destination);
    this._ambMasterGain = masterGain;
    return masterGain;
  }

  _updateAmbienceDucking(isMusicPlaying, rampSec = 0.6) {
    const shouldDuck = Boolean(isMusicPlaying && !this.muted);
    this.isMusicDucking = shouldDuck;
    if (this._ambMasterGain && this.waveCtx && this.ambienceActive) {
      const now = this.waveCtx.currentTime;
      const g = this._ambMasterGain.gain;
      const target = this._computeMasterAmbTargetGain();
      try {
        g.cancelScheduledValues(now);
        g.setValueAtTime(Math.max(0.0001, g.value), now);
        g.linearRampToValueAtTime(target, now + rampSec);
      } catch {}
    }
  }

  _buildCircularNoiseBuffer(c, durationSec = 12.0) {
    if (this._ambSynthNoiseBuf && this._ambSynthNoiseBuf.context === c && this._ambSynthNoiseBuf.duration === durationSec) {
      return this._ambSynthNoiseBuf.buffer;
    }
    const sr = c.sampleRate;
    const len = Math.floor(sr * durationSec);
    const warmup = Math.floor(sr * 1.0);
    const xfadeLen = Math.floor(sr * 1.5);
    const totalGen = warmup + len + xfadeLen;
    const buf = c.createBuffer(2, len, sr);
    for (let chIdx = 0; chIdx < 2; chIdx++) {
      const raw = new Float32Array(totalGen);
      let b0 = 0;
      let b1 = 0;
      let b2 = 0;
      for (let i = 0; i < totalGen; i++) {
        const w = Math.random() * 2 - 1;
        b0 = 0.996 * b0 + w * 0.029;
        b1 = 0.985 * b1 + w * 0.036;
        b2 = 0.940 * b2 + w * 0.052;
        raw[i] = (b0 + b1 + b2) * 0.56;
      }
      const ch = buf.getChannelData(chIdx);
      for (let i = 0; i < len; i++) {
        ch[i] = raw[warmup + i];
      }
      // Circularly cross-blend tail into head with equal-power sin/cos weights (steady-state power === 1.0, zero seam dip)
      for (let i = 0; i < xfadeLen; i++) {
        const t = i / xfadeLen;
        const wHead = Math.sin(0.5 * Math.PI * t);
        const wTail = Math.cos(0.5 * Math.PI * t);
        ch[i] = ch[i] * wHead + raw[warmup + len + i] * wTail;
      }
    }
    this._ambSynthNoiseBuf = { context: c, duration: durationSec, buffer: buf };
    return buf;
  }

  _trimMp3PaddingAndDeclick(c, decoded) {
    const chCount = decoded.numberOfChannels;
    const origLen = decoded.length;
    const thresh = 1e-4;
    let first = 0;
    let last = origLen - 1;
    const channels = [];
    for (let ch = 0; ch < chCount; ch++) channels.push(decoded.getChannelData(ch));

    outerFirst:
    for (let i = 0; i < origLen; i++) {
      for (let ch = 0; ch < chCount; ch++) {
        if (Math.abs(channels[ch][i]) >= thresh) {
          first = i;
          break outerFirst;
        }
      }
    }
    outerLast:
    for (let i = origLen - 1; i >= first; i--) {
      for (let ch = 0; ch < chCount; ch++) {
        if (Math.abs(channels[ch][i]) >= thresh) {
          last = i;
          break outerLast;
        }
      }
    }
    const newLen = Math.max(128, last - first + 1);
    const out = c.createBuffer(chCount, newLen, decoded.sampleRate);
    const declick = Math.min(64, Math.floor(newLen / 4));
    for (let ch = 0; ch < chCount; ch++) {
      const dst = out.getChannelData(ch);
      const src = channels[ch];
      for (let i = 0; i < newLen; i++) dst[i] = src[first + i];
      // 64-sample equal-power micro-declick wrap blend
      for (let i = 0; i < declick; i++) {
        const t = i / declick;
        const tailIdx = newLen - declick + i;
        const blended = dst[i] * Math.sin(0.5 * Math.PI * t) + dst[tailIdx] * Math.cos(0.5 * Math.PI * t);
        dst[i] = blended;
      }
    }
    return out;
  }

  _startPhysicalAmbienceChannel(c, channelGain, sceneId) {
    const buf = this._buildCircularNoiseBuffer(c, 12.0);
    const created = [];
    let primarySrc = null;
    const makeLayer = (filterType, freq, q, gainVal, lfoHz, lfoDepth, targetParam = 'freq') => {
      const src = c.createBufferSource();
      src.buffer = buf;
      src.loop = true;
      src.loopStart = 0;
      src.loopEnd = buf.duration;
      if (!primarySrc) primarySrc = src;
      const flt = c.createBiquadFilter();
      flt.type = filterType;
      flt.frequency.value = freq;
      flt.Q.value = q;
      const g = c.createGain();
      g.gain.value = gainVal;
      const lfo = c.createOscillator();
      lfo.type = 'sine';
      lfo.frequency.value = lfoHz;
      const lg = c.createGain();
      lg.gain.value = lfoDepth;
      lfo.connect(lg);
      if (targetParam === 'gain') lg.connect(g.gain);
      else lg.connect(flt.frequency);
      src.connect(flt);
      flt.connect(g);
      g.connect(channelGain);
      src.start();
      lfo.start();
      created.push(src, flt, g, lfo, lg);
    };

    let cleanup = null;
    // WP-V35-5: zero else-if table-driven synth layer recipes per ambience scene
    const synthRecipe = AMBIENCE_SYNTH_LAYER_TABLE[sceneId];
    (synthRecipe || AMBIENCE_SYNTH_FALLBACK_LAYERS).forEach((args) => makeLayer(...args));
    if (!synthRecipe) {
      const chirpTimer = window.setInterval(() => {
        if (!this.ambienceActive || this.muted) return;
        try {
          const now = c.currentTime;
          const osc = c.createOscillator();
          const cg = c.createGain();
          const baseF = 2350 + Math.random() * 980;
          osc.type = 'sine';
          osc.frequency.setValueAtTime(baseF, now);
          osc.frequency.exponentialRampToValueAtTime(baseF * (1.12 + Math.random() * 0.14), now + 0.09);
          osc.frequency.exponentialRampToValueAtTime(baseF * 0.94, now + 0.21);
          cg.gain.setValueAtTime(0.0001, now);
          cg.gain.linearRampToValueAtTime(0.045, now + 0.04);
          cg.gain.exponentialRampToValueAtTime(0.0001, now + 0.24);
          osc.connect(cg);
          cg.connect(channelGain);
          osc.start(now);
          osc.stop(now + 0.26);
        } catch {}
      }, 2400);
      cleanup = () => clearInterval(chirpTimer);
    }

    return {
      src: primarySrc,
      gain: channelGain,
      buffer: buf,
      nodes: created,
      cleanup,
      kind: 'physical-synth',
      format: 'synth-12s',
      duration: buf.duration
    };
  }

  async _loadAmbienceBuffer(c, sceneId) {
    if (this._ambBufferCache.has(sceneId)) {
      return this._ambBufferCache.get(sceneId);
    }
    const sceneMeta = (this.ambienceManifest.scenes || []).find((s) => s.id === sceneId);
    if (!sceneMeta || !window.location.protocol.startsWith('http')) {
      return null;
    }
    const candidates = [];
    const primaryFile = sceneMeta.filename;
    const fallbackFile = sceneMeta.mp3_fallback_filename;
    // WP-V35-5: table-driven candidate ordering keyed by primary container kind
    const primaryKind = primaryFile ? (primaryFile.endsWith('.ogg') ? 'ogg' : 'other') : 'none';
    const candidateBuilders = {
      ogg: () => [
        ...(this.supportsOggVorbis ? [{ file: primaryFile, format: 'ogg' }] : []),
        ...(fallbackFile ? [{ file: fallbackFile, format: 'mp3' }] : []),
        ...(this.supportsOggVorbis ? [] : [{ file: primaryFile, format: 'ogg' }])
      ],
      other: () => [{ file: primaryFile, format: primaryFile.endsWith('.mp3') ? 'mp3' : 'ogg' }],
      none: () => []
    };
    candidates.push(...candidateBuilders[primaryKind]());

    for (const cand of candidates) {
      try {
        const url = `${this.ambienceBaseUrl}/${encodeURIComponent(cand.file)}`;
        const resp = await fetch(url, { mode: 'cors' });
        if (!resp.ok) continue;
        const ab = await resp.arrayBuffer();
        let decoded = await c.decodeAudioData(ab.slice(0));
        let trimmed = false;
        if (cand.format === 'mp3') {
          decoded = this._trimMp3PaddingAndDeclick(c, decoded);
          trimmed = true;
        }
        const entry = { buffer: decoded, format: cand.format, duration: decoded.duration, trimmed };
        this._ambBufferCache.set(sceneId, entry);
        return entry;
      } catch {
        // Try next candidate
      }
    }
    return null;
  }

  async preloadAmbienceScene(sceneId) {
    const c = this._ensureWaveCtx();
    if (!c) return null;
    return this._loadAmbienceBuffer(c, sceneId);
  }

  _stopAmbienceChannel(sceneId, immediate = false) {
    const ch = this._ambChannels.get(sceneId);
    if (!ch) return;
    this._ambChannels.delete(sceneId);
    if (ch.cleanup) {
      try { ch.cleanup(); } catch {}
    }
    const c = this.waveCtx;
    const dispose = () => {
      if (ch.src) {
        try { ch.src.stop(); ch.src.disconnect(); } catch {}
      }
      (ch.nodes || []).forEach((n) => {
        try { if (n.stop) n.stop(); if (n.disconnect) n.disconnect(); } catch {}
      });
      try { ch.gain.disconnect(); } catch {}
    };
    if (!immediate && c && ch.gain) {
      try {
        const now = c.currentTime;
        ch.gain.gain.cancelScheduledValues(now);
        ch.gain.gain.setValueAtTime(Math.max(0.0001, ch.gain.gain.value), now);
        ch.gain.gain.linearRampToValueAtTime(0.0001, now + 0.45);
      } catch {}
      window.setTimeout(dispose, 500);
    } else {
      dispose();
    }
  }

  _syncAmbienceFlags() {
    const loops = this.getActiveAmbienceLoops();
    this.ambienceActive = loops.length > 0;
    if (!this.ambienceActive) {
      this.ambienceEngineKind = 'idle';
      this.ambienceActiveSceneId = null;
    } else {
      const hasHw = loops.some((l) => l.engineKind === 'webaudio-hardware-loop');
      this.ambienceEngineKind = hasHw ? 'webaudio-hardware-loop' : 'physical-synth';
      this.ambienceActiveSceneId = loops[0].id;
    }
  }

  async setAmbienceChannelLevel(sceneId, level) {
    const lv = Math.max(0, Math.min(1, Number(level) || 0));
    this._ambChannelLevels[sceneId] = lv;
    if (lv <= 0.001) {
      this._ambChannelLevels[sceneId] = 0;
      this._stopAmbienceChannel(sceneId, false);
      this._syncAmbienceFlags();
      this.emit();
      return;
    }
    if (this.ambienceMode === 'off') {
      this.ambienceMode = 'continuous';
      try { localStorage.setItem('xuanwu_v34_amb_mode', 'continuous'); } catch {}
    }
    if (this.muted) {
      this.emit();
      return;
    }
    this.unlocked = true;
    const c = this._ensureWaveCtx();
    if (!c) return;
    const masterGain = this._ensureAmbienceMasterGain(c);
    const existing = this._ambChannels.get(sceneId);
    if (existing) {
      const now = c.currentTime;
      existing.gain.gain.cancelScheduledValues(now);
      existing.gain.gain.setTargetAtTime(lv, now, 0.10);
      this._syncAmbienceFlags();
      this.emit();
      return;
    }

    const seq = ++this._ambSessionSeq;
    const chGain = c.createGain();
    chGain.gain.setValueAtTime(0.0001, c.currentTime);
    chGain.connect(masterGain);

    // Reserve active slot immediately so rapid status queries reflect intent
    const loaded = await this._loadAmbienceBuffer(c, sceneId);
    if (this.muted || (this._ambChannelLevels[sceneId] || 0) <= 0.001 || (seq < this._ambSessionSeq && this._ambChannels.has(sceneId))) {
      try { chGain.disconnect(); } catch {}
      return;
    }
    if (this._ambChannels.has(sceneId)) {
      try { chGain.disconnect(); } catch {}
      const cur = this._ambChannels.get(sceneId);
      cur.gain.gain.setTargetAtTime(this._ambChannelLevels[sceneId], c.currentTime, 0.10);
      this._syncAmbienceFlags();
      this.emit();
      return;
    }

    const targetLv = this._ambChannelLevels[sceneId];
    if (loaded && loaded.buffer) {
      const src = c.createBufferSource();
      src.buffer = loaded.buffer;
      src.loop = true;
      src.loopStart = 0;
      src.loopEnd = loaded.buffer.duration;
      src.connect(chGain);
      const now = c.currentTime;
      src.start(now);
      chGain.gain.cancelScheduledValues(now);
      chGain.gain.setValueAtTime(0.0001, now);
      chGain.gain.linearRampToValueAtTime(targetLv, now + 0.55);
      this._ambChannels.set(sceneId, {
        src,
        gain: chGain,
        buffer: loaded.buffer,
        nodes: [],
        cleanup: null,
        kind: 'webaudio-hardware-loop',
        format: loaded.format,
        duration: loaded.buffer.duration
      });
    } else {
      const synthCh = this._startPhysicalAmbienceChannel(c, chGain, sceneId);
      const now = c.currentTime;
      chGain.gain.cancelScheduledValues(now);
      chGain.gain.setValueAtTime(0.0001, now);
      chGain.gain.linearRampToValueAtTime(targetLv, now + 0.55);
      this._ambChannels.set(sceneId, synthCh);
    }

    const musicPlaying = Boolean(this.mediaEl && !this.mediaEl.paused);
    this._syncAmbienceFlags();
    this._updateAmbienceDucking(musicPlaying, 0.35);
    this.emit();
  }

  async setAmbienceScene(sceneId) {
    this.ambienceScene = sceneId || 'auto_tod';
    try { localStorage.setItem('xuanwu_v34_amb_scene', this.ambienceScene); } catch {}
    const resolved = this.resolveAmbienceSceneId();
    Object.keys(this._ambChannelLevels).forEach((k) => {
      this._ambChannelLevels[k] = k === resolved ? 1.0 : 0;
      if (k !== resolved) this._stopAmbienceChannel(k, false);
    });
    if (!this.muted && (this.ambienceMode === 'continuous' || this.ambienceActive)) {
      this.unlocked = true;
      await this.setAmbienceChannelLevel(resolved, 1.0);
    } else {
      this._syncAmbienceFlags();
      this.emit();
    }
  }

  setAmbienceMode(mode) {
    const valid = (mode === 'off' || mode === 'interlude' || mode === 'continuous') ? mode : 'continuous';
    this.ambienceMode = valid;
    try { localStorage.setItem('xuanwu_v34_amb_mode', valid); } catch {}
    // WP-V35-5: zero else-if ambience mode dispatch table
    const modeHandlers = {
      off: () => this.stopAmbience(false),
      continuous: () => {
        if (this.muted) return;
        this.unlocked = true;
        void this.startAmbience(true);
      },
      interlude: () => {
        const musicActive = Boolean(this.mediaEl && !this.mediaEl.paused);
        const action = musicActive ? 'stop' : ((!this.muted && !this.ambienceActive) ? 'start' : 'noop');
        ({
          stop: () => this.stopAmbience(false),
          start: () => { void this.startAmbience(false); },
          noop: () => {}
        })[action]();
      }
    };
    modeHandlers[valid]();
    this.emit();
  }

  setAmbienceVolume(vol) {
    const v = Math.max(0, Math.min(1, Number(vol) || 0));
    this.ambienceVolume = v;
    try { localStorage.setItem('xuanwu_v34_amb_vol', String(v)); } catch {}
    if (this._ambMasterGain && this.waveCtx) {
      const now = this.waveCtx.currentTime;
      this._ambMasterGain.gain.cancelScheduledValues(now);
      this._ambMasterGain.gain.setTargetAtTime(this._computeMasterAmbTargetGain(), now, 0.10);
    }
    this.emit();
  }

  setMusicVolume(vol) {
    const v = Math.max(0, Math.min(1, Number(vol) || 0));
    this.musicVolume = v;
    try { localStorage.setItem('xuanwu_v34_music_vol', String(v)); } catch {}
    if (this.currentTrack && this.mediaEl && !this.mediaEl.paused && !this.muted) {
      const target = this._computeTrackTargetGain(this.currentTrack);
      if (this.useWebAudioGraph && this.ctx && this.gainNode) {
        const now = this.ctx.currentTime;
        this.gainNode.gain.cancelScheduledValues(now);
        this.gainNode.gain.setTargetAtTime(target, now, 0.08);
      } else {
        this.mediaEl.volume = Math.max(0, Math.min(1, target * 0.6));
      }
    }
    this.emit();
  }

  stopAmbience(immediate = false) {
    this._ambSessionSeq++;
    const ids = Array.from(this._ambChannels.keys());
    ids.forEach((id) => this._stopAmbienceChannel(id, immediate));
    if (this._ambMasterGain && this.waveCtx && !immediate) {
      try {
        const now = this.waveCtx.currentTime;
        this._ambMasterGain.gain.cancelScheduledValues(now);
        this._ambMasterGain.gain.setValueAtTime(Math.max(0.0001, this._ambMasterGain.gain.value), now);
        this._ambMasterGain.gain.linearRampToValueAtTime(0.0001, now + 0.55);
      } catch {}
    }
    this.ambienceActive = false;
    this.ambienceEngineKind = 'idle';
    this.ambienceActiveSceneId = null;
  }

  async startAmbience(forceStart = false) {
    if (this.muted || (!forceStart && this.ambienceMode === 'off')) return;
    const c = this._ensureWaveCtx();
    if (!c) return;
    this._ensureAmbienceMasterGain(c);

    // Ensure at least one channel has non-zero level
    const activeIds = Object.keys(this._ambChannelLevels).filter((k) => this._ambChannelLevels[k] > 0.001);
    const targets = activeIds.length ? activeIds : [this.resolveAmbienceSceneId()];
    if (!activeIds.length) {
      this._ambChannelLevels[targets[0]] = 1.0;
    }
    await Promise.all(targets.map((id) => this.setAmbienceChannelLevel(id, this._ambChannelLevels[id] || 1.0)));
    const musicPlaying = Boolean(this.mediaEl && !this.mediaEl.paused);
    this._updateAmbienceDucking(musicPlaying, 0.5);
    this.emit();
  }

  _ensureWaveCtx() {
    if (!this.waveCtx) {
      const AC = window.AudioContext || window.webkitAudioContext;
      if (!AC) return null;
      try {
        this.waveCtx = new AC();
      } catch {
        return null;
      }
    }
    if (this.waveCtx.state === 'suspended') {
      this.waveCtx.resume().catch(() => {});
    }
    return this.waveCtx;
  }

  startWarmLowFreqWave(durationSec = 22, onComplete = null) {
    if (this.muted || !this.lowFreqWaveEnabled) {
      if (onComplete) onComplete();
      return;
    }
    const c = this._ensureWaveCtx();
    if (!c) {
      if (onComplete) onComplete();
      return;
    }
    this.stopWarmLowFreqWave(true);

    // Circular equal-power 12.0s buffer — zero seam dip
    const buf = this._buildCircularNoiseBuffer(c, 12.0);
    const src = c.createBufferSource();
    src.buffer = buf;
    src.loop = true;
    src.loopStart = 0;
    src.loopEnd = buf.duration;

    const lp1 = c.createBiquadFilter();
    lp1.type = 'lowpass';
    lp1.frequency.setValueAtTime(158, c.currentTime);
    lp1.Q.value = 0.72;

    const lp2 = c.createBiquadFilter();
    lp2.type = 'lowpass';
    lp2.frequency.setValueAtTime(225, c.currentTime);
    lp2.Q.value = 0.55;

    const lfo = c.createOscillator();
    lfo.type = 'sine';
    lfo.frequency.setValueAtTime(0.11, c.currentTime);

    const lfoGain = c.createGain();
    lfoGain.gain.setValueAtTime(48, c.currentTime);
    lfo.connect(lfoGain);
    lfoGain.connect(lp1.frequency);

    const g = c.createGain();
    const now = c.currentTime;
    g.gain.setValueAtTime(0.0001, now);
    g.gain.exponentialRampToValueAtTime(0.042, now + 1.8);

    src.connect(lp1);
    lp1.connect(lp2);
    lp2.connect(g);
    g.connect(c.destination);
    src.start(now);
    lfo.start(now);

    this.waveNodes = { src, lfo, g, ctx: c };
    this.lowFreqWaveActive = true;
    this.emit();

    if (durationSec > 0) {
      const durMs = Math.min(28500, Math.max(3500, durationSec * 1000));
      this.waveStopTimerId = window.setTimeout(() => {
        this.fadeOutWarmLowFreqWave(2.4);
        if (onComplete) onComplete();
      }, Math.max(1500, durMs - 2200));
    }
  }

  fadeOutWarmLowFreqWave(fadeSec = 1.8) {
    if (this.waveStopTimerId !== null) {
      clearTimeout(this.waveStopTimerId);
      this.waveStopTimerId = null;
    }
    if (!this.waveNodes) return;
    const n = this.waveNodes;
    this.waveNodes = null;
    try {
      const t = n.ctx.currentTime;
      n.g.gain.cancelScheduledValues(t);
      n.g.gain.setValueAtTime(Math.max(0.0001, n.g.gain.value), t);
      n.g.gain.exponentialRampToValueAtTime(0.0001, t + fadeSec);
      window.setTimeout(() => {
        try { n.src.stop(); n.lfo.stop(); n.g.disconnect(); } catch {}
        this.lowFreqWaveActive = false;
        this.emit();
      }, fadeSec * 1000 + 90);
    } catch {
      this.lowFreqWaveActive = false;
      this.emit();
    }
  }

  stopWarmLowFreqWave(immediate = false) {
    if (this.waveStopTimerId !== null) {
      clearTimeout(this.waveStopTimerId);
      this.waveStopTimerId = null;
    }
    if (!this.waveNodes) {
      this.lowFreqWaveActive = false;
      return;
    }
    if (!immediate) {
      this.fadeOutWarmLowFreqWave(0.55);
      return;
    }
    const n = this.waveNodes;
    this.waveNodes = null;
    try { n.src.stop(); n.lfo.stop(); n.g.disconnect(); } catch {}
    this.lowFreqWaveActive = false;
  }

  toggleLowFreqWave() {
    this.lowFreqWaveEnabled = !this.lowFreqWaveEnabled;
    try {
      localStorage.setItem('xuanwu_lowfreq_wave_v32', String(this.lowFreqWaveEnabled));
    } catch {}
    const waveAction = !this.lowFreqWaveEnabled
      ? 'stop'
      : ((!this.muted && this.unlocked && (!this.mediaEl || this.mediaEl.paused)) ? 'start' : 'noop');
    ({
      stop: () => this.stopWarmLowFreqWave(false),
      start: () => this.startWarmLowFreqWave(18, () => this.triggerNextCue()),
      noop: () => {}
    })[waveAction]();
    this.emit();
    return this.lowFreqWaveEnabled;
  }

  toggleLoopSingle() {
    this.loopSingle = !this.loopSingle;
    this.emit();
    return this.loopSingle;
  }

  unlockOnFirstGesture() {
    if (this.unlocked) return;
    this.unlocked = true;
    if (this.muted) {
      this.emit();
      return;
    }
    if (this.ambienceMode === 'continuous' && !this.ambienceActive) {
      void this.startAmbience(true);
    }
    if (this.lowFreqWaveEnabled) {
      this.startWarmLowFreqWave(18, () => {
        if (!this.muted && this.mode === 'auto' && (!this.mediaEl || this.mediaEl.paused)) {
          this.triggerNextCue();
        }
      });
      this.restTimerId = window.setTimeout(() => {
        if (!this.muted && this.mode === 'auto') this.triggerNextCue();
      }, 4200);
    } else {
      this.triggerNextCue();
    }
  }

  pauseMusic() {
    this._playSeq++;
    this.clearTimers();
    if (this.mediaEl && !this.mediaEl.paused) {
      this.mediaEl.pause();
    }
    this._stopProgressWatch();
    // Restore ambience from -4.0 dB ducking back to 1.0x
    if (this.ambienceActive && !this.muted) {
      this._updateAmbienceDucking(false, 0.6);
    }
    this.emit();
  }

  prevTrack() {
    const tracks = this.manifest.tracks || [];
    if (!tracks.length) return false;
    const idx = this.currentTrack ? tracks.findIndex((t) => t.id === this.currentTrack.id) : 0;
    const nextIdx = (idx - 1 + tracks.length) % tracks.length;
    return this.playTrackById(tracks[nextIdx].id);
  }

  nextTrack() {
    const tracks = this.manifest.tracks || [];
    if (!tracks.length) return false;
    const idx = this.currentTrack ? tracks.findIndex((t) => t.id === this.currentTrack.id) : -1;
    const nextIdx = (idx + 1) % tracks.length;
    return this.playTrackById(tracks[nextIdx].id);
  }

  toggleMute() {
    this.muted = !this.muted;
    try {
      localStorage.setItem(this.manifest.sampler_defaults.persist_mute_key, String(this.muted));
    } catch {}

    this._playSeq++;
    this.clearTimers();
    const fadeMs = this.manifest.sampler_defaults.mute_toggle_fade_ms || 500;
    const fadeSec = fadeMs / 1000;

    if (this.muted) {
      this.stopWarmLowFreqWave(false);
      this.stopAmbience(false);
      if (this.mediaEl && !this.mediaEl.paused) {
        if (this.useWebAudioGraph && this.ctx && this.gainNode) {
          const now = this.ctx.currentTime;
          this.gainNode.gain.cancelScheduledValues(now);
          this.gainNode.gain.setValueAtTime(Math.max(0.0001, this.gainNode.gain.value), now);
          this.gainNode.gain.exponentialRampToValueAtTime(0.0001, now + fadeSec);
          window.setTimeout(() => {
            if (this.muted && this.mediaEl) {
              this.mediaEl.pause();
              this._stopProgressWatch();
              this.emit();
            }
          }, fadeMs + 40);
        } else {
          this._rampElementVolume(this.mediaEl.volume, 0, fadeMs, () => {
            if (this.muted && this.mediaEl) {
              this.mediaEl.pause();
              this._stopProgressWatch();
              this.emit();
            }
          });
        }
      } else {
        this._stopProgressWatch();
      }
    } else {
      this.unlocked = true;
      if (this.ambienceMode === 'continuous') {
        void this.startAmbience(true);
      }
      if (this.mode === 'direct' && this.currentTrack) {
        this.playTrackById(this.currentTrack.id);
      } else {
        if (this.lowFreqWaveEnabled) this.startWarmLowFreqWave(16);
        this.triggerNextCue();
      }
    }

    this.emit();
    return this.muted;
  }

  sampleLowFreqEnergy() {
    if (this.muted) return 0;
    if (this.mediaEl && !this.mediaEl.paused) {
      if (this.useWebAudioGraph && this.analyser && this.freqBins) {
        this.analyser.getByteFrequencyData(this.freqBins);
        let sum = 0;
        const bins = Math.min(12, this.freqBins.length);
        for (let i = 1; i < bins; i++) sum += this.freqBins[i];
        const energy = Math.min(1, sum / ((bins - 1) * 210));
        if (energy > 0.002) return energy;
      }
      return 0.14 + 0.08 * Math.sin(performance.now() * 0.0021);
    }
    if (this.lowFreqWaveActive) return 0.09 + 0.045 * Math.sin(performance.now() * 0.0014);
    return 0;
  }

  getTrackSlug(filename) {
    if (this.filenameToSlug[filename]) return this.filenameToSlug[filename];
    const idx = (this.manifest.tracks || []).findIndex((t) => t.filename === filename);
    if (idx >= 0) return `track_${String(idx + 1).padStart(2, '0')}.mp3`;
    return filename;
  }

  _resolveTrackUrl(filename) {
    const slug = this.getTrackSlug(filename);
    if (window.location.protocol === 'file:') {
      // Deterministic ASCII slug in persistent Developer directory (never /private/tmp)
      return `./audio/tracks/${encodeURIComponent(slug)}`;
    }
    return `${this.audioBaseUrl}/${encodeURIComponent(slug)}`;
  }

  getAllTrackUrls() {
    return (this.manifest.tracks || []).map((t) => ({
      id: t.id,
      title: t.title,
      filename: t.filename,
      slug: this.getTrackSlug(t.filename),
      url: this._resolveTrackUrl(t.filename)
    }));
  }

  _computeTrackTargetGain(tr) {
    const baseVol = this.manifest.sampler_defaults.master_companion_volume || 0.62;
    const norm = Number(tr && tr.normalized_gain_linear ? tr.normalized_gain_linear : 1.0);
    return Math.max(0.001, Math.min(2.2, baseVol * norm * (this.musicVolume / 0.78)));
  }

  _ensureAudioGraph() {
    const isHttp = window.location.protocol.startsWith('http');
    if (!this.mediaEl) {
      this.mediaEl = new Audio();
      this.mediaEl.preload = 'metadata';
      // WP-V34-1: strictly set crossOrigin only on http/https, never on file://
      if (isHttp) {
        this.mediaEl.crossOrigin = 'anonymous';
      } else {
        this.mediaEl.removeAttribute('crossorigin');
      }
      this._bindTruncationGuards();
    }
    if (!isHttp) {
      this.useWebAudioGraph = false;
      return;
    }
    if (!this.ctx) {
      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      if (!AudioCtx) {
        this.useWebAudioGraph = false;
        return;
      }
      try {
        this.ctx = new AudioCtx();
        this.gainNode = this.ctx.createGain();
        this.gainNode.gain.value = 0.0001;
        this.analyser = this.ctx.createAnalyser();
        this.analyser.fftSize = 64;
        this.analyser.smoothingTimeConstant = 0.88;
        this.freqBins = new Uint8Array(this.analyser.frequencyBinCount);

        this.sourceNode = this.ctx.createMediaElementSource(this.mediaEl);
        this.sourceNode.connect(this.gainNode);
        this.gainNode.connect(this.analyser);
        this.analyser.connect(this.ctx.destination);
      } catch {
        this.useWebAudioGraph = false;
      }
    }
    if (this.ctx && this.ctx.state === 'suspended') {
      this.ctx.resume().catch(() => {});
    }
  }

  _scheduleSafeSeek(targetSec, seq) {
    if (!this.mediaEl) return;
    if (this._loadedMetaHandler) {
      this.mediaEl.removeEventListener('loadedmetadata', this._loadedMetaHandler);
      this._loadedMetaHandler = null;
    }
    const safeTarget = Math.max(0, Number(targetSec) || 0);
    if (this.mediaEl.readyState >= 1) {
      this._pendingSeekSec = null;
      try {
        this.mediaEl.currentTime = safeTarget;
        this.fadingOutTail = false;
      } catch {}
      return;
    }
    this._pendingSeekSec = safeTarget;
    const onMeta = () => {
      this._loadedMetaHandler = null;
      if (seq !== this._playSeq || !this.mediaEl) return;
      if (this._pendingSeekSec !== null && this.mediaEl.readyState >= 1) {
        const t = this._pendingSeekSec;
        this._pendingSeekSec = null;
        try {
          if (t > 0 || this.mediaEl.currentTime > 0.05) {
            this.mediaEl.currentTime = t;
          }
          this.fadingOutTail = false;
          this.emit();
        } catch {}
      }
    };
    this._loadedMetaHandler = onMeta;
    this.mediaEl.addEventListener('loadedmetadata', onMeta, { once: true });
  }

  _checkSilentTailBoundary() {
    if (!this.currentTrack || !this.mediaEl || this.mediaEl.paused || this._handlingEnd) return;
    const effEnd = this.getEffectiveEndSec(this.currentTrack);
    const windowEnd = (this.mode === 'auto' && this.currentCue)
      ? Math.min(effEnd, this.currentCue.out_sec)
      : effEnd;
    if (windowEnd <= 0) return;

    const cur = this.mediaEl.currentTime;
    const fadeOutSec = Math.min(2.4, Math.max(0.8, (this.manifest.sampler_defaults.fade_out_sec || 2.6) * 0.7));
    if (!this.fadingOutTail && cur >= windowEnd - fadeOutSec && cur < windowEnd - 0.12) {
      this.fadingOutTail = true;
      if (this.useWebAudioGraph && this.ctx && this.gainNode) {
        const now = this.ctx.currentTime;
        const rem = Math.max(0.25, windowEnd - cur);
        this.gainNode.gain.cancelScheduledValues(now);
        this.gainNode.gain.setValueAtTime(Math.max(0.0001, this.gainNode.gain.value), now);
        this.gainNode.gain.exponentialRampToValueAtTime(0.0001, now + rem);
      } else {
        this._rampElementVolume(this.mediaEl.volume, 0, Math.max(250, (windowEnd - cur) * 1000));
      }
    }

    if (cur >= windowEnd - 0.12) {
      this._handleEffectiveTrackEnd();
    } else {
      this.emit();
    }
  }

  _startProgressWatch() {
    this._stopProgressWatch();
    this.progressTimerId = window.setInterval(() => {
      if (!this.mediaEl || this.mediaEl.paused || this.muted) {
        this._stopProgressWatch();
        return;
      }
      this._checkSilentTailBoundary();
    }, 100);
  }

  _stopProgressWatch() {
    if (this.progressTimerId !== null) {
      clearInterval(this.progressTimerId);
      this.progressTimerId = null;
    }
  }

  _bindTruncationGuards() {
    if (!this.mediaEl) return;
    this.mediaEl.addEventListener('playing', () => {
      this._startProgressWatch();
      if (this.ambienceMode === 'continuous' && this.ambienceActive) {
        this._updateAmbienceDucking(true, 0.6);
      }
    });
    this.mediaEl.addEventListener('pause', () => {
      this._stopProgressWatch();
      if (!this.muted && this.ambienceActive) {
        this._updateAmbienceDucking(false, 0.6);
      }
    });
    this.mediaEl.addEventListener('timeupdate', () => this._checkSilentTailBoundary());
    this.mediaEl.addEventListener('ended', () => this._handleEffectiveTrackEnd());
  }

  _handleEffectiveTrackEnd() {
    if (!this.mediaEl || this._handlingEnd) return;
    this._handlingEnd = true;
    try {
      this.mediaEl.pause();
      this._stopProgressWatch();
      this.fadingOutTail = false;
      this.clearTimers();
      if (this.muted) {
        this.emit();
        return;
      }
      if (this.mode === 'direct' && this.currentTrack) {
        const curId = this.currentTrack.id;
        if (this.loopSingle) {
          this._handlingEnd = false;
          this.playTrackById(curId);
          return;
        }
        const idx = this.manifest.tracks.findIndex((t) => t.id === curId);
        const nextTr = this.manifest.tracks[(idx + 1) % this.manifest.tracks.length];
        this._handlingEnd = false;
        this.playTrackById(nextTr.id);
        return;
      }
      this.currentCue = null;
      if (this.ambienceActive) this._updateAmbienceDucking(false, 0.6);
      this.emit();
      this._scheduleBreathingRest();
    } finally {
      this._handlingEnd = false;
    }
  }

  _anchorAndRampMusicGain(targetLinearGain, rampSec = 0.35) {
    const rampPath = (this.useWebAudioGraph && this.ctx && this.gainNode) ? 'graph' : (this.mediaEl ? 'element' : 'none');
    ({
      graph: () => {
        const now = this.ctx.currentTime;
        const g = this.gainNode.gain;
        g.cancelScheduledValues(now);
        g.setValueAtTime(Math.max(0.0001, g.value), now);
        g.exponentialRampToValueAtTime(Math.max(0.0001, targetLinearGain), now + rampSec);
        this.lastGainRampAnchor = { now, targetLinearGain, rampSec };
      },
      element: () => this._rampElementVolume(Math.max(0.001, this.mediaEl.volume || 0.001), Math.min(0.88, targetLinearGain * 0.48), rampSec * 1000),
      none: () => {}
    })[rampPath]();
  }

  _applyAmbiencePolicyOnMusicStart() {
    // WP-V34-1: NEVER call stopAmbience() when music plays in continuous mode; smoothly duck -4.0 dB
    const continuousAction = this.ambienceActive ? 'duck' : (this.muted ? 'noop' : 'start');
    const policyTable = {
      continuous: () => ({
        duck: () => this._updateAmbienceDucking(true, 0.6),
        start: () => {
          this.isMusicDucking = true;
          void this.startAmbience(true);
        },
        noop: () => {}
      })[continuousAction](),
      interlude: () => { if (this.ambienceActive) this.stopAmbience(false); },
      off: () => {}
    };
    (policyTable[this.ambienceMode] || policyTable.off)();
  }

  playTrackById(trackId) {
    const tr = this.manifest.tracks.find((x) => x.id === trackId);
    if (!tr) return false;
    const seq = ++this._playSeq;
    this.unlocked = true;
    if (this.muted) {
      this.muted = false;
      try {
        localStorage.setItem(this.manifest.sampler_defaults.persist_mute_key, 'false');
      } catch {}
    }
    this.mode = 'direct';
    this.currentTrack = tr;
    this.currentCue = null;
    this.fadingOutTail = false;
    this._pendingSeekSec = null;
    this._handlingEnd = false;
    this.cloudFallbackNote = false;
    this.clearTimers();
    this.fadeOutWarmLowFreqWave(1.2);
    this._ensureAudioGraph();
    if (!this.mediaEl) return false;

    const targetGain = this._computeTrackTargetGain(tr);
    const url = this._resolveTrackUrl(tr.filename);
    this.lastResolvedTrackUrl = url;
    this.mediaEl.src = url;
    this._scheduleSafeSeek(0, seq);

    if (this.useWebAudioGraph && this.ctx && this.gainNode) {
      const now = this.ctx.currentTime;
      this.gainNode.gain.cancelScheduledValues(now);
      this.gainNode.gain.setValueAtTime(0.0001, now);
    } else {
      this.mediaEl.volume = 0.001;
    }

    const playPromise = this.mediaEl.play();
    if (playPromise && typeof playPromise.then === 'function') {
      playPromise.then(() => {
        if (seq !== this._playSeq || this.muted || !this.mediaEl) return;
        this.cloudFallbackNote = false;
        this.lastPlayError = null;
        this._applyAmbiencePolicyOnMusicStart();
        this._anchorAndRampMusicGain(targetGain, 0.35);
        this._startProgressWatch();
        this.emit();
      }).catch((err) => {
        // Ignore stale track switches and AbortError without latching cloudFallbackNote
        if (seq !== this._playSeq) {
          this.ignoredAbortErrors++;
          return;
        }
        const errName = err && err.name ? String(err.name) : '';
        if (errName === 'AbortError') {
          this.ignoredAbortErrors++;
          return;
        }
        this.lastPlayError = `${errName || 'Error'}: ${err && err.message ? err.message : ''}`;
        if (errName === 'NotAllowedError') {
          // Autoplay gesture policy before interaction — do not poison fallback state
          this.emit();
          return;
        }
        this.cloudFallbackNote = true;
        if (this.lowFreqWaveEnabled) this.startWarmLowFreqWave(24);
        this.emit();
      });
    }

    this.emit();
    return true;
  }

  returnToAutoCompanion() {
    this.mode = 'auto';
    this.loopSingle = false;
    this.fadingOutTail = false;
    this._pendingSeekSec = null;
    this.clearTimers();
    if (!this.muted) {
      this.unlocked = true;
      if (this.lowFreqWaveEnabled) this.startWarmLowFreqWave(16);
      this.triggerNextCue();
    }
    this.emit();
  }

  seekToRatio(ratio) {
    if (!this.mediaEl || !this.currentTrack) return;
    const eff = this.getEffectiveEndSec(this.currentTrack);
    if (eff <= 1) return;
    const target = Math.max(0, Math.min(eff - 0.4, ratio * eff));
    if (this.mediaEl.readyState >= 1) {
      this._pendingSeekSec = null;
      try {
        this.mediaEl.currentTime = target;
        this.fadingOutTail = false;
        this.emit();
      } catch {}
    } else {
      this._scheduleSafeSeek(target, this._playSeq);
    }
  }

  _rampElementVolume(fromVol, toVol, durationMs, onDone) {
    if (this.fadeIntervalId !== null) {
      clearInterval(this.fadeIntervalId);
      this.fadeIntervalId = null;
    }
    const steps = Math.max(8, Math.round(durationMs / 35));
    let step = 0;
    this.fadeIntervalId = window.setInterval(() => {
      step++;
      const t = Math.min(1, step / steps);
      if (this.mediaEl) {
        this.mediaEl.volume = Math.max(0, Math.min(1, fromVol + (toVol - fromVol) * t));
      }
      if (t >= 1) {
        clearInterval(this.fadeIntervalId);
        this.fadeIntervalId = null;
        if (onDone) onDone();
      }
    }, Math.max(20, durationMs / steps));
  }

  _pickNextCue(overrideHourFloat = null, mutateHistory = true) {
    const groups = [];
    for (const t of this.manifest.tracks) {
      const w = this.getTrackTimeWeight(t, overrideHourFloat);
      if (w <= 0 || !Array.isArray(t.cue_windows) || !t.cue_windows.length) continue;
      const allWins = t.cue_windows.map((cue, idx) => ({ track: t, cue, key: `${t.id}#${idx}` }));
      const freshWins = allWins.filter((c) => !this.lastCueIds.includes(c.key));
      const usable = freshWins.length ? freshWins : allWins;
      groups.push({ track: t, weight: w, usable });
    }
    if (!groups.length) return null;

    const freshGroups = groups.filter((g) => g.usable.some((c) => !this.lastCueIds.includes(c.key)));
    const activeGroups = freshGroups.length ? freshGroups : groups;

    const totalWeight = activeGroups.reduce((acc, g) => acc + g.weight, 0);
    let r = Math.random() * totalWeight;
    let chosenGroup = activeGroups[activeGroups.length - 1];
    for (const g of activeGroups) {
      r -= g.weight;
      if (r <= 0) {
        chosenGroup = g;
        break;
      }
    }
    const chosen = chosenGroup.usable[Math.floor(Math.random() * chosenGroup.usable.length)];
    if (mutateHistory) {
      this.lastCueIds.push(chosen.key);
      if (this.lastCueIds.length > 6) this.lastCueIds.shift();
    }
    return chosen;
  }

  sampleMonteCarlo(iterations = 1000, overrideHourFloat = null) {
    const savedHistory = this.lastCueIds.slice();
    this.lastCueIds = [];
    const byCategory = {};
    const byTrack = {};
    for (let i = 0; i < iterations; i++) {
      const picked = this._pickNextCue(overrideHourFloat, true);
      if (!picked) continue;
      const cat = picked.track.mood_category || 'unknown';
      byCategory[cat] = (byCategory[cat] || 0) + 1;
      byTrack[picked.track.id] = (byTrack[picked.track.id] || 0) + 1;
    }
    this.lastCueIds = savedHistory;
    const eerieRatio = (byCategory.eerie_tragic || 0) / Math.max(1, iterations);
    return {
      iterations,
      windowMeta: this.getTimeWindowMeta(overrideHourFloat),
      eerieTragicCount: byCategory.eerie_tragic || 0,
      eerieTragicRatio: Number(eerieRatio.toFixed(4)),
      byCategory,
      byTrack
    };
  }

  triggerNextCue() {
    if (this.muted) return;
    const seq = ++this._playSeq;
    this.mode = 'auto';
    this.fadingOutTail = false;
    this._pendingSeekSec = null;
    this._handlingEnd = false;
    this.clearTimers();
    this._ensureAudioGraph();
    if (!this.mediaEl) return;

    const picked = this._pickNextCue();
    if (!picked) return;

    this.currentTrack = picked.track;
    this.currentCue = picked.cue;

    const effEnd = this.getEffectiveEndSec(picked.track);
    const cueOut = Math.min(effEnd, picked.cue.out_sec);
    const { fade_in_sec, fade_out_sec } = this.manifest.sampler_defaults;
    const targetGain = this._computeTrackTargetGain(picked.track);
    const cueDuration = Math.max(6, cueOut - picked.cue.in_sec);

    const url = this._resolveTrackUrl(picked.track.filename);
    this.lastResolvedTrackUrl = url;
    this.mediaEl.src = url;
    this._scheduleSafeSeek(picked.cue.in_sec, seq);

    if (this.useWebAudioGraph && this.ctx && this.gainNode) {
      const now = this.ctx.currentTime;
      this.gainNode.gain.cancelScheduledValues(now);
      this.gainNode.gain.setValueAtTime(0.0001, now);
    } else {
      this.mediaEl.volume = 0.001;
    }

    const playPromise = this.mediaEl.play();
    if (playPromise && typeof playPromise.then === 'function') {
      playPromise.then(() => {
        if (seq !== this._playSeq || this.muted || !this.mediaEl) return;
        this.cloudFallbackNote = false;
        this.lastPlayError = null;
        this.fadeOutWarmLowFreqWave(2.0);
        this._applyAmbiencePolicyOnMusicStart();
        this._anchorAndRampMusicGain(targetGain, fade_in_sec || 0.35);
        this._startProgressWatch();
        this.emit();

        const fadeStartMs = Math.max(2000, (cueDuration - fade_out_sec) * 1000);
        this.cueTimerId = window.setTimeout(() => {
          if (seq !== this._playSeq || this.muted || !this.mediaEl || this.mode !== 'auto') return;
          if (this.useWebAudioGraph && this.ctx && this.gainNode) {
            const now2 = this.ctx.currentTime;
            this.gainNode.gain.cancelScheduledValues(now2);
            this.gainNode.gain.setValueAtTime(Math.max(0.0001, this.gainNode.gain.value), now2);
            this.gainNode.gain.exponentialRampToValueAtTime(0.0001, now2 + fade_out_sec);
            this.restTimerId = window.setTimeout(() => {
              if (seq !== this._playSeq) return;
              if (this.mediaEl) this.mediaEl.pause();
              this._stopProgressWatch();
              this.currentCue = null;
              if (this.ambienceActive) this._updateAmbienceDucking(false, 0.6);
              this.emit();
              this._scheduleBreathingRest();
            }, fade_out_sec * 1000 + 80);
          } else {
            this._rampElementVolume(this.mediaEl.volume, 0, fade_out_sec * 1000, () => {
              if (seq !== this._playSeq) return;
              if (this.mediaEl) this.mediaEl.pause();
              this._stopProgressWatch();
              this.currentCue = null;
              if (this.ambienceActive) this._updateAmbienceDucking(false, 0.6);
              this.emit();
              this._scheduleBreathingRest();
            });
          }
        }, fadeStartMs);
      }).catch((err) => {
        if (seq !== this._playSeq) {
          this.ignoredAbortErrors++;
          return;
        }
        const errName = err && err.name ? String(err.name) : '';
        if (errName === 'AbortError') {
          this.ignoredAbortErrors++;
          return;
        }
        this.lastPlayError = `${errName || 'Error'}: ${err && err.message ? err.message : ''}`;
        if (errName === 'NotAllowedError') {
          this.emit();
          return;
        }
        this.cloudFallbackNote = true;
        if (this.lowFreqWaveEnabled && !this.lowFreqWaveActive) {
          this.startWarmLowFreqWave(22);
        }
        this.emit();
      });
    }
  }

  _scheduleBreathingRest() {
    if (this.muted || this.mode !== 'auto') return;
    if (this.ambienceMode === 'interlude' || (this.ambienceMode === 'continuous' && !this.ambienceActive)) {
      void this.startAmbience(false);
    }
    if (this.lowFreqWaveEnabled) {
      this.startWarmLowFreqWave(22, () => {
        if (!this.muted && this.mode === 'auto') this.triggerNextCue();
      });
    } else {
      const [minSec, maxSec] = this.manifest.sampler_defaults.rest_interval_range_sec;
      const waitMs = (minSec + Math.random() * (maxSec - minSec)) * 1000;
      this.restTimerId = window.setTimeout(() => {
        if (!this.muted) this.triggerNextCue();
      }, waitMs);
    }
  }

  clearTimers() {
    if (this.cueTimerId !== null) { clearTimeout(this.cueTimerId); this.cueTimerId = null; }
    if (this.restTimerId !== null) { clearTimeout(this.restTimerId); this.restTimerId = null; }
    if (this.fadeIntervalId !== null) { clearInterval(this.fadeIntervalId); this.fadeIntervalId = null; }
  }

  emit() {
    const snap = this.getSnapshot();
    this.listeners.forEach((fn) => fn(snap));
  }
}
