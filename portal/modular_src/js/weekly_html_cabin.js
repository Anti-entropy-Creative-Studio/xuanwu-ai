/**
 * Xuanwu AI Portal v3.6 — WP-V36-1 & WP-V36-5 Weekly Report Timing Warm-Paper v2 Live Cabin
 *   - 1:1 isomorphic with backend `v1.0.44.3-turtle` (`xuanwu-timing-warm-paper-v2`):
 *       `.xw-page-shell` -> `<aside class="xw-side-rail">` + `<main class="xw-main-stage">`
 *       (8 enterprise / 7 personal_solo `[data-xuanwu-slot]` + folded `<details id="xw-provenance-drawer">`)
 *   - Canonical 8-slot order & codes:
 *       1 org-header                   -> SLOT_HEADER_META
 *       2 kpi-strip                    -> SLOT_KPI_GRID
 *       3 rhythm-7d-svg                -> SLOT_7D_SVG_RHYTHM
 *       4 recurring-highfreq-clusters  -> SLOT_HIGH_FREQ_UTTERANCES_AND_HABITS
 *       5 risk-and-flt-receipts        -> SLOT_FRICTION_AND_180S_REVERSALS
 *       6 deliverable-ledger           -> SLOT_L3_DELIVERABLES
 *       7 next-week-commitments        -> SLOT_NEXT_WEEK_COMMITMENTS
 *       8 personal-summary-slot     -> SLOT_PERSONAL_SUMMARY (enterprise only; stripped in personal_solo)
 *   - Two-stop lossless font scale toggle: `comfort` (1.25x, default) / `standard` (1.0x).
 *   - Dual-weight LXGW WenKai offline export (Regular 400 + Medium 500 900 preserved verbatim).
 *   - Zero `else if` chains, zero emoji, zero external CDN, zero raw technical IDs on main cards.
 */
import { iconSvg } from './v34_icons.js';
import { XuanwuDockFlight } from './v34_tactile_dock.js';
import { XuanwuHostTransport } from './host_transport.js';
import { WARM_PAPER_V2_CSS } from './timing_warm_paper_v2_css.js';
import {
  TIMING_TEMPLATE_ID,
  escHtml as esc,
  extractDualWeightWenKaiCss,
  renderArcRowHtml,
  renderDualAxisRhythmSvg,
  renderCompositionRibbonSvg,
  renderSidebarHtml,
  renderProvenanceDrawerHtml
} from './timing_warm_paper_v2_isomorphic.js';

// eslint-disable-next-line no-undef
const BUILD_EDITION = typeof __XUANWU_EDITION__ !== 'undefined' ? __XUANWU_EDITION__ : 'enterprise';
const IS_PERSONAL_BUILD = BUILD_EDITION === 'personal_solo';
const FONT_SCALE_STORAGE_KEY = 'xuanwu_v36_weekly_font_scale';

function getAnime() {
  return typeof window !== 'undefined' && typeof window.anime === 'function' ? window.anime : null;
}

// [slot_id, slot_code, title, wrapperTag, enterpriseOnly]
export const WEEKLY_SLOT_SPECS = Object.freeze([
  ['org-header', 'SLOT_HEADER_META', '周报头部与导语', 'div', false],
  ['kpi-strip', 'SLOT_KPI_GRID', '核心指标卡', 'div', false],
  ['rhythm-7d-svg', 'SLOT_7D_SVG_RHYTHM', '近 7 天推进与摩擦双轨节律', 'section', false],
  ['recurring-highfreq-clusters', 'SLOT_HIGH_FREQ_UTTERANCES_AND_HABITS', '一周重复事项三联复盘', 'section', false],
  ['risk-and-flt-receipts', 'SLOT_FRICTION_AND_180S_REVERSALS', '摩擦模式磁贴与异常保护复盘', 'section', false],
  ['deliverable-ledger', 'SLOT_L3_DELIVERABLES', '事项交付与协作偏好沉淀', 'section', false],
  ['next-week-commitments', 'SLOT_NEXT_WEEK_COMMITMENTS', '下周最小可执行微调与结转状态', 'section', false],
]);

export const WEEKLY_SLOT_IDS = WEEKLY_SLOT_SPECS.map((r) => r[0]);
export const SLOT_ID_TO_CODE = Object.freeze(Object.fromEntries(WEEKLY_SLOT_SPECS.map((r) => [r[0], r[1]])));
export const SLOT_CODE_TO_ID = Object.freeze(Object.fromEntries(WEEKLY_SLOT_SPECS.map((r) => [r[1], r[0]])));
const SLOT_ID_TO_TAG = Object.freeze(Object.fromEntries(WEEKLY_SLOT_SPECS.map((r) => [r[0], r[3]])));
const SLOT_ENTERPRISE_ONLY = Object.freeze(Object.fromEntries(WEEKLY_SLOT_SPECS.map((r) => [r[0], r[4]])));

const EDITION_SLOT_FILTER = Object.freeze({
  enterprise: () => true,
  personal_solo: (id) => !SLOT_ENTERPRISE_ONLY[id]
});

export function slotOrderForEdition(editionMode) {
  return WEEKLY_SLOT_IDS.filter((id) => (EDITION_SLOT_FILTER[editionMode] || EDITION_SLOT_FILTER.personal_solo)(id));
}

const FSM_TRANSITION_TABLE = Object.freeze({
  'IDLE::MOUNT': 'SKELETON_MOUNTED',
  'SKELETON_MOUNTED::DIFF': 'DIFFING_SLOTS',
  'SEALED_EXPORT_READY::DIFF': 'DIFFING_SLOTS',
  'DIFFING_SLOTS::HYDRATE': 'HYDRATING_DOM',
  'HYDRATING_DOM::SEAL': 'SEALED_EXPORT_READY',
  'SKELETON_MOUNTED::RESET': 'IDLE',
  'DIFFING_SLOTS::RESET': 'IDLE',
  'HYDRATING_DOM::RESET': 'IDLE',
  'SEALED_EXPORT_READY::RESET': 'IDLE'
});

const PERSPECTIVE_LABELS = {
  MEMBER_PERSONAL_GROWTH: '本人成长轨迹 (Route P)'
};

const PERSPECTIVE_HUMAN_SUB = {
  MEMBER_PERSONAL_GROWTH: '个人成长与节律周报'
};
const DEFAULT_PERSPECTIVE = Object.keys(PERSPECTIVE_LABELS)[0];

const LIVE_MODE_LABELS = Object.freeze({
  CONTROL_PLANE_SSE: '控制面 :8766 长连接增量直连（服务端代挂 Bearer）',
  SCOPED_SIDECAR_READONLY: 'SCOPED_SIDECAR_READONLY · 只读侧车直读（控制面未开启）',
  LOCAL_READONLY_SSE: '本地只读 SQLite 聚合 SSE（无侧车沉淀）',
  LOCAL_READONLY_SNAPSHOT: '本地只读 SQLite 聚合快照（无侧车沉淀）',
  OFFLINE_SNAPSHOT: '离线单文件快照（file://）'
});

const BRIDGE_SOURCE_TO_MODE = Object.freeze({
  'control-plane': 'CONTROL_PLANE_SSE',
  'scoped-weekly-sidecar-readonly': 'SCOPED_SIDECAR_READONLY',
  'local-readonly-sqlite': 'LOCAL_READONLY_SNAPSHOT'
});

const SSE_MODE_TO_LIVE_MODE = Object.freeze({
  'control-plane': 'CONTROL_PLANE_SSE',
  'scoped-weekly-sidecar-readonly': 'SCOPED_SIDECAR_READONLY',
  'local-readonly-sidecar': 'SCOPED_SIDECAR_READONLY',
  'local-readonly-sqlite': 'LOCAL_READONLY_SSE'
});

const FONT_SCALE_TABLE = Object.freeze({
  comfort: { key: 'comfort', label: '舒适大字 1.25x', ratio: 1.25 },
  standard: { key: 'standard', label: '标准书卷 1.0x', ratio: 1.0 }
});

const COMFORT_AND_THEME_EXTRA_CSS = `
  .xw-page-shell[data-font-scale="comfort"] {
    --xw-wr-scale: 1.25;
    grid-template-columns: 244px minmax(0, 1fr);
    max-width: 1200px;
  }
  .xw-page-shell[data-font-scale="comfort"] .xw-hero-grid { grid-template-columns: minmax(140px, auto) minmax(0, 1fr); gap: 22px; }
  .xw-page-shell[data-font-scale="comfort"] .xw-hero-big { font-size: 42px; white-space: nowrap; }
  .xw-page-shell[data-font-scale="comfort"] .xw-hero-title { font-size: 25px; }
  .xw-page-shell[data-font-scale="comfort"] .xw-hero-story { font-size: 18.75px; }
  .xw-page-shell[data-font-scale="comfort"] .xw-lead-callout { font-size: 16.875px; }
  .xw-page-shell[data-font-scale="comfort"] .xw-kpi-val { font-size: 24px; }
  .xw-page-shell[data-font-scale="comfort"] .xw-tile-num { font-size: 22.5px; }
  .xw-page-shell[data-font-scale="comfort"] section[data-xuanwu-slot] h2 { font-size: 20px; }
  .xw-page-shell[data-font-scale="comfort"] .xw-rail-brand,
  .xw-page-shell[data-font-scale="comfort"] .xw-rail-nav a,
  .xw-page-shell[data-font-scale="comfort"] .xw-rail-row,
  .xw-page-shell[data-font-scale="comfort"] .xw-eyebrow,
  .xw-page-shell[data-font-scale="comfort"] .xw-arc-row summary,
  .xw-page-shell[data-font-scale="comfort"] .xw-clean-list li,
  .xw-page-shell[data-font-scale="comfort"] details.member-row summary,
  .xw-page-shell[data-font-scale="comfort"] .xw-prov-drawer summary { font-size: 16.5px; }
  .xw-page-shell[data-font-scale="comfort"] .xw-kpi-label,
  .xw-page-shell[data-font-scale="comfort"] .xw-hero-sub,
  .xw-page-shell[data-font-scale="comfort"] .xw-date-pill,
  .xw-page-shell[data-font-scale="comfort"] .xw-rail-group,
  .xw-page-shell[data-font-scale="comfort"] .xw-rail-count,
  .xw-page-shell[data-font-scale="comfort"] .xw-ribbon-legend,
  .xw-page-shell[data-font-scale="comfort"] .xw-lane-heading,
  .xw-page-shell[data-font-scale="comfort"] .xw-arc-freq,
  .xw-page-shell[data-font-scale="comfort"] .xw-arc-detail,
  .xw-page-shell[data-font-scale="comfort"] .xw-pill,
  .xw-page-shell[data-font-scale="comfort"] .xw-tile,
  .xw-page-shell[data-font-scale="comfort"] .xw-tile strong,
  .xw-page-shell[data-font-scale="comfort"] .xw-carry-card,
  .xw-page-shell[data-font-scale="comfort"] .xw-tail-fold,
  .xw-page-shell[data-font-scale="comfort"] details.member-row p,
  .xw-page-shell[data-font-scale="comfort"] section[data-xuanwu-slot] h2 span.xw-sec-sub,
  .xw-page-shell[data-font-scale="comfort"] .xw-prov-drawer,
  .xw-page-shell[data-font-scale="comfort"] .xw-prov-table,
  .xw-page-shell[data-font-scale="comfort"] .xw-footer { font-size: 15px; }
  .xw-page-shell[data-font-scale="standard"] { --xw-wr-scale: 1; }
  .xw-topic-pills { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px; align-items: center; }
  .xw-rail-nav a:hover { background: var(--card); color: var(--ink); }
  .xw-page-shell svg text { font-family: inherit; }
  body.theme-night .xw-page-shell svg text[fill="#635E55"],
  body[data-theme="night"] .xw-page-shell svg text[fill="#635E55"],
  .xw-page-shell[data-theme="night"] svg text[fill="#635E55"] { fill: #A9B1C6; }
  body.theme-night .xw-page-shell svg text[fill="#2F5D50"],
  body[data-theme="night"] .xw-page-shell svg text[fill="#2F5D50"],
  .xw-page-shell[data-theme="night"] svg text[fill="#2F5D50"] { fill: #69C2A5; }
  body.theme-night .xw-page-shell svg text[fill="#8C4A27"],
  body[data-theme="night"] .xw-page-shell svg text[fill="#8C4A27"],
  .xw-page-shell[data-theme="night"] svg text[fill="#8C4A27"] { fill: #E69A72; }
  body.theme-night .xw-page-shell svg line[stroke="#D6D0C2"],
  body[data-theme="night"] .xw-page-shell svg line[stroke="#D6D0C2"],
  .xw-page-shell[data-theme="night"] svg line[stroke="#D6D0C2"] { stroke: rgba(236, 238, 244, 0.2); }
  body[data-theme="night"] {
    --bg:#0E1117; --shell:#131720; --card:#181D27; --rail:#11151D;
    --ink:#ECEEF4; --ink-soft:#C9CEDB; --muted:#949BB0;
    --line:rgba(236,238,244,0.11); --line-soft:rgba(236,238,244,0.06);
    --accent:#56A88E; --accent-soft:rgba(86,168,142,0.16);
    --cont:#63A4D8; --cont-soft:rgba(99,164,216,0.16);
    --warn:#E08A5E; --warn-soft:rgba(224,138,94,0.16); --bar-track:#232936;
  }
  @media (max-width: 960px) {
    .xw-page-shell[data-font-scale="comfort"] { grid-template-columns: 1fr; }
  }
`;

function buildScopedInAppCss() {
  const scoped = WARM_PAPER_V2_CSS
    .replace(/^\s*:root\s*\{/m, '.xw-page-shell {')
    .replace(/^\s*\*\s*\{\s*box-sizing\s*:\s*border-box;\s*\}/m, '.xw-page-shell, .xw-page-shell * { box-sizing: border-box; }')
    .replace(/^\s*body\s*\{/m, '.xw-wr-host-body {')
    .replace(/\.xw-page-shell,\s*section,\s*\.xw-kpi-card/g, '.xw-page-shell, .xw-page-shell section[data-xuanwu-slot], .xw-page-shell .xw-kpi-card')
    .replace(/body\[data-font-scale="comfort"\]/g, '.xw-wr-host-body[data-font-scale="comfort"]')
    .replace(/body\[data-theme="auto"\],\s*body\[data-theme="night"\]/g, '.xw-wr-host-body[data-theme="night"]');
  const hostWrap = `
    #weeklyReportPreviewHost .xw-wr-host-body { padding: 4px 0 8px; background: transparent; border-radius: 16px; }
    #weeklyReportPreviewHost .xw-page-shell {
      font-family: "LXGW WenKai Subset","LXGW WenKai","LXGW WenKai Screen",-apple-system,BlinkMacSystemFont,"SF Pro Text","PingFang SC","Hiragino Sans GB","Microsoft YaHei",sans-serif;
      color: var(--ink);
      font-weight: 400;
      font-synthesis: none;
      text-shadow: none;
      line-height: 1.68;
      text-rendering: optimizeLegibility;
      max-width: 100%;
      overflow: clip;
    }
    #weeklyReportPreviewHost .xw-side-rail {
      position: sticky;
      top: 0;
      align-self: start;
      max-height: 100%;
    }
    body.theme-night #weeklyReportPreviewHost .xw-page-shell,
    #weeklyReportPreviewHost .xw-page-shell[data-theme="night"] {
      --bg:#0E1117; --shell:#131720; --card:#181D27; --rail:#11151D;
      --ink:#ECEEF4; --ink-soft:#C9CEDB; --muted:#949BB0;
      --line:rgba(236,238,244,0.11); --line-soft:rgba(236,238,244,0.06);
      --accent:#56A88E; --accent-soft:rgba(86,168,142,0.16);
      --cont:#63A4D8; --cont-soft:rgba(99,164,216,0.16);
      --warn:#E08A5E; --warn-soft:rgba(224,138,94,0.16);
      --bar-track:#232936;
      background: #131720;
      color: #ECEEF4;
    }
    #weeklyReportPreviewHost .xw-page-shell a { text-decoration: none; }
  `;
  return `${scoped}\n${COMFORT_AND_THEME_EXTRA_CSS}\n${hostWrap}`;
}

function buildStandaloneReportCss() {
  return `${WARM_PAPER_V2_CSS}\n${COMFORT_AND_THEME_EXTRA_CSS}`;
}

function defaultReportPayload() {
  return {
    isOfflineSample: true,
    subjectName: IS_PERSONAL_BUILD ? '玄武个人工作台 · 周度脉搏' : '反熵创作工作室 · 研发与产品周脉搏',
    periodKey: '2026-W51',
    periodLabel: '本周周报（2026-W51 · 截至 2026-12-19）',
    prevPeriodKey: '2026-W50',
    spanDays: '7.0',
    runtimeVersion: 'v1.0.44.4-turtle / Portal v3.7',
    servicePhase: 'LISTENING',
    heldCount: 0,
    observedAt: '2026-12-19 09:00 +08:00',
    source: 'offline-snapshot',
    heroStory: '近 7 天共在 7/7 天保持活跃推进，围绕 7 条跨轮主干事项与 2 项稳态习惯持续迭代（其中 3 条已收口），另有 2 处重复摩擦已完成针对性收敛。',
    leadText: '1. 本周核心推进：完成「前后端周报暖棉纸 v2 与控制面对齐」与「霞鹜文楷双字重原味导出」（近 7 天活跃 7/7 天）。\n2. 值得留意的卡点：观测到 2 处重复纠偏（短连接 SSE 3 秒重连闪烁与主理人视角默认鉴权），均已通过长连接游标轮询与回环授信收口。\n3. 下周微调与结转：开展真机双端联调验收并进入桌面壳封装阶段。',
    rhythm7d: [
      { day: '12-13', active: 6, friction: 1 },
      { day: '12-14', active: 9, friction: 2 },
      { day: '12-15', active: 11, friction: 0 },
      { day: '12-16', active: 8, friction: 1 },
      { day: '12-17', active: 12, friction: 1 },
      { day: '12-18', active: 14, friction: 0 },
      { day: '12-19', active: 7, friction: 0 }
    ],
    rhythmSource: 'offline-snapshot',
    loops: [
      { loopId: 'CLU-HAB-01', lane: 'STEADY_HABIT_LOOP', continuity: 'STEADY', title: '晨间常驻本地模型端口与只读账本巡检', count: 6, activeDays: 6, progressPct: 100, statusLabel: '稳态保持', statusPillCls: 'pill-ok', cadenceText: '6 天 · 峰值 09:00', sampleQuotes: ['晨间快速确认常驻本地推理与向量服务零重启'], msgEvidenceCount: 6, wrkEvidenceCount: 2 },
      { loopId: 'CLU-HAB-02', lane: 'STEADY_HABIT_LOOP', continuity: 'CONTINUED', title: '晚间静伴声景与无扰收口复盘', count: 4, activeDays: 4, progressPct: 90, statusLabel: '节律稳定', statusPillCls: 'pill-ok', cadenceText: '4 天 · 峰值 22:00', sampleQuotes: ['开启自然声景完成当日收口与明日微调'], msgEvidenceCount: 4, wrkEvidenceCount: 1 },
      { loopId: 'CLU-SPN-01', lane: 'SPINE_PROGRESS_ARC', continuity: 'RESOLVED', title: '前后端周报暖棉纸 v2 视觉与八槽同构对齐', count: 5, activeDays: 2, progressPct: 100, statusLabel: '已完成闭环', statusPillCls: 'pill-ok', cadenceText: '2 天 · 峰值 23:00', sampleQuotes: ['统一暖棉纸左侧目录轨、三泳道折叠行与底部溯源抽屉'], msgEvidenceCount: 5, wrkEvidenceCount: 3 },
      { loopId: 'CLU-SPN-02', lane: 'SPINE_PROGRESS_ARC', continuity: 'RESOLVED', title: '离线导出周报保留霞鹜文楷双字重原味', count: 3, activeDays: 2, progressPct: 100, statusLabel: '已完成闭环', statusPillCls: 'pill-ok', cadenceText: '2 天 · 峰值 21:00', sampleQuotes: ['正文保持 Regular 清朗俊秀，标题保持 Medium 筋骨分明'], msgEvidenceCount: 3, wrkEvidenceCount: 2 },
      { loopId: 'CLU-SPN-03', lane: 'SPINE_PROGRESS_ARC', continuity: 'CONTINUED', title: '纯空间呼吸与全站统一原点收纳动效维护', count: 5, activeDays: 3, progressPct: 85, statusLabel: '持续推进中', statusPillCls: 'pill-cont', cadenceText: '3 天 · 峰值 20:00', suggestedParentTitle: '门户光学浮雕手感校准', sampleQuotes: ['取消心跳抽动，保持 7.8 秒慢周期纯空间呼吸'], msgEvidenceCount: 5, wrkEvidenceCount: 2 },
      { loopId: 'CLU-SPN-04', lane: 'SPINE_PROGRESS_ARC', continuity: 'RESOLVED', title: '只读侧车目录扫描与无控制面诚实回退', count: 3, activeDays: 1, progressPct: 100, statusLabel: '已完成闭环', statusPillCls: 'pill-ok', cadenceText: '1 天 · 峰值 16:00', sampleQuotes: ['控制面未开启时优先只读扫描侧车状态与结转快照'], msgEvidenceCount: 3, wrkEvidenceCount: 1 },
      { loopId: 'CLU-SPN-05', lane: 'SPINE_PROGRESS_ARC', continuity: 'OPENED', title: '本地模型路由默认预设与三档模式对齐', count: 2, activeDays: 1, progressPct: 75, statusLabel: '持续推进中', statusPillCls: 'pill-cont', cadenceText: '1 天 · 峰值 17:00', sampleQuotes: ['默认选中本地常驻推理预设并保留旧键兼容'], msgEvidenceCount: 2, wrkEvidenceCount: 1 },
      { loopId: 'CLU-SPN-06', lane: 'SPINE_PROGRESS_ARC', continuity: 'CONTINUED', title: '双轨自动更新状态只读桥接与仓库校准', count: 3, activeDays: 2, progressPct: 80, statusLabel: '持续推进中', statusPillCls: 'pill-cont', cadenceText: '2 天 · 峰值 15:00', sampleQuotes: ['只读面板同步当前后端版本与正式组织仓库'], msgEvidenceCount: 3, wrkEvidenceCount: 2 },
      { loopId: 'CLU-SPN-07', lane: 'SPINE_PROGRESS_ARC', continuity: 'OPENED', title: '桌面壳封装前跨端四件套一致性格栅巡检', count: 2, activeDays: 1, progressPct: 45, statusLabel: '待下周继续', statusPillCls: 'pill-open', cadenceText: '1 天 · 峰值 18:00', sampleQuotes: ['核对导语、离线导出、实时舱与开源个人版四端一致'], msgEvidenceCount: 2, wrkEvidenceCount: 1 },
      { loopId: 'CLU-FRC-01', lane: 'REPEATED_FRICTION_LOOP', continuity: 'RESOLVED', title: '控制面短连接事件流引发 3 秒重连闪烁', count: 3, activeDays: 1, progressPct: 100, statusLabel: '已收敛修复', statusPillCls: 'pill-ok', cadenceText: '1 天 · 峰值 15:30', sampleQuotes: ['改为服务端长连接持有与游标差量轮询'], msgEvidenceCount: 3, wrkEvidenceCount: 1 },
      { loopId: 'CLU-FRC-02', lane: 'REPEATED_FRICTION_LOOP', continuity: 'UNRESOLVED', title: '午夜冷备份静默窗授权屏障偶发超时', count: 2, activeDays: 2, progressPct: 35, statusLabel: '跨周待观察', statusPillCls: 'pill-warn', cadenceText: '2 天 · 峰值 04:00', sampleQuotes: ['凌晨静默窗冷备份受既有授权校验影响，待后续专项排查'], msgEvidenceCount: 2, wrkEvidenceCount: 0 }
    ],
    frictionTiles: [
      { title: '180 秒即时纠偏与返工', count: 3, hint: '同一事项内改口或重做' },
      { title: '沙箱隔离与超时降级', count: 1, hint: '插件熔断或回退保护' },
      { title: '跨周悬而未决卡点', count: 1, hint: '跨周期仍需关注收口' },
      { title: '单次轻微波动记录', count: 0, hint: '偶发单次未成循环' }
    ],
    risksAndFlt: [
      { kind: '重复摩擦', pillCls: 'pill-warn', title: '控制面短连接事件流引发 3 秒重连闪烁', note: '累计 3 次（已切换为服务端长连接游标增量轮询）', provIdx: null },
      { kind: '隔离保护已接管', pillCls: 'pill-cont', title: '本地只读代理短流保护与端口防自环拦截', note: '禁止转发至常驻模型端口或自身监听端口', provIdx: 0 }
    ],
    faults: [
      { receiptId: 'FLT_SAMPLE_SSE_01', faultCode: 'SSE_SHORT_STREAM_GUARDED', toolName: 'serve_local_readonly.delta_sse_poller' }
    ],
    deliverables: [
      { title: '完成后端回环控制面版本对齐（参数别名、主理人回环授信、只读更新状态与壳层伴侣字段）', note: '全量单元测试与架构门禁通过' },
      { title: '产出前端暖棉纸 v2 同构样式、双字重原味导出与只读侧车桥接组件', note: '支持舒适大字与标准书卷两档缩放' },
      { title: '保持开源个人版物理剥离，确保企业视图与成员矩阵零残留', note: '独立离线单文件可零依赖打开' }
    ],
    preferences: [
      '表达偏好：主卡片表面只保留人话结论与跨周脉络，技术编号与账本锚点统一收进底部折叠溯源抽屉。',
      '运维偏好：严格单线程串行升级，全程零触碰本机常驻推理与向量守护进程，旁路读取严守纯只读。'
    ],
    commitments: [
      '完成真机双端联调验收（实时舱、离线导出、侧车回退与开源个人版四端同构），随后启动桌面壳内测封装。',
      '在后续静默窗口复核冷备份屏障超时与既有授权校验状态。',
      '保持离线导出周报双字重与舒适大字默认档，持续收集长文阅读体感反馈。'
    ],
    unfinishedTopics: ['桌面壳双轨更新真机演练', '午夜冷备份屏障排查', '开源个人版公开预览'],
    carryForwardSummary: '延续主线：纯空间呼吸手感维护、双轨自动更新状态桥接；本周收口：暖棉纸 v2 周报同构对齐、霞鹜文楷双字重原味导出、只读侧车扫描；稳态习惯：晨间常驻模型巡检、晚间声景收口；待解卡点：午夜冷备份静默窗授权屏障偶发超时。',
  };
}

function emptyLiveReadonlyPayload(base) {
  return {
    ...base,
    isOfflineSample: false,
    loops: [],
    risksAndFlt: [],
    faults: [],
    deliverables: [],
    preferences: [],
    commitments: [],
    unfinishedTopics: [],
    carryForwardSummary: '本周期尚无跨周结转侧车快照（未采集项不计为零，待新对话沉淀后自动生成）。',
    heroStory: '当前处于本地只读账本回退模式，尚未检测到本周期已归并的语义簇或侧车沉淀；下方数据均来自只读账本实采统计，未采集项绝不伪造为零。',
    leadText: '1. 当前状态：控制面未开启且未命中本周期周报侧车，仅展示只读账本实采统计。\n2. 实事求是准则：重复事项与结转脉络将在后端写入侧车后自动水合。\n3. 隐私边界：全程纯只读访问，零写锁、零外链、零常驻模型探测。',
    frictionTiles: [
      { title: '180 秒即时纠偏与返工', count: 0, hint: '未采集或本周零触发' },
      { title: '沙箱隔离与超时降级', count: 0, hint: '插件熔断或回退保护' },
      { title: '跨周悬而未决卡点', count: 0, hint: '未采集或本周零触发' },
      { title: '单次轻微波动记录', count: 0, hint: '偶发单次未成循环' }
    ],
    frictionIsUncollected: true,
  };
}

function splitLoops(loops = []) {
  const habits = [];
  const spines = [];
  const frictions = [];
  (Array.isArray(loops) ? loops : []).forEach((c) => {
    const bucket = ({
      STEADY_HABIT_LOOP: habits,
      SPINE_PROGRESS_ARC: spines,
      REPEATED_FRICTION_LOOP: frictions
    })[c.lane] || spines;
    bucket.push(c);
  });
  return { habits, spines, frictions };
}

function computeComposition(p) {
  const { habits, spines, frictions } = splitLoops(p.loops);
  const sum = (arr) => arr.reduce((a, c) => a + (Number(c.count) || 0), 0);
  const closedSpines = spines.filter((c) => c.continuity === 'RESOLVED' || Number(c.progressPct) >= 100);
  const wipSpines = spines.filter((c) => c.continuity !== 'RESOLVED' && Number(c.progressPct) < 100);
  return {
    steadyHabit: sum(habits),
    spineClosed: sum(closedSpines),
    spineWip: sum(wipSpines),
    friction: sum(frictions)
  };
}

function renderMemberRowHtml(m) {
  if (m.missing) {
    return `<details class="member-row"><summary><strong>${esc(m.name)}</strong> · 本次可见资料范围暂无该成员汇报（不计为零完成）</summary><p>${esc(m.note || '依据权限与实事求是原则：未读取到汇报仅标注可见范围缺失，不推断为未开展工作。')}</p></details>`;
  }
  const total = Number(m.total ?? ((Number(m.closed) || 0) + (Number(m.open) || 0)));
  const closed = Number(m.closed) || 0;
  const deliv = m.deliverables ? ` · 交付物 ${esc(m.deliverables)}` : '';
  const sync = Number(m.syncCount) > 0 ? ` · 同步 ${Number(m.syncCount)} 次` : '';
  const merged = Number(m.mergedVersions) > 0 ? `（本周合并同项提交 ${Number(m.mergedVersions)} 版，取最新状态）` : '';
  return `<details class="member-row"><summary><strong>${esc(m.name)}</strong> · 正式任务 ${closed}/${total}${deliv}${sync}${merged}</summary><p>${esc(m.note || '只读协同聚合记录')}</p></details>`;
}

function renderSpineLaneHtml(spines) {
  if (!spines.length) return '';
  const head = spines.slice(0, 6).map((c) => renderArcRowHtml(c)).join('');
  const tail = spines.slice(6);
  const tailHtml = tail.length
    ? `<details class="xw-tail-fold"><summary>展开其余 ${tail.length} 条长尾推进记录（同项已去重）</summary>${tail.map((c) => renderArcRowHtml(c)).join('')}</details>`
    : '';
  return `<div class="xw-lane-heading">主干推进环 · 跨对话持续推进的核心事项</div>${head}${tailHtml}`;
}

function renderNamedLaneHtml(heading, rows) {
  if (!rows.length) return '';
  return `<div class="xw-lane-heading">${esc(heading)}</div>${rows.map((c) => renderArcRowHtml(c)).join('')}`;
}

function renderTileHtml(t, uncollected) {
  const n = Number(t.count) || 0;
  const body = n > 0
    ? `<span class="xw-tile-num">${n}</span><span>${esc(t.hint)}</span>`
    : `<span class="xw-tile-zero">${uncollected ? '未采集' : '本周零触发'}</span>`;
  return `<div class="xw-tile"><strong>${esc(t.title)}</strong>${body}</div>`;
}

// Table of slot renderers: slot_id -> (payload, ctx) -> inner HTML
const SLOT_RENDERERS = {
  'org-header': (p, ctx) => {
    const activeDays = (p.rhythm7d || []).filter((r) => (Number(r.active ?? r.count) || 0) > 0).length;
    const totalDays = Math.max(1, (p.rhythm7d || []).length || 7);
    const prevHint = p.prevPeriodKey ? ` · 已衔接上周（${esc(p.prevPeriodKey)}）结转脉络` : '';
    const modeTag = p.isOfflineSample ? '离线参考实样' : '只读实时聚合';
    return `<div class="xw-top-pill-bar"><span class="xw-eyebrow">玄武周度复盘 · ${esc(ctx.perspectiveHuman)}</span><span class="xw-date-pill">${esc(p.periodKey || '2026-W51')} · ${modeTag} · 跨度 ${esc(p.spanDays || '7.0')} 天</span></div>`
      + `<div class="xw-hero-grid"><div><div class="xw-hero-big">${activeDays}/${totalDays} 天</div><div class="xw-hero-sub">活跃推进天数${prevHint}</div></div>`
      + `<div><h1 class="xw-hero-title">${esc(p.subjectName)} · ${esc(p.periodLabel)}</h1><div class="xw-hero-story">${esc(p.heroStory)}</div></div></div>`
      + `<div class="xw-lead-callout">${esc(p.leadText)}</div>`;
  },
  'kpi-strip': (p) => {
    const { habits, spines, frictions } = splitLoops(p.loops);
    const delivCount = (p.deliverables || []).length;
    const cards = Array.isArray(p.humanKpis) && p.humanKpis.length
      ? p.humanKpis
      : [
          { label: '稳态习惯环', value: p.frictionIsUncollected && !habits.length ? '未采集' : `${habits.length} 项` },
          { label: '跨天主干事项', value: p.frictionIsUncollected && !spines.length ? '未采集' : `${spines.length} 项` },
          { label: '反复摩擦卡点', value: p.frictionIsUncollected && !frictions.length ? '未采集' : `${frictions.length} 处` },
          { label: '交付与沉淀明细', value: `${delivCount} 条` }
        ];
    const kpiHtml = cards.slice(0, 4).map((k) => `<div class="xw-kpi-card"><div class="xw-kpi-label">${esc(k.label)}</div><div class="xw-kpi-val">${esc(k.value)}</div></div>`).join('');
    return `<div class="xw-kpi-grid">${kpiHtml}</div>${renderCompositionRibbonSvg(computeComposition(p))}`;
  },
  'rhythm-7d-svg': (p) => `<h2>01 近 7 天推进与摩擦双轨节律 <span class="xw-sec-sub">Timing 双轴时间线</span></h2>${renderDualAxisRhythmSvg(p.rhythm7d || [])}`,
  'recurring-highfreq-clusters': (p) => {
    const { habits, spines, frictions } = splitLoops(p.loops);
    const body = (habits.length + spines.length + frictions.length) > 0
      ? renderNamedLaneHtml('稳态节律环 · 规律保持的核心习惯', habits)
        + renderSpineLaneHtml(spines)
        + renderNamedLaneHtml('反复摩擦环 · 本周多次折腾待收口的卡点', frictions)
      : '<p class="xw-hero-sub">本周期暂未累积达到重复阈值的高频事项或习惯环（未采集项不计为零）。</p>';
    return `<h2>02 一周重复事项三联复盘 <span class="xw-sec-sub">稳态习惯 · 主干推进 · 反复卡点（点开行查看轨迹）</span></h2>${body}`;
  },
  'risk-and-flt-receipts': (p) => {
    const tiles = (p.frictionTiles || []).slice(0, 4).map((t) => renderTileHtml(t, Boolean(p.frictionIsUncollected))).join('');
    const items = (p.risksAndFlt || []).map((r) => {
      const link = typeof r.provIdx === 'number' ? ` · <a href="#prov-flt-${r.provIdx}">底部核对回执</a>` : '';
      return `<li><span class="xw-pill ${esc(r.pillCls || 'pill-cont')}">${esc(r.kind || '记录')}</span> <strong>${esc(r.title || r.scope || '')}</strong> · ${esc(r.note || '')}${link}</li>`;
    }).join('');
    const listHtml = items ? `<ul class="xw-clean-list">${items}</ul>` : '<p class="xw-hero-sub">本周期暂无重复摩擦或异常隔离保护记录。</p>';
    return `<h2>03 摩擦模式磁贴与异常保护复盘 <span class="xw-sec-sub">区分高频死循环与单次偶发波动</span></h2><div class="xw-tile-strip">${tiles}</div>${listHtml}`;
  },
  'deliverable-ledger': (p) => {
    const items = (p.deliverables || []).map((d) => {
      const title = typeof d === 'string' ? d : (d.title || '');
      const note = typeof d === 'object' && d && d.note ? `（${esc(d.note)}）` : '';
      return `<li>${esc(title)}${note}</li>`;
    }).join('');
    const listHtml = items ? `<ul class="xw-clean-list">${items}</ul>` : '<p class="xw-hero-sub">本周期暂无额外登记的正式交付物明细。</p>';
    const prefs = (p.preferences || []).filter(Boolean);
    const prefCard = prefs.length
      ? `<div class="xw-carry-card"><strong>个人协作偏好沉淀（自纠偏与风格记忆提炼）：</strong>${prefs.map((x) => esc(x)).join(' ')}</div>`
      : '';
    return `<h2>04 事项交付与协作偏好沉淀 <span class="xw-sec-sub">事实交付与个人工作风格</span></h2>${listHtml}${prefCard}`;
  },
  'next-week-commitments': (p) => {
    const items = (p.commitments || []).map((c) => `<li>${esc(c)}</li>`).join('');
    const listHtml = items ? `<ul class="xw-clean-list">${items}</ul>` : '<p class="xw-hero-sub">保持当前稳态节奏，待下周期新样本到达后按需微调。</p>';
    const topics = (p.unfinishedTopics || []).filter(Boolean);
    const topicHtml = topics.length
      ? `<div class="xw-topic-pills"><span class="xw-kpi-label">待续话题：</span>${topics.map((t) => `<span class="xw-pill pill-open">${esc(t)}</span>`).join('')}</div>`
      : '';
    const carry = p.carryForwardSummary || '延续主线：无；本周收口：无；稳态习惯：无；待解卡点：无。';
    return `<h2>05 下周最小可执行微调与结转状态 <span class="xw-sec-sub">跨周不断线</span></h2>${listHtml}${topicHtml}<div class="xw-carry-card"><strong>跨周结转脉络（供下周自动对账）：</strong>${esc(carry)}</div>`;
  },
};

export class WeeklyHtmlHydrationFSM {
  constructor() {
    this.state = 'IDLE';
    this.history = [{ state: 'IDLE', event: 'INIT', ts: Date.now() }];
    this.slotRevs = {};
    this.slotHashes = {};
    WEEKLY_SLOT_IDS.forEach((id) => {
      this.slotRevs[id] = 0;
      this.slotHashes[id] = '';
    });
  }

  dispatch(event) {
    const key = `${this.state}::${event}`;
    const next = FSM_TRANSITION_TABLE[key];
    if (!next) return { ok: false, from: this.state, event, state: this.state };
    const from = this.state;
    this.state = next;
    this.history.push({ from, state: next, event, ts: Date.now() });
    if (this.history.length > 48) this.history.shift();
    return { ok: true, from, event, state: next };
  }

  diffSlots(renderedMap, slotOrder) {
    const dirty = [];
    slotOrder.forEach((id) => {
      const content = String(renderedMap[id] || '');
      if (this.slotHashes[id] !== content) {
        this.slotHashes[id] = content;
        this.slotRevs[id] = (this.slotRevs[id] || 0) + 1;
        dirty.push(id);
      }
    });
    return dirty;
  }

  applyServerRev(id, rev) {
    this.slotRevs[id] = Math.max(Number(rev) || 0, this.slotRevs[id] || 0);
    return this.slotRevs[id];
  }

  getSnapshot() {
    return { state: this.state, slotRevs: { ...this.slotRevs }, history: this.history.slice(-16) };
  }
}

export function renderWeeklySlotContents(payload, { editionMode = 'enterprise', perspective = DEFAULT_PERSPECTIVE } = {}) {
  const isPersonal = editionMode === 'personal_solo';
  const ctx = {
    isPersonal,
    perspectiveHuman: isPersonal
      ? PERSPECTIVE_HUMAN_SUB.MEMBER_PERSONAL_GROWTH
      : (PERSPECTIVE_HUMAN_SUB[perspective] || PERSPECTIVE_HUMAN_SUB[DEFAULT_PERSPECTIVE])
  };
  const order = slotOrderForEdition(editionMode);
  return Object.fromEntries(order.map((id) => [id, (SLOT_RENDERERS[id] || (() => ''))(payload, ctx)]));
}

function wrapSlot(id, rev, innerHtml, indent = '') {
  const tag = SLOT_ID_TO_TAG[id] || 'section';
  return `${indent}<${tag} id="xw-slot-${id}" data-xuanwu-slot="${id}" data-slot-code="${SLOT_ID_TO_CODE[id]}" data-slot-rev="${Number(rev) || 0}">${innerHtml}</${tag}>`;
}

function stripScripts(html) {
  return String(html || '')
    .replace(/<script[\s\S]*?<\/script>/gi, '')
    .replace(/\son[a-z]+\s*=\s*"[^"]*"/gi, '')
    .replace(/\son[a-z]+\s*=\s*'[^']*'/gi, '');
}

function formatCarryForward(cf) {
  if (!cf) return '';
  if (typeof cf === 'string') return cf;
  if (typeof cf === 'object') {
    if (cf.summary) return String(cf.summary);
    if (cf.digest_text) return String(cf.digest_text);
    const parts = [];
    if (Array.isArray(cf.continued) && cf.continued.length) parts.push(`延续主线：${cf.continued.join('、')}`);
    if (Array.isArray(cf.resolved) && cf.resolved.length) parts.push(`本周收口：${cf.resolved.join('、')}`);
    if (Array.isArray(cf.unresolved) && cf.unresolved.length) parts.push(`待解卡点：${cf.unresolved.join('、')}`);
    return parts.join('；');
  }
  return '';
}

function mapRawClusterToLoop(c, idx) {
  const lane = ({
    STEADY_HABIT_LOOP: 'STEADY_HABIT_LOOP',
    SPINE_PROGRESS_ARC: 'SPINE_PROGRESS_ARC',
    REPEATED_FRICTION_LOOP: 'REPEATED_FRICTION_LOOP',
    FRICTION_REVERSAL: 'REPEATED_FRICTION_LOOP',
    HABIT: 'STEADY_HABIT_LOOP'
  })[c.lane || c.kind] || 'SPINE_PROGRESS_ARC';
  return {
    loopId: String(c.cluster_id || c.loop_id || `CLU-${idx + 1}`),
    lane,
    continuity: String(c.continuity || (lane === 'STEADY_HABIT_LOOP' ? 'STEADY' : 'OPENED')),
    title: String(c.clean_title || c.title || c.canonical_phrase || '周期聚合事项'),
    count: Number(c.occurrence_count ?? c.count) || 2,
    activeDays: Number(c.active_day_count ?? c.distinct_days) || 1,
    progressPct: Number(c.progress_pct ?? (c.continuity === 'RESOLVED' ? 100 : 65)),
    statusLabel: String(c.status_label || (c.continuity === 'RESOLVED' ? '已完成闭环' : '持续推进中')),
    statusPillCls: c.continuity === 'RESOLVED' ? 'pill-ok' : (lane === 'REPEATED_FRICTION_LOOP' ? 'pill-warn' : 'pill-cont'),
    cadenceText: String(c.cadence_text || '日常时段'),
    sampleQuotes: Array.isArray(c.sample_quotes) ? c.sample_quotes : [],
    msgEvidenceCount: Number(c.msg_evidence_count) || 0,
    wrkEvidenceCount: Number(c.wrk_evidence_count) || 0
  };
}

function loadSavedFontScale() {
  try {
    const v = localStorage.getItem(FONT_SCALE_STORAGE_KEY);
    return FONT_SCALE_TABLE[v] ? v : 'comfort';
  } catch {
    return 'comfort';
  }
}

export function initWeeklyHtmlCabin({ audioFoley } = {}) {
  const modalEl = document.getElementById('weeklyHtmlModalSheet');
  const backdrop = document.getElementById('v32ModalBackdrop');
  const fsm = new WeeklyHtmlHydrationFSM();
  let payload = defaultReportPayload();
  let editionMode = IS_PERSONAL_BUILD ? 'personal_solo' : 'enterprise';
  let perspective = IS_PERSONAL_BUILD ? 'MEMBER_PERSONAL_GROWTH' : DEFAULT_PERSPECTIVE;
  let fontScale = loadSavedFontScale();
  let isOpen = false;
  let lastExportMeta = null;
  let eventStream = null;
  const serverSlotHtml = {};
  let serverSidebarHtml = '';
  let serverProvenanceHtml = '';
  let serverTemplateId = TIMING_TEMPLATE_ID;
  const liveSync = {
    mode: 'OFFLINE_SNAPSHOT',
    patchesApplied: 0,
    lastEventAt: null,
    lastPatchSlot: null,
    globalRev: 0,
    snapshotSource: null,
    events: 0,
    streamOpens: 0
  };

  if (!document.getElementById('xwWeeklyReportSharedCss')) {
    const st = document.createElement('style');
    st.id = 'xwWeeklyReportSharedCss';
    st.textContent = buildScopedInAppCss();
    document.head.appendChild(st);
  }

  function currentOrder() {
    return slotOrderForEdition(editionMode);
  }

  function clearServerCache() {
    Object.keys(serverSlotHtml).forEach((k) => { delete serverSlotHtml[k]; });
    serverSidebarHtml = '';
    serverProvenanceHtml = '';
    serverTemplateId = TIMING_TEMPLATE_ID;
    fsm.slotHashes = Object.fromEntries(WEEKLY_SLOT_IDS.map((id) => [id, '']));
  }

  function syncLadderBadge() {
    const badge = document.getElementById('xwLadderWeeklyBadge');
    if (badge) badge.textContent = `${editionMode === 'enterprise' ? '企业版' : '个人版'} · ${currentOrder().length} 槽 · ${fsm.state}`;
  }

  function currentThemeTag() {
    return document.body.classList.contains('theme-night') ? 'night' : 'day';
  }

  function resolveSidebarInnerHtml() {
    if (serverSidebarHtml && serverSidebarHtml.trim()) {
      return stripScripts(serverSidebarHtml);
    }
    const { habits, spines, frictions } = splitLoops(payload.loops);
    return renderSidebarHtml({
      habitsCount: habits.length,
      spinesCount: spines.length,
      frictionsCount: frictions.length,
      deliverablesCount: (payload.deliverables || []).length,
      includeMemberMatrix: editionMode === 'enterprise'
    });
  }

  function resolveProvenanceOuterHtml() {
    if (serverProvenanceHtml && serverProvenanceHtml.trim()) {
      return stripScripts(serverProvenanceHtml);
    }
    return renderProvenanceDrawerHtml({
      allLoops: payload.loops || [],
      faults: payload.faults || []
    });
  }

  function footerText() {
    const tag = (editionMode === 'personal_solo' || perspective === 'MEMBER_PERSONAL_GROWTH')
      ? 'NON_GRADING_OBSERVATION_DM'
      : 'M03_PRIVACY_ISOLATED_REPORT';
    return `玄武本地观测周报 · 纯静态离线自包含 HTML · ${tag}`;
  }

  function buildSkeletonHtml() {
    const theme = currentThemeTag();
    return `
      <div class="xw-wr-host-body" data-theme="${theme}" data-font-scale="${esc(fontScale)}">
        <div class="xw-page-shell" id="weeklyReportDocRoot" data-template="${TIMING_TEMPLATE_ID}" data-edition="${esc(editionMode)}" data-perspective="${esc(perspective)}" data-theme="${theme}" data-font-scale="${esc(fontScale)}">
          <aside class="xw-side-rail" id="weeklySideRail" aria-label="周报章节与构成导航">${resolveSidebarInnerHtml()}</aside>
          <main class="xw-main-stage" id="weeklyMainStage">
            ${currentOrder().map((id) => wrapSlot(id, fsm.slotRevs[id] || 0, '')).join('\n')}
            ${resolveProvenanceOuterHtml()}
            <footer class="xw-footer">${footerText()}</footer>
          </main>
        </div>
      </div>`;
  }

  const EDITION_TAB_ROWS = [
  ];

  function bindAnchorNavigation() {
    const root = modalEl ? modalEl.querySelector('#weeklyReportDocRoot') : null;
    if (!root) return;
    root.addEventListener('click', (ev) => {
      const link = ev.target && ev.target.closest ? ev.target.closest('a[href^="#"]') : null;
      if (!link) return;
      const targetId = link.getAttribute('href').slice(1);
      if (!targetId) return;
      ev.preventDefault();
      if (targetId === 'xw-provenance-drawer' || targetId.startsWith('prov-')) {
        const drawer = root.querySelector('#xw-provenance-drawer');
        if (drawer) drawer.open = true;
      }
      const target = root.querySelector(`#${CSS.escape(targetId)}`);
      if (target && typeof target.scrollIntoView === 'function') {
        target.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
    });
  }

  function mountModalChrome() {
    if (!modalEl) return;
    const perspTabs = Object.entries(PERSPECTIVE_LABELS).map(([k, label]) => `<button type="button" class="gg-tab-btn ${perspective === k ? 'is-active' : ''}" data-wr-persp="${k}" ${editionMode === 'personal_solo' && k !== 'MEMBER_PERSONAL_GROWTH' ? 'disabled' : ''}>${esc(label.split(' (')[0])}</button>`).join('');
    const edTabs = EDITION_TAB_ROWS.map((r) => `<button type="button" class="gg-tab-btn ${editionMode === r.mode ? 'is-active' : ''}" data-wr-edition="${r.mode}">${r.label}</button>`).join('');
    const scaleTabs = Object.values(FONT_SCALE_TABLE).map((s) => `<button type="button" class="gg-tab-btn ${fontScale === s.key ? 'is-active' : ''}" data-wr-scale="${s.key}" aria-pressed="${fontScale === s.key ? 'true' : 'false'}">${esc(s.label)}</button>`).join('');
    modalEl.innerHTML = `
      <div class="gg-header">
        <div>
          <div class="gg-eyebrow">WP-V37 · 暖棉纸 v2 1:1 对齐后端 v1.0.44.4-turtle · 状态：<strong id="wrFsmStateLabel">${esc(fsm.state)}</strong> · <span id="wrLiveModeLabel">${esc(LIVE_MODE_LABELS[liveSync.mode])}</span></div>
          <div class="gg-title">周报实时 HTML 槽位注水舱（${currentOrder().length} 槽 · 暖棉纸 v2 同构导出）</div>
        </div>
        <button type="button" id="wrCloseBtn" class="sp-habit-close" aria-label="关闭周报舱">${iconSvg('close', 13)}</button>
      </div>

      <div class="mn-controls-bar" style="flex-wrap:wrap;gap:8px;margin-bottom:10px">
        ${edTabs ? `<div class="gg-tabs" role="group" aria-label="版型切换">${edTabs}</div>` : ''}
        <div class="gg-tabs" role="group" aria-label="周报视角">${perspTabs}</div>
        <div class="gg-tabs" role="group" aria-label="字号缩放">${scaleTabs}</div>
        <div style="display:flex;gap:6px;margin-left:auto">
          <button type="button" id="wrRehydrateBtn" class="sp-copy-pill">${iconSvg('refresh', 15)} 增量注水</button>
          <button type="button" id="wrExportHtmlBtn" class="sp-confirm-btn">${iconSvg('download', 15)} 导出独立周报 HTML</button>
        </div>
      </div>

      <div id="weeklyReportPreviewHost" class="xw-wr-preview-host">${buildSkeletonHtml()}</div>

      <div class="bd-pager-footer">
        <span id="wrStatusLine">${currentOrder().length}/${currentOrder().length} 规范槽位就绪 · 模板 ${TIMING_TEMPLATE_ID} · 导出保留霞鹜文楷 Regular + Medium 双字重</span>
        <span id="wrFooterMeta" style="font-family:ui-monospace,monospace">edition=${esc(editionMode)} · scale=${esc(fontScale)} · patches=${liveSync.patchesApplied}</span>
      </div>
    `;

    bindAnchorNavigation();
    modalEl.querySelector('#wrCloseBtn')?.addEventListener('click', () => close());
    modalEl.querySelectorAll('[data-wr-edition]').forEach((b) => {
      b.addEventListener('click', () => {
        audioFoley?.playPressDown(246.94);
        setEdition(b.getAttribute('data-wr-edition'));
      });
    });
    modalEl.querySelectorAll('[data-wr-persp]').forEach((b) => {
      b.addEventListener('click', () => {
        audioFoley?.playPressDown(261.63);
        setPerspective(b.getAttribute('data-wr-persp'));
      });
    });
    modalEl.querySelectorAll('[data-wr-scale]').forEach((b) => {
      b.addEventListener('click', () => {
        audioFoley?.playPressDown(277.18);
        setFontScale(b.getAttribute('data-wr-scale'));
      });
    });
    modalEl.querySelector('#wrRehydrateBtn')?.addEventListener('click', () => {
      audioFoley?.playPressDown(293.66);
      payload.observedAt = new Date().toLocaleString('zh-CN', { hour12: false });
      void fetchLiveSnapshot();
    });
    modalEl.querySelector('#wrExportHtmlBtn')?.addEventListener('click', () => {
      audioFoley?.playPressDown(329.63);
      void exportStandaloneHtml();
    });
  }

  function updateFsmLabel() {
    const lbl = document.getElementById('wrFsmStateLabel');
    if (lbl) lbl.textContent = fsm.state;
    const lm = document.getElementById('wrLiveModeLabel');
    if (lm) lm.textContent = LIVE_MODE_LABELS[liveSync.mode] || liveSync.mode;
    const fm = document.getElementById('wrFooterMeta');
    if (fm) fm.textContent = `edition=${editionMode} · scale=${fontScale} · patches=${liveSync.patchesApplied}`;
    window.addEventListener('xuanwu:ledger-updated', () => {
    if (!isOpen) return;
    const host = modalEl ? modalEl.querySelector('#weeklyReportPreviewHost') : null;
    const prevTop = host ? host.scrollTop : 0;
    void fetchLiveSnapshot().then(() => {
      const nextHost = modalEl ? modalEl.querySelector('#weeklyReportPreviewHost') : null;
      if (nextHost) nextHost.scrollTop = prevTop;
    });
  });

  syncLadderBadge();
  }

  function syncShellCompanions() {
    const root = modalEl ? modalEl.querySelector('#weeklyReportDocRoot') : null;
    if (!root) return;
    const rail = root.querySelector('#weeklySideRail');
    if (rail) rail.innerHTML = resolveSidebarInnerHtml();
    const existingDrawer = root.querySelector('#xw-provenance-drawer');
    const wasOpen = Boolean(existingDrawer && existingDrawer.open);
    const tpl = document.createElement('template');
    tpl.innerHTML = resolveProvenanceOuterHtml().trim();
    const nextDrawer = tpl.content.firstElementChild;
    if (nextDrawer) {
      if (wasOpen) nextDrawer.open = true;
      if (existingDrawer) existingDrawer.replaceWith(nextDrawer);
      const stage = root.querySelector('#weeklyMainStage');
      if (!existingDrawer && stage) stage.appendChild(nextDrawer);
    }
    const ft = root.querySelector('.xw-footer');
    if (ft) ft.textContent = footerText();
  }

  function flashDirtySlots(dirtyIds) {
    if (!modalEl || !dirtyIds.length) return;
    const anime = getAnime();
    const els = dirtyIds.map((id) => modalEl.querySelector(`[data-xuanwu-slot="${id}"]`)).filter(Boolean);
    if (!els.length || !anime) return;
    anime.remove(els);
    anime({
      targets: els,
      borderColor: ['rgba(186, 122, 56, 0.72)', 'rgba(30, 27, 24, 0.11)'],
      duration: 540,
      delay: anime.stagger(28),
      easing: 'easeOutQuad',
      complete: () => els.forEach((e) => { e.style.borderColor = ''; })
    });
  }

  function resolvedSlotMap() {
    const local = renderWeeklySlotContents(payload, { editionMode, perspective });
    return Object.fromEntries(Object.entries(local).map(([id, html]) => [id, serverSlotHtml[id] ? stripScripts(serverSlotHtml[id]) : html]));
  }

  function hydrate(nextPayload = null, flash = true) {
    if (nextPayload && typeof nextPayload === 'object') {
      payload = { ...payload, ...nextPayload };
    }
    if (fsm.state === 'IDLE') fsm.dispatch('MOUNT');
    fsm.dispatch('DIFF');
    updateFsmLabel();

    const order = currentOrder();
    const slotMap = resolvedSlotMap();
    const dirtyIds = fsm.diffSlots(slotMap, order);

    fsm.dispatch('HYDRATE');
    updateFsmLabel();

    const docRoot = modalEl ? modalEl.querySelector('#weeklyReportDocRoot') : null;
    if (docRoot) {
      const theme = currentThemeTag();
      docRoot.setAttribute('data-edition', editionMode);
      docRoot.setAttribute('data-perspective', perspective);
      docRoot.setAttribute('data-template', serverTemplateId || TIMING_TEMPLATE_ID);
      docRoot.setAttribute('data-font-scale', fontScale);
      docRoot.setAttribute('data-theme', theme);
      const hostBody = modalEl.querySelector('.xw-wr-host-body');
      if (hostBody) {
        hostBody.setAttribute('data-theme', theme);
        hostBody.setAttribute('data-font-scale', fontScale);
      }
      order.forEach((id) => {
        const sec = docRoot.querySelector(`[data-xuanwu-slot="${id}"]`);
        if (!sec) return;
        sec.innerHTML = slotMap[id];
        sec.setAttribute('data-slot-code', SLOT_ID_TO_CODE[id]);
        sec.setAttribute('data-slot-rev', String(fsm.slotRevs[id] || 1));
      });
      docRoot.querySelectorAll('[data-xuanwu-slot]').forEach((el) => {
        if (!order.includes(el.getAttribute('data-xuanwu-slot'))) el.remove();
      });
      syncShellCompanions();
      if (flash && dirtyIds.length) flashDirtySlots(dirtyIds);
    }

    fsm.dispatch('SEAL');
    updateFsmLabel();
    return { state: fsm.state, dirtySlots: dirtyIds, slotRevs: { ...fsm.slotRevs } };
  }

  const SLOT_DATA_MAPPERS = {
    'org-header': (d) => ({
      periodKey: d.period_key || d.periodKey || payload.periodKey,
      periodLabel: d.period_label || d.periodLabel || payload.periodLabel,
      runtimeVersion: d.runtimeVersion ? `${d.runtimeVersion} / Portal v3.6` : payload.runtimeVersion,
      servicePhase: d.servicePhase || payload.servicePhase,
      heldCount: d.heldCount ?? payload.heldCount,
      observedAt: d.observedAt || payload.observedAt,
      subjectName: d.subject_name || payload.subjectName,
      heroStory: d.hero_story || payload.heroStory,
      leadText: d.lead_text || payload.leadText
    }),
    'kpi-strip': (d) => {
      if (Array.isArray(d.items) && d.items.length) return { humanKpis: d.items };
      if (Array.isArray(d.kpis) && d.kpis.length) return { humanKpis: d.kpis.slice(0, 4) };
      return {};
    },
    'rhythm-7d-svg': (d) => {
      const rows = Array.isArray(d.bars) ? d.bars : (Array.isArray(d.rhythm7d) ? d.rhythm7d : null);
      return rows && rows.length ? { rhythm7d: rows, rhythmSource: d.source || 'live-readonly' } : {};
    },
    'recurring-highfreq-clusters': (d) => {
      if (Array.isArray(d.loops) && d.loops.length) return { loops: d.loops.map(mapRawClusterToLoop) };
      return {};
    },
    'risk-and-flt-receipts': (d) => (Array.isArray(d.risksAndFlt) && d.risksAndFlt.length ? { risksAndFlt: d.risksAndFlt } : {}),
    'deliverable-ledger': (d) => {
      if (Array.isArray(d.lines) && d.lines.length) {
        return {
          deliverables: d.lines.map((t) => ({ title: String(t), note: '' })),
          preferences: Array.isArray(d.preferences) ? d.preferences : payload.preferences
        };
      }
      if (Array.isArray(d.deliverables) && d.deliverables.length) {
        return {
          deliverables: d.deliverables.map((x) => ({
            title: String(x.title || '履约记录').replace(/\bWorkID\b/gi, '工作项'),
            note: x.gate || x.status || ''
          }))
        };
      }
      return {};
    },
    'next-week-commitments': (d) => {
      const out = {};
      if (Array.isArray(d.adjustments) && d.adjustments.length) out.commitments = d.adjustments;
      if (Array.isArray(d.commitments) && d.commitments.length) out.commitments = d.commitments;
      if (Array.isArray(d.unfinished_topics) && d.unfinished_topics.length) out.unfinishedTopics = d.unfinished_topics;
      const cf = formatCarryForward(d.carry_forward);
      if (cf) out.carryForwardSummary = cf;
      return out;
    },
  };

  function applySlotRecord(rec) {
    const id = SLOT_CODE_TO_ID[rec.slot_code] || rec.slot_id;
    if (!id || !currentOrder().includes(id)) return false;
    const mapper = SLOT_DATA_MAPPERS[id];
    if (rec.data && typeof rec.data === 'object' && mapper) payload = { ...payload, ...mapper(rec.data) };
    if (typeof rec.html === 'string' && rec.html.trim()) serverSlotHtml[id] = rec.html;
    fsm.applyServerRev(id, rec.rev);
    return true;
  }

  function applyShellCompanions(doc) {
    if (!doc || typeof doc !== 'object') return;
    if (doc.template_id) serverTemplateId = String(doc.template_id);
    if (typeof doc.sidebar_html === 'string' && doc.sidebar_html.trim()) serverSidebarHtml = doc.sidebar_html;
    if (typeof doc.provenance_drawer_html === 'string' && doc.provenance_drawer_html.trim()) serverProvenanceHtml = doc.provenance_drawer_html;
  }

  function applySlotPatch(patch) {
    liveSync.events += 1;
    liveSync.lastEventAt = Date.now();
    if (!patch || typeof patch !== 'object') return;
    if (!applySlotRecord(patch)) return;
    liveSync.patchesApplied += 1;
    liveSync.lastPatchSlot = patch.slot_id || SLOT_CODE_TO_ID[patch.slot_code];
    liveSync.globalRev = Math.max(liveSync.globalRev, Number(patch.rev) || 0);
    hydrate(null, true);
  }

  async function fetchLiveSnapshot() {
    const reqEdition = editionMode;
    const reqPersp = perspective;
    const res = await XuanwuHostTransport.request('weeklyHtmlLive', { edition: reqEdition, edition_mode: reqEdition, perspective: reqPersp });
    if (reqEdition !== editionMode || reqPersp !== perspective) return null;
    if (!res.ok || !res.data) {
      liveSync.mode = 'OFFLINE_SNAPSHOT';
      updateFsmLabel();
      return null;
    }
    const data = res.data;
    const bridgeSource = data.bridge_source || data.source || 'local-readonly-sqlite';
    liveSync.snapshotSource = bridgeSource;
    liveSync.mode = BRIDGE_SOURCE_TO_MODE[bridgeSource] || 'LOCAL_READONLY_SNAPSHOT';
    liveSync.globalRev = Number(data.global_rev) || liveSync.globalRev;

    // Never masquerade offline demo text as live SQLite/sidecar telemetry.
    if (payload.isOfflineSample && bridgeSource !== 'offline-snapshot') {
      payload = emptyLiveReadonlyPayload(payload);
    }
    payload = {
      ...payload,
      isOfflineSample: false,
      source: bridgeSource,
      periodKey: data.period_key || payload.periodKey,
      periodLabel: data.period_label || payload.periodLabel
    };
    if (Array.isArray(data.recurring_clusters) && data.recurring_clusters.length) {
      payload.loops = data.recurring_clusters.map(mapRawClusterToLoop);
      payload.frictionIsUncollected = false;
    }
    const cfText = formatCarryForward(data.carry_forward);
    if (cfText) payload.carryForwardSummary = cfText;

    applyShellCompanions(data);
    Object.values(data.slots || {}).forEach((rec) => applySlotRecord(rec));
    hydrate(null, true);
    return data;
  }

  function openLiveStream() {
    closeLiveStream();
    eventStream = XuanwuHostTransport.openEventStream('weeklyLiveStateSse', {
      format: 'sse',
      edition: editionMode,
      edition_mode: editionMode,
      perspective,
      since_rev: 0
    }, {
      open: () => { liveSync.streamOpens += 1; },
      slot_patch: (p) => applySlotPatch(p),
      shell_companions: (p) => {
        applyShellCompanions(p);
        syncShellCompanions();
      },
      bridge_mode: (p) => {
        const key = p && p.mode;
        if (key && SSE_MODE_TO_LIVE_MODE[key]) liveSync.mode = SSE_MODE_TO_LIVE_MODE[key];
        updateFsmLabel();
      },
      heartbeat: () => {
        liveSync.events += 1;
        liveSync.lastEventAt = Date.now();
      }
    });
  }

  function closeLiveStream() {
    if (eventStream && typeof eventStream.close === 'function') eventStream.close();
    eventStream = null;
  }

  function buildStandaloneHtml() {
    if (fsm.state !== 'SEALED_EXPORT_READY') hydrate(null, false);
    const order = currentOrder();
    const slotMap = resolvedSlotMap();
    const theme = currentThemeTag();
    const embeddedFontCss = extractDualWeightWenKaiCss(document);
    const sections = order.map((id) => wrapSlot(id, fsm.slotRevs[id] || 1, slotMap[id], '      ')).join('\n');
    const sidebarHtml = resolveSidebarInnerHtml();
    const provHtml = resolveProvenanceOuterHtml();
    const html = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="xuanwu-schema" content="XUANWU_WEEKLY_HTML_LIVE_STATE_V1/WeeklyHtmlHydrationFSM/v3.6" />
  <meta name="xuanwu-template" content="${TIMING_TEMPLATE_ID}" />
  <meta name="xuanwu-period" content="${esc(payload.periodKey || '2026-W51')}" />
  <meta name="xuanwu-edition" content="${esc(editionMode)}" />
  <meta name="xuanwu-perspective" content="${esc(perspective)}" />
  <meta name="xuanwu-slot-order" content="${order.join(',')}" />
  <title>${esc(payload.periodLabel)} - 玄武周度观测简报</title>
  <style>
${embeddedFontCss}
${buildStandaloneReportCss()}
  </style>
</head>
<body class="${theme === 'night' ? 'theme-night' : 'theme-day'}" data-theme="${theme}" data-font-scale="${esc(fontScale)}" data-xuanwu-edition="${esc(editionMode)}" data-xuanwu-perspective="${esc(perspective)}">
  <div class="xw-page-shell" data-template="${TIMING_TEMPLATE_ID}" data-theme="${theme}" data-font-scale="${esc(fontScale)}">
    <aside class="xw-side-rail" aria-label="周报章节与构成导航">
      ${sidebarHtml}
    </aside>
    <main class="xw-main-stage">
${sections}
      ${provHtml}
      <footer class="xw-footer">${footerText()}</footer>
    </main>
  </div>
</body>
</html>`;
    const scrubbed = window.XuanwuApiBridge && typeof window.XuanwuApiBridge.scrubSecrets === 'function'
      ? window.XuanwuApiBridge.scrubSecrets(html)
      : { text: html, redactions: 0 };
    return scrubbed.text;
  }

  async function exportStandaloneHtml() {
    const html = buildStandaloneHtml();
    const filename = `xuanwu_weekly_report_20261218_${editionMode}.html`;
    const res = await XuanwuHostTransport.exportFile(filename, html, 'text/html;charset=utf-8');
    lastExportMeta = { filename, bytes: html.length, editionMode, perspective, fontScale, templateId: TIMING_TEMPLATE_ID, channel: res.channel, slotCount: currentOrder().length, ts: Date.now() };
    const st = document.getElementById('wrStatusLine');
    if (st) st.textContent = `已导出 ${filename}（${html.length.toLocaleString()} 字符 · ${currentOrder().length} 槽 · 双字重霞鹜文楷 · 零外部依赖 · 零密钥残留）`;
    return { filename, html, bytes: html.length, editionMode };
  }

  const EDITION_PERSPECTIVE_RESET = {
    personal_solo: () => 'MEMBER_PERSONAL_GROWTH',
    enterprise: (prev) => (prev === 'personal_solo' ? DEFAULT_PERSPECTIVE : perspective)
  };

  function setFontScale(scale) {
    const next = FONT_SCALE_TABLE[scale] ? scale : 'comfort';
    fontScale = next;
    try { localStorage.setItem(FONT_SCALE_STORAGE_KEY, fontScale); } catch {}
    if (modalEl) {
      modalEl.querySelectorAll('[data-wr-scale]').forEach((b) => {
        const active = b.getAttribute('data-wr-scale') === fontScale;
        b.classList.toggle('is-active', active);
        b.setAttribute('aria-pressed', active ? 'true' : 'false');
      });
    }
    hydrate(null, false);
    return fontScale;
  }

  function setEdition(mode) {
    const prev = editionMode;
    editionMode = (IS_PERSONAL_BUILD || mode === 'personal_solo') ? 'personal_solo' : 'enterprise';
    perspective = EDITION_PERSPECTIVE_RESET[editionMode](prev);
    clearServerCache();
    if (XuanwuHostTransport.mode === 'FILE_OFFLINE_SNAPSHOT') payload = defaultReportPayload();
    if (isOpen) mountModalChrome();
    hydrate(null, true);
    if (isOpen && XuanwuHostTransport.mode !== 'FILE_OFFLINE_SNAPSHOT') {
      void fetchLiveSnapshot().then(() => { if (isOpen) openLiveStream(); });
    }
    return editionMode;
  }

  function setPerspective(p) {
    if (editionMode === 'personal_solo') return perspective;
    if (PERSPECTIVE_LABELS[p]) perspective = p;
    clearServerCache();
    if (isOpen) mountModalChrome();
    hydrate(null, true);
    if (isOpen && XuanwuHostTransport.mode !== 'FILE_OFFLINE_SNAPSHOT') {
      void fetchLiveSnapshot().then(() => { if (isOpen) openLiveStream(); });
    }
    return perspective;
  }

  function open(triggerEl = null) {
    if (!modalEl) return false;
    if (window.__XW_V28_DEBUG?.closeV32Modals) window.__XW_V28_DEBUG.closeV32Modals(true);
    if (window.XuanwuLadderDock?.closeFltModal) window.XuanwuLadderDock.closeFltModal(true);
    if (window.XuanwuDataLakeBridge?.isOpen?.()) window.XuanwuDataLakeBridge.close(true);
    isOpen = true;
    fsm.dispatch('RESET');
    mountModalChrome();
    fsm.dispatch('MOUNT');
    hydrate(null, false);
    if (backdrop) backdrop.classList.remove('is-hidden');
    modalEl.setAttribute('aria-hidden', 'false');
    XuanwuDockFlight.openFromOrigin(modalEl, triggerEl || document.getElementById('weeklyCabinOpenBtn') || document.getElementById('xw-ladder-toggle-btn'));
    if (XuanwuHostTransport.mode !== 'FILE_OFFLINE_SNAPSHOT') {
      void fetchLiveSnapshot().then(() => { if (isOpen) openLiveStream(); });
    }
    return true;
  }

  function close(immediate = false) {
    if (!isOpen && !immediate) return false;
    const wasOpen = isOpen;
    isOpen = false;
    closeLiveStream();
    if (backdrop && !(window.__XW_V28_DEBUG?.getV32State?.().activeModal) && !window.XuanwuLadderDock?.isFltOpen?.()) {
      backdrop.classList.add('is-hidden');
    }
    XuanwuDockFlight.closeToOrigin(modalEl, null, immediate);
    return wasOpen;
  }

  if (backdrop) backdrop.addEventListener('click', () => { if (isOpen) close(); });
  if (modalEl) modalEl.addEventListener('click', (ev) => ev.stopPropagation());
  window.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape' && isOpen) {
      ev.stopPropagation();
      ev.stopImmediatePropagation();
      close();
    }
  }, true);

  // Sync theme attribute on `.xw-page-shell` when host toggles day/night while open
  if (typeof MutationObserver === 'function' && document.body) {
    new MutationObserver(() => {
      if (!isOpen || !modalEl) return;
      const theme = currentThemeTag();
      modalEl.querySelectorAll('#weeklyReportDocRoot, .xw-wr-host-body').forEach((el) => el.setAttribute('data-theme', theme));
    }).observe(document.body, { attributes: true, attributeFilter: ['class'] });
  }

  window.addEventListener('xuanwu:ledger-updated', () => {
    if (!isOpen) return;
    const host = modalEl ? modalEl.querySelector('#weeklyReportPreviewHost') : null;
    const prevTop = host ? host.scrollTop : 0;
    void fetchLiveSnapshot().then(() => {
      const nextHost = modalEl ? modalEl.querySelector('#weeklyReportPreviewHost') : null;
      if (nextHost) nextHost.scrollTop = prevTop;
    });
  });

  syncLadderBadge();

  const api = {
    open,
    close,
    isOpen: () => isOpen,
    fsm,
    hydrate,
    setEdition,
    setPerspective,
    setFontScale,
    applySlotPatch,
    fetchLiveSnapshot,
    buildStandaloneHtml,
    exportStandaloneHtml,
    getSnapshot: () => ({
      isOpen,
      templateId: serverTemplateId || TIMING_TEMPLATE_ID,
      editionMode,
      perspective,
      fontScale,
      buildEdition: BUILD_EDITION,
      fsm: fsm.getSnapshot(),
      slotIds: currentOrder(),
      slotCodes: currentOrder().map((id) => SLOT_ID_TO_CODE[id]),
      canonicalSlotCount: WEEKLY_SLOT_IDS.length,
      bridgeSource: liveSync.snapshotSource,
      hasServerSidebar: Boolean(serverSidebarHtml),
      hasServerProvenance: Boolean(serverProvenanceHtml),
      liveSync: { ...liveSync, streamOpen: Boolean(eventStream) },
      lastExportMeta
    })
  };
  window.XuanwuWeeklyReportCabin = api;
  window.WeeklyHtmlHydrationFSM = WeeklyHtmlHydrationFSM;
  return api;
}
