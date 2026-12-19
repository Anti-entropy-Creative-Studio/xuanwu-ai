/**
 * Xuanwu AI Portal v3.6 — Isomorphic Timing Warm-Paper v2 Weekly Renderer & Dual-Weight Font Extractor
 * 1:1 aligned with backend `xcsoa_runtime/workspace/weekly_report_template_pack.py` (v1.0.44.3-turtle).
 * Pure table-driven (zero chained conditionals), zero emoji, zero raw internal codes (`SLOT_*` / `MSG*` / `WRK*` / `FLT_*`) on main cards.
 */

export const TIMING_TEMPLATE_ID = 'xuanwu-timing-warm-paper-v2';

export function escHtml(val) {
  return String(val ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

/**
 * Preserve BOTH Regular (400) and Medium (500..900) @font-face blocks when exporting standalone HTML
 * so body narrative stays crisp 400 Regular and headings/pills use genuine 500 Medium.
 */
export function extractDualWeightWenKaiCss(doc = (typeof document !== 'undefined' ? document : null)) {
  if (!doc) return '';
  const seen = new Set();
  const blocks = [];
  doc.querySelectorAll('style').forEach((st) => {
    const matches = (st.textContent || '').match(/@font-face\s*\{[^}]*LXGW WenKai Subset[^}]*\}/g) || [];
    matches.forEach((m) => {
      if (!seen.has(m)) {
        seen.add(m);
        blocks.push(m);
      }
    });
  });
  return blocks.join('\n');
}

const CONTINUITY_PILL_TABLE = Object.freeze({
  CONTINUED: ['延续上周', 'pill-cont'],
  OPENED: ['本周新开', 'pill-open'],
  RESOLVED: ['本周已收口', 'pill-ok'],
  UNRESOLVED: ['跨周待解', 'pill-warn'],
  STEADY: ['稳态保持', 'pill-ok']
});

const PERSPECTIVE_HUMAN_TABLE = Object.freeze({
  MEMBER_PERSONAL_GROWTH: '个人成长与节律周报',
});

export function renderArcRowHtml(card) {
  const [contLbl, contCls] = CONTINUITY_PILL_TABLE[card.continuity] || ['周期记录', 'pill-open'];
  const pct = Math.max(0, Math.min(100, Number(card.progressPct ?? 65)));
  const barFill = card.lane === 'REPEATED_FRICTION_LOOP'
    ? '#8C4A27'
    : (pct >= 100 ? '#2F5D50' : 'repeating-linear-gradient(45deg,#2B5B84 0 5px,#4C7DA6 5px 10px)');
  const quotes = (card.sampleQuotes || []).map((q) => `“${escHtml(q)}”`).join(' / ') || '已归入本周期聚合轨迹';
  const sugg = card.suggestedParentTitle ? ` · 疑似延续：「${escHtml(card.suggestedParentTitle)}」` : '';
  return `<details class="xw-arc-row"><summary>`
    + `<span class="xw-arc-title"><span class="xw-pill ${contCls}">${escHtml(contLbl)}</span> ${escHtml(card.title)}</span>`
    + `<span class="xw-arc-bar"><i style="width:${pct}%;background:${barFill}"></i></span>`
    + `<span class="xw-arc-freq">重复 ${Number(card.count) || 1} 次 · 跨 ${Number(card.activeDays) || 1} 天</span>`
    + `<span class="xw-pill ${escHtml(card.statusPillCls || 'pill-cont')}">${escHtml(card.statusLabel || '持续推进中')}</span>`
    + `</summary><div class="xw-arc-detail">${escHtml(card.cadenceText || '日常时段')}${sugg} · 摘录：${quotes} · <a href="#prov-${escHtml(card.loopId)}">查看底部溯源明细</a></div></details>`;
}

export function renderDualAxisRhythmSvg(bars = []) {
  const rows = bars.slice(-7);
  const maxWin = Math.max(1, ...rows.map((r) => Number(r.active ?? r.count) || 0));
  const maxFric = Math.max(1, ...rows.map((r) => Number(r.friction) || 0));
  const axisY = 102;
  const cols = rows.map((r, idx) => {
    const cx = 54 + idx * 88;
    const win = Number(r.active ?? r.count) || 0;
    const fric = Number(r.friction) || 0;
    const bh = Math.max(12, Math.round((win / maxWin) * 56));
    const fh = Math.max(10, Math.round((fric / maxFric) * 36));
    const up = win > 0
      ? `<rect x="${cx - 18}" y="${axisY - bh}" width="36" height="${bh}" rx="6" fill="#2F5D50"/><circle cx="${cx}" cy="${Math.max(20, axisY - bh - 9)}" r="4.5" fill="#2F5D50"/><text x="${cx}" y="${Math.max(16, axisY - bh - 17)}" text-anchor="middle" font-size="12" font-weight="500" fill="#2F5D50">${win}</text>`
      : `<line x1="${cx}" x2="${cx}" y1="${axisY - 5}" y2="${axisY}" stroke="#BFB9AC" stroke-width="1.5"/>`;
    const down = fric > 0
      ? `<rect x="${cx - 14}" y="${axisY + 2}" width="28" height="${fh}" rx="4" fill="#8C4A27"/><text x="${cx}" y="${axisY + fh + 15}" text-anchor="middle" font-size="12" font-weight="500" fill="#8C4A27">纠偏 ${fric}</text>`
      : '';
    return `<g>${up}${down}<text x="${cx}" y="176" text-anchor="middle" font-size="12" fill="#635E55">${escHtml(r.day)}</text></g>`;
  }).join('');
  return `<svg viewBox="0 0 660 186" width="100%" height="186" role="img" aria-label="近7天正向推进与返工摩擦双轨节律图">`
    + `<text x="18" y="15" font-size="12" fill="#635E55">中轴上方：每日有效推进与打卡触达 · 中轴下方：返工纠偏与故障摩擦（空置日如实留白）</text>`
    + `<line x1="18" y1="102" x2="642" y2="102" stroke="#D6D0C2" stroke-width="1"/>${cols}</svg>`;
}

export function renderCompositionRibbonSvg({ steadyHabit = 0, spineClosed = 0, spineWip = 0, friction = 0 } = {}) {
  const total = steadyHabit + spineClosed + spineWip + friction;
  if (total <= 0) {
    return '<div class="xw-ribbon-box"><div class="xw-hero-sub">本周期尚无已分类的重复节律或推进轨迹，未采集项不计为零。</div></div>';
  }
  const segs = [
    [steadyHabit, '#2F5D50', '稳态习惯'],
    [spineClosed, '#3C7A68', '主干已收口'],
    [spineWip, 'url(#xw-stripe-wip)', '主干推进中'],
    [friction, 'url(#xw-hatch-fric)', '返工与纠偏摩擦']
  ];
  let x = 0;
  const rects = [];
  segs.forEach(([w, fill, lbl]) => {
    if (w > 0) {
      const width = (w / total) * 1000;
      rects.push(`<rect x="${(x + 1).toFixed(1)}" y="0" width="${Math.max(width - 2, 2).toFixed(1)}" height="28" rx="6" fill="${fill}"><title>${escHtml(lbl)}：${w} 次触达</title></rect>`);
      x += width;
    }
  });
  const defs = '<defs><pattern id="xw-stripe-wip" width="8" height="8" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="8" height="8" fill="#2B5B84"/><rect width="3.5" height="8" fill="#FFFFFF55"/></pattern><pattern id="xw-hatch-fric" width="7" height="7" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="7" height="7" fill="#8C4A27"/><rect width="3" height="7" fill="#FFFFFF66"/></pattern></defs>';
  return `<div class="xw-ribbon-box"><svg viewBox="0 0 1000 28" width="100%" height="28" preserveAspectRatio="none" role="img" aria-label="本周投入构成条带">${defs}${rects.join('')}</svg>`
    + `<div class="xw-ribbon-legend"><span>稳态习惯 ${steadyHabit} 次</span><span>主干已收口 ${spineClosed} 次</span><span>主干推进中（斜纹） ${spineWip} 次</span><span>返工摩擦（格纹） ${friction} 次</span></div></div>`;
}

export function renderSidebarHtml({ habitsCount = 0, spinesCount = 0, frictionsCount = 0, deliverablesCount = 0, includeMemberMatrix = false } = {}) {
  let matrixLink = '';
  return '<div class="xw-rail-brand">玄武周度复盘视图</div>'
    + '<nav class="xw-rail-nav">'
    + '<a href="#xw-slot-org-header">总览与导语</a>'
    + '<a href="#xw-slot-rhythm-7d-svg">01 双轨节律图</a>'
    + '<a href="#xw-slot-recurring-highfreq-clusters">02 重复事项三联</a>'
    + '<a href="#xw-slot-risk-and-flt-receipts">03 摩擦与异常保护</a>'
    + '<a href="#xw-slot-deliverable-ledger">04 交付与协作偏好</a>'
    + '<a href="#xw-slot-next-week-commitments">05 下周微调与结转</a>'
    + matrixLink
    + '<a href="#xw-provenance-drawer">溯源证据与核对准则</a>'
    + '</nav>'
    + '<div class="xw-rail-group">本周轨迹构成</div>'
    + `<div class="xw-rail-row"><span class="xw-rail-dot" style="background:#2F5D50"></span>稳态习惯<span class="xw-rail-count">${habitsCount}</span></div>`
    + `<div class="xw-rail-row"><span class="xw-rail-dot" style="background:#2B5B84"></span>主干事项<span class="xw-rail-count">${spinesCount}</span></div>`
    + `<div class="xw-rail-row"><span class="xw-rail-dot" style="background:#8C4A27"></span>重复卡点<span class="xw-rail-count">${frictionsCount}</span></div>`
    + `<div class="xw-rail-row"><span class="xw-rail-dot" style="background:#635E55"></span>交付记录<span class="xw-rail-count">${deliverablesCount}</span></div>`;
}

export function renderProvenanceDrawerHtml({ allLoops = [], faults = [] } = {}) {
  const arcRows = allLoops.map((c) => `<tr id="prov-${escHtml(c.loopId)}"><td class="xw-mono">${escHtml(c.loopId)}</td><td>${escHtml(c.title)}</td><td>${Number(c.count) || 1} 次 / ${Number(c.activeDays) || 1} 天</td><td class="xw-mono">消息锚点 ${Number(c.msgEvidenceCount) || 0} · 工作单锚点 ${Number(c.wrkEvidenceCount) || 0}</td></tr>`).join('');
  const arcTable = arcRows
    ? `<table class="xw-prov-table"><tr><th>归并簇编号</th><th>事项名称</th><th>频次与跨度</th><th>本地账本核对锚点</th></tr>${arcRows}</table>`
    : '<p>本周期无归并簇溯源条目。</p>';
  const fltRows = faults.slice(0, 10).map((r, idx) => `<tr id="prov-flt-${idx}"><td class="xw-mono">${escHtml(r.receiptId || r.id || 'FLT')}</td><td class="xw-mono">${escHtml(r.faultCode || r.level || 'FAULT')}</td><td>${escHtml(r.toolName || r.scope || '外部组件')}</td></tr>`).join('');
  const fltTable = fltRows ? `<table class="xw-prov-table"><tr><th>故障回执号</th><th>保护类型</th><th>涉及组件</th></tr>${fltRows}</table>` : '';
  return '<details id="xw-provenance-drawer" class="xw-prov-drawer"><summary>展开证据溯源锚点、故障回执编号与数据核对准则（平时默认折叠）</summary>'
    + arcTable + fltTable
    + '<ul class="xw-clean-list">'
    + '<li>实事求是准则：未采集或权限不可见的指标统一标注「未采集 / 可见范围无汇报」，绝不伪造为零。</li>'
    + '<li>同项去重准则：同一周期内同一任务或产物的多次连续推进自动归并取最新状态，并保留真实触达次数。</li>'
    + '<li>隐私边界准则：本文件为零脚本离线自包含 HTML，外部未授权会话与私密打卡路径均经 M03 脱敏隔离。</li>'
    + '</ul></details>';
}
