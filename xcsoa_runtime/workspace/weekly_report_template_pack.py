"""Declarative Timing-style Warm-Paper Weekly Report IR, Carry-Forward Sidecar, and Zero-JS HTML Template Pack.

Fuses four collected weekly report architectures into Xuanwu's zero-elif table-driven state machine:
1. `agent-cost-report` (Timing-style zero-JS static HTML): one-sentence hero story, segmented work-composition
   ribbon (solid closed vs. diagonal-stripe in-progress vs. cross-hatch friction), dual-axis 7-day SVG timeline
   (outcomes/progress above baseline, friction/reversals below baseline), 4-tile friction behavior strip,
   native `<details>` expandable arc rows, and bottom folded `<details id="xw-provenance-drawer">` appendix.
2. `request-progress`: clean human goal titles, progress meters (`0%..100%`), suggested-continuation links
   (`0.50..0.82` cosine band), and distilled working preferences.
3. `weekly-digests`: bounded `<=350`-char cross-week `carry_forward` sidecar classifying recurring loops into
   `STEADY_HABIT_LOOP` (稳态节律环), `SPINE_PROGRESS_ARC` (主干推进环, capped to top 4-7 spine arcs with tail
   fold), and `REPEATED_FRICTION_LOOP` (反复摩擦环), tagged `延续上周` / `本周新开` / `本周已收口` / `跨周待解`.
4. `feishu-brief` + `export-html`: strict 2-tier separation (`<=3`-point desensitized conversational Feishu lead
   100% aligned with the HTML IR; unmeasured fields labeled `未采集` never fake zero; pure `{{SLOT}}` template).

Typography & ECD compliance:
- Preserves `LXGW WenKai` humanistic calligraphic style with Retina crispness (`font-synthesis: none`, dual weights
  400/500 only, zero `text-shadow` halos, pine-soot ink `#1E1B18` on `#F5F2EB` warm cotton paper, strict `>= 12px`
  text floor across all CSS and SVG labels).
- Zero `elif`, every function `<= 4` AST branches, 0 Emoji, 0 `<script>`, 0 external URLs.
"""
from __future__ import annotations

from dataclasses import dataclass
import html
import re
from typing import Any, Callable, Mapping, Sequence

CARRY_FORWARD_SCHEMA = "XUANWU_WEEKLY_CARRY_FORWARD_V1"
WEEKLY_IR_SCHEMA = "XUANWU_POLYPHONIC_WEEKLY_IR_V1"
MAX_SPINE_ARCS_PRIMARY = 6
MAX_CARRY_FORWARD_CHARS = 350

_FILLER_PREFIX_RE = re.compile(
    r"^(?:请帮我再确认一下|帮我再确认一下|请帮我看一下|帮我看一下|麻烦帮我|请帮我|帮我再|帮我|麻烦再|麻烦|请再|再次|继续|顺便|再确认一下|确认一下)\s*"
)
_TRAILING_PUNCT_RE = re.compile(r"[，。；、！？,.!;:\s]+$")

_PERSPECTIVE_HUMAN_LABELS: Mapping[str, str] = {
    "MEMBER_PERSONAL_GROWTH": "个人成长与节律周报",
}

_TRIGGER_HUMAN_LABELS: Mapping[str, str] = {
    "LIVE_INCREMENTAL_SYNC": "实时增量对齐",
    "UNATTENDED_7D_ELAPSED_WAKE": "满 7 天自动唤醒复盘",
    "SUNDAY_WEEKLY_WINDOW": "周日例行复盘窗口",
    "FORCED_WEEKLY_WORK": "主动触发周度复盘",
    "MANUAL_EXPORT": "手动封板导出",
}

_CONTINUITY_BADGES: Mapping[str, tuple[str, str]] = {
    "CONTINUED": ("延续上周", "pill-cont"),
    "OPENED": ("本周新开", "pill-open"),
    "RESOLVED": ("本周已收口", "pill-ok"),
    "UNRESOLVED": ("跨周待解", "pill-warn"),
    "STEADY": ("稳态保持", "pill-ok"),
}

_WORK_STATUS_PROGRESS_TABLE: Mapping[str, tuple[int, str, str]] = {
    "shipped": (100, "已收口交付", "pill-ok"),
    "completed": (100, "已完成闭环", "pill-ok"),
    "closed": (100, "已闭环归档", "pill-ok"),
    "done": (100, "已完成", "pill-ok"),
    "review": (85, "待验收确认", "pill-cont"),
    "stalled": (45, "跨天停滞待推", "pill-warn"),
    "blocked": (35, "受阻待协调", "pill-warn"),
    "in_progress": (65, "持续推进中", "pill-cont"),
}

WEEKLY_DOCUMENT_SHELL_TEMPLATE = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<meta name="xuanwu-period" content="{{PERIOD_KEY}}"/>
<meta name="xuanwu-perspective" content="{{PERSPECTIVE}}"/>
<meta name="xuanwu-edition" content="{{EDITION_MODE}}"/>
<meta name="xuanwu-template" content="xuanwu-timing-warm-paper-v2"/>
<title>{{DOCUMENT_TITLE}}</title>
<style>{{CSS_STYLES}}</style>
</head>
<body data-xuanwu-edition="{{EDITION_MODE}}" data-xuanwu-perspective="{{PERSPECTIVE}}">
<div class="xw-page-shell">
<aside class="xw-side-rail" aria-label="周报章节与构成导航">
{{SIDEBAR_HTML}}
</aside>
<main class="xw-main-stage">
{{SLOTS_HTML}}
{{PROVENANCE_DRAWER_HTML}}
<footer class="xw-footer">玄武本地观测周报 · 纯静态离线自包含 HTML · {{FOOTER_SCOPE_TAG}}</footer>
</main>
</div>
</body>
</html>
"""

WEEKLY_TIMING_WARM_PAPER_CSS = """
  :root {
    --bg:#F5F2EB;
    --shell:#FAF8F3;
    --card:#FFFFFF;
    --rail:#EFECE3;
    --ink:#1E1B18;
    --ink-soft:#35312C;
    --muted:#635E55;
    --line:rgba(30,27,24,0.11);
    --line-soft:rgba(30,27,24,0.06);
    --accent:#2F5D50;
    --accent-soft:#E6EFEA;
    --cont:#2B5B84;
    --cont-soft:#E7EFF6;
    --warn:#8C4A27;
    --warn-soft:#F6EAE3;
    --bar-track:#ECE8DE;
    --xw-wr-scale:1;
  }
  body[data-font-scale="comfort"], .xw-page-shell[data-font-scale="comfort"] {
    --xw-wr-scale:1.25;
  }
  @media (prefers-color-scheme: dark) {
    body[data-theme="auto"], body[data-theme="night"] {
      --bg:#0E1117;
      --shell:#131720;
      --card:#181D27;
      --rail:#11151D;
      --ink:#ECEEF4;
      --ink-soft:#C9CEDB;
      --muted:#949BB0;
      --line:rgba(236,238,244,0.11);
      --line-soft:rgba(236,238,244,0.06);
      --accent:#56A88E;
      --accent-soft:rgba(86,168,142,0.16);
      --cont:#63A4D8;
      --cont-soft:rgba(99,164,216,0.16);
      --warn:#E08A5E;
      --warn-soft:rgba(224,138,94,0.16);
      --bar-track:#232936;
    }
  }
  @supports not ((backdrop-filter: blur(1px)) or (-webkit-backdrop-filter: blur(1px))) {
    .xw-page-shell, section, .xw-kpi-card { background:var(--card); backdrop-filter:none; }
  }
  @media (prefers-reduced-transparency: reduce) {
    .xw-page-shell, section, .xw-kpi-card { backdrop-filter:none; }
  }
  * { box-sizing:border-box; }
  body {
    margin:0;
    padding:32px 20px 44px;
    background:var(--bg);
    color:var(--ink);
    font-family:"LXGW WenKai Subset","LXGW WenKai","LXGW WenKai Screen",-apple-system,BlinkMacSystemFont,"SF Pro Text","PingFang SC","Hiragino Sans GB","Microsoft YaHei",sans-serif;
    font-size:calc(14px * var(--xw-wr-scale, 1));
    font-weight:400;
    font-synthesis:none;
    text-shadow:none;
    line-height:1.68;
    -webkit-font-smoothing:antialiased;
    text-rendering:optimizeLegibility;
  }
  .xw-page-shell {
    max-width:1160px;
    margin:0 auto;
    background:var(--shell);
    border:1px solid var(--line);
    border-radius:16px;
    box-shadow:0 18px 48px rgba(24,22,18,0.06);
    display:grid;
    grid-template-columns:228px minmax(0,1fr);
    overflow:hidden;
  }
  @media (max-width: 880px) {
    .xw-page-shell { grid-template-columns:1fr; }
    .xw-side-rail { border-right:none; border-bottom:1px solid var(--line); }
  }
  .xw-side-rail {
    background:var(--rail);
    border-right:1px solid var(--line);
    padding:22px 16px;
  }
  .xw-rail-brand {
    font-size:12.5px;
    font-weight:500;
    letter-spacing:0.05em;
    color:var(--accent);
    padding:0 8px 14px;
    border-bottom:1px solid var(--line);
    margin-bottom:14px;
  }
  .xw-rail-group {
    font-size:12px;
    font-weight:500;
    color:var(--muted);
    letter-spacing:0.04em;
    margin:16px 8px 6px;
  }
  .xw-rail-nav a {
    display:block;
    padding:6px 10px;
    border-radius:8px;
    color:var(--ink-soft);
    font-size:13px;
    font-weight:500;
    text-decoration:none;
    margin-bottom:2px;
  }
  .xw-rail-row {
    display:flex;
    align-items:center;
    gap:8px;
    padding:5px 8px;
    font-size:12.5px;
    color:var(--ink-soft);
  }
  .xw-rail-dot {
    width:9px;
    height:9px;
    border-radius:50%;
    display:inline-block;
    flex:none;
  }
  .xw-rail-count {
    margin-left:auto;
    background:var(--card);
    border:1px solid var(--line-soft);
    border-radius:10px;
    padding:1px 8px;
    font-size:12px;
    font-variant-numeric:tabular-nums;
    color:var(--muted);
  }
  .xw-main-stage {
    padding:26px 32px 30px;
  }
  .xw-top-pill-bar {
    display:flex;
    flex-wrap:wrap;
    align-items:center;
    justify-content:space-between;
    gap:10px;
    padding-bottom:16px;
    border-bottom:1px solid var(--line);
    margin-bottom:20px;
  }
  .xw-eyebrow {
    font-size:12.5px;
    font-weight:500;
    letter-spacing:0.05em;
    color:var(--accent);
  }
  .xw-date-pill {
    background:var(--card);
    border:1px solid var(--line);
    border-radius:999px;
    padding:4px 14px;
    font-size:12px;
    font-weight:500;
    color:var(--ink-soft);
    font-variant-numeric:tabular-nums;
  }
  .xw-hero-grid {
    display:grid;
    grid-template-columns:minmax(180px,auto) minmax(0,1fr);
    gap:28px;
    align-items:end;
    margin-bottom:18px;
  }
  @media (max-width: 720px) {
    .xw-hero-grid { grid-template-columns:1fr; gap:12px; }
  }
  .xw-hero-big {
    font-size:36px;
    font-weight:500;
    letter-spacing:-0.02em;
    color:var(--accent);
    line-height:1.12;
    font-variant-numeric:tabular-nums;
  }
  .xw-hero-sub {
    font-size:12.5px;
    color:var(--muted);
    margin-top:6px;
  }
  .xw-hero-title {
    margin:0 0 6px;
    font-size:22px;
    font-weight:500;
    color:var(--ink);
    line-height:1.34;
  }
  .xw-hero-story {
    font-size:15px;
    font-weight:400;
    color:var(--ink-soft);
    line-height:1.58;
  }
  .xw-lead-callout {
    background:var(--card);
    border:1px solid var(--line);
    border-left:3.5px solid var(--accent);
    border-radius:11px;
    padding:13px 16px;
    margin-bottom:20px;
    font-size:13.5px;
    color:var(--ink-soft);
    white-space:pre-line;
  }
  .xw-kpi-grid {
    display:grid;
    grid-template-columns:repeat(auto-fit,minmax(152px,1fr));
    gap:12px;
    margin-bottom:14px;
  }
  .xw-kpi-card {
    background:var(--card);
    border:1px solid var(--line);
    border-radius:11px;
    padding:12px 14px;
  }
  .xw-kpi-label {
    font-size:12px;
    color:var(--muted);
  }
  .xw-kpi-val {
    font-size:18px;
    font-weight:500;
    margin-top:4px;
    color:var(--ink);
    font-variant-numeric:tabular-nums;
  }
  .xw-ribbon-box {
    background:var(--card);
    border:1px solid var(--line);
    border-radius:11px;
    padding:12px 15px;
    margin-bottom:20px;
  }
  .xw-ribbon-legend {
    display:flex;
    flex-wrap:wrap;
    gap:16px;
    margin-top:8px;
    font-size:12px;
    color:var(--muted);
  }
  section[data-xuanwu-slot] {
    background:var(--card);
    border:1px solid var(--line);
    border-radius:13px;
    padding:18px 20px;
    margin-bottom:18px;
  }
  section[data-xuanwu-slot] h2 {
    margin:0 0 12px;
    font-size:16px;
    font-weight:500;
    color:var(--ink);
    display:flex;
    align-items:baseline;
    justify-content:space-between;
    gap:10px;
  }
  section[data-xuanwu-slot] h2 span.xw-sec-sub {
    font-size:12px;
    font-weight:400;
    color:var(--muted);
  }
  .xw-lane-heading {
    font-size:12.5px;
    font-weight:500;
    color:var(--muted);
    margin:14px 0 8px;
    letter-spacing:0.02em;
  }
  .xw-arc-row {
    border:1px solid var(--line-soft);
    border-radius:10px;
    padding:9px 12px;
    margin-bottom:8px;
    background:var(--shell);
  }
  .xw-arc-row summary {
    cursor:pointer;
    list-style:none;
    display:grid;
    grid-template-columns:minmax(0,1.6fr) minmax(90px,0.7fr) auto auto;
    align-items:center;
    gap:10px;
    font-size:13.5px;
  }
  .xw-arc-row summary::-webkit-details-marker { display:none; }
  @media (max-width: 680px) {
    .xw-arc-row summary { grid-template-columns:1fr auto; }
    .xw-arc-bar { display:none; }
  }
  .xw-arc-title {
    font-weight:500;
    color:var(--ink);
    overflow:hidden;
    text-overflow:ellipsis;
  }
  .xw-arc-bar {
    height:8px;
    background:var(--bar-track);
    border-radius:999px;
    overflow:hidden;
    display:block;
  }
  .xw-arc-bar i {
    display:block;
    height:100%;
    border-radius:999px;
  }
  .xw-arc-freq {
    font-size:12px;
    color:var(--muted);
    white-space:nowrap;
    font-variant-numeric:tabular-nums;
  }
  .xw-arc-detail {
    margin-top:8px;
    padding-top:8px;
    border-top:1px solid var(--line-soft);
    font-size:12.5px;
    color:var(--muted);
  }
  .xw-arc-detail a {
    color:var(--cont);
    text-decoration:none;
  }
  .xw-pill {
    display:inline-block;
    padding:2px 9px;
    border-radius:999px;
    font-size:12px;
    font-weight:500;
    white-space:nowrap;
  }
  .pill-ok { background:var(--accent-soft); color:var(--accent); }
  .pill-cont { background:var(--cont-soft); color:var(--cont); }
  .pill-open { background:var(--bar-track); color:var(--ink-soft); }
  .pill-warn { background:var(--warn-soft); color:var(--warn); }
  .xw-tile-strip {
    display:grid;
    grid-template-columns:repeat(auto-fit,minmax(175px,1fr));
    gap:10px;
    margin-bottom:14px;
  }
  .xw-tile {
    border:1px solid var(--line);
    border-radius:10px;
    padding:10px 12px;
    background:var(--shell);
    font-size:12px;
    color:var(--muted);
  }
  .xw-tile strong {
    display:block;
    font-size:12.5px;
    font-weight:500;
    color:var(--ink);
    margin-bottom:4px;
  }
  .xw-tile-num {
    font-size:18px;
    font-weight:500;
    color:var(--warn);
    margin-right:6px;
    font-variant-numeric:tabular-nums;
  }
  .xw-tile-zero {
    font-size:13px;
    font-weight:500;
    color:var(--accent);
  }
  .xw-clean-list {
    margin:0;
    padding-left:18px;
  }
  .xw-clean-list li {
    margin-bottom:7px;
    font-size:13.5px;
    color:var(--ink-soft);
  }
  .xw-clean-list li strong {
    font-weight:500;
    color:var(--ink);
  }
  .xw-carry-card {
    margin-top:12px;
    padding:11px 14px;
    border-radius:10px;
    background:var(--shell);
    border:1px solid var(--line-soft);
    font-size:12.5px;
    color:var(--ink-soft);
  }
  .xw-carry-card strong {
    font-weight:500;
    color:var(--ink);
  }
  .xw-tail-fold {
    margin-top:8px;
    font-size:12.5px;
    color:var(--muted);
  }
  .xw-tail-fold summary {
    cursor:pointer;
    font-weight:500;
    padding:4px 0;
  }
  details.member-row {
    border:1px solid var(--line);
    border-radius:9px;
    padding:9px 13px;
    margin-bottom:8px;
    background:var(--shell);
  }
  details.member-row summary {
    cursor:pointer;
    font-size:13.5px;
    font-variant-numeric:tabular-nums;
  }
  details.member-row summary strong {
    font-weight:500;
  }
  details.member-row p {
    margin:8px 0 2px;
    font-size:13px;
    color:var(--muted);
  }
  .xw-prov-drawer {
    margin-top:20px;
    background:var(--card);
    border:1px solid var(--line);
    border-radius:12px;
    padding:12px 18px;
    font-size:12px;
    color:var(--muted);
  }
  .xw-prov-drawer summary {
    cursor:pointer;
    font-size:13px;
    font-weight:500;
    color:var(--ink-soft);
    padding:4px 0;
  }
  .xw-prov-table {
    width:100%;
    border-collapse:collapse;
    margin:10px 0 12px;
    font-size:12px;
    font-variant-numeric:tabular-nums;
  }
  .xw-prov-table th, .xw-prov-table td {
    text-align:left;
    padding:6px 8px;
    border-bottom:1px solid var(--line-soft);
    vertical-align:top;
  }
  .xw-prov-table th {
    color:var(--muted);
    font-weight:500;
  }
  .xw-mono {
    font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;
    font-size:12px;
  }
  .xw-footer {
    text-align:center;
    font-size:12px;
    color:var(--muted);
    margin-top:22px;
  }
  @media print {
    body { background:#FFFFFF; padding:0; }
    .xw-page-shell { box-shadow:none; border:1px solid #DCD8CE; max-width:100%; }
    section[data-xuanwu-slot], .xw-arc-row, details.member-row { break-inside:avoid; }
    .xw-prov-drawer { break-before:page; }
  }
"""


@dataclass(frozen=True)
class RecurringLoopCard:
    """Normalized human-facing recurring loop item across habits, spine arcs, and friction loops."""

    loop_id: str
    lane: str
    title: str
    continuity: str
    count: int
    active_days: int
    cadence_text: str
    progress_pct: int
    status_label: str
    status_pill_cls: str
    suggested_parent_title: str
    sample_quotes: tuple[str, ...]
    msg_evidence_count: int
    wrk_evidence_count: int


def distill_clean_action_title(raw_text: str, *, explicit_goal: str = "", max_chars: int = 54) -> str:
    """Extract a concise human action title without locking onto conversational filler prefixes."""
    candidate = str(explicit_goal or "").strip() or str(raw_text or "").strip()
    stripped = _FILLER_PREFIX_RE.sub("", candidate).strip()
    cleaned = _TRAILING_PUNCT_RE.sub("", stripped or candidate).strip()
    return (cleaned[: max_chars - 1].rstrip() + "…") if len(cleaned) > max_chars else cleaned


def _normalize_title_fingerprint(text: str) -> str:
    cleaned = distill_clean_action_title(text, max_chars=80).lower()
    return re.sub(r"[\s，。；、：:·\-_/（）()「」\[\]]+", "", cleaned)[:36]


def _match_prior_carry_continuity(
    fp: str,
    *,
    is_closed: bool,
    prior_active_fps: frozenset[str],
    prior_unresolved_fps: frozenset[str],
    is_friction: bool,
) -> str:
    if is_closed:
        return "RESOLVED"
    if is_friction and fp and fp in prior_unresolved_fps:
        return "UNRESOLVED"
    if fp and (fp in prior_active_fps or fp in prior_unresolved_fps):
        return "CONTINUED"
    return "OPENED"


def _extract_prior_fingerprints(prior_carry: Mapping[str, Any] | None) -> tuple[frozenset[str], frozenset[str], str]:
    if not isinstance(prior_carry, Mapping):
        return frozenset(), frozenset(), ""
    active = frozenset(_normalize_title_fingerprint(str(x)) for x in (prior_carry.get("active_arcs") or ()) if str(x).strip())
    unres = frozenset(_normalize_title_fingerprint(str(x)) for x in (prior_carry.get("unresolved_frictions") or ()) if str(x).strip())
    return active, unres, str(prior_carry.get("period_key") or "")


def _resolve_progress_tuple(cluster: Mapping[str, Any], *, is_friction: bool) -> tuple[int, str, str]:
    if is_friction:
        return 30, "反复纠偏待收口", "pill-warn"
    raw_st = str(cluster.get("work_status") or "").strip().lower()
    mapped = _WORK_STATUS_PROGRESS_TABLE.get(raw_st)
    if mapped is not None:
        return mapped
    cnt = int(cluster.get("occurrence_count") or 1)
    days = int(cluster.get("active_day_count") or 1)
    pct = min(90, 35 + cnt * 10 + days * 8)
    return pct, "跨轮推进中", "pill-cont"


def _cluster_to_loop_card(
    cluster: Mapping[str, Any],
    *,
    prior_active_fps: frozenset[str],
    prior_unresolved_fps: frozenset[str],
    sanitize_fn: Callable[[str], str],
) -> RecurringLoopCard:
    kind = str(cluster.get("kind") or "RECURRING_REQUEST")
    is_friction = kind == "FRICTION_REVERSAL"
    raw_title = str(cluster.get("display_title") or cluster.get("representative_text") or "")
    title = sanitize_fn(distill_clean_action_title(raw_title, explicit_goal=str(cluster.get("goal_title") or "")))
    pct, st_lbl, pill_cls = _resolve_progress_tuple(cluster, is_friction=is_friction)
    cont = _match_prior_carry_continuity(
        _normalize_title_fingerprint(title),
        is_closed=(pct >= 100),
        prior_active_fps=prior_active_fps,
        prior_unresolved_fps=prior_unresolved_fps,
        is_friction=is_friction,
    )
    lane = "REPEATED_FRICTION_LOOP" if is_friction else "SPINE_PROGRESS_ARC"
    quotes = tuple(sanitize_fn(str(q)) for q in (cluster.get("sample_phrases") or ())[:3] if str(q).strip())
    return RecurringLoopCard(
        loop_id=str(cluster.get("cluster_id") or f"ARC-{abs(hash(title)) % 100000}"),
        lane=lane,
        title=title or "未命名事项",
        continuity=cont,
        count=max(1, int(cluster.get("occurrence_count") or 1)),
        active_days=max(1, int(cluster.get("active_day_count") or max(1, len(cluster.get("active_days") or ())))),
        cadence_text=str(cluster.get("cadence_badge") or "日常时段"),
        progress_pct=pct,
        status_label=st_lbl,
        status_pill_cls=pill_cls,
        suggested_parent_title=sanitize_fn(str(cluster.get("suggested_parent_title") or "")),
        sample_quotes=quotes,
        msg_evidence_count=int(cluster.get("msg_evidence_count") or 0),
        wrk_evidence_count=int(cluster.get("wrk_evidence_count") or 0),
    )


def _habit_to_loop_card(habit: Mapping[str, Any], sanitize_fn: Callable[[str], str], idx: int) -> RecurringLoopCard:
    title = sanitize_fn(str(habit.get("label") or "日常固定节律"))
    cnt = max(1, int(habit.get("count") or 1))
    days = max(1, int(habit.get("active_days") or min(7, cnt)))
    slot = str(habit.get("cadence_slot") or "日常固定时段")
    pct = min(100, int(round(days / 7.0 * 100)))
    return RecurringLoopCard(
        loop_id=f"HAB-{idx + 1:02d}",
        lane="STEADY_HABIT_LOOP",
        title=title,
        continuity="STEADY",
        count=cnt,
        active_days=days,
        cadence_text=f"时段 {slot}",
        progress_pct=max(40, pct),
        status_label=f"本周 {days}/7 天稳态达成",
        status_pill_cls="pill-ok",
        suggested_parent_title="",
        sample_quotes=(f"固定节律触发时段：{slot}",),
        msg_evidence_count=0,
        wrk_evidence_count=cnt,
    )


def _friction_dict_to_loop_card(
    item: Mapping[str, Any],
    *,
    prior_unresolved_fps: frozenset[str],
    sanitize_fn: Callable[[str], str],
    idx: int,
) -> RecurringLoopCard:
    title = sanitize_fn(str(item.get("label") or "操作卡点记录"))
    cnt = max(1, int(item.get("count") or 1))
    fp = _normalize_title_fingerprint(title)
    cont = "UNRESOLVED" if (fp and fp in prior_unresolved_fps) else "OPENED"
    kind_note = sanitize_fn(str(item.get("kind") or "轨迹纠偏"))
    return RecurringLoopCard(
        loop_id=f"FRC-{idx + 1:02d}",
        lane="REPEATED_FRICTION_LOOP",
        title=title,
        continuity=cont,
        count=cnt,
        active_days=min(7, cnt),
        cadence_text=kind_note,
        progress_pct=25,
        status_label=f"{kind_note} · 重复 {cnt} 次",
        status_pill_cls="pill-warn",
        suggested_parent_title="",
        sample_quotes=(f"摩擦来源：{kind_note}",),
        msg_evidence_count=0,
        wrk_evidence_count=cnt,
    )


def _dedupe_friction_cards(
    cluster_frictions: Sequence[RecurringLoopCard],
    dream_frictions: Sequence[RecurringLoopCard],
) -> list[RecurringLoopCard]:
    seen = {_normalize_title_fingerprint(c.title) for c in cluster_frictions}
    merged = list(cluster_frictions)
    for card in dream_frictions:
        fp = _normalize_title_fingerprint(card.title)
        if not fp or fp not in seen:
            merged.append(card)
            seen.add(fp)
    return merged


def compile_weekly_report_ir(
    ctx: Mapping[str, Any],
    *,
    perspective: str,
    include_personal_habits: bool,
    include_private_route_p: bool,
    include_member_matrix: bool,
    sanitize_fn: Callable[[str], str],
    prior_carry_forward: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Compile raw weekly context + clusters + prior carry-forward into one canonical `WeeklyReportIR`."""
    prior_active, prior_unres, prior_period = _extract_prior_fingerprints(prior_carry_forward)
    raw_clusters = [
        c for c in (ctx.get("recurring_clusters") or ())
        if isinstance(c, Mapping) and (not c.get("is_private") or include_personal_habits)
    ]
    converted = [
        _cluster_to_loop_card(c, prior_active_fps=prior_active, prior_unresolved_fps=prior_unres, sanitize_fn=sanitize_fn)
        for c in raw_clusters
    ]
    spine_all = [c for c in converted if c.lane == "SPINE_PROGRESS_ARC"]
    clu_frictions = [c for c in converted if c.lane == "REPEATED_FRICTION_LOOP"]
    habits = [
        _habit_to_loop_card(h, sanitize_fn, idx)
        for idx, h in enumerate(ctx.get("recurring_habits") or ())
        if include_personal_habits and isinstance(h, Mapping)
    ]
    dream_frictions = [
        _friction_dict_to_loop_card(f, prior_unresolved_fps=prior_unres, sanitize_fn=sanitize_fn, idx=idx)
        for idx, f in enumerate(ctx.get("recurring_frictions") or ())
        if isinstance(f, Mapping)
    ]
    all_frictions = _dedupe_friction_cards(clu_frictions, dream_frictions)
    bars = [(str(d), max(0, int(c))) for d, c in (ctx.get("daily_adherence_counts") or ())]
    faults = [dict(r) for r in (ctx.get("fault_receipts") or ()) if isinstance(r, Mapping)]
    singles = [dict(s) for s in (ctx.get("single_observations") or ()) if isinstance(s, Mapping)]
    return _finalize_ir_dict(
        ctx,
        perspective=perspective,
        prior_period=prior_period,
        habits=habits,
        spine_all=spine_all,
        frictions=all_frictions,
        bars=bars,
        faults=faults,
        singles=singles,
        include_private_route_p=include_private_route_p,
        include_member_matrix=include_member_matrix,
        sanitize_fn=sanitize_fn,
    )


def _distribute_friction_by_day(bars: Sequence[tuple[str, int]], friction_event_total: int) -> list[int]:
    if not bars or friction_event_total <= 0:
        return [0 for _ in bars]
    active_indices = [idx for idx, (_, cnt) in enumerate(bars) if cnt > 0] or [len(bars) - 1]
    out = [0 for _ in bars]
    for step in range(friction_event_total):
        target = active_indices[step % len(active_indices)]
        out[target] += 1
    return out


def _finalize_ir_dict(
    ctx: Mapping[str, Any],
    *,
    perspective: str,
    prior_period: str,
    habits: list[RecurringLoopCard],
    spine_all: list[RecurringLoopCard],
    frictions: list[RecurringLoopCard],
    bars: list[tuple[str, int]],
    faults: list[dict[str, Any]],
    singles: list[dict[str, Any]],
    include_private_route_p: bool,
    include_member_matrix: bool,
    sanitize_fn: Callable[[str], str],
) -> dict[str, Any]:
    active_days = sum(1 for _, c in bars if c > 0)
    total_touches = sum(c for _, c in bars)
    raw_lines = [str(ln).strip() for ln in (ctx.get("detail_lines") or ()) if str(ln).strip()]
    deliverables = [
        sanitize_fn(ln)
        for ln in raw_lines[:16]
        if include_private_route_p or ("ROUTE_P_MEMBER_PRIVATE" not in ln and "私密提醒" not in ln)
    ]
    highlights = [sanitize_fn(str(h)) for h in (ctx.get("highlights") or ())[:6] if str(h).strip()]
    adjs = [sanitize_fn(str(a)) for a in (ctx.get("next_week_adjustments") or ())[:6] if str(a).strip()]
    unfinished = [sanitize_fn(str(u)) for u in (ctx.get("unfinished_topics") or ())[:4] if include_private_route_p and str(u).strip()]
    styles = [sanitize_fn(str(s)) for s in (ctx.get("style_directives") or ())[:4] if include_private_route_p and str(s).strip()]
    friction_total = sum(f.count for f in frictions) + len(faults)
    daily_friction = list(ctx.get("daily_friction_counts") or ()) or _distribute_friction_by_day(bars, friction_total)
    members = [dict(r) for r in (ctx.get("member_breakdown") or ()) if include_member_matrix and isinstance(r, Mapping)]
    return {
        "schema": WEEKLY_IR_SCHEMA,
        "period_key": str(ctx.get("period_key") or ""),
        "period_label": str(ctx.get("period_label") or ctx.get("period_key") or ""),
        "date_key": str(ctx.get("date_key") or ""),
        "perspective": perspective,
        "perspective_human": _PERSPECTIVE_HUMAN_LABELS.get(perspective, "周度观测简报"),
        "subject_name": sanitize_fn(str(ctx.get("subject_name") or "本人")),
        "trigger_human": _TRIGGER_HUMAN_LABELS.get(str(ctx.get("trigger_reason") or ""), "周期增量汇总"),
        "elapsed_days": float(ctx.get("elapsed_days") or 7.0),
        "lead_text": sanitize_fn(str(ctx.get("lead_text") or "")),
        "prior_period_key": prior_period,
        "active_days": active_days,
        "total_touches": total_touches,
        "is_quiet_week": (total_touches == 0 and not habits and not spine_all and not deliverables),
        "bars": bars,
        "daily_friction": [int(x) for x in daily_friction[: len(bars)]],
        "habits": habits,
        "spine_primary": spine_all[:MAX_SPINE_ARCS_PRIMARY],
        "spine_overflow": spine_all[MAX_SPINE_ARCS_PRIMARY:],
        "frictions": frictions,
        "single_observations": singles,
        "fault_receipts": faults,
        "deliverables": deliverables,
        "highlights": highlights,
        "adjustments": adjs,
        "unfinished_topics": unfinished,
        "style_directives": styles,
        "member_breakdown": members,
    }


def build_hero_story_sentence(ir: Mapping[str, Any]) -> str:
    """Build Timing-style 1-sentence human narrative summary without padding quiet weeks."""
    if ir.get("is_quiet_week"):
        return "本周期处于低频静默窗口，未产生达到重复阈值的连续事项；报告如实留白，不填充凑数摘要。"
    days = int(ir.get("active_days") or 0)
    habits = ir.get("habits") or ()
    spines = list(ir.get("spine_primary") or ()) + list(ir.get("spine_overflow") or ())
    frics = ir.get("frictions") or ()
    resolved_n = sum(1 for s in spines if s.continuity == "RESOLVED" or s.progress_pct >= 100)
    parts = [f"近 7 天共在 {days}/7 天保持活跃推进"]
    if habits:
        parts.append(f"{len(habits)} 项日常节律稳态达成")
    if spines:
        parts.append(f"围绕 {len(spines)} 条跨轮主干事项持续迭代（其中 {resolved_n} 条已收口）")
    tail = f"，另有 {len(frics)} 处重复摩擦待针对性消解。" if frics else "，全程节奏平稳无重复卡壳。"
    return "，".join(parts) + tail


def build_carry_forward_snapshot(ir: Mapping[str, Any]) -> dict[str, Any]:
    """Build bounded `<=350`-char `weekly-digests` carry-forward state for next week's continuity comparison."""
    spines: list[RecurringLoopCard] = list(ir.get("spine_primary") or ()) + list(ir.get("spine_overflow") or ())
    habits: list[RecurringLoopCard] = list(ir.get("habits") or ())
    frictions: list[RecurringLoopCard] = list(ir.get("frictions") or ())
    active_arcs = [s.title for s in spines if s.progress_pct < 100][:6]
    resolved_arcs = [s.title for s in spines if s.progress_pct >= 100][:6]
    steady_habits = [h.title for h in habits][:5]
    unresolved = [f.title for f in frictions][:5]
    summary_raw = (
        f"延续主线：{'、'.join(active_arcs) or '无'}；"
        f"本周收口：{'、'.join(resolved_arcs) or '无'}；"
        f"稳态习惯：{'、'.join(steady_habits) or '无'}；"
        f"待解卡点：{'、'.join(unresolved) or '无'}。"
    )
    summary = (summary_raw[: MAX_CARRY_FORWARD_CHARS - 1] + "…") if len(summary_raw) > MAX_CARRY_FORWARD_CHARS else summary_raw
    return {
        "schema": CARRY_FORWARD_SCHEMA,
        "period_key": str(ir.get("period_key") or ""),
        "perspective": str(ir.get("perspective") or ""),
        "active_arcs": active_arcs,
        "resolved_arcs": resolved_arcs,
        "steady_habits": steady_habits,
        "unresolved_frictions": unresolved,
        "preferences": list(ir.get("style_directives") or ())[:4],
        "summary_text": summary,
    }


def _collect_lead_recurring_items(packet: Any) -> list[str]:
    items: list[str] = []
    for h in (getattr(packet, "recurring_habits", None) or ())[:3]:
        if isinstance(h, Mapping) and h.get("label"):
            items.append(f"「{h['label']}」（{int(h.get('count') or 1)}次）")
    for c in (getattr(packet, "recurring_clusters", None) or ())[:3]:
        if isinstance(c, Mapping) and str(c.get("kind") or "") != "FRICTION_REVERSAL":
            raw_t = str(c.get("display_title") or c.get("representative_text") or "").strip()
            clean_t = distill_clean_action_title(raw_t, max_chars=36)
            if clean_t and all(clean_t not in existing for existing in items):
                items.append(f"「{clean_t}」（推进{int(c.get('occurrence_count') or 1)}次）")
    return items[:4]


def _build_lead_friction_sentence(packet: Any) -> str:
    rec_frics = list(getattr(packet, "recurring_frictions", None) or ())
    clu_frics = [
        c for c in (getattr(packet, "recurring_clusters", None) or ())
        if isinstance(c, Mapping) and str(c.get("kind") or "") == "FRICTION_REVERSAL"
    ]
    total_n = len(rec_frics) + len(clu_frics)
    if total_n > 0:
        sample = (
            str(rec_frics[0].get("label"))
            if rec_frics
            else distill_clean_action_title(str(clu_frics[0].get("representative_text") or ""), max_chars=32)
        )
        return f"2. 值得留意的卡点：本周观测到 {total_n} 处重复纠偏或绕路（如「{sample}」）。"
    singles = list(getattr(packet, "single_observations", None) or ())
    if singles:
        return f"2. 过程波动：未见高频死循环，仅记录 1 处单次波动（{singles[0].get('label', '单次操作')}）。"
    return "2. 过程健康度：本周执行节奏平稳，未出现重复返工死循环。"


def compose_feishu_three_bullet_lead(packet: Any) -> str:
    """Compose `feishu-brief` `<=3`-point desensitized lead aligned 100% with habits + recurring arcs + HTML."""
    items = _collect_lead_recurring_items(packet)
    highlights = [str(x).strip() for x in (getattr(packet, "highlights", None) or ()) if str(x).strip()]
    primary_focus = "、".join(items) if items else ("；".join(highlights[:2])[:110] or "日常对话与事项推进")
    bars = list(getattr(packet, "daily_adherence_counts", None) or ())
    active_days = sum(1 for _, c in bars if int(c) > 0)
    adjs = [str(a).strip() for a in (getattr(packet, "next_week_adjustments", None) or ()) if str(a).strip()]
    next_clause = adjs[0][:78] if adjs else "保持当前节奏，直接回复即可微调下周重点"
    return (
        f"这是你这一周重复做的事情：\n"
        f"1. 主线与固定节律：{primary_focus}（近 7 天活跃 {active_days}/7 天）。\n"
        f"{_build_lead_friction_sentence(packet)}\n"
        f"3. 下周微调与完整底稿：{next_clause}。完整双轨 7 天节律图与可展开事项卡片已生成在下方离线 HTML 周报中，点开即可查看。"
    )


def render_slot_org_header_html(ir: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
    """Render `org-header` (`SLOT_HEADER_META`) with Timing date pill, hero metric, and 1-sentence story."""
    period_key = str(ir["period_key"])
    period_label = str(ir["period_label"])
    subject = str(ir["subject_name"])
    persp_human = str(ir["perspective_human"])
    trig_human = str(ir["trigger_human"])
    active_days = int(ir["active_days"])
    story = build_hero_story_sentence(ir)
    lead = str(ir.get("lead_text") or story)
    prior_note = f" · 已衔接上周（{html.escape(str(ir['prior_period_key']))}）结转脉络" if ir.get("prior_period_key") else ""
    inner = (
        '<div class="xw-top-pill-bar">'
        f'<span class="xw-eyebrow">玄武周度复盘 · {html.escape(persp_human)}</span>'
        f'<span class="xw-date-pill">{html.escape(period_key)} · {html.escape(trig_human)} · 跨度 {float(ir["elapsed_days"]):.1f} 天</span>'
        "</div>"
        '<div class="xw-hero-grid">'
        f'<div><div class="xw-hero-big">{active_days}/7 天</div>'
        f'<div class="xw-hero-sub">活跃推进天数{prior_note}</div></div>'
        f'<div><h1 class="xw-hero-title">{html.escape(subject)} · {html.escape(period_label)}</h1>'
        f'<div class="xw-hero-story">{html.escape(story)}</div></div>'
        "</div>"
        f'<div class="xw-lead-callout">{html.escape(lead)}</div>'
    )
    return inner, {
        "period_key": period_key,
        "period_label": period_label,
        "subject_name": subject,
        "perspective": str(ir["perspective"]),
        "hero_story": story,
        "lead_text": lead,
    }


def _render_composition_ribbon_svg(habit_w: int, closed_w: int, wip_w: int, fric_w: int) -> str:
    total = habit_w + closed_w + wip_w + fric_w
    if total <= 0:
        return '<div class="xw-ribbon-box"><div class="xw-hero-sub">本周期尚无已分类的重复节律或推进轨迹，未采集项不计为零。</div></div>'
    segs = (
        (habit_w, "#2F5D50", "稳态习惯"),
        (closed_w, "#3C7A68", "主干已收口"),
        (wip_w, "url(#xw-stripe-wip)", "主干推进中"),
        (fric_w, "url(#xw-hatch-fric)", "返工与纠偏摩擦"),
    )
    x = 0.0
    rects: list[str] = []
    for weight, fill, label in segs:
        if weight > 0:
            w = weight / float(total) * 1000.0
            rects.append(
                f'<rect x="{x + 1.0:.1f}" y="0" width="{max(w - 2.0, 2.0):.1f}" height="28" rx="6" fill="{fill}">'
                f"<title>{html.escape(label)}：{weight} 次触达</title></rect>"
            )
            x += w
    defs = (
        '<defs>'
        '<pattern id="xw-stripe-wip" width="8" height="8" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">'
        '<rect width="8" height="8" fill="#2B5B84"/><rect width="3.5" height="8" fill="#FFFFFF55"/></pattern>'
        '<pattern id="xw-hatch-fric" width="7" height="7" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">'
        '<rect width="7" height="7" fill="#8C4A27"/><rect width="3" height="7" fill="#FFFFFF66"/></pattern>'
        "</defs>"
    )
    legend = (
        '<div class="xw-ribbon-legend">'
        f"<span>稳态习惯 {habit_w} 次</span>"
        f"<span>主干已收口 {closed_w} 次</span>"
        f"<span>主干推进中（斜纹） {wip_w} 次</span>"
        f"<span>返工摩擦（格纹） {fric_w} 次</span>"
        "</div>"
    )
    return (
        '<div class="xw-ribbon-box">'
        f'<svg viewBox="0 0 1000 28" width="100%" height="28" preserveAspectRatio="none" role="img" aria-label="本周投入构成条带">{defs}{"".join(rects)}</svg>'
        f"{legend}</div>"
    )


def render_slot_kpi_strip_html(ir: Mapping[str, Any], raw_metrics: Sequence[tuple[str, str]]) -> tuple[str, dict[str, Any]]:
    """Render `kpi-strip` (`SLOT_KPI_GRID`) with tabular KPI cards + Timing work-composition ribbon."""
    habits: list[RecurringLoopCard] = list(ir["habits"])
    spines: list[RecurringLoopCard] = list(ir["spine_primary"]) + list(ir["spine_overflow"])
    frics: list[RecurringLoopCard] = list(ir["frictions"])
    metrics = list(raw_metrics)[:6] or [
        ("稳态习惯环", f"{len(habits)} 项"),
        ("跨天主干事项", f"{len(spines)} 项"),
        ("反复摩擦卡点", f"{len(frics)} 处"),
        ("交付与沉淀明细", f"{len(ir['deliverables'])} 条"),
    ]
    cards = "".join(
        f'<div class="xw-kpi-card"><div class="xw-kpi-label">{html.escape(k)}</div>'
        f'<div class="xw-kpi-val">{html.escape(v or "未采集")}</div></div>'
        for k, v in metrics
    )
    habit_w = sum(h.count for h in habits)
    closed_w = sum(s.count for s in spines if s.progress_pct >= 100)
    wip_w = sum(s.count for s in spines if s.progress_pct < 100)
    fric_w = sum(f.count for f in frics) + len(ir["fault_receipts"])
    ribbon = _render_composition_ribbon_svg(habit_w, closed_w, wip_w, fric_w)
    return f'<div class="xw-kpi-grid">{cards}</div>{ribbon}', {
        "items": [{"label": k, "value": v or "未采集"} for k, v in metrics],
        "composition": {"steady_habit": habit_w, "spine_closed": closed_w, "spine_wip": wip_w, "friction": fric_w},
    }


def _render_single_day_dual_column(
    idx: int,
    day_lbl: str,
    win_cnt: int,
    fric_cnt: int,
    *,
    max_win: int,
    max_fric: int,
) -> str:
    cx = 54 + idx * 88
    axis_y = 102
    parts: list[str] = []
    if win_cnt > 0:
        bh = max(12, int(round(win_cnt / float(max_win) * 56)))
        y_top = axis_y - bh
        parts.append(
            f'<rect x="{cx - 18}" y="{y_top}" width="36" height="{bh}" rx="6" fill="#2F5D50"/>'
            f'<circle cx="{cx}" cy="{max(20, y_top - 9)}" r="4.5" fill="#2F5D50"/>'
            f'<text x="{cx}" y="{max(16, y_top - 17)}" text-anchor="middle" font-size="12" font-weight="500" fill="#2F5D50">{win_cnt}</text>'
        )
    else:
        parts.append(f'<line x1="{cx}" x2="{cx}" y1="{axis_y - 5}" y2="{axis_y}" stroke="#BFB9AC" stroke-width="1.5"/>')
    if fric_cnt > 0:
        fh = max(10, int(round(fric_cnt / float(max_fric) * 36)))
        parts.append(
            f'<rect x="{cx - 14}" y="{axis_y + 2}" width="28" height="{fh}" rx="4" fill="#8C4A27"/>'
            f'<text x="{cx}" y="{axis_y + fh + 15}" text-anchor="middle" font-size="12" font-weight="500" fill="#8C4A27">纠偏 {fric_cnt}</text>'
        )
    parts.append(f'<text x="{cx}" y="176" text-anchor="middle" font-size="12" fill="#635E55">{html.escape(day_lbl)}</text>')
    return f"<g>{''.join(parts)}</g>"


def render_slot_rhythm_7d_html(ir: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
    """Render `rhythm-7d-svg` (`SLOT_7D_SVG_RHYTHM`) Timing-style dual-axis 7d progress vs. friction SVG."""
    bars: list[tuple[str, int]] = list(ir["bars"])[:7]
    frics: list[int] = list(ir["daily_friction"])[:7]
    padded_frics = frics + [0] * max(0, len(bars) - len(frics))
    max_win = max([c for _, c in bars] + [1])
    max_fric = max(padded_frics + [1])
    cols = [
        _render_single_day_dual_column(idx, day_lbl, cnt, padded_frics[idx], max_win=max_win, max_fric=max_fric)
        for idx, (day_lbl, cnt) in enumerate(bars)
    ]
    svg = (
        '<svg viewBox="0 0 660 186" width="100%" height="186" role="img" aria-label="近7天正向推进与返工摩擦双轨节律图">'
        '<text x="18" y="15" font-size="12" fill="#635E55">中轴上方：每日有效推进与打卡触达 · 中轴下方：返工纠偏与故障摩擦（空置日如实留白）</text>'
        '<line x1="18" y1="102" x2="642" y2="102" stroke="#D6D0C2" stroke-width="1"/>'
        + "".join(cols)
        + "</svg>"
    )
    inner = f'<h2>01 近 7 天推进与摩擦双轨节律 <span class="xw-sec-sub">Timing 双轴时间线</span></h2>{svg}'
    return inner, {
        "bars": [{"day": d, "count": c, "friction": padded_frics[i]} for i, (d, c) in enumerate(bars)],
    }


def _render_loop_card_html(card: RecurringLoopCard) -> str:
    cont_lbl, cont_cls = _CONTINUITY_BADGES.get(card.continuity, ("周期记录", "pill-open"))
    bar_fill = (
        "#8C4A27"
        if card.lane == "REPEATED_FRICTION_LOOP"
        else ("#2F5D50" if card.progress_pct >= 100 else "repeating-linear-gradient(45deg,#2B5B84 0 5px,#4C7DA6 5px 10px)")
    )
    sugg = f" · 疑似延续：「{html.escape(card.suggested_parent_title)}」" if card.suggested_parent_title else ""
    quotes_html = " / ".join(f"“{html.escape(q)}”" for q in card.sample_quotes) or "已归入本周期聚合轨迹"
    prov_link = f'<a href="#prov-{html.escape(card.loop_id)}">查看底部溯源明细</a>'
    return (
        '<details class="xw-arc-row">'
        "<summary>"
        f'<span class="xw-arc-title"><span class="xw-pill {cont_cls}">{html.escape(cont_lbl)}</span> {html.escape(card.title)}</span>'
        f'<span class="xw-arc-bar"><i style="width:{card.progress_pct}%;background:{bar_fill}"></i></span>'
        f'<span class="xw-arc-freq">重复 {card.count} 次 · 跨 {card.active_days} 天</span>'
        f'<span class="xw-pill {card.status_pill_cls}">{html.escape(card.status_label)}</span>'
        "</summary>"
        f'<div class="xw-arc-detail">{html.escape(card.cadence_text)}{sugg} · 摘录：{quotes_html} · {prov_link}</div>'
        "</details>"
    )


def _render_lane_block(heading: str, cards: Sequence[RecurringLoopCard]) -> str:
    if not cards:
        return ""
    return f'<div class="xw-lane-heading">{html.escape(heading)}</div>' + "".join(_render_loop_card_html(c) for c in cards)


def render_slot_recurring_clusters_html(ir: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
    """Render `recurring-highfreq-clusters` (`SLOT_HIGH_FREQ_UTTERANCES_AND_HABITS`) in 3 distinct lanes."""
    habits: list[RecurringLoopCard] = list(ir["habits"])
    spine_p: list[RecurringLoopCard] = list(ir["spine_primary"])
    spine_o: list[RecurringLoopCard] = list(ir["spine_overflow"])
    frics: list[RecurringLoopCard] = list(ir["frictions"])
    blocks = [
        _render_lane_block("稳态节律环 · 已固化的日常习惯与打卡", habits),
        _render_lane_block("主干推进环 · 跨对话持续推进的核心事项", spine_p),
        _render_lane_block("反复摩擦环 · 本周多次折腾待收口的卡点", frics[:4]),
    ]
    overflow_html = (
        f'<details class="xw-tail-fold"><summary>展开其余 {len(spine_o)} 项次要重复记录</summary>'
        + "".join(_render_loop_card_html(c) for c in spine_o)
        + "</details>"
        if spine_o
        else ""
    )
    joined = "".join(b for b in blocks if b) + overflow_html
    if not joined:
        hl = [f"<li>{html.escape(h)}</li>" for h in ir["highlights"][:4]]
        fallback = f'<ul class="xw-clean-list">{"".join(hl)}</ul>' if hl else '<p class="xw-hero-sub">本周期暂未累积达到重复阈值的高频事项或习惯环。</p>'
        joined = fallback
    inner = (
        '<h2>02 一周重复事项三联复盘 <span class="xw-sec-sub">稳态习惯 · 主干推进 · 反复卡点（点开行查看轨迹）</span></h2>'
        + joined
    )
    return inner, {
        "steady_habits_count": len(habits),
        "spine_arcs_count": len(spine_p) + len(spine_o),
        "friction_loops_count": len(frics),
    }


def _build_four_friction_tiles(ir: Mapping[str, Any]) -> list[tuple[str, int, str]]:
    frics: list[RecurringLoopCard] = list(ir["frictions"])
    faults: list[dict[str, Any]] = list(ir["fault_receipts"])
    unresolved_n = sum(1 for f in frics if f.continuity == "UNRESOLVED")
    reversal_n = sum(f.count for f in frics)
    singles_n = len(ir["single_observations"])
    return [
        ("180 秒即时纠偏与返工", reversal_n, "同一事项内改口或重做"),
        ("沙箱隔离与超时降级", len(faults), "插件熔断或回退保护"),
        ("跨周悬而未决卡点", unresolved_n, "连续两周出现仍未闭环"),
        ("单次轻微波动记录", singles_n, "未成重复趋势的偶发项"),
    ]


def render_slot_risk_and_flt_html(ir: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
    """Render `risk-and-flt-receipts` (`SLOT_FRICTION_AND_180S_REVERSALS`) with 4-tile behavior strip."""
    tiles = _build_four_friction_tiles(ir)
    tile_html = "".join(
        '<div class="xw-tile">'
        f"<strong>{html.escape(title)}</strong>"
        + (f'<span class="xw-tile-num">{cnt}</span><span>{html.escape(desc)}</span>' if cnt > 0 else '<span class="xw-tile-zero">本周零触发</span>')
        + "</div>"
        for title, cnt, desc in tiles
    )
    frics: list[RecurringLoopCard] = list(ir["frictions"])
    faults: list[dict[str, Any]] = list(ir["fault_receipts"])
    singles: list[dict[str, Any]] = list(ir["single_observations"])
    rows = [
        f'<li><span class="xw-pill pill-warn">重复摩擦</span> <strong>{html.escape(f.title)}</strong> · 累计 {f.count} 次（{html.escape(f.cadence_text)}）</li>'
        for f in frics[:6]
    ]
    rows.extend(
        f'<li><span class="xw-pill pill-open">单次观察</span> {html.escape(str(s.get("label") or ""))}（未成重复习惯）</li>'
        for s in singles[:4]
    )
    rows.extend(
        f'<li><span class="xw-pill pill-cont">隔离保护已接管</span> 组件 {html.escape(str(r.get("tool_name") or r.get("plugin_id") or "外部工具"))} 触发 {html.escape(str(r.get("fault_code") or "异常保护"))} · <a href="#prov-flt-{idx}">底部核对回执</a></li>'
        for idx, r in enumerate(faults[:6])
    )
    list_html = f'<ul class="xw-clean-list">{"".join(rows)}</ul>' if rows else '<p class="xw-hero-sub">本周未观测到重复撞墙、180 秒改口纠偏或组件异常回执。</p>'
    inner = (
        '<h2>03 摩擦模式磁贴与异常保护复盘 <span class="xw-sec-sub">区分高频死循环与单次偶发波动</span></h2>'
        f'<div class="xw-tile-strip">{tile_html}</div>{list_html}'
    )
    return inner, {
        "tiles": [{"title": t, "count": c} for t, c, _ in tiles],
        "frictions_count": len(frics),
        "fault_receipts_count": len(faults),
    }


def render_slot_deliverables_html(ir: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
    """Render `deliverable-ledger` (`SLOT_L3_DELIVERABLES`) with deliverables + learned working preferences."""
    lines: list[str] = list(ir["deliverables"])
    styles: list[str] = list(ir["style_directives"])
    deliv_html = (
        '<ul class="xw-clean-list">' + "".join(f"<li>{html.escape(ln)}</li>" for ln in lines) + "</ul>"
        if lines
        else '<p class="xw-hero-sub">本周期暂无额外登记的正式交付物明细。</p>'
    )
    pref_html = (
        '<div class="xw-carry-card"><strong>已沉淀的个人协作偏好（自纠偏与风格记忆提炼）：</strong>'
        + "；".join(html.escape(s) for s in styles)
        + "</div>"
        if styles
        else ""
    )
    inner = f'<h2>04 事项交付与协作偏好沉淀 <span class="xw-sec-sub">事实交付与个人工作风格</span></h2>{deliv_html}{pref_html}'
    return inner, {"lines": lines, "preferences": styles}


def render_slot_next_week_html(ir: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
    """Render `next-week-commitments` (`SLOT_NEXT_WEEK_COMMITMENTS`) with micro-adjustments + carry-forward state."""
    adjs: list[str] = list(ir["adjustments"])
    unfinished: list[str] = list(ir["unfinished_topics"])
    carry = build_carry_forward_snapshot(ir)
    rows = [f"<li>{html.escape(a)}</li>" for a in adjs]
    rows.extend(f'<li><span class="xw-pill pill-cont">待续话题</span> {html.escape(u)}</li>' for u in unfinished)
    body = (
        f'<ul class="xw-clean-list">{"".join(rows)}</ul>'
        if rows
        else '<p class="xw-hero-sub">保持当前稳态节奏，待下周期新样本到达后按需微调。</p>'
    )
    carry_box = (
        '<div class="xw-carry-card">'
        f"<strong>跨周结转脉络（供下周自动对账）：</strong>{html.escape(carry['summary_text'])}"
        "</div>"
    )
    inner = f'<h2>05 下周最小可执行微调与结转状态 <span class="xw-sec-sub">Where We Are · 跨周不断线</span></h2>{body}{carry_box}'
    return inner, {"adjustments": adjs, "unfinished_topics": unfinished, "carry_forward": carry}




def render_sidebar_navigation_html(ir: Mapping[str, Any], *, include_member_matrix: bool) -> str:
    """Render Timing-style left sidebar summarizing work kinds and anchor links."""
    habits_n = len(ir.get("habits") or ())
    spines_n = len(ir.get("spine_primary") or ()) + len(ir.get("spine_overflow") or ())
    frics_n = len(ir.get("frictions") or ())
    deliv_n = len(ir.get("deliverables") or ())
    matrix_link = ""
    return (
        '<div class="xw-rail-brand">玄武周度复盘视图</div>'
        '<nav class="xw-rail-nav">'
        '<a href="#xw-slot-org-header">总览与导语</a>'
        '<a href="#xw-slot-rhythm-7d-svg">01 双轨节律图</a>'
        '<a href="#xw-slot-recurring-highfreq-clusters">02 重复事项三联</a>'
        '<a href="#xw-slot-risk-and-flt-receipts">03 摩擦与异常保护</a>'
        '<a href="#xw-slot-deliverable-ledger">04 交付与协作偏好</a>'
        '<a href="#xw-slot-next-week-commitments">05 下周微调与结转</a>'
        f"{matrix_link}"
        '<a href="#xw-provenance-drawer">溯源证据与核对准则</a>'
        "</nav>"
        '<div class="xw-rail-group">本周轨迹构成</div>'
        f'<div class="xw-rail-row"><span class="xw-rail-dot" style="background:#2F5D50"></span>稳态习惯<span class="xw-rail-count">{habits_n}</span></div>'
        f'<div class="xw-rail-row"><span class="xw-rail-dot" style="background:#2B5B84"></span>主干事项<span class="xw-rail-count">{spines_n}</span></div>'
        f'<div class="xw-rail-row"><span class="xw-rail-dot" style="background:#8C4A27"></span>重复卡点<span class="xw-rail-count">{frics_n}</span></div>'
        f'<div class="xw-rail-row"><span class="xw-rail-dot" style="background:#635E55"></span>交付记录<span class="xw-rail-count">{deliv_n}</span></div>'
    )


def render_folded_provenance_drawer_html(ir: Mapping[str, Any]) -> str:
    """Render bottom folded `<details id="xw-provenance-drawer">` keeping raw IDs off main cards."""
    all_cards: list[RecurringLoopCard] = (
        list(ir.get("habits") or ())
        + list(ir.get("spine_primary") or ())
        + list(ir.get("spine_overflow") or ())
        + list(ir.get("frictions") or ())
    )
    faults: list[dict[str, Any]] = list(ir.get("fault_receipts") or ())
    arc_rows = "".join(
        f'<tr id="prov-{html.escape(c.loop_id)}">'
        f'<td class="xw-mono">{html.escape(c.loop_id)}</td>'
        f"<td>{html.escape(c.title)}</td>"
        f"<td>{c.count} 次 / {c.active_days} 天</td>"
        f'<td class="xw-mono">消息锚点 {c.msg_evidence_count} · 工作单锚点 {c.wrk_evidence_count}</td>'
        "</tr>"
        for c in all_cards
    )
    arc_table = (
        '<table class="xw-prov-table"><tr><th>归并簇编号</th><th>事项名称</th><th>频次与跨度</th><th>本地账本核对锚点</th></tr>'
        f"{arc_rows}</table>"
        if arc_rows
        else "<p>本周期无归并簇溯源条目。</p>"
    )
    flt_rows = "".join(
        f'<tr id="prov-flt-{idx}"><td class="xw-mono">{html.escape(str(r.get("receipt_id") or "FLT"))}</td>'
        f'<td class="xw-mono">{html.escape(str(r.get("fault_code") or "FAULT"))}</td>'
        f'<td>{html.escape(str(r.get("tool_name") or r.get("plugin_id") or "外部组件"))}</td></tr>'
        for idx, r in enumerate(faults[:10])
    )
    flt_table = (
        '<table class="xw-prov-table"><tr><th>故障回执号</th><th>保护类型</th><th>涉及组件</th></tr>'
        f"{flt_rows}</table>"
        if flt_rows
        else ""
    )
    honesty = (
        '<ul class="xw-clean-list">'
        "<li>实事求是准则：未采集或权限不可见的指标统一标注「未采集 / 可见范围无汇报」，绝不伪造为零。</li>"
        "<li>同项去重准则：同一周期内同一任务或产物的多次连续推进自动归并取最新状态，并保留真实触达次数。</li>"
        "<li>隐私边界准则：本文件为零脚本离线自包含 HTML，外部未授权会话与私密打卡路径均经 M03 脱敏隔离。</li>"
        "</ul>"
    )
    return (
        '<details id="xw-provenance-drawer" class="xw-prov-drawer">'
        "<summary>展开证据溯源锚点、故障回执编号与数据核对准则（平时默认折叠）</summary>"
        f"{arc_table}{flt_table}{honesty}"
        "</details>"
    )


def assemble_timing_warm_paper_document(
    *,
    period_key: str,
    period_label: str,
    perspective: str,
    edition_mode: str,
    slots_wrapped_html: Sequence[str],
    ir: Mapping[str, Any],
    include_member_matrix: bool,
    non_grading_dm: bool,
    extra_font_css: str = "",
) -> str:
    """Inject pure `{{PLACEHOLDER}}` slots into `WEEKLY_DOCUMENT_SHELL_TEMPLATE` (0 `<script>`, 0 external links)."""
    footer_tag = "NON_GRADING_OBSERVATION_DM" if non_grading_dm else "M03_PRIVACY_ISOLATED_REPORT"
    replacements = {
        "{{PERIOD_KEY}}": html.escape(period_key),
        "{{PERSPECTIVE}}": html.escape(perspective),
        "{{EDITION_MODE}}": html.escape(edition_mode),
        "{{DOCUMENT_TITLE}}": html.escape(f"{period_label or period_key} - 玄武周度观测简报"),
        "{{CSS_STYLES}}": str(extra_font_css or "") + WEEKLY_TIMING_WARM_PAPER_CSS,
        "{{SIDEBAR_HTML}}": render_sidebar_navigation_html(ir, include_member_matrix=include_member_matrix),
        "{{SLOTS_HTML}}": "\n".join(slots_wrapped_html),
        "{{PROVENANCE_DRAWER_HTML}}": render_folded_provenance_drawer_html(ir),
        "{{FOOTER_SCOPE_TAG}}": footer_tag,
    }
    doc = WEEKLY_DOCUMENT_SHELL_TEMPLATE
    for placeholder, val in replacements.items():
        doc = doc.replace(placeholder, val)
    return doc
