#!/usr/bin/env python3
"""Build Xuanwu AI Portal v3.8 Personal Solo (Apache-2.0) offline single-file HTML."""
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

WORK = Path(__file__).resolve().parent
MOD_DIR = WORK / "modular_src"
SRC_DIR = WORK / "src"
ASSETS_DIR = MOD_DIR / "assets"
DIST_DIR = WORK / "dist"
STAGE_ROOT = WORK / "_build_stage"
BASE_SHELL = MOD_DIR / "v33_base_shell.html"
ANIME_JS = MOD_DIR / "js/vendor/anime.min.js"
TOOLKIT = Path(os.environ.get("XUANWU_PORTAL_TOOLKIT_DIR", str(WORK)))
ESBUILD_BIN = TOOLKIT / "_tools/node_modules/.bin/esbuild"
NODE_MODULES = TOOLKIT / "_tools/node_modules"
NODE_BIN = Path(os.environ.get("XUANWU_NODE_BIN", "/opt/homebrew/bin/node"))
SUBSET_PY = TOOLKIT / "_venv/bin/python"
FULL_TTF = TOOLKIT / "_assets/LXGWWenKai-Regular.ttf"
MEDIUM_TTF = TOOLKIT / "_assets/LXGWWenKai-Medium.ttf"
# Desktop sync target: the user files portal builds under Desktop/前端 (moved there by hand on 2026-12-18 22:57);
# fall back to the Desktop root when that folder is absent.
DESKTOP = Path(os.environ.get("XUANWU_PORTAL_PREVIEW_DIR", str(WORK / "dist")))

EDITIONS = {
    "personal_solo": {
        "filename": "xuanwu_portal_v3_8_personal_solo_apache2.html",
        "title": "玄武 AI · 个人版 v3.8 (Apache-2.0) · 单主理人离线工作台",
        "label": "v3.8 个人版 · Apache-2.0",
    },
}

# Tokens that must physically disappear from the personal_solo single file (outside base64 payloads)
ENTERPRISE_LEAK_TOKENS = [
    "v33_" + "datalake",
    "initEnterprise" + "DataLake",
    "enterpriseData" + "LakePage",
    "enterprise-data" + "lake-page",
    "FOUNDER_STUDIO_" + "OVERVIEW",
    "GROUP_PROGRESS_" + "PULSE",
    "enterprise-member-" + "matrix",
    "SLOT_ENTERPRISE_MEMBER_" + "MATRIX",
    "ladderData" + "LakeBtn",
    "XUANWU_ENTERPRISE_" + r"ONLY_BEGIN",
    "XUANWU_ENTERPRISE_" + r"ONLY_END",
    "STUDIO_" + "BOSS",
    "StudioSkill" + "Vault",
]

LORE_PHRASES = [
    "在逆熵世界观下，玄武（小乌龟）是闫易为未来许下的产物。",
    "“魏文，你在拨弄什么？”",
    "for yanyi",
    "阿易很喜欢喝我做的乌鸡汤诶",
    "你这个精度不合格。",
    "实验室的情绪检测坐标又失灵了",
    "拖欠物业费4年了",
    "碎了几个鸡蛋",
    "康荣所的名额",
    "我可是哥哥，我会保护你的，天经地义，好梦哦。",
    "电话亭一样的ktv",
    "年少如火，眨眼间，烧的人心暖的慌慌的，却不冷了",
]
ARCH_TERMS = ["核心架构词典", "L1 – L5 五层认知架构", "Workspace", "Tessera", "浮海桥", "浮生梦", "飞书长连接", "内核可插拔"]
EMOJI_RE = re.compile("[\U0001F1E0-\U0001FAFF\u2600-\u27BF\u23E9-\u23FA\u231A-\u231B\u2B05-\u2B55\uFE0F\u200D]")
B64_RE = re.compile(r"data:[a-zA-Z0-9/+.-]+;base64,[A-Za-z0-9+/=]{80,}")

for d in (DIST_DIR, SRC_DIR, STAGE_ROOT):
    d.mkdir(parents=True, exist_ok=True)
for req in (BASE_SHELL, ANIME_JS, ESBUILD_BIN, FULL_TTF, MEDIUM_TTF, SUBSET_PY):
    assert req.is_file(), f"Missing build input {req}"

V34_CSS = """
    /* ==================== V3.4 TACTILE, DOCK FLIGHT, LADDER & WARMTH (inherited by v3.5) ==================== */
    @property --sp-kelvin-warmth {
      syntax: '<number>';
      inherits: true;
      initial-value: 0;
    }

    .xw-ico {
      display: inline-block;
      vertical-align: -0.17em;
      flex-shrink: 0;
    }

    /* WP-V34-2: Magnetic proximity & physical mechanical detent press-down */
    .xw-mag-target {
      transition: box-shadow 180ms ease, background 220ms ease, border-color 180ms ease, color 160ms ease, opacity 200ms ease, filter 200ms ease !important;
      will-change: transform;
    }
    .portal-slot.is-pressing .xw-liquid-btn {
      transform: none;
    }
    body.theme-day .portal-slot.is-pressing .xw-liquid-btn,
    body.theme-day .xw-mag-target.is-detent-pressed {
      box-shadow: inset 0 3px 7px rgba(18, 16, 14, 0.28), inset 0 1px 2px rgba(18, 16, 14, 0.35) !important;
    }
    body.theme-night .portal-slot.is-pressing .xw-liquid-btn,
    body.theme-night .xw-mag-target.is-detent-pressed {
      box-shadow: inset 0 3px 8px rgba(0, 0, 0, 0.68) !important;
    }

    /* WP-V34-3: Apple macOS Dock spatial origin flight (standalone CSS translate preserves centering) */
    .v32-feathered-modal {
      left: 50%;
      top: 50%;
      translate: -50% -50%;
      transform: none;
      transition: none !important;
      transform-origin: 50% 50%;
    }
    .v32-feathered-modal.is-hidden {
      display: none !important;
      visibility: hidden;
      opacity: 0;
      transform: none;
      pointer-events: none !important;
    }
    .sp-habit-popover,
    .sp-memory-editor {
      left: 50%;
      translate: -50% 0;
      transform: none;
      transition: none !important;
      transform-origin: 50% 50%;
    }
    .sp-peek-popover {
      translate: 0 0;
      transform: none;
      transition: none !important;
      transform-origin: 50% 50%;
    }
    .sp-peek-popover.is-hidden,
    .sp-habit-popover.is-hidden,
    .sp-memory-editor.is-hidden {
      display: none !important;
      visibility: hidden;
      opacity: 0;
      transform: none;
      pointer-events: none !important;
    }

    .weekly-html-modal {
      width: min(980px, 92vw);
      max-height: 88vh;
      overflow: hidden;
    }
    .flt-lineage-modal {
      width: min(760px, 90vw);
      max-height: 84vh;
      overflow: hidden;
    }
    .gg-footer > span:last-child {
      white-space: nowrap;
      flex-shrink: 0;
    }
    .xw-wr-preview-host {
      overflow-y: auto;
      max-height: calc(88vh - 188px);
      padding: 2px 4px 2px 0;
      border-radius: 14px;
    }
    .xw-flt-update-card {
      padding: 12px 14px;
      border-radius: 14px;
      margin: 6px 0 8px;
    }
    body.theme-day .xw-flt-update-card {
      background: rgba(244, 240, 232, 0.86);
      border: 1px solid rgba(72, 78, 84, 0.22);
    }
    body.theme-night .xw-flt-update-card {
      background: rgba(22, 27, 35, 0.86);
      border: 1px solid rgba(214, 228, 250, 0.18);
    }
    .xw-flt-u-head {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 10px;
      flex-wrap: wrap;
      margin-bottom: 8px;
    }
    .xw-flt-u-title { font-size: 13px; font-weight: 600; display: flex; align-items: center; gap: 6px; }
    .xw-flt-u-sub { font-size: 11px; opacity: 0.72; margin-top: 2px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    .xw-flt-u-row { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }

    /* WP-V34-4: Classic Win-QQ top-docked pull-tab & helicopter boarding-ladder drawer */
    #xw-top-ladder-dock {
      position: fixed;
      top: 0;
      right: 28px;
      z-index: 58;
      display: flex;
      flex-direction: column;
      align-items: flex-end;
      perspective: 1200px;
      font-family: "LXGW WenKai Subset", "Kaiti SC", "STKaiti", serif;
      transition: opacity 220ms ease;
    }
    /* [XUANWU_ENTERPRISE_" + r"ONLY_BEGIN:dock_hide_over_datalake] */
      opacity: 0;
      pointer-events: none;
    }
    /* [XUANWU_ENTERPRISE_" + r"ONLY_END:dock_hide_over_datalake] */
    #xw-ladder-toggle-btn {
      height: 30px;
      padding: 0 14px;
      border-radius: 0 0 13px 13px;
      border-top: none !important;
      display: inline-flex;
      align-items: center;
      gap: 8px;
      font-family: inherit;
      font-size: 11.8px;
      letter-spacing: 0.05em;
      cursor: pointer;
      backdrop-filter: blur(18px) saturate(150%);
      -webkit-backdrop-filter: blur(18px) saturate(150%);
      transition: height 180ms cubic-bezier(0.22, 1, 0.36, 1), padding-top 180ms cubic-bezier(0.22, 1, 0.36, 1), background 200ms ease, border-color 200ms ease !important;
    }
    #xw-top-ladder-dock:not(.is-open):hover #xw-ladder-toggle-btn {
      height: 34px;
      padding-top: 4px;
    }
    body.theme-day #xw-ladder-toggle-btn {
      background: rgba(245, 242, 235, 0.92);
      color: #23272E;
      border: 1px solid rgba(46, 42, 38, 0.34);
      box-shadow: 0 4px 14px rgba(32, 28, 22, 0.12), inset 0 -1px 0 rgba(255, 255, 255, 0.8);
    }
    body.theme-night #xw-ladder-toggle-btn {
      background: rgba(18, 22, 30, 0.92);
      color: #EAE4D8;
      border: 1px solid rgba(214, 228, 250, 0.28);
      box-shadow: 0 4px 16px rgba(0, 0, 0, 0.45), inset 0 -1px 0 rgba(255, 255, 255, 0.08);
    }
    .xw-dock-wave {
      display: inline-flex;
      align-items: flex-end;
      gap: 2px;
      height: 11px;
      width: 10px;
    }
    .xw-dock-wave i {
      display: block;
      width: 2px;
      height: 4px;
      border-radius: 1px;
      background: currentColor;
      opacity: 0.55;
      font-style: normal;
    }
    .xw-dock-wave.is-playing i {
      opacity: 0.92;
      animation: xwWaveBar 0.95s ease-in-out infinite;
    }
    .xw-dock-wave.is-playing i:nth-child(2) { animation-delay: 0.18s; }
    .xw-dock-wave.is-playing i:nth-child(3) { animation-delay: 0.36s; }
    @keyframes xwWaveBar {
      0%, 100% { height: 3px; }
      50% { height: 11px; }
    }
    .xw-dock-amb-dot {
      width: 6.5px;
      height: 6.5px;
      border-radius: 999px;
      background: rgba(110, 114, 120, 0.42);
      transition: background 400ms ease, box-shadow 400ms ease;
    }
    .xw-dock-amb-dot.is-active {
      background: #BA7A38;
      box-shadow: 0 0 6px rgba(186, 122, 56, 0.7);
    }
    .xw-dock-amb-dot.is-active.is-ducked {
      background: #9E825C;
      box-shadow: 0 0 3px rgba(158, 130, 92, 0.45);
    }
    .xw-dock-sep {
      width: 1px;
      height: 11px;
      background: currentColor;
      opacity: 0.22;
    }
    .xw-dock-caret {
      transition: transform 220ms ease;
      display: inline-flex;
    }
    #xw-top-ladder-dock.is-open .xw-dock-caret {
      transform: rotate(180deg);
    }

    #xw-ladder-body {
      position: relative;
      width: 392px;
      padding: 8px 0 2px;
      display: flex;
      flex-direction: column;
      gap: 7px;
      transform-style: preserve-3d;
      pointer-events: none;
      visibility: hidden;
      height: 0;
      overflow: hidden;
    }
    #xw-ladder-body.is-open {
      pointer-events: auto;
      visibility: visible;
      height: auto;
      overflow: visible;
    }
    .xw-ladder-rail {
      position: absolute;
      top: 0;
      bottom: 18px;
      width: 1.5px;
      transform-origin: 50% 0%;
      pointer-events: none;
      z-index: 0;
    }
    #xw-ladder-rail-left { left: 16px; }
    #xw-ladder-rail-right { right: 16px; }
    body.theme-day .xw-ladder-rail {
      background: linear-gradient(180deg, rgba(44, 40, 36, 0.82), rgba(44, 40, 36, 0.42));
    }
    body.theme-night .xw-ladder-rail {
      background: linear-gradient(180deg, rgba(196, 210, 232, 0.62), rgba(196, 210, 232, 0.28));
    }

    .xw-ladder-rung {
      position: relative;
      z-index: 1;
      margin: 0 5px;
      padding: 8px 18px 8px;
      border-radius: 12px;
      box-sizing: border-box;
      width: calc(100% - 10px);
      overflow: hidden;
      transform-origin: 50% 0%;
      backface-visibility: hidden;
      backdrop-filter: blur(20px) saturate(145%);
      -webkit-backdrop-filter: blur(20px) saturate(145%);
    }
    .xw-ladder-rung::before,
    .xw-ladder-rung::after {
      content: "";
      position: absolute;
      top: 50%;
      width: 5px;
      height: 5px;
      border-radius: 999px;
      transform: translateY(-50%);
      pointer-events: none;
    }
    .xw-ladder-rung::before { left: 8.2px; }
    .xw-ladder-rung::after { right: 8.2px; }
    body.theme-day .xw-ladder-rung {
      background: rgba(246, 243, 236, 0.94);
      color: #23272E;
      border: 1px solid rgba(56, 52, 46, 0.28);
      box-shadow: 0 6px 18px rgba(32, 28, 22, 0.12), inset 0 1px 0 rgba(255, 255, 255, 0.85);
    }
    body.theme-day .xw-ladder-rung::before,
    body.theme-day .xw-ladder-rung::after {
      background: rgba(52, 48, 44, 0.72);
    }
    body.theme-night .xw-ladder-rung {
      background: rgba(20, 25, 34, 0.94);
      color: #EAE4D8;
      border: 1px solid rgba(214, 228, 250, 0.22);
      box-shadow: 0 8px 22px rgba(0, 0, 0, 0.50), inset 0 1px 0 rgba(255, 255, 255, 0.08);
    }
    body.theme-night .xw-ladder-rung::before,
    body.theme-night .xw-ladder-rung::after {
      background: rgba(202, 214, 234, 0.62);
    }
    .xw-rung-head {
      display: flex;
      justify-content: space-between;
      align-items: center;
      font-size: 11px;
      letter-spacing: 0.04em;
      margin-bottom: 5px;
    }
    .xw-rung-title {
      font-weight: 600;
      display: inline-flex;
      align-items: center;
      gap: 5px;
    }
    .xw-rung-tag {
      font-size: 9.8px;
      opacity: 0.68;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      max-width: 170px;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .xw-rung-row {
      display: flex;
      align-items: center;
      gap: 5px;
      flex-wrap: wrap;
    }
    .xw-ladder-btn,
    .xw-ladder-chip {
      height: 25px;
      padding: 0 8px;
      border-radius: 8px;
      font-family: inherit;
      font-size: 10.8px;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 4px;
      white-space: nowrap;
    }
    body.theme-day .xw-ladder-btn,
    body.theme-day .xw-ladder-chip {
      background: rgba(236, 234, 226, 0.85);
      color: #23272E;
      border: 1px solid rgba(72, 78, 84, 0.24);
    }
    body.theme-day .xw-ladder-btn:hover,
    body.theme-day .xw-ladder-chip.is-active,
    body.theme-day .xw-ladder-btn.is-on {
      background: #F4DEC0;
      border-color: rgba(186, 122, 56, 0.56);
      color: #3B2412;
    }
    body.theme-night .xw-ladder-btn,
    body.theme-night .xw-ladder-chip {
      background: rgba(28, 34, 46, 0.90);
      color: #EAE4D8;
      border: 1px solid rgba(214, 228, 250, 0.20);
    }
    body.theme-night .xw-ladder-btn:hover,
    body.theme-night .xw-ladder-chip.is-active,
    body.theme-night .xw-ladder-btn.is-on {
      background: #291F17;
      border-color: rgba(214, 146, 78, 0.56);
      color: #F3DEC2;
    }
    .xw-ladder-mini-bar {
      width: 100%;
      height: 3px;
      border-radius: 999px;
      background: rgba(120, 118, 112, 0.22);
      overflow: hidden;
      margin: 4px 0 5px;
    }
    .xw-ladder-mini-fill {
      height: 100%;
      width: 0%;
      background: #BA7A38;
      transition: width 160ms linear;
    }
    .xw-ladder-vol-wrap {
      display: inline-flex;
      align-items: center;
      gap: 4px;
      margin-left: auto;
      font-size: 10px;
      opacity: 0.78;
    }
    .xw-ladder-vol-wrap input[type="range"] {
      width: 58px;
      min-width: 0;
      margin: 0;
      accent-color: #BA7A38;
    }

    .xw-lamb-grid {
      display: grid;
      grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
      gap: 4px 10px;
      width: 100%;
    }
    .xw-lamb-row {
      display: flex;
      align-items: center;
      gap: 4px;
      font-size: 10.5px;
      min-width: 0;
      overflow: hidden;
    }
    .xw-lamb-toggle {
      display: inline-flex;
      align-items: center;
      gap: 3px;
      padding: 2px 4px;
      border-radius: 6px;
      border: 1px solid transparent;
      background: transparent;
      color: inherit;
      font-family: inherit;
      font-size: 10.5px;
      cursor: pointer;
      flex: 0 0 44px;
      white-space: nowrap;
    }
    .xw-lamb-row.is-on .xw-lamb-toggle {
      border-color: rgba(186, 122, 56, 0.52);
      background: rgba(235, 174, 98, 0.18);
    }
    .xw-lamb-slider {
      flex: 1 1 0;
      width: 100%;
      min-width: 0;
      max-width: 100%;
      height: 4px;
      margin: 0;
      box-sizing: border-box;
      accent-color: #BA7A38;
    }
    .xw-lamb-pct {
      flex: 0 0 26px;
      text-align: right;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 9.5px;
      opacity: 0.68;
    }

    #xw-ladder-retract-btn {
      align-self: center;
      height: 22px;
      padding: 0 14px;
      border-radius: 999px;
      font-family: inherit;
      font-size: 10.5px;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 4px;
      z-index: 2;
      margin-top: 1px;
    }
    body.theme-day #xw-ladder-retract-btn {
      background: rgba(242, 238, 228, 0.94);
      color: #3E3933;
      border: 1px solid rgba(56, 52, 46, 0.34);
    }
    body.theme-night #xw-ladder-retract-btn {
      background: rgba(22, 27, 36, 0.94);
      color: #EAE4D8;
      border: 1px solid rgba(214, 228, 250, 0.28);
    }

    /* Keep subpage topbar right cluster clear of the flush top-docked 30px tab */
    body.in-subpage .sp-topbar {
      top: 34px !important;
    }

    /* WP-V34-5: Subpage capsule slow viscous 1.35s color-temperature drift (6200K -> 3100K day / 6500K -> 2900K night) */
    .sp-node-capsule {
      --sp-kelvin-warmth: 0;
      position: relative;
      overflow: hidden;
      transition:
        --sp-kelvin-warmth 1.35s cubic-bezier(0.22, 1, 0.36, 1),
        background 1.35s cubic-bezier(0.22, 1, 0.36, 1),
        border-color 1.35s cubic-bezier(0.22, 1, 0.36, 1),
        color 1.35s cubic-bezier(0.22, 1, 0.36, 1),
        box-shadow 1.35s cubic-bezier(0.22, 1, 0.36, 1) !important;
    }
    .sp-node-capsule.is-warm-neighbor {
      transition-duration: 1.6s !important;
    }
    .sp-node-capsule::after {
      content: "";
      position: absolute;
      inset: 0;
      border-radius: inherit;
      pointer-events: none;
      opacity: var(--sp-kelvin-warmth, 0);
      transition: opacity 1.35s cubic-bezier(0.22, 1, 0.36, 1);
    }
    .sp-node-capsule.is-warm-neighbor::after {
      transition-duration: 1.6s;
    }
    body.theme-day .sp-node-capsule,
    body.theme-day .sp-node-capsule:hover,
    body.theme-day .sp-node-capsule.is-peeked {
      background: color-mix(in srgb, rgba(236, 234, 226, 0.88) calc((1 - var(--sp-kelvin-warmth, 0)) * 100%), rgba(244, 222, 192, 0.95)) !important;
      border-color: color-mix(in srgb, rgba(72, 78, 84, 0.24) calc((1 - var(--sp-kelvin-warmth, 0)) * 100%), rgba(186, 122, 56, 0.58)) !important;
      color: color-mix(in srgb, #23272E calc((1 - var(--sp-kelvin-warmth, 0)) * 100%), #3B2412) !important;
    }
    body.theme-day .sp-node-capsule::after {
      background: radial-gradient(120% 140% at var(--mag-x, 50%) var(--mag-y, 50%), rgba(235, 174, 98, 0.26), transparent 72%);
    }
    body.theme-day .sp-node-capsule.is-warm-hot,
    body.theme-day .sp-node-capsule.is-peeked {
      box-shadow: inset 1px 1px 0 rgba(255, 252, 246, 0.95), 0 10px 26px -6px rgba(138, 88, 34, 0.22), 0 0 18px rgba(235, 174, 98, 0.24) !important;
    }
    body.theme-night .sp-node-capsule,
    body.theme-night .sp-node-capsule:hover,
    body.theme-night .sp-node-capsule.is-peeked {
      background: color-mix(in srgb, rgba(22, 27, 35, 0.86) calc((1 - var(--sp-kelvin-warmth, 0)) * 100%), rgba(41, 31, 23, 0.94)) !important;
      border-color: color-mix(in srgb, rgba(214, 228, 250, 0.24) calc((1 - var(--sp-kelvin-warmth, 0)) * 100%), rgba(214, 146, 78, 0.54)) !important;
      color: color-mix(in srgb, #E6ECF4 calc((1 - var(--sp-kelvin-warmth, 0)) * 100%), #F3DEC2) !important;
    }
    body.theme-night .sp-node-capsule::after {
      background: radial-gradient(120% 140% at var(--mag-x, 50%) var(--mag-y, 50%), rgba(218, 138, 62, 0.20), transparent 72%);
    }
    body.theme-night .sp-node-capsule.is-warm-hot,
    body.theme-night .sp-node-capsule.is-peeked {
      box-shadow: inset 1px 1px 0 rgba(255, 232, 200, 0.16), 0 10px 26px -6px rgba(0, 0, 0, 0.55), 0 0 18px rgba(218, 138, 62, 0.22) !important;
    }
    .sp-node-capsule .sp-node-text {
      position: relative;
      z-index: 1;
    }
"""

V35_CSS = """
    /* ==================== V3.5 TYPOGRAPHY CLARITY, PURE BREATHING CONTROL, MCP DOCTOR & HOST TRANSPORT ==================== */
    /* LXGW WenKai Medium (OFL-1.1) real heavier strokes for titles & navigation: no faux-bold smear */
    @font-face {
      font-family: "LXGW WenKai Subset";
      src: url("data:font/woff2;base64,__WENKAI_MEDIUM_B64_PLACEHOLDER__") format("woff2");
      font-weight: 500 900;
      font-style: normal;
      font-display: swap;
    }
    html, body {
      -webkit-font-smoothing: auto;
      -moz-osx-font-smoothing: auto;
      text-rendering: optimizeLegibility;
      font-synthesis-weight: none;
      font-kerning: normal;
    }
    /* Magnetic targets: no permanent compositor layer (keeps capsule text rasterised crisply at rest) */
    .xw-mag-target { will-change: auto !important; }
    input, textarea, select, .xw-doc-textarea, .ak-input { user-select: text; -webkit-user-select: text; }

    /* ---------- Titles (subpage title page / portal welcome / sheets) ---------- */
    .sp-title {
      font-size: clamp(18px, 1.62vw, 23px) !important;
      font-weight: 600 !important;
      letter-spacing: 0.12em !important;
      text-shadow: none !important;
    }
    body.theme-day .sp-title { color: #2A2520 !important; }
    body.theme-night .sp-title { color: #F3EEE4 !important; text-shadow: 0 1px 1px rgba(0, 0, 0, 0.55) !important; }
    .welcome-title {
      font-family: "LXGW WenKai Subset", "Kaiti SC", "STKaiti", serif;
      font-size: clamp(19px, 1.75vw, 26px);
      font-weight: 600;
      letter-spacing: 0.16em;
    }
    body.theme-day .welcome-title { color: #23201C; }
    body.theme-night .welcome-title { color: #F4EFE6; }
    .telemetry-pill { font-size: 13px; font-weight: 500; }
    body.theme-day .telemetry-pill { color: #26262B; background: rgba(250, 248, 243, 0.92); }
    body.theme-night .telemetry-pill { color: #DCE3F0; background: rgba(18, 22, 32, 0.92); }
    .gg-title {
      font-size: clamp(18px, 1.6vw, 22px) !important;
      font-weight: 600 !important;
      letter-spacing: 0.1em !important;
    }
    .gg-eyebrow { font-size: 12.5px !important; opacity: 0.86 !important; letter-spacing: 0.05em !important; }

    /* ---------- Navigation (pills, segmented tabs, ladder tab, guide trigger) ---------- */
    .sp-glass-pill { font-size: clamp(13.5px, 1.12vw, 15.5px) !important; font-weight: 500 !important; }
    .sp-seg-btn { font-size: clamp(13.5px, 1.08vw, 15px) !important; font-weight: 500 !important; opacity: 0.84 !important; }
    .sp-seg-btn.is-active { opacity: 1 !important; font-weight: 600 !important; }
    body.theme-day .sp-glass-pill, body.theme-day .sp-segmented-track { color: #24201C !important; }
    body.theme-night .sp-glass-pill, body.theme-night .sp-segmented-track { color: #F1ECE2 !important; }
    .guide-trigger-pill { font-size: 14px !important; font-weight: 500 !important; }
    .gg-tab-btn { font-size: 13px; font-weight: 500; opacity: 0.92; }
    .gg-tab-btn.is-active { opacity: 1; font-weight: 600; }
    .sp-node-capsule {
      font-size: clamp(15px, 1.34vw, 18.5px) !important;
      font-weight: 500 !important;
      text-shadow: none !important;
    }
    body.theme-day .sp-node-capsule { color: #2A2520 !important; }
    body.theme-night .sp-node-capsule { color: #F2EDE3 !important; text-shadow: 0 1px 1px rgba(0, 0, 0, 0.5) !important; }
    .xw-liquid-btn { font-size: clamp(14px, 1.22vw, 16.5px); }

    #xw-top-ladder-dock { z-index: 60 !important; -webkit-app-region: no-drag; }
    #xw-ladder-toggle-btn { font-size: 13.5px !important; font-weight: 600 !important; height: 32px; }
    #xw-ladder-body { width: 456px; overflow: hidden; }
    #xw-ladder-body.is-open { max-height: calc(100vh - 46px); overflow-y: auto; overflow-x: hidden; }
    #xw-ladder-body.is-settled { transform-style: flat; }
    #xw-ladder-body.is-closing, #xw-ladder-body.is-closing * { pointer-events: none !important; }
    #xw-top-ladder-dock button, #xw-top-ladder-dock input { touch-action: manipulation; -webkit-app-region: no-drag; }
    #xw-top-ladder-dock button > * { pointer-events: none; }
    .xw-ladder-btn, .xw-ladder-chip, .xw-lamb-toggle, #xw-ladder-retract-btn {
      position: relative;
      transition: background 110ms ease, border-color 110ms ease, color 110ms ease, box-shadow 80ms ease !important;
    }
    .xw-ladder-btn:active, .xw-ladder-chip:active, .xw-lamb-toggle:active, #xw-ladder-retract-btn:active {
      box-shadow: inset 0 2px 5px rgba(18, 16, 14, 0.28) !important;
    }
    body.theme-night .xw-ladder-btn:active, body.theme-night .xw-ladder-chip:active,
    body.theme-night .xw-lamb-toggle:active, body.theme-night #xw-ladder-retract-btn:active {
      box-shadow: inset 0 2px 6px rgba(0, 0, 0, 0.72) !important;
    }
    .xw-rung-head { font-size: 13.8px !important; }
    .xw-rung-title { font-weight: 600 !important; }
    .xw-rung-tag { font-size: 12.2px !important; opacity: 0.92 !important; max-width: 224px !important; }
    .xw-ladder-btn, .xw-ladder-chip { font-size: 13px !important; height: 29px !important; font-weight: 500; }
    body.theme-day .xw-ladder-rung { color: #1F1C18; }
    .xw-lamb-row, .xw-lamb-toggle { font-size: 12.5px !important; }
    .xw-lamb-pct { font-size: 11.8px !important; opacity: 0.9 !important; }
    .xw-ladder-vol-wrap { font-size: 12.2px !important; opacity: 0.94 !important; }

    /* ---------- Unified macOS Dock spatial origin flight (no CSS transition fighting Anime.js; crisp at rest) ---------- */
    .subpage-overlay,
    .sp-peek-popover,
    .sp-habit-popover,
    .sp-memory-editor,
    .global-guide-sheet,
    .studio-drawer,
    .v32-feathered-modal {
      transition: none !important;
      transform-origin: 50% 50%;
    }
    .subpage-overlay,
    .subpage-overlay.is-open { transition: none !important; transform: none; }
    .is-dock-closing, .is-dock-closing * { pointer-events: none !important; }
    .global-guide-sheet {
      left: 50%;
      top: 50%;
      translate: -50% -50%;
      transform: none;
    }
    .global-guide-sheet.is-hidden,
    .studio-drawer.is-hidden {
      display: none !important;
      visibility: hidden;
      opacity: 0;
      transform: none;
      pointer-events: none !important;
    }

    /* ---------- Explanations (peek / habit / sheet popovers) — Dock flight + crisp high-contrast ink ---------- */
    .sp-peek-popover { width: min(372px, 30vw) !important; }
    .sp-peek-popover.is-hidden { transform: none; }
    body.theme-day .sp-peek-popover { color: #1D1A16 !important; text-shadow: none !important; }
    body.theme-night .sp-peek-popover { color: #F5F2EA !important; text-shadow: none !important; }
    .sp-peek-popover::before { filter: blur(8px) !important; }
    body.theme-day .sp-peek-popover::before {
      background: radial-gradient(ellipse 84% 82% at 50% 50%, #FAF8F3 0%, #F7F4EE 66%, rgba(245, 242, 236, 0.82) 84%, rgba(244, 242, 237, 0) 100%) !important;
    }
    body.theme-night .sp-peek-popover::before {
      background: radial-gradient(ellipse 84% 82% at 50% 50%, #141922 0%, #11151D 66%, rgba(14, 16, 22, 0.82) 84%, rgba(13, 14, 18, 0) 100%) !important;
    }
    .sp-peek-eyebrow { font-size: 13px !important; opacity: 0.9 !important; }
    .sp-peek-headline { font-size: 18px !important; font-weight: 600 !important; line-height: 1.48 !important; }
    .sp-peek-metric { font-size: 14.5px !important; }
    .sp-peek-mk { opacity: 0.9 !important; }
    .sp-peek-mv { font-size: 14px !important; }
    .sp-peek-summary { font-size: 15.5px !important; line-height: 1.72 !important; opacity: 1 !important; }
    .sp-peek-foot { font-size: 13px !important; opacity: 0.88 !important; }
    body.theme-day .sp-habit-popover, body.theme-day .global-guide-sheet { text-shadow: none !important; color: #181A1F !important; }
    body.theme-night .sp-habit-popover, body.theme-night .global-guide-sheet { text-shadow: none !important; color: #F5F2EA !important; }
    .sp-habit-popover { width: min(820px, 92vw) !important; max-height: 86vh; overflow-y: auto; }
    .sp-habit-list { max-height: none !important; overflow-y: visible; }
    .sp-habit-insight { font-size: 16.5px !important; line-height: 1.62; }
    .sp-habit-bullet { font-size: 14.5px !important; line-height: 1.55; }
    .sp-habit-meta { font-size: 13px !important; }

    /* ---------- Enlarged (+75%) opaque scrolling ladder modals & Global Guide (no faded scrolling ::before) ---------- */
    .v32-feathered-modal,
    .global-guide-sheet {
      max-height: 94vh !important;
      overflow-y: auto !important;
      padding: 26px 32px 22px !important;
      border-radius: 26px !important;
      font-weight: 500;
      text-shadow: none !important;
    }
    .v32-feathered-modal::before,
    .global-guide-sheet::before { display: none !important; }
    body.theme-day .v32-feathered-modal,
    body.theme-day .global-guide-sheet {
      background: #F5F2EB !important;
      color: #181A1F !important;
      border: 1px solid rgba(72, 78, 84, 0.28) !important;
      box-shadow: 0 28px 72px rgba(28, 22, 14, 0.22) !important;
    }
    body.theme-night .v32-feathered-modal,
    body.theme-night .global-guide-sheet {
      background: #0F141D !important;
      color: #F5F2EA !important;
      border: 1px solid rgba(214, 228, 250, 0.24) !important;
      box-shadow: 0 32px 80px rgba(0, 0, 0, 0.78) !important;
    }
    .v32-feathered-modal .gg-header,
    .global-guide-sheet .gg-header { margin-bottom: 14px; gap: 16px; }
    .v32-feathered-modal .gg-eyebrow,
    .global-guide-sheet .gg-eyebrow { font-size: 16px !important; opacity: 1 !important; line-height: 1.45; }
    body.theme-day .v32-feathered-modal .gg-eyebrow,
    body.theme-day .global-guide-sheet .gg-eyebrow { color: #4A443C; }
    body.theme-night .v32-feathered-modal .gg-eyebrow,
    body.theme-night .global-guide-sheet .gg-eyebrow { color: #D4CDC0; }
    .v32-feathered-modal .gg-title,
    .global-guide-sheet .gg-title {
      font-size: clamp(24px, 2.2vw, 31px) !important;
      font-weight: 600 !important;
      line-height: 1.32 !important;
      letter-spacing: 0.06em !important;
    }
    .v32-feathered-modal .sp-habit-close,
    .global-guide-sheet .sp-habit-close {
      width: 40px; height: 40px; font-size: 22px; opacity: 0.9;
      display: inline-flex; align-items: center; justify-content: center; flex-shrink: 0;
    }
    .v32-feathered-modal .gg-tabs,
    .global-guide-sheet .gg-tabs { gap: 8px !important; }
    .v32-feathered-modal .gg-tab-btn,
    .global-guide-sheet .gg-tab-btn {
      height: auto !important; min-height: 42px; padding: 8px 16px !important;
      font-size: 17.5px !important; font-weight: 500; opacity: 0.95 !important; line-height: 1.3;
    }
    .v32-feathered-modal .sp-copy-pill,
    .global-guide-sheet .sp-copy-pill {
      height: auto !important; min-height: 42px; padding: 8px 16px !important;
      font-size: 17px !important; font-weight: 500; line-height: 1.3;
    }
    .v32-feathered-modal .sp-confirm-btn,
    .global-guide-sheet .sp-confirm-btn {
      height: auto !important; min-height: 44px !important; padding: 9px 20px !important;
      font-size: 17.5px !important; font-weight: 600; line-height: 1.3;
    }
    .v32-feathered-modal .gg-footer,
    .global-guide-sheet .gg-footer,
    .v32-feathered-modal .bd-pager-footer {
      font-size: 15.5px !important; opacity: 1 !important; line-height: 1.55;
      flex-wrap: wrap; gap: 10px 16px; margin-top: 14px;
    }
    body.theme-day .v32-feathered-modal .gg-footer,
    body.theme-day .global-guide-sheet .gg-footer,
    body.theme-day .v32-feathered-modal .bd-pager-footer { color: #4A443C; }
    body.theme-night .v32-feathered-modal .gg-footer,
    body.theme-night .global-guide-sheet .gg-footer,
    body.theme-night .v32-feathered-modal .bd-pager-footer { color: #D4CDC0; }
    .v32-feathered-modal .gg-footer > span,
    .v32-feathered-modal .bd-pager-footer > span { font-size: 15.5px !important; white-space: normal !important; }

    /* Weekly report cabin modal shell */
    .weekly-html-modal { width: min(1260px, 96vw) !important; }
    .xw-wr-preview-host { flex: 1 0 auto; max-height: none !important; overflow-y: visible !important; padding: 0; }

    /* Music & 6x30s ambience cabin (+75% scale) */
    .music-nav-modal { width: min(1160px, 95vw) !important; }
    .amb-cabin-box { padding: 18px 22px !important; gap: 12px !important; margin: 12px 0 !important; border-radius: 18px !important; }
    body.theme-day .amb-cabin-box { background: #FBF9F4 !important; border: 1px solid rgba(72, 78, 84, 0.2) !important; }
    body.theme-night .amb-cabin-box { background: #141A24 !important; border: 1px solid rgba(214, 228, 250, 0.16) !important; }
    .amb-head-title { font-size: 20px !important; font-weight: 600; opacity: 1 !important; line-height: 1.4; }
    .amb-engine-stat { font-size: 16.5px !important; opacity: 0.94 !important; }
    .amb-scenes-row { gap: 9px !important; }
    .amb-chip { font-size: 18px !important; height: auto !important; min-height: 40px; padding: 8px 16px !important; font-weight: 500; }
    .amb-vol-wrap { font-size: 17.5px !important; opacity: 1 !important; gap: 10px !important; }
    .amb-vol-wrap input[type="range"] { width: 150px !important; height: 6px; }
    .mn-controls-bar { padding: 12px 16px !important; gap: 10px !important; margin-bottom: 14px !important; }
    .mn-progress-wrap { font-size: 18.5px !important; gap: 14px !important; margin-bottom: 14px !important; flex-wrap: wrap; }
    #mnNowLabel { opacity: 0.98 !important; font-weight: 500; }
    #mnTimeStat { font-size: 17px !important; opacity: 0.96 !important; }
    .mn-progress-track { height: 10px !important; min-width: 220px; }
    .mn-track-list { flex: 1 0 auto; max-height: none !important; overflow-y: visible !important; gap: 12px !important; padding: 12px 0 !important; }
    .mn-track-item { padding: 16px 20px !important; gap: 16px !important; border-radius: 16px !important; align-items: flex-start !important; }
    .mn-t-title-row { font-size: 22px !important; gap: 10px !important; line-height: 1.4 !important; letter-spacing: 0.03em !important; }
    .mn-t-idx { font-size: 18px !important; opacity: 0.88 !important; }
    .mn-mood-pill { font-size: 15.5px !important; padding: 3px 12px !important; opacity: 1 !important; }
    .mn-t-tagline { font-size: 19.5px !important; line-height: 1.65 !important; margin-top: 6px !important; opacity: 0.96 !important; }
    .mn-t-meta { font-size: 18px !important; gap: 7px !important; }
    .mn-trim-tag { font-size: 15px !important; padding: 3px 12px !important; opacity: 0.96 !important; }

    /* API key modal (+75% scale) */
    .api-key-modal { width: min(980px, 95vw) !important; }
    .ak-grid { gap: 16px !important; padding: 16px 0 !important; overflow-y: visible !important; }
    .ak-field { gap: 8px !important; }
    .v32-feathered-modal .ak-label { font-size: 18.5px !important; opacity: 1 !important; flex-wrap: wrap; gap: 6px 14px; font-weight: 600; }
    .v32-feathered-modal .ak-label span[style],
    .v32-feathered-modal .ak-label label { font-size: 16px !important; opacity: 0.94 !important; font-weight: 500; }
    .v32-feathered-modal .ak-input:not(textarea) { height: 48px !important; min-height: 48px !important; font-size: 17.5px !important; padding: 0 14px !important; }
    .v32-feathered-modal .ak-code-preview { font-size: 15.5px !important; line-height: 1.62 !important; padding: 12px 14px !important; opacity: 0.96 !important; overflow-x: auto; }
    #akKeyStorageNote { font-size: 16px !important; opacity: 0.96 !important; line-height: 1.5; }

    /* Global guide (+75% scale) */
    .global-guide-sheet { width: min(1120px, 95vw) !important; }
    .global-guide-sheet .gg-body { overflow-y: visible !important; gap: 12px; padding: 12px 0; }
    .global-guide-sheet .gg-row { grid-template-columns: minmax(220px, 280px) 1fr; padding: 14px 18px; gap: 18px; }
    .gg-term-main { font-size: 19.5px !important; font-weight: 600; line-height: 1.45; }
    .gg-plain-col { font-size: 18.5px !important; line-height: 1.75; opacity: 1 !important; }
    .gg-term-meta, .gg-arch-hint, .gg-banner-desc { font-size: 16px !important; opacity: 0.94 !important; line-height: 1.5; }
    .gg-role-tag { font-size: 14px !important; padding: 2px 10px; }
    .gg-search-wrap { max-width: 340px !important; }
    .gg-search-input { height: 44px !important; font-size: 17px !important; }
    .gg-jump-pill { height: 42px !important; font-size: 16.5px !important; padding: 0 18px !important; }

    /* Studio tuning drawer */
    .studio-drawer { width: min(440px, calc(100vw - 32px)) !important; padding: 18px 20px !important; font-size: 15.5px !important; }
    .studio-drawer .drawer-header { font-size: 17.5px !important; }
    .studio-drawer .section-cap { font-size: 15px !important; opacity: 0.95 !important; }
    .studio-drawer .clip-btn { font-size: 14.5px !important; padding: 9px 11px !important; }
    .studio-drawer .slider-label { font-size: 14.5px !important; }
    .studio-drawer .mono-stat { font-size: 14px !important; opacity: 0.94 !important; }
    .studio-drawer .slot-note { font-size: 14px !important; line-height: 1.62 !important; opacity: 0.94 !important; }

    /* ---------- WP-V35-1: rung-6 breathing amplitude micro-control capsule ---------- */
    .xw-breath-row { display: flex; align-items: center; gap: 5px; margin-top: 6px; flex-wrap: wrap; }
    .xw-breath-caption { font-size: 11.8px; opacity: 0.88; display: inline-flex; align-items: center; gap: 4px; margin-right: 2px; }
    .xw-breath-capsule { display: inline-flex; padding: 2px; gap: 2px; border-radius: 999px; }
    body.theme-day .xw-breath-capsule { background: #ECE7DC; border: 1px solid rgba(72, 78, 84, 0.22); }
    body.theme-night .xw-breath-capsule { background: #1A202B; border: 1px solid rgba(214, 228, 250, 0.2); }
    .xw-breath-capsule .xw-ladder-chip { border-radius: 999px !important; height: 25px !important; border-color: transparent !important; background: transparent !important; }
    body.theme-day .xw-breath-capsule .xw-ladder-chip.is-active { background: #FBF8F2 !important; border-color: rgba(186, 122, 56, 0.56) !important; color: #3B2412 !important; }
    body.theme-night .xw-breath-capsule .xw-ladder-chip.is-active { background: #2B2118 !important; border-color: rgba(214, 146, 78, 0.56) !important; color: #F6E2C6 !important; }
    .xw-breath-capsule .xw-ladder-chip:disabled { opacity: 0.45; cursor: not-allowed; }

    /* ---------- WP-V35-3: MCP admission doctor console (opaque content card, +75% scale) ---------- */
    .mcp-modal { width: min(1160px, 95vw) !important; }
    .xw-doc-console { border-radius: 16px; padding: 18px 20px; margin-bottom: 10px; }
    body.theme-day .xw-doc-console { background: #FBF9F4; border: 1px solid rgba(72, 78, 84, 0.22); }
    body.theme-night .xw-doc-console { background: #141A24; border: 1px solid rgba(214, 228, 250, 0.18); }
    .xw-doc-sources { flex-wrap: wrap; gap: 8px; margin-bottom: 12px; }
    .xw-doc-inputs { display: grid; grid-template-columns: 1fr; gap: 14px; }
    .xw-doc-field { display: flex; flex-direction: column; gap: 6px; font-size: 17.5px; font-weight: 600; }
    .v32-feathered-modal textarea.xw-doc-textarea {
      height: auto !important;
      min-height: 170px !important;
      max-height: 280px;
      resize: vertical;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace !important;
      font-size: 15.5px !important;
      line-height: 1.55;
      padding: 12px 14px !important;
      white-space: pre;
    }
    .xw-doc-actions { display: flex; align-items: center; gap: 10px; margin: 14px 0 12px; flex-wrap: wrap; }
    .xw-doc-results { display: flex; flex-direction: column; gap: 8px; max-height: none; overflow-y: visible; }
    .xw-doc-rule { display: grid; grid-template-columns: 14px 140px 1fr; align-items: start; gap: 12px; padding: 11px 14px; border-radius: 12px; }
    body.theme-day .xw-doc-rule { background: #F5F2EB; border: 1px solid rgba(72, 78, 84, 0.16); }
    body.theme-night .xw-doc-rule { background: #0F141D; border: 1px solid rgba(214, 228, 250, 0.14); }
    .xw-doc-rule.is-fail { border-left: 4px solid #B4493A !important; }
    .xw-doc-rule.is-warn { border-left: 4px solid #C68A2E !important; }
    .xw-doc-contract { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 15px; opacity: 0.94; padding-top: 2px; }
    .xw-doc-rule-title { font-size: 18px; font-weight: 600; }
    .xw-doc-rule-lv { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 14.5px; font-weight: 500; margin-left: 8px; opacity: 0.9; }
    .xw-doc-rule-detail { font-size: 16.5px; opacity: 1; margin-top: 4px; line-height: 1.6; }
    .xw-doc-empty { font-size: 17px; opacity: 0.92; padding: 14px 4px; }
    .xw-doc-lamp { display: inline-block; width: 12px; height: 12px; border-radius: 999px; margin-top: 6px; flex-shrink: 0; }
    .xw-doc-lamp.is-green { background: #3E8E5E; box-shadow: 0 0 0 3px rgba(62, 142, 94, 0.22); }
    .xw-doc-lamp.is-amber { background: #C68A2E; box-shadow: 0 0 0 3px rgba(198, 138, 46, 0.24); }
    .xw-doc-lamp.is-red { background: #B4493A; box-shadow: 0 0 0 3px rgba(180, 73, 58, 0.24); }
    .mcp-tag { font-size: 15.5px !important; padding: 3px 12px !important; opacity: 1 !important; line-height: 1.35; }
    .mcp-tag.is-danger { background: rgba(180, 73, 58, 0.2); color: #7C2A1F; }
    body.theme-night .mcp-tag.is-danger { color: #F5C0B6; }
    .mcp-list-wrap { max-height: none !important; overflow-y: visible !important; gap: 12px !important; padding: 12px 0 !important; }
    .mcp-row-card { padding: 16px 18px !important; flex-wrap: wrap; gap: 12px !important; border-radius: 16px !important; }
    .mcp-row-top { font-size: 19px !important; gap: 8px !important; }
    .mcp-row-ep { font-size: 16px !important; opacity: 0.94 !important; margin-top: 6px !important; }
    .mcp-row-tools { font-size: 17px !important; opacity: 0.96 !important; margin-top: 5px !important; line-height: 1.55; }
    .mcp-row-actions { flex-wrap: wrap; justify-content: flex-end; max-width: none !important; gap: 8px !important; }
    .mcp-form-grid { grid-template-columns: 1fr !important; gap: 10px !important; }
    .mcp-form-foot > div { font-size: 16.5px !important; }
    .xw-ai-ticket-btn { white-space: nowrap; }
    .mcp-add-box summary { list-style: none; padding: 8px 0; }
    .mcp-add-box summary::-webkit-details-marker { display: none; }
    .xw-flt-search-row { display: flex; gap: 10px; align-items: center; margin-bottom: 6px; }
    .xw-flt-search-row .ak-input { flex: 1 1 auto; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    .xw-flt-search-meta { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 15.5px; opacity: 0.94; margin: 6px 0 12px; }
    .flt-lineage-modal { width: min(1140px, 95vw) !important; }
    .xw-flt-update-card { padding: 18px 22px !important; border-radius: 16px !important; margin: 10px 0 14px !important; }
    .xw-flt-u-title { font-size: 19.5px !important; }
    .xw-flt-u-sub { font-size: 15.5px !important; opacity: 0.94 !important; margin-top: 4px !important; }

    /* ---------- WP-V35-5: Tauri v2 frameless drag band (transparent, never over controls) ---------- */
    .xw-tauri-drag-strip {
      position: fixed;
      top: 0;
      left: 400px;
      right: 500px;
      height: 22px;
      z-index: 40;
      background: transparent;
      -webkit-app-region: drag;
      pointer-events: auto;
    }
    body.in-subpage .xw-tauri-drag-strip { height: 18px; }

    /* [XUANWU_ENTERPRISE_" + r"ONLY_BEGIN:datalake_live_css] */
    /* ---------- WP-V35-4: data lake live read-only ledger + spacious large-print layout (1-col charts, 2-col KPIs, 3-stop scale) ---------- */
    .dl-export-menu { transition: none !important; transform-origin: 50% 50%; }
    .dl-shell { max-width: 1460px !important; padding: 30px 36px 64px !important; }
    .dl-topbar { gap: 18px !important; padding-bottom: 18px !important; }
    .dl-top-left { gap: 18px !important; }
    #dlCloseFullBtn { height: auto !important; min-height: 48px; padding: 10px 20px !important; font-size: calc(var(--dl-m) * 20px) !important; }
    .dl-eyebrow { font-size: calc(var(--dl-m) * 21px) !important; opacity: 1 !important; line-height: 1.4; }
    body.theme-day .dl-eyebrow { color: #4A443C; }
    body.theme-night .dl-eyebrow { color: #D4CDC0; }
    .dl-main-title { font-size: calc(var(--dl-m) * 38px) !important; font-weight: 600 !important; line-height: 1.28 !important; margin-top: 6px !important; letter-spacing: 0.03em !important; }
    .dl-source-badge {
      display: inline-flex; align-items: center; height: auto; min-height: 44px; padding: 8px 20px; border-radius: 999px;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: calc(var(--dl-m) * 18px); font-weight: 600; letter-spacing: 0.05em;
    }
    .dl-source-badge.is-live { background: #E3EFE6; color: #24563A; border: 1px solid rgba(62, 142, 94, 0.54); }
    .dl-source-badge.is-offline { background: #F4E6CF; color: #6E4B1C; border: 1px solid rgba(198, 138, 46, 0.54); }
    body.theme-night .dl-source-badge.is-live { background: #15281D; color: #BFEFD2; }
    body.theme-night .dl-source-badge.is-offline { background: #2B2114; color: #F5D7A8; }
    .dl-live-pill { font-size: calc(var(--dl-m) * 19px) !important; padding: 10px 20px !important; opacity: 1 !important; line-height: 1.35; }
    #dlExportMenuBtn { height: auto !important; min-height: 48px !important; padding: 10px 22px !important; font-size: calc(var(--dl-m) * 19px) !important; font-weight: 600; }
    .dl-export-menu { width: min(600px, 92vw) !important; top: 58px !important; padding: 12px !important; gap: 6px !important; }
    .dl-exp-head { font-size: calc(var(--dl-m) * 17px) !important; opacity: 0.94 !important; padding: 8px 10px 10px !important; line-height: 1.45; }
    .dl-exp-item { font-size: calc(var(--dl-m) * 19px) !important; padding: 12px 14px !important; line-height: 1.4; }
    .dl-subnav { gap: 14px !important; margin: 22px 0 !important; }
    .dl-subnav .gg-tabs { gap: 10px !important; }
    .dl-subnav .gg-tab-btn { height: auto !important; min-height: 48px; padding: 10px 20px !important; font-size: calc(var(--dl-m) * 20px) !important; opacity: 0.96 !important; line-height: 1.3; }
    .dl-notice-badge { font-size: calc(var(--dl-m) * 18px) !important; padding: 8px 18px !important; }
    .dl-live-ledger { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 20px; margin: 18px 0 20px; }
    .dl-ledger-wide { grid-column: 1 / -1; }
    .dl-ledger-cell { border-radius: 18px; padding: 22px 26px; }
    body.theme-day .dl-ledger-cell { background: #FBF9F4; border: 1px solid rgba(72, 78, 84, 0.2); }
    body.theme-night .dl-ledger-cell { background: #141A24; border: 1px solid rgba(214, 228, 250, 0.16); }
    .dl-kpi-row { grid-template-columns: repeat(2, minmax(0, 1fr)) !important; gap: 20px !important; margin-bottom: 24px !important; }
    .dl-kpi-card { padding: 22px 26px !important; border-radius: 18px !important; }
    body.theme-day .dl-kpi-card { background: #FBF9F4 !important; border: 1px solid rgba(72, 78, 84, 0.2) !important; }
    body.theme-night .dl-kpi-card { background: #141A24 !important; border: 1px solid rgba(214, 228, 250, 0.16) !important; }
    .dl-kpi-lbl { font-size: calc(var(--dl-m) * 26px) !important; font-weight: 600; opacity: 1 !important; line-height: 1.35; }
    .dl-kpi-val { font-size: calc(var(--dl-m) * 52px) !important; font-weight: 600; margin: 10px 0 !important; line-height: 1.2; letter-spacing: 0.02em !important; }
    .dl-kpi-sub { font-size: calc(var(--dl-m) * 23px) !important; opacity: 1 !important; line-height: 1.5; }
    body.theme-day .dl-kpi-sub { color: #433E36; }
    body.theme-night .dl-kpi-sub { color: #D8D1C3; }
    .dl-rrf-bar { display: flex; height: 14px; border-radius: 999px; overflow: hidden; margin: 12px 0 10px; gap: 3px; }
    .dl-rrf-seg { display: block; min-width: 6px; }
    .dl-dual-row { display: flex; flex-wrap: wrap; gap: 10px; margin: 12px 0 10px; }
    .dl-dual-chip { font-size: calc(var(--dl-m) * 21px); padding: 8px 18px; border-radius: 999px; line-height: 1.35; }
    body.theme-day .dl-dual-chip { background: #EFE7D8; border: 1px solid rgba(110, 96, 78, 0.34); color: #2B241C; }
    body.theme-night .dl-dual-chip { background: #262019; border: 1px solid rgba(214, 178, 128, 0.38); color: #F0EAE0; }
    .dl-grid-2, .dl-grid-3 { grid-template-columns: 1fr !important; gap: 26px !important; margin-bottom: 26px !important; }
    .dl-card { padding: 28px 32px 24px !important; border-radius: 22px !important; }
    body.theme-day .dl-card { background: #FBF9F4 !important; border: 1px solid rgba(72, 78, 84, 0.2) !important; }
    body.theme-night .dl-card { background: #141A24 !important; border: 1px solid rgba(214, 228, 250, 0.16) !important; }
    .dl-card-h { font-size: calc(var(--dl-m) * 28px) !important; font-weight: 600; flex-wrap: wrap; gap: 10px 18px; margin-bottom: 18px !important; line-height: 1.35; }
    .dl-card-tag { font-size: calc(var(--dl-m) * 21px) !important; opacity: 1 !important; font-weight: 500; }
    body.theme-day .dl-card-tag { color: #544E45; }
    body.theme-night .dl-card-tag { color: #CAC2B4; }
    .dl-svg { max-height: 600px; margin: 0 auto; }
    .dl-svg-donut { max-height: 540px; }
    .dl-chart-tooltip { max-width: 420px !important; padding: 14px 18px !important; border-radius: 16px !important; }
    .dl-tip-t { font-size: 18px !important; opacity: 0.94 !important; }
    .dl-tip-v { font-size: 26px !important; font-weight: 600; margin: 4px 0 !important; }
    .dl-tip-s { font-size: 17px !important; opacity: 0.94 !important; line-height: 1.5 !important; }
    .dl-filter-input { width: min(380px, 80vw) !important; height: 48px !important; min-height: 48px !important; font-size: calc(var(--dl-m) * 19px) !important; }
    .dl-price-lbl { font-size: calc(var(--dl-m) * 19px) !important; opacity: 1 !important; gap: 8px !important; }
    .dl-price-inp { width: 92px !important; height: 44px !important; font-size: calc(var(--dl-m) * 19px) !important; padding: 0 10px !important; }
    .dl-table { font-size: calc(var(--dl-m) * 20px) !important; line-height: 1.55; }
    .dl-table th, .dl-table td { padding: 15px 14px !important; vertical-align: top; }
    .dl-table th { font-weight: 600 !important; opacity: 0.98 !important; }
    .dl-num { font-size: calc(var(--dl-m) * 19px) !important; }
    .dl-td-sub { font-size: calc(var(--dl-m) * 16.5px) !important; opacity: 0.92 !important; margin-top: 3px; }
    .dl-route-chip { font-size: calc(var(--dl-m) * 17.5px) !important; padding: 5px 14px !important; white-space: nowrap; display: inline-block; }
    .dl-m03-form { gap: 18px !important; }
    #dlM03AlignmentPanel .ak-label { font-size: calc(var(--dl-m) * 20px) !important; opacity: 1 !important; font-weight: 600; flex-wrap: wrap; gap: 8px 16px; }
    #dlM03AlignmentPanel .ak-input { height: 50px !important; min-height: 50px !important; font-size: calc(var(--dl-m) * 19px) !important; padding: 0 14px !important; }
    #dlM03AlignmentPanel .ak-input[style] { max-width: 260px !important; }
    .dl-chk-lbl { font-size: calc(var(--dl-m) * 18.5px); cursor: pointer; font-weight: 500; }
    #m03ExportPatchBtn, #m03SubmitBtn { height: auto !important; min-height: 48px !important; padding: 10px 22px !important; font-size: calc(var(--dl-m) * 19px) !important; }
    .dl-m03-queue { max-height: none !important; gap: 14px !important; }
    .dl-m03-ticket { padding: 18px 20px !important; border-radius: 16px !important; }
    .dl-m03-t-top { font-size: calc(var(--dl-m) * 20px) !important; flex-wrap: wrap; }
    .dl-status-pill { font-size: calc(var(--dl-m) * 16.5px) !important; padding: 4px 12px !important; }
    .dl-m03-t-body { font-size: calc(var(--dl-m) * 19px) !important; opacity: 0.98 !important; line-height: 1.6 !important; margin-top: 8px !important; }
    .dl-m03-t-hash { font-size: calc(var(--dl-m) * 15.5px) !important; opacity: 0.9 !important; margin-top: 6px !important; }
    .dl-empty-hint { font-size: calc(var(--dl-m) * 20px) !important; opacity: 0.94 !important; line-height: 1.65 !important; }
    @media (max-width: 960px) { .dl-live-ledger, .dl-kpi-row { grid-template-columns: 1fr !important; } }
    /* [XUANWU_ENTERPRISE_" + r"ONLY_END:datalake_live_css] */

    @media (prefers-reduced-motion: reduce) {
      .sp-peek-popover, .global-guide-sheet, .sp-habit-popover { transition: none !important; }
    }
"""

LADDER_MARKUP = """  <div id="xw-top-ladder-dock" class="top-chrome-bar-dock" aria-label="玄武顶部停靠扶梯功能舱">
    <button id="xw-ladder-toggle-btn" type="button" aria-expanded="false" aria-controls="xw-ladder-body" title="点击放下玄武 6 级登机软梯功能舱（再次点击或按 Esc 收起）">
      <span id="xwDockWaveIndicator" class="xw-dock-wave" aria-hidden="true"><i></i><i></i><i></i></span>
      <span id="xwDockStatusText">静伴</span>
      <span id="xwDockAmbDot" class="xw-dock-amb-dot" aria-hidden="true" title="自然声景连续状态"></span>
      <span class="xw-dock-sep" aria-hidden="true"></span>
      <svg class="xw-ico" width="12.5" height="12.5" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" aria-hidden="true"><path d="M4.5 2v12M11.5 2v12M4.5 4.8h7M4.5 8h7M4.5 11.2h7"/></svg>
      <span>扶梯舱</span>
      <span class="xw-dock-caret" aria-hidden="true"><svg class="xw-ico" width="10" height="10" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M3.5 6l4.5 4.5L12.5 6"/></svg></span>
    </button>

    <div id="xw-ladder-body" aria-hidden="true">
      <div id="xw-ladder-rail-left" class="xw-ladder-rail" aria-hidden="true"></div>
      <div id="xw-ladder-rail-right" class="xw-ladder-rail" aria-hidden="true"></div>

      <!-- Rung 1: Companion Music Cabin -->
      <div class="xw-ladder-rung" data-rung="1">
        <div class="xw-rung-head">
          <span class="xw-rung-title">
            <svg class="xw-ico" width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.35" aria-hidden="true"><path d="M6.2 12.2V3.6l6.8-1.4v8.6"/><circle cx="4.4" cy="12.2" r="1.8"/><circle cx="11.2" cy="10.8" r="1.8"/></svg>
            伴奏曲库舱
          </span>
          <span id="xwLadderTrackTitle" class="xw-rung-tag">20 首原创曲库就绪</span>
        </div>
        <div class="xw-ladder-mini-bar"><div id="xwLadderTrackFill" class="xw-ladder-mini-fill"></div></div>
        <div class="xw-rung-row">
          <button id="xwLadderPrevBtn" type="button" class="xw-ladder-btn" title="上一首" aria-label="上一首"><svg class="xw-ico" width="11" height="11" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M4 3.5v9M12.2 3.8L6.2 8l6 4.2z"/></svg></button>
          <button id="companionMusicBtn" type="button" class="xw-ladder-btn is-on" title="切换 20 首原创配乐静伴静音/恢复">静伴</button>
          <button id="xwLadderNextBtn" type="button" class="xw-ladder-btn" title="下一首" aria-label="下一首"><svg class="xw-ico" width="11" height="11" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M12 3.5v9M3.8 3.8L9.8 8l-6 4.2z"/></svg></button>
          <button id="musicNavToggleBtn" type="button" class="xw-ladder-btn" title="打开 20 首原创配乐选曲台">20首曲库</button>
          <label class="xw-ladder-vol-wrap">
            <input id="xwMusicVolSlider" type="range" min="0" max="100" value="78" aria-label="音乐音量" />
            <span id="xwMusicVolVal">78%</span>
          </label>
        </div>
      </div>

      <!-- Rung 2: 6 x 30.000s Seamless Natural Ambience Cabin -->
      <div class="xw-ladder-rung" data-rung="2">
        <div class="xw-rung-head">
          <span class="xw-rung-title">
            <svg class="xw-ico" width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.35" aria-hidden="true"><path d="M13 3C7.2 3 3.5 6.6 3.5 12.5c5.9 0 9.5-3.7 9.5-9.5z"/><path d="M3.5 12.5L9 7"/></svg>
            自然声景舱
          </span>
          <span id="xwLadderAmbBadge" class="xw-rung-tag">30.000s 连续常驻</span>
        </div>
        <div id="xwLadderAmbGrid" class="xw-lamb-grid"></div>
      </div>

      <!-- Rung 3: Weekly Report Live HTML Cabin -->
      <div class="xw-ladder-rung" data-rung="3">
        <div class="xw-rung-head">
          <span class="xw-rung-title">
            <svg class="xw-ico" width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.35" aria-hidden="true"><rect x="3" y="2.2" width="10" height="11.6" rx="1.2"/><path d="M5.5 5.4h5M5.5 8.2h5M5.5 10.8h3.2"/></svg>
            周报实时 HTML 舱
          </span>
          <span id="xwLadderWeeklyBadge" class="xw-rung-tag">个人版 · IDLE</span>
        </div>
        <div class="xw-rung-row">
          <button id="weeklyCabinOpenBtn" type="button" class="xw-ladder-btn">实时槽位预览</button>
          <button id="weeklyQuickExportBtn" type="button" class="xw-ladder-btn">导出独立 .html</button>
          <span style="font-size:10px;opacity:0.65;margin-left:auto">8 槽对齐 v1.0.44.3</span>
        </div>
      </div>

      <!-- Rung 4: Model Routing & Qwen DashScope Preset Cabin -->
      <div class="xw-ladder-rung" data-rung="4">
        <div class="xw-rung-head">
          <span class="xw-rung-title">
            <svg class="xw-ico" width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.35" aria-hidden="true"><circle cx="5.2" cy="8.5" r="2.7"/><path d="M7.6 7.2L13.5 3.5M11.2 5l1.3 1.8"/></svg>
            模型与千问预设舱
          </span>
          <span class="xw-rung-tag">零 :8000/:1234 探测</span>
        </div>
        <div class="xw-rung-row">
          <button type="button" class="xw-ladder-chip" data-ladder-preset="local_omlx">Local</button>
          <button type="button" class="xw-ladder-chip" data-ladder-preset="deepseek">DeepSeek</button>
          <button type="button" class="xw-ladder-chip" data-ladder-preset="qwen_dashscope">千问 Qwen</button>
          <button type="button" class="xw-ladder-chip" data-ladder-preset="openai">OpenAI</button>
          <button type="button" class="xw-ladder-chip" data-ladder-preset="anthropic">Anthropic</button>
          <button id="ladderOpenOnboardingBtn" type="button" class="xw-ladder-btn">配置向导</button>
          <button id="apiKeyToggleBtn" type="button" class="xw-ladder-btn" style="margin-left:auto">API 密钥</button>
        </div>
      </div>

      <!-- Rung 5: MCP Contract & FLT Fault Lineage Cabin -->
      <div class="xw-ladder-rung" data-rung="5">
        <div class="xw-rung-head">
          <span class="xw-rung-title">
            <svg class="xw-ico" width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.35" aria-hidden="true"><path d="M5.8 2.4v3M10.2 2.4v3M4 5.4h8v2.4a4 4 0 0 1-8 0zM8 11.8v2"/></svg>
            MCP 与 FLT 故障血缘舱
          </span>
          <span class="xw-rung-tag">64 分片 · 0 HELD</span>
        </div>
        <div class="xw-rung-row">
          <button id="ladderMcpOpenBtn" type="button" class="xw-ladder-btn">MCP 体检台</button>
          <button id="ladderFltOpenBtn" type="button" class="xw-ladder-btn">FLT 血缘回执</button>
          <span style="font-size:10px;opacity:0.65;margin-left:auto">mode=ro&amp;immutable=1</span>
        </div>
      </div>

      <!-- Rung 6: Data Lake, Theme, Edition & Auto-Update Cabin -->
      <div class="xw-ladder-rung" data-rung="6">
        <div class="xw-rung-head">
          <span class="xw-rung-title">
            <svg class="xw-ico" width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.35" aria-hidden="true"><path d="M2.5 13h11"/><rect x="3.5" y="7.8" width="2" height="5.2"/><rect x="7" y="4.8" width="2" height="8.2"/><rect x="10.5" y="2.8" width="2" height="10.2"/></svg>
            呼吸、昼夜与更新舱
          </span>
          <button id="ladderUpdateStatusBtn" type="button" class="xw-ladder-chip" style="height:20px;font-size:9.8px;padding:0 6px">检查更新 · v1.0.1</button>
        </div>
        <div class="xw-rung-row">
          <!-- [XUANWU_ENTERPRISE_" + r"ONLY_BEGIN:ladder_datalake_btn] -->
          <!-- [XUANWU_ENTERPRISE_" + r"ONLY_END:ladder_datalake_btn] -->
          <button id="themeToggleBtn" type="button" class="xw-ladder-btn">日间</button>
          <button id="soundToggleBtn" type="button" class="xw-ladder-btn is-on">音效</button>
          <button id="studioToggleBtn" type="button" class="xw-ladder-btn">调校</button>
          <button id="stressTestBtn" type="button" class="xw-ladder-btn">压测</button>
        </div>
        <div class="xw-breath-row" role="group" aria-label="中心标志呼吸幅度三档微控">
          <span class="xw-breath-caption"><svg class="xw-ico" width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.35" aria-hidden="true"><path d="M2 8c1.6-2.6 3.2-2.6 4.8 0s3.2 2.6 4.8 0 2.2-2 2.4-1.6"/><path d="M2 11.2c1.6-1.6 3.2-1.6 4.8 0s3.2 1.6 4.8 0"/></svg>呼吸</span>
          <div class="xw-breath-capsule">
            <button type="button" class="xw-ladder-chip is-active" data-breath-mode="calm" aria-pressed="true">静谧呼吸 1.0x</button>
            <button type="button" class="xw-ladder-chip" data-breath-mode="breeze" aria-pressed="false">微风轻拂 0.45x</button>
            <button type="button" class="xw-ladder-chip" data-breath-mode="still" aria-pressed="false">完全静置 0x</button>
          </div>
          <span id="xwBreathModeTag" class="xw-rung-tag" style="margin-left:auto">静谧呼吸 · 1x · 7.8s</span>
        </div>
      </div>

      <button id="xw-ladder-retract-btn" type="button" aria-label="收起顶部软梯">
        <svg class="xw-ico" width="11" height="11" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M3.5 10l4.5-4.5L12.5 10"/></svg>
        收起扶梯
      </button>
    </div>
  </div>"""

# =========================================================================
# Enterprise-only physical stripping
# =========================================================================
JS_ENTERPRISE_BLOCK_RE = re.compile(
    r"[ \t]*//[ \t]*\[XUANWU_ENTERPRISE_" + r"ONLY_BEGIN(?::[\w-]+)?\][^\n]*\n[\s\S]*?//[ \t]*\[XUANWU_ENTERPRISE_" + r"ONLY_END(?::[\w-]+)?\][^\n]*\n"
)
HTML_ENTERPRISE_BLOCK_RE = re.compile(
    r"[ \t]*<!--[ \t]*\[XUANWU_ENTERPRISE_" + r"ONLY_BEGIN(?::[\w-]+)?\][ \t]*-->[\s\S]*?<!--[ \t]*\[XUANWU_ENTERPRISE_" + r"ONLY_END(?::[\w-]+)?\][ \t]*-->[^\n]*\n"
)
JS_MARKER_LINE_RE = re.compile(r"[ \t]*//[ \t]*\[XUANWU_ENTERPRISE_" + r"ONLY_(?:BEGIN|END)(?::[\w-]+)?\][^\n]*\n")
HTML_MARKER_LINE_RE = re.compile(r"[ \t]*<!--[ \t]*\[XUANWU_ENTERPRISE_" + r"ONLY_(?:BEGIN|END)(?::[\w-]+)?\][ \t]*-->[^\n]*\n")

EDITION_JS_TRANSFORMS = {
    "enterprise": lambda t: (JS_MARKER_LINE_RE.sub("", t), 0),
    "personal_solo": lambda t: (JS_ENTERPRISE_BLOCK_RE.sub("", t), len(JS_ENTERPRISE_BLOCK_RE.findall(t))),
}
CSS_ENTERPRISE_BLOCK_RE = re.compile(
    r"[ \t]*/\*[ \t]*\[XUANWU_ENTERPRISE_" + r"ONLY_BEGIN(?::[\w-]+)?\][ \t]*\*/[\s\S]*?/\*[ \t]*\[XUANWU_ENTERPRISE_" + r"ONLY_END(?::[\w-]+)?\][ \t]*\*/[^\n]*\n"
)
CSS_MARKER_LINE_RE = re.compile(r"[ \t]*/\*[ \t]*\[XUANWU_ENTERPRISE_" + r"ONLY_(?:BEGIN|END)(?::[\w-]+)?\][ \t]*\*/[^\n]*\n")


def _strip_personal_html(t):
    n = len(HTML_ENTERPRISE_BLOCK_RE.findall(t)) + len(CSS_ENTERPRISE_BLOCK_RE.findall(t))
    return CSS_ENTERPRISE_BLOCK_RE.sub("", HTML_ENTERPRISE_BLOCK_RE.sub("", t)), n


EDITION_HTML_TRANSFORMS = {
    "enterprise": lambda t: (CSS_MARKER_LINE_RE.sub("", HTML_MARKER_LINE_RE.sub("", t)), 0),
    "personal_solo": _strip_personal_html,
}

# =========================================================================
# v3.5 typography clarity pass (deterministic; applied to inherited v3.3/v3.4 CSS & inline styles)
# =========================================================================
def scale_px(v):
    rules = [(10.0, lambda x: x + 1.8), (12.0, lambda x: x * 1.14), (14.0, lambda x: x * 1.09), (20.0, lambda x: x * 1.05)]
    fn = next((f for lim, f in rules if v < lim), lambda x: x)
    return round(fn(v), 1)


def _fmt(n):
    return ("%.2f" % n).rstrip("0").rstrip(".")


def scale_font_size_value(val):
    clamp_m = re.match(r"\s*clamp\(\s*([\d.]+)px\s*,\s*([\d.]+)vw\s*,\s*([\d.]+)px\s*\)\s*$", val)
    if clamp_m:
        lo, vw, hi = (float(x) for x in clamp_m.groups())
        ratio = scale_px(hi) / hi
        return f"clamp({_fmt(scale_px(lo))}px, {_fmt(vw * ratio)}vw, {_fmt(scale_px(hi))}px)"
    px_m = re.match(r"\s*([\d.]+)px\s*$", val)
    return f"{_fmt(scale_px(float(px_m.group(1))))}px" if px_m else val


TEXTISH_SELECTOR_RE = re.compile(r"(eyebrow|sub|meta|foot|tag|hint|desc|label|lbl|mk|mv|note|caption|summary|status|tools|ep\b|row-ep|title|seed|recorder|pct|stat|cap|banner|plain|term|text|tab-btn|seg-btn|idx|tagline|trim|kpi)", re.I)
OPACITY_SKIP_RE = re.compile(r"(:hover|is-hidden|dot|disabled|locked|::before|::after|placeholder|sculpture|shadow|grain|canvas|ripple|rail|wave|glow|halo|relief|backdrop|sep|ico|svg|lamp|is-dormant|dormant)", re.I)


def bump_opacity(x):
    return min(0.92, round(x + 0.18, 2)) if 0.45 <= x < 0.86 else x


def _text_shadow_fix(val):
    m = re.match(r"\s*(-?[\d.]+)(?:px)?\s+(-?[\d.]+)(?:px)?\s+([\d.]+)px\s+rgba?\(([^)]*)\)\s*$", val)
    if not m:
        return val
    blur = float(m.group(3))
    parts = [p.strip() for p in m.group(4).split(",")]
    if blur <= 0.9 or len(parts) < 3:
        return val
    r, g, b = (float(parts[i]) for i in range(3))
    a = float(parts[3]) if len(parts) > 3 else 1.0
    return "none" if min(r, g, b) >= 200 or a < 0.2 else f"0 1px 1px rgba({int(r)}, {int(g)}, {int(b)}, {min(a, 0.55):.2f})"


def typography_pass_css(css):
    stats = {"fontSizes": 0, "opacities": 0, "textShadows": 0, "smoothing": 0}

    def block(m):
        selector, body = m.group(1), m.group(2)
        if selector.strip().startswith("@"):
            return m.group(0)

        def fs(mm):
            stats["fontSizes"] += 1
            return f"font-size: {scale_font_size_value(mm.group(1))}"
        body2 = re.sub(r"font-size:\s*([^;!}]+?)(?=\s*(?:!important)?\s*[;}]|\s*$)", fs, body)
        textish = ("font-size" in body) or bool(TEXTISH_SELECTOR_RE.search(selector))
        if textish and not OPACITY_SKIP_RE.search(selector):
            def op(mm):
                x = float(mm.group(1))
                y = bump_opacity(x)
                stats["opacities"] += int(y != x)
                return f"opacity: {_fmt(y)}"
            body2 = re.sub(r"opacity:\s*(0?\.\d+)", op, body2)

        def ts(mm):
            fixed = _text_shadow_fix(mm.group(1))
            stats["textShadows"] += int(fixed != mm.group(1))
            return f"text-shadow: {fixed}"
        body2 = re.sub(r"text-shadow:\s*([^;}]+)", ts, body2)
        return f"{selector}{{{body2}}}"

    out = re.sub(r"([^{}]+)\{([^{}]*)\}", block, css)
    stats["smoothing"] = out.count("-webkit-font-smoothing: antialiased")
    out = out.replace("-webkit-font-smoothing: antialiased", "-webkit-font-smoothing: auto")
    return out, stats


def typography_pass_inline(text):
    count = {"inline": 0}

    def style_attr(m):
        s = m.group(2)
        s2 = re.sub(r"font-size:\s*([\d.]+)px", lambda mm: f"font-size:{_fmt(scale_px(float(mm.group(1))))}px", s)
        if "font-size" in s:
            s2 = re.sub(r"opacity:\s*(0?\.\d+)", lambda mm: f"opacity:{_fmt(bump_opacity(float(mm.group(1))))}", s2)
        count["inline"] += int(s2 != s)
        return f'{m.group(1)}{s2}{m.group(3)}'
    out = re.sub(r'(style=")([^"]*)(")', style_attr, text)
    return out, count["inline"]


INLINE_TYPO_JS_FILES = ["v32_extensions.js", "v33_" + "datalake.js", "v34_tactile_dock.js", "subpage_controller.js", "global_guide.js", "subpage_registry.js"]

# =========================================================================
# Staging + bundling per edition
# =========================================================================
def stage_sources(edition):
    stage = STAGE_ROOT / edition
    if stage.exists():
        shutil.rmtree(stage)
    shutil.copytree(MOD_DIR / "js", stage / "js")
    shutil.copytree(MOD_DIR / "audio", stage / "audio")
    report = {"strippedBlocks": 0, "inlineTypography": 0, "removedFiles": []}
    for fp in sorted((stage / "js").glob("*.js")):
        src = fp.read_text("utf-8")
        out, n = EDITION_JS_TRANSFORMS[edition](src)
        report["strippedBlocks"] += n
        if fp.name in INLINE_TYPO_JS_FILES:
            out, k = typography_pass_inline(out)
            report["inlineTypography"] += k
        fp.write_text(out, "utf-8")
    if edition == "personal_solo":
        (stage / ("js/v33_" + "datalake.js")).unlink(missing_ok=True)
        report["removedFiles"].append("js/v33_" + "datalake.js")
    return stage, report


def bundle(edition, stage):
    out_js = SRC_DIR / f"portal_v38_bundle_{edition}.js"
    env = os.environ.copy()
    env["NODE_PATH"] = str(NODE_MODULES)
    env["PATH"] = f"/opt/homebrew/bin:/usr/local/bin:{env.get('PATH', '')}"
    cmd = [
        str(ESBUILD_BIN), str(stage / "js/portal_v28_main.js"), "--bundle", "--minify", "--charset=utf8",
        "--format=iife", "--target=es2020", "--legal-comments=none",
        f"--define:__XUANWU_EDITION__=\"{edition}\"", f"--outfile={out_js}",
    ]
    print(f"[{edition}] esbuild:", " ".join(cmd))
    subprocess.run(cmd, check=True, env=env, cwd=str(WORK))
    subprocess.run([str(NODE_BIN), "--check", str(out_js)], check=True)
    return out_js.read_text("utf-8")


def _build_static_weekly_scoped_css():
    raw_css = (MOD_DIR / "css/xuanwu_timing_warm_paper_v2.css").read_text("utf-8")
    scoped = re.sub(r"^\s*:root\s*\{", ".xw-page-shell {", raw_css, count=1, flags=re.M)
    scoped = re.sub(r"^\s*\*\s*\{\s*box-sizing\s*:\s*border-box;\s*\}", ".xw-page-shell, .xw-page-shell * { box-sizing: border-box; }", scoped, count=1, flags=re.M)
    scoped = re.sub(r"^\s*body\s*\{", ".xw-wr-host-body {", scoped, count=1, flags=re.M)
    scoped = re.sub(r"\.xw-page-shell,\s*section,\s*\.xw-kpi-card", ".xw-page-shell, .xw-page-shell section[data-xuanwu-slot], .xw-page-shell .xw-kpi-card", scoped)
    scoped = scoped.replace('body[data-font-scale="comfort"]', '.xw-wr-host-body[data-font-scale="comfort"]')
    scoped = re.sub(r'body\[data-theme="auto"\],\s*body\[data-theme="night"\]', '.xw-wr-host-body[data-theme="night"]', scoped)
    cabin_src = (MOD_DIR / "js/weekly_html_cabin.js").read_text("utf-8")
    extra_m = re.search(r"const COMFORT_AND_THEME_EXTRA_CSS = `([\s\S]*?)`;", cabin_src)
    extra_css = extra_m.group(1) if extra_m else ""
    host_m = re.search(r"const hostWrap = `([\s\S]*?)`;", cabin_src)
    host_css = host_m.group(1) if host_m else ""
    return f"{scoped}\n{extra_css}\n{host_css}"


def assemble_shell(edition):
    html = BASE_SHELL.read_text("utf-8")
    meta = EDITIONS[edition]
    html = re.sub(r"<title>.*?</title>", f"<title>{meta['title']}</title>", html, count=1, flags=re.S)
    html = html.replace("玄武 AI · v3.3 企业数据湖 · 20首曲库 · MCP插件舱 · 9:08 逆熵残章", f"玄武 AI · {meta['label']}")

    html = html.replace("  </style>", V34_CSS + "\n  </style>", 1)
    style_start = html.index("<style>") + len("<style>")
    style_end = html.index("</style>", style_start)
    typo_css, typo_stats = typography_pass_css(html[style_start:style_end])
    static_onboard_css = (MOD_DIR / "css/personal_onboarding_static.css").read_text("utf-8")
    weekly_scoped_css = _build_static_weekly_scoped_css()
    desktop_boot_script = (
        "<script>(function(){"
        "var d=document.documentElement;"
        "var isDesk=Boolean(window.__TAURI_INTERNALS__||window.__TAURI__||window.__XUANWU_NATIVE_HOST__"
        "||(window.webkit&&window.webkit.messageHandlers&&window.webkit.messageHandlers.xuanwuIpc));"
        "if(!isDesk)return;"
        "d.classList.add('is-desktop-shell');"
        "var ua=String(navigator.userAgent||'');"
        "var isMac=/Macintosh|Mac OS X/i.test(ua)&&!/Windows/i.test(ua);"
        "d.classList.add(isMac?'is-macos-overlay':'is-win-framed');"
        "})();</script>"
    )
    precompiled_blocks = (
        f"\n  <style id=\"xw-personal-onboard-css\">\n{static_onboard_css}\n  </style>"
        f"\n  <style id=\"xwWeeklyReportSharedCss\">\n{weekly_scoped_css}\n  </style>"
        f"\n  {desktop_boot_script}"
    )
    html = html[:style_start] + typo_css + V35_CSS + "\n  </style>" + precompiled_blocks + html[style_end + len("</style>"):]

    top_bar_re = re.compile(r'  <div class="top-chrome-bar">.*?  </div>', re.S)
    assert top_bar_re.search(html), "Could not locate .top-chrome-bar in v33_base_shell.html"
    ladder, _ = typography_pass_inline(LADDER_MARKUP)
    html = top_bar_re.sub(lambda _m: ladder, html, count=1)

    html = html.replace("\U0001F422 模拟 09:08 / 21:08 逆熵小乌龟彩蛋时辰", "模拟 09:08 / 21:08 逆熵小乌龟彩蛋时辰")
    html = html.replace("<strong>\U0001F3B5 20 首原创 Sibelius 静伴：</strong>", "<strong>20 首原创 Sibelius 静伴：</strong>")
    html = html.replace("就绪（20 首原创 + 7 类 CC0 自然白噪音已载入）", "就绪（20 首原创 + 6x30.000s 无缝自然声景已载入）")
    html = html.replace("<strong>v3.3 企业版与声景升级：</strong>", "<strong>v3.7 全分域 1:1 实时账本绑定升级：</strong>")

    mcp_anchor = '  <aside id="mcpConfigModalSheet" class="v32-feathered-modal mcp-modal is-hidden" role="dialog" aria-label="MCP插件预留舱配置" aria-hidden="true"></aside>'
    assert mcp_anchor in html, "Could not locate #mcpConfigModalSheet anchor"
    html = html.replace(mcp_anchor, mcp_anchor.replace("MCP插件预留舱配置", "MCP协议准入与SKILL体检台") + """
  <aside id="weeklyHtmlModalSheet" class="v32-feathered-modal weekly-html-modal is-hidden" role="dialog" aria-label="周报实时HTML槽位注水舱" aria-hidden="true"></aside>
  <aside id="fltLineageModalSheet" class="v32-feathered-modal flt-lineage-modal is-hidden" role="dialog" aria-label="FLT故障血缘与双通道自动更新状态卡" aria-hidden="true"></aside>""", 1)

    html, html_blocks = EDITION_HTML_TRANSFORMS[edition](html)
    return html, typo_stats, html_blocks


# =========================================================================
# Font re-subsetting (Regular + Medium) covering BOTH editions' text
# =========================================================================
SUBSET_HELPER = r"""
import io, json, re, sys
from pathlib import Path
from fontTools.ttLib import TTFont
from fontTools import subset

ttf_path, woff2_out, scan_path = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
extra = [Path(p) for p in sys.argv[4:]]
cps = set(range(0x20, 0x7F))
for fp in extra:
    if fp.is_file():
        for ch in fp.read_text("utf-8", errors="ignore"):
            if ord(ch) >= 0x20:
                cps.add(ord(ch))
scan_text = scan_path.read_text("utf-8")
stripped = re.sub(r"data:[a-zA-Z0-9/+.-]+;base64,[A-Za-z0-9+/=]{80,}", "", scan_text)
for ch in stripped:
    if ord(ch) >= 0x20:
        cps.add(ord(ch))
for m in re.finditer(r"\\u\{([0-9a-fA-F]{1,6})\}|\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})", stripped):
    cps.add(int(m.group(1) or m.group(2) or m.group(3), 16))
full_font = TTFont(str(ttf_path))
full_cmap = full_font.getBestCmap()
supported = sorted(cp for cp in cps if cp in full_cmap)
opts = subset.Options()
opts.flavor = "woff2"
opts.name_IDs = [0, 1, 2, 3, 4, 5, 6]
opts.notdef_outline = True
sub = subset.Subsetter(options=opts)
sub.populate(unicodes=supported)
sub.subset(full_font)
buf = io.BytesIO()
full_font.save(buf)
data = buf.getvalue()
woff2_out.write_bytes(data)
check = TTFont(io.BytesIO(data)).getBestCmap()
missing = [cp for cp in supported if cp not in check]
assert not missing, f"Missing glyphs: {missing[:10]}"
print(json.dumps({"font": ttf_path.name, "glyphCount": len(supported), "woff2Bytes": len(data), "missingGlyphCount": len(missing)}))
"""


def subset_fonts(scan_html_text):
    scan_tmp = DIST_DIR / ".v37_scan_tmp.html"
    scan_tmp.write_text(scan_html_text, encoding="utf-8")
    backend_root = Path(os.environ.get("XUANWU_RUNTIME_REPO_DIR", str(WORK.parent)))
    backend_tpl = backend_root / "xcsoa_runtime/workspace/weekly_report_template_pack.py"
    backend_fsm = backend_root / "xcsoa_runtime/workspace/weekly_html_hydration_fsm.py"
    extras = [
        str(WORK / "serve_local_readonly.mjs"),
        str(WORK / "readonly_live_payload_builders.mjs"),
        str(WORK / "readonly_full_ledger_indexer.py"),
        str(WORK / "save_memory_md_user_edit.py"),
        str(MOD_DIR / "css/xuanwu_timing_warm_paper_v2.css"),
        *[str(p) for p in sorted((MOD_DIR / "js").glob("*.js"))],
        *[str(p) for p in sorted((MOD_DIR / "audio").glob("*.json"))],
        *([str(p) for p in (backend_tpl, backend_fsm) if p.is_file()]),
    ]
    results = {}
    for key, ttf, out_name in (("regular", FULL_TTF, "lxgw_wenkai_subset.woff2"), ("medium", MEDIUM_TTF, "lxgw_wenkai_medium_subset.woff2")):
        res = subprocess.run([str(SUBSET_PY), "-c", SUBSET_HELPER, str(ttf), str(ASSETS_DIR / out_name), str(scan_tmp), *extras], check=True, capture_output=True, text=True)
        results[key] = json.loads(res.stdout.strip().splitlines()[-1])
        results[key]["bytesB64"] = base64.b64encode((ASSETS_DIR / out_name).read_bytes()).decode("ascii")
        print(f"WenKai {key} re-subset:", {k: v for k, v in results[key].items() if k != "bytesB64"})
    scan_tmp.unlink(missing_ok=True)
    return results


# =========================================================================
# Assertions
# =========================================================================
def strip_b64(text):
    return B64_RE.sub("", text)


def enterprise_leak_scan(text):
    body = strip_b64(text)
    hits = {tok: body.count(tok) for tok in ENTERPRISE_LEAK_TOKENS}
    return sum(hits.values()), {k: v for k, v in hits.items() if v}


def assert_common_invariants(edition, single_html):
    stripped = strip_b64(single_html)
    assert "opacity: calc(0.88 * var(--shadow-depth));" in single_html
    assert "opacity: calc(0.94 * var(--shadow-depth));" in single_html
    assert "工作版" not in single_html, "Legacy term 工作版 must be replaced by 企业版"
    assert "/private/tmp" not in stripped, f"[{edition}] /private/tmp reference in single_html"
    for jf in ("audio/local_track_paths.json", "audio/ambience_manifest.json"):
        assert "/private/tmp" not in (MOD_DIR / jf).read_text("utf-8"), f"Dead /private/tmp in {jf}"
    assert not re.search(r'<(script|link)[^>]+(src|href)\s*=\s*["\']https?://', single_html, re.I), f"[{edition}] External CDN link/script"
    emoji_hits = sorted(set(EMOJI_RE.findall(stripped)))
    assert not emoji_hits, f"[{edition}] Emoji characters detected: {emoji_hits}"
    for term in ARCH_TERMS:
        assert term in single_html, f"[{edition}] Missing core architecture term: {term}"
    for phrase in LORE_PHRASES:
        assert phrase in single_html, f"[{edition}] Missing verbatim lore phrase: {phrase}"
    required = ['id="xw-top-ladder-dock"', 'id="xw-ladder-toggle-btn"', 'id="weeklyHtmlModalSheet"', 'id="fltLineageModalSheet"',
                'id="globalGuideBtn"', 'id="musicNavToggleBtn"', 'id="apiKeyToggleBtn"', 'id="mcpConfigModalSheet"',
                'id="spTurtleLoreZone"', 'id="sim908LoreBtn"', 'data-breath-mode="calm"', 'data-breath-mode="breeze"',
                'data-breath-mode="still"', 'data-tauri-drag-region', 'XuanwuHostTransport']
    required += ['XuanwuPersonalOnboarding']
    for token in required:
        assert token in single_html, f"[{edition}] Missing required token {token}"
    return {"emojiHits": len(emoji_hits), "externalCdn": 0, "privateTmpRefs": 0, "lorePhrases": len(LORE_PHRASES), "archTerms": len(ARCH_TERMS)}


# =========================================================================
# Main
# =========================================================================
def sync_warm_paper_css_module():
    css_path = MOD_DIR / "css/xuanwu_timing_warm_paper_v2.css"
    if not css_path.is_file():
        return
    css = css_path.read_text("utf-8")
    banner = "/**\n * Auto-synced byte-for-byte from `modular_src/css/xuanwu_timing_warm_paper_v2.css`.\n */\n"
    (MOD_DIR / "js/timing_warm_paper_v2_css.js").write_text(f"{banner}export const WARM_PAPER_V2_CSS = {json.dumps(css, ensure_ascii=False)};\n", "utf-8")


def main():
    sync_warm_paper_css_module()
    subprocess.run([str(NODE_BIN), "--check", str(WORK / "serve_local_readonly.mjs")], check=True)
    subprocess.run([str(NODE_BIN), "--check", str(WORK / "readonly_live_payload_builders.mjs")], check=True)
    anime_js = ANIME_JS.read_text("utf-8")
    built = {}
    for edition in EDITIONS:
        stage, stage_report = stage_sources(edition)
        bundle_js = bundle(edition, stage)
        shell, typo_stats, html_blocks = assemble_shell(edition)
        placeholder = "__BUNDLE_SCRIPT_PLACEHOLDER__"
        assert placeholder in shell
        single = shell.replace(placeholder, f"  <script>\n{anime_js}\n  </script>\n  <script>\n{bundle_js}\n  </script>", 1)
        modular = shell.replace(placeholder, f'  <script src="./js/vendor/anime.min.js"></script>\n  <script src="./portal_v38_bundle_{edition}.js"></script>', 1)
        built[edition] = {"single": single, "modular": modular, "stage": stage_report, "typography": typo_stats, "htmlBlocksStripped": html_blocks, "bundleChars": len(bundle_js)}

    fonts = subset_fonts(built["personal_solo"]["single"])

    manifest = {"version": "v3.8-personal-solo", "builtAt": __import__("datetime").datetime.now().astimezone().isoformat(timespec="seconds"), "fonts": {k: {kk: vv for kk, vv in v.items() if kk != "bytesB64"} for k, v in fonts.items()}, "editions": {}}
    for edition, data in built.items():
        single, modular = data["single"], data["modular"]
        for ph, key in (("__WENKAI_SUBSET_B64_PLACEHOLDER__", "regular"), ("__WENKAI_MEDIUM_B64_PLACEHOLDER__", "medium")):
            assert ph in single, f"Missing font placeholder {ph}"
            single = single.replace(ph, fonts[key]["bytesB64"], 1)
            modular = modular.replace(ph, fonts[key]["bytesB64"], 1)
        (SRC_DIR / f"index_{edition}.html").write_text(modular, encoding="utf-8")
        for webp in ["xw_sketch_shadow_far.webp", "xw_sketch_shadow_near.webp", "xw_sculpture_day_rgba.webp", "xw_sculpture_night_rgba.webp", "sculpture_right_pencil_p15.webp", "sculpture_right_body_mono.webp"]:
            token = f"./assets/{webp}"
            assert token in single, f"Missing asset token {token}"
            single = single.replace(token, "data:image/webp;base64," + base64.b64encode((ASSETS_DIR / webp).read_bytes()).decode("ascii"))

        invariants = assert_common_invariants(edition, single)
        leak_count, leak_hits = enterprise_leak_scan(single)
        slot8_present = 'enterprise-member-" + "matrix' in strip_b64(single)
        if edition == "personal_solo":
            assert leak_count == 0, f"enterpriseLeakCount must be 0 for personal_solo, got {leak_count}: {leak_hits}"
        else:
            assert slot8_present, "enterprise edition must carry the 8th slot enterprise-member-" + "matrix"

        out_name = EDITIONS[edition]["filename"]
        dist_out = DIST_DIR / out_name
        dist_out.write_text(single, encoding="utf-8")
        if dist_out.resolve() != (DESKTOP / out_name).resolve():
            shutil.copy2(dist_out, DESKTOP / out_name)
        blob = dist_out.read_bytes()
        manifest["editions"][edition] = {
            "file": out_name,
            "bytes": len(blob),
            "sha256": hashlib.sha256(blob).hexdigest(),
            "relativePath": f"portal/dist/{out_name}",
            "enterpriseLeakCount": leak_count if edition == "personal_solo" else None,
            "enterpriseLeakHits": leak_hits if edition == "personal_solo" else None,
            "slot8Present": slot8_present,
            "strippedJsBlocks": data["stage"]["strippedBlocks"],
            "strippedHtmlBlocks": data["htmlBlocksStripped"],
            "removedFileCount": len(data["stage"]["removedFiles"]),
            "typographyPass": {**data["typography"], "inlineStyles": data["stage"]["inlineTypography"]},
            "bundleChars": data["bundleChars"],
            **invariants,
        }
        print(f"[{edition}] {out_name}: {len(blob):,} B sha256={manifest['editions'][edition]['sha256']} leak={leak_count}")

    (DIST_DIR / "v38_personal_build_manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    shutil.rmtree(STAGE_ROOT, ignore_errors=True)
    print("BUILD V3.7 OK ->", DIST_DIR / "v38_personal_build_manifest.json")


if __name__ == "__main__":
    main()
