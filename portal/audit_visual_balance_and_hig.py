#!/usr/bin/env python3
"""Static Apple Liquid Glass & Stage-5.2 HIG visual balance auditor for Xuanwu AI Personal Solo.

Strictly zero elif chains, <= 4 branches per function, zero Emoji, zero honorifics.
"""

from __future__ import annotations

import json
from pathlib import Path
import re
import sys

DEFAULT_HTML = Path(__file__).resolve().parent / "dist" / "xuanwu_portal_v3_8_personal_solo_apache2.html"
B64_RE = re.compile(r"data:[a-zA-Z0-9/+.-]+;base64,[A-Za-z0-9+/=]{80,}")
EMOJI_RE = re.compile(r"[\U0001F300-\U0001FAFF\U00002600-\U000027BF\U0001F1E0-\U0001F1FF\U0000FE0F\U0000200D]")


def _check_required_markers(html_text: str) -> list[str]:
    required = (
        ('STATIC_ONBOARD_CSS', 'id="xw-personal-onboard-css"'),
        ('STATIC_WEEKLY_CSS', 'id="xwWeeklyReportSharedCss"'),
        ('HIDDEN_RULE', '[hidden], .is-hidden'),
        ('DESKTOP_DOTS_HIDE', 'html.is-desktop-shell .macos-dots'),
        ('WIN_FRAMED_INSET', 'html.is-win-framed .top-left-guide-bar'),
        ('LIQUID_GLASS_DAY_BORDER', 'rgba(60, 52, 42, 0.14)'),
        ('LIQUID_GLASS_DAY_BLUR', 'saturate(180%) blur(22px)'),
        ('DPI_RESPONSIVE_MEDIA', '@media (max-width: 760px), (max-height: 760px)'),
        ('TOP_LEFT_GUIDE_BAR', 'class="top-left-guide-bar"'),
    )
    return [label for label, token in required if token not in html_text]


def _check_forbidden_markers(stripped: str) -> list[str]:
    forbidden = (
        ('EDITION_SWITCH_PILL', 'id="editionSwitchPill"'),
        ('RUNTIME_STYLE_INJECT_ONBOARD', "st.id='xw-personal-onboard-css'"),
        ('RUNTIME_STYLE_INJECT_WEEKLY', "st.id='xwWeeklyReportSharedCss'"),
        ('HARDCODED_OLD_KEYCHAIN_SVC', "service:'xuanwu-portal'"),
        ('HONORIFIC_CHAR', '\u60a8'),
    )
    hits = [label for label, token in forbidden if token in stripped]
    if EMOJI_RE.search(stripped):
        hits.append('EMOJI_FOUND')
    return hits


def audit_portal_html(html_path: Path | str = DEFAULT_HTML) -> dict:
    target = Path(html_path)
    if not target.is_file():
        return {"ok": False, "path": str(target), "missing": ["HTML_FILE_MISSING"], "forbidden": []}
    raw = target.read_text(encoding="utf-8")
    stripped = B64_RE.sub("", raw)
    missing = _check_required_markers(raw)
    forbidden = _check_forbidden_markers(stripped)
    return {
        "ok": not missing and not forbidden,
        "path": str(target),
        "bytes": target.stat().st_size,
        "missing": missing,
        "forbidden": forbidden,
    }


def main() -> int:
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_HTML
    report = audit_portal_html(target)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
