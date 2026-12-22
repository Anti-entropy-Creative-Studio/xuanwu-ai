#!/usr/bin/env python3
"""Idempotently inject or update the `## Acknowledgements` section in Personal Solo README.md."""
from __future__ import annotations

from pathlib import Path
import sys

ACK_HEADER = "## Acknowledgements"
ACK_SECTION = (
    "## Acknowledgements\n\n"
    "- Thanks to @az342 for live end-to-end Feishu interaction testing, uncovering kernel multi-turn continuity bottlenecks, and refining reminder and interactive card UX.\n"
    "- Thanks to @uwenyu for diagnosing onboarding four-stage self-check false-red states, hot-updater ACL rejection feedback, and tutorial video playback and download receipt UX.\n"
    "- Thanks to @lyrapetal for cross-version Windows 10/11 beta testing across v1.0.0 to v1.0.5, identifying single-instance boot guards, attachment summary grounding (`WIN-FS-08`), and multi-source resilient web search (`WIN-WEB-09`).\n"
)


def apply_acknowledgements_to_markdown(raw_text: str) -> str:
    """Replace existing `## Acknowledgements` block or append cleanly before trailing License section."""
    clean = str(raw_text or "")
    if ACK_HEADER in clean:
        head, tail = clean.split(ACK_HEADER, 1)
        next_h2 = tail.find("\n## ")
        rest = tail[next_h2 + 1 :] if next_h2 >= 0 else ""
        joined = head.rstrip() + "\n\n" + ACK_SECTION
        return (joined + "\n" + rest.lstrip()) if rest else joined
    return clean.rstrip() + "\n\n" + ACK_SECTION


def patch_readme_file(readme_path: Path) -> bool:
    current = readme_path.read_text(encoding="utf-8") if readme_path.is_file() else "# Xuanwu AI (Personal Solo)\n"
    updated = apply_acknowledgements_to_markdown(current)
    readme_path.write_text(updated, encoding="utf-8")
    return True


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("README.md")
    patch_readme_file(target)
