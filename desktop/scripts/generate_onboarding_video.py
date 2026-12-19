#!/usr/bin/env python3
"""Generate a 15-second HD (1280x720) warm-paper 5-step storyboard MP4 & poster PNG
for Xuanwu AI Personal Solo Step-2 Feishu Bot Setup offline video player.

Strictly zero elif, <= 4 branches per function, zero Emoji.
Owners can replace `Resources/onboarding/feishu_bot_setup.mp4` in-place with a live
screen recording using the same filename.
"""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from PIL import Image, ImageDraw, ImageFont

SLIDES: tuple[tuple[str, str, str], ...] = (
    (
        "STEP 01 / 05  ·  创建飞书自建应用",
        "前往飞书开放平台「开发者后台」新建企业自建应用并开启机器人能力",
        "支持单主理人私聊 (P2P) 与卡片交互回调，零多部门配置",
    ),
    (
        "STEP 02 / 05  ·  一键导入最小权限 JSON",
        "点击下方「一键复制飞书最小权限 JSON」，粘贴至权限管理批量导入",
        "精确仅含 4 项：im:message · p2p_msg:readonly · send_as_bot · resource",
    ),
    (
        "STEP 03 / 05  ·  填入 App ID 与 App Secret",
        "在向导中输入凭证，App Secret 将仅写入系统级钥匙串（零明文落盘）",
        "macOS Keychain (ai.xuanwu.personal.credentials) / Windows CM",
    ),
    (
        "STEP 04 / 05  ·  先启动本地长连接握手",
        "先在本窗口点击「启动本地长连接握手」，待绿灯后再回飞书后台保存",
        "勾选长连接接收事件 im.message.receive_v1 与回调 card.action.trigger",
    ),
    (
        "STEP 05 / 05  ·  发布版本并完成四项自检",
        "发布应用版本后进入 Step 3 一键自检，即可在飞书单聊与玄武对话",
        "提示：同一飞书 App ID 请勿在两台电脑同时在线，避免消息分流",
    ),
)

FONT_CANDIDATES: tuple[str, ...] = (
    "/System/Library/Fonts/PingFang.ttc",
    "/System/Library/Fonts/STHeiti Medium.ttc",
    "/System/Library/Fonts/Supplemental/Songti.ttc",
)


def _load_font(size: int) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    for fp in FONT_CANDIDATES:
        if Path(fp).is_file():
            try:
                return ImageFont.truetype(fp, size=size)
            except OSError:
                continue
    return ImageFont.load_default()


def _render_slide(idx: int, eyebrow: str, title: str, subtitle: str, out_png: Path) -> None:
    w, h = 1280, 720
    img = Image.new("RGB", (w, h), (249, 245, 237))
    draw = ImageDraw.Draw(img)

    # Subtle warm parchment border & concentric ring motif
    draw.rounded_rectangle((36, 36, w - 36, h - 36), radius=28, fill=(253, 250, 244), outline=(212, 198, 174), width=2)
    draw.ellipse((1040, 74, 1216, 250), outline=(224, 210, 186), width=2)
    draw.ellipse((1070, 104, 1186, 220), outline=(196, 170, 126), width=3)

    f_eyebrow = _load_font(22)
    f_title = _load_font(30)
    f_sub = _load_font(22)
    f_foot = _load_font(19)

    draw.text((84, 104), "玄武 AI 个人版 · 飞书 100 秒极速接入引导（15s 离线分镜占位片）", fill=(128, 110, 84), font=f_foot)
    draw.text((84, 182), eyebrow, fill=(154, 114, 58), font=f_eyebrow)
    draw.text((84, 260), title, fill=(38, 33, 28), font=f_title)
    draw.text((84, 344), subtitle, fill=(88, 78, 66), font=f_sub)

    # Progress bar for 5 steps
    bar_x0, bar_y, bar_w = 88, 590, 1104
    seg_w = (bar_w - 40) // 5
    for s in range(5):
        x0 = bar_x0 + s * (seg_w + 10)
        color = (164, 124, 68) if s <= idx else (228, 220, 206)
        draw.rounded_rectangle((x0, bar_y, x0 + seg_w, bar_y + 10), radius=5, fill=color)

    draw.text((88, 626), "替换说明：后续可直接用同名实录成片覆盖 Resources/onboarding/feishu_bot_setup.mp4", fill=(132, 120, 104), font=f_foot)
    img.save(out_png, format="PNG")


def _find_ffmpeg() -> str:
    for cand in ("/opt/homebrew/bin/ffmpeg", "/usr/local/bin/ffmpeg", shutil.which("ffmpeg") or ""):
        if cand and Path(cand).is_file():
            return cand
    raise FileNotFoundError("FFMPEG_NOT_FOUND")


def generate_onboarding_media(out_dir: Path) -> dict[str, str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    poster = out_dir / "onboarding_poster.png"
    mp4 = out_dir / "feishu_bot_setup.mp4"
    ffmpeg = _find_ffmpeg()

    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        for i, (eye, title, sub) in enumerate(SLIDES):
            slide_png = tdir / f"slide_{i:02d}.png"
            _render_slide(i, eye, title, sub, slide_png)
            if i == 0:
                shutil.copy2(slide_png, poster)
        cmd = [
            ffmpeg,
            "-y",
            "-framerate",
            "1/3",
            "-i",
            str(tdir / "slide_%02d.png"),
            "-f",
            "lavfi",
            "-i",
            "anullsrc=channel_layout=stereo:sample_rate=44100",
            "-t",
            "15",
            "-vf",
            "fps=30,format=yuv420p",
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
            "-c:a",
            "aac",
            "-b:a",
            "64k",
            "-movflags",
            "+faststart",
            str(mp4),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        if res.returncode != 0:
            raise RuntimeError(f"FFMPEG_FAILED:{res.stderr[-300:]}")
    return {"mp4": str(mp4), "poster": str(poster)}


def main() -> int:
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("./onboarding")
    info = generate_onboarding_media(target)
    print(f"GENERATED_ONBOARDING_MEDIA mp4={info['mp4']} poster={info['poster']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
