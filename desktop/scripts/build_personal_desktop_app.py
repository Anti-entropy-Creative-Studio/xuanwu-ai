#!/usr/bin/env python3
"""Xuanwu AI Personal Solo (Apache-2.0) macOS ARM64 .app + .dmg Builder.

Zero elif, <= 4 branches per function, zero Emoji, zero honorifics.
Builds `玄武 AI 个人版.app` (Bundle ID `ai.xuanwu.personal.desktop`, port :48776,
embedding :11234, data root `~/Library/Application Support/XuanwuAI-Personal`)
and styled warm-paper `Xuanwu_AI_Personal_v1.0.0_macos_arm64.dmg`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import sys
import time

APP_NAME = "玄武 AI 个人版.app"
PRODUCT_NAME = "玄武 AI 个人版"
BUNDLE_ID = "ai.xuanwu.personal.desktop"
EXE_NAME = "xuanwu_ai_personal_desktop"

FORBIDDEN_MARKERS = (
    "enterprise-member-" + "matrix",
    "SLOT_ENTERPRISE_MEMBER_" + "MATRIX",
    "FOUNDER_STUDIO_" + "OVERVIEW",
    "enterpriseData" + "LakePage",
)

LLAMA_DYLIBS = (
    "libllama-server-impl.dylib",
    "libllama-common.1.dylib",
    "libmtmd.dylib",
    "libllama.dylib",
    "libggml_llamacpp.dylib",
    "libggml-cpu.dylib",
    "libggml-blas.dylib",
    "libggml-metal.dylib",
    "libggml-base.dylib",
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def copy_tree_dedup(src: Path, dst: Path) -> int:
    if not src.exists():
        return 0
    dst.mkdir(parents=True, exist_ok=True)
    count = 0
    for item in sorted(src.iterdir()):
        if item.is_symlink():
            target = os.readlink(item)
            if "/" not in target and item.resolve().is_file():
                os.symlink(target, dst / item.name)
                count += 1
                continue
        if item.is_file():
            shutil.copy2(item, dst / item.name)
            count += 1
    return count


def _opt_copy(base: Path | None, sub: str, dst: Path) -> int:
    if base is None:
        return 0
    return copy_tree_dedup(base / sub if sub else base, dst)


def _stage_www(portal_html: Path, stage_www: Path, audio_root: Path | None, onboarding_dir: Path | None) -> dict:
    html_text = portal_html.read_text(encoding="utf-8")
    leaks = [m for m in FORBIDDEN_MARKERS if m in html_text]
    if leaks:
        raise RuntimeError(f"PERSONAL_HTML_ENTERPRISE_LEAK:{leaks}")
    if stage_www.exists():
        shutil.rmtree(stage_www)
    stage_www.mkdir(parents=True, exist_ok=True)
    shutil.copy2(portal_html, stage_www / "index.html")
    return {
        "index_bytes": (stage_www / "index.html").stat().st_size,
        "tracks_bundled": _opt_copy(audio_root, "tracks", stage_www / "audio/tracks"),
        "ambience_bundled": _opt_copy(audio_root, "ambience", stage_www / "audio/ambience"),
        "onboarding_files_bundled": _opt_copy(onboarding_dir, "", stage_www / "onboarding"),
    }


def _copy_llama_runtime(res_dir: Path, llama_dir: Path | None, gguf_path: Path | None) -> dict:
    llama_count = 0
    gguf_bytes = 0
    if llama_dir and (llama_dir / "llama-server").is_file():
        dst = res_dir / "runtime/llama"
        dst.mkdir(parents=True, exist_ok=True)
        shutil.copy2(llama_dir / "llama-server", dst / "llama-server")
        os.chmod(dst / "llama-server", 0o755)
        llama_count += 1
        for lib in LLAMA_DYLIBS:
            src_lib = llama_dir / lib
            if src_lib.is_file():
                shutil.copy2(src_lib, dst / lib)
                llama_count += 1
    if gguf_path and gguf_path.is_file():
        dst_m = res_dir / "models"
        dst_m.mkdir(parents=True, exist_ok=True)
        target = dst_m / gguf_path.name
        shutil.copy2(gguf_path, target)
        gguf_bytes = target.stat().st_size
    return {"llama_files_bundled": llama_count, "gguf_bytes": gguf_bytes}


def _prune_broken_symlinks(root_dir: Path) -> None:
    if not root_dir.is_dir():
        return
    for item in sorted(root_dir.rglob("*")):
        if item.is_symlink() and not item.exists():
            item.unlink(missing_ok=True)


def _copy_python_and_source(repo_root: Path, res_dir: Path, python_runtime_dir: Path | None) -> dict:
    py_files = 0
    if python_runtime_dir and python_runtime_dir.is_dir():
        dst_py = res_dir / "runtime/python"
        if dst_py.exists():
            shutil.rmtree(dst_py)
        shutil.copytree(
            python_runtime_dir,
            dst_py,
            symlinks=True,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "test", "tests"),
        )
        _prune_broken_symlinks(dst_py)
        py_files = sum(1 for p in dst_py.rglob("*") if p.is_file())
    src_dst = res_dir / "runtime/src"
    if src_dst.exists():
        shutil.rmtree(src_dst)
    src_dst.mkdir(parents=True, exist_ok=True)
    src_files = 0
    for pkg in ("xcsoa_runtime", "xcsoa_m00", "xcsoa_m01", "xcsoa_ext_public_web_kb", "xcsoa_ext_state_triggers"):
        pkg_src = repo_root / pkg
        if pkg_src.is_dir():
            shutil.copytree(
                pkg_src,
                src_dst / pkg,
                symlinks=False,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.gguf"),
            )
            src_files += sum(1 for p in (src_dst / pkg).rglob("*") if p.is_file())
    return {"python_runtime_files_bundled": py_files, "runtime_src_files_bundled": src_files}


def _copy_scripts_and_notices(repo_root: Path, res_dir: Path) -> None:
    sc_dir = res_dir / "scripts"
    sc_dir.mkdir(parents=True, exist_ok=True)
    for rel in ("portal/save_memory_md_user_edit.py", "portal/readonly_full_ledger_indexer.py"):
        src = repo_root / rel
        if src.is_file():
            shutil.copy2(src, sc_dir / src.name)
    for notice in ("LICENSE", "LICENSE-ASSETS", "NOTICE", "THIRD_PARTY_NOTICES.txt"):
        src = repo_root / notice
        if src.is_file():
            shutil.copy2(src, res_dir / notice)
    rt_dir = res_dir / "runtime"
    rt_dir.mkdir(parents=True, exist_ok=True)
    (rt_dir / "runtime_manifest.json").write_text(
        json.dumps(
            {
                "edition": "personal_solo",
                "bundle_id": BUNDLE_ID,
                "asset_port": 48776,
                "embedding_port": 11234,
                "embedding_dim": 768,
                "daemon_module": "xcsoa_runtime.personal_solo_daemon",
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )


def _sign_macho_tree(root_dir: Path) -> None:
    if not root_dir.is_dir():
        return
    for item in sorted(root_dir.rglob("*")):
        if item.is_symlink() or not item.is_file():
            continue
        is_macho = item.suffix in (".dylib", ".so") or item.parent.name == "bin" or item.name == "llama-server"
        if is_macho:
            subprocess.run(["codesign", "--force", "--sign", "-", str(item)], check=False, capture_output=True)


def _sign_app_bundle(app_path: Path) -> None:
    _sign_macho_tree(app_path / "Contents/Resources/runtime/llama")
    _sign_macho_tree(app_path / "Contents/Resources/runtime/python")
    subprocess.run(["codesign", "--force", "--deep", "--sign", "-", str(app_path)], check=True)
    subprocess.run(["codesign", "--verify", "--deep", "--strict", str(app_path)], check=True)


def _style_dmg_finder(vol_name: str, mount_point: Path, bg_name: str) -> bool:
    if not bg_name or not mount_point.exists():
        return False
    applescript = f'''
tell application "Finder"
    tell disk "{vol_name}"
        open
        delay 0.8
        set current view of container window to icon view
        set toolbar visible of container window to false
        set statusbar visible of container window to false
        set the bounds of container window to {{300, 200, 960, 686}}
        set viewOptions to the icon view options of container window
        set arrangement of viewOptions to not arranged
        set icon size of viewOptions to 112
        set text size of viewOptions to 13
        set label position of viewOptions to bottom
        set background picture of viewOptions to file ".background:{bg_name}"
        set position of item "{APP_NAME}" of container window to {{180, 212}}
        set position of item "Applications" of container window to {{480, 212}}
        close
        open
        update without registering applications
        delay 1.5
    end tell
end tell
'''
    res = subprocess.run(["osascript", "-e", applescript], capture_output=True, text=True, check=False)
    if res.returncode != 0:
        return False
    ds_store = mount_point / ".DS_Store"
    for _ in range(15):
        if ds_store.exists() and ds_store.stat().st_size > 0:
            break
        time.sleep(0.3)
    subprocess.run(["osascript", "-e", f'tell application "Finder" to close container window of disk "{vol_name}"'], check=False)
    time.sleep(0.5)
    return True


def _prepare_dmg_stage(kit_root: Path, app_path: Path, out_dir: Path) -> tuple[Path, str]:
    dmg_stage = out_dir / "_dmg_stage_personal"
    if dmg_stage.exists():
        shutil.rmtree(dmg_stage)
    dmg_stage.mkdir(parents=True, exist_ok=True)
    shutil.copytree(app_path, dmg_stage / APP_NAME, symlinks=True)
    os.symlink("/Applications", dmg_stage / "Applications")

    icons_dir = kit_root / "src-tauri/icons"
    icns_src = icons_dir / "icon.icns"
    if icns_src.exists():
        shutil.copy2(icns_src, dmg_stage / ".VolumeIcon.icns")
    bg_src = icons_dir / "dmg_background.tiff" if (icons_dir / "dmg_background.tiff").exists() else icons_dir / "dmg_background.png"
    bg_name = ""
    if bg_src.exists():
        bg_dir = dmg_stage / ".background"
        bg_dir.mkdir(parents=True, exist_ok=True)
        bg_name = f"dmg_bg{bg_src.suffix}"
        shutil.copy2(bg_src, bg_dir / bg_name)
    return dmg_stage, bg_name


def _apply_dmg_volume_meta(mount_point: Path) -> None:
    setfile_bin = shutil.which("SetFile")
    if not setfile_bin or not mount_point.exists():
        return
    for flag, target in (("C", mount_point), ("V", mount_point / ".VolumeIcon.icns"), ("V", mount_point / ".background")):
        subprocess.run([setfile_bin, "-a", flag, str(target)], check=False)


def _detach_and_convert_dmg(dev_node: str, rw_dmg: Path, dmg_path: Path) -> None:
    subprocess.run(["sync"], check=False)
    det = subprocess.run(["hdiutil", "detach", dev_node], check=False)
    if det.returncode != 0:
        time.sleep(1.0)
        subprocess.run(["hdiutil", "detach", dev_node, "-force"], check=True)
    subprocess.run(["hdiutil", "convert", str(rw_dmg), "-format", "UDZO", "-imagekey", "zlib-level=6", "-ov", "-o", str(dmg_path)], check=True)
    subprocess.run(["hdiutil", "verify", str(dmg_path)], check=True)
    rw_dmg.unlink(missing_ok=True)


def _build_dmg(kit_root: Path, app_path: Path, out_dir: Path, version_str: str) -> dict:
    dmg_stage, bg_name = _prepare_dmg_stage(kit_root, app_path, out_dir)
    dmg_path = out_dir / f"Xuanwu_AI_Personal_v{version_str}_macos_arm64.dmg"
    rw_dmg = out_dir / "_Xuanwu_AI_Personal_rw.dmg"
    dmg_path.unlink(missing_ok=True)
    rw_dmg.unlink(missing_ok=True)

    vol_name = PRODUCT_NAME
    existing_vol = Path("/Volumes") / vol_name
    if existing_vol.exists():
        subprocess.run(["hdiutil", "detach", str(existing_vol), "-force"], check=False)

    stage_mb = int(subprocess.run(["du", "-sm", str(dmg_stage)], capture_output=True, text=True, check=True).stdout.split()[0])
    rw_mb = max(stage_mb + 96, 120)
    subprocess.run(
        [
            "hdiutil", "create", "-volname", vol_name, "-srcfolder", str(dmg_stage),
            "-fs", "HFS+", "-fsargs", "-c c=64,a=16,e=16", "-size", f"{rw_mb}m",
            "-ov", "-format", "UDRW", str(rw_dmg),
        ],
        check=True,
    )
    attach_res = subprocess.run(["hdiutil", "attach", "-readwrite", "-noverify", "-noautoopen", str(rw_dmg)], capture_output=True, text=True, check=True)
    dev_match = re.search(r"^(/dev/disk\d+)", attach_res.stdout, re.MULTILINE)
    dev_node = dev_match.group(1) if dev_match else str(existing_vol)
    mount_point = Path("/Volumes") / vol_name
    _apply_dmg_volume_meta(mount_point)
    finder_styled = _style_dmg_finder(vol_name, mount_point, bg_name)
    _detach_and_convert_dmg(dev_node, rw_dmg, dmg_path)
    shutil.rmtree(dmg_stage, ignore_errors=True)
    return {
        "dmg_path": str(dmg_path),
        "dmg_bytes": dmg_path.stat().st_size,
        "dmg_sha256": sha256_file(dmg_path),
        "dmg_finder_styled": finder_styled,
    }


def _opt_path(raw: str) -> Path | None:
    return Path(raw).resolve() if raw else None


def build_personal_app(args: argparse.Namespace) -> dict:
    kit_root = Path(__file__).resolve().parents[1]
    repo_root = kit_root.parent
    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    app_path = out_dir / APP_NAME
    if app_path.exists():
        shutil.rmtree(app_path)

    contents = app_path / "Contents"
    macos_dir = contents / "MacOS"
    res_dir = contents / "Resources"
    macos_dir.mkdir(parents=True, exist_ok=True)
    res_dir.mkdir(parents=True, exist_ok=True)

    swift_src = kit_root / "macos_native_host/XuanwuPersonalApp.swift"
    subprocess.run(["swiftc", "-O", str(swift_src), "-framework", "AppKit", "-framework", "WebKit", "-o", str(macos_dir / EXE_NAME)], check=True)

    shutil.copy2(kit_root / "src-tauri/icons/icon.icns", res_dir / "icon.icns")
    shutil.copy2(kit_root / "src-tauri/icons/tray-icon@2x.png", res_dir / "tray-icon@2x.png")

    default_onboard = repo_root / "desktop/onboarding_assets"
    onboarding_src = _opt_path(args.onboarding_dir) or (default_onboard if default_onboard.is_dir() else None)
    www_info = _stage_www(
        Path(args.portal_html).resolve(),
        res_dir / "www",
        _opt_path(args.audio_root),
        onboarding_src,
    )
    llama_info = _copy_llama_runtime(
        res_dir,
        _opt_path(args.llama_dir),
        _opt_path(args.gguf_path),
    )
    py_info = _copy_python_and_source(repo_root, res_dir, _opt_path(args.python_runtime_dir))
    _copy_scripts_and_notices(repo_root, res_dir)

    plist = {
        "CFBundleDevelopmentRegion": "zh_CN",
        "CFBundleDisplayName": PRODUCT_NAME,
        "CFBundleExecutable": EXE_NAME,
        "CFBundleIconFile": "icon.icns",
        "CFBundleIdentifier": BUNDLE_ID,
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleName": PRODUCT_NAME,
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": args.version,
        "CFBundleVersion": args.version,
        "LSApplicationCategoryType": "public.app-category.productivity",
        "LSMinimumSystemVersion": "13.0",
        "NSAppTransportSecurity": {"NSAllowsLocalNetworking": True},
        "NSHighResolutionCapable": True,
        "NSHumanReadableCopyright": "Copyright (c) 2026 Anti-Entropy Studio (yidewen). Apache-2.0 License.",
        "NSSupportsAutomaticGraphicsSwitching": True,
    }
    with (contents / "Info.plist").open("wb") as pf:
        plistlib.dump(plist, pf)

    _sign_app_bundle(app_path)
    dmg_info = _build_dmg(kit_root, app_path, out_dir, args.version)
    return {
        "ok": True,
        "edition": "personal_solo",
        "bundle_id": BUNDLE_ID,
        "app_bundle": str(app_path),
        **www_info,
        **llama_info,
        **py_info,
        **dmg_info,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Build Xuanwu AI Personal Solo macOS ARM64 .app and .dmg")
    repo_root = Path(__file__).resolve().parents[2]
    parser.add_argument("--portal-html", default=str(repo_root / "portal/dist/xuanwu_portal_v3_8_personal_solo_apache2.html"))
    parser.add_argument("--audio-root", default="")
    parser.add_argument("--onboarding-dir", default=str(repo_root / "desktop/onboarding_assets"))
    parser.add_argument("--llama-dir", default="")
    parser.add_argument("--gguf-path", default="")
    parser.add_argument("--python-runtime-dir", default="")
    parser.add_argument("--version", default="1.0.0")
    parser.add_argument("--out-dir", default=str(repo_root / "desktop/dist_bundles"))
    args = parser.parse_args()
    report = build_personal_app(args)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
