#Requires -Version 5.1
<#
.SYNOPSIS
  Deterministic Windows 10/11 x64 all-in-one NSIS (.exe) builder for Xuanwu AI Personal Solo (Apache-2.0).
  Bundles portable python-build-standalone (CPython 3.11), pure Python wheels, llama-server.exe,
  embeddinggemma-300m-qat GGUF (external download, never committed to Git), and offline Retina 2K onboarding MP4.
#>
param(
    [string]$Version = "1.0.1",
    [string]$PythonStandaloneUrl = "https://github.com/astral-sh/python-build-standalone/releases/download/20251014/cpython-3.11.14+20251014-x86_64-pc-windows-msvc-install_only.tar.gz",
    [string]$LlamaWinZipUrl = "https://github.com/ggml-org/llama.cpp/releases/download/b13502/llama-b13502-bin-win-cpu-x64.zip",
    [string]$GgufUrl = "https://huggingface.co/ggml-org/embeddinggemma-300m-qat-q8_0-GGUF/resolve/main/embeddinggemma-300m-qat-Q8_0.gguf",
    [string]$LocalGgufPath = "",
    [string]$LocalMp4Path = "",
    [switch]$SkipTauriBuild
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir "..\..")).Path
$StageDir = Join-Path $ScriptDir "staging"
$StageWwwDir = Join-Path $ScriptDir "staging_www"
$TempPyStage = Join-Path $env:TEMP "xuanwu_personal_py311_stage"
$DistDir = Join-Path $RepoRoot "desktop\dist_bundles"

Write-Host "[1/6] Staging portable Python 3.11 outside repo and running 15/15 cleanroom contract tests"
if (Test-Path $StageDir) { Remove-Item -Recurse -Force $StageDir }
if (Test-Path $StageWwwDir) { Remove-Item -Recurse -Force $StageWwwDir }
if (Test-Path $TempPyStage) { Remove-Item -Recurse -Force $TempPyStage }
New-Item -ItemType Directory -Force -Path $TempPyStage | Out-Null

$PyArchive = Join-Path $TempPyStage "python-standalone.tar.gz"
Invoke-WebRequest -Uri $PythonStandaloneUrl -OutFile $PyArchive
tar -xzf $PyArchive -C $TempPyStage
if ($LASTEXITCODE -ne 0) { throw "TAR_EXTRACT_PYTHON_FAILED:$LASTEXITCODE" }
Remove-Item -Force $PyArchive

$TempPyExe = Join-Path $TempPyStage "python\python.exe"
if (-not (Test-Path $TempPyExe)) { throw "PORTABLE_PYTHON_EXE_MISSING:$TempPyExe" }
& $TempPyExe -m pip install --no-cache-dir --upgrade pip
if ($LASTEXITCODE -ne 0) { throw "PIP_UPGRADE_FAILED:$LASTEXITCODE" }
& $TempPyExe -m pip install --no-cache-dir lark-oapi truststore websockets httpx pillow tzdata
if ($LASTEXITCODE -ne 0) { throw "PIP_INSTALL_WHEELS_FAILED:$LASTEXITCODE" }

$env:PYTHONPATH = $RepoRoot
$env:PYTHONUTF8 = "1"
$env:PYTHONIOENCODING = "utf-8"
& $TempPyExe -B -m unittest discover -s (Join-Path $RepoRoot "tests") -p "test_*.py" -v
if ($LASTEXITCODE -ne 0) { throw "CONTRACT_TESTS_FAILED:$LASTEXITCODE" }

Write-Host "[2/6] Preparing clean staging layout and moving portable Python + runtime source"
$Dirs = @(
    (Join-Path $StageDir "runtime"),
    (Join-Path $StageDir "runtime\llama"),
    (Join-Path $StageDir "runtime\src"),
    (Join-Path $StageDir "models"),
    (Join-Path $StageDir "www"),
    (Join-Path $StageDir "onboarding"),
    (Join-Path $StageDir "scripts"),
    $StageWwwDir,
    $DistDir
)
foreach ($d in $Dirs) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
Move-Item -Force (Join-Path $TempPyStage "python") (Join-Path $StageDir "runtime\python")
Remove-Item -Recurse -Force $TempPyStage

$RuntimeSrc = Join-Path $StageDir "runtime\src"
foreach ($pkg in @("xcsoa_runtime", "xcsoa_m00", "xcsoa_m01", "xcsoa_ext_public_web_kb", "xcsoa_ext_state_triggers")) {
    $PkgPath = Join-Path $RepoRoot $pkg
    if (Test-Path $PkgPath) {
        Copy-Item -Recurse -Force $PkgPath (Join-Path $RuntimeSrc $pkg)
    }
}

Write-Host "[3/6] Staging Windows llama-server.exe (:11234) and embeddinggemma-300m-qat-Q8_0.gguf"
$LlamaZip = Join-Path $env:TEMP "xuanwu_llama_win_x64.zip"
Invoke-WebRequest -Uri $LlamaWinZipUrl -OutFile $LlamaZip
Expand-Archive -Path $LlamaZip -DestinationPath (Join-Path $StageDir "runtime\llama") -Force
Remove-Item -Force $LlamaZip
if (-not (Test-Path (Join-Path $StageDir "runtime\llama\llama-server.exe"))) {
    throw "LLAMA_SERVER_EXE_MISSING"
}

$TargetGguf = Join-Path $StageDir "models\google_embeddinggemma-300M-qat-Q8_0.gguf"
if ($LocalGgufPath -and (Test-Path $LocalGgufPath)) {
    Copy-Item -Force $LocalGgufPath $TargetGguf
}
if (-not (Test-Path $TargetGguf)) {
    Invoke-WebRequest -Uri $GgufUrl -OutFile $TargetGguf
}
if ((Get-Item $TargetGguf).Length -lt 100000000) {
    throw "EMBEDDING_GGUF_TOO_SMALL"
}

Write-Host "[4/6] Staging scripts, legal notices, Portal HTML, and real Retina 2K onboarding video"
Copy-Item -Force (Join-Path $RepoRoot "portal\save_memory_md_user_edit.py") (Join-Path $StageDir "scripts\")
Copy-Item -Force (Join-Path $RepoRoot "portal\readonly_full_ledger_indexer.py") (Join-Path $StageDir "scripts\")
foreach ($notice in @("LICENSE", "LICENSE-ASSETS", "NOTICE", "THIRD_PARTY_NOTICES.txt")) {
    $NoticePath = Join-Path $RepoRoot $notice
    if (Test-Path $NoticePath) {
        Copy-Item -Force $NoticePath (Join-Path $StageDir $notice)
    }
}

$PortalDistHtml = Join-Path $RepoRoot "portal\dist\xuanwu_portal_v3_8_personal_solo_apache2.html"
if (-not (Test-Path $PortalDistHtml)) {
    throw "PORTAL_DIST_HTML_MISSING:$PortalDistHtml"
}
Copy-Item -Force $PortalDistHtml (Join-Path $StageDir "www\index.html")
Copy-Item -Force $PortalDistHtml (Join-Path $StageWwwDir "index.html")

$BundledAssetsDir = Join-Path $RepoRoot "desktop\onboarding_assets"
$BundledMp4 = Join-Path $BundledAssetsDir "feishu_bot_setup.mp4"
$BundledPoster = Join-Path $BundledAssetsDir "onboarding_poster.png"
$TargetMp4 = Join-Path $StageDir "onboarding\feishu_bot_setup.mp4"
$TargetPoster = Join-Path $StageDir "onboarding\onboarding_poster.png"
if ($LocalMp4Path -and (Test-Path $LocalMp4Path)) {
    Copy-Item -Force $LocalMp4Path $TargetMp4
}
if (-not (Test-Path $TargetMp4) -and (Test-Path $BundledMp4)) {
    Copy-Item -Force $BundledMp4 $TargetMp4
}
if (Test-Path $BundledPoster) {
    Copy-Item -Force $BundledPoster $TargetPoster
}
if (-not (Test-Path $TargetMp4)) {
    throw "REAL_RETINA_2K_ONBOARDING_VIDEO_MISSING: desktop/onboarding_assets/feishu_bot_setup.mp4"
}

Write-Host "[5/6] Verifying staged Windows bundle completeness"
$RequiredFiles = @(
    (Join-Path $StageDir "runtime\python\python.exe"),
    (Join-Path $StageDir "runtime\src\xcsoa_runtime\personal_solo_daemon.py"),
    (Join-Path $StageDir "runtime\llama\llama-server.exe"),
    $TargetGguf,
    $TargetMp4,
    (Join-Path $StageDir "www\index.html"),
    (Join-Path $StageWwwDir "index.html")
)
foreach ($req in $RequiredFiles) {
    if (-not (Test-Path $req)) { throw "STAGED_ASSET_MISSING:$req" }
}

if ($SkipTauriBuild) {
    Write-Host "[6/6] SkipTauriBuild set; staging verification complete."
    exit 0
}

Write-Host "[6/6] Building Tauri v2 Windows NSIS installer (.exe)"
$TauriConfig = Join-Path $ScriptDir "tauri.windows.conf.json"
Push-Location (Join-Path $RepoRoot "desktop\src-tauri")
try {
    $TauriBin = Get-Command "tauri" -ErrorAction SilentlyContinue
    if ($null -ne $TauriBin) {
        tauri build --bundles nsis --config $TauriConfig
    } else {
        cargo tauri build --bundles nsis --config $TauriConfig
    }
    if ($LASTEXITCODE -ne 0) { throw "TAURI_NSIS_BUILD_FAILED:$LASTEXITCODE" }
    $NsisDir = Join-Path $RepoRoot "desktop\src-tauri\target\release\bundle\nsis"
    $OutExe = Join-Path $DistDir "Xuanwu_AI_Personal_v${Version}_windows_x64_setup.exe"
    $Built = Get-ChildItem -Path $NsisDir -Filter "*-setup.exe" | Select-Object -First 1
    if ($null -eq $Built) { throw "NSIS_EXE_NOT_FOUND:$NsisDir" }
    Copy-Item -Force $Built.FullName $OutExe
    $Hash = (Get-FileHash -Algorithm SHA256 $OutExe).Hash.ToLower()
    Write-Host "WINDOWS_NSIS_READY path=$OutExe sha256=$Hash"
} finally {
    Pop-Location
}
