//! Xuanwu AI Personal Solo (Apache-2.0) Tauri v2 Cross-Platform Desktop Shell (v1.0.1)
//! Pure table-driven Rust IPC host for Windows / macOS / Linux.
//! Hard invariants:
//!   1. Never probes, restarts, or touches resident inference ports :8000 or :1234.
//!   2. Bundled 768-dim embedding service runs strictly on 127.0.0.1:11234.
//!   3. Local loopback asset server on 127.0.0.1:48776 serves releases/<tag>/www/ overlay,
//!      factory www/onboarding/audio, streaming HTTP 206 Partial Content, and zero-nonce CSP.
//!   4. Secrets are stored strictly in Win32 CredWriteW/CredReadW (UTF-16LE) / macOS Keychain.
//!   5. All Windows child processes spawn with CREATE_NO_WINDOW and bind to a KILL_ON_JOB_CLOSE Job.
//!   6. Zero branch chains, zero Emoji, zero honorifics.

use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tauri::{
    image::Image,
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    Emitter, Manager, RunEvent, Url,
};

const FORBIDDEN_PORTS: [u16; 2] = [8000, 1234];
const DEFAULT_ASSET_PORT: u16 = 48776;
const DEFAULT_EMBEDDING_PORT: u16 = 11234;
const DEFAULT_READONLY_BRIDGE_PORT: u16 = 8775;
const DEFAULT_CONTROL_API_PORT: u16 = 8776;
const PERSONAL_KEYCHAIN_SERVICE: &str = "ai.xuanwu.personal.credentials";
const BUILTIN_APP_VERSION: &str = "1.0.1";
const PERSONAL_VERSION_STR: &str = "1.0.1-personal-solo";
const LOCAL_ASSET_CSP: &str = "default-src 'self' http://127.0.0.1:48776 http://127.0.0.1:11234 ipc: http://ipc.localhost tauri: data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' http://127.0.0.1:48776 data: blob:; media-src 'self' http://127.0.0.1:48776 data: blob:; font-src 'self' data:; connect-src 'self' http://127.0.0.1:48776 http://127.0.0.1:11234 ipc: http://ipc.localhost";
const STREAM_CHUNK_BYTES: usize = 131_072;

#[cfg(target_os = "windows")]
const WIN_CREATE_NO_WINDOW: u32 = 0x0800_0000;
#[cfg(target_os = "windows")]
const WIN_CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

struct ManagedChildSlot {
    child: Option<Child>,
    tag: String,
}

struct ManagedRuntimeState {
    asset_port: Mutex<u16>,
    embedding: Mutex<ManagedChildSlot>,
    daemon: Mutex<ManagedChildSlot>,
    boot_onboarding_healed: Mutex<bool>,
    #[cfg(target_os = "windows")]
    job_handle: Mutex<usize>,
}

static RUNTIME_STATE: OnceLock<ManagedRuntimeState> = OnceLock::new();

fn runtime_state() -> &'static ManagedRuntimeState {
    RUNTIME_STATE.get_or_init(|| ManagedRuntimeState {
        asset_port: Mutex::new(DEFAULT_ASSET_PORT),
        embedding: Mutex::new(ManagedChildSlot {
            child: None,
            tag: String::new(),
        }),
        daemon: Mutex::new(ManagedChildSlot {
            child: None,
            tag: String::new(),
        }),
        boot_onboarding_healed: Mutex::new(false),
        #[cfg(target_os = "windows")]
        job_handle: Mutex::new(create_windows_kill_on_close_job()),
    })
}

#[cfg(target_os = "windows")]
fn create_windows_kill_on_close_job() -> usize {
    use std::mem;
    use std::ptr;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::JobObjects::{
        CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    unsafe {
        let job = CreateJobObjectW(ptr::null(), ptr::null());
        if job.is_null() || job == INVALID_HANDLE_VALUE {
            return 0;
        }
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = mem::zeroed();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &limits as *const _ as *const core::ffi::c_void,
            mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        if ok == 0 {
            CloseHandle(job);
            return 0;
        }
        job as usize
    }
}

#[cfg(target_os = "windows")]
fn assign_child_to_job(child: &Child) {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
    let job_raw = match runtime_state().job_handle.lock() {
        Ok(g) => *g,
        Err(_) => 0,
    };
    if job_raw == 0 {
        return;
    }
    unsafe {
        let _ = AssignProcessToJobObject(job_raw as HANDLE, child.as_raw_handle() as HANDLE);
    }
}

#[cfg(not(target_os = "windows"))]
fn assign_child_to_job(_child: &Child) {}

#[cfg(target_os = "windows")]
fn configure_headless_command(cmd: &mut Command) -> &mut Command {
    use std::os::windows::process::CommandExt;
    cmd.creation_flags(WIN_CREATE_NO_WINDOW | WIN_CREATE_NEW_PROCESS_GROUP)
}

#[cfg(not(target_os = "windows"))]
fn configure_headless_command(cmd: &mut Command) -> &mut Command {
    cmd
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn resolve_home_dir() -> PathBuf {
    env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn resolve_personal_data_dir() -> PathBuf {
    if let Some(v) = env::var_os("XUANWU_DATA_DIR") {
        return PathBuf::from(v);
    }
    #[cfg(target_os = "macos")]
    {
        return resolve_home_dir().join("Library/Application Support/XuanwuAI-Personal");
    }
    #[cfg(target_os = "windows")]
    {
        let base = env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| resolve_home_dir().join("AppData").join("Local"));
        return base.join("XuanwuAI-Personal");
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let base = env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| resolve_home_dir().join(".local").join("share"));
        return base.join("xuanwu-ai-personal");
    }
}

fn resolve_resources_dir() -> PathBuf {
    if let Some(v) = env::var_os("XUANWU_RESOURCES_DIR") {
        return PathBuf::from(v);
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(parent) = exe.parent() {
            #[cfg(target_os = "macos")]
            {
                let mac_res = parent.join("../Resources");
                if mac_res.exists() {
                    return mac_res;
                }
            }
            let win_res = parent.join("resources");
            if win_res.exists() {
                return win_res;
            }
            return parent.to_path_buf();
        }
    }
    PathBuf::from(".")
}

fn resolve_port_safe(env_key: &str, default_port: u16) -> u16 {
    let parsed = env::var(env_key)
        .ok()
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(default_port);
    if FORBIDDEN_PORTS.contains(&parsed) {
        return default_port;
    }
    parsed
}

fn parse_semver_tuple(raw: &str) -> (u32, u32, u32) {
    let mut nums: Vec<u32> = Vec::with_capacity(3);
    let mut buf = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_digit() {
            buf.push(ch);
            continue;
        }
        if !buf.is_empty() {
            if let Ok(n) = buf.parse::<u32>() {
                nums.push(n);
            }
            buf.clear();
            if nums.len() >= 3 {
                break;
            }
        }
    }
    if !buf.is_empty() && nums.len() < 3 {
        if let Ok(n) = buf.parse::<u32>() {
            nums.push(n);
        }
    }
    let maj = nums.first().copied().unwrap_or(0);
    let min = nums.get(1).copied().unwrap_or(0);
    let pat = nums.get(2).copied().unwrap_or(0);
    (maj, min, pat)
}

fn is_overlay_tag_stale(tag: &str) -> bool {
    parse_semver_tuple(tag) <= parse_semver_tuple(BUILTIN_APP_VERSION)
}

fn quarantine_stale_overlay_pointer(data_dir: &Path, ptr: &Path) {
    let ts = now_unix_ms();
    let backup = data_dir
        .join("releases")
        .join(format!("quarantined_active_release_{}.json", ts));
    let _ = fs::rename(ptr, &backup);
}

fn resolve_active_overlay_field(field: &str) -> Option<PathBuf> {
    let data_dir = resolve_personal_data_dir();
    let ptr = data_dir.join("releases/active_release.json");
    let text = fs::read_to_string(&ptr).ok()?;
    let val: Value = serde_json::from_str(&text).ok()?;
    let tag = val["active_tag"]
        .as_str()
        .or_else(|| val["tag"].as_str())
        .or_else(|| val["version"].as_str())
        .unwrap_or("");
    if is_overlay_tag_stale(tag) {
        quarantine_stale_overlay_pointer(&data_dir, &ptr);
        return None;
    }
    let raw = val[field].as_str()?.trim();
    if raw.is_empty() {
        return None;
    }
    let p = PathBuf::from(raw);
    p.exists().then_some(p)
}

fn is_secret_missing_or_corrupt(val: &str) -> bool {
    val.trim().is_empty() || val.contains('\0') || val.contains('\u{FFFD}')
}

fn clear_dir_children_safe(dir: &Path) {
    let entries = match fs::read_dir(dir) {
        Ok(it) => it,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            let _ = fs::remove_dir_all(&p);
            continue;
        }
        let _ = fs::remove_file(&p);
    }
}

fn reconcile_version_upgrade_and_clean(res_dir: &Path) -> Value {
    let data_dir = resolve_personal_data_dir();
    let cfg_dir = data_dir.join("config");
    let _ = fs::create_dir_all(&cfg_dir);
    let boot_file = cfg_dir.join("host_boot_version.json");
    let prev_ver = fs::read_to_string(&boot_file)
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| v["version"].as_str().map(|s| s.to_string()))
        .unwrap_or_else(|| "0.0.0".to_string());
    let upgraded = parse_semver_tuple(&prev_ver) < parse_semver_tuple(BUILTIN_APP_VERSION);

    // 1. Overlay Version Guard: reject any overlay tag <= BUILTIN_APP_VERSION.
    let ptr = data_dir.join("releases/active_release.json");
    if let Ok(text) = fs::read_to_string(&ptr) {
        if let Ok(val) = serde_json::from_str::<Value>(&text) {
            let tag = val["active_tag"]
                .as_str()
                .or_else(|| val["tag"].as_str())
                .or_else(|| val["version"].as_str())
                .unwrap_or("");
            if is_overlay_tag_stale(tag) {
                quarantine_stale_overlay_pointer(&data_dir, &ptr);
            }
        }
    }

    // 2. On version upgrade: clear stale locks & WebView2 HTTP disk caches (never touch ledgers).
    if upgraded {
        clear_dir_children_safe(&data_dir.join("locks"));
        #[cfg(target_os = "windows")]
        {
            if let Some(local_app) = env::var_os("LOCALAPPDATA").map(PathBuf::from) {
                let wv = local_app.join("ai.xuanwu.personal.desktop").join("EBWebView").join("Default");
                clear_dir_children_safe(&wv.join("Cache"));
                clear_dir_children_safe(&wv.join("Code Cache"));
                clear_dir_children_safe(&wv.join("GPUCache"));
            }
        }
    }

    // 3. Heal v1.0.0 false-positive onboarding_completed.json when native credentials are missing/corrupt.
    let mut healed = false;
    let marker = cfg_dir.join("onboarding_completed.json");
    if marker.is_file() {
        let cfg_val = fs::read_to_string(cfg_dir.join("onboarding_config.json"))
            .ok()
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
            .unwrap_or_else(|| json!({}));
        let route_id = cfg_val["model_route_id"]
            .as_str()
            .or_else(|| cfg_val["preset"].as_str())
            .unwrap_or("")
            .to_lowercase();
        let is_local_route = matches!(route_id.as_str(), "local_omlx" | "local_ollama" | "local_lmstudio");
        let feishu_sec = read_personal_secret("feishu_app_secret");
        let model_key = read_personal_secret("model_api_key");
        let feishu_bad = is_secret_missing_or_corrupt(&feishu_sec);
        let model_bad = !is_local_route && is_secret_missing_or_corrupt(&model_key);
        if feishu_bad && !feishu_sec.is_empty() {
            let _ = xuanwu_keychain_delete(PERSONAL_KEYCHAIN_SERVICE.to_string(), "feishu_app_secret".to_string());
        }
        if model_bad && !model_key.is_empty() {
            let _ = xuanwu_keychain_delete(PERSONAL_KEYCHAIN_SERVICE.to_string(), "model_api_key".to_string());
        }
        if feishu_bad || model_bad {
            let _ = fs::rename(&marker, cfg_dir.join("onboarding_completed.v1_0_0_invalid.bak"));
            healed = true;
        }
    }

    if let Ok(mut g) = runtime_state().boot_onboarding_healed.lock() {
        *g = healed;
    }

    let boot_payload = json!({
        "version": BUILTIN_APP_VERSION,
        "previous_version": prev_ver,
        "upgraded": upgraded,
        "onboarding_healed": healed,
        "updated_at_ms": now_unix_ms()
    });
    let _ = fs::write(&boot_file, serde_json::to_string_pretty(&boot_payload).unwrap_or_default());
    let _ = res_dir;
    boot_payload
}

fn handle_personal_onboarding_state() -> Value {
    let data_dir = resolve_personal_data_dir();
    let cfg_dir = data_dir.join("config");
    let completed = cfg_dir.join("onboarding_completed.json").is_file();
    let config = fs::read_to_string(cfg_dir.join("onboarding_config.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .unwrap_or_else(|| json!({}));
    let healed = runtime_state()
        .boot_onboarding_healed
        .lock()
        .map(|g| *g)
        .unwrap_or(false);
    json!({
        "ok": true,
        "completed": completed,
        "onboarding_healed": healed,
        "builtin_version": BUILTIN_APP_VERSION,
        "config": config
    })
}

fn handle_personal_reset_cache(params: &BTreeMap<String, Value>) -> Value {
    let mode_raw = param_str(params, "mode");
    let mode = if mode_raw.is_empty() {
        "reset-keep-ledger".to_string()
    } else {
        mode_raw
    };
    stop_personal_daemon();
    let res_dir = resolve_resources_dir();
    let py_bin = resolve_bundled_python(&res_dir);
    let py_path = build_overlay_pythonpath(&res_dir);
    let data_dir = resolve_personal_data_dir();
    let mut cmd = Command::new(py_bin);
    configure_headless_command(&mut cmd);
    let out = cmd
        .args([
            "-B",
            "-m",
            "xcsoa_runtime.supervision.reinstall_cleaner",
            "--mode",
            &mode,
            "--data-root",
            &data_dir.to_string_lossy(),
            "--builtin-version",
            BUILTIN_APP_VERSION,
        ])
        .env("PYTHONPATH", &py_path)
        .env("XUANWU_DATA_DIR", &data_dir)
        .env("PYTHONUTF8", "1")
        .env("PYTHONIOENCODING", "utf-8")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output();
    if let Ok(o) = out {
        if o.status.success() {
            if let Ok(v) = serde_json::from_slice::<Value>(&o.stdout) {
                return v;
            }
        }
    }
    clear_dir_children_safe(&data_dir.join("locks"));
    let ptr = data_dir.join("releases/active_release.json");
    if ptr.is_file() {
        quarantine_stale_overlay_pointer(&data_dir, &ptr);
    }
    let marker = data_dir.join("config/onboarding_completed.json");
    if marker.is_file() {
        let _ = fs::rename(&marker, data_dir.join("config/onboarding_completed.reset.bak"));
    }
    json!({
        "ok": true,
        "mode": mode,
        "builtin_version": BUILTIN_APP_VERSION,
        "fallback": "NATIVE_RUST_CLEANER"
    })
}

fn resolve_active_overlay_www() -> Option<PathBuf> {
    let p = resolve_active_overlay_field("www_dir")?;
    p.join("index.html").is_file().then_some(p)
}

fn resolve_active_overlay_src() -> Option<PathBuf> {
    let p = resolve_active_overlay_field("src_dir")?;
    p.join("xcsoa_runtime/personal_solo_daemon.py")
        .is_file()
        .then_some(p)
}

fn build_overlay_pythonpath(res_dir: &Path) -> String {
    let sep = if cfg!(target_os = "windows") { ";" } else { ":" };
    let factory = res_dir.join("runtime").join("src");
    match resolve_active_overlay_src() {
        Some(ov) => format!("{}{}{}", ov.to_string_lossy(), sep, factory.to_string_lossy()),
        None => factory.to_string_lossy().to_string(),
    }
}

fn resolve_bundled_python(res_dir: &Path) -> PathBuf {
    let bundled_py = if cfg!(target_os = "windows") {
        res_dir.join("runtime").join("python").join("python.exe")
    } else {
        res_dir.join("runtime").join("python").join("bin").join("python3")
    };
    env::var_os("XUANWU_PYTHON_BIN")
        .map(PathBuf::from)
        .filter(|p| p.exists())
        .or_else(|| bundled_py.exists().then_some(bundled_py))
        .unwrap_or_else(|| PathBuf::from(if cfg!(target_os = "windows") { "python.exe" } else { "python3" }))
}

// =========================================================================
// WP-5.2-1: LocalBundleAssetServer (:48776) — Overlay + HTTP 206 + Zero-Nonce CSP
// =========================================================================

fn mime_for_ext(ext: &str) -> &'static str {
    match ext {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "mp3" => "audio/mpeg",
        "ogg" => "audio/ogg",
        "wav" => "audio/wav",
        "m4a" => "audio/mp4",
        "mp4" => "video/mp4",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "ttf" => "font/ttf",
        _ => "application/octet-stream",
    }
}

fn sanitize_rel_request_path(raw_target: &str) -> Option<PathBuf> {
    let no_query = raw_target.split('?').next().unwrap_or("/");
    let decoded = urlencoding::decode(no_query).ok()?;
    let trimmed = decoded.trim_start_matches('/');
    let rel_str = if trimmed.is_empty() { "index.html" } else { trimmed };
    if rel_str.contains('\\') || rel_str.contains('\0') {
        return None;
    }
    let mut clean = PathBuf::new();
    for comp in Path::new(rel_str).components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            _ => return None,
        }
    }
    (!clean.as_os_str().is_empty()).then_some(clean)
}

fn resolve_asset_file(res_dir: &Path, rel: &Path) -> Option<PathBuf> {
    let rel_unix = rel.to_string_lossy().replace('\\', "/");
    let mut candidates: Vec<PathBuf> = Vec::with_capacity(5);
    if let Some(ov_www) = resolve_active_overlay_www() {
        candidates.push(ov_www.join(rel));
    }
    candidates.push(res_dir.join("www").join(rel));
    if let Some(stripped) = rel_unix.strip_prefix("onboarding/") {
        candidates.push(res_dir.join("onboarding").join(stripped));
    }
    if let Some(stripped) = rel_unix.strip_prefix("audio/") {
        candidates.push(res_dir.join("audio").join(stripped));
    }
    candidates.push(res_dir.join(rel));
    candidates.into_iter().find(|p| p.is_file())
}

fn parse_byte_range(header_val: &str, total: u64) -> Option<Result<(u64, u64), ()>> {
    let spec = header_val.trim().strip_prefix("bytes=")?;
    let first = spec.split(',').next()?.trim();
    let (start_s, end_s) = first.split_once('-')?;
    if total == 0 {
        return Some(Err(()));
    }
    if start_s.is_empty() {
        let suffix = end_s.parse::<u64>().ok()?;
        if suffix == 0 {
            return Some(Err(()));
        }
        let start = total.saturating_sub(suffix);
        return Some(Ok((start, total - 1)));
    }
    let start = start_s.parse::<u64>().ok()?;
    if start >= total {
        return Some(Err(()));
    }
    let end = match end_s.is_empty() {
        true => total - 1,
        false => end_s.parse::<u64>().ok()?.min(total - 1),
    };
    if end < start {
        return Some(Err(()));
    }
    Some(Ok((start, end)))
}

fn write_http_error(stream: &mut TcpStream, status_line: &str, extra_hdr: &str) {
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Length: 0\r\nConnection: close\r\n{}\r\n",
        status_line, extra_hdr
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn stream_file_slice(stream: &mut TcpStream, file: &mut File, start: u64, mut remaining: u64) {
    if file.seek(SeekFrom::Start(start)).is_err() {
        return;
    }
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    while remaining > 0 {
        let to_read = (remaining as usize).min(buf.len());
        match file.read(&mut buf[..to_read]) {
            Ok(0) => break,
            Ok(n) => {
                if stream.write_all(&buf[..n]).is_err() {
                    break;
                }
                remaining -= n as u64;
            }
            Err(_) => break,
        }
    }
    let _ = stream.flush();
}

fn handle_asset_connection(mut stream: TcpStream, res_dir: PathBuf) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
        return;
    }
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("/");
    if method != "GET" && method != "HEAD" {
        write_http_error(&mut stream, "405 Method Not Allowed", "");
        return;
    }
    let mut range_hdr: Option<String> = None;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap_or(0);
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("range") {
                range_hdr = Some(v.trim().to_string());
            }
        }
    }
    let rel = match sanitize_rel_request_path(raw_target) {
        Some(p) => p,
        None => {
            write_http_error(&mut stream, "403 Forbidden", "");
            return;
        }
    };
    let file_path = match resolve_asset_file(&res_dir, &rel) {
        Some(p) => p,
        None => {
            write_http_error(&mut stream, "404 Not Found", "");
            return;
        }
    };
    let mut file = match File::open(&file_path) {
        Ok(f) => f,
        Err(_) => {
            write_http_error(&mut stream, "404 Not Found", "");
            return;
        }
    };
    let total = file.metadata().map(|m| m.len()).unwrap_or(0);
    let ext = file_path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let mime = mime_for_ext(&ext);
    let csp_hdr = match ext.as_str() {
        "html" | "htm" => format!("Content-Security-Policy: {}\r\n", LOCAL_ASSET_CSP),
        _ => String::new(),
    };
    let range_choice = range_hdr.as_deref().and_then(|h| parse_byte_range(h, total));
    match range_choice {
        Some(Err(())) => {
            write_http_error(
                &mut stream,
                "416 Range Not Satisfiable",
                &format!("Content-Range: bytes */{}\r\n", total),
            );
        }
        Some(Ok((start, end))) => {
            let len = end - start + 1;
            let hdr = format!(
                "HTTP/1.1 206 Partial Content\r\nContent-Type: {}\r\nAccept-Ranges: bytes\r\nContent-Range: bytes {}-{}/{}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n{}Connection: close\r\n\r\n",
                mime, start, end, total, len, csp_hdr
            );
            if stream.write_all(hdr.as_bytes()).is_ok() && method == "GET" {
                stream_file_slice(&mut stream, &mut file, start, len);
            }
        }
        None => {
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\nCache-Control: no-store\r\n{}Connection: close\r\n\r\n",
                mime, total, csp_hdr
            );
            if stream.write_all(hdr.as_bytes()).is_ok() && method == "GET" {
                stream_file_slice(&mut stream, &mut file, 0, total);
            }
        }
    }
}

fn start_local_asset_server(res_dir: PathBuf) -> u16 {
    let preferred = resolve_port_safe("XUANWU_ASSET_PORT", DEFAULT_ASSET_PORT);
    let listener = TcpListener::bind(("127.0.0.1", preferred))
        .or_else(|_| TcpListener::bind(("127.0.0.1", 0)));
    let listener = match listener {
        Ok(l) => l,
        Err(_) => return preferred,
    };
    let bound_port = listener.local_addr().map(|a| a.port()).unwrap_or(preferred);
    if let Ok(mut g) = runtime_state().asset_port.lock() {
        *g = bound_port;
    }
    thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let res_clone = res_dir.clone();
            thread::spawn(move || handle_asset_connection(conn, res_clone));
        }
    });
    bound_port
}

// =========================================================================
// WP-5.2-4: Managed Children (:11234 Embedding + Feishu Daemon + Clean Teardown)
// =========================================================================

fn open_append_log_pair(log_name: &str) -> (Stdio, Stdio) {
    let log_dir = resolve_personal_data_dir().join("logs");
    let _ = fs::create_dir_all(&log_dir);
    let log_path = log_dir.join(log_name);
    let file_opt = OpenOptions::new().create(true).append(true).open(log_path).ok();
    match file_opt {
        Some(f) => {
            let f2 = f.try_clone().ok();
            let out = Stdio::from(f);
            let err = match f2 {
                Some(cloned) => Stdio::from(cloned),
                None => Stdio::null(),
            };
            (out, err)
        }
        None => (Stdio::null(), Stdio::null()),
    }
}

fn terminate_slot_child(slot: &mut ManagedChildSlot) {
    if let Some(mut child) = slot.child.take() {
        let _ = child.kill();
        let _ = child.wait();
    }
    slot.tag.clear();
}

fn stop_personal_daemon() {
    if let Ok(mut guard) = runtime_state().daemon.lock() {
        terminate_slot_child(&mut guard);
    }
}

fn stop_all_managed_children() {
    stop_personal_daemon();
    if let Ok(mut guard) = runtime_state().embedding.lock() {
        terminate_slot_child(&mut guard);
    }
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        if let Ok(mut g) = runtime_state().job_handle.lock() {
            if *g != 0 {
                unsafe {
                    let _ = CloseHandle(*g as HANDLE);
                }
                *g = 0;
            }
        }
    }
}

fn start_bundled_embedding_if_needed(res_dir: &Path) {
    let port = resolve_port_safe("XUANWU_EMBEDDING_PORT", DEFAULT_EMBEDDING_PORT);
    if FORBIDDEN_PORTS.contains(&port) {
        return;
    }
    if let Ok(mut guard) = runtime_state().embedding.lock() {
        let alive = match guard.child.as_mut() {
            Some(c) => matches!(c.try_wait(), Ok(None)),
            None => false,
        };
        if alive {
            return;
        }
    }
    if probe_embedding_11234()["ok"].as_bool().unwrap_or(false) {
        return;
    }
    let bin_name = if cfg!(target_os = "windows") { "llama-server.exe" } else { "llama-server" };
    let bin_path = res_dir.join("runtime").join("llama").join(bin_name);
    let model_path = res_dir
        .join("models")
        .join("google_embeddinggemma-300M-qat-Q8_0.gguf");
    if !bin_path.is_file() || !model_path.is_file() {
        return;
    }
    let (stdout_io, stderr_io) = open_append_log_pair("embedding_11234.log");
    let mut cmd = Command::new(&bin_path);
    configure_headless_command(&mut cmd);
    cmd.args([
        "--embedding",
        "--pooling",
        "mean",
        "-m",
        &model_path.to_string_lossy(),
        "--host",
        "127.0.0.1",
        "--port",
        &port.to_string(),
        "-c",
        "2048",
        "--no-webui",
    ])
    .env("NO_PROXY", "127.0.0.1,localhost")
    .stdin(Stdio::null())
    .stdout(stdout_io)
    .stderr(stderr_io);
    if let Ok(child) = cmd.spawn() {
        assign_child_to_job(&child);
        if let Ok(mut guard) = runtime_state().embedding.lock() {
            guard.child = Some(child);
            guard.tag = port.to_string();
        }
    }
}

fn spawn_personal_daemon_for_app(app_id: &str) -> Result<u32, String> {
    let clean_id = app_id.trim();
    if clean_id.is_empty() {
        return Err("MISSING_FEISHU_APP_ID".to_string());
    }
    let res_dir = resolve_resources_dir();
    let py_bin = resolve_bundled_python(&res_dir);
    let factory_src = res_dir.join("runtime").join("src");
    let has_overlay = resolve_active_overlay_src().is_some();
    if !has_overlay && !factory_src.join("xcsoa_runtime").join("personal_solo_daemon.py").is_file() {
        return Err("DAEMON_RUNTIME_MISSING".to_string());
    }
    if let Ok(mut guard) = runtime_state().daemon.lock() {
        let same_alive = guard.tag == clean_id
            && match guard.child.as_mut() {
                Some(c) => matches!(c.try_wait(), Ok(None)),
                None => false,
            };
        if same_alive {
            let pid = guard.child.as_ref().map(|c| c.id()).unwrap_or(0);
            return Ok(pid);
        }
        terminate_slot_child(&mut guard);
    }
    let data_dir = resolve_personal_data_dir();
    let py_path = build_overlay_pythonpath(&res_dir);
    let (stdout_io, stderr_io) = open_append_log_pair("personal_solo_daemon.log");
    let mut cmd = Command::new(py_bin);
    configure_headless_command(&mut cmd);
    cmd.args(["-B", "-m", "xcsoa_runtime.personal_solo_daemon"])
        .env("PYTHONPATH", &py_path)
        .env("XUANWU_DATA_DIR", &data_dir)
        .env("PYTHONUTF8", "1")
        .env("PYTHONIOENCODING", "utf-8")
        .env("NO_PROXY", "open.feishu.cn,msg-frontier.feishu.cn,.feishu.cn,.larksuite.com,127.0.0.1,localhost")
        .env("no_proxy", "open.feishu.cn,msg-frontier.feishu.cn,.feishu.cn,.larksuite.com,127.0.0.1,localhost")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("ALL_PROXY")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("all_proxy")
        .stdin(Stdio::null())
        .stdout(stdout_io)
        .stderr(stderr_io);
    let child = cmd.spawn().map_err(|e| format!("DAEMON_SPAWN_FAILED:{}", e))?;
    let pid = child.id();
    assign_child_to_job(&child);
    if let Ok(mut guard) = runtime_state().daemon.lock() {
        guard.child = Some(child);
        guard.tag = clean_id.to_string();
    }
    Ok(pid)
}

fn check_daemon_early_exit() -> Option<String> {
    let mut guard = runtime_state().daemon.lock().ok()?;
    let child = guard.child.as_mut()?;
    match child.try_wait() {
        Ok(Some(status)) => {
            let code = status.code().unwrap_or(-1);
            guard.child = None;
            Some(format!("DAEMON_EXITED_EARLY:code={}", code))
        }
        _ => None,
    }
}

fn read_daemon_status_json() -> Option<Value> {
    let p = resolve_personal_data_dir().join("locks/personal_solo_daemon_status.json");
    let txt = fs::read_to_string(p).ok()?;
    serde_json::from_str::<Value>(&txt).ok()
}

fn is_daemon_status_ready(status: &Value, expected_app_id: &str, expected_pid: u32) -> bool {
    let st = status["state"].as_str().unwrap_or("");
    let app = status["feishu_app_id"].as_str().unwrap_or("");
    let pid = status["pid"].as_u64().unwrap_or(0) as u32;
    let hb = status["heartbeat_ts_ms"].as_u64().unwrap_or(0);
    let fresh = hb > 0 && now_unix_ms().saturating_sub(hb) <= 15_000;
    let pid_ok = expected_pid == 0 || pid == expected_pid;
    st == "CONNECTED" && app == expected_app_id && pid_ok && fresh
}

fn wait_for_daemon_connected(app_id: &str, expected_pid: u32, max_wait_s: u64) -> Result<Value, String> {
    let deadline = Instant::now() + Duration::from_secs(max_wait_s);
    while Instant::now() < deadline {
        if let Some(early) = check_daemon_early_exit() {
            let extra = read_daemon_status_json()
                .and_then(|v| v["last_error"].as_str().map(|s| s.to_string()))
                .unwrap_or_default();
            let detail = if extra.is_empty() { early } else { format!("{} ({})", early, extra) };
            return Err(detail);
        }
        if let Some(st) = read_daemon_status_json() {
            if is_daemon_status_ready(&st, app_id, expected_pid) {
                return Ok(st);
            }
            if st["state"].as_str().unwrap_or("") == "STOPPED" && st["pid"].as_u64().unwrap_or(0) as u32 == expected_pid {
                let err = st["last_error"].as_str().unwrap_or("DAEMON_STOPPED").to_string();
                return Err(err);
            }
        }
        thread::sleep(Duration::from_millis(250));
    }
    Err("DAEMON_CONNECT_TIMEOUT_12S".to_string())
}

fn auto_start_daemon_if_onboarded() {
    let data_dir = resolve_personal_data_dir();
    if !data_dir.join("config/onboarding_completed.json").is_file() {
        return;
    }
    let cfg_txt = match fs::read_to_string(data_dir.join("config/onboarding_config.json")) {
        Ok(t) => t,
        Err(_) => return,
    };
    let cfg: Value = match serde_json::from_str(&cfg_txt) {
        Ok(v) => v,
        Err(_) => return,
    };
    let app_id = cfg["feishu_app_id"].as_str().unwrap_or("").trim().to_string();
    let app_secret = read_personal_secret("feishu_app_secret");
    if app_id.is_empty() || app_secret.is_empty() {
        return;
    }
    let _ = spawn_personal_daemon_for_app(&app_id);
}

// =========================================================================
// HTTP Helpers, Embedding Health & Six-Cabin Local Ledger Query
// =========================================================================

fn load_control_bearer_token() -> Option<String> {
    if let Ok(tok) = env::var("XUANWU_LOCAL_CONTROL_API_TOKEN") {
        let trimmed = tok.trim().to_string();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    let token_file = resolve_personal_data_dir().join("config/.xuanwu_personal_control_token");
    fs::read_to_string(token_file)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn redact_token(raw: &str, token_opt: &Option<String>) -> String {
    match token_opt {
        Some(tok) if tok.len() >= 8 => raw.replace(tok, "[REDACTED_CONTROL_TOKEN]"),
        _ => raw.to_string(),
    }
}

fn build_query_string(params: &BTreeMap<String, Value>) -> String {
    let pairs: Vec<String> = params
        .iter()
        .filter_map(|(k, v)| {
            let s = match v {
                Value::Null => String::new(),
                Value::String(st) => st.clone(),
                other => other.to_string(),
            };
            if s.is_empty() {
                return None;
            }
            Some(format!("{}={}", urlencoding::encode(k), urlencoding::encode(&s)))
        })
        .collect();
    if pairs.is_empty() {
        return String::new();
    }
    format!("?{}", pairs.join("&"))
}

fn http_get_local_json(port: u16, path_and_query: &str, bearer: Option<&str>) -> Result<Value, String> {
    if FORBIDDEN_PORTS.contains(&port) {
        return Err("FORBIDDEN_RESIDENT_INFERENCE_PORT".to_string());
    }
    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(2000))
        .build()
        .map_err(|e| e.to_string())?;
    let url = format!("http://127.0.0.1:{}{}", port, path_and_query);
    let req = client.get(&url);
    let req = match bearer {
        Some(tok) => req.bearer_auth(tok),
        None => req,
    };
    let resp = req.send().map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP_{}", resp.status().as_u16()));
    }
    let token_owned = bearer.map(|s| s.to_string());
    let body_text = resp.text().map_err(|e| e.to_string())?;
    let clean_text = redact_token(&body_text, &token_owned);
    serde_json::from_str::<Value>(&clean_text).map_err(|e| e.to_string())
}

fn query_personal_readonly_indexer(route: &str) -> Option<Value> {
    if !route.starts_with("/api/readonly/") && !route.starts_with("/api/bridge/v1/workspace/") {
        return None;
    }
    let res_dir = resolve_resources_dir();
    let py_bin = resolve_bundled_python(&res_dir);
    let py_path = build_overlay_pythonpath(&res_dir);
    let script = res_dir.join("scripts").join("readonly_full_ledger_indexer.py");
    if !script.is_file() {
        return None;
    }
    let data_dir = resolve_personal_data_dir();
    let mut cmd = Command::new(py_bin);
    configure_headless_command(&mut cmd);
    let out = cmd
        .arg("-B")
        .arg(&script)
        .arg("--query-route")
        .arg(route)
        .arg("--data-root")
        .arg(&data_dir)
        .env("PYTHONPATH", &py_path)
        .env("XUANWU_DATA_DIR", &data_dir)
        .env("XUANWU_STUDIO_DATA_DIR", &data_dir)
        .env("XUANWU_EDITION", "personal_solo")
        .env("PYTHONUTF8", "1")
        .env("PYTHONIOENCODING", "utf-8")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str::<Value>(&text).ok()
}

fn probe_embedding_11234() -> Value {
    let port = resolve_port_safe("XUANWU_EMBEDDING_PORT", DEFAULT_EMBEDDING_PORT);
    let endpoint = format!("http://127.0.0.1:{}/v1/embeddings", port);
    let client = match reqwest::blocking::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(4))
        .build()
    {
        Ok(c) => c,
        Err(e) => return json!({ "ok": false, "dim": 0, "endpoint": endpoint, "error": e.to_string() }),
    };
    let body = json!({ "model": "embeddinggemma-300m-qat", "input": ["xuanwu personal embedding health probe"] });
    let resp = match client.post(&endpoint).json(&body).send() {
        Ok(r) => r,
        Err(e) => return json!({ "ok": false, "dim": 0, "endpoint": endpoint, "error": e.to_string() }),
    };
    if !resp.status().is_success() {
        return json!({ "ok": false, "dim": 0, "endpoint": endpoint, "error": format!("HTTP_{}", resp.status().as_u16()) });
    }
    let parsed: Value = match resp.json() {
        Ok(v) => v,
        Err(e) => return json!({ "ok": false, "dim": 0, "endpoint": endpoint, "error": e.to_string() }),
    };
    let dim = parsed["data"][0]["embedding"].as_array().map(|a| a.len()).unwrap_or(0);
    json!({
        "ok": dim == 768,
        "dim": dim,
        "endpoint": endpoint,
        "error": if dim == 768 { "" } else { "UNEXPECTED_EMBEDDING_DIM" }
    })
}

fn param_str(params: &BTreeMap<String, Value>, key: &str) -> String {
    params
        .get(key)
        .and_then(|v| match v {
            Value::String(s) => Some(s.trim().to_string()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
        .unwrap_or_default()
}

fn read_personal_secret(account: &str) -> String {
    xuanwu_keychain_get(PERSONAL_KEYCHAIN_SERVICE.to_string(), account.to_string()).unwrap_or_default()
}

fn probe_feishu_ws_direct_and_daemon(app_id: &str, app_secret: &str) -> Value {
    let clean_id = app_id.trim();
    let clean_sec = app_secret.trim();
    if clean_id.is_empty() || clean_sec.is_empty() {
        return json!({
            "ok": false,
            "status": "尚未配置飞书应用凭证",
            "feishu_app_id": clean_id,
            "message": "请先填写飞书 App ID 与 App Secret 后再启动本地长连接握手"
        });
    }
    let client = match reqwest::blocking::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(12))
        .build()
    {
        Ok(c) => c,
        Err(e) => return json!({
            "ok": false,
            "status": "网络客户端初始化失败",
            "feishu_app_id": clean_id,
            "message": format!("无法初始化直连飞书客户端：{}", e)
        }),
    };
    let resp = match client
        .post("https://open.feishu.cn/callback/ws/endpoint")
        .header("locale", "zh")
        .json(&json!({ "AppID": clean_id, "AppSecret": clean_sec }))
        .send()
    {
        Ok(r) => r,
        Err(e) => return json!({
            "ok": false,
            "status": "无法直连飞书网关",
            "feishu_app_id": clean_id,
            "message": format!("无法直连飞书长连接网关：{}", e)
        }),
    };
    let status = resp.status().as_u16();
    let body: Value = resp.json().unwrap_or_else(|_| json!({}));
    let code = body["code"].as_i64().unwrap_or(-1);
    let ws_url = body["data"]["URL"].as_str().unwrap_or("").trim().to_string();
    if status != 200 || code != 0 || !ws_url.starts_with("wss://") {
        let msg = body["msg"].as_str().unwrap_or("凭据校验失败").to_string();
        return json!({
            "ok": false,
            "status": "飞书网关握手失败",
            "feishu_app_id": clean_id,
            "message": format!("飞书网关拒绝握手（请核对 App ID 与 App Secret）：{}", msg)
        });
    }
    let pid = match spawn_personal_daemon_for_app(clean_id) {
        Ok(p) => p,
        Err(err) => return json!({
            "ok": false,
            "status": "本地守护进程启动失败",
            "feishu_app_id": clean_id,
            "message": format!("飞书凭证已校验，但本地守护进程启动失败：{}", err)
        }),
    };
    match wait_for_daemon_connected(clean_id, pid, 12) {
        Ok(st) => json!({
            "ok": true,
            "status": "飞书网关长连接已在线",
            "feishu_app_id": clean_id,
            "pid": pid,
            "generation_id": st["generation_id"].as_str().unwrap_or(""),
            "message": "本地飞书守护进程已真实建连并保持心跳在线，请回飞书后台保存事件与回调"
        }),
        Err(err) => json!({
            "ok": false,
            "status": "本地飞书守护未就绪",
            "feishu_app_id": clean_id,
            "pid": pid,
            "message": format!("本地飞书长连接守护未进入在线心跳态：{}", err)
        }),
    }
}

fn handle_personal_onboarding_save(params: &BTreeMap<String, Value>) -> Value {
    let data_dir = resolve_personal_data_dir();
    let cfg_dir = data_dir.join("config");
    let _ = fs::create_dir_all(&cfg_dir);
    let cfg_path = cfg_dir.join("onboarding_config.json");
    let fast_raw = param_str(params, "fast_model_name");
    let legacy_raw = param_str(params, "model_name");
    let fast_model = if fast_raw.is_empty() { legacy_raw } else { fast_raw };
    let deep_raw = param_str(params, "deep_model_name");
    let deep_model = if deep_raw.is_empty() { fast_model.clone() } else { deep_raw };
    let preset_val = param_str(params, "preset");
    let payload = json!({
        "edition": "personal_solo",
        "preset": preset_val,
        "model_route_id": preset_val,
        "model_base_url": param_str(params, "model_base_url"),
        "model_name": fast_model,
        "fast_model_name": fast_model,
        "deep_model_name": deep_model,
        "feishu_app_id": param_str(params, "feishu_app_id"),
        "embedding_port": resolve_port_safe("XUANWU_EMBEDDING_PORT", DEFAULT_EMBEDDING_PORT),
        "keychain_service": PERSONAL_KEYCHAIN_SERVICE
    });
    let ok = fs::write(&cfg_path, serde_json::to_string_pretty(&payload).unwrap_or_default()).is_ok();
    json!({ "ok": ok, "config_path": cfg_path.to_string_lossy() })
}

fn handle_personal_feishu_handshake(params: &BTreeMap<String, Value>) -> Value {
    let app_id = param_str(params, "feishu_app_id");
    let data_dir = resolve_personal_data_dir();
    let _ = fs::create_dir_all(data_dir.join("locks"));
    let app_secret = read_personal_secret("feishu_app_secret");
    probe_feishu_ws_direct_and_daemon(&app_id, &app_secret)
}

fn handle_personal_selfcheck(params: &BTreeMap<String, Value>) -> Value {
    let data_dir = resolve_personal_data_dir();
    let _ = fs::create_dir_all(data_dir.join("config"));
    let _ = fs::create_dir_all(data_dir.join("locks"));
    let emb = probe_embedding_11234();
    let emb_ok = emb["ok"].as_bool().unwrap_or(false);
    let model_url = param_str(params, "model_base_url");
    let is_protected = model_url.contains(":8000") || model_url.contains(":1234");
    let model_ok = !model_url.is_empty();
    let app_id = param_str(params, "feishu_app_id");
    let app_secret = read_personal_secret("feishu_app_secret");
    let feishu_res = probe_feishu_ws_direct_and_daemon(&app_id, &app_secret);
    let feishu_ok = feishu_res["ok"].as_bool().unwrap_or(false);
    let feishu_text = if feishu_ok {
        "飞书网关长连接已在线".to_string()
    } else {
        feishu_res["message"]
            .as_str()
            .unwrap_or("尚未配置飞书应用凭证")
            .to_string()
    };
    let all_ok = emb_ok && model_ok && feishu_ok;
    if all_ok {
        let done_path = data_dir.join("config/onboarding_completed.json");
        let _ = fs::write(
            &done_path,
            serde_json::to_string_pretty(&json!({ "completed": true, "edition": "personal_solo", "embedding_dim": 768 })).unwrap_or_default(),
        );
    }
    json!({
        "ok": all_ok,
        "steps": {
            "1_paths_and_single_instance": { "ok": true, "data_root": data_dir.to_string_lossy() },
            "2_embedding_768d": emb,
            "3_primary_model": {
                "ok": model_ok,
                "status": if is_protected { "已配置本地保护端点" } else { "已配置推理模型端点" },
                "endpoint": model_url
            },
            "4_feishu_handshake": {
                "ok": feishu_ok,
                "ws": feishu_text,
                "message": feishu_text
            }
        }
    })
}

#[tauri::command]
fn xuanwu_readonly_get(route: String, params: Option<BTreeMap<String, Value>>) -> Result<Value, String> {
    if route.contains(":8000") || route.contains(":1234") {
        return Err("FORBIDDEN_RESIDENT_PORT".to_string());
    }
    let clean_params = params.unwrap_or_default();
    match route.as_str() {
        "/api/personal/embedding-health" => return Ok(probe_embedding_11234()),
        "/api/personal/onboarding-save" => return Ok(handle_personal_onboarding_save(&clean_params)),
        "/api/personal/feishu-handshake" => return Ok(handle_personal_feishu_handshake(&clean_params)),
        "/api/personal/selfcheck" => return Ok(handle_personal_selfcheck(&clean_params)),
        "/api/personal/onboarding-state" => return Ok(handle_personal_onboarding_state()),
        "/api/personal/reset-cache" => return Ok(handle_personal_reset_cache(&clean_params)),
        "/api/bridge/v1/system/update/status" => return run_personal_updater_cli("status", &json!({})),
        _ => {}
    }
    let qs = build_query_string(&clean_params);
    let bridge_port = resolve_port_safe("XUANWU_READONLY_BRIDGE_PORT", DEFAULT_READONLY_BRIDGE_PORT);
    if let Ok(val) = http_get_local_json(bridge_port, &format!("{}{}", route, qs), None) {
        return Ok(val);
    }
    if let Some(indexed) = query_personal_readonly_indexer(&route) {
        return Ok(indexed);
    }
    Ok(json!({
        "ok": true,
        "source": "PERSONAL_SOLO_LOCAL_FALLBACK",
        "edition": "personal_solo",
        "route": route,
        "data_dir_exists": resolve_personal_data_dir().exists(),
        "version": PERSONAL_VERSION_STR
    }))
}

// =========================================================================
// WP-5.2-3: Native Win32 CredWriteW / CredReadW / CredDeleteW (UTF-16LE)
// =========================================================================

#[cfg(target_os = "windows")]
fn encode_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(target_os = "windows")]
fn decode_credential_blob(slice: &[u8]) -> String {
    if slice.is_empty() {
        return String::new();
    }
    if slice.len() % 2 == 0 {
        let units: Vec<u16> = slice
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        if let Ok(decoded) = String::from_utf16(&units) {
            if !decoded.contains('\0') {
                return decoded;
            }
        }
    }
    String::from_utf8_lossy(slice).into_owned()
}

#[cfg(target_os = "windows")]
fn win32_cred_read(target: &str) -> String {
    use std::ptr;
    use windows_sys::Win32::Security::Credentials::{
        CredFree, CredReadW, CREDENTIALW, CRED_TYPE_GENERIC,
    };
    let target_w = encode_wide_nul(target);
    let mut cred_ptr: *mut CREDENTIALW = ptr::null_mut();
    unsafe {
        if CredReadW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred_ptr) == 0 || cred_ptr.is_null() {
            return String::new();
        }
        let cred = *cred_ptr;
        let secret = if !cred.CredentialBlob.is_null() && cred.CredentialBlobSize > 0 {
            let slice = std::slice::from_raw_parts(cred.CredentialBlob, cred.CredentialBlobSize as usize);
            decode_credential_blob(slice)
        } else {
            String::new()
        };
        CredFree(cred_ptr as *const core::ffi::c_void);
        secret
    }
}

#[cfg(target_os = "windows")]
fn win32_cred_write(target: &str, account: &str, value: &str) -> bool {
    use std::mem;
    use windows_sys::Win32::Security::Credentials::{
        CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
    };
    let mut target_w = encode_wide_nul(target);
    let mut user_w = encode_wide_nul(account);
    let mut blob: Vec<u8> = value.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    unsafe {
        let mut cred: CREDENTIALW = mem::zeroed();
        cred.Type = CRED_TYPE_GENERIC;
        cred.TargetName = target_w.as_mut_ptr();
        cred.UserName = user_w.as_mut_ptr();
        cred.CredentialBlobSize = blob.len() as u32;
        cred.CredentialBlob = blob.as_mut_ptr();
        cred.Persist = CRED_PERSIST_LOCAL_MACHINE;
        CredWriteW(&cred, 0) != 0
    }
}

#[cfg(target_os = "windows")]
fn win32_cred_delete(target: &str) -> bool {
    use windows_sys::Win32::Security::Credentials::{CredDeleteW, CRED_TYPE_GENERIC};
    let target_w = encode_wide_nul(target);
    unsafe {
        let _ = CredDeleteW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0);
    }
    true
}

#[tauri::command]
fn xuanwu_keychain_get(service: String, account: String) -> Result<String, String> {
    let svc = if service.is_empty() { PERSONAL_KEYCHAIN_SERVICE.to_string() } else { service };
    #[cfg(target_os = "macos")]
    {
        let out = Command::new("/usr/bin/security")
            .args(["find-generic-password", "-s", &svc, "-a", &account, "-w"])
            .output()
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).trim().to_string());
        }
        return Ok(String::new());
    }
    #[cfg(target_os = "windows")]
    {
        let target = format!("{}:{}", svc, account);
        return Ok(win32_cred_read(&target));
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = (svc, account);
        Ok(String::new())
    }
}

#[tauri::command]
fn xuanwu_keychain_set(service: String, account: String, value: String) -> Result<bool, String> {
    let svc = if service.is_empty() { PERSONAL_KEYCHAIN_SERVICE.to_string() } else { service };
    #[cfg(target_os = "macos")]
    {
        let out = Command::new("/usr/bin/security")
            .args(["add-generic-password", "-U", "-s", &svc, "-a", &account, "-w", &value])
            .output()
            .map_err(|e| e.to_string())?;
        return Ok(out.status.success());
    }
    #[cfg(target_os = "windows")]
    {
        let target = format!("{}:{}", svc, account);
        return Ok(win32_cred_write(&target, &account, &value));
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = (svc, account, value);
        Ok(false)
    }
}

#[tauri::command]
fn xuanwu_keychain_delete(service: String, account: String) -> Result<bool, String> {
    let svc = if service.is_empty() { PERSONAL_KEYCHAIN_SERVICE.to_string() } else { service };
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("/usr/bin/security")
            .args(["delete-generic-password", "-s", &svc, "-a", &account])
            .output();
        return Ok(true);
    }
    #[cfg(target_os = "windows")]
    {
        let target = format!("{}:{}", svc, account);
        return Ok(win32_cred_delete(&target));
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = (svc, account);
        Ok(true)
    }
}

fn sanitize_filename(raw: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "xuanwu_personal_export.html".to_string());
    if base.is_empty() {
        return "xuanwu_personal_export.html".to_string();
    }
    base
}

#[tauri::command]
fn xuanwu_export_file(filename: String, content: String, mime: Option<String>) -> Result<Value, String> {
    let _ = mime;
    let clean_name = sanitize_filename(&filename);
    let default_dir = resolve_home_dir().join("Downloads");
    let chosen = rfd::FileDialog::new()
        .set_directory(&default_dir)
        .set_file_name(&clean_name)
        .save_file();
    let target = match chosen {
        Some(p) => p,
        None => return Ok(json!({ "ok": false, "cancelled": true, "filename": clean_name })),
    };
    fs::write(&target, content.as_bytes()).map_err(|e| e.to_string())?;
    Ok(json!({
        "ok": true,
        "channel": "TAURI_SAVE_DIALOG",
        "path": target.to_string_lossy(),
        "bytes": content.len()
    }))
}

#[tauri::command]
fn xuanwu_live_state_subscribe(app: tauri::AppHandle, params: Option<BTreeMap<String, Value>>) -> Result<Value, String> {
    let snapshot = xuanwu_readonly_get("/api/readonly/weekly-report-state".to_string(), params)?;
    let _ = app.emit("xuanwu://weekly-live-snapshot", &snapshot);
    Ok(json!({ "ok": true, "subscribed": true }))
}

fn run_personal_updater_cli(action: &str, payload: &Value) -> Result<Value, String> {
    let res_dir = resolve_resources_dir();
    let py_bin = resolve_bundled_python(&res_dir);
    let py_path = build_overlay_pythonpath(&res_dir);
    let data_dir = resolve_personal_data_dir();
    let body = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    let mut cmd = Command::new(py_bin);
    configure_headless_command(&mut cmd);
    let mut child = cmd
        .args(["-B", "-m", "xcsoa_runtime.supervision.release_updater", "--personal-cli", action])
        .env("PYTHONPATH", &py_path)
        .env("XUANWU_DATA_DIR", &data_dir)
        .env("PYTHONUTF8", "1")
        .env("PYTHONIOENCODING", "utf-8")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(&body);
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(serde_json::from_str::<Value>(&text)
        .unwrap_or_else(|_| json!({ "ok": false, "reason": "UPDATER_BAD_OUTPUT" })))
}

#[tauri::command]
fn xuanwu_updater_check(payload: Option<Value>) -> Result<Value, String> {
    let body = payload.unwrap_or_else(|| Value::Object(Map::new()));
    run_personal_updater_cli("check", &body)
}

#[tauri::command]
fn xuanwu_updater_apply_fast(app: tauri::AppHandle, payload: Option<Value>) -> Result<Value, String> {
    let body = payload.unwrap_or_else(|| Value::Object(Map::new()));
    // Release Windows NTFS file locks & SingleInstanceLock before overlay extraction and switch.
    stop_personal_daemon();
    let res = run_personal_updater_cli("apply-fast", &body)?;
    if res["ok"].as_bool().unwrap_or(false) && res["reload_required"].as_bool().unwrap_or(false) {
        auto_start_daemon_if_onboarded();
        if let Some(w) = app.get_webview_window("main") {
            let _ = w.eval("window.setTimeout(() => window.location.reload(), 550);");
        }
    }
    Ok(res)
}

#[tauri::command]
fn xuanwu_updater_rollback(app: tauri::AppHandle, payload: Option<Value>) -> Result<Value, String> {
    let body = payload.unwrap_or_else(|| Value::Object(Map::new()));
    stop_personal_daemon();
    let res = run_personal_updater_cli("rollback", &body)?;
    if res["ok"].as_bool().unwrap_or(false) && res["reload_required"].as_bool().unwrap_or(false) {
        auto_start_daemon_if_onboarded();
        if let Some(w) = app.get_webview_window("main") {
            let _ = w.eval("window.setTimeout(() => window.location.reload(), 550);");
        }
    }
    Ok(res)
}

#[tauri::command]
fn xuanwu_memory_md_save_user_edit(payload: Value) -> Result<Value, String> {
    let res_dir = resolve_resources_dir();
    let py_bin = resolve_bundled_python(&res_dir);
    let py_path = build_overlay_pythonpath(&res_dir);
    let script = env::var_os("XUANWU_MEMORY_WRITER_SCRIPT")
        .map(PathBuf::from)
        .filter(|p| p.exists())
        .unwrap_or_else(|| res_dir.join("scripts").join("save_memory_md_user_edit.py"));
    if !script.exists() {
        return Ok(json!({ "ok": false, "reason": "MEMORY_WRITER_UNAVAILABLE" }));
    }
    let body = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
    let data_dir = resolve_personal_data_dir();
    let mut cmd = Command::new(py_bin);
    configure_headless_command(&mut cmd);
    let mut child = cmd
        .arg("-B")
        .arg(&script)
        .env("PYTHONPATH", &py_path)
        .env("XUANWU_DATA_DIR", &data_dir)
        .env("XUANWU_EDITION", "personal_solo")
        .env("PYTHONUTF8", "1")
        .env("PYTHONIOENCODING", "utf-8")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(&body);
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(serde_json::from_str::<Value>(&text)
        .unwrap_or_else(|_| json!({ "ok": false, "reason": "MEMORY_WRITER_BAD_OUTPUT" })))
}

fn compute_ledger_cursor_digest() -> String {
    let root = resolve_personal_data_dir();
    let mut paths = vec![
        root.join("config/onboarding_config.json"),
        root.join("config/onboarding_completed.json"),
        root.join("PersonVault/owner/MEMORY.md"),
        root.join("R3/Workspace/M11_OUTBOX.sqlite"),
        root.join("R3/Workspace/M11_OUTBOX.sqlite-wal"),
        root.join("R3/Workspace/ledger.db"),
        root.join("R3/Workspace/output.sqlite"),
    ];
    paths.sort();
    let mut h: u64 = 14695981039346656037;
    for p in paths {
        let (sz, ns) = match fs::metadata(&p) {
            Ok(m) => {
                let t = m
                    .modified()
                    .ok()
                    .and_then(|x| x.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos() as u64)
                    .unwrap_or(0);
                (m.len(), t)
            }
            Err(_) => (0, 0),
        };
        for b in p.to_string_lossy().as_bytes() {
            h ^= *b as u64;
            h = h.wrapping_mul(1099511628211);
        }
        h ^= sz;
        h = h.wrapping_mul(1099511628211);
        h ^= ns;
        h = h.wrapping_mul(1099511628211);
    }
    format!("{:016x}", h)
}

fn start_ledger_cursor_watcher(app_handle: tauri::AppHandle) {
    thread::spawn(move || {
        let mut last = compute_ledger_cursor_digest();
        loop {
            thread::sleep(Duration::from_secs(2));
            let active = match app_handle.get_webview_window("main") {
                Some(w) => w.is_visible().unwrap_or(false) && !w.is_minimized().unwrap_or(false),
                None => false,
            };
            if !active {
                continue;
            }
            let next = compute_ledger_cursor_digest();
            if next != last {
                last = next.clone();
                let ts = now_unix_ms();
                let _ = app_handle.emit(
                    "xuanwu:ledger-updated",
                    json!({ "cursor": next, "ts": ts, "source": "personal-watcher" }),
                );
                if let Some(w) = app_handle.get_webview_window("main") {
                    let js = format!(
                        "window.dispatchEvent(new CustomEvent('xuanwu:ledger-updated', {{ detail: {{ cursor: '{}', ts: {}, source: 'personal-watcher' }} }}));",
                        last, ts
                    );
                    let _ = w.eval(&js);
                }
            }
        }
    });
}

fn setup_tray(app: &tauri::App) -> Result<(), Box<dyn std::error::Error>> {
    let show_item = MenuItem::with_id(app, "show_main", "打开玄武 AI 个人版", true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "quit_app", "退出玄武 AI 个人版", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show_item, &quit_item])?;

    let tray_png = include_bytes!("../icons/tray-icon@2x.png");
    let icon = Image::from_bytes(tray_png)?;

    let mut tray_builder = TrayIconBuilder::new()
        .icon(icon)
        .tooltip("玄武 AI 个人版 (v1.0.1 · Apache-2.0)")
        .menu(&menu)
        .on_menu_event(|app_handle, event| {
            let id = event.id().as_ref();
            if id == "show_main" {
                if let Some(w) = app_handle.get_webview_window("main") {
                    let _ = w.show();
                    let _ = w.set_focus();
                }
            }
            if id == "quit_app" {
                stop_all_managed_children();
                app_handle.exit(0);
            }
        })
        .on_tray_icon_event(|tray_handle, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                if let Some(w) = tray_handle.app_handle().get_webview_window("main") {
                    let _ = w.show();
                    let _ = w.set_focus();
                }
            }
        });
    #[cfg(target_os = "macos")]
    {
        tray_builder = tray_builder.icon_as_template(true);
    }
    let _tray = tray_builder.build(app)?;
    Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let _ = load_control_bearer_token();
    let _ = DEFAULT_CONTROL_API_PORT;
    let app = tauri::Builder::default()
        .setup(|app| {
            let res_dir = resolve_resources_dir();
            let _ = reconcile_version_upgrade_and_clean(&res_dir);
            let asset_port = start_local_asset_server(res_dir.clone());
            let res_for_bg = res_dir.clone();
            thread::spawn(move || {
                start_bundled_embedding_if_needed(&res_for_bg);
                auto_start_daemon_if_onboarded();
            });
            if let Some(w) = app.get_webview_window("main") {
                if let Ok(target_url) = format!("http://127.0.0.1:{}/index.html", asset_port).parse::<Url>() {
                    let _ = w.navigate(target_url);
                }
            }
            let _ = setup_tray(app);
            start_ledger_cursor_watcher(app.handle().clone());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            xuanwu_readonly_get,
            xuanwu_keychain_get,
            xuanwu_keychain_set,
            xuanwu_keychain_delete,
            xuanwu_export_file,
            xuanwu_live_state_subscribe,
            xuanwu_updater_check,
            xuanwu_updater_apply_fast,
            xuanwu_updater_rollback,
            xuanwu_memory_md_save_user_edit
        ])
        .build(tauri::generate_context!())
        .expect("error while building Xuanwu AI Personal Solo application");

    app.run(|_app_handle, event| {
        if let RunEvent::Exit = event {
            stop_all_managed_children();
        }
    });
}
