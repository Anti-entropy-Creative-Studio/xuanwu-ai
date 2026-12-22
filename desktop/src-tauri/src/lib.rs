//! Xuanwu AI Personal Solo (Apache-2.0) Tauri v2 Cross-Platform Desktop Shell (v1.0.5)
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
use std::net::{SocketAddr, TcpListener, TcpStream};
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
const BUILTIN_APP_VERSION: &str = "1.0.5";
const PERSONAL_VERSION_STR: &str = "1.0.5-personal-solo";
const LOCAL_ASSET_CSP: &str = "frame-ancestors 'none'; frame-src 'none'; child-src 'none'; object-src 'none'; default-src 'self' http://127.0.0.1:48776 http://127.0.0.1:11234 ipc: http://ipc.localhost tauri: data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' http://127.0.0.1:48776 data: blob:; media-src 'self' http://127.0.0.1:48776 data: blob:; font-src 'self' data:; connect-src 'self' http://127.0.0.1:48776 http://127.0.0.1:11234 ipc: http://ipc.localhost";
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
        asset_port: Mutex::new(0),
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
            "-X",
            "utf8",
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
    json!({"ok": false, "reason": "RESET_FAILED"})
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
    let cache_ctrl = match ext.as_str() {
        "mp4" | "webm" | "png" | "webp" | "woff2" => "private, max-age=300",
        _ => "no-store",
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
                "HTTP/1.1 206 Partial Content\r\nContent-Type: {}\r\nAccept-Ranges: bytes\r\nContent-Range: bytes {}-{}/{}\r\nContent-Length: {}\r\nCache-Control: {}\r\n{}Connection: close\r\n\r\n",
                mime, start, end, total, len, cache_ctrl, csp_hdr
            );
            if stream.write_all(hdr.as_bytes()).is_ok() && method == "GET" {
                stream_file_slice(&mut stream, &mut file, start, len);
            }
        }
        None => {
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\nCache-Control: {}\r\n{}Connection: close\r\n\r\n",
                mime, total, cache_ctrl, csp_hdr
            );
            if stream.write_all(hdr.as_bytes()).is_ok() && method == "GET" {
                stream_file_slice(&mut stream, &mut file, 0, total);
            }
        }
    }
}

fn select_listener<T>(preferred: u16, bind: impl Fn(u16) -> Option<T>,
                      port: impl Fn(&T) -> Option<u16>) -> Option<(T, u16)> {
    let listener = bind(preferred).or_else(|| bind(0))?;
    let actual = port(&listener).filter(|n| *n != 0)?;
    Some((listener, actual))
}

static PAGE_GENERATION: Mutex<Option<String>> = Mutex::new(None);

fn invalidate_document() {
    if let Ok(mut page) = PAGE_GENERATION.lock() {
        *page = None;
    }
}

fn bind_document(view: &tauri::WebviewWindow, url: &Url, port: u16) {
    use std::hash::{BuildHasher, Hasher};
    if active_asset_port() != port || !trusted_view(view.label(), view.label(), url, port) {
        return;
    }
    let id = format!("{:016x}{:016x}", std::collections::hash_map::RandomState::new().build_hasher().finish(),
                     std::collections::hash_map::RandomState::new().build_hasher().finish());
    let info = json!({"id":id, "href":url.as_str()});
    let script = format!("if(window===window.top && location.href===({info}).href){{window.__XUANWU_PAGE__=Object.freeze({info});window.dispatchEvent(new Event('xuanwu-page-ready'))}}");
    if let Ok(mut page) = PAGE_GENERATION.lock() {
        *page = Some(id);
    }
    if view.eval(&script).is_err() {
        invalidate_document();
    }
}

fn invoke_current(invoke: &tauri::ipc::Invoke<tauri::Wry>) -> bool {
    let view = invoke.message.webview();
    let port = active_asset_port();
    let headers = invoke.message.headers();
    let supplied = headers.get("x-xuanwu-page").and_then(|h| h.to_str().ok());
    let current = PAGE_GENERATION.lock().ok().and_then(|p| p.clone());
    supplied.is_some() && supplied == current.as_deref() && invoke.acl.is_some()
        && view.url().is_ok_and(|url| trusted_view(view.window().label(), view.label(), &url, port))
        && valid_host_args(invoke.message.command(), invoke.message.payload())
        && permitted_route(invoke.message.payload(), port, supplied)
}

fn permitted_route(body: &tauri::ipc::InvokeBody, port: u16, page: Option<&str>) -> bool {
    let tauri::ipc::InvokeBody::Json(args) = body else { return false };
    let fresh = port != 0 && active_asset_port() == port && PAGE_GENERATION.lock()
        .is_ok_and(|current| current.is_some() && current.as_deref() == page);
    let Some(route) = args.get("route") else { return fresh };
    let Some(row) = route.as_str().and_then(route_policy) else { return false };
    fresh && row.get("params").and_then(Value::as_object).map_or(true, |fixed| {
        fixed.iter().all(|(key, value)| args["params"].get(key.as_str()) == Some(value))
    })
}

fn route_policy(route: &str) -> Option<&'static Value> {
    let row = host_contract()["routes"].as_array()?.iter().find(|r| r["path"] == route)?;
    let effects = &host_contract()["route_effect_table"];
    let read = effects["READ_ROUTES"].as_array()?.contains(&row["key"]);
    let change = effects["MUTATE_MAIN_WINDOW_ROUTES"].as_array()?.contains(&row["key"]);
    (read != change && read == (row["effect"] == "read")).then_some(row)
}

fn trusted_asset(url: &Url, port: u16) -> bool {
    port != 0 && url.as_str() == format!("http://127.0.0.1:{}/index.html", port)
}

fn bound_capability(port: u16) -> Result<tauri::ipc::CapabilityBuilder, Box<dyn std::error::Error>> {
    let local: Value = serde_json::from_str(include_str!("../capabilities/default.json"))?;
    if port == 0 || local["local"] != true || local["windows"] != json!(["main"]) || local.get("remote").is_some() {
        return Err("INVALID_ASSET_POLICY".into());
    }
    let mut cap = tauri::ipc::CapabilityBuilder::new("bound-main")
        .window("main")
        .local(false)
        .remote(format!("http://127.0.0.1:{}", port))
        .remote(format!("http://127.0.0.1:{}/", port))
        .remote(format!("http://127.0.0.1:{}/index.html", port));
    for permission in local["permissions"].as_array().ok_or("INVALID_PERMISSIONS")? {
        cap = cap.permission(permission.as_str().ok_or("INVALID_PERMISSION")?);
    }
    Ok(cap)
}

fn host_contract() -> &'static Value {
    static CONTRACT: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    CONTRACT.get_or_init(|| serde_json::from_str(
        include_str!("../../contracts/host_commands_v1.json")
    ).expect("invalid host command contract"))
}

fn valid_argument(value: Option<&Value>, kind: &Value) -> bool {
    let spec = kind.as_str().unwrap_or_default();
    let Some(item) = value else { return spec.ends_with('?') };
    (spec.trim_end_matches('?') == "string" && item.is_string())
        || (spec.trim_end_matches('?') == "object" && item.is_object())
}

fn valid_host_args(name: &str, body: &tauri::ipc::InvokeBody) -> bool {
    let tauri::ipc::InvokeBody::Json(Value::Object(args)) = body else { return false };
    let Some(fields) = host_contract()["commands"].as_array().and_then(|commands|
        commands.iter().find(|c| c["name"] == name)
    ).and_then(|c| c["args"].as_object()) else { return false };
    fields.iter().all(|(k, kind)| valid_argument(args.get(k), kind))
        && args.keys().all(|key| fields.contains_key(key))
        && (!fields.contains_key("account") || (args["service"] == PERSONAL_KEYCHAIN_SERVICE
            && matches!(args["account"].as_str(), Some("model_api_key" | "feishu_app_secret"))))
}

fn checked_route(route: &str, params: &BTreeMap<String, Value>) -> Result<(), String> {
    let known = route_policy(route).is_some();
    if !known {
        return Err("UNKNOWN_ROUTE".into());
    }
    if route == "/api/personal/reset-cache" && param_str(params, "mode") != "reset-keep-ledger" {
        return Err("INVALID_RESET_MODE".into());
    }
    Ok(())
}

fn trusted_view(window: &str, view: &str, url: &Url, port: u16) -> bool {
    window == "main" && view == "main" && trusted_asset(url, port)
}

static ASSET_OWNER: Mutex<Option<std::sync::Weak<TcpListener>>> = Mutex::new(None);

fn active_asset_port() -> u16 {
    let port = runtime_state().asset_port.lock().map(|g| *g).unwrap_or(0);
    let owner = ASSET_OWNER.lock().ok().and_then(|p| p.as_ref()?.upgrade());
    owner.and_then(|listener| listener.local_addr().ok())
        .filter(|a| a.ip().is_loopback() && a.port() == port).map(|a| a.port()).unwrap_or(0)
}

#[cfg(test)]
mod asset_tests {
    use super::*;
    #[test]
    fn recovery_rejects_stale_or_unrelated_beats() {
        let mut first = None;
        let mut sample = json!({"state":"CONNECTED","pid":49,"feishu_app_id":"local",
            "generation_id":"gen-49-100","started_at_ms":100,"heartbeat_ts_ms":110});
        assert!(!advancing_beat(&mut first, &sample, "local", 49, 100, 115));
        assert!(!advancing_beat(&mut first, &sample, "local", 49, 100, 115));
        sample["heartbeat_ts_ms"] = json!(111);
        assert!(!advancing_beat(&mut first, &sample, "other", 49, 100, 115));
        assert!(!advancing_beat(&mut first, &sample, "local", 50, 100, 115));
        assert!(!advancing_beat(&mut first, &sample, "local", 49, 100, 110));
        assert!(!advancing_beat(&mut first, &sample, "local", 49, 100, 16000));
        assert!(!advancing_beat(&mut first, &sample, "local", 49, 101, 115));
        let mut drift = sample.clone();
        drift["generation_id"] = json!("gen-49-101");
        assert!(!advancing_beat(&mut first, &drift, "local", 49, 100, 115));
        drift = sample.clone();
        drift["started_at_ms"] = json!(101);
        assert!(!advancing_beat(&mut first, &drift, "local", 49, 100, 115));
        assert!(advancing_beat(&mut first, &sample, "local", 49, 100, 115));
        let timed = recovery_result(json!({"ok":true, "reload_required":true}), true,
                                     "RECOVERY_HEARTBEAT_TIMEOUT", true);
        assert_eq!(timed["ok"], false);
        assert_eq!(timed["reason"], "RECOVERY_HEARTBEAT_TIMEOUT");
    }

    #[cfg(target_os = "macos")]
    mod controlled {
        use super::*;

        fn await_file(file: &Path) -> String {
            let deadline = Instant::now() + Duration::from_secs(4);
            while Instant::now() < deadline {
                if let Ok(data) = fs::read_to_string(file) {
                    if !data.is_empty() { return data; }
                }
                thread::sleep(Duration::from_millis(20));
            }
            panic!("missing {}", file.display());
        }

        fn hold_socket() -> Option<std::net::UdpSocket> {
            if env::var("RECOVERY_MODE").unwrap() == "files" { return None; }
            let socket = std::net::UdpSocket::bind(("127.0.0.1", 0)).unwrap();
            let address = socket.local_addr().unwrap();
            assert_eq!(address.ip().to_string(), "127.0.0.1");
            assert!(![0, 8000, 1234, 8766, 8765, 48766, 48776].contains(&address.port()));
            Some(socket)
        }

        fn worker(root: &Path, phase: &str) {
            unsafe extern "C" { fn getppid() -> i32; }
            let parent = unsafe { getppid() };
            assert_eq!(parent.to_string(), env::var("OWNER_PID").unwrap());
            let pid = std::process::id();
            let born = now_unix_ms();
            let generation = format!("gen-{pid}-{born}");
            thread::sleep(Duration::from_millis(2));
            let since = now_unix_ms();
            let entry = root.join(phase);
            let proof = format!("{parent} {generation}");
            fs::write(entry.with_extension("new"), &proof).unwrap();
            fs::rename(entry.with_extension("new"), entry.with_extension("identity")).unwrap();
            assert_eq!(await_file(&entry.with_extension("ack")), proof);
            assert_eq!(unsafe { getppid() }, parent);
            let socket = hold_socket();
            let address = socket.as_ref().map(|s| s.local_addr().unwrap().to_string());
            let status = root.join("locks/personal_solo_daemon_status.json");
            let started = Instant::now();
            let mut count = 0;
            let mut delay = Duration::from_millis(600);
            let mut tick = Instant::now();
            while started.elapsed() < Duration::from_secs(10) {
                if entry.with_extension("finish").exists() { return; }
                thread::sleep(Duration::from_millis(50));
                if tick.elapsed() < delay { continue; }
                let beat = json!({"state":"CONNECTED","pid":pid,"generation_id":generation,
                    "started_at_ms":since,"heartbeat_ts_ms":now_unix_ms(),"feishu_app_id":"local"});
                let raw = beat.to_string();
                fs::write(entry.with_extension("beat"), &raw).unwrap();
                fs::rename(entry.with_extension("beat"), &status).unwrap();
                fs::write(entry.with_extension(format!("beat-{count}")), &raw).unwrap();
                println!("phase={phase} parent={parent} socket={address:?} beat={raw}");
                count += 1;
                if phase == "fault" {
                    thread::sleep(Duration::from_millis(850));
                    std::process::exit(17);
                }
                tick = Instant::now();
                delay = Duration::from_secs(5);
            }
            panic!("unacknowledged exit");
        }

        fn launch(phase: &str) -> u32 {
            assert!(released_slot());
            let root = resolve_personal_data_dir();
            let parent = std::process::id();
            let started = now_unix_ms();
            let mut command = Command::new(env::current_exe().unwrap());
            command.env_clear().current_dir(&root)
                .args(["--exact", "asset_tests::controlled::release_process", "--test-threads=1", "--nocapture"])
                .env("OWNER_PID", parent.to_string()).env("CHILD_PHASE", phase);
            for key in ["XUANWU_DATA_DIR","XUANWU_RESOURCES_DIR","HOME","TMPDIR","RECOVERY_MODE"] {
                command.env(key, env::var_os(key).unwrap());
            }
            let child = command.spawn().unwrap();
            let pid = child.id();
            assert!(![0,753,837,909,2620,29832,73723].contains(&pid));
            let entry = root.join(phase);
            let identity = await_file(&entry.with_extension("identity"));
            let born: u64 = identity.strip_prefix(&format!("{parent} gen-{pid}-")).unwrap().parse().unwrap();
            assert!(started <= born && born <= now_unix_ms());
            let mut slot = runtime_state().daemon.lock().unwrap();
            assert!(slot.child.is_none() && slot.tag.is_empty());
            slot.tag = "local".into();
            slot.child = Some(child);
            drop(slot);
            assert!(owned_daemon("local", pid));
            println!("authorized {phase} {identity} {:?}", command);
            fs::write(entry.with_extension("ack"), identity).unwrap();
            pid
        }

        fn request_exit(child: &mut Child) -> std::io::Result<()> {
            let root = resolve_personal_data_dir();
            let identity = await_file(&root.join("original.identity"));
            assert!(identity.starts_with(&format!("{} gen-{}-", std::process::id(), child.id())));
            fs::write(root.join("original.finish"), b"stop")?;
            let result = child.wait()?;
            println!("original exit={result}");
            assert!(result.success());
            Ok(())
        }

        fn launch_from_pointer(id: &str) -> Result<u32, &'static str> {
            assert_eq!(id, "local");
            let root = resolve_personal_data_dir();
            let current = read_release_pointer(&root.join("releases/active_release.json")).unwrap();
            let tag = changed_release_tag(&current).unwrap();
            assert_eq!(release_source(&current).unwrap(), root.join(&tag));
            println!("launch source={tag}");
            match tag.as_str() {
                "99.1.0" => Ok(launch("restored")),
                "99.2.0" => Ok(launch("fault")),
                _ => panic!("unapproved release"),
            }
        }

        fn overlay(root: &Path, tag: &str) -> Vec<u8> {
            let dir = root.join(tag);
            fs::create_dir(&dir).unwrap();
            fs::create_dir(dir.join("xcsoa_runtime")).unwrap();
            fs::write(dir.join("xcsoa_runtime/personal_solo_daemon.py"), b"").unwrap();
            fs::write(dir.join("index.html"), b"offline").unwrap();
            json!({"active_tag":tag,"www_dir":dir,"src_dir":dir}).to_string().into_bytes()
        }

        fn observed(root: &Path, phase: &str, i: usize) -> Value {
            let raw = await_file(&root.join(format!("{phase}.beat-{i}")));
            serde_json::from_str(&raw).unwrap()
        }

        fn check_restored(root: &Path, original: u32) {
            let fault = observed(root, "fault", 0);
            let first = observed(root, "restored", 0);
            let next = observed(root, "restored", 1);
            let pid = first["pid"].as_u64().unwrap() as u32;
            assert_ne!(pid, original);
            assert_ne!(fault["pid"], pid);
            assert_ne!(fault["generation_id"], first["generation_id"]);
            assert_eq!(first["generation_id"], next["generation_id"]);
            let born = first["started_at_ms"].as_u64().unwrap();
            assert_ne!(first["generation_id"], format!("gen-{pid}-{born}"));
            let initial = first["heartbeat_ts_ms"].as_u64().unwrap();
            assert!(initial >= born + 600);
            assert!(next["heartbeat_ts_ms"].as_u64().unwrap() >= initial + 5_000);
            assert!(owned_daemon("local", pid));
            fs::write(root.join("restored.finish"), b"stop").unwrap();
            let mut slot = runtime_state().daemon.lock().unwrap();
            let status = slot.child.as_mut().unwrap().wait().unwrap();
            println!("restored pid={pid} exit={status}");
            assert!(status.success());
            assert_eq!(confirm_update_exit(&mut slot, "local", pid, request_exit).unwrap(), "already_exited");
        }

        #[test]
        fn release_process() {
            let root = PathBuf::from(env::var_os("TMPDIR").expect("isolated root"));
            assert_eq!(env::current_dir().unwrap(), root);
            assert_eq!(root, PathBuf::from(env::var_os("XUANWU_DATA_DIR").unwrap()));
            assert_eq!(root, root.canonicalize().unwrap());
            if let Ok(phase) = env::var("CHILD_PHASE") { return worker(&root, &phase); }
            fs::create_dir(root.join("locks")).unwrap();
            fs::create_dir(root.join("releases")).unwrap();
            let path = root.join("releases/active_release.json");
            let old = overlay(&root, "99.1.0");
            let new = overlay(&root, "99.2.0");
            fs::write(root.join("original.bytes"), &old).unwrap();
            fs::write(root.join("candidate.bytes"), &new).unwrap();
            fs::write(&path, &old).unwrap();
            let snapshot = read_release_pointer(&path).unwrap();
            assert_eq!(snapshot.as_ref(), Some(&old));
            let stopped = pause_for_update(&snapshot, &path, request_exit).unwrap();
            let absent = switch_release(&path, &snapshot, &stopped, "apply-fast", "99.2.0",
                || Err("UPDATER_EXIT_FAILED".into()), launch_from_pointer);
            println!("stopped={absent}");
            assert_eq!(absent["ok"], false);
            assert_eq!(absent["recovery"]["daemon"], "not_running");
            assert!(released_slot());
            let original = launch("original");
            assert_eq!(observed(&root, "original", 0)["pid"], original);
            let saved = pause_for_update(&snapshot, &path, request_exit).unwrap();
            assert_eq!(saved.old_pid, original);
            assert_eq!(saved.stop_receipt, "exit_confirmed");
            let result = switch_release(&path, &snapshot, &saved, "apply-fast", "99.2.0", || {
                fs::write(&path, &new).unwrap();
                assert_eq!(fs::read(&path).unwrap(), new);
                Ok(json!({"ok":true,"active_tag":"99.2.0","status":"ACTIVATED","reload_required":true}))
            }, launch_from_pointer);
            println!("result={result}");
            assert_eq!(result["ok"], false);
            assert_eq!(result["reason"], "NEW_DAEMON_FAILED");
            assert_eq!(result["activation"], "restart_failed");
            assert_eq!(result["recovery"]["pointer_restored"], true);
            assert_eq!(result["recovery"]["daemon"], "connected");
            assert_eq!(fs::read(&path).unwrap(), old);
            check_restored(&root, original);
            assert!(released_slot());
        }
    }

    #[test]
    fn updater_error_recovery() {
        use std::cell::Cell;
        for outcome in [
            Err("UPDATER_LAUNCH_FAILED".to_owned()),
            decode_updater_output(true, false, br#"{"ok":true}"#),
            decode_updater_output(false, true, b"{}"),
            decode_updater_output(true, true, b""),
            decode_updater_output(true, true, b"bad"),
            decode_updater_output(true, true, b"{}"),
            decode_updater_output(true, true, br#"{"ok":false,"reason":"CHECKSUM"}"#),
            decode_updater_output(true, true, br#"{"ok":true,"reload_required":false}"#),
        ] {
            let restored = Cell::new(false);
            let data = switch_with_recovery(Some("synthetic"), || outcome, || {
                restored.set(true);
                true
            }, |id| {
                assert!(restored.get());
                assert_eq!(id, Some("synthetic"));
                "connected"
            });
            assert_eq!(data["ok"], false);
            assert_eq!(data["recovery"]["daemon"], "connected");
        }
    }

    #[test]
    fn updater_incomplete_switches_restore_on_disk() {
        let root = PathBuf::from(std::env::var_os("TMPDIR").expect("isolated scratch"));
        let dir = root.join(format!("switch-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("active_release.json");
        fs::write(&path, br#"{"tag":"99.1.0"}"#).unwrap();
        let old = read_release_pointer(&path).unwrap();
        for invalid in [json!({"ok":true}), json!({"ok":true,"reload_required":false}),
            json!({"ok":true,"reload_required":1}), json!({"ok":1,"reload_required":true}),
            json!({"ok":true,"reload_required":true,"recovery":{"daemon":"unconfirmed"}})] {
            let out = switch_with_recovery(None, || {
                fs::write(&path, b"changed").unwrap();
                Ok(invalid)
            }, || restore_release_pointer(&path, &old), |owner| {
                assert!(owner.is_none());
                "not_running"
            });
            assert_eq!(out["ok"], false);
            assert_eq!(out["recovery"]["was_running"], false);
            assert_eq!(read_release_pointer(&path).unwrap(), old);
        }
        fs::remove_file(&path).unwrap();
        let receipt = json!({"ok":true,"reload_required":true,"active_tag":"builtin","status":"ROLLED_BACK"});
        let out = switch_with_recovery(None,
            || verify_changed_release(&path, &old, "rollback", "", receipt),
            || panic!("successful rollback"), |_| "not_running");
        assert_eq!(out["ok"], true);
        assert!(out.get("recovery").is_none());
        fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn updater_absent_and_failed_daemon() {
        let failure = || Err("UPDATER_EXIT_FAILED".to_string());
        let data = switch_with_recovery(None, failure, || true, |id| {
            assert!(id.is_none());
            "not_running"
        });
        assert_eq!(data["recovery"]["was_running"], false);
        let data = switch_with_recovery(Some("synthetic"), failure, || true, |_| "restart_failed");
        assert_eq!(data["reason"], "RECOVERY_INCOMPLETE");
        let data = switch_with_recovery(Some("synthetic"), failure, || false, |_| panic!());
        assert_eq!(data["recovery"]["pointer_restored"], false);
    }

    #[test]
    fn closed_host_contract() {
        use tauri::ipc::InvokeBody;
        let empty = BTreeMap::new();
        for path in ["/unknown", "/api/personal/selfcheck?", "/api/personal/reset-cache"] {
            assert!(checked_route(path, &empty).is_err());
        }
        assert!(checked_route("/api/personal/selfcheck", &empty).is_ok());
        let body = InvokeBody::Json(json!({"service":"other", "account":"model_api_key"}));
        assert!(!valid_host_args("xuanwu_keychain_get", &body));
        assert!(!valid_host_args("unknown", &body));
        let bad = InvokeBody::Json(json!({"payload":[], "extra":true}));
        assert!(!valid_host_args("xuanwu_updater_check", &bad));
        let check = InvokeBody::Json(json!({"payload":{}}));
        assert!(valid_host_args("xuanwu_updater_check", &check));
    }

    #[test]
    fn contract_routes() {
        let rows = host_contract()["routes"].as_array().unwrap();
        assert_eq!(rows.len(), 19);
        let mut controls = Vec::new();
        let mut native = 0;
        for row in rows {
            let path = row["path"].as_str().unwrap();
            assert_eq!(route_policy(path), Some(row));
            let key = row["key"].as_str().unwrap();
            let found = native_handler(key).is_ok();
            assert_eq!(found, row["handler"] == "native");
            native += usize::from(found);
            if row["effect"] != "read" {
                controls.push(key);
                assert!(found);
            }
            let args = json!({"route":path,"params":row.get("params").cloned().unwrap_or(json!({}))});
            let body = tauri::ipc::InvokeBody::Json(args);
            assert!(valid_host_args("xuanwu_readonly_get", &body));
            assert!(!permitted_route(&body, 0, None));
            assert!(!permitted_route(&body, 42, Some("expired")));
            assert_eq!(active_asset_port(), 0);
        }
        controls.sort_unstable();
        assert_eq!(controls, ["personalFeishuHandshake", "personalResetCache", "personalSaveOnboarding", "personalSelfCheck"]);
        assert_eq!(native, 7);
        assert!(native_handler("unknown").is_err());
        assert!(route_policy("/unknown").is_none());
        assert!(checked_route("/unknown", &BTreeMap::new()).is_err());
        let reset = "/api/personal/reset-cache";
        assert!(checked_route(reset, &BTreeMap::new()).is_err());
        let valid = BTreeMap::from([("mode".to_owned(), json!("reset-keep-ledger"))]);
        assert!(checked_route(reset, &valid).is_ok());
        let bad = tauri::ipc::InvokeBody::Json(json!({"route": "unknown", "extra":1}));
        assert!(!valid_host_args("xuanwu_readonly_get", &bad));
        assert!(!valid_host_args("unknown", &bad));
        listener_and_origin();
    }

    #[test]
    fn listener_and_origin() {
        assert_eq!(select_listener(41, Some, |p| Some(*p)), Some((41, 41)));
        assert_eq!(select_listener(41, |p| (p == 0).then_some(42), |p| Some(*p)), Some((42, 42)));
        assert_eq!(select_listener(41, |_| None::<u16>, |p| Some(*p)), None);
        assert_eq!(select_listener(41, Some, |_| None), None);
        let url = Url::parse("http://127.0.0.1:42/index.html").unwrap();
        assert!(trusted_asset(&url, 42));
        assert!(!trusted_view("main", "main", &url.join("/").unwrap(), 42));
        assert!(!trusted_view("main", "main", &url.join("?redirect=1").unwrap(), 42));
        assert!(bound_capability(0).is_err());
        assert!(!trusted_view("aux", "main", &url, 42));
        assert!(!trusted_view("main", "aux", &url, 42));
        assert!(!trusted_view("main", "main", &url, 0));
        assert!(!trusted_view("main", "main", &url, 41));
        assert!(!trusted_view("main", "main", &Url::parse("http://localhost:42/index.html").unwrap(), 42));
        assert!(trusted_view("main", "main", &url, 42));
        assert!(!trusted_asset(&url, 41));
        assert!(!trusted_asset(&url.join("/other").unwrap(), 42));
    }
}

fn start_local_asset_server(res_dir: PathBuf) -> u16 {
    let preferred = resolve_port_safe("XUANWU_ASSET_PORT", DEFAULT_ASSET_PORT);
    let bound = select_listener(preferred, |port| TcpListener::bind(("127.0.0.1", port)).ok(),
                                |listener| listener.local_addr().ok().map(|a| a.port()));
    let Some((listener, bound_port)) = bound else { return 0 };
    register_listener(listener, bound_port, res_dir).unwrap_or_default()
}

fn register_listener(listener: TcpListener, bound_port: u16, res_dir: PathBuf) -> Option<u16> {
    let mut state = runtime_state().asset_port.lock().ok()?;
    if *state != 0 { return None; }
    let listener = std::sync::Arc::new(listener);
    *ASSET_OWNER.lock().ok()? = Some(std::sync::Arc::downgrade(&listener));
    *state = bound_port;
    drop(state);
    thread::spawn(move || accept_asset_connections(listener, res_dir));
    Some(bound_port)
}

fn accept_asset_connections(listener: std::sync::Arc<TcpListener>, res_dir: PathBuf) {
    for incoming in listener.incoming() {
        let Ok(conn) = incoming else { break };
        let res_clone = res_dir.clone();
        thread::spawn(move || handle_asset_connection(conn, res_clone));
    }
    invalidate_document();
    if let Ok(mut port) = runtime_state().asset_port.lock() {
        *port = 0;
    }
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

fn confirm_update_exit(slot: &mut ManagedChildSlot, app: &str, pid: u32,
                       request: fn(&mut Child) -> std::io::Result<()>) -> Result<&'static str, String> {
    let child = slot.child.as_mut().ok_or("DAEMON_OWNER_UNKNOWN")?;
    if pid == 0 || child.id() != pid || app.is_empty() || slot.tag != app {
        return Err("DAEMON_OWNER_UNKNOWN".into());
    }
    let receipt = stop_update_child(child, request)?;
    slot.child = None;
    slot.tag.clear();
    Ok(receipt)
}

fn stop_update_child(child: &mut std::process::Child, request: fn(&mut Child) -> std::io::Result<()>) -> Result<&'static str, String> {
    if let Some(status) = child.try_wait().map_err(|_| "DAEMON_STATE_UNKNOWN")? {
        #[cfg(test)]
        println!("reaped pid={} exit={status}", child.id());
        #[cfg(not(test))]
        let _ = status;
        return Ok("already_exited");
    }
    request(child).map_err(|_| "DAEMON_EXIT_UNCONFIRMED")?;
    child.wait().map_err(|_| "DAEMON_EXIT_UNCONFIRMED")?;
    Ok("exit_confirmed")
}

fn terminate_slot_child(slot: &mut ManagedChildSlot) {
    if let Some(mut child) = slot.child.take() {
        let _ = child.kill();
        let _ = child.wait();
    }
    slot.tag.clear();
}

fn verify_before_stop_handoff(lock_path: &Path) -> bool {
    match fs::metadata(lock_path) {
        Ok(meta) => meta.is_file(),
        Err(_) => true,
    }
}

fn release_single_instance_lock_safe(data_dir: &Path) {
    let lock_path = data_dir.join("locks").join("personal_solo_instance.lock");
    if verify_before_stop_handoff(&lock_path) {
        let _ = fs::remove_file(&lock_path);
    }
}

fn stop_personal_daemon() {
    let data_dir = resolve_personal_data_dir();
    if let Ok(mut guard) = runtime_state().daemon.lock() {
        terminate_slot_child(&mut guard);
    }
    release_single_instance_lock_safe(&data_dir);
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
    cmd.args(["-X", "utf8", "-B", "-m", "xcsoa_runtime.personal_solo_daemon"])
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
        .redirect(reqwest::redirect::Policy::none())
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
        .args(["-X", "utf8", "-B"])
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

fn config_temp(config: &Path, bytes: &[u8]) -> std::io::Result<PathBuf> {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let tmp = config.join(format!(".write-{}-{}", std::process::id(), stamp));
    let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
    let result = file.write_all(bytes).and_then(|_| file.sync_all());
    drop(file);
    if let Err(err) = result {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(tmp)
}

fn write_config(path: &Path, payload: &Value) -> std::io::Result<()> {
    let bytes = serde_json::to_vec_pretty(payload)?;
    let tmp = config_temp(path.parent().unwrap(), &bytes)?;
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(tmp);
        return Err(err);
    }
    if fs::read(path)? != bytes {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

fn probe_paths(root: &Path) -> std::io::Result<()> {
    let config = root.join("config");
    fs::create_dir_all(&config)?;
    fs::create_dir_all(root.join("locks"))?;
    let tmp = config_temp(&config, b"probe")?;
    let path = config.join(".write_probe");
    let published = fs::hard_link(&tmp, &path);
    let cleanup = fs::remove_file(tmp);
    published?;
    fs::remove_file(path)?;
    cleanup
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
    let ok = write_config(&cfg_path, &payload).is_ok();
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
    let paths_ok = probe_paths(&data_dir).is_ok();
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
    let ready = paths_ok && emb_ok && model_ok && feishu_ok;
    let marker_ok = ready && write_config(
        &data_dir.join("config/onboarding_completed.json"),
        &json!({"completed": true, "edition": "personal_solo", "embedding_dim": 768}),
    ).is_ok();
    json!({
        "ok": ready && marker_ok,
        "marker_ok": marker_ok,
        "marker_write_error": if ready && !marker_ok { "MARKER_WRITE_FAILED" } else { "" },
        "steps": {
            "1_paths_and_single_instance": { "ok": paths_ok, "error": if paths_ok { "" } else { "PATH_PROBE_FAILED" } },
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

#[tauri::command(async)]
fn xuanwu_readonly_get(route: String, params: Option<BTreeMap<String, Value>>) -> Result<Value, String> {
    if route.contains(":8000") || route.contains(":1234") {
        return Err("FORBIDDEN_RESIDENT_PORT".to_string());
    }
    let clean_params = params.unwrap_or_default();
    checked_route(&route, &clean_params)?;
    if route_policy(&route).is_some_and(|row| row["handler"] == "bridge_or_index") {
        return bridge_response(route, clean_params);
    }
    let row = route_policy(&route).ok_or("UNKNOWN_ROUTE")?;
    let handler = native_handler(row["key"].as_str().ok_or("UNKNOWN_ROUTE")?)?;
    let value = handler(&clean_params)?;
    if !value["ok"].is_boolean() || value.get("exit").is_some_and(|code| code.as_i64() != Some(0)) {
        return Err("INVALID_HOST_RESPONSE".into());
    }
    Ok(value)
}

type NativeRoute = fn(&BTreeMap<String, Value>) -> Result<Value, String>;

fn native_handler(key: &str) -> Result<NativeRoute, String> {
    let table: [(&str, NativeRoute); 7] = [
        ("personalEmbeddingHealth", |_| Ok(probe_embedding_11234())),
        ("personalSaveOnboarding", |params| Ok(handle_personal_onboarding_save(params))),
        ("personalFeishuHandshake", |params| Ok(handle_personal_feishu_handshake(params))),
        ("personalSelfCheck", |params| Ok(handle_personal_selfcheck(params))),
        ("personalOnboardingState", |_| Ok(handle_personal_onboarding_state())),
        ("personalResetCache", |params| Ok(handle_personal_reset_cache(params))),
        ("updaterStatus", |_| run_personal_updater_cli("status", &json!({}))),
    ];
    table.into_iter().find(|(name, _)| *name == key)
        .map(|(_, handler)| handler).ok_or_else(|| "UNKNOWN_NATIVE_ROUTE".to_owned())
}

fn checked_read(value: Value) -> Result<Value, String> {
    if value.is_array() || value.as_object().is_some_and(|fields| !fields.is_empty()) {
        return Ok(value);
    }
    Err("INVALID_HOST_RESPONSE".into())
}

fn bridge_response(route: String, clean_params: BTreeMap<String, Value>) -> Result<Value, String> {
    if route_policy(&route).map_or(true, |row| row["handler"] != "bridge_or_index") {
        return Err("UNKNOWN_ROUTE".into());
    }
    let qs = build_query_string(&clean_params);
    let bridge_port = resolve_port_safe("XUANWU_READONLY_BRIDGE_PORT", DEFAULT_READONLY_BRIDGE_PORT);
    let bridge_addr = SocketAddr::from(([127, 0, 0, 1], bridge_port));
    if TcpStream::connect_timeout(&bridge_addr, Duration::from_millis(15)).is_ok() {
        if let Ok(val) = http_get_local_json(bridge_port, &format!("{}{}", route, qs), None) {
            return checked_read(val);
        }
    }
    if let Some(indexed) = query_personal_readonly_indexer(&route) {
        return checked_read(indexed);
    }
    Err("READONLY_UNAVAILABLE".into())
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

const MAX_WIN32_CRED_BLOB_BYTES: usize = 2560;

fn split_utf16le_cred_blob_2560(value: &str) -> (Vec<u8>, Option<Vec<u8>>) {
    let encoded: Vec<u8> = value.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    match encoded.len() <= MAX_WIN32_CRED_BLOB_BYTES {
        true => (encoded, None),
        false => {
            let cut = MAX_WIN32_CRED_BLOB_BYTES - (MAX_WIN32_CRED_BLOB_BYTES % 2);
            let second_end = std::cmp::min(encoded.len(), cut * 2);
            (encoded[..cut].to_vec(), Some(encoded[cut..second_end].to_vec()))
        }
    }
}

#[cfg(target_os = "windows")]
fn win32_cred_read_raw(target: &str) -> Option<Vec<u8>> {
    use std::ptr;
    use windows_sys::Win32::Security::Credentials::{
        CredFree, CredReadW, CREDENTIALW, CRED_TYPE_GENERIC,
    };
    let target_w = encode_wide_nul(target);
    let mut cred_ptr: *mut CREDENTIALW = ptr::null_mut();
    unsafe {
        if CredReadW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred_ptr) == 0 || cred_ptr.is_null() {
            return None;
        }
        let cred = *cred_ptr;
        let bytes = match !cred.CredentialBlob.is_null() && cred.CredentialBlobSize > 0 {
            true => std::slice::from_raw_parts(cred.CredentialBlob, cred.CredentialBlobSize as usize).to_vec(),
            false => Vec::new(),
        };
        CredFree(cred_ptr as *const core::ffi::c_void);
        Some(bytes)
    }
}

#[cfg(target_os = "windows")]
fn win32_cred_read(target: &str) -> String {
    let mut combined = match win32_cred_read_raw(target) {
        Some(bytes) => bytes,
        None => return String::new(),
    };
    let slot2 = format!("{}__slot2", target);
    if let Some(part2) = win32_cred_read_raw(&slot2) {
        combined.extend_from_slice(&part2);
    }
    decode_credential_blob(&combined)
}

#[cfg(target_os = "windows")]
fn win32_cred_write_blob(target: &str, account: &str, blob: &[u8]) -> Result<(), u32> {
    use std::mem;
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Security::Credentials::{
        CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
    };
    let mut target_w = encode_wide_nul(target);
    let mut user_w = encode_wide_nul(account);
    let mut owned = blob.to_vec();
    unsafe {
        let mut cred: CREDENTIALW = mem::zeroed();
        cred.Type = CRED_TYPE_GENERIC;
        cred.TargetName = target_w.as_mut_ptr();
        cred.UserName = user_w.as_mut_ptr();
        cred.CredentialBlobSize = owned.len() as u32;
        cred.CredentialBlob = owned.as_mut_ptr();
        cred.Persist = CRED_PERSIST_LOCAL_MACHINE;
        match CredWriteW(&cred, 0) != 0 {
            true => Ok(()),
            false => Err(GetLastError()),
        }
    }
}

#[cfg(target_os = "windows")]
fn win32_cred_write(target: &str, account: &str, value: &str) -> Result<bool, String> {
    let (slot1, slot2_opt) = split_utf16le_cred_blob_2560(value);
    let slot2_target = format!("{}__slot2", target);
    win32_cred_write_blob(target, account, &slot1).map_err(|code| format!("WIN32_CRED_WRITE_ERR_{}", code))?;
    match slot2_opt {
        Some(part2) => {
            win32_cred_write_blob(&slot2_target, account, &part2)
                .map_err(|code| format!("WIN32_CRED_SLOT2_ERR_{}", code))?;
        }
        None => {
            let _ = win32_cred_delete(&slot2_target);
        }
    }
    Ok(true)
}

#[cfg(target_os = "windows")]
fn win32_cred_delete(target: &str) -> bool {
    use windows_sys::Win32::Security::Credentials::{CredDeleteW, CRED_TYPE_GENERIC};
    let target_w = encode_wide_nul(target);
    let slot2_w = encode_wide_nul(&format!("{}__slot2", target));
    unsafe {
        let _ = CredDeleteW(slot2_w.as_ptr(), CRED_TYPE_GENERIC, 0);
        CredDeleteW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0) != 0
    }
}

#[tauri::command(async)]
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

#[tauri::command(async)]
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
        return win32_cred_write(&target, &account, &value);
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = (svc, account, value);
        Ok(false)
    }
}

#[tauri::command(async)]
fn xuanwu_keychain_delete(service: String, account: String) -> Result<bool, String> {
    let svc = if service.is_empty() { PERSONAL_KEYCHAIN_SERVICE.to_string() } else { service };
    #[cfg(target_os = "macos")]
    {
        let output = Command::new("/usr/bin/security")
            .args(["delete-generic-password", "-s", &svc, "-a", &account])
            .output().map_err(|_| "KEYCHAIN_UNAVAILABLE")?;
        return Ok(output.status.success());
    }
    #[cfg(target_os = "windows")]
    {
        let target = format!("{}:{}", svc, account);
        return Ok(win32_cred_delete(&target));
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = (svc, account);
        Ok(false)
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
        None => {
            return Ok(json!({
                "ok": false,
                "cancelled": true,
                "status": "CANCELLED",
                "filename": clean_name
            }));
        }
    };
    match fs::write(&target, content.as_bytes()) {
        Ok(()) => Ok(json!({
            "ok": true,
            "cancelled": false,
            "status": "SAVED",
            "channel": "TAURI_SAVE_DIALOG",
            "path": target.to_string_lossy(),
            "bytes": content.len()
        })),
        Err(err) => {
            let status = match err.kind() {
                std::io::ErrorKind::PermissionDenied => "PERMISSION_DENIED",
                _ => "IO_ERROR",
            };
            Ok(json!({
                "ok": false,
                "cancelled": false,
                "status": status,
                "reason": status,
                "error": err.to_string(),
                "filename": clean_name
            }))
        }
    }
}

#[tauri::command(async)]
fn xuanwu_live_state_subscribe(app: tauri::AppHandle, params: Option<BTreeMap<String, Value>>) -> Result<Value, String> {
    let snapshot = xuanwu_readonly_get("/api/readonly/weekly-report-state".to_string(), params)?;
    emit_weekly_snapshot(&app, &snapshot)?;
    Ok(json!({ "ok": true, "subscribed": true }))
}

fn emit_weekly_snapshot(app: &tauri::AppHandle, snapshot: &Value) -> Result<(), String> {
    if snapshot["ok"] == false || snapshot.is_null() || snapshot == &json!({}) {
        return Err("SNAPSHOT_UNAVAILABLE".into());
    }
    app.emit("xuanwu://weekly-live-snapshot", snapshot).map_err(|_| "EMIT_FAILED".to_string())
}

fn run_personal_updater_cli(action: &str, payload: &Value) -> Result<Value, String> {
    let res_dir = resolve_resources_dir();
    let py_bin = resolve_bundled_python(&res_dir);
    let py_path = build_overlay_pythonpath(&res_dir);
    let data_dir = resolve_personal_data_dir();
    let body = serde_json::to_vec(payload).map_err(|_| "UPDATER_IO_FAILED")?;
    let mut cmd = Command::new(py_bin);
    configure_headless_command(&mut cmd);
    let mut child = cmd
        .args(["-X", "utf8", "-B", "-m", "xcsoa_runtime.supervision.release_updater", "--personal-cli", action])
        .env("PYTHONPATH", &py_path)
        .env("XUANWU_DATA_DIR", &data_dir)
        .env("PYTHONUTF8", "1")
        .env("PYTHONIOENCODING", "utf-8")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "UPDATER_LAUNCH_FAILED")?;
    let sent = child.stdin.take().is_some_and(|mut input| input.write_all(&body).is_ok());
    let out = child.wait_with_output().map_err(|_| "UPDATER_IO_FAILED")?;
    decode_cli_exit(action, sent, out.status.code(), out.status.success(), &out.stdout)
}

fn source_failure(bytes: &[u8]) -> bool {
    let Ok(data) = serde_json::from_slice::<Value>(bytes) else { return false };
    data["ok"].as_bool() == Some(false) && data["state"] == "IDLE"
        && data["reason"].as_str().is_some_and(|s| !s.trim().is_empty())
        && data["active_tag"].as_str().is_some_and(|s| !s.trim().is_empty())
        && data["previous_tag"].is_string()
}

fn decode_cli_exit(action: &str, sent: bool, code: Option<i32>, success: bool, bytes: &[u8]) -> Result<Value, String> {
    if !success && sent && action == "check" && code == Some(1) && source_failure(bytes) {
        return Ok(json!({"ok":false,"reason":"RELEASE_SOURCE_UNAVAILABLE","exit":1}));
    }
    decode_updater_output(sent, success && code == Some(0), bytes)
}

#[cfg(test)]
mod cli_receipt_tests {
    use super::*;

    #[test]
    fn release_source_requires_normal_check_failure() {
        let failure = json!({"ok":false,"state":"IDLE","reason":"synthetic-private",
            "active_tag":"builtin","previous_tag":""});
        let bytes = failure.to_string();
        let result = decode_cli_exit("check", true, Some(1), false, bytes.as_bytes()).unwrap();
        assert_eq!(result, json!({"ok":false,"reason":"RELEASE_SOURCE_UNAVAILABLE","exit":1}));
        for (action, code) in [("apply-fast", Some(1)), ("rollback", Some(1)),
                               ("check", Some(2)), ("check", None)] {
            assert!(decode_cli_exit(action, true, code, false, bytes.as_bytes()).is_err());
        }
        for (key, invalid) in [("ok", json!(true)), ("ok", json!(0)), ("state", json!("FAILED")),
                              ("reason", json!(" ")), ("active_tag", json!("")), ("previous_tag", Value::Null)] {
            let mut malformed = failure.clone();
            malformed[key] = invalid;
            assert!(decode_cli_exit("check", true, Some(1), false, malformed.to_string().as_bytes()).is_err());
        }
        assert!(decode_cli_exit("check", true, Some(1), false, b"bad").is_err());
        assert!(decode_cli_exit("check", false, Some(1), false, bytes.as_bytes()).is_err());
    }
}

fn valid_update_envelope(data: &Value) -> bool {
    data["ok"].is_boolean() && (data["ok"] == false ||
        (data.get("exit").map_or(true, |v| v.as_i64() == Some(0))
          && ["error", "reason", "recovery"].iter().all(|key| data.get(*key).is_none())))
}

fn decode_updater_output(sent: bool, success: bool, bytes: &[u8]) -> Result<Value, String> {
    if !success { return Err("UPDATER_EXIT_FAILED".into()); }
    if !sent { return Err("UPDATER_IO_FAILED".into()); }
    let data: Value = serde_json::from_slice(bytes).map_err(|_| "UPDATER_BAD_OUTPUT")?;
    if !valid_update_envelope(&data) { return Err("UPDATER_BAD_OUTPUT".into()); }
    Ok(data)
}

fn read_release_pointer(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => fs::read(path).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        _ => Err(std::io::ErrorKind::InvalidData.into()),
    }
}

fn write_release_pointer(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension(format!("restore-{}", std::process::id()));
    let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
    let written = file.write_all(bytes).and_then(|_| file.sync_all());
    drop(file);
    let result = written.and_then(|_| fs::rename(&tmp, path));
    if result.is_err() { let _ = fs::remove_file(tmp); }
    result
}

fn restore_release_pointer(path: &Path, old: &Option<Vec<u8>>) -> bool {
    let Ok(current) = read_release_pointer(path) else { return false };
    if current == *old { return true; }
    let result = match old {
        None => fs::remove_file(path),
        Some(bytes) => write_release_pointer(path, bytes),
    };
    result.is_ok() && read_release_pointer(path).is_ok_and(|now| now == *old)
}

struct PausedRelease {
    owner: Option<String>,
    old_pid: u32,
    tag: String,
    generation: u64,
    original_source: PathBuf,
    stop_receipt: &'static str,
}

fn pause_for_update(old: &Option<Vec<u8>>, path: &Path, request: fn(&mut Child) -> std::io::Result<()>) -> Result<PausedRelease, String> {
    let tag = changed_release_tag(old).filter(|t| !t.is_empty()).ok_or("POINTER_UNREADABLE")?;
    let original_source = release_source(old).ok_or("POINTER_UNREADABLE")?;
    let mut slot = runtime_state().daemon.lock().map_err(|_| "DAEMON_LOCK_FAILED")?;
    let mut saved = PausedRelease { owner: None, old_pid: 0, tag, generation: now_unix_ms(),
                                    original_source, stop_receipt: "not_running" };
    if !read_release_pointer(path).is_ok_and(|now| &now == old) || release_source(old).as_ref() != Some(&saved.original_source) {
        return Err("POINTER_UNREADABLE".into());
    }
    let Some(child) = slot.child.as_ref() else { return empty_update_slot(&slot, saved) };
    saved.old_pid = child.id();
    let app = slot.tag.clone();
    saved.stop_receipt = confirm_update_exit(&mut slot, &app, saved.old_pid, request)?;
    if saved.stop_receipt == "exit_confirmed" {
        saved.owner = Some(app);
    }
    Ok(saved)
}

fn empty_update_slot(slot: &ManagedChildSlot, saved: PausedRelease) -> Result<PausedRelease, String> {
    slot.tag.is_empty().then_some(saved).ok_or_else(|| "DAEMON_OWNER_UNKNOWN".into())
}

fn released_slot() -> bool {
    runtime_state().daemon.lock().is_ok_and(|s| s.child.is_none() && s.tag.is_empty())
}

fn release_source(bytes: &Option<Vec<u8>>) -> Option<PathBuf> {
    let resources = resolve_resources_dir();
    let root = match bytes {
        None => resources.join("runtime").join("src"),
        Some(raw) => PathBuf::from(serde_json::from_slice::<Value>(raw).ok()?["src_dir"].as_str()?),
    };
    let module = root.join("xcsoa_runtime/personal_solo_daemon.py");
    let search = build_overlay_pythonpath(&resources);
    let actual = env::split_paths(&search).next()?.canonicalize().ok()?;
    (module.is_file() && root.canonicalize().ok()? == actual).then_some(actual)
}

fn recovery_heartbeat(status: &Value, app: &str, pid: u32, started: u64, now: u64) -> bool {
    let Some(heartbeat) = status["heartbeat_ts_ms"].as_u64() else { return false };
    let Some(born) = status["started_at_ms"].as_u64() else { return false };
    let prefix = format!("gen-{pid}-");
    let generation = status["generation_id"].as_str().and_then(|s| s.strip_prefix(prefix.as_str()))
        .and_then(|s| s.parse::<u64>().ok());
    let current = generation.is_some_and(|ms| ms >= started && ms <= heartbeat);
    status["state"] == "CONNECTED" && status["feishu_app_id"] == app
        && pid > 0 && status["pid"].as_u64() == Some(u64::from(pid))
        && current && born >= started && heartbeat >= born && heartbeat > started && heartbeat <= now && now - heartbeat <= 15_000
}

fn owned_daemon(app: &str, pid: u32) -> bool {
    let Ok(mut guard) = runtime_state().daemon.lock() else { return false };
    guard.tag == app && guard.child.as_mut().is_some_and(|p| p.id() == pid && matches!(p.try_wait(), Ok(None)))
}

fn stop_failed_generation(app: &str, pid: u32, reason: &'static str) -> &'static str {
    let Ok(mut slot) = runtime_state().daemon.lock() else { return "exit_unconfirmed" };
    if confirm_update_exit(&mut slot, app, pid, Child::kill).is_err() { return "exit_unconfirmed"; }
    reason
}

#[derive(PartialEq, Debug)]
struct RecoveryBeat {
    generation: String,
    born: u64,
    timestamp: u64,
}

fn advancing_beat(previous: &mut Option<RecoveryBeat>, status: &Value,
                  id: &str, pid: u32, start: u64, now: u64) -> bool {
    if !recovery_heartbeat(status, id, pid, start, now) { return false; }
    let beat = RecoveryBeat {
        generation: status["generation_id"].as_str().unwrap_or_default().to_owned(),
        born: status["started_at_ms"].as_u64().unwrap_or_default(),
        timestamp: status["heartbeat_ts_ms"].as_u64().unwrap_or_default(),
    };
    let Some(first) = previous.as_ref() else {
        *previous = Some(beat);
        return false;
    };
    first.generation == beat.generation && first.born == beat.born && first.timestamp < beat.timestamp
}

fn wait_for_recovery(id: &str, pid: u32, source: &Path, start: u64, path: &Path,
                     expected: &Option<Vec<u8>>) -> &'static str {
    let mut previous = None;
    let deadline = Instant::now() + Duration::from_secs(12);
    while Instant::now() < deadline {
        if !owned_daemon(id, pid) { return stop_failed_generation(id, pid, "restart_failed"); }
        if read_daemon_status_json().is_some_and(|st| advancing_beat(&mut previous, &st, id, pid, start, now_unix_ms()))
            && read_release_pointer(path).is_ok_and(|bytes| &bytes == expected) && owned_daemon(id, pid)
            && release_source(expected).as_deref() == Some(source) {
            return "connected";
        }
        thread::sleep(Duration::from_millis(250));
    }
    stop_failed_generation(id, pid, "RECOVERY_HEARTBEAT_TIMEOUT")
}

fn stopped_release_status(path: &Path, expected: &Option<Vec<u8>>) -> &'static str {
    let Ok(mut slot) = runtime_state().daemon.lock() else { return "unconfirmed" };
    let stopped = slot.child.as_mut().map_or(true, |child| matches!(child.try_wait(), Ok(Some(_))));
    if stopped && read_release_pointer(path).is_ok_and(|bytes| &bytes == expected) { return "not_running"; }
    "unconfirmed"
}

fn start_after_exit(id: &str) -> Result<u32, &'static str> {
    if !released_slot() { return Err("exit_unconfirmed"); }
    spawn_personal_daemon_for_app(id).map_err(|_| "restart_failed")
}

type ReleaseLaunch = fn(&str) -> Result<u32, &'static str>;

fn resume_after_update(launch: ReleaseLaunch, owner: Option<&str>, saved: &PausedRelease, path: &Path,
                       expected: &Option<Vec<u8>>) -> &'static str {
    let Some(id) = owner else { return stopped_release_status(path, expected) };
    let Some(source) = release_source(expected) else { return "unsafe_pointer" };
    let start = now_unix_ms();
    if start < saved.generation || !read_release_pointer(path).is_ok_and(|bytes| &bytes == expected) {
        return "unsafe_pointer";
    }
    launch(id).map(|pid| confirm_generation(saved, path, expected, id, pid, &source, start))
        .unwrap_or_else(|reason| reason)
}

fn confirm_generation(saved: &PausedRelease, path: &Path, expected: &Option<Vec<u8>>,
                      id: &str, pid: u32, source: &Path, start: u64) -> &'static str {
    if pid == 0 || pid == saved.old_pid {
        return stop_failed_generation(id, pid, "restart_failed");
    }
    wait_for_recovery(id, pid, source, start, path, expected)
}

fn require_original_slot(path: &Path, old: &Option<Vec<u8>>, saved: &PausedRelease) -> Result<(), String> {
    if !released_slot() || !read_release_pointer(path).is_ok_and(|now| &now == old)
        || release_source(old).as_ref() != Some(&saved.original_source) {
        return Err("DAEMON_OWNER_UNKNOWN".into());
    }
    Ok(())
}

fn resume_confirmed(launch: ReleaseLaunch, blocked: &std::cell::Cell<bool>, owner: Option<&str>, saved: &PausedRelease,
                    path: &Path, expected: &Option<Vec<u8>>) -> &'static str {
    if blocked.get() { return "exit_unconfirmed"; }
    resume_after_update(launch, owner, saved, path, expected)
}

fn transactional_switch(path: &Path, old: &Option<Vec<u8>>, saved: &PausedRelease, action: &str,
                        target: &str, payload: &Value) -> Value {
    switch_release(path, old, saved, action, target, || run_personal_updater_cli(action, payload), start_after_exit)
}

fn switch_release(path: &Path, old: &Option<Vec<u8>>, saved: &PausedRelease, action: &str,
                  target: &str, execute: impl FnOnce() -> Result<Value, String>, launch: ReleaseLaunch) -> Value {
    let expected = std::cell::RefCell::new(old.clone());
    let blocked = std::cell::Cell::new(false);
    let mut result = switch_with_recovery(saved.owner.as_deref(), || {
        require_original_slot(path, old, saved).map_err(|error| {
            blocked.set(true);
            error
        })?;
        let data = execute()?;
        let verified = verify_changed_release(path, old, action, target, data)?;
        if switch_confirmed(&verified) {
            let current = read_release_pointer(path).map_err(|_| "RELEASE_UNREADABLE")?;
            let tag = changed_release_tag(&current).ok_or("RELEASE_UNREADABLE")?;
            if !matches_switch(action, target, &verified, &tag) { return Err("RELEASE_UNREADABLE".into()); }
            expected.replace(current);
        }
        Ok(verified)
    }, || {
        expected.replace(old.clone());
        restore_release_pointer(path, old) && readable_release(path, "")
            && changed_release_tag(old).as_ref() == Some(&saved.tag)
            && release_source(old).as_ref() == Some(&saved.original_source)
    }, |owner| {
        let state = resume_confirmed(launch, &blocked, owner, saved, path, &expected.borrow());
        blocked.set(state == "exit_unconfirmed");
        state
    });
    result["stop_receipt"] = json!(saved.stop_receipt);
    result
}

fn valid_release_target(root: &Path, payload: &Value) -> bool {
    let tag = payload["tag"].as_str().unwrap_or_default();
    let digest = payload["expected_sha256"].as_str().unwrap_or_default();
    !tag.is_empty() && tag.starts_with(|c: char| c.is_ascii_alphanumeric())
        && !tag.ends_with('.') && tag.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        && digest.len() == 64 && digest.bytes().all(|c| c.is_ascii_hexdigit())
        && matches!(fs::symlink_metadata(root.join(tag)), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
}

fn readable_overlay(bytes: &[u8], target: &str) -> bool {
    let Ok(doc) = serde_json::from_slice::<Value>(bytes) else { return false };
    let tag = ["active_tag", "tag", "version"].iter().find_map(|&key| doc[key].as_str()).unwrap_or("");
    !is_overlay_tag_stale(tag) && !tag.eq_ignore_ascii_case(target)
        && readable_asset(&doc, "src_dir", "xcsoa_runtime/personal_solo_daemon.py", target)
        && readable_asset(&doc, "www_dir", "index.html", target)
}

fn readable_asset(doc: &Value, field: &str, file: &str, target: &str) -> bool {
    let Some(raw) = doc[field].as_str() else { return false };
    let Ok(dir) = Path::new(raw).canonicalize() else { return false };
    !dir.components().any(|part| part.as_os_str().to_string_lossy().eq_ignore_ascii_case(target))
        && File::open(dir.join(file)).is_ok()
}

fn readable_release(path: &Path, target: &str) -> bool {
    let Some(root) = path.parent().and_then(Path::parent) else { return false };
    if fs::read_dir(root).is_err() { return false; }
    match read_release_pointer(path) {
        Ok(None) => true,
        Ok(Some(bytes)) => readable_overlay(&bytes, target),
        Err(_) => false,
    }
}

fn switch_confirmed(data: &Value) -> bool {
    data["ok"].as_bool() == Some(true) && data["reload_required"].as_bool() == Some(true)
        && ["recovery", "reason", "error"].iter().all(|key| data.get(*key).is_none())
}

fn changed_release_tag(bytes: &Option<Vec<u8>>) -> Option<String> {
    let Some(raw) = bytes else { return Some("builtin".into()) };
    let doc: Value = serde_json::from_slice(raw).ok()?;
    let mut tags = ["active_tag", "tag", "version"].into_iter().filter_map(|key| doc[key].as_str());
    let tag = tags.next()?;
    (!tags.any(|other| other != tag) && !tag.trim().is_empty() && tag.trim() == tag).then(|| tag.to_owned())
}

fn matches_switch(action: &str, target: &str, data: &Value, tag: &str) -> bool {
    let status = if action == "apply-fast" { "ACTIVATED" } else { "ROLLED_BACK" };
    data["active_tag"] == tag && data["status"] == status
        && (action != "apply-fast" || (target == tag && tag != "builtin"))
}

fn verify_changed_release(path: &Path, old: &Option<Vec<u8>>, action: &str, target: &str, data: Value) -> Result<Value, String> {
    if !switch_confirmed(&data) { return Ok(data); }
    let next = read_release_pointer(path).map_err(|_| "RELEASE_UNREADABLE")?;
    let tag = changed_release_tag(&next).ok_or("RELEASE_UNREADABLE")?;
    if !readable_release(path, "") || next == *old || changed_release_tag(old).as_ref() == Some(&tag)
        || !matches_switch(action, target, &data, &tag) {
        return Err("RELEASE_UNREADABLE".into());
    }
    Ok(data)
}

fn switch_outcome(data: Value) -> Value {
    if data["ok"] == false || switch_confirmed(&data) { return data; }
    json!({"ok":false,"reason":"SWITCH_UNCONFIRMED"})
}

fn daemon_verified(was_running: bool, daemon: &str) -> bool {
    daemon == if was_running { "connected" } else { "not_running" }
}

fn failure_receipt(mut data: Value, pointer: bool, daemon: &str, was_running: bool) -> Value {
    data["ok"] = json!(false);
    data["recovery"] = json!({
        "pointer_restored": pointer, "was_running": was_running, "daemon": daemon,
    });
    data
}

fn recovery_reason(daemon: &str) -> &'static str {
    if daemon == "RECOVERY_HEARTBEAT_TIMEOUT" { return "RECOVERY_HEARTBEAT_TIMEOUT"; }
    "RECOVERY_INCOMPLETE"
}

fn recovery_result(mut data: Value, pointer: bool, daemon: &str, was_running: bool) -> Value {
    if !pointer || !daemon_verified(was_running, daemon) {
        let primary = data["reason"].clone();
        data["switch_failure"] = primary;
        data["reason"] = json!(recovery_reason(daemon));
        return failure_receipt(data, pointer, daemon, was_running);
    }
    verified_switch_or_failure(data, pointer, daemon, was_running)
}

fn verified_switch_or_failure(data: Value, pointer: bool, daemon: &str, was_running: bool) -> Value {
    if switch_confirmed(&data) { return data; }
    failure_receipt(data, pointer, daemon, was_running)
}

fn switch_with_recovery(
    owner: Option<&str>,
    execute: impl FnOnce() -> Result<Value, String>,
    restore: impl Fn() -> bool,
    resume: impl Fn(Option<&str>) -> &'static str,
) -> Value {
    let data = execute().unwrap_or_else(|reason| json!({"ok":false,"reason":reason}));
    let data = switch_outcome(data);
    let committed = switch_confirmed(&data);
    let mut pointer = committed || restore();
    let mut daemon = if pointer { resume(owner) } else { "unsafe_pointer" };
    if committed && !daemon_verified(owner.is_some(), daemon) {
        let first = daemon;
        pointer = restore();
        daemon = if pointer { resume(owner) } else { "unsafe_pointer" };
        return recovery_result(json!({"ok":false,"reason":"NEW_DAEMON_FAILED","activation":first}), pointer, daemon, owner.is_some());
    }
    recovery_result(data, pointer, daemon, owner.is_some())
}

fn change_personal_release(app: tauri::AppHandle, action: &str, payload: Value) -> Result<Value, String> {
    static CHANGE: Mutex<()> = Mutex::new(());
    let _lock = CHANGE.try_lock().map_err(|_| "UPDATE_BUSY")?;
    let path = resolve_personal_data_dir().join("releases/active_release.json");
    let target = payload["tag"].as_str().unwrap_or_default();
    if action == "apply-fast" && !path.parent().is_some_and(|p| valid_release_target(p, &payload)) {
        return Err("UNSAFE_RELEASE_TARGET".into());
    }
    if !readable_release(&path, target) { return Err("POINTER_UNREADABLE".into()); }
    let old = read_release_pointer(&path).map_err(|_| "POINTER_SNAPSHOT_FAILED")?;
    let saved = pause_for_update(&old, &path, Child::kill)?;
    let result = transactional_switch(&path, &old, &saved, action, target, &payload);
    reload_switched(app, &result);
    Ok(result)
}

fn reload_switched(app: tauri::AppHandle, result: &Value) {
    if result["ok"] == true && result["reload_required"] == true {
        if let Some(w) = app.get_webview_window("main") {
            let _ = w.eval("window.setTimeout(() => window.location.reload(), 550);");
        }
    }
}

#[tauri::command(async)]
fn xuanwu_updater_check(payload: Option<Value>) -> Result<Value, String> {
    let body = payload.unwrap_or_else(|| Value::Object(Map::new()));
    run_personal_updater_cli("check", &body)
}

#[tauri::command(async)]
fn xuanwu_updater_apply_fast(app: tauri::AppHandle, payload: Option<Value>) -> Result<Value, String> {
    change_personal_release(app, "apply-fast", payload.unwrap_or_default())
}

#[tauri::command(async)]
fn xuanwu_updater_rollback(app: tauri::AppHandle, payload: Option<Value>) -> Result<Value, String> {
    change_personal_release(app, "rollback", payload.unwrap_or_default())
}

#[tauri::command(async)]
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
        .args(["-X", "utf8", "-B"])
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
    memory_receipt(&text, out.status.success())
}

fn memory_receipt(text: &str, success: bool) -> Result<Value, String> {
    let data = serde_json::from_str::<Value>(text).map_err(|_| "MEMORY_WRITER_BAD_OUTPUT")?;
    if !success || !data["ok"].is_boolean() {
        return Err("MEMORY_WRITER_FAILED".into());
    }
    Ok(data)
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
        .tooltip("玄武 AI 个人版 (v1.0.5 · Apache-2.0)")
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

fn setup_desktop(app: &mut tauri::App) -> Result<(), Box<dyn std::error::Error>> {
    let res_dir = resolve_resources_dir();
    let _ = reconcile_version_upgrade_and_clean(&res_dir);
    let asset_port = start_local_asset_server(res_dir.clone());
    if asset_port == 0 {
        return Err("ASSET_BIND_FAILED".into());
    }
    app.add_capability(bound_capability(asset_port)?)?;
    let target_url = format!("http://127.0.0.1:{}/index.html", asset_port).parse::<Url>()?;
    let mut config = app.config().app.windows[0].clone();
    config.url = tauri::WebviewUrl::External(target_url.clone());
    tauri::WebviewWindowBuilder::from_config(app, &config)?
        .on_navigation(move |url| {
            let trusted = active_asset_port() == asset_port && trusted_asset(url, asset_port);
            if trusted { invalidate_document(); }
            trusted
        })
        .on_page_load(move |view, payload| {
            if matches!(payload.event(), tauri::webview::PageLoadEvent::Finished) {
                bind_document(&view, payload.url(), asset_port);
            }
        })
        .on_new_window(|_, _| tauri::webview::NewWindowResponse::Deny)
        .initialization_script_for_all_frames(
            "if (window !== window.top) { window.stop(); document.replaceChildren(); }"
        )
        .build()?;
    let res_for_bg = res_dir.clone();
    thread::spawn(move || {
        start_bundled_embedding_if_needed(&res_for_bg);
        auto_start_daemon_if_onboarded();
    });
    let _ = setup_tray(app);
    start_ledger_cursor_watcher(app.handle().clone());
    Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let _ = load_control_bearer_token();
    let _ = DEFAULT_CONTROL_API_PORT;
    let commands: Box<tauri::ipc::InvokeHandler<tauri::Wry>> = Box::new(tauri::generate_handler![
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
        ]);
    let app = tauri::Builder::default()
        .setup(setup_desktop)
        .invoke_handler(move |invoke| {
            if !invoke_current(&invoke) {
                invoke.resolver.reject("UNTRUSTED_ASSET_ORIGIN");
                return true;
            }
            commands(invoke)
        })
        .build(tauri::generate_context!())
        .expect("error while building Xuanwu AI Personal Solo application");

    app.run(|_app_handle, event| {
        if let RunEvent::Exit = event {
            stop_all_managed_children();
        }
    });
}
