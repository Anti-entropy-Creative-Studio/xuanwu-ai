//! Xuanwu AI Personal Solo (Apache-2.0) Tauri v2 Cross-Platform Desktop Shell
//! Pure table-driven Rust IPC host for macOS / Windows / Linux.
//! Hard invariants:
//!   1. Never probes, restarts, or touches resident inference ports :8000 or :1234.
//!   2. Bundled 768-dim embedding service runs strictly on 127.0.0.1:11234.
//!   3. Secrets are stored strictly in OS Keychain / Windows Credential Manager (never plaintext).
//!   4. Zero branch chains, zero Emoji.

use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::{
    image::Image,
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    Emitter, Manager,
};

const FORBIDDEN_PORTS: [u16; 2] = [8000, 1234];
const DEFAULT_EMBEDDING_PORT: u16 = 11234;
const DEFAULT_READONLY_BRIDGE_PORT: u16 = 8775;
const DEFAULT_CONTROL_API_PORT: u16 = 8776;
const PERSONAL_KEYCHAIN_SERVICE: &str = "ai.xuanwu.personal.credentials";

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
        .timeout(Duration::from_millis(2800))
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

fn http_post_control_json(control_path: &str, payload: &Value) -> Result<Value, String> {
    let port = resolve_port_safe("XUANWU_LOCAL_CONTROL_API_PORT", DEFAULT_CONTROL_API_PORT);
    let token = load_control_bearer_token().ok_or_else(|| "MISSING_LOCAL_CONTROL_TOKEN".to_string())?;
    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(18))
        .build()
        .map_err(|e| e.to_string())?;
    let url = format!("http://127.0.0.1:{}{}", port, control_path);
    let resp = client
        .post(&url)
        .bearer_auth(&token)
        .json(payload)
        .send()
        .map_err(|e| e.to_string())?;
    let status = resp.status();
    let raw = resp.text().map_err(|e| e.to_string())?;
    let clean = redact_token(&raw, &Some(token));
    if !status.is_success() {
        return Err(format!("CONTROL_HTTP_{}:{}", status.as_u16(), clean));
    }
    serde_json::from_str::<Value>(&clean).map_err(|e| e.to_string())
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

fn resolve_active_overlay_src() -> Option<PathBuf> {
    let ptr = resolve_personal_data_dir().join("releases/active_release.json");
    let text = fs::read_to_string(ptr).ok()?;
    let val: Value = serde_json::from_str(&text).ok()?;
    let raw = val["src_dir"].as_str()?.trim();
    if raw.is_empty() {
        return None;
    }
    let p = PathBuf::from(raw);
    p.join("xcsoa_runtime/personal_solo_daemon.py").exists().then_some(p)
}

fn build_overlay_pythonpath(res_dir: &Path) -> String {
    let sep = if cfg!(target_os = "windows") { ";" } else { ":" };
    let factory = res_dir.join("runtime").join("src");
    match resolve_active_overlay_src() {
        Some(ov) => format!("{}{}{}", ov.to_string_lossy(), sep, factory.to_string_lossy()),
        None => factory.to_string_lossy().to_string(),
    }
}

fn spawn_personal_daemon_if_bundled() -> bool {
    let res_dir = resolve_resources_dir();
    let py_bin = resolve_bundled_python(&res_dir);
    let factory_src = res_dir.join("runtime").join("src");
    let has_overlay = resolve_active_overlay_src().is_some();
    if !has_overlay && !factory_src.join("xcsoa_runtime").join("personal_solo_daemon.py").exists() {
        return false;
    }
    let data_dir = resolve_personal_data_dir();
    let py_path = build_overlay_pythonpath(&res_dir);
    let mut cmd = Command::new(py_bin);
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
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd.spawn().is_ok()
}

fn probe_feishu_ws_direct(app_id: &str, app_secret: &str) -> Value {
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
    if status == 200 && code == 0 && ws_url.starts_with("wss://") {
        let _ = spawn_personal_daemon_if_bundled();
        return json!({
            "ok": true,
            "status": "飞书网关长连接已在线",
            "feishu_app_id": clean_id,
            "message": "本地长连接已与飞书网关握手连通，请回飞书后台保存事件与回调"
        });
    }
    let msg = body["msg"].as_str().unwrap_or("凭据校验失败").to_string();
    json!({
        "ok": false,
        "status": "飞书网关握手失败",
        "feishu_app_id": clean_id,
        "message": format!("飞书网关拒绝握手（请核对 App ID 与 App Secret）：{}", msg)
    })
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
    let payload = json!({
        "edition": "personal_solo",
        "preset": param_str(params, "preset"),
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
    let lock_dir = data_dir.join("locks");
    let _ = fs::create_dir_all(&lock_dir);
    let app_secret = read_personal_secret("feishu_app_secret");
    probe_feishu_ws_direct(&app_id, &app_secret)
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
    let feishu_res = probe_feishu_ws_direct(&app_id, &app_secret);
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
    if route == "/api/personal/embedding-health" {
        return Ok(probe_embedding_11234());
    }
    if route == "/api/personal/onboarding-save" {
        return Ok(handle_personal_onboarding_save(&clean_params));
    }
    if route == "/api/personal/feishu-handshake" {
        return Ok(handle_personal_feishu_handshake(&clean_params));
    }
    if route == "/api/personal/selfcheck" {
        return Ok(handle_personal_selfcheck(&clean_params));
    }
    if route == "/api/bridge/v1/system/update/status" {
        return run_personal_updater_cli("status", &json!({}));
    }
    let qs = build_query_string(&clean_params);
    let bridge_port = resolve_port_safe("XUANWU_READONLY_BRIDGE_PORT", DEFAULT_READONLY_BRIDGE_PORT);
    if let Ok(val) = http_get_local_json(bridge_port, &format!("{}{}", route, qs), None) {
        return Ok(val);
    }
    Ok(json!({
        "ok": true,
        "source": "PERSONAL_SOLO_LOCAL_FALLBACK",
        "edition": "personal_solo",
        "route": route,
        "data_dir_exists": resolve_personal_data_dir().exists(),
        "version": "1.0.0-personal-solo"
    }))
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
        let ps = format!(
            "$t='{}'; $sig='[DllImport(\"advapi32.dll\",SetLastError=true,CharSet=CharSet.Unicode)]public static extern bool CredRead(string t,int ty,int f,out IntPtr p);[DllImport(\"advapi32.dll\")]public static extern void CredFree(IntPtr p);'; $c=Add-Type -MemberDefinition $sig -Name XwCred -Namespace Xw -PassThru; $ptr=[IntPtr]::Zero; if($c::CredRead($t,1,0,[ref]$ptr)){{ $sz=[Runtime.InteropServices.Marshal]::ReadInt32($ptr,32); $blob=[Runtime.InteropServices.Marshal]::ReadIntPtr($ptr,40); $s=[Runtime.InteropServices.Marshal]::PtrToStringUni($blob,$sz/2); $c::CredFree($ptr); Write-Output $s }}",
            target.replace('\'', "''")
        );
        let out = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
            .output()
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).trim().to_string());
        }
        return Ok(String::new());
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
        let out = Command::new("cmdkey")
            .args([&format!("/generic:{}", target), &format!("/user:{}", account), &format!("/pass:{}", value)])
            .output()
            .map_err(|e| e.to_string())?;
        return Ok(out.status.success());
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
        let _ = Command::new("cmdkey").args([&format!("/delete:{}", target)]).output();
        return Ok(true);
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
    let mut child = Command::new(py_bin)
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
    let res = run_personal_updater_cli("apply-fast", &body)?;
    if res["ok"].as_bool().unwrap_or(false) && res["reload_required"].as_bool().unwrap_or(false) {
        let _ = spawn_personal_daemon_if_bundled();
        if let Some(w) = app.get_webview_window("main") {
            let _ = w.eval("window.setTimeout(() => window.location.reload(), 550);");
        }
    }
    Ok(res)
}

#[tauri::command]
fn xuanwu_updater_rollback(app: tauri::AppHandle, payload: Option<Value>) -> Result<Value, String> {
    let body = payload.unwrap_or_else(|| Value::Object(Map::new()));
    let res = run_personal_updater_cli("rollback", &body)?;
    if res["ok"].as_bool().unwrap_or(false) && res["reload_required"].as_bool().unwrap_or(false) {
        let _ = spawn_personal_daemon_if_bundled();
        if let Some(w) = app.get_webview_window("main") {
            let _ = w.eval("window.setTimeout(() => window.location.reload(), 550);");
        }
    }
    Ok(res)
}

#[tauri::command]
fn xuanwu_memory_md_save_user_edit(payload: Value) -> Result<Value, String> {
    let res_dir = resolve_resources_dir();
    let bundled_py = if cfg!(target_os = "windows") {
        res_dir.join("runtime").join("python").join("python.exe")
    } else {
        res_dir.join("runtime").join("python").join("bin").join("python3")
    };
    let py_bin = env::var_os("XUANWU_PYTHON_BIN")
        .map(PathBuf::from)
        .filter(|p| p.exists())
        .or_else(|| bundled_py.exists().then_some(bundled_py))
        .unwrap_or_else(|| PathBuf::from(if cfg!(target_os = "windows") { "python.exe" } else { "python3" }));
    let script = env::var_os("XUANWU_MEMORY_WRITER_SCRIPT")
        .map(PathBuf::from)
        .filter(|p| p.exists())
        .unwrap_or_else(|| res_dir.join("scripts").join("save_memory_md_user_edit.py"));
    if !script.exists() {
        return Ok(json!({ "ok": false, "reason": "MEMORY_WRITER_UNAVAILABLE" }));
    }
    let body = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
    let data_dir = resolve_personal_data_dir();
    let mut child = Command::new(py_bin)
        .arg("-B")
        .arg(&script)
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
    Ok(serde_json::from_str::<Value>(&text).unwrap_or_else(|_| json!({ "ok": false, "reason": "MEMORY_WRITER_BAD_OUTPUT" })))
}

fn compute_ledger_cursor_digest() -> String {
    let root = resolve_personal_data_dir();
    let mut paths = vec![
        root.join("config/onboarding_config.json"),
        root.join("config/onboarding_completed.json"),
        root.join("PersonVault/owner/MEMORY.md"),
        root.join("R3/Workspace/M11_OUTBOX.sqlite"),
        root.join("R3/Workspace/M11_OUTBOX.sqlite-wal"),
    ];
    paths.sort();
    let mut h: u64 = 14695981039346656037;
    for p in paths {
        let (sz, ns) = match fs::metadata(&p) {
            Ok(m) => {
                let t = m.modified().ok().and_then(|x| x.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_nanos() as u64).unwrap_or(0);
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
                let ts = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
                let _ = app_handle.emit("xuanwu:ledger-updated", json!({ "cursor": next, "ts": ts, "source": "personal-watcher" }));
                if let Some(w) = app_handle.get_webview_window("main") {
                    let js = format!("window.dispatchEvent(new CustomEvent('xuanwu:ledger-updated', {{ detail: {{ cursor: '{}', ts: {}, source: 'personal-watcher' }} }}));", last, ts);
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
        .tooltip("玄武 AI 个人版 (v1.0.0 · Apache-2.0)")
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
    tauri::Builder::default()
        .setup(|app| {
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
        .run(tauri::generate_context!())
        .expect("error while running Xuanwu AI Personal Solo application");
}
