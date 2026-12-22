// Xuanwu AI Personal Solo (Apache-2.0) Native macOS ARM64 WKWebView Host
// 100% TAURI_IPC ABI-compatible, isolated on asset port :48776 & embedding port :11234.
// Data root: ~/Library/Application Support/XuanwuAI-Personal (override via XUANWU_DATA_DIR).
// Hard invariants: zero branch chains, zero Emoji, zero honorifics, hard blocks :8000 and :1234.

import AppKit
import CoreFoundation
import Darwin
import Foundation
import WebKit

private let FORBIDDEN_PORTS: Set<Int> = [8000, 1234]
private let DEFAULT_PERSONAL_ASSET_PORT: UInt16 = 48776
private let DEFAULT_PERSONAL_EMBEDDING_PORT: Int = 11234
private let DEFAULT_PERSONAL_KEYCHAIN_SERVICE = "ai.xuanwu.personal.credentials"
private let BUILTIN_APP_VERSION = "1.0.5"
private let PERSONAL_VERSION_STR = "1.0.5-personal-solo"
private let LOCAL_ASSET_CSP = "frame-ancestors 'none'; frame-src 'none'; child-src 'none'; object-src 'none'; default-src 'self' http://127.0.0.1:48776 http://127.0.0.1:11234 ipc: http://ipc.localhost tauri: data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' http://127.0.0.1:48776 data: blob:; media-src 'self' http://127.0.0.1:48776 data: blob:; font-src 'self' data:; connect-src 'self' http://127.0.0.1:48776 http://127.0.0.1:11234 ipc: http://ipc.localhost"

private let ASSET_MIME_TABLE: [String: String] = [
    "html": "text/html; charset=utf-8",
    "htm": "text/html; charset=utf-8",
    "js": "application/javascript; charset=utf-8",
    "mjs": "application/javascript; charset=utf-8",
    "css": "text/css; charset=utf-8",
    "json": "application/json; charset=utf-8",
    "png": "image/png",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "webp": "image/webp",
    "svg": "image/svg+xml",
    "ico": "image/x-icon",
    "mp3": "audio/mpeg",
    "ogg": "audio/ogg",
    "wav": "audio/wav",
    "m4a": "audio/mp4",
    "mp4": "video/mp4",
    "woff2": "font/woff2",
    "woff": "font/woff",
    "ttf": "font/ttf"
]

private let TAURI_POLYFILL_JS = """
(function() {
  window.__XUANWU_NATIVE_HOST__ = true;
  if (window.__TAURI_INTERNALS__ && typeof window.__TAURI_INTERNALS__.invoke === 'function') return;
  let seq = 0;
  const pending = new Map();
  window.__XUANWU_NATIVE_RESOLVE__ = function(id, ok, payloadJson) {
    const entry = pending.get(id);
    if (!entry) return;
    pending.delete(id);
    let parsed = payloadJson;
    try { parsed = JSON.parse(payloadJson); } catch (_) {}
    if (ok) { entry.resolve(parsed); return; }
    entry.reject(new Error(typeof parsed === 'string' ? parsed : JSON.stringify(parsed)));
  };
  window.__TAURI_INTERNALS__ = Object.freeze({
    invoke: function(cmd, args) {
      return new Promise(function(resolve, reject) {
        const id = ++seq;
        pending.set(id, { resolve: resolve, reject: reject });
        window.webkit.messageHandlers.xuanwuIpc.postMessage({ id: id, page: window.__XUANWU_PAGE__?.id, cmd: String(cmd || ''), args: args || {} });
      });
    }
  });
})();
"""

private let NATIVE_CHROME_CSS_JS = """
(function() {
  const styleId = 'xuanwu-native-macos-chrome-css';
  if (document.getElementById(styleId)) return;
  const style = document.createElement('style');
  style.id = styleId;
  style.textContent = '.macos-dots { display: none !important; visibility: hidden !important; pointer-events: none !important; }';
  (document.head || document.documentElement).appendChild(style);
})();
"""

private func resolvePersonalDataDir() -> URL {
    let env = ProcessInfo.processInfo.environment
    if let custom = env["XUANWU_DATA_DIR"], !custom.isEmpty {
        return URL(fileURLWithPath: custom)
    }
    return FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Application Support/XuanwuAI-Personal")
}

private func resolveSafePort(envKey: String, defaultPort: Int) -> Int {
    let raw = Int(ProcessInfo.processInfo.environment[envKey] ?? "") ?? defaultPort
    return FORBIDDEN_PORTS.contains(raw) ? defaultPort : raw
}

private func spawnInOwnProcessGroup(
    executable: String,
    arguments: [String],
    environment: [String: String],
    logPath: String
) -> pid_t? {
    FileManager.default.createFile(atPath: logPath, contents: nil)
    let logFd = Darwin.open(logPath, O_WRONLY | O_CREAT | O_APPEND, 0o644)
    var actions: posix_spawn_file_actions_t?
    posix_spawn_file_actions_init(&actions)
    defer { posix_spawn_file_actions_destroy(&actions) }
    if logFd >= 0 {
        posix_spawn_file_actions_adddup2(&actions, logFd, STDOUT_FILENO)
        posix_spawn_file_actions_adddup2(&actions, logFd, STDERR_FILENO)
        posix_spawn_file_actions_addclose(&actions, logFd)
    }
    var attr: posix_spawnattr_t?
    posix_spawnattr_init(&attr)
    defer { posix_spawnattr_destroy(&attr) }
    posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_SETPGROUP))
    posix_spawnattr_setpgroup(&attr, 0)

    let argvStrings = [executable] + arguments
    var cArgs: [UnsafeMutablePointer<CChar>?] = argvStrings.map { strdup($0) }
    cArgs.append(nil)
    defer { for p in cArgs { if let ptr = p { free(ptr) } } }

    let envStrings = environment.map { "\($0.key)=\($0.value)" }
    var cEnv: [UnsafeMutablePointer<CChar>?] = envStrings.map { strdup($0) }
    cEnv.append(nil)
    defer { for p in cEnv { if let ptr = p { free(ptr) } } }

    var childPid: pid_t = 0
    let rc = posix_spawn(&childPid, executable, &actions, &attr, &cArgs, &cEnv)
    if logFd >= 0 { Darwin.close(logFd) }
    return (rc == 0 && childPid > 0) ? childPid : nil
}

private func isPidAlive(_ pid: pid_t) -> Bool {
    if pid <= 0 { return false }
    var status: Int32 = 0
    let w = Darwin.waitpid(pid, &status, WNOHANG)
    if w == pid { return false }
    return Darwin.kill(pid, 0) == 0
}

private func requestGroupTermination(_ pid: pid_t) {
    _ = Darwin.killpg(pid, SIGTERM)
    _ = Darwin.kill(pid, SIGTERM)
}

private func forceGroupTermination(_ pid: pid_t) {
    _ = Darwin.killpg(pid, SIGKILL)
    _ = Darwin.kill(pid, SIGKILL)
}

private func reapProcessGroup(_ pid: pid_t) {
    if pid <= 0 { return }
    requestGroupTermination(pid)
    let deadline = Date().addingTimeInterval(2.5)
    while isPidAlive(pid) && Date() < deadline {
        usleep(60_000)
    }
    if isPidAlive(pid) {
        forceGroupTermination(pid)
        var status: Int32 = 0
        _ = Darwin.waitpid(pid, &status, WNOHANG)
    }
}

final class PersonalEmbeddingSupervisor {
    private var childPid: pid_t = 0
    private let port: Int
    private let lock = NSLock()
    private var ownsChild = false

    init(port: Int = resolveSafePort(envKey: "XUANWU_EMBEDDING_PORT", defaultPort: DEFAULT_PERSONAL_EMBEDDING_PORT)) {
        self.port = FORBIDDEN_PORTS.contains(port) ? DEFAULT_PERSONAL_EMBEDDING_PORT : port
    }

    func probeHealth(timeoutSec: Double = 3.5) -> [String: Any] {
        let endpoint = "http://127.0.0.1:\(port)/v1/embeddings"
        guard let url = URL(string: endpoint) else {
            return ["ok": false, "dim": 0, "endpoint": endpoint, "error": "INVALID_URL"]
        }
        let cfg = URLSessionConfiguration.ephemeral
        cfg.connectionProxyDictionary = [:]
        cfg.timeoutIntervalForRequest = timeoutSec
        let session = URLSession(configuration: cfg)
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        let body: [String: Any] = ["model": "embeddinggemma-300m-qat", "input": ["玄武个人版 768 维向量探针"]]
        req.httpBody = try? JSONSerialization.data(withJSONObject: body)

        let sem = DispatchSemaphore(value: 0)
        var result: [String: Any] = ["ok": false, "dim": 0, "endpoint": endpoint, "error": "NO_RESPONSE"]
        session.dataTask(with: req) { data, resp, err in
            defer { sem.signal() }
            if let e = err {
                result = ["ok": false, "dim": 0, "endpoint": endpoint, "error": e.localizedDescription]
                return
            }
            guard let http = resp as? HTTPURLResponse, (200...299).contains(http.statusCode), let d = data else {
                let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
                result = ["ok": false, "dim": 0, "endpoint": endpoint, "error": "HTTP_\(code)"]
                return
            }
            if let obj = try? JSONSerialization.jsonObject(with: d) as? [String: Any],
               let rows = obj["data"] as? [[String: Any]],
               let vec = rows.first?["embedding"] as? [Any] {
                let dim = vec.count
                result = [
                    "ok": dim == 768,
                    "dim": dim,
                    "endpoint": endpoint,
                    "error": dim == 768 ? "" : "UNEXPECTED_DIM_\(dim)"
                ]
                return
            }
            result = ["ok": false, "dim": 0, "endpoint": endpoint, "error": "MALFORMED_EMBEDDING_JSON"]
        }.resume()
        let waitRes = sem.wait(timeout: .now() + timeoutSec + 0.5)
        if waitRes == .timedOut { session.invalidateAndCancel() }
        if waitRes == .success { session.finishTasksAndInvalidate() }
        return result
    }

    private func resolveBinaryAndModel(resourceDir: URL?) -> (String, String)? {
        let fm = FileManager.default
        let env = ProcessInfo.processInfo.environment
        let envBin = env["XUANWU_LLAMA_SERVER"] ?? ""
        let envModel = env["XUANWU_EMBEDDING_GGUF"] ?? ""
        let bundleBin = resourceDir?.appendingPathComponent("runtime/llama/llama-server").path ?? ""
        let bundleModel = resourceDir?.appendingPathComponent("models/google_embeddinggemma-300M-qat-Q8_0.gguf").path ?? ""
        let bin = fm.isExecutableFile(atPath: envBin) ? envBin : (fm.isExecutableFile(atPath: bundleBin) ? bundleBin : "")
        let model = fm.isReadableFile(atPath: envModel) ? envModel : (fm.isReadableFile(atPath: bundleModel) ? bundleModel : "")
        if bin.isEmpty || model.isEmpty { return nil }
        return (bin, model)
    }

    func startIfBundled(resourceDir: URL?) {
        lock.lock()
        defer { lock.unlock() }
        if ownsChild && isPidAlive(childPid) { return }
        if (probeHealth(timeoutSec: 1.2)["ok"] as? Bool) == true { return }
        guard let (binPath, modelPath) = resolveBinaryAndModel(resourceDir: resourceDir) else { return }

        var env = ProcessInfo.processInfo.environment
        env["NO_PROXY"] = "127.0.0.1,localhost"
        let logDir = resolvePersonalDataDir().appendingPathComponent("logs")
        try? FileManager.default.createDirectory(at: logDir, withIntermediateDirectories: true)
        let logPath = logDir.appendingPathComponent("embedding_11234.log").path
        let args = [
            "--embedding",
            "--pooling", "mean",
            "-m", modelPath,
            "--host", "127.0.0.1",
            "--port", String(port),
            "-c", "2048",
            "--no-webui"
        ]
        if let pid = spawnInOwnProcessGroup(executable: binPath, arguments: args, environment: env, logPath: logPath) {
            childPid = pid
            ownsChild = true
        }
    }

    func stop() {
        lock.lock()
        let pid = childPid
        let owned = ownsChild
        childPid = 0
        ownsChild = false
        lock.unlock()
        guard owned, pid > 0 else { return }
        reapProcessGroup(pid)
    }
}

final class PersonalFeishuWsSupervisor {
    private let lock = NSLock()
    private var wsSession: URLSession?
    private var wsTask: URLSessionWebSocketTask?
    private var pingTimer: DispatchSourceTimer?
    private var connectedAppId = ""
    private var connected = false

    func isConnectedFor(appId: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return connected && !appId.isEmpty && connectedAppId == appId
    }

    func disconnect() {
        lock.lock()
        let timer = pingTimer
        let task = wsTask
        let session = wsSession
        pingTimer = nil
        wsTask = nil
        wsSession = nil
        connected = false
        connectedAppId = ""
        lock.unlock()
        timer?.cancel()
        task?.cancel(with: .goingAway, reason: nil)
        session?.invalidateAndCancel()
    }

    private func fetchWsEndpoint(appId: String, appSecret: String) -> (Bool, String, String) {
        guard let url = URL(string: "https://open.feishu.cn/callback/ws/endpoint") else {
            return (false, "", "飞书长连接网关地址无效")
        }
        let cfg = URLSessionConfiguration.ephemeral
        cfg.connectionProxyDictionary = [:]
        cfg.timeoutIntervalForRequest = 12.0
        let session = URLSession(configuration: cfg)
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("zh", forHTTPHeaderField: "locale")
        req.httpBody = try? JSONSerialization.data(withJSONObject: ["AppID": appId, "AppSecret": appSecret])

        let sem = DispatchSemaphore(value: 0)
        var outcome: (Bool, String, String) = (false, "", "飞书网关连接超时，请检查网络直连状态")
        session.dataTask(with: req) { data, resp, err in
            defer { sem.signal() }
            if let e = err {
                outcome = (false, "", "无法直连飞书网关：\(e.localizedDescription)")
                return
            }
            let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
            guard let d = data, let obj = try? JSONSerialization.jsonObject(with: d) as? [String: Any] else {
                outcome = (false, "", "飞书网关返回异常响应 (HTTP \(status))")
                return
            }
            let code = (obj["code"] as? Int) ?? -1
            let dataObj = obj["data"] as? [String: Any]
            let wsUrl = String(describing: dataObj?["URL"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            if status == 200 && code == 0 && wsUrl.hasPrefix("wss://") {
                outcome = (true, wsUrl, "")
                return
            }
            let rawMsg = String(describing: obj["msg"] ?? "HTTP \(status) / code \(code)")
            outcome = (false, "", "飞书网关拒绝握手（请核对 App ID 与 App Secret）：\(rawMsg)")
        }.resume()
        let waitRes = sem.wait(timeout: .now() + 13.0)
        if waitRes == .timedOut { session.invalidateAndCancel() }
        if waitRes == .success { session.finishTasksAndInvalidate() }
        return outcome
    }

    private func startKeepaliveTimer(task: URLSessionWebSocketTask) -> DispatchSourceTimer {
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        timer.schedule(deadline: .now() + 20.0, repeating: 20.0, leeway: .seconds(2))
        timer.setEventHandler { [weak self, weak task] in
            guard let t = task else { return }
            t.sendPing { err in
                if err != nil { self?.disconnect() }
            }
        }
        timer.resume()
        return timer
    }

    func connectPreHandshake(appId: String, appSecret: String) -> [String: Any] {
        let cleanId = appId.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanSec = appSecret.trimmingCharacters(in: .whitespacesAndNewlines)
        if cleanId.isEmpty || cleanSec.isEmpty {
            return [
                "ok": false,
                "status": "尚未配置飞书应用凭证",
                "feishu_app_id": cleanId,
                "message": "请先填写飞书 App ID 与 App Secret 后再启动本地长连接握手"
            ]
        }
        disconnect()
        let (epOk, wsUrlStr, epErr) = fetchWsEndpoint(appId: cleanId, appSecret: cleanSec)
        if !epOk {
            return [
                "ok": false,
                "status": "飞书网关握手失败",
                "feishu_app_id": cleanId,
                "message": epErr
            ]
        }
        guard let wsUrl = URL(string: wsUrlStr) else {
            return ["ok": false, "status": "飞书网关地址无效", "feishu_app_id": cleanId, "message": "飞书返回的 WebSocket 地址格式无效"]
        }
        let cfg = URLSessionConfiguration.ephemeral
        cfg.connectionProxyDictionary = [:]
        cfg.timeoutIntervalForRequest = 12.0
        let session = URLSession(configuration: cfg)
        let task = session.webSocketTask(with: wsUrl)
        task.resume()

        let sem = DispatchSemaphore(value: 0)
        var pingErr: Error? = nil
        task.sendPing { err in
            pingErr = err
            sem.signal()
        }
        let waitRes = sem.wait(timeout: .now() + 10.0)
        if waitRes != .success || pingErr != nil {
            task.cancel(with: .goingAway, reason: nil)
            session.invalidateAndCancel()
            let reason = pingErr?.localizedDescription ?? "WebSocket 握手保活超时"
            return [
                "ok": false,
                "status": "WebSocket 握手未连通",
                "feishu_app_id": cleanId,
                "message": "已获取飞书网关地址但长连接握手未连通：\(reason)"
            ]
        }
        let timer = startKeepaliveTimer(task: task)
        lock.lock()
        wsSession = session
        wsTask = task
        pingTimer = timer
        connectedAppId = cleanId
        connected = true
        lock.unlock()
        return [
            "ok": true,
            "status": "飞书网关长连接已在线",
            "feishu_app_id": cleanId,
            "message": "本地长连接已与飞书网关握手连通，请回飞书后台保存事件与回调"
        ]
    }
}

private func parseSemverTuple(_ raw: String) -> (Int, Int, Int) {
    var nums: [Int] = []
    var buf = ""
    for ch in raw {
        if ch >= "0" && ch <= "9" {
            buf.append(ch)
            continue
        }
        if !buf.isEmpty {
            if let n = Int(buf) { nums.append(n) }
            buf = ""
            if nums.count >= 3 { break }
        }
    }
    if !buf.isEmpty && nums.count < 3, let n = Int(buf) {
        nums.append(n)
    }
    let maj = nums.count > 0 ? nums[0] : 0
    let min = nums.count > 1 ? nums[1] : 0
    let pat = nums.count > 2 ? nums[2] : 0
    return (maj, min, pat)
}

private func isOverlayTagStale(_ tag: String) -> Bool {
    return parseSemverTuple(tag) <= parseSemverTuple(BUILTIN_APP_VERSION)
}

private func quarantineStaleOverlayPointer(dataDir: URL, ptrUrl: URL) {
    let tsMs = Int64(Date().timeIntervalSince1970 * 1000)
    let backup = dataDir.appendingPathComponent("releases/quarantined_active_release_\(tsMs).json")
    try? FileManager.default.moveItem(at: ptrUrl, to: backup)
}

private func resolveActiveOverlayPaths() -> (wwwDir: URL?, srcDir: URL?, tag: String) {
    let dataDir = resolvePersonalDataDir()
    let ptrUrl = dataDir.appendingPathComponent("releases/active_release.json")
    guard let data = try? Data(contentsOf: ptrUrl),
          let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
        return (nil, nil, "builtin")
    }
    let fm = FileManager.default
    let rawTag = (obj["active_tag"] as? String) ?? (obj["tag"] as? String) ?? (obj["version"] as? String) ?? ""
    let tag = rawTag.trimmingCharacters(in: .whitespacesAndNewlines)
    if isOverlayTagStale(tag) {
        quarantineStaleOverlayPointer(dataDir: dataDir, ptrUrl: ptrUrl)
        return (nil, nil, "builtin")
    }
    let rawWww = String(describing: obj["www_dir"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    let rawSrc = String(describing: obj["src_dir"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    let wwwUrl = (!rawWww.isEmpty && fm.fileExists(atPath: rawWww + "/index.html")) ? URL(fileURLWithPath: rawWww) : nil
    let srcUrl = (!rawSrc.isEmpty && fm.fileExists(atPath: rawSrc + "/xcsoa_runtime/personal_solo_daemon.py")) ? URL(fileURLWithPath: rawSrc) : nil
    return (wwwUrl, srcUrl, tag)
}

private func runSecurityHelper(_ toolArgs: [String]) -> (Int32, String) {
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: "/usr/bin/security")
    proc.arguments = toolArgs
    let pipe = Pipe()
    proc.standardOutput = pipe
    proc.standardError = Pipe()
    try? proc.run()
    proc.waitUntilExit()
    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    let out = (String(data: data, encoding: .utf8) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    return (proc.terminationStatus, out)
}

private func isSecretMissingOrCorrupt(_ val: String) -> Bool {
    return val.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || val.contains("\0") || val.contains("\u{FFFD}")
}

private func clearDirChildrenSafe(_ dir: URL) {
    let fm = FileManager.default
    guard let items = try? fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil) else { return }
    for item in items {
        try? fm.removeItem(at: item)
    }
}

private func reconcileVersionUpgradeAndClean() -> Bool {
    let fm = FileManager.default
    let dataDir = resolvePersonalDataDir()
    let cfgDir = dataDir.appendingPathComponent("config")
    let locksDir = dataDir.appendingPathComponent("locks")
    try? fm.createDirectory(at: cfgDir, withIntermediateDirectories: true)

    let bootFile = cfgDir.appendingPathComponent("host_boot_version.json")
    var prevVersion = "0.0.0"
    if let data = try? Data(contentsOf: bootFile),
       let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
       let v = obj["version"] as? String {
        prevVersion = v
    }
    let upgraded = parseSemverTuple(prevVersion) < parseSemverTuple(BUILTIN_APP_VERSION)

    // 1. Overlay Version Guard: always quarantine active_release.json when tag <= BUILTIN_APP_VERSION.
    _ = resolveActiveOverlayPaths()

    // 2. On version upgrade: stop lingering old daemon, clear stale locks & WKWebView HTTP disk caches.
    if upgraded {
        let statusFile = locksDir.appendingPathComponent("personal_solo_daemon_status.json")
        if let sd = try? Data(contentsOf: statusFile),
           let so = try? JSONSerialization.jsonObject(with: sd) as? [String: Any],
           let oldPid = so["pid"] as? Int,
           oldPid > 0 && pid_t(oldPid) != getpid() {
            reapProcessGroup(pid_t(oldPid))
        }
        clearDirChildrenSafe(locksDir)
        let cacheTypes: Set<String> = [WKWebsiteDataTypeDiskCache, WKWebsiteDataTypeMemoryCache]
        WKWebsiteDataStore.default().removeData(ofTypes: cacheTypes, modifiedSince: Date.distantPast) {}
    }

    // 3. Heal v1.0.0 false-positive onboarding_completed.json when native Keychain secrets are missing/corrupt.
    var healed = false
    let markerUrl = cfgDir.appendingPathComponent("onboarding_completed.json")
    if fm.fileExists(atPath: markerUrl.path) {
        var routeId = ""
        if let cd = try? Data(contentsOf: cfgDir.appendingPathComponent("onboarding_config.json")),
           let co = try? JSONSerialization.jsonObject(with: cd) as? [String: Any] {
            routeId = ((co["model_route_id"] as? String) ?? (co["preset"] as? String) ?? "").lowercased()
        }
        let localRoutes: Set<String> = ["local_omlx", "local_ollama", "local_lmstudio"]
        let isLocal = localRoutes.contains(routeId)
        let (fCode, fSec) = runSecurityHelper(["find-generic-password", "-s", DEFAULT_PERSONAL_KEYCHAIN_SERVICE, "-a", "feishu_app_secret", "-w"])
        let (mCode, mKey) = runSecurityHelper(["find-generic-password", "-s", DEFAULT_PERSONAL_KEYCHAIN_SERVICE, "-a", "model_api_key", "-w"])
        let feishuBad = (fCode != 0) || isSecretMissingOrCorrupt(fSec)
        let modelBad = !isLocal && ((mCode != 0) || isSecretMissingOrCorrupt(mKey))
        if feishuBad && fCode == 0 {
            _ = runSecurityHelper(["delete-generic-password", "-s", DEFAULT_PERSONAL_KEYCHAIN_SERVICE, "-a", "feishu_app_secret"])
        }
        if modelBad && mCode == 0 {
            _ = runSecurityHelper(["delete-generic-password", "-s", DEFAULT_PERSONAL_KEYCHAIN_SERVICE, "-a", "model_api_key"])
        }
        if feishuBad || modelBad {
            let bakUrl = cfgDir.appendingPathComponent("onboarding_completed.v1_0_0_invalid.bak")
            try? fm.removeItem(at: bakUrl)
            try? fm.moveItem(at: markerUrl, to: bakUrl)
            healed = true
        }
    }

    let bootObj: [String: Any] = [
        "version": BUILTIN_APP_VERSION,
        "previous_version": prevVersion,
        "upgraded": upgraded,
        "onboarding_healed": healed,
        "updated_at_ms": Int64(Date().timeIntervalSince1970 * 1000)
    ]
    if let d = try? JSONSerialization.data(withJSONObject: bootObj, options: [.prettyPrinted, .sortedKeys]) {
        try? d.write(to: bootFile, options: .atomic)
    }
    return healed
}

final class PersonalDaemonSupervisor {
    private let lock = NSLock()
    private var childPid: pid_t = 0
    private var activeAppId = ""

    func isRunningFor(appId: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return childPid > 0 && isPidAlive(childPid) && (!appId.isEmpty && activeAppId == appId)
    }

    func resolveBundledPythonAndSrc(resourceDir: URL?) -> (String, String)? {
        let fm = FileManager.default
        let env = ProcessInfo.processInfo.environment
        let envPy = env["XUANWU_PYTHON_BIN"] ?? ""
        let bundlePy = resourceDir?.appendingPathComponent("runtime/python/bin/python3").path ?? ""
        let pyBin = fm.isExecutableFile(atPath: envPy) ? envPy : (fm.isExecutableFile(atPath: bundlePy) ? bundlePy : "")
        let envSrc = env["XUANWU_RUNTIME_SRC"] ?? ""
        let bundleSrc = resourceDir?.appendingPathComponent("runtime/src").path ?? ""
        let factorySrc = fm.fileExists(atPath: envSrc + "/xcsoa_runtime/personal_solo_daemon.py")
            ? envSrc
            : (fm.fileExists(atPath: bundleSrc + "/xcsoa_runtime/personal_solo_daemon.py") ? bundleSrc : "")
        let overlay = resolveActiveOverlayPaths()
        let overlaySrc = overlay.srcDir?.path ?? ""
        if pyBin.isEmpty || (overlaySrc.isEmpty && factorySrc.isEmpty) { return nil }
        let pythonPath = (!overlaySrc.isEmpty && !factorySrc.isEmpty)
            ? "\(overlaySrc):\(factorySrc)"
            : (overlaySrc.isEmpty ? factorySrc : overlaySrc)
        return (pyBin, pythonPath)
    }

    private func childExit(_ pid: pid_t) -> Bool? {
        var status: Int32 = 0
        let actual = Darwin.waitpid(pid, &status, WNOHANG)
        if actual == 0 { return false }
        guard actual == pid else { return nil }
        return true
    }

    private func awaitUpdateExit(_ pid: pid_t, seconds: Double) -> Bool? {
        let deadline = ProcessInfo.processInfo.systemUptime + seconds
        repeat {
            guard let exited = childExit(pid) else { return nil }
            if exited { return true }
            usleep(60_000)
        } while ProcessInfo.processInfo.systemUptime < deadline
        return childExit(pid)
    }

    private func stopUpdateChild(_ pid: pid_t) -> String? {
        guard let stopped = childExit(pid) else { return nil }
        if stopped { return "already_exited" }
        requestGroupTermination(pid)
        guard let exited = awaitUpdateExit(pid, seconds: 2.5) else { return nil }
        if exited { return "exit_confirmed" }
        return forceUpdateExit(pid)
    }

    private func forceUpdateExit(_ pid: pid_t) -> String? {
        guard let stopped = childExit(pid) else { return nil }
        if stopped { return "exit_confirmed" }
        forceGroupTermination(pid)
        guard awaitUpdateExit(pid, seconds: 2.5) == true else { return nil }
        return "exit_confirmed"
    }

    func updateIdentity() -> (pid_t, String) {
        lock.lock()
        defer { lock.unlock() }
        return (childPid, activeAppId)
    }

    func pauseForUpdate(pid: pid_t, owner: String) -> String? {
        lock.lock()
        defer { lock.unlock() }
        guard childPid == pid, activeAppId == owner else { return nil }
        return pauseOwnedChild(pid, owner)
    }

    private func pauseOwnedChild(_ pid: pid_t, _ owner: String) -> String? {
        if pid == 0 && owner.isEmpty { return "not_running" }
        guard pid > 0, !owner.isEmpty, let receipt = stopUpdateChild(pid) else { return nil }
        childPid = 0
        activeAppId = ""
        return receipt
    }

    func recoveryState(_ owner: String, _ pid: pid_t) -> String {
        lock.lock()
        defer { lock.unlock() }
        guard pid > 0, childPid == pid, activeAppId == owner, let exited = childExit(pid) else {
            return "exit_unconfirmed"
        }
        if exited {
            childPid = 0
            activeAppId = ""
            return "restart_failed"
        }
        return "running"
    }

    func startIfConfigured(resourceDir: URL?, appId: String, feishuWs: PersonalFeishuWsSupervisor?) -> Bool {
        let cleanId = appId.trimmingCharacters(in: .whitespacesAndNewlines)
        if cleanId.isEmpty { return false }
        lock.lock()
        let alreadyUp = (childPid > 0 && isPidAlive(childPid) && activeAppId == cleanId)
        lock.unlock()
        if alreadyUp { return true }
        guard let (pyBin, srcRoot) = resolveBundledPythonAndSrc(resourceDir: resourceDir) else { return false }

        // Smooth handoff: close native pre-handshake WS right before daemon takes over single App ID socket.
        stop()
        feishuWs?.disconnect()

        var env = ProcessInfo.processInfo.environment
        for proxyKey in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
            env.removeValue(forKey: proxyKey)
        }
        env["NO_PROXY"] = "open.feishu.cn,msg-frontier.feishu.cn,.feishu.cn,.larksuite.com,127.0.0.1,localhost"
        env["no_proxy"] = env["NO_PROXY"]
        env["PYTHONPATH"] = srcRoot
        env["XUANWU_DATA_DIR"] = resolvePersonalDataDir().path
        let logDir = resolvePersonalDataDir().appendingPathComponent("logs")
        try? FileManager.default.createDirectory(at: logDir, withIntermediateDirectories: true)
        let logPath = logDir.appendingPathComponent("personal_solo_daemon.log").path
        guard let pid = spawnInOwnProcessGroup(
            executable: pyBin,
            arguments: ["-B", "-m", "xcsoa_runtime.personal_solo_daemon"],
            environment: env,
            logPath: logPath
        ) else { return false }
        lock.lock()
        childPid = pid
        activeAppId = cleanId
        lock.unlock()
        return true
    }

    func currentPid() -> pid_t {
        lock.lock()
        defer { lock.unlock() }
        return childPid
    }

    func waitForDaemonConnected(appId: String, expectedPid: pid_t, timeoutSec: Double = 12.0) -> (Bool, String) {
        let statusUrl = resolvePersonalDataDir().appendingPathComponent("locks/personal_solo_daemon_status.json")
        let deadline = Date().addingTimeInterval(timeoutSec)
        var lastError = "守护进程在 \(Int(timeoutSec)) 秒内未上报 CONNECTED 心跳状态"
        while Date() < deadline {
            if let data = try? Data(contentsOf: statusUrl),
               let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
                let st = String(describing: obj["state"] ?? "")
                let stApp = String(describing: obj["feishu_app_id"] ?? "")
                let stPid = (obj["pid"] as? Int) ?? 0
                let hbMs = (obj["heartbeat_ts_ms"] as? Int64) ?? Int64((obj["heartbeat_ts_ms"] as? Int) ?? 0)
                let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
                let fresh = (hbMs > 0) && (nowMs - hbMs <= 15_000)
                if st == "CONNECTED" && stApp == appId && (expectedPid <= 0 || pid_t(stPid) == expectedPid) && fresh && isPidAlive(pid_t(stPid)) {
                    return (true, "本地飞书守护进程已真实建连并保持心跳在线")
                }
                let errMsg = String(describing: obj["last_error"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                if !errMsg.isEmpty { lastError = errMsg }
                if st == "STOPPED" && (expectedPid <= 0 || pid_t(stPid) == expectedPid) {
                    return (false, lastError)
                }
            }
            if expectedPid > 0 && !isPidAlive(expectedPid) {
                return (false, "守护进程提前退出：\(lastError)")
            }
            usleep(250_000)
        }
        return (false, lastError)
    }

    func stop() {
        lock.lock()
        let pid = childPid
        childPid = 0
        activeAppId = ""
        lock.unlock()
        if pid > 0 { reapProcessGroup(pid) }
    }
}

final class XuanwuPersonalIpcRouter: NSObject, WKScriptMessageHandler {
    weak var webView: WKWebView?
    weak var mainWindow: NSWindow?
    weak var assetServer: LocalBundleAssetServer?
    let embeddingSupervisor: PersonalEmbeddingSupervisor
    let feishuWsSupervisor: PersonalFeishuWsSupervisor
    let daemonSupervisor: PersonalDaemonSupervisor
    var bootOnboardingHealed: Bool = false

    init(
        embeddingSupervisor: PersonalEmbeddingSupervisor,
        feishuWsSupervisor: PersonalFeishuWsSupervisor,
        daemonSupervisor: PersonalDaemonSupervisor
    ) {
        self.embeddingSupervisor = embeddingSupervisor
        self.feishuWsSupervisor = feishuWsSupervisor
        self.daemonSupervisor = daemonSupervisor
        super.init()
    }

    private func homeDir() -> URL {
        return FileManager.default.homeDirectoryForCurrentUser
    }

    private func controlPort() -> Int {
        return resolveSafePort(envKey: "XUANWU_LOCAL_CONTROL_API_PORT", defaultPort: 8776)
    }

    private func readonlyPort() -> Int {
        return resolveSafePort(envKey: "XUANWU_READONLY_BRIDGE_PORT", defaultPort: 8775)
    }

    private func buildQuery(_ params: [String: Any]) -> String {
        var items: [URLQueryItem] = []
        for k in params.keys.sorted() {
            guard let val = params[k], !(val is NSNull) else { continue }
            let s = String(describing: val)
            if !s.isEmpty { items.append(URLQueryItem(name: k, value: s)) }
        }
        guard !items.isEmpty else { return "" }
        var comps = URLComponents()
        comps.queryItems = items
        return comps.percentEncodedQuery.map { "?" + $0 } ?? ""
    }

    private func syncHttpJson(port: Int, method: String, pathAndQuery: String, bodyObj: Any?) -> Any? {
        if FORBIDDEN_PORTS.contains(port) { return nil }
        guard let url = URL(string: "http://127.0.0.1:\(port)\(pathAndQuery)") else { return nil }
        let cfg = URLSessionConfiguration.ephemeral
        cfg.connectionProxyDictionary = [:]
        cfg.timeoutIntervalForRequest = (method == "POST") ? 12.0 : 3.5
        let session = URLSession(configuration: cfg)
        var req = URLRequest(url: url)
        req.httpMethod = method
        if let body = bodyObj, let data = try? JSONSerialization.data(withJSONObject: body) {
            req.httpBody = data
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        let sem = DispatchSemaphore(value: 0)
        var resultObj: Any? = nil
        session.dataTask(with: req) { data, resp, _ in
            defer { sem.signal() }
            guard let http = resp as? HTTPURLResponse, (200...299).contains(http.statusCode), let d = data else { return }
            resultObj = try? JSONSerialization.jsonObject(with: d)
        }.resume()
        let waitRes = sem.wait(timeout: .now() + ((method == "POST") ? 13.0 : 4.0))
        if waitRes == .timedOut { session.invalidateAndCancel() }
        if waitRes == .success { session.finishTasksAndInvalidate() }
        return resultObj
    }

    private func strParam(_ params: [String: Any], _ key: String) -> String {
        return String(describing: params[key] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func readKeychainSecret(_ account: String) -> String {
        let (code, val) = runSecurity(["find-generic-password", "-s", DEFAULT_PERSONAL_KEYCHAIN_SERVICE, "-a", account, "-w"])
        return (code == 0) ? val : ""
    }

    private func handleSaveOnboarding(_ params: [String: Any]) -> [String: Any] {
        let dataDir = resolvePersonalDataDir()
        let cfgDir = dataDir.appendingPathComponent("config")
        try? FileManager.default.createDirectory(at: cfgDir, withIntermediateDirectories: true)
        let cfgFile = cfgDir.appendingPathComponent("onboarding_config.json")
        let fastModel = strParam(params, "fast_model_name")
        let legacyModel = strParam(params, "model_name")
        let resolvedFast = fastModel.isEmpty ? legacyModel : fastModel
        let deepRaw = strParam(params, "deep_model_name")
        let resolvedDeep = deepRaw.isEmpty ? resolvedFast : deepRaw
        let presetVal = strParam(params, "preset")
        let payload: [String: Any] = [
            "edition": "personal_solo",
            "preset": presetVal,
            "model_route_id": presetVal,
            "model_base_url": strParam(params, "model_base_url"),
            "model_name": resolvedFast,
            "fast_model_name": resolvedFast,
            "deep_model_name": resolvedDeep,
            "feishu_app_id": strParam(params, "feishu_app_id"),
            "embedding_port": resolveSafePort(envKey: "XUANWU_EMBEDDING_PORT", defaultPort: DEFAULT_PERSONAL_EMBEDDING_PORT),
            "keychain_service": DEFAULT_PERSONAL_KEYCHAIN_SERVICE
        ]
        var saved = false
        if let d = try? JSONSerialization.data(withJSONObject: payload, options: [.prettyPrinted, .sortedKeys]) {
            saved = (try? d.write(to: cfgFile, options: .atomic)) != nil
        }
        return ["ok": saved, "config_path": cfgFile.path]
    }

    private func handleFeishuHandshake(_ params: [String: Any]) -> [String: Any] {
        let appId = strParam(params, "feishu_app_id")
        let lockDir = resolvePersonalDataDir().appendingPathComponent("locks")
        try? FileManager.default.createDirectory(at: lockDir, withIntermediateDirectories: true)
        let appSecret = readKeychainSecret("feishu_app_secret")
        daemonSupervisor.stop()
        let pre = feishuWsSupervisor.connectPreHandshake(appId: appId, appSecret: appSecret)
        let preOk = (pre["ok"] as? Bool) ?? false
        if !preOk { return pre }
        if daemonSupervisor.resolveBundledPythonAndSrc(resourceDir: Bundle.main.resourceURL) != nil {
            let started = daemonSupervisor.startIfConfigured(
                resourceDir: Bundle.main.resourceURL,
                appId: appId,
                feishuWs: feishuWsSupervisor
            )
            if !started {
                return [
                    "ok": false,
                    "status": "本地守护进程启动失败",
                    "feishu_app_id": appId,
                    "message": "飞书凭证已校验，但本地守护进程拉起失败"
                ]
            }
            let (ready, detail) = daemonSupervisor.waitForDaemonConnected(
                appId: appId,
                expectedPid: daemonSupervisor.currentPid(),
                timeoutSec: 12.0
            )
            if !ready {
                return [
                    "ok": false,
                    "status": "本地飞书守护未就绪",
                    "feishu_app_id": appId,
                    "message": "本地飞书长连接守护未进入在线心跳态：\(detail)"
                ]
            }
            return [
                "ok": true,
                "status": "飞书网关长连接已在线",
                "feishu_app_id": appId,
                "message": "本地飞书守护进程已真实建连并保持心跳在线，请回飞书后台保存事件与回调"
            ]
        }
        return pre
    }

    private func handleOnboardingState() -> [String: Any] {
        let cfgDir = resolvePersonalDataDir().appendingPathComponent("config")
        let completed = FileManager.default.fileExists(atPath: cfgDir.appendingPathComponent("onboarding_completed.json").path)
        var configObj: [String: Any] = [:]
        if let d = try? Data(contentsOf: cfgDir.appendingPathComponent("onboarding_config.json")),
           let o = try? JSONSerialization.jsonObject(with: d) as? [String: Any] {
            configObj = o
        }
        return [
            "ok": true,
            "completed": completed,
            "onboarding_healed": bootOnboardingHealed,
            "builtin_version": BUILTIN_APP_VERSION,
            "config": configObj
        ]
    }

    private func handleResetCache(_ params: [String: Any]) -> [String: Any] {
        let modeRaw = strParam(params, "mode")
        let mode = modeRaw.isEmpty ? "reset-keep-ledger" : modeRaw
        daemonSupervisor.stop()
        feishuWsSupervisor.disconnect()
        let dataDir = resolvePersonalDataDir()
        assetServer?.setOverlayRoot(nil)
        DispatchQueue.main.async {
            let cacheTypes: Set<String> = [WKWebsiteDataTypeDiskCache, WKWebsiteDataTypeMemoryCache]
            WKWebsiteDataStore.default().removeData(ofTypes: cacheTypes, modifiedSince: Date.distantPast) {}
        }
        if let (pyBin, pyPath) = daemonSupervisor.resolveBundledPythonAndSrc(resourceDir: Bundle.main.resourceURL) {
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: pyBin)
            proc.arguments = [
                "-B", "-m", "xcsoa_runtime.supervision.reinstall_cleaner",
                "--mode", mode,
                "--data-root", dataDir.path,
                "--builtin-version", BUILTIN_APP_VERSION
            ]
            var env = ProcessInfo.processInfo.environment
            env["PYTHONPATH"] = pyPath
            env["XUANWU_DATA_DIR"] = dataDir.path
            proc.environment = env
            let outPipe = Pipe()
            proc.standardOutput = outPipe
            proc.standardError = Pipe()
            if (try? proc.run()) != nil {
                proc.waitUntilExit()
                let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
                if proc.terminationStatus == 0,
                   let parsed = try? JSONSerialization.jsonObject(with: outData) as? [String: Any] {
                    return parsed
                }
            }
        }
        return ["ok": false, "reason": "RESET_FAILED"]
    }

    private func queryPersonalReadonlyIndexer(route: String) -> Any? {
        let fm = FileManager.default
        let resDir = Bundle.main.resourceURL
        let env = ProcessInfo.processInfo.environment
        let envSc = env["XUANWU_READONLY_INDEXER_SCRIPT"] ?? ""
        let bundleSc = resDir?.appendingPathComponent("scripts/readonly_full_ledger_indexer.py").path ?? ""
        let scriptPath = fm.isReadableFile(atPath: envSc) ? envSc : (fm.isReadableFile(atPath: bundleSc) ? bundleSc : "")
        guard !scriptPath.isEmpty,
              let (pyBin, pyPath) = daemonSupervisor.resolveBundledPythonAndSrc(resourceDir: resDir) else {
            return nil
        }
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: pyBin)
        proc.arguments = ["-B", scriptPath, "--query-route", route, "--data-root", resolvePersonalDataDir().path]
        var childEnv = env
        childEnv["PYTHONPATH"] = pyPath
        childEnv["XUANWU_DATA_DIR"] = resolvePersonalDataDir().path
        childEnv["XUANWU_EDITION"] = "personal_solo"
        proc.environment = childEnv
        let outPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = Pipe()
        do { try proc.run() } catch { return nil }
        proc.waitUntilExit()
        guard proc.terminationStatus == 0 else { return nil }
        let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
        return try? JSONSerialization.jsonObject(with: outData)
    }

    private func probePaths(_ config: URL, _ locks: URL) -> Bool {
        let fm = FileManager.default
        do {
            try fm.createDirectory(at: config, withIntermediateDirectories: true)
            try fm.createDirectory(at: locks, withIntermediateDirectories: true)
            let probe = config.appendingPathComponent(".write_probe")
            let tmp = config.appendingPathComponent(UUID().uuidString)
            try Data("probe".utf8).write(to: tmp, options: .withoutOverwriting)
            defer { try? fm.removeItem(at: tmp) }
            try fm.moveItem(at: tmp, to: probe)
            try fm.removeItem(at: probe)
            return true
        } catch {
            return false
        }
    }

    private func existingFeishuConnection(_ appId: String) -> Bool {
        var feishuOk = false
        if daemonSupervisor.isRunningFor(appId: appId) {
            let (readyNow, _) = daemonSupervisor.waitForDaemonConnected(
                appId: appId,
                expectedPid: daemonSupervisor.currentPid(),
                timeoutSec: 2.0
            )
            feishuOk = readyNow
        }
        if !feishuOk && daemonSupervisor.resolveBundledPythonAndSrc(resourceDir: Bundle.main.resourceURL) == nil {
            feishuOk = feishuWsSupervisor.isConnectedFor(appId: appId)
        }
        return feishuOk
    }

    private func selfCheckFeishu(_ appId: String, _ appSecret: String) -> (Bool, String) {
        var feishuOk = existingFeishuConnection(appId)
        var feishuStatusText = feishuOk ? "飞书网关长连接已在线" : (appId.isEmpty || appSecret.isEmpty ? "尚未配置飞书应用凭证" : "尚未建立飞书长连接")
        if !feishuOk && !appId.isEmpty && !appSecret.isEmpty {
            let liveHs = handleFeishuHandshake(["feishu_app_id": appId])
            feishuOk = (liveHs["ok"] as? Bool) ?? false
            feishuStatusText = feishuOk ? "飞书网关长连接已在线" : String(describing: liveHs["message"] ?? "飞书网关握手失败")
        }
        return (feishuOk, feishuStatusText)
    }

    private func saveCheckMarker(_ allOk: Bool, _ cfgDir: URL) -> Bool {
        var markerOk = false

        if allOk {
            let doneUrl = cfgDir.appendingPathComponent("onboarding_completed.json")
            let marker: [String: Any] = [
                "completed": true,
                "edition": "personal_solo",
                "embedding_dim": 768,
                "completed_at": ISO8601DateFormatter().string(from: Date())
            ]
            if let d = try? JSONSerialization.data(withJSONObject: marker, options: [.prettyPrinted, .sortedKeys]) {
                markerOk = (try? d.write(to: doneUrl, options: .atomic)) != nil && (try? Data(contentsOf: doneUrl)) == d
            }
        }
        return markerOk
    }

    private func handleSelfCheck(_ params: [String: Any]) -> [String: Any] {
        let dataDir = resolvePersonalDataDir()
        let cfgDir = dataDir.appendingPathComponent("config")
        let pathsOk = probePaths(cfgDir, dataDir.appendingPathComponent("locks"))
        let emb = embeddingSupervisor.probeHealth(timeoutSec: 4.0)
        let embOk = (emb["ok"] as? Bool) ?? false
        let modelUrl = strParam(params, "model_base_url")
        let isProtected = modelUrl.contains(":8000") || modelUrl.contains(":1234")
        let modelOk = !modelUrl.isEmpty
        let appId = strParam(params, "feishu_app_id")
        let appSecret = readKeychainSecret("feishu_app_secret")

        let (feishuOk, feishuStatusText) = selfCheckFeishu(appId, appSecret)
        let allOk = pathsOk && embOk && modelOk && feishuOk
        let markerOk = saveCheckMarker(allOk, cfgDir)
        return [
            "ok": allOk && markerOk,
            "marker_ok": markerOk,
            "marker_write_error": allOk && !markerOk ? "MARKER_WRITE_FAILED" : "",
            "steps": [
                "1_paths_and_single_instance": ["ok": pathsOk, "error": pathsOk ? "" : "PATH_PROBE_FAILED"],
                "2_embedding_768d": emb,
                "3_primary_model": [
                    "ok": modelOk,
                    "status": isProtected ? "已配置本地保护端点" : "已配置推理模型端点",
                    "endpoint": modelUrl
                ],
                "4_feishu_handshake": [
                    "ok": feishuOk,
                    "ws": feishuStatusText,
                    "message": feishuStatusText
                ]
            ]
        ]
    }

    // Generated from host_commands_v1.json. The build checks this projection byte-for-value.
    private static let hostSchema = #"{"schema":1,"window":"main","frame":"main","host":"127.0.0.1","port":"active_listener","navigation":["/index.html"],"ipc":["/index.html"],"unknown":"reject","commands":[{"key":"readonlyGet","name":"xuanwu_readonly_get","permission":"allow-xuanwu-readonly-get","args":{"route":"string","params":"object?"},"success":"route","failure":["reject","object.ok=false"],"handler":"xuanwu_readonly_get","effect":"route"},{"key":"keychainGet","name":"xuanwu_keychain_get","permission":"allow-xuanwu-keychain-get","args":{"service":"string","account":"string"},"success":"string","failure":["reject","empty_string"],"handler":"xuanwu_keychain_get","effect":"read"},{"key":"keychainSet","name":"xuanwu_keychain_set","permission":"allow-xuanwu-keychain-set","args":{"service":"string","account":"string","value":"string"},"success":"true","failure":["reject","false"],"handler":"xuanwu_keychain_set","effect":"write"},{"key":"keychainDelete","name":"xuanwu_keychain_delete","permission":"allow-xuanwu-keychain-delete","args":{"service":"string","account":"string"},"success":"true","failure":["reject","false"],"handler":"xuanwu_keychain_delete","effect":"write"},{"key":"exportFile","name":"xuanwu_export_file","permission":"allow-xuanwu-export-file","args":{"filename":"string","content":"string","mime":"string?"},"success":"object","failure":["reject","object.ok=false"],"handler":"xuanwu_export_file","effect":"write"},{"key":"subscribeLiveState","name":"xuanwu_live_state_subscribe","permission":"allow-xuanwu-live-state-subscribe","args":{"params":"object?"},"success":"object","failure":["reject","object.ok=false"],"handler":"xuanwu_live_state_subscribe","effect":"read"},{"key":"updaterCheck","name":"xuanwu_updater_check","permission":"allow-xuanwu-updater-check","args":{"payload":"object"},"success":"object","failure":["reject","object.ok=false"],"handler":"xuanwu_updater_check","effect":"read"},{"key":"updaterApplyFast","name":"xuanwu_updater_apply_fast","permission":"allow-xuanwu-updater-apply-fast","args":{"payload":"object"},"success":"object","failure":["reject","object.ok=false"],"handler":"xuanwu_updater_apply_fast","effect":"write"},{"key":"updaterRollback","name":"xuanwu_updater_rollback","permission":"allow-xuanwu-updater-rollback","args":{"payload":"object"},"success":"object","failure":["reject","object.ok=false"],"handler":"xuanwu_updater_rollback","effect":"write"},{"key":"memoryMdSaveUserEdit","name":"xuanwu_memory_md_save_user_edit","permission":"allow-xuanwu-memory-md-save-user-edit","args":{"payload":"object"},"success":"object","failure":["reject","object.ok=false"],"handler":"xuanwu_memory_md_save_user_edit","effect":"write"}],"routes":[{"key":"liveCursor","path":"/api/readonly/live-cursor","effect":"read","handler":"bridge_or_index"},{"key":"dialogueState","path":"/api/readonly/dialogue-state","effect":"read","handler":"bridge_or_index"},{"key":"memoryState","path":"/api/readonly/memory-state","effect":"read","handler":"bridge_or_index"},{"key":"taskState","path":"/api/readonly/task-state","effect":"read","handler":"bridge_or_index"},{"key":"skillState","path":"/api/readonly/skill-state","effect":"read","handler":"bridge_or_index"},{"key":"observeState","path":"/api/readonly/observe-state","effect":"read","handler":"bridge_or_index"},{"key":"connectState","path":"/api/readonly/connect-state","effect":"read","handler":"bridge_or_index"},{"key":"weeklyReportState","path":"/api/readonly/weekly-report-state","effect":"read","handler":"bridge_or_index"},{"key":"fltLineage","path":"/api/readonly/flt-lineage","effect":"read","handler":"bridge_or_index"},{"key":"weeklyHtmlLive","path":"/api/bridge/v1/workspace/weekly-html/live","effect":"read","handler":"bridge_or_index"},{"key":"weeklyLiveStateSse","path":"/api/bridge/v1/reports/live-state","effect":"read","handler":"bridge_or_index"},{"key":"updaterStatus","path":"/api/bridge/v1/system/update/status","effect":"read","handler":"native"},{"key":"modelRoutePresets","path":"/api/bridge/v1/system/model-routes/presets","effect":"read","handler":"bridge_or_index"},{"key":"personalEmbeddingHealth","path":"/api/personal/embedding-health","effect":"read","handler":"native"},{"key":"personalSaveOnboarding","path":"/api/personal/onboarding-save","effect":"write","handler":"native"},{"key":"personalFeishuHandshake","path":"/api/personal/feishu-handshake","effect":"control","handler":"native"},{"key":"personalSelfCheck","path":"/api/personal/selfcheck","effect":"control","handler":"native"},{"key":"personalOnboardingState","path":"/api/personal/onboarding-state","effect":"read","handler":"native"},{"key":"personalResetCache","path":"/api/personal/reset-cache","effect":"control","handler":"native","params":{"mode":"reset-keep-ledger"}}],"envelope":{"reject":"IPC rejected, invalid arguments, unknown command or route, or untrusted origin","object":"ok=true on success, ok=false on failure","route":"native returns a business object, bridge returns the original object or array; no fabricated response","failure":"ok=false and reason or cancelled for business failures","optional":"type? may be omitted","request":"transport.ok records delivery, data.ok records native business outcome"},"credentials":{"service":"ai.xuanwu.personal.credentials","accounts":["feishu_app_secret","model_api_key"]},"transport_origin":"http://127.0.0.1:<bound_port>","aliases":{"personalResetEnv":"personalResetCache"},"route_effect_table":{"READ_ROUTES":["liveCursor","dialogueState","memoryState","taskState","skillState","observeState","connectState","weeklyReportState","fltLineage","weeklyHtmlLive","weeklyLiveStateSse","updaterStatus","modelRoutePresets","personalEmbeddingHealth","personalOnboardingState"],"MUTATE_MAIN_WINDOW_ROUTES":["personalSaveOnboarding","personalFeishuHandshake","personalSelfCheck","personalResetCache"]}}"#
    private static let contract: [String: Any] = {
        let raw = Data(hostSchema.utf8)
        return (try? JSONSerialization.jsonObject(with: raw)) as? [String: Any] ?? [:]
    }()
    private static let commandArgs: [String: [String: String]] = {
        let commands = contract["commands"] as? [[String: Any]] ?? []
        return Dictionary(uniqueKeysWithValues: commands.compactMap { row -> (String, [String: String])? in
            guard let name = row["name"] as? String, let args = row["args"] as? [String: String],
                  row["handler"] as? String == name else { return nil }
            return (name, args)
        })
    }()

    private static func routeEntry(_ path: String) -> [String: Any]? {
        let routes = contract["routes"] as? [[String: Any]] ?? []
        guard let row = routes.first(where: { $0["path"] as? String == path }),
              let table = contract["route_effect_table"] as? [String: [String]],
              let key = row["key"] as? String else { return nil }
        let read = table["READ_ROUTES"]?.contains(key) == true
        let change = table["MUTATE_MAIN_WINDOW_ROUTES"]?.contains(key) == true
        guard read != change, read == (row["effect"] as? String == "read") else { return nil }
        return row
    }

    private var pageID = ""
    private var nextRequest = 0
    private var requests = [Int: (String, Int)]()

    func invalidatePage() {
        pageID = ""
        requests.removeAll()
    }

    func bindPage(_ view: WKWebView) {
        guard view === webView, let host = view.window, host.contentView === view,
              mainWindow == nil || host === mainWindow, assetServer?.ownsDocument(view.url) == true,
              let href = view.url?.absoluteString else { return }
        invalidatePage()
        mainWindow = host
        pageID = UUID().uuidString
        let js = "if(window===window.top && location.href==='\(href)'){window.__XUANWU_PAGE__=Object.freeze({id:'\(pageID)',href:'\(href)'});window.dispatchEvent(new Event('xuanwu-page-ready'))}"
        view.evaluateJavaScript(js, completionHandler: nil)
    }

    private func ownsRequest(_ id: Int) -> Bool {
        !pageID.isEmpty && mainWindow != nil && webView?.window === mainWindow
            && requests[id]?.0 == pageID && assetServer?.ownsDocument(webView?.url) == true
    }

    private func beginRequest(_ body: [String: Any]) -> Int? {
        guard !pageID.isEmpty, body["page"] as? String == pageID, let remote = body["id"] as? Int,
              exactMillis(body["id"]) == Int64(remote), !requests.values.contains(where: { $0.1 == remote }) else { return nil }
        nextRequest += 1
        requests[nextRequest] = (pageID, remote)
        return nextRequest
    }

    private func validArgument(_ value: Any?, kind: String) -> Bool {
        guard let value = value else { return kind.hasSuffix("?") }
        if kind.hasPrefix("string") { return value is String }
        return value is [String: Any]
    }

    private func validHostArgs(_ command: String, _ args: [String: Any]) -> Bool {
        guard let fields = Self.commandArgs[command],
              args.keys.allSatisfy({ fields[$0] != nil }),
              fields.allSatisfy({ validArgument(args[$0.key], kind: $0.value) }) else { return false }
        if fields["account"] != nil {
            return args["service"] as? String == DEFAULT_PERSONAL_KEYCHAIN_SERVICE
                && ["model_api_key", "feishu_app_secret"].contains(args["account"] as? String ?? "")
        }
        return true
    }

    private func resetFromHost(_ params: [String: Any]) -> Any {
        guard params["mode"] as? String == "reset-keep-ledger" else {
            return ["ok": false, "reason": "INVALID_RESET_MODE"]
        }
        return handleResetCache(params)
    }

    private func handleReadonlyGet(_ args: [String: Any]) -> Any {
        let route = String(describing: args["route"] ?? "")
        let params = (args["params"] as? [String: Any]) ?? [:]
        guard let row = Self.routeEntry(route) else { return ["ok": false, "reason": "UNKNOWN_ROUTE"] }
        return routeResponse(row, route, params)
    }

    private func nativeReceipt(_ result: Any) -> Any {
        guard let row = result as? [String: Any], row["ok"] != nil, validRouteResult(row) else {
            return ["ok": false, "reason": "INVALID_HOST_RESPONSE"]
        }
        return row
    }

    private func routeResponse(_ row: [String: Any], _ route: String, _ params: [String: Any]) -> Any {
        let personalRoutes: [String: ([String: Any]) -> Any] = [
            "/api/personal/embedding-health": { _ in self.embeddingSupervisor.probeHealth(timeoutSec: 3.5) },
            "/api/personal/onboarding-save": { self.handleSaveOnboarding($0) },
            "/api/personal/feishu-handshake": { self.handleFeishuHandshake($0) },
            "/api/personal/selfcheck": { self.handleSelfCheck($0) },
            "/api/personal/onboarding-state": { _ in self.handleOnboardingState() },
            "/api/personal/reset-cache": { self.resetFromHost($0) },
            "/api/bridge/v1/system/update/status": { _ in self.runPersonalUpdaterCli(action: "status", payload: [:]) }
        ]
        if row["handler"] as? String == "native", let handler = personalRoutes[route] {
            return nativeReceipt(handler(params))
        }
        guard row["handler"] as? String == "bridge_or_index" else { return ["ok": false, "reason": "UNKNOWN_ROUTE"] }
        if let ro = syncHttpJson(port: readonlyPort(), method: "GET", pathAndQuery: route + buildQuery(params), bodyObj: nil) {
            return ro
        }
        if let indexed = queryPersonalReadonlyIndexer(route: route) {
            return indexed
        }
        return ["ok": false, "reason": "READONLY_UNAVAILABLE"]
    }

    private func runSecurity(_ toolArgs: [String]) -> (Int32, String) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/security")
        proc.arguments = toolArgs
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = Pipe()
        do { try proc.run() } catch { return (-1, "") }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        proc.waitUntilExit()
        let out = (String(data: data, encoding: .utf8) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        return (proc.terminationStatus, out)
    }

    private func handleExport(_ args: [String: Any]) -> Any {
        let rawName = String(describing: args["filename"] ?? "xuanwu_personal_export.html")
        let cleanName = URL(fileURLWithPath: rawName).lastPathComponent
        let content = String(describing: args["content"] ?? "")
        let panel = NSSavePanel()
        panel.nameFieldStringValue = cleanName.isEmpty ? "xuanwu_personal_export.html" : cleanName
        panel.directoryURL = homeDir().appendingPathComponent("Downloads")
        let resp = panel.runModal()
        guard resp == .OK, let targetUrl = panel.url else {
            return ["ok": false, "cancelled": true, "filename": cleanName]
        }
        do { try content.write(to: targetUrl, atomically: true, encoding: .utf8) }
        catch { return ["ok": false, "reason": "EXPORT_FAILED"] }
        return ["ok": true, "channel": "TAURI_SAVE_DIALOG", "path": targetUrl.path, "bytes": content.utf8.count]
    }

    private func executeUpdater(action: String, payload: [String: Any]) -> [String: Any] {
        guard let (pyBin, pyPath) = daemonSupervisor.resolveBundledPythonAndSrc(resourceDir: Bundle.main.resourceURL) else {
            return ["ok": false, "reason": "UPDATER_RUNTIME_UNAVAILABLE", "message": "未找到内置便携运行时，无法执行热更操作"]
        }
        let bodyPayload = (payload["payload"] as? [String: Any]) ?? payload
        guard let bodyData = try? JSONSerialization.data(withJSONObject: bodyPayload) else {
            return ["ok": false, "reason": "UPDATER_IO_FAILED"]
        }
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: pyBin)
        proc.arguments = ["-B", "-m", "xcsoa_runtime.supervision.release_updater", "--personal-cli", action]
        var childEnv = ProcessInfo.processInfo.environment
        childEnv["PYTHONPATH"] = pyPath
        childEnv["XUANWU_DATA_DIR"] = resolvePersonalDataDir().path
        proc.environment = childEnv
        let inPipe = Pipe()
        let outPipe = Pipe()
        proc.standardInput = inPipe
        proc.standardOutput = outPipe
        proc.standardError = FileHandle.nullDevice
        do { try proc.run() } catch {
            return ["ok": false, "reason": "UPDATER_LAUNCH_FAILED", "message": "启动更新状态机失败"]
        }
        return readUpdate(proc, action: action, input: inPipe.fileHandleForWriting, body: bodyData,
                          output: outPipe.fileHandleForReading)
    }

    private func sourceFailure(_ data: Data) -> Bool {
        guard let record = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let ok = record["ok"] as? NSNumber, CFGetTypeID(ok) == CFBooleanGetTypeID(), !ok.boolValue,
              record["state"] as? String == "IDLE", let reason = record["reason"] as? String,
              let active = record["active_tag"] as? String, record["previous_tag"] is String else { return false }
        return !reason.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && !active.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    private func failedUpdateExit(_ proc: Process, action: String, sent: Bool, data: Data) -> [String: Any] {
        if action == "check", sent, proc.terminationReason == .exit, proc.terminationStatus == 1, sourceFailure(data) {
            return ["ok": false, "reason": "RELEASE_SOURCE_UNAVAILABLE", "exit": 1]
        }
        return ["ok": false, "reason": "UPDATER_EXIT_FAILED"]
    }

    private func readUpdate(_ proc: Process, action: String, input: FileHandle, body: Data, output: FileHandle) -> [String: Any] {
        var sent = true
        do { try input.write(contentsOf: body) } catch { sent = false }
        try? input.close()
        let data = output.readDataToEndOfFile()
        proc.waitUntilExit()
        guard proc.terminationReason == .exit, proc.terminationStatus == 0 else {
            return failedUpdateExit(proc, action: action, sent: sent, data: data)
        }
        guard sent, let parsed = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let ok = parsed["ok"] as? NSNumber, CFGetTypeID(ok) == CFBooleanGetTypeID() else {
            return ["ok": false, "reason": "UPDATER_BAD_OUTPUT"]
        }
        return normalizeUpdate(parsed, ok.boolValue)
    }

    private func normalizeUpdate(_ value: [String: Any], _ success: Bool) -> [String: Any] {
        if !success { return value }
        let conflict = ["reason", "recovery", "error"].contains { value[$0] != nil }
        if conflict || (value["exit"] != nil && exactMillis(value["exit"]) != 0) {
            return ["ok": false, "reason": "UPDATER_BAD_OUTPUT"]
        }
        return value
    }

    private let updateLock = NSLock()

    private func safeTarget(_ payload: [String: Any], root: URL) -> Bool {
        guard let tag = payload["tag"] as? String, let digest = payload["expected_sha256"] as? String,
              tag.range(of: #"\A[A-Za-z0-9][A-Za-z0-9._-]*\z"#, options: .regularExpression) != nil,
              !tag.hasSuffix("."),
              digest.range(of: #"\A[a-fA-F0-9]{64}\z"#, options: .regularExpression) != nil else { return false }
        do {
            _ = try FileManager.default.attributesOfItem(atPath: root.appendingPathComponent(tag).path)
            return false
        } catch CocoaError.fileReadNoSuchFile { return true }
        catch { return false }
    }

    private func pointerBytes(_ url: URL) throws -> Data? {
        do {
            let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
            guard attrs[.type] as? FileAttributeType == .typeRegular else { throw CocoaError(.fileReadCorruptFile) }
            return try Data(contentsOf: url)
        } catch CocoaError.fileReadNoSuchFile { return nil }
    }

    private func readablePointer(_ data: Data?, excluding target: String) -> Bool {
        guard FileManager.default.isReadableFile(atPath: resolvePersonalDataDir().path) else { return false }
        guard let data = data else { return true }
        guard let doc = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let tag = (doc["active_tag"] ?? doc["tag"] ?? doc["version"]) as? String,
              !isOverlayTagStale(tag), tag.lowercased() != target.lowercased() else { return false }
        return readableAsset(doc["www_dir"], "index.html", target)
            && readableAsset(doc["src_dir"], "xcsoa_runtime/personal_solo_daemon.py", target)
    }

    private func readableAsset(_ raw: Any?, _ name: String, _ target: String) -> Bool {
        guard let dir = raw as? String else { return false }
        let url = URL(fileURLWithPath: dir).resolvingSymlinksInPath()
        return !url.pathComponents.contains(where: { $0.lowercased() == target.lowercased() })
            && FileManager.default.isReadableFile(atPath: url.appendingPathComponent(name).path)
    }

    private func restorePointer(_ old: Data?, at url: URL) -> Bool {
        do {
            if try pointerBytes(url) != old {
                if let data = old { try data.write(to: url, options: .atomic) }
                else { try FileManager.default.removeItem(at: url) }
            }
            return try pointerBytes(url) == old && readablePointer(old, excluding: "")
        } catch { return false }
    }

    private struct ReleaseSnapshot {
        let bytes: Data?
        let version: String
        let source: String
        let pid: pid_t
        let owner: String
        let captured: Int64
    }

    private func milliseconds() -> Int64 {
        Int64(Date().timeIntervalSince1970 * 1000)
    }

    private func launchSource(_ bytes: Data?) -> String? {
        guard let (_, paths) = daemonSupervisor.resolveBundledPythonAndSrc(resourceDir: Bundle.main.resourceURL),
              let first = paths.split(separator: ":").first else { return nil }
        let path = URL(fileURLWithPath: String(first)).resolvingSymlinksInPath()
        guard FileManager.default.isReadableFile(atPath: path.appendingPathComponent("xcsoa_runtime/personal_solo_daemon.py").path)
            else { return nil }
        guard let bytes = bytes else { return path.path }
        let doc = try? JSONSerialization.jsonObject(with: bytes) as? [String: Any]
        guard let raw = doc?["src_dir"] as? String,
              URL(fileURLWithPath: raw).resolvingSymlinksInPath() == path else { return nil }
        return path.path
    }

    private func captureRelease(_ old: Data?) -> ReleaseSnapshot? {
        guard let tag = releaseTag(old), !tag.isEmpty, let source = launchSource(old) else { return nil }
        let (pid, owner) = daemonSupervisor.updateIdentity()
        return ReleaseSnapshot(bytes: old, version: tag, source: source,
                               pid: pid, owner: owner, captured: milliseconds())
    }

    private func recoveryHeartbeat(_ obj: [String: Any], owner: String, pid: pid_t, start: Int64, now: Int64) -> Bool {
        guard obj["state"] as? String == "CONNECTED", obj["feishu_app_id"] as? String == owner,
              pid > 0, exactMillis(obj["pid"]) == Int64(pid),
              let beat = exactMillis(obj["heartbeat_ts_ms"]), let born = exactMillis(obj["started_at_ms"]),
              let generation = obj["generation_id"] as? String else { return false }
        let prefix = "gen-\(pid)-"
        guard generation.hasPrefix(prefix), let stamp = Int64(generation.dropFirst(prefix.count)) else { return false }
        return stamp >= start && stamp <= beat && born >= start && born <= beat
            && beat > start && beat <= now && now - beat <= 15_000
    }

    private func exactMillis(_ value: Any?) -> Int64? {
        guard let raw = value as? NSNumber, CFGetTypeID(raw) != CFBooleanGetTypeID() else { return nil }
        return Int64(raw.stringValue)
    }

    private struct RecoveryBeat {
        let generation: String
        let born: Int64
        let timestamp: Int64
    }

    private func advancingHeartbeat(_ obj: [String: Any], owner: String, pid: pid_t,
                                    start: Int64, first: inout RecoveryBeat?) -> Bool {
        guard recoveryHeartbeat(obj, owner: owner, pid: pid, start: start, now: milliseconds()),
              let generation = obj["generation_id"] as? String,
              let born = exactMillis(obj["started_at_ms"]),
              let timestamp = exactMillis(obj["heartbeat_ts_ms"]) else { return false }
        guard let prior = first else {
            first = RecoveryBeat(generation: generation, born: born, timestamp: timestamp)
            return false
        }
        return prior.generation == generation && prior.born == born && prior.timestamp < timestamp
    }

    private func awaitRecovery(_ owner: String, _ pid: pid_t, _ start: Int64,
                               _ expected: ReleaseSnapshot, _ pointer: URL) -> String {
        let status = resolvePersonalDataDir().appendingPathComponent("locks/personal_solo_daemon_status.json")
        var first: RecoveryBeat?
        let deadline = ProcessInfo.processInfo.systemUptime + 12
        while ProcessInfo.processInfo.systemUptime < deadline {
            let state = daemonSupervisor.recoveryState(owner, pid)
            guard state == "running" else { return state }
            if let data = try? Data(contentsOf: status),
               let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               advancingHeartbeat(obj, owner: owner, pid: pid, start: start, first: &first),
               sameRelease(expected, pointer),
               daemonSupervisor.recoveryState(owner, pid) == "running" { return "connected" }
            usleep(250_000)
        }
        return stopGeneration(owner, pid, reason: "RECOVERY_HEARTBEAT_TIMEOUT")
    }

    private func sameRelease(_ expected: ReleaseSnapshot, _ url: URL) -> Bool {
        do {
            let bytes = try pointerBytes(url)
            return bytes == expected.bytes && releaseTag(bytes) == expected.version && launchSource(bytes) == expected.source
        } catch { return false }
    }

    private func stopGeneration(_ owner: String, _ pid: pid_t, reason: String) -> String {
        guard daemonSupervisor.pauseForUpdate(pid: pid, owner: owner) != nil else { return "exit_unconfirmed" }
        return reason
    }

    private func stoppedReleaseStatus(_ expected: ReleaseSnapshot, _ url: URL) -> String {
        return daemonSupervisor.currentPid() == 0 && sameRelease(expected, url) ? "not_running" : "unconfirmed"
    }

    private func resumeDaemon(_ owner: String, _ expected: ReleaseSnapshot, _ url: URL) -> String {
        if owner.isEmpty { return stoppedReleaseStatus(expected, url) }
        let start = milliseconds()
        guard daemonSupervisor.updateIdentity() == (0, "") else { return "exit_unconfirmed" }
        guard start >= expected.captured, sameRelease(expected, url),
              daemonSupervisor.startIfConfigured(resourceDir: Bundle.main.resourceURL,
                appId: owner, feishuWs: feishuWsSupervisor) else { return "restart_failed" }
        let pid = daemonSupervisor.currentPid()
        return confirmUpdateStart(owner, pid, start, expected, url)
    }

    private func confirmUpdateStart(_ owner: String, _ pid: pid_t, _ start: Int64,
                                    _ expected: ReleaseSnapshot, _ url: URL) -> String {
        guard pid > 0, pid != expected.pid else {
            return stopGeneration(owner, pid, reason: "restart_failed")
        }
        return awaitRecovery(owner, pid, start, expected, url)
    }

    private func restoreAndResume(_ owner: String, _ old: ReleaseSnapshot, _ url: URL, _ activation: String?) -> (Bool, String) {
        guard restorePointer(old.bytes, at: url), sameRelease(old, url) else { return (false, "unsafe_pointer") }
        return (true, resumeIfExited(owner, old, url, activation))
    }

    private func resumeIfExited(_ owner: String, _ old: ReleaseSnapshot, _ url: URL, _ activation: String?) -> String {
        if activation == "exit_unconfirmed" { return "exit_unconfirmed" }
        return resumeDaemon(owner, old, url)
    }

    private func switchFlag(_ raw: Any?) -> Bool {
        guard let flag = raw as? NSNumber else { return false }
        return CFGetTypeID(flag) == CFBooleanGetTypeID() && flag.boolValue
    }

    private func switchConfirmed(_ data: [String: Any]) -> Bool {
        return switchFlag(data["ok"]) && switchFlag(data["reload_required"])
            && ["recovery", "reason", "error"].allSatisfy { data[$0] == nil }
    }

    private func releaseTag(_ bytes: Data?) -> String? {
        guard let bytes = bytes else { return "builtin" }
        let doc = try? JSONSerialization.jsonObject(with: bytes) as? [String: Any]
        let tags = ["active_tag", "tag", "version"].compactMap { doc?[$0] as? String }
        return tags.first.flatMap { tag in validReleaseTags(tags, tag) }
    }

    private func validReleaseTags(_ tags: [String], _ tag: String) -> String? {
        guard !tag.isEmpty, tags.allSatisfy({ $0 == tag }) else { return nil }
        return tag
    }

    private func matchesSwitch(_ result: [String: Any], action: String, target: String?, tag: String) -> Bool {
        let status = action == "apply-fast" ? "ACTIVATED" : "ROLLED_BACK"
        return result["status"] as? String == status && result["active_tag"] as? String == tag
            && (action != "apply-fast" || (target == tag && tag != "builtin"))
    }

    private func changedReleaseValid(_ url: URL, action: String, old: Data?, target: String?, result: [String: Any]) -> Bool {
        do {
            let bytes = try pointerBytes(url)
            guard let tag = releaseTag(bytes), tag != releaseTag(old), bytes != old else { return false }
            return readablePointer(bytes, excluding: "") && matchesSwitch(result, action: action, target: target, tag: tag)
        } catch { return false }
    }

    private func switchOutcome(_ data: [String: Any], changed: Bool) -> [String: Any] {
        if changed && switchConfirmed(data) { return data }
        if switchFlag(data["ok"]) { return ["ok": false, "reason": "SWITCH_UNCONFIRMED"] }
        return ["ok": false, "reason": data["reason"] as? String ?? "UPDATER_BAD_OUTPUT"]
    }

    private func finishUpdate(_ result: [String: Any], changed: Bool, old: ReleaseSnapshot, url: URL, owner: String) -> [String: Any] {
        var out = switchOutcome(result, changed: changed)
        if changed, let next = confirmedTarget(url, result, old) {
            let state = resumeDaemon(owner, next, url)
            if daemonVerified(state, running: !owner.isEmpty) {
                return recoveryReceipt(out, safe: true, daemon: state, running: !owner.isEmpty)
            }
            out = ["ok": false, "reason": "NEW_DAEMON_FAILED", "activation": state]
        }
        if switchConfirmed(out) { out = ["ok": false, "reason": "RELEASE_UNREADABLE"] }
        let (safe, daemon) = restoreAndResume(owner, old, url, out["activation"] as? String)
        return recoveryReceipt(out, safe: safe, daemon: daemon, running: !owner.isEmpty)
    }

    private func confirmedTarget(_ url: URL, _ result: [String: Any], _ old: ReleaseSnapshot) -> ReleaseSnapshot? {
        do {
            let bytes = try pointerBytes(url)
            guard let version = releaseTag(bytes), version == result["active_tag"] as? String,
                  version != old.version, let source = launchSource(bytes) else { return nil }
            return ReleaseSnapshot(bytes: bytes, version: version, source: source, pid: old.pid, owner: old.owner, captured: old.captured)
        } catch { return nil }
    }

    private func daemonVerified(_ daemon: String, running: Bool) -> Bool {
        return daemon == (running ? "connected" : "not_running")
    }

    private func recoveryReason(_ daemon: String) -> String {
        return daemon == "RECOVERY_HEARTBEAT_TIMEOUT" ? daemon : "RECOVERY_INCOMPLETE"
    }

    private func recoveryReceipt(_ result: [String: Any], safe: Bool, daemon: String, running: Bool) -> [String: Any] {
        var out = result
        if !safe || !daemonVerified(daemon, running: running) {
            out["ok"] = false
            out["switch_failure"] = result["reason"]
            out["reason"] = recoveryReason(daemon)
        }
        if !switchConfirmed(out) {
            out["ok"] = false
            out["recovery"] = ["pointer_restored": safe, "was_running": running, "daemon": daemon] as [String: Any]
            return out
        }
        assetServer?.setOverlayRoot(resolveActiveOverlayPaths().wwwDir)
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.55) { self.webView?.reloadFromOrigin() }
        return out
    }

    private func switchUpdater(action: String, payload: [String: Any], url: URL, old: Data?) -> [String: Any] {
        guard let saved = captureRelease(old), sameRelease(saved, url),
              let proof = daemonSupervisor.pauseForUpdate(pid: saved.pid, owner: saved.owner) else {
            return ["ok": false, "reason": "DAEMON_EXIT_UNCONFIRMED"]
        }
        let owner = proof == "exit_confirmed" ? saved.owner : ""
        let result = switchAfterExit(action, payload, saved, url, owner)
        return result.merging(["stop_receipt": proof]) { _, receipt in receipt }
    }

    private func switchAfterExit(_ action: String, _ payload: [String: Any], _ saved: ReleaseSnapshot,
                                 _ url: URL, _ owner: String) -> [String: Any] {
        guard daemonSupervisor.updateIdentity() == (0, ""), sameRelease(saved, url) else {
            let restored = restorePointer(saved.bytes, at: url) && sameRelease(saved, url)
            return recoveryReceipt(["ok": false, "reason": "DAEMON_OWNER_UNKNOWN"], safe: restored,
                                   daemon: "exit_unconfirmed", running: !owner.isEmpty)
        }
        let old = saved.bytes
        var result = executeUpdater(action: action, payload: payload)
        let target = (payload["payload"] as? [String: Any])?["tag"] as? String
        let changed = switchConfirmed(result)
        if changed && !changedReleaseValid(url, action: action, old: old, target: target, result: result) {
            result = ["ok": false, "reason": "RELEASE_UNREADABLE"]
        }
        return finishUpdate(result, changed: changed && switchConfirmed(result), old: saved, url: url, owner: owner)
    }

    private func runPersonalUpdaterCli(action: String, payload: [String: Any]) -> Any {
        guard action == "apply-fast" || action == "rollback" else {
            return executeUpdater(action: action, payload: payload)
        }
        guard updateLock.try() else { return ["ok": false, "reason": "UPDATE_BUSY"] }
        defer { updateLock.unlock() }
        let root = resolvePersonalDataDir().appendingPathComponent("releases")
        let url = root.appendingPathComponent("active_release.json")
        let body = payload["payload"] as? [String: Any] ?? [:]
        if action == "apply-fast" && !safeTarget(body, root: root) {
            return ["ok": false, "reason": "UNSAFE_RELEASE_TARGET"]
        }
        do {
            let old = try pointerBytes(url)
            guard readablePointer(old, excluding: body["tag"] as? String ?? "") else {
                return ["ok": false, "reason": "POINTER_UNREADABLE"]
            }
            return switchUpdater(action: action, payload: payload, url: url, old: old)
        } catch { return ["ok": false, "reason": "POINTER_SNAPSHOT_FAILED"] }
    }

    private func saveMemoryUserEdit(_ args: [String: Any]) -> Any {
        let fm = FileManager.default
        let env = ProcessInfo.processInfo.environment
        let resDir = Bundle.main.resourceURL
        let envPy = env["XUANWU_PYTHON_BIN"] ?? ""
        let bundlePy = resDir?.appendingPathComponent("runtime/python/bin/python3").path ?? ""
        let exe = [envPy, bundlePy].first(where: { fm.isExecutableFile(atPath: $0) }) ?? "/usr/bin/python3"
        let envSc = env["XUANWU_MEMORY_WRITER_SCRIPT"] ?? ""
        let bundleSc = resDir?.appendingPathComponent("scripts/save_memory_md_user_edit.py").path ?? ""
        let scriptPath = [envSc, bundleSc].first(where: { fm.isReadableFile(atPath: $0) }) ?? ""
        let unpackedArgs = (args["payload"] as? [String: Any]) ?? args
        guard !scriptPath.isEmpty, let inputData = try? JSONSerialization.data(withJSONObject: unpackedArgs) else {
            return ["ok": false, "reason": "MEMORY_WRITER_UNAVAILABLE"]
        }
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: exe)
        proc.arguments = ["-B", scriptPath]
        var childEnv = env
        if let (_, pyPath) = daemonSupervisor.resolveBundledPythonAndSrc(resourceDir: resDir) {
            childEnv["PYTHONPATH"] = pyPath
        }
        childEnv["XUANWU_DATA_DIR"] = resolvePersonalDataDir().path
        childEnv["XUANWU_EDITION"] = "personal_solo"
        proc.environment = childEnv
        let inPipe = Pipe()
        let outPipe = Pipe()
        proc.standardInput = inPipe
        proc.standardOutput = outPipe
        proc.standardError = Pipe()
        do { try proc.run() } catch { return ["ok": false, "reason": "MEMORY_WRITER_LAUNCH_FAILED"] }
        inPipe.fileHandleForWriting.write(inputData)
        try? inPipe.fileHandleForWriting.close()
        proc.waitUntilExit()
        let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
        guard proc.terminationReason == .exit, proc.terminationStatus == 0,
              let obj = try? JSONSerialization.jsonObject(with: outData) as? [String: Any],
              let ok = obj["ok"] as? NSNumber, CFGetTypeID(ok) == CFBooleanGetTypeID() else {
            return ["ok": false, "reason": "MEMORY_WRITER_BAD_OUTPUT"]
        }
        return obj
    }

    private func trustedMessage(_ message: WKScriptMessage) -> Bool {
        let origin = message.frameInfo.securityOrigin
        guard message.frameInfo.isMainFrame, message.webView === webView, mainWindow != nil, webView?.window === mainWindow,
              let server = assetServer, origin.protocol == "http",
              origin.host == "127.0.0.1", origin.port == Int(server.port),
              server.ownsDocument(webView?.url),
              server.ownsDocument(message.frameInfo.request.url) else { return false }
        return true
    }

    private func permittedRoute(_ args: [String: Any]) -> Bool {
        guard let route = args["route"] as? String else { return args["route"] == nil }
        guard let row = Self.routeEntry(route) else { return false }
        let fixed = row["params"] as? [String: String] ?? [:]
        let params = args["params"] as? [String: Any] ?? [:]
        return fixed.allSatisfy { (params[$0.key] as? String) == $0.value }
    }

    private func authorizedCommand(_ command: String, body: [String: Any], id: Int) -> [String: Any]? {
        guard ownsRequest(id), let args = body["args"] as? [String: Any], validHostArgs(command, args),
              permittedRoute(args) else {
            replyToJs(id: id, ok: false, value: "INVALID_HOST_COMMAND")
            return nil
        }
        return args
    }

    private func deliverSnapshot(_ args: [String: Any], id: Int) {
        let snapshot = handleReadonlyGet(["route": "/api/readonly/weekly-report-state",
                                          "params": args["params"] ?? [:]])
        guard (snapshot as? [String: Any])?.isEmpty != true, (snapshot as? [String: Any])?["ok"] as? Bool != false,
              JSONSerialization.isValidJSONObject(snapshot),
              let data = try? JSONSerialization.data(withJSONObject: snapshot),
              let json = String(data: data, encoding: .utf8) else {
            replyToJs(id: id, ok: false, value: "SNAPSHOT_UNAVAILABLE")
            return
        }
        DispatchQueue.main.async {
            guard self.ownsRequest(id) else { return }
            let js = "window.__XUANWU_PAGE__?.id==='\(self.pageID)' && window.dispatchEvent(new CustomEvent('xuanwu://weekly-live-snapshot',{detail:\(json)}))"
            self.webView?.evaluateJavaScript(js) { _, error in
                self.replyToJs(id: id, ok: error == nil,
                               value: ["ok": error == nil, "subscribed": error == nil])
            }
        }
    }

    private func validRouteResult(_ value: Any) -> Bool {
        guard let row = value as? [String: Any] else { return value is [Any] }
        guard !row.isEmpty, row["exit"] == nil || exactMillis(row["exit"]) == 0 else { return false }
        guard let flag = row["ok"] else { return true }
        guard let raw = flag as? NSNumber else { return false }
        return CFGetTypeID(raw) == CFBooleanGetTypeID()
    }

    private func validResult(_ cmd: String, _ value: Any) -> Bool {
        let rows = Self.contract["commands"] as? [[String: Any]] ?? []
        let kind = rows.first(where: { $0["name"] as? String == cmd })?["success"] as? String
        if kind == "string" { return value is String }
        if kind == "true" { return value is Bool }
        if kind == "route" { return validRouteResult(value) }
        guard let ok = (value as? [String: Any])?["ok"] as? NSNumber else { return false }
        return CFGetTypeID(ok) == CFBooleanGetTypeID()
    }

    private func dispatchHostCommand(_ cmd: String, args: [String: Any], reqId: Int) {
        if cmd == "xuanwu_live_state_subscribe" {
            deliverSnapshot(args, id: reqId)
            return
        }
        let handlers: [String: ([String: Any]) -> Any] = [
            "xuanwu_readonly_get": { self.handleReadonlyGet($0) },
            "xuanwu_keychain_get": { a in
                let s = String(describing: a["service"] ?? DEFAULT_PERSONAL_KEYCHAIN_SERVICE)
                let acc = String(describing: a["account"] ?? "")
                let (code, val) = self.runSecurity(["find-generic-password", "-s", s, "-a", acc, "-w"])
                return (code == 0) ? val : ""
            },
            "xuanwu_keychain_set": { a in
                let s = String(describing: a["service"] ?? DEFAULT_PERSONAL_KEYCHAIN_SERVICE)
                let acc = String(describing: a["account"] ?? "")
                let val = String(describing: a["value"] ?? "")
                let (code, _) = self.runSecurity(["add-generic-password", "-U", "-s", s, "-a", acc, "-w", val])
                return code == 0
            },
            "xuanwu_keychain_delete": { a in
                let s = String(describing: a["service"] ?? DEFAULT_PERSONAL_KEYCHAIN_SERVICE)
                let acc = String(describing: a["account"] ?? "")
                let (code, _) = self.runSecurity(["delete-generic-password", "-s", s, "-a", acc])
                return code == 0
            },
            "xuanwu_updater_check": { a in self.runPersonalUpdaterCli(action: "check", payload: a) },
            "xuanwu_updater_apply_fast": { a in self.runPersonalUpdaterCli(action: "apply-fast", payload: a) },
            "xuanwu_updater_rollback": { a in self.runPersonalUpdaterCli(action: "rollback", payload: a) },
            "xuanwu_memory_md_save_user_edit": { self.saveMemoryUserEdit($0) }
        ]
        guard let fn = handlers[cmd] else {
            self.replyToJs(id: reqId, ok: false, value: "UNKNOWN_COMMAND:\(cmd)")
            return
        }
        let resultVal = fn(args)
        self.replyToJs(id: reqId, ok: validResult(cmd, resultVal), value: resultVal)
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard trustedMessage(message) else { return }
        guard let body = message.body as? [String: Any],
              let reqId = beginRequest(body),
              let cmd = body["cmd"] as? String,
              let args = authorizedCommand(cmd, body: body, id: reqId) else { return }
        routeHostCommand(cmd, args: args, reqId: reqId)
    }

    private func routeHostCommand(_ cmd: String, args: [String: Any], reqId: Int) {
        if cmd == "xuanwu_export_file" {
            let out = handleExport(args)
            replyToJs(id: reqId, ok: true, value: out)
            return
        }

        enqueueCommand(cmd, args, reqId)
    }

    private func enqueueCommand(_ cmd: String, _ args: [String: Any], _ reqId: Int) {
        DispatchQueue.global(qos: .userInitiated).async {
            guard DispatchQueue.main.sync(execute: { self.ownsRequest(reqId) }) else { return }
            self.dispatchHostCommand(cmd, args: args, reqId: reqId)
        }
    }

    private func evaluateReply(_ js: String) {
        guard assetServer?.ownsDocument(webView?.url) == true else { return }
        webView?.evaluateJavaScript(js, completionHandler: nil)
    }

    private func replyString(_ value: Any) -> String {
        var jsonStr = "null"
        if let strVal = value as? String, let d = try? JSONSerialization.data(withJSONObject: [strVal]),
           let arrStr = String(data: d, encoding: .utf8), arrStr.count >= 2 {
            jsonStr = String(arrStr.dropFirst().dropLast())
        }
        if !(value is String) { jsonStr = replyObject(value) }
        return jsonStr
    }

    private func replyObject(_ value: Any) -> String {
        var jsonStr = "null"
        if let b = value as? Bool { jsonStr = b ? "true" : "false" }
        if !(value is Bool), JSONSerialization.isValidJSONObject(value),
           let d = try? JSONSerialization.data(withJSONObject: value),
           let s = String(data: d, encoding: .utf8) {
            jsonStr = s
        }
        return jsonStr
    }

    private func replyToJs(id: Int, ok: Bool, value: Any) {
        let jsonStr = replyString(value)
        let escaped = jsonStr
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "'", with: "\\'")
            .replacingOccurrences(of: "\n", with: "\\n")
            .replacingOccurrences(of: "\r", with: "\\r")
            .replacingOccurrences(of: "\u{2028}", with: "\\u2028")
            .replacingOccurrences(of: "\u{2029}", with: "\\u2029")
        scheduleReply(id, ok, escaped)
    }

    private func scheduleReply(_ id: Int, _ ok: Bool, _ escaped: String) {
        DispatchQueue.main.async {
            guard self.ownsRequest(id), let entry = self.requests.removeValue(forKey: id) else { return }
            let js = "if(window.__XUANWU_PAGE__?.id==='\(entry.0)'){window.__XUANWU_NATIVE_RESOLVE__(\(entry.1), \(ok ? "true" : "false"), '\(escaped)');}"
            self.evaluateReply(js)
        }
    }
}

final class LocalBundleAssetServer {
    private let rootUrl: URL
    private let rootPath: String
    private let resUrl: URL
    private let resPath: String
    private let overlayLock = NSLock()
    private var overlayUrl: URL?
    private var overlayPath: String?
    private var listenFd: Int32 = -1
    private var running = false
    private(set) var port: UInt16 = 0

    private func ownsEndpoint() -> Bool {
        var local = sockaddr_in()
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let status = withUnsafeMutablePointer(to: &local) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(listenFd, $0, &length) }
        }
        return status == 0 && local.sin_family == sa_family_t(AF_INET)
            && local.sin_addr.s_addr == inet_addr("127.0.0.1") && UInt16(bigEndian: local.sin_port) == port
    }

    func ownsDocument(_ url: URL?) -> Bool {
        var accepting: Int32 = 0
        var length = socklen_t(MemoryLayout<Int32>.size)
        return running && listenFd >= 0 && port > 0 && ownsEndpoint() &&
            getsockopt(listenFd, SOL_SOCKET, SO_ACCEPTCONN, &accepting, &length) == 0 && accepting != 0 &&
            url?.absoluteString == "http://127.0.0.1:\(port)/index.html"
    }
    private let acceptQueue = DispatchQueue(label: "ai.xuanwu.personal.assets.accept")
    private let connQueue = DispatchQueue(label: "ai.xuanwu.personal.assets.conn", attributes: .concurrent)

    init(rootUrl: URL, overlayUrl: URL? = nil, resourcesUrl: URL? = nil) {
        self.rootUrl = rootUrl.resolvingSymlinksInPath().standardizedFileURL
        self.rootPath = self.rootUrl.path
        let fallbackRes = (resourcesUrl ?? rootUrl.deletingLastPathComponent()).resolvingSymlinksInPath().standardizedFileURL
        self.resUrl = fallbackRes
        self.resPath = fallbackRes.path
        setOverlayRoot(overlayUrl)
    }

    func setOverlayRoot(_ dirUrl: URL?) {
        overlayLock.lock()
        defer { overlayLock.unlock() }
        if let u = dirUrl {
            let clean = u.resolvingSymlinksInPath().standardizedFileURL
            overlayUrl = clean
            overlayPath = clean.path
            return
        }
        overlayUrl = nil
        overlayPath = nil
    }

    func start(preferredPort: UInt16 = DEFAULT_PERSONAL_ASSET_PORT) -> Bool {
        signal(SIGPIPE, SIG_IGN)
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        var yes: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
        if !bindPort(fd, preferredPort) && !bindPort(fd, 0) {
            Darwin.close(fd)
            return false
        }
        guard Darwin.listen(fd, 64) == 0 else {
            Darwin.close(fd)
            return false
        }
        var bound = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let ok = withUnsafeMutablePointer(to: &bound) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                getsockname(fd, sa, &len) == 0
            }
        }
        guard ok, bound.sin_port != 0 else {
            Darwin.close(fd)
            return false
        }
        self.port = UInt16(bigEndian: bound.sin_port)
        self.listenFd = fd
        self.running = true
        acceptQueue.async { [weak self] in self?.acceptLoop() }
        return true
    }

    func stop() {
        running = false
        let fd = listenFd
        listenFd = -1
        if fd >= 0 {
            Darwin.shutdown(fd, SHUT_RDWR)
            Darwin.close(fd)
        }
    }

    private func bindPort(_ fd: Int32, _ p: UInt16) -> Bool {
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = p.bigEndian
        addr.sin_addr = in_addr(s_addr: INADDR_LOOPBACK.bigEndian)
        return withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.bind(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0
            }
        }
    }

    private func acceptLoop() {
        while running && listenFd >= 0 {
            var caddr = sockaddr_in()
            var clen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let cfd = withUnsafeMutablePointer(to: &caddr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    Darwin.accept(listenFd, sa, &clen)
                }
            }
            if cfd < 0 {
                if !running || listenFd < 0 { break }
                continue
            }
            var noSig: Int32 = 1
            setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &noSig, socklen_t(MemoryLayout<Int32>.size))
            var rcvTv = timeval(tv_sec: 10, tv_usec: 0)
            setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &rcvTv, socklen_t(MemoryLayout<timeval>.size))
            connQueue.async { [weak self] in
                defer { Darwin.close(cfd) }
                self?.handleClient(cfd)
            }
        }
    }

    private func writeAll(_ fd: Int32, _ data: Data) -> Bool {
        var offset = 0
        let total = data.count
        return data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return true }
            while offset < total {
                let n = Darwin.send(fd, base.advanced(by: offset), total - offset, 0)
                if n <= 0 { return false }
                offset += n
            }
            return true
        }
    }

    private func sendStatus(_ fd: Int32, _ status: String, body: String = "") {
        let payload = Data(body.utf8)
        let hdr = "HTTP/1.1 \(status)\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: \(payload.count)\r\nConnection: close\r\n\r\n"
        _ = writeAll(fd, Data(hdr.utf8))
        if !payload.isEmpty { _ = writeAll(fd, payload) }
    }

    private func parseRange(_ header: String?, total: Int64) -> (Int64, Int64)? {
        guard let raw = header?.trimmingCharacters(in: .whitespaces), raw.hasPrefix("bytes="), total > 0 else { return nil }
        let spec = String(raw.dropFirst(6)).split(separator: ",").first.map(String.init) ?? ""
        let parts = spec.split(separator: "-", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 2 else { return nil }
        if parts[0].isEmpty {
            guard let suffix = Int64(parts[1]), suffix > 0 else { return nil }
            return (max(0, total - suffix), total - 1)
        }
        guard let start = Int64(parts[0]), start >= 0, start < total else { return nil }
        let endParsed = parts[1].isEmpty ? (total - 1) : (Int64(parts[1]) ?? (total - 1))
        let end = min(total - 1, endParsed)
        return end >= start ? (start, end) : nil
    }

    private func resolveInBase(_ baseUrl: URL, _ basePath: String, rel: String) -> URL? {
        let candidate = baseUrl.appendingPathComponent(rel).resolvingSymlinksInPath().standardizedFileURL
        guard candidate.path == basePath || candidate.path.hasPrefix(basePath + "/") else { return nil }
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: candidate.path, isDirectory: &isDir), !isDir.boolValue else { return nil }
        return candidate
    }

    private func resolveTarget(_ rawPath: String) -> URL? {
        let clean = rawPath.split(separator: "?", maxSplits: 1).first.map(String.init) ?? "/"
        let decoded = clean.removingPercentEncoding ?? clean
        let rel = (decoded == "/" || decoded.isEmpty) ? "index.html" : String(decoded.drop(while: { $0 == "/" }))
        overlayLock.lock()
        let ovUrl = overlayUrl
        let ovPath = overlayPath
        overlayLock.unlock()
        if let u = ovUrl, let p = ovPath, let hit = resolveInBase(u, p, rel: rel) {
            return hit
        }
        if let hit = resolveInBase(rootUrl, rootPath, rel: rel) {
            return hit
        }
        return resolveInBase(resUrl, resPath, rel: rel)
    }

    private func handleClient(_ fd: Int32) {
        var reqBuf = Data()
        var chunk = [UInt8](repeating: 0, count: 4096)
        let sep = Data([13, 10, 13, 10])
        while reqBuf.count < 16384 {
            let n = Darwin.recv(fd, &chunk, chunk.count, 0)
            if n <= 0 { break }
            reqBuf.append(chunk, count: n)
            if reqBuf.range(of: sep) != nil { break }
        }
        guard let text = String(data: reqBuf, encoding: .utf8) else { return }
        let lines = text.components(separatedBy: "\r\n")
        let reqParts = (lines.first ?? "").split(separator: " ").map(String.init)
        guard reqParts.count >= 2 else { sendStatus(fd, "400 Bad Request"); return }
        let method = reqParts[0].uppercased()
        guard method == "GET" || method == "HEAD" else { sendStatus(fd, "405 Method Not Allowed"); return }
        var headers: [String: String] = [:]
        for line in lines.dropFirst() {
            if line.isEmpty { break }
            if let idx = line.firstIndex(of: ":") {
                let k = line[..<idx].trimmingCharacters(in: .whitespaces).lowercased()
                let v = line[line.index(after: idx)...].trimmingCharacters(in: .whitespaces)
                headers[k] = v
            }
        }
        guard let fileUrl = resolveTarget(reqParts[1]),
              let attrs = try? FileManager.default.attributesOfItem(atPath: fileUrl.path),
              let total = (attrs[.size] as? NSNumber)?.int64Value,
              let fh = try? FileHandle(forReadingFrom: fileUrl) else {
            sendStatus(fd, "404 Not Found")
            return
        }
        defer { try? fh.close() }
        let mime = ASSET_MIME_TABLE[fileUrl.pathExtension.lowercased()] ?? "application/octet-stream"
        let rangeReq = headers["range"]
        let parsedRange = parseRange(rangeReq, total: total)
        if let rr = rangeReq, !rr.trimmingCharacters(in: .whitespaces).isEmpty, parsedRange == nil {
            let hdr = "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */\(total)\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            _ = writeAll(fd, Data(hdr.utf8))
            return
        }
        let span = parsedRange ?? (0, max(0, total - 1))
        let isPartial = (parsedRange != nil) && (total > 0)
        let length = (total == 0) ? 0 : (span.1 - span.0 + 1)
        let statusLine = isPartial ? "206 Partial Content" : "200 OK"
        let rangeLine = isPartial ? "Content-Range: bytes \(span.0)-\(span.1)/\(total)\r\n" : ""
        let hdr = "HTTP/1.1 \(statusLine)\r\nContent-Type: \(mime)\r\nContent-Length: \(length)\r\nAccept-Ranges: bytes\r\n\(rangeLine)Content-Security-Policy: \(LOCAL_ASSET_CSP)\r\nAccess-Control-Allow-Origin: *\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n"
        guard writeAll(fd, Data(hdr.utf8)), method == "GET", length > 0 else { return }
        if (try? fh.seek(toOffset: UInt64(span.0))) == nil { return }
        var remaining = length
        while remaining > 0 {
            let step = Int(min(remaining, 262144))
            let slice = (try? fh.read(upToCount: step)) ?? Data()
            if slice.isEmpty { break }
            if !writeAll(fd, slice) { break }
            remaining -= Int64(slice.count)
        }
    }
}

final class PersonalCursorWatcher {
    private let dataDir: URL
    private let onChanged: (String) -> Void
    private let queue = DispatchQueue(label: "ai.xuanwu.personal.cursor", qos: .utility)
    private var timer: DispatchSourceTimer?
    private var lastDigest = ""
    private var paused = false

    init(dataDir: URL, onChanged: @escaping (String) -> Void) {
        self.dataDir = dataDir
        self.onChanged = onChanged
    }

    func start() {
        queue.async {
            if self.timer != nil { return }
            self.lastDigest = self.computeDigest()
            let t = DispatchSource.makeTimerSource(queue: self.queue)
            t.schedule(deadline: .now() + 2.0, repeating: 2.0, leeway: .milliseconds(250))
            t.setEventHandler { [weak self] in self?.tick() }
            self.timer = t
            t.resume()
        }
    }

    func setPaused(_ isPaused: Bool) {
        queue.async {
            let wasPaused = self.paused
            self.paused = isPaused
            if wasPaused && !isPaused { self.tick() }
        }
    }

    func stop() {
        queue.async {
            self.timer?.cancel()
            self.timer = nil
        }
    }

    private func computeDigest() -> String {
        let paths = [
            dataDir.appendingPathComponent("config/onboarding_config.json").path,
            dataDir.appendingPathComponent("config/onboarding_completed.json").path,
            dataDir.appendingPathComponent("PersonVault/owner/MEMORY.md").path,
            dataDir.appendingPathComponent("R3/Workspace/M11_OUTBOX.sqlite").path
        ]
        var h: UInt64 = 14695981039346656037
        let prime: UInt64 = 1099511628211
        for p in paths {
            var st = stat()
            let ok = stat(p, &st) == 0
            let sz = ok ? UInt64(max(0, st.st_size)) : 0
            let sec = ok ? UInt64(max(0, st.st_mtimespec.tv_sec)) : 0
            for b in p.utf8 { h ^= UInt64(b); h = h &* prime }
            h ^= sz; h = h &* prime
            h ^= sec; h = h &* prime
        }
        return String(format: "%016llx", h)
    }

    private func tick() {
        if paused { return }
        let next = computeDigest()
        if !lastDigest.isEmpty && next != lastDigest {
            lastDigest = next
            onChanged(next)
            return
        }
        if lastDigest.isEmpty { lastDigest = next }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, WKNavigationDelegate {
    var window: NSWindow?
    var webView: WKWebView?
    var router: XuanwuPersonalIpcRouter?
    var statusItem: NSStatusItem?
    var assetServer: LocalBundleAssetServer?
    var cursorWatcher: PersonalCursorWatcher?
    var embeddingSupervisor: PersonalEmbeddingSupervisor?
    var feishuWsSupervisor: PersonalFeishuWsSupervisor?
    var daemonSupervisor: PersonalDaemonSupervisor?
    private var entryUrl: URL?
    private var lastContentReloadAt: Date?

    private func startDaemonIfCompleted(resourceDir: URL?, daemon: PersonalDaemonSupervisor, feishuWs: PersonalFeishuWsSupervisor) {
        let cfgDir = resolvePersonalDataDir().appendingPathComponent("config")
        let doneUrl = cfgDir.appendingPathComponent("onboarding_completed.json")
        let cfgUrl = cfgDir.appendingPathComponent("onboarding_config.json")
        guard FileManager.default.fileExists(atPath: doneUrl.path),
              let data = try? Data(contentsOf: cfgUrl),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let appId = obj["feishu_app_id"] as? String,
              !appId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
        _ = daemon.startIfConfigured(resourceDir: resourceDir, appId: appId, feishuWs: feishuWs)
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        let bootHealed = reconcileVersionUpgradeAndClean()
        let embSup = PersonalEmbeddingSupervisor()
        let wsSup = PersonalFeishuWsSupervisor()
        let daemonSup = PersonalDaemonSupervisor()
        embeddingSupervisor = embSup
        feishuWsSupervisor = wsSup
        daemonSupervisor = daemonSup
        let resUrl = Bundle.main.resourceURL
        DispatchQueue.global(qos: .userInitiated).async {
            embSup.startIfBundled(resourceDir: resUrl)
            self.startDaemonIfCompleted(resourceDir: resUrl, daemon: daemonSup, feishuWs: wsSup)
        }

        let contentController = WKUserContentController()
        contentController.addUserScript(WKUserScript(source: TAURI_POLYFILL_JS, injectionTime: .atDocumentStart, forMainFrameOnly: true))
        contentController.addUserScript(WKUserScript(source: NATIVE_CHROME_CSS_JS, injectionTime: .atDocumentEnd, forMainFrameOnly: true))

        let ipcRouter = XuanwuPersonalIpcRouter(
            embeddingSupervisor: embSup,
            feishuWsSupervisor: wsSup,
            daemonSupervisor: daemonSup
        )
        ipcRouter.bootOnboardingHealed = bootHealed
        router = ipcRouter
        contentController.add(ipcRouter, name: "xuanwuIpc")

        let config = WKWebViewConfiguration()
        config.userContentController = contentController
        config.mediaTypesRequiringUserActionForPlayback = []
        config.preferences.setValue(true, forKey: "allowFileAccessFromFileURLs")

        let rect = NSRect(x: 0, y: 0, width: 1440, height: 860)
        let win = NSWindow(
            contentRect: rect,
            styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
            backing: .buffered,
            defer: false
        )
        win.isReleasedWhenClosed = false
        win.delegate = self
        win.title = "玄武 AI 个人版 (v1.0.5 · Apache-2.0)"
        win.titleVisibility = .hidden
        win.titlebarAppearsTransparent = true
        win.titlebarSeparatorStyle = .none
        win.minSize = NSSize(width: 1120, height: 680)
        win.backgroundColor = NSColor(calibratedRed: 0.976, green: 0.961, blue: 0.929, alpha: 1.0)
        win.center()
        window = win

        let wv = WKWebView(frame: rect, configuration: config)
        wv.autoresizingMask = [.width, .height]
        wv.navigationDelegate = self
        ipcRouter.webView = wv
        win.contentView = wv
        webView = wv

        if let resDir = resUrl {
            let wwwDir = resDir.appendingPathComponent("www")
            let overlay = resolveActiveOverlayPaths()
            let srv = LocalBundleAssetServer(rootUrl: wwwDir, overlayUrl: overlay.wwwDir, resourcesUrl: resDir)
            if srv.start(preferredPort: DEFAULT_PERSONAL_ASSET_PORT),
               let url = URL(string: "http://127.0.0.1:\(srv.port)/index.html") {
                assetServer = srv
                ipcRouter.assetServer = srv
                entryUrl = url
                wv.load(URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData))
            }
        }

        let watcher = PersonalCursorWatcher(dataDir: resolvePersonalDataDir()) { [weak self] digest in
            let tsMs = Int64(Date().timeIntervalSince1970 * 1000)
            let js = "window.dispatchEvent(new CustomEvent('xuanwu:ledger-updated', { detail: { cursor: '\(digest)', ts: \(tsMs), source: 'personal-host-watcher' } }));"
            DispatchQueue.main.async { self?.webView?.evaluateJavaScript(js, completionHandler: nil) }
        }
        cursorWatcher = watcher
        watcher.start()

        setupMainMenu()
        setupTrayIcon()
        win.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    private func setupMainMenu() {
        let mainMenu = NSMenu()
        let appMenuItem = NSMenuItem()
        let appMenu = NSMenu()
        appMenu.addItem(NSMenuItem(title: "隐藏玄武 AI 个人版", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h"))
        appMenu.addItem(NSMenuItem.separator())
        let quitItem = NSMenuItem(title: "退出玄武 AI 个人版", action: #selector(quitDesktopApp), keyEquivalent: "q")
        quitItem.target = self
        appMenu.addItem(quitItem)
        appMenuItem.submenu = appMenu
        mainMenu.addItem(appMenuItem)

        let editMenuItem = NSMenuItem()
        let editMenu = NSMenu(title: "编辑")
        editMenu.addItem(NSMenuItem(title: "剪切", action: #selector(NSText.cut(_:)), keyEquivalent: "x"))
        editMenu.addItem(NSMenuItem(title: "拷贝", action: #selector(NSText.copy(_:)), keyEquivalent: "c"))
        editMenu.addItem(NSMenuItem(title: "粘贴", action: #selector(NSText.paste(_:)), keyEquivalent: "v"))
        editMenu.addItem(NSMenuItem(title: "全选", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a"))
        editMenuItem.submenu = editMenu
        mainMenu.addItem(editMenuItem)

        let winMenuItem = NSMenuItem()
        let winMenu = NSMenu(title: "窗口")
        winMenu.addItem(NSMenuItem(title: "关闭窗口", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w"))
        winMenu.addItem(NSMenuItem(title: "最小化", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m"))
        winMenuItem.submenu = winMenu
        mainMenu.addItem(winMenuItem)

        NSApp.mainMenu = mainMenu
        NSApp.windowsMenu = winMenu
    }

    private func setupTrayIcon() {
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        if let resDir = Bundle.main.resourceURL,
           let img = NSImage(contentsOf: resDir.appendingPathComponent("tray-icon@2x.png")) {
            img.size = NSSize(width: 18, height: 18)
            img.isTemplate = true
            item.button?.image = img
        }
        let menu = NSMenu()
        let openItem = NSMenuItem(title: "打开玄武 AI 个人版", action: #selector(showMainWindow), keyEquivalent: "o")
        openItem.target = self
        menu.addItem(openItem)
        menu.addItem(NSMenuItem.separator())
        let quitItem = NSMenuItem(title: "退出玄武 AI 个人版（回收本地 :11234 向量进程）", action: #selector(quitDesktopApp), keyEquivalent: "q")
        quitItem.target = self
        menu.addItem(quitItem)
        item.menu = menu
        statusItem = item
    }

    @objc func showMainWindow() {
        guard let win = window else { return }
        if win.isMiniaturized { win.deminiaturize(nil) }
        win.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        cursorWatcher?.setPaused(false)
    }

    @objc func quitDesktopApp() {
        NSApp.terminate(nil)
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        sender.orderOut(nil)
        cursorWatcher?.setPaused(true)
        return false
    }

    func windowDidMiniaturize(_ notification: Notification) {
        cursorWatcher?.setPaused(true)
    }

    func windowDidDeminiaturize(_ notification: Notification) {
        cursorWatcher?.setPaused(false)
    }

    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        let trusted = webView === self.webView && action.targetFrame?.isMainFrame == true
            && assetServer?.ownsDocument(action.request.url) == true && action.request.url == entryUrl
        prepareNavigation(trusted)
        decisionHandler(trusted ? .allow : .cancel)
    }

    private func prepareNavigation(_ trusted: Bool) {
        if trusted { router?.invalidatePage() }
    }

    func webView(_ webView: WKWebView, didCommit navigation: WKNavigation!) {
        router?.bindPage(webView)
    }

    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        router?.invalidatePage()
        let now = Date()
        if let prev = lastContentReloadAt, now.timeIntervalSince(prev) < 2.0 { return }
        lastContentReloadAt = now
        if let url = entryUrl, assetServer?.ownsDocument(url) == true {
            webView.load(URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData))
            return
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        return false
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag { showMainWindow() }
        if flag { NSApp.activate(ignoringOtherApps: true) }
        return true
    }

    func applicationWillTerminate(_ notification: Notification) {
        cursorWatcher?.stop()
        daemonSupervisor?.stop()
        feishuWsSupervisor?.disconnect()
        embeddingSupervisor?.stop()
        window?.delegate = nil
        webView?.navigationDelegate = nil
        assetServer?.stop()
    }
}

let app = NSApplication.shared
app.setActivationPolicy(.regular)
let delegate = AppDelegate()
app.delegate = delegate
app.run()
