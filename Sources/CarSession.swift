import Foundation
import UIKit

struct LogLine: Identifiable {
    let id = UUID()
    let time = Date()
    let text: String
}

struct DeviceProp: Identifiable {
    let id = UUID()
    let key: String
    let value: String
}

struct AppEntry: Identifiable {
    let id = UUID()
    let package: String
}

struct FileEntry: Identifiable {
    let id = UUID()
    let name: String
    let path: String
    let isDir: Bool
    let size: Int64
}

final class CarSession: ObservableObject {
    @Published var connected = false
    @Published var connecting = false
    @Published var deviceModel = ""
    @Published var host: String = ""
    @Published var port: String = ""
    @Published var logs: [LogLine] = []
    @Published var gateStatus = "未检测"
    @Published var gateUnlocked = false
    @Published var deviceProps: [DeviceProp] = []

    @Published var apps: [AppEntry] = []
    @Published var appsIncludeSystem = false
    @Published var appsLoading = false
    @Published var files: [FileEntry] = []
    @Published var currentDir = "/sdcard/Download"
    @Published var fileStatus = ""
    @Published var filesLoading = false
    @Published var lastScreenshotPath = ""

    @Published var shellRunning = false
    @Published var shellOutput = ""

    @Published var installRunning = false
    @Published var installProgress = 0
    @Published var installMessage = ""
    @Published var installSuccess = false

    @Published var discoveredConnect: [MdnsService] = []
    @Published var discoveredPairing: [MdnsService] = []
    @Published var discovering = false
    @Published var suggestedPairHost = ""
    @Published var suggestedPairPort = ""
    @Published var pairBusy = false
    @Published var pairMessage = ""

    private let workQueue = DispatchQueue(label: "carlink.adb.queue", qos: .userInitiated)
    private var adb: AdbClient?
    private var shell: ShellSession?
    private var cancelRequested = false
    let keyDir: String
    let documentsDir: URL
    let downloadsDir: URL
    let screenshotsDir: URL

    static func shellQuote(_ s: String) -> String {
        return "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    init() {
        let fm = FileManager.default
        let appSupport = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("CarLink", isDirectory: true)
        try? fm.createDirectory(at: appSupport, withIntermediateDirectories: true)
        keyDir = appSupport.path

        documentsDir = fm.urls(for: .documentDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("CarLink", isDirectory: true)
        downloadsDir = documentsDir.appendingPathComponent("Downloads", isDirectory: true)
        screenshotsDir = documentsDir.appendingPathComponent("Screenshots", isDirectory: true)
        for d in [documentsDir, downloadsDir, screenshotsDir] {
            try? fm.createDirectory(at: d, withIntermediateDirectories: true)
        }
        let savedHost = UserDefaults.standard.string(forKey: "last_host") ?? ""
        let savedPort = UserDefaults.standard.string(forKey: "last_port") ?? ""
        host = savedHost
        port = savedPort
        if savedHost.isEmpty {
            host = "192.168.1.100"
        }
        if savedPort.isEmpty {
            port = "5555"
        }
    }

    // MARK: logging
    func log(_ text: String) {
        let line = LogLine(text: text)
        if Thread.isMainThread {
            appendLog(line)
        } else {
            DispatchQueue.main.async { [weak self] in self?.appendLog(line) }
        }
    }

    private func appendLog(_ line: LogLine) {
        logs.append(line)
        if logs.count > 500 { logs.removeFirst(logs.count - 500) }
    }

    private func setMain(_ block: @escaping () -> Void) {
        if Thread.isMainThread { block() } else { DispatchQueue.main.async(execute: block) }
    }

    private func ensureKeys() throws {
        if !CLAdbKey.ensureKey(atDir: keyDir) {
            throw InstallerError.failure("本机 ADB 密钥生成失败")
        }
    }

    private func closeLocked() {
        adb?.close()
        adb = nil
        shell = nil
    }

    // MARK: connect / disconnect
    func connect(host rawHost: String, port rawPort: String) {
        let h = rawHost.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let p = Int(rawPort.trimmingCharacters(in: .whitespacesAndNewlines)), p > 0, p < 65536, !h.isEmpty else {
            log("请输入有效的 IP 和端口")
            return
        }
        setMain { self.connecting = true }
        log("正在连接 \(h):\(p)…")
        workQueue.async { [weak self] in
            guard let self = self else { return }
            do {
                try self.ensureKeys()
                let client = AdbClient(keyDir: self.keyDir)
                try client.connect(host: h, port: p, timeoutMs: 8000)
                self.closeLocked()
                self.adb = client
                let s = ShellSession(adb: client)
                s.onLog = { [weak self] m in self?.log(m) }
                self.shell = s
                UserDefaults.standard.set(h, forKey: "last_host")
                UserDefaults.standard.set(String(p), forKey: "last_port")
                self.setMain {
                    self.connected = true
                    self.connecting = false
                    self.host = h
                    self.port = String(p)
                    self.deviceModel = client.model
                    self.gateStatus = "检测中…"
                    self.gateUnlocked = false
                }
                self.log("已连接车机 \(h):\(p)" + (client.model.isEmpty ? "" : " · \(client.model)"))

                s.ensureGateReady()
                let locked = s.gateLocked
                let form = s.gateFormLabel
                self.log(locked ? "shell 闸门未解锁，可手工输入密码或重试自动解锁" : "shell 闸门状态: \(form)")
                self.setMain {
                    self.gateUnlocked = !locked
                    self.gateStatus = locked ? "未解锁" : "已开（\(form)）"
                }
                self.refreshDeviceInfoLocked()
            } catch {
                self.closeLocked()
                let msg = (error as NSError).localizedDescription
                self.log("连接失败: \(msg)")
                self.setMain {
                    self.connected = false
                    self.connecting = false
                    self.gateStatus = "未连接"
                    self.gateUnlocked = false
                }
            }
        }
    }

    func connect(host: String, port: Int) {
        connect(host: host, port: String(port))
    }

    func disconnect() {
        workQueue.async { [weak self] in
            guard let self = self else { return }
            self.closeLocked()
            self.setMain {
                self.connected = false
                self.connecting = false
                self.deviceModel = ""
                self.deviceProps = []
                self.gateStatus = "未连接"
                self.gateUnlocked = false
                self.apps = []
                self.files = []
                self.installRunning = false
            }
            self.log("已断开连接")
        }
    }

    func refreshDeviceInfo() {
        workQueue.async { [weak self] in self?.refreshDeviceInfoLocked() }
    }

    private func refreshDeviceInfoLocked() {
        guard let shell = shell else { return }
        let props = ["ro.product.model", "ro.product.brand", "ro.build.version.release",
                     "ro.build.version.sdk", "ro.product.device", "ro.build.display.id"]
        var out: [DeviceProp] = []
        for k in props {
            let v = (try? shell.shell("getprop \(k)", timeoutMs: 6000).output)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            if !v.isEmpty && !ShellSession.looksLikePrompt(v) {
                out.append(DeviceProp(key: k, value: v))
            }
        }
        let model = out.first(where: { $0.key == "ro.product.model" })?.value ?? deviceModel
        setMain {
            self.deviceProps = out
            if !model.isEmpty { self.deviceModel = model }
        }
    }

    // MARK: gate
    func unlockGate(password: String) {
        let pwd = password.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !pwd.isEmpty else { log("密码为空"); return }
        setMain { self.gateStatus = "解锁中…" }
        workQueue.async { [weak self] in
            guard let self = self, let shell = self.shell else {
                self?.log("未连接车机")
                return
            }
            let ok = shell.tryManualUnlock(pwd)
            let locked = shell.gateLocked
            let form = shell.gateFormLabel
            self.log(ok ? "手工密码验证通过（\(form)）" : "手工密码未通过")
            self.setMain {
                self.gateUnlocked = !locked && ok
                self.gateStatus = (!locked && ok) ? "已开（\(form)）" : "未解锁"
            }
            if ok { self.refreshDeviceInfoLocked() }
        }
    }

    func retryGateUnlock() {
        setMain { self.gateStatus = "解锁中…" }
        workQueue.async { [weak self] in
            guard let self = self, let shell = self.shell else {
                self?.log("未连接车机")
                return
            }
            shell.ensureGateReady(force: true)
            let locked = shell.gateLocked
            let form = shell.gateFormLabel
            self.setMain {
                self.gateUnlocked = !locked
                self.gateStatus = locked ? "未解锁" : "已开（\(form)）"
            }
            if !locked {
                self.log("闸门已解锁（\(form)）")
                self.refreshDeviceInfoLocked()
            } else {
                self.log("自动解锁未成功，请手工输入密码")
            }
        }
    }

    // MARK: mDNS discovery & pairing
    func discoverConnectServices(autoConnect: Bool = true) {
        guard !discovering else { return }
        setMain { self.discovering = true }
        let hint = host
        log("正在搜索无线调试连接端口（_adb-tls-connect._tcp）…")
        MdnsDiscovery.find(type: "_adb-tls-connect._tcp", ipHint: hint, timeout: 6.0) { [weak self] list in
            guard let self = self else { return }
            self.discoveredConnect = list
            self.discovering = false
            if list.isEmpty {
                self.log("未搜索到无线调试连接服务；请确认车机已开无线调试并与 iPhone 在同一热点/局域网")
                return
            }
            let desc = list.map { "\($0.name) → \($0.address):\($0.port)" }.joined(separator: "；")
            self.log("发现连接服务: \(desc)")
            if autoConnect, let first = list.first, !self.connected {
                self.connect(host: first.address, port: first.port)
            }
        }
    }

    func discoverPairingServices() {
        guard !discovering else { return }
        setMain { self.discovering = true }
        let hint = host
        log("正在搜索无线调试配对端口（_adb-tls-pairing._tcp）…")
        MdnsDiscovery.find(type: "_adb-tls-pairing._tcp", ipHint: hint, timeout: 6.0) { [weak self] list in
            guard let self = self else { return }
            self.discoveredPairing = list
            self.discovering = false
            if list.isEmpty {
                self.log("未搜索到配对服务；请在车机点「使用配对码配对设备」保持弹窗不关后再试")
                return
            }
            let desc = list.map { "\($0.name) → \($0.address):\($0.port)" }.joined(separator: "；")
            self.log("发现配对服务: \(desc)")
            if let first = list.first {
                self.suggestedPairHost = first.address
                self.suggestedPairPort = String(first.port)
            }
        }
    }

    func pair(host rawHost: String, port rawPort: String, code: String) {
        let h = rawHost.trimmingCharacters(in: .whitespacesAndNewlines)
        let c = code.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let p = Int(rawPort.trimmingCharacters(in: .whitespacesAndNewlines)), p > 0, p < 65536, !h.isEmpty else {
            setMain { self.pairMessage = "请输入有效的配对 IP 和端口" }
            return
        }
        guard c.count == 6 || !c.isEmpty else {
            setMain { self.pairMessage = "请输入车机显示的 6 位配对码" }
            return
        }
        setMain { self.pairBusy = true; self.pairMessage = "正在配对…" }
        log("开始无线调试配对 \(h):\(p)…")
        workQueue.async { [weak self] in
            guard let self = self else { return }
            do {
                try self.ensureKeys()
                try AdbPairing.pair(host: h, port: p, code: c, keyDir: self.keyDir)
                self.log("✔ 配对成功，本机 ADB 公钥已写入车机")
                self.setMain {
                    self.pairBusy = false
                    self.pairMessage = "配对成功！正在搜索无线调试连接端口…"
                    self.suggestedPairHost = h
                }
                self.discoverConnectServices(autoConnect: true)
            } catch {
                let msg = (error as NSError).localizedDescription
                self.log("配对失败: \(msg)")
                self.setMain {
                    self.pairBusy = false
                    self.pairMessage = "配对失败: \(msg)"
                }
            }
        }
    }

    // MARK: shell tab
    func runShell(_ cmd: String) {
        let command = cmd.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !command.isEmpty else { return }
        setMain { self.shellRunning = true; self.shellOutput = "$ \(command)\n" }
        workQueue.async { [weak self] in
            guard let self = self else { return }
            guard let shell = self.shell else {
                self.setMain { self.shellRunning = false; self.shellOutput = "未连接车机" }
                return
            }
            do {
                let r = try shell.shell(command, timeoutMs: 30000)
                let text = r.output.isEmpty ? "（无输出）" : r.output
                let final = "$ \(command)\n\(text)\n[exit \(r.exitCode)]"
                self.setMain { self.shellOutput = final; self.shellRunning = false }
                if shell.gateLocked {
                    self.setMain { self.gateUnlocked = false; self.gateStatus = "未解锁" }
                }
            } catch {
                let msg = (error as NSError).localizedDescription
                self.setMain { self.shellOutput = "$ \(command)\n错误: \(msg)"; self.shellRunning = false }
            }
        }
    }

    // MARK: apps tab
    func loadApps(includeSystem: Bool) {
        setMain { self.appsLoading = true }
        workQueue.async { [weak self] in
            guard let self = self else { return }
            guard let shell = self.shell else {
                self.setMain { self.appsLoading = false }
                self.log("未连接车机")
                return
            }
            do {
                let cmd = includeSystem ? "pm list packages" : "pm list packages -3"
                let r = try shell.shell(cmd, timeoutMs: 30000)
                var list: [AppEntry] = []
                for line in r.output.split(whereSeparator: { $0 == "\n" || $0 == "\r" }) {
                    let s = String(line).trimmingCharacters(in: .whitespacesAndNewlines)
                    if s.hasPrefix("package:") {
                        let pkg = String(s.dropFirst("package:".count)).trimmingCharacters(in: .whitespacesAndNewlines)
                        if !pkg.isEmpty { list.append(AppEntry(package: pkg)) }
                    }
                }
                list.sort { $0.package.lowercased() < $1.package.lowercased() }
                self.setMain {
                    self.apps = list
                    self.appsIncludeSystem = includeSystem
                    self.appsLoading = false
                }
                self.log("已加载应用 \(list.count) 个（\(includeSystem ? "含系统" : "仅第三方")）")
            } catch {
                self.setMain { self.appsLoading = false }
                self.log("读取应用列表失败: \((error as NSError).localizedDescription)")
            }
        }
    }

    func uninstallApp(_ pkg: String) {
        workQueue.async { [weak self] in
            guard let self = self, let shell = self.shell else { return }
            do {
                let r = try shell.shell("pm uninstall \(Self.shellQuote(pkg)) 2>&1", timeoutMs: 30000)
                self.log("卸载 \(pkg): \(r.output) [exit \(r.exitCode)]")
                self.loadApps(includeSystem: self.appsIncludeSystem)
            } catch {
                self.log("卸载失败: \((error as NSError).localizedDescription)")
            }
        }
    }

    func forceStopApp(_ pkg: String) {
        workQueue.async { [weak self] in
            guard let self = self, let shell = self.shell else { return }
            do {
                let r = try shell.shell("am force-stop \(Self.shellQuote(pkg)) 2>&1", timeoutMs: 15000)
                self.log("停止 \(pkg): \(r.output) [exit \(r.exitCode)]")
            } catch {
                self.log("停止失败: \((error as NSError).localizedDescription)")
            }
        }
    }

    // MARK: files tab
    func listDir(_ path: String) {
        let dir = path.trimmingCharacters(in: .whitespacesAndNewlines)
        setMain { self.filesLoading = true }
        workQueue.async { [weak self] in
            guard let self = self else { return }
            guard let shell = self.shell else {
                self.setMain { self.filesLoading = false }
                self.log("未连接车机")
                return
            }
            do {
                let r = try shell.shell("ls -la \(Self.shellQuote(dir)) 2>&1", timeoutMs: 15000)
                if ShellSession.looksLikePrompt(r.output) || r.exitCode != 0 && r.output.lowercased().contains("no such file") {
                    self.setMain { self.filesLoading = false; self.fileStatus = r.output }
                    return
                }
                var entries: [FileEntry] = []
                for line in r.output.split(whereSeparator: { $0 == "\n" || $0 == "\r" }) {
                    let parts = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
                    if parts.count < 8 { continue }
                    let perms = parts[0]
                    if !perms.hasPrefix("d") && !perms.hasPrefix("-") && !perms.hasPrefix("l") { continue }
                    let isDir = perms.hasPrefix("d")
                    let size = Int64(parts[4]) ?? 0
                    var name = parts[7...].joined(separator: " ")
                    if let arrow = name.range(of: " -> ") { name = String(name[..<arrow.lowerBound]) }
                    if name == "." || name == ".." { continue }
                    let full = dir.hasSuffix("/") ? dir + name : dir + "/" + name
                    entries.append(FileEntry(name: name, path: full, isDir: isDir, size: size))
                }
                entries.sort { ($0.isDir ? 0 : 1, $0.name.lowercased()) < ($1.isDir ? 0 : 1, $1.name.lowercased()) }
                self.setMain {
                    self.currentDir = dir
                    self.files = entries
                    self.filesLoading = false
                    self.fileStatus = ""
                }
            } catch {
                self.setMain { self.filesLoading = false; self.fileStatus = "读取目录失败: \((error as NSError).localizedDescription)" }
            }
        }
    }

    func pullFile(_ entry: FileEntry) {
        guard !entry.isDir else { return }
        setMain { self.fileStatus = "正在拉取 \(entry.name)…" }
        workQueue.async { [weak self] in
            guard let self = self, let adb = self.adb else { return }
            let local = self.downloadsDir.appendingPathComponent(entry.name)
            do {
                let total = try adb.pullFile(remotePath: entry.path, to: local)
                self.setMain { self.fileStatus = "已保存到 文件 App/CarLink/Downloads/\(entry.name)（\(total) 字节）" }
                self.log("已拉取 \(entry.path) → \(local.path)")
            } catch {
                self.setMain { self.fileStatus = "拉取失败: \((error as NSError).localizedDescription)" }
            }
        }
    }

    func pushFile(from url: URL, toDir: String? = nil) {
        let dir = toDir ?? currentDir
        setMain { self.fileStatus = "正在推送 \(url.lastPathComponent)…" }
        workQueue.async { [weak self] in
            guard let self = self, let adb = self.adb else { return }
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            do {
                let remote = dir.hasSuffix("/") ? dir + url.lastPathComponent : dir + "/" + url.lastPathComponent
                let total = try adb.pushFile(localURL: url, remotePath: remote)
                self.setMain { self.fileStatus = "已推送到 \(remote)（\(total) 字节）" }
                self.log("已推送 \(url.lastPathComponent) → \(remote)")
                self.listDir(dir)
            } catch {
                self.setMain { self.fileStatus = "推送失败: \((error as NSError).localizedDescription)" }
            }
        }
    }

    func takeScreenshot() {
        setMain { self.fileStatus = "正在截屏…" }
        workQueue.async { [weak self] in
            guard let self = self, let shell = self.shell, let adb = self.adb else { return }
            let stamp = Int(Date().timeIntervalSince1970)
            let name = "carlink_shot_\(stamp).png"
            let remote = "/sdcard/Download/\(name)"
            do {
                _ = try shell.shell("screencap -p \(remote) 2>&1", timeoutMs: 15000)
                let local = self.screenshotsDir.appendingPathComponent(name)
                _ = try adb.pullFile(remotePath: remote, to: local)
                _ = try? shell.shell("rm -f \(remote)", timeoutMs: 8000)
                self.setMain {
                    self.lastScreenshotPath = local.path
                    self.fileStatus = "截屏已保存到 文件 App/CarLink/Screenshots/\(name)"
                }
                self.log("截屏成功: \(name)")
            } catch {
                self.setMain { self.fileStatus = "截屏失败: \((error as NSError).localizedDescription)" }
            }
        }
    }

    // MARK: install (JDWP jump + PackageInstaller, silent)
    func installApk(from url: URL) {
        guard !installRunning else { log("已有安装任务在进行"); return }
        setMain {
            self.installRunning = true
            self.installProgress = 0
            self.installMessage = "准备中…"
            self.installSuccess = false
        }
        cancelRequested = false
        log("开始安装: \(url.lastPathComponent)")
        workQueue.async { [weak self] in
            guard let self = self else { return }
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("carlink_install_\(UUID().uuidString).apk")
            defer { try? FileManager.default.removeItem(at: tmp) }
            do {
                guard let adb = self.adb, let shell = self.shell else {
                    throw InstallerError.failure("未连接车机")
                }
                try FileManager.default.copyItem(at: url, to: tmp)
                let info = try ApkParser.parse(url: tmp)
                self.log("APK 解析: 包名 \(info.packageName)，权限 \(info.permissions.count) 个，大小 \(String(format: "%.2f", Double(info.size) / 1024.0 / 1024.0)) MB")
                let installer = Installer(
                    adb: adb, shell: shell,
                    log: { [weak self] msg in self?.log(msg) },
                    progress: { [weak self] pct in self?.setMain { self?.installProgress = pct } },
                    isCancelled: { [weak self] in self?.cancelRequested ?? false }
                )
                let outcome = try installer.install(apkURL: tmp, packageName: info.packageName,
                                                    permissions: info.permissions, grant: true)
                self.setMain {
                    self.installRunning = false
                    self.installProgress = 100
                    self.installSuccess = true
                    self.installMessage = outcome.message
                }
                self.log("安装结果: \(outcome.message)")
                self.loadApps(includeSystem: self.appsIncludeSystem)
            } catch {
                let msg = (error as NSError).localizedDescription
                self.setMain {
                    self.installRunning = false
                    self.installSuccess = false
                    self.installMessage = msg
                }
                self.log("安装失败: \(msg)")
            }
        }
    }

    func cancelInstall() {
        cancelRequested = true
        log("已请求取消安装（当前阻塞调用返回后生效）")
    }
}