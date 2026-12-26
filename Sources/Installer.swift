import Foundation

struct InstallOutcome {
    let confirmed: Bool   // true = lastUpdateTime changed within 30s
    let message: String
}

enum InstallerError: Error, LocalizedError {
    case failure(String)
    var errorDescription: String? {
        switch self { case .failure(let m): return m }
    }
}

/// JDWP jump-process + PackageInstaller silent install (ported from CarApi.java / JdwpClient.java).
/// Does NOT start engineering mode or bring any app to foreground.
final class Installer {
    private struct ProcInfo {
        var pid: Int
        var uid: Int = -1
        var name: String = ""
    }

    private let adb: AdbClient
    private let shell: ShellSession
    private let log: (String) -> Void
    private let progress: (Int) -> Void
    private let isCancelled: () -> Bool

    init(adb: AdbClient, shell: ShellSession,
         log: @escaping (String) -> Void,
         progress: @escaping (Int) -> Void,
         isCancelled: @escaping () -> Bool) {
        self.adb = adb
        self.shell = shell
        self.log = log
        self.progress = progress
        self.isCancelled = isCancelled
    }

    static func shellQuote(_ s: String) -> String {
        return "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    // MARK: install entry
    func install(apkURL: URL, packageName: String, permissions: [String], grant: Bool = true) throws -> InstallOutcome {
        let attrs = try? FileManager.default.attributesOfItem(atPath: apkURL.path)
        let size = (attrs?[.size] as? NSNumber)?.int64Value ?? 0
        if size <= 0 { throw InstallerError.failure("APK 文件为空") }
        log(String(format: "准备静默安装: %@（%.2f MB）", packageName, Double(size) / 1024.0 / 1024.0))

        shell.ensureGateReady()
        if shell.gateLocked {
            log("shell 仍被密码闸门拦截，尝试重新解锁…")
            var steps: [String] = []
            if let src = try? shell.gateUnlockChain(useCache: true, useCand: true, useJdwp: true, steps: &steps) {
                log("闸门已解锁（\(src) · \(shell.gateFormLabel)）")
            } else {
                log("警告: 闸门未解锁，ps/dumpsys 校验可能不可用，继续尝试 JDWP 安装")
            }
        }

        let before = dumpsysLastUpdate(packageName)
        log("安装前 lastUpdateTime: \(before ?? "（空）")")

        var jdwpPids = listJdwpPids()
        log("adb jdwp 可调试进程: \(jdwpPids.isEmpty ? "无" : "\(jdwpPids)")")
        if jdwpPids.isEmpty {
            // Silent mode: never launch engineering mode, just retry briefly in case adbd is slow.
            for _ in 0..<2 where jdwpPids.isEmpty {
                Thread.sleep(forTimeInterval: 0.6)
                jdwpPids = listJdwpPids()
            }
            log("静默模式不启动工程模式；adb jdwp 重试结果: \(jdwpPids.isEmpty ? "仍为空" : "\(jdwpPids)")")
        }

        let procs = listProcesses()
        if procs.isEmpty { log("ps 未取到进程表（闸门影响），按 adb jdwp 原始顺序尝试") }
        let candidates = orderJumpCandidates(jdwpPids, procs)
        if candidates.isEmpty {
            throw InstallerError.failure("车机上没有可用的可调试进程（adb jdwp 为空），无法静默安装；请确认车机已有可调试进程在运行后重试")
        }
        let desc = candidates.prefix(8).map { "\($0.pid):\($0.name)" }.joined(separator: ", ")
        log("跳板候选: \(desc)")

        let limit = min(40, candidates.count)
        var tried = 0
        var errs: [String] = []
        for c in candidates {
            if tried >= limit { break }
            if isCancelled() { throw InstallerError.failure("已取消") }
            tried += 1
            log("—— 尝试跳板 [\(tried)/\(limit)] pid=\(c.pid) \(c.name)")
            var tunnel: AdbClient.Tunnel? = nil
            var jdwp: JdwpClient? = nil
            var thread: UInt64 = 0
            do {
                let t = try adb.openTunnel("jdwp:\(c.pid)", timeoutMs: 8000)
                tunnel = t
                let j = JdwpClient(adb: adb, tunnel: t)
                jdwp = j
                try j.open()
                log("JDWP 已握手，正在挂起跳板…")
                thread = try j.findThreadForInstall(12000)
                log("跳板已挂起，开始 PackageInstaller 会话安装")
                progress(8)
                try doPackageInstallerInstall(j, thread: thread, apkURL: apkURL, packageName: packageName, size: size)
                progress(91)
                j.cleanup(thread)
                j.close()
                jdwp = nil
                tunnel = nil

                let confirmed = waitInstallConfirmed(packageName: packageName, before: before, maxMs: 30000)
                if confirmed {
                    log("✔ lastUpdateTime 已变化，安装已确认")
                } else {
                    log("安装请求已提交，30 秒内未观察到 lastUpdateTime 变化")
                }
                if grant {
                    log("安装完成，补充授权中（pm grant / appops）…")
                    grantAll(packageName: packageName, requested: permissions)
                }
                progress(100)
                return InstallOutcome(confirmed: confirmed,
                                      message: confirmed ? "安装完成" : "安装请求已提交（30 秒内未读到新的 lastUpdateTime，请留意车机安装结果）")
            } catch {
                let msg = error.localizedDescription
                log("跳板 pid=\(c.pid) 失败: \(msg)")
                errs.append("\(c.pid):\(msg)")
                if let j = jdwp {
                    j.cleanup(thread)
                    j.close()
                } else {
                    tunnel?.close()
                }
                Thread.sleep(forTimeInterval: 0.3)
            }
        }
        throw InstallerError.failure("所有跳板进程都失败（共尝试 \(tried) 个）：" + errs.joined(separator: "；"))
    }

    // MARK: process listing
    private func listJdwpPids() -> [Int] {
        var out: [Int] = []
        var tunnel: AdbClient.Tunnel? = nil
        do {
            let t = try adb.openTunnel("jdwp", timeoutMs: 6000)
            tunnel = t
            let data = try t.readAll()
            if let s = String(data: data, encoding: .utf8) {
                for line in s.split(whereSeparator: { $0 == "\n" || $0 == "\r" }) {
                    if let v = Int(String(line).trimmingCharacters(in: .whitespaces)) { out.append(v) }
                }
            }
        } catch {
            // ignore
        }
        tunnel?.close()
        return out
    }

    private func listProcesses() -> [ProcInfo] {
        var list: [ProcInfo] = []
        if let r = try? shell.shell("ps -A -o PID,UID,NAME", timeoutMs: 8000) {
            parsePs(r.output, withUid: true, into: &list)
        }
        if list.isEmpty, let r = try? shell.shell("ps -A", timeoutMs: 8000) {
            parsePs(r.output, withUid: false, into: &list)
        }
        return list
    }

    private func parsePs(_ out: String, withUid: Bool, into list: inout [ProcInfo]) {
        for line in out.split(whereSeparator: { $0 == "\n" || $0 == "\r" }) {
            let parts = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            if parts.count < 3 { continue }
            if withUid {
                guard let pid = Int(parts[0]) else { continue }
                var p = ProcInfo(pid: pid)
                p.uid = Int(parts[1]) ?? -1
                p.name = parts[2]
                if !p.name.isEmpty { list.append(p) }
            } else {
                guard let pid = Int(parts[1]) else { continue }
                let name = parts[parts.count - 1]
                if !name.isEmpty { list.append(ProcInfo(pid: pid, uid: -1, name: name)) }
            }
        }
    }

    private func nameMatches(_ name: String, _ pref: String) -> Bool {
        if name == pref { return true }
        return name.count >= 6 && pref.hasPrefix(name)
    }

    /// Order jump candidates like the Android installer:
    /// preferred & uid=1000 -> all uid=1000 -> preferred -> rest; only live `adb jdwp` pids; max 40.
    private func orderJumpCandidates(_ jdwpPids: [Int], _ procs: [ProcInfo]) -> [ProcInfo] {
        if jdwpPids.isEmpty { return [] }
        var byPid: [Int: ProcInfo] = [:]
        for p in procs where !p.name.contains("engineeringmode") {
            byPid[p.pid] = p
        }
        var alive: [Int] = []
        for pid in jdwpPids {
            if !procs.isEmpty && byPid[pid] == nil { continue }
            alive.append(pid)
        }
        var order: [Int] = []
        var seen = Set<Int>()
        func add(_ pid: Int) {
            if !seen.contains(pid) { seen.insert(pid); order.append(pid) }
        }
        for pref in ShellSession.preferredJumpProcesses {
            for pid in alive {
                if let p = byPid[pid], p.uid == 1000, nameMatches(p.name, pref) { add(pid); break }
            }
        }
        for pid in alive {
            if let p = byPid[pid], p.uid == 1000 { add(pid) }
        }
        for pref in ShellSession.preferredJumpProcesses {
            for pid in alive {
                if let p = byPid[pid], nameMatches(p.name, pref) { add(pid); break }
            }
        }
        for pid in alive { add(pid) }
        var out: [ProcInfo] = []
        for pid in order {
            out.append(byPid[pid] ?? ProcInfo(pid: pid, uid: -1, name: "(未在 ps 中找到)"))
            if out.count >= 40 { break }
        }
        return out
    }

    // MARK: verification & grant
    private func dumpsysLastUpdate(_ pkg: String) -> String? {
        let cmd = "dumpsys package \(Installer.shellQuote(pkg)) 2>/dev/null | grep lastUpdateTime | head -1"
        guard let r = try? shell.shell(cmd, timeoutMs: 8000) else { return nil }
        let out = r.output.trimmingCharacters(in: .whitespacesAndNewlines)
        if out.isEmpty || ShellSession.looksLikePrompt(out) { return nil }
        let first = out.split(separator: "\n", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? out
        let trimmed = first.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    private func waitInstallConfirmed(packageName pkg: String, before: String?, maxMs: Int) -> Bool {
        let deadline = Date().addingTimeInterval(Double(maxMs) / 1000.0)
        var i = 0
        while Date() < deadline {
            if isCancelled() { break }
            Thread.sleep(forTimeInterval: 2.0)
            i += 1
            if let cur = dumpsysLastUpdate(pkg), before == nil || cur != before {
                log("lastUpdateTime: \(cur)")
                return true
            }
            if i == 1 || i % 5 == 0 {
                log("等待系统安装结果…（\(i * 2)s）")
            }
        }
        return false
    }

    private func grantAll(packageName pkg: String, requested: [String]) {
        var perms: [String] = []
        for p in requested where !p.isEmpty && !perms.contains(p) { perms.append(p) }
        let extras = [
            "android.permission.READ_LOGS", "android.permission.WRITE_SECURE_SETTINGS",
            "android.permission.WRITE_SETTINGS", "android.permission.DUMP",
            "android.permission.PACKAGE_USAGE_STATS", "android.permission.BATTERY_STATS",
            "android.permission.SYSTEM_ALERT_WINDOW", "android.permission.REQUEST_INSTALL_PACKAGES"
        ]
        for e in extras where !perms.contains(e) { perms.append(e) }
        var ok = 0
        var total = 0
        for perm in perms {
            if total >= 40 { break }
            total += 1
            if let r = try? shell.shell("pm grant \(Installer.shellQuote(pkg)) \(perm) 2>&1; echo RC=$?", timeoutMs: 8000),
               r.output.contains("RC=0") {
                ok += 1
            }
        }
        let appops = ["POST_NOTIFICATIONS", "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES", "RUN_IN_BACKGROUND", "READ_LOGS"]
        var aok = 0
        for op in appops {
            if let r = try? shell.shell("appops set \(Installer.shellQuote(pkg)) \(op) allow 2>&1; echo RC=$?", timeoutMs: 8000),
               r.output.contains("RC=0") {
                aok += 1
            }
        }
        log("补充授权完成: pm grant \(ok)/\(total)，appops allow \(aok)/\(appops.count)")
    }

    // MARK: JDWP PackageInstaller session
    private func needObj(_ r: JdwpInvokeResult, _ what: String) throws -> UInt64 {
        if !r.ok { throw InstallerError.failure("\(what) 失败: \(r.error)") }
        guard let v = r.value, v.isObject, v.num != 0 else {
            throw InstallerError.failure("\(what) 返回空对象")
        }
        return v.num
    }

    private func checkVoid(_ r: JdwpInvokeResult, _ what: String) throws {
        if !r.ok { throw InstallerError.failure("\(what) 失败: \(r.error)") }
    }

    private func doPackageInstallerInstall(_ j: JdwpClient, thread: UInt64, apkURL: URL, packageName pkg: String, size: Int64) throws {
        let T = 15000
        let none: [JdwpValue] = []

        let clsAT = try j.getClassId("Landroid/app/ActivityThread;")
        let mCurrentApp = try j.findMethod(clsAT, "currentApplication", "()Landroid/app/Application;")
        let app = try needObj(try j.invokeStatic(clsAT, thread, mCurrentApp, none, T), "ActivityThread.currentApplication")
        j.disableCollection(app)

        let clsCtx = try j.getClassId("Landroid/content/Context;")
        let mGetPm = try j.findMethod(clsCtx, "getPackageManager", "()Landroid/content/pm/PackageManager;")
        let pm = try needObj(try j.invokeMethod(app, thread, clsCtx, mGetPm, none, T), "Context.getPackageManager")
        j.disableCollection(pm)

        let clsPm = try j.getClassId("Landroid/content/pm/PackageManager;")
        let mGetPi = try j.findMethod(clsPm, "getPackageInstaller", "()Landroid/content/pm/PackageInstaller;")
        let pi = try needObj(try j.invokeMethod(pm, thread, clsPm, mGetPi, none, T), "PackageManager.getPackageInstaller")
        j.disableCollection(pi)

        let clsSP = try j.getClassId("Landroid/content/pm/PackageInstaller$SessionParams;")
        let ctorSP = try j.findMethod(clsSP, "<init>", "(I)V")
        let sp = try needObj(try j.newInstance(clsSP, thread, ctorSP, [JdwpClient.intVal(1)], T), "new SessionParams(1)")
        j.disableCollection(sp)

        let mSetPkg = try j.findMethod(clsSP, "setAppPackageName", "(Ljava/lang/String;)V")
        try checkVoid(try j.invokeMethod(sp, thread, clsSP, mSetPkg, [JdwpClient.strVal(try j.createString(pkg))], T), "SessionParams.setAppPackageName")

        let mSetSize = try j.findMethod(clsSP, "setSize", "(J)V")
        try checkVoid(try j.invokeMethod(sp, thread, clsSP, mSetSize, [JdwpClient.longVal(size)], T), "SessionParams.setSize")

        let mSetInst = try j.findMethod(clsSP, "setInstallerPackageName", "(Ljava/lang/String;)V")
        try checkVoid(try j.invokeMethod(sp, thread, clsSP, mSetInst,
                                         [JdwpClient.strVal(try j.createString("com.android.packageinstaller"))], T),
                      "SessionParams.setInstallerPackageName")

        let clsPI = try j.getClassId("Landroid/content/pm/PackageInstaller;")
        let mCreate = try j.findMethod(clsPI, "createSession", "(Landroid/content/pm/PackageInstaller$SessionParams;)I")
        let cr = try j.invokeMethod(pi, thread, clsPI, mCreate, [JdwpClient.objVal(sp)], T)
        guard cr.ok, let cv = cr.value else { throw InstallerError.failure("createSession 失败: \(cr.error)") }
        let sessionId = Int(cv.num)
        log("PackageInstaller 会话已创建 sessionId=\(sessionId)")

        let mOpen = try j.findMethod(clsPI, "openSession", "(I)Landroid/content/pm/PackageInstaller$Session;")
        let session = try needObj(try j.invokeMethod(pi, thread, clsPI, mOpen, [JdwpClient.intVal(sessionId)], T), "openSession")
        j.disableCollection(session)

        let clsSession = try j.getClassId("Landroid/content/pm/PackageInstaller$Session;")
        let mOpenWrite = try j.findMethod(clsSession, "openWrite", "(Ljava/lang/String;JJ)Ljava/io/OutputStream;")
        let owArgs: [JdwpValue] = [
            JdwpClient.strVal(try j.createString("base.apk")),
            JdwpClient.longVal(0),
            JdwpClient.longVal(size)
        ]
        let out = try needObj(try j.invokeMethod(session, thread, clsSession, mOpenWrite, owArgs, T), "session.openWrite")
        j.disableCollection(out)

        try transferApk(j, thread: thread, outObj: out, apkURL: apkURL, total: size)

        let clsOS = try j.getClassId("Ljava/io/OutputStream;")
        let mCloseOut = try j.findMethod(clsOS, "close", "()V")
        try checkVoid(try j.invokeMethod(out, thread, clsOS, mCloseOut, none, T), "OutputStream.close")

        // Result callback: PendingIntent.getBroadcast(app, 0, new Intent("com.sa8155.poc.INSTALL_RESULT"), 0x0A000000)
        let clsIntent = try j.getClassId("Landroid/content/Intent;")
        let ctorIntent = try j.findMethod(clsIntent, "<init>", "(Ljava/lang/String;)V")
        let intent = try needObj(try j.newInstance(clsIntent, thread, ctorIntent,
                                                   [JdwpClient.strVal(try j.createString("com.sa8155.poc.INSTALL_RESULT"))], T),
                                 "new Intent")
        let clsPending = try j.getClassId("Landroid/app/PendingIntent;")
        let mGetBroadcast = try j.findMethod(clsPending, "getBroadcast", "(Landroid/content/Context;ILandroid/content/Intent;I)Landroid/app/PendingIntent;")
        let gbArgs: [JdwpValue] = [
            JdwpClient.objVal(app),
            JdwpClient.intVal(0),
            JdwpClient.objVal(intent),
            JdwpClient.intVal(0x0A000000)
        ]
        let pending = try needObj(try j.invokeStatic(clsPending, thread, mGetBroadcast, gbArgs, T), "PendingIntent.getBroadcast")
        let mGetSender = try j.findMethod(clsPending, "getIntentSender", "()Landroid/content/IntentSender;")
        let sender = try needObj(try j.invokeMethod(pending, thread, clsPending, mGetSender, none, T), "PendingIntent.getIntentSender")

        let mCommit = try j.findMethod(clsSession, "commit", "(Landroid/content/IntentSender;)V")
        try checkVoid(try j.invokeMethod(session, thread, clsSession, mCommit, [JdwpClient.objVal(sender)], T), "session.commit")
        log("已调用 commit()，等待系统安装")
    }

    private func transferApk(_ j: JdwpClient, thread: UInt64, outObj: UInt64, apkURL: URL, total: Int64) throws {
        let clsOS = try j.getClassId("Ljava/io/OutputStream;")
        let mWrite = try j.findMethod(clsOS, "write", "([BII)V")
        let fh = try FileHandle(forReadingFrom: apkURL)
        defer { try? fh.close() }
        let sizes = [32768, 16384, 8192, 4096]
        var done = false
        var sent: Int64 = 0
        var chosen = 0
        var lastErr = ""
        for chunk in sizes where !done {
            do {
                try fh.seek(toOffset: 0)
            } catch {
                lastErr = error.localizedDescription
                continue
            }
            var wroteAny = false
            sent = 0
            var lastPct = -1
            do {
                while true {
                    if isCancelled() { throw InstallerError.failure("已取消") }
                    let data = try fh.read(upToCount: chunk) ?? Data()
                    if data.isEmpty { break }
                    let n = data.count
                    let timeout = wroteAny ? 30000 : 8000
                    let arr = try j.newByteArray(n)
                    try j.setByteArray(arr, data: data, len: n, timeoutMs: timeout)
                    let wr = try j.invokeMethod(outObj, thread, clsOS, mWrite,
                                                [JdwpClient.arrVal(arr), JdwpClient.intVal(0), JdwpClient.intVal(n)], timeout)
                    if !wr.ok { throw InstallerError.failure("OutputStream.write 失败: \(wr.error)") }
                    wroteAny = true
                    sent += Int64(n)
                    let pct = Int(10 + sent * 80 / max(1, total))
                    if pct != lastPct {
                        let prevPct = Int(10 + (sent - Int64(n)) * 80 / max(1, total))
                        lastPct = pct
                        progress(pct)
                        if pct / 10 != prevPct / 10 {
                            log("写入 APK: \(pct)%（\(sent / 1024) KB）")
                        }
                    }
                }
                done = true
                chosen = chunk
            } catch {
                if isCancelled() { throw error }
                lastErr = error.localizedDescription
                if wroteAny {
                    throw InstallerError.failure("APK 传输中断（已写入 \(sent) 字节）: \(lastErr)")
                }
                log("块大小 \(chunk) 不可用（\(lastErr)），尝试更小的块")
            }
        }
        if !done { throw InstallerError.failure("APK 写入会话失败（块大小自适应都失败）: \(lastErr)") }
        if sent < total { throw InstallerError.failure("APK 写入不完整: \(sent)/\(total)") }
        progress(90)
        log("APK 已写入会话（\(sent) 字节，块大小 \(chosen)）")
    }
}