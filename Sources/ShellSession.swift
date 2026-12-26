import Foundation

/// Wraps an AdbClient with the shell-password gate logic ported from CarApi.java.
final class ShellSession {
    static let builtinGatePasswords = ["#x$h0wN1GpDH", "adb36987"]
    static let gatePropNames = [
        "ro.adb.shell_password", "persist.adb.shell_password", "ro.adb.shellverify.password",
        "sys.adb.shell_password", "ro.adb.shell.passwd"
    ]
    static let gateForms = ["cmd", "cmd_t", "quoted", "stdin"]
    static let gatePrompt = "Please enter password"
    static let preferredJumpProcesses = [
        "com.mega.launcher", "com.android.systemui", "systemui", "idps", "caridps", "com.mega.car",
        "system_server", "com.android.settings", "com.mega.assist.vui", "com.mega.weather",
        "com.mega.controller", "com.mega.map", "com.mega.dvr", "com.mega.carsettings",
        "com.mega.local.scene", "com.mega.user", "com.mega.cadence", "com.mega.message.center",
        "com.mega.ota", "com.mega.oob", "com.chenchen.yipai", "com.tananaev.adblib"
    ]

    let adb: AdbClient
    private let defaults = UserDefaults.standard
    private(set) var gateChecked = false
    private(set) var gateLocked = false
    private(set) var gateForm = ""
    private(set) var gatePassword = ""
    var onLog: ((String) -> Void)?

    init(adb: AdbClient) {
        self.adb = adb
    }

    var gateFormLabel: String {
        switch gateForm {
        case "cmd": return "命令形式"
        case "cmd_t": return "命令形式(pty)"
        case "quoted": return "命令形式(引号)"
        case "stdin": return "stdin 管道"
        case "": return "无闸门"
        default: return gateForm
        }
    }

    func resetGate() {
        gateChecked = false
        gateLocked = false
        gateForm = ""
        gatePassword = ""
    }

    static func looksLikePrompt(_ out: String?) -> Bool {
        guard let out = out else { return false }
        let s = out.lowercased()
        if s.contains("please enter password") { return true }
        return s.contains("password") && (s.contains("enter") || s.contains("please") || s.contains("require"))
    }

    static func parseMarkedShell(_ out: String?) -> AdbShellResult {
        let text = out ?? ""
        let marker = "__CL_EXIT_:"
        guard let r = text.range(of: marker, options: .backwards) else {
            return AdbShellResult(exitCode: -1, output: text.trimmingCharacters(in: .whitespacesAndNewlines))
        }
        let tail = text[r.upperBound...].trimmingCharacters(in: .whitespacesAndNewlines)
        var exit = -1
        if let first = tail.split(separator: "\n", maxSplits: 1, omittingEmptySubsequences: false).first {
            let digits = String(first).prefix(while: { $0.isNumber })
            exit = Int(digits) ?? -1
        }
        var body = String(text[..<r.lowerBound])
        if let ls = body.lastIndex(of: "\n") {
            body = String(body[..<ls])
        }
        return AdbShellResult(exitCode: exit, output: body.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    // MARK: gate probing / unlocking
    private func gateTokenWorks() -> Bool {
        guard let out = try? adb.shellRaw("echo __carlink_ok__", timeoutMs: 6000,
                                          stdinLine: nil, stopTokens: ["__carlink_ok__", ShellSession.gatePrompt]) else {
            return false
        }
        return out.contains("__carlink_ok__")
    }

    private func gateVerify(_ pwd: String, _ form: String) -> Bool {
        if pwd.isEmpty { return false }
        if pwd.contains("\n") || pwd.contains("\r") || pwd.contains("\0") { return false }
        do {
            if form == "stdin" {
                let out = try adb.shellRaw("echo __carlink_ok__", timeoutMs: 8000,
                                           stdinLine: pwd, stopTokens: ["__carlink_ok__", ShellSession.gatePrompt])
                return out.contains("__carlink_ok__")
            }
            let p = form == "quoted" ? "'" + pwd.replacingOccurrences(of: "'", with: "'\\''") + "'" : pwd
            let out = try adb.shellRaw(p, timeoutMs: 8000, stdinLine: nil, stopTokens: [ShellSession.gatePrompt])
            return !ShellSession.looksLikePrompt(out)
        } catch {
            return false
        }
    }

    private func gateHardConfirm(_ pwd: String, _ form: String) -> Bool {
        if !gateVerify(pwd, form) { return false }
        if form == "stdin" { return true }
        return gateTokenWorks()
    }

    private func applyUnlocked(_ pwd: String, _ form: String) {
        gatePassword = pwd
        gateForm = form
        gateLocked = false
        gateChecked = true
        if !gateForm.isEmpty && gateForm != "stdin" && !gateTokenWorks() {
            if gateVerify(gatePassword, "stdin") { gateForm = "stdin" }
        }
    }

    private func saveGate(_ pwd: String, _ form: String) {
        defaults.set(pwd, forKey: "gate_pwd")
        defaults.set(form, forKey: "gate_form")
    }

    func probeGateState() {
        if gateChecked { return }
        if gateTokenWorks() {
            gateLocked = false
            gateForm = ""
            gatePassword = ""
            gateChecked = true
            return
        }
        gateLocked = true
        gateChecked = true
        gateForm = ""
        gatePassword = ""
        let saved = defaults.string(forKey: "gate_pwd") ?? ""
        let form = defaults.string(forKey: "gate_form") ?? ""
        if !saved.isEmpty {
            if form.isEmpty {
                for f in ShellSession.gateForms where gateHardConfirm(saved, f) {
                    applyUnlocked(saved, f)
                    break
                }
            } else if gateHardConfirm(saved, form) {
                applyUnlocked(saved, form)
            }
        }
    }

    func ensureGateReady(force: Bool = false) {
        if force { gateChecked = false }
        if gateChecked { return }
        probeGateState()
        if !gateLocked { return }
        var steps: [String] = []
        do {
            if let src = try gateUnlockChain(useCache: true, useCand: true, useJdwp: true, steps: &steps) {
                onLog?("shell 闸门已解锁（来源：\(src)，形式：\(gateFormLabel)）")
            } else {
                onLog?("shell 被密码闸门拦截，自动解锁未成功，可手工输入密码")
            }
        } catch {
            onLog?("闸门探测异常: \(error.localizedDescription)")
        }
    }

    /// Unlock chain: saved password -> built-in candidates -> JDWP SystemProperties.get.
    func gateUnlockChain(useCache: Bool, useCand: Bool, useJdwp: Bool, steps: inout [String]) throws -> String? {
        var softPwd: String? = nil
        var softForm: String? = nil
        var softSrc: String? = nil
        let savedForm = defaults.string(forKey: "gate_form") ?? ""

        if useCache {
            let pwd = defaults.string(forKey: "gate_pwd") ?? ""
            if !pwd.isEmpty {
                var forms: [String] = []
                if !savedForm.isEmpty { forms.append(savedForm) }
                for f in ShellSession.gateForms where !forms.contains(f) { forms.append(f) }
                for f in forms {
                    if gateHardConfirm(pwd, f) {
                        applyUnlocked(pwd, f)
                        saveGate(pwd, gateForm)
                        steps.append("本机缓存密码通过（\(gateFormLabel)）")
                        return "cache"
                    }
                    if softPwd == nil && gateVerify(pwd, f) {
                        softPwd = pwd; softForm = f; softSrc = "cache"
                    }
                }
                steps.append("本机缓存密码未通过校验")
            } else {
                steps.append("本机没有缓存密码")
            }
        }

        if useCand {
            var cands: [String] = []
            var custom: [String] = []
            if let arr = defaults.stringArray(forKey: "gate_candidates") { custom = arr }
            for s in ShellSession.builtinGatePasswords + custom where !cands.contains(s) && !s.isEmpty {
                cands.append(s)
            }
            steps.append("尝试候选密码表（\(cands.count) 个）")
            for pwd in cands {
                for f in ShellSession.gateForms {
                    if gateHardConfirm(pwd, f) {
                        applyUnlocked(pwd, f)
                        saveGate(pwd, gateForm)
                        steps.append("候选密码通过（\(gateFormLabel)）")
                        return "candidate"
                    }
                    if softPwd == nil && gateVerify(pwd, f) {
                        softPwd = pwd; softForm = f; softSrc = "candidate"
                    }
                }
            }
            steps.append("候选密码表都未通过")
        }

        if useJdwp {
            if let pwd = recoverPasswordViaJdwp(&steps), !pwd.isEmpty {
                for f in ShellSession.gateForms {
                    if gateHardConfirm(pwd, f) {
                        applyUnlocked(pwd, f)
                        saveGate(pwd, gateForm)
                        steps.append("JDWP 取回的密码通过（\(gateFormLabel)）")
                        return "jdwp"
                    }
                    if softPwd == nil && gateVerify(pwd, f) {
                        softPwd = pwd; softForm = f; softSrc = "jdwp"
                    }
                }
                steps.append("JDWP 取回的密码未通过校验")
            }
        }

        if let pwd = softPwd, let f = softForm {
            applyUnlocked(pwd, f)
            saveGate(pwd, gateForm)
            steps.append("按宽松规则启用（\(gateFormLabel)）")
            return softSrc
        }
        return nil
    }

    /// Try manual password entered by the user. Returns true when accepted.
    func tryManualUnlock(_ pwd: String) -> Bool {
        for f in ShellSession.gateForms {
            if gateHardConfirm(pwd, f) {
                applyUnlocked(pwd, f)
                saveGate(pwd, gateForm)
                return true
            }
        }
        return false
    }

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

    private func recoverPasswordViaJdwp(_ steps: inout [String]) -> String? {
        let pids = listJdwpPids()
        steps.append("adb jdwp 可调试进程: \(pids.isEmpty ? "无" : "\(pids)")")
        if pids.isEmpty { return nil }
        var tried = 0
        for pid in pids {
            if tried >= 12 { break }
            tried += 1
            var tunnel: AdbClient.Tunnel? = nil
            var j: JdwpClient? = nil
            do {
                let t = try adb.openTunnel("jdwp:\(pid)", timeoutMs: 8000)
                tunnel = t
                let c = JdwpClient(adb: adb, tunnel: t)
                j = c
                try c.open()
                let threads = try c.getAllThreads()
                if threads.isEmpty { throw JdwpError.failure("没有线程") }
                var suspended = false
                do { try c.vmSuspend(); suspended = true } catch {}
                let tid = threads[0]
                for prop in ShellSession.gatePropNames {
                    do {
                        let v = try c.getProperty(prop, tid)
                        if let v = v, v.count >= 4 && v.count <= 64,
                           !v.hasPrefix("["), !v.contains(" "), !v.contains("\n") {
                            steps.append("JDWP 从进程 \(pid) 读到 \(prop)")
                            if suspended { try? c.vmResume() }
                            try? c.vmDispose()
                            c.close()
                            return v
                        }
                    } catch {}
                }
                if suspended { try? c.vmResume() }
                try? c.vmDispose()
                c.close()
            } catch {
                if let c = j {
                    try? c.vmResume()
                    try? c.vmDispose()
                    c.close()
                } else {
                    tunnel?.close()
                }
            }
        }
        steps.append("JDWP 反射读取系统属性未得到 shell 密码")
        return nil
    }

    // MARK: shell execution
    func shell(_ cmd: String, timeoutMs: Int = 15000) throws -> AdbShellResult {
        ensureGateReady()
        if !gateLocked {
            if gateForm == "stdin" && !gatePassword.isEmpty {
                let full = cmd + " 2>&1; echo __CL_EXIT_:$?"
                let out = try adb.shellRaw(full, timeoutMs: timeoutMs, stdinLine: gatePassword)
                return ShellSession.parseMarkedShell(out)
            }
            return try adb.shell(cmd, timeoutMs: timeoutMs)
        }
        // Locked: stop when password prompt appears instead of blocking until timeout.
        let full = cmd + " 2>&1; echo __CL_EXIT_:$?"
        let out = try adb.shellRaw(full, timeoutMs: timeoutMs, stdinLine: nil,
                                   stopTokens: [ShellSession.gatePrompt, "__CL_EXIT_:"])
        return ShellSession.parseMarkedShell(out)
    }

    func shellOutput(_ cmd: String, timeoutMs: Int = 15000) -> String {
        return (try? shell(cmd, timeoutMs: timeoutMs).output) ?? ""
    }
}