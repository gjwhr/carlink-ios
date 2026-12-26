import Foundation

enum AdbError: Error, LocalizedError {
    case pairingRequired(String)
    case io(String)
    case timeout(String)

    var errorDescription: String? {
        switch self {
        case .pairingRequired(let m), .io(let m), .timeout(let m): return m
        }
    }
}

func adbErrorFrom(_ err: NSError?, fallback: String) -> AdbError {
    guard let err = err else { return .io(fallback) }
    if err.domain == CLTlsErrorDomain {
        if err.code == 1 { return .timeout(err.localizedDescription) }
        if err.code == 2 { return .io("ADB连接已断开") }
    }
    return .io(err.localizedDescription)
}

func isTimeoutError(_ error: Error) -> Bool {
    if case AdbError.timeout = error { return true }
    let ns = error as NSError
    return ns.domain == CLTlsErrorDomain && ns.code == 1
}

final class TlsTransport {
    let sock: CLTlsSocket

    init(host: String, port: Int, timeoutMs: Int) throws {
        do {
            self.sock = try CLTlsSocket(host: host, port: Int32(port), timeoutMs: Int32(timeoutMs))
        } catch {
            throw adbErrorFrom(error as NSError, fallback: "连接失败")
        }
    }

    func upgradeTLS(keyDir: String) throws {
        guard let kp = CLAdbKey.readPrivateKeyPEM(atDir: keyDir),
              let cp = CLAdbKey.readCertPEM(atDir: keyDir) else {
            throw AdbError.pairingRequired("本机 ADB 密钥不存在")
        }
        do {
            try sock.upgradeTLS(withKeyPEM: kp, certPEM: cp)
        } catch {
            let ns = error as NSError
            if ns.domain == CLTlsErrorDomain && ns.code == 1 {
                throw AdbError.io("TLS 握手超时（车机未信任本机密钥或不在同一网络）")
            }
            throw AdbError.pairingRequired("该端口是无线调试 TLS 端口，需要先配对（或本机密钥未被车机信任）: \(ns.localizedDescription)")
        }
    }

    func readExact(_ n: Int) throws -> Data {
        do {
            return try sock.readExactly(UInt(n))
        } catch {
            throw adbErrorFrom(error as NSError, fallback: "读取失败")
        }
    }

    func write(_ data: Data) throws {
        do {
            try sock.writeData(data)
        } catch {
            throw adbErrorFrom(error as NSError, fallback: "写入失败")
        }
    }

    func setTimeout(_ ms: Int) {
        sock.setTimeoutMs(Int32(ms))
    }

    var isAlive: Bool { sock.isAlive() }
    func close() { sock.close() }
}

struct AdbShellResult {
    let exitCode: Int
    let output: String
}

final class AdbClient {
    static let CMD_CNXN: UInt32 = 0x4e584e43
    static let CMD_AUTH: UInt32 = 0x48545541
    static let CMD_OPEN: UInt32 = 0x4e45504f
    static let CMD_OKAY: UInt32 = 0x59414b4f
    static let CMD_CLSE: UInt32 = 0x45534c43
    static let CMD_WRTE: UInt32 = 0x45545257
    static let CMD_STLS: UInt32 = 0x534c5453
    static let AUTH_TOKEN: UInt32 = 1
    static let AUTH_SIGNATURE: UInt32 = 2
    static let AUTH_RSAPUBLICKEY: UInt32 = 3

    struct Packet {
        var cmd: UInt32 = 0
        var arg0: UInt32 = 0
        var arg1: UInt32 = 0
        var data: Data = Data()
    }

    let keyDir: String
    let deviceName = "carlink@ios"
    private var transport: TlsTransport?
    private var maxData = 256 * 1024
    private var nextId = 1
    private(set) var closed = false
    private(set) var model = ""

    init(keyDir: String) {
        self.keyDir = keyDir
    }

    var isAlive: Bool {
        !closed && (transport?.isAlive ?? false)
    }

    func close() {
        closed = true
        transport?.close()
        transport = nil
    }

    func setTimeout(_ ms: Int) {
        transport?.setTimeout(ms)
    }

    // MARK: packet helpers
    private func sendPacket(_ cmd: UInt32, _ arg0: UInt32, _ arg1: UInt32, _ data: Data = Data()) throws {
        guard let t = transport else { throw AdbError.io("ADB未连接") }
        var header = Data(capacity: 24)
        header.appendLE32(cmd)
        header.appendLE32(arg0)
        header.appendLE32(arg1)
        header.appendLE32(UInt32(data.count))
        var sum: UInt32 = 0
        for b in data { sum = sum &+ UInt32(b) }
        header.appendLE32(sum)
        header.appendLE32(cmd ^ 0xffffffff)
        try t.write(header)
        if !data.isEmpty { try t.write(data) }
    }

    private func readPacket() throws -> Packet {
        guard let t = transport else { throw AdbError.io("ADB未连接") }
        let h = try t.readExact(24)
        let vals = h.readLE32s(count: 6)
        let cmd = vals[0]
        let magic = vals[5]
        if magic != (cmd ^ 0xffffffff) { throw AdbError.io("ADB协议校验失败") }
        let len = Int(vals[3])
        if len < 0 || len > 8 * 1024 * 1024 { throw AdbError.io("ADB数据包长度异常: \(len)") }
        let payload = len == 0 ? Data() : try t.readExact(len)
        return Packet(cmd: cmd, arg0: vals[1], arg1: vals[2], data: payload)
    }

    // MARK: handshake
    private func doHandshake() throws {
        guard let t = transport else { throw AdbError.io("ADB未连接") }
        t.setTimeout(30000)
        try sendPacket(AdbClient.CMD_CNXN, 0x01000000, 256 * 1024,
                       Data("host::features=shell_v2,cmd\u{0}".utf8))
        var tls = false
        var authStage = 0
        while true {
            let p: Packet
            do {
                p = try readPacket()
            } catch let e as AdbError {
                if tls {
                    throw AdbError.pairingRequired("车机未信任本机 ADB 密钥（TLS 连接被拒绝），请先用配对码完成无线调试配对")
                }
                throw e
            }
            if p.cmd == AdbClient.CMD_CNXN {
                if p.arg1 > 4096 { maxData = min(256 * 1024, Int(p.arg1)) }
                if let banner = String(data: p.data, encoding: .utf8),
                   let r = banner.range(of: "ro.product.model=") {
                    let rest = banner[r.upperBound...]
                    let end = rest.firstIndex(of: ";") ?? rest.endIndex
                    model = String(rest[..<end])
                }
                t.setTimeout(10000)
                return
            } else if p.cmd == AdbClient.CMD_STLS {
                if tls { throw AdbError.io("车机重复请求 STLS") }
                try sendPacket(AdbClient.CMD_STLS, 0x01000000, 0)
                try t.upgradeTLS(keyDir: keyDir)
                tls = true
                t.setTimeout(30000)
            } else if p.cmd == AdbClient.CMD_AUTH {
                if tls {
                    throw AdbError.pairingRequired("车机未授权本机 ADB 密钥，请用配对码完成无线调试配对")
                }
                if p.arg0 == AdbClient.AUTH_TOKEN {
                    if authStage == 0 {
                        do {
                            let sig = try CLAdbKey.signSHA1RSA(withDir: keyDir, data: p.data)
                            try sendPacket(AdbClient.CMD_AUTH, AdbClient.AUTH_SIGNATURE, 0, sig)
                        } catch {
                            throw adbErrorFrom(error as NSError, fallback: "ADB签名失败")
                        }
                        authStage = 1
                    } else {
                        if authStage == 1 { t.setTimeout(120000) }
                        else { Thread.sleep(forTimeInterval: 0.5) }
                        do {
                            let pub = try CLAdbKey.adbPublicKey(withDir: keyDir, deviceName: deviceName)
                            try sendPacket(AdbClient.CMD_AUTH, AdbClient.AUTH_RSAPUBLICKEY, 0, pub)
                        } catch {
                            throw adbErrorFrom(error as NSError, fallback: "读取ADB公钥失败")
                        }
                        authStage = 2
                    }
                } else {
                    throw AdbError.io("ADB认证方式异常: \(p.arg0)")
                }
            }
        }
    }

    func connect(host: String, port: Int, timeoutMs: Int = 8000) throws {
        close()
        closed = false
        let t = try TlsTransport(host: host, port: port, timeoutMs: timeoutMs)
        transport = t
        do {
            try doHandshake()
        } catch {
            close()
            throw error
        }
    }

    // MARK: streams
    final class AdbStream {
        unowned let client: AdbClient
        let localId: Int
        let remoteId: Int
        var pending = Data()
        var remoteClosed = false

        init(client: AdbClient, localId: Int, remoteId: Int) {
            self.client = client
            self.localId = localId
            self.remoteId = remoteId
        }

        func write(_ data: Data) throws {
            let chunk = max(1024, min(client.maxData, 64 * 1024))
            var done = 0
            while done < data.count {
                let n = min(chunk, data.count - done)
                let sub = data.subdata(in: done..<(done + n))
                try client.sendPacket(AdbClient.CMD_WRTE, UInt32(localId), UInt32(remoteId), sub)
                try waitOkay()
                done += n
            }
        }

        private func waitOkay() throws {
            while true {
                let p = try client.readPacket()
                if p.arg1 == UInt32(localId) {
                    if p.cmd == AdbClient.CMD_OKAY { return }
                    if p.cmd == AdbClient.CMD_CLSE {
                        remoteClosed = true
                        throw AdbError.io("ADB流已关闭")
                    }
                    if p.cmd == AdbClient.CMD_WRTE {
                        pending.append(p.data)
                        try client.sendPacket(AdbClient.CMD_OKAY, UInt32(localId), UInt32(remoteId))
                    }
                }
            }
        }

        @discardableResult
        func pumpOnce() throws -> Bool {
            let p = try client.readPacket()
            if p.arg1 != UInt32(localId) { return false }
            if p.cmd == AdbClient.CMD_WRTE {
                pending.append(p.data)
                try client.sendPacket(AdbClient.CMD_OKAY, UInt32(localId), UInt32(remoteId))
                return true
            } else if p.cmd == AdbClient.CMD_CLSE {
                remoteClosed = true
                return false
            }
            return true
        }

        func readAll() throws -> Data {
            while !remoteClosed {
                _ = try pumpOnce()
            }
            return pending
        }

        func readExactly(_ n: Int) throws -> Data {
            while pending.count < n && !remoteClosed {
                _ = try pumpOnce()
            }
            if pending.count < n { throw AdbError.io("ADB流提前结束") }
            let out = pending.prefix(n)
            pending.removeFirst(n)
            return Data(out)
        }

        func close() {
            try? client.sendPacket(AdbClient.CMD_CLSE, UInt32(localId), UInt32(remoteId))
        }
    }

    private func openService(_ dest: String) throws -> AdbStream {
        let localId = nextId
        nextId += 1
        try sendPacket(AdbClient.CMD_OPEN, UInt32(localId), 0, Data((dest + "\u{0}").utf8))
        while true {
            let p = try readPacket()
            if p.arg1 != UInt32(localId) { continue }
            if p.cmd == AdbClient.CMD_OKAY {
                return AdbStream(client: self, localId: localId, remoteId: Int(p.arg0))
            }
            if p.cmd == AdbClient.CMD_CLSE {
                throw AdbError.io("设备拒绝打开服务: \(dest)")
            }
        }
    }

    final class Tunnel {
        unowned let client: AdbClient
        let stream: AdbStream
        init(client: AdbClient, stream: AdbStream) {
            self.client = client
            self.stream = stream
        }
        func write(_ data: Data) throws { try stream.write(data) }
        func readFully(_ n: Int) throws -> Data { try stream.readExactly(n) }
        func readAll() throws -> Data { try stream.readAll() }
        func close() { stream.close() }
    }

    func openTunnel(_ dest: String, timeoutMs: Int) throws -> Tunnel {
        transport?.setTimeout(max(1000, timeoutMs))
        let s = try openService(dest)
        return Tunnel(client: self, stream: s)
    }

    // MARK: shell
    func shellRaw(_ cmd: String, timeoutMs: Int, stdinLine: String? = nil, stopTokens: [String] = []) throws -> String {
        guard transport != nil else { throw AdbError.io("ADB未连接") }
        let deadline = Date().addingTimeInterval(Double(max(100, timeoutMs)) / 1000.0)
        let s = try openService("shell:" + cmd)
        defer { s.close() }
        if let line = stdinLine {
            try s.write(Data((line + "\n").utf8))
        }
        while !s.remoteClosed {
            if !stopTokens.isEmpty {
                let cur = String(data: s.pending, encoding: .utf8) ?? ""
                if stopTokens.contains(where: { !$0.isEmpty && cur.contains($0) }) { break }
            }
            let remain = deadline.timeIntervalSinceNow
            if remain <= 0 { break }
            do {
                transport?.setTimeout(min(max(Int(remain * 1000), 100), 20000))
                _ = try s.pumpOnce()
            } catch {
                break
            }
        }
        let text = String(data: s.pending, encoding: .utf8) ?? ""
        return text.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n")
    }

    func shell(_ cmd: String, timeoutMs: Int = 15000) throws -> AdbShellResult {
        guard transport != nil else { throw AdbError.io("ADB未连接") }
        transport?.setTimeout(timeoutMs)
        let marker = "__CL_EXIT_"
        let full = cmd + " 2>&1; echo " + marker + ":$?"
        let s = try openService("shell:" + full)
        let data = try s.readAll()
        s.close()
        var text = (String(data: data, encoding: .utf8) ?? "")
            .replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\r", with: "\n")
        var exit = -1
        if let r = text.range(of: marker + ":", options: .backwards) {
            let tail = text[r.upperBound...].trimmingCharacters(in: .whitespacesAndNewlines)
            let firstLine = tail.split(separator: "\n", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? tail
            exit = Int(firstLine.trimmingCharacters(in: .whitespacesAndNewlines)) ?? -1
            let prefix = String(text[..<r.lowerBound])
            if let ls = prefix.lastIndex(of: "\n") {
                text = String(prefix[..<ls])
            } else {
                text = prefix
            }
        }
        return AdbShellResult(exitCode: exit, output: text.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    // MARK: sync
    func pushFile(localURL: URL, remotePath: String, progress: ((Int) -> Void)? = nil) throws -> Int {
        guard transport != nil else { throw AdbError.io("ADB未连接") }
        let data = try Data(contentsOf: localURL)
        transport?.setTimeout(30000)
        let s = try openService("sync:")
        defer { s.close() }

        let pathData = Data((remotePath + ",0644").utf8)
        var head = Data("SEND".utf8)
        head.appendLE32(UInt32(pathData.count))
        head.append(pathData)
        try s.write(head)

        var total = 0
        let chunkSize = 64 * 1024
        while total < data.count {
            let n = min(chunkSize, data.count - total)
            var dh = Data("DATA".utf8)
            dh.appendLE32(UInt32(n))
            try s.write(dh)
            try s.write(data.subdata(in: total..<(total + n)))
            total += n
            progress?(Int(Double(total) * 100.0 / Double(max(1, data.count))))
        }
        var done = Data("DONE".utf8)
        done.appendLE32(UInt32(Date().timeIntervalSince1970))
        try s.write(done)

        let st = try s.readExactly(8)
        let tag = String(data: st.prefix(4), encoding: .ascii) ?? ""
        let len = Int(st.readLE32s(count: 2)[1])
        if len > 0 && len < 1024 * 1024 {
            let msg = try s.readExactly(len)
            if tag != "OKAY" { throw AdbError.io("推送失败: \(String(data: msg, encoding: .utf8) ?? "")") }
        } else if tag != "OKAY" {
            throw AdbError.io("推送失败: \(tag)")
        }
        progress?(100)
        return total
    }

    func pullFile(remotePath: String, to localURL: URL, progress: ((Int) -> Void)? = nil) throws -> Int {
        guard transport != nil else { throw AdbError.io("ADB未连接") }
        let fm = FileManager.default
        try? fm.createDirectory(at: localURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        fm.createFile(atPath: localURL.path, contents: nil)
        let fh = try FileHandle(forWritingTo: localURL)
        defer { try? fh.close() }
        transport?.setTimeout(30000)
        let s = try openService("sync:")
        defer { s.close() }

        var head = Data("RECV".utf8)
        let pb = Data(remotePath.utf8)
        head.appendLE32(UInt32(pb.count))
        head.append(pb)
        try s.write(head)

        var total = 0
        while true {
            let hdr = try s.readExactly(8)
            let tag = String(data: hdr.prefix(4), encoding: .ascii) ?? ""
            let len = Int(hdr.readLE32s(count: 2)[1])
            if tag == "DATA" {
                if len < 0 || len > 8 * 1024 * 1024 { throw AdbError.io("拉取数据长度异常") }
                let chunk = try s.readExactly(len)
                fh.write(chunk)
                total += len
            } else if tag == "DONE" {
                break
            } else if tag == "FAIL" {
                let msg = len > 0 && len < 1024 * 1024 ? (try s.readExactly(len)) : Data()
                throw AdbError.io("拉取失败: \(String(data: msg, encoding: .utf8) ?? "")")
            } else {
                throw AdbError.io("sync 未知响应: \(tag)")
            }
        }
        progress?(100)
        return total
    }
}

extension Data {
    mutating func appendLE32(_ v: UInt32) {
        var x = v.littleEndian
        Swift.withUnsafeBytes(of: &x) { append(contentsOf: $0) }
    }

    func readLE32s(count: Int) -> [UInt32] {
        var out: [UInt32] = []
        let base = startIndex
        for i in 0..<count {
            let off = base + i * 4
            if off + 4 > endIndex { break }
            var v: UInt32 = 0
            for j in 0..<4 {
                v |= UInt32(self[off + j]) << UInt32(j * 8)
            }
            out.append(v)
        }
        return out
    }
}