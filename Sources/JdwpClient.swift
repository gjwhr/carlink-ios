import Foundation

enum JdwpError: Error, LocalizedError {
    case failure(String)
    var errorDescription: String? {
        switch self { case .failure(let m): return m }
    }
}

struct JdwpValue {
    let tag: UInt8
    let num: UInt64

    var isObject: Bool {
        return tag == 0x4c || tag == 0x5b || tag == 0x73 || tag == 0x74 || tag == 0x63 || tag == 0x67
    }
}

struct JdwpInvokeResult {
    var ok: Bool = false
    var value: JdwpValue? = nil
    var exception: UInt64 = 0
    var error: String = ""
}

struct JdwpMethodInfo {
    let id: UInt64
    let name: String
    let sig: String
}

private final class JdwpBuf {
    let d: [UInt8]
    var p = 0
    init(_ data: Data) { self.d = [UInt8](data) }
    var remain: Int { d.count - p }
    func u8() -> UInt8 {
        if p >= d.count { return 0 }
        let v = d[p]; p += 1; return v
    }
    func i32() -> Int32 {
        var v: UInt32 = 0
        for _ in 0..<4 {
            v = (v << 8) | UInt32(u8())
        }
        return Int32(bitPattern: v)
    }
    func u32() -> UInt32 {
        var v: UInt32 = 0
        for _ in 0..<4 { v = (v << 8) | UInt32(u8()) }
        return v
    }
    func i64() -> UInt64 {
        var v: UInt64 = 0
        for _ in 0..<8 { v = (v << 8) | UInt64(u8()) }
        return v
    }
    func id(_ size: Int) -> UInt64 {
        var v: UInt64 = 0
        for _ in 0..<size { v = (v << 8) | UInt64(u8()) }
        return v
    }
    func str() throws -> String {
        let n = Int(i32())
        if n < 0 || p + n > d.count { throw JdwpError.failure("JDWP 字符串长度异常") }
        let bytes = Data(d[p..<(p + n)])
        p += n
        return String(data: bytes, encoding: .utf8) ?? ""
    }
}

final class JdwpClient {
    private struct Packet {
        var reply: Bool
        var id: Int32
        var error: Int
        var body: Data
    }

    private let adb: AdbClient
    private let tun: AdbClient.Tunnel
    var fieldSize = 8
    var methodSize = 8
    var objIdSize = 8
    var refTypeSize = 8
    var frameSize = 8

    private var nextId: Int32 = 1
    private var readTimeoutMs = 15000
    private var lastError: Int = 0
    var stepThreadId: UInt64 = 0
    private var classCache: [String: UInt64] = [:]

    init(adb: AdbClient, tunnel: AdbClient.Tunnel) {
        self.adb = adb
        self.tun = tunnel
    }

    // MARK: wire helpers
    private static func appendBE(_ data: inout Data, _ value: UInt64, _ n: Int) {
        if n <= 0 { return }
        for i in stride(from: n - 1, through: 0, by: -1) {
            data.append(UInt8((value >> UInt64(8 * i)) & 0xff))
        }
    }

    private func appendId(_ data: inout Data, _ id: UInt64, _ size: Int) {
        JdwpClient.appendBE(&data, id, size)
    }

    private func handleEvent(_ body: Data) {
        if body.count < 5 { return }
        let d = [UInt8](body)
        func be32(_ off: Int) -> Int32 {
            var v: UInt32 = 0
            if off + 4 > d.count { return 0 }
            for i in 0..<4 { v = (v << 8) | UInt32(d[off + i]) }
            return Int32(bitPattern: v)
        }
        let count = Int(be32(1))
        var pos = 5
        var i = 0
        while i < count && pos < d.count {
            let kind = d[pos]
            pos += 1
            pos += 4
            if kind == 1 {
                var tid: UInt64 = 0
                var k = 0
                while k < objIdSize && pos < d.count {
                    tid = (tid << 8) | UInt64(d[pos]); pos += 1; k += 1
                }
                stepThreadId = tid
                pos += 1 + refTypeSize + methodSize + 8
            } else {
                break
            }
            i += 1
        }
    }

    private func readPacket() throws -> Packet {
        adb.setTimeout(readTimeoutMs)
        let h = try tun.readFully(11)
        let vals = h.readBE32s(count: 2)
        let len = Int(vals[0])
        let id = Int32(bitPattern: vals[1])
        if len < 11 || len > 32 * 1024 * 1024 { throw AdbError.io("JDWP 包长度异常: \(len)") }
        let reply = (h[8] & 0x80) != 0
        let err = reply ? ((Int(h[9]) << 8) | Int(h[10])) : 0
        let body: Data
        if len > 11 {
            adb.setTimeout(readTimeoutMs)
            body = try tun.readFully(len - 11)
        } else {
            body = Data()
        }
        return Packet(reply: reply, id: id, error: err, body: body)
    }

    private func command(cs: UInt8, cmd: UInt8, payload: Data = Data(), timeoutMs: Int) throws -> Data? {
        var id = nextId
        nextId += 1
        if nextId <= 0 { nextId = 1 }
        var pkt = Data()
        JdwpClient.appendBE(&pkt, UInt64(11 + payload.count), 4)
        JdwpClient.appendBE(&pkt, UInt64(UInt32(bitPattern: id)), 4)
        pkt.append(0)
        pkt.append(cs)
        pkt.append(cmd)
        pkt.append(payload)
        adb.setTimeout(max(1000, timeoutMs))
        try tun.write(pkt)
        readTimeoutMs = max(1000, timeoutMs)
        lastError = 0
        while true {
            let p = try readPacket()
            if p.reply {
                if p.id != id { continue }
                if p.error != 0 {
                    lastError = p.error
                    return nil
                }
                return p.body
            }
            handleEvent(p.body)
        }
    }

    // MARK: handshake
    func open() throws {
        adb.setTimeout(6000)
        try tun.write(Data("JDWP-Handshake".utf8))
        readTimeoutMs = 6000
        let got = try tun.readFully(14)
        let reply = String(data: got, encoding: .ascii) ?? ""
        if !reply.hasPrefix("JDWP-Handshake") { throw AdbError.io("JDWP 握手被拒绝") }
        let r = try command(cs: 1, cmd: 7, timeoutMs: 6000)
        guard let r = r, r.count >= 20 else {
            throw AdbError.io("读取 JDWP IDSizes 失败（错误 \(lastError)）")
        }
        let vals = r.readBE32s(count: 5)
        fieldSize = Int(vals[0])
        methodSize = Int(vals[1])
        objIdSize = Int(vals[2])
        refTypeSize = Int(vals[3])
        frameSize = Int(vals[4])
        if objIdSize != 4 && objIdSize != 8 { throw AdbError.io("JDWP 对象 ID 宽度异常: \(objIdSize)") }
        if methodSize != 4 && methodSize != 8 { methodSize = 8 }
        if refTypeSize != 4 && refTypeSize != 8 { refTypeSize = 8 }
    }

    func getAllThreads() throws -> [UInt64] {
        guard let r = try command(cs: 1, cmd: 4, timeoutMs: 8000) else {
            throw JdwpError.failure("AllThreads 失败（错误 \(lastError)）")
        }
        let b = JdwpBuf(r)
        let n = Int(b.i32())
        if n < 0 || n > 100000 { throw JdwpError.failure("AllThreads 数量异常 \(n)") }
        var ids: [UInt64] = []
        ids.reserveCapacity(n)
        for _ in 0..<n {
            if b.remain < objIdSize { throw JdwpError.failure("AllThreads 数据截断") }
            ids.append(b.id(objIdSize))
        }
        return ids
    }

    func getClassId(_ sig: String) throws -> UInt64 {
        if let c = classCache[sig] { return c }
        let desc = Data(sig.utf8)
        var payload = Data()
        JdwpClient.appendBE(&payload, UInt64(desc.count), 4)
        payload.append(desc)
        guard let r = try command(cs: 1, cmd: 2, payload: payload, timeoutMs: 8000) else {
            throw JdwpError.failure("找不到类 \(sig)（错误 \(lastError)）")
        }
        let b = JdwpBuf(r)
        let n = Int(b.i32())
        if n <= 0 { throw JdwpError.failure("车机进程中找不到类 \(sig)") }
        _ = b.u8()
        let id = b.id(refTypeSize)
        classCache[sig] = id
        return id
    }

    func getMethods(_ refTypeId: UInt64) throws -> [JdwpMethodInfo] {
        var payload = Data()
        appendId(&payload, refTypeId, refTypeSize)
        guard let r = try command(cs: 2, cmd: 5, payload: payload, timeoutMs: 8000) else {
            throw JdwpError.failure("取方法列表失败（错误 \(lastError)）")
        }
        let b = JdwpBuf(r)
        let n = Int(b.i32())
        var list: [JdwpMethodInfo] = []
        var i = 0
        while i < n && b.remain > 0 {
            let mid = b.id(methodSize)
            let name = try b.str()
            let sig = try b.str()
            _ = b.i32()
            list.append(JdwpMethodInfo(id: mid, name: name, sig: sig))
            i += 1
        }
        return list
    }

    func findMethod(_ refTypeId: UInt64, _ name: String, _ sig: String) throws -> UInt64 {
        for m in try getMethods(refTypeId) {
            if m.name == name && m.sig == sig { return m.id }
        }
        throw JdwpError.failure("找不到方法 \(name)\(sig)")
    }

    func createString(_ s: String) throws -> UInt64 {
        let data = Data(s.utf8)
        var payload = Data()
        JdwpClient.appendBE(&payload, UInt64(data.count), 4)
        payload.append(data)
        guard let r = try command(cs: 1, cmd: 11, payload: payload, timeoutMs: 8000) else {
            throw JdwpError.failure("CreateString 失败（错误 \(lastError)）")
        }
        let b = JdwpBuf(r)
        _ = b.u8() // tagged-objectID tag
        return b.id(objIdSize)
    }

    func getString(_ stringId: UInt64) throws -> String {
        var payload = Data()
        appendId(&payload, stringId, objIdSize)
        guard let r = try command(cs: 10, cmd: 1, payload: payload, timeoutMs: 8000) else {
            throw JdwpError.failure("读取字符串失败（错误 \(lastError)）")
        }
        return try JdwpBuf(r).str()
    }

    // MARK: invoke
    private func writeArgs(_ out: inout Data, _ args: [JdwpValue]) {
        JdwpClient.appendBE(&out, UInt64(args.count), 4)
        for v in args {
            out.append(v.tag)
            switch v.tag {
            case 0x5a, 0x42: JdwpClient.appendBE(&out, v.num, 1) // Z B
            case 0x43, 0x53: JdwpClient.appendBE(&out, v.num, 2) // C S
            case 0x49, 0x46: JdwpClient.appendBE(&out, v.num, 4) // I F
            case 0x4a, 0x44: JdwpClient.appendBE(&out, v.num, 8) // J D
            default: appendId(&out, v.num, objIdSize)
            }
        }
    }

    private func readValue(_ b: JdwpBuf) -> JdwpValue {
        let tag = b.u8()
        switch tag {
        case 0x56: return JdwpValue(tag: 0, num: 0) // V
        case 0x5a, 0x42: return JdwpValue(tag: tag, num: UInt64(b.u8()))
        case 0x43, 0x53: // C S
            let v = (UInt64(b.u8()) << 8) | UInt64(b.u8())
            return JdwpValue(tag: tag, num: v)
        case 0x49, 0x46: // I F
            return JdwpValue(tag: tag, num: UInt64(b.u32()))
        case 0x4a, 0x44: // J D
            return JdwpValue(tag: tag, num: b.i64())
        default:
            return JdwpValue(tag: tag, num: b.id(objIdSize))
        }
    }

    private static func isObjTag(_ t: UInt8) -> Bool {
        return t == 0x4c || t == 0x5b || t == 0x73 || t == 0x74 || t == 0x63 || t == 0x67
    }

    private func parseInvoke(_ r: Data?) -> JdwpInvokeResult {
        var res = JdwpInvokeResult()
        guard let r = r else {
            res.ok = false
            res.error = "JDWP 调用失败（错误 \(lastError)）"
            return res
        }
        let b = JdwpBuf(r)
        if b.remain < 1 {
            res.error = "JDWP 返回空"
            return res
        }
        res.value = readValue(b)
        if b.remain >= 1 {
            let exTag = b.u8()
            if JdwpClient.isObjTag(exTag) && b.remain >= objIdSize {
                res.exception = b.id(objIdSize)
            }
        }
        res.ok = res.exception == 0
        if !res.ok { res.error = "目标方法抛出异常" }
        return res
    }

    static func intVal(_ v: Int) -> JdwpValue {
        return JdwpValue(tag: 0x49, num: UInt64(UInt32(truncatingIfNeeded: v)))
    }
    static func longVal(_ v: Int64) -> JdwpValue {
        return JdwpValue(tag: 0x4a, num: UInt64(bitPattern: v))
    }
    static func objVal(_ id: UInt64) -> JdwpValue { JdwpValue(tag: 0x4c, num: id) }
    static func strVal(_ id: UInt64) -> JdwpValue { JdwpValue(tag: 0x73, num: id) }
    static func arrVal(_ id: UInt64) -> JdwpValue { JdwpValue(tag: 0x5b, num: id) }

    func invokeStatic(_ classId: UInt64, _ threadId: UInt64, _ methodId: UInt64, _ args: [JdwpValue], _ timeoutMs: Int) throws -> JdwpInvokeResult {
        var o = Data()
        appendId(&o, classId, refTypeSize)
        appendId(&o, threadId, objIdSize)
        appendId(&o, methodId, methodSize)
        writeArgs(&o, args)
        JdwpClient.appendBE(&o, 0, 4)
        let r = try command(cs: 3, cmd: 3, payload: o, timeoutMs: timeoutMs)
        return parseInvoke(r)
    }

    func invokeMethod(_ objId: UInt64, _ threadId: UInt64, _ classId: UInt64, _ methodId: UInt64, _ args: [JdwpValue], _ timeoutMs: Int) throws -> JdwpInvokeResult {
        var o = Data()
        appendId(&o, objId, objIdSize)
        appendId(&o, threadId, objIdSize)
        appendId(&o, classId, refTypeSize)
        appendId(&o, methodId, methodSize)
        writeArgs(&o, args)
        JdwpClient.appendBE(&o, 0, 4)
        let r = try command(cs: 9, cmd: 6, payload: o, timeoutMs: timeoutMs)
        return parseInvoke(r)
    }

    func newInstance(_ classId: UInt64, _ threadId: UInt64, _ methodId: UInt64, _ args: [JdwpValue], _ timeoutMs: Int) throws -> JdwpInvokeResult {
        var o = Data()
        appendId(&o, classId, refTypeSize)
        appendId(&o, threadId, objIdSize)
        appendId(&o, methodId, methodSize)
        writeArgs(&o, args)
        JdwpClient.appendBE(&o, 0, 4)
        let r = try command(cs: 3, cmd: 4, payload: o, timeoutMs: timeoutMs)
        return parseInvoke(r)
    }

    func newByteArray(_ len: Int) throws -> UInt64 {
        let cls = try getClassId("[B")
        var o = Data()
        appendId(&o, cls, refTypeSize)
        JdwpClient.appendBE(&o, UInt64(len), 4)
        guard let r = try command(cs: 4, cmd: 1, payload: o, timeoutMs: 8000) else {
            throw JdwpError.failure("分配 byte[] 失败（错误 \(lastError)）")
        }
        let b = JdwpBuf(r)
        _ = b.u8() // tagged-objectID tag
        return b.id(objIdSize)
    }

    func setByteArray(_ arrayId: UInt64, data: Data, len: Int, timeoutMs: Int) throws {
        var o = Data()
        appendId(&o, arrayId, objIdSize)
        JdwpClient.appendBE(&o, 0, 4)
        JdwpClient.appendBE(&o, UInt64(len), 4)
        o.append(data.prefix(len))
        guard try command(cs: 13, cmd: 3, payload: o, timeoutMs: timeoutMs) != nil else {
            throw AdbError.io("写入 byte[] 失败（错误 \(lastError)）")
        }
    }

    // MARK: thread suspend
    func findThreadForInstall(_ waitMs: Int) throws -> UInt64 {
        stepThreadId = 0
        let threads = try getAllThreads()
        if threads.isEmpty { throw JdwpError.failure("目标进程没有线程") }
        let n = min(80, threads.count)
        for i in 0..<n {
            if stepThreadId != 0 { break }
            var o = Data()
            o.append(1) // suspendPolicy = SUSPEND_ALL
            o.append(1) // eventKind = SINGLE_STEP
            JdwpClient.appendBE(&o, 2, 4)
            o.append(1) // modKind = Count
            JdwpClient.appendBE(&o, 2, 4)
            o.append(10) // modKind = Step
            appendId(&o, threads[i], objIdSize)
            JdwpClient.appendBE(&o, 1, 4) // STEP_MIN
            JdwpClient.appendBE(&o, 0, 4) // STEP_INTO
            _ = try? command(cs: 15, cmd: 1, payload: o, timeoutMs: 8000)
        }
        let deadline = Date().addingTimeInterval(Double(waitMs) / 1000.0)
        while stepThreadId == 0 {
            let remain = deadline.timeIntervalSinceNow
            if remain <= 0 { break }
            readTimeoutMs = min(max(Int(remain * 1000), 500), 4000)
            do {
                let p = try readPacket()
                if !p.reply { handleEvent(p.body) }
            } catch let e as AdbError {
                if case .timeout = e { continue }
                if Date() >= deadline { break }
                throw e
            } catch {
                if Date() >= deadline { break }
                if isTimeoutError(error) { continue }
                throw error
            }
        }
        if stepThreadId == 0 { throw JdwpError.failure("等待跳板进程挂起超时") }
        return stepThreadId
    }

    func vmSuspend() throws { _ = try command(cs: 1, cmd: 8, timeoutMs: 6000) }
    func vmResume() throws { _ = try command(cs: 1, cmd: 9, timeoutMs: 6000) }
    func vmDispose() throws { _ = try command(cs: 1, cmd: 6, timeoutMs: 6000) }
    func resumeThread(_ threadId: UInt64) throws {
        var o = Data(); appendId(&o, threadId, objIdSize)
        _ = try command(cs: 11, cmd: 3, payload: o, timeoutMs: 6000)
    }
    func clearAllEvents() throws { _ = try command(cs: 15, cmd: 3, timeoutMs: 6000) }

    func disableCollection(_ objId: UInt64) {
        var o = Data(); appendId(&o, objId, objIdSize)
        _ = try? command(cs: 9, cmd: 7, payload: o, timeoutMs: 5000)
    }
    func enableCollection(_ objId: UInt64) {
        var o = Data(); appendId(&o, objId, objIdSize)
        _ = try? command(cs: 9, cmd: 8, payload: o, timeoutMs: 5000)
    }

    func getProperty(_ name: String, _ threadId: UInt64) throws -> String? {
        let cls = try getClassId("Landroid/os/SystemProperties;")
        let m = try findMethod(cls, "get", "(Ljava/lang/String;)Ljava/lang/String;")
        let s = try createString(name)
        let r = try invokeStatic(cls, threadId, m, [JdwpClient.strVal(s)], 8000)
        guard r.ok, let v = r.value, v.isObject, v.num != 0 else { return nil }
        return try getString(v.num)
    }

    func cleanup(_ threadId: UInt64) {
        try? clearAllEvents()
        if threadId != 0 { try? resumeThread(threadId) }
        try? vmResume()
        try? vmDispose()
    }

    func close() {
        tun.close()
    }
}

extension Data {
    func readBE32s(count: Int) -> [UInt32] {
        var out: [UInt32] = []
        let base = startIndex
        for i in 0..<count {
            let off = base + i * 4
            if off + 4 > endIndex { break }
            var v: UInt32 = 0
            for j in 0..<4 { v = (v << 8) | UInt32(self[off + j]) }
            out.append(v)
        }
        return out
    }
}