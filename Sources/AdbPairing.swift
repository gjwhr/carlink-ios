import Foundation
import CryptoKit

enum AdbPairingError: Error, LocalizedError {
    case failed(String)
    var errorDescription: String? {
        switch self { case .failed(let m): return m }
    }
}

enum AdbPairing {
    private static let exportedKeyLabel = Data("adb-label\u{0}".utf8)
    private static let hkdfInfo = Data("adb pairing_auth aes-128-gcm key".utf8)
    private static let peerInfoSize = 8192

    static func pair(host: String, port: Int, code: String, keyDir: String) throws {
        let trimmed = code.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { throw AdbPairingError.failed("配对码为空") }

        let sock: CLTlsSocket
        do {
            sock = try CLTlsSocket(host: host, port: Int32(port), timeoutMs: 15000)
        } catch {
            throw AdbError.io((error as NSError).localizedDescription)
        }
        defer { sock.close() }

        guard let keyPEM = CLAdbKey.readPrivateKeyPEM(atDir: keyDir),
              let certPEM = CLAdbKey.readCertPEM(atDir: keyDir) else {
            throw AdbPairingError.failed("本机 ADB 密钥不存在")
        }
        do {
            try sock.upgradeTLS(withKeyPEM: keyPEM, certPEM: certPEM)
        } catch {
            throw AdbError.io((error as NSError).localizedDescription)
        }

        let ekm: Data
        do {
            ekm = try sock.exportKeyingMaterial(withLabel: exportedKeyLabel, length: 64)
        } catch {
            throw AdbError.io((error as NSError).localizedDescription)
        }
        var material = Data(trimmed.utf8)
        material.append(ekm)

        let myName = Array("adb pair client\u{0}".utf8)
        let theirName = Array("adb pair server\u{0}".utf8)
        let ctx = myName.withUnsafeBufferPointer { mp in
            theirName.withUnsafeBufferPointer { tp in
                cl_spake2_new(0, mp.baseAddress, mp.count, tp.baseAddress, tp.count)
            }
        }
        guard let spake = ctx else { throw AdbPairingError.failed("SPAKE2 初始化失败") }
        defer { cl_spake2_free(spake) }

        let msg = try spakeMessage(spake, password: material)
        try writePacket(sock, type: 0, payload: msg)
        let peerMsg = try readPacket(sock, expectedType: 0)
        let shared = try spakeProcess(spake, peerMessage: peerMsg)
        let aesKey = hkdfSha256(ikm: shared, info: hkdfInfo, length: 16)

        let pub: Data
        do {
            pub = try CLAdbKey.adbPublicKey(withDir: keyDir, deviceName: "carlink@ios")
        } catch {
            throw AdbError.io((error as NSError).localizedDescription)
        }
        var info = Data(count: peerInfoSize)
        info[0] = 0
        let copyLen = min(pub.count, peerInfoSize - 1)
        info.replaceSubrange(1..<(1 + copyLen), with: pub.prefix(copyLen))

        let encrypted = try aesGcmEncrypt(key: aesKey, plaintext: info)
        try writePacket(sock, type: 1, payload: encrypted)
        let peerEncrypted = try readPacket(sock, expectedType: 1)
        let peerInfo: Data
        do {
            peerInfo = try aesGcmDecrypt(key: aesKey, combined: peerEncrypted)
        } catch {
            throw AdbPairingError.failed("配对失败：配对码不正确或已过期")
        }
        if peerInfo.count != peerInfoSize {
            throw AdbPairingError.failed("配对失败：车机返回信息校验不通过")
        }
    }

    private static func spakeMessage(_ ctx: UnsafeMutableRawPointer, password: Data) throws -> Data {
        var out = [UInt8](repeating: 0, count: 64)
        var outLen = 0
        let ok = password.withUnsafeBytes { pwd -> Int32 in
            cl_spake2_msg(ctx, pwd.bindMemory(to: UInt8.self).baseAddress, password.count, &out, &outLen)
        }
        if ok != 1 || outLen <= 0 { throw AdbPairingError.failed("SPAKE2 生成消息失败") }
        return Data(out.prefix(outLen))
    }

    private static func spakeProcess(_ ctx: UnsafeMutableRawPointer, peerMessage: Data) throws -> Data {
        var out = [UInt8](repeating: 0, count: 64)
        var outLen = 0
        let ok = peerMessage.withUnsafeBytes { peer -> Int32 in
            cl_spake2_process(ctx, peer.bindMemory(to: UInt8.self).baseAddress, peerMessage.count, &out, &outLen)
        }
        if ok != 1 || outLen <= 0 { throw AdbPairingError.failed("配对失败：配对码不正确或已过期") }
        return Data(out.prefix(outLen))
    }

    private static func writePacket(_ sock: CLTlsSocket, type: UInt8, payload: Data) throws {
        var pkt = Data()
        pkt.append(1)
        pkt.append(type)
        pkt.appendBE32(UInt32(payload.count))
        pkt.append(payload)
        do {
            try sock.writeData(pkt)
        } catch {
            throw AdbError.io((error as NSError).localizedDescription)
        }
    }

    private static func readPacket(_ sock: CLTlsSocket, expectedType: UInt8) throws -> Data {
        let header: Data
        do {
            header = try sock.readExactly(6)
        } catch {
            throw AdbError.io((error as NSError).localizedDescription)
        }
        let version = header[0]
        let type = header[1]
        let len = Int(header.readBE32(at: 2))
        if version != 1 { throw AdbPairingError.failed("配对协议版本异常: \(version)") }
        if type != expectedType { throw AdbPairingError.failed("配对响应类型异常: \(type)") }
        if len <= 0 || len > 16384 { throw AdbPairingError.failed("配对响应长度异常: \(len)") }
        do {
            return try sock.readExactly(UInt(len))
        } catch {
            throw AdbError.io((error as NSError).localizedDescription)
        }
    }

    private static func hmacSha256(key: Data, data: Data) -> Data {
        let k = SymmetricKey(data: key)
        return Data(HMAC<SHA256>.authenticationCode(for: data, using: k))
    }

    private static func hkdfSha256(ikm: Data, info: Data, length: Int) -> Data {
        let salt = Data(count: 32)
        let prk = hmacSha256(key: salt, data: ikm)
        var t = info
        t.append(1)
        let okm = hmacSha256(key: prk, data: t)
        return okm.prefix(length)
    }

    private static func aesGcmEncrypt(key: Data, plaintext: Data) throws -> Data {
        let nonce = try AES.GCM.Nonce(data: Data(count: 12))
        let sealed = try AES.GCM.seal(plaintext, using: SymmetricKey(data: key), nonce: nonce)
        var out = sealed.ciphertext
        out.append(sealed.tag)
        return out
    }

    private static func aesGcmDecrypt(key: Data, combined: Data) throws -> Data {
        if combined.count < 16 { throw AdbPairingError.failed("配对响应长度异常") }
        let nonce = try AES.GCM.Nonce(data: Data(count: 12))
        let ct = combined.prefix(combined.count - 16)
        let tag = combined.suffix(16)
        let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: Data(ct), tag: Data(tag))
        return try AES.GCM.open(box, using: SymmetricKey(data: key))
    }
}

extension Data {
    mutating func appendBE32(_ v: UInt32) {
        var b = v.bigEndian
        Swift.withUnsafeBytes(of: &b) { append(contentsOf: $0) }
    }

    func readBE32(at offset: Int) -> UInt32 {
        let base = startIndex + offset
        var v: UInt32 = 0
        for i in 0..<4 {
            if base + i < endIndex {
                v = (v << 8) | UInt32(self[base + i])
            }
        }
        return v
    }
}