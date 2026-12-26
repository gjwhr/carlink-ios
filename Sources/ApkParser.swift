import Foundation

struct ApkInfo {
    let packageName: String
    let permissions: [String]
    let size: Int64
}

enum ApkParserError: Error, LocalizedError {
    case invalid(String)
    var errorDescription: String? {
        switch self { case .invalid(let m): return m }
    }
}

enum ApkParser {
    static func parse(url: URL) throws -> ApkInfo {
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        let size = (attrs[.size] as? NSNumber)?.int64Value ?? 0
        let manifest = try readZipEntry(url: url, name: "AndroidManifest.xml")
        let (pkg, perms) = try parseManifest(manifest)
        if pkg.isEmpty { throw ApkParserError.invalid("无法从 APK 解析包名") }
        return ApkInfo(packageName: pkg, permissions: perms, size: size)
    }

    private static func le16(_ d: Data, _ off: Int) -> Int {
        let b = d.startIndex + off
        if b + 1 >= d.endIndex { return 0 }
        return Int(d[b]) | (Int(d[b + 1]) << 8)
    }

    private static func le32(_ d: Data, _ off: Int) -> UInt32 {
        let b = d.startIndex + off
        if b + 3 >= d.endIndex { return 0 }
        return UInt32(d[b]) | (UInt32(d[b + 1]) << 8) | (UInt32(d[b + 2]) << 16) | (UInt32(d[b + 3]) << 24)
    }

    private static func readZipEntry(url: URL, name: String) throws -> Data {
        let fh = try FileHandle(forReadingFrom: url)
        defer { try? fh.close() }
        let fileSize = try fh.seekToEnd()
        let tailLen = min(Int(fileSize), 65557)
        try fh.seek(toOffset: fileSize - UInt64(tailLen))
        guard let tail = try fh.read(upToCount: tailLen) else {
            throw ApkParserError.invalid("APK 文件为空")
        }
        var eocd = -1
        if tail.count >= 22 {
            var i = tail.count - 22
            while i >= 0 {
                if tail[i] == 0x50 && tail[i + 1] == 0x4b && tail[i + 2] == 0x05 && tail[i + 3] == 0x06 {
                    eocd = i
                    break
                }
                i -= 1
            }
        }
        if eocd < 0 { throw ApkParserError.invalid("不是有效的 APK/ZIP 文件") }
        let cdSize = Int(le32(tail, eocd + 12))
        let cdOffset = Int(le32(tail, eocd + 16))
        if cdOffset < 0 || cdSize <= 0 || UInt64(cdOffset + cdSize) > fileSize {
            throw ApkParserError.invalid("APK 中央目录损坏")
        }
        try fh.seek(toOffset: UInt64(cdOffset))
        guard let cd = try fh.read(upToCount: cdSize) else {
            throw ApkParserError.invalid("读取 APK 目录失败")
        }
        var pos = 0
        while pos + 46 <= cd.count {
            if le32(cd, pos) != 0x02014b50 { break }
            let method = le16(cd, pos + 10)
            let compSize = Int(le32(cd, pos + 20))
            let uncompSize = Int(le32(cd, pos + 24))
            let nameLen = le16(cd, pos + 28)
            let extraLen = le16(cd, pos + 30)
            let commentLen = le16(cd, pos + 32)
            let localOffset = Int(le32(cd, pos + 42))
            if pos + 46 + nameLen > cd.count { break }
            let entryName = String(data: cd.subdata(in: (cd.startIndex + pos + 46)..<(cd.startIndex + pos + 46 + nameLen)), encoding: .utf8) ?? ""
            if entryName == name {
                try fh.seek(toOffset: UInt64(localOffset))
                guard let lh = try fh.read(upToCount: 30), lh.count == 30 else {
                    throw ApkParserError.invalid("APK 本地文件头损坏")
                }
                let lNameLen = le16(lh, 26)
                let lExtraLen = le16(lh, 28)
                let dataOffset = UInt64(localOffset) + 30 + UInt64(lNameLen) + UInt64(lExtraLen)
                try fh.seek(toOffset: dataOffset)
                guard let comp = try fh.read(upToCount: compSize) else {
                    throw ApkParserError.invalid("读取 AndroidManifest.xml 失败")
                }
                if method == 0 { return comp }
                if method == 8 {
                    let outCap = max(uncompSize, 1) + 4096
                    var out = [UInt8](repeating: 0, count: outCap)
                    var outLen = outCap
                    let ok = comp.withUnsafeBytes { srcPtr -> Int32 in
                        out.withUnsafeMutableBytes { dstPtr -> Int32 in
                            cl_inflate_raw(srcPtr.bindMemory(to: UInt8.self).baseAddress,
                                           comp.count,
                                           dstPtr.bindMemory(to: UInt8.self).baseAddress,
                                           &outLen)
                        }
                    }
                    if ok != 1 { throw ApkParserError.invalid("解压 AndroidManifest.xml 失败") }
                    return Data(out.prefix(outLen))
                }
                throw ApkParserError.invalid("不支持的 ZIP 压缩方式: \(method)")
            }
            pos += 46 + nameLen + extraLen + commentLen
        }
        throw ApkParserError.invalid("APK 中缺少 AndroidManifest.xml")
    }

    private static func parseStringPool(_ d: Data, chunkStart: Int, headerSize: Int) -> [String] {
        let count = Int(le32(d, chunkStart + 8))
        let flags = le32(d, chunkStart + 16)
        let stringsStart = Int(le32(d, chunkStart + 20))
        let utf8 = (flags & 0x100) != 0
        let offsetsStart = chunkStart + headerSize
        let base = chunkStart + stringsStart
        var out: [String] = []
        out.reserveCapacity(min(count, 4096))
        for i in 0..<min(count, 20000) {
            let off = Int(le32(d, offsetsStart + i * 4))
            var p = base + off
            if p < d.startIndex || p >= d.endIndex { out.append(""); continue }
            if utf8 {
                var u16Len = Int(d[p]); p += 1
                if (u16Len & 0x80) != 0 && p < d.endIndex {
                    u16Len = ((u16Len & 0x7f) << 8) | Int(d[p]); p += 1
                }
                var byteLen = Int(d[p]); p += 1
                if (byteLen & 0x80) != 0 && p < d.endIndex {
                    byteLen = ((byteLen & 0x7f) << 8) | Int(d[p]); p += 1
                }
                if p + byteLen > d.endIndex { out.append(""); continue }
                let s = String(data: d.subdata(in: p..<(p + byteLen)), encoding: .utf8) ?? ""
                out.append(s)
            } else {
                var len = Int(d[p]) | (Int(d[p + 1]) << 8); p += 2
                if (len & 0x8000) != 0 && p + 2 <= d.endIndex {
                    len = ((len & 0x7fff) << 16) | Int(d[p]) | (Int(d[p + 1]) << 8); p += 2
                }
                let byteLen = len * 2
                if p + byteLen > d.endIndex { out.append(""); continue }
                let s = String(data: d.subdata(in: p..<(p + byteLen)), encoding: .utf16LittleEndian) ?? ""
                out.append(s)
            }
        }
        if out.count < count { out.append(contentsOf: [String](repeating: "", count: count - out.count)) }
        return out
    }

    private static func parseManifest(_ d: Data) throws -> (String, [String]) {
        if d.count < 8 { throw ApkParserError.invalid("AndroidManifest.xml 为空") }
        var pool: [String] = []
        var pkg = ""
        var perms: [String] = []
        var pos = 8
        while pos + 8 <= d.count {
            let type = le16(d, pos)
            let headerSize = le16(d, pos + 2)
            let size = Int(le32(d, pos + 4))
            if size < 8 || pos + size > d.count { break }
            if type == 0x0001 {
                pool = parseStringPool(d, chunkStart: pos, headerSize: headerSize)
            } else if type == 0x0102 && !pool.isEmpty {
                let nameIdx = Int(le32(d, pos + 20))
                let elementName = nameIdx < pool.count ? pool[nameIdx] : ""
                let attrStart = le16(d, pos + 24)
                let attrSize = max(le16(d, pos + 26), 20)
                let attrCount = le16(d, pos + 28)
                let attrsBase = pos + headerSize + attrStart - 16
                // headerSize for start-element is usually 16; attributes are relative to
                // the ResXMLTree_attrExt struct at pos+16, whose attributeStart is 20.
                let base = pos + 16 + attrStart
                _ = attrsBase
                var attrValues: [String: String] = [:]
                for i in 0..<attrCount {
                    let a = base + i * attrSize
                    if a + 20 > d.count { break }
                    let aNameIdx = Int(le32(d, a + 4))
                    let aName = aNameIdx < pool.count ? pool[aNameIdx] : ""
                    let rawValue = le32(d, a + 8)
                    let dataType = d[d.startIndex + a + 15]
                    let data = le32(d, a + 16)
                    var val: String? = nil
                    if dataType == 0x03 {
                        let idx = Int(data)
                        if idx < pool.count { val = pool[idx] }
                    }
                    if val == nil && rawValue != 0xffffffff {
                        let idx = Int(rawValue)
                        if idx < pool.count { val = pool[idx] }
                    }
                    if let v = val, !aName.isEmpty { attrValues[aName] = v }
                }
                if elementName == "manifest", let p = attrValues["package"], !p.isEmpty {
                    pkg = p
                } else if elementName == "uses-permission" || elementName == "uses-permission-sdk-23" {
                    if let n = attrValues["name"], !n.isEmpty, !perms.contains(n) {
                        perms.append(n)
                    }
                }
            }
            pos += size
        }
        return (pkg, perms)
    }
}