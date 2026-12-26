import Foundation
import Darwin

struct MdnsService {
    let name: String
    let host: String
    let port: Int
    let address: String
}

final class MdnsDiscovery: NSObject, NetServiceBrowserDelegate, NetServiceDelegate {
    private let serviceType: String
    private let ipHint: String?
    private var browser: NetServiceBrowser?
    private var services: [NetService] = []
    private var results: [MdnsService] = []
    private var completion: (([MdnsService]) -> Void)?
    private var timeoutTimer: Timer?
    private var stopped = false

    private init(serviceType: String, ipHint: String?) {
        self.serviceType = serviceType
        self.ipHint = ipHint
    }

    /// Search Bonjour services. Note: completion and internals run on the main queue.
    static func find(type: String, ipHint: String? = nil, timeout: TimeInterval = 6.0,
                     completion: @escaping ([MdnsService]) -> Void) {
        DispatchQueue.main.async {
            let d = MdnsDiscovery(serviceType: type.hasSuffix(".") ? type : type + ".",
                                  ipHint: ipHint)
            d.start(timeout: timeout, completion: completion)
        }
    }

    private func start(timeout: TimeInterval, completion: @escaping ([MdnsService]) -> Void) {
        self.completion = completion
        let b = NetServiceBrowser()
        b.delegate = self
        b.searchForServices(ofType: serviceType, inDomain: "local.")
        self.browser = b
        timeoutTimer = Timer.scheduledTimer(withTimeInterval: timeout, repeats: false) { [weak self] _ in
            self?.finish()
        }
    }

    private func finish() {
        if stopped { return }
        stopped = true
        timeoutTimer?.invalidate()
        timeoutTimer = nil
        browser?.stop()
        browser?.delegate = nil
        for s in services { s.stop() }
        let out = orderedResults()
        let cb = completion
        completion = nil
        cb?(out)
    }

    private func orderedResults() -> [MdnsService] {
        guard let hint = ipHint, !hint.isEmpty else { return results }
        let matched = results.filter { $0.address == hint }
        return matched.isEmpty ? results : matched
    }

    // MARK: NetServiceBrowserDelegate
    func netServiceBrowser(_ browser: NetServiceBrowser, didFind service: NetService, moreComing: Bool) {
        service.delegate = self
        services.append(service)
        service.resolve(withTimeout: 4.0)
    }

    func netServiceBrowser(_ browser: NetServiceBrowser, didNotFind service: NetService, moreComing: Bool) {
        if !moreComing { finish() }
    }

    func netServiceBrowserDidStopSearch(_ browser: NetServiceBrowser) {
    }

    func netServiceBrowser(_ browser: NetServiceBrowser, didRemove service: NetService, moreComing: Bool) {
    }

    // MARK: NetServiceDelegate
    func netServiceDidResolveAddress(_ sender: NetService) {
        let hostName = sender.hostName ?? sender.name
        let port = sender.port
        let addr = Self.resolveIPv4(hostName) ?? hostName
        let item = MdnsService(name: sender.name, host: hostName, port: port, address: addr)
        if !results.contains(where: { $0.address == item.address && $0.port == item.port }) {
            results.append(item)
        }
    }

    func netService(_ sender: NetService, didNotResolve errorDict: [String: NSNumber]) {
    }

    static func resolveIPv4(_ host: String) -> String? {
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_STREAM
        var res: UnsafeMutablePointer<addrinfo>?
        var clean = host
        if clean.hasSuffix(".") { clean.removeLast() }
        if getaddrinfo(clean, nil, &hints, &res) != 0 { return nil }
        defer { freeaddrinfo(res) }
        var p = res
        while let cur = p {
            if let sa = cur.pointee.ai_addr {
                var buf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(sa, cur.pointee.ai_addrlen, &buf, socklen_t(buf.count), nil, 0, NI_NUMERICHOST) == 0 {
                    return String(cString: buf)
                }
            }
            p = cur.pointee.ai_next
        }
        return nil
    }
}