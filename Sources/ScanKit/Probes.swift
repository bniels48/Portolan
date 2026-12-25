import Darwin
import Foundation
import Network
import Security

/// Replies come from unknown devices, so strip control characters and cap the length before showing them.
func clean(_ text: String, max: Int = 120) -> String? {
    let safe = text.unicodeScalars.map { scalar -> Character in
        switch scalar.properties.generalCategory {
        case .control, .format, .lineSeparator, .paragraphSeparator, .privateUse, .surrogate, .unassigned: " "
        default: Character(scalar)
        }
    }
    let collapsed = String(safe).split(separator: " ", omittingEmptySubsequences: true).joined(separator: " ")
    return collapsed.isEmpty || collapsed == "none" ? nil : String(collapsed.prefix(max))
}

// MARK: - TCP service identification

enum Banner {
    static func identify(ip: IPv4, port: UInt16, timeout: Double, cancel: CancelFlag) -> PortInfo {
        var info = PortInfo(port: port, service: Services.name(port))
        guard !Services.neverProbe.contains(port), !cancel.isCancelled else { return info }

        if Services.tlsPorts.contains(port), tls(ip, port, timeout, &info) { return info }
        if !Services.httpPorts.contains(port) {
            // SSH, FTP, SMTP and friends speak first.
            let greeting = exchange(ip, port, send: nil, timeout: min(timeout, 1.2))
            if !greeting.isEmpty { applyGreeting(greeting, &info); return info }
        }
        guard !cancel.isCancelled else { return info }
        let reply = exchange(ip, port, send: request(ip), timeout: timeout)
        if applyHTTP(reply, &info) {
            // "Plain HTTP sent to an HTTPS port" means TLS is on this port.
            let text = String(decoding: reply.prefix(1024), as: UTF8.self).lowercased()
            if text.hasPrefix("http/1.1 400") || text.hasPrefix("http/1.0 400"), text.contains("https") {
                var secure = PortInfo(port: port, service: info.service)
                if tls(ip, port, timeout, &secure) { return secure }
            }
        } else if reply.first == 0x15 || reply.isEmpty && !Services.tlsPorts.contains(port) {
            _ = tls(ip, port, min(timeout, 1.5), &info)
        } else if !reply.isEmpty { applyGreeting(reply, &info) }
        return info
    }

    private static func request(_ ip: IPv4) -> [UInt8] {
        Array("GET / HTTP/1.1\r\nHost: \(ip)\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n".utf8)
    }

    static func exchange(_ ip: IPv4, _ port: UInt16, send payload: [UInt8]?, timeout: Double) -> [UInt8] {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return [] }
        defer { close(fd) }
        _ = fcntl(fd, F_SETFL, O_NONBLOCK)
        setOption(fd, SOL_SOCKET, SO_NOSIGPIPE, 1)
        let deadline = now() + timeout
        func ready(_ events: Int32) -> Bool {
            var p = pollfd(fd: fd, events: Int16(events), revents: 0)
            return poll(&p, 1, Int32(max(0, (deadline - now()) * 1000))) > 0
        }
        if withSockaddr(ip, port, { connect(fd, $0, $1) }) != 0 {
            guard errno == EINPROGRESS, ready(POLLOUT) else { return [] }
            var err: Int32 = 0
            var len = socklen_t(4)
            guard getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) == 0, err == 0 else { return [] }
        }
        if let payload, send(fd, payload, payload.count, 0) < 0 { return [] }
        var out: [UInt8] = []
        var buffer = [UInt8](repeating: 0, count: 8192)
        while out.count < 32_768, ready(POLLIN) {
            let n = recv(fd, &buffer, buffer.count, 0)
            guard n > 0 else { break }
            out += buffer[0..<n]
            if payload == nil { break }
        }
        return out
    }

    static func applyGreeting(_ bytes: [UInt8], _ info: inout PortInfo) {
        let text = String(decoding: bytes.prefix(512), as: UTF8.self)
        let printable = bytes.prefix(64).filter { (32...126).contains($0) || $0 == 10 || $0 == 13 }.count
        guard printable * 10 >= min(bytes.count, 64) * 8 else {
            // MySQL greets with a binary packet that carries its version.
            if bytes.count > 6, bytes[3] == 0, bytes[4] == 10 {
                info.service = "MySQL"
                info.product = clean(String(decoding: bytes[5...].prefix { $0 != 0 }, as: UTF8.self))
            }
            return
        }
        let line = text.split(whereSeparator: \.isNewline).first.map(String.init) ?? ""
        if line.hasPrefix("SSH-") {
            info.service = "SSH"
            info.product = clean(line.split(separator: "-", maxSplits: 2).last.map { $0.replacingOccurrences(of: "_", with: " ") } ?? line)
        } else if line.hasPrefix("RFB ") {
            info.service = "VNC"; info.product = clean(line)
        } else {
            if line.hasPrefix("220"), line.uppercased().contains("FTP") { info.service = "FTP" }
            else if line.hasPrefix("220"), line.uppercased().contains("SMTP") { info.service = "SMTP" }
            info.product = clean(line)
        }
    }

    @discardableResult
    static func applyHTTP(_ bytes: [UInt8], _ info: inout PortInfo) -> Bool {
        let text = String(decoding: bytes, as: UTF8.self)
        guard text.hasPrefix("HTTP/") || text.hasPrefix("RTSP/") else { return false }
        info.isHTTP = text.hasPrefix("HTTP/")
        let head = text.range(of: "\r\n\r\n").map { text[..<$0.lowerBound] } ?? text[...]
        for line in head.split(whereSeparator: \.isNewline) where line.lowercased().hasPrefix("server:") {
            info.product = clean(String(line.dropFirst(7)))
        }
        if let open = text.range(of: "<title[^>]*>", options: [.regularExpression, .caseInsensitive]),
           let end = text.range(of: "</title", options: .caseInsensitive, range: open.upperBound..<text.endIndex) {
            var title = String(text[open.upperBound..<end.lowerBound])
            for (entity, plain) in [("&amp;", "&"), ("&lt;", "<"), ("&gt;", ">"), ("&#39;", "'"), ("&quot;", "\""), ("&nbsp;", " ")] {
                title = title.replacingOccurrences(of: entity, with: plain)
            }
            info.title = clean(title)
        }
        if info.product == nil, info.title == nil {
            info.product = clean(head.split(whereSeparator: \.isNewline).first.map(String.init) ?? "")
        }
        if info.isHTTP, info.service == "Unknown" { info.service = "HTTP" }
        return true
    }

    /// Reads the certificate name and any web page. Certificates aren't validated: the goal is to
    /// describe the device, and no private data is sent.
    private static func tls(_ ip: IPv4, _ port: UInt16, _ timeout: Double, _ info: inout PortInfo) -> Bool {
        final class Box: @unchecked Sendable { var subject: String?; var ready = false; var bytes: [UInt8] = []; var finished = false }
        let box = Box()
        let done = DispatchSemaphore(value: 0)
        let queue = DispatchQueue(label: "portolan.tls")
        let options = NWProtocolTLS.Options()
        sec_protocol_options_set_min_tls_protocol_version(options.securityProtocolOptions, .TLSv10)
        sec_protocol_options_set_verify_block(options.securityProtocolOptions, { _, trust, complete in
            let chain = SecTrustCopyCertificateChain(sec_trust_copy_ref(trust).takeRetainedValue()) as? [SecCertificate]
            box.subject = chain?.first.flatMap { SecCertificateCopySubjectSummary($0) as String? }
            complete(true)
        }, queue)
        let c = NWConnection(host: NWEndpoint.Host(ip.description), port: NWEndpoint.Port(rawValue: port)!, using: NWParameters(tls: options))
        let finish = { if !box.finished { box.finished = true; done.signal() } }
        func receive() {
            c.receive(minimumIncompleteLength: 1, maximumLength: 8192) { data, _, complete, error in
                if let data { box.bytes += data }
                if complete || error != nil || box.bytes.count > 32_768 { finish() } else { receive() }
            }
        }
        let payload = Data(request(ip))
        c.stateUpdateHandler = { state in
            switch state {
            case .ready:
                box.ready = true
                c.send(content: payload, completion: .contentProcessed { _ in })
                receive()
            case .failed, .cancelled, .waiting: finish()
            default: break
            }
        }
        c.start(queue: queue)
        _ = done.wait(timeout: .now() + timeout)
        return queue.sync {
            box.finished = true
            c.stateUpdateHandler = nil
            c.cancel()
            guard box.ready || box.subject != nil else { return false }
            info.isTLS = true
            info.certificate = box.subject.flatMap { clean($0, max: 80) }
            if !applyHTTP(box.bytes, &info), !box.bytes.isEmpty { applyGreeting(box.bytes, &info) }
            if info.service == "Unknown" { info.service = "TLS" }
            if info.service == "HTTP" { info.service = "HTTPS" }
            return true
        }
    }
}

// MARK: - DNS messages (used for mDNS)

enum DNS {
    struct Record { let name: String; let type: UInt16; let text: [String] }

    static func query(_ name: String, type: UInt16 = 12) -> [UInt8] {
        var p: [UInt8] = [0x50, 0x4F, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]
        for label in name.split(separator: ".") { p.append(UInt8(label.utf8.count)); p += label.utf8 }
        return p + [0, UInt8(type >> 8), UInt8(type & 0xFF), 0, 1]
    }

    /// Every read is bounds-checked and compression jumps are limited, since packets can be malformed on purpose.
    static func parse(_ p: [UInt8]) -> [Record] {
        guard p.count >= 12, p[2] & 0x80 != 0 else { return [] }
        func u16(_ i: Int) -> Int? { i + 1 < p.count ? Int(p[i]) << 8 | Int(p[i + 1]) : nil }
        func name(at start: Int) -> (String, Int)? {
            var i = start, end: Int?, jumps = 0
            var labels: [String] = []
            while i < p.count {
                let n = Int(p[i])
                if n == 0 { return (labels.joined(separator: "."), end ?? i + 1) }
                if n & 0xC0 == 0xC0 {
                    guard let ptr = u16(i), jumps < 16 else { return nil }
                    if end == nil { end = i + 2 }
                    jumps += 1; i = ptr & 0x3FFF
                } else {
                    guard n < 64, i + 1 + n <= p.count, labels.count < 64 else { return nil }
                    labels.append(String(decoding: p[(i + 1)..<(i + 1 + n)], as: UTF8.self))
                    i += 1 + n
                }
            }
            return nil
        }
        var i = 12
        for _ in 0..<(u16(4) ?? 0) { guard let (_, e) = name(at: i) else { return [] }; i = e + 4 }
        var out: [Record] = []
        for _ in 0..<min(200, (u16(6) ?? 0) + (u16(8) ?? 0) + (u16(10) ?? 0)) {
            guard let (owner, e) = name(at: i), let type = u16(e), let length = u16(e + 8), e + 10 + length <= p.count else { break }
            let body = e + 10
            i = body + length
            switch type {
            case 12: if let (n, _) = name(at: body) { out.append(Record(name: owner, type: 12, text: [n])) }
            case 16:
                var strings: [String] = [], j = body
                while j < i {
                    let n = Int(p[j])
                    guard j + 1 + n <= i else { break }
                    strings.append(String(decoding: p[(j + 1)..<(j + 1 + n)], as: UTF8.self))
                    j += 1 + n
                }
                out.append(Record(name: owner, type: 16, text: strings))
            default: break
            }
        }
        return out
    }
}

// MARK: - UDP discovery

struct Discovery: Sendable {
    var netbios: String?
    var mdnsHost: String?
    var instance: String?
    var friendly: String?
    var model: String?
    var services = Set<String>()
    var udp: [UInt16: String?] = [:]
    var location: String?

    private static let browse = ["_services._dns-sd._udp", "_airplay._tcp", "_googlecast._tcp", "_ipp._tcp", "_hap._tcp",
                                 "_companion-link._tcp", "_smb._tcp", "_raop._tcp"]
    private static let ssdp = Array("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: upnp:rootdevice\r\n\r\n".utf8)
    private static let nbstat: [UInt8] = [0x50, 0x4F, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20, 0x43, 0x4B]
        + [UInt8](repeating: 0x41, count: 30) + [0, 0, 0x21, 0, 1]

    static func run(_ hosts: [IPv4], multicastFrom: IPv4?, wait: Double, cancel: CancelFlag) -> [IPv4: Discovery] {
        var packets: [Datagram] = []
        for ip in hosts {
            let reverse = ip.octets.reversed().map(String.init).joined(separator: ".") + ".in-addr.arpa"
            packets.append(Datagram(ip: ip, port: 5353, data: DNS.query(reverse)))
            packets += browse.map { Datagram(ip: ip, port: 5353, data: DNS.query($0 + ".local")) }
            packets.append(Datagram(ip: ip, port: 137, data: nbstat))
            packets.append(Datagram(ip: ip, port: 1900, data: ssdp))
            packets.append(Datagram(ip: ip, port: 53, data: DNS.query("version.bind", type: 16).dropLast() + [3]))
            packets.append(Datagram(ip: ip, port: 123, data: [0x23] + [UInt8](repeating: 0, count: 47)))
        }
        if multicastFrom != nil {
            packets += browse.map { Datagram(ip: IPv4("224.0.0.251")!, port: 5353, data: DNS.query($0 + ".local")) }
            packets.append(Datagram(ip: IPv4("239.255.255.250")!, port: 1900, data: ssdp))
        }
        let wanted = Set(hosts)
        var out: [IPv4: Discovery] = [:]
        for d in UDP.exchange(packets, wait: wait, multicastFrom: multicastFrom, cancel: cancel) where wanted.contains(d.ip) {
            var item = out[d.ip] ?? Discovery()
            switch d.port {
            case 5353: item.mdns(d.data)
            case 137: item.nbns(d.data)
            case 1900: item.upnp(String(decoding: d.data, as: UTF8.self))
            case 53:
                let version = DNS.parse(d.data).first { $0.type == 16 }?.text.first
                item.udp[53] = .some(version.flatMap { clean($0) })
            case 123: item.udp[123] = .some(nil)
            default: break
            }
            out[d.ip] = item
        }
        return out
    }

    mutating func mdns(_ data: [UInt8]) {
        udp[5353] = .some(nil)
        for r in DNS.parse(data) {
            if r.type == 12, let value = r.text.first {
                if r.name.hasSuffix(".in-addr.arpa") { mdnsHost = clean(value) }
                else if r.name.hasPrefix("_services._dns-sd") {
                    if let s = clean(value.replacingOccurrences(of: ".local", with: "")) { services.insert(s) }
                } else if r.name.hasPrefix("_") {
                    let type = r.name.replacingOccurrences(of: ".local", with: "")
                    if let s = clean(type) { services.insert(s) }
                    if let range = value.range(of: "." + r.name), !value.hasPrefix("_") {
                        // AirPlay audio names look like "A1B2C3D4E5F6@Living Room".
                        let label = String(value[..<range.lowerBound])
                        if instance == nil || type == "_airplay._tcp" { instance = clean(label.split(separator: "@").last.map(String.init) ?? label) }
                    }
                }
            } else if r.type == 16 {
                for pair in r.text {
                    let kv = pair.split(separator: "=", maxSplits: 1).map(String.init)
                    guard kv.count == 2 else { continue }
                    switch kv[0].lowercased() {
                    case "model", "md", "ty", "am", "rpmd": if model == nil { model = clean(kv[1], max: 60) }
                    case "fn": friendly = clean(kv[1], max: 60)
                    default: break
                    }
                }
            }
        }
    }

    mutating func nbns(_ d: [UInt8]) {
        // Header 12, name 34, type/class/ttl/length 10, then a count and 18-byte entries.
        guard d.count > 57, d[2] & 0x80 != 0 else { return }
        udp[137] = .some(nil)
        for i in 0..<Int(d[56]) {
            let at = 57 + i * 18
            guard at + 18 <= d.count else { return }
            let isGroup = d[at + 16] & 0x80 != 0
            if d[at + 15] == 0, !isGroup {
                netbios = clean(String(decoding: d[at..<(at + 15)], as: UTF8.self)); return
            }
        }
    }

    mutating func upnp(_ text: String) {
        udp[1900] = .some(nil)
        for line in text.split(whereSeparator: \.isNewline) {
            let kv = line.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            guard kv.count == 2 else { continue }
            if kv[0].lowercased() == "server" { udp[1900] = .some(clean(kv[1])) }
            if kv[0].lowercased() == "location" { location = kv[1] }
        }
    }

    /// Reads the UPnP description, but only from the device that announced it.
    mutating func fetchDescription(from ip: IPv4, timeout: Double) {
        guard let location, let url = URLComponents(string: location), url.scheme == "http", url.host == ip.description,
              let port = UInt16(exactly: url.port ?? 80), !Services.neverProbe.contains(port) else { return }
        let path = url.percentEncodedPath.isEmpty ? "/" : url.percentEncodedPath
        let query = url.percentEncodedQuery.map { "?" + $0 } ?? ""
        let get = "GET \(path)\(query) HTTP/1.1\r\nHost: \(ip):\(port)\r\nConnection: close\r\n\r\n"
        let xml = String(decoding: Banner.exchange(ip, port, send: Array(get.utf8), timeout: timeout), as: UTF8.self)
        func tag(_ t: String) -> String? {
            guard let a = xml.range(of: "<\(t)>"), let b = xml.range(of: "</\(t)>", range: a.upperBound..<xml.endIndex) else { return nil }
            return clean(xml[a.upperBound..<b.lowerBound].replacingOccurrences(of: "&amp;", with: "&"), max: 60)
        }
        if friendly == nil { friendly = tag("friendlyName") }
        if model == nil { model = tag("modelName") }
    }
}

func reverseDNS(_ ip: IPv4) -> String? {
    var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
    let code = withSockaddr(ip, 0) { getnameinfo($0, $1, &host, socklen_t(host.count), nil, 0, NI_NAMEREQD) }
    return code == 0 ? clean(String(cString: host), max: 253) : nil
}
