import Darwin
import Foundation

public struct IPv4: Hashable, Comparable, Codable, CustomStringConvertible, Sendable {
    /// Host byte order.
    public let raw: UInt32
    public init(raw: UInt32) { self.raw = raw }

    public init?(_ text: String) {
        let parts = text.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var value: UInt32 = 0
        for part in parts {
            guard (1...3).contains(part.count), part.allSatisfy({ $0.isASCII && $0.isNumber }),
                  let octet = UInt8(part) else { return nil }
            value = value << 8 | UInt32(octet)
        }
        raw = value
    }

    public init(from decoder: Decoder) throws {
        let text = try decoder.singleValueContainer().decode(String.self)
        guard let ip = IPv4(text) else {
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "Bad IPv4 address"))
        }
        self = ip
    }
    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(description)
    }

    public var octets: [UInt8] { [24, 16, 8, 0].map { UInt8(truncatingIfNeeded: raw >> UInt32($0)) } }
    public var description: String { octets.map(String.init).joined(separator: ".") }
    public static func < (a: IPv4, b: IPv4) -> Bool { a.raw < b.raw }

    public func sockaddr(port: UInt16) -> sockaddr_in {
        var a = sockaddr_in()
        a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        a.sin_family = sa_family_t(AF_INET)
        a.sin_port = port.bigEndian
        a.sin_addr.s_addr = raw.bigEndian
        return a
    }
}

public struct ScanInputError: LocalizedError {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var errorDescription: String? { message }
}

public enum TargetParser {
    public static let maxHosts = 65_536

    /// Accepts single addresses, CIDR blocks, full or short ranges and hostnames,
    /// separated by commas or whitespace.
    public static func parse(_ text: String) throws -> [IPv4] {
        // "10.0.0.1 - 10.0.0.9" should read as one range.
        let joined = text.replacingOccurrences(of: #"(?<=[0-9])\s*[-–]\s*(?=[0-9])"#, with: "-", options: .regularExpression)
        let tokens = joined.split { $0 == "," || $0 == ";" || $0.isWhitespace }.map(String.init)
        guard !tokens.isEmpty else { throw ScanInputError("Enter an address, range or hostname to scan.") }
        var seen = Set<IPv4>()
        var result: [IPv4] = []
        for token in tokens {
            let (first, last) = try bounds(token)
            guard UInt64(last) - UInt64(first) + 1 + UInt64(result.count) <= UInt64(maxHosts) else {
                throw ScanInputError("That covers more than \(maxHosts.formatted()) addresses. Use a /16 or smaller.")
            }
            for raw in first...last {
                let ip = IPv4(raw: raw)
                if seen.insert(ip).inserted { result.append(ip) }
            }
        }
        return result
    }

    private static func bounds(_ token: String) throws -> (UInt32, UInt32) {
        if let ip = IPv4(token) { return (ip.raw, ip.raw) }
        if let slash = token.firstIndex(of: "/") {
            guard let ip = IPv4(String(token[..<slash])),
                  let prefix = Int(token[token.index(after: slash)...]), (0...32).contains(prefix) else {
                throw ScanInputError("“\(token)” isn’t a valid CIDR block. Try 192.168.1.0/24.")
            }
            let mask: UInt32 = prefix == 0 ? 0 : ~UInt32(0) << UInt32(32 - prefix)
            let network = ip.raw & mask, broadcast = network | ~mask
            return prefix >= 31 ? (network, broadcast) : (network + 1, broadcast - 1)
        }
        if let dash = token.firstIndex(of: "-"), let start = IPv4(String(token[..<dash])) {
            let tail = String(token[token.index(after: dash)...])
            let end: UInt32
            if let full = IPv4(tail) { end = full.raw }
            else if let octet = UInt8(tail) { end = start.raw & 0xFFFF_FF00 | UInt32(octet) }
            else { throw ScanInputError("“\(token)” isn’t a valid range. Try 192.168.1.10-50.") }
            guard end >= start.raw else { throw ScanInputError("“\(token)” ends before it starts.") }
            return (start.raw, end)
        }
        if token.allSatisfy({ $0.isNumber || $0 == "." }) { throw ScanInputError("“\(token)” isn’t a valid IPv4 address.") }
        if token.contains(":") { throw ScanInputError("IPv6 targets aren’t supported.") }
        guard let ip = resolve(token) else { throw ScanInputError("Couldn’t find an IPv4 address for “\(token)”.") }
        return (ip.raw, ip.raw)
    }

    public static func resolve(_ host: String) -> IPv4? {
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_STREAM
        var list: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &list) == 0, let first = list else { return nil }
        defer { freeaddrinfo(list) }
        return first.pointee.ai_addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
            IPv4(raw: UInt32(bigEndian: $0.pointee.sin_addr.s_addr))
        }
    }
}

public enum PortPreset: String, CaseIterable, Identifiable, Codable, Sendable {
    case none = "No ports", quick = "Quick", common = "Common", wellKnown = "1–1024", all = "All 65,535", custom = "Custom"
    public var id: String { rawValue }

    public func ports(custom: String) throws -> [UInt16] {
        switch self {
        case .none: return []
        case .quick: return Self.quickPorts
        case .common: return Self.commonPorts
        case .wellKnown: return Array(1...1024)
        case .all:
            // Likely ports first so results show up early.
            let first = Set(Self.commonPorts)
            return Self.commonPorts + (1...UInt16.max).filter { !first.contains($0) }
        case .custom: return try PortParser.parse(custom)
        }
    }

    static let quickPorts: [UInt16] = [
        80, 443, 22, 445, 139, 53, 21, 23, 25, 110, 143, 135, 3389, 5900, 8080, 8443, 548, 554, 631, 9100,
        62078, 7000, 8009, 1883, 3306, 5432, 8006, 5000, 32400, 8123,
    ]
    static let commonPorts: [UInt16] = quickPorts + [
        7, 9, 13, 26, 37, 49, 69, 79, 81, 82, 88, 106, 111, 113, 119, 123, 144, 161, 179, 199, 389, 427, 444, 464,
        465, 500, 513, 514, 515, 543, 544, 587, 593, 636, 646, 853, 873, 902, 990, 993, 995, 1025, 1026, 1027, 1080,
        1110, 1194, 1433, 1521, 1720, 1723, 1755, 1900, 2000, 2049, 2121, 2222, 2375, 2376, 2379, 2483, 2717, 3000,
        3001, 3128, 3268, 3478, 3689, 3986, 4000, 4443, 4444, 4567, 4899, 5001, 5009, 5051, 5060, 5061, 5101, 5190,
        5222, 5269, 5353, 5357, 5555, 5601, 5631, 5666, 5672, 5800, 5901, 5984, 5985, 5986, 6000, 6001, 6379, 6443,
        6646, 6667, 6789, 7070, 7100, 7443, 7860, 8000, 8001, 8005, 8008, 8010, 8060, 8081, 8088, 8090, 8096, 8181,
        8200, 8291, 8333, 8581, 8686, 8834, 8880, 8883, 8888, 8989, 9000, 9001, 9042, 9090, 9091, 9092, 9117, 9200,
        9443, 9999, 10000, 10001, 10250, 11211, 11434, 15672, 19999, 25565, 27017, 32768, 49152, 49153, 49154, 49155,
        50000, 51413,
    ]
}

public enum PortParser {
    public static func parse(_ text: String) throws -> [UInt16] {
        let joined = text.replacingOccurrences(of: #"\s*[-–]\s*"#, with: "-", options: .regularExpression)
        let tokens = joined.split { $0 == "," || $0 == ";" || $0.isWhitespace }
        guard !tokens.isEmpty else { throw ScanInputError("Enter ports such as 22, 80, 8000-8100.") }
        var seen = Set<UInt16>()
        var out: [UInt16] = []
        for token in tokens {
            let ends = token.split(separator: "-", omittingEmptySubsequences: false).map { UInt16($0) }
            guard ends.count <= 2, let lo = ends.first ?? nil, let hi = ends.last ?? nil, lo > 0, lo <= hi else {
                throw ScanInputError("“\(token)” isn’t a valid port or range (1–65535).")
            }
            for p in lo...hi where seen.insert(p).inserted { out.append(p) }
        }
        return out
    }
}
