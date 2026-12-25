import Foundation

public struct PortInfo: Codable, Hashable, Identifiable, Sendable {
    public enum Proto: String, Codable, Sendable { case tcp, udp }
    public var port: UInt16
    public var proto: Proto
    public var service: String
    public var product: String?
    public var title: String?
    public var certificate: String?
    public var isTLS = false
    public var isHTTP = false

    public var id: String { "\(port)/\(proto.rawValue)" }
    public init(port: UInt16, proto: Proto = .tcp, service: String) {
        self.port = port; self.proto = proto; self.service = service
    }
    public var summary: String { [product, title, certificate.map { "Cert: \($0)" }].compactMap { $0 }.joined(separator: " · ") }
}

public enum DeviceKind: String, Codable, CaseIterable, Sendable {
    case router = "Router", accessPoint = "Network gear", mac = "Mac", pc = "Windows PC", linux = "Linux / Unix", phone = "Phone or tablet"
    case printer = "Printer", nas = "NAS", tv = "TV or streamer", speaker = "Speaker", camera = "Camera"
    case console = "Game console", iot = "Smart home", vm = "Virtual machine", server = "Server", unknown = "Unknown"

    public var symbol: String {
        switch self {
        case .router: "wifi.router"
        case .accessPoint: "network"
        case .mac: "desktopcomputer"
        case .pc: "pc"
        case .linux: "terminal"
        case .phone: "iphone"
        case .printer: "printer"
        case .nas: "externaldrive.connected.to.line.below"
        case .tv: "tv"
        case .speaker: "hifispeaker"
        case .camera: "web.camera"
        case .console: "gamecontroller"
        case .iot: "lightbulb"
        case .vm: "square.stack.3d.up"
        case .server: "server.rack"
        case .unknown: "questionmark.circle"
        }
    }
}

public struct Host: Codable, Identifiable, Hashable, Sendable {
    public enum Status: String, Codable, Sendable {
        case up
        /// Only a leftover ARP cache entry; the device didn't answer this time.
        case recent
        case noReply
    }
    public var ip: IPv4
    public var status: Status = .noReply
    public var name: String?
    public var dnsName: String?
    public var mac: String?
    public var vendor: String?
    public var model: String?
    public var rtt: Double?
    public var ttl: Int?
    public var kind: DeviceKind = .unknown
    public var osGuess: String?
    public var ports: [PortInfo] = []
    public var closed = 0
    public var filtered = 0
    public var evidence: [String] = []
    public var services: [String] = []
    public var isGateway = false
    public var isSelf = false

    public var id: IPv4 { ip }
    public init(ip: IPv4) { self.ip = ip }
    public var displayName: String? { name ?? dnsName }
    /// Locally administered MACs are made up by the device, usually for privacy.
    public var hasPrivateMAC: Bool {
        guard let first = mac?.prefix(2), let byte = UInt8(first, radix: 16) else { return false }
        return byte & 2 != 0
    }
    public var openList: String { ports.map { $0.proto == .udp ? "\($0.port)/udp" : "\($0.port)" }.joined(separator: ", ") }
}

public struct ScanRecord: Codable, Identifiable, Sendable {
    public var id = UUID()
    public var date: Date
    public var duration: Double
    public var target: String
    public var portLabel: String
    public var addressCount: Int
    public var completed: Bool
    public var hosts: [Host]

    /// While Local Network access is missing or was only just granted, macOS drops most replies.
    /// Several local devices with not one refused port between them is the telltale sign.
    public var looksBlocked: Bool {
        let checked = hosts.filter { $0.mac != nil && !$0.isSelf && $0.closed + $0.filtered >= 20 }
        return checked.count >= 5 && checked.allSatisfy { $0.closed == 0 }
    }
    /// Whether later scans can be compared against this one.
    public var isTrustworthy: Bool { completed && !looksBlocked }
}

/// What changed since an earlier scan of the same target.
public struct ScanDiff: Sendable {
    public var newHosts = Set<IPv4>()
    public var newPorts: [IPv4: Set<String>] = [:]
    public var missing: [Host] = []
    public var isEmpty: Bool { newHosts.isEmpty && newPorts.isEmpty && missing.isEmpty }
    public init() {}

    public init(current: ScanRecord, previous: ScanRecord) {
        func match(_ h: Host, in list: [Host]) -> Host? {
            // Follow a device by MAC, because DHCP can move it to another address.
            if let mac = h.mac, let hit = list.first(where: { $0.mac == mac && $0.ip == h.ip }) ?? list.first(where: { $0.mac == mac }) { return hit }
            return list.first { $0.ip == h.ip && ($0.mac == nil || h.mac == nil) }
        }
        let before = previous.hosts.filter { $0.status == .up }
        let known = previous.hosts.filter { $0.status != .noReply }
        let after = current.hosts.filter { $0.status != .noReply }
        for h in after where h.status == .up {
            guard let old = match(h, in: known) else { newHosts.insert(h.ip); continue }
            guard current.portLabel == previous.portLabel, old.status == .up else { continue }
            let added = Set(h.ports.map(\.id)).subtracting(old.ports.map(\.id))
            if !added.isEmpty { newPorts[h.ip] = added }
        }
        if current.completed { missing = before.filter { match($0, in: after) == nil } }
    }
}
