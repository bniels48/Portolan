import Darwin
import Foundation
import SystemConfiguration

public struct NetInterface: Identifiable, Hashable, Sendable {
    public let name: String
    public let label: String
    public let ip: IPv4
    public let prefix: Int
    public let mac: String?
    public let gateway: IPv4?

    public var id: String { "\(name)/\(ip)" }
    var mask: UInt32 { prefix == 0 ? 0 : ~UInt32(0) << UInt32(32 - prefix) }
    public func contains(_ other: IPv4) -> Bool { other.raw & mask == ip.raw & mask }
    public var cidr: String { "\(IPv4(raw: ip.raw & mask))/\(prefix)" }
    public var broadcast: IPv4 { IPv4(raw: ip.raw | ~mask) }
    public var isLoopback: Bool { name.hasPrefix("lo") }
    /// What to scan by default: the subnet, narrowed to our own /24 when it is very large.
    public var suggestedTarget: String { prefix < 22 ? "\(IPv4(raw: ip.raw & 0xFFFF_FF00))/24" : cidr }

    /// Interfaces with an IPv4 address; ones with a default gateway come first.
    public static func all(includeLoopback: Bool = false) -> [NetInterface] {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0 else { return [] }
        defer { freeifaddrs(head) }
        var macs: [String: String] = [:]
        var found: [(String, IPv4, Int)] = []
        var cursor = head
        while let entry = cursor {
            defer { cursor = entry.pointee.ifa_next }
            guard let sa = entry.pointee.ifa_addr else { continue }
            let name = String(cString: entry.pointee.ifa_name)
            switch Int32(sa.pointee.sa_family) {
            case AF_LINK:
                if let mac = RoutingTable.linkAddress(UnsafeRawPointer(sa), available: Int(sa.pointee.sa_len)) { macs[name] = mac }
            case AF_INET:
                guard Int32(entry.pointee.ifa_flags) & IFF_UP != 0, let nm = entry.pointee.ifa_netmask else { continue }
                let read = { (p: UnsafeMutablePointer<Darwin.sockaddr>) in
                    p.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { UInt32(bigEndian: $0.pointee.sin_addr.s_addr) }
                }
                found.append((name, IPv4(raw: read(sa)), read(nm).nonzeroBitCount))
            default: break
            }
        }
        var labels: [String: String] = [:]
        for nic in (SCNetworkInterfaceCopyAll() as? [SCNetworkInterface]) ?? [] {
            if let bsd = SCNetworkInterfaceGetBSDName(nic) as String?,
               let label = SCNetworkInterfaceGetLocalizedDisplayName(nic) as String? { labels[bsd] = label }
        }
        let gateways = RoutingTable.gateways()
        return found.filter { includeLoopback || !$0.0.hasPrefix("lo") }.map { name, ip, prefix in
            let fallback = name.hasPrefix("utun") || name.hasPrefix("ipsec") ? "VPN"
                : name.hasPrefix("bridge") ? "Bridge" : name.hasPrefix("lo") ? "This Mac" : name
            return NetInterface(name: name, label: labels[name] ?? fallback, ip: ip, prefix: prefix,
                                mac: macs[name], gateway: gateways[Int(if_nametoindex(name))])
        }.sorted { ($0.gateway != nil ? 0 : 1, $0.name) < ($1.gateway != nil ? 0 : 1, $1.name) }
    }
}

public enum RoutingTable {
    struct ARPEntry: Equatable { let mac: String; let expire: Int32 }

    static func linkAddress(_ p: UnsafeRawPointer, available: Int) -> String? {
        guard available >= 8 else { return nil }
        let nameLen = Int(p.load(fromByteOffset: 5, as: UInt8.self))
        let addrLen = Int(p.load(fromByteOffset: 6, as: UInt8.self))
        guard addrLen == 6, 8 + nameLen + addrLen <= available else { return nil }
        let bytes = (0..<6).map { p.load(fromByteOffset: 8 + nameLen + $0, as: UInt8.self) }
        guard bytes.contains(where: { $0 != 0 }), bytes.contains(where: { $0 != 0xFF }) else { return nil }
        return bytes.map { String(format: "%02X", $0) }.joined(separator: ":")
    }

    /// Calls `body` with each route's header, destination and gateway sockaddr.
    private static func walk(flags: Int32, _ body: (rt_msghdr, UnsafeRawPointer, UnsafeRawPointer, Int) -> Void) {
        var mib: [Int32] = [CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_FLAGS, flags]
        var buffer: [UInt8] = []
        var size = 0
        // The table can grow between the size query and the read.
        for attempt in 0..<4 {
            guard sysctl(&mib, 6, nil, &size, nil, 0) == 0, size > 0 else { return }
            size += size / 4 + 1024
            buffer = [UInt8](repeating: 0, count: size)
            if sysctl(&mib, 6, &buffer, &size, nil, 0) == 0 { break }
            if attempt == 3 { return }
        }
        let header = MemoryLayout<rt_msghdr>.size
        buffer.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var offset = 0
            while offset + header <= size {
                let msg = base.loadUnaligned(fromByteOffset: offset, as: rt_msghdr.self)
                let length = Int(msg.rtm_msglen)
                guard length >= header, offset + length <= size else { return }
                defer { offset += length }
                guard msg.rtm_addrs & (RTA_DST | RTA_GATEWAY) == RTA_DST | RTA_GATEWAY, length > header + 8 else { continue }
                let dst = base + offset + header
                let dstLen = Int(dst.load(as: UInt8.self))
                let step = dstLen == 0 ? 4 : (dstLen + 3) & ~3
                guard header + step + 8 <= length else { continue }
                body(msg, dst, dst + step, length - header - step)
            }
        }
    }

    private static func inet(_ p: UnsafeRawPointer) -> IPv4 {
        IPv4(raw: UInt32(bigEndian: p.loadUnaligned(fromByteOffset: 4, as: UInt32.self)))
    }

    static func arp() -> [IPv4: ARPEntry] {
        var table: [IPv4: ARPEntry] = [:]
        walk(flags: RTF_LLINFO) { msg, dst, gw, room in
            guard gw.load(fromByteOffset: 1, as: UInt8.self) == UInt8(AF_LINK),
                  let mac = linkAddress(gw, available: room) else { return }
            table[inet(dst)] = ARPEntry(mac: mac, expire: msg.rtm_rmx.rmx_expire)
        }
        return table
    }

    /// Default gateway for each interface index.
    static func gateways() -> [Int: IPv4] {
        var result: [Int: IPv4] = [:]
        walk(flags: RTF_GATEWAY) { msg, dst, gw, _ in
            guard inet(dst).raw == 0, gw.load(fromByteOffset: 1, as: UInt8.self) == UInt8(AF_INET) else { return }
            result[Int(msg.rtm_index)] = inet(gw)
        }
        return result
    }
}
