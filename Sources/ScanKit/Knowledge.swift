import Darwin
import Foundation

public enum Services {
    private static let names: [UInt16: String] = [
        21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 69: "TFTP", 80: "HTTP", 88: "Kerberos", 110: "POP3",
        111: "RPC", 123: "NTP", 135: "Windows RPC", 137: "NetBIOS name", 139: "NetBIOS", 143: "IMAP", 161: "SNMP", 179: "BGP",
        389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 500: "IKE", 515: "LPD printing", 548: "AFP", 554: "RTSP",
        587: "SMTP submission", 631: "IPP printing", 636: "LDAPS", 853: "DNS over TLS", 873: "rsync", 990: "FTPS", 993: "IMAPS",
        995: "POP3S", 1080: "SOCKS proxy", 1194: "OpenVPN", 1433: "SQL Server", 1521: "Oracle DB", 1723: "PPTP", 1883: "MQTT",
        1900: "SSDP / UPnP", 2049: "NFS", 2222: "SSH (alternate)", 2375: "Docker API", 2376: "Docker API (TLS)", 2379: "etcd",
        3000: "Web app", 3128: "Proxy", 3306: "MySQL", 3389: "Remote Desktop", 3689: "DAAP / iTunes", 5000: "AirPlay / web app",
        5060: "SIP", 5353: "mDNS / Bonjour", 5357: "WSDAPI", 5432: "PostgreSQL", 5555: "ADB", 5601: "Kibana", 5672: "AMQP",
        5900: "VNC", 5901: "VNC", 5985: "WinRM", 5986: "WinRM (TLS)", 6379: "Redis", 6443: "Kubernetes API", 7000: "AirPlay",
        7860: "Gradio", 8000: "HTTP (alternate)", 8006: "Proxmox VE", 8008: "Google Cast", 8009: "Google Cast", 8060: "Roku control",
        8080: "HTTP (alternate)", 8096: "Jellyfin", 8123: "Home Assistant", 8291: "MikroTik WinBox", 8443: "HTTPS (alternate)",
        8883: "MQTT (TLS)", 8888: "HTTP (alternate)", 9000: "Web app", 9090: "Web admin", 9092: "Kafka", 9100: "Raw printing",
        9200: "Elasticsearch", 10250: "Kubelet", 11211: "Memcached", 11434: "Ollama", 15672: "RabbitMQ admin", 19999: "Netdata",
        25565: "Minecraft", 27017: "MongoDB", 32400: "Plex", 51413: "BitTorrent", 62078: "Apple device sync",
    ]
    private static let lock = NSLock()

    /// The usual service for a port. Registered names, not proof of what is running.
    public static func name(_ port: UInt16, udp: Bool = false) -> String {
        if let n = names[port] { return n }
        // getservbyport returns shared static storage.
        return lock.withLock {
            getservbyport(Int32(port.bigEndian), udp ? "udp" : "tcp").map { String(cString: $0.pointee.s_name) } ?? "Unknown"
        }
    }

    public static let httpPorts: Set<UInt16> = [
        80, 81, 82, 631, 3000, 3001, 3128, 5000, 5001, 5357, 5601, 5800, 5985, 7000, 7070, 7860, 8000, 8001, 8005, 8008, 8010,
        8060, 8080, 8081, 8088, 8090, 8096, 8123, 8181, 8200, 8581, 8686, 8880, 8888, 8989, 9000, 9001, 9090, 9091, 9117,
        9200, 9999, 10000, 11434, 15672, 19999, 32400, 49152,
    ]
    public static let tlsPorts: Set<UInt16> = [
        443, 465, 636, 853, 990, 993, 995, 2376, 4443, 5061, 5986, 6443, 7443, 8006, 8009, 8443, 8834, 8883, 9443, 10250,
    ]
    /// Raw print ports put anything they receive on paper, so they must never be probed.
    public static let neverProbe: Set<UInt16> = Set([515] + Array(9100...9107))

    /// Services worth a second look when they are reachable over the network.
    public static func concern(_ p: PortInfo) -> String? {
        guard p.proto == .tcp else { return nil }
        switch p.port {
        case 23: return "Telnet sends everything, passwords included, unencrypted."
        case 21: return "Plain FTP sends passwords unencrypted. SFTP is safer."
        case 512, 513, 514: return "The old r-services have no real authentication."
        case 2375: return "A Docker API without TLS usually gives full control of the machine."
        case 5555: return "Android debugging over the network allows remote control of the device."
        case 6379: return "Redis often runs without a password. Check that this one needs one."
        case 9200: return "Elasticsearch may be readable without a login. Check that it needs one."
        case 11211: return "Memcached has no authentication by default."
        case 27017: return "MongoDB may accept connections without a login. Check that it needs one."
        case 3389: return "Keep Remote Desktop off the public internet and patched."
        case 5900, 5901: return "VNC passwords are weak and some versions don’t encrypt. Tunnel it through SSH."
        case 1723: return "PPTP’s encryption is broken. Use WireGuard or OpenVPN."
        default: return nil
        }
    }
}

public final class VendorDatabase: @unchecked Sendable {
    public static let shared = VendorDatabase()
    public static let sourceURL = URL(string: "https://standards-oui.ieee.org/oui/oui.csv")!

    /// Enough to spot virtual machines and Raspberry Pis without the full IEEE list.
    private static let builtIn: [String: String] = [
        "005056": "VMware", "000C29": "VMware", "000569": "VMware", "001C42": "Parallels", "080027": "VirtualBox",
        "00155D": "Microsoft Hyper-V", "525400": "QEMU / KVM", "BC2411": "Proxmox", "B827EB": "Raspberry Pi",
        "DCA632": "Raspberry Pi", "E45F01": "Raspberry Pi",
    ]
    private let lock = NSLock()
    private var table: [String: String] = [:]

    init() { if let data = try? Data(contentsOf: Self.fileURL) { table = Self.parse(data) } }

    static var fileURL: URL { Storage.folder.appendingPathComponent("oui.csv") }
    public var count: Int { lock.withLock { table.count } }

    public func vendor(for mac: String) -> String? {
        let key = String(mac.replacingOccurrences(of: ":", with: "").prefix(6)).uppercased()
        return Self.builtIn[key] ?? lock.withLock { table[key] }
    }

    /// Checks that the data really is the IEEE list before replacing the current one.
    @discardableResult public func install(_ data: Data) throws -> Int {
        let parsed = Self.parse(data)
        guard parsed.count > 1000 else { throw ScanInputError("The downloaded file isn’t the IEEE vendor list.") }
        try data.write(to: Self.fileURL, options: .atomic)
        lock.withLock { table = parsed }
        return parsed.count
    }

    /// Rows look like: MA-L,002272,"American Micro-Fuel Device Corp.","address"
    public static func parse(_ data: Data) -> [String: String] {
        var out: [String: String] = [:]
        var fields: [String] = []
        var field: [UInt8] = []
        var quoted = false
        func endField() { fields.append(String(decoding: field, as: UTF8.self)); field.removeAll(keepingCapacity: true) }
        func endRow() {
            endField()
            if fields.count >= 3, fields[1].count == 6, UInt32(fields[1], radix: 16) != nil {
                out[fields[1].uppercased()] = fields[2].trimmingCharacters(in: .whitespacesAndNewlines)
            }
            fields.removeAll(keepingCapacity: true)
        }
        for byte in data {
            switch byte {
            case UInt8(ascii: "\""): quoted.toggle()
            case UInt8(ascii: ",") where !quoted: endField()
            case UInt8(ascii: "\n") where !quoted: endRow()
            case UInt8(ascii: "\r") where !quoted: break
            default: field.append(byte)
            }
        }
        if !field.isEmpty || !fields.isEmpty { endRow() }
        return out
    }
}

extension Host {
    /// Applies the current vendor list, then guesses the device type again.
    public mutating func refreshVendor() {
        vendor = mac.flatMap(VendorDatabase.shared.vendor)
        (kind, osGuess) = Classifier.classify(self)
    }
}

public enum Classifier {
    static func classify(_ h: Host) -> (DeviceKind, String?) {
        let tcp = Set(h.ports.filter { $0.proto == .tcp }.map(\.port))
        let services = Set(h.services)
        let vendor = (h.vendor ?? "").lowercased()
        let names = [h.name, h.dnsName, h.model].compactMap { $0?.lowercased() }.joined(separator: " ")
        let banners = h.ports.map { $0.summary.lowercased() }.joined(separator: " ")
        func has(_ text: String, _ words: String...) -> Bool { words.contains { text.contains($0) } }

        var os: String?
        if has(banners, "windows", "microsoft-iis") || tcp.contains(135) && tcp.contains(445) { os = "Windows" }
        else if let distro = ["Ubuntu", "Debian", "Raspbian", "FreeBSD", "OpenWrt", "Fedora", "CentOS", "RouterOS", "Synology"]
            .first(where: { banners.contains($0.lowercased()) }) { os = distro }
        else if has(names, "iphone") { os = "iOS" }
        else if has(names, "ipad") { os = "iPadOS" }
        else if has(names, "macbook", "imac", "macmini", "mac mini", "macstudio", "macpro") { os = "macOS" }
        else if let ttl = h.ttl, ttl > 0 {
            os = ttl <= 64 ? "Unix-like (Linux, macOS, iOS…)" : ttl <= 128 ? "Probably Windows" : "Probably network equipment"
        }

        let kind: DeviceKind
        if h.isSelf { kind = .mac; os = "macOS" }
        else if h.isGateway { kind = .router }
        else if has(names, "iphone", "ipad", "pixel", "galaxy", "android") { kind = .phone }
        else if has(names, "macbook", "imac", "macmini", "mac mini", "macstudio", "macpro") { kind = .mac }
        else if tcp.contains(9100) || tcp.contains(515) || services.contains("_ipp._tcp") || services.contains("_pdl-datastream._tcp")
                    || has(names, "printer", "laserjet", "officejet") { kind = .printer }
        else if has(names, "playstation", "xbox", "nintendo") || has(vendor, "nintendo", "sony interactive") { kind = .console }
        else if has(names, "homepod", "sonos") || has(vendor, "sonos") || services.contains("_sonos._tcp") { kind = .speaker }
        else if has(names, "appletv", "apple tv", "roku", "chromecast", "bravia", "webos", "firetv", "fire tv", " tv") || has(vendor, "roku")
                    || services.contains("_androidtvremote2._tcp") || tcp.contains(8060) { kind = .tv }
        else if services.contains("_googlecast._tcp") || tcp.contains(8009) { kind = .tv }
        else if has(names, "synology", "diskstation", "qnap", "truenas", "unraid") || has(banners, "synology", "truenas", "unraid", "qnap")
                    || has(vendor, "synology", "qnap") { kind = .nas }
        else if tcp.contains(554) || has(vendor, "hikvision", "dahua", "reolink", "axis comm") || has(names, "camera") { kind = .camera }
        else if services.contains("_hap._tcp") || services.contains("_matter._tcp")
                    || tcp.contains(9999) && has(vendor, "tp-link") // Kasa plugs and bulbs
                    || has(vendor, "espressif", "tuya", "philips lighting", "signify", "shelly", "nest labs") { kind = .iot }
        else if has(vendor, "ubiquiti", "tp-link", "netgear", "mikrotik", "aruba", "cisco", "ruckus") { kind = .accessPoint }
        else if tcp.contains(8006) || has(banners, "proxmox") { kind = .server }
        else if has(vendor, "vmware", "virtualbox", "qemu", "proxmox", "parallels", "hyper-v") { kind = .vm }
        else if os == "Windows" { kind = .pc }
        else if tcp.contains(62078) { kind = .phone }
        else if services.contains("_companion-link._tcp") || tcp.contains(548) { kind = .mac }
        else if tcp.contains(22) { kind = .linux }
        else { kind = .unknown }
        return (kind, os)
    }
}
