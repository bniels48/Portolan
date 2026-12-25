import Darwin
import Foundation

public final class CancelFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var value = false
    public init() {}
    public var isCancelled: Bool { lock.withLock { value } }
    public func cancel() { lock.withLock { value = true } }
}

func now() -> Double { Double(DispatchTime.now().uptimeNanoseconds) / 1e9 }

func withSockaddr<R>(_ ip: IPv4, _ port: UInt16, _ body: (UnsafePointer<sockaddr>, socklen_t) -> R) -> R {
    var a = ip.sockaddr(port: port)
    return withUnsafePointer(to: &a) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { body($0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
    }
}

func setOption(_ fd: Int32, _ level: Int32, _ name: Int32, _ value: Int32) {
    var v = value
    setsockopt(fd, level, name, &v, socklen_t(MemoryLayout<Int32>.size))
}

/// The default limit of 256 open files is too low for a parallel scan.
func raiseFileLimit() {
    var limit = rlimit()
    guard getrlimit(RLIMIT_NOFILE, &limit) == 0 else { return }
    let wanted = min(rlim_t(4096), limit.rlim_max)
    if limit.rlim_cur < wanted { limit.rlim_cur = wanted; setrlimit(RLIMIT_NOFILE, &limit) }
}

// MARK: - TCP connect scan

public enum PortState: Sendable { case open, closed, filtered, unreachable }

enum ConnectScan {
    private struct Flight { let fd: Int32; let index: Int; let started: Double }

    /// Full TCP connects driven by one poll loop, so it needs neither root nor a thread per port.
    static func run(count: Int, maxInFlight: Int, timeout: Double, cancel: CancelFlag,
                    target: (Int) -> (IPv4, UInt16),
                    result: (Int, PortState, Double) -> Void) {
        var flights: [Flight] = []
        var next = 0, stalls = 0
        defer { flights.forEach { close($0.fd) } }

        while next < count || !flights.isEmpty {
            if cancel.isCancelled { return }
            launching: while next < count, flights.count < maxInFlight {
                let (ip, port) = target(next)
                let fd = socket(AF_INET, SOCK_STREAM, 0)
                var code = fd < 0 ? errno : 0
                if fd >= 0 {
                    _ = fcntl(fd, F_SETFL, O_NONBLOCK)
                    setOption(fd, SOL_SOCKET, SO_NOSIGPIPE, 1)
                    // Reset on close, so big scans don't use up local ports in TIME_WAIT.
                    var linger = linger(l_onoff: 1, l_linger: 0)
                    setsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, socklen_t(MemoryLayout.size(ofValue: linger)))
                    if withSockaddr(ip, port, { connect(fd, $0, $1) }) != 0 { code = errno }
                    if code == 0 || code == EINPROGRESS {
                        flights.append(Flight(fd: fd, index: next, started: now()))
                        next += 1; stalls = 0
                        continue
                    }
                    close(fd)
                }
                switch code {
                case EMFILE, ENFILE, ENOBUFS, ENOMEM, EADDRNOTAVAIL, EAGAIN:
                    // Out of local resources, which says nothing about the target: wait and retry.
                    stalls += 1
                    if stalls < 200 {
                        if flights.isEmpty { usleep(20_000) }
                        break launching
                    }
                    result(next, .filtered, 0)
                case ECONNREFUSED: result(next, .closed, 0)
                default: result(next, .unreachable, 0)
                }
                next += 1; stalls = 0
            }
            guard !flights.isEmpty else { continue }

            var polls = flights.map { pollfd(fd: $0.fd, events: Int16(POLLOUT), revents: 0) }
            poll(&polls, nfds_t(polls.count), 20)
            let time = now()
            var remaining: [Flight] = []
            remaining.reserveCapacity(flights.count)
            for (i, flight) in flights.enumerated() {
                if polls[i].revents != 0 {
                    var err: Int32 = 0
                    var len = socklen_t(4)
                    if getsockopt(flight.fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0 { err = errno }
                    let state: PortState
                    switch err {
                    case 0: state = isSelfConnected(flight.fd) ? .closed : .open
                    case ECONNREFUSED, ECONNRESET: state = .closed
                    case ETIMEDOUT: state = .filtered
                    default: state = .unreachable
                    }
                    close(flight.fd)
                    result(flight.index, state, time - flight.started)
                } else if time - flight.started > timeout {
                    close(flight.fd)
                    result(flight.index, .filtered, time - flight.started)
                } else { remaining.append(flight) }
            }
            flights = remaining
        }
    }

    /// Scanning this Mac's ephemeral ports can make a socket connect to itself, which would look open.
    private static func isSelfConnected(_ fd: Int32) -> Bool {
        var a = sockaddr_in(), b = sockaddr_in()
        let read = { (s: inout sockaddr_in, f: (Int32, UnsafeMutablePointer<sockaddr>?, UnsafeMutablePointer<socklen_t>?) -> Int32) -> Bool in
            var len = socklen_t(MemoryLayout<sockaddr_in>.size)
            return withUnsafeMutablePointer(to: &s) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { f(fd, $0, &len) == 0 }
            }
        }
        guard read(&a, getsockname), read(&b, getpeername) else { return false }
        return a.sin_port == b.sin_port && a.sin_addr.s_addr == b.sin_addr.s_addr
    }
}

// MARK: - Datagrams

struct Datagram { let ip: IPv4; let port: UInt16; let data: [UInt8] }

private func drain(_ fd: Int32, _ body: (Datagram) -> Void) {
    var buffer = [UInt8](repeating: 0, count: 9000)
    while true {
        var from = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let n = withUnsafeMutablePointer(to: &from) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(fd, &buffer, buffer.count, 0, $0, &len) }
        }
        guard n > 0 else { return }
        body(Datagram(ip: IPv4(raw: UInt32(bigEndian: from.sin_addr.s_addr)),
                      port: UInt16(bigEndian: from.sin_port), data: Array(buffer[0..<n])))
    }
}

private func sendPaced(_ fd: Int32, _ d: Datagram) -> Int32 {
    for _ in 0..<20 {
        let sent = withSockaddr(d.ip, d.port) { addr, len in sendto(fd, d.data, d.data.count, 0, addr, len) }
        if sent >= 0 { return 0 }
        guard errno == ENOBUFS || errno == EAGAIN else { return errno }
        usleep(5_000)
    }
    return ENOBUFS
}

enum UDP {
    /// Sends every packet, then gathers whatever comes back until `wait` seconds have passed.
    static func exchange(_ packets: [Datagram], wait: Double, multicastFrom: IPv4? = nil, cancel: CancelFlag) -> [Datagram] {
        guard !packets.isEmpty else { return [] }
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { return [] }
        defer { close(fd) }
        _ = fcntl(fd, F_SETFL, O_NONBLOCK)
        setOption(fd, SOL_SOCKET, SO_RCVBUF, 1 << 20)
        if let source = multicastFrom {
            var addr = in_addr(s_addr: source.raw.bigEndian)
            setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &addr, socklen_t(MemoryLayout<in_addr>.size))
        }
        var replies: [Datagram] = []
        for (i, packet) in packets.enumerated() {
            if cancel.isCancelled { return replies }
            _ = sendPaced(fd, packet)
            if i % 16 == 15 { usleep(4_000); drain(fd) { replies.append($0) } }
        }
        let end = now() + wait
        while now() < end, !cancel.isCancelled {
            var p = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            if poll(&p, 1, 50) > 0 { drain(fd) { replies.append($0) } }
        }
        return replies
    }

    static func wake(mac: String, broadcast: IPv4) throws {
        let bytes = mac.split(separator: ":").compactMap { UInt8($0, radix: 16) }
        guard bytes.count == 6 else { throw ScanInputError("That device has no usable MAC address.") }
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { throw ScanInputError("Couldn’t open a socket.") }
        defer { close(fd) }
        setOption(fd, SOL_SOCKET, SO_BROADCAST, 1)
        let packet = [UInt8](repeating: 0xFF, count: 6) + (0..<16).flatMap { _ in bytes }
        let code = sendPaced(fd, Datagram(ip: broadcast, port: 9, data: packet))
        if code != 0 { throw ScanInputError("Couldn’t send the wake packet: \(String(cString: strerror(code))).") }
    }
}

public func wakeOnLAN(mac: String, broadcast: IPv4) throws { try UDP.wake(mac: mac, broadcast: broadcast) }

// MARK: - ICMP

enum ICMP {
    struct Reply { let ip: IPv4; let rtt: Double; let ttl: Int }

    static func checksum(_ bytes: [UInt8]) -> UInt16 {
        var sum: UInt32 = 0
        for i in stride(from: 0, to: bytes.count, by: 2) {
            sum += UInt32(bytes[i]) << 8 | (i + 1 < bytes.count ? UInt32(bytes[i + 1]) : 0)
        }
        while sum >> 16 != 0 { sum = sum & 0xFFFF + sum >> 16 }
        return ~UInt16(sum)
    }

    /// Pings every host using macOS's unprivileged ICMP sockets.
    /// Returns the errno from each send that failed, which reveals a blocked local network.
    static func sweep(_ hosts: [IPv4], wait: Double, cancel: CancelFlag,
                      progress: (Int) -> Void, reply: (Reply) -> Void) -> [IPv4: Int32] {
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)
        guard fd >= 0 else { return [:] }
        defer { close(fd) }
        _ = fcntl(fd, F_SETFL, O_NONBLOCK)
        setOption(fd, SOL_SOCKET, SO_RCVBUF, 1 << 20)
        let ident = UInt16.random(in: 1...UInt16.max)
        var sentAt: [IPv4: Double] = [:]
        var failures: [IPv4: Int32] = [:]

        let handle = { (d: Datagram) in
            var bytes = d.data[...]
            var ttl = 0
            // macOS leaves the IP header on these replies.
            if let first = bytes.first, first >> 4 == 4, bytes.count >= 28 {
                ttl = Int(bytes[8])
                bytes = bytes.dropFirst(Int(first & 0xF) * 4)
            }
            let b = Array(bytes)
            guard b.count >= 8, b[0] == 0, UInt16(b[4]) << 8 | UInt16(b[5]) == ident,
                  let start = sentAt.removeValue(forKey: d.ip) else { return }
            reply(Reply(ip: d.ip, rtt: now() - start, ttl: ttl))
        }

        for (i, ip) in hosts.enumerated() {
            if cancel.isCancelled { return failures }
            var packet: [UInt8] = [8, 0, 0, 0, UInt8(ident >> 8), UInt8(ident & 0xFF), UInt8(i >> 8 & 0xFF), UInt8(i & 0xFF)]
            packet += [UInt8](repeating: 0x50, count: 24)
            let sum = checksum(packet)
            packet[2] = UInt8(sum >> 8); packet[3] = UInt8(sum & 0xFF)
            sentAt[ip] = now()
            let code = sendPaced(fd, Datagram(ip: ip, port: 0, data: packet))
            if code != 0 { failures[ip] = code; sentAt[ip] = nil }
            drain(fd, handle)
            if i % 2 == 1 {
                // Pace the sends, but wake for replies so round-trip times stay accurate.
                let resume = now() + 0.003
                while now() < resume {
                    var p = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
                    if poll(&p, 1, 1) > 0 { drain(fd, handle) }
                }
            }
            progress(i + 1)
        }
        let end = now() + wait
        while now() < end, !sentAt.isEmpty, !cancel.isCancelled {
            var p = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            if poll(&p, 1, 50) > 0 { drain(fd, handle) }
        }
        return failures
    }
}
