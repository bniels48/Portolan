import Foundation

public enum ScanSpeed: String, CaseIterable, Identifiable, Codable, Sendable {
    case gentle = "Gentle", fast = "Fast", standard = "Standard", thorough = "Thorough"
    public var id: String { rawValue }
    var inFlight: Int { switch self { case .gentle: 24; case .fast: 256; case .standard: 400; case .thorough: 500 } }
    /// Keeps one small router from being flooded.
    var perHost: Int { switch self { case .gentle: 12; case .fast: 150; case .standard: 150; case .thorough: 200 } }
    var timeout: Double { switch self { case .gentle: 1.2; case .fast: 0.4; case .standard: 0.8; case .thorough: 1.5 } }
    var pings: Int { switch self { case .gentle: 3; case .fast: 2; case .standard: 3; case .thorough: 4 } }
    var retries: Int { self == .thorough ? 1 : 0 }
    public var detail: String {
        switch self {
        case .gentle: "Few connections at a time, for fragile devices"
        case .fast: "Short timeouts; may miss slow devices"
        case .standard: "Good balance for most networks"
        case .thorough: "Longer timeouts and a second try for silent ports"
        }
    }
}

public struct ScanConfig: Sendable {
    public var targetText: String
    public var targets: [IPv4]
    public var portLabel: String
    public var ports: [UInt16]
    public var speed: ScanSpeed
    public var identify: Bool
    public var assumeUp: Bool
    public init(targetText: String, targets: [IPv4], portLabel: String, ports: [UInt16], speed: ScanSpeed = .standard,
                identify: Bool = true, assumeUp: Bool = false) {
        self.targetText = targetText; self.targets = targets; self.portLabel = portLabel; self.ports = ports
        self.speed = speed; self.identify = identify; self.assumeUp = assumeUp
    }
}

public struct ScanSnapshot: Sendable {
    public enum Phase: String, Sendable {
        case waiting = "Starting", discovery = "Finding devices", ports = "Checking ports", identify = "Identifying services"
        case finished = "Finished", cancelled = "Stopped"
    }
    public var phase: Phase = .waiting
    /// Progress within the current phase, 0...1.
    public var fraction = 0.0
    public var hosts: [Host] = []
    public var elapsed = 0.0
    /// Every local send was refused, which is how macOS reports a missing Local Network permission.
    public var localNetworkBlocked = false
    public var isRunning: Bool { phase != .finished && phase != .cancelled }
}

/// Runs one scan on a background queue. Callers poll `snapshot()`, so a burst of results can't flood the UI.
public final class ScanSession: @unchecked Sendable {
    public let config: ScanConfig
    public let startedAt = Date()
    private let cancelFlag = CancelFlag()
    private let lock = NSLock()
    private var state = ScanSnapshot()
    private var hosts: [IPv4: Host] = [:]
    private var began = now()
    private var ended: Double?

    public init(_ config: ScanConfig) { self.config = config }

    public func start() {
        raiseFileLimit()
        DispatchQueue.global(qos: .userInitiated).async { self.run() }
    }
    public func cancel() { cancelFlag.cancel() }

    public func snapshot() -> ScanSnapshot {
        lock.withLock {
            var s = state
            s.hosts = hosts.values.filter { $0.status != .noReply || !$0.ports.isEmpty }.sorted { $0.ip < $1.ip }
            s.elapsed = (ended ?? now()) - began
            return s
        }
    }

    public func record() -> ScanRecord {
        let s = snapshot()
        return ScanRecord(date: startedAt, duration: s.elapsed, target: config.targetText, portLabel: config.portLabel,
                          addressCount: config.targets.count, completed: s.phase == .finished, hosts: s.hosts)
    }

    private func edit(_ ip: IPv4, _ change: (inout Host) -> Void) {
        lock.withLock { change(&hosts[ip, default: Host(ip: ip)]) }
    }
    private func enter(_ phase: ScanSnapshot.Phase) { lock.withLock { state.phase = phase; state.fraction = 0 } }
    private func progress(_ f: Double) { lock.withLock { state.fraction = max(state.fraction, min(1, f)) } }

    private func markUp(_ ip: IPv4, _ reason: String, rtt: Double? = nil) {
        edit(ip) {
            $0.status = .up
            $0.evidence.removeAll { $0 == "Cached ARP entry" }
            if !$0.evidence.contains(reason) { $0.evidence.append(reason) }
            if let rtt, $0.rtt == nil { $0.rtt = rtt }
        }
    }

    private func run() {
        began = now()
        let nics = NetInterface.all(includeLoopback: true)
        discover(nics)
        if !cancelFlag.isCancelled, !config.ports.isEmpty { scanPorts() }
        if !cancelFlag.isCancelled { identify(nics) }
        lock.withLock {
            for ip in hosts.keys { (hosts[ip]!.kind, hosts[ip]!.osGuess) = Classifier.classify(hosts[ip]!) }
            state.phase = cancelFlag.isCancelled ? .cancelled : .finished
            state.fraction = 1
            ended = now()
        }
    }

    // MARK: Phase 1

    private func discover(_ nics: [NetInterface]) {
        enter(.discovery)
        let targets = config.targets, wanted = Set(targets)
        let selves = Dictionary(nics.map { ($0.ip, $0) }, uniquingKeysWith: { a, _ in a })
        let gateways = Set(nics.compactMap(\.gateway))
        let lans = nics.filter { !$0.isLoopback && $0.prefix < 31 }
        let local = Set(targets.filter { ip in selves[ip] == nil && lans.contains { $0.contains(ip) } })

        for ip in targets {
            if let nic = selves[ip] {
                markUp(ip, "This Mac")
                edit(ip) { $0.isSelf = true; $0.mac = nic.mac; $0.name = Foundation.Host.current().localizedName }
            }
            if gateways.contains(ip) { edit(ip) { $0.isGateway = true } }
        }

        let before = RoutingTable.arp()
        var waiting = targets
        // macOS repeats an unanswered ARP request at most once a second, and only when there is new traffic for
        // that address. Sleeping Wi-Fi devices often miss the first one, so rounds are over a second apart.
        let rounds = config.speed.pings
        for round in 0..<rounds where !waiting.isEmpty && !cancelFlag.isCancelled {
            let total = Double(waiting.count), base = Double(round) / Double(rounds) * 0.7
            let failures = ICMP.sweep(waiting, wait: max(1.1, config.speed.timeout), cancel: cancelFlag, progress: { n in
                self.progress(base + Double(n) / total * 0.7 / Double(rounds))
            }, reply: { r in
                self.markUp(r.ip, "Ping", rtt: r.rtt)
                self.edit(r.ip) { $0.ttl = r.ttl }
            })
            if round == 0, !local.isEmpty, local.allSatisfy({ failures[$0] == EHOSTUNREACH }) {
                lock.withLock { state.localNetworkBlocked = true }
            }
            readARP(wanted: wanted, before: before)
            let up = lock.withLock { Set(hosts.values.filter { $0.ttl != nil }.map(\.ip)) }
            waiting.removeAll { up.contains($0) }
        }

        // Many machines drop pings but still accept or refuse a TCP connection.
        let quiet = lock.withLock { targets.filter { hosts[$0]?.status != .up } }
        let probes: [UInt16] = [443, 80, 22, 445, 62078]
        ConnectScan.run(count: quiet.count * probes.count, maxInFlight: config.speed.inFlight, timeout: config.speed.timeout,
                        cancel: cancelFlag, target: { (quiet[$0 % quiet.count], probes[$0 / quiet.count]) }) { i, result, rtt in
            if result == .open || result == .closed { self.markUp(quiet[i % quiet.count], "TCP reply", rtt: rtt) }
            self.progress(0.7 + 0.3 * Double(i) / Double(quiet.count * probes.count))
        }
        readARP(wanted: wanted, before: before)
    }

    private func readARP(wanted: Set<IPv4>, before: [IPv4: RoutingTable.ARPEntry]) {
        for (ip, entry) in RoutingTable.arp() where wanted.contains(ip) {
            // An unchanged entry may be left over from a device that has since gone.
            let fresh = before[ip] != entry
            edit(ip) {
                $0.mac = entry.mac
                $0.vendor = VendorDatabase.shared.vendor(for: entry.mac)
                if fresh {
                    $0.status = .up
                    $0.evidence.removeAll { $0 == "Cached ARP entry" }
                    if !$0.evidence.contains("ARP reply") { $0.evidence.append("ARP reply") }
                } else if $0.status == .noReply {
                    $0.status = .recent
                    $0.evidence = ["Cached ARP entry"]
                }
            }
        }
    }

    // MARK: Phase 2

    private func scanPorts() {
        enter(.ports)
        let live = lock.withLock { config.targets.filter { config.assumeUp || hosts[$0].map { $0.status != .noReply } ?? false } }
        let ports = config.ports
        guard !live.isEmpty else { return }
        let speed = config.speed
        // One port across every host at a time spreads the load.
        var jobs = 0..<(live.count * ports.count)
        var retry: [Int] = []
        var done = 0
        let limit = min(speed.inFlight, speed.perHost * live.count)

        func pass(_ count: Int, _ index: (Int) -> Int, final: Bool, total: Int) {
            ConnectScan.run(count: count, maxInFlight: limit, timeout: speed.timeout, cancel: cancelFlag, target: {
                let i = index($0)
                return (live[i % live.count], ports[i / live.count])
            }) { n, result, rtt in
                let i = index(n), ip = live[i % live.count], port = ports[i / live.count]
                done += 1
                if done % 16 == 0 { self.progress(Double(done) / Double(total)) }
                switch result {
                case .open:
                    self.markUp(ip, "TCP reply", rtt: rtt)
                    self.edit(ip) {
                        $0.ports.append(PortInfo(port: port, service: Services.name(port)))
                        $0.ports.sort { ($0.port, $0.proto.rawValue) < ($1.port, $1.proto.rawValue) }
                    }
                case .closed:
                    self.edit(ip) { $0.closed += 1; if $0.status != .up { $0.status = .up; $0.evidence.append("TCP reply") } }
                case .filtered where !final: retry.append(i)
                case .filtered, .unreachable: self.edit(ip) { $0.filtered += 1 }
                }
            }
        }
        pass(jobs.count, { $0 }, final: speed.retries == 0, total: jobs.count)
        jobs = 0..<0
        if speed.retries > 0, !retry.isEmpty, !cancelFlag.isCancelled {
            let again = retry
            done = 0
            lock.withLock { state.fraction = 0 }
            pass(again.count, { again[$0] }, final: true, total: again.count)
        }
    }

    // MARK: Phase 3

    private func identify(_ nics: [NetInterface]) {
        enter(.identify)
        let live = lock.withLock { hosts.values.filter { $0.status == .up } }.sorted { $0.ip < $1.ip }
        guard !live.isEmpty else { return }

        // Reverse DNS can hang for a long time, so it runs alongside everything else with a deadline.
        let names = DispatchGroup()
        let dnsQueue = OperationQueue()
        dnsQueue.maxConcurrentOperationCount = 16
        for h in live {
            names.enter()
            dnsQueue.addOperation {
                defer { names.leave() }
                guard !self.cancelFlag.isCancelled, let name = reverseDNS(h.ip) else { return }
                self.lock.withLock { if self.ended == nil { self.hosts[h.ip]?.dnsName = name } }
            }
        }

        if config.identify {
            let lan = nics.first { nic in !nic.isLoopback && nic.prefix < 31 && live.contains { nic.contains($0.ip) } }
            // Discovery probes only make sense on the local network and this Mac.
            let nearby = live.map(\.ip).filter { ip in nics.contains { $0.contains(ip) } }
            var found = Discovery.run(nearby, multicastFrom: lan?.ip, wait: 2, cancel: cancelFlag)

            struct Job { let ip: IPv4; let port: UInt16? }
            let jobs = live.flatMap { h in h.ports.map { Job(ip: h.ip, port: $0.port) } }
                + found.filter { $0.value.location != nil }.map { Job(ip: $0.key, port: nil) }
            let workers = OperationQueue()
            workers.maxConcurrentOperationCount = config.speed == .gentle ? 6 : 32
            let gate = NSLock()
            var done = 0
            for job in jobs {
                workers.addOperation {
                    guard !self.cancelFlag.isCancelled else { return }
                    if let port = job.port {
                        let info = Banner.identify(ip: job.ip, port: port, timeout: 3, cancel: self.cancelFlag)
                        self.edit(job.ip) { h in
                            if let i = h.ports.firstIndex(where: { $0.port == port && $0.proto == .tcp }) { h.ports[i] = info }
                        }
                    } else if var item = gate.withLock({ found[job.ip] }) {
                        item.fetchDescription(from: job.ip, timeout: 2)
                        gate.withLock { found[job.ip] = item }
                    }
                    let n = gate.withLock { done += 1; return done }
                    self.progress(Double(n) / Double(jobs.count))
                }
            }
            workers.waitUntilAllOperationsAreFinished()

            for (ip, d) in found {
                edit(ip) { h in
                    h.services = d.services.sorted()
                    h.model = d.model
                    if !h.isSelf {
                        h.name = d.friendly ?? d.instance ?? d.netbios
                            ?? d.mdnsHost.map { $0.hasSuffix(".local") ? String($0.dropLast(6)) : $0 }
                    }
                    for (port, detail) in d.udp {
                        var info = PortInfo(port: port, proto: .udp, service: Services.name(port, udp: true))
                        info.product = detail
                        h.ports.append(info)
                    }
                    h.ports.sort { ($0.port, $0.proto.rawValue) < ($1.port, $1.proto.rawValue) }
                }
            }
        }
        let deadline = now() + 4
        while now() < deadline, !cancelFlag.isCancelled, names.wait(timeout: .now() + 0.1) == .timedOut {}
        dnsQueue.cancelAllOperations()
    }
}
