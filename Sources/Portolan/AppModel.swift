import AppKit
import ScanKit
import SwiftUI
import UniformTypeIdentifiers

@MainActor
final class AppModel: ObservableObject {
    @AppStorage("target") var target = ""
    @AppStorage("preset") var preset = PortPreset.common
    @AppStorage("customPorts") var customPorts = "22, 80, 443, 8000-8100"
    @AppStorage("speed") var speed = ScanSpeed.standard
    @AppStorage("identify") var identify = true
    @AppStorage("assumeUp") var assumeUp = false

    @Published var interfaces: [NetInterface] = []
    @Published var history: [ScanRecord] = []
    @Published private(set) var record: ScanRecord?
    @Published private(set) var diff = ScanDiff()
    @Published private(set) var progress: ScanSnapshot?
    @Published private(set) var preparing = false
    @Published private(set) var networkBlocked = false
    @Published var selection: IPv4?
    @Published var showInspector = true
    @Published var search = ""
    @Published var alert: String?
    @Published private(set) var vendorCount = VendorDatabase.shared.count
    @Published private(set) var downloadingVendors = false

    private var session: ScanSession?
    private var baseline: ScanRecord?
    private var parseID = UUID()

    var isScanning: Bool { session != nil }
    var isBusy: Bool { isScanning || preparing }
    var selectedHost: ScanKit.Host? { record?.hosts.first { $0.ip == selection } }

    init() {
        history = Storage.load()
        refreshInterfaces()
        if target.isEmpty { target = interfaces.first?.suggestedTarget ?? "" }
        if let latest = history.first { show(latest) }
    }

    func refreshInterfaces() { interfaces = NetInterface.all() }

    // MARK: Scanning

    func toggleScan() {
        if let session { session.cancel() }
        else if preparing { preparing = false; parseID = UUID() }
        else { start() }
    }

    private func start() {
        let text = target.trimmingCharacters(in: .whitespacesAndNewlines)
        let ports: [UInt16]
        do { ports = try preset.ports(custom: customPorts) } catch { alert = error.localizedDescription; return }
        let label = preset == .custom ? customPorts : preset.rawValue
        let id = UUID()
        parseID = id
        preparing = true
        let (speed, identify, assumeUp) = (speed, identify, assumeUp)
        Task {
            // Looking up a hostname can block, so parse away from the main thread.
            let parsed = await Task.detached { Result { try TargetParser.parse(text) } }.value
            guard parseID == id else { return }
            preparing = false
            switch parsed {
            case .failure(let error): alert = error.localizedDescription
            case .success(let targets):
                run(ScanConfig(targetText: text, targets: targets, portLabel: label, ports: ports,
                               speed: speed, identify: identify, assumeUp: assumeUp))
            }
        }
    }

    private func run(_ config: ScanConfig) {
        let s = ScanSession(config)
        session = s
        baseline = history.first { $0.target == config.targetText && $0.isTrustworthy }
        selection = nil
        networkBlocked = false
        s.start()
        Task {
            while true {
                let snap = s.snapshot()
                var live = s.record()
                live.id = record?.id ?? live.id
                progress = snap
                networkBlocked = snap.localNetworkBlocked
                if !snap.isRunning { break }
                present(live)
                try? await Task.sleep(for: .milliseconds(200))
            }
            session = nil
            progress = nil
            let final = s.record()
            present(final)
            if final.looksBlocked { networkBlocked = true }
            do { history = try Storage.save(final, into: history) }
            catch { alert = "The scan finished but couldn’t be saved: \(error.localizedDescription)" }
        }
    }

    private func present(_ r: ScanRecord) {
        record = r
        diff = r.looksBlocked ? ScanDiff() : baseline.map { ScanDiff(current: r, previous: $0) } ?? ScanDiff()
    }

    func show(_ r: ScanRecord) {
        guard !isScanning else { return }
        baseline = history.first { $0.target == r.target && $0.isTrustworthy && $0.date < r.date }
        selection = nil
        networkBlocked = r.looksBlocked
        // Scans saved before the vendor list was downloaded can still use it.
        var r = r
        if vendorCount > 0 { for i in r.hosts.indices { r.hosts[i].refreshVendor() } }
        present(r)
    }

    func delete(_ r: ScanRecord) {
        Storage.delete(r.id)
        history.removeAll { $0.id == r.id }
        if record?.id == r.id, !isScanning { record = nil; diff = ScanDiff(); selection = nil }
    }

    func scanAllPorts(of host: ScanKit.Host) {
        target = host.ip.description
        preset = .all
        start()
    }

    // MARK: Actions

    func export(_ type: UTType) {
        guard let record else { return }
        let panel = NSSavePanel()
        panel.allowedContentTypes = [type]
        panel.nameFieldStringValue = "Portolan \(record.date.formatted(.iso8601.year().month().day()))"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do { try (type == .json ? Export.json(record) : Export.csv(record)).write(to: url, options: .atomic) }
        catch { alert = "Couldn’t save the file: \(error.localizedDescription)" }
    }

    func copy(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }

    func url(for p: PortInfo, on host: ScanKit.Host) -> URL? {
        guard p.proto == .tcp else { return nil }
        if p.isHTTP { return URL(string: "\(p.isTLS ? "https" : "http")://\(host.ip):\(p.port)/") }
        switch p.port {
        case 80: return URL(string: "http://\(host.ip)/")
        case 443: return URL(string: "https://\(host.ip)/")
        case 445: return URL(string: "smb://\(host.ip)")
        case 5900: return URL(string: "vnc://\(host.ip)")
        default: return p.service.hasPrefix("SSH") ? URL(string: "ssh://\(host.ip):\(p.port)") : nil
        }
    }

    func wake(_ host: ScanKit.Host) {
        guard let mac = host.mac else { return }
        guard let nic = NetInterface.all().first(where: { $0.contains(host.ip) }) else {
            alert = "\(host.ip) isn’t on a network this Mac is connected to."; return
        }
        do { try wakeOnLAN(mac: mac, broadcast: nic.broadcast) } catch { alert = error.localizedDescription }
    }

    func downloadVendors() {
        guard !downloadingVendors else { return }
        downloadingVendors = true
        Task {
            defer { downloadingVendors = false }
            do {
                var request = URLRequest(url: VendorDatabase.sourceURL)
                request.setValue("Portolan/1.0", forHTTPHeaderField: "User-Agent")
                let (data, response) = try await URLSession.shared.data(for: request)
                guard (response as? HTTPURLResponse)?.statusCode == 200 else {
                    throw ScanInputError("The IEEE server didn’t return the list. Try again later.")
                }
                vendorCount = try await Task.detached { try VendorDatabase.shared.install(data) }.value
                // Fill in the scan on screen without another scan.
                if var r = record, !isScanning {
                    for i in r.hosts.indices { r.hosts[i].refreshVendor() }
                    present(r)
                }
            } catch { alert = "Couldn’t download vendor names: \(error.localizedDescription)" }
        }
    }
}
