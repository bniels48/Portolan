import ScanKit
import SwiftUI
import UniformTypeIdentifiers

struct ContentView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        NavigationSplitView {
            Sidebar().navigationSplitViewColumnWidth(min: 210, ideal: 230, max: 300)
        } detail: {
            VStack(spacing: 0) {
                ScanBar()
                Divider()
                if model.networkBlocked { BlockedNotice() }
                if !model.diff.isEmpty { ChangesBar() }
                HostTable()
                Divider()
                StatusBar()
            }
            .inspector(isPresented: $model.showInspector) {
                HostInspector().inspectorColumnWidth(min: 270, ideal: 320, max: 460)
            }
            .searchable(text: $model.search, prompt: "Filter devices, ports, services")
            .toolbar {
                ToolbarItemGroup {
                    Menu {
                        Button("CSV…") { model.export(.commaSeparatedText) }
                        Button("JSON…") { model.export(.json) }
                    } label: { Label("Export", systemImage: "square.and.arrow.up") }
                    .disabled(model.record == nil)
                    Button { model.showInspector.toggle() } label: { Label("Details", systemImage: "sidebar.trailing") }
                }
            }
        }
        .navigationTitle("Portolan")
        .alert("Portolan", isPresented: Binding(get: { model.alert != nil }, set: { if !$0 { model.alert = nil } })) {
            Button("OK") {}
        } message: { Text(model.alert ?? "") }
    }
}

// MARK: - Sidebar

struct Sidebar: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        List {
            Section("Networks") {
                ForEach(model.interfaces) { nic in
                    Button { model.target = nic.suggestedTarget } label: {
                        Label {
                            VStack(alignment: .leading, spacing: 1) {
                                Text(nic.label)
                                Text(nic.suggestedTarget).font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                            }
                        } icon: {
                            Image(systemName: nic.label == "Wi-Fi" ? "wifi" : nic.label == "VPN" ? "lock.shield" : "cable.connector")
                        }
                        .frame(maxWidth: .infinity, alignment: .leading).contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .disabled(model.isBusy)
                    .help("This Mac is \(nic.ip.description) on \(nic.name)")
                }
                if model.interfaces.isEmpty { Text("Not connected").foregroundStyle(.secondary) }
            }
            Section("Past scans") {
                ForEach(model.history) { r in
                    Button { model.show(r) } label: {
                        VStack(alignment: .leading, spacing: 1) {
                            Text(r.target).lineLimit(1).monospacedDigit()
                                .fontWeight(model.record?.id == r.id ? .semibold : .regular)
                            Text("\(r.date.formatted(date: .abbreviated, time: .shortened)) · \(r.hosts.count) found\(r.completed ? "" : ", stopped")")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading).contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .disabled(model.isBusy)
                    .contextMenu {
                        Button("Use This Target") { model.target = r.target }
                        Button("Delete", role: .destructive) { model.delete(r) }
                    }
                }
                if model.history.isEmpty { Text("Scans you run appear here").foregroundStyle(.secondary) }
            }
        }
        .safeAreaInset(edge: .bottom) { AddressChart().padding(14) }
    }
}

/// A 16 × 16 chart of the /24 on screen, one square per address.
struct AddressChart: View {
    @EnvironmentObject var model: AppModel
    @State private var hover: IPv4?

    private var network: UInt32? {
        guard let hosts = model.record?.hosts, let first = hosts.first, hosts.count > 1 else { return nil }
        let base = first.ip.raw & 0xFFFF_FF00
        return hosts.allSatisfy { $0.ip.raw & 0xFFFF_FF00 == base } ? base : nil
    }

    var body: some View {
        if let network {
            let hosts = Dictionary(uniqueKeysWithValues: (model.record?.hosts ?? []).map { ($0.ip, $0) })
            VStack(alignment: .leading, spacing: 6) {
                GeometryReader { geo in
                    let cell = geo.size.width / 16
                    Canvas { ctx, _ in
                        for i in 0..<256 {
                            let ip = IPv4(raw: network + UInt32(i))
                            let box = CGRect(x: CGFloat(i % 16) * cell, y: CGFloat(i / 16) * cell, width: cell, height: cell).insetBy(dx: 1, dy: 1)
                            let path = Path(roundedRect: box, cornerRadius: 2)
                            let h = hosts[ip]
                            let fill: Color = h == nil ? .primary.opacity(0.07)
                                : h!.status != .up ? .sea.opacity(0.35)
                                : model.diff.newHosts.contains(ip) ? .orange : .sea
                            ctx.fill(path, with: .color(fill))
                            if ip == model.selection { ctx.stroke(path, with: .color(.primary), lineWidth: 1.5) }
                        }
                    }
                    .contentShape(Rectangle())
                    .onContinuousHover { phase in
                        if case .active(let p) = phase { hover = address(p, cell, network) } else { hover = nil }
                    }
                    .onTapGesture { p in
                        if let ip = address(p, cell, network), hosts[ip] != nil { model.selection = ip }
                    }
                }
                .aspectRatio(1, contentMode: .fit)
                Text(hover.map { ip in ip.description + (hosts[ip].map { " · " + ($0.displayName ?? "In use") } ?? " · No reply") }
                     ?? "\(IPv4(raw: network).description)/24")
                    .font(.caption.monospacedDigit()).foregroundStyle(.secondary).lineLimit(1)
            }
            .accessibilityElement()
            .accessibilityLabel("Address chart, \(hosts.count) of 256 addresses in use")
        }
    }

    private func address(_ p: CGPoint, _ cell: CGFloat, _ network: UInt32) -> IPv4? {
        let x = Int(p.x / cell), y = Int(p.y / cell)
        return (0..<16).contains(x) && (0..<16).contains(y) ? IPv4(raw: network + UInt32(y * 16 + x)) : nil
    }
}

// MARK: - Scan controls

struct ScanBar: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 10) {
                TextField("Target", text: $model.target, prompt: Text("192.168.1.0/24, 10.0.0.1-50, or a hostname"))
                    .textFieldStyle(.roundedBorder).font(.body.monospacedDigit())
                    .labelsHidden()
                    .onSubmit { if !model.isBusy { model.toggleScan() } }
                    .frame(minWidth: 160)
                Picker("Ports", selection: $model.preset) { ForEach(PortPreset.allCases) { Text($0.rawValue).tag($0) } }
                    .fixedSize()
                Picker("Speed", selection: $model.speed) { ForEach(ScanSpeed.allCases) { Text($0.rawValue).tag($0) } }
                    .fixedSize().help(model.speed.detail)
            }
            .disabled(model.isBusy)
            if model.preset == .custom {
                TextField("Ports", text: $model.customPorts, prompt: Text("22, 80, 8000-8100"))
                    .textFieldStyle(.roundedBorder).font(.body.monospacedDigit()).labelsHidden().disabled(model.isBusy)
            }
        }
        .safeAreaInset(edge: .trailing, spacing: 10) {
            Button { model.toggleScan() } label: { Text(model.isBusy ? "Stop" : "Scan").frame(width: 56) }
                .buttonStyle(.borderedProminent).tint(model.isBusy ? .red : .sea)
                .frame(maxHeight: .infinity, alignment: .top)
        }
        .fixedSize(horizontal: false, vertical: true)
        .padding(12)
    }
}

struct BlockedNotice: View {
    var body: some View {
        HStack {
            Image(systemName: "hand.raised.fill").foregroundStyle(.orange)
            Text("These results look incomplete because macOS is limiting local network access. Allow Portolan under Local Network, then quit and reopen it.")
            Spacer()
            Button("Open Settings") {
                NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_LocalNetwork")!)
            }
        }
        .padding(.horizontal, 12).padding(.vertical, 8).background(.orange.opacity(0.12))
    }
}

struct ChangesBar: View {
    @EnvironmentObject var model: AppModel
    @State private var showMissing = false

    var body: some View {
        HStack(spacing: 14) {
            Text("Since the last scan").foregroundStyle(.secondary)
            if !model.diff.newHosts.isEmpty { Label("\(model.diff.newHosts.count) new", systemImage: "plus.circle.fill").foregroundStyle(.orange) }
            if !model.diff.newPorts.isEmpty { Label("New open ports on \(model.diff.newPorts.count)", systemImage: "door.left.hand.open") }
            if !model.diff.missing.isEmpty {
                Button { showMissing = true } label: { Label("\(model.diff.missing.count) gone", systemImage: "minus.circle") }
                    .buttonStyle(.plain)
                    .popover(isPresented: $showMissing) {
                        ScrollView {
                            VStack(alignment: .leading, spacing: 6) {
                                ForEach(model.diff.missing) { h in
                                    HStack { Text(h.ip.description).monospacedDigit(); Text(h.displayName ?? h.vendor ?? "").foregroundStyle(.secondary) }
                                }
                            }.padding()
                        }.frame(minWidth: 220, maxHeight: 300)
                    }
            }
            Spacer()
        }
        .font(.callout).padding(.horizontal, 12).padding(.vertical, 7).background(.quaternary.opacity(0.4))
    }
}

struct StatusBar: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        HStack(spacing: 10) {
            if model.preparing {
                ProgressView().controlSize(.small); Text("Looking up target")
            } else if let p = model.progress {
                Text(p.phase.rawValue)
                ProgressView(value: p.fraction).frame(width: 160)
                Text("\(p.hosts.count) found · \(Int(p.elapsed)) s").monospacedDigit()
            } else if let r = model.record {
                let open = r.hosts.reduce(0) { $0 + $1.ports.filter { $0.proto == .tcp }.count }
                Text("\(r.hosts.count) of \(r.addressCount) addresses in use · \(open) open TCP ports · \(r.duration, specifier: "%.0f") s\(r.completed ? "" : " · Stopped early")")
                    .monospacedDigit()
            } else { Text("Ready") }
            Spacer()
            if let r = model.record, !model.isBusy { Text("\(r.target) · Ports: \(r.portLabel)").lineLimit(1).truncationMode(.middle) }
        }
        .font(.callout).foregroundStyle(.secondary).padding(.horizontal, 12).frame(height: 30)
    }
}

// MARK: - Results

struct HostRow: Identifiable {
    let host: ScanKit.Host
    let isNew: Bool
    var id: IPv4 { host.ip }
    var name: String { host.displayName ?? "" }
    var kind: String { host.kind.rawValue }
    var vendor: String { host.vendor ?? (host.hasPrivateMAC ? "Private address" : "") }
    var latency: Double { host.rtt ?? .infinity }
    var open: Int { host.ports.count }

    func matches(_ q: String) -> Bool {
        ([host.ip.description, name, host.dnsName ?? "", kind, vendor, host.mac ?? "", host.model ?? "", host.osGuess ?? ""]
            + host.ports.flatMap { ["\($0.port)", $0.service, $0.summary] }).contains { $0.localizedCaseInsensitiveContains(q) }
    }
}

struct HostTable: View {
    @EnvironmentObject var model: AppModel
    @State private var order = [KeyPathComparator(\HostRow.id)]

    private var rows: [HostRow] {
        let q = model.search.trimmingCharacters(in: .whitespaces)
        return (model.record?.hosts ?? []).map { HostRow(host: $0, isNew: model.diff.newHosts.contains($0.ip)) }
            .filter { q.isEmpty || $0.matches(q) }.sorted(using: order)
    }

    var body: some View {
        let rows = rows
        Table(rows, selection: $model.selection, sortOrder: $order) {
            TableColumn("Address", value: \.id) { r in
                HStack(spacing: 6) {
                    Circle().fill(r.host.status == .up ? Color.green : .secondary.opacity(0.5)).frame(width: 7, height: 7)
                        .help(r.host.status == .up ? "Responding" : "Seen recently, not responding now")
                        .accessibilityLabel(r.host.status == .up ? "Responding" : "Seen recently")
                    Text(r.host.ip.description).monospacedDigit()
                    if r.isNew { Text("New").font(.caption2.weight(.semibold)).foregroundStyle(.orange) }
                }
            }.width(min: 120, ideal: 145)
            TableColumn("Name", value: \.name) { r in
                Text(r.host.isSelf ? "\(r.name) (this Mac)" : r.name).help(r.name)
            }.width(min: 90, ideal: 170)
            TableColumn("Type", value: \.kind) { r in
                if r.host.kind != .unknown { Label(r.kind, systemImage: r.host.kind.symbol) }
            }.width(min: 80, ideal: 130)
            TableColumn("Vendor", value: \.vendor) { r in Text(r.vendor).foregroundStyle(.secondary).help(r.vendor) }.width(min: 70, ideal: 130)
            TableColumn("Latency", value: \.latency) { r in
                Text(r.host.rtt.map { ms($0) } ?? "").monospacedDigit().foregroundStyle(.secondary)
            }.width(min: 55, ideal: 70)
            TableColumn("Open ports", value: \.open) { r in Text(r.host.openList).monospacedDigit().help(r.host.openList) }.width(min: 90, ideal: 220)
        }
        .contextMenu(forSelectionType: IPv4.self) { ids in
            if let ip = ids.first, let h = rows.first(where: { $0.id == ip })?.host { HostActions(host: h) }
        } primaryAction: { _ in model.showInspector = true }
        .overlay {
            if rows.isEmpty {
                if !model.search.isEmpty { ContentUnavailableView.search(text: model.search) }
                else if model.isBusy { ProgressView("Looking for devices") }
                else if model.record != nil {
                    ContentUnavailableView("Nothing answered", systemImage: "network.slash",
                        description: Text("Check the target, or turn on “Check ports on addresses that don’t answer” in Settings."))
                } else {
                    ContentUnavailableView("Ready to scan", systemImage: "network",
                        description: Text("Pick a network or enter a target, then press Scan. Only scan networks you’re allowed to test."))
                }
            }
        }
    }
}

func ms(_ s: Double) -> String { s < 0.01 ? String(format: "%.1f ms", s * 1000) : String(format: "%.0f ms", s * 1000) }

struct HostActions: View {
    @EnvironmentObject var model: AppModel
    let host: ScanKit.Host
    var body: some View {
        Button("Copy IP Address") { model.copy(host.ip.description) }
        if let mac = host.mac { Button("Copy MAC Address") { model.copy(mac) } }
        Divider()
        Button("Scan All Ports") { model.scanAllPorts(of: host) }.disabled(model.isBusy)
        if host.mac != nil, !host.isSelf { Button("Send Wake-on-LAN") { model.wake(host) } }
    }
}

// MARK: - Inspector

struct HostInspector: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        if let h = model.selectedHost {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    HStack(alignment: .top, spacing: 12) {
                        Image(systemName: h.kind.symbol).font(.title).foregroundStyle(.tint).frame(width: 36)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(h.displayName ?? h.ip.description).font(.title3.weight(.semibold)).textSelection(.enabled)
                            Text(h.kind == .unknown ? "Unknown device" : h.kind.rawValue).foregroundStyle(.secondary)
                        }
                        Spacer(minLength: 0)
                        Menu { HostActions(host: h) } label: { Image(systemName: "ellipsis.circle") }
                            .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize().accessibilityLabel("Actions")
                    }
                    facts(h)
                    ports(h)
                    if !h.services.isEmpty {
                        section("Bonjour services") {
                            Text(h.services.joined(separator: "\n")).font(.callout.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                        }
                    }
                }
                .padding(16).frame(maxWidth: .infinity, alignment: .leading)
            }
        } else {
            ContentUnavailableView("No device selected", systemImage: "cursorarrow.click", description: Text("Select a device to see its details."))
        }
    }

    private func section<C: View>(_ title: String, @ViewBuilder _ content: () -> C) -> some View {
        VStack(alignment: .leading, spacing: 8) { Text(title).font(.headline); content() }
    }

    private func facts(_ h: ScanKit.Host) -> some View {
        Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 12, verticalSpacing: 6) {
            fact("Address", h.ip.description)
            fact("DNS name", h.dnsName)
            fact("MAC", h.mac)
            fact("Vendor", h.vendor ?? (h.hasPrivateMAC ? "Private (randomized) address" : nil))
            fact("Model", h.model)
            fact("System", h.osGuess.map { h.isSelf ? $0 : "\($0) (guess)" })
            fact("Latency", h.rtt.map(ms))
            fact("Found by", h.evidence.joined(separator: ", "))
            if h.vendor == nil, h.mac != nil, !h.hasPrivateMAC, model.vendorCount == 0 {
                GridRow {
                    Text("Vendor").foregroundStyle(.secondary)
                    Button(model.downloadingVendors ? "Downloading…" : "Download vendor list") { model.downloadVendors() }
                        .buttonStyle(.link).disabled(model.downloadingVendors)
                }
            }
        }
        .font(.callout)
    }

    @ViewBuilder private func fact(_ label: String, _ value: String?) -> some View {
        if let value, !value.isEmpty {
            GridRow {
                Text(label).foregroundStyle(.secondary)
                Text(value).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }

    private func ports(_ h: ScanKit.Host) -> some View {
        section("Open ports") {
            if h.ports.isEmpty { Text(h.closed + h.filtered > 0 ? "None found" : "Not checked").foregroundStyle(.secondary) }
            ForEach(h.ports) { p in
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    Text(verbatim: "\(p.port)").font(.callout.monospacedDigit().weight(.semibold)).frame(width: 46, alignment: .trailing)
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text(p.service)
                            if p.proto == .udp { Text("UDP").font(.caption).foregroundStyle(.secondary) }
                            if p.isTLS { Image(systemName: "lock.fill").font(.caption).foregroundStyle(.secondary).help("Encrypted with TLS") }
                            if model.diff.newPorts[h.ip]?.contains(p.id) == true { Text("New").font(.caption2.weight(.semibold)).foregroundStyle(.orange) }
                        }
                        if !p.summary.isEmpty { Text(p.summary).font(.caption).foregroundStyle(.secondary).textSelection(.enabled) }
                        if let c = Services.concern(p) { Label(c, systemImage: "exclamationmark.triangle").font(.caption).foregroundStyle(.orange) }
                    }
                    Spacer(minLength: 0)
                    if let url = model.url(for: p, on: h) {
                        Button("Open") { NSWorkspace.shared.open(url) }.buttonStyle(.link).help(url.absoluteString)
                    }
                }
            }
            if h.closed + h.filtered > 0 {
                Text("\(h.closed.formatted()) closed, \(h.filtered.formatted()) gave no reply").font(.caption).foregroundStyle(.secondary)
            }
        }
    }
}
