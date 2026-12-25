import Foundation
import ScanKit

setvbuf(stdout, nil, _IOLBF, 0)
let usage = """
Usage: portolan-cli <targets> [options]
  targets          192.168.1.0/24, 10.0.0.1-50, host.local (comma separated)
  -p <ports>       22,80,8000-8100, or: none quick common 1024 all   (default: common)
  -s <speed>       gentle fast standard thorough                      (default: standard)
  -Pn              check ports even on hosts that don't answer
  --no-identify    skip service identification
  --json           print JSON
  --interfaces     list this Mac's networks
"""
func fail(_ m: String) -> Never { FileHandle.standardError.write(Data((m + "\n").utf8)); exit(2) }

var args = Array(CommandLine.arguments.dropFirst())
if args.isEmpty || args.contains("-h") || args.contains("--help") { print(usage); exit(args.isEmpty ? 2 : 0) }
if args == ["--interfaces"] {
    for n in NetInterface.all() { print("\(n.name)\t\(n.label)\t\(n.ip)\t\(n.cidr)\tgateway \(n.gateway?.description ?? "-")\t\(n.mac ?? "-")") }
    exit(0)
}
var targets: [String] = [], portText = "common", speedText = "standard", assumeUp = false, identify = true, json = false
while !args.isEmpty {
    let a = args.removeFirst()
    switch a {
    case "-p", "-s":
        guard !args.isEmpty else { fail("\(a) needs a value.") }
        if a == "-p" { portText = args.removeFirst() } else { speedText = args.removeFirst() }
    case "-Pn": assumeUp = true
    case "--no-identify": identify = false
    case "--json": json = true
    default:
        if a.hasPrefix("-") { fail("Unknown option \(a).\n\n\(usage)") }
        targets.append(a)
    }
}
do {
    let named: [String: PortPreset] = ["none": .none, "quick": .quick, "common": .common, "1024": .wellKnown, "all": .all]
    let preset = named[portText] ?? .custom
    guard let speed = ScanSpeed.allCases.first(where: { $0.rawValue.lowercased() == speedText }) else { fail("Unknown speed \(speedText).") }
    let text = targets.joined(separator: ", ")
    let session = ScanSession(ScanConfig(targetText: text, targets: try TargetParser.parse(text),
        portLabel: preset == .custom ? portText : preset.rawValue, ports: try preset.ports(custom: portText),
        speed: speed, identify: identify, assumeUp: assumeUp))
    signal(SIGINT, SIG_IGN)
    let interrupt = DispatchSource.makeSignalSource(signal: SIGINT, queue: .global())
    interrupt.setEventHandler { session.cancel() }
    interrupt.resume()
    session.start()
    let tty = isatty(2) != 0
    while session.snapshot().isRunning {
        usleep(100_000)
        let s = session.snapshot()
        if tty { FileHandle.standardError.write(Data("\r\u{1B}[K\(s.phase.rawValue) \(Int(s.fraction * 100))%  \(s.hosts.count) found".utf8)) }
    }
    if tty { FileHandle.standardError.write(Data("\r\u{1B}[K".utf8)) }
    let record = session.record()
    if json { print(String(decoding: try Export.json(record), as: UTF8.self)); exit(0) }
    for h in record.hosts {
        let ms = h.rtt.map { String(format: "%.1f ms", $0 * 1000) } ?? "-"
        print("\n\(h.ip)  \(h.displayName ?? "")  [\(h.kind.rawValue)]  \(h.status.rawValue)  \(ms)")
        print("  \(h.mac ?? "no MAC")  \(h.vendor ?? (h.hasPrivateMAC ? "private address" : ""))  \(h.model ?? "")  via \(h.evidence.joined(separator: ", "))")
        for p in h.ports { print("  \(p.id.padding(toLength: 11, withPad: " ", startingAt: 0)) \(p.service.padding(toLength: 18, withPad: " ", startingAt: 0)) \(p.summary)") }
        if h.closed + h.filtered > 0 { print("  \(h.closed) closed, \(h.filtered) no reply") }
    }
    if session.snapshot().localNetworkBlocked { print("\nLocal network access looks blocked. Check System Settings > Privacy & Security > Local Network.") }
    print("\n\(record.hosts.count) of \(record.addressCount) addresses, \(String(format: "%.1f", record.duration)) s")
} catch { fail(error.localizedDescription) }
