// Runs without Xcode: `swift run SelfTest`. Everything stays on 127.0.0.1.
import Darwin
import Foundation
@testable import ScanKit

setvbuf(stdout, nil, _IOLBF, 0)
var failures = 0
func check(_ ok: Bool, _ what: String) { print(ok ? "ok    \(what)" : "FAIL  \(what)"); if !ok { failures += 1 } }
func throwsError(_ f: () throws -> Void) -> Bool { do { try f(); return false } catch { return true } }

// Targets
let t = { (s: String) in (try? TargetParser.parse(s))?.map(\.description) ?? ["error"] }
check(t("192.168.1.0/24").count == 254 && t("192.168.1.0/24").first == "192.168.1.1", "/24 skips network and broadcast")
check(t("10.0.0.0/31").count == 2 && t("10.0.0.5/32") == ["10.0.0.5"], "/31 and /32")
check(t("10.0.0.9-11") == ["10.0.0.9", "10.0.0.10", "10.0.0.11"], "short range")
check(t("10.0.0.255 - 10.0.1.1").count == 3, "full range with spaces crosses octets")
check(t("10.0.0.1, 10.0.0.1 10.0.0.2").count == 2, "lists drop duplicates")
check(t("255.255.255.255") == ["255.255.255.255"], "top address doesn't overflow")
check(t("10.0.0.0/16").count == 65534, "/16 allowed")
for bad in ["", "10.0.0.0/33", "10.0.0.256", "10.0.0.9-3", "10.0.0.0/8", "0.0.0.0/0", "::1", "1.2.3"] {
    check(throwsError { _ = try TargetParser.parse(bad) }, "rejects “\(bad)”")
}
check((try? PortParser.parse("22, 80-82 80")) == [22, 80, 81, 82], "port lists")
for bad in ["0", "65536", "90-80", "x", "1-2-3", ""] { check(throwsError { _ = try PortParser.parse(bad) }, "rejects ports “\(bad)”") }
check(Set(try PortPreset.all.ports(custom: "")).count == 65535, "all ports, once each")
for p in PortPreset.allCases where p != .custom { let l = try p.ports(custom: ""); check(Set(l).count == l.count, "\(p.rawValue) has no duplicate ports") }

// Parsers, including hostile input
check(ICMP.checksum([0x45, 0, 0, 0x73, 0, 0, 0x40, 0, 0x40, 0x11, 0, 0, 0xC0, 0xA8, 0, 1, 0xC0, 0xA8, 0, 0xC7]) == 0xB861, "checksum matches a known header")
check(DNS.parse([0, 0, 0x84, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0xC0, 12, 0, 12, 0, 1]).isEmpty, "self-referencing DNS name ends")
for _ in 0..<20_000 {
    var junk = (0..<Int.random(in: 0...120)).map { _ in UInt8.random(in: 0...255) }
    if junk.count > 2 { junk[2] |= 0x80 }
    var d = Discovery()
    d.mdns(junk); d.nbns(junk); d.upnp(String(decoding: junk, as: UTF8.self))
    var info = PortInfo(port: 1, service: "")
    Banner.applyGreeting(junk, &info)
}
check(true, "20,000 random packets don't crash the parsers")
var web = PortInfo(port: 80, service: "HTTP")
Banner.applyHTTP(Array("HTTP/1.1 200 OK\r\nServer: nginx\u{1B}[31m\r\n\r\n<TITLE>A &amp; B\n</title>".utf8), &web)
check(web.title == "A & B" && web.product == "nginx [31m", "HTTP title and server, escape codes removed")
check(VendorDatabase.parse(Data("Registry,Assignment,Organization Name,Organization Address\r\nMA-L,002272,\"Acme, Inc.\",\"1 Rd\r\nTown\"\r\nMA-L,00AABB,Foo,Bar\r\n".utf8)) == ["002272": "Acme, Inc.", "00AABB": "Foo"], "vendor CSV with quotes and line breaks")
check(Export.escape("=cmd()") == "'=cmd()" && Export.escape("a,\"b") == "\"a,\"\"b\"", "CSV escaping")

// Change detection
func host(_ ip: String, _ mac: String?, _ ports: [UInt16] = []) -> ScanKit.Host {
    var h = ScanKit.Host(ip: IPv4(ip)!); h.status = .up; h.mac = mac; h.ports = ports.map { PortInfo(port: $0, service: "") }; return h
}
func rec(_ hosts: [ScanKit.Host]) -> ScanRecord { ScanRecord(date: Date(), duration: 1, target: "x", portLabel: "Quick", addressCount: 9, completed: true, hosts: hosts) }
let diff = ScanDiff(current: rec([host("10.0.0.7", "A", [22, 80]), host("10.0.0.3", "C")]), previous: rec([host("10.0.0.2", "A", [22]), host("10.0.0.3", "B")]))
check(diff.newHosts == [IPv4("10.0.0.3")!], "a different MAC on a known address is new")
check(diff.newPorts == [IPv4("10.0.0.7")!: ["80/tcp"]], "a device that changed address keeps its history")
check(diff.missing.map(\.mac) == ["B"], "missing device reported")
let coded = try JSONDecoder().decode(ScanRecord.self, from: JSONEncoder().encode(rec([host("10.0.0.7", "A", [22])])))
check(coded.hosts.first?.ports.first?.port == 22, "scan survives saving and loading")

let mute = (1...6).map { i in var h = host("10.0.0.\(i)", "M\(i)"); h.filtered = 50; return h }
var oneRefusal = mute; oneRefusal[2].closed = 1
check(rec(mute).looksBlocked && !rec(oneRefusal).looksBlocked, "spots scans that macOS was blocking")

// Real sockets
func serve(_ reply: String?, waitForRequest: Bool, seen: @escaping (Int) -> Void = { _ in }) -> UInt16 {
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    _ = withSockaddr(IPv4("127.0.0.1")!, 0) { bind(fd, $0, $1) }
    listen(fd, 64)
    var a = sockaddr_in(), len = socklen_t(MemoryLayout<sockaddr_in>.size)
    _ = withUnsafeMutablePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) } }
    Thread.detachNewThread {
        while true {
            let c = accept(fd, nil, nil)
            guard c >= 0 else { continue }
            setOption(c, SOL_SOCKET, SO_NOSIGPIPE, 1)
            var tv = timeval(tv_sec: 5, tv_usec: 0)
            setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
            Thread.detachNewThread {
                var buf = [UInt8](repeating: 0, count: 2048)
                if waitForRequest || reply == nil { seen(recv(c, &buf, 2048, 0)) }
                if let reply { let b = Array(reply.utf8); send(c, b, b.count, 0) }
                close(c)
            }
        }
    }
    return UInt16(bigEndian: a.sin_port)
}
let ssh = serve("SSH-2.0-OpenSSH_9.6 Ubuntu-3\r\n", waitForRequest: false)
let http = serve("HTTP/1.1 200 OK\r\nServer: TestServer/1\r\n\r\n<title>Harbour</title>", waitForRequest: true)
let silent = serve(nil, waitForRequest: false)

func scan(_ ports: [UInt16], _ speed: ScanSpeed = .standard, cancelAfter: Double? = nil, targets: String = "127.0.0.1") throws -> (ScanRecord, ScanSnapshot, Double) {
    let s = ScanSession(ScanConfig(targetText: targets, targets: try TargetParser.parse(targets), portLabel: "t", ports: ports, speed: speed))
    s.start()
    let start = now()
    var asked: Double?
    while s.snapshot().isRunning, now() - start < 90 {
        usleep(20_000)
        if let c = cancelAfter, asked == nil, now() - start > c { s.cancel(); asked = now() }
    }
    return (s.record(), s.snapshot(), asked.map { now() - $0 } ?? 0)
}
let (r, _, _) = try scan([ssh, http, silent, 1])
let h = r.hosts.first
check(r.hosts.count == 1 && h?.isSelf == true && h?.rtt != nil, "finds 127.0.0.1 by ping")
let byPort = Dictionary((h?.ports ?? []).filter { $0.proto == .tcp }.map { ($0.port, $0) }, uniquingKeysWith: { a, _ in a })
check(Set(byPort.keys) == [ssh, http, silent] && h?.closed == 1, "open and closed ports are told apart")
check(byPort[ssh]?.service == "SSH" && byPort[ssh]?.product == "OpenSSH 9.6 Ubuntu-3", "SSH version")
check(byPort[http]?.title == "Harbour" && byPort[http]?.isHTTP == true, "HTTP title on an unusual port")

let started = now()
let (full, _, _) = try scan(PortPreset.all.ports(custom: ""), .thorough)
let fullPorts = Set((full.hosts.first?.ports ?? []).filter { $0.proto == .tcp }.map(\.port))
print("      all ports took \(String(format: "%.1f", now() - started)) s, \(fullPorts.count) open")
check(fullPorts.isSuperset(of: [ssh, http, silent]), "all-port scan finds every test server")
check((full.hosts.first.map { $0.closed + $0.filtered + fullPorts.count }) == 65535, "every port accounted for, once")

let (_, stopped, delay) = try scan([80, 81], cancelAfter: 0.5, targets: "192.0.2.0/24")
check(stopped.phase == .cancelled && delay < 1, "stopping takes effect within a second")
print(failures == 0 ? "\nAll checks passed" : "\n\(failures) failed")
exit(failures == 0 ? 0 : 1)
