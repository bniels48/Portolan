import Foundation

public enum Storage {
    public static let folder: URL = {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent("Portolan")
        try? FileManager.default.createDirectory(at: base.appendingPathComponent("History"), withIntermediateDirectories: true)
        return base
    }()
    private static var history: URL { folder.appendingPathComponent("History") }
    static let keep = 50

    public static func load() -> [ScanRecord] {
        let files = (try? FileManager.default.contentsOfDirectory(at: history, includingPropertiesForKeys: nil)) ?? []
        return files.filter { $0.pathExtension == "json" }
            .compactMap { try? JSONDecoder().decode(ScanRecord.self, from: Data(contentsOf: $0)) }
            .sorted { $0.date > $1.date }
    }
    /// Saves a scan and returns the updated list, dropping the oldest beyond the limit.
    public static func save(_ record: ScanRecord, into list: [ScanRecord]) throws -> [ScanRecord] {
        try JSONEncoder().encode(record).write(to: file(record.id), options: .atomic)
        let all = [record] + list
        all.dropFirst(keep).forEach { delete($0.id) }
        return Array(all.prefix(keep))
    }
    public static func delete(_ id: UUID) { try? FileManager.default.removeItem(at: file(id)) }
    private static func file(_ id: UUID) -> URL { history.appendingPathComponent("\(id.uuidString).json") }
}

public enum Export {
    public static func json(_ record: ScanRecord) throws -> Data {
        let e = JSONEncoder()
        e.outputFormatting = [.prettyPrinted, .sortedKeys]
        e.dateEncodingStrategy = .iso8601
        return try e.encode(record)
    }

    public static func csv(_ record: ScanRecord) -> Data {
        var rows = [["IP", "Status", "Name", "DNS name", "Type", "OS guess", "MAC", "Vendor", "Model", "Latency (ms)",
                     "Port", "Protocol", "Service", "Details"]]
        for h in record.hosts {
            let base = [h.ip.description, h.status.rawValue, h.name ?? "", h.dnsName ?? "", h.kind.rawValue, h.osGuess ?? "",
                        h.mac ?? "", h.vendor ?? "", h.model ?? "", h.rtt.map { String(format: "%.1f", $0 * 1000) } ?? ""]
            if h.ports.isEmpty { rows.append(base + ["", "", "", ""]) }
            for p in h.ports { rows.append(base + ["\(p.port)", p.proto.rawValue, p.service, p.summary]) }
        }
        return Data(rows.map { $0.map(escape).joined(separator: ",") }.joined(separator: "\r\n").utf8)
    }

    /// Names and banners come from other devices, so stop spreadsheets from running them as formulas.
    static func escape(_ s: String) -> String {
        let safe = s.first.map { "=+-@".contains($0) } == true ? "'" + s : s
        return safe.contains { ",\"\r\n".contains($0) } ? "\"" + safe.replacingOccurrences(of: "\"", with: "\"\"") + "\"" : safe
    }
}
