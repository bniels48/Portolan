import ScanKit
import SwiftUI
import UniformTypeIdentifiers

extension Color {
    static let sea = Color(nsColor: NSColor(name: nil) { a in
        a.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua
            ? NSColor(red: 0.36, green: 0.76, blue: 0.75, alpha: 1) : NSColor(red: 0.05, green: 0.45, blue: 0.47, alpha: 1)
    })
}

@main
struct PortolanApp: App {
    @StateObject private var model = AppModel()

    var body: some Scene {
        Window("Portolan", id: "main") {
            ContentView().environmentObject(model).tint(.sea).frame(minWidth: 900, minHeight: 520)
        }
        .defaultSize(width: 1240, height: 760)
        .commands {
            CommandGroup(replacing: .newItem) {}
            CommandGroup(replacing: .saveItem) {
                Button("Export as CSV…") { model.export(.commaSeparatedText) }.keyboardShortcut("e").disabled(model.record == nil)
                Button("Export as JSON…") { model.export(.json) }.keyboardShortcut("e", modifiers: [.command, .shift]).disabled(model.record == nil)
            }
            CommandMenu("Scan") {
                Button(model.isBusy ? "Stop Scan" : "Start Scan") { model.toggleScan() }.keyboardShortcut("r")
                Button("Refresh Networks") { model.refreshInterfaces() }
            }
            CommandGroup(replacing: .help) {}
        }
        Settings { SettingsView().environmentObject(model).tint(.sea) }
    }
}

struct SettingsView: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        Form {
            Section("Scanning") {
                Toggle("Identify services and devices", isOn: $model.identify)
                Text("Reads greetings, page titles and certificate names from open ports, and asks local devices for their names.")
                    .font(.callout).foregroundStyle(.secondary)
                Toggle("Check ports on addresses that don’t answer", isOn: $model.assumeUp)
                Text("Finds devices that hide from discovery. Large ranges take much longer.").font(.callout).foregroundStyle(.secondary)
            }
            Section("Vendor names") {
                LabeledContent(model.vendorCount == 0 ? "Full list not downloaded" : "\(model.vendorCount.formatted()) vendors") {
                    Button(model.vendorCount == 0 ? "Download" : "Update") { model.downloadVendors() }.disabled(model.downloadingVendors)
                }
                Text("Matches MAC addresses to manufacturers using the public IEEE list (about 4 MB). Lookups happen on this Mac.")
                    .font(.callout).foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped).frame(width: 480, height: 380)
    }
}
