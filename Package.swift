// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "Portolan",
    platforms: [.macOS(.v14)],
    targets: [
        .target(name: "ScanKit"),
        .executableTarget(name: "Portolan", dependencies: ["ScanKit"]),
        .executableTarget(name: "portolan-cli", dependencies: ["ScanKit"]),
        .executableTarget(name: "SelfTest", dependencies: ["ScanKit"]),
    ]
)
