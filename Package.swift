// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "SwiftTrellis",
    platforms: [
        .macOS("26.0"),
        .iOS("26.0"),
    ],
    products: [
        // Apps depend on this product and `import P2PNode`.
        .library(name: "SwiftTrellis", targets: ["P2PNode"]),
        // Layers under P2PNode. App code uses NodeIdentityFactory, SystemConnector, and P2PNode.
        .library(name: "P2PCore", targets: ["P2PCore"]),
        .library(name: "P2PCrypto", targets: ["P2PCrypto"]),
        .library(name: "P2PTransport", targets: ["P2PTransport"]),
        .library(name: "P2PTraversal", targets: ["P2PTraversal"]),
        .library(name: "P2PDiscovery", targets: ["P2PDiscovery"]),
        // Same module as the SwiftTrellis product.
        .library(name: "P2PNode", targets: ["P2PNode"]),
        // Optional. Not linked by SwiftTrellis. `import P2PCloudKit` and pass it as P2PNode's trust.
        .library(name: "P2PCloudKit", targets: ["P2PCloudKit"]),
        // Relay process. Not linked by SwiftTrellis.
        .library(name: "P2PRelayServer", targets: ["P2PRelayServer"]),
        // NAT simulator and connectivity lab. Not linked by SwiftTrellis.
        .library(name: "P2PLab", targets: ["P2PLab"]),
        // In-process connector for tests. Not linked by SwiftTrellis.
        .library(name: "TrellisTesting", targets: ["TrellisTesting"]),
        .executable(name: "p2p-relay", targets: ["P2PRelay"]),
        .executable(name: "p2p-demo", targets: ["P2PDemo"]),
        .executable(name: "TrellisApp", targets: ["TrellisApp"]),
    ],
    targets: [
        .target(name: "P2PCore"),
        .target(name: "P2PCrypto", dependencies: ["P2PCore"]),
        .target(name: "P2PTransport", dependencies: ["P2PCore", "P2PCrypto"]),
        .target(name: "P2PTraversal", dependencies: ["P2PCore", "P2PCrypto", "P2PTransport"]),
        .target(name: "P2PDiscovery", dependencies: ["P2PCore", "P2PCrypto"]),
        .target(name: "P2PNode", dependencies: ["P2PCore", "P2PCrypto", "P2PTransport", "P2PTraversal", "P2PDiscovery"]),
        // Optional. P2PCore, P2PCrypto, P2PNode, and the relay do not depend on it.
        .target(name: "P2PCloudKit", dependencies: ["P2PCore", "P2PCrypto"]),
        .target(name: "P2PRelayServer", dependencies: ["P2PCore", "P2PCrypto", "P2PTraversal"]),
        .target(name: "P2PLab", dependencies: ["P2PCore", "P2PCrypto", "P2PTransport", "P2PTraversal", "P2PRelayServer"]),
        .target(name: "TrellisTesting", dependencies: ["P2PCore", "P2PTransport", "P2PNode"]),
        .executableTarget(name: "P2PRelay", dependencies: ["P2PCore", "P2PTransport", "P2PTraversal", "P2PRelayServer"]),
        .executableTarget(name: "P2PDemo", dependencies: ["P2PNode", "P2PLab"]),
        .executableTarget(
            name: "TrellisApp",
            dependencies: ["P2PNode"],
            exclude: ["Info.plist"],
            linkerSettings: [
                .unsafeFlags([
                    "-Xlinker", "-sectcreate",
                    "-Xlinker", "__TEXT",
                    "-Xlinker", "__info_plist",
                    "-Xlinker", "Sources/TrellisApp/Info.plist",
                ]),
            ]
        ),
        .testTarget(name: "P2PCryptoTests", dependencies: ["P2PCrypto"]),
        .testTarget(name: "P2PTransportTests", dependencies: ["P2PTransport", "P2PCrypto"]),
        .testTarget(name: "P2PTraversalTests", dependencies: ["P2PTraversal", "P2PCrypto", "P2PLab", "P2PRelayServer"]),
        .testTarget(name: "P2PNodeTests", dependencies: ["P2PNode", "P2PTransport", "P2PTraversal", "P2PRelayServer", "TrellisTesting"]),
        .testTarget(name: "P2PCloudKitTests", dependencies: ["P2PCloudKit"]),
    ]
)
