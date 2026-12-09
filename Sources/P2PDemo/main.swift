import Foundation
import P2PLab
import P2PNode

@main
struct DemoMain {
    static func main() async {
        let code = await run()
        if code != 0 { exit(Int32(code)) }
    }

    static func run() async -> Int {
        let arguments = DemoArguments(CommandLine.arguments)
        if arguments.flag("help") || arguments.values.count == 1 {
            print(help)
            return arguments.values.count == 1 ? 2 : 0
        }
        switch arguments.values.dropFirst().first {
        case "identity":
            return await identity(arguments)
        case "listen":
            return await listen(arguments)
        case "dial":
            return await dial(arguments)
        case "simulate":
            return await simulate()
        default:
            FileHandle.standardError.write(Data("Unknown command.\n\(help)\n".utf8))
            return 2
        }
    }

    static func identity(_ arguments: DemoArguments) async -> Int {
        do {
            let node = try await loadIdentity(arguments)
            print(node.publicIdentity.peerID.hex)
            print("backend \(node.backend.rawValue)")
            return 0
        } catch {
            FileHandle.standardError.write(Data("\(error)\n  p2p-demo identity --identity-file .trellis-identity --software\n".utf8))
            return 1
        }
    }

    static func listen(_ arguments: DemoArguments) async -> Int {
        guard let port = UInt16(arguments.option("port") ?? "") else {
            FileHandle.standardError.write(Data("Missing --port.\n  p2p-demo listen --port 9443 --relay-host 203.0.113.10 --relay-port 4433\n".utf8))
            return 2
        }
        if arguments.flag("dry-run") {
            print("dry-run listen \(port)")
            return 0
        }
        do {
            let identity = try await loadIdentity(arguments)
            let localNetwork = !arguments.flag("no-local-network")
            let connector = SystemConnector(
                identity: identity,
                relay: relay(arguments),
                port: port,
                serviceType: try serviceType(arguments),
                browseLocalNetwork: localNetwork,
                advertiseLocalNetwork: localNetwork
            )
            let node = P2PNode(identity: identity, connector: connector)
            await node.register(protocolID: "trellis.chat", as: Chat.self) { peer, message in
                print("from \(peer.hex) \(message.text)")
            }
            try await node.listen()
            print("peer \(await node.peerID.hex)")
            let publishing = node
            Task {
                if let record = try? await publishing.currentAddressRecord() {
                    print("record \(record.text())")
                }
            }
            for await event in await node.subscribe() {
                print(describe(event))
            }
            return 0
        } catch {
            FileHandle.standardError.write(Data("\(error)\n".utf8))
            return 1
        }
    }

    static func dial(_ arguments: DemoArguments) async -> Int {
        guard let hex = arguments.option("peer") else {
            FileHandle.standardError.write(Data("Missing --peer.\n  p2p-demo dial --peer <64-hex> --message hello --relay-host 203.0.113.10 --relay-port 4433\n".utf8))
            return 2
        }
        let text = arguments.option("message") ?? "hello"
        if arguments.flag("dry-run") {
            print("dry-run dial \(hex)")
            return 0
        }
        do {
            let remote = try PeerID(hex: hex)
            let identity = try await loadIdentity(arguments)
            let localNetwork = !arguments.flag("no-local-network")
            let connector = SystemConnector(
                identity: identity,
                relay: relay(arguments),
                port: 0,
                serviceType: try serviceType(arguments),
                browseLocalNetwork: localNetwork,
                advertiseLocalNetwork: localNetwork
            )
            if let address = arguments.option("address") {
                await connector.addCandidate(Candidate(path: .lan, address: try SocketAddress.parse(address)), for: remote)
            }
            let node = P2PNode(identity: identity, connector: connector)
            if let encoded = arguments.option("record") {
                let record = try SignedAddressRecord.parse(encoded)
                guard await node.ingestRecord(record) else {
                    throw P2PError.authenticationFailed("address record was rejected")
                }
            }
            let session = try await node.dial(remote)
            try await session.send(Chat(text: text), protocolID: "trellis.chat")
            print("peer \(await node.peerID.hex)")
            print("path \(await session.path.rawValue)")
            print("sent \(text)")
            return 0
        } catch {
            FileHandle.standardError.write(Data("\(error)\n".utf8))
            return 1
        }
    }

    static func simulate() async -> Int {
        do {
            let report = try await ConnectivityLab.run()
            print("relayDelivered \(report.relayDelivered)")
            print("relaySawPlaintext \(report.relaySawPlaintext)")
            print("fullConePunched \(report.fullConePunched)")
            print("symmetricPunched \(report.symmetricPunched)")
            print("directUpgraded \(report.directUpgraded)")
            let ok = report.relayDelivered && !report.relaySawPlaintext && report.fullConePunched && !report.symmetricPunched && report.directUpgraded
            return ok ? 0 : 1
        } catch {
            FileHandle.standardError.write(Data("\(error)\n".utf8))
            return 1
        }
    }

    static func serviceType(_ arguments: DemoArguments) throws -> BonjourServiceType {
        guard let value = arguments.option("service-type") else { return .trellis }
        return try BonjourServiceType(parsing: value)
    }

    static func relay(_ arguments: DemoArguments) -> SocketAddress? {
        guard let host = arguments.option("relay-host") else { return nil }
        let port = UInt16(arguments.option("relay-port") ?? "4433") ?? 4433
        return SocketAddress(host: host, port: port)
    }

    static func loadIdentity(_ arguments: DemoArguments) async throws -> any NodeIdentity {
        let software = arguments.flag("software")
        if let path = arguments.option("identity-file") {
            let url = URL(fileURLWithPath: path)
            return try await NodeIdentityFactory.loadOrCreate(
                keychain: FileKeychain(url: url),
                preferSecureEnclave: !software,
                hybridP256: arguments.flag("hybrid")
            )
        }
        return try await NodeIdentityFactory.loadOrCreate(
            keychain: SystemKeychain(service: "com.swift-trellis.demo"),
            preferSecureEnclave: !software,
            hybridP256: arguments.flag("hybrid")
        )
    }

    static func describe(_ event: NodeEvent) -> String {
        switch event {
        case .listening(let port):
            return "listening \(port)"
        case .discovered(let peer):
            return "discovered \(peer.hex)"
        case .connected(let peer, let path):
            return "connected \(peer.hex) \(path.rawValue)"
        case .pathChanged(let peer, let path):
            return "path \(peer.hex) \(path.rawValue)"
        case .disconnected(let peer, let end):
            return "disconnected \(peer.hex) \(end)"
        case .reconnecting(let peer, let attempt):
            return "reconnecting \(peer.hex) \(attempt)"
        case .handshakeFailed(let peer, let error):
            return "handshake failed \(peer?.hex ?? "-") \(error)"
        case .relayAvailable(let address):
            return "relay available \(address)"
        case .relayUnavailable(let error):
            return "relay unavailable \(error)"
        case .admissionRequested(let peer):
            return "admission \(peer.hex)"
        case .pathUpgradeFailed(let peer):
            return "upgrade failed \(peer.hex)"
        case .messageDropped(let peer, let protocolID):
            return "dropped \(peer.hex) \(protocolID)"
        case .unhandled(let peer, let protocolID):
            return "unhandled \(peer.hex) \(protocolID)"
        case .lifecycle(let signal):
            return "lifecycle \(signal)"
        }
    }

    static let help = """
    p2p-demo — dial a Trellis peer or simulate NAT traversal

    Usage:
      p2p-demo identity [--software] [--hybrid] [--identity-file <path>]
      p2p-demo listen --port <port> [--service-type <_name._udp>] [--relay-host <host> --relay-port <port>] [--identity-file <path>] [--software] [--hybrid] [--dry-run]
      p2p-demo dial --peer <64-hex> [--record <base64>] [--address <host:port>] [--service-type <_name._udp>] [--relay-host <host> --relay-port <port>] [--message <text>] [--identity-file <path>] [--software] [--hybrid] [--dry-run]
      p2p-demo simulate
      p2p-demo --help

    listen advertises the node on the local network and over peer-to-peer Wi-Fi. The Bonjour type defaults to _trellis._udp; an app lists the same string in NSBonjourServices. dial races a direct path with the relay. --record is the signed address record printed by listen. The relay's UDP reflector defaults to the same host on port 3478.

    Options:
      --software       Use CryptoKit instead of the Secure Enclave
      --hybrid         Also keep a Secure Enclave or CryptoKit P-256 signing key
      --identity-file  Persist the identity in a file instead of the Keychain
      --dry-run        Print the action and exit
      --service-type   Bonjour type to advertise and browse (default: _trellis._udp)
      --no-local-network  Do not browse or advertise on the local network
      --record         Signed address record from the remote listen command
      --address        Direct host:port to try before the relay
      --message        Text sent on trellis.chat (default: hello)

    Examples:
      p2p-demo identity --software --identity-file .trellis-identity
      p2p-demo listen --port 9443 --relay-host 203.0.113.10 --relay-port 4433 --identity-file .trellis-identity
      p2p-demo dial --peer <64-hex> --relay-host 203.0.113.10 --relay-port 4433 --message hello --identity-file .trellis-identity
      p2p-demo simulate
    """
}

struct Chat: Codable, Sendable {
    var text: String
}

struct FileKeychain: KeychainStoring {
    var url: URL

    func save(account: String, data: Data) async throws {
        try data.write(to: url, options: .atomic)
    }

    func load(account: String) async throws -> Data? {
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        return try Data(contentsOf: url)
    }

    func delete(account: String) async throws {
        try? FileManager.default.removeItem(at: url)
    }
}

struct DemoArguments {
    var values: [String]
    init(_ values: [String]) { self.values = values }
    func flag(_ name: String) -> Bool { values.contains("--\(name)") }
    func option(_ name: String) -> String? {
        guard let index = values.firstIndex(of: "--\(name)"), values.indices.contains(values.index(after: index)) else {
            return nil
        }
        let value = values[values.index(after: index)]
        return value.hasPrefix("--") ? nil : value
    }
}
