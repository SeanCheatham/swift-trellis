import P2PNode
import SwiftUI

@main
struct TrellisApp: App {
    var body: some Scene {
        WindowGroup {
            ContentView()
        }
    }
}

struct ContentView: View {
    @State private var model = DemoModel()

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Trellis")
                .font(.title2.bold())
            Text(model.local.isEmpty ? "Identity appears after Start" : model.local)
                .font(.system(.body, design: .monospaced))
                .textSelection(.enabled)
            TextField("Bonjour service", text: $model.serviceType)
            TextField("Relay host", text: $model.relayHost)
            TextField("Relay port", text: $model.relayPort)
            TextField("Remote PeerID", text: $model.remote)
            TextField("Message", text: $model.message)
            HStack {
                Button("Start") { Task { await model.start() } }
                    .disabled(model.node != nil)
                Button("Dial") { Task { await model.dial() } }
                    .disabled(model.remote.isEmpty)
            }
            if !model.discovered.isEmpty {
                Text("Nearby")
                    .font(.headline)
                ForEach(model.discovered, id: \.self) { peer in
                    Button(peer) { model.remote = peer }
                        .font(.system(.caption, design: .monospaced))
                }
            }
            Text(model.status)
                .frame(maxWidth: .infinity, alignment: .leading)
            ScrollView {
                Text(model.log)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .font(.system(.caption, design: .monospaced))
            }
        }
        .padding(20)
        .frame(minWidth: 520, minHeight: 420)
    }
}

@MainActor
@Observable
final class DemoModel {
    var local = ""
    var remote = ""
    var serviceType = BonjourServiceType.trellis.rawValue
    var relayHost = ""
    var relayPort = "4433"
    var message = "hello"
    var status = "Idle"
    var log = ""
    var discovered: [String] = []
    private(set) var node: P2PNode?
    private var connector: SystemConnector?

    func start() async {
        guard node == nil else { return }
        do {
            let identity = try await NodeIdentityFactory.loadOrCreate(
                keychain: SystemKeychain(),
                preferSecureEnclave: true,
                hybridP256: false
            )
            let relay = relayAddress()
            let service = try BonjourServiceType(parsing: serviceType)
            let connector = SystemConnector(identity: identity, relay: relay, port: 9443, serviceType: service)
            let node = P2PNode(identity: identity, connector: connector)
            await node.register(protocolID: "trellis.chat", as: ChatText.self) { _, chat in
                Task { @MainActor in
                    self.log += "received \(chat.text)\n"
                }
            }
            try await node.listen()
            self.node = node
            self.connector = connector
            local = identity.publicIdentity.peerID.hex
            status = "Listening on 9443 (\(identity.backend.rawValue))"
            Task {
                if let record = try? await node.currentAddressRecord() {
                    await MainActor.run { self.log += "record \(record.text())\n" }
                }
            }
            Task {
                for await event in await node.events {
                    let line = Self.describe(event)
                    await MainActor.run {
                        if case .discovered(let peer) = event {
                            let hex = peer.hex
                            if !self.discovered.contains(hex) { self.discovered.append(hex) }
                            if self.remote.isEmpty { self.remote = hex }
                        }
                        self.log += line + "\n"
                    }
                }
            }
        } catch {
            status = String(describing: error)
        }
    }

    func dial() async {
        guard let node else {
            status = "Start this node first"
            return
        }
        do {
            let peer = try PeerID(hex: remote.trimmingCharacters(in: .whitespacesAndNewlines))
            if let connector, let relay = relayAddress() {
                await connector.setRelay(relay)
            }
            let session = try await node.dial(peer)
            try await session.send(ChatText(text: message), protocolID: "trellis.chat")
            status = "Sent on \(await session.path.rawValue)"
        } catch {
            status = String(describing: error)
        }
    }

    private func relayAddress() -> SocketAddress? {
        let host = relayHost.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty, let port = UInt16(relayPort) else { return nil }
        return SocketAddress(host: host, port: port)
    }

    private static func describe(_ event: NodeEvent) -> String {
        switch event {
        case .listening(let port):
            return "listening \(port)"
        case .discovered(let peer):
            return "discovered \(peer.hex)"
        case .connected(let peer, let path):
            return "connected \(peer.hex) \(path.rawValue)"
        case .pathChanged(let peer, let path):
            return "path \(peer.hex) \(path.rawValue)"
        case .disconnected(let peer, let reason):
            return "disconnected \(peer.hex) \(reason)"
        case .messageDropped(let peer, let protocolID):
            return "dropped \(peer.hex) \(protocolID)"
        case .lifecycle(let signal):
            return "lifecycle \(signal)"
        }
    }
}

struct ChatText: Codable, Sendable {
    var text: String
}
