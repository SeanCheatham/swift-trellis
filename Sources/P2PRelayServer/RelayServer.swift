import Foundation
import P2PCore
import P2PCrypto
import P2PTraversal

/// Forwards opaque circuit bytes. It never decrypts them.
public actor RelayServer {
    private struct Circuit {
        var ends: (PeerID, PeerID)
        var opened: ContinuousClock.Instant
    }

    private let limits: RelayLimits
    private var clients: [PeerID: any MessageChannel] = [:]
    private var dialers: [Data: any MessageChannel] = [:]
    private var peers: [Data: Circuit] = [:]
    public private(set) var forwardedPayloads: [Data] = []
    public private(set) var recordPayloads = false
    private let maxRecordedPayloads = 64

    public func setRecordsPayloads(_ enabled: Bool) {
        recordPayloads = enabled
    }

    public init(limits: RelayLimits = .default) {
        self.limits = limits
    }

    public var clientCount: Int { clients.count }
    public var circuitCount: Int { peers.count }

    public func attach(_ channel: any MessageChannel, binding: Data, observed: SocketAddress? = nil) {
        Task { await self.read(channel, binding: binding, observed: observed) }
    }

    public func stop() {
        clients.removeAll()
        dialers.removeAll()
        peers.removeAll()
    }

    private func read(_ channel: any MessageChannel, binding: Data, observed: SocketAddress?) async {
        var local: PeerID?
        while true {
            let bytes: Data
            do {
                bytes = try await Self.receive(channel, idle: limits.idleTimeout)
            } catch {
                if let local {
                    if await forget(local, channel: channel, notify: true) {
                        TrellisLog.relay.info("relay drop \(TrellisLog.prefix(local), privacy: .public)")
                    }
                }
                await channel.close()
                return
            }
            guard let frame = try? RelayFrame.decode(bytes) else { continue }
            switch frame {
            case .register(let registration):
                guard registration.verify(binding: binding) else {
                    try? await channel.send(RelayFrame.error("registration rejected").encode())
                    continue
                }
                let peer = registration.identity.peerID
                if clients[peer] == nil, clients.count >= limits.maxClients {
                    try? await channel.send(RelayFrame.error("client limit").encode())
                    continue
                }
                local = peer
                clients[peer] = channel
                TrellisLog.relay.info("relay register \(TrellisLog.prefix(peer), privacy: .public)")
                try? await channel.send(RelayFrame.registered(observed: observed).encode())
            case .dial(let remote):
                guard let local else { continue }
                guard let target = clients[remote] else {
                    try? await channel.send(RelayFrame.error("peer offline").encode())
                    continue
                }
                await expireCircuits()
                let mine = circuits(for: local)
                if mine >= limits.maxCircuitsPerClient || peers.count >= limits.maxCircuits {
                    try? await channel.send(RelayFrame.error("circuit limit").encode())
                    continue
                }
                let circuit = SystemRandom.bytes(16)
                dialers[circuit] = channel
                peers[circuit] = Circuit(ends: (local, remote), opened: .now)
                try? await target.send(RelayFrame.incoming(from: local, circuit: circuit).encode())
            case .accept(let circuit):
                guard dialers[circuit] != nil, peers[circuit] != nil else { continue }
                guard let dialer = dialers[circuit] else { continue }
                try? await dialer.send(RelayFrame.accept(circuit).encode())
            case .reject(let circuit):
                guard let dialer = dialers.removeValue(forKey: circuit) else { continue }
                peers[circuit] = nil
                try? await dialer.send(RelayFrame.reject(circuit).encode())
            case .data(let circuit, let payload):
                guard payload.count <= limits.maxPayloadBytes else {
                    await closeCircuit(circuit)
                    continue
                }
                guard let entry = peers[circuit], let local else {
                    try? await channel.send(RelayFrame.close(circuit).encode())
                    continue
                }
                if ContinuousClock.now - entry.opened > limits.circuitLifetime {
                    await closeCircuit(circuit)
                    continue
                }
                let other = entry.ends.0 == local ? entry.ends.1 : entry.ends.0
                if recordPayloads {
                    if forwardedPayloads.count >= maxRecordedPayloads { forwardedPayloads.removeFirst() }
                    forwardedPayloads.append(payload)
                }
                guard let target = clients[other] else { continue }
                try? await target.send(RelayFrame.data(circuit: circuit, payload: payload).encode())
            case .close(let circuit):
                guard let local else { continue }
                removeCircuit(circuit, notify: local)
            case .ping:
                await expireCircuits()
                try? await channel.send(RelayFrame.pong.encode())
            case .registered, .incoming, .pong, .error:
                break
            }
        }
    }

    private func circuits(for peer: PeerID) -> Int {
        peers.values.filter { $0.ends.0 == peer || $0.ends.1 == peer }.count
    }

    private func expireCircuits() async {
        let stale = peers.filter { ContinuousClock.now - $0.value.opened > limits.circuitLifetime }.map(\.key)
        for circuit in stale {
            await closeCircuit(circuit)
        }
    }

    private func closeCircuit(_ circuit: Data) async {
        guard let entry = peers.removeValue(forKey: circuit) else {
            dialers[circuit] = nil
            return
        }
        dialers[circuit] = nil
        try? await clients[entry.ends.0]?.send(RelayFrame.close(circuit).encode())
        try? await clients[entry.ends.1]?.send(RelayFrame.close(circuit).encode())
    }

    private func removeCircuit(_ circuit: Data, notify peer: PeerID) {
        guard let entry = peers.removeValue(forKey: circuit) else {
            dialers[circuit] = nil
            return
        }
        dialers[circuit] = nil
        let other = entry.ends.0 == peer ? entry.ends.1 : entry.ends.0
        let target = clients[other]
        Task { try? await target?.send(RelayFrame.close(circuit).encode()) }
    }

    private func forget(_ peer: PeerID, channel: any MessageChannel, notify: Bool) async -> Bool {
        guard let stored = clients[peer], Self.sameChannel(stored, channel) else { return false }
        clients[peer] = nil
        let owned = peers.compactMap { circuit, entry -> Data? in
            entry.ends.0 == peer || entry.ends.1 == peer ? circuit : nil
        }
        for circuit in owned {
            guard let entry = peers.removeValue(forKey: circuit) else { continue }
            dialers[circuit] = nil
            guard notify else { continue }
            let other = entry.ends.0 == peer ? entry.ends.1 : entry.ends.0
            try? await clients[other]?.send(RelayFrame.close(circuit).encode())
        }
        return true
    }

    private static func sameChannel(_ lhs: any MessageChannel, _ rhs: any MessageChannel) -> Bool {
        (lhs as AnyObject) === (rhs as AnyObject)
    }

    private static func receive(_ channel: any MessageChannel, idle: Duration) async throws -> Data {
        let limit = idle > .zero ? idle : .seconds(45)
        return try await withThrowingTaskGroup(of: Data.self) { group in
            group.addTask { try await channel.receive() }
            group.addTask {
                try await Task.sleep(for: limit)
                throw P2PError.idleTimeout
            }
            guard let value = try await group.next() else { throw P2PError.idleTimeout }
            group.cancelAll()
            return value
        }
    }
}

