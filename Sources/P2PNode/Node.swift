import Foundation
import P2PCore
import P2PCrypto
import P2PDiscovery
import P2PTransport
import P2PTraversal

public enum NodeEvent: Sendable, Equatable {
    case listening(UInt16)
    case connected(PeerID, PathKind)
    case pathChanged(PeerID, PathKind)
    case disconnected(PeerID, String)
    case lifecycle(LifecycleSignal)
}

public enum ProtocolFrame {
    public static func encode(protocolID: String, body: Data) -> Data {
        var writer = ByteWriter()
        writer.len16(Data(protocolID.utf8))
        writer.len32(body)
        return writer.data
    }

    public static func decode(_ data: Data) throws -> (protocolID: String, body: Data) {
        var reader = ByteReader(data)
        let name = String(decoding: try reader.len16(), as: UTF8.self)
        let body = try reader.len32()
        guard !name.isEmpty else { throw P2PError.malformedMessage("missing protocol id") }
        return (name, body)
    }
}

public actor PeerSession {
    public let peer: PeerID
    public private(set) var path: PathKind
    private var app: SealedChannel
    private var link: any MultiplexedLink
    private var lastActivity = ContinuousClock.now
    private var generation = 0

    init(peer: PeerID, path: PathKind, app: SealedChannel, link: any MultiplexedLink) {
        self.peer = peer
        self.path = path
        self.app = app
        self.link = link
    }

    public func send<Message: Codable & Sendable>(_ message: Message, protocolID: String) async throws {
        let body = try JSONEncoder().encode(message)
        try await app.send(ProtocolFrame.encode(protocolID: protocolID, body: body))
        lastActivity = .now
    }

    public func close() async {
        generation += 1
        await app.close()
        await link.close()
    }

    func receiveFrame() async throws -> (protocolID: String, body: Data) {
        let token = generation
        do {
            let data = try await app.receive()
            lastActivity = .now
            return try ProtocolFrame.decode(data)
        } catch {
            if generation != token {
                return try await receiveFrame()
            }
            throw error
        }
    }

    func idle(for limit: Duration) -> Bool {
        ContinuousClock.now - lastActivity > limit
    }

    func replace(app: SealedChannel, link: any MultiplexedLink, path: PathKind) async {
        let previous = self.app
        let previousLink = self.link
        self.app = app
        self.link = link
        self.path = path
        generation += 1
        lastActivity = .now
        await previous.close()
        await previousLink.close()
    }

    func takeApp() -> SealedChannel { app }
}

public actor P2PNode {
    public let identity: any NodeIdentity
    public let events: AsyncStream<NodeEvent>
    private let eventsContinuation: AsyncStream<NodeEvent>.Continuation
    private let connector: any NodeConnector
    private let trust: any TrustPolicy
    private let limits: ResourceLimits
    private let policy: HandshakePolicy
    private var sessions: [PeerID: PeerSession] = [:]
    private var handlers: [String: @Sendable (PeerID, Data) async -> Void] = [:]
    private var directory: [PeerID: [Candidate]] = [:]
    private var suspended = false
    private var acceptTask: Task<Void, Never>?
    private var relayTask: Task<Void, Never>?
    private var idleTasks: [PeerID: Task<Void, Never>] = [:]
    private var upgradeTasks: [PeerID: Task<Void, Never>] = [:]

    public init(
        identity: any NodeIdentity,
        connector: any NodeConnector,
        trust: any TrustPolicy = AllowAuthenticatedPeers(),
        limits: ResourceLimits = .default,
        policy: HandshakePolicy = HandshakePolicy()
    ) {
        self.identity = identity
        self.connector = connector
        self.trust = trust
        self.limits = limits
        self.policy = policy
        let pair = AsyncStream.makeStream(of: NodeEvent.self, bufferingPolicy: .bufferingNewest(64))
        self.events = pair.stream
        self.eventsContinuation = pair.continuation
    }

    public var peerID: PeerID { identity.publicIdentity.peerID }
    public var isSuspended: Bool { suspended }

    public func listen() async throws {
        let listener = try await connector.listen()
        eventsContinuation.yield(.listening(await listener.port))
        acceptTask = Task {
            while !Task.isCancelled {
                do {
                    let link = try await listener.accept()
                    await self.accept(link)
                } catch {
                    return
                }
            }
        }
        relayTask = Task {
            for await link in await self.connector.relayIncoming() {
                await self.accept(link)
            }
        }
    }

    public func dial(_ peer: PeerID) async throws -> PeerSession {
        if let existing = sessions[peer] { return existing }
        guard sessions.count < limits.maxConnections else {
            throw P2PError.resourceLimit("connection limit \(limits.maxConnections)")
        }
        var candidates = mergedCandidates(peer)
        candidates.append(contentsOf: await connector.candidates(for: peer))
        candidates.sort { $0.priority > $1.priority }
        var lastError: Error = P2PError.relayUnavailable("no path to \(peer.hex)")
        for candidate in candidates where candidate.path != .relay {
            do {
                let link = try await connector.connect(peer: peer, candidate: candidate)
                let session = try await establish(link, role: .initiator, expected: peer)
                return await adopt(session)
            } catch {
                lastError = error
            }
        }
        if candidates.contains(where: { $0.path == .relay }) {
            let link = try await connector.openRelay(to: peer)
            let session = try await establish(link, role: .initiator, expected: peer)
            let adopted = await adopt(session)
            await watchUpgrade(adopted)
            return adopted
        }
        throw lastError
    }

    public func remember(_ peer: PeerID, candidates: [Candidate]) {
        var existing = directory[peer] ?? []
        for candidate in candidates where !existing.contains(candidate) {
            existing.append(candidate)
        }
        directory[peer] = existing
    }

    public func ingest(_ discovered: DiscoveredPeer) {
        remember(discovered.peer, candidates: discovered.candidates)
    }

    public func register<Message: Codable & Sendable>(
        protocolID: String,
        as type: Message.Type = Message.self,
        _ handler: @escaping @Sendable (PeerID, Message) async -> Void
    ) {
        handlers[protocolID] = { peer, data in
            guard let message = try? JSONDecoder().decode(Message.self, from: data) else { return }
            await handler(peer, message)
        }
    }

    public func handle(_ signal: LifecycleSignal) async {
        suspended = signal == .willBackground || signal == .willSleep
        eventsContinuation.yield(.lifecycle(signal))
        if !suspended {
            for session in sessions.values {
                await watchUpgrade(session)
            }
        }
    }

    public func shutdown() async {
        acceptTask?.cancel()
        relayTask?.cancel()
        for task in idleTasks.values { task.cancel() }
        for task in upgradeTasks.values { task.cancel() }
        for session in sessions.values {
            await session.close()
        }
        sessions.removeAll()
        eventsContinuation.finish()
    }

    private func mergedCandidates(_ peer: PeerID) -> [Candidate] {
        directory[peer] ?? []
    }

    private func accept(_ link: any MultiplexedLink) async {
        guard sessions.count < limits.maxConnections else {
            await link.close()
            return
        }
        do {
            let session = try await establish(link, role: .responder, expected: nil)
            _ = await adopt(session)
            if await session.path == .relay {
                await watchUpgrade(session)
            }
        } catch {
            await link.close()
        }
    }

    private func establish(_ link: any MultiplexedLink, role: DirectionRole, expected: PeerID?) async throws -> PeerSession {
        try HybridTransportPolicy.validate(await link.negotiation())
        let binding = try await link.channelBinding()
        let handshakeChannel: any MessageChannel
        if role == .initiator {
            handshakeChannel = try await link.openStream(.bidirectional)
        } else {
            handshakeChannel = try await link.nextInbound().channel
        }
        let identity = self.identity
        let policy = self.policy
        let trust = self.trust
        let result = try await withTimeout(limits.handshakeTimeout) {
            try await Handshaker(
                identity: identity,
                policy: policy,
                trust: trust,
                channelBinding: binding
            ).run(over: handshakeChannel, role: role)
        }
        if let expected, result.peer.peerID != expected {
            throw P2PError.peerIDMismatch
        }
        let sealed = SealedChannel(
            raw: handshakeChannel,
            sendKey: role.sendKey(result.keys),
            receiveKey: role.receiveKey(result.keys)
        )
        return PeerSession(peer: result.peer.peerID, path: await link.path().kind, app: sealed, link: link)
    }

    private func adopt(_ session: PeerSession) async -> PeerSession {
        let peer = await session.peer
        sessions[peer] = session
        eventsContinuation.yield(.connected(peer, await session.path))
        startReader(session)
        await watchIdle(session)
        return session
    }

    private func startReader(_ session: PeerSession) {
        Task {
            let peer = await session.peer
            while !Task.isCancelled {
                do {
                    let frame = try await session.receiveFrame()
                    if let handler = await self.handlers[frame.protocolID] {
                        await handler(peer, frame.body)
                    }
                } catch is CancellationError {
                    return
                } catch {
                    await self.drop(peer, reason: String(describing: error))
                    return
                }
            }
        }
    }

    private func watchIdle(_ session: PeerSession) async {
        let peer = await session.peer
        idleTasks[peer]?.cancel()
        idleTasks[peer] = Task {
            while !Task.isCancelled {
                try? await Task.sleep(for: self.limits.idleTimeout)
                guard let current = await self.sessions[peer] else { return }
                if await current.idle(for: self.limits.idleTimeout) {
                    await current.close()
                    await self.drop(peer, reason: P2PError.idleTimeout.description)
                    return
                }
            }
        }
    }

    private func watchUpgrade(_ session: PeerSession) async {
        let peer = await session.peer
        upgradeTasks[peer]?.cancel()
        upgradeTasks[peer] = Task {
            while !Task.isCancelled {
                try? await Task.sleep(for: self.limits.upgradeInterval)
                await self.tryUpgrade(peer)
            }
        }
    }

    private func tryUpgrade(_ peer: PeerID) async {
        guard !suspended, let session = sessions[peer] else { return }
        guard await session.path == .relay else { return }
        let candidates = (directory[peer] ?? []).sorted { $0.priority > $1.priority }
        for candidate in candidates where candidate.path != .relay {
            guard let link = try? await connector.connect(peer: peer, candidate: candidate) else { continue }
            guard let upgraded = try? await establish(link, role: .initiator, expected: peer) else {
                await link.close()
                continue
            }
            await session.replace(app: upgraded.takeApp(), link: link, path: await link.path().kind)
            eventsContinuation.yield(.pathChanged(peer, await session.path))
            return
        }
    }

    private func drop(_ peer: PeerID, reason: String) {
        sessions[peer] = nil
        idleTasks[peer]?.cancel()
        upgradeTasks[peer]?.cancel()
        eventsContinuation.yield(.disconnected(peer, reason))
    }
}

private func withTimeout<T: Sendable>(
    _ timeout: Duration,
    _ body: @escaping @Sendable () async throws -> T
) async throws -> T {
    try await withThrowingTaskGroup(of: T.self) { group in
        group.addTask { try await body() }
        group.addTask {
            try await Task.sleep(for: timeout)
            throw P2PError.handshakeTimeout
        }
        guard let value = try await group.next() else {
            throw P2PError.handshakeTimeout
        }
        group.cancelAll()
        return value
    }
}
