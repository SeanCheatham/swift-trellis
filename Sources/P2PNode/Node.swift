import Foundation
import P2PCore
import P2PCrypto
import P2PDiscovery
import P2PTransport
import P2PTraversal

public enum NodeEvent: Sendable, Equatable {
    case listening(UInt16)
    case discovered(PeerID)
    case connected(PeerID, PathKind)
    case pathChanged(PeerID, PathKind)
    case disconnected(PeerID, String)
    case messageDropped(PeerID, String)
    case lifecycle(LifecycleSignal)
}

public enum TrellisProtocol {
    public static let candidates = "trellis.candidates"
    public static let keepalive = "trellis.keepalive"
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
    private var bandwidthQuota = Int.max
    private var bytesSent = 0
    private var windowStart = ContinuousClock.now

    init(peer: PeerID, path: PathKind, app: SealedChannel, link: any MultiplexedLink) {
        self.peer = peer
        self.path = path
        self.app = app
        self.link = link
    }

    public func send<Message: Codable & Sendable>(_ message: Message, protocolID: String) async throws {
        try await transmit(try JSONEncoder().encode(message), protocolID: protocolID, metered: true)
    }

    public func send(_ body: Data, protocolID: String) async throws {
        try await transmit(body, protocolID: protocolID, metered: true)
    }

    func transmit(_ body: Data, protocolID: String, metered: Bool) async throws {
        let token = generation
        do {
            try await transmitOnce(body, protocolID: protocolID, metered: metered)
        } catch {
            if generation != token {
                return try await transmit(body, protocolID: protocolID, metered: metered)
            }
            throw error
        }
    }

    private func transmitOnce(_ body: Data, protocolID: String, metered: Bool) async throws {
        let frame = ProtocolFrame.encode(protocolID: protocolID, body: body)
        if metered, bandwidthQuota != Int.max {
            let now = ContinuousClock.now
            if now - windowStart >= .seconds(1) {
                bytesSent = 0
                windowStart = now
            }
            guard frame.count <= bandwidthQuota, bytesSent <= bandwidthQuota - frame.count else {
                throw P2PError.resourceLimit("bandwidth quota")
            }
            bytesSent += frame.count
        }
        do {
            try await app.send(frame)
        } catch {
            if metered, bandwidthQuota != Int.max {
                bytesSent = max(0, bytesSent - frame.count)
            }
            throw error
        }
        lastActivity = .now
    }

    func setBandwidthQuota(_ quota: Int) {
        bandwidthQuota = max(quota, 0)
        bytesSent = 0
        windowStart = .now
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
    private let trust: any IdentityTrustPolicy
    private let limits: ResourceLimits
    private let policy: HandshakePolicy
    private let peering: PeeringPolicy
    private var sessions: [PeerID: PeerSession] = [:]
    private var identities: [PeerID: PeerPublicIdentity] = [:]
    private var assessments: [PeerID: TrustAssessment] = [:]
    private var addresses: [PeerID: SocketAddress] = [:]
    private var admissionOrder: [PeerID: Int] = [:]
    private var admissionCounter = 0
    private var assignments: [PeerID: RoleAssignment] = [:]
    private var handlers: [String: @Sendable (PeerID, Data) async -> Void] = [:]
    private var directory: [PeerID: [Candidate]] = [:]
    private var suspended = false
    private var listening = false
    private var acceptTask: Task<Void, Never>?
    private var relayTask: Task<Void, Never>?
    private var auxiliaryTasks: [Task<Void, Never>] = []
    private var idleTasks: [PeerID: Task<Void, Never>] = [:]
    private var upgradeTasks: [PeerID: Task<Void, Never>] = [:]

    public init(
        identity: any NodeIdentity,
        connector: any NodeConnector,
        trust: any IdentityTrustPolicy = AllowAuthenticatedPeers(),
        limits: ResourceLimits = .default,
        policy: HandshakePolicy = HandshakePolicy(),
        peering: PeeringPolicy = .default
    ) {
        self.identity = identity
        self.connector = connector
        self.trust = trust
        self.limits = limits
        self.policy = policy
        self.peering = peering
        let pair = AsyncStream.makeStream(of: NodeEvent.self, bufferingPolicy: .bufferingNewest(64))
        self.events = pair.stream
        self.eventsContinuation = pair.continuation
    }

    private func startWatchers() {
        guard auxiliaryTasks.isEmpty else { return }
        auxiliaryTasks = [
            Task { await self.watchDiscovery() },
            Task { await self.watchInitiated() },
        ]
    }

    public var peerID: PeerID { identity.publicIdentity.peerID }
    public var isSuspended: Bool { suspended }

    public func session(for peer: PeerID) -> PeerSession? { sessions[peer] }

    public func connectedPeers() -> [PeerID] {
        sessions.keys.sorted { $0.hex < $1.hex }
    }

    public func peerIdentity(_ peer: PeerID) -> PeerPublicIdentity? { identities[peer] }

    public func listen() async throws {
        startWatchers()
        if listening { return }
        let listener = try await connector.listen()
        listening = true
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
        startWatchers()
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
                do {
                    let (session, assessment, remote) = try await establish(link, role: .initiator, expected: peer)
                    return await adopt(session, assessment: assessment, identity: remote, address: candidate.address)
                } catch {
                    await link.close()
                    throw error
                }
            } catch {
                lastError = error
            }
        }
        if candidates.contains(where: { $0.path == .relay }) {
            let link = try await connector.openRelay(to: peer)
            let (session, assessment, remote) = try await establish(link, role: .initiator, expected: peer)
            let adopted = await adopt(session, assessment: assessment, identity: remote, address: nil)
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

    /// Peer exchange is a high-leverage role. Peers without it cannot fill the directory.
    public func ingestPeerExchange(_ exchange: PeerExchange, from peer: PeerID) -> Int {
        guard assignments[peer]?.roles.contains(.peerExchange) == true else { return 0 }
        for advertisement in exchange.peers {
            remember(advertisement.peer, candidates: advertisement.candidates)
        }
        return exchange.peers.count
    }

    public func rememberedCandidates(for peer: PeerID) -> [Candidate] {
        directory[peer] ?? []
    }

    public func roles(of peer: PeerID) -> PeerRoles {
        assignments[peer]?.roles ?? []
    }

    public func relayPriority(of peer: PeerID) -> Int {
        assignments[peer]?.relayPriority ?? 0
    }

    public func bandwidthQuota(of peer: PeerID) -> Int {
        assignments[peer]?.bandwidthQuota ?? 0
    }

    public func trustTier(of peer: PeerID) -> TrustTier? {
        assessments[peer]?.tier
    }

    public func routingPeers() -> [PeerID] {
        assignments.compactMap { peer, assignment in
            assignment.roles.contains(.routingSlot) ? peer : nil
        }.sorted { $0.hex < $1.hex }
    }

    public func noteRemoteAddress(_ address: SocketAddress, for peer: PeerID) async {
        addresses[peer] = address
        reassign()
        await applyQuotas()
    }

    /// Re-reads the trust policy after new epoch proofs or a cache refresh.
    public func refreshTrust(_ identity: PeerPublicIdentity) async {
        guard sessions[identity.peerID] != nil else { return }
        assessments[identity.peerID] = await trust.assessment(for: identity)
        reassign()
        await applyQuotas()
    }

    public func register<Message: Codable & Sendable>(
        protocolID: String,
        as type: Message.Type = Message.self,
        _ handler: @escaping @Sendable (PeerID, Message) async -> Void
    ) {
        let continuation = eventsContinuation
        handlers[protocolID] = { peer, data in
            do {
                let message = try JSONDecoder().decode(Message.self, from: data)
                await handler(peer, message)
            } catch {
                continuation.yield(.messageDropped(peer, protocolID))
            }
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
        listening = false
        acceptTask?.cancel()
        relayTask?.cancel()
        for task in auxiliaryTasks { task.cancel() }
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

    private func watchDiscovery() async {
        for await found in await connector.discoveries() {
            let previous = directory[found.peer]
            remember(found.peer, candidates: found.candidates)
            if directory[found.peer] != previous {
                eventsContinuation.yield(.discovered(found.peer))
            }
        }
    }

    private func watchInitiated() async {
        for await link in await connector.initiatedConnections() {
            await accept(link, role: .initiator)
        }
    }

    private func accept(_ link: any MultiplexedLink, role: DirectionRole = .responder) async {
        let atLimit = sessions.count >= limits.maxConnections
        do {
            let (session, assessment, remote) = try await establish(link, role: role, expected: nil)
            let peer = await session.peer
            if atLimit, sessions[peer] == nil {
                await session.close()
                return
            }
            _ = await adopt(session, assessment: assessment, identity: remote, address: nil)
            if await session.path == .relay {
                await watchUpgrade(session)
            }
        } catch {
            await link.close()
        }
    }

    private func establish(_ link: any MultiplexedLink, role: DirectionRole, expected: PeerID?) async throws -> (PeerSession, TrustAssessment, PeerPublicIdentity) {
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
        let session = PeerSession(peer: result.peer.peerID, path: await link.path().kind, app: sealed, link: link)
        let assessment = await trust.assessment(for: result.peer)
        return (session, assessment, result.peer)
    }

    private func adopt(
        _ session: PeerSession,
        assessment: TrustAssessment,
        identity: PeerPublicIdentity,
        address: SocketAddress?
    ) async -> PeerSession {
        let peer = await session.peer
        let previous = sessions[peer]
        let replaced = previous != nil && previous !== session
        sessions[peer] = session
        identities[peer] = identity
        assessments[peer] = assessment
        if let address {
            addresses[peer] = address
        }
        if admissionOrder[peer] == nil {
            admissionCounter += 1
            admissionOrder[peer] = admissionCounter
        }
        reassign()
        await applyQuotas()
        if let previous, replaced {
            await previous.close()
        }
        let path = await session.path
        if path != .relay {
            upgradeTasks[peer]?.cancel()
            upgradeTasks[peer] = nil
        }
        eventsContinuation.yield(replaced ? .pathChanged(peer, path) : .connected(peer, path))
        startReader(session)
        await watchIdle(session)
        Task { await self.publishCandidates(to: session) }
        return session
    }

    private func reassign() {
        let admitted = assessments.map { peer, assessment in
            AdmittedPeer(
                peer: peer,
                assessment: assessment,
                address: addresses[peer],
                admission: admissionOrder[peer] ?? 0
            )
        }
        assignments = peering.assign(admitted)
    }

    private func applyQuotas() async {
        for (peer, session) in sessions {
            let quota = assignments[peer]?.bandwidthQuota ?? peering.basicBandwidthQuota
            await session.setBandwidthQuota(quota)
        }
    }

    private func startReader(_ session: PeerSession) {
        Task {
            let peer = await session.peer
            while !Task.isCancelled {
                do {
                    let frame = try await session.receiveFrame()
                    await self.deliver(peer, frame)
                } catch is CancellationError {
                    return
                } catch {
                    await self.dropIfCurrent(peer, session: session, reason: String(describing: error))
                    return
                }
            }
        }
    }

    private func deliver(_ peer: PeerID, _ frame: (protocolID: String, body: Data)) async {
        if frame.protocolID == TrellisProtocol.keepalive { return }
        if frame.protocolID == TrellisProtocol.candidates {
            ingestRemoteCandidates(peer, frame.body)
            Task { await self.tryUpgrade(peer) }
            return
        }
        if let handler = handlers[frame.protocolID] {
            await handler(peer, frame.body)
        }
    }

    private func publishCandidates(to session: PeerSession) async {
        let advertised = await connector.localCandidates().filter { candidate in
            guard let address = candidate.address, !address.host.isEmpty, address.host.count <= 128 else { return false }
            switch candidate.path {
            case .lan, .serverReflexive, .portMapped, .peerToPeerWiFi, .wifiAware:
                return true
            default:
                return false
            }
        }.prefix(8)
        guard !advertised.isEmpty, let body = try? JSONEncoder().encode(Array(advertised)) else { return }
        try? await session.transmit(body, protocolID: TrellisProtocol.candidates, metered: false)
    }

    private func ingestRemoteCandidates(_ peer: PeerID, _ body: Data) {
        guard let decoded = try? JSONDecoder().decode([Candidate].self, from: body) else { return }
        let usable = decoded.filter { candidate in
            guard let address = candidate.address, !address.host.isEmpty, address.host.count <= 128 else { return false }
            switch candidate.path {
            case .lan, .serverReflexive, .portMapped, .peerToPeerWiFi, .wifiAware:
                return true
            default:
                return false
            }
        }.prefix(8)
        remember(peer, candidates: Array(usable))
    }

    private func watchIdle(_ session: PeerSession) async {
        let peer = await session.peer
        idleTasks[peer]?.cancel()
        let interval = self.limits.idleTimeout / 2
        idleTasks[peer] = Task {
            while !Task.isCancelled {
                try? await Task.sleep(for: interval)
                guard let current = await self.sessions[peer], current === session else { return }
                guard await current.idle(for: interval) else { continue }
                do {
                    try await current.transmit(Data(), protocolID: TrellisProtocol.keepalive, metered: false)
                } catch {
                    await self.dropIfCurrent(peer, session: session, reason: String(describing: error))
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
            guard let (upgraded, _, _) = try? await establish(link, role: .initiator, expected: peer) else {
                await link.close()
                continue
            }
            await session.replace(app: upgraded.takeApp(), link: link, path: await link.path().kind)
            eventsContinuation.yield(.pathChanged(peer, await session.path))
            return
        }
    }

    private func dropIfCurrent(_ peer: PeerID, session: PeerSession, reason: String) async {
        guard sessions[peer] === session else { return }
        await drop(peer, reason: reason)
    }

    private func drop(_ peer: PeerID, reason: String) async {
        sessions[peer] = nil
        identities[peer] = nil
        assessments[peer] = nil
        addresses[peer] = nil
        admissionOrder[peer] = nil
        idleTasks[peer]?.cancel()
        upgradeTasks[peer]?.cancel()
        reassign()
        await applyQuotas()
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
