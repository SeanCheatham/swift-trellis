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
    public static let punch = "trellis.punch"
}

private struct PunchFrame: Codable, Sendable {
    var step: UInt8
    var delayMillis: UInt32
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
    private var punchTasks: [PeerID: Task<Void, Never>] = [:]
    private var reconnectTasks: [PeerID: Task<Void, Never>] = [:]
    private var reconnectAttempts: [PeerID: Int] = [:]
    private var reconnectable: Set<PeerID> = []
    private var outboundPeers: Set<PeerID> = []
    private var records: [PeerID: SignedAddressRecord] = [:]
    private var addressSequence: UInt64 = 0
    private var publishedRecord: SignedAddressRecord?
    private var punchWaiters: [PeerID: CheckedContinuation<PunchFrame?, Never>] = [:]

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
                    Task { await self.accept(link) }
                } catch {
                    return
                }
            }
        }
        relayTask = Task {
            for await link in await self.connector.relayIncoming() {
                Task { await self.accept(link) }
            }
        }
    }

    public func dial(_ peer: PeerID) async throws -> PeerSession {
        startWatchers()
        if let existing = sessions[peer] { return existing }
        guard sessions.count < limits.maxConnections else {
            throw P2PError.resourceLimit("connection limit \(limits.maxConnections)")
        }
        outboundPeers.insert(peer)
        var candidates = mergedCandidates(peer)
        candidates.append(contentsOf: await connector.candidates(for: peer))
        candidates.sort { $0.priority > $1.priority }
        let direct = candidates.filter { $0.path != .relay }
        let allowRelay = candidates.contains { $0.path == .relay }
        let selected = try await selectLink(peer, direct: direct, allowRelay: allowRelay)
        do {
            let (session, assessment, remote) = try await establish(selected.link, role: .initiator, expected: peer)
            let adopted = await adopt(session, assessment: assessment, identity: remote, address: selected.address)
            if await adopted.path == .relay {
                await watchUpgrade(adopted)
            }
            reconnectable.remove(peer)
            reconnectAttempts[peer] = nil
            return adopted
        } catch {
            await selected.link.close()
            throw error
        }
    }

    /// Installs a signed address record. Returns false when the signature, expiry, or sequence is rejected.
    @discardableResult
    public func ingestRecord(_ record: SignedAddressRecord) -> Bool {
        install(record)
    }

    public func currentAddressRecord() async throws -> SignedAddressRecord? {
        try await makeAddressRecord()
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
        var accepted = 0
        for advertisement in exchange.peers where install(advertisement.record) {
            accepted += 1
        }
        return accepted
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
            for peer in reconnectable where sessions[peer] == nil {
                scheduleReconnect(peer)
            }
        } else {
            for task in reconnectTasks.values { task.cancel() }
        }
    }

    public func shutdown() async {
        listening = false
        acceptTask?.cancel()
        relayTask?.cancel()
        for task in auxiliaryTasks { task.cancel() }
        for task in idleTasks.values { task.cancel() }
        for task in upgradeTasks.values { task.cancel() }
        for task in punchTasks.values { task.cancel() }
        for task in reconnectTasks.values { task.cancel() }
        for waiter in punchWaiters.values {
            waiter.resume(returning: nil)
        }
        punchWaiters.removeAll()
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

    private func establish(
        _ link: any MultiplexedLink,
        role: DirectionRole,
        expected: PeerID?,
        timeout: Duration? = nil
    ) async throws -> (PeerSession, TrustAssessment, PeerPublicIdentity) {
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
        let result = try await withTimeout(timeout ?? limits.handshakeTimeout) {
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
            punchTasks[peer]?.cancel()
            punchTasks[peer] = nil
        }
        reconnectable.remove(peer)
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
        if frame.protocolID == TrellisProtocol.punch {
            await handlePunch(peer, frame.body)
            return
        }
        if let handler = handlers[frame.protocolID] {
            await handler(peer, frame.body)
        }
    }

    private func publishCandidates(to session: PeerSession) async {
        guard let record = try? await makeAddressRecord(), let body = try? JSONEncoder().encode(record) else { return }
        try? await session.transmit(body, protocolID: TrellisProtocol.candidates, metered: false)
    }

    private func makeAddressRecord() async throws -> SignedAddressRecord? {
        let advertised = await connector.localCandidates().filter(isPublishable)
        let now = UInt64(Date().timeIntervalSince1970)
        if let publishedRecord,
           publishedRecord.candidates == advertised,
           publishedRecord.expiresAt > now + 30 {
            return publishedRecord
        }
        guard !advertised.isEmpty else { return nil }
        addressSequence += 1
        let record = try SignedAddressRecord.sign(
            identity: identity,
            sequence: addressSequence,
            expiresAt: now + SignedAddressRecord.lifetime,
            candidates: advertised
        )
        publishedRecord = record
        return record
    }

    private func isPublishable(_ candidate: Candidate) -> Bool {
        guard let address = candidate.address, !address.host.isEmpty, address.host.count <= 128 else { return false }
        switch candidate.path {
        case .lan, .serverReflexive, .portMapped, .peerToPeerWiFi, .wifiAware:
            return address.reach != .unusable
        default:
            return false
        }
    }

    private func ingestRemoteCandidates(_ peer: PeerID, _ body: Data) {
        guard let record = try? JSONDecoder().decode(SignedAddressRecord.self, from: body) else { return }
        guard record.identity.peerID == peer else {
            _ = install(record)
            return
        }
        _ = install(record)
    }

    @discardableResult
    private func install(_ record: SignedAddressRecord) -> Bool {
        let peer = record.identity.peerID
        guard record.verify() else { return false }
        if let existing = records[peer], record.sequence < existing.sequence { return false }
        records[peer] = record
        var kept = (directory[peer] ?? []).filter { $0.address == nil && $0.serviceName != nil }
        kept.append(contentsOf: record.candidates.filter(isPublishable))
        if kept.isEmpty { kept = record.candidates }
        directory[peer] = kept
        return true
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
        let locals = candidates.filter { $0.address?.reach == .local }
        if await promote(peer, session: session, candidates: locals) { return }
        let publics = candidates.filter { $0.address?.reach == .publicInternet }
        if await promote(peer, session: session, candidates: publics) { return }
        guard outboundPeers.contains(peer), !publics.isEmpty else { return }
        await startPunch(peer)
    }

    private func promote(_ peer: PeerID, session: PeerSession, candidates: [Candidate]) async -> Bool {
        for candidate in candidates where candidate.path != .relay {
            guard let link = try? await withTimeout(limits.directAttempt, {
                try await self.connector.connect(peer: peer, candidate: candidate)
            }) else { continue }
            guard let (upgraded, _, _) = try? await establish(link, role: .initiator, expected: peer, timeout: limits.directAttempt) else {
                await link.close()
                continue
            }
            await session.replace(app: upgraded.takeApp(), link: link, path: await link.path().kind)
            eventsContinuation.yield(.pathChanged(peer, await session.path))
            punchTasks[peer]?.cancel()
            punchTasks[peer] = nil
            return true
        }
        return false
    }

    private func startPunch(_ peer: PeerID) async {
        guard punchTasks[peer] == nil else { return }
        punchTasks[peer] = Task { await self.runPunch(peer) }
    }

    private func runPunch(_ peer: PeerID) async {
        defer { punchTasks[peer] = nil }
        guard sessions[peer] != nil else { return }
        let started = ContinuousClock.now
        guard let reply = await exchangePunch(peer, frame: PunchFrame(step: 1, delayMillis: 0)), reply.step == 1 else { return }
        let elapsed = ContinuousClock.now - started
        let millis = UInt32(min(2_000, max(0, elapsed.components.seconds * 1_000 + elapsed.components.attoseconds / 1_000_000_000_000_000)))
        try? await sessions[peer]?.transmit(punchData(PunchFrame(step: 2, delayMillis: millis)), protocolID: TrellisProtocol.punch, metered: false)
        if millis > 0 { try? await Task.sleep(for: .milliseconds(millis)) }
        guard let session = sessions[peer], await session.path == .relay else { return }
        let publics = (directory[peer] ?? []).filter { $0.address?.reach == .publicInternet }
        _ = await promote(peer, session: session, candidates: publics)
    }

    private func exchangePunch(_ peer: PeerID, frame: PunchFrame) async -> PunchFrame? {
        await withTaskGroup(of: PunchFrame?.self) { group in
            group.addTask {
                await withCheckedContinuation { continuation in
                    Task { await self.armPunch(peer, frame: frame, continuation: continuation) }
                }
            }
            group.addTask {
                try? await Task.sleep(for: .seconds(2))
                await self.failPunch(peer)
                return nil
            }
            let first = await group.next() ?? nil
            group.cancelAll()
            return first ?? nil
        }
    }

    private func armPunch(_ peer: PeerID, frame: PunchFrame, continuation: CheckedContinuation<PunchFrame?, Never>) {
        punchWaiters[peer] = continuation
        Task { try? await self.sessions[peer]?.transmit(self.punchData(frame), protocolID: TrellisProtocol.punch, metered: false) }
    }

    private func failPunch(_ peer: PeerID) {
        punchWaiters.removeValue(forKey: peer)?.resume(returning: nil)
    }

    private func handlePunch(_ peer: PeerID, _ body: Data) async {
        guard let frame = try? JSONDecoder().decode(PunchFrame.self, from: body) else { return }
        if let waiter = punchWaiters.removeValue(forKey: peer) {
            waiter.resume(returning: frame)
            return
        }
        if frame.step == 1 {
            try? await sessions[peer]?.transmit(punchData(PunchFrame(step: 1, delayMillis: 0)), protocolID: TrellisProtocol.punch, metered: false)
            return
        }
        guard frame.step == 2 else { return }
        if frame.delayMillis > 0 {
            try? await Task.sleep(for: .milliseconds(frame.delayMillis))
        }
        let addresses = (directory[peer] ?? []).compactMap(\.address).filter { $0.reach == .publicInternet }
        await connector.sendPunchProbes(to: addresses)
    }

    private func punchData(_ frame: PunchFrame) -> Data {
        (try? JSONEncoder().encode(frame)) ?? Data()
    }

    private struct SelectedLink: Sendable {
        var link: any MultiplexedLink
        var address: SocketAddress?
    }

    private func selectLink(_ peer: PeerID, direct: [Candidate], allowRelay: Bool) async throws -> SelectedLink {
        if direct.isEmpty && !allowRelay {
            throw P2PError.relayUnavailable("no path to \(peer.hex)")
        }
        return try await withThrowingTaskGroup(of: SelectedLink.self) { group in
            if !direct.isEmpty {
                group.addTask {
                    try await self.openFirstDirect(peer, candidates: direct)
                }
            }
            if allowRelay {
                group.addTask {
                    let link = try await self.connector.openRelay(to: peer)
                    return SelectedLink(link: link, address: nil)
                }
            }
            var lastError: Error = P2PError.relayUnavailable("no path to \(peer.hex)")
            while let result = await group.nextResult() {
                switch result {
                case .success(let selected):
                    group.cancelAll()
                    return selected
                case .failure(let error):
                    lastError = error
                }
            }
            throw lastError
        }
    }

    private func openFirstDirect(_ peer: PeerID, candidates: [Candidate]) async throws -> SelectedLink {
        try await withTimeout(limits.directAttempt) {
            var last: Error = P2PError.traversalFailed("no direct candidate")
            for candidate in candidates {
                do {
                    let link = try await self.connector.connect(peer: peer, candidate: candidate)
                    if Task.isCancelled {
                        await link.close()
                        throw CancellationError()
                    }
                    return SelectedLink(link: link, address: candidate.address)
                } catch {
                    last = error
                }
            }
            throw last
        }
    }

    private func scheduleReconnect(_ peer: PeerID) {
        guard !suspended, sessions[peer] == nil, reconnectable.contains(peer) else { return }
        guard reconnectTasks[peer] == nil else { return }
        guard recordIsLive(peer) || directory[peer] != nil else { return }
        reconnectTasks[peer] = Task {
            var attempt = 0
            while !Task.isCancelled, attempt < 5 {
                let shift = min(attempt, 4)
                try? await Task.sleep(for: .seconds(1 << shift))
                attempt += 1
                guard !Task.isCancelled else { return }
                guard await self.sessions[peer] == nil, await self.reconnectable.contains(peer) else { break }
                if (try? await self.dial(peer)) != nil { break }
            }
            await self.finishReconnect(peer)
        }
    }

    private func finishReconnect(_ peer: PeerID) {
        reconnectTasks[peer] = nil
    }

    private func recordIsLive(_ peer: PeerID) -> Bool {
        guard let record = records[peer] else { return false }
        return record.expiresAt > UInt64(Date().timeIntervalSince1970)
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
        punchTasks[peer]?.cancel()
        punchTasks[peer] = nil
        reassign()
        await applyQuotas()
        eventsContinuation.yield(.disconnected(peer, reason))
        if outboundPeers.contains(peer) || records[peer] != nil {
            reconnectable.insert(peer)
            scheduleReconnect(peer)
        }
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
