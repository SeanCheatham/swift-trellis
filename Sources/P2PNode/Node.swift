import Foundation
import P2PCore
import P2PCrypto
import P2PDiscovery
import P2PTransport
import P2PTraversal

/// Connection and discovery events.
///
/// Every reader uses `subscribe()`. Each subscription keeps the newest 64 events and finishes at `shutdown`.
/// `messageDropped` is a failed Codable decode, and the string is that protocol id.
/// `unhandled` is a protocol id, or `"datagram"`, with no handler.
public enum NodeEvent: Sendable, Equatable {
    case listening(UInt16)
    /// A PeerID the connector found. This is not a connection.
    case discovered(PeerID)
    /// Handshake succeeded and the admission handler has not answered yet.
    case admissionRequested(PeerID)
    case connected(PeerID, PathKind)
    case pathChanged(PeerID, PathKind)
    /// A direct-path attempt failed. `diagnostics(for:)` keeps the candidate.
    case pathUpgradeFailed(PeerID)
    case disconnected(PeerID, SessionEnd)
    /// Automatic reconnect for a peer passed to `maintainConnection`. The integer is the attempt, starting at 1.
    case reconnecting(PeerID, Int)
    /// Handshake or admission failed. The peer is nil when the identity was never read.
    case handshakeFailed(PeerID?, P2PError)
    case relayAvailable(SocketAddress)
    case relayUnavailable(P2PError)
    /// A Codable `register` handler failed to decode. The string is the protocol id.
    case messageDropped(PeerID, String)
    /// No handler is registered for this protocol id. `"datagram"` means a datagram arrived with no datagram handler.
    case unhandled(PeerID, String)
    case lifecycle(LifecycleSignal)
}

/// Protocol ids the node consumes itself. `register` for one of these does not run.
public enum TrellisProtocol {
    public static let candidates = "trellis.candidates"
    public static let keepalive = "trellis.keepalive"
    public static let punch = "trellis.punch"
    public static let peers = "trellis.peers"
    public static let request = "trellis.request"
}

/// Id and body carried by `PeerSession.request` and the `registerStream` reply.
public struct CorrelatedMessage: Sendable, Equatable {
    public var id: UInt64
    public var body: Data

    public init(id: UInt64, body: Data) {
        self.id = id
        self.body = body
    }

    public func encode() -> Data {
        var writer = ByteWriter()
        writer.u64(id)
        writer.bytes(body)
        return writer.data
    }

    public static func decode(_ data: Data) throws -> CorrelatedMessage {
        var reader = ByteReader(data)
        let id = try reader.u64()
        return CorrelatedMessage(id: id, body: try reader.take(reader.remaining))
    }
}

private struct PunchFrame: Codable, Sendable {
    var step: UInt8
    var delayMillis: UInt32
    var token: Data = Data()
}

/// Length-prefixed protocol id and body. `openStream` sends one empty body before the caller's bytes.
public enum ProtocolFrame {
    public static func encode(protocolID: String, body: Data) throws -> Data {
        var writer = ByteWriter()
        try writer.len16(Data(protocolID.utf8))
        try writer.len32(body)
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

/// One connected peer.
///
/// `send` writes the control channel. `openStream`, `request`, and datagrams are separate paths.
public actor PeerSession {
    public let peer: PeerID
    /// True when this node opened the connection.
    public let localIsInitiator: Bool
    /// Path this session is using. A move to another path emits `pathChanged`.
    public private(set) var path: PathKind
    private var app: SealedChannel
    private var inbound: SealedChannel
    private var link: any MultiplexedLink
    private let keys: SessionKeys
    private let role: DirectionRole
    private let limits: ResourceLimits
    private var datagramKeys: SessionKeys
    private var lastActivity = ContinuousClock.now
    private var generation = 0
    private var bandwidthQuota = Int.max
    private var quotaLabel = "connect"
    private var bytesSent = 0
    private var windowStart = ContinuousClock.now
    private var sendsOnGeneration: [Int: Int] = [:]
    private var generationWaiters: [Int: [CheckedContinuation<Void, Never>]] = [:]
    private var closedSession = false
    private var datagramSendCounter: UInt64 = 0
    private var datagramReceiveCounter: UInt64 = 0
    private var requestID: UInt64 = 1

    init(
        peer: PeerID,
        path: PathKind,
        app: SealedChannel,
        link: any MultiplexedLink,
        keys: SessionKeys,
        role: DirectionRole,
        limits: ResourceLimits
    ) {
        self.peer = peer
        self.localIsInitiator = role == .initiator
        self.path = path
        self.app = app
        self.inbound = app
        self.link = link
        self.keys = keys
        self.role = role
        self.limits = limits
        self.datagramKeys = keys.derived(label: "trellis-datagram-v1")
    }

    /// JSON on the control channel. The peer's Codable `register` handler for `protocolID` receives it.
    /// Pass the app's `JSONEncoder` when the default strategies are wrong. Bodies larger than
    /// `ResourceLimits.maxControlBytes` throw `P2PError.resourceLimit` naming `protocolID`.
    public func send<Message: Codable & Sendable>(
        _ message: Message,
        protocolID: String,
        encoder: JSONEncoder = JSONEncoder()
    ) async throws {
        try await transmit(try encoder.encode(message), protocolID: protocolID, metered: true)
    }

    /// Raw bytes on the control channel. Pair this with the `Data` overload of `register`.
    public func send(_ body: Data, protocolID: String) async throws {
        try await transmit(body, protocolID: protocolID, metered: true)
    }

    /// Opens a stream and sends one frame naming `protocolID`. The peer's `registerStream` handler then receives the channel.
    public func openStream(protocolID: String, direction: StreamDirection) async throws -> any MessageChannel {
        let raw = try await link.openStream(direction)
        let protected = try await protect(raw, openedLocally: true)
        try await protected.send(try ProtocolFrame.encode(protocolID: protocolID, body: Data()))
        return protected
    }

    /// Sends one datagram. The peer receives it only after `registerDatagram`.
    /// A payload that does not fit the datagram budget throws `P2PError.resourceLimit`.
    public func sendDatagram(_ payload: Data) async throws {
        let quic = await transportDatagrams()
        let budget = quic ? limits.maxDatagramBytes : limits.maxDatagramBytes - RecordBox.overhead
        guard payload.count <= budget else {
            throw P2PError.resourceLimit("datagram exceeds \(limits.maxDatagramBytes) bytes")
        }
        if quic {
            try await link.sendDatagram(payload)
        } else {
            let token = generation
            let box = try RecordBox.seal(payload, key: role.sendKey(datagramKeys), counter: datagramSendCounter)
            datagramSendCounter += 1
            sendsOnGeneration[token, default: 0] += 1
            do {
                try await link.sendDatagram(box)
                finishSend(token)
            } catch {
                if generation == token { datagramSendCounter -= 1 }
                finishSend(token)
                throw error
            }
        }
        lastActivity = .now
    }

    /// Next datagram on this session. After `registerDatagram`, the node is already reading these.
    public func receiveDatagram() async throws -> Data {
        let token = generation
        let current = link
        let quic = await transportDatagrams(current)
        let raw: Data
        do {
            raw = try await current.receiveDatagram()
        } catch {
            if generation != token, !closedSession {
                return try await receiveDatagram()
            }
            throw error
        }
        lastActivity = .now
        if quic { return raw }
        let plain = try RecordBox.open(raw, key: role.receiveKey(datagramKeys), expectedCounter: datagramReceiveCounter)
        datagramReceiveCounter += 1
        guard plain.count <= limits.maxDatagramBytes else {
            throw P2PError.resourceLimit("datagram exceeds \(limits.maxDatagramBytes) bytes")
        }
        return plain
    }

    /// Opens a bidirectional stream, sends one `CorrelatedMessage`, and returns the reply body with the same id.
    /// The peer answers from `registerStream` by sending one `CorrelatedMessage` back.
    /// Throws `P2PError.idleTimeout` when `timeout` elapses.
    public func request(_ body: Data, protocolID: String, timeout: Duration) async throws -> Data {
        let id = requestID
        requestID += 1
        let stream = try await openStream(protocolID: protocolID, direction: .bidirectional)
        let outbound = CorrelatedMessage(id: id, body: body).encode()
        return try await withTaskCancellationHandler {
            try await withThrowingTaskGroup(of: Data.self) { group in
                group.addTask {
                    try await stream.send(outbound)
                    let message = try CorrelatedMessage.decode(try await stream.receive())
                    guard message.id == id else { throw P2PError.malformedMessage("correlation mismatch") }
                    return message.body
                }
                group.addTask {
                    try await Task.sleep(for: timeout)
                    throw P2PError.idleTimeout
                }
                let value = try await group.next()!
                group.cancelAll()
                await stream.close()
                return value
            }
        } onCancel: {
            Task { await stream.close() }
        }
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
        if metered, body.count > limits.maxControlBytes {
            throw P2PError.resourceLimit("control message \(protocolID) exceeds \(limits.maxControlBytes) bytes")
        }
        let frame = try ProtocolFrame.encode(protocolID: protocolID, body: body)
        if metered, bandwidthQuota != Int.max {
            let now = ContinuousClock.now
            if now - windowStart >= .seconds(1) {
                bytesSent = 0
                windowStart = now
            }
            guard frame.count <= bandwidthQuota, bytesSent <= bandwidthQuota - frame.count else {
                throw P2PError.resourceLimit("bandwidth quota for \(peer.hex) (\(quotaLabel))")
            }
            bytesSent += frame.count
        }
        let token = generation
        let channel = app
        sendsOnGeneration[token, default: 0] += 1
        do {
            try await channel.send(frame)
            finishSend(token)
        } catch {
            finishSend(token)
            if metered, bandwidthQuota != Int.max {
                bytesSent = max(0, bytesSent - frame.count)
            }
            throw error
        }
        lastActivity = .now
    }

    private func finishSend(_ token: Int) {
        sendsOnGeneration[token, default: 1] -= 1
        if sendsOnGeneration[token] == 0 {
            let waiters = generationWaiters.removeValue(forKey: token) ?? []
            for waiter in waiters { waiter.resume() }
        }
    }

    func setBandwidthQuota(_ quota: Int, label: String) {
        bandwidthQuota = max(quota, 0)
        quotaLabel = label
        bytesSent = 0
        windowStart = .now
    }

    /// Closes the session. The node's reader then emits `disconnected`.
    public func close() async {
        guard !closedSession else { return }
        closedSession = true
        generation += 1
        await app.close()
        if inbound !== app { await inbound.close() }
        await link.close()
    }

    func receiveFrame() async throws -> (protocolID: String, body: Data) {
        let token = generation
        let channel = inbound
        do {
            let data = try await channel.receive()
            lastActivity = .now
            return try ProtocolFrame.decode(data)
        } catch {
            if generation != token {
                inbound = app
                return try await receiveFrame()
            }
            throw error
        }
    }

    func pullInboundAppStream() async throws -> (protocolID: String, channel: any MessageChannel) {
        let token = generation
        let current = link
        let quic = await transportDatagrams(current)
        let inboundStream: InboundStream
        do {
            inboundStream = try await current.nextInbound()
        } catch {
            if generation != token, !closedSession {
                return try await pullInboundAppStream()
            }
            throw error
        }
        let protected = try await protect(inboundStream.channel, openedLocally: false, quic: quic)
        let header = try await protected.receive()
        let (protocolID, _) = try ProtocolFrame.decode(header)
        return (protocolID, protected)
    }

    func idle(for limit: Duration) -> Bool {
        ContinuousClock.now - lastActivity > limit
    }

    var isClosed: Bool { closedSession }

    /// Address the transport is using, when it has one. Relay circuits often have none.
    public func remoteAddress() async -> SocketAddress? {
        await link.remoteAddress()
    }

    func replace(app: SealedChannel, link: any MultiplexedLink, path: PathKind) async {
        let previous = self.app
        let previousLink = self.link
        let oldGen = generation
        self.app = app
        self.link = link
        self.path = path
        generation += 1
        lastActivity = .now
        if (sendsOnGeneration[oldGen] ?? 0) > 0 {
            await withCheckedContinuation { generationWaiters[oldGen, default: []].append($0) }
        }
        datagramSendCounter = 0
        datagramReceiveCounter = 0
        datagramKeys = keys.derived(label: "trellis-datagram-v1\n\(generation)")
        await previous.close()
        await previousLink.close()
    }

    func takeApp() -> SealedChannel { app }

    private func transportDatagrams() async -> Bool {
        await transportDatagrams(link)
    }

    private func transportDatagrams(_ current: any MultiplexedLink) async -> Bool {
        if case .quicTLS13 = await current.negotiation().kind { return true }
        return false
    }

    private func protect(_ raw: any MessageChannel, openedLocally: Bool, quic: Bool? = nil) async throws -> any MessageChannel {
        let direct = if let quic { quic } else { await transportDatagrams() }
        guard !direct else { return raw }
        let salt: Data
        if openedLocally {
            salt = SystemRandom.bytes(16)
            try await raw.send(salt)
        } else {
            salt = try await raw.receive()
            guard salt.count == 16 else { throw P2PError.malformedMessage("stream salt") }
        }
        let derived = keys.derived(label: "trellis-stream-v1\n" + salt.base64EncodedString())
        return SealedChannel(raw: raw, sendKey: role.sendKey(derived), receiveKey: role.receiveKey(derived))
    }
}

/// App entry point.
///
/// Build a `NodeIdentity` with `NodeIdentityFactory`, pass a `SystemConnector`, then `listen` or `dial`.
/// Trust defaults to `AllowAuthenticatedPeers`, which is authenticated connectivity without peer exchange.
/// Pass `trust` for `InviteOnlyPolicy`, `TrustOnFirstUsePolicy`, or a `P2PCloudKit` policy.
/// `paths` defaults to publishing candidates and upgrading off the relay. Pass `RelayOnlyPaths` to keep named peers there.
/// Pass `admission` to ask the user before a session is adopted. Read events from `subscribe()`.
public actor P2PNode {
    public let identity: any NodeIdentity
    private let connector: any NodeConnector
    private let trust: any IdentityTrustPolicy
    private let admission: any PeerAdmission
    private let paths: any PathPolicy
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
    private var listener: (any ListeningLink)?
    private var acceptTask: Task<Void, Never>?
    private var relayTask: Task<Void, Never>?
    private var auxiliaryTasks: [Task<Void, Never>] = []
    private var idleTasks: [PeerID: Task<Void, Never>] = [:]
    private var upgradeTasks: [PeerID: Task<Void, Never>] = [:]
    private var punchTasks: [PeerID: Task<Void, Never>] = [:]
    private var reconnectTasks: [PeerID: Task<Void, Never>] = [:]
    private var reconnectAttempts: [PeerID: Int] = [:]
    private var reconnectable: Set<PeerID> = []
    private var maintained: Set<PeerID> = []
    private var dialGeneration: [PeerID: Int] = [:]
    private var outboundPeers: Set<PeerID> = []
    private var names: [PeerID: String] = [:]
    private var failedCandidates: [PeerID: Candidate] = [:]
    private var datagramGeneration: [PeerID: Int] = [:]
    private var datagramNoted: Set<PeerID> = []
    private var records: [PeerID: SignedAddressRecord] = [:]
    private var addressSequence: UInt64 = 0
    private var publishedRecord: SignedAddressRecord?
    private var punchWaiters: [PeerID: CheckedContinuation<PunchFrame?, Never>] = [:]
    private var punchTokens: [PeerID: Data] = [:]
    private var subscribers: [UUID: AsyncStream<NodeEvent>.Continuation] = [:]
    private var streamHandlers: [String: @Sendable (PeerID, any MessageChannel) async -> Void] = [:]
    private var datagramHandler: (@Sendable (PeerID, Data) async -> Void)?
    private var confirmed: [PeerID: Set<SocketAddress>] = [:]
    private var establishing: [PeerID: Int] = [:]
    private var inboundHandshakes = 0
    private var quietDrops: [PeerID: PeerSession] = [:]
    /// Peers that already received this node's direct candidates during the current session.
    private var publishedCandidatesTo: Set<PeerID> = []

    public init(
        identity: any NodeIdentity,
        connector: any NodeConnector,
        trust: any IdentityTrustPolicy = AllowAuthenticatedPeers(),
        admission: any PeerAdmission = AdmitAuthenticatedPeers(),
        paths: any PathPolicy = AllowDirectPaths(),
        limits: ResourceLimits = .default,
        policy: HandshakePolicy = HandshakePolicy(),
        peering: PeeringPolicy = .default
    ) {
        self.identity = identity
        self.connector = connector
        self.trust = trust
        self.admission = admission
        self.paths = paths
        self.limits = limits
        self.policy = policy
        self.peering = peering
    }

    private func startWatchers() {
        guard auxiliaryTasks.isEmpty else { return }
        auxiliaryTasks = [
            Task { await self.watchDiscovery() },
            Task { await self.watchInitiated() },
            Task { await self.watchRelay() },
            Task { await self.watchLifecycle() },
        ]
    }

    /// This node's PeerID.
    public var peerID: PeerID { identity.publicIdentity.peerID }
    /// True after `willBackground` or `willSleep`, until foreground or wake.
    public var isSuspended: Bool { suspended }

    /// Event stream with its own 64-event buffer. `shutdown` finishes it.
    public func subscribe() -> AsyncStream<NodeEvent> {
        let id = UUID()
        let pair = AsyncStream.makeStream(of: NodeEvent.self, bufferingPolicy: .bufferingNewest(64))
        subscribers[id] = pair.continuation
        pair.continuation.onTermination = { @Sendable _ in
            Task { await self.removeSubscriber(id) }
        }
        return pair.stream
    }

    /// Live session for `peer`, or nil when there is none.
    public func session(for peer: PeerID) -> PeerSession? { sessions[peer] }

    /// Connected PeerIDs, ordered by hex.
    public func connectedPeers() -> [PeerID] {
        sessions.keys.sorted { $0.hex < $1.hex }
    }

    /// Public identity from the handshake, or nil when `peer` is not connected.
    public func peerIdentity(_ peer: PeerID) -> PeerPublicIdentity? { identities[peer] }

    /// Accepts connections. After this has succeeded, another call returns without binding again.
    /// Advertises the connector's Bonjour service and reserves a relay circuit when a relay was configured, so another node can `dial` this PeerID first.
    /// A failed inbound handshake is logged and dropped.
    public func listen() async throws {
        startWatchers()
        if listening { return }
        let listener = try await connector.listen()
        self.listener = listener
        listening = true
        emit(.listening(await listener.port))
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

    /// Dials `peer`, or returns the session that already exists.
    /// Direct candidates and a configured relay are raced, so a relay is enough without discovery.
    /// Throws `P2PError.relayUnavailable` when neither is available, and `P2PError.resourceLimit` at `ResourceLimits.maxConnections`.
    /// The session is not redialed after it drops unless `maintainConnection` is true.
    public func dial(_ peer: PeerID, maintainConnection: Bool = false) async throws -> PeerSession {
        if maintainConnection { maintained.insert(peer) }
        return try await dial(peer, generation: dialGeneration[peer] ?? 0)
    }

    /// Verifies `card`, stores its name and address record, and dials that peer.
    /// A relay hint becomes the connector's primary relay.
    public func dial(_ card: ContactCard, maintainConnection: Bool = false) async throws -> PeerSession {
        guard ingestContact(card) else {
            throw P2PError.authenticationFailed("contact card was rejected")
        }
        if let relay = card.relay {
            await connector.preferRelay(relay)
        }
        return try await dial(card.identity.peerID, maintainConnection: maintainConnection)
    }

    /// Keeps redialing `peer` after the session drops. Emits `.reconnecting` before each attempt.
    public func maintainConnection(to peer: PeerID) {
        maintained.insert(peer)
        guard sessions[peer] == nil else { return }
        reconnectable.insert(peer)
        scheduleReconnect(peer)
    }

    /// Hangs up `peer` and cancels an in-flight dial. The address record stays available for a later `dial`.
    public func disconnect(_ peer: PeerID) async {
        maintained.remove(peer)
        outboundPeers.remove(peer)
        reconnectable.remove(peer)
        reconnectTasks[peer]?.cancel()
        reconnectTasks[peer] = nil
        reconnectAttempts[peer] = nil
        dialGeneration[peer, default: 0] += 1
        let session = sessions[peer]
        await session?.close()
        await drop(peer, end: .closed, allowReconnect: false)
    }

    /// Stores a verified contact's display name and any usable address record.
    /// Returns false when the signature does not match.
    @discardableResult
    public func ingestContact(_ card: ContactCard) -> Bool {
        guard card.verify() else { return false }
        if let name = card.displayName {
            names[card.identity.peerID] = name
        }
        if let record = card.addressRecord, record.verify() {
            _ = install(record)
        }
        return true
    }

    /// Display name from the last accepted contact card, if the app stored one.
    public func displayName(for peer: PeerID) -> String? { names[peer] }

    /// Signed card for this node. `relay` is a hint for the recipient and is not discovered automatically.
    public func issueContact(displayName: String? = nil, relay: SocketAddress? = nil) async throws -> ContactCard {
        let record = try await currentAddressRecord()
        return try ContactCard.sign(
            identity: identity,
            displayName: displayName,
            relay: relay,
            addressRecord: record
        )
    }

    /// Path, remote address, last failed direct candidate, and reconnect attempt for `peer`.
    public func diagnostics(for peer: PeerID) async -> PeerDiagnostics {
        let session = sessions[peer]
        return PeerDiagnostics(
            path: await session?.path,
            remoteAddress: await session?.remoteAddress(),
            lastFailedCandidate: failedCandidates[peer],
            reconnectAttempt: reconnectAttempts[peer] ?? 0
        )
    }

    /// Port mapping, relay circuit, and local candidates. This may probe the reflector.
    public func transportStatus() async -> TransportStatus {
        await connector.transportStatus()
    }

    private func dial(_ peer: PeerID, generation: Int) async throws -> PeerSession {
        startWatchers()
        if let existing = sessions[peer] { return existing }
        guard (dialGeneration[peer] ?? 0) == generation else { throw P2PError.cancelled }
        guard sessions.count < limits.maxConnections else {
            throw P2PError.resourceLimit("connection limit \(limits.maxConnections)")
        }
        outboundPeers.insert(peer)
        beginEstablish(peer)
        var candidates = mergedCandidates(peer)
        candidates.append(contentsOf: await connector.candidates(for: peer))
        guard (dialGeneration[peer] ?? 0) == generation else {
            await endEstablish(peer)
            throw P2PError.cancelled
        }
        candidates.sort { $0.priority > $1.priority }
        let directAllowed = await allowsDirect(peer)
        let direct = directAllowed ? candidates.filter { $0.path != .relay } : []
        let allowRelay = candidates.contains { $0.path == .relay }
        let selected: SelectedLink
        do {
            selected = try await selectLink(peer, direct: direct, allowRelay: allowRelay)
        } catch {
            await endEstablish(peer)
            try await failDial(peer, generation: generation, error: error)
        }
        do {
            guard (dialGeneration[peer] ?? 0) == generation else {
                await selected.link.close()
                await endEstablish(peer)
                throw P2PError.cancelled
            }
            let (session, assessment, remote) = try await establish(selected.link, role: .initiator, expected: peer)
            guard (dialGeneration[peer] ?? 0) == generation else {
                await session.close()
                await endEstablish(peer)
                throw P2PError.cancelled
            }
            guard await admit(remote) else {
                await session.close()
                await endEstablish(peer)
                throw P2PError.trustRejected(remote.peerID)
            }
            let adopted = await adopt(session, assessment: assessment, identity: remote, address: selected.address, role: .initiator)
            if await adopted.path == .relay {
                await watchUpgrade(adopted)
            }
            reconnectable.remove(peer)
            reconnectAttempts[peer] = nil
            await endEstablish(peer)
            return adopted
        } catch {
            await selected.link.close()
            await endEstablish(peer)
            try await failDial(peer, generation: generation, error: error)
        }
    }

    private func failDial(_ peer: PeerID, generation: Int, error: Error) async throws -> Never {
        let ended = sessionEnd(error)
        if (dialGeneration[peer] ?? 0) == generation {
            if case .error(let failure) = ended, failure != .cancelled {
                emit(.handshakeFailed(peer, failure))
            }
            if maintained.contains(peer) {
                reconnectable.insert(peer)
                scheduleReconnect(peer)
            }
        }
        throw ended.thrown
    }

    private func admit(_ identity: PeerPublicIdentity) async -> Bool {
        emit(.admissionRequested(identity.peerID))
        if await admission.decide(identity) == .accept {
            await trust.didAdmit(identity)
            return true
        }
        await trust.didReject(identity)
        return false
    }

    /// Installs a signed address record. Returns false when the signature, expiry, or sequence is rejected.
    @discardableResult
    public func ingestRecord(_ record: SignedAddressRecord) -> Bool {
        install(record)
    }

    /// Signed local addresses a peer can `ingestRecord` before dialing. Nil when this node has no publishable address.
    public func currentAddressRecord() async throws -> SignedAddressRecord? {
        try await makeAddressRecord()
    }

    /// Adds dial candidates for `peer`. `dial` merges them with the connector's candidates.
    public func remember(_ peer: PeerID, candidates: [Candidate]) {
        var existing = directory[peer] ?? []
        for candidate in candidates where !existing.contains(candidate) {
            existing.append(candidate)
        }
        directory[peer] = existing
    }

    /// Stores the candidates from a discovery result. The discovery watcher already calls this.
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

    /// Candidates stored by `remember` and `ingest` for `peer`.
    public func rememberedCandidates(for peer: PeerID) -> [Candidate] {
        directory[peer] ?? []
    }

    /// Roles granted to a connected peer. Empty when `peer` is not connected.
    public func roles(of peer: PeerID) -> PeerRoles {
        assignments[peer]?.roles ?? []
    }

    /// Relay scheduling weight from the peering policy. Zero when `peer` is not connected.
    public func relayPriority(of peer: PeerID) -> Int {
        assignments[peer]?.relayPriority ?? 0
    }

    /// Quota assigned after the handshake, or zero when `peer` has no assignment.
    public func bandwidthQuota(of peer: PeerID) -> Int {
        assignments[peer]?.bandwidthQuota ?? 0
    }

    /// Tier from the last handshake or `refreshTrust`, or nil when `peer` is not connected.
    public func trustTier(of peer: PeerID) -> TrustTier? {
        assessments[peer]?.tier
    }

    /// Connected peers that hold a routing slot, ordered by hex.
    public func routingPeers() -> [PeerID] {
        assignments.compactMap { peer, assignment in
            assignment.roles.contains(.routingSlot) ? peer : nil
        }.sorted { $0.hex < $1.hex }
    }

    /// Records an observed address and recomputes roles and bandwidth quotas.
    public func noteRemoteAddress(_ address: SocketAddress, for peer: PeerID) async {
        addresses[peer] = address
        reassign()
        await applyQuotas()
    }

    /// Re-reads the trust policy after new epoch proofs or a cache refresh.
    /// A peer that newly reaches a direct path publishes candidates and leaves the relay.
    public func refreshTrust(_ identity: PeerPublicIdentity) async {
        let peer = identity.peerID
        guard sessions[peer] != nil else { return }
        let before = await allowsDirect(peer)
        assessments[peer] = await trust.assessment(for: identity)
        reassign()
        await applyQuotas()
        guard await allowsDirect(peer), !before, let session = sessions[peer] else { return }
        await publishCandidates(to: session)
        if await session.path == .relay {
            await tryUpgrade(peer)
        }
    }

    /// Control-channel handler. The body is JSON for `Message`.
    /// A decode failure emits `messageDropped`. A later register for the same id replaces this handler.
    /// An id with no handler is ignored. Ids in `TrellisProtocol` are consumed before any handler.
    public func register<Message: Codable & Sendable>(
        protocolID: String,
        as type: Message.Type = Message.self,
        _ handler: @escaping @Sendable (PeerID, Message) async -> Void
    ) {
        handlers[protocolID] = { [weak self] peer, data in
            guard let self else { return }
            do {
                let message = try JSONDecoder().decode(Message.self, from: data)
                await handler(peer, message)
            } catch {
                await self.emit(.messageDropped(peer, protocolID))
            }
        }
    }

    /// Control-channel handler for raw bytes. Replaces any handler already registered for `protocolID`.
    public func register(
        protocolID: String,
        _ handler: @escaping @Sendable (PeerID, Data) async -> Void
    ) {
        handlers[protocolID] = handler
    }

    /// Handler for streams opened with `openStream` or `request`. The frame that names `protocolID` is already consumed.
    /// `request` then sends one `CorrelatedMessage`. Write one `CorrelatedMessage` with the same id back, or use `registerRequest`.
    /// An inbound stream with no handler emits `.unhandled` and is closed.
    public func registerStream(
        protocolID: String,
        _ handler: @escaping @Sendable (PeerID, any MessageChannel) async -> Void
    ) {
        streamHandlers[protocolID] = handler
    }

    /// Answers `PeerSession.request`. The handler returns the reply body. The correlation id stays inside the node.
    /// A later `registerStream` or `registerRequest` for the same id replaces this handler.
    public func registerRequest(
        protocolID: String,
        _ handler: @escaping @Sendable (PeerID, Data) async throws -> Data
    ) {
        registerStream(protocolID: protocolID) { peer, channel in
            do {
                let request = try CorrelatedMessage.decode(try await channel.receive())
                let reply = try await handler(peer, request.body)
                try await channel.send(CorrelatedMessage(id: request.id, body: reply).encode())
            } catch {
                await channel.close()
                return
            }
            await channel.close()
        }
    }

    /// Receives datagrams for current and later sessions. A later call replaces the handler.
    /// A datagram with no handler emits `.unhandled` with protocol id `"datagram"`.
    /// Do not also call `PeerSession.receiveDatagram`.
    public func registerDatagram(_ handler: @escaping @Sendable (PeerID, Data) async -> Void) {
        datagramHandler = handler
        for session in sessions.values {
            startDatagramPump(session)
        }
    }

    /// Forwards background, foreground, sleep, and wake to the connector.
    /// Background and sleep pause path upgrades and reconnects. Foreground and wake resume them.
    /// On macOS, `SystemConnector` also forwards host sleep and wake without this call.
    public func handle(_ signal: LifecycleSignal) async {
        await applyLifecycle(signal, notifyConnector: true)
    }

    /// Stops listening, closes every session, and finishes each `subscribe()` stream.
    public func shutdown() async {
        listening = false
        await listener?.stop()
        listener = nil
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
        await connector.shutdown()
        for subscriber in subscribers.values { subscriber.finish() }
        subscribers.removeAll()
    }

    private func removeSubscriber(_ id: UUID) {
        subscribers[id] = nil
    }

    private func emit(_ event: NodeEvent) {
        for subscriber in subscribers.values {
            subscriber.yield(event)
        }
    }

    private func applyLifecycle(_ signal: LifecycleSignal, notifyConnector: Bool) async {
        suspended = signal == .willBackground || signal == .willSleep
        emit(.lifecycle(signal))
        if notifyConnector {
            await connector.handle(signal)
        }
        if !suspended {
            for session in sessions.values {
                await watchUpgrade(session)
            }
            for peer in reconnectable where sessions[peer] == nil {
                scheduleReconnect(peer)
            }
        } else {
            for task in reconnectTasks.values { task.cancel() }
            for task in upgradeTasks.values { task.cancel() }
            for task in punchTasks.values { task.cancel() }
            upgradeTasks.removeAll()
            punchTasks.removeAll()
        }
    }

    private func mergedCandidates(_ peer: PeerID) -> [Candidate] {
        directory[peer] ?? []
    }

    private func watchDiscovery() async {
        for await found in await connector.discoveries() {
            let previous = directory[found.peer]
            remember(found.peer, candidates: found.candidates)
            if directory[found.peer] != previous {
                emit(.discovered(found.peer))
            }
        }
    }

    private func watchInitiated() async {
        for await link in await connector.initiatedConnections() {
            await accept(link, role: .initiator)
        }
    }

    private func watchRelay() async {
        for await state in await connector.relayAvailability() {
            switch state {
            case .available(let address):
                emit(.relayAvailable(address))
            case .unavailable(let error):
                emit(.relayUnavailable(error))
            }
        }
    }

    private func watchLifecycle() async {
        for await signal in await connector.lifecycle() {
            await applyLifecycle(signal, notifyConnector: false)
        }
    }

    private func accept(_ link: any MultiplexedLink, role: DirectionRole = .responder) async {
        let atLimit = sessions.count >= limits.maxConnections
        inboundHandshakes += 1
        do {
            let (session, assessment, remote) = try await establish(link, role: role, expected: nil)
            let peer = await session.peer
            beginEstablish(peer)
            if atLimit, sessions[peer] == nil {
                await session.close()
                await endEstablish(peer)
            } else if await admit(remote) {
                _ = await adopt(session, assessment: assessment, identity: remote, address: nil, role: role)
                await endEstablish(peer)
                if await session.path == .relay {
                    await watchUpgrade(session)
                }
            } else {
                await session.close()
                await endEstablish(peer)
                emit(.handshakeFailed(peer, .trustRejected(peer)))
            }
        } catch {
            let failure = sessionEnd(error)
            let reported: P2PError
            if case .error(let p2p) = failure {
                reported = p2p
            } else {
                reported = .connectionClosed
            }
            TrellisLog.node.error("handshake failed: \(reported.description, privacy: .public)")
            emit(.handshakeFailed(peerFrom(reported), reported))
            await link.close()
        }
        inboundHandshakes = max(0, inboundHandshakes - 1)
        await flushQuietDrops()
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
        let session = PeerSession(
            peer: result.peer.peerID,
            path: await link.path().kind,
            app: sealed,
            link: link,
            keys: result.keys,
            role: role,
            limits: limits
        )
        let assessment = await trust.assessment(for: result.peer)
        return (session, assessment, result.peer)
    }

    private func adopt(
        _ session: PeerSession,
        assessment: TrustAssessment,
        identity: PeerPublicIdentity,
        address: SocketAddress?,
        role: DirectionRole
    ) async -> PeerSession {
        let peer = await session.peer
        let previous = sessions[peer]
        let replaced = previous != nil && previous !== session
        if let previous, replaced, !prefers(role, peer: peer) {
            await session.close()
            return previous
        }
        quietDrops[peer] = nil
        sessions[peer] = session
        identities[peer] = identity
        assessments[peer] = assessment
        if let address {
            addresses[peer] = address
        } else if let observed = await session.remoteAddress() {
            addresses[peer] = observed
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
        if let previous, replaced {
            if await previous.path != path {
                emit(.pathChanged(peer, path))
            }
        } else {
            emit(.connected(peer, path))
        }
        startReader(session)
        startStreamPump(session)
        startDatagramPump(session)
        await watchIdle(session)
        Task {
            await self.publishCandidates(to: session)
            await self.publishPeers(to: session)
        }
        return session
    }

    private func prefers(_ role: DirectionRole, peer: PeerID) -> Bool {
        let local = identity.publicIdentity.peerID
        let initiator = role == .initiator ? local : peer
        let responder = role == .initiator ? peer : local
        return initiator.hex <= responder.hex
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
            let roles = assignments[peer]?.roles ?? .connect
            let quota = assignments[peer]?.bandwidthQuota ?? peering.basicBandwidthQuota
            await session.setBandwidthQuota(quota, label: Self.quotaLabel(for: roles))
        }
    }

    private static func quotaLabel(for roles: PeerRoles) -> String {
        if roles.contains(.elevatedBandwidth) { return "elevated" }
        if roles.contains(.routingSlot) { return "routing" }
        return "connect"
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
                    await self.dropIfCurrent(peer, session: session, end: sessionEnd(error))
                    return
                }
            }
        }
    }

    private func startStreamPump(_ session: PeerSession) {
        Task {
            let peer = await session.peer
            while !Task.isCancelled {
                do {
                    let opened = try await session.pullInboundAppStream()
                    if let handler = self.streamHandlers[opened.protocolID] {
                        Task { await handler(peer, opened.channel) }
                    } else {
                        await self.emit(.unhandled(peer, opened.protocolID))
                        await opened.channel.close()
                    }
                } catch is CancellationError {
                    return
                } catch {
                    guard await self.sessions[peer] === session, await !session.isClosed else { return }
                    return
                }
            }
        }
    }

    private func startDatagramPump(_ session: PeerSession) {
        Task {
            let peer = await session.peer
            let token = self.claimDatagram(peer)
            while !Task.isCancelled {
                guard self.datagramGeneration[peer] == token else { return }
                do {
                    let payload = try await session.receiveDatagram()
                    guard self.datagramGeneration[peer] == token else { return }
                    if let handler = self.datagramHandler {
                        await handler(peer, payload)
                    } else if self.noteDatagram(peer) {
                        self.emit(.unhandled(peer, "datagram"))
                    }
                } catch is CancellationError {
                    return
                } catch {
                    guard self.sessions[peer] === session, await !session.isClosed else { return }
                    return
                }
            }
        }
    }

    private func claimDatagram(_ peer: PeerID) -> Int {
        let next = (datagramGeneration[peer] ?? 0) + 1
        datagramGeneration[peer] = next
        return next
    }

    private func noteDatagram(_ peer: PeerID) -> Bool {
        datagramNoted.insert(peer).inserted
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
        if frame.protocolID == TrellisProtocol.peers {
            guard let exchange = try? JSONDecoder().decode(PeerExchange.self, from: frame.body) else { return }
            _ = ingestPeerExchange(exchange, from: peer)
            return
        }
        if let handler = handlers[frame.protocolID] {
            await handler(peer, frame.body)
        } else {
            emit(.unhandled(peer, frame.protocolID))
        }
    }

    private func allowsDirect(_ peer: PeerID) async -> Bool {
        await paths.allowsDirectPath(to: peer, assessment: assessments[peer] ?? .unverified)
    }

    private func publishCandidates(to session: PeerSession) async {
        let peer = await session.peer
        guard await allowsDirect(peer) else { return }
        guard publishedCandidatesTo.insert(peer).inserted else { return }
        guard let record = try? await makeAddressRecord(), let body = try? JSONEncoder().encode(record) else {
            publishedCandidatesTo.remove(peer)
            return
        }
        do {
            try await session.transmit(body, protocolID: TrellisProtocol.candidates, metered: false)
        } catch {
            publishedCandidatesTo.remove(peer)
        }
    }

    private func publishPeers(to session: PeerSession) async {
        let peer = await session.peer
        guard roles(of: peer).contains(.peerExchange) else { return }
        evictExpiredRecords()
        let now = UInt64(Date().timeIntervalSince1970)
        var advertisements: [PeerAdvertisement] = []
        for (id, record) in records where id != peer && record.expiresAt > now {
            advertisements.append(PeerAdvertisement(record: record))
            if advertisements.count == 16 { break }
        }
        guard !advertisements.isEmpty else { return }
        guard let body = try? JSONEncoder().encode(PeerExchange(peers: advertisements)) else { return }
        try? await session.transmit(body, protocolID: TrellisProtocol.peers, metered: false)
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
        evictExpiredRecords()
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

    private func evictExpiredRecords() {
        let now = UInt64(Date().timeIntervalSince1970)
        for peer in records.keys where records[peer]?.expiresAt ?? 0 <= now {
            records[peer] = nil
        }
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
                    await self.dropIfCurrent(peer, session: session, end: sessionEnd(error))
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
        guard await allowsDirect(peer) else { return }
        await publishCandidates(to: session)
        let candidates = (directory[peer] ?? []).sorted { $0.priority > $1.priority }
        let locals = candidates.filter { $0.address?.reach == .local }
        if await promote(peer, session: session, candidates: locals) { return }
        let known = confirmed[peer] ?? []
        let publics = candidates.filter { $0.address?.reach == .publicInternet }.sorted { lhs, rhs in
            let left = lhs.address.map { known.contains($0) } ?? false
            let right = rhs.address.map { known.contains($0) } ?? false
            if left != right { return left }
            return lhs.priority > rhs.priority
        }
        if await promote(peer, session: session, candidates: publics) { return }
        guard outboundPeers.contains(peer), !publics.isEmpty else { return }
        await startPunch(peer)
    }

    private func promote(_ peer: PeerID, session: PeerSession, candidates: [Candidate]) async -> Bool {
        for candidate in candidates where candidate.path != .relay {
            guard let link = try? await withTimeout(limits.directAttempt, {
                try await self.connector.connect(peer: peer, candidate: candidate)
            }) else {
                noteFailure(peer, candidate)
                continue
            }
            guard let (upgraded, _, _) = try? await establish(link, role: .initiator, expected: peer, timeout: limits.directAttempt) else {
                noteFailure(peer, candidate)
                await link.close()
                continue
            }
            guard sessions[peer] === session else {
                await upgraded.close()
                return false
            }
            await session.replace(app: upgraded.takeApp(), link: link, path: await link.path().kind)
            failedCandidates[peer] = nil
            if let address = candidate.address {
                confirmed[peer, default: []].insert(address)
            }
            let upgradedPath = await session.path
            TrellisLog.node.info("path upgrade \(TrellisLog.prefix(peer), privacy: .public) \(upgradedPath.rawValue, privacy: .public)")
            emit(.pathChanged(peer, upgradedPath))
            punchTasks[peer]?.cancel()
            punchTasks[peer] = nil
            return true
        }
        if !candidates.isEmpty {
            TrellisLog.node.info("path upgrade failed \(TrellisLog.prefix(peer), privacy: .public)")
        }
        return false
    }

    private func startPunch(_ peer: PeerID) async {
        guard punchTasks[peer] == nil else { return }
        punchTasks[peer] = Task { await self.runPunch(peer) }
    }

    private func runPunch(_ peer: PeerID) async {
        defer {
            punchTasks[peer] = nil
            punchTokens[peer] = nil
        }
        guard sessions[peer] != nil else { return }
        let local = identity.publicIdentity.peerID
        let started = ContinuousClock.now
        let token = SystemRandom.bytes(16)
        punchTokens[peer] = token
        guard let reply = await exchangePunch(peer, frame: PunchFrame(step: 1, delayMillis: 0, token: token)), reply.step == 1 else { return }
        let shared = sharedPunchToken(local: local, peer: peer, offered: token, reply: reply)
        if shared != token {
            punchTokens[peer] = shared
            try? await sessions[peer]?.transmit(punchData(PunchFrame(step: 1, delayMillis: 0, token: shared)), protocolID: TrellisProtocol.punch, metered: false)
        }
        let elapsed = ContinuousClock.now - started
        let millis = UInt32(min(2_000, max(0, elapsed.components.seconds * 1_000 + elapsed.components.attoseconds / 1_000_000_000_000_000)))
        try? await sessions[peer]?.transmit(punchData(PunchFrame(step: 2, delayMillis: millis, token: shared)), protocolID: TrellisProtocol.punch, metered: false)
        if millis > 0 { try? await Task.sleep(for: .milliseconds(millis)) }
        guard let session = sessions[peer], await session.path == .relay else { return }
        let publics = (directory[peer] ?? []).filter { $0.address?.reach == .publicInternet }
        await connector.sendPunchProbes(to: publics.compactMap(\.address), token: shared, local: local)
        _ = await promote(peer, session: session, candidates: publics)
    }

    private func sharedPunchToken(local: PeerID, peer: PeerID, offered: Data, reply: PunchFrame) -> Data {
        guard local.hex > peer.hex, reply.token.count == 16 else { return offered }
        return reply.token
    }

    private func exchangePunch(_ peer: PeerID, frame: PunchFrame) async -> PunchFrame? {
        await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<PunchFrame?, Never>) in
                punchWaiters[peer] = continuation
                Task { try? await self.sessions[peer]?.transmit(self.punchData(frame), protocolID: TrellisProtocol.punch, metered: false) }
                Task {
                    try? await Task.sleep(for: .seconds(2))
                    await self.failPunch(peer)
                }
            }
        } onCancel: {
            Task { await self.failPunch(peer) }
        }
    }

    private func failPunch(_ peer: PeerID) {
        punchWaiters.removeValue(forKey: peer)?.resume(returning: nil)
    }

    private func handlePunch(_ peer: PeerID, _ body: Data) async {
        guard await allowsDirect(peer) else { return }
        guard let frame = try? JSONDecoder().decode(PunchFrame.self, from: body) else { return }
        if frame.step == 1, let waiter = punchWaiters[peer] {
            let owned = punchTokens[peer]
            let local = identity.publicIdentity.peerID
            let theirsWins = local.hex > peer.hex && frame.token.count == 16 && frame.token != owned
            let echo = owned == nil || frame.token == owned
            if theirsWins || echo {
                punchWaiters[peer] = nil
                waiter.resume(returning: frame)
            }
            return
        }
        if let waiter = punchWaiters.removeValue(forKey: peer) {
            waiter.resume(returning: frame)
            return
        }
        if frame.step == 1 {
            let token = frame.token.count == 16 ? frame.token : SystemRandom.bytes(16)
            try? await sessions[peer]?.transmit(punchData(PunchFrame(step: 1, delayMillis: 0, token: token)), protocolID: TrellisProtocol.punch, metered: false)
            return
        }
        guard frame.step == 2, frame.token.count == 16 else { return }
        if frame.delayMillis > 0 {
            try? await Task.sleep(for: .milliseconds(frame.delayMillis))
        }
        let addresses = (directory[peer] ?? []).compactMap(\.address).filter { $0.reach == .publicInternet }
        await connector.sendPunchProbes(to: addresses, token: frame.token, local: identity.publicIdentity.peerID)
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
                    await self.noteFailure(peer, candidate)
                    last = error
                }
            }
            throw last
        }
    }

    private func noteFailure(_ peer: PeerID, _ candidate: Candidate) {
        let previous = failedCandidates[peer]
        failedCandidates[peer] = candidate
        if previous != candidate {
            emit(.pathUpgradeFailed(peer))
        }
    }

    private func scheduleReconnect(_ peer: PeerID) {
        guard !suspended, sessions[peer] == nil, reconnectable.contains(peer), maintained.contains(peer) else { return }
        guard reconnectTasks[peer] == nil else { return }
        reconnectTasks[peer] = Task {
            var attempt = 0
            while !Task.isCancelled, attempt < 5 {
                let shift = min(attempt, 4)
                try? await Task.sleep(for: .seconds(1 << shift))
                attempt += 1
                guard !Task.isCancelled else { return }
                guard await self.sessions[peer] == nil, await self.reconnectable.contains(peer), await self.maintained.contains(peer) else { break }
                await self.noteReconnect(peer, attempt: attempt)
                if (try? await self.dial(peer)) != nil { break }
            }
            await self.finishReconnect(peer)
        }
    }

    private func noteReconnect(_ peer: PeerID, attempt: Int) {
        reconnectAttempts[peer] = attempt
        emit(.reconnecting(peer, attempt))
    }

    private func finishReconnect(_ peer: PeerID) {
        reconnectTasks[peer] = nil
    }

    private func beginEstablish(_ peer: PeerID) {
        establishing[peer, default: 0] += 1
    }

    private func endEstablish(_ peer: PeerID) async {
        establishing[peer] = max(0, (establishing[peer] ?? 1) - 1)
        guard establishing[peer] == 0, inboundHandshakes == 0, let session = quietDrops.removeValue(forKey: peer) else { return }
        await dropIfCurrent(peer, session: session, end: .error(.connectionClosed))
    }

    private func flushQuietDrops() async {
        guard inboundHandshakes == 0 else { return }
        let pending = quietDrops
        for (peer, session) in pending where establishing[peer, default: 0] == 0 {
            quietDrops[peer] = nil
            await dropIfCurrent(peer, session: session, end: .error(.connectionClosed))
        }
    }

    private func dropIfCurrent(_ peer: PeerID, session: PeerSession, end: SessionEnd) async {
        guard sessions[peer] === session else { return }
        if establishing[peer, default: 0] > 0 {
            quietDrops[peer] = session
            return
        }
        await drop(peer, end: end, allowReconnect: true)
    }

    private func drop(_ peer: PeerID, end: SessionEnd, allowReconnect: Bool) async {
        guard sessions[peer] != nil else { return }
        sessions[peer] = nil
        identities[peer] = nil
        assessments[peer] = nil
        addresses[peer] = nil
        admissionOrder[peer] = nil
        datagramGeneration[peer] = nil
        datagramNoted.remove(peer)
        publishedCandidatesTo.remove(peer)
        idleTasks[peer]?.cancel()
        upgradeTasks[peer]?.cancel()
        punchTasks[peer]?.cancel()
        punchTasks[peer] = nil
        reassign()
        await applyQuotas()
        emit(.disconnected(peer, end))
        if allowReconnect, maintained.contains(peer) {
            reconnectable.insert(peer)
            scheduleReconnect(peer)
        }
    }
}

private func sessionEnd(_ error: Error) -> SessionEnd {
    if error is CancellationError { return .error(.cancelled) }
    if let p2p = error as? P2PError { return .error(p2p) }
    return .error(.connectionClosed)
}

private func peerFrom(_ error: P2PError) -> PeerID? {
    if case .trustRejected(let peer) = error { return peer }
    return nil
}

extension SessionEnd {
    fileprivate var thrown: P2PError {
        switch self {
        case .closed:
            return .connectionClosed
        case .error(let error):
            return error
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
