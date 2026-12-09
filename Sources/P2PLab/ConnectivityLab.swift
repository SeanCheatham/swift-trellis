import Foundation
import P2PCore
import P2PCrypto
import P2PRelayServer
import P2PTransport
import P2PTraversal

public struct ConnectivityReport: Sendable, Equatable {
    public var relayDelivered: Bool
    public var relaySawPlaintext: Bool
    public var fullConePunched: Bool
    public var symmetricPunched: Bool
    public var directUpgraded: Bool

    public init(relayDelivered: Bool, relaySawPlaintext: Bool, fullConePunched: Bool, symmetricPunched: Bool, directUpgraded: Bool) {
        self.relayDelivered = relayDelivered
        self.relaySawPlaintext = relaySawPlaintext
        self.fullConePunched = fullConePunched
        self.symmetricPunched = symmetricPunched
        self.directUpgraded = directUpgraded
    }
}

/// Two peers behind NATs, an encrypted relay, and a hole-punch upgrade.
/// The relay only forwards ciphertext. A full-cone pair punches through and
/// moves the session onto a direct link. A symmetric pair stays on the relay.
public enum ConnectivityLab {
    public static let marker = Data("TRELLIS-PLAINTEXT-MARKER-9f3a".utf8)

    public static func run() async throws -> ConnectivityReport {
        let relay = RelayServer()
        await relay.setRecordsPayloads(true)
        let alice = try SoftwareNodeIdentity(hybridP256: false)
        let bob = try SoftwareNodeIdentity(hybridP256: false)
        let relayed = try await relaySession(relay: relay, alice: alice, bob: bob)
        let payloads = await relay.forwardedPayloads
        let sawPlaintext = payloads.contains { $0.range(of: marker) != nil }

        let token = SystemRandom.bytes(16)
        let full = await punch(behavior: .fullCone, token: token, alice: alice.publicIdentity.peerID, bob: bob.publicIdentity.peerID)
        let symmetric = await punch(behavior: .symmetric, token: token, alice: alice.publicIdentity.peerID, bob: bob.publicIdentity.peerID)
        let upgraded = try await directUpgrade(alice: alice, bob: bob)

        return ConnectivityReport(
            relayDelivered: relayed,
            relaySawPlaintext: sawPlaintext,
            fullConePunched: full,
            symmetricPunched: symmetric,
            directUpgraded: upgraded && full && relayed && !sawPlaintext
        )
    }

    private static func relaySession(relay: RelayServer, alice: SoftwareNodeIdentity, bob: SoftwareNodeIdentity) async throws -> Bool {
        let aliceToRelay = MessagePipe(capacity: 1_048_576)
        let relayToAlice = MessagePipe(capacity: 1_048_576)
        let bobToRelay = MessagePipe(capacity: 1_048_576)
        let relayToBob = MessagePipe(capacity: 1_048_576)
        let aliceBinding = Data(repeating: 1, count: 32)
        let bobBinding = Data(repeating: 2, count: 32)
        await relay.attach(DuplexPipe(send: relayToAlice, receive: aliceToRelay), binding: aliceBinding)
        await relay.attach(DuplexPipe(send: relayToBob, receive: bobToRelay), binding: bobBinding)
        let clientA = RelayClient(
            channel: DuplexPipe(send: aliceToRelay, receive: relayToAlice),
            registration: try RelayRegistration.sign(identity: alice, binding: aliceBinding)
        )
        let clientB = RelayClient(
            channel: DuplexPipe(send: bobToRelay, receive: relayToBob),
            registration: try RelayRegistration.sign(identity: bob, binding: bobBinding)
        )
        try await clientA.register()
        try await clientB.register()
        async let dialed = clientA.dial(bob.publicIdentity.peerID)
        let incoming = try await clientB.nextIncoming()
        let circuitB = try await clientB.accept(incoming)
        let circuitA = try await dialed
        let binding = await circuitA.identifier
        let linkA = FramedLink.duplex(circuitA, binding: binding, path: .relay, oddStreamIDs: true)
        let linkB = FramedLink.duplex(circuitB, binding: binding, path: .relay, oddStreamIDs: false)
        async let sealedA = applicationChannel(linkA, identity: alice, role: .initiator)
        async let sealedB = applicationChannel(linkB, identity: bob, role: .responder)
        let outbound = try await sealedA
        let inbound = try await sealedB
        try await outbound.send(marker)
        let received = try await inbound.receive()
        return received == marker
    }

    private static func applicationChannel(_ link: FramedLink, identity: SoftwareNodeIdentity, role: DirectionRole) async throws -> SealedChannel {
        let handshakeChannel: any MessageChannel
        if role == .initiator {
            handshakeChannel = try await link.openStream(.bidirectional)
        } else {
            handshakeChannel = try await link.nextInbound().channel
        }
        let result = try await Handshaker(
            identity: identity,
            channelBinding: try await link.channelBinding()
        ).run(over: handshakeChannel, role: role)
        let application: any MessageChannel
        if role == .initiator {
            application = try await link.openStream(.bidirectional)
        } else {
            application = try await link.nextInbound().channel
        }
        return SealedChannel(
            raw: application,
            sendKey: role.sendKey(result.keys),
            receiveKey: role.receiveKey(result.keys)
        )
    }

    private static func punch(behavior: NATBehavior, token: Data, alice: PeerID, bob: PeerID) async -> Bool {
        let internet = SimulatedInternet()
        let left = await internet.open(behavior)
        let right = await internet.open(behavior)
        guard let observedLeft = try? await reflect(left), let observedRight = try? await reflect(right) else {
            return false
        }
        async let punchedLeft = HolePuncher(token: token, attempts: 8).punch(
            socket: left,
            localPeer: alice,
            candidates: [Candidate(path: .serverReflexive, address: observedRight)]
        )
        async let punchedRight = HolePuncher(token: token, attempts: 8).punch(
            socket: right,
            localPeer: bob,
            candidates: [Candidate(path: .serverReflexive, address: observedLeft)]
        )
        let leftHit = await punchedLeft
        let rightHit = await punchedRight
        return leftHit != nil && rightHit != nil
    }

    private static func reflect(_ socket: VirtualEndpoint) async throws -> SocketAddress {
        let transaction = SystemRandom.bytes(12)
        try await socket.send(Reflector.request(transaction: transaction), to: SimulatedInternet.reflector)
        let reply = try await socket.receive()
        guard let observed = Reflector.parseResponse(reply.payload, transaction: transaction) else {
            throw P2PError.traversalFailed("reflector response was not understood")
        }
        return observed
    }

    private static func directUpgrade(alice: SoftwareNodeIdentity, bob: SoftwareNodeIdentity) async throws -> Bool {
        let (left, right) = FramedLink.pair(path: .serverReflexive)
        async let sealedA = applicationChannel(left, identity: alice, role: .initiator)
        async let sealedB = applicationChannel(right, identity: bob, role: .responder)
        let outbound = try await sealedA
        let inbound = try await sealedB
        let note = Data("upgraded".utf8)
        try await outbound.send(note)
        return try await inbound.receive() == note
    }
}

/// Joins two directional pipes into one full-duplex channel.
public actor DuplexPipe: MessageChannel {
    private let sendPipe: MessagePipe
    private let receivePipe: MessagePipe

    public init(send: MessagePipe, receive: MessagePipe) {
        self.sendPipe = send
        self.receivePipe = receive
    }

    public func send(_ data: Data) async throws {
        try await sendPipe.send(data)
    }

    public func receive() async throws -> Data {
        try await receivePipe.receive()
    }

    public func close() async {
        await sendPipe.close()
        await receivePipe.close()
    }
}
