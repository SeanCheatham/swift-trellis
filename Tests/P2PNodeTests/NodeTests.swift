import Foundation
import P2PNode
import Testing

struct Note: Codable, Sendable, Equatable {
    var text: String
}

@Test func nodesDialByPeerIDAndExchangeATypedMessage() async throws {
    let fabric = InProcessFabric()
    let alice = try SoftwareNodeIdentity(hybridP256: false)
    let bob = try SoftwareNodeIdentity(hybridP256: false)
    let nodeA = P2PNode(identity: alice, connector: InProcessConnector(fabric: fabric, local: alice.publicIdentity.peerID))
    let nodeB = P2PNode(identity: bob, connector: InProcessConnector(fabric: fabric, local: bob.publicIdentity.peerID))
    let incoming = AsyncStream.makeStream(of: String.self)
    await nodeA.register(protocolID: "chat", as: Note.self) { _, note in
        incoming.continuation.yield(note.text)
    }
    try await nodeA.listen()
    let session = try await nodeB.dial(alice.publicIdentity.peerID)
    #expect(await session.peer == alice.publicIdentity.peerID)
    #expect(await session.path == .loopback)
    try await session.send(Note(text: "hello"), protocolID: "chat")
    var iterator = incoming.stream.makeAsyncIterator()
    let text = await iterator.next()
    #expect(text == "hello")
}

@Test func classicalQUICGroupIsRejectedBeforeTheHandshake() async throws {
    let identity = try SoftwareNodeIdentity(hybridP256: false)
    let node = P2PNode(identity: identity, connector: ClassicalConnector())
    await node.remember(
        identity.publicIdentity.peerID,
        candidates: [Candidate(path: .lan, address: SocketAddress(host: "127.0.0.1", port: 1))]
    )
    let result = await Task {
        try await node.dial(identity.publicIdentity.peerID)
    }.result
    guard case .failure(let error) = result else {
        Issue.record("classical group was accepted")
        return
    }
    #expect(String(describing: error).contains("downgrade"))
}

@Test func connectionLimitRejectsTheNextDial() async throws {
    let fabric = InProcessFabric()
    let alice = try SoftwareNodeIdentity(hybridP256: false)
    let bob = try SoftwareNodeIdentity(hybridP256: false)
    let carol = try SoftwareNodeIdentity(hybridP256: false)
    let limits = ResourceLimits(maxConnections: 1, idleTimeout: .seconds(30))
    let nodeB = P2PNode(
        identity: bob,
        connector: InProcessConnector(fabric: fabric, local: bob.publicIdentity.peerID, limits: limits),
        limits: limits
    )
    let nodeA = P2PNode(identity: alice, connector: InProcessConnector(fabric: fabric, local: alice.publicIdentity.peerID, limits: limits), limits: limits)
    let nodeC = P2PNode(identity: carol, connector: InProcessConnector(fabric: fabric, local: carol.publicIdentity.peerID, limits: limits), limits: limits)
    try await nodeA.listen()
    try await nodeC.listen()
    _ = try await nodeB.dial(alice.publicIdentity.peerID)
    let second = await Task { try await nodeB.dial(carol.publicIdentity.peerID) }.result
    guard case .failure(let error) = second else {
        Issue.record("second connection was allowed")
        return
    }
    #expect(String(describing: error).contains("connection limit"))
}

@Test func sleepSuspendsUpgradeAttempts() async throws {
    let identity = try SoftwareNodeIdentity(hybridP256: false)
    let node = P2PNode(identity: identity, connector: InProcessConnector(fabric: InProcessFabric(), local: identity.publicIdentity.peerID))
    #expect(await node.isSuspended == false)
    await node.handle(.willSleep)
    #expect(await node.isSuspended)
    await node.handle(.didWake)
    #expect(await node.isSuspended == false)
}

private struct ClassicalConnector: NodeConnector {
    func candidates(for peer: PeerID) async -> [Candidate] { [] }
    func connect(peer: PeerID, candidate: Candidate) async throws -> any MultiplexedLink {
        let (link, _) = FramedLink.pair(
            negotiation: .quic(group: "X25519", protocolVersion: 0x0304, cipherSuite: 0x1302),
            path: .lan
        )
        return link
    }
    func listen() async throws -> any ListeningLink { throw P2PError.cancelled }
    func openRelay(to peer: PeerID) async throws -> any MultiplexedLink { throw P2PError.relayUnavailable("none") }
    func relayIncoming() async -> AsyncStream<any MultiplexedLink> {
        AsyncStream { $0.finish() }
    }
}
