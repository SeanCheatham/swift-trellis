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

@Test func exchangedCandidatesAndSessionLookupAreVisibleToTheApp() async throws {
    let fabric = InProcessFabric()
    let alice = try SoftwareNodeIdentity(hybridP256: false)
    let bob = try SoftwareNodeIdentity(hybridP256: false)
    let address = SocketAddress(host: "10.1.1.1", port: 9443)
    let bobConnector = AdvertisingConnector(
        inner: InProcessConnector(fabric: fabric, local: bob.publicIdentity.peerID),
        advertised: [Candidate(path: .lan, address: address)]
    )
    let nodeA = P2PNode(identity: alice, connector: InProcessConnector(fabric: fabric, local: alice.publicIdentity.peerID))
    let nodeB = P2PNode(identity: bob, connector: bobConnector)
    try await nodeA.listen()
    _ = try await nodeB.dial(alice.publicIdentity.peerID)
    let bobID = bob.publicIdentity.peerID
    var remembered: [Candidate] = []
    for _ in 0..<100 {
        remembered = await nodeA.rememberedCandidates(for: bobID)
        if remembered.contains(where: { $0.address == address }) { break }
        try await Task.sleep(for: .milliseconds(5))
    }
    #expect(remembered.contains(where: { $0.address == address }))
    var session: PeerSession?
    for _ in 0..<100 {
        session = await nodeA.session(for: bobID)
        if session != nil { break }
        try await Task.sleep(for: .milliseconds(5))
    }
    #expect(await session?.peer == bobID)
    #expect(await nodeA.connectedPeers() == [bobID])
    #expect(await nodeA.peerIdentity(bobID)?.peerID == bobID)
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

@Test func bonjourServiceTypeRejectsANameThatIsNotAService() {
    #expect(BonjourServiceType.isValid("_trellis._udp"))
    #expect(BonjourServiceType.isValid("_my-app._tcp"))
    #expect(throws: P2PError.self) { try BonjourServiceType(parsing: "trellis") }
    #expect(throws: P2PError.self) { try BonjourServiceType(parsing: "_this-name-is-too-long._udp") }
}

@Test func reflexiveAddressRequiresTwoMatchingPublicObservations() {
    let agreed = SocketAddress(host: "203.0.113.10", port: 40000)
    #expect(ReflexiveAgreement.address([agreed, agreed]) == agreed)
    #expect(ReflexiveAgreement.address([agreed]) == nil)
    #expect(ReflexiveAgreement.address([agreed, SocketAddress(host: "203.0.113.10", port: 40001)]) == nil)
    #expect(ReflexiveAgreement.address([
        SocketAddress(host: "10.0.0.2", port: 9),
        SocketAddress(host: "10.0.0.2", port: 9),
    ]) == nil)
    #expect(HostReach.of("100.64.0.1") == .unusable)
    #expect(HostReach.of("192.168.1.9") == .local)
    #expect(HostReach.of("2001:db8::1") == .publicInternet)
}

private struct AdvertisingConnector: NodeConnector {
    var inner: InProcessConnector
    var advertised: [Candidate]

    func localCandidates() async -> [Candidate] { advertised }
    func candidates(for peer: PeerID) async -> [Candidate] { await inner.candidates(for: peer) }
    func connect(peer: PeerID, candidate: Candidate) async throws -> any MultiplexedLink {
        try await inner.connect(peer: peer, candidate: candidate)
    }
    func listen() async throws -> any ListeningLink { try await inner.listen() }
    func openRelay(to peer: PeerID) async throws -> any MultiplexedLink { try await inner.openRelay(to: peer) }
    func relayIncoming() async -> AsyncStream<any MultiplexedLink> { await inner.relayIncoming() }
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
