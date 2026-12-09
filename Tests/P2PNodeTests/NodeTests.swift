import Foundation
import P2PNode
import P2PRelayServer
import P2PTransport
import P2PTraversal
import Testing
import TrellisTesting

@testable import P2PNode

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

@Test func listenRegistersWithTheConfiguredRelay() async throws {
    let relay = RelayServer()
    let listener = try await QUICListener.listen(port: 0, identity: try EphemeralTLSIdentity.make(), limits: .default)
    let port = await listener.port
    let serving = Task {
        while !Task.isCancelled {
            do {
                let link = try await listener.accept()
                guard let quic = link as? QUICLink else { continue }
                let inbound = try await quic.nextInbound()
                let binding = try await quic.channelBinding()
                await relay.attach(inbound.channel, binding: binding, observed: await quic.remoteAddress())
            } catch {
                return
            }
        }
    }
    let alice = try SoftwareNodeIdentity(hybridP256: false)
    let connector = SystemConnector(
        identity: alice,
        relay: SocketAddress(host: "127.0.0.1", port: port),
        port: 0
    )
    let node = P2PNode(identity: alice, connector: connector)
    try await node.listen()
    var reserved = false
    for _ in 0..<80 {
        if await relay.clientCount >= 1 {
            reserved = true
            break
        }
        try await Task.sleep(for: .milliseconds(50))
    }
    #expect(reserved)
    serving.cancel()
    await listener.stop()
    await node.shutdown()
}

@Test func shutdownReleasesTheListenPortAndDropsTheRelay() async throws {
    let relay = RelayServer()
    let listener = try await QUICListener.listen(port: 0, identity: try EphemeralTLSIdentity.make(), limits: .default)
    let relayPort = await listener.port
    let serving = Task {
        while !Task.isCancelled {
            do {
                let link = try await listener.accept()
                guard let quic = link as? QUICLink else { continue }
                let inbound = try await quic.nextInbound()
                let binding = try await quic.channelBinding()
                await relay.attach(inbound.channel, binding: binding, observed: await quic.remoteAddress())
            } catch {
                return
            }
        }
    }
    let alice = try SoftwareNodeIdentity(hybridP256: false)
    let connector = SystemConnector(
        identity: alice,
        relay: SocketAddress(host: "127.0.0.1", port: relayPort),
        port: 0
    )
    let node = P2PNode(identity: alice, connector: connector)
    let events = await node.subscribe()
    try await node.listen()
    var nodePort: UInt16 = 0
    var iterator = events.makeAsyncIterator()
    if case .listening(let port) = await iterator.next() {
        nodePort = port
    }
    var reserved = false
    for _ in 0..<80 {
        if await relay.clientCount >= 1 {
            reserved = true
            break
        }
        try await Task.sleep(for: .milliseconds(50))
    }
    #expect(reserved)
    await node.shutdown()
    var dropped = false
    for _ in 0..<40 {
        if await relay.clientCount == 0 {
            dropped = true
            break
        }
        try await Task.sleep(for: .milliseconds(25))
    }
    #expect(dropped)
    try await Task.sleep(for: .milliseconds(150))
    #expect(await relay.clientCount == 0)
    let rebound = try await QUICListener.listen(port: nodePort, identity: try EphemeralTLSIdentity.make(), limits: .default)
    #expect(await rebound.port == nodePort)
    await rebound.stop()
    serving.cancel()
    await listener.stop()
}

@Test func subscribersBothSeeTheSameEvent() async throws {
    let identity = try SoftwareNodeIdentity(hybridP256: false)
    let node = P2PNode(identity: identity, connector: InProcessConnector(fabric: InProcessFabric(), local: identity.publicIdentity.peerID))
    let first = await node.subscribe()
    let second = await node.subscribe()
    try await node.listen()
    var left = first.makeAsyncIterator()
    var right = second.makeAsyncIterator()
    let firstEvent = await left.next()
    let secondEvent = await right.next()
    #expect(firstEvent == .listening(0))
    #expect(firstEvent == secondEvent)
    await node.shutdown()
}

@Test func openedStreamDeliversRawBytes() async throws {
    let fabric = InProcessFabric()
    let alice = try SoftwareNodeIdentity(hybridP256: false)
    let bob = try SoftwareNodeIdentity(hybridP256: false)
    let nodeA = P2PNode(identity: alice, connector: InProcessConnector(fabric: fabric, local: alice.publicIdentity.peerID))
    let nodeB = P2PNode(identity: bob, connector: InProcessConnector(fabric: fabric, local: bob.publicIdentity.peerID))
    let incoming = AsyncStream.makeStream(of: Data.self)
    await nodeA.registerStream(protocolID: "app.bytes") { _, channel in
        if let data = try? await channel.receive() {
            incoming.continuation.yield(data)
        }
    }
    try await nodeA.listen()
    let session = try await nodeB.dial(alice.publicIdentity.peerID)
    let stream = try await session.openStream(protocolID: "app.bytes", direction: .bidirectional)
    try await stream.send(Data("raw-bytes".utf8))
    var iterator = incoming.stream.makeAsyncIterator()
    let received = await iterator.next()
    #expect(received == Data("raw-bytes".utf8))
    await nodeA.shutdown()
    await nodeB.shutdown()
}

@Test func simultaneousDialKeepsTheConnectionOpenedByTheSmallerPeer() async throws {
    let fabric = InProcessFabric()
    let alice = try SoftwareNodeIdentity(hybridP256: false)
    let bob = try SoftwareNodeIdentity(hybridP256: false)
    let nodeA = P2PNode(identity: alice, connector: InProcessConnector(fabric: fabric, local: alice.publicIdentity.peerID))
    let nodeB = P2PNode(identity: bob, connector: InProcessConnector(fabric: fabric, local: bob.publicIdentity.peerID))
    let dropped = DropFlag()
    let events = await nodeA.subscribe()
    let watch = Task {
        for await event in events {
            if case .disconnected = event { await dropped.mark() }
        }
    }
    try await nodeA.listen()
    try await nodeB.listen()
    async let dialA = nodeA.dial(bob.publicIdentity.peerID)
    async let dialB = nodeB.dial(alice.publicIdentity.peerID)
    _ = try await dialA
    _ = try await dialB
    try await Task.sleep(for: .milliseconds(100))
    let aliceID = alice.publicIdentity.peerID
    let bobID = bob.publicIdentity.peerID
    let onAlice = await nodeA.session(for: bobID)
    let onBob = await nodeB.session(for: aliceID)
    let aliceInitiated = aliceID.hex < bobID.hex
    #expect(await onAlice?.localIsInitiator == aliceInitiated)
    #expect(await onBob?.localIsInitiator == !aliceInitiated)
    #expect(await dropped.seen == false)
    watch.cancel()
    let note = AsyncStream.makeStream(of: String.self)
    await nodeA.register(protocolID: "chat") { _, body in
        note.continuation.yield(String(decoding: body, as: UTF8.self))
    }
    try await onBob?.send(Data("still-up".utf8), protocolID: "chat")
    var iterator = note.stream.makeAsyncIterator()
    #expect(await iterator.next() == "still-up")
    await nodeA.shutdown()
    await nodeB.shutdown()
}

@Test func replacingThePathKeepsBytesTheOldChannelAccepted() async throws {
    let alice = try SoftwareNodeIdentity(hybridP256: false)
    let bob = try SoftwareNodeIdentity(hybridP256: false)
    let limits = ResourceLimits(idleTimeout: .seconds(30))
    let (left, right) = FramedLink.pair(limits: limits, path: .relay)
    try await Task.sleep(for: .milliseconds(20))
    async let openedA = sealedSession(left, identity: alice, role: .initiator, limits: limits)
    async let openedB = sealedSession(right, identity: bob, role: .responder, limits: limits)
    let sessionA = try await openedA
    let sessionB = try await openedB
    let incoming = AsyncStream.makeStream(of: Int.self)
    let reader = Task {
        var count = 0
        while count < 12 {
            let frame = try await sessionB.receiveFrame()
            count += 1
            incoming.continuation.yield(frame.body.count)
        }
    }
    let sending = Task {
        for index in 0..<12 {
            try await sessionA.send(Data(repeating: UInt8(index), count: 4), protocolID: "bulk")
        }
    }
    try await Task.sleep(for: .milliseconds(10))
    let (nextLeft, nextRight) = FramedLink.pair(limits: limits, path: .lan)
    try await Task.sleep(for: .milliseconds(20))
    async let upgradedA = sealedChannel(nextLeft, identity: alice, role: .initiator)
    async let upgradedB = sealedChannel(nextRight, identity: bob, role: .responder)
    let channelA = try await upgradedA
    let channelB = try await upgradedB
    async let replacedA: Void = sessionA.replace(app: channelA.channel, link: nextLeft, path: .lan)
    async let replacedB: Void = sessionB.replace(app: channelB.channel, link: nextRight, path: .lan)
    _ = await replacedA
    _ = await replacedB
    try await sending.value
    var iterator = incoming.stream.makeAsyncIterator()
    var total = 0
    for _ in 0..<12 {
        total += await iterator.next() ?? 0
    }
    #expect(total == 48)
    reader.cancel()
    await sessionA.close()
    await sessionB.close()
}

private func sealedSession(
    _ link: FramedLink,
    identity: SoftwareNodeIdentity,
    role: DirectionRole,
    limits: ResourceLimits
) async throws -> PeerSession {
    let opened = try await sealedChannel(link, identity: identity, role: role)
    return PeerSession(
        peer: opened.peer,
        path: await link.path().kind,
        app: opened.channel,
        link: link,
        keys: opened.keys,
        role: role,
        limits: limits
    )
}

private func sealedChannel(
    _ link: any MultiplexedLink,
    identity: SoftwareNodeIdentity,
    role: DirectionRole
) async throws -> (channel: SealedChannel, keys: SessionKeys, peer: PeerID) {
    let raw: any MessageChannel
    if role == .initiator {
        raw = try await link.openStream(.bidirectional)
    } else {
        raw = try await link.nextInbound().channel
    }
    let result = try await Handshaker(
        identity: identity,
        channelBinding: try await link.channelBinding()
    ).run(over: raw, role: role)
    return (
        SealedChannel(raw: raw, sendKey: role.sendKey(result.keys), receiveKey: role.receiveKey(result.keys)),
        result.keys,
        result.peer.peerID
    )
}

private actor DropFlag {
    private(set) var seen = false
    func mark() { seen = true }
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
