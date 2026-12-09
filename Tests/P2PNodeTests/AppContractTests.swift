import Foundation
import P2PNode
import Testing
import TrellisTesting

struct Echo: Codable, Sendable, Equatable {
    var text: String
}

@Test func disconnectDoesNotRedial() async throws {
    let fabric = InProcessFabric()
    let alice = try SoftwareNodeIdentity(hybridP256: false)
    let bob = try SoftwareNodeIdentity(hybridP256: false)
    let nodeA = P2PNode(identity: alice, connector: InProcessConnector(fabric: fabric, local: alice.publicIdentity.peerID))
    let nodeB = P2PNode(identity: bob, connector: InProcessConnector(fabric: fabric, local: bob.publicIdentity.peerID))
    try await nodeA.listen()
    let bobID = bob.publicIdentity.peerID
    _ = try await nodeB.dial(alice.publicIdentity.peerID, maintainConnection: true)
    await nodeB.disconnect(alice.publicIdentity.peerID)
    try await Task.sleep(for: .milliseconds(1500))
    #expect(await nodeB.session(for: alice.publicIdentity.peerID) == nil)
    #expect(await nodeA.session(for: bobID) == nil)
    await nodeA.shutdown()
    await nodeB.shutdown()
}

@Test func maintainedSessionReconnectsAfterTheRemoteCloses() async throws {
    let fabric = InProcessFabric()
    let alice = try SoftwareNodeIdentity(hybridP256: false)
    let bob = try SoftwareNodeIdentity(hybridP256: false)
    let nodeA = P2PNode(identity: alice, connector: InProcessConnector(fabric: fabric, local: alice.publicIdentity.peerID))
    let nodeB = P2PNode(identity: bob, connector: InProcessConnector(fabric: fabric, local: bob.publicIdentity.peerID))
    let events = await nodeB.subscribe()
    let sawReconnect = EventFlag()
    try await nodeA.listen()
    let aliceID = alice.publicIdentity.peerID
    _ = try await nodeB.dial(aliceID, maintainConnection: true)
    var inbound: PeerSession?
    for _ in 0..<50 {
        inbound = await nodeA.session(for: bob.publicIdentity.peerID)
        if inbound != nil { break }
        try await Task.sleep(for: .milliseconds(10))
    }
    await inbound?.close()
    let watch = Task {
        for await event in events {
            if case .reconnecting(let peer, let attempt) = event, peer == aliceID, attempt == 1 {
                await sawReconnect.mark()
                return
            }
        }
    }
    for _ in 0..<60 {
        if await sawReconnect.seen, await nodeB.session(for: aliceID) != nil { break }
        try await Task.sleep(for: .milliseconds(100))
    }
    #expect(await sawReconnect.seen)
    #expect(await nodeB.session(for: aliceID) != nil)
    watch.cancel()
    await nodeA.shutdown()
    await nodeB.shutdown()
}

@Test func admissionRejectionPublishesNothing() async throws {
    let fabric = InProcessFabric()
    let alice = try SoftwareNodeIdentity(hybridP256: false)
    let bob = try SoftwareNodeIdentity(hybridP256: false)
    let nodeA = P2PNode(
        identity: alice,
        connector: InProcessConnector(fabric: fabric, local: alice.publicIdentity.peerID),
        admission: RejectPeers()
    )
    let nodeB = P2PNode(
        identity: bob,
        connector: InProcessConnector(fabric: fabric, local: bob.publicIdentity.peerID),
        admission: RejectPeers()
    )
    let events = await nodeA.subscribe()
    let failed = EventFlag()
    try await nodeA.listen()
    let bobID = bob.publicIdentity.peerID
    let dialed = await Task { try await nodeB.dial(alice.publicIdentity.peerID) }.result
    guard case .failure(let error) = dialed else {
        Issue.record("rejected peer was dialed")
        return
    }
    #expect(String(describing: error).contains("trust"))
    let watch = Task {
        for await event in events {
            if case .handshakeFailed(let peer, _) = event, peer == bobID {
                await failed.mark()
                return
            }
        }
    }
    for _ in 0..<50 {
        if await failed.seen { break }
        try await Task.sleep(for: .milliseconds(20))
    }
    #expect(await failed.seen)
    #expect(await nodeA.session(for: bobID) == nil)
    #expect(await nodeA.rememberedCandidates(for: bobID).isEmpty)
    watch.cancel()
    await nodeA.shutdown()
    await nodeB.shutdown()
}

@Test func requestHelperAndControlLimitAndUnhandledProtocol() async throws {
    let fabric = InProcessFabric()
    let alice = try SoftwareNodeIdentity(hybridP256: false)
    let bob = try SoftwareNodeIdentity(hybridP256: false)
    let limits = ResourceLimits(idleTimeout: .seconds(30), maxControlBytes: 8)
    let nodeA = P2PNode(
        identity: alice,
        connector: InProcessConnector(fabric: fabric, local: alice.publicIdentity.peerID, limits: limits),
        limits: limits
    )
    let nodeB = P2PNode(
        identity: bob,
        connector: InProcessConnector(fabric: fabric, local: bob.publicIdentity.peerID, limits: limits),
        limits: limits
    )
    let events = await nodeA.subscribe()
    await nodeA.registerRequest(protocolID: "app.echo") { _, body in
        body
    }
    try await nodeA.listen()
    let session = try await nodeB.dial(alice.publicIdentity.peerID)
    let reply = try await session.request(Data("abc".utf8), protocolID: "app.echo", timeout: .seconds(2))
    #expect(reply == Data("abc".utf8))
    let tooBig = await Task {
        try await session.send(Data(repeating: 1, count: 9), protocolID: "app.bulk")
    }.result
    guard case .failure(let error) = tooBig else {
        Issue.record("oversized control message was sent")
        return
    }
    let description = String(describing: error)
    #expect(description.contains("app.bulk"))
    #expect(description.contains("8"))
    let unhandled = EventFlag()
    try await session.send(Data("x".utf8), protocolID: "app.missing")
    let watch = Task {
        for await event in events {
            if case .unhandled(_, let protocolID) = event, protocolID == "app.missing" {
                await unhandled.mark()
                return
            }
        }
    }
    for _ in 0..<50 {
        if await unhandled.seen { break }
        try await Task.sleep(for: .milliseconds(20))
    }
    #expect(await unhandled.seen)
    watch.cancel()
    await nodeA.shutdown()
    await nodeB.shutdown()
}

@Test func contactCardDialsAndRemembersTheName() async throws {
    let fabric = InProcessFabric()
    let alice = try SoftwareNodeIdentity(hybridP256: false)
    let bob = try SoftwareNodeIdentity(hybridP256: false)
    let nodeA = P2PNode(identity: alice, connector: InProcessConnector(fabric: fabric, local: alice.publicIdentity.peerID))
    let nodeB = P2PNode(identity: bob, connector: InProcessConnector(fabric: fabric, local: bob.publicIdentity.peerID))
    try await nodeA.listen()
    let card = try await nodeA.issueContact(displayName: "Alice")
    let session = try await nodeB.dial(card)
    #expect(await session.peer == alice.publicIdentity.peerID)
    #expect(await nodeB.displayName(for: alice.publicIdentity.peerID) == "Alice")
    await nodeA.shutdown()
    await nodeB.shutdown()
}

private struct RejectPeers: PeerAdmission {
    func decide(_ identity: PeerPublicIdentity) async -> Admission { .reject }
}

private actor EventFlag {
    private(set) var seen = false
    func mark() { seen = true }
}
