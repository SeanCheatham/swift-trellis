import Foundation
import P2PNode
import P2PTransport
import Testing
import TrellisTesting

@Test func defaultPathsPublishCandidatesAndLeaveTheRelay() async throws {
    let harness = try await RelayHarness.make()
    let aliceAddress = SocketAddress(host: "10.1.1.1", port: 9443)
    let bobAddress = SocketAddress(host: "10.2.2.2", port: 9443)
    let nodeA = harness.node(
        identity: harness.alice,
        advertised: [Candidate(path: .lan, address: aliceAddress)],
        decoy: false
    )
    let nodeB = harness.node(
        identity: harness.bob,
        advertised: [Candidate(path: .lan, address: bobAddress)],
        decoy: false
    )
    try await nodeA.listen()
    _ = try await nodeB.dial(harness.alice.publicIdentity.peerID)
    let bobID = harness.bob.publicIdentity.peerID
    var remembered: [Candidate] = []
    var path: PathKind?
    for _ in 0..<80 {
        remembered = await nodeA.rememberedCandidates(for: bobID)
        path = await nodeA.session(for: bobID)?.path
        if remembered.contains(where: { $0.address == bobAddress }), path == .lan { break }
        try await Task.sleep(for: .milliseconds(25))
    }
    #expect(remembered.contains(where: { $0.address == bobAddress }))
    #expect(path == .lan)
    #expect(await harness.directDials.count >= 1)
    await nodeA.shutdown()
    await nodeB.shutdown()
}

@Test func relayOnlyKeepsStrangersOnTheRelay() async throws {
    let harness = try await RelayHarness.make()
    let paths = RelayOnlyPaths(minimumTier: .routing)
    let aliceAddress = SocketAddress(host: "10.1.1.1", port: 9443)
    let bobAddress = SocketAddress(host: "10.2.2.2", port: 9443)
    let nodeA = harness.node(
        identity: harness.alice,
        advertised: [Candidate(path: .lan, address: aliceAddress)],
        paths: paths,
        decoy: true
    )
    let nodeB = harness.node(
        identity: harness.bob,
        advertised: [Candidate(path: .lan, address: bobAddress)],
        paths: paths,
        decoy: true
    )
    try await nodeA.listen()
    let session = try await nodeB.dial(harness.alice.publicIdentity.peerID)
    #expect(await session.path == .relay)
    let bobID = harness.bob.publicIdentity.peerID
    let aliceID = harness.alice.publicIdentity.peerID
    try await Task.sleep(for: .milliseconds(200))
    #expect(await nodeA.rememberedCandidates(for: bobID).isEmpty)
    #expect(await nodeB.rememberedCandidates(for: aliceID).isEmpty)
    #expect(await nodeA.session(for: bobID)?.path == .relay)
    #expect(await harness.directDials.count == 0)
    await nodeA.shutdown()
    await nodeB.shutdown()
}

@Test func routingTierPublishesCandidatesAndUpgrades() async throws {
    let harness = try await RelayHarness.make()
    let trust = FixedTrust(TrustAssessment(tier: .basic, enforceFairness: true))
    let paths = RelayOnlyPaths(minimumTier: .routing)
    let aliceAddress = SocketAddress(host: "10.1.1.1", port: 9443)
    let bobAddress = SocketAddress(host: "10.2.2.2", port: 9443)
    let nodeA = harness.node(
        identity: harness.alice,
        advertised: [Candidate(path: .lan, address: aliceAddress)],
        trust: trust,
        paths: paths,
        decoy: true
    )
    let nodeB = harness.node(
        identity: harness.bob,
        advertised: [Candidate(path: .lan, address: bobAddress)],
        trust: trust,
        paths: paths,
        decoy: true
    )
    try await nodeA.listen()
    _ = try await nodeB.dial(harness.alice.publicIdentity.peerID)
    let bobID = harness.bob.publicIdentity.peerID
    let aliceID = harness.alice.publicIdentity.peerID
    for _ in 0..<40 {
        if await nodeA.session(for: bobID) != nil { break }
        try await Task.sleep(for: .milliseconds(10))
    }
    #expect(await nodeA.session(for: bobID)?.path == .relay)
    #expect(await harness.directDials.count == 0)

    await trust.set(TrustAssessment(tier: .routing, enforceFairness: true, introduced: true))
    await nodeA.refreshTrust(harness.bob.publicIdentity)
    await nodeB.refreshTrust(harness.alice.publicIdentity)
    var remembered: [Candidate] = []
    var path: PathKind?
    for _ in 0..<80 {
        remembered = await nodeA.rememberedCandidates(for: bobID)
        path = await nodeA.session(for: bobID)?.path
        if remembered.contains(where: { $0.address == bobAddress }), path == .lan { break }
        try await Task.sleep(for: .milliseconds(25))
    }
    #expect(remembered.contains(where: { $0.address == bobAddress }))
    #expect(await nodeB.rememberedCandidates(for: aliceID).contains(where: { $0.address == aliceAddress }))
    #expect(path == .lan)
    #expect(await harness.directDials.count >= 1)
    await nodeA.shutdown()
    await nodeB.shutdown()
}

private actor DirectDials {
    private(set) var count = 0
    func mark() { count += 1 }
}

private actor FixedTrust: IdentityTrustPolicy {
    private var assessment: TrustAssessment

    init(_ assessment: TrustAssessment) {
        self.assessment = assessment
    }

    func set(_ assessment: TrustAssessment) {
        self.assessment = assessment
    }

    func evaluate(_ identity: PeerPublicIdentity) async throws {}

    func assessment(for identity: PeerPublicIdentity) async -> TrustAssessment {
        assessment
    }
}

private struct RelayHarness {
    var fabric: InProcessFabric
    var alice: SoftwareNodeIdentity
    var bob: SoftwareNodeIdentity
    var directDials: DirectDials

    static func make() async throws -> RelayHarness {
        RelayHarness(
            fabric: InProcessFabric(),
            alice: try SoftwareNodeIdentity(hybridP256: false),
            bob: try SoftwareNodeIdentity(hybridP256: false),
            directDials: DirectDials()
        )
    }

    func node(
        identity: SoftwareNodeIdentity,
        advertised: [Candidate],
        trust: (any IdentityTrustPolicy)? = nil,
        paths: any PathPolicy = AllowDirectPaths(),
        decoy: Bool
    ) -> P2PNode {
        let connector = RelayFabricConnector(
            inner: InProcessConnector(fabric: fabric, local: identity.publicIdentity.peerID),
            advertised: advertised,
            directDials: directDials,
            decoy: decoy
        )
        if let trust {
            return P2PNode(identity: identity, connector: connector, trust: trust, paths: paths)
        }
        return P2PNode(identity: identity, connector: connector, paths: paths)
    }
}

private struct RelayFabricConnector: NodeConnector {
    var inner: InProcessConnector
    var advertised: [Candidate]
    var directDials: DirectDials
    var decoy: Bool

    func localCandidates() async -> [Candidate] { advertised }

    func candidates(for peer: PeerID) async -> [Candidate] {
        var candidates = [Candidate(path: .relay)]
        if decoy {
            candidates.append(Candidate(path: .lan, address: SocketAddress(host: "10.8.8.8", port: 9)))
        }
        return candidates
    }

    func connect(peer: PeerID, candidate: Candidate) async throws -> any MultiplexedLink {
        if candidate.path != .relay {
            await directDials.mark()
        }
        return try await inner.connect(peer: peer, candidate: candidate)
    }

    func listen() async throws -> any ListeningLink { try await inner.listen() }

    func openRelay(to peer: PeerID) async throws -> any MultiplexedLink {
        try await inner.connect(peer: peer, candidate: Candidate(path: .relay))
    }

    func relayIncoming() async -> AsyncStream<any MultiplexedLink> {
        await inner.relayIncoming()
    }
}
