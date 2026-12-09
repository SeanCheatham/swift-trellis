import Foundation
import P2PNode
import Testing
import TrellisTesting

@Test func authenticatedPeersStayAtConnectAndInvitesAreIntroduced() async throws {
    let identity = try syntheticIdentity(1)
    let stranger = try syntheticIdentity(2)
    let open = OpenPolicy()
    #expect(await open.assessment(for: identity) == .unverified)
    try await open.evaluate(stranger)

    let pinned = PinnedKeysPolicy(identities: [identity])
    let introduced = await pinned.assessment(for: identity)
    #expect(introduced.tier == .routing)
    #expect(introduced.introduced)
    #expect(introduced.enforceFairness)
    #expect(await pinned.assessment(for: stranger) == .unverified)
    do {
        try await pinned.evaluate(stranger)
        Issue.record("unpinned peer was accepted")
    } catch let error as P2PError {
        #expect(error == .trustRejected(stranger.peerID))
    }

    let invited = TrustAssessment(tier: .routing, enforceFairness: true, introduced: true)
    let assigned = PeeringPolicy().assign([
        AdmittedPeer(
            peer: identity.peerID,
            assessment: invited,
            address: SocketAddress(host: "203.0.113.8", port: 1),
            admission: 0
        ),
    ])
    #expect(assigned[identity.peerID]?.roles.contains(.routingSlot) == true)
    #expect(assigned[identity.peerID]?.roles.contains(.peerExchange) == true)
}

@Test func diversityCapsAndTiersGateHighLeverageRoles() throws {
    let roomy = PeeringPolicy(
        routingTableSlots: 8,
        maxSlotsPerAccount: 2,
        maxSlotsPerIPPrefix: 8,
        basicBandwidthQuota: 100,
        routingBandwidthQuota: 1_000,
        elevatedBandwidthQuota: 5_000
    )
    let first = try peer(1)
    let second = try peer(2)
    let third = try peer(3)
    let byAccount = roomy.assign([
        admitted(first, tier: .routing, account: "farm", host: "10.1.0.1", admission: 0),
        admitted(second, tier: .routing, account: "farm", host: "10.2.0.1", admission: 1),
        admitted(third, tier: .elevated, account: "farm", host: "10.3.0.1", admission: 2),
    ])
    #expect(byAccount[third]?.roles.contains(.relayPriority) == true)
    #expect(byAccount[first]?.roles.contains(.routingSlot) == true)
    #expect(byAccount[first]?.roles.contains(.relayPriority) == false)
    #expect(byAccount[second]?.roles == .connect)

    let prefixes = PeeringPolicy(routingTableSlots: 8, maxSlotsPerAccount: 8, maxSlotsPerIPPrefix: 1)
    let samePrefix = prefixes.assign([
        admitted(try peer(4), tier: .routing, account: "a", host: "10.1.2.5", admission: 0),
        admitted(try peer(5), tier: .routing, account: "b", host: "10.1.2.9", admission: 1),
        admitted(try peer(6), tier: .routing, account: "c", host: "10.1.3.1", admission: 2),
    ])
    #expect(samePrefix[try peer(4)]?.roles.contains(.routingSlot) == true)
    #expect(samePrefix[try peer(5)]?.roles == .connect)
    #expect(samePrefix[try peer(6)]?.roles.contains(.routingSlot) == true)

    let basicPeer = try peer(7)
    let basics = roomy.assign([
        admitted(basicPeer, tier: .basic, account: "new", host: "10.9.0.1", admission: 0),
    ])
    #expect(basics[basicPeer]?.roles == .connect)
    #expect(basics[basicPeer]?.bandwidthQuota == 100)
    #expect(basics[basicPeer]?.relayPriority == 1)

    let scarce = PeeringPolicy(
        routingTableSlots: 1,
        maxSlotsPerAccount: 4,
        maxSlotsPerIPPrefix: 4,
        routingBandwidthQuota: 1_000,
        elevatedBandwidthQuota: 5_000
    )
    let early = try peer(8)
    let late = try peer(9)
    let contested = scarce.assign([
        admitted(early, tier: .routing, account: "early", host: "10.4.0.1", admission: 0),
        admitted(late, tier: .elevated, account: "late", host: "10.5.0.1", admission: 9),
    ])
    #expect(contested[late]?.roles.contains(.relayPriority) == true)
    #expect(contested[late]?.roles.contains(.elevatedBandwidth) == true)
    #expect(contested[late]?.relayPriority == 100)
    #expect(contested[late]?.bandwidthQuota == 5_000)
    #expect(contested[early]?.roles == .connect)

    let routed = roomy.assign([
        admitted(try peer(12), tier: .routing, account: "routed", host: "10.6.0.1", admission: 0),
    ])
    #expect(routed[try peer(12)]?.roles.contains(.peerExchange) == true)
    #expect(routed[try peer(12)]?.roles.contains(.relayPriority) == false)
    #expect(routed[try peer(12)]?.relayPriority == 40)
    #expect(routed[try peer(12)]?.bandwidthQuota == 1_000)

    let v6 = prefixes.assign([
        admitted(try peer(13), tier: .routing, account: "v6a", host: "2001:db8:1::1", admission: 0),
        admitted(try peer(14), tier: .routing, account: "v6b", host: "2001:db8:1::2", admission: 1),
        admitted(try peer(15), tier: .routing, account: "v6c", host: "2001:db8:2::1", admission: 2),
    ])
    #expect(v6[try peer(13)]?.roles.contains(.routingSlot) == true)
    #expect(v6[try peer(14)]?.roles == .connect)
    #expect(v6[try peer(15)]?.roles.contains(.routingSlot) == true)

    let missing = roomy.assign([
        admitted(try peer(16), tier: .elevated, account: nil, host: "10.8.8.8", admission: 0),
    ])
    #expect(missing[try peer(16)]?.roles == .connect)

    let open = try peer(17)
    let fair = try peer(18)
    let mixed = scarce.assign([
        AdmittedPeer(peer: open, assessment: .unrestricted, admission: 0),
        admitted(fair, tier: .routing, account: "fair", host: "10.7.0.1", admission: 1),
    ])
    #expect(mixed[open]?.roles == .all)
    #expect(mixed[open]?.bandwidthQuota == Int.max)
    #expect(mixed[fair]?.roles.contains(.routingSlot) == true)
}

@Test func nodePromotesRolesAndQuotasFromTheTrustAssessment() async throws {
    let alice = try SoftwareNodeIdentity(hybridP256: false)
    let bob = try SoftwareNodeIdentity(hybridP256: false)
    let trust = ScriptedTrust()
    let basic = TrustAssessment(tier: .basic, accountID: "acct", activeEpochs: 0, enforceFairness: true)
    await trust.seed(alice.publicIdentity, basic)
    await trust.seed(bob.publicIdentity, basic)
    let peering = PeeringPolicy(
        basicBandwidthQuota: 1,
        routingBandwidthQuota: 50_000,
        elevatedBandwidthQuota: 50_000
    )
    let fabric = InProcessFabric()
    let nodeA = P2PNode(
        identity: alice,
        connector: InProcessConnector(fabric: fabric, local: alice.publicIdentity.peerID),
        trust: trust,
        peering: peering
    )
    let nodeB = P2PNode(
        identity: bob,
        connector: InProcessConnector(fabric: fabric, local: bob.publicIdentity.peerID),
        trust: trust,
        peering: peering
    )
    try await nodeA.listen()
    let session = try await nodeB.dial(alice.publicIdentity.peerID)
    let bobID = bob.publicIdentity.peerID
    for _ in 0..<100 {
        if await !nodeA.roles(of: bobID).isEmpty { break }
        try await Task.sleep(for: .milliseconds(5))
    }
    #expect(await nodeA.roles(of: bobID) == .connect)
    #expect(await nodeA.relayPriority(of: bobID) == 1)
    #expect(await nodeA.routingPeers().isEmpty)
    let stranger = try SoftwareNodeIdentity(hybridP256: false)
    let record = try SignedAddressRecord.sign(
        identity: stranger,
        sequence: 1,
        expiresAt: UInt64(Date().timeIntervalSince1970) + 60,
        candidates: [Candidate(path: .lan)]
    )
    let exchange = PeerExchange(peers: [PeerAdvertisement(record: record)])
    #expect(await nodeA.ingestPeerExchange(exchange, from: bobID) == 0)
    #expect(await nodeA.rememberedCandidates(for: stranger.publicIdentity.peerID).isEmpty)

    let denied = await Task { try await session.send(ChatNote(text: "hello"), protocolID: "chat") }.result
    guard case .failure(let error) = denied else {
        Issue.record("basic quota allowed the send")
        return
    }
    let description = String(describing: error)
    #expect(description.contains("bandwidth quota"))
    #expect(description.contains("connect"))
    #expect(description.contains(alice.publicIdentity.peerID.hex))

    await trust.seed(
        alice.publicIdentity,
        TrustAssessment(tier: .elevated, accountID: "acct", activeEpochs: 12, enforceFairness: true)
    )
    await nodeB.refreshTrust(alice.publicIdentity)
    try await session.send(ChatNote(text: "hello"), protocolID: "chat")

    await trust.seed(
        bob.publicIdentity,
        TrustAssessment(tier: .elevated, accountID: "acct", activeEpochs: 12, enforceFairness: true)
    )
    await nodeA.refreshTrust(bob.publicIdentity)
    #expect(await nodeA.roles(of: bobID).contains(.routingSlot))
    #expect(await nodeA.roles(of: bobID).contains(.peerExchange))
    #expect(await nodeA.roles(of: bobID).contains(.relayPriority))
    #expect(await nodeA.relayPriority(of: bobID) == 100)
    #expect(await nodeA.trustTier(of: bobID) == .elevated)
    #expect(await nodeA.ingestPeerExchange(exchange, from: bobID) == 1)
    #expect(await nodeA.rememberedCandidates(for: stranger.publicIdentity.peerID).count == 1)
    #expect(await nodeA.routingPeers() == [bobID])
}

@Test func connectedPeerExchangeReachesTheOtherDirectory() async throws {
    let fabric = InProcessFabric()
    let alice = try SoftwareNodeIdentity(hybridP256: false)
    let bob = try SoftwareNodeIdentity(hybridP256: false)
    let carol = try SoftwareNodeIdentity(hybridP256: false)
    let trust = ScriptedTrust()
    let open = TrustAssessment.unrestricted
    await trust.seed(alice.publicIdentity, open)
    await trust.seed(bob.publicIdentity, open)
    let nodeA = P2PNode(
        identity: alice,
        connector: InProcessConnector(fabric: fabric, local: alice.publicIdentity.peerID),
        trust: trust
    )
    let nodeB = P2PNode(
        identity: bob,
        connector: InProcessConnector(fabric: fabric, local: bob.publicIdentity.peerID),
        trust: trust
    )
    let record = try SignedAddressRecord.sign(
        identity: carol,
        sequence: 1,
        expiresAt: UInt64(Date().timeIntervalSince1970) + 60,
        candidates: [Candidate(path: .lan, address: SocketAddress(host: "10.9.9.9", port: 9443))]
    )
    #expect(await nodeA.ingestRecord(record))
    try await nodeB.listen()
    _ = try await nodeA.dial(bob.publicIdentity.peerID)
    let carolID = carol.publicIdentity.peerID
    var remembered: [Candidate] = []
    for _ in 0..<100 {
        remembered = await nodeB.rememberedCandidates(for: carolID)
        if !remembered.isEmpty { break }
        try await Task.sleep(for: .milliseconds(10))
    }
    #expect(remembered.contains { $0.address?.host == "10.9.9.9" })
    await nodeA.shutdown()
    await nodeB.shutdown()
}

private struct ChatNote: Codable, Sendable {
    var text: String
}

private actor ScriptedTrust: IdentityTrustPolicy {
    private var byPeer: [PeerID: TrustAssessment] = [:]

    func seed(_ identity: PeerPublicIdentity, _ assessment: TrustAssessment) {
        byPeer[identity.peerID] = assessment
    }

    func evaluate(_ identity: PeerPublicIdentity) async throws {
        guard byPeer[identity.peerID] != nil else {
            throw P2PError.trustRejected(identity.peerID)
        }
    }

    func assessment(for identity: PeerPublicIdentity) async -> TrustAssessment {
        byPeer[identity.peerID] ?? .unverified
    }
}

private func peer(_ byte: UInt8) throws -> PeerID {
    try PeerID(bytes: Data(repeating: byte, count: 32))
}

private func syntheticIdentity(_ seed: UInt8) throws -> PeerPublicIdentity {
    try PeerPublicIdentity.make(
        suite: .xwingMLDSA65,
        mldsaPublicKey: Data(repeating: seed, count: PQSizes.mldsaPublicKey),
        p256PublicKey: nil,
        mlkemStaticPublicKey: Data(repeating: seed &+ 1, count: PQSizes.mlkemPublicKey)
    )
}

private func admitted(
    _ peer: PeerID,
    tier: TrustTier,
    account: String?,
    host: String,
    admission: Int
) -> AdmittedPeer {
    AdmittedPeer(
        peer: peer,
        assessment: TrustAssessment(tier: tier, accountID: account, activeEpochs: 0, enforceFairness: true),
        address: SocketAddress(host: host, port: 1),
        admission: admission
    )
}
