import Foundation
import P2PCloudKit
import Testing

@Test func recordNamesAreScopedToTheAppleUserAndSlot() {
    #expect(PeerRecordName.make(userRecordID: "_abc", slot: 0) == "peer-_abc-slot0")
    #expect(PeerRecordName.parse("peer-_abc-def-slot2")?.userRecordID == "_abc-def")
    #expect(PeerRecordName.parse("peer-_abc-def-slot2")?.slot == 2)
    #expect(PeerRecordName.parse("peer-slot0") == nil)
    #expect(PeerRecordName.parse("other-_abc-slot0") == nil)
}

@Test func webServicesAndInPlaceWriteAreRejected() throws {
    #expect(throws: PeerIdentityError.webServicesForbidden) {
        _ = try CloudKitTrustConfiguration(allowsWebServices: true)
    }
    #expect(throws: PeerIdentityError.invalidContainer("com.example.trellis")) {
        _ = try CloudKitTrustConfiguration(scope: .sharedTeam("com.example.trellis"))
    }
    let shared = try CloudKitTrustConfiguration(scope: .sharedTeam("iCloud.com.example.trellis"))
    #expect(shared.scope.containerIdentifier == "iCloud.com.example.trellis")
    let perApp = try CloudKitTrustConfiguration()
    #expect(perApp.scope.containerIdentifier == nil)
    try CloudKitSecurityRoles.validate(authenticated: CloudKitSecurityRoles.authenticated)
    #expect(throws: PeerIdentityError.insecureRoles) {
        try CloudKitSecurityRoles.validate(authenticated: [.create, .read, .write])
    }
    #expect(throws: PeerIdentityError.insecureRoles) {
        try CloudKitSecurityRoles.validate(authenticated: [.create, .read], world: [.read])
    }
}

@Test func slotLimitStopsAThirdKeyAndKeepsTheFirstTwoNames() async throws {
    let store = MemoryPeerIdentityStore()
    let policy = try await makePolicy(store: store, slots: 2)
    let first = try syntheticIdentity(1)
    let second = try syntheticIdentity(2)
    let third = try syntheticIdentity(3)
    let slot0 = try await policy.register(first)
    let slot1 = try await policy.register(second)
    #expect(slot0.recordName == "peer-_userA-slot0")
    #expect(slot0.creatorUserRecordID == "_userA")
    #expect(slot0.slot == 0)
    #expect(slot1.recordName == "peer-_userA-slot1")
    #expect(slot1.slot == 1)
    let again = try await policy.register(first)
    #expect(again.recordName == slot0.recordName)
    #expect(again.creationDate == slot0.creationDate)
    do {
        _ = try await policy.register(third)
        Issue.record("third slot was accepted")
    } catch let error as PeerIdentityError {
        #expect(error == .slotLimit(2))
    }
    #expect(try await store.fetch(named: "peer-_userA-slot2") == nil)
}

@Test func existingRecordsCannotBeOverwrittenAndAMutationIsRejected() async throws {
    let store = MemoryPeerIdentityStore(now: Date(timeIntervalSince1970: 1_700_000_000))
    let draft = PeerIdentityDraft(
        recordName: "peer-_userA-slot0",
        creatorUserRecordID: "_userA",
        slot: 0,
        mldsaPublicKey: Data(repeating: 1, count: 4),
        peerID: Data(repeating: 2, count: 32)
    )
    let created = try await store.create(draft)
    var swapped = draft
    swapped.mldsaPublicKey = Data(repeating: 9, count: 4)
    do {
        _ = try await store.create(swapped)
        Issue.record("in-place write was accepted")
    } catch let error as PeerIdentityError {
        #expect(error == .immutableRecord(draft.recordName))
    }
    let fetched = try await store.fetch(named: draft.recordName)
    #expect(fetched?.mldsaPublicKey == created.mldsaPublicKey)
    #expect(fetched?.creationDate == created.creationDate)

    let identity = try syntheticIdentity(4)
    let policy = try await makePolicy(store: store, slots: 2, ttl: IdentityCacheTTL(fresh: .seconds(0), offline: .seconds(60)))
    let registered = try await policy.register(identity)
    await store.tamper(named: registered.recordName, modificationDate: registered.creationDate.addingTimeInterval(3_600))
    do {
        _ = try await policy.authenticate(identity)
        Issue.record("mutated record was accepted")
    } catch let error as PeerIdentityError {
        #expect(error == .mutatedRecord(registered.recordName))
    }
    do {
        try await policy.evaluate(identity)
        Issue.record("evaluate accepted a mutated record")
    } catch let error as P2PError {
        #expect(error == .trustRejected(identity.peerID))
    }

    let mismatched = PeerIdentityRecord(
        recordName: "peer-_userA-slot1",
        creatorUserRecordID: "_someoneElse",
        slot: 1,
        mldsaPublicKey: identity.mldsaPublicKey,
        peerID: identity.peerID.bytes,
        creationDate: registered.creationDate,
        modificationDate: registered.creationDate
    )
    await store.insert(mismatched)
    await store.tamper(named: registered.recordName, modificationDate: registered.creationDate)
    do {
        _ = try await policy.authenticate(identity)
        Issue.record("creator mismatch was accepted")
    } catch let error as PeerIdentityError {
        #expect(error == .creatorMismatch)
    }
}

@Test func ageAndEpochsPromoteTogetherAndReplacementResetsTheClock() async throws {
    let start = Date(timeIntervalSince1970: 1_700_000_000)
    let birth = start.addingTimeInterval(-40 * 86_400)
    let clock = TestClock(start)
    let criteria = TrustTierCriteria(
        routingMinAge: .seconds(7 * 86_400),
        routingMinEpochs: 3,
        elevatedMinAge: .seconds(30 * 86_400),
        elevatedMinEpochs: 6,
        epochLength: .seconds(86_400),
        epochSkew: 0
    )
    let store = MemoryPeerIdentityStore(now: birth)
    let identity = try SoftwareNodeIdentity(hybridP256: false)
    let cache = try SignedIdentityCache(signer: identity)
    let policy = CloudKitIdentityPolicy(
        store: store,
        cache: cache,
        configuration: try CloudKitTrustConfiguration(
            maxSlotsPerAccount: 2,
            cacheTTL: IdentityCacheTTL(fresh: .seconds(0), offline: .seconds(60)),
            tierCriteria: criteria
        ),
        clock: { clock.date }
    )
    let registered = try await policy.register(identity.publicIdentity)
    let dormant = try await policy.authenticate(identity.publicIdentity)
    #expect(dormant.tier == .basic)
    #expect(dormant.activeEpochs == 0)
    #expect(dormant.accountID == "_userA")
    #expect(dormant.enforceFairness)

    var previous: EpochProof?
    for offset in 0..<6 {
        let now = start.addingTimeInterval(TimeInterval(offset) * 86_400)
        clock.date = now
        let proof = try EpochChain.proof(
            identity: identity,
            epochIndex: criteria.epochIndex(at: now),
            previous: previous
        )
        try await policy.noteEpochProof(proof, for: identity.publicIdentity)
        previous = proof
        let assessment = try await policy.authenticate(identity.publicIdentity)
        if offset == 2 {
            #expect(assessment.tier == .routing)
            #expect(assessment.activeEpochs == 3)
        }
        if offset == 5 {
            #expect(assessment.tier == .elevated)
            #expect(assessment.activeEpochs == 6)
        }
    }

    let ancient = try EpochChain.proof(identity: identity, epochIndex: 1, previous: nil)
    do {
        try await policy.noteEpochProof(ancient, for: identity.publicIdentity)
        Issue.record("a precomputed epoch was accepted")
    } catch let error as PeerIdentityError {
        #expect(error == .invalidEpochProof)
    }

    let first = try EpochChain.proof(identity: identity, epochIndex: 10, previous: nil)
    let skipped = try EpochChain.proof(identity: identity, epochIndex: 12, previous: first)
    let broken = EpochChain.activeStreak(
        proofs: [first, skipped],
        identity: identity.publicIdentity,
        now: Date(timeIntervalSince1970: TimeInterval(12 * 86_400)),
        criteria: criteria
    )
    #expect(broken == 1)

    clock.date = start.addingTimeInterval(5 * 86_400)
    await store.setNow(clock.date.addingTimeInterval(10))
    let replaced = try await policy.replace(slot: 0, with: identity.publicIdentity)
    #expect(replaced.creationDate > registered.creationDate)
    let reset = try await policy.authenticate(identity.publicIdentity)
    #expect(reset.tier == .basic)
    #expect(reset.activeEpochs == 0)

    var youngPrevious: EpochProof?
    for offset in 0..<6 {
        let now = replaced.creationDate.addingTimeInterval(TimeInterval(offset) * 86_400)
        clock.date = now
        let proof = try EpochChain.proof(
            identity: identity,
            epochIndex: criteria.epochIndex(at: now),
            previous: youngPrevious
        )
        try await policy.noteEpochProof(proof, for: identity.publicIdentity)
        youngPrevious = proof
    }
    let young = try await policy.authenticate(identity.publicIdentity)
    #expect(young.activeEpochs == 6)
    #expect(young.tier == .basic)
}

@Test func offlineCacheAdmitsAPreviouslyVerifiedPeer() async throws {
    let signer = try SoftwareNodeIdentity(hybridP256: false)
    let peer = try syntheticIdentity(7)
    let start = Date(timeIntervalSince1970: 1_800_000_000)
    let clock = TestClock(start)
    let store = MemoryPeerIdentityStore(now: start.addingTimeInterval(-86_400))
    let cache = try SignedIdentityCache(signer: signer)
    let policy = CloudKitIdentityPolicy(
        store: store,
        cache: cache,
        configuration: try CloudKitTrustConfiguration(
            maxSlotsPerAccount: 1,
            cacheTTL: IdentityCacheTTL(fresh: .seconds(0), offline: .seconds(100)),
            tierCriteria: .default
        ),
        clock: { clock.date }
    )
    _ = try await policy.register(peer)
    let online = try await policy.authenticate(peer)
    #expect(online.accountID == "_userA")

    await store.setUnavailable(true)
    clock.date = start.addingTimeInterval(50)
    let offline = try await policy.authenticate(peer)
    #expect(offline.tier == online.tier)
    #expect(offline.accountID == online.accountID)
    try await policy.evaluate(peer)

    clock.date = start.addingTimeInterval(101)
    do {
        _ = try await policy.authenticate(peer)
        Issue.record("expired cache was accepted")
    } catch let error as P2PError {
        #expect(error == .trustRejected(peer.peerID))
    }
}

@Test func signedCacheRoundTripsAndRejectsTampering() async throws {
    let signer = try SoftwareNodeIdentity(hybridP256: false)
    let url = FileManager.default.temporaryDirectory.appendingPathComponent("trellis-cache-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: url) }
    let peer = try PeerID(bytes: Data(repeating: 9, count: 32))
    let entry = CachedPeerIdentity(
        peerID: peer.bytes,
        mldsaPublicKey: Data(repeating: 3, count: PQSizes.mldsaPublicKey),
        accountID: "_userA",
        slot: 0,
        creationDate: Date(timeIntervalSince1970: 1_700_000_000),
        cachedAt: Date(timeIntervalSince1970: 1_700_000_100),
        activeEpochs: 4
    )
    let cache = try SignedIdentityCache(signer: signer, fileURL: url)
    try await cache.remember(entry)
    let reloaded = try SignedIdentityCache(signer: signer, fileURL: url)
    #expect(try await reloaded.entry(for: peer) == entry)

    var snapshot = try await cache.snapshot()
    snapshot[20] ^= 0x5a
    let fresh = try SignedIdentityCache(signer: signer)
    do {
        try await fresh.replace(with: snapshot)
        Issue.record("tampered cache was accepted")
    } catch let error as PeerIdentityError {
        #expect(error == .cacheSignatureInvalid)
    }
    var file = try Data(contentsOf: url)
    file[20] ^= 0x5a
    try file.write(to: url)
    #expect(throws: PeerIdentityError.cacheSignatureInvalid) {
        _ = try SignedIdentityCache(signer: signer, fileURL: url)
    }
}

@Test func localEpochChainSignsEachEpochOnce() async throws {
    let identity = try SoftwareNodeIdentity(hybridP256: false)
    let chain = LocalEpochChain()
    let criteria = TrustTierCriteria(epochLength: .seconds(10))
    let firstDate = Date(timeIntervalSince1970: 1_700_000_000)
    let proof = try await chain.proof(identity: identity, at: firstDate, criteria: criteria)
    let again = try await chain.proof(identity: identity, at: firstDate, criteria: criteria)
    #expect(again == nil)
    let later = try await chain.proof(
        identity: identity,
        at: firstDate.addingTimeInterval(10),
        criteria: criteria
    )
    let signed = try #require(proof)
    #expect(later?.epochIndex == signed.epochIndex + 1)
    #expect(EpochChain.signatureValid(signed, identity: identity.publicIdentity))
}

private func makePolicy(
    store: MemoryPeerIdentityStore,
    slots: Int,
    ttl: IdentityCacheTTL = IdentityCacheTTL(fresh: .seconds(0), offline: .seconds(60))
) async throws -> CloudKitIdentityPolicy {
    let signer = try SoftwareNodeIdentity(hybridP256: false)
    let cache = try SignedIdentityCache(signer: signer)
    return CloudKitIdentityPolicy(
        store: store,
        cache: cache,
        configuration: try CloudKitTrustConfiguration(maxSlotsPerAccount: slots, cacheTTL: ttl)
    )
}

private func syntheticIdentity(_ seed: UInt8) throws -> PeerPublicIdentity {
    try PeerPublicIdentity.make(
        suite: .xwingMLDSA65,
        mldsaPublicKey: Data(repeating: seed, count: PQSizes.mldsaPublicKey),
        p256PublicKey: nil,
        mlkemStaticPublicKey: Data(repeating: seed &+ 1, count: PQSizes.mlkemPublicKey)
    )
}

private final class TestClock: @unchecked Sendable {
    var date: Date
    init(_ date: Date) { self.date = date }
}

private actor MemoryPeerIdentityStore: PeerIdentityStore {
    var userRecordID: String
    var now: Date
    private var unavailable = false
    private var records: [String: PeerIdentityRecord] = [:]

    init(userRecordID: String = "_userA", now: Date = Date(timeIntervalSince1970: 1_700_000_000)) {
        self.userRecordID = userRecordID
        self.now = now
    }

    func setNow(_ date: Date) { now = date }

    func setUnavailable(_ unavailable: Bool) { self.unavailable = unavailable }

    func tamper(named recordName: String, modificationDate: Date) {
        guard var record = records[recordName] else { return }
        record.modificationDate = modificationDate
        records[recordName] = record
    }

    func insert(_ record: PeerIdentityRecord) {
        records[record.recordName] = record
    }

    func currentUserRecordID() async throws -> String { userRecordID }

    func fetch(named recordName: String) async throws -> PeerIdentityRecord? {
        try requireOnline()
        return records[recordName]
    }

    func find(mldsaPublicKey: Data) async throws -> [PeerIdentityRecord] {
        try requireOnline()
        return records.values.filter { $0.mldsaPublicKey == mldsaPublicKey }
    }

    func create(_ draft: PeerIdentityDraft) async throws -> PeerIdentityRecord {
        try requireOnline()
        guard draft.creatorUserRecordID == userRecordID else { throw PeerIdentityError.creatorMismatch }
        guard PeerRecordName.make(userRecordID: userRecordID, slot: draft.slot) == draft.recordName else {
            throw PeerIdentityError.recordNameMismatch
        }
        if records[draft.recordName] != nil {
            throw PeerIdentityError.immutableRecord(draft.recordName)
        }
        let record = PeerIdentityRecord(
            recordName: draft.recordName,
            creatorUserRecordID: userRecordID,
            slot: draft.slot,
            mldsaPublicKey: draft.mldsaPublicKey,
            peerID: draft.peerID,
            creationDate: now,
            modificationDate: now
        )
        records[record.recordName] = record
        return record
    }

    func delete(named recordName: String) async throws {
        try requireOnline()
        records[recordName] = nil
    }

    private func requireOnline() throws {
        if unavailable { throw PeerIdentityError.cloudUnavailable("offline") }
    }
}
