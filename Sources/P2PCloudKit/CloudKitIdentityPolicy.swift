import Foundation
import P2PCore
import P2PCrypto

/// Binds a peer's ML-DSA-65 public key to the Apple account that created its CloudKit record.
///
/// Newly registered peers pass `evaluate` immediately and receive `TrustTier.basic`.
/// Routing, peer exchange, relay priority, and elevated bandwidth stay behind
/// `TrustTierCriteria`: the record's server `creationDate` has to be old enough, and the
/// peer has to keep producing sequential epoch proofs. Replacing a key deletes the slot
/// and creates it again, which gives the new record a new `creationDate`.
public actor CloudKitIdentityPolicy: IdentityTrustPolicy {
    private let store: any PeerIdentityStore
    private let cache: SignedIdentityCache
    private let configuration: CloudKitTrustConfiguration
    private let clock: @Sendable () -> Date
    private var storedProofs: [PeerID: [EpochProof]] = [:]

    public init(
        store: any PeerIdentityStore,
        cache: SignedIdentityCache,
        configuration: CloudKitTrustConfiguration,
        clock: @escaping @Sendable () -> Date = Date.init
    ) {
        self.store = store
        self.cache = cache
        self.configuration = configuration
        self.clock = clock
    }

    public func register(_ identity: PeerPublicIdentity) async throws -> PeerIdentityRecord {
        let user = try await store.currentUserRecordID()
        var occupied: [Int: PeerIdentityRecord] = [:]
        for slot in 0..<configuration.maxSlotsPerAccount {
            let name = PeerRecordName.make(userRecordID: user, slot: slot)
            guard let record = try await store.fetch(named: name) else { continue }
            if record.mldsaPublicKey == identity.mldsaPublicKey, record.peerID == identity.peerID.bytes {
                try validate(record, identity: identity)
                return record
            }
            occupied[slot] = record
        }
        guard let slot = (0..<configuration.maxSlotsPerAccount).first(where: { occupied[$0] == nil }) else {
            throw PeerIdentityError.slotLimit(configuration.maxSlotsPerAccount)
        }
        let created = try await store.create(draft(identity, user: user, slot: slot))
        try validate(created, identity: identity)
        return created
    }

    /// Deletes the slot and creates it again. The replacement carries a new server `creationDate`.
    public func replace(slot: Int, with identity: PeerPublicIdentity) async throws -> PeerIdentityRecord {
        guard slot >= 0, slot < configuration.maxSlotsPerAccount else {
            throw PeerIdentityError.slotLimit(configuration.maxSlotsPerAccount)
        }
        let user = try await store.currentUserRecordID()
        let name = PeerRecordName.make(userRecordID: user, slot: slot)
        if try await store.fetch(named: name) != nil {
            try await store.delete(named: name)
        }
        let created = try await store.create(draft(identity, user: user, slot: slot))
        try validate(created, identity: identity)
        storedProofs[identity.peerID] = []
        try await cache.remove(identity.peerID)
        return created
    }

    public func noteEpochProof(_ proof: EpochProof, for identity: PeerPublicIdentity) async throws {
        let now = clock()
        let criteria = configuration.tierCriteria
        let current = criteria.epochIndex(at: now)
        let skew = UInt64(max(criteria.epochSkew, 0))
        let lower = current >= skew ? current - skew : 0
        guard proof.epochIndex >= lower, proof.epochIndex <= current else {
            throw PeerIdentityError.invalidEpochProof
        }
        guard EpochChain.signatureValid(proof, identity: identity) else {
            throw PeerIdentityError.invalidEpochProof
        }
        var list = storedProofs[identity.peerID] ?? []
        if let existing = list.first(where: { $0.epochIndex == proof.epochIndex }) {
            guard existing == proof else { throw PeerIdentityError.invalidEpochProof }
            return
        }
        if proof.epochIndex > 0, let prior = list.first(where: { $0.epochIndex == proof.epochIndex - 1 }) {
            let digest = EpochChain.committedDigest(prior, peerID: identity.peerID)
            guard proof.previousDigest == digest else { throw PeerIdentityError.invalidEpochProof }
        }
        list.append(proof)
        storedProofs[identity.peerID] = list
        let streak = EpochChain.activeStreak(proofs: list, identity: identity, now: now, criteria: criteria)
        try await cache.updateEpochs(streak, for: identity.peerID)
    }

    public func authenticate(_ identity: PeerPublicIdentity) async throws -> TrustAssessment {
        try await resolve(identity)
    }

    public func evaluate(_ identity: PeerPublicIdentity) async throws {
        do {
            _ = try await authenticate(identity)
        } catch let error as P2PError {
            throw error
        } catch {
            throw P2PError.trustRejected(identity.peerID)
        }
    }

    public func assessment(for identity: PeerPublicIdentity) async -> TrustAssessment {
        (try? await authenticate(identity)) ?? .unverified
    }

    private func resolve(_ identity: PeerPublicIdentity) async throws -> TrustAssessment {
        let now = clock()
        if let cached = await cached(identity),
           IdentityCacheTTL.contains(now.timeIntervalSince(cached.cachedAt), limit: configuration.cacheTTL.fresh) {
            return assessment(from: cached, identity: identity, now: now)
        }
        do {
            let records = try await store.find(mldsaPublicKey: identity.mldsaPublicKey)
            let valid = try records.map { record -> PeerIdentityRecord in
                try validate(record, identity: identity)
                return record
            }
            guard let record = valid.min(by: { $0.creationDate < $1.creationDate }) else {
                try await cache.remove(identity.peerID)
                throw P2PError.trustRejected(identity.peerID)
            }
            return try await remember(record, identity: identity, now: now)
        } catch let error as PeerIdentityError where error.isTransportFailure {
            if let cached = await cached(identity),
               IdentityCacheTTL.contains(now.timeIntervalSince(cached.cachedAt), limit: configuration.cacheTTL.offline) {
                return assessment(from: cached, identity: identity, now: now)
            }
            throw P2PError.trustRejected(identity.peerID)
        } catch let error as PeerIdentityError {
            try? await cache.remove(identity.peerID)
            throw error
        }
    }

    private func remember(_ record: PeerIdentityRecord, identity: PeerPublicIdentity, now: Date) async throws -> TrustAssessment {
        let epochs = epochCount(for: identity, fallback: nil, now: now)
        let entry = CachedPeerIdentity(
            peerID: identity.peerID.bytes,
            mldsaPublicKey: identity.mldsaPublicKey,
            accountID: record.creatorUserRecordID,
            slot: record.slot,
            creationDate: record.creationDate,
            cachedAt: now,
            activeEpochs: epochs
        )
        try await cache.remember(entry)
        return assessment(from: entry, identity: identity, now: now)
    }

    private func assessment(from entry: CachedPeerIdentity, identity: PeerPublicIdentity, now: Date) -> TrustAssessment {
        let epochs = epochCount(for: identity, fallback: entry.activeEpochs, now: now)
        return TrustAssessment(
            tier: configuration.tierCriteria.tier(bornAt: entry.creationDate, now: now, activeEpochs: epochs),
            accountID: entry.accountID,
            bornAt: entry.creationDate,
            activeEpochs: epochs,
            enforceFairness: true,
            introduced: true
        )
    }

    private func epochCount(for identity: PeerPublicIdentity, fallback: Int?, now: Date) -> Int {
        if let proofs = storedProofs[identity.peerID] {
            return EpochChain.activeStreak(
                proofs: proofs,
                identity: identity,
                now: now,
                criteria: configuration.tierCriteria
            )
        }
        return fallback ?? 0
    }

    private func cached(_ identity: PeerPublicIdentity) async -> CachedPeerIdentity? {
        guard let entry = try? await cache.entry(for: identity.peerID) else { return nil }
        guard entry.mldsaPublicKey == identity.mldsaPublicKey else { return nil }
        return entry
    }

    private func validate(_ record: PeerIdentityRecord, identity: PeerPublicIdentity) throws {
        guard record.mldsaPublicKey == identity.mldsaPublicKey, record.peerID == identity.peerID.bytes else {
            throw PeerIdentityError.keyMismatch
        }
        guard let parsed = PeerRecordName.parse(record.recordName) else {
            throw PeerIdentityError.recordNameMismatch
        }
        guard parsed.userRecordID == record.creatorUserRecordID else {
            throw PeerIdentityError.creatorMismatch
        }
        guard parsed.slot == record.slot else {
            throw PeerIdentityError.recordNameMismatch
        }
        guard record.slot >= 0, record.slot < configuration.maxSlotsPerAccount else {
            throw PeerIdentityError.slotLimit(configuration.maxSlotsPerAccount)
        }
        let drift = record.modificationDate.timeIntervalSince(record.creationDate)
        guard drift >= 0, drift < 2 else {
            throw PeerIdentityError.mutatedRecord(record.recordName)
        }
    }

    private func draft(_ identity: PeerPublicIdentity, user: String, slot: Int) -> PeerIdentityDraft {
        PeerIdentityDraft(
            recordName: PeerRecordName.make(userRecordID: user, slot: slot),
            creatorUserRecordID: user,
            slot: slot,
            mldsaPublicKey: identity.mldsaPublicKey,
            peerID: identity.peerID.bytes
        )
    }
}
