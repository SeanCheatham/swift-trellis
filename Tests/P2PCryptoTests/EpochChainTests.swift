import Foundation
import P2PCrypto
import Testing

@Test func epochStreakIsContiguousWithoutCloudKit() throws {
    let identity = try SoftwareNodeIdentity(hybridP256: false)
    let criteria = TrustTierCriteria(
        routingMinEpochs: 4,
        epochLength: .seconds(10),
        epochSkew: 0
    )
    let start = Date(timeIntervalSince1970: 1_700_000_000)
    var previous: EpochProof?
    var proofs: [EpochProof] = []
    for offset in 0..<4 {
        let now = start.addingTimeInterval(TimeInterval(offset) * 10)
        let proof = try EpochChain.proof(
            identity: identity,
            epochIndex: criteria.epochIndex(at: now),
            previous: previous
        )
        proofs.append(proof)
        previous = proof
    }
    let now = start.addingTimeInterval(30)
    let streak = EpochChain.activeStreak(
        proofs: proofs,
        identity: identity.publicIdentity,
        now: now,
        criteria: criteria
    )
    #expect(streak == 4)
    let earned = TrustAssessment(
        tier: streak >= criteria.routingMinEpochs ? .routing : .basic,
        activeEpochs: streak,
        enforceFairness: true,
        introduced: true
    )
    #expect(earned.tier == .routing)
    #expect(earned.introduced)

    let dormant = EpochChain.activeStreak(
        proofs: proofs,
        identity: identity.publicIdentity,
        now: start.addingTimeInterval(10_000),
        criteria: criteria
    )
    #expect(dormant == 0)
    let fresh = EpochChain.activeStreak(
        proofs: [],
        identity: identity.publicIdentity,
        now: now,
        criteria: criteria
    )
    #expect(fresh == 0)
}
