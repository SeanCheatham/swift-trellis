import CryptoKit
import Foundation
import P2PCore

/// One step of a hash chain signed by the peer's ML-DSA-65 key.
///
/// Each digest is SHA-256 over the previous digest, so the steps are sequential.
/// CryptoKit runs that hash on Apple Silicon's SHA unit, and verification is one
/// ML-DSA check per epoch rather than a wide proof. A verifier accepts a new step
/// only during its epoch, so a dormant key cannot upload a precomputed history.
public struct EpochProof: Sendable, Equatable, Codable {
    public var epochIndex: UInt64
    public var previousDigest: Data
    public var signature: Data

    public init(epochIndex: UInt64, previousDigest: Data, signature: Data) {
        self.epochIndex = epochIndex
        self.previousDigest = previousDigest
        self.signature = signature
    }
}

public enum EpochChain {
    public static let signatureContext = Data("trellis-epoch-v1".utf8)
    public static let digestLength = 32

    public static func genesis(peerID: PeerID) -> Data {
        var material = Data("trellis-epoch-genesis-v1".utf8)
        material.append(peerID.bytes)
        return Data(SHA256.hash(data: material))
    }

    public static func message(epochIndex: UInt64, previousDigest: Data, peerID: PeerID) -> Data {
        var writer = ByteWriter()
        writer.bytes(Data("trellis-epoch-v1".utf8))
        writer.u64(epochIndex)
        writer.bytes(previousDigest)
        writer.bytes(peerID.bytes)
        return writer.data
    }

    public static func committedDigest(_ proof: EpochProof, peerID: PeerID) -> Data {
        let message = message(epochIndex: proof.epochIndex, previousDigest: proof.previousDigest, peerID: peerID)
        return Data(SHA256.hash(data: message))
    }

    public static func proof(
        identity: any NodeIdentity,
        epochIndex: UInt64,
        previous: EpochProof?
    ) throws -> EpochProof {
        let peerID = identity.publicIdentity.peerID
        let previousDigest = previous.map { committedDigest($0, peerID: peerID) } ?? genesis(peerID: peerID)
        let message = message(epochIndex: epochIndex, previousDigest: previousDigest, peerID: peerID)
        let signature = try identity.signMLDSA(message, context: signatureContext)
        return EpochProof(epochIndex: epochIndex, previousDigest: previousDigest, signature: signature)
    }

    public static func signatureValid(_ proof: EpochProof, identity: PeerPublicIdentity) -> Bool {
        guard proof.previousDigest.count == digestLength else { return false }
        let message = message(
            epochIndex: proof.epochIndex,
            previousDigest: proof.previousDigest,
            peerID: identity.peerID
        )
        return identity.verifyMLDSA(signature: proof.signature, message: message, context: signatureContext)
    }

    /// Length of the contiguous signed run that ends at the current epoch, allowing `epochSkew`.
    public static func activeStreak(
        proofs: [EpochProof],
        identity: PeerPublicIdentity,
        now: Date,
        criteria: TrustTierCriteria
    ) -> Int {
        var byIndex: [UInt64: EpochProof] = [:]
        for proof in proofs {
            byIndex[proof.epochIndex] = proof
        }
        let current = criteria.epochIndex(at: now)
        let skew = UInt64(max(criteria.epochSkew, 0))
        let lower = current >= skew ? current - skew : 0
        guard let tip = byIndex.keys.filter({ $0 >= lower && $0 <= current }).max() else {
            return 0
        }
        var epoch = tip
        var streak = 0
        while let proof = byIndex[epoch] {
            guard signatureValid(proof, identity: identity) else { break }
            streak += 1
            guard epoch > 0, let prior = byIndex[epoch - 1] else { break }
            guard proof.previousDigest == committedDigest(prior, peerID: identity.peerID) else { break }
            epoch -= 1
        }
        return streak
    }
}

/// Signs this device's epoch proofs in order. A second call in the same epoch returns nil.
public actor LocalEpochChain {
    private var tip: EpochProof?

    public init() {}

    public func proof(identity: any NodeIdentity, at date: Date, criteria: TrustTierCriteria) throws -> EpochProof? {
        let index = criteria.epochIndex(at: date)
        if let tip, tip.epochIndex >= index { return nil }
        let next = try EpochChain.proof(identity: identity, epochIndex: index, previous: tip)
        tip = next
        return next
    }
}

/// Birth age plus a run of consecutive epoch proofs. Either one alone stays at `basic`,
/// so a dormant pre-farmed account and a brand-new but chatty account both miss the high-leverage roles.
///
/// The streak does not require CloudKit. A policy can call `EpochChain.activeStreak` and return
/// `TrustAssessment(tier: .routing, introduced: true)` on its own. CloudKit adds the account birth date.
public struct TrustTierCriteria: Sendable, Equatable {
    public var routingMinAge: Duration
    public var routingMinEpochs: Int
    public var elevatedMinAge: Duration
    public var elevatedMinEpochs: Int
    public var epochLength: Duration
    /// A proof for the previous epoch is still accepted, so a boundary does not break the chain.
    public var epochSkew: Int

    public init(
        routingMinAge: Duration = .seconds(7 * 24 * 60 * 60),
        routingMinEpochs: Int = 4,
        elevatedMinAge: Duration = .seconds(30 * 24 * 60 * 60),
        elevatedMinEpochs: Int = 12,
        epochLength: Duration = .seconds(24 * 60 * 60),
        epochSkew: Int = 1
    ) {
        self.routingMinAge = routingMinAge
        self.routingMinEpochs = routingMinEpochs
        self.elevatedMinAge = elevatedMinAge
        self.elevatedMinEpochs = elevatedMinEpochs
        self.epochLength = epochLength
        self.epochSkew = epochSkew
    }

    public static let `default` = TrustTierCriteria()

    public func tier(bornAt: Date, now: Date, activeEpochs: Int) -> TrustTier {
        let age = now.timeIntervalSince(bornAt)
        if age >= EpochTime.seconds(elevatedMinAge), activeEpochs >= elevatedMinEpochs {
            return .elevated
        }
        if age >= EpochTime.seconds(routingMinAge), activeEpochs >= routingMinEpochs {
            return .routing
        }
        return .basic
    }

    public func epochIndex(at date: Date) -> UInt64 {
        let length = EpochTime.seconds(epochLength)
        guard length > 0 else { return 0 }
        let elapsed = date.timeIntervalSince1970
        guard elapsed > 0 else { return 0 }
        return UInt64(elapsed / length)
    }
}

enum EpochTime {
    static func seconds(_ duration: Duration) -> TimeInterval {
        let parts = duration.components
        return TimeInterval(parts.seconds) + TimeInterval(parts.attoseconds) / 1e18
    }
}
