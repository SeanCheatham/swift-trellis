import Foundation
import P2PCore

/// How much of the overlay a verified peer may influence.
///
/// `basic` is ordinary connectivity. `routing` may occupy a routing-table slot and
/// answer peer exchange. `elevated` may also take relay priority and a larger bandwidth quota.
public enum TrustTier: Int, Sendable, Comparable, Codable, Equatable {
    case basic = 0
    case routing = 1
    case elevated = 2

    public static func < (lhs: TrustTier, rhs: TrustTier) -> Bool {
        lhs.rawValue < rhs.rawValue
    }
}

/// What a trust policy knows about a peer after the handshake has authenticated the key.
public struct TrustAssessment: Sendable, Equatable {
    public var tier: TrustTier
    /// Stable account key, such as a CloudKit user record ID. Nil when the policy has no account.
    public var accountID: String?
    public var bornAt: Date?
    public var activeEpochs: Int
    /// When false, peering grants every role and does not apply diversity caps.
    public var enforceFairness: Bool

    public init(
        tier: TrustTier,
        accountID: String? = nil,
        bornAt: Date? = nil,
        activeEpochs: Int = 0,
        enforceFairness: Bool
    ) {
        self.tier = tier
        self.accountID = accountID
        self.bornAt = bornAt
        self.activeEpochs = activeEpochs
        self.enforceFairness = enforceFairness
    }

    /// Full access. `OpenPolicy` and `PinnedKeysPolicy` use this so relays and tests stay entitlement-free.
    public static let unrestricted = TrustAssessment(
        tier: .elevated,
        accountID: nil,
        bornAt: nil,
        activeEpochs: 0,
        enforceFairness: false
    )

    /// Handshake succeeded nowhere, or the policy could not produce an account-scoped tier.
    public static let unverified = TrustAssessment(
        tier: .basic,
        accountID: nil,
        bornAt: nil,
        activeEpochs: 0,
        enforceFairness: true
    )
}

public protocol IdentityTrustPolicy: Sendable {
    /// Called only after ML-DSA (and P-256, when the suite requires it) verification succeeds.
    func evaluate(_ identity: PeerPublicIdentity) async throws

    /// Tier and account scope used by peering. Policies that do not measure age return `.unrestricted`.
    func assessment(for identity: PeerPublicIdentity) async -> TrustAssessment
}

extension IdentityTrustPolicy {
    public func assessment(for identity: PeerPublicIdentity) async -> TrustAssessment {
        .unrestricted
    }
}

/// Same type as `IdentityTrustPolicy`. Prefer `IdentityTrustPolicy`.
public typealias TrustPolicy = IdentityTrustPolicy

/// Accepts any peer that has already proved possession of its ML-DSA-65 key.
/// This is still authenticated. There is no unauthenticated success path.
/// Relays, Simulator builds, and `swift test` use this so they need no iCloud entitlement.
/// Prefer this name. `OpenPolicy` is the same type.
public struct AllowAuthenticatedPeers: IdentityTrustPolicy {
    public init() {}
    public func evaluate(_ identity: PeerPublicIdentity) async throws {}
}

/// Same type as `AllowAuthenticatedPeers`. Prefer `AllowAuthenticatedPeers`.
public typealias OpenPolicy = AllowAuthenticatedPeers

/// Accepts only the pinned ML-DSA-65 key for each PeerID. A different key for that id is rejected.
/// Prefer this name. `PinnedKeysPolicy` is the same type.
public struct InviteOnlyPolicy: IdentityTrustPolicy {
    public let pinnedMLDSAKeys: [PeerID: Data]

    public init(pinnedMLDSAKeys: [PeerID: Data]) {
        self.pinnedMLDSAKeys = pinnedMLDSAKeys
    }

    public init(identities: [PeerPublicIdentity]) {
        self.pinnedMLDSAKeys = Dictionary(uniqueKeysWithValues: identities.map { ($0.peerID, $0.mldsaPublicKey) })
    }

    public func evaluate(_ identity: PeerPublicIdentity) async throws {
        guard let pinned = pinnedMLDSAKeys[identity.peerID], pinned == identity.mldsaPublicKey else {
            throw P2PError.trustRejected(identity.peerID)
        }
    }
}

/// Same type as `InviteOnlyPolicy`. Prefer `InviteOnlyPolicy`.
public typealias PinnedKeysPolicy = InviteOnlyPolicy

/// Keeps the first verified ML-DSA-65 key for each PeerID. A later different key is rejected.
public actor TrustOnFirstUsePolicy: IdentityTrustPolicy {
    private var pinnedMLDSAKeys: [PeerID: Data]

    public init(pinnedMLDSAKeys: [PeerID: Data] = [:]) {
        self.pinnedMLDSAKeys = pinnedMLDSAKeys
    }

    public func evaluate(_ identity: PeerPublicIdentity) async throws {
        if let pinned = pinnedMLDSAKeys[identity.peerID] {
            guard pinned == identity.mldsaPublicKey else {
                throw P2PError.trustRejected(identity.peerID)
            }
        } else {
            pinnedMLDSAKeys[identity.peerID] = identity.mldsaPublicKey
        }
    }

    public func snapshot() -> [PeerID: Data] { pinnedMLDSAKeys }
}
