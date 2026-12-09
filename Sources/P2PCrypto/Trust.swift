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
    /// The app has an allow-list entry, a confirmed first-use pin, or a directory record for this peer.
    /// Routing slots and peer exchange stay behind this flag and `TrustTier.routing`.
    public var introduced: Bool

    public init(
        tier: TrustTier,
        accountID: String? = nil,
        bornAt: Date? = nil,
        activeEpochs: Int = 0,
        enforceFairness: Bool,
        introduced: Bool = false
    ) {
        self.tier = tier
        self.accountID = accountID
        self.bornAt = bornAt
        self.activeEpochs = activeEpochs
        self.enforceFairness = enforceFairness
        self.introduced = introduced
    }

    /// Full access. Pass this from a policy only when the peer should skip fairness caps.
    public static let unrestricted = TrustAssessment(
        tier: .elevated,
        accountID: nil,
        bornAt: nil,
        activeEpochs: 0,
        enforceFairness: false,
        introduced: true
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

    /// Tier and account scope used by peering. The default is ordinary connectivity, not overlay membership.
    func assessment(for identity: PeerPublicIdentity) async -> TrustAssessment

    /// The node admitted this peer. First-use policies pin a provisional key here.
    func didAdmit(_ identity: PeerPublicIdentity) async

    /// The node refused this peer after the handshake. A provisional first-use pin is dropped.
    func didReject(_ identity: PeerPublicIdentity) async
}

extension IdentityTrustPolicy {
    public func assessment(for identity: PeerPublicIdentity) async -> TrustAssessment {
        .unverified
    }

    public func didAdmit(_ identity: PeerPublicIdentity) async {}

    public func didReject(_ identity: PeerPublicIdentity) async {}
}

/// Whether an authenticated peer may join this node's sessions.
public enum Admission: Sendable, Equatable {
    case accept
    case reject
}

/// Called after the handshake and before a session is adopted. The default accepts.
public protocol PeerAdmission: Sendable {
    func decide(_ identity: PeerPublicIdentity) async -> Admission
}

/// Admits every peer that already passed `IdentityTrustPolicy.evaluate`.
public struct AdmitAuthenticatedPeers: PeerAdmission {
    public init() {}

    public func decide(_ identity: PeerPublicIdentity) async -> Admission { .accept }
}

/// Same type as `IdentityTrustPolicy`. Prefer `IdentityTrustPolicy`.
public typealias TrustPolicy = IdentityTrustPolicy

/// Accepts any peer that has already proved possession of its ML-DSA-65 key.
/// This is still authenticated. There is no unauthenticated success path.
/// The assessment is `TrustAssessment.unverified`: connect only, no peer exchange.
/// An app that wants routing slots implements `IdentityTrustPolicy` and can score `EpochChain` without CloudKit.
/// Prefer this name. `OpenPolicy` is the same type.
public struct AllowAuthenticatedPeers: IdentityTrustPolicy {
    public init() {}
    public func evaluate(_ identity: PeerPublicIdentity) async throws {}

    public func assessment(for identity: PeerPublicIdentity) async -> TrustAssessment {
        .unverified
    }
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

    public func assessment(for identity: PeerPublicIdentity) async -> TrustAssessment {
        guard pinnedMLDSAKeys[identity.peerID] == identity.mldsaPublicKey else { return .unverified }
        return TrustAssessment(tier: .routing, enforceFairness: true, introduced: true)
    }
}

/// Same type as `InviteOnlyPolicy`. Prefer `InviteOnlyPolicy`.
public typealias PinnedKeysPolicy = InviteOnlyPolicy

/// Keeps the first verified ML-DSA-65 key for each PeerID. A later different key is rejected.
///
/// With `requiresConfirmation`, the first key stays pending until `confirm` or `didAdmit`.
/// `didReject` drops a pending or provisional pin and leaves a confirmed pin in place.
public actor TrustOnFirstUsePolicy: IdentityTrustPolicy {
    private var pinnedMLDSAKeys: [PeerID: Data]
    private var pendingMLDSAKeys: [PeerID: Data] = [:]
    private var provisional: Set<PeerID> = []
    public let requiresConfirmation: Bool

    public init(pinnedMLDSAKeys: [PeerID: Data] = [:], requiresConfirmation: Bool = false) {
        self.pinnedMLDSAKeys = pinnedMLDSAKeys
        self.requiresConfirmation = requiresConfirmation
    }

    public func evaluate(_ identity: PeerPublicIdentity) async throws {
        let key = identity.mldsaPublicKey
        if let pinned = pinnedMLDSAKeys[identity.peerID] {
            guard pinned == key else { throw P2PError.trustRejected(identity.peerID) }
            return
        }
        if requiresConfirmation {
            if let pending = pendingMLDSAKeys[identity.peerID] {
                guard pending == key else { throw P2PError.trustRejected(identity.peerID) }
                return
            }
            pendingMLDSAKeys[identity.peerID] = key
            return
        }
        pinnedMLDSAKeys[identity.peerID] = key
        provisional.insert(identity.peerID)
    }

    /// Pins a pending key. Returns false when this identity was not the pending or pinned key.
    @discardableResult
    public func confirm(_ identity: PeerPublicIdentity) -> Bool {
        let key = identity.mldsaPublicKey
        if pinnedMLDSAKeys[identity.peerID] == key {
            provisional.remove(identity.peerID)
            pendingMLDSAKeys[identity.peerID] = nil
            return true
        }
        guard pendingMLDSAKeys[identity.peerID] == key else { return false }
        pinnedMLDSAKeys[identity.peerID] = key
        pendingMLDSAKeys[identity.peerID] = nil
        provisional.remove(identity.peerID)
        return true
    }

    /// Drops a pending or pinned key for `peer`.
    public func forget(_ peer: PeerID) {
        pinnedMLDSAKeys[peer] = nil
        pendingMLDSAKeys[peer] = nil
        provisional.remove(peer)
    }

    public func didAdmit(_ identity: PeerPublicIdentity) async {
        _ = confirm(identity)
    }

    public func didReject(_ identity: PeerPublicIdentity) async {
        pendingMLDSAKeys[identity.peerID] = nil
        if provisional.contains(identity.peerID) {
            provisional.remove(identity.peerID)
            pinnedMLDSAKeys[identity.peerID] = nil
        }
    }

    public func assessment(for identity: PeerPublicIdentity) async -> TrustAssessment {
        guard pinnedMLDSAKeys[identity.peerID] == identity.mldsaPublicKey else { return .unverified }
        return TrustAssessment(tier: .routing, enforceFairness: true, introduced: true)
    }

    public func snapshot() -> [PeerID: Data] { pinnedMLDSAKeys }
}
