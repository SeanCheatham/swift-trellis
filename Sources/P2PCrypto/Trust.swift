import Foundation
import P2PCore

public protocol TrustPolicy: Sendable {
    /// Called only after ML-DSA (and P-256, when the suite requires it) verification succeeds.
    func evaluate(_ identity: PeerPublicIdentity) async throws
}

/// Accepts any peer that has already proved possession of its ML-DSA-65 key.
/// This is still authenticated. There is no unauthenticated success path.
public struct AllowAuthenticatedPeers: TrustPolicy {
    public init() {}
    public func evaluate(_ identity: PeerPublicIdentity) async throws {}
}

public struct InviteOnlyPolicy: TrustPolicy {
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

public actor TrustOnFirstUsePolicy: TrustPolicy {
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
