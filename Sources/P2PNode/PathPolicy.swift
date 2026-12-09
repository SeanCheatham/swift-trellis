import Foundation
import P2PCore
import P2PCrypto

/// Whether a session may leave the relay.
///
/// A direct path gives that peer an IP. Relay-only keeps the session on the relay:
/// this node does not publish its candidates, does not upgrade, and does not punch.
public protocol PathPolicy: Sendable {
    func allowsDirectPath(to peer: PeerID, assessment: TrustAssessment) async -> Bool
}

/// Today's behavior. Every admitted peer may receive candidates and move off the relay.
public struct AllowDirectPaths: PathPolicy {
    public init() {}

    public func allowsDirectPath(to peer: PeerID, assessment: TrustAssessment) async -> Bool {
        true
    }
}

/// Stays on the relay except for peers `allow` names.
///
/// Wagwan keeps strangers on the relay and allows a direct path once the assessment
/// reaches `TrustTier.routing`: `RelayOnlyPaths(minimumTier: .routing)`.
public struct RelayOnlyPaths: PathPolicy {
    private let allow: @Sendable (PeerID, TrustAssessment) -> Bool

    /// `allow` returns true for peers that may receive direct candidates and leave the relay.
    public init(allowing allow: @escaping @Sendable (PeerID, TrustAssessment) -> Bool) {
        self.allow = allow
    }

    /// Direct paths once `assessment.tier` reaches `minimumTier`. Everyone else stays on the relay.
    public init(minimumTier: TrustTier) {
        self.allow = { _, assessment in assessment.tier >= minimumTier }
    }

    public func allowsDirectPath(to peer: PeerID, assessment: TrustAssessment) async -> Bool {
        allow(peer, assessment)
    }
}
