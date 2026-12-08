import Foundation
import P2PCore

/// What a link observed about its transport encryption.
///
/// `.applicationLayerOnly` is not a classical fallback. It is an explicit non-TLS hop
/// (an in-process pipe, or a relay circuit) that still has to complete the X-Wing handshake.
/// QUIC links must report `.quicTLS13` and are rejected unless the negotiated group is
/// `X25519MLKEM768` on TLS 1.3 with an AEAD suite.
public struct TransportNegotiation: Sendable, Equatable {
    public enum Kind: Sendable, Equatable {
        case applicationLayerOnly
        case quicTLS13(group: String, protocolVersion: UInt16, cipherSuite: UInt16)
    }

    public var kind: Kind

    public init(kind: Kind) { self.kind = kind }

    public static func quic(group: String, protocolVersion: UInt16, cipherSuite: UInt16) -> TransportNegotiation {
        TransportNegotiation(kind: .quicTLS13(group: group, protocolVersion: protocolVersion, cipherSuite: cipherSuite))
    }
}

public enum HybridTransportPolicy {
    public static let requiredGroup = "X25519MLKEM768"
    public static let tls13: UInt16 = 0x0304
    /// TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256.
    public static let aeadSuites: Set<UInt16> = [0x1301, 0x1302, 0x1303]

    public static func validate(_ negotiation: TransportNegotiation) throws {
        switch negotiation.kind {
        case .applicationLayerOnly:
            return
        case .quicTLS13(let group, let version, let suite):
            guard version == tls13 else {
                throw P2PError.downgradeRejected("QUIC negotiated TLS version \(version), required TLS 1.3")
            }
            guard group == requiredGroup else {
                throw P2PError.downgradeRejected(
                    "QUIC negotiated group \(group.isEmpty ? "unknown" : group), required \(requiredGroup). Classical fallback is not permitted."
                )
            }
            guard aeadSuites.contains(suite) else {
                throw P2PError.downgradeRejected("QUIC negotiated ciphersuite \(suite), which is not an allowed AEAD")
            }
        }
    }
}
