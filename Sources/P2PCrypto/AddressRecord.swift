import Foundation
import P2PCore

/// Addresses a peer is willing to be dialed on, signed by its ML-DSA-65 key.
///
/// The signature covers the identity, sequence, expiry, and candidates. A later
/// sequence replaces an older one. An expired record is not installed.
public struct SignedAddressRecord: Sendable, Equatable, Codable {
    public static let context = Data("trellis-address-v1".utf8)
    public static let lifetime: UInt64 = 3_600

    public var identity: PeerPublicIdentity
    public var sequence: UInt64
    /// Unix seconds.
    public var expiresAt: UInt64
    public var candidates: [Candidate]
    public var signature: Data

    public init(identity: PeerPublicIdentity, sequence: UInt64, expiresAt: UInt64, candidates: [Candidate], signature: Data) {
        self.identity = identity
        self.sequence = sequence
        self.expiresAt = expiresAt
        self.candidates = candidates
        self.signature = signature
    }

    public static func sign(
        identity: any NodeIdentity,
        sequence: UInt64,
        expiresAt: UInt64,
        candidates: [Candidate]
    ) throws -> SignedAddressRecord {
        let listed = Self.canonicalCandidates(candidates)
        let record = SignedAddressRecord(
            identity: identity.publicIdentity,
            sequence: sequence,
            expiresAt: expiresAt,
            candidates: listed,
            signature: Data()
        )
        let signature = try identity.signMLDSA(try record.signedBytes(), context: context)
        return SignedAddressRecord(
            identity: record.identity,
            sequence: sequence,
            expiresAt: expiresAt,
            candidates: listed,
            signature: signature
        )
    }

    public func verify(now: UInt64 = UInt64(Date().timeIntervalSince1970)) -> Bool {
        guard expiresAt > now else { return false }
        guard identity.bindingMatchesClaimedPeerID() else { return false }
        guard signature.count == PQSizes.mldsaSignature else { return false }
        guard let message = try? signedBytes() else { return false }
        return identity.verifyMLDSA(signature: signature, message: message, context: Self.context)
    }

    public func text() -> String {
        guard let data = try? JSONEncoder().encode(self) else { return "" }
        return data.base64EncodedString()
    }

    public static func parse(_ text: String) throws -> SignedAddressRecord {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let data = Data(base64Encoded: trimmed) else {
            throw P2PError.malformedMessage("address record is not base64")
        }
        return try JSONDecoder().decode(SignedAddressRecord.self, from: data)
    }

    func signedBytes() throws -> Data {
        var writer = ByteWriter()
        writer.u8(identity.suite.rawValue)
        writer.bytes(identity.peerID.bytes)
        try writer.len32(identity.mldsaPublicKey)
        if let p256 = identity.p256PublicKey {
            writer.u8(1)
            try writer.len32(p256)
        } else {
            writer.u8(0)
        }
        try writer.len32(identity.mlkemStaticPublicKey)
        writer.u64(sequence)
        writer.u64(expiresAt)
        let listed = Self.canonicalCandidates(candidates)
        writer.u16(UInt16(listed.count))
        for candidate in listed {
            try writer.len16(Data(candidate.path.rawValue.utf8))
            if let address = candidate.address {
                writer.u8(1)
                try writer.len16(Data(address.host.utf8))
                writer.u16(address.port)
            } else {
                writer.u8(0)
            }
            if let service = candidate.serviceName, !service.isEmpty {
                writer.u8(1)
                try writer.len16(Data(service.utf8))
            } else {
                writer.u8(0)
            }
        }
        return writer.data
    }

    private static func canonicalCandidates(_ candidates: [Candidate]) -> [Candidate] {
        Array(candidates.prefix(8)).sorted { lhs, rhs in
            let left = "\(lhs.path.rawValue)|\(lhs.address?.host ?? "")|\(lhs.address?.port ?? 0)|\(lhs.serviceName ?? "")"
            let right = "\(rhs.path.rawValue)|\(rhs.address?.host ?? "")|\(rhs.address?.port ?? 0)|\(rhs.serviceName ?? "")"
            return left < right
        }
    }
}

/// Proof that the registering peer owns this PeerID on this QUIC connection.
public struct RelayRegistration: Sendable, Equatable {
    public static let context = Data("trellis-relay-register-v1".utf8)

    public var identity: PeerPublicIdentity
    public var signature: Data

    public init(identity: PeerPublicIdentity, signature: Data) {
        self.identity = identity
        self.signature = signature
    }

    public static func sign(identity: any NodeIdentity, binding: Data) throws -> RelayRegistration {
        let signature = try identity.signMLDSA(binding, context: context)
        return RelayRegistration(identity: identity.publicIdentity, signature: signature)
    }

    public func verify(binding: Data) -> Bool {
        guard !binding.isEmpty else { return false }
        guard identity.bindingMatchesClaimedPeerID() else { return false }
        guard signature.count == PQSizes.mldsaSignature else { return false }
        return identity.verifyMLDSA(signature: signature, message: binding, context: Self.context)
    }

    public func encode(into writer: inout ByteWriter) throws {
        writer.u8(identity.suite.rawValue)
        writer.bytes(identity.peerID.bytes)
        try writer.len32(identity.mldsaPublicKey)
        if let p256 = identity.p256PublicKey {
            writer.u8(1)
            try writer.len32(p256)
        } else {
            writer.u8(0)
        }
        try writer.len32(identity.mlkemStaticPublicKey)
        try writer.len32(signature)
    }

    public static func decode(from reader: inout ByteReader) throws -> RelayRegistration {
        let suiteRaw = try reader.u8()
        guard let suite = CipherSuite(rawValue: suiteRaw) else {
            throw P2PError.malformedMessage("unknown relay identity suite")
        }
        let peer = try PeerID(bytes: reader.take(32))
        let mldsa = try reader.len32()
        let hasP256 = try reader.u8() == 1
        let p256 = hasP256 ? try reader.len32() : nil
        let mlkem = try reader.len32()
        let signature = try reader.len32()
        let identity = try PeerPublicIdentity.make(
            suite: suite,
            mldsaPublicKey: mldsa,
            p256PublicKey: p256,
            mlkemStaticPublicKey: mlkem
        )
        guard identity.peerID == peer else { throw P2PError.peerIDMismatch }
        return RelayRegistration(identity: identity, signature: signature)
    }
}
