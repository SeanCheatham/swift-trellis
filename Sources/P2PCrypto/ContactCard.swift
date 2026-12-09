import Foundation
import P2PCore

/// Signed introduction: public identity, an optional display name, a relay hint, and an optional address record.
///
/// The ML-DSA-65 signature covers those fields. `text()` is the value to put on the pasteboard.
public struct ContactCard: Sendable, Equatable, Codable {
    public static let context = Data("trellis-contact-v1".utf8)

    public var identity: PeerPublicIdentity
    public var displayName: String?
    public var relay: SocketAddress?
    public var addressRecord: SignedAddressRecord?
    public var signature: Data

    public init(
        identity: PeerPublicIdentity,
        displayName: String?,
        relay: SocketAddress?,
        addressRecord: SignedAddressRecord?,
        signature: Data
    ) {
        self.identity = identity
        self.displayName = displayName
        self.relay = relay
        self.addressRecord = addressRecord
        self.signature = signature
    }

    public static func sign(
        identity: any NodeIdentity,
        displayName: String? = nil,
        relay: SocketAddress? = nil,
        addressRecord: SignedAddressRecord? = nil
    ) throws -> ContactCard {
        let name = try Self.normalizedName(displayName)
        if let addressRecord, addressRecord.identity.peerID != identity.publicIdentity.peerID {
            throw P2PError.peerIDMismatch
        }
        let unsigned = ContactCard(
            identity: identity.publicIdentity,
            displayName: name,
            relay: relay,
            addressRecord: addressRecord,
            signature: Data()
        )
        let signature = try identity.signMLDSA(try unsigned.signedBytes(), context: context)
        return ContactCard(
            identity: identity.publicIdentity,
            displayName: name,
            relay: relay,
            addressRecord: addressRecord,
            signature: signature
        )
    }

    /// True when the ML-DSA signature matches this card. An expired address record still verifies;
    /// `SignedAddressRecord.verify` decides whether its candidates are usable.
    public func verify() -> Bool {
        guard identity.bindingMatchesClaimedPeerID() else { return false }
        guard signature.count == PQSizes.mldsaSignature else { return false }
        if let addressRecord, addressRecord.identity != identity { return false }
        guard let message = try? signedBytes() else { return false }
        return identity.verifyMLDSA(signature: signature, message: message, context: Self.context)
    }

    public func text() -> String {
        guard let data = try? JSONEncoder().encode(self) else { return "" }
        return data.base64EncodedString()
    }

    public static func parse(_ text: String) throws -> ContactCard {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let data = Data(base64Encoded: trimmed) else {
            throw P2PError.malformedMessage("contact card is not base64")
        }
        return try JSONDecoder().decode(ContactCard.self, from: data)
    }

    private static func normalizedName(_ name: String?) throws -> String? {
        guard let name else { return nil }
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        guard trimmed.count <= 64, trimmed.allSatisfy(Self.isPrintable) else {
            throw P2PError.malformedMessage("display name must be at most 64 characters")
        }
        return trimmed
    }

    private static func isPrintable(_ character: Character) -> Bool {
        if character.isNewline { return false }
        if let ascii = character.asciiValue, ascii < 32 || ascii == 127 { return false }
        return true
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
        if let displayName {
            writer.u8(1)
            try writer.len16(Data(displayName.utf8))
        } else {
            writer.u8(0)
        }
        if let relay {
            writer.u8(1)
            try writer.len16(Data(relay.host.utf8))
            writer.u16(relay.port)
        } else {
            writer.u8(0)
        }
        if let addressRecord {
            writer.u8(1)
            try writer.len32(try addressRecord.signedBytes())
            try writer.len32(addressRecord.signature)
        } else {
            writer.u8(0)
        }
        return writer.data
    }
}
