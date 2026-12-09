import CryptoKit
import Foundation
import P2PCore

public struct SessionKeys: Sendable {
    public let initiatorToResponder: SymmetricKey
    public let responderToInitiator: SymmetricKey

    public init(initiatorToResponder: SymmetricKey, responderToInitiator: SymmetricKey) {
        self.initiatorToResponder = initiatorToResponder
        self.responderToInitiator = responderToInitiator
    }

    public static func derive(secrets: [SymmetricKey], transcript: Data) -> SessionKeys {
        var ikm = Data()
        for secret in secrets {
            secret.withUnsafeBytes { ikm.append(contentsOf: $0) }
        }
        let salt = Data(SHA256.hash(data: transcript))
        let material = SymmetricKey(data: ikm)
        let i2r = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: material,
            salt: salt,
            info: Data("trellis i2r v1".utf8),
            outputByteCount: 32
        )
        let r2i = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: material,
            salt: salt,
            info: Data("trellis r2i v1".utf8),
            outputByteCount: 32
        )
        return SessionKeys(initiatorToResponder: i2r, responderToInitiator: r2i)
    }

    public func derived(label: String) -> SessionKeys {
        let salt = Data(label.utf8)
        let info = Data("trellis derived v1".utf8)
        return SessionKeys(
            initiatorToResponder: HKDF<SHA256>.deriveKey(
                inputKeyMaterial: initiatorToResponder,
                salt: salt,
                info: info,
                outputByteCount: 32
            ),
            responderToInitiator: HKDF<SHA256>.deriveKey(
                inputKeyMaterial: responderToInitiator,
                salt: salt,
                info: info,
                outputByteCount: 32
            )
        )
    }
}

public enum DirectionRole: Sendable {
    case initiator
    case responder

    public func sendKey(_ keys: SessionKeys) -> SymmetricKey {
        switch self {
        case .initiator: keys.initiatorToResponder
        case .responder: keys.responderToInitiator
        }
    }

    public func receiveKey(_ keys: SessionKeys) -> SymmetricKey {
        switch self {
        case .initiator: keys.responderToInitiator
        case .responder: keys.initiatorToResponder
        }
    }
}

/// AES-GCM record encoding. Each direction has its own key and counter, so a nonce is never reused.
public struct RecordBox: Sendable {
    public static let overhead = 24

    public static func seal(_ plaintext: Data, key: SymmetricKey, counter: UInt64) throws -> Data {
        let nonce = try AES.GCM.Nonce(data: nonceBytes(counter))
        var aad = Data()
        var counterBE = counter.bigEndian
        withUnsafeBytes(of: &counterBE) { aad.append(contentsOf: $0) }
        let sealed = try AES.GCM.seal(plaintext, using: key, nonce: nonce, authenticating: aad)
        var writer = ByteWriter()
        writer.u64(counter)
        writer.bytes(sealed.ciphertext)
        writer.bytes(sealed.tag)
        return writer.data
    }

    public static func open(_ record: Data, key: SymmetricKey, expectedCounter: UInt64) throws -> Data {
        var reader = ByteReader(record)
        let counter = try reader.u64()
        guard counter == expectedCounter else {
            throw P2PError.authenticationFailed("record counter \(counter) expected \(expectedCounter)")
        }
        let rest = try reader.take(reader.remaining)
        guard rest.count >= 16 else { throw P2PError.malformedMessage("record truncated") }
        let ciphertext = rest.prefix(rest.count - 16)
        let tag = rest.suffix(16)
        let nonce = try AES.GCM.Nonce(data: nonceBytes(counter))
        var aad = Data()
        var counterBE = counter.bigEndian
        withUnsafeBytes(of: &counterBE) { aad.append(contentsOf: $0) }
        let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag)
        return try AES.GCM.open(box, using: key, authenticating: aad)
    }

    private static func nonceBytes(_ counter: UInt64) -> Data {
        var data = Data(count: 4)
        var be = counter.bigEndian
        withUnsafeBytes(of: &be) { data.append(contentsOf: $0) }
        return data
    }
}
