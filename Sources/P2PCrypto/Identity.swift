import CryptoKit
import Foundation
import P2PCore
import Security

public enum PQSizes {
    public static let mldsaPublicKey = 1952
    public static let mldsaSignature = 3309
    public static let mlkemPublicKey = 1184
    public static let mlkemCiphertext = 1088
    public static let xwingPublicKey = 1216
    public static let xwingCiphertext = 1120
    public static let p256PublicKey = 64
    public static let p256Signature = 64
    public static let challenge = 32
    public static let sharedSecret = 32
    public static let classicalKeyLengths: Set<Int> = [32, 65]
}

/// Suites the handshake will accept. Classical-only suites are intentionally absent.
public enum CipherSuite: UInt8, Sendable, Equatable, Codable {
    /// X-Wing (X25519 + ML-KEM-768) with ML-DSA-65.
    case xwingMLDSA65 = 0x01
    /// X-Wing with ML-DSA-65 and a P-256 signature.
    case xwingMLDSA65P256 = 0x02

    public var requiresP256: Bool { self == .xwingMLDSA65P256 }

    public static let `default`: Set<CipherSuite> = [.xwingMLDSA65, .xwingMLDSA65P256]
}

public struct HandshakePolicy: Sendable, Equatable {
    public var allowedSuites: Set<CipherSuite>
    /// When set, a peer that authenticates with ML-DSA alone is rejected.
    public var requireHybridSignature: Bool

    public init(allowedSuites: Set<CipherSuite> = CipherSuite.default, requireHybridSignature: Bool = false) {
        self.allowedSuites = allowedSuites
        self.requireHybridSignature = requireHybridSignature
    }

    public func allows(_ suite: CipherSuite) -> Bool {
        guard allowedSuites.contains(suite) else { return false }
        if requireHybridSignature && !suite.requiresP256 { return false }
        return true
    }
}

public struct PeerPublicIdentity: Sendable, Equatable, Codable {
    public var suite: CipherSuite
    public var peerID: PeerID
    public var mldsaPublicKey: Data
    public var p256PublicKey: Data?
    /// Long-term ML-KEM-768 encapsulation key. Hardware-backed when the identity lives in the Secure Enclave.
    public var mlkemStaticPublicKey: Data

    public init(suite: CipherSuite, peerID: PeerID, mldsaPublicKey: Data, p256PublicKey: Data?, mlkemStaticPublicKey: Data) {
        self.suite = suite
        self.peerID = peerID
        self.mldsaPublicKey = mldsaPublicKey
        self.p256PublicKey = p256PublicKey
        self.mlkemStaticPublicKey = mlkemStaticPublicKey
    }

    public static func make(suite: CipherSuite, mldsaPublicKey: Data, p256PublicKey: Data?, mlkemStaticPublicKey: Data) throws -> PeerPublicIdentity {
        try validate(suite: suite, mldsa: mldsaPublicKey, p256: p256PublicKey, mlkem: mlkemStaticPublicKey)
        let peerID = PeerID.derived(
            mldsaPublicKey: mldsaPublicKey,
            p256PublicKey: p256PublicKey,
            encapsulationPublicKey: mlkemStaticPublicKey
        )
        return PeerPublicIdentity(
            suite: suite,
            peerID: peerID,
            mldsaPublicKey: mldsaPublicKey,
            p256PublicKey: p256PublicKey,
            mlkemStaticPublicKey: mlkemStaticPublicKey
        )
    }

    public static func validate(suite: CipherSuite, mldsa: Data, p256: Data?, mlkem: Data) throws {
        if PQSizes.classicalKeyLengths.contains(mlkem.count) || PQSizes.classicalKeyLengths.contains(mldsa.count) {
            throw P2PError.downgradeRejected("classical key length presented for a post-quantum suite")
        }
        guard mldsa.count == PQSizes.mldsaPublicKey else {
            throw P2PError.malformedMessage("ML-DSA-65 public key must be \(PQSizes.mldsaPublicKey) bytes")
        }
        guard mlkem.count == PQSizes.mlkemPublicKey else {
            throw P2PError.malformedMessage("ML-KEM-768 public key must be \(PQSizes.mlkemPublicKey) bytes")
        }
        if suite.requiresP256 {
            guard p256?.count == PQSizes.p256PublicKey else {
                throw P2PError.downgradeRejected("hybrid suite is missing the P-256 public key")
            }
        } else if p256 != nil {
            throw P2PError.malformedMessage("P-256 key is not part of this suite")
        }
    }

    public func bindingMatchesClaimedPeerID() -> Bool {
        let derived = PeerID.derived(
            mldsaPublicKey: mldsaPublicKey,
            p256PublicKey: p256PublicKey,
            encapsulationPublicKey: mlkemStaticPublicKey
        )
        return derived == peerID
    }

    public func verifyMLDSA(signature: Data, message: Data, context: Data) -> Bool {
        guard let key = try? MLDSA65.PublicKey(rawRepresentation: mldsaPublicKey) else { return false }
        return key.isValidSignature(signature, for: message, context: context)
    }

    public func verifyP256(signature: Data, message: Data) -> Bool {
        guard let raw = p256PublicKey,
              let key = try? P256.Signing.PublicKey(rawRepresentation: raw),
              let ecdsa = try? P256.Signing.ECDSASignature(rawRepresentation: signature) else {
            return false
        }
        return key.isValidSignature(ecdsa, for: message)
    }
}

public enum IdentityBackend: String, Sendable, Codable {
    case secureEnclave
    case softwareCryptoKit
}

public protocol NodeIdentity: Sendable {
    var backend: IdentityBackend { get }
    var publicIdentity: PeerPublicIdentity { get }
    func signMLDSA(_ message: Data, context: Data) throws -> Data
    func signP256(_ message: Data) throws -> Data?
    func decapsulateMLKEM(_ encapsulated: Data) throws -> SymmetricKey
    func persistenceRecord() throws -> Data
}

public enum NodeIdentityFactory {
    public static let signatureContext = Data("trellis-handshake-v1".utf8)

    /// Loads a persisted identity or creates one.
    /// Secure Enclave is used when requested and `SecureEnclave.isAvailable` is true.
    /// Simulator and test runs pass `preferSecureEnclave: false` and get a CryptoKit software identity.
    public static func loadOrCreate(
        keychain: any KeychainStoring,
        account: String = "node",
        preferSecureEnclave: Bool = true,
        requireSecureEnclave: Bool = false,
        hybridP256: Bool = false
    ) async throws -> any NodeIdentity {
        if let existing = try await keychain.load(account: account) {
            return try restore(existing)
        }
        let identity = try create(
            preferSecureEnclave: preferSecureEnclave,
            requireSecureEnclave: requireSecureEnclave,
            hybridP256: hybridP256
        )
        try await keychain.save(account: account, data: identity.persistenceRecord())
        return identity
    }

    public static func create(
        preferSecureEnclave: Bool = true,
        requireSecureEnclave: Bool = false,
        hybridP256: Bool = false,
        seed: IdentitySeed? = nil
    ) throws -> any NodeIdentity {
        let useEnclave = preferSecureEnclave && SecureEnclave.isAvailable
        if requireSecureEnclave && !SecureEnclave.isAvailable {
            throw P2PError.secureEnclaveUnavailable
        }
        if useEnclave {
            return try SecureEnclaveNodeIdentity(hybridP256: hybridP256)
        }
        return try SoftwareNodeIdentity(hybridP256: hybridP256, seed: seed)
    }

    public static func restore(_ record: Data) throws -> any NodeIdentity {
        var reader = ByteReader(record)
        let version = try reader.u8()
        guard version == 1 else { throw P2PError.unsupportedVersion(version) }
        let backendRaw = try reader.u8()
        let backend: IdentityBackend
        switch backendRaw {
        case 1: backend = .secureEnclave
        case 2: backend = .softwareCryptoKit
        default: throw P2PError.malformedMessage("unknown identity backend")
        }
        let hybrid = try reader.u8() == 1
        let mldsa = try reader.len32()
        let xwing = try reader.len32()
        let p256 = hybrid ? try reader.len32() : nil
        switch backend {
        case .secureEnclave:
            return try SecureEnclaveNodeIdentity(mldsaData: mldsa, xwingData: xwing, p256Data: p256, hybridP256: hybrid)
        case .softwareCryptoKit:
            return try SoftwareNodeIdentity(mldsaIntegrity: mldsa, xwingIntegrity: xwing, p256Raw: p256, hybridP256: hybrid)
        }
    }
}

public struct IdentitySeed: Sendable {
    public var mldsa: Data
    public var mlkem: Data
    public var p256: Data?

    public init(mldsa: Data, mlkem: Data, p256: Data? = nil) {
        self.mldsa = mldsa
        self.mlkem = mlkem
        self.p256 = p256
    }
}

public struct SoftwareNodeIdentity: NodeIdentity {
    public let backend = IdentityBackend.softwareCryptoKit
    public let publicIdentity: PeerPublicIdentity
    private let mldsa: MLDSA65.PrivateKey
    private let mlkem: MLKEM768.PrivateKey
    private let p256: P256.Signing.PrivateKey?

    public init(hybridP256: Bool, seed: IdentitySeed? = nil) throws {
        if let seed {
            self.mldsa = try MLDSA65.PrivateKey(seedRepresentation: seed.mldsa, publicKey: nil)
            self.mlkem = try MLKEM768.PrivateKey(seedRepresentation: seed.mlkem, publicKey: nil)
            if hybridP256 {
                let raw = seed.p256 ?? Data(SHA256.hash(data: seed.mldsa)).prefix(32)
                self.p256 = try P256.Signing.PrivateKey(rawRepresentation: raw)
            } else {
                self.p256 = nil
            }
        } else {
            self.mldsa = try MLDSA65.PrivateKey()
            self.mlkem = try MLKEM768.PrivateKey()
            self.p256 = hybridP256 ? P256.Signing.PrivateKey() : nil
        }
        self.publicIdentity = try Self.identity(mldsa: mldsa, mlkem: mlkem, p256: p256, hybridP256: hybridP256)
    }

    init(mldsaIntegrity: Data, xwingIntegrity: Data, p256Raw: Data?, hybridP256: Bool) throws {
        self.mldsa = try MLDSA65.PrivateKey(integrityCheckedRepresentation: mldsaIntegrity)
        self.mlkem = try MLKEM768.PrivateKey(integrityCheckedRepresentation: xwingIntegrity)
        self.p256 = try p256Raw.map { try P256.Signing.PrivateKey(rawRepresentation: $0) }
        self.publicIdentity = try Self.identity(mldsa: mldsa, mlkem: mlkem, p256: p256, hybridP256: hybridP256)
    }

    private static func identity(
        mldsa: MLDSA65.PrivateKey,
        mlkem: MLKEM768.PrivateKey,
        p256: P256.Signing.PrivateKey?,
        hybridP256: Bool
    ) throws -> PeerPublicIdentity {
        let suite: CipherSuite = hybridP256 ? .xwingMLDSA65P256 : .xwingMLDSA65
        return try PeerPublicIdentity.make(
            suite: suite,
            mldsaPublicKey: mldsa.publicKey.rawRepresentation,
            p256PublicKey: p256?.publicKey.rawRepresentation,
            mlkemStaticPublicKey: mlkem.publicKey.rawRepresentation
        )
    }

    public func signMLDSA(_ message: Data, context: Data) throws -> Data {
        try mldsa.signature(for: message, context: context)
    }

    public func signP256(_ message: Data) throws -> Data? {
        guard let p256 else { return nil }
        return try p256.signature(for: message).rawRepresentation
    }

    public func decapsulateMLKEM(_ encapsulated: Data) throws -> SymmetricKey {
        try mlkem.decapsulate(encapsulated)
    }

    public func persistenceRecord() throws -> Data {
        var writer = ByteWriter()
        writer.u8(1)
        writer.u8(2)
        writer.u8(p256 == nil ? 0 : 1)
        try writer.len32(mldsa.integrityCheckedRepresentation)
        try writer.len32(mlkem.integrityCheckedRepresentation)
        if let p256 {
            try writer.len32(p256.rawRepresentation)
        }
        return writer.data
    }
}

public struct SecureEnclaveNodeIdentity: NodeIdentity {
    public let backend = IdentityBackend.secureEnclave
    public let publicIdentity: PeerPublicIdentity
    private let mldsa: SecureEnclave.MLDSA65.PrivateKey
    private let mlkem: SecureEnclave.MLKEM768.PrivateKey
    private let p256: SecureEnclave.P256.Signing.PrivateKey?

    /// Creates hardware-backed ML-DSA-65, ML-KEM-768, and optional P-256 keys.
    /// The access control is `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, so the
    /// keys stay on this device and are not synchronized.
    public init(hybridP256: Bool) throws {
        guard SecureEnclave.isAvailable else { throw P2PError.secureEnclaveUnavailable }
        let access = Self.accessControl()
        self.mldsa = try SecureEnclave.MLDSA65.PrivateKey(accessControl: access)
        self.mlkem = try SecureEnclave.MLKEM768.PrivateKey(accessControl: access)
        self.p256 = hybridP256 ? try SecureEnclave.P256.Signing.PrivateKey(accessControl: access) : nil
        self.publicIdentity = try Self.identity(mldsa: mldsa, mlkem: mlkem, p256: p256, hybridP256: hybridP256)
    }

    init(mldsaData: Data, xwingData: Data, p256Data: Data?, hybridP256: Bool) throws {
        self.mldsa = try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: mldsaData)
        self.mlkem = try SecureEnclave.MLKEM768.PrivateKey(dataRepresentation: xwingData)
        self.p256 = try p256Data.map { try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: $0) }
        self.publicIdentity = try Self.identity(mldsa: mldsa, mlkem: mlkem, p256: p256, hybridP256: hybridP256)
    }

    private static func identity(
        mldsa: SecureEnclave.MLDSA65.PrivateKey,
        mlkem: SecureEnclave.MLKEM768.PrivateKey,
        p256: SecureEnclave.P256.Signing.PrivateKey?,
        hybridP256: Bool
    ) throws -> PeerPublicIdentity {
        let suite: CipherSuite = hybridP256 ? .xwingMLDSA65P256 : .xwingMLDSA65
        return try PeerPublicIdentity.make(
            suite: suite,
            mldsaPublicKey: mldsa.publicKey.rawRepresentation,
            p256PublicKey: p256?.publicKey.rawRepresentation,
            mlkemStaticPublicKey: mlkem.publicKey.rawRepresentation
        )
    }

    public func signMLDSA(_ message: Data, context: Data) throws -> Data {
        try mldsa.signature(for: message, context: context)
    }

    public func signP256(_ message: Data) throws -> Data? {
        guard let p256 else { return nil }
        return try p256.signature(for: message).rawRepresentation
    }

    public func decapsulateMLKEM(_ encapsulated: Data) throws -> SymmetricKey {
        try mlkem.decapsulate(encapsulated)
    }

    public func persistenceRecord() throws -> Data {
        var writer = ByteWriter()
        writer.u8(1)
        writer.u8(1)
        writer.u8(p256 == nil ? 0 : 1)
        try writer.len32(mldsa.dataRepresentation)
        try writer.len32(mlkem.dataRepresentation)
        if let p256 {
            try writer.len32(p256.dataRepresentation)
        }
        return writer.data
    }

    public static func accessControl() -> SecAccessControl {
        SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            [],
            nil
        )!
    }
}
