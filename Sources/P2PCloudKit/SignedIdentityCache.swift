import Foundation
import P2PCore
import P2PCrypto

public struct CachedPeerIdentity: Sendable, Equatable {
    public var peerID: Data
    public var mldsaPublicKey: Data
    public var accountID: String
    public var slot: Int
    public var creationDate: Date
    public var cachedAt: Date
    public var activeEpochs: Int

    public init(
        peerID: Data,
        mldsaPublicKey: Data,
        accountID: String,
        slot: Int,
        creationDate: Date,
        cachedAt: Date,
        activeEpochs: Int
    ) {
        self.peerID = peerID
        self.mldsaPublicKey = mldsaPublicKey
        self.accountID = accountID
        self.slot = slot
        self.creationDate = creationDate
        self.cachedAt = cachedAt
        self.activeEpochs = activeEpochs
    }
}

/// ML-DSA-65 signature over the cache body, so an edited file cannot promote a peer.
/// The signing key is this device's identity. A snapshot from another device does not verify.
public actor SignedIdentityCache {
    private let signer: any NodeIdentity
    private let fileURL: URL?
    private var entries: [Data: CachedPeerIdentity] = [:]
    private var body = Data()
    private var signature = Data()

    public init(signer: any NodeIdentity, fileURL: URL? = nil) throws {
        self.signer = signer
        self.fileURL = fileURL
        if let fileURL, FileManager.default.fileExists(atPath: fileURL.path) {
            let data = try Data(contentsOf: fileURL)
            let loaded = try Self.load(data, verifyingWith: signer)
            entries = loaded.entries
            body = loaded.body
            signature = loaded.signature
        } else {
            body = try Self.canonical([:])
            signature = try signer.signMLDSA(body, context: Self.context)
        }
    }

    public func remember(_ entry: CachedPeerIdentity) throws {
        guard entry.peerID.count == PeerID.byteCount, entry.mldsaPublicKey.count == PQSizes.mldsaPublicKey else {
            throw PeerIdentityError.malformedRecord
        }
        entries[entry.peerID] = entry
        try resign()
    }

    public func updateEpochs(_ epochs: Int, for peerID: PeerID) throws {
        guard var entry = entries[peerID.bytes] else { return }
        entry.activeEpochs = epochs
        entries[peerID.bytes] = entry
        try resign()
    }

    public func entry(for peer: PeerID) throws -> CachedPeerIdentity? {
        try verify()
        return entries[peer.bytes]
    }

    public func remove(_ peer: PeerID) throws {
        entries[peer.bytes] = nil
        try resign()
    }

    public func snapshot() throws -> Data {
        try verify()
        return try encoded()
    }

    public func replace(with snapshot: Data) throws {
        let loaded = try Self.load(snapshot, verifyingWith: signer)
        entries = loaded.entries
        body = loaded.body
        signature = loaded.signature
        try persist()
    }

    private func resign() throws {
        body = try Self.canonical(entries)
        signature = try signer.signMLDSA(body, context: Self.context)
        try persist()
    }

    private static func load(
        _ snapshot: Data,
        verifyingWith signer: any NodeIdentity
    ) throws -> (entries: [Data: CachedPeerIdentity], body: Data, signature: Data) {
        let (body, signature) = try split(snapshot)
        guard signer.publicIdentity.verifyMLDSA(signature: signature, message: body, context: context) else {
            throw PeerIdentityError.cacheSignatureInvalid
        }
        return (try decode(body), body, signature)
    }

    private func verify() throws {
        guard signer.publicIdentity.verifyMLDSA(signature: signature, message: body, context: Self.context) else {
            throw PeerIdentityError.cacheSignatureInvalid
        }
    }

    private func persist() throws {
        guard let fileURL else { return }
        try encoded().write(to: fileURL, options: .atomic)
    }

    private func encoded() throws -> Data {
        var writer = ByteWriter()
        writer.bytes(body)
        try writer.len32(signature)
        return writer.data
    }

    private static let context = Data("trellis-identity-cache-v1".utf8)

    private static func canonical(_ entries: [Data: CachedPeerIdentity]) throws -> Data {
        var writer = ByteWriter()
        writer.bytes(Data("TRID".utf8))
        writer.u8(1)
        let ordered = entries.values.sorted { $0.peerID.lexicographicallyPrecedes($1.peerID) }
        guard ordered.count <= Int(UInt32.max) else {
            throw P2PError.resourceLimit("identity cache is too large")
        }
        writer.u32(UInt32(ordered.count))
        for entry in ordered {
            writer.bytes(entry.peerID)
            writer.bytes(entry.mldsaPublicKey)
            try writer.len16(Data(entry.accountID.utf8))
            writer.u16(UInt16(max(0, min(entry.slot, Int(UInt16.max)))))
            writer.u64(UInt64(clamping: millis(entry.creationDate)))
            writer.u64(UInt64(clamping: millis(entry.cachedAt)))
            writer.u32(UInt32(clamping: max(0, entry.activeEpochs)))
        }
        return writer.data
    }

    private static func decode(_ body: Data) throws -> [Data: CachedPeerIdentity] {
        var reader = ByteReader(body)
        let magic = try reader.take(4)
        guard magic == Data("TRID".utf8) else { throw PeerIdentityError.cacheSignatureInvalid }
        guard try reader.u8() == 1 else { throw PeerIdentityError.cacheSignatureInvalid }
        let count = Int(try reader.u32())
        var entries: [Data: CachedPeerIdentity] = [:]
        for _ in 0..<count {
            let peerID = try reader.take(PeerID.byteCount)
            let key = try reader.take(PQSizes.mldsaPublicKey)
            let account = String(decoding: try reader.len16(), as: UTF8.self)
            let slot = Int(try reader.u16())
            let created = date(from: try reader.u64())
            let cachedAt = date(from: try reader.u64())
            let epochs = Int(try reader.u32())
            entries[peerID] = CachedPeerIdentity(
                peerID: peerID,
                mldsaPublicKey: key,
                accountID: account,
                slot: slot,
                creationDate: created,
                cachedAt: cachedAt,
                activeEpochs: epochs
            )
        }
        guard reader.isEmpty else { throw PeerIdentityError.cacheSignatureInvalid }
        return entries
    }

    private static func split(_ snapshot: Data) throws -> (Data, Data) {
        guard snapshot.count >= 4 else { throw PeerIdentityError.cacheSignatureInvalid }
        var reader = ByteReader(snapshot)
        let bodyCount = snapshot.count
        // The signature is a length-prefixed trailer. ML-DSA-65 signatures are fixed size,
        // so the body is everything before that trailer.
        let trailer = 4 + PQSizes.mldsaSignature
        guard bodyCount > trailer else { throw PeerIdentityError.cacheSignatureInvalid }
        let body = try reader.take(bodyCount - trailer)
        let signature = try reader.len32()
        guard reader.isEmpty, signature.count == PQSizes.mldsaSignature else {
            throw PeerIdentityError.cacheSignatureInvalid
        }
        return (body, signature)
    }

    private static func millis(_ date: Date) -> Int64 {
        Int64((date.timeIntervalSince1970 * 1000).rounded())
    }

    private static func date(from millis: UInt64) -> Date {
        Date(timeIntervalSince1970: TimeInterval(millis) / 1000)
    }
}
