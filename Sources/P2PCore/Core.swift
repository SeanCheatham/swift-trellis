import CryptoKit
import Foundation
import os
import Security

/// Stable failure set shared by every Trellis module.
public enum P2PError: Error, Sendable, Equatable, CustomStringConvertible {
    case downgradeRejected(String)
    case authenticationFailed(String)
    case trustRejected(PeerID)
    case peerIDMismatch
    case channelBindingMismatch
    case handshakeTimeout
    case unsupportedVersion(UInt8)
    case malformedMessage(String)
    case resourceLimit(String)
    case idleTimeout
    case connectionClosed
    case traversalFailed(String)
    case relayUnavailable(String)
    case secureEnclaveUnavailable
    case identityPersistenceFailed(String)
    case notAuthenticated
    case cancelled

    public var description: String {
        switch self {
        case .downgradeRejected(let reason):
            return "downgrade rejected: \(reason)"
        case .authenticationFailed(let reason):
            return "authentication failed: \(reason)"
        case .trustRejected(let peer):
            return "trust policy rejected \(peer.hex)"
        case .peerIDMismatch:
            return "PeerID is not bound to the presented ML-DSA-65 key"
        case .channelBindingMismatch:
            return "channel binding does not match this connection"
        case .handshakeTimeout:
            return "handshake timed out"
        case .unsupportedVersion(let version):
            return "unsupported protocol version \(version)"
        case .malformedMessage(let reason):
            return "malformed message: \(reason)"
        case .resourceLimit(let reason):
            return "resource limit: \(reason)"
        case .idleTimeout:
            return "connection idle timeout"
        case .connectionClosed:
            return "connection closed"
        case .traversalFailed(let reason):
            return "traversal failed: \(reason)"
        case .relayUnavailable(let reason):
            return "relay unavailable: \(reason)"
        case .secureEnclaveUnavailable:
            return "Secure Enclave is not available"
        case .identityPersistenceFailed(let reason):
            return "identity persistence failed: \(reason)"
        case .notAuthenticated:
            return "connection is not authenticated"
        case .cancelled:
            return "cancelled"
        }
    }
}

/// 32-byte self-certifying node identity.
///
/// `PeerID` is `SHA-256("trellis-peer-id-v1" || ML-DSA-65 public key || optional P-256 key || X-Wing static key)`.
/// A handshake that presents a different key for the same identifier is rejected.
public struct PeerID: Hashable, Sendable, Codable, CustomStringConvertible {
    public static let byteCount = 32

    public let bytes: Data

    public init(bytes: Data) throws {
        guard bytes.count == Self.byteCount else {
            throw P2PError.malformedMessage("PeerID must be 32 bytes")
        }
        self.bytes = bytes
    }

    public init(hex: String) throws {
        let cleaned = hex.trimmingCharacters(in: .whitespacesAndNewlines)
        guard cleaned.count == Self.byteCount * 2, let data = Data(hexEncoded: cleaned) else {
            throw P2PError.malformedMessage("PeerID hex must be 64 characters")
        }
        try self.init(bytes: data)
    }

    public var hex: String { bytes.hexEncoded }

    public var description: String { hex }

    public static func derived(mldsaPublicKey: Data, p256PublicKey: Data?, encapsulationPublicKey: Data) -> PeerID {
        var material = Data("trellis-peer-id-v1\n".utf8)
        material.append(mldsaPublicKey)
        if let p256PublicKey {
            material.append(p256PublicKey)
        }
        material.append(encapsulationPublicKey)
        let digest = Data(SHA256.hash(data: material))
        return PeerID(unchecked: digest)
    }

    init(unchecked bytes: Data) {
        self.bytes = bytes
    }
}

public enum ProtocolVersion {
    public static let current: UInt8 = 1
    public static let frameMagic = Data("TRLS".utf8)
    public static let bonjourType = "_trellis._udp"
    public static let quicALPN = "trellis"
}

public enum PathKind: String, Sendable, Codable, Equatable, CaseIterable {
    case loopback
    case lan
    case serverReflexive
    case portMapped
    case relay
    case peerToPeerWiFi
    case wifiAware
    case inProcess

    /// Higher values are attempted first.
    public var preference: Int {
        switch self {
        case .loopback, .lan: return 100
        case .peerToPeerWiFi: return 90
        case .wifiAware: return 85
        case .portMapped: return 70
        case .serverReflexive: return 60
        case .inProcess: return 50
        case .relay: return 10
        }
    }
}

public struct SocketAddress: Hashable, Sendable, Codable, CustomStringConvertible {
    public var host: String
    public var port: UInt16

    public init(host: String, port: UInt16) {
        self.host = host
        self.port = port
    }

    public var description: String { "\(host):\(port)" }

    /// Where an address can be dialed from.
    public var reach: HostReach { HostReach.of(host) }

    public static func parse(_ text: String) throws -> SocketAddress {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("["), let end = trimmed.firstIndex(of: "]") {
            let host = String(trimmed[trimmed.index(after: trimmed.startIndex)..<end])
            let rest = trimmed[trimmed.index(after: end)...]
            guard rest.first == ":", let port = UInt16(rest.dropFirst()) else {
                throw P2PError.malformedMessage("bad IPv6 address \(text)")
            }
            return SocketAddress(host: host, port: port)
        }
        guard let colon = trimmed.lastIndex(of: ":"),
              let port = UInt16(trimmed[trimmed.index(after: colon)...]) else {
            throw P2PError.malformedMessage("address must look like host:port")
        }
        let host = String(trimmed[..<colon])
        guard !host.isEmpty else { throw P2PError.malformedMessage("missing host") }
        return SocketAddress(host: host, port: port)
    }
}

public enum HostReach: Sendable, Equatable {
    case local
    case publicInternet
    case unusable

    public static func of(_ host: String) -> HostReach {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if trimmed.isEmpty || trimmed == "0.0.0.0" || trimmed == "::" || trimmed == "::1" { return .unusable }
        if trimmed.contains(":") { return ipv6(trimmed) }
        guard let bytes = ipv4(trimmed) else { return .unusable }
        if bytes[0] == 10 { return .local }
        if bytes[0] == 127 { return .unusable }
        if bytes[0] == 0 { return .unusable }
        if bytes[0] == 169 && bytes[1] == 254 { return .unusable }
        if bytes[0] == 172 && (16...31).contains(bytes[1]) { return .local }
        if bytes[0] == 192 && bytes[1] == 168 { return .local }
        if bytes[0] == 100 && (64...127).contains(bytes[1]) { return .unusable }
        if bytes[0] >= 224 { return .unusable }
        return .publicInternet
    }

    private static func ipv6(_ host: String) -> HostReach {
        if host.hasPrefix("fe80") || host.hasPrefix("ff") { return .unusable }
        if host.hasPrefix("fc") || host.hasPrefix("fd") { return .local }
        if host.contains(".") { return .unusable }
        return .publicInternet
    }

    private static func ipv4(_ host: String) -> [UInt8]? {
        let parts = host.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        let bytes = parts.compactMap { UInt8($0) }
        guard bytes.count == 4, parts.allSatisfy({ $0.count < 4 }) else { return nil }
        return bytes
    }
}

/// A server-reflexive address is published only when every observation agrees.
public enum ReflexiveAgreement {
    public static func address(_ observations: [SocketAddress]) -> SocketAddress? {
        guard observations.count >= 2, let first = observations.first else { return nil }
        guard observations.allSatisfy({ $0 == first }) else { return nil }
        guard first.reach == .publicInternet else { return nil }
        return first
    }
}

public struct Candidate: Hashable, Sendable, Codable {
    public var path: PathKind
    public var address: SocketAddress?
    public var serviceName: String?
    public var priority: Int

    public init(path: PathKind, address: SocketAddress? = nil, serviceName: String? = nil, priority: Int? = nil) {
        self.path = path
        self.address = address
        self.serviceName = serviceName
        self.priority = priority ?? path.preference
    }
}

public enum MappingMethod: String, Sendable, Codable {
    case pcp
    case natPMP
    case upnp
}

public struct ResourceLimits: Sendable, Equatable {
    public var maxConnections: Int
    public var maxStreamsPerConnection: Int
    public var maxPendingBytesPerStream: Int
    public var maxDatagramBytes: Int
    public var idleTimeout: Duration
    public var handshakeTimeout: Duration
    public var upgradeInterval: Duration
    /// Budget for every direct candidate together, raced against the relay.
    public var directAttempt: Duration
    /// Largest app payload accepted on the shared control channel. Larger bodies belong on `openStream`.
    public var maxControlBytes: Int

    public init(
        maxConnections: Int = 32,
        maxStreamsPerConnection: Int = 64,
        maxPendingBytesPerStream: Int = 1_048_576,
        maxDatagramBytes: Int = 1_200,
        idleTimeout: Duration = .seconds(60),
        handshakeTimeout: Duration = .seconds(10),
        upgradeInterval: Duration = .seconds(15),
        directAttempt: Duration = .milliseconds(1500),
        maxControlBytes: Int = 65_536
    ) {
        self.maxConnections = maxConnections
        self.maxStreamsPerConnection = maxStreamsPerConnection
        self.maxPendingBytesPerStream = maxPendingBytesPerStream
        self.maxDatagramBytes = maxDatagramBytes
        self.idleTimeout = idleTimeout
        self.handshakeTimeout = handshakeTimeout
        self.upgradeInterval = upgradeInterval
        self.directAttempt = directAttempt
        self.maxControlBytes = maxControlBytes
    }

    public static let `default` = ResourceLimits()

    public var idleTimeoutMilliseconds: Int {
        milliseconds(idleTimeout)
    }

    private func milliseconds(_ duration: Duration) -> Int {
        let seconds = duration.components.seconds
        let attoseconds = duration.components.attoseconds
        return Int(seconds) * 1_000 + Int(attoseconds / 1_000_000_000_000_000)
    }
}

public enum LifecycleSignal: Sendable, Equatable {
    case willBackground
    case didForeground
    case willSleep
    case didWake
}

public protocol MessageChannel: Sendable {
    func send(_ data: Data) async throws
    func receive() async throws -> Data
    func close() async
}

public enum StreamDirection: Sendable, Equatable {
    case bidirectional
    case unidirectional
}

public struct ByteWriter {
    public private(set) var data = Data()

    public init() {}

    public mutating func u8(_ value: UInt8) { data.append(value) }

    public mutating func u16(_ value: UInt16) {
        var be = value.bigEndian
        withUnsafeBytes(of: &be) { data.append(contentsOf: $0) }
    }

    public mutating func u32(_ value: UInt32) {
        var be = value.bigEndian
        withUnsafeBytes(of: &be) { data.append(contentsOf: $0) }
    }

    public mutating func u64(_ value: UInt64) {
        var be = value.bigEndian
        withUnsafeBytes(of: &be) { data.append(contentsOf: $0) }
    }

    public mutating func bytes(_ value: Data) { data.append(value) }

    public mutating func len16(_ value: Data) throws {
        guard value.count <= Int(UInt16.max) else {
            throw P2PError.malformedMessage("length \(value.count) does not fit in 16 bits")
        }
        u16(UInt16(value.count))
        bytes(value)
    }

    public mutating func len32(_ value: Data) throws {
        guard value.count <= Int(UInt32.max) else {
            throw P2PError.resourceLimit("length \(value.count) does not fit in 32 bits")
        }
        u32(UInt32(value.count))
        bytes(value)
    }
}

public struct ByteReader {
    private let data: Data
    private var offset = 0

    public init(_ data: Data) { self.data = data }

    public var remaining: Int { data.count - offset }
    public var isEmpty: Bool { remaining == 0 }

    public mutating func u8() throws -> UInt8 {
        try take(1).first!
    }

    public mutating func u16() throws -> UInt16 {
        let raw = try take(2)
        return UInt16(raw[raw.startIndex]) << 8 | UInt16(raw[raw.startIndex + 1])
    }

    public mutating func u32() throws -> UInt32 {
        let raw = try take(4)
        var value: UInt32 = 0
        for byte in raw { value = (value << 8) | UInt32(byte) }
        return value
    }

    public mutating func u64() throws -> UInt64 {
        let raw = try take(8)
        var value: UInt64 = 0
        for byte in raw { value = (value << 8) | UInt64(byte) }
        return value
    }

    public mutating func take(_ count: Int) throws -> Data {
        guard count >= 0, remaining >= count else {
            throw P2PError.malformedMessage("truncated field")
        }
        let end = offset + count
        let slice = data.subdata(in: offset..<end)
        offset = end
        return slice
    }

    public mutating func len16() throws -> Data {
        let count = Int(try u16())
        return try take(count)
    }

    public mutating func len32() throws -> Data {
        let count = Int(try u32())
        return try take(count)
    }
}

public enum FrameType: UInt8, Sendable {
    case handshake = 1
    case streamOpen = 2
    case streamData = 3
    case streamReset = 4
    case datagram = 5
    case windowUpdate = 6
    case ping = 7
    case close = 8
}

public struct FrameFlags: OptionSet, Sendable {
    public let rawValue: UInt8
    public init(rawValue: UInt8) { self.rawValue = rawValue }
    public static let fin = FrameFlags(rawValue: 1 << 0)
    public static let unidirectional = FrameFlags(rawValue: 1 << 1)
}

public struct Frame: Sendable, Equatable {
    public var type: FrameType
    public var flags: FrameFlags
    public var streamID: UInt32
    public var payload: Data

    public init(type: FrameType, flags: FrameFlags = [], streamID: UInt32 = 0, payload: Data = Data()) {
        self.type = type
        self.flags = flags
        self.streamID = streamID
        self.payload = payload
    }

    public func encode() throws -> Data {
        guard payload.count <= Int(UInt32.max) else {
            throw P2PError.resourceLimit("frame payload exceeds 32-bit length")
        }
        var writer = ByteWriter()
        writer.bytes(ProtocolVersion.frameMagic)
        writer.u8(ProtocolVersion.current)
        writer.u8(type.rawValue)
        writer.u8(flags.rawValue)
        writer.u32(streamID)
        writer.u32(UInt32(payload.count))
        writer.bytes(payload)
        return writer.data
    }

    public static func decode(_ data: Data) throws -> Frame {
        var reader = ByteReader(data)
        let magic = try reader.take(4)
        guard magic == ProtocolVersion.frameMagic else {
            throw P2PError.malformedMessage("bad frame magic")
        }
        let version = try reader.u8()
        guard version == ProtocolVersion.current else {
            throw P2PError.unsupportedVersion(version)
        }
        let typeRaw = try reader.u8()
        guard let type = FrameType(rawValue: typeRaw) else {
            throw P2PError.malformedMessage("unknown frame type \(typeRaw)")
        }
        let flags = FrameFlags(rawValue: try reader.u8())
        let streamID = try reader.u32()
        let length = Int(try reader.u32())
        let payload = try reader.take(length)
        return Frame(type: type, flags: flags, streamID: streamID, payload: payload)
    }
}

extension Data {
    var hexEncoded: String {
        map { String(format: "%02x", $0) }.joined()
    }

    init?(hexEncoded: String) {
        let chars = Array(hexEncoded)
        guard chars.count.isMultiple(of: 2) else { return nil }
        var out = Data()
        out.reserveCapacity(chars.count / 2)
        var index = 0
        while index < chars.count {
            guard let byte = UInt8(String(chars[index...index + 1]), radix: 16) else { return nil }
            out.append(byte)
            index += 2
        }
        self = out
    }
}

public enum SystemRandom {
    public static func bytes(_ count: Int) -> Data {
        var data = Data(count: count)
        data.withUnsafeMutableBytes { buffer in
            guard let base = buffer.baseAddress else { return }
            _ = SecRandomCopyBytes(kSecRandomDefault, count, base)
        }
        return data
    }
}

public enum TrellisLog {
    public static let node = Logger(subsystem: "com.swift-trellis", category: "node")
    public static let connector = Logger(subsystem: "com.swift-trellis", category: "connector")
    public static let relay = Logger(subsystem: "com.swift-trellis", category: "relay")

    public static func prefix(_ peer: PeerID) -> String {
        String(peer.hex.prefix(12))
    }
}
