import Foundation
import Network
import P2PCore
import P2PCrypto

public struct DiscoveredPeer: Sendable, Equatable {
    public var peer: PeerID
    public var candidates: [Candidate]

    public init(peer: PeerID, candidates: [Candidate]) {
        self.peer = peer
        self.candidates = candidates
    }
}

public struct PeerAdvertisement: Codable, Sendable, Equatable {
    public var record: SignedAddressRecord

    public init(record: SignedAddressRecord) {
        self.record = record
    }

    public var peer: PeerID { record.identity.peerID }
    public var candidates: [Candidate] { record.candidates }
}

/// Bonjour service type, for example `_trellis._udp`. Apps list the same string in `NSBonjourServices`.
public struct BonjourServiceType: Hashable, Sendable, Codable, CustomStringConvertible {
    public let rawValue: String

    public static let trellis = BonjourServiceType(rawValue: ProtocolVersion.bonjourType)

    public init(parsing rawValue: String) throws {
        let value = rawValue.trimmingCharacters(in: .whitespacesAndNewlines)
        guard Self.isValid(value) else {
            throw P2PError.malformedMessage("Bonjour service type must look like _name._udp")
        }
        self.rawValue = value
    }

    init(rawValue: String) {
        self.rawValue = rawValue
    }

    public var description: String { rawValue }

    public static func isValid(_ value: String) -> Bool {
        let parts = value.split(separator: ".")
        guard parts.count == 2, parts[1] == "_udp" || parts[1] == "_tcp" else { return false }
        let name = parts[0]
        guard name.first == "_" else { return false }
        let label = name.dropFirst()
        guard (1...15).contains(label.count) else { return false }
        return label.allSatisfy { character in
            character.isASCII && (character.isLetter || character.isNumber || character == "-")
        }
    }
}

public struct PeerExchange: Codable, Sendable, Equatable {
    public var peers: [PeerAdvertisement]

    public init(peers: [PeerAdvertisement]) {
        self.peers = peers
    }
}

public enum BonjourAdvertisement {
    /// Advertisement for the QUIC listener. The TXT record carries the full PeerID.
    public static func service(peer: PeerID, type: BonjourServiceType = .trellis) -> NWListener.Service {
        NWListener.Service(
            name: String(peer.hex.prefix(12)),
            type: type.rawValue,
            txtRecord: NWTXTRecord(["id": peer.hex])
        )
    }
}

/// Browses a Bonjour service type, including peer-to-peer Wi-Fi, and keeps a connectable endpoint per PeerID.
public actor BonjourDiscovery {
    public let serviceType: BonjourServiceType
    public let updates: AsyncStream<DiscoveredPeer>
    private let updatesContinuation: AsyncStream<DiscoveredPeer>.Continuation
    private var endpoints: [PeerID: NWEndpoint] = [:]
    private var paths: [PeerID: PathKind] = [:]
    private var ignored: PeerID?
    private var browser: Task<Void, Never>?
    private var startedAt: ContinuousClock.Instant?

    public init(serviceType: BonjourServiceType = .trellis) {
        self.serviceType = serviceType
        let pair = AsyncStream.makeStream(of: DiscoveredPeer.self, bufferingPolicy: .bufferingNewest(32))
        updates = pair.stream
        updatesContinuation = pair.continuation
    }

    public func ignore(_ peer: PeerID) {
        ignored = peer
    }

    public func start() {
        guard browser == nil else { return }
        startedAt = .now
        let parameters = NWParameters()
        parameters.includePeerToPeer = true
        let browser = NetworkBrowser(
            for: .bonjour(serviceType.rawValue, includeTxtRecord: true),
            using: parameters
        )
        self.browser = Task {
            do {
                try await browser.run { endpoints in
                    await self.ingest(endpoints)
                }
            } catch {
                return
            }
        }
    }

    public func endpoint(for peer: PeerID) -> NWEndpoint? { endpoints[peer] }

    public func path(for peer: PeerID) -> PathKind? { paths[peer] }

    /// Remaining time a dial should pause so the first browse result can arrive.
    public func remainingWarmup(limit: Duration = .seconds(1)) -> Duration {
        guard let startedAt else { return limit }
        let elapsed = ContinuousClock.now - startedAt
        if elapsed >= limit { return .zero }
        return limit - elapsed
    }

    public func stop() {
        browser?.cancel()
        browser = nil
        updatesContinuation.finish()
    }

    private func ingest(_ found: [Bonjour.Endpoint]) async {
        var live = Set<PeerID>()
        for endpoint in found {
            guard let hex = endpoint.txtRecord["id"],
                  let peer = try? PeerID(hex: hex),
                  peer != ignored else { continue }
            live.insert(peer)
            let path: PathKind = endpoint.result.interfaces.contains { interface in
                interface.name.lowercased().contains("awdl")
            } ? .peerToPeerWiFi : .lan
            let changed = endpoints[peer] != endpoint.nwEndpoint || paths[peer] != path
            endpoints[peer] = endpoint.nwEndpoint
            paths[peer] = path
            if changed {
                updatesContinuation.yield(DiscoveredPeer(
                    peer: peer,
                    candidates: [Candidate(path: path, serviceName: endpoint.name)]
                ))
            }
        }
        for peer in endpoints.keys where !live.contains(peer) {
            endpoints[peer] = nil
            paths[peer] = nil
        }
    }
}
