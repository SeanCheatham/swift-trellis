import Foundation
import Network
import P2PCore

public struct DiscoveredPeer: Sendable, Equatable {
    public var peer: PeerID
    public var candidates: [Candidate]

    public init(peer: PeerID, candidates: [Candidate]) {
        self.peer = peer
        self.candidates = candidates
    }
}

public struct PeerAdvertisement: Codable, Sendable, Equatable {
    public var peer: PeerID
    public var candidates: [Candidate]

    public init(peer: PeerID, candidates: [Candidate]) {
        self.peer = peer
        self.candidates = candidates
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
    public static func service(peer: PeerID) -> NWListener.Service {
        NWListener.Service(
            name: String(peer.hex.prefix(12)),
            type: ProtocolVersion.bonjourType,
            txtRecord: NWTXTRecord(["id": peer.hex])
        )
    }
}

/// Browses `_trellis._udp`, including peer-to-peer Wi-Fi, and keeps a connectable endpoint per PeerID.
public actor BonjourDiscovery {
    public let updates: AsyncStream<DiscoveredPeer>
    private let updatesContinuation: AsyncStream<DiscoveredPeer>.Continuation
    private var endpoints: [PeerID: NWEndpoint] = [:]
    private var paths: [PeerID: PathKind] = [:]
    private var ignored: PeerID?
    private var browser: Task<Void, Never>?
    private var startedAt: ContinuousClock.Instant?

    public init() {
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
            for: .bonjour(ProtocolVersion.bonjourType, includeTxtRecord: true),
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
