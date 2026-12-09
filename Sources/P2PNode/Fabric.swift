import Foundation
import P2PCore
import P2PDiscovery
import P2PTransport

/// Dial and accept seam used by `P2PNode`. Apps use `SystemConnector`.
public protocol NodeConnector: Sendable {
    /// Candidates `dial` may try. Include a `.relay` candidate when a relay is configured.
    func candidates(for peer: PeerID) async -> [Candidate]
    /// Addresses this node can publish so a peer can try a direct path.
    func localCandidates() async -> [Candidate]
    /// Opens one candidate.
    func connect(peer: PeerID, candidate: Candidate) async throws -> any MultiplexedLink
    /// Binds the listener `P2PNode.listen` accepts from.
    func listen() async throws -> any ListeningLink
    /// Opens a relay circuit to `peer`.
    func openRelay(to peer: PeerID) async throws -> any MultiplexedLink
    /// Links accepted from the relay. The node handshakes as the responder.
    func relayIncoming() async -> AsyncStream<any MultiplexedLink>
    /// Links this connector already opened. The node handshakes as the initiator.
    func initiatedConnections() async -> AsyncStream<any MultiplexedLink>
    /// Peers found without an explicit dial. `P2PNode` emits `.discovered` for a new result.
    func discoveries() async -> AsyncStream<DiscoveredPeer>
    /// Datagrams from the listening port that open a remote NAT mapping.
    func sendPunchProbes(to addresses: [SocketAddress], token: Data, local: PeerID) async
    /// Background, foreground, sleep, and wake. `P2PNode.handle` forwards here.
    func handle(_ signal: LifecycleSignal) async
    /// Releases listeners, relay circuits, and discovery.
    func shutdown() async
}

extension NodeConnector {
    public func localCandidates() async -> [Candidate] { [] }

    public func initiatedConnections() async -> AsyncStream<any MultiplexedLink> {
        AsyncStream { $0.finish() }
    }

    public func discoveries() async -> AsyncStream<DiscoveredPeer> {
        AsyncStream { $0.finish() }
    }

    public func sendPunchProbes(to addresses: [SocketAddress], token: Data, local: PeerID) async {}

    public func handle(_ signal: LifecycleSignal) async {}

    public func shutdown() async {}
}

public actor InProcessFabric {
    private var inbox: [PeerID: [any MultiplexedLink]] = [:]
    private var waiters: [PeerID: [CheckedContinuation<any MultiplexedLink, Error>]] = [:]

    public init() {}

    func deliver(_ link: any MultiplexedLink, to peer: PeerID) {
        if var pending = waiters[peer], !pending.isEmpty {
            pending.removeFirst().resume(returning: link)
            waiters[peer] = pending
        } else {
            inbox[peer, default: []].append(link)
        }
    }

    func next(for peer: PeerID) async throws -> any MultiplexedLink {
        if var pending = inbox[peer], !pending.isEmpty {
            let link = pending.removeFirst()
            inbox[peer] = pending
            return link
        }
        return try await withCheckedThrowingContinuation { continuation in
            waiters[peer, default: []].append(continuation)
        }
    }
}

public struct InProcessConnector: NodeConnector {
    public let fabric: InProcessFabric
    public let local: PeerID
    public var limits: ResourceLimits

    public init(fabric: InProcessFabric, local: PeerID, limits: ResourceLimits = .default) {
        self.fabric = fabric
        self.local = local
        self.limits = limits
    }

    public func candidates(for peer: PeerID) async -> [Candidate] {
        [Candidate(path: .loopback, address: SocketAddress(host: "in-process", port: 1))]
    }

    public func connect(peer: PeerID, candidate: Candidate) async throws -> any MultiplexedLink {
        let (local, remote) = FramedLink.pair(limits: limits, path: candidate.path)
        await fabric.deliver(remote, to: peer)
        return local
    }

    public func listen() async throws -> any ListeningLink {
        InProcessListener(fabric: fabric, peer: local)
    }

    public func openRelay(to peer: PeerID) async throws -> any MultiplexedLink {
        throw P2PError.relayUnavailable("in-process connector has no relay")
    }

    public func relayIncoming() async -> AsyncStream<any MultiplexedLink> {
        AsyncStream { continuation in
            continuation.finish()
        }
    }
}

public actor InProcessListener: ListeningLink {
    private let fabric: InProcessFabric
    private let peer: PeerID
    private var stopped = false

    init(fabric: InProcessFabric, peer: PeerID) {
        self.fabric = fabric
        self.peer = peer
    }

    public var port: UInt16 { 0 }

    public func accept() async throws -> any MultiplexedLink {
        if stopped { throw P2PError.connectionClosed }
        return try await fabric.next(for: peer)
    }

    public func stop() {
        stopped = true
    }
}
