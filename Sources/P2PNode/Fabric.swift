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
    /// Host sleep and wake observed by the connector. Empty when the connector does not watch the host.
    func lifecycle() async -> AsyncStream<LifecycleSignal>
    /// Relay circuit up and down. Empty when no relay is configured.
    func relayAvailability() async -> AsyncStream<RelayAvailability>
    /// Mapping, relay, and local candidates for an app diagnostics panel.
    func transportStatus() async -> TransportStatus
    /// Uses `address` as the primary relay. A contact card's relay hint calls this.
    func preferRelay(_ address: SocketAddress) async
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

    public func lifecycle() async -> AsyncStream<LifecycleSignal> {
        AsyncStream { $0.finish() }
    }

    public func relayAvailability() async -> AsyncStream<RelayAvailability> {
        AsyncStream { $0.finish() }
    }

    public func transportStatus() async -> TransportStatus {
        TransportStatus(portMapping: .unknown, relay: nil, localCandidates: [])
    }

    public func preferRelay(_ address: SocketAddress) async {}

    public func shutdown() async {}
}
