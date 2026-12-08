import Foundation
import P2PCore
import P2PTransport
import P2PTraversal

/// QUIC connector used by apps. Relay circuits stay end-to-end encrypted;
/// the QUIC hop to the relay is only the fallback transport.
public actor SystemConnector: NodeConnector {
    private let limits: ResourceLimits
    private let local: PeerID
    private var relayAddress: SocketAddress?
    private var port: UInt16
    private var extras: [PeerID: [Candidate]] = [:]
    private var relayClient: RelayClient?
    private var relayReader: Task<Void, Never>?
    private let relayContinuation: AsyncStream<any MultiplexedLink>.Continuation
    private let relayStream: AsyncStream<any MultiplexedLink>

    public init(local: PeerID, limits: ResourceLimits = .default, relay: SocketAddress? = nil, port: UInt16 = 0) {
        self.local = local
        self.limits = limits
        self.relayAddress = relay
        self.port = port
        let pair = AsyncStream.makeStream(of: (any MultiplexedLink).self, bufferingPolicy: .bufferingNewest(16))
        self.relayStream = pair.stream
        self.relayContinuation = pair.continuation
    }

    public func setRelay(_ address: SocketAddress?) {
        relayAddress = address
    }

    public func addCandidate(_ candidate: Candidate, for peer: PeerID) {
        extras[peer, default: []].append(candidate)
    }

    public func candidates(for peer: PeerID) async -> [Candidate] {
        var list = extras[peer] ?? []
        if let relayAddress {
            list.append(Candidate(path: .relay, address: relayAddress))
        }
        return list
    }

    public func connect(peer: PeerID, candidate: Candidate) async throws -> any MultiplexedLink {
        guard let address = candidate.address else {
            throw P2PError.traversalFailed("candidate has no numeric address")
        }
        let identity = try EphemeralTLSIdentity.make()
        return try await QUICLink.connect(to: address, identity: identity, limits: limits)
    }

    public func listen() async throws -> any ListeningLink {
        let identity = try EphemeralTLSIdentity.make()
        return try await QUICListener.listen(port: port, identity: identity, limits: limits)
    }

    public func openRelay(to peer: PeerID) async throws -> any MultiplexedLink {
        let client = try await ensureRelay()
        let circuit = try await client.dial(peer)
        return FramedLink.duplex(
            circuit,
            limits: limits,
            binding: await circuit.identifier,
            path: .relay,
            oddStreamIDs: true
        )
    }

    public func relayIncoming() async -> AsyncStream<any MultiplexedLink> {
        relayStream
    }

    private func ensureRelay() async throws -> RelayClient {
        if let relayClient { return relayClient }
        guard let relayAddress else { throw P2PError.relayUnavailable("no relay configured") }
        let identity = try EphemeralTLSIdentity.make()
        let link = try await QUICLink.connect(to: relayAddress, identity: identity, limits: limits)
        let stream = try await link.openStream(.bidirectional)
        let client = RelayClient(channel: stream, local: local)
        try await client.register()
        relayClient = client
        relayReader = Task {
            while !Task.isCancelled {
                do {
                    let incoming = try await client.nextIncoming()
                    let circuit = try await client.accept(incoming)
                    let framed = FramedLink.duplex(
                        circuit,
                        limits: self.limits,
                        binding: await circuit.identifier,
                        path: .relay,
                        oddStreamIDs: false
                    )
                    self.relayContinuation.yield(framed)
                } catch {
                    return
                }
            }
        }
        return client
    }
}
