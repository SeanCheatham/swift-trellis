import Darwin
import Foundation
import Network
import P2PCore
import P2PDiscovery
import P2PTransport
import P2PTraversal
#if os(macOS)
import SystemConfiguration
#endif

/// QUIC connector used by apps. Direct candidates are tried before the relay.
/// The relay circuit stays end to end encrypted.
public actor SystemConnector: NodeConnector {
    private let limits: ResourceLimits
    private let local: PeerID
    private var relayAddress: SocketAddress?
    private var reflect: SocketAddress?
    private var port: UInt16
    private var extras: [PeerID: [Candidate]] = [:]
    private var relayClient: RelayClient?
    private var relayReader: Task<Void, Never>?
    private var relayGeneration = 0
    private let relayContinuation: AsyncStream<any MultiplexedLink>.Continuation
    private let relayStream: AsyncStream<any MultiplexedLink>
    private let initiatedContinuation: AsyncStream<any MultiplexedLink>.Continuation
    private let initiatedStream: AsyncStream<any MultiplexedLink>
    private let discovery = BonjourDiscovery()
    private var listenerPort: UInt16 = 0
    private var probedPort: UInt16?
    private var lanHosts: [String] = []
    private var reflexive: SocketAddress?
    private var reflexivePath: PathKind = .serverReflexive

    public init(
        local: PeerID,
        limits: ResourceLimits = .default,
        relay: SocketAddress? = nil,
        reflect: SocketAddress? = nil,
        port: UInt16 = 0,
        wifiAwareService: String? = nil
    ) {
        self.local = local
        self.limits = limits
        self.relayAddress = relay
        self.reflect = reflect
        self.port = port
        let incoming = AsyncStream.makeStream(of: (any MultiplexedLink).self, bufferingPolicy: .bufferingNewest(16))
        relayStream = incoming.stream
        relayContinuation = incoming.continuation
        let opened = AsyncStream.makeStream(of: (any MultiplexedLink).self, bufferingPolicy: .bufferingNewest(16))
        initiatedStream = opened.stream
        initiatedContinuation = opened.continuation
        Task {
            await discovery.ignore(local)
            await discovery.start()
        }
        WiFiAwareBridge.start(
            serviceName: wifiAwareService,
            limits: limits,
            responders: incoming.continuation,
            initiators: opened.continuation
        )
    }

    public func setRelay(_ address: SocketAddress?) {
        relayAddress = address
        if relayClient != nil {
            relayGeneration += 1
            relayReader?.cancel()
            relayClient = nil
            relayReader = nil
        }
    }

    public func addCandidate(_ candidate: Candidate, for peer: PeerID) {
        extras[peer, default: []].append(candidate)
    }

    public func localCandidates() async -> [Candidate] {
        if probedPort != listenerPort {
            await probe()
            probedPort = listenerPort
        }
        guard listenerPort != 0 else { return [] }
        var list: [Candidate] = []
        for host in lanHosts {
            list.append(Candidate(path: .lan, address: SocketAddress(host: host, port: listenerPort)))
        }
        if let reflexive {
            list.append(Candidate(path: reflexivePath, address: reflexive))
        }
        return list
    }

    public func candidates(for peer: PeerID) async -> [Candidate] {
        await discovery.start()
        if extras[peer] == nil, await discovery.endpoint(for: peer) == nil {
            let wait = await discovery.remainingWarmup()
            if wait > .zero {
                try? await Task.sleep(for: wait)
            }
        }
        var list: [Candidate] = []
        if let path = await discovery.path(for: peer) {
            list.append(Candidate(path: path, serviceName: peer.hex))
        }
        list.append(contentsOf: extras[peer] ?? [])
        if let relayAddress {
            list.append(Candidate(path: .relay, address: relayAddress))
        }
        return list
    }

    public func connect(peer: PeerID, candidate: Candidate) async throws -> any MultiplexedLink {
        try await withTimeout(limits.handshakeTimeout) {
            if let address = candidate.address {
                return try await self.connect(address, path: candidate.path)
            }
            if let endpoint = await self.discovery.endpoint(for: peer) {
                let path = await self.discovery.path(for: peer) ?? candidate.path
                return try await self.connect(endpoint, path: path)
            }
            throw P2PError.traversalFailed("candidate has no address")
        }
    }

    public func listen() async throws -> any ListeningLink {
        let identity = try EphemeralTLSIdentity.make()
        let listener = try await QUICListener.listen(
            port: port,
            identity: identity,
            limits: limits,
            advertise: BonjourAdvertisement.service(peer: local)
        )
        listenerPort = await listener.port
        probedPort = nil
        return listener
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

    public func relayIncoming() async -> AsyncStream<any MultiplexedLink> { relayStream }

    public func initiatedConnections() async -> AsyncStream<any MultiplexedLink> { initiatedStream }

    public func discoveries() async -> AsyncStream<DiscoveredPeer> { await discovery.updates }

    private func connect(_ address: SocketAddress, path: PathKind) async throws -> QUICLink {
        let identity = try EphemeralTLSIdentity.make()
        return try await QUICLink.connect(to: address, identity: identity, limits: limits, path: path)
    }

    private func connect(_ endpoint: NWEndpoint, path: PathKind) async throws -> QUICLink {
        let identity = try EphemeralTLSIdentity.make()
        return try await QUICLink.connect(to: endpoint, identity: identity, limits: limits, path: path)
    }

    private func ensureRelay() async throws -> RelayClient {
        if let relayClient { return relayClient }
        guard let relayAddress else { throw P2PError.relayUnavailable("no relay configured") }
        relayGeneration += 1
        let generation = relayGeneration
        let identity = try EphemeralTLSIdentity.make()
        let link = try await QUICLink.connect(to: relayAddress, identity: identity, limits: limits, path: .relay)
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
                    self.noteRelayClosed(generation)
                    return
                }
            }
        }
        return client
    }

    private func noteRelayClosed(_ generation: Int) {
        guard generation == relayGeneration else { return }
        relayClient = nil
        relayReader = nil
    }

    private func reflectTarget() -> SocketAddress? {
        if let reflect { return reflect }
        if let relayAddress { return SocketAddress(host: relayAddress.host, port: 3478) }
        return nil
    }

    private func probe() async {
        lanHosts = LocalAddresses.current()
        guard listenerPort != 0, let target = reflectTarget() else { return }
        guard let socket = try? await SystemDatagramSocket.bind(port: 0) else { return }
        let transaction = SystemRandom.bytes(12)
        try? await socket.send(Reflector.request(transaction: transaction), to: target)
        let reply = try? await receive(socket, timeout: .seconds(1))
        await socket.close()
        let observed = reply.flatMap { Reflector.parseResponse($0.payload, transaction: transaction) }
        if let observed, let mapped = await mapPort(externalHost: observed.host) {
            reflexive = mapped
            reflexivePath = .portMapped
        } else if let observed {
            reflexive = SocketAddress(host: observed.host, port: listenerPort)
            reflexivePath = .serverReflexive
        }
    }

    private func mapPort(externalHost: String) async -> SocketAddress? {
        guard listenerPort != 0, let router = RouterAddress.gateway() else { return nil }
        guard let socket = try? await SystemDatagramSocket.bind(port: 0) else { return nil }
        let gateway = SocketAddress(host: router, port: 5351)
        let mapping = try? await withTimeout(.seconds(1)) {
            try await PortMappingClient.natPMP(
                socket: socket,
                gateway: gateway,
                internalPort: self.listenerPort,
                externalHost: externalHost
            )
        }
        await socket.close()
        return mapping?.externalAddress
    }

    private func receive(_ socket: SystemDatagramSocket, timeout: Duration) async throws -> Datagram {
        try await withTimeout(timeout) {
            try await socket.receive()
        }
    }
}

private func withTimeout<T: Sendable>(
    _ timeout: Duration,
    _ body: @escaping @Sendable () async throws -> T
) async throws -> T {
    try await withThrowingTaskGroup(of: T.self) { group in
        group.addTask { try await body() }
        group.addTask {
            try await Task.sleep(for: timeout)
            throw P2PError.traversalFailed("timed out")
        }
        guard let value = try await group.next() else {
            throw P2PError.traversalFailed("timed out")
        }
        group.cancelAll()
        return value
    }
}

enum LocalAddresses {
    static func current() -> [String] {
        var pointer: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&pointer) == 0, let first = pointer else { return [] }
        defer { freeifaddrs(first) }
        var hosts: [String] = []
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let iface = cursor {
            cursor = iface.pointee.ifa_next
            let flags = Int32(iface.pointee.ifa_flags)
            guard flags & IFF_UP != 0, flags & IFF_LOOPBACK == 0, let addr = iface.pointee.ifa_addr else { continue }
            let family = addr.pointee.sa_family
            guard family == AF_INET || family == AF_INET6 else { continue }
            var buffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            let length = socklen_t(family == AF_INET ? MemoryLayout<sockaddr_in>.size : MemoryLayout<sockaddr_in6>.size)
            guard getnameinfo(addr, length, &buffer, socklen_t(buffer.count), nil, 0, NI_NUMERICHOST) == 0 else { continue }
            let bytes = buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
            let host = String(decoding: bytes, as: UTF8.self)
            guard !host.hasPrefix("127."),
                  !host.hasPrefix("169.254."),
                  !host.hasPrefix("fe80"),
                  !host.contains("%"),
                  host != "::1" else { continue }
            if !hosts.contains(host) { hosts.append(host) }
        }
        return hosts
    }
}

enum RouterAddress {
    static func gateway() -> String? {
        #if os(macOS)
        guard let store = SCDynamicStoreCreate(nil, "swift-trellis" as CFString, nil, nil) else { return nil }
        guard let value = SCDynamicStoreCopyValue(store, "State:/Network/Global/IPv4" as CFString) else { return nil }
        return (value as? [String: Any])?["Router"] as? String
        #else
        return nil
        #endif
    }
}
