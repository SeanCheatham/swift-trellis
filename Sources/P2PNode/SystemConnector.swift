import Darwin
import Foundation
import Network
import P2PCore
import P2PCrypto
import P2PDiscovery
import P2PTransport
import P2PTraversal
#if os(macOS)
import AppKit
#endif

/// QUIC connector used by apps. A direct path and the relay are raced.
/// The relay circuit stays end to end encrypted.
///
/// `port` 0 lets the system pick the UDP port. `listen` reports the bound port.
/// `reflect` nil sends reflexive probes to the active relay host on UDP 3478.
/// `relays` are tried after `relay`. `serviceType` must match an `NSBonjourServices` entry when local network discovery is on.
/// `browseLocalNetwork` and `advertiseLocalNetwork` default to false, so a relay-only app does not prompt for local network access.
/// `wifiAwareService` runs only on iOS, and only when that name is in both
/// `WAPublishableService.allServices` and `WASubscribableService.allServices`. Otherwise that path stays inactive.
/// On macOS, host sleep and wake are observed here and published on `lifecycle()`.
public actor SystemConnector: NodeConnector {
    private let limits: ResourceLimits
    private let identity: any NodeIdentity
    private let local: PeerID
    private let serviceType: BonjourServiceType
    private var relayAddresses: [SocketAddress]
    private var relayIndex = 0
    private var reflect: SocketAddress?
    private var port: UInt16
    private var extras: [PeerID: [Candidate]] = [:]
    private var relayClient: RelayClient?
    private var relayLink: QUICLink?
    private var relayReader: Task<Void, Never>?
    private var relayGeneration = 0
    private let relayContinuation: AsyncStream<any MultiplexedLink>.Continuation
    private let relayStream: AsyncStream<any MultiplexedLink>
    private let initiatedContinuation: AsyncStream<any MultiplexedLink>.Continuation
    private let initiatedStream: AsyncStream<any MultiplexedLink>
    private let discovery: BonjourDiscovery
    private var listenerPort: UInt16 = 0
    private var probedPort: UInt16?
    private var lanHosts: [String] = []
    private var mapped: PortMapping?
    private var reflectorObservations: [SocketAddress] = []
    private var relayObserved: SocketAddress?
    private var renewal: Task<Void, Never>?
    private var acceptingRelay = false
    private var shutDown = false
    private var reservation: Task<Void, Never>?
    private var reservationNeeded = false
    private var quiesced = false
    private var router: String?
    private var pathMonitor: NWPathMonitor?
    private var pathKey = ""
    private var sawUnsatisfied = false
    private var wifi: WiFiAwareSession = .inactive
    private let browseLocalNetwork: Bool
    private let advertiseLocalNetwork: Bool
    private var mappingStatus: PortMappingStatus = .unknown
    private var lastRelay: RelayAvailability?
    private let relayStateContinuation: AsyncStream<RelayAvailability>.Continuation
    private let relayStateStream: AsyncStream<RelayAvailability>
    private let lifecycleContinuation: AsyncStream<LifecycleSignal>.Continuation
    private let lifecycleStream: AsyncStream<LifecycleSignal>
    #if os(macOS)
    private var workspaceObservers: [NSObjectProtocol] = []
    #endif

    public init(
        identity: any NodeIdentity,
        limits: ResourceLimits = .default,
        relay: SocketAddress? = nil,
        relays: [SocketAddress] = [],
        reflect: SocketAddress? = nil,
        port: UInt16 = 0,
        serviceType: BonjourServiceType = .trellis,
        wifiAwareService: String? = nil,
        browseLocalNetwork: Bool = false,
        advertiseLocalNetwork: Bool = false
    ) {
        self.identity = identity
        self.local = identity.publicIdentity.peerID
        self.serviceType = serviceType
        self.limits = limits
        var addresses: [SocketAddress] = []
        if let relay { addresses.append(relay) }
        for extra in relays where !addresses.contains(extra) { addresses.append(extra) }
        self.relayAddresses = addresses
        self.reflect = reflect
        self.port = port
        self.discovery = BonjourDiscovery(serviceType: serviceType)
        self.browseLocalNetwork = browseLocalNetwork
        self.advertiseLocalNetwork = advertiseLocalNetwork
        let relayStates = AsyncStream.makeStream(of: RelayAvailability.self, bufferingPolicy: .bufferingNewest(8))
        relayStateStream = relayStates.stream
        relayStateContinuation = relayStates.continuation
        let lifecycle = AsyncStream.makeStream(of: LifecycleSignal.self, bufferingPolicy: .bufferingNewest(8))
        lifecycleStream = lifecycle.stream
        lifecycleContinuation = lifecycle.continuation
        let incoming = AsyncStream.makeStream(of: (any MultiplexedLink).self, bufferingPolicy: .bufferingNewest(16))
        relayStream = incoming.stream
        relayContinuation = incoming.continuation
        let opened = AsyncStream.makeStream(of: (any MultiplexedLink).self, bufferingPolicy: .bufferingNewest(16))
        initiatedStream = opened.stream
        initiatedContinuation = opened.continuation
        wifi = WiFiAwareBridge.start(
            serviceName: wifiAwareService,
            limits: limits,
            responders: incoming.continuation,
            initiators: opened.continuation
        )
        let monitor = NWPathMonitor()
        pathMonitor = monitor
        let peer = self.local
        monitor.pathUpdateHandler = { path in
            Task { await self.handlePath(path) }
        }
        monitor.start(queue: DispatchQueue(label: "com.swift-trellis.path"))
        let browse = browseLocalNetwork
        Task {
            await self.discovery.ignore(peer)
            if browse {
                await self.discovery.start()
            }
            await self.installHostLifecycle()
        }
    }

    public func setRelay(_ address: SocketAddress?) async {
        if let address {
            if relayAddresses.isEmpty {
                relayAddresses = [address]
            } else {
                relayAddresses[0] = address
            }
        } else if !relayAddresses.isEmpty {
            relayAddresses.removeFirst()
        }
        await dropRelay()
        if acceptingRelay { startRelayReservation() }
    }

    public func handle(_ signal: LifecycleSignal) async {
        switch signal {
        case .willBackground, .willSleep:
            quiesced = true
            await relayClient?.setQuiesced(true)
        case .didForeground, .didWake:
            quiesced = false
            await relayClient?.setQuiesced(false)
            probedPort = nil
            guard acceptingRelay else { return }
            if relayClient == nil {
                startRelayReservation()
            } else {
                _ = try? await relayClient?.refreshRegistration()
            }
        }
    }

    public func shutdown() async {
        shutDown = true
        acceptingRelay = false
        quiesced = true
        relayGeneration += 1
        reservation?.cancel()
        if let reservation {
            await reservation.value
        }
        self.reservation = nil
        await dropRelay()
        renewal?.cancel()
        pathMonitor?.cancel()
        pathMonitor = nil
        wifi.stop()
        await discovery.stop()
        #if os(macOS)
        let center = NSWorkspace.shared.notificationCenter
        for observer in workspaceObservers {
            center.removeObserver(observer)
        }
        workspaceObservers.removeAll()
        #endif
        relayContinuation.finish()
        initiatedContinuation.finish()
        relayStateContinuation.finish()
        lifecycleContinuation.finish()
    }

    public func lifecycle() async -> AsyncStream<LifecycleSignal> { lifecycleStream }

    public func relayAvailability() async -> AsyncStream<RelayAvailability> { relayStateStream }

    public func transportStatus() async -> TransportStatus {
        let candidates = await localCandidates()
        return TransportStatus(portMapping: mappingStatus, relay: lastRelay, localCandidates: candidates)
    }

    public func preferRelay(_ address: SocketAddress) async {
        await setRelay(address)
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
            let address = SocketAddress(host: host, port: listenerPort)
            switch address.reach {
            case .local:
                list.append(Candidate(path: .lan, address: address))
            case .publicInternet:
                list.append(Candidate(path: .serverReflexive, address: address))
            case .unusable:
                break
            }
        }
        if let mapped, mapped.externalAddress.reach == .publicInternet {
            list.append(Candidate(path: .portMapped, address: mapped.externalAddress))
        }
        var observations = reflectorObservations
        if let relayObserved { observations.append(relayObserved) }
        if let agreed = ReflexiveAgreement.address(observations),
           list.contains(where: { $0.address == agreed }) == false {
            list.append(Candidate(path: .serverReflexive, address: agreed))
        }
        return list
    }

    public func candidates(for peer: PeerID) async -> [Candidate] {
        if browseLocalNetwork {
            await discovery.start()
        }
        if browseLocalNetwork, extras[peer] == nil, await discovery.endpoint(for: peer) == nil {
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
        if let relay = activeRelay() {
            list.append(Candidate(path: .relay, address: relay))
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
        let advertisement = advertiseLocalNetwork
            ? BonjourAdvertisement.service(peer: local, type: serviceType)
            : nil
        let listener = try await QUICListener.listen(
            port: port,
            identity: identity,
            limits: limits,
            advertise: advertisement
        )
        listenerPort = await listener.port
        probedPort = nil
        acceptingRelay = !relayAddresses.isEmpty
        if acceptingRelay { startRelayReservation() }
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

    public func sendPunchProbes(to addresses: [SocketAddress], token: Data, local: PeerID) async {
        let targets = addresses.filter { $0.reach == .publicInternet }
        guard !quiesced, listenerPort != 0, !targets.isEmpty, token.count == 16 else { return }
        guard let socket = try? await SystemDatagramSocket.bind(port: listenerPort) else {
            TrellisLog.connector.error("punch skipped")
            return
        }
        let candidates = targets.map { Candidate(path: .serverReflexive, address: $0) }
        let hit = await HolePuncher(token: token, attempts: 6).punch(
            socket: socket,
            localPeer: local,
            candidates: candidates
        )
        await socket.close()
        if hit == nil {
            TrellisLog.connector.info("punch missed \(TrellisLog.prefix(self.local), privacy: .public)")
        } else {
            TrellisLog.connector.info("punch matched \(TrellisLog.prefix(self.local), privacy: .public)")
        }
    }

    private func connect(_ address: SocketAddress, path: PathKind) async throws -> QUICLink {
        let tls = try EphemeralTLSIdentity.make()
        let localPort = listenerPort == 0 ? nil : listenerPort
        return try await QUICLink.connect(to: address, identity: tls, limits: limits, path: path, localPort: localPort)
    }

    private func connect(_ endpoint: NWEndpoint, path: PathKind) async throws -> QUICLink {
        let tls = try EphemeralTLSIdentity.make()
        let localPort = listenerPort == 0 ? nil : listenerPort
        return try await QUICLink.connect(to: endpoint, identity: tls, limits: limits, path: path, localPort: localPort)
    }

    private func ensureRelay() async throws -> RelayClient {
        if shutDown { throw P2PError.cancelled }
        if let relayClient { return relayClient }
        guard !relayAddresses.isEmpty else { throw P2PError.relayUnavailable("no relay configured") }
        var last: Error = P2PError.relayUnavailable("no relay configured")
        for offset in 0..<relayAddresses.count {
            let index = (relayIndex + offset) % relayAddresses.count
            do {
                let client = try await openRelayClient(relayAddresses[index])
                relayIndex = index
                noteRelay(.available(relayAddresses[index]))
                TrellisLog.connector.info("relay registered \(TrellisLog.prefix(self.local), privacy: .public)")
                return client
            } catch {
                last = error
                TrellisLog.connector.error("relay registration failed")
            }
        }
        throw last
    }

    private func openRelayClient(_ relayAddress: SocketAddress) async throws -> RelayClient {
        relayGeneration += 1
        let generation = relayGeneration
        let tls = try EphemeralTLSIdentity.make()
        let localPort = listenerPort == 0 ? nil : listenerPort
        let link = try await QUICLink.connect(
            to: relayAddress,
            identity: tls,
            limits: limits,
            path: .relay,
            localPort: localPort
        )
        let binding = try await link.channelBinding()
        let stream = try await link.openStream(.bidirectional)
        let registration = try RelayRegistration.sign(identity: identity, binding: binding)
        let client = RelayClient(channel: stream, registration: registration)
        do {
            relayObserved = try await client.register()
        } catch {
            await client.close()
            await link.close()
            throw error
        }
        guard !shutDown, generation == relayGeneration else {
            await client.close()
            await link.close()
            throw P2PError.cancelled
        }
        probedPort = nil
        await dropInstalledRelay()
        relayClient = client
        relayLink = link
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
        relayLink = nil
        noteRelay(.unavailable(.relayUnavailable("relay connection dropped")))
        TrellisLog.connector.info("relay connection dropped")
        guard acceptingRelay, !quiesced, !shutDown else { return }
        if reservation == nil {
            startRelayReservation()
        } else {
            reservationNeeded = true
        }
    }

    private func activeRelay() -> SocketAddress? {
        guard !relayAddresses.isEmpty else { return nil }
        return relayAddresses[relayIndex % relayAddresses.count]
    }

    private func dropRelay() async {
        relayGeneration += 1
        await dropInstalledRelay()
    }

    private func dropInstalledRelay() async {
        relayReader?.cancel()
        let client = relayClient
        let link = relayLink
        relayClient = nil
        relayLink = nil
        relayReader = nil
        await client?.close()
        await link?.close()
    }

    private func startRelayReservation() {
        guard reservation == nil, acceptingRelay, !relayAddresses.isEmpty else { return }
        reservation = Task {
            var attempt = 0
            while !Task.isCancelled && self.acceptingRelay {
                do {
                    _ = try await self.ensureRelay()
                    break
                } catch {
                    let shift = min(attempt, 4)
                    attempt += 1
                    if attempt >= 8 {
                        self.noteRelay(.unavailable(.relayUnavailable("relay registration failed")))
                        break
                    }
                    try? await Task.sleep(for: .seconds(1 << shift))
                }
            }
            await self.finishReservation()
        }
    }

    private func finishReservation() {
        reservation = nil
        guard reservationNeeded else { return }
        reservationNeeded = false
        startRelayReservation()
    }

    private func handlePath(_ path: NWPath) async {
        rememberGateway(path)
        let names = path.availableInterfaces.map(\.name).sorted().joined(separator: ",")
        let key = "\(names)|\(path.status)"
        let changed = key != pathKey
        pathKey = key
        guard changed else { return }
        lanHosts = LocalAddresses.current()
        probedPort = nil
        if path.status != .satisfied {
            sawUnsatisfied = true
            return
        }
        let reconnect = sawUnsatisfied || relayClient == nil
        sawUnsatisfied = false
        guard reconnect, acceptingRelay, !quiesced, !shutDown else { return }
        await dropRelay()
        reservation?.cancel()
        if let reservation {
            await reservation.value
        }
        self.reservation = nil
        startRelayReservation()
    }

    private func rememberGateway(_ path: NWPath) {
        for endpoint in path.gateways {
            guard let host = Self.host(of: endpoint), HostReach.of(host) != .unusable else { continue }
            router = host
            return
        }
    }

    private static func host(of endpoint: NWEndpoint) -> String? {
        guard case .hostPort(let host, _) = endpoint else { return nil }
        let text: String
        switch host {
        case .ipv4(let address):
            text = "\(address)"
        case .ipv6(let address):
            text = "\(address)"
        case .name(let name, _):
            text = name
        @unknown default:
            text = "\(host)"
        }
        let trimmed = text.trimmingCharacters(in: CharacterSet(charactersIn: "[]%"))
        guard !trimmed.isEmpty else { return nil }
        if let zone = trimmed.firstIndex(of: "%") {
            return String(trimmed[..<zone])
        }
        return trimmed
    }

    private func reflectTarget() -> SocketAddress? {
        if let reflect { return reflect }
        if let relay = activeRelay() { return SocketAddress(host: relay.host, port: 3478) }
        return nil
    }

    private func probe() async {
        lanHosts = LocalAddresses.current()
        reflectorObservations = []
        mapped = nil
        guard listenerPort != 0 else {
            mappingStatus = .skipped("listener is not bound")
            return
        }
        mappingStatus = .unknown
        if let target = reflectTarget() {
            if let socket = try? await SystemDatagramSocket.bind(port: listenerPort) {
                if let first = await observe(socket, target: target) { reflectorObservations.append(first) }
                if let second = await observe(socket, target: target) { reflectorObservations.append(second) }
                await socket.close()
            } else {
                mappingStatus = .skipped("probe socket was not permitted")
            }
        }
        let hinted = reflectorObservations.first?.host ?? relayObserved?.host
        if let mapping = await mapPort(externalHost: hinted) {
            mapped = mapping
            mappingStatus = .mapped(mapping.externalAddress, mapping.method)
            scheduleRenewal(mapping.lifetime)
        } else if mappingStatus == .unknown {
            mappingStatus = .skipped("router mapping was not available")
        }
    }

    private func observe(_ socket: SystemDatagramSocket, target: SocketAddress) async -> SocketAddress? {
        let transaction = SystemRandom.bytes(12)
        try? await socket.send(Reflector.request(transaction: transaction), to: target)
        let reply = try? await receive(socket, timeout: .seconds(1))
        return reply.flatMap { Reflector.parseResponse($0.payload, transaction: transaction) }
    }

    private func scheduleRenewal(_ lifetime: UInt32) {
        renewal?.cancel()
        let delay = Duration.seconds(max(Int64(lifetime) / 2, 30))
        renewal = Task {
            try? await Task.sleep(for: delay)
            guard !Task.isCancelled else { return }
            self.expireProbe()
        }
    }

    private func mapPort(externalHost: String?) async -> PortMapping? {
        guard listenerPort != 0 else { return nil }
        let hinted = externalHost.flatMap { HostReach.of($0) == .publicInternet ? $0 : nil }
        guard let hinted else { return await upnp() }
        guard let router else { return await upnp() }
        guard let socket = try? await SystemDatagramSocket.bind(port: 0) else { return await upnp() }
        let gateway = SocketAddress(host: router, port: 5351)
        let client = ipv4(LocalAddresses.current().first { HostReach.of($0) == .local } ?? "")
        if let client, let mapping = try? await withTimeout(.seconds(1), {
            try await PortMappingClient.pcp(
                socket: socket,
                gateway: gateway,
                clientIPv4: client,
                internalPort: self.listenerPort,
                externalHost: hinted
            )
        }) {
            await socket.close()
            return mapping
        }
        if let mapping = try? await withTimeout(.seconds(1), {
            try await PortMappingClient.natPMP(
                socket: socket,
                gateway: gateway,
                internalPort: self.listenerPort,
                externalHost: hinted
            )
        }) {
            await socket.close()
            return mapping
        }
        await socket.close()
        return await upnp()
    }

    private func upnp() async -> PortMapping? {
        guard let client = LocalAddresses.current().first(where: { HostReach.of($0) == .local }) else { return nil }
        return try? await withTimeout(.seconds(2)) {
            try await PortMappingClient.upnp(internalClient: client, internalPort: self.listenerPort)
        }
    }

    private func expireProbe() {
        probedPort = nil
    }

    private func ipv4(_ host: String) -> UInt32? {
        Reflector.ipv4(host)
    }

    private func receive(_ socket: SystemDatagramSocket, timeout: Duration) async throws -> Datagram {
        try await withTimeout(timeout) {
            try await socket.receive()
        }
    }

    private func noteRelay(_ availability: RelayAvailability) {
        lastRelay = availability
        relayStateContinuation.yield(availability)
    }

    private func installHostLifecycle() {
        guard !shutDown else { return }
        #if os(macOS)
        guard workspaceObservers.isEmpty else { return }
        let center = NSWorkspace.shared.notificationCenter
        let sleep = center.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: nil) { [weak self] _ in
            Task { await self?.noteHostLifecycle(.willSleep) }
        }
        let wake = center.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: nil) { [weak self] _ in
            Task { await self?.noteHostLifecycle(.didWake) }
        }
        workspaceObservers = [sleep, wake]
        #endif
    }

    private func noteHostLifecycle(_ signal: LifecycleSignal) async {
        await handle(signal)
        lifecycleContinuation.yield(signal)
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

