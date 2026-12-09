import Foundation
import P2PCore
import P2PCrypto
import P2PTransport

public enum RelayFrame: Sendable, Equatable {
    case register(RelayRegistration)
    case registered(observed: SocketAddress?)
    case dial(PeerID)
    case incoming(from: PeerID, circuit: Data)
    case accept(Data)
    case reject(Data)
    case data(circuit: Data, payload: Data)
    case close(Data)
    case ping
    case pong
    case error(String)

    public func encode() -> Data {
        var writer = ByteWriter()
        switch self {
        case .register(let registration):
            writer.u8(1)
            registration.encode(into: &writer)
        case .registered(let observed):
            writer.u8(2)
            if let observed {
                writer.u8(1)
                writer.len16(Data(observed.host.utf8))
                writer.u16(observed.port)
            } else {
                writer.u8(0)
            }
        case .dial(let peer):
            writer.u8(3)
            writer.bytes(peer.bytes)
        case .incoming(let from, let circuit):
            writer.u8(4)
            writer.bytes(from.bytes)
            writer.bytes(circuit)
        case .accept(let circuit):
            writer.u8(5)
            writer.bytes(circuit)
        case .reject(let circuit):
            writer.u8(6)
            writer.bytes(circuit)
        case .data(let circuit, let payload):
            writer.u8(7)
            writer.bytes(circuit)
            writer.len32(payload)
        case .close(let circuit):
            writer.u8(8)
            writer.bytes(circuit)
        case .ping:
            writer.u8(9)
        case .pong:
            writer.u8(10)
        case .error(let reason):
            writer.u8(11)
            writer.len16(Data(reason.utf8))
        }
        return writer.data
    }

    public static func decode(_ data: Data) throws -> RelayFrame {
        var reader = ByteReader(data)
        switch try reader.u8() {
        case 1:
            return .register(try RelayRegistration.decode(from: &reader))
        case 2:
            guard try reader.u8() == 1 else { return .registered(observed: nil) }
            let host = String(decoding: try reader.len16(), as: UTF8.self)
            return .registered(observed: SocketAddress(host: host, port: try reader.u16()))
        case 3:
            return .dial(try PeerID(bytes: reader.take(32)))
        case 4:
            let peer = try PeerID(bytes: reader.take(32))
            return .incoming(from: peer, circuit: try reader.take(16))
        case 5:
            return .accept(try reader.take(16))
        case 6:
            return .reject(try reader.take(16))
        case 7:
            let circuit = try reader.take(16)
            return .data(circuit: circuit, payload: try reader.len32())
        case 8:
            return .close(try reader.take(16))
        case 9:
            return .ping
        case 10:
            return .pong
        case 11:
            return .error(String(decoding: try reader.len16(), as: UTF8.self))
        default:
            throw P2PError.malformedMessage("unknown relay frame")
        }
    }
}

/// Forwards opaque circuit bytes. It never decrypts them.
public actor RelayServer {
    private var clients: [PeerID: any MessageChannel] = [:]
    private var dialers: [Data: any MessageChannel] = [:]
    private var peers: [Data: (PeerID, PeerID)] = [:]
    public private(set) var forwardedPayloads: [Data] = []
    public private(set) var recordPayloads = false

    public func setRecordsPayloads(_ enabled: Bool) {
        recordPayloads = enabled
    }

    public init() {}

    public func attach(_ channel: any MessageChannel, binding: Data, observed: SocketAddress? = nil) {
        Task { await self.read(channel, binding: binding, observed: observed) }
    }

    public func stop() {
        clients.removeAll()
    }

    private func read(_ channel: any MessageChannel, binding: Data, observed: SocketAddress?) async {
        var local: PeerID?
        while true {
            let bytes: Data
            do {
                bytes = try await channel.receive()
            } catch {
                if let local { clients[local] = nil }
                return
            }
            guard let frame = try? RelayFrame.decode(bytes) else { continue }
            switch frame {
            case .register(let registration):
                guard registration.verify(binding: binding) else {
                    try? await channel.send(RelayFrame.error("registration rejected").encode())
                    continue
                }
                let peer = registration.identity.peerID
                local = peer
                clients[peer] = channel
                try? await channel.send(RelayFrame.registered(observed: observed).encode())
            case .dial(let remote):
                guard let local else { continue }
                guard let target = clients[remote] else {
                    try? await channel.send(RelayFrame.error("peer offline").encode())
                    continue
                }
                let circuit = SystemRandom.bytes(16)
                dialers[circuit] = channel
                peers[circuit] = (local, remote)
                try? await target.send(RelayFrame.incoming(from: local, circuit: circuit).encode())
            case .accept(let circuit):
                guard let dialer = dialers[circuit] else { continue }
                try? await dialer.send(RelayFrame.accept(circuit).encode())
            case .reject(let circuit):
                guard let dialer = dialers.removeValue(forKey: circuit) else { continue }
                peers[circuit] = nil
                try? await dialer.send(RelayFrame.reject(circuit).encode())
            case .data(let circuit, let payload):
                guard let pair = peers[circuit], let local else { continue }
                let other = pair.0 == local ? pair.1 : pair.0
                if recordPayloads { forwardedPayloads.append(payload) }
                guard let target = clients[other] else { continue }
                try? await target.send(RelayFrame.data(circuit: circuit, payload: payload).encode())
            case .close(let circuit):
                guard let pair = peers[circuit], let local else { continue }
                let other = pair.0 == local ? pair.1 : pair.0
                try? await clients[other]?.send(RelayFrame.close(circuit).encode())
            case .ping:
                try? await channel.send(RelayFrame.pong.encode())
            case .registered, .incoming, .pong, .error:
                break
            }
        }
    }
}

public struct IncomingCircuit: Sendable, Equatable {
    public var from: PeerID
    public var circuit: Data

    public init(from: PeerID, circuit: Data) {
        self.from = from
        self.circuit = circuit
    }
}

public actor RelayClient {
    private let channel: any MessageChannel
    public let local: PeerID
    private let registration: RelayRegistration
    private var reader: Task<Void, Never>?
    private var registeredWaiters: [CheckedContinuation<SocketAddress?, Error>] = []
    private var registered = false
    private var registeredAddress: SocketAddress?
    private var acceptWaiters: [CheckedContinuation<Data, Error>] = []
    private var acceptBuffer: [Data] = []
    private var incomingWaiters: [CheckedContinuation<IncomingCircuit, Error>] = []
    private var incomingBuffer: [IncomingCircuit] = []
    private var circuits: [Data: CircuitChannel] = [:]
    private var dialing = false
    private var dialQueue: [CheckedContinuation<Void, Error>] = []

    public init(channel: any MessageChannel, registration: RelayRegistration) {
        self.channel = channel
        self.registration = registration
        self.local = registration.identity.peerID
    }

    public func start() {
        guard reader == nil else { return }
        reader = Task { await self.read() }
    }

    @discardableResult
    public func register() async throws -> SocketAddress? {
        start()
        if registered { return registeredAddress }
        try await channel.send(RelayFrame.register(registration).encode())
        let observed = try await withCheckedThrowingContinuation { registeredWaiters.append($0) }
        registeredAddress = observed
        return observed
    }

    public func dial(_ peer: PeerID) async throws -> CircuitChannel {
        try await register()
        while dialing {
            try await withCheckedThrowingContinuation { dialQueue.append($0) }
        }
        dialing = true
        defer { releaseDial() }
        try await channel.send(RelayFrame.dial(peer).encode())
        let circuit = try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data, Error>) in
            if !acceptBuffer.isEmpty {
                continuation.resume(returning: acceptBuffer.removeFirst())
            } else {
                acceptWaiters.append(continuation)
            }
        }
        let box = CircuitChannel(client: self, circuit: circuit)
        circuits[circuit] = box
        return box
    }

    public func nextIncoming() async throws -> IncomingCircuit {
        try await register()
        if !incomingBuffer.isEmpty { return incomingBuffer.removeFirst() }
        return try await withCheckedThrowingContinuation { incomingWaiters.append($0) }
    }

    public func accept(_ incoming: IncomingCircuit) async throws -> CircuitChannel {
        try await channel.send(RelayFrame.accept(incoming.circuit).encode())
        let box = CircuitChannel(client: self, circuit: incoming.circuit)
        circuits[incoming.circuit] = box
        return box
    }

    public func reject(_ incoming: IncomingCircuit) async throws {
        try await channel.send(RelayFrame.reject(incoming.circuit).encode())
    }

    func sendData(circuit: Data, payload: Data) async throws {
        try await channel.send(RelayFrame.data(circuit: circuit, payload: payload).encode())
    }

    func sendClose(circuit: Data) async {
        try? await channel.send(RelayFrame.close(circuit).encode())
        circuits[circuit] = nil
    }

    private func read() async {
        while true {
            let bytes: Data
            do { bytes = try await channel.receive() } catch {
                failWaiters(P2PError.relayUnavailable("relay connection closed"))
                for circuit in circuits.values {
                    await circuit.deliverClose()
                }
                circuits.removeAll()
                return
            }
            guard let frame = try? RelayFrame.decode(bytes) else { continue }
            switch frame {
            case .registered(let observed):
                registered = true
                registeredAddress = observed
                let waiters = registeredWaiters
                registeredWaiters.removeAll()
                for waiter in waiters { waiter.resume(returning: observed) }
            case .incoming(let from, let circuit):
                let call = IncomingCircuit(from: from, circuit: circuit)
                if incomingWaiters.isEmpty {
                    incomingBuffer.append(call)
                } else {
                    incomingWaiters.removeFirst().resume(returning: call)
                }
            case .accept(let circuit):
                if acceptWaiters.isEmpty {
                    acceptBuffer.append(circuit)
                } else {
                    acceptWaiters.removeFirst().resume(returning: circuit)
                }
            case .reject:
                if !acceptWaiters.isEmpty {
                    acceptWaiters.removeFirst().resume(throwing: P2PError.relayUnavailable("call rejected"))
                }
            case .data(let circuit, let payload):
                await circuits[circuit]?.deliver(payload)
            case .close(let circuit):
                await circuits[circuit]?.deliverClose()
                circuits[circuit] = nil
            case .error(let reason):
                failWaiters(P2PError.relayUnavailable(reason))
            case .pong, .ping, .register, .dial:
                break
            }
        }
    }

    private func releaseDial() {
        dialing = false
        guard !dialQueue.isEmpty else { return }
        dialQueue.removeFirst().resume()
    }

    private func failWaiters(_ error: Error) {
        dialing = false
        let queued = dialQueue
        dialQueue.removeAll()
        for waiter in queued { waiter.resume(throwing: error) }
        let accepting = acceptWaiters
        acceptWaiters.removeAll()
        for waiter in accepting { waiter.resume(throwing: error) }
        let registering = registeredWaiters
        registeredWaiters.removeAll()
        for waiter in registering { waiter.resume(throwing: error) }
        let incoming = incomingWaiters
        incomingWaiters.removeAll()
        for waiter in incoming { waiter.resume(throwing: error) }
    }
}

public actor CircuitChannel: MessageChannel {
    private let client: RelayClient
    private let circuit: Data
    public var identifier: Data { circuit }
    private var inbox: [Data] = []
    private var waiters: [CheckedContinuation<Data, Error>] = []
    private var closed = false

    init(client: RelayClient, circuit: Data) {
        self.client = client
        self.circuit = circuit
    }

    public func send(_ data: Data) async throws {
        if closed { throw P2PError.connectionClosed }
        try await client.sendData(circuit: circuit, payload: data)
    }

    public func receive() async throws -> Data {
        if !inbox.isEmpty { return inbox.removeFirst() }
        if closed { throw P2PError.connectionClosed }
        return try await withCheckedThrowingContinuation { waiters.append($0) }
    }

    public func close() async {
        guard !closed else { return }
        closed = true
        let pending = waiters
        waiters.removeAll()
        for waiter in pending { waiter.resume(throwing: P2PError.connectionClosed) }
        await client.sendClose(circuit: circuit)
    }

    func deliver(_ payload: Data) {
        if closed { return }
        if waiters.isEmpty {
            inbox.append(payload)
        } else {
            waiters.removeFirst().resume(returning: payload)
        }
    }

    func deliverClose() {
        guard !closed else { return }
        closed = true
        let pending = waiters
        waiters.removeAll()
        for waiter in pending { waiter.resume(throwing: P2PError.connectionClosed) }
    }
}

public enum PortMappingClient {
    public static func natPMP(
        socket: any DatagramSocket,
        gateway: SocketAddress,
        internalPort: UInt16,
        externalHost: String,
        lifetime: UInt32 = 3_600
    ) async throws -> PortMapping {
        let request = NATMappingCodec.natPMPRequest(internalPort: internalPort, externalPort: internalPort, lifetime: lifetime)
        try await socket.send(request, to: gateway)
        let response = try await socket.receive()
        let parsed = try NATMappingCodec.parseNATPMPResponse(response.payload)
        return PortMapping(
            method: .natPMP,
            internalPort: parsed.internalPort,
            externalAddress: SocketAddress(host: externalHost, port: parsed.externalPort),
            lifetime: parsed.lifetime
        )
    }

    public static func pcp(
        socket: any DatagramSocket,
        gateway: SocketAddress,
        clientIPv4: UInt32,
        internalPort: UInt16,
        externalHost: String,
        lifetime: UInt32 = 3_600
    ) async throws -> PortMapping {
        let request = NATMappingCodec.pcpMapRequest(
            clientIPv4: clientIPv4,
            internalPort: internalPort,
            suggestedExternal: internalPort,
            lifetime: lifetime,
            nonce: SystemRandom.bytes(12)
        )
        try await socket.send(request, to: gateway)
        let response = try await socket.receive()
        let parsed = try NATMappingCodec.parsePCPMapResponse(response.payload)
        return PortMapping(
            method: .pcp,
            internalPort: internalPort,
            externalAddress: SocketAddress(host: externalHost, port: parsed.externalPort),
            lifetime: parsed.lifetime
        )
    }

    public static func upnp(
        internalClient: String,
        internalPort: UInt16,
        lifetime: UInt32 = 3_600
    ) async throws -> PortMapping {
        let socket = try await SystemDatagramSocket.bind(port: 0)
        try await socket.send(UPnPMapping.searchRequest(), to: SocketAddress(host: "239.255.255.250", port: 1900))
        let reply = try await socket.receive()
        await socket.close()
        let text = String(decoding: reply.payload, as: UTF8.self)
        guard let location = UPnPMapping.location(in: text), let locationURL = URL(string: location) else {
            throw P2PError.traversalFailed("UPnP discovery had no LOCATION")
        }
        let description = try await http(locationURL)
        let xml = String(decoding: description, as: UTF8.self)
        guard let control = UPnPMapping.controlURL(in: xml, base: location), let controlURL = URL(string: control) else {
            throw P2PError.traversalFailed("UPnP description had no control URL")
        }
        let ipBody = try await soap(controlURL, action: "GetExternalIPAddress", body: UPnPMapping.externalIPBody())
        guard let externalHost = UPnPMapping.externalIP(in: String(decoding: ipBody, as: UTF8.self)),
              HostReach.of(externalHost) == .publicInternet else {
            throw P2PError.traversalFailed("UPnP external address is not public")
        }
        let mapped = UPnPMapping.addPortMappingBody(
            externalPort: internalPort,
            internalClient: internalClient,
            internalPort: internalPort,
            lifetime: lifetime
        )
        _ = try await soap(controlURL, action: "AddPortMapping", body: mapped)
        return PortMapping(
            method: .upnp,
            internalPort: internalPort,
            externalAddress: SocketAddress(host: externalHost, port: internalPort),
            lifetime: lifetime
        )
    }

    private static func http(_ url: URL) async throws -> Data {
        var request = URLRequest(url: url, timeoutInterval: 2)
        request.httpMethod = "GET"
        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw P2PError.traversalFailed("UPnP description request failed")
        }
        return data
    }

    private static func soap(_ url: URL, action: String, body: Data) async throws -> Data {
        var request = URLRequest(url: url, timeoutInterval: 2)
        request.httpMethod = "POST"
        request.setValue("text/xml; charset=\"utf-8\"", forHTTPHeaderField: "Content-Type")
        request.setValue("\"urn:schemas-upnp-org:service:WANIPConnection:1#\(action)\"", forHTTPHeaderField: "SOAPAction")
        request.httpBody = body
        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw P2PError.traversalFailed("UPnP \(action) failed")
        }
        return data
    }
}
