import Foundation
import P2PCore
import P2PTraversal

public enum NATBehavior: String, Sendable, Codable, Equatable {
    case fullCone
    case restrictedCone
    case portRestrictedCone
    case symmetric
    case dropInbound
}

/// In-process model of residential NATs, a STUN-like reflector, and NAT-PMP.
/// Cone NATs keep one external port per internal port. A symmetric NAT allocates
/// a new external port for every destination, so the port learned from the reflector
/// is useless for a later peer. `dropInbound` accepts no unsolicited packets.
public actor SimulatedInternet {
    public static let reflector = SocketAddress(host: "198.51.100.1", port: 3478)

    private struct Mapping {
        var externalPort: UInt16
        var internalPort: UInt16
        var sentTo: Set<SocketAddress> = []
    }

    private struct NAT {
        var behavior: NATBehavior
        var externalHost: String
        var internalHost: String
        var gateway: SocketAddress
        var nextExternal: UInt16 = 40_000
        var sockets: [UInt16: VirtualEndpoint] = [:]
        var cone: [UInt16: Mapping] = [:]
        var symmetric: [String: Mapping] = [:]
        var byExternal: [UInt16: Mapping] = [:]
    }

    private var nats: [String: NAT] = [:]
    private var hostIndex: [String: String] = [:]
    private var serial = 0

    public init() {}

    public func open(_ behavior: NATBehavior, internalPort: UInt16 = 9_000) -> VirtualEndpoint {
        serial += 1
        let id = "nat-\(serial)"
        let externalHost = "203.0.113.\(serial)"
        let internalHost = "10.0.\(serial).2"
        let gateway = SocketAddress(host: "10.0.\(serial).1", port: 5351)
        let endpoint = VirtualEndpoint(
            internet: self,
            natID: id,
            local: SocketAddress(host: internalHost, port: internalPort)
        )
        var nat = NAT(behavior: behavior, externalHost: externalHost, internalHost: internalHost, gateway: gateway)
        nat.sockets[internalPort] = endpoint
        nats[id] = nat
        hostIndex[externalHost] = id
        return endpoint
    }

    public func externalAddress(for endpoint: VirtualEndpoint) async -> SocketAddress? {
        guard let nat = nats[endpoint.natID], let mapping = nat.cone[endpoint.local.port] else { return nil }
        return SocketAddress(host: nat.externalHost, port: mapping.externalPort)
    }

    func transmit(from natID: String, local: SocketAddress, payload: Data, to destination: SocketAddress) {
        guard var nat = nats[natID] else { return }
        if destination == nat.gateway {
            if let response = natPMPResponse(payload, nat: &nat, local: local) {
                nats[natID] = nat
                Task { await nat.sockets[local.port]?.deliver(Datagram(source: destination, payload: response)) }
            }
            return
        }
        let mapping = allocate(&nat, internalPort: local.port, destination: destination)
        nats[natID] = nat
        let source = SocketAddress(host: nat.externalHost, port: mapping.externalPort)
        if destination == Self.reflector {
            guard let response = Reflector.response(transaction: payload.dropFirst(4), observed: source) else { return }
            Task { await nat.sockets[local.port]?.deliver(Datagram(source: destination, payload: response)) }
            return
        }
        guard let destNATID = hostIndex[destination.host], let dest = nats[destNATID] else { return }
        guard let inbound = dest.byExternal[destination.port] else { return }
        guard allowed(dest.behavior, mapping: inbound, source: source) else { return }
        let port = inbound.internalPort
        nats[destNATID] = dest
        Task { await dest.sockets[port]?.deliver(Datagram(source: source, payload: payload)) }
    }

    private func allocate(_ nat: inout NAT, internalPort: UInt16, destination: SocketAddress) -> Mapping {
        switch nat.behavior {
        case .symmetric:
            let key = "\(internalPort)->\(destination.host):\(destination.port)"
            if var existing = nat.symmetric[key] {
                existing.sentTo.insert(destination)
                nat.symmetric[key] = existing
                nat.byExternal[existing.externalPort] = existing
                return existing
            }
            let mapping = Mapping(externalPort: nat.nextExternal, internalPort: internalPort, sentTo: [destination])
            nat.nextExternal += 1
            nat.symmetric[key] = mapping
            nat.byExternal[mapping.externalPort] = mapping
            return mapping
        default:
            if var existing = nat.cone[internalPort] {
                existing.sentTo.insert(destination)
                nat.cone[internalPort] = existing
                nat.byExternal[existing.externalPort] = existing
                return existing
            }
            let mapping = Mapping(externalPort: nat.nextExternal, internalPort: internalPort, sentTo: [destination])
            nat.nextExternal += 1
            nat.cone[internalPort] = mapping
            nat.byExternal[mapping.externalPort] = mapping
            return mapping
        }
    }

    private func allowed(_ behavior: NATBehavior, mapping: Mapping, source: SocketAddress) -> Bool {
        switch behavior {
        case .fullCone:
            return true
        case .restrictedCone:
            return mapping.sentTo.contains { $0.host == source.host }
        case .portRestrictedCone, .symmetric:
            return mapping.sentTo.contains(source)
        case .dropInbound:
            return false
        }
    }

    private func natPMPResponse(_ payload: Data, nat: inout NAT, local: SocketAddress) -> Data? {
        guard payload.count >= 2, payload[payload.startIndex] == 0 else { return nil }
        let opcode = payload[payload.startIndex + 1]
        if opcode == 0 {
            guard let ip = Reflector.ipv4(nat.externalHost) else { return nil }
            var writer = ByteWriter()
            writer.u8(0)
            writer.u8(128)
            writer.u16(0)
            writer.u32(1)
            var be = ip.bigEndian
            withUnsafeBytes(of: &be) { writer.bytes(Data($0)) }
            return writer.data
        }
        guard opcode == 1, payload.count >= 12 else { return nil }
        if nat.behavior == .symmetric || nat.behavior == .dropInbound {
            var writer = ByteWriter()
            writer.u8(0)
            writer.u8(129)
            writer.u16(2)
            writer.u32(1)
            writer.u16(local.port)
            writer.u16(0)
            writer.u32(0)
            return writer.data
        }
        let mapping = allocate(&nat, internalPort: local.port, destination: SocketAddress(host: "0.0.0.0", port: 0))
        var writer = ByteWriter()
        writer.u8(0)
        writer.u8(129)
        writer.u16(0)
        writer.u32(1)
        writer.u16(local.port)
        writer.u16(mapping.externalPort)
        writer.u32(3_600)
        return writer.data
    }
}

public actor VirtualEndpoint: DatagramSocket {
    let internet: SimulatedInternet
    let natID: String
    let local: SocketAddress
    private var inbox: [Datagram] = []
    private var waiters: [CheckedContinuation<Datagram, Error>] = []
    private var closed = false

    init(internet: SimulatedInternet, natID: String, local: SocketAddress) {
        self.internet = internet
        self.natID = natID
        self.local = local
    }

    public func localAddress() async throws -> SocketAddress { local }

    public func send(_ payload: Data, to destination: SocketAddress) async throws {
        if closed { throw P2PError.connectionClosed }
        await internet.transmit(from: natID, local: local, payload: payload, to: destination)
    }

    public func receive() async throws -> Datagram {
        if !inbox.isEmpty { return inbox.removeFirst() }
        if closed { throw P2PError.connectionClosed }
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { waiters.append($0) }
        } onCancel: {
            Task { await self.cancelWaiters() }
        }
    }

    public func close() async {
        guard !closed else { return }
        closed = true
        cancelWaiters()
    }

    func deliver(_ datagram: Datagram) {
        if closed { return }
        if waiters.isEmpty {
            inbox.append(datagram)
        } else {
            waiters.removeFirst().resume(returning: datagram)
        }
    }

    private func cancelWaiters() {
        let pending = waiters
        waiters.removeAll()
        for waiter in pending {
            waiter.resume(throwing: P2PError.connectionClosed)
        }
    }
}
