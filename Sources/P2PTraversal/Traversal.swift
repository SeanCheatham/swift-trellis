import Darwin
import Foundation
import P2PCore

public struct Datagram: Sendable, Equatable {
    public var source: SocketAddress
    public var payload: Data

    public init(source: SocketAddress, payload: Data) {
        self.source = source
        self.payload = payload
    }
}

public protocol DatagramSocket: Sendable {
    func localAddress() async throws -> SocketAddress
    func send(_ payload: Data, to destination: SocketAddress) async throws
    func receive() async throws -> Datagram
    func close() async
}

public struct PortMapping: Sendable, Equatable {
    public var method: MappingMethod
    public var internalPort: UInt16
    public var externalAddress: SocketAddress
    public var lifetime: UInt32

    public init(method: MappingMethod, internalPort: UInt16, externalAddress: SocketAddress, lifetime: UInt32) {
        self.method = method
        self.internalPort = internalPort
        self.externalAddress = externalAddress
        self.lifetime = lifetime
    }
}

public enum NATMappingCodec {
    public static func natPMPRequest(internalPort: UInt16, externalPort: UInt16, lifetime: UInt32) -> Data {
        var writer = ByteWriter()
        writer.u8(0)
        writer.u8(1)
        writer.u16(0)
        writer.u16(internalPort)
        writer.u16(externalPort)
        writer.u32(lifetime)
        return writer.data
    }

    public static func parseNATPMPResponse(_ data: Data) throws -> (internalPort: UInt16, externalPort: UInt16, lifetime: UInt32) {
        var reader = ByteReader(data)
        let version = try reader.u8()
        let opcode = try reader.u8()
        guard version == 0, opcode == 128 + 1 else {
            throw P2PError.traversalFailed("not a NAT-PMP UDP mapping response")
        }
        let result = try reader.u16()
        guard result == 0 else { throw P2PError.traversalFailed("NAT-PMP result \(result)") }
        _ = try reader.u32()
        let internalPort = try reader.u16()
        let externalPort = try reader.u16()
        let lifetime = try reader.u32()
        return (internalPort, externalPort, lifetime)
    }

    public static func pcpMapRequest(clientIPv4: UInt32, internalPort: UInt16, suggestedExternal: UInt16, lifetime: UInt32, nonce: Data) -> Data {
        var writer = ByteWriter()
        writer.u8(2)
        writer.u8(1)
        writer.u16(0)
        writer.u32(lifetime)
        writer.bytes(Data(count: 10))
        writer.u8(0xFF)
        writer.u8(0xFF)
        var ip = clientIPv4.bigEndian
        withUnsafeBytes(of: &ip) { writer.bytes(Data($0)) }
        var nonceBytes = nonce.prefix(12)
        if nonceBytes.count < 12 { nonceBytes.append(Data(count: 12 - nonceBytes.count)) }
        writer.bytes(Data(nonceBytes))
        writer.u8(17)
        writer.bytes(Data(count: 3))
        writer.u16(internalPort)
        writer.u16(suggestedExternal)
        writer.bytes(Data(count: 16))
        return writer.data
    }

    public static func pcpMapResponse(externalPort: UInt16, lifetime: UInt32) -> Data {
        var writer = ByteWriter()
        writer.u8(2)
        writer.u8(129)
        writer.u8(0)
        writer.u8(0)
        writer.u32(lifetime)
        writer.bytes(Data(count: 16))
        writer.bytes(Data(count: 12))
        writer.u8(17)
        writer.bytes(Data(count: 3))
        writer.u16(0)
        writer.u16(externalPort)
        writer.bytes(Data(count: 16))
        return writer.data
    }

    public static func parsePCPMapResponse(_ data: Data) throws -> (externalPort: UInt16, lifetime: UInt32) {
        var reader = ByteReader(data)
        let version = try reader.u8()
        let opcode = try reader.u8()
        _ = try reader.u8()
        let result = try reader.u8()
        guard version == 2, opcode & 0x7F == 1 else {
            throw P2PError.traversalFailed("not a PCP MAP response")
        }
        guard result == 0 else { throw P2PError.traversalFailed("PCP result \(result)") }
        let lifetime = try reader.u32()
        _ = try reader.take(16)
        _ = try reader.take(12)
        _ = try reader.u8()
        _ = try reader.take(3)
        _ = try reader.u16()
        let externalPort = try reader.u16()
        return (externalPort, lifetime)
    }
}

public struct UPnPMapping {
    public static func searchRequest() -> Data {
        Data("""
        M-SEARCH * HTTP/1.1\r
        HOST: 239.255.255.250:1900\r
        MAN: \"ssdp:discover\"\r
        MX: 2\r
        ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r
        \r
        """.utf8)
    }

    public static func location(in response: String) -> String? {
        for line in response.split(separator: "\r\n") {
            let parts = line.split(separator: ":", maxSplits: 1).map(String.init)
            guard parts.count == 2, parts[0].caseInsensitiveCompare("LOCATION") == .orderedSame else { continue }
            return parts[1].trimmingCharacters(in: .whitespaces)
        }
        return nil
    }

    public static let wanIP = "urn:schemas-upnp-org:service:WANIPConnection:1"
    public static let wanPPP = "urn:schemas-upnp-org:service:WANPPPConnection:1"

    public static func controlURL(in descriptionXML: String, base: String) -> String? {
        if let ip = controlURL(in: descriptionXML, service: "WANIPConnection", base: base) { return ip }
        if let ppp = controlURL(in: descriptionXML, service: "WANPPPConnection", base: base) { return ppp }
        return firstControlURL(in: descriptionXML, base: base)
    }

    public static func serviceURN(in descriptionXML: String) -> String {
        if controlURL(in: descriptionXML, service: "WANIPConnection", base: "http://localhost/") != nil {
            return wanIP
        }
        if controlURL(in: descriptionXML, service: "WANPPPConnection", base: "http://localhost/") != nil {
            return wanPPP
        }
        return wanIP
    }

    private static func controlURL(in descriptionXML: String, service: String, base: String) -> String? {
        var rest = Substring(descriptionXML)
        while let start = rest.range(of: "<service>") {
            let after = rest[start.upperBound...]
            guard let end = after.range(of: "</service>") else { return nil }
            let block = String(after[..<end.lowerBound])
            if block.contains(service), let url = firstControlURL(in: block, base: base) {
                return url
            }
            rest = after[end.upperBound...]
        }
        return nil
    }

    private static func firstControlURL(in descriptionXML: String, base: String) -> String? {
        guard let range = descriptionXML.range(of: "<controlURL>") else { return nil }
        let rest = descriptionXML[range.upperBound...]
        guard let end = rest.range(of: "</controlURL>") else { return nil }
        let path = String(rest[..<end.lowerBound]).trimmingCharacters(in: .whitespacesAndNewlines)
        if path.hasPrefix("http") { return path }
        guard let baseURL = URL(string: base), let resolved = URL(string: path, relativeTo: baseURL) else { return nil }
        return resolved.absoluteString
    }

    public static func addPortMappingBody(
        externalPort: UInt16,
        internalClient: String,
        internalPort: UInt16,
        lifetime: UInt32,
        service: String = wanIP
    ) -> Data {
        Data("""
        <?xml version="1.0"?>
        <s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
        <s:Body>
        <u:AddPortMapping xmlns:u="\(service)">
        <NewRemoteHost></NewRemoteHost>
        <NewExternalPort>\(externalPort)</NewExternalPort>
        <NewProtocol>UDP</NewProtocol>
        <NewInternalPort>\(internalPort)</NewInternalPort>
        <NewInternalClient>\(internalClient)</NewInternalClient>
        <NewEnabled>1</NewEnabled>
        <NewPortMappingDescription>trellis</NewPortMappingDescription>
        <NewLeaseDuration>\(lifetime)</NewLeaseDuration>
        </u:AddPortMapping>
        </s:Body>
        </s:Envelope>
        """.utf8)
    }

    public static func externalIPBody(service: String = wanIP) -> Data {
        Data("""
        <?xml version="1.0"?>
        <s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
        <s:Body>
        <u:GetExternalIPAddress xmlns:u="\(service)">
        </u:GetExternalIPAddress>
        </s:Body>
        </s:Envelope>
        """.utf8)
    }

    public static func externalIP(in soap: String) -> String? {
        guard let start = soap.range(of: "<NewExternalIPAddress>") else { return nil }
        let rest = soap[start.upperBound...]
        guard let end = rest.range(of: "</NewExternalIPAddress>") else { return nil }
        return String(rest[..<end.lowerBound])
    }
}

public enum Reflector {
    public static let magic = Data("TREF".utf8)

    public static func request(transaction: Data) -> Data {
        var writer = ByteWriter()
        writer.bytes(magic)
        writer.bytes(transaction.prefix(12))
        if transaction.count < 12 { writer.bytes(Data(count: 12 - transaction.count)) }
        return writer.data
    }

    public static func response(transaction: Data, observed: SocketAddress) -> Data? {
        var writer = ByteWriter()
        writer.bytes(magic)
        var tx = transaction.prefix(12)
        if tx.count < 12 { tx.append(Data(count: 12 - tx.count)) }
        writer.bytes(Data(tx))
        if let ipv4 = ipv4(observed.host) {
            writer.u8(4)
            writer.u16(observed.port)
            var ip = ipv4.bigEndian
            withUnsafeBytes(of: &ip) { writer.bytes(Data($0)) }
            return writer.data
        }
        if let ipv6 = ipv6(observed.host) {
            writer.u8(6)
            writer.u16(observed.port)
            writer.bytes(ipv6)
            return writer.data
        }
        return nil
    }

    public static func parseResponse(_ data: Data, transaction: Data) -> SocketAddress? {
        guard data.count >= 19, data.prefix(4) == magic else { return nil }
        var expected = Data(transaction.prefix(12))
        if expected.count < 12 { expected.append(Data(count: 12 - expected.count)) }
        guard data.subdata(in: 4..<16) == expected else { return nil }
        return observedAddress(in: data)
    }

    public static func observedAddress(in data: Data) -> SocketAddress? {
        guard data.count >= 19, data.prefix(4) == magic else { return nil }
        let family = data[data.startIndex + 16]
        let port = UInt16(data[data.startIndex + 17]) << 8 | UInt16(data[data.startIndex + 18])
        if family == 4 {
            guard data.count >= 23 else { return nil }
            let ip = data.subdata(in: (data.startIndex + 19)..<(data.startIndex + 23))
            let host = ip.map(String.init).joined(separator: ".")
            return SocketAddress(host: host, port: port)
        }
        if family == 6 {
            guard data.count >= 35 else { return nil }
            let raw = data.subdata(in: (data.startIndex + 19)..<(data.startIndex + 35))
            guard let host = formatIPv6(raw) else { return nil }
            return SocketAddress(host: host, port: port)
        }
        return nil
    }

    public static func ipv6(_ host: String) -> Data? {
        var address = in6_addr()
        guard host.withCString({ inet_pton(AF_INET6, $0, &address) }) == 1 else { return nil }
        return withUnsafeBytes(of: address) { Data($0) }
    }

    private static func formatIPv6(_ bytes: Data) -> String? {
        guard bytes.count == 16 else { return nil }
        var address = in6_addr()
        _ = withUnsafeMutableBytes(of: &address) { destination in
            bytes.copyBytes(to: destination)
        }
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, &address, &buffer, socklen_t(buffer.count)) != nil else { return nil }
        let bytes = buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
        return String(decoding: bytes, as: UTF8.self)
    }

    public static func ipv4(_ host: String) -> UInt32? {
        let parts = host.split(separator: ".").compactMap { UInt8($0) }
        guard parts.count == 4 else { return nil }
        return parts.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
    }
}

public struct HolePunchProbe: Sendable, Equatable {
    public static let magic = Data("TPUN".utf8)
    public var token: Data
    public var peer: PeerID
    public var acknowledgement: Bool

    public init(token: Data, peer: PeerID, acknowledgement: Bool) {
        self.token = token
        self.peer = peer
        self.acknowledgement = acknowledgement
    }

    public func encode() -> Data {
        var writer = ByteWriter()
        writer.bytes(Self.magic)
        writer.u8(1)
        writer.u8(acknowledgement ? 2 : 1)
        var token = self.token.prefix(16)
        if token.count < 16 { token.append(Data(count: 16 - token.count)) }
        writer.bytes(Data(token))
        writer.bytes(peer.bytes)
        return writer.data
    }

    public static func decode(_ data: Data) -> HolePunchProbe? {
        guard data.count == 4 + 1 + 1 + 16 + 32, data.prefix(4) == magic else { return nil }
        let role = data[data.startIndex + 5]
        guard role == 1 || role == 2 else { return nil }
        let token = data.subdata(in: (data.startIndex + 6)..<(data.startIndex + 22))
        guard let peer = try? PeerID(bytes: data.suffix(32)) else { return nil }
        return HolePunchProbe(token: token, peer: peer, acknowledgement: role == 2)
    }
}

/// DCUtR-style simultaneous open. Both sides transmit probes to every candidate.
/// A matching token promotes that remote address to a direct path. Symmetric NATs
/// never see the probe on the learned port, so the attempt fails closed and the
/// caller stays on the encrypted relay.
public struct HolePuncher: Sendable {
    public var attempts: Int
    public var token: Data

    public init(token: Data = SystemRandom.bytes(16), attempts: Int = 6) {
        self.token = token
        self.attempts = attempts
    }

    public func punch(
        socket: any DatagramSocket,
        localPeer: PeerID,
        candidates: [Candidate]
    ) async -> SocketAddress? {
        let addresses = candidates.compactMap(\.address)
        guard !addresses.isEmpty else { return nil }
        let probe = HolePunchProbe(token: token, peer: localPeer, acknowledgement: false).encode()
        return await withTaskGroup(of: SocketAddress?.self) { group in
            group.addTask {
                for _ in 0..<attempts {
                    if Task.isCancelled { return nil }
                    for address in addresses {
                        try? await socket.send(probe, to: address)
                    }
                    try? await Task.sleep(for: .milliseconds(15))
                }
                return nil
            }
            group.addTask {
                let deadline = ContinuousClock.now.advanced(by: .milliseconds(attempts * 40 + 80))
                while ContinuousClock.now < deadline, !Task.isCancelled {
                    guard let datagram = await Self.receive(socket, timeout: .milliseconds(40)) else { continue }
                    guard let parsed = HolePunchProbe.decode(datagram.payload), parsed.token == token else { continue }
                    if !parsed.acknowledgement {
                        let ack = HolePunchProbe(token: token, peer: localPeer, acknowledgement: true).encode()
                        try? await socket.send(ack, to: datagram.source)
                    }
                    return datagram.source
                }
                return nil
            }
            for await result in group {
                if let result {
                    group.cancelAll()
                    return result
                }
            }
            return nil
        }
    }

    private static func receive(_ socket: any DatagramSocket, timeout: Duration) async -> Datagram? {
        await withTaskGroup(of: Datagram?.self) { group in
            group.addTask { try? await socket.receive() }
            group.addTask {
                try? await Task.sleep(for: timeout)
                return nil
            }
            let first = await group.next() ?? nil
            group.cancelAll()
            return first ?? nil
        }
    }
}
