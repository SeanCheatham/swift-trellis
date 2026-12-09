import CryptoKit
import Darwin
import Foundation
import Network
import os
import P2PCore
import P2PCrypto
import Security

/// Self-signed P-256 certificate used only as the QUIC/TLS transport credential.
/// Peer authentication is the ML-DSA handshake, so this certificate is not a trust anchor.
public enum EphemeralTLSIdentity {
    public static func make() throws -> sec_identity_t {
        let key = CryptoKit.P256.Signing.PrivateKey()
        var error: Unmanaged<CFError>?
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrKeySizeInBits as String: 256,
        ]
        guard let secKey = SecKeyCreateWithData(key.x963Representation as CFData, attributes as CFDictionary, &error) else {
            throw error!.takeRetainedValue() as Error
        }
        let name = ASN1.sequence([
            ASN1.tag(0x31, ASN1.sequence([
                ASN1.oid([2, 5, 4, 3]),
                ASN1.utf8("trellis"),
            ])),
        ])
        let spki = ASN1.sequence([
            ASN1.sequence([
                ASN1.oid([1, 2, 840, 10045, 2, 1]),
                ASN1.oid([1, 2, 840, 10045, 3, 1, 7]),
            ]),
            ASN1.bitString(key.publicKey.x963Representation),
        ])
        let tbs = ASN1.sequence([
            ASN1.context(0, ASN1.integer(Data([2]))),
            ASN1.integer(Data([1])),
            ASN1.sequence([ASN1.oid([1, 2, 840, 10045, 4, 3, 2])]),
            name,
            ASN1.sequence([ASN1.utc("250101000000Z"), ASN1.utc("361231000000Z")]),
            name,
            spki,
        ])
        guard let signature = SecKeyCreateSignature(secKey, .ecdsaSignatureMessageX962SHA256, tbs as CFData, &error) as Data? else {
            throw error!.takeRetainedValue() as Error
        }
        let certificateDER = ASN1.sequence([
            tbs,
            ASN1.sequence([ASN1.oid([1, 2, 840, 10045, 4, 3, 2])]),
            ASN1.bitString(signature),
        ])
        guard let certificate = SecCertificateCreateWithData(nil, certificateDER as CFData) else {
            throw P2PError.authenticationFailed("could not build the QUIC transport certificate")
        }
        guard let identity = SecIdentityCreate(nil, certificate, secKey) else {
            throw P2PError.authenticationFailed("could not build the QUIC transport identity")
        }
        guard let secIdentity = sec_identity_create(identity) else {
            throw P2PError.authenticationFailed("could not wrap the QUIC transport identity")
        }
        return secIdentity
    }
}

private enum ASN1 {
    static func sequence(_ parts: [Data]) -> Data { tag(0x30, parts.reduce(Data(), +)) }

    static func integer(_ raw: Data) -> Data {
        var body = raw
        while body.count > 1, body.first == 0 { body.removeFirst() }
        if let first = body.first, first & 0x80 != 0 { body.insert(0, at: 0) }
        return tag(0x02, body)
    }

    static func bitString(_ payload: Data) -> Data { tag(0x03, Data([0x00]) + payload) }
    static func utf8(_ value: String) -> Data { tag(0x0C, Data(value.utf8)) }
    static func utc(_ value: String) -> Data { tag(0x17, Data(value.utf8)) }
    static func context(_ number: UInt8, _ body: Data) -> Data { tag(0xA0 | number, body) }

    static func oid(_ components: [UInt64]) -> Data {
        var body = Data([UInt8(components[0] * 40 + components[1])])
        for component in components.dropFirst(2) {
            var value = component
            var encoded = [UInt8(value & 0x7F)]
            value >>= 7
            while value > 0 {
                encoded.append(UInt8(value & 0x7F) | 0x80)
                value >>= 7
            }
            body.append(contentsOf: encoded.reversed())
        }
        return tag(0x06, body)
    }

    static func tag(_ identifier: UInt8, _ body: Data) -> Data {
        var out = Data([identifier])
        let count = body.count
        if count < 128 {
            out.append(UInt8(count))
        } else if count < 256 {
            out.append(0x81)
            out.append(UInt8(count))
        } else {
            out.append(0x82)
            out.append(UInt8((count >> 8) & 0xFF))
            out.append(UInt8(count & 0xFF))
        }
        out.append(body)
        return out
    }
}

enum NegotiatedGroup {
    private static let symbolName = "sec_protocol_metadata_get_tls_negotiated_group"

    static func name(_ metadata: sec_protocol_metadata_t) -> String {
        guard let symbol = dlsym(dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_LAZY), symbolName) else {
            return ""
        }
        let function = unsafeBitCast(symbol, to: (@convention(c) (sec_protocol_metadata_t) -> UnsafePointer<CChar>?).self)
        guard let pointer = function(metadata) else { return "" }
        return String(cString: pointer)
    }
}

enum QUICSecurity {
    static func stack(identity: sec_identity_t, limits: ResourceLimits) -> QUIC {
        QUIC(alpn: [ProtocolVersion.quicALPN])
            .idleTimeout(limits.idleTimeoutMilliseconds)
            .maxDatagramFrameSize(min(limits.maxDatagramBytes, 1_200))
            .initialMaxBidirectionalStreams(limits.maxStreamsPerConnection)
            .initialMaxUnidirectionalStreams(limits.maxStreamsPerConnection)
            .initialMaxData(limits.maxPendingBytesPerStream * max(limits.maxStreamsPerConnection, 1))
            .initialMaxStreamDataBidirectionalLocal(limits.maxPendingBytesPerStream)
            .initialMaxStreamDataBidirectionalRemote(limits.maxPendingBytesPerStream)
            .initialMaxStreamDataUnidirectional(limits.maxPendingBytesPerStream)
            .tls.localIdentity(identity)
            .tls.peerAuthentication(.none)
    }

    static func parameters(identity: sec_identity_t, limits: ResourceLimits, port: UInt16?) -> NWParametersBuilder<QUIC> {
        var builder = NWParametersBuilder.parameters {
            stack(identity: identity, limits: limits)
        }
        .peerToPeerIncluded(true)
        .multipathServiceType(.handover)
        .localEndpointReuseAllowed(true)
        if let port, let endpointPort = NWEndpoint.Port(rawValue: port) {
            builder = builder.localPort(endpointPort)
        }
        return builder
    }

    static func validate(_ connection: NetworkConnection<QUIC>) throws -> TransportNegotiation {
        let metadata = connection.securityProtocolMetadata
        let version = sec_protocol_metadata_get_negotiated_tls_protocol_version(metadata).rawValue
        let suite = sec_protocol_metadata_get_negotiated_tls_ciphersuite(metadata).rawValue
        let group = NegotiatedGroup.name(metadata)
        let negotiation = TransportNegotiation.quic(group: group, protocolVersion: version, cipherSuite: suite)
        try HybridTransportPolicy.validate(negotiation)
        return negotiation
    }

    static func channelBinding(_ connection: NetworkConnection<QUIC>) throws -> Data {
        let metadata = connection.securityProtocolMetadata
        let label = "EXPORTER-trellis-v1"
        guard let secret = label.withCString({ pointer in
            sec_protocol_metadata_create_secret(metadata, strlen(pointer), pointer, 32)
        }) else {
            throw P2PError.downgradeRejected("TLS exporter is unavailable; refusing an unbound connection")
        }
        return copyDispatch(secret)
    }

    private static func copyDispatch(_ data: dispatch_data_t) -> Data {
        let dispatch = data as DispatchData
        var out = Data()
        out.reserveCapacity(dispatch.count)
        for region in dispatch.regions {
            out.append(contentsOf: region)
        }
        return out
    }
}

public actor QUICLink: MultiplexedLink {
    private let connection: NetworkConnection<QUIC>
    private let negotiationValue: TransportNegotiation
    private let binding: Data
    private var pathValue: PathObservation
    private var pending: [InboundStream] = []
    private var inboundWaiters: [CheckedContinuation<InboundStream, Error>] = []
    private var datagrams: [Data] = []
    private var datagramWaiters: [CheckedContinuation<Data, Error>] = []
    private var datagramChannel: QUIC.Datagrams<QUICDatagram>?
    private var closed = false
    private var reader: Task<Void, Never>?
    private var datagramReader: Task<Void, Never>?

    init(connection: NetworkConnection<QUIC>, negotiation: TransportNegotiation, binding: Data, path: PathKind = .lan) {
        self.connection = connection
        self.negotiationValue = negotiation
        self.binding = binding
        self.pathValue = PathObservation(kind: path)
        if #available(macOS 27.0, iOS 27.0, *) {
            connection.onPathUpdate { [weak self] _, update in
                let viable = update.status == .satisfied
                let name = update.availableInterfaces.first?.name
                let kind: PathKind = name?.lowercased().contains("awdl") == true ? .peerToPeerWiFi : path
                Task { await self?.notePath(PathObservation(kind: kind, interfaceName: name, isViable: viable)) }
            }
        }
    }

    public static func connect(
        to address: SocketAddress,
        identity: sec_identity_t,
        limits: ResourceLimits,
        path: PathKind = .lan,
        localPort: UInt16? = nil
    ) async throws -> QUICLink {
        guard let port = NWEndpoint.Port(rawValue: address.port) else {
            throw P2PError.malformedMessage("port \(address.port)")
        }
        let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(address.host), port: port)
        return try await connect(to: endpoint, identity: identity, limits: limits, path: path, localPort: localPort)
    }

    public static func connect(
        to endpoint: NWEndpoint,
        identity: sec_identity_t,
        limits: ResourceLimits,
        path: PathKind,
        localPort: UInt16? = nil
    ) async throws -> QUICLink {
        let connection = NetworkConnection(
            to: endpoint,
            using: QUICSecurity.parameters(identity: identity, limits: limits, port: localPort)
        )
        return try await establish(connection, path: path)
    }

    public static func connect(
        to provider: any Connectable,
        identity: sec_identity_t,
        limits: ResourceLimits,
        path: PathKind
    ) async throws -> QUICLink {
        let connection = NetworkConnection(to: provider, using: QUICSecurity.parameters(identity: identity, limits: limits, port: nil))
        return try await establish(connection, path: path)
    }

    static func establish(_ connection: NetworkConnection<QUIC>, path: PathKind) async throws -> QUICLink {
        try await waitUntilReady(connection, start: true)
        let negotiation = try QUICSecurity.validate(connection)
        let binding = try QUICSecurity.channelBinding(connection)
        let link = QUICLink(connection: connection, negotiation: negotiation, binding: binding, path: path)
        await link.start()
        return link
    }

    func notePath(_ observation: PathObservation) {
        pathValue = observation
    }

    public func negotiation() -> TransportNegotiation { negotiationValue }
    public func channelBinding() throws -> Data { binding }
    public func path() -> PathObservation { pathValue }

    public func remoteAddress() -> SocketAddress? {
        Self.socketAddress(connection.remoteEndpoint)
    }

    private static func socketAddress(_ endpoint: NWEndpoint?) -> SocketAddress? {
        guard let endpoint, case .hostPort(let host, let port) = endpoint else { return nil }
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
        let trimmed = text.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        guard !trimmed.isEmpty else { return nil }
        return SocketAddress(host: trimmed, port: port.rawValue)
    }

    public func openStream(_ direction: StreamDirection) async throws -> any MessageChannel {
        if closed { throw P2PError.connectionClosed }
        let quicDirection: QUICStream.Directionality = direction == .bidirectional ? .bidirectional : .unidirectional
        let stream = try await connection.openStream(directionality: quicDirection)
        return QUICMessageChannel(stream: stream, sendable: true, receivable: direction == .bidirectional)
    }

    public func nextInbound() async throws -> InboundStream {
        start()
        if !pending.isEmpty { return pending.removeFirst() }
        if closed { throw P2PError.connectionClosed }
        return try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<InboundStream, Error>) in
            if !pending.isEmpty {
                continuation.resume(returning: pending.removeFirst())
            } else if closed {
                continuation.resume(throwing: P2PError.connectionClosed)
            } else {
                inboundWaiters.append(continuation)
            }
        }
    }

    public func sendDatagram(_ payload: Data) async throws {
        let channel = try await datagramsChannel()
        try await channel.send(payload)
    }

    public func receiveDatagram() async throws -> Data {
        _ = try await datagramsChannel()
        if !datagrams.isEmpty { return datagrams.removeFirst() }
        if closed { throw P2PError.connectionClosed }
        return try await withCheckedThrowingContinuation { datagramWaiters.append($0) }
    }

    func start() {
        guard reader == nil else { return }
        reader = Task {
            do {
                try await self.connection.inboundStreams { stream in
                    let receivable = stream.directionality == .bidirectional || stream.initiator == .client
                    let channel = QUICMessageChannel(stream: stream, sendable: stream.directionality == .bidirectional, receivable: receivable)
                    let inbound = InboundStream(
                        id: stream.streamID,
                        direction: stream.directionality == .bidirectional ? .bidirectional : .unidirectional,
                        channel: channel
                    )
                    Task { await self.deliver(inbound) }
                }
            } catch {
                await self.close()
            }
        }
    }

    public func close() {
        guard !closed else { return }
        closed = true
        reader?.cancel()
        reader = nil
        datagramReader?.cancel()
        datagramReader = nil
        let waiters = inboundWaiters
        inboundWaiters.removeAll()
        for waiter in waiters { waiter.resume(throwing: P2PError.connectionClosed) }
        let dgram = datagramWaiters
        datagramWaiters.removeAll()
        for waiter in dgram { waiter.resume(throwing: P2PError.connectionClosed) }
        connection.applicationError = NWProtocolQUIC.ApplicationError(code: 0, reason: "closed")
    }

    private func deliver(_ inbound: InboundStream) {
        if inboundWaiters.isEmpty {
            pending.append(inbound)
        } else {
            inboundWaiters.removeFirst().resume(returning: inbound)
        }
    }

    private func datagramsChannel() async throws -> QUIC.Datagrams<QUICDatagram> {
        if let datagramChannel { return datagramChannel }
        let channel = try await connection.datagrams
        datagramChannel = channel
        datagramReader = Task {
            do {
                while true {
                    let message = try await channel.receive()
                    await self.deliverDatagram(message.content)
                }
            } catch {
                await self.close()
            }
        }
        return channel
    }

    private func deliverDatagram(_ payload: Data) {
        if datagramWaiters.isEmpty {
            if datagrams.count < 32 { datagrams.append(payload) }
        } else {
            datagramWaiters.removeFirst().resume(returning: payload)
        }
    }
}

public actor QUICListener: ListeningLink {
    private let listener: NetworkListener<QUIC>
    private let limits: ResourceLimits
    private var boundPort: UInt16
    private var pending: [QUICLink] = []
    private var waiters: [CheckedContinuation<any MultiplexedLink, Error>] = []
    private var runner: Task<Void, Never>?
    private var stopped = false

    init(listener: NetworkListener<QUIC>, limits: ResourceLimits, port: UInt16) {
        self.listener = listener
        self.limits = limits
        self.boundPort = port
    }

    public static func listen(
        port: UInt16,
        identity: sec_identity_t,
        limits: ResourceLimits,
        advertise: NWListener.Service? = nil
    ) async throws -> QUICListener {
        let listener = try NetworkListener(using: QUICSecurity.parameters(identity: identity, limits: limits, port: port == 0 ? nil : port))
        if let advertise {
            listener.service = advertise
        }
        let accepted = QUICListener(listener: listener, limits: limits, port: port)
        try await accepted.arm()
        return accepted
    }

    public var port: UInt16 { boundPort }

    public func accept() async throws -> any MultiplexedLink {
        if !pending.isEmpty { return pending.removeFirst() }
        if stopped { throw P2PError.connectionClosed }
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<any MultiplexedLink, Error>) in
                if stopped {
                    continuation.resume(throwing: P2PError.cancelled)
                } else {
                    waiters.append(continuation)
                }
            }
        } onCancel: {
            Task { await self.stop() }
        }
    }

    public func stop() {
        guard !stopped else { return }
        stopped = true
        runner?.cancel()
        runner = nil
        let pendingWaiters = waiters
        waiters.removeAll()
        for waiter in pendingWaiters { waiter.resume(throwing: P2PError.cancelled) }
    }

    private func arm() async throws {
        boundPort = try await withCheckedThrowingContinuation { continuation in
            let gate = OSAllocatedUnfairLock(initialState: false)
            listener.onStateUpdate { listener, state in
                let resume = gate.withLock { (done: inout Bool) -> Bool in
                    guard !done else { return false }
                    switch state {
                    case .ready, .failed:
                        done = true
                        return true
                    default:
                        return false
                    }
                }
                guard resume else { return }
                switch state {
                case .ready:
                    continuation.resume(returning: listener.port?.rawValue ?? 0)
                case .failed(let error):
                    continuation.resume(throwing: error)
                default:
                    break
                }
            }
            runner = Task {
                do {
                    try await self.listener.run { connection in
                        await self.acceptConnection(connection)
                    }
                } catch {
                    await self.stop()
                }
            }
        }
    }

    private func acceptConnection(_ connection: NetworkConnection<QUIC>) async {
        do {
            let link = try await QUICLink.establish(connection, path: .lan)
            if waiters.isEmpty {
                pending.append(link)
            } else {
                waiters.removeFirst().resume(returning: link)
            }
        } catch {
            return
        }
    }
}

actor QUICMessageChannel: MessageChannel {
    private let stream: QUIC.Stream<QUICStream>
    private let sendable: Bool
    private let receivable: Bool
    private var leftover = Data()

    init(stream: QUIC.Stream<QUICStream>, sendable: Bool, receivable: Bool) {
        self.stream = stream
        self.sendable = sendable
        self.receivable = receivable
    }

    func send(_ data: Data) async throws {
        guard sendable else { throw P2PError.malformedMessage("this stream is receive-only") }
        var header = Data()
        var length = UInt32(data.count).bigEndian
        withUnsafeBytes(of: &length) { header.append(contentsOf: $0) }
        try await stream.send(header + data)
    }

    func receive() async throws -> Data {
        guard receivable else { throw P2PError.malformedMessage("this stream is send-only") }
        let header = try await read(4)
        let length = header.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        guard length < 16 * 1_024 * 1_024 else { throw P2PError.malformedMessage("stream frame too large") }
        if length == 0 { return Data() }
        return try await read(Int(length))
    }

    func close() async {
        try? await stream.send(Data(), endOfStream: true)
    }

    private func read(_ count: Int) async throws -> Data {
        while leftover.count < count {
            let message = try await stream.receive(exactly: min(count - leftover.count, 16 * 1024))
            leftover.append(message.content)
        }
        let data = leftover.prefix(count)
        leftover.removeFirst(count)
        return Data(data)
    }
}

private func waitUntilReady(_ connection: NetworkConnection<QUIC>, start: Bool) async throws {
    try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
        let gate = OSAllocatedUnfairLock(initialState: false)
        let finish: @Sendable (NetworkChannel<QUIC>.State) -> Void = { state in
            let resume = gate.withLock { (done: inout Bool) -> Bool in
                guard !done else { return false }
                switch state {
                case .ready, .failed:
                    done = true
                    return true
                default:
                    return false
                }
            }
            guard resume else { return }
            switch state {
            case .ready:
                continuation.resume()
            case .failed(let error):
                continuation.resume(throwing: error)
            default:
                break
            }
        }
        connection.onStateUpdate { _, state in
            finish(state)
        }
        if start, connection.state == .setup {
            _ = connection.start()
        }
        finish(connection.state)
    }
}
