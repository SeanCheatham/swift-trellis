import CryptoKit
import Foundation
import P2PCore
import P2PCrypto

/// Multiplexes streams and datagrams over a pair of reliable message pipes.
/// Used for in-process tests and for the end-to-end relay circuit, where QUIC to the
/// relay only protects the hop and this framing carries the authenticated session.
public actor FramedLink: MultiplexedLink {
    private let outbound: any MessageChannel
    private let inbound: any MessageChannel
    private let limits: ResourceLimits
    private let negotiationValue: TransportNegotiation
    private let binding: Data
    private let pathValue: PathObservation
    private var streams: [UInt32: MessagePipe] = [:]
    private var inboundWaiters: [CheckedContinuation<InboundStream, Error>] = []
    private var pendingInbound: [InboundStream] = []
    private var datagrams: [Data] = []
    private var datagramWaiters: [CheckedContinuation<Data, Error>] = []
    private var nextStreamID: UInt32
    private var openStreams = 0
    private var closed = false
    private var reader: Task<Void, Never>?

    public init(
        outbound: any MessageChannel,
        inbound: any MessageChannel,
        limits: ResourceLimits,
        negotiation: TransportNegotiation,
        binding: Data,
        path: PathObservation,
        oddStreamIDs: Bool
    ) {
        self.outbound = outbound
        self.inbound = inbound
        self.limits = limits
        self.negotiationValue = negotiation
        self.binding = binding.count == 32 ? binding : Data(SHA256.hash(data: binding))
        self.pathValue = path
        self.nextStreamID = oddStreamIDs ? 1 : 2
    }

    public func start() {
        guard reader == nil else { return }
        reader = Task { await self.readLoop() }
    }

    public static func pair(
        limits: ResourceLimits = .default,
        binding: Data = SystemRandom.bytes(32),
        negotiation: TransportNegotiation = TransportNegotiation(kind: .applicationLayerOnly),
        path: PathKind = .inProcess
    ) -> (FramedLink, FramedLink) {
        let capacity = limits.maxPendingBytesPerStream
        let leftToRight = MessagePipe(capacity: capacity)
        let rightToLeft = MessagePipe(capacity: capacity)
        let observation = PathObservation(kind: path)
        let left = FramedLink(
            outbound: leftToRight,
            inbound: rightToLeft,
            limits: limits,
            negotiation: negotiation,
            binding: binding,
            path: observation,
            oddStreamIDs: true
        )
        let right = FramedLink(
            outbound: rightToLeft,
            inbound: leftToRight,
            limits: limits,
            negotiation: negotiation,
            binding: binding,
            path: observation,
            oddStreamIDs: false
        )
        Task { await left.start() }
        Task { await right.start() }
        return (left, right)
    }

    /// Frames a single full-duplex channel, such as a relay circuit or one QUIC stream.
    public static func duplex(
        _ channel: any MessageChannel,
        limits: ResourceLimits = .default,
        binding: Data,
        negotiation: TransportNegotiation = TransportNegotiation(kind: .applicationLayerOnly),
        path: PathKind = .relay,
        oddStreamIDs: Bool
    ) -> FramedLink {
        let link = FramedLink(
            outbound: channel,
            inbound: channel,
            limits: limits,
            negotiation: negotiation,
            binding: binding,
            path: PathObservation(kind: path),
            oddStreamIDs: oddStreamIDs
        )
        Task { await link.start() }
        return link
    }

    public func negotiation() -> TransportNegotiation { negotiationValue }
    public func channelBinding() throws -> Data { binding }
    public func path() -> PathObservation { pathValue }

    public func openStream(_ direction: StreamDirection) async throws -> any MessageChannel {
        if closed { throw P2PError.connectionClosed }
        guard openStreams < limits.maxStreamsPerConnection else {
            throw P2PError.resourceLimit("stream limit \(limits.maxStreamsPerConnection)")
        }
        let id = nextStreamID
        nextStreamID += 2
        openStreams += 1
        let incoming = MessagePipe(capacity: limits.maxPendingBytesPerStream)
        streams[id] = incoming
        var flags = FrameFlags()
        if direction == .unidirectional { flags.insert(.unidirectional) }
        try await sendFrame(Frame(type: .streamOpen, flags: flags, streamID: id))
        return StreamChannel(
            link: self,
            id: id,
            incoming: incoming,
            canSend: true,
            canReceive: direction == .bidirectional
        )
    }

    public func nextInbound() async throws -> InboundStream {
        if !pendingInbound.isEmpty { return pendingInbound.removeFirst() }
        if closed { throw P2PError.connectionClosed }
        return try await withCheckedThrowingContinuation { inboundWaiters.append($0) }
    }

    public func sendDatagram(_ payload: Data) async throws {
        guard payload.count <= limits.maxDatagramBytes else {
            throw P2PError.resourceLimit("datagram exceeds \(limits.maxDatagramBytes) bytes")
        }
        try await sendFrame(Frame(type: .datagram, payload: payload))
    }

    public func receiveDatagram() async throws -> Data {
        if !datagrams.isEmpty { return datagrams.removeFirst() }
        if closed { throw P2PError.connectionClosed }
        return try await withCheckedThrowingContinuation { datagramWaiters.append($0) }
    }

    public func close() async {
        guard !closed else { return }
        closed = true
        reader?.cancel()
        await outbound.close()
        await inbound.close()
        for pipe in streams.values { await pipe.close() }
        let waiters = inboundWaiters
        inboundWaiters.removeAll()
        for waiter in waiters { waiter.resume(throwing: P2PError.connectionClosed) }
        let dgramWaiters = datagramWaiters
        datagramWaiters.removeAll()
        for waiter in dgramWaiters { waiter.resume(throwing: P2PError.connectionClosed) }
    }

    func sendFrame(_ frame: Frame) async throws {
        if closed { throw P2PError.connectionClosed }
        try await outbound.send(frame.encode())
    }

    private func readLoop() async {
        while !closed {
            do {
                let bytes = try await inbound.receive()
                let frame = try Frame.decode(bytes)
                try await route(frame)
            } catch {
                await close()
                return
            }
        }
    }

    private func route(_ frame: Frame) async throws {
        switch frame.type {
        case .streamOpen:
            guard openStreams < limits.maxStreamsPerConnection else {
                throw P2PError.resourceLimit("inbound stream limit")
            }
            openStreams += 1
            let incoming = MessagePipe(capacity: limits.maxPendingBytesPerStream)
            streams[frame.streamID] = incoming
            let unidirectional = frame.flags.contains(.unidirectional)
            let channel = StreamChannel(
                link: self,
                id: frame.streamID,
                incoming: incoming,
                canSend: !unidirectional,
                canReceive: true
            )
            let inbound = InboundStream(
                id: UInt64(frame.streamID),
                direction: unidirectional ? .unidirectional : .bidirectional,
                channel: channel
            )
            if inboundWaiters.isEmpty {
                pendingInbound.append(inbound)
            } else {
                inboundWaiters.removeFirst().resume(returning: inbound)
            }
        case .streamData:
            guard let pipe = streams[frame.streamID] else {
                throw P2PError.malformedMessage("data for unknown stream \(frame.streamID)")
            }
            try await pipe.send(frame.payload)
            if frame.flags.contains(.fin) { await pipe.close() }
        case .streamReset:
            if let pipe = streams.removeValue(forKey: frame.streamID) {
                await pipe.close()
                openStreams = max(0, openStreams - 1)
            }
        case .datagram:
            if datagramWaiters.isEmpty {
                if datagrams.count < 32 { datagrams.append(frame.payload) }
            } else {
                datagramWaiters.removeFirst().resume(returning: frame.payload)
            }
        case .close:
            await close()
        case .handshake, .windowUpdate, .ping:
            break
        }
    }
}

final class StreamChannel: MessageChannel, @unchecked Sendable {
    private let link: FramedLink
    private let id: UInt32
    private let incoming: MessagePipe
    private let canSend: Bool
    private let canReceive: Bool

    init(link: FramedLink, id: UInt32, incoming: MessagePipe, canSend: Bool, canReceive: Bool) {
        self.link = link
        self.id = id
        self.incoming = incoming
        self.canSend = canSend
        self.canReceive = canReceive
    }

    func send(_ data: Data) async throws {
        guard canSend else { throw P2PError.malformedMessage("this stream is receive-only") }
        try await link.sendFrame(Frame(type: .streamData, streamID: id, payload: data))
    }

    func receive() async throws -> Data {
        guard canReceive else { throw P2PError.malformedMessage("this stream is send-only") }
        return try await incoming.receive()
    }

    func close() async {
        await incoming.close()
        try? await link.sendFrame(Frame(type: .streamReset, streamID: id))
    }
}
