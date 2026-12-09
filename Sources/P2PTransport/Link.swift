import CryptoKit
import Foundation
import P2PCore
import P2PCrypto

public struct InboundStream: Sendable {
    public let id: UInt64
    public let direction: StreamDirection
    public let channel: any MessageChannel

    public init(id: UInt64, direction: StreamDirection, channel: any MessageChannel) {
        self.id = id
        self.direction = direction
        self.channel = channel
    }
}

public struct PathObservation: Sendable, Equatable {
    public var kind: PathKind
    public var interfaceName: String?
    public var isViable: Bool

    public init(kind: PathKind, interfaceName: String? = nil, isViable: Bool = true) {
        self.kind = kind
        self.interfaceName = interfaceName
        self.isViable = isViable
    }
}

public protocol MultiplexedLink: Sendable {
    func negotiation() async -> TransportNegotiation
    func channelBinding() async throws -> Data
    func path() async -> PathObservation
    func openStream(_ direction: StreamDirection) async throws -> any MessageChannel
    func nextInbound() async throws -> InboundStream
    func sendDatagram(_ payload: Data) async throws
    func receiveDatagram() async throws -> Data
    func remoteAddress() async -> SocketAddress?
    func close() async
}

extension MultiplexedLink {
    public func remoteAddress() async -> SocketAddress? { nil }
}

public protocol ListeningLink: Sendable {
    var port: UInt16 { get async }
    func accept() async throws -> any MultiplexedLink
    func stop() async
}

/// Bounded message queue. `send` waits when the unread backlog exceeds `capacity`.
public actor MessagePipe: MessageChannel {
    private var inbox: [Data] = []
    private var buffered = 0
    private let capacity: Int
    private var readers: [CheckedContinuation<Data, Error>] = []
    private var writers: [CheckedContinuation<Void, Error>] = []
    private var closed = false

    public init(capacity: Int) {
        self.capacity = max(capacity, 1)
    }

    public func send(_ data: Data) async throws {
        while !closed && readers.isEmpty && buffered + data.count > capacity {
            try await withCheckedThrowingContinuation { writers.append($0) }
        }
        if closed { throw P2PError.connectionClosed }
        if !readers.isEmpty {
            readers.removeFirst().resume(returning: data)
            return
        }
        inbox.append(data)
        buffered += data.count
    }

    public func receive() async throws -> Data {
        if !inbox.isEmpty {
            let data = inbox.removeFirst()
            buffered -= data.count
            if !writers.isEmpty {
                writers.removeFirst().resume()
            }
            return data
        }
        if closed { throw P2PError.connectionClosed }
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data, Error>) in
                if closed {
                    continuation.resume(throwing: P2PError.connectionClosed)
                } else {
                    readers.append(continuation)
                }
            }
        } onCancel: {
            Task { await self.cancelReaders() }
        }
    }

    public func close() {
        guard !closed else { return }
        closed = true
        cancelReaders(P2PError.connectionClosed)
        let pendingWriters = writers
        writers.removeAll()
        for writer in pendingWriters {
            writer.resume(throwing: P2PError.connectionClosed)
        }
    }

    private func cancelReaders(_ error: Error = CancellationError()) {
        let pendingReaders = readers
        readers.removeAll()
        for reader in pendingReaders {
            reader.resume(throwing: error)
        }
    }

    public var backlog: Int { buffered }
}

/// AES-GCM wrapper around a message pipe. Counters are per direction and never reused.
public actor SealedChannel: MessageChannel {
    private let raw: any MessageChannel
    private let sendKey: SymmetricKey
    private let receiveKey: SymmetricKey
    private var sendCounter: UInt64 = 0
    private var receiveCounter: UInt64 = 0

    public init(raw: any MessageChannel, sendKey: SymmetricKey, receiveKey: SymmetricKey) {
        self.raw = raw
        self.sendKey = sendKey
        self.receiveKey = receiveKey
    }

    public func send(_ data: Data) async throws {
        let record = try RecordBox.seal(data, key: sendKey, counter: sendCounter)
        sendCounter += 1
        try await raw.send(record)
    }

    public func receive() async throws -> Data {
        let record = try await raw.receive()
        let plain = try RecordBox.open(record, key: receiveKey, expectedCounter: receiveCounter)
        receiveCounter += 1
        return plain
    }

    public func close() async {
        await raw.close()
    }
}
