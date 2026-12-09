import Foundation
import Network
import os
import P2PCore

/// UDP socket with port reuse so hole punching can send to many peers from one local port.
public actor SystemDatagramSocket: DatagramSocket {
    private let listener: NetworkListener<UDP>
    private var bound: SocketAddress
    private var inbox: [Datagram] = []
    private var waiters: [CheckedContinuation<Datagram, Error>] = []
    private var outbound: [SocketAddress: NetworkConnection<UDP>] = [:]
    private var runner: Task<Void, Never>?
    private var closed = false

    public static func bind(port: UInt16) async throws -> SystemDatagramSocket {
        let nwPort = port == 0 ? NWEndpoint.Port.any : (NWEndpoint.Port(rawValue: port) ?? .any)
        let parameters = NWParametersBuilder.parameters { UDP() }
            .localPort(nwPort)
            .localEndpointReuseAllowed(true)
            .peerToPeerIncluded(true)
        let listener = try NetworkListener(using: parameters)
        let socket = SystemDatagramSocket(listener: listener, bound: SocketAddress(host: "0.0.0.0", port: port))
        try await socket.arm()
        return socket
    }

    private init(listener: NetworkListener<UDP>, bound: SocketAddress) {
        self.listener = listener
        self.bound = bound
    }

    public func localAddress() async throws -> SocketAddress { bound }

    public func send(_ payload: Data, to destination: SocketAddress) async throws {
        if closed { throw P2PError.connectionClosed }
        let connection = try outbound(to: destination)
        try await connection.send(payload)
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

    public func close() {
        guard !closed else { return }
        closed = true
        runner?.cancel()
        cancelWaiters()
    }

    private func arm() async throws {
        bound.port = try await withCheckedThrowingContinuation { continuation in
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
                        await self.collect(connection, fallback: nil)
                    }
                } catch {
                    await self.close()
                }
            }
        }
    }

    private func collect(_ connection: NetworkConnection<UDP>, fallback: SocketAddress?) async {
        let source = Self.address(connection.remoteEndpoint) ?? fallback ?? SocketAddress(host: "0.0.0.0", port: 0)
        while !closed {
            do {
                let message = try await connection.receive()
                deliver(Datagram(source: source, payload: message.content))
            } catch {
                return
            }
        }
    }

    private func outbound(to destination: SocketAddress) throws -> NetworkConnection<UDP> {
        if let existing = outbound[destination] { return existing }
        guard let port = NWEndpoint.Port(rawValue: destination.port),
              let local = NWEndpoint.Port(rawValue: bound.port) else {
            throw P2PError.malformedMessage("port \(destination.port)")
        }
        let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(destination.host), port: port)
        let parameters = NWParametersBuilder.parameters { UDP() }
            .localPort(local)
            .localEndpointReuseAllowed(true)
            .peerToPeerIncluded(true)
        let connection = NetworkConnection(to: endpoint, using: parameters)
        outbound[destination] = connection
        Task { await self.collect(connection, fallback: destination) }
        return connection
    }

    private func deliver(_ datagram: Datagram) {
        if closed { return }
        if waiters.isEmpty {
            guard inbox.count < 32 else { return }
            inbox.append(datagram)
        } else {
            waiters.removeFirst().resume(returning: datagram)
        }
    }

    private func cancelWaiters() {
        let pending = waiters
        waiters.removeAll()
        for waiter in pending { waiter.resume(throwing: P2PError.connectionClosed) }
    }

    private static func address(_ endpoint: NWEndpoint?) -> SocketAddress? {
        guard let endpoint, case .hostPort(let host, let port) = endpoint else { return nil }
        let text: String
        switch host {
        case .ipv4(let address):
            text = address.debugDescription
        case .ipv6(let address):
            text = address.debugDescription
        case .name(let name, _):
            text = name
        @unknown default:
            text = host.debugDescription
        }
        return SocketAddress(host: text, port: port.rawValue)
    }
}
