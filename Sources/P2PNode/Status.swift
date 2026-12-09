import Foundation
import P2PCore

/// Why a session ended. `closed` is a local hang-up. Transport and handshake failures keep the `P2PError`.
public enum SessionEnd: Sendable, Equatable, CustomStringConvertible {
    case closed
    case error(P2PError)

    public var description: String {
        switch self {
        case .closed:
            return "closed"
        case .error(let error):
            return error.description
        }
    }
}

/// Last known relay circuit, as observed by the connector.
public enum RelayAvailability: Sendable, Equatable, CustomStringConvertible {
    case available(SocketAddress)
    case unavailable(P2PError)

    public var description: String {
        switch self {
        case .available(let address):
            return "available \(address)"
        case .unavailable(let error):
            return "unavailable \(error)"
        }
    }
}

/// Router mapping result. A sandbox that cannot multicast reports `skipped` rather than a traversal failure.
public enum PortMappingStatus: Sendable, Equatable, CustomStringConvertible {
    case unknown
    case mapped(SocketAddress, MappingMethod)
    case skipped(String)
    case failed(String)

    public var description: String {
        switch self {
        case .unknown:
            return "unknown"
        case .mapped(let address, let method):
            return "mapped \(address) \(method.rawValue)"
        case .skipped(let reason):
            return "skipped \(reason)"
        case .failed(let reason):
            return "failed \(reason)"
        }
    }
}

/// Connector state a Mac app can show without reading the system log.
public struct TransportStatus: Sendable, Equatable {
    public var portMapping: PortMappingStatus
    public var relay: RelayAvailability?
    public var localCandidates: [Candidate]

    public init(portMapping: PortMappingStatus, relay: RelayAvailability?, localCandidates: [Candidate]) {
        self.portMapping = portMapping
        self.relay = relay
        self.localCandidates = localCandidates
    }
}

/// One peer's path, address, and the last direct candidate that failed.
public struct PeerDiagnostics: Sendable, Equatable {
    public var path: PathKind?
    public var remoteAddress: SocketAddress?
    public var lastFailedCandidate: Candidate?
    public var reconnectAttempt: Int

    public init(
        path: PathKind?,
        remoteAddress: SocketAddress?,
        lastFailedCandidate: Candidate?,
        reconnectAttempt: Int
    ) {
        self.path = path
        self.remoteAddress = remoteAddress
        self.lastFailedCandidate = lastFailedCandidate
        self.reconnectAttempt = reconnectAttempt
    }
}
