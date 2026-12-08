import Foundation
import Network
import P2PCore

public struct DiscoveredPeer: Sendable, Equatable {
    public var peer: PeerID
    public var candidates: [Candidate]

    public init(peer: PeerID, candidates: [Candidate]) {
        self.peer = peer
        self.candidates = candidates
    }
}

public struct PeerAdvertisement: Codable, Sendable, Equatable {
    public var peer: PeerID
    public var candidates: [Candidate]

    public init(peer: PeerID, candidates: [Candidate]) {
        self.peer = peer
        self.candidates = candidates
    }
}

public struct PeerExchange: Codable, Sendable, Equatable {
    public var peers: [PeerAdvertisement]

    public init(peers: [PeerAdvertisement]) {
        self.peers = peers
    }
}

/// Bonjour advertisement and browse, including Apple peer-to-peer Wi-Fi.
/// The full PeerID is carried in the TXT record because a service instance name is limited to 63 bytes.
public actor BonjourDiscovery {
    public private(set) var peers: [PeerID: DiscoveredPeer] = [:]
    private var browser: NWBrowser?
    private var listener: NWListener?
    private let updatesContinuation: AsyncStream<DiscoveredPeer>.Continuation
    public let updates: AsyncStream<DiscoveredPeer>

    public init() {
        let pair = AsyncStream.makeStream(of: DiscoveredPeer.self, bufferingPolicy: .bufferingNewest(32))
        self.updates = pair.stream
        self.updatesContinuation = pair.continuation
    }

    public func start(peer: PeerID, port: UInt16) throws {
        let parameters = NWParameters()
        parameters.includePeerToPeer = true
        let browser = NWBrowser(for: .bonjourWithTXTRecord(type: ProtocolVersion.bonjourType, domain: nil), using: parameters)
        browser.browseResultsChangedHandler = { [weak self] results, _ in
            let found = results.compactMap(Self.interpret)
            guard let self else { return }
            Task { await self.ingest(found) }
        }
        browser.start(queue: .global())
        self.browser = browser
        try advertise(peer: peer, port: port)
    }

    public func stop() {
        browser?.cancel()
        listener?.cancel()
        browser = nil
        listener = nil
        updatesContinuation.finish()
    }

    private func advertise(peer: PeerID, port: UInt16) throws {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else {
            throw P2PError.malformedMessage("port \(port)")
        }
        let parameters = NWParameters.udp
        parameters.includePeerToPeer = true
        let listener = try NWListener(using: parameters, on: nwPort)
        let instance = String(peer.hex.prefix(12))
        listener.service = NWListener.Service(
            name: instance,
            type: ProtocolVersion.bonjourType,
            txtRecord: NWTXTRecord(["id": peer.hex, "port": String(port)])
        )
        listener.newConnectionHandler = { connection in
            connection.cancel()
        }
        listener.start(queue: .global())
        self.listener = listener
    }

    private func ingest(_ found: [DiscoveredPeer]) {
        for peer in found {
            peers[peer.peer] = peer
            updatesContinuation.yield(peer)
        }
    }

    nonisolated static func interpret(_ result: NWBrowser.Result) -> DiscoveredPeer? {
        guard case .bonjour(let record) = result.metadata,
              let hex = record["id"],
              let peer = try? PeerID(hex: hex) else {
            return nil
        }
        let serviceName: String?
        if case .service(let name, _, _, _) = result.endpoint {
            serviceName = name
        } else {
            serviceName = nil
        }
        let port = record["port"].flatMap(UInt16.init)
        let address = port.map { SocketAddress(host: serviceName ?? peer.hex, port: $0) }
        let usesPeerToPeerWiFi = result.interfaces.contains { interface in
            interface.type == .other || interface.name.lowercased().contains("awdl")
        }
        var candidates: [Candidate] = []
        if usesPeerToPeerWiFi {
            candidates.append(Candidate(path: .peerToPeerWiFi, address: address, serviceName: serviceName))
        }
        candidates.append(Candidate(path: .lan, address: address, serviceName: serviceName))
        return DiscoveredPeer(peer: peer, candidates: candidates)
    }
}

#if os(iOS)
import WiFiAware

/// Wi-Fi Aware services come from the app's configured NAN services.
/// When the name is not configured, discovery stays quiet instead of inventing a service.
public enum WiFiAwareDiscovery {
    public static func publishableService(named name: String) -> String? {
        WAPublishableService.allServices[name]?.name
    }

    public static func subscribableService(named name: String) -> String? {
        WASubscribableService.allServices[name]?.name
    }

    public static func browser(serviceName: String) -> NetworkBrowser<WASubscriberBrowser>? {
        guard let service = WASubscribableService.allServices[serviceName] else { return nil }
        let provider = WASubscriberBrowser.wifiAware(.connecting(to: .allPairedDevices, from: service))
        return NetworkBrowser(for: provider)
    }
}
#endif
