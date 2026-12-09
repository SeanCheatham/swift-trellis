import Foundation
import Network
import P2PCore

public struct WiFiAwareSession: Sendable {
    private let stopHandler: @Sendable () -> Void

    public init(stopHandler: @escaping @Sendable () -> Void = {}) {
        self.stopHandler = stopHandler
    }

    public func stop() { stopHandler() }

    public static let inactive = WiFiAwareSession()
}

/// Starts a Wi-Fi Aware publish and subscribe pair on iOS when `serviceName` is declared.
/// Publisher connections are responders. Subscriber connections are initiators.
/// The name has to be in both `WAPublishableService.allServices` and `WASubscribableService.allServices`.
/// Nil, an unknown name, and macOS return `WiFiAwareSession.inactive`.
public enum WiFiAwareBridge {
    public static func start(
        serviceName: String?,
        limits: ResourceLimits,
        responders: AsyncStream<any MultiplexedLink>.Continuation,
        initiators: AsyncStream<any MultiplexedLink>.Continuation
    ) -> WiFiAwareSession {
        #if os(iOS)
        guard let serviceName else { return .inactive }
        return WiFiAwareDriver.start(
            serviceName: serviceName,
            limits: limits,
            responders: responders,
            initiators: initiators
        )
        #else
        _ = (serviceName, limits, responders, initiators)
        return .inactive
        #endif
    }
}

#if os(iOS)
import WiFiAware

private enum WiFiAwareDriver {
    static func start(
        serviceName: String,
        limits: ResourceLimits,
        responders: AsyncStream<any MultiplexedLink>.Continuation,
        initiators: AsyncStream<any MultiplexedLink>.Continuation
    ) -> WiFiAwareSession {
        guard let publish = WAPublishableService.allServices[serviceName],
              let subscribe = WASubscribableService.allServices[serviceName] else { return .inactive }
        let seen = SeenDevices()
        let box = TaskBox()
        let publishTask = Task {
            guard let identity = try? EphemeralTLSIdentity.make() else { return }
            let parameters = QUICSecurity.parameters(identity: identity, limits: limits, port: nil)
            await serve(publish: publish, parameters: parameters, responders: responders)
        }
        let browseTask = Task {
            await browse(subscribe: subscribe, limits: limits, seen: seen, initiators: initiators)
        }
        box.store([publishTask, browseTask])
        return WiFiAwareSession {
            box.cancel()
        }
    }

    private static func serve(
        publish: WAPublishableService,
        parameters: NWParametersBuilder<QUIC>,
        responders: AsyncStream<any MultiplexedLink>.Continuation
    ) async {
        guard let listener = try? NetworkListener(
            for: .wifiAware(.connecting(to: publish, from: .allPairedDevices)),
            using: parameters
        ) else { return }
        do {
            try await listener.run { connection in
                guard let link = try? await QUICLink.establish(connection, path: .wifiAware) else { return }
                responders.yield(link)
            }
        } catch {
            return
        }
    }

    private static func browse(
        subscribe: WASubscribableService,
        limits: ResourceLimits,
        seen: SeenDevices,
        initiators: AsyncStream<any MultiplexedLink>.Continuation
    ) async {
        let browser = NetworkBrowser(for: .wifiAware(.connecting(to: .allPairedDevices, from: subscribe)))
        do {
            try await browser.run { endpoints in
                for endpoint in endpoints {
                    let id = endpoint.device.id
                    guard await seen.claim(id) else { continue }
                    Task {
                        do {
                            let identity = try EphemeralTLSIdentity.make()
                            let parameters = QUICSecurity.parameters(identity: identity, limits: limits, port: nil)
                            let connection = NetworkConnection(to: endpoint, using: parameters)
                            let link = try await QUICLink.establish(connection, path: .wifiAware)
                            initiators.yield(link)
                        } catch {
                            await seen.forget(id)
                        }
                    }
                }
            }
        } catch {
            return
        }
    }
}

private final class TaskBox: @unchecked Sendable {
    private var tasks: [Task<Void, Never>] = []

    func store(_ tasks: [Task<Void, Never>]) { self.tasks = tasks }

    func cancel() {
        for task in tasks { task.cancel() }
        tasks.removeAll()
    }
}

private actor SeenDevices {
    private var ids = Set<UInt64>()

    func claim(_ id: UInt64) -> Bool {
        if ids.contains(id) { return false }
        ids.insert(id)
        return true
    }

    func forget(_ id: UInt64) { ids.remove(id) }
}
#endif
