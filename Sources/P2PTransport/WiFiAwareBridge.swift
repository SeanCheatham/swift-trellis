import Foundation
import Network
import P2PCore

/// Starts a Wi-Fi Aware publish and subscribe pair when the app declared `serviceName`.
/// Publisher connections are responders. Subscriber connections are initiators.
/// The service has to be in the app's Wi-Fi Aware configuration; an unknown name stays quiet.
public enum WiFiAwareBridge {
    public static func start(
        serviceName: String?,
        limits: ResourceLimits,
        responders: AsyncStream<any MultiplexedLink>.Continuation,
        initiators: AsyncStream<any MultiplexedLink>.Continuation
    ) {
        #if os(iOS)
        guard let serviceName else { return }
        WiFiAwareDriver.start(
            serviceName: serviceName,
            limits: limits,
            responders: responders,
            initiators: initiators
        )
        #else
        _ = (serviceName, limits, responders, initiators)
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
    ) {
        guard let publish = WAPublishableService.allServices[serviceName],
              let subscribe = WASubscribableService.allServices[serviceName] else { return }
        let seen = SeenDevices()
        Task {
            guard let identity = try? EphemeralTLSIdentity.make() else { return }
            let parameters = QUICSecurity.parameters(identity: identity, limits: limits, port: nil)
            await serve(publish: publish, parameters: parameters, responders: responders)
        }
        Task {
            await browse(subscribe: subscribe, limits: limits, seen: seen, initiators: initiators)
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
