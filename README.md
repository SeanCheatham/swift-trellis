# SwiftTrellis

Swift package for post-quantum peer-to-peer networking on macOS 26 and iOS 26. Identities use Secure Enclave ML-DSA-65 and ML-KEM-768 when the enclave is available, and CryptoKit otherwise. QUIC connections must negotiate TLS 1.3 with `X25519MLKEM768`. A separate ML-DSA handshake binds each PeerID to that key. There is no classical or unauthenticated fallback.

## Two devices on different networks

On a reachable host:

```sh
swift run p2p-relay serve --host 0.0.0.0 --quic-port 4433 --reflect-port 3478
```

On each Apple device:

```sh
swift run p2p-demo identity --identity-file .trellis-identity
swift run p2p-demo listen --port 9443 --relay-host <relay-host> --relay-port 4433 --identity-file .trellis-identity
```

From the other device, using the printed PeerID:

```sh
swift run p2p-demo dial --peer <64-hex> --relay-host <relay-host> --relay-port 4433 --message hello --identity-file .trellis-identity
```

The nodes race a direct QUIC path (Bonjour on the local network, peer-to-peer Wi-Fi, a mapped or reflexive UDP port) with the relay. `listen` registers with the relay when one is configured, so the node can be dialed before it dials anyone. The relay stays end to end encrypted, exchanges a signed address record, and the session keeps trying to move to a direct path. A reflexive address is advertised only when repeated observations agree. Hole punching uses a shared token carried on the sealed control channel. The relay's reflector listens on UDP 3478 and answers IPv4 and IPv6. `p2p-demo simulate` runs that story in-process: a full-cone NAT upgrades, a symmetric NAT stays on the relay, and the relay does not see the plaintext. Pass `--service-type` when an app advertises a Bonjour type other than `_trellis._udp`, and list that same string in `NSBonjourServices`.

## Package

App targets depend on the `SwiftTrellis` product and import `P2PNode`. `P2PCloudKit` is an optional second product. `P2PCore`, `P2PCrypto`, `P2PTransport`, `P2PTraversal`, and `P2PDiscovery` are the layers under `P2PNode`. App code uses `NodeIdentityFactory`, `SystemConnector`, and `P2PNode`.

```swift
.product(name: "SwiftTrellis", package: "SwiftTrellis")
```

```swift
import P2PNode
```

## In an app

```swift
import P2PNode

struct Chat: Codable, Sendable {
    var text: String
}

let identity = try await NodeIdentityFactory.loadOrCreate(keychain: SystemKeychain())
let connector = SystemConnector(
    identity: identity,
    relay: SocketAddress(host: "203.0.113.10", port: 4433),
    port: 9443,
    serviceType: .trellis
)
let node = P2PNode(identity: identity, connector: connector)
await node.register(protocolID: "app.chat", as: Chat.self) { _, chat in
    print(chat.text)
}
try await node.listen()

// A configured relay is enough. Discovery is not required.
let remote = try PeerID(hex: "<64-hex>")
let session = try await node.dial(remote)
try await session.send(Chat(text: "hello"), protocolID: "app.chat")

for await event in await node.events {
    if case .discovered(let peer) = event {
        _ = try? await node.dial(peer)
    }
}
```

`events` has one consumer and keeps the newest 64. Call `subscribe()` for another reader. The loop ends at `shutdown()`. Forward background and wake with `handle(_:)`. After `connected`, use `session(for:)`, `connectedPeers()`, and `peerIdentity(_:)`.

`register` is the control channel and accepts Codable values or raw `Data`. `registerStream` and `session.openStream` carry a protocol on its own stream. `session.request` needs that stream handler to write one `CorrelatedMessage` back.

The app's `Info.plist` needs `NSLocalNetworkUsageDescription` and an `NSBonjourServices` entry for the service type passed to `SystemConnector` (`_trellis._udp` for `.trellis`). Pass `wifiAwareService` with a name present in the app's Wi-Fi Aware services (`WAPublishableService.allServices` and `WASubscribableService.allServices`); any other name stays inactive, as does macOS. Pass `relays` for a backup after the primary. With `reflect` left nil, reflexive probes use the relay host on UDP 3478.

CloudKit trust is optional. Add the `P2PCloudKit` product and import it. Register this device, then use this initializer in place of the `P2PNode` line above. The default trust, with no CloudKit product, is `AllowAuthenticatedPeers`.

```swift
import P2PCloudKit

let configuration = try CloudKitTrustConfiguration()
let trust = CloudKitIdentityPolicy(
    store: CloudKitPeerIdentityStore(configuration: configuration),
    cache: try SignedIdentityCache(signer: identity),
    configuration: configuration
)
_ = try await trust.register(identity.publicIdentity)
let node = P2PNode(identity: identity, connector: connector, trust: trust)
```

`LocalEpochChain.proof` makes the next epoch step. Pass that step to `trust.noteEpochProof`.

`swift run TrellisApp` opens a small macOS window with the same listen and dial actions.
