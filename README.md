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

The nodes race a direct QUIC path (Bonjour on the local network, peer-to-peer Wi-Fi, a mapped or reflexive UDP port) with the relay. `listen` registers with the relay when one is configured, so the node can be dialed before it dials anyone. The relay stays end to end encrypted, exchanges a signed address record, and the session keeps trying to move to a direct path. A reflexive address is advertised only when repeated observations agree. Hole punching uses a shared token carried on the sealed control channel. The relay's reflector listens on UDP 3478 and answers IPv4 and IPv6. `p2p-demo simulate` runs that story in-process: a full-cone NAT upgrades, a symmetric NAT stays on the relay, and the relay does not see the plaintext. The demo browses and advertises on the local network unless you pass `--no-local-network`. Pass `--service-type` when an app advertises a Bonjour type other than `_trellis._udp`, and list that same string in `NSBonjourServices`.

## Package

App targets depend on the `SwiftTrellis` product and import `P2PNode`. That import includes identity, trust, discovery, and the node. It does not include the QUIC link types, the NAT lab, or the relay server. `P2PCloudKit` is an optional trust policy. `P2PLab`, `P2PRelayServer`, and `TrellisTesting` are separate products. App code uses `NodeIdentityFactory`, `SystemConnector`, and `P2PNode`.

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

let identity = try await NodeIdentityFactory.loadOrCreate(
    keychain: SystemKeychain(service: "com.example.chat.identity")
)
let connector = SystemConnector(
    identity: identity,
    relay: SocketAddress(host: "203.0.113.10", port: 4433),
    port: 0,
    serviceType: .trellis,
    browseLocalNetwork: true,
    advertiseLocalNetwork: true
)
let node = P2PNode(identity: identity, connector: connector)
await node.register(protocolID: "app.chat", as: Chat.self) { _, chat in
    print(chat.text)
}
await node.registerRequest(protocolID: "app.chat.echo") { _, body in
    body
}
try await node.listen()

// A configured relay is enough. Local-network discovery is opt-in.
let remote = try PeerID(hex: "<64-hex>")
let session = try await node.dial(remote, maintainConnection: true)
try await session.send(Chat(text: "hello"), protocolID: "app.chat", encoder: JSONEncoder())
await node.disconnect(remote)

for await event in await node.subscribe() {
    if case .discovered(let peer) = event {
        _ = try? await node.dial(peer)
    }
}
```

`subscribe()` is the event stream. Each caller gets its own buffer of the newest 64 events, and the stream finishes at `shutdown()`. On macOS, `SystemConnector` observes sleep and wake. Call `handle(_:)` for background and foreground, or when the app has its own sleep signal. After `connected`, use `session(for:)`, `connectedPeers()`, `peerIdentity(_:)`, `diagnostics(for:)`, and `transportStatus()`. `disconnect` hangs up without redialing. `maintainConnection` is what schedules the reconnect and emits `.reconnecting`.

A handshake that fails, including trust rejection, is `.handshakeFailed`. Pass `admission` to `P2PNode` when the app must accept a peer before the session is usable. Candidates and peer exchange are published only after admission. The default trust, `AllowAuthenticatedPeers`, is connect-only. `InviteOnlyPolicy`, a confirmed `TrustOnFirstUsePolicy`, and CloudKit records are the introduced peers that can hold routing slots. `TrustAssessment.unrestricted` is the explicit opt-out of those caps.

`paths` defaults to `AllowDirectPaths`. After admission the node publishes its direct candidates, and a relay session moves onto a LAN, reflexive, or punched path. That hands the peer an IP. Pass `RelayOnlyPaths` to skip publication, upgrade, and hole punching except for peers the app names. Before the handshake the assessment is `.unverified`, so this dials the relay and leaves the session there until the peer reaches the tier. The closure form names peers by id.

```swift
let node = P2PNode(
    identity: identity,
    connector: connector,
    paths: RelayOnlyPaths(minimumTier: .routing)
)
```

`EpochChain` and `TrustTierCriteria` are part of `P2PNode`. A trust policy can score `EpochChain.activeStreak` and return `TrustAssessment(tier: .routing, introduced: true)` without importing CloudKit. `AllowAuthenticatedPeers` stays connect-only, so the mesh still does not grow past peers the app introduces. `P2PCloudKit` remains the stricter policy: the key is bound to an iCloud account, and peering still gives that account at most two routing slots.

`register` is the control channel and accepts Codable values or raw `Data`. Payloads larger than `ResourceLimits.maxControlBytes` are rejected with the protocol id in the error; use `openStream` for those. `send` takes the app's `JSONEncoder`. `registerRequest` answers `session.request`. A protocol id or datagram with no handler emits `.unhandled`.

Share `ContactCard.text()` instead of a bare PeerID. `issueContact` signs this node's card. `dial(_:)` and `ingestContact` verify it, remember the display name, and install a live address record. `SystemKeychain` takes the app's service name and an optional keychain access group.

Local network browse and advertise default to off. Turn both on only when the app wants Bonjour, and add `NSLocalNetworkUsageDescription` plus an `NSBonjourServices` entry for the service type (`_trellis._udp` for `.trellis`). Pass `wifiAwareService` with a name present in the app's Wi-Fi Aware services (`WAPublishableService.allServices` and `WASubscribableService.allServices`); any other name stays inactive, as does macOS. Pass `relays` for a backup after the primary. With `reflect` left nil, reflexive probes use the relay host on UDP 3478. `transportStatus().portMapping` is `.skipped` when a sandbox cannot map a port.

CloudKit trust is optional. Add the `P2PCloudKit` product and import it. Register this device, then use this initializer in place of the `P2PNode` line above.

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

`LocalEpochChain.proof` makes the next epoch step. Pass that step to `trust.noteEpochProof`. The same step verifies under `EpochChain` for a policy that does not use CloudKit.

`swift run TrellisApp` opens a small macOS window with the same listen and dial actions.
