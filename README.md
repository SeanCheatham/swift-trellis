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

## In an app

```swift
let identity = try await NodeIdentityFactory.loadOrCreate(keychain: SystemKeychain())
let connector = SystemConnector(
    identity: identity,
    relay: SocketAddress(host: "203.0.113.10", port: 4433),
    port: 9443,
    serviceType: .trellis
)
let node = P2PNode(identity: identity, connector: connector)
await node.register(protocolID: "app.chat", as: Chat.self) { peer, chat in
    guard let session = await node.session(for: peer) else { return }
    try? await session.send(Chat(text: "ack"), protocolID: "app.chat")
}
try await node.listen()
for await event in await node.events {
    if case .discovered(let peer) = event {
        _ = try? await node.dial(peer)
    }
}
```

`session(for:)`, `connectedPeers()`, and `peerIdentity(_:)` are the handles a UI needs after a connection arrives. `listen` advertises the node and reserves a relay circuit when a relay was passed in, so a second device can dial the discovered PeerID with no manual address. `subscribe()` is a second event stream when `events` already has a consumer. `registerStream` and `session.openStream` carry a protocol as raw bytes on its own stream; `register` still accepts Codable values or raw `Data` on the original control channel. The app's `Info.plist` needs `NSLocalNetworkUsageDescription` and an `NSBonjourServices` entry for the service type passed to `SystemConnector`. Pass `wifiAwareService` when the app has a Wi-Fi Aware service configured, and `relays` when a backup relay should be tried after the primary. CloudKit trust stays optional: `CloudKitIdentityPolicy` plus `LocalEpochChain` cover account binding and epoch proofs, and `P2PCloudKit` is a separate product.

`swift run TrellisApp` opens a small macOS window with the same listen and dial actions.
