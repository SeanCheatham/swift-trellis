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

The nodes try a direct QUIC path first (LAN, peer-to-peer Wi-Fi, a mapped or reflexive UDP port). If that fails they use the relay, keep the payload encrypted end to end, and keep trying to move back to a direct path. `p2p-demo simulate` runs that story in-process: a full-cone NAT upgrades, a symmetric NAT stays on the relay, and the relay does not see the plaintext.

`swift run TrellisApp` opens a small macOS window with the same listen and dial actions.
