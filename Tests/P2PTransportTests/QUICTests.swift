import Foundation
import P2PCore
import P2PCrypto
import P2PTransport
import Testing

@Test func quicLoopbackNegotiatesHybridGroupAndDeliversAMessage() async throws {
    let serverIdentity = try SoftwareNodeIdentity(hybridP256: false)
    let clientIdentity = try SoftwareNodeIdentity(hybridP256: false)
    let listener = try await QUICListener.listen(port: 0, identity: try EphemeralTLSIdentity.make(), limits: .default)
    let port = await listener.port
    let accepted = Task { try await listener.accept() }
    let client = try await QUICLink.connect(
        to: SocketAddress(host: "127.0.0.1", port: port),
        identity: try EphemeralTLSIdentity.make(),
        limits: .default
    )
    let server = try await accepted.value
    let clientNegotiation = await client.negotiation()
    let serverNegotiation = await server.negotiation()
    try HybridTransportPolicy.validate(clientNegotiation)
    try HybridTransportPolicy.validate(serverNegotiation)
    if case .quicTLS13(let group, let version, let suite) = clientNegotiation.kind {
        #expect(group == HybridTransportPolicy.requiredGroup)
        #expect(version == HybridTransportPolicy.tls13)
        #expect(HybridTransportPolicy.aeadSuites.contains(suite))
    } else {
        Issue.record("QUIC link did not report a TLS 1.3 negotiation")
    }

    async let clientSession = session(client, identity: clientIdentity, role: .initiator)
    async let serverSession = session(server, identity: serverIdentity, role: .responder)
    let outbound = try await clientSession
    let inbound = try await serverSession
    try await outbound.send(Data("quic-pong".utf8))
    #expect(try await inbound.receive() == Data("quic-pong".utf8))
    await listener.stop()
}

private func session(_ link: any MultiplexedLink, identity: SoftwareNodeIdentity, role: DirectionRole) async throws -> SealedChannel {
    let raw: any MessageChannel
    if role == .initiator {
        raw = try await link.openStream(.bidirectional)
    } else {
        raw = try await link.nextInbound().channel
    }
    let result = try await Handshaker(
        identity: identity,
        channelBinding: try await link.channelBinding()
    ).run(over: raw, role: role)
    return SealedChannel(
        raw: raw,
        sendKey: role.sendKey(result.keys),
        receiveKey: role.receiveKey(result.keys)
    )
}
