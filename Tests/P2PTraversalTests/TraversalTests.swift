import Foundation
import P2PCore
import P2PCrypto
import P2PLab
import P2PRelayServer
import P2PTransport
import P2PTraversal
import Testing

@Test func natPMPAndPCPCodecsRoundTrip() throws {
    let request = NATMappingCodec.natPMPRequest(internalPort: 9000, externalPort: 9000, lifetime: 120)
    #expect(request.count == 12)
    #expect(request[request.startIndex] == 0)
    #expect(request[request.startIndex + 1] == 1)

    var response = ByteWriter()
    response.u8(0)
    response.u8(129)
    response.u16(0)
    response.u32(10)
    response.u16(9000)
    response.u16(41000)
    response.u32(120)
    let parsed = try NATMappingCodec.parseNATPMPResponse(response.data)
    #expect(parsed.internalPort == 9000)
    #expect(parsed.externalPort == 41000)
    #expect(parsed.lifetime == 120)

    let pcp = NATMappingCodec.pcpMapRequest(
        clientIPv4: 0x0A000002,
        internalPort: 9000,
        suggestedExternal: 9000,
        lifetime: 60,
        nonce: Data(repeating: 7, count: 12)
    )
    #expect(pcp[pcp.startIndex] == 2)
    #expect(pcp[pcp.startIndex + 1] == 1)
    let pcpResponse = try NATMappingCodec.parsePCPMapResponse(NATMappingCodec.pcpMapResponse(externalPort: 42000, lifetime: 60))
    #expect(pcpResponse.externalPort == 42000)
    #expect(pcpResponse.lifetime == 60)
}

@Test func upnpDiscoveryParsersFindTheControlURL() {
    let search = String(decoding: UPnPMapping.searchRequest(), as: UTF8.self)
    #expect(search.contains("M-SEARCH"))
    let location = """
    HTTP/1.1 200 OK\r
    LOCATION: http://10.0.0.1:5000/rootDesc.xml\r
    ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r
    \r
    """
    #expect(UPnPMapping.location(in: location) == "http://10.0.0.1:5000/rootDesc.xml")
    let xml = "<service><controlURL>/ctl/IPConn</controlURL></service>"
    #expect(UPnPMapping.controlURL(in: xml, base: "http://10.0.0.1:5000/rootDesc.xml") == "http://10.0.0.1:5000/ctl/IPConn")
    let both = """
    <serviceList>
    <service><serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType><controlURL>/ctl/PPP</controlURL></service>
    <service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl/IP</controlURL></service>
    </serviceList>
    """
    #expect(UPnPMapping.controlURL(in: both, base: "http://10.0.0.1:5000/rootDesc.xml") == "http://10.0.0.1:5000/ctl/IP")
    #expect(UPnPMapping.serviceURN(in: both) == UPnPMapping.wanIP)
    let pppOnly = """
    <service><serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType><controlURL>/ctl/PPP</controlURL></service>
    """
    #expect(UPnPMapping.controlURL(in: pppOnly, base: "http://10.0.0.1:5000/rootDesc.xml") == "http://10.0.0.1:5000/ctl/PPP")
    #expect(UPnPMapping.serviceURN(in: pppOnly) == UPnPMapping.wanPPP)
    let body = String(decoding: UPnPMapping.addPortMappingBody(externalPort: 40000, internalClient: "10.0.0.2", internalPort: 9000, lifetime: 3600), as: UTF8.self)
    #expect(body.contains("<NewExternalPort>40000</NewExternalPort>"))
    #expect(body.contains("<NewProtocol>UDP</NewProtocol>"))
}

@Test func reflectorReportsTheObservedAddress() {
    let transaction = Data(repeating: 0xAB, count: 12)
    let request = Reflector.request(transaction: transaction)
    let observed = SocketAddress(host: "203.0.113.9", port: 41000)
    let response = Reflector.response(transaction: request.dropFirst(4), observed: observed)
    #expect(Reflector.parseResponse(response!, transaction: transaction) == observed)
    let ipv6 = SocketAddress(host: "2001:db8::1", port: 41000)
    let v6 = Reflector.response(transaction: transaction, observed: ipv6)
    #expect(Reflector.parseResponse(v6!, transaction: transaction) == ipv6)
}

@Test func lengthPrefixRejectsAnOverflow() {
    var writer = ByteWriter()
    #expect(throws: P2PError.self) {
        try writer.len16(Data(count: Int(UInt16.max) + 1))
    }
}

@Test func fullConePunchSucceedsAndSymmetricPunchFails() async {
    let alice = PeerID.derived(mldsaPublicKey: Data(repeating: 1, count: 32), p256PublicKey: nil, encapsulationPublicKey: Data(repeating: 2, count: 32))
    let bob = PeerID.derived(mldsaPublicKey: Data(repeating: 3, count: 32), p256PublicKey: nil, encapsulationPublicKey: Data(repeating: 4, count: 32))
    let token = Data(repeating: 9, count: 16)
    #expect(await punch(.fullCone, token: token, alice: alice, bob: bob))
    #expect(await punch(.symmetric, token: token, alice: alice, bob: bob) == false)
    #expect(await punch(.dropInbound, token: token, alice: alice, bob: bob) == false)
}

@Test func natPMPOnTheSimulatedGatewayOpensAConeMapping() async throws {
    let internet = SimulatedInternet()
    let socket = await internet.open(.fullCone, internalPort: 9000)
    let gateway = SocketAddress(host: "10.0.1.1", port: 5351)
    let mapping = try await PortMappingClient.natPMP(
        socket: socket,
        gateway: gateway,
        internalPort: 9000,
        externalHost: "203.0.113.1"
    )
    #expect(mapping.method == .natPMP)
    #expect(mapping.internalPort == 9000)
    #expect(mapping.externalAddress.port != 0)
    let published = await internet.externalAddress(for: socket)
    #expect(published == mapping.externalAddress)
}

@Test func relayRejectsARegistrationSignedForADifferentConnection() async throws {
    let relay = RelayServer()
    let alice = try SoftwareNodeIdentity(hybridP256: false)
    let binding = Data(repeating: 5, count: 32)
    let other = Data(repeating: 6, count: 32)
    let toRelay = MessagePipe(capacity: 65_536)
    let fromRelay = MessagePipe(capacity: 65_536)
    await relay.attach(DuplexPipe(send: fromRelay, receive: toRelay), binding: binding)
    let client = RelayClient(
        channel: DuplexPipe(send: toRelay, receive: fromRelay),
        registration: try RelayRegistration.sign(identity: alice, binding: other)
    )
    let result = await Task { try await client.register() }.result
    guard case .failure = result else {
        Issue.record("registration for a different binding was accepted")
        return
    }
}

@Test func relayForgetsACircuitAndADepartedClient() async throws {
    let relay = RelayServer(limits: RelayLimits(maxClients: 4, maxCircuitsPerClient: 2, maxCircuits: 4))
    let alice = try SoftwareNodeIdentity(hybridP256: false)
    let bob = try SoftwareNodeIdentity(hybridP256: false)
    let aliceToRelay = MessagePipe(capacity: 65_536)
    let relayToAlice = MessagePipe(capacity: 65_536)
    let bobToRelay = MessagePipe(capacity: 65_536)
    let relayToBob = MessagePipe(capacity: 65_536)
    let aliceBinding = Data(repeating: 3, count: 32)
    let bobBinding = Data(repeating: 4, count: 32)
    await relay.attach(DuplexPipe(send: relayToAlice, receive: aliceToRelay), binding: aliceBinding)
    await relay.attach(DuplexPipe(send: relayToBob, receive: bobToRelay), binding: bobBinding)
    let clientA = RelayClient(
        channel: DuplexPipe(send: aliceToRelay, receive: relayToAlice),
        registration: try RelayRegistration.sign(identity: alice, binding: aliceBinding)
    )
    let clientB = RelayClient(
        channel: DuplexPipe(send: bobToRelay, receive: relayToBob),
        registration: try RelayRegistration.sign(identity: bob, binding: bobBinding)
    )
    try await clientA.register()
    try await clientB.register()
    async let dialed = clientA.dial(bob.publicIdentity.peerID)
    let incoming = try await clientB.nextIncoming()
    _ = try await clientB.accept(incoming)
    let circuit = try await dialed
    #expect(await relay.circuitCount == 1)
    await circuit.close()
    for _ in 0..<50 {
        if await relay.circuitCount == 0 { break }
        try await Task.sleep(for: .milliseconds(10))
    }
    #expect(await relay.circuitCount == 0)
    await aliceToRelay.close()
    await relayToAlice.close()
    for _ in 0..<50 {
        if await relay.clientCount == 1 { break }
        try await Task.sleep(for: .milliseconds(10))
    }
    #expect(await relay.clientCount == 1)
    let redial = await Task { try await clientB.dial(alice.publicIdentity.peerID) }.result
    guard case .failure = redial else {
        Issue.record("dial reached a client the relay had dropped")
        return
    }
}

@Test func aNewRelayRegistrationSurvivesTheOldChannelClosing() async throws {
    let relay = RelayServer()
    let alice = try SoftwareNodeIdentity(hybridP256: false)
    let bob = try SoftwareNodeIdentity(hybridP256: false)
    let firstToRelay = MessagePipe(capacity: 65_536)
    let relayToFirst = MessagePipe(capacity: 65_536)
    let secondToRelay = MessagePipe(capacity: 65_536)
    let relayToSecond = MessagePipe(capacity: 65_536)
    let bobToRelay = MessagePipe(capacity: 65_536)
    let relayToBob = MessagePipe(capacity: 65_536)
    let firstBinding = Data(repeating: 7, count: 32)
    let secondBinding = Data(repeating: 8, count: 32)
    let bobBinding = Data(repeating: 9, count: 32)
    await relay.attach(DuplexPipe(send: relayToFirst, receive: firstToRelay), binding: firstBinding)
    await relay.attach(DuplexPipe(send: relayToSecond, receive: secondToRelay), binding: secondBinding)
    await relay.attach(DuplexPipe(send: relayToBob, receive: bobToRelay), binding: bobBinding)
    let first = RelayClient(
        channel: DuplexPipe(send: firstToRelay, receive: relayToFirst),
        registration: try RelayRegistration.sign(identity: alice, binding: firstBinding)
    )
    let second = RelayClient(
        channel: DuplexPipe(send: secondToRelay, receive: relayToSecond),
        registration: try RelayRegistration.sign(identity: alice, binding: secondBinding)
    )
    let bobClient = RelayClient(
        channel: DuplexPipe(send: bobToRelay, receive: relayToBob),
        registration: try RelayRegistration.sign(identity: bob, binding: bobBinding)
    )
    try await first.register()
    try await second.register()
    try await bobClient.register()
    await first.close()
    for _ in 0..<40 {
        if await relay.clientCount == 2 { break }
        try await Task.sleep(for: .milliseconds(10))
    }
    #expect(await relay.clientCount == 2)
    async let dialed = bobClient.dial(alice.publicIdentity.peerID)
    let incoming = try await second.nextIncoming()
    _ = try await second.accept(incoming)
    _ = try await dialed
}

@Test func expiredCircuitClosesBothEndsAndTheNextDialStillWorks() async throws {
    let relay = RelayServer(limits: RelayLimits(circuitLifetime: .milliseconds(40)))
    let alice = try SoftwareNodeIdentity(hybridP256: false)
    let bob = try SoftwareNodeIdentity(hybridP256: false)
    let aliceToRelay = MessagePipe(capacity: 65_536)
    let relayToAlice = MessagePipe(capacity: 65_536)
    let bobToRelay = MessagePipe(capacity: 65_536)
    let relayToBob = MessagePipe(capacity: 65_536)
    let aliceBinding = Data(repeating: 11, count: 32)
    let bobBinding = Data(repeating: 12, count: 32)
    await relay.attach(DuplexPipe(send: relayToAlice, receive: aliceToRelay), binding: aliceBinding)
    await relay.attach(DuplexPipe(send: relayToBob, receive: bobToRelay), binding: bobBinding)
    let clientA = RelayClient(
        channel: DuplexPipe(send: aliceToRelay, receive: relayToAlice),
        registration: try RelayRegistration.sign(identity: alice, binding: aliceBinding)
    )
    let clientB = RelayClient(
        channel: DuplexPipe(send: bobToRelay, receive: relayToBob),
        registration: try RelayRegistration.sign(identity: bob, binding: bobBinding)
    )
    try await clientA.register()
    try await clientB.register()
    async let dialed = clientA.dial(bob.publicIdentity.peerID)
    let incoming = try await clientB.nextIncoming()
    let circuitB = try await clientB.accept(incoming)
    let circuitA = try await dialed
    try await Task.sleep(for: .milliseconds(80))
    try? await circuitA.send(Data([1, 2, 3, 4]))
    let left = await Task { try await circuitA.receive() }.result
    let right = await Task { try await circuitB.receive() }.result
    guard case .failure = left, case .failure = right else {
        Issue.record("expired circuit stayed open")
        return
    }
    #expect(await relay.circuitCount == 0)
    async let redialed = clientA.dial(bob.publicIdentity.peerID)
    let next = try await clientB.nextIncoming()
    _ = try await clientB.accept(next)
    _ = try await redialed
}

@Test func idleRelayClientIsDroppedAndItsCircuitsClose() async throws {
    let limits = RelayLimits(idleTimeout: .milliseconds(80))
    let relay = RelayServer(limits: limits)
    let alice = try SoftwareNodeIdentity(hybridP256: false)
    let bob = try SoftwareNodeIdentity(hybridP256: false)
    let aliceToRelay = MessagePipe(capacity: 65_536)
    let relayToAlice = MessagePipe(capacity: 65_536)
    let bobToRelay = MessagePipe(capacity: 65_536)
    let relayToBob = MessagePipe(capacity: 65_536)
    let aliceBinding = Data(repeating: 13, count: 32)
    let bobBinding = Data(repeating: 14, count: 32)
    await relay.attach(DuplexPipe(send: relayToAlice, receive: aliceToRelay), binding: aliceBinding)
    await relay.attach(DuplexPipe(send: relayToBob, receive: bobToRelay), binding: bobBinding)
    let clientA = RelayClient(
        channel: DuplexPipe(send: aliceToRelay, receive: relayToAlice),
        registration: try RelayRegistration.sign(identity: alice, binding: aliceBinding),
        limits: limits
    )
    let clientB = RelayClient(
        channel: DuplexPipe(send: bobToRelay, receive: relayToBob),
        registration: try RelayRegistration.sign(identity: bob, binding: bobBinding),
        limits: limits
    )
    try await clientA.register()
    try await clientB.register()
    await clientA.setQuiesced(true)
    await clientB.setQuiesced(true)
    async let dialed = clientA.dial(bob.publicIdentity.peerID)
    let incoming = try await clientB.nextIncoming()
    let circuitB = try await clientB.accept(incoming)
    _ = try await dialed
    let closed = Task { try await circuitB.receive() }
    for _ in 0..<40 {
        if await relay.clientCount == 0 { break }
        try await Task.sleep(for: .milliseconds(25))
    }
    #expect(await relay.clientCount == 0)
    #expect(await relay.circuitCount == 0)
    let result = await closed.result
    guard case .failure = result else {
        Issue.record("idle circuit stayed open")
        return
    }
}

@Test func relayKeepsPayloadsOpaqueAndDirectPathUpgrades() async throws {
    let report = try await ConnectivityLab.run()
    #expect(report.relayDelivered)
    #expect(report.relaySawPlaintext == false)
    #expect(report.fullConePunched)
    #expect(report.symmetricPunched == false)
    #expect(report.directUpgraded)
}

private func punch(_ behavior: NATBehavior, token: Data, alice: PeerID, bob: PeerID) async -> Bool {
    let internet = SimulatedInternet()
    let left = await internet.open(behavior)
    let right = await internet.open(behavior)
    guard let observedLeft = try? await reflect(left), let observedRight = try? await reflect(right) else {
        return false
    }
    async let punchedLeft = HolePuncher(token: token, attempts: 8).punch(
        socket: left,
        localPeer: alice,
        candidates: [Candidate(path: .serverReflexive, address: observedRight)]
    )
    async let punchedRight = HolePuncher(token: token, attempts: 8).punch(
        socket: right,
        localPeer: bob,
        candidates: [Candidate(path: .serverReflexive, address: observedLeft)]
    )
    let leftHit = await punchedLeft
    let rightHit = await punchedRight
    return leftHit != nil && rightHit != nil
}

private func reflect(_ socket: VirtualEndpoint) async throws -> SocketAddress {
    let transaction = SystemRandom.bytes(12)
    try await socket.send(Reflector.request(transaction: transaction), to: SimulatedInternet.reflector)
    let reply = try await socket.receive()
    guard let observed = Reflector.parseResponse(reply.payload, transaction: transaction) else {
        throw P2PError.traversalFailed("reflector response was not understood")
    }
    return observed
}
