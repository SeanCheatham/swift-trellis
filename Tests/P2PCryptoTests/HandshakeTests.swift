import CryptoKit
import Foundation
import P2PCore
import P2PCrypto
import Testing

final class PairChannel: MessageChannel, @unchecked Sendable {
    let inbound: AsyncQueue
    let outbound: AsyncQueue

    init(inbound: AsyncQueue, outbound: AsyncQueue) {
        self.inbound = inbound
        self.outbound = outbound
    }

    func send(_ data: Data) async throws { try await outbound.push(data) }
    func receive() async throws -> Data { try await inbound.pop() }
    func close() async { await outbound.fail(P2PError.connectionClosed) }

    static func pair() -> (PairChannel, PairChannel) {
        let left = AsyncQueue()
        let right = AsyncQueue()
        return (PairChannel(inbound: right, outbound: left), PairChannel(inbound: left, outbound: right))
    }
}

actor AsyncQueue {
    private var items: [Data] = []
    private var waiters: [CheckedContinuation<Data, Error>] = []
    private var failure: Error?

    func push(_ data: Data) throws {
        if let failure { throw failure }
        if waiters.isEmpty {
            items.append(data)
        } else {
            waiters.removeFirst().resume(returning: data)
        }
    }

    func fail(_ error: Error) {
        failure = error
        let pending = waiters
        waiters.removeAll()
        for waiter in pending {
            waiter.resume(throwing: error)
        }
    }

    func pop() async throws -> Data {
        if let failure { throw failure }
        if !items.isEmpty { return items.removeFirst() }
        return try await withCheckedThrowingContinuation { waiters.append($0) }
    }
}

struct FixedRandom: RandomSource {
    var byte: UInt8
    func bytes(_ count: Int) -> Data { Data(repeating: byte, count: count) }
}

@Test func mutualHandshakeAgreesOnKeys() async throws {
    let alice = try SoftwareNodeIdentity(hybridP256: false)
    let bob = try SoftwareNodeIdentity(hybridP256: false)
    let binding = Data(repeating: 9, count: 32)
    let (left, right) = PairChannel.pair()
    async let aliceResult = Handshaker(
        identity: alice,
        channelBinding: binding,
        randomness: FixedRandom(byte: 0x11)
    ).run(over: left, role: .initiator)
    async let bobResult = Handshaker(
        identity: bob,
        channelBinding: binding,
        randomness: FixedRandom(byte: 0x22)
    ).run(over: right, role: .responder)
    let (a, b) = try await (aliceResult, bobResult)
    #expect(a.peer.peerID == bob.publicIdentity.peerID)
    #expect(b.peer.peerID == alice.publicIdentity.peerID)
    #expect(a.peer.bindingMatchesClaimedPeerID())
    let aSend = keyBytes(a.keys.initiatorToResponder)
    let bReceive = keyBytes(b.keys.initiatorToResponder)
    #expect(aSend == bReceive)
    #expect(keyBytes(a.keys.initiatorToResponder) != keyBytes(a.keys.responderToInitiator))
}

@Test func hybridP256HandshakeAgrees() async throws {
    let alice = try SoftwareNodeIdentity(hybridP256: true)
    let bob = try SoftwareNodeIdentity(hybridP256: true)
    let (left, right) = PairChannel.pair()
    async let aliceResult = Handshaker(identity: alice, channelBinding: Data("bind".utf8)).run(over: left, role: .initiator)
    async let bobResult = Handshaker(identity: bob, channelBinding: Data("bind".utf8)).run(over: right, role: .responder)
    let (a, b) = try await (aliceResult, bobResult)
    #expect(a.peer.suite == .xwingMLDSA65P256)
    #expect(b.peer.peerID == alice.publicIdentity.peerID)
}

@Test func classicalSuiteIsRejected() async throws {
    let bob = try SoftwareNodeIdentity(hybridP256: false)
    let (left, right) = PairChannel.pair()
    let responder = Task {
        try await Handshaker(identity: bob, channelBinding: Data(repeating: 1, count: 32)).run(over: right, role: .responder)
    }
    try await left.send(Data([ProtocolVersion.current, 0x00]))
    let result = await responder.result
    if case .failure = result {} else {
        Issue.record("classical suite was accepted")
    }
}

@Test func peerIDSubstitutionIsRejected() async throws {
    let alice = try SoftwareNodeIdentity(hybridP256: false)
    var forged = alice.publicIdentity
    let other = try PeerID(bytes: Data(repeating: 0xab, count: 32))
    forged = PeerPublicIdentity(
        suite: forged.suite,
        peerID: other,
        mldsaPublicKey: forged.mldsaPublicKey,
        p256PublicKey: nil,
        mlkemStaticPublicKey: forged.mlkemStaticPublicKey
    )
    #expect(forged.bindingMatchesClaimedPeerID() == false)
    var writer = ByteWriter()
    writer.u8(ProtocolVersion.current)
    writer.u8(forged.suite.rawValue)
    writer.bytes(other.bytes)
    writer.bytes(forged.mldsaPublicKey)
    writer.bytes(forged.mlkemStaticPublicKey)
    writer.bytes(Data(repeating: 3, count: PQSizes.xwingPublicKey))
    writer.bytes(Data(repeating: 4, count: 32))
    writer.bytes(Data(repeating: 5, count: 32))
    #expect(throws: P2PError.peerIDMismatch) {
        _ = try HelloBox.decode(writer.data)
    }
}

@Test func channelBindingMismatchFails() async throws {
    let alice = try SoftwareNodeIdentity(hybridP256: false)
    let bob = try SoftwareNodeIdentity(hybridP256: false)
    let (left, right) = PairChannel.pair()
    let aliceTask = Task {
        try await Handshaker(identity: alice, channelBinding: Data(repeating: 1, count: 32)).run(over: left, role: .initiator)
    }
    let bobTask = Task {
        try await Handshaker(identity: bob, channelBinding: Data(repeating: 2, count: 32)).run(over: right, role: .responder)
    }
    let aliceOutcome = await aliceTask.result
    let bobOutcome = await bobTask.result
    guard case .failure = aliceOutcome, case .failure = bobOutcome else {
        Issue.record("channel binding mismatch was accepted")
        return
    }
}

@Test func inviteOnlyRejectsUnknownPeer() async throws {
    let alice = try SoftwareNodeIdentity(hybridP256: false)
    let bob = try SoftwareNodeIdentity(hybridP256: false)
    let stranger = try SoftwareNodeIdentity(hybridP256: false)
    let policy = InviteOnlyPolicy(identities: [stranger.publicIdentity])
    let (left, right) = PairChannel.pair()
    let aliceTask = Task {
        try await Handshaker(identity: alice, trust: policy, channelBinding: Data(repeating: 7, count: 32)).run(over: left, role: .initiator)
    }
    let bobTask = Task {
        try await Handshaker(identity: bob, trust: policy, channelBinding: Data(repeating: 7, count: 32)).run(over: right, role: .responder)
    }
    let aliceOutcome = await aliceTask.result
    _ = await bobTask.result
    guard case .failure = aliceOutcome else {
        Issue.record("unpinned peer was accepted")
        return
    }
}

@Test func inviteOnlyAcceptsPinnedPeer() async throws {
    let alice = try SoftwareNodeIdentity(hybridP256: false)
    let bob = try SoftwareNodeIdentity(hybridP256: false)
    let policy = InviteOnlyPolicy(identities: [alice.publicIdentity, bob.publicIdentity])
    let (left, right) = PairChannel.pair()
    async let aliceResult = Handshaker(identity: alice, trust: policy, channelBinding: Data(repeating: 7, count: 32)).run(over: left, role: .initiator)
    async let bobResult = Handshaker(identity: bob, trust: policy, channelBinding: Data(repeating: 7, count: 32)).run(over: right, role: .responder)
    let (a, _) = try await (aliceResult, bobResult)
    #expect(a.peer.peerID == bob.publicIdentity.peerID)
}

@Test func contactCardRoundTripsAndRejectsATamperedName() async throws {
    let alice = try SoftwareNodeIdentity(hybridP256: false)
    let record = try SignedAddressRecord.sign(
        identity: alice,
        sequence: 1,
        expiresAt: UInt64(Date().timeIntervalSince1970) + 60,
        candidates: [Candidate(path: .lan, address: SocketAddress(host: "10.1.1.8", port: 9))]
    )
    let card = try ContactCard.sign(
        identity: alice,
        displayName: "Alice",
        relay: SocketAddress(host: "203.0.113.10", port: 4433),
        addressRecord: record
    )
    let parsed = try ContactCard.parse(card.text())
    #expect(parsed.verify())
    #expect(parsed.displayName == "Alice")
    #expect(parsed.identity.peerID == alice.publicIdentity.peerID)
    var tampered = parsed
    tampered.displayName = "Mallory"
    #expect(tampered.verify() == false)
}

@Test func confirmingTrustOnFirstUsePinsOnlyAfterAdmission() async throws {
    let policy = TrustOnFirstUsePolicy(requiresConfirmation: true)
    let alice = try SoftwareNodeIdentity(hybridP256: false)
    try await policy.evaluate(alice.publicIdentity)
    #expect(await policy.assessment(for: alice.publicIdentity) == .unverified)
    #expect(await policy.snapshot().isEmpty)
    await policy.didAdmit(alice.publicIdentity)
    let assessment = await policy.assessment(for: alice.publicIdentity)
    #expect(assessment.introduced)
    #expect(assessment.tier == .routing)
    await policy.didReject(alice.publicIdentity)
    #expect(await policy.snapshot()[alice.publicIdentity.peerID] != nil)

    let bob = try SoftwareNodeIdentity(hybridP256: false)
    try await policy.evaluate(bob.publicIdentity)
    await policy.didReject(bob.publicIdentity)
    #expect(await policy.snapshot()[bob.publicIdentity.peerID] == nil)
    #expect(await policy.assessment(for: bob.publicIdentity) == .unverified)
}

@Test func tofuPinsFirstKeyAndRejectsRotation() async throws {
    let policy = TrustOnFirstUsePolicy()
    let alice = try SoftwareNodeIdentity(hybridP256: false)
    try await policy.evaluate(alice.publicIdentity)
    var rotated = alice.publicIdentity
    rotated = PeerPublicIdentity(
        suite: rotated.suite,
        peerID: rotated.peerID,
        mldsaPublicKey: Data(repeating: 0, count: PQSizes.mldsaPublicKey),
        p256PublicKey: nil,
        mlkemStaticPublicKey: rotated.mlkemStaticPublicKey
    )
    await #expect(throws: P2PError.trustRejected(alice.publicIdentity.peerID)) {
        try await policy.evaluate(rotated)
    }
}

@Test func recordLayerRejectsReorderedCounter() throws {
    let key = SymmetricKey(size: .bits256)
    let sealed = try RecordBox.seal(Data("hello".utf8), key: key, counter: 0)
    let opened = try RecordBox.open(sealed, key: key, expectedCounter: 0)
    #expect(opened == Data("hello".utf8))
    #expect(throws: P2PError.self) {
        _ = try RecordBox.open(sealed, key: key, expectedCounter: 1)
    }
}

@Test func hybridTransportPolicyRejectsClassicalGroup() throws {
    #expect(throws: P2PError.self) {
        try HybridTransportPolicy.validate(.quic(group: "X25519", protocolVersion: 0x0304, cipherSuite: 0x1302))
    }
    #expect(throws: P2PError.self) {
        try HybridTransportPolicy.validate(.quic(group: "X25519MLKEM768", protocolVersion: 0x0303, cipherSuite: 0x1302))
    }
    try HybridTransportPolicy.validate(.quic(group: "X25519MLKEM768", protocolVersion: 0x0304, cipherSuite: 0x1302))
}

@Test func softwareIdentityRoundTripsThroughMemoryKeychain() async throws {
    let keychain = MemoryKeychain()
    let created = try await NodeIdentityFactory.loadOrCreate(
        keychain: keychain,
        preferSecureEnclave: false,
        hybridP256: true
    )
    let loaded = try await NodeIdentityFactory.loadOrCreate(
        keychain: keychain,
        preferSecureEnclave: false,
        hybridP256: false
    )
    #expect(created.backend == .softwareCryptoKit)
    #expect(loaded.publicIdentity.peerID == created.publicIdentity.peerID)
    #expect(loaded.publicIdentity.suite == .xwingMLDSA65P256)
}

@Test func secureEnclaveIdentitySignsWhenAvailable() throws {
    guard SecureEnclave.isAvailable else { return }
    let identity = try SecureEnclaveNodeIdentity(hybridP256: true)
    let message = Data("trellis".utf8)
    let signature = try identity.signMLDSA(message, context: NodeIdentityFactory.signatureContext)
    #expect(identity.publicIdentity.verifyMLDSA(signature: signature, message: message, context: NodeIdentityFactory.signatureContext))
    let p256 = try #require(try identity.signP256(message))
    #expect(identity.publicIdentity.verifyP256(signature: p256, message: message))
    let restored = try NodeIdentityFactory.restore(identity.persistenceRecord())
    #expect(restored.publicIdentity.peerID == identity.publicIdentity.peerID)
    #expect(restored.backend == .secureEnclave)
}

enum HelloBox {
    static func decode(_ data: Data) throws {
        _ = try HelloDecoder.decode(data)
    }
}

enum HelloDecoder {
    static func decode(_ data: Data) throws -> PeerID {
        var reader = ByteReader(data)
        _ = try reader.u8()
        let suiteRaw = try reader.u8()
        guard let suite = CipherSuite(rawValue: suiteRaw) else {
            throw P2PError.downgradeRejected("suite")
        }
        let claimed = try PeerID(bytes: reader.take(PeerID.byteCount))
        let mldsa = try reader.take(PQSizes.mldsaPublicKey)
        let mlkem = try reader.take(PQSizes.mlkemPublicKey)
        let identity = try PeerPublicIdentity.make(suite: suite, mldsaPublicKey: mldsa, p256PublicKey: nil, mlkemStaticPublicKey: mlkem)
        guard identity.peerID == claimed else { throw P2PError.peerIDMismatch }
        return claimed
    }
}

@Test func signedAddressRecordRejectsTamperingAndExpiry() throws {
    let identity = try SoftwareNodeIdentity(hybridP256: false)
    let address = SocketAddress(host: "203.0.113.8", port: 9443)
    let record = try SignedAddressRecord.sign(
        identity: identity,
        sequence: 2,
        expiresAt: UInt64(Date().timeIntervalSince1970) + 60,
        candidates: [Candidate(path: .serverReflexive, address: address)]
    )
    #expect(record.verify())
    let text = record.text()
    let parsed = try SignedAddressRecord.parse(text)
    #expect(parsed.verify())
    #expect(parsed.candidates.first?.address == address)
    var tampered = parsed
    tampered.candidates = [Candidate(path: .lan, address: SocketAddress(host: "10.0.0.9", port: 1))]
    #expect(tampered.verify() == false)
    var expired = record
    expired.expiresAt = 1
    #expect(expired.verify() == false)
}

@Test func relayRegistrationIsBoundToTheConnection() throws {
    let alice = try SoftwareNodeIdentity(hybridP256: false)
    let binding = Data(repeating: 9, count: 32)
    let registration = try RelayRegistration.sign(identity: alice, binding: binding)
    #expect(registration.verify(binding: binding))
    #expect(registration.verify(binding: Data(repeating: 8, count: 32)) == false)
    var forged = registration
    forged.identity = PeerPublicIdentity(
        suite: alice.publicIdentity.suite,
        peerID: PeerID.derived(
            mldsaPublicKey: Data(repeating: 3, count: PQSizes.mldsaPublicKey),
            p256PublicKey: nil,
            encapsulationPublicKey: Data(repeating: 4, count: PQSizes.mlkemPublicKey)
        ),
        mldsaPublicKey: alice.publicIdentity.mldsaPublicKey,
        p256PublicKey: nil,
        mlkemStaticPublicKey: alice.publicIdentity.mlkemStaticPublicKey
    )
    #expect(forged.verify(binding: binding) == false)
}

private func keyBytes(_ key: SymmetricKey) -> Data {
    key.withUnsafeBytes { Data($0) }
}
