import CryptoKit
import Foundation
import P2PCore

public struct HandshakeResult: Sendable {
    public let peer: PeerPublicIdentity
    public let keys: SessionKeys
    public let role: DirectionRole
}

/// Mutual authentication handshake.
///
/// Each side contributes a fresh challenge and an ephemeral X-Wing (X25519+ML-KEM-768) key.
/// The long-term ML-KEM-768 key (Secure Enclave or software) is encapsulated as well, so a
/// recorded transcript stays confidential against harvest-now-decrypt-later attacks even if
/// X25519 later falls. ML-DSA-65 signatures, optionally paired with P-256, bind the PeerID,
/// the keys, both challenges, and the channel binding. Suites other than the two hybrid
/// suites are rejected before any key is derived.
public struct Handshaker: Sendable {
    public var identity: any NodeIdentity
    public var policy: HandshakePolicy
    public var trust: any TrustPolicy
    public var channelBinding: Data
    public var randomness: any RandomSource

    public init(
        identity: any NodeIdentity,
        policy: HandshakePolicy = HandshakePolicy(),
        trust: any TrustPolicy = AllowAuthenticatedPeers(),
        channelBinding: Data,
        randomness: any RandomSource = SystemRandomSource()
    ) {
        self.identity = identity
        self.policy = policy
        self.trust = trust
        self.channelBinding = channelBinding.count == PQSizes.challenge
            ? channelBinding
            : Data(SHA256.hash(data: channelBinding))
        self.randomness = randomness
    }

    public func run(over channel: any MessageChannel, role: DirectionRole) async throws -> HandshakeResult {
        do {
            switch role {
            case .initiator:
                return try await runInitiator(channel)
            case .responder:
                return try await runResponder(channel)
            }
        } catch {
            await channel.close()
            throw error
        }
    }

    private func runInitiator(_ channel: any MessageChannel) async throws -> HandshakeResult {
        let ephemeral = try XWingMLKEM768X25519.PrivateKey()
        let challenge = randomness.bytes(PQSizes.challenge)
        let msg1 = try Hello(
            identity: identity.publicIdentity,
            xwingEphemeral: ephemeral.publicKey.rawRepresentation,
            challenge: challenge,
            binding: channelBinding
        )
        var transcript = try transcriptPrefix()
        let msg1Bytes = msg1.encode()
        transcript.append(msg1Bytes)
        try await channel.send(msg1Bytes)

        let msg2Bytes = try await channel.receive()
        let msg2 = try Response(decoding: msg2Bytes, policy: policy)
        guard msg2.hello.binding == channelBinding else { throw P2PError.channelBindingMismatch }
        let unsigned = msg2.unsignedEncoding()
        transcript.append(unsigned)
        try verifyPeer(msg2.hello, signature: msg2.signature, transcript: transcript)
        try await trust.evaluate(msg2.hello.identity)

        let ssStatic = try identity.decapsulateMLKEM(msg2.encapsulatedStatic)
        let ssEphemeral = try ephemeral.decapsulate(msg2.encapsulatedEphemeral)
        transcript.append(msg2.signature.encode())

        let toStatic = try MLKEM768.PublicKey(rawRepresentation: msg2.hello.identity.mlkemStaticPublicKey).encapsulate()
        let toEphemeral = try XWingMLKEM768X25519.PublicKey(rawRepresentation: msg2.hello.xwingEphemeral).encapsulate()
        var finishBody = ByteWriter()
        finishBody.bytes(toStatic.encapsulated)
        finishBody.bytes(toEphemeral.encapsulated)
        transcript.append(finishBody.data)
        let signature = try sign(transcript)
        transcript.append(signature.encode())
        var finish = finishBody
        signature.write(into: &finish)
        try await channel.send(finish.data)

        let keys = SessionKeys.derive(
            secrets: [ssStatic, ssEphemeral, toStatic.sharedSecret, toEphemeral.sharedSecret],
            transcript: transcript
        )
        return HandshakeResult(peer: msg2.hello.identity, keys: keys, role: .initiator)
    }

    private func runResponder(_ channel: any MessageChannel) async throws -> HandshakeResult {
        let msg1Bytes = try await channel.receive()
        let msg1 = try Hello(decoding: msg1Bytes, policy: policy)
        guard msg1.binding == channelBinding else { throw P2PError.channelBindingMismatch }
        var transcript = try transcriptPrefix()
        transcript.append(msg1Bytes)

        let ephemeral = try XWingMLKEM768X25519.PrivateKey()
        let challenge = randomness.bytes(PQSizes.challenge)
        let toStatic = try MLKEM768.PublicKey(rawRepresentation: msg1.identity.mlkemStaticPublicKey).encapsulate()
        let toEphemeral = try XWingMLKEM768X25519.PublicKey(rawRepresentation: msg1.xwingEphemeral).encapsulate()
        let hello = try Hello(
            identity: identity.publicIdentity,
            xwingEphemeral: ephemeral.publicKey.rawRepresentation,
            challenge: challenge,
            binding: channelBinding
        )
        var unsigned = ByteWriter()
        unsigned.bytes(hello.encode())
        unsigned.bytes(toStatic.encapsulated)
        unsigned.bytes(toEphemeral.encapsulated)
        transcript.append(unsigned.data)
        let signature = try sign(transcript)
        transcript.append(signature.encode())
        var response = unsigned
        signature.write(into: &response)
        try await channel.send(response.data)

        let finishBytes = try await channel.receive()
        guard finishBytes.count >= PQSizes.mlkemCiphertext + PQSizes.xwingCiphertext + PQSizes.mldsaSignature else {
            throw P2PError.malformedMessage("short finish")
        }
        let encStatic = finishBytes.prefix(PQSizes.mlkemCiphertext)
        let encEphemeralStart = PQSizes.mlkemCiphertext
        let encEphemeral = finishBytes.dropFirst(encEphemeralStart).prefix(PQSizes.xwingCiphertext)
        let signatureBytes = finishBytes.dropFirst(encEphemeralStart + PQSizes.xwingCiphertext)
        let peerSignature = try SignatureBundle(decoding: signatureBytes, suite: msg1.identity.suite)
        let finishBody = finishBytes.prefix(encEphemeralStart + PQSizes.xwingCiphertext)
        transcript.append(finishBody)
        try verifyPeer(msg1, signature: peerSignature, transcript: transcript)
        try await trust.evaluate(msg1.identity)
        transcript.append(peerSignature.encode())

        let ssStatic = try identity.decapsulateMLKEM(Data(encStatic))
        let ssEphemeral = try ephemeral.decapsulate(Data(encEphemeral))
        let keys = SessionKeys.derive(
            secrets: [toStatic.sharedSecret, toEphemeral.sharedSecret, ssStatic, ssEphemeral],
            transcript: transcript
        )
        return HandshakeResult(peer: msg1.identity, keys: keys, role: .responder)
    }

    private func transcriptPrefix() throws -> Data {
        var writer = ByteWriter()
        writer.bytes(Data("Trellis/1\n".utf8))
        try writer.len32(channelBinding)
        return writer.data
    }

    private func sign(_ transcript: Data) throws -> SignatureBundle {
        let message = signatureMessage(transcript)
        let mldsa = try identity.signMLDSA(message, context: NodeIdentityFactory.signatureContext)
        guard mldsa.count == PQSizes.mldsaSignature else {
            throw P2PError.authenticationFailed("unexpected ML-DSA signature length")
        }
        let p256 = try identity.signP256(message)
        if identity.publicIdentity.suite.requiresP256 {
            guard p256?.count == PQSizes.p256Signature else {
                throw P2PError.authenticationFailed("hybrid signature missing P-256")
            }
        }
        return SignatureBundle(mldsa: mldsa, p256: p256)
    }

    private func verifyPeer(_ hello: Hello, signature: SignatureBundle, transcript: Data) throws {
        let message = signatureMessage(transcript)
        guard hello.identity.verifyMLDSA(signature: signature.mldsa, message: message, context: NodeIdentityFactory.signatureContext) else {
            throw P2PError.authenticationFailed("ML-DSA-65 signature rejected")
        }
        if hello.identity.suite.requiresP256 {
            guard let p256 = signature.p256,
                  hello.identity.verifyP256(signature: p256, message: message) else {
                throw P2PError.downgradeRejected("hybrid P-256 signature missing or invalid")
            }
        } else if signature.p256 != nil {
            throw P2PError.malformedMessage("unexpected P-256 signature")
        }
    }

    private func signatureMessage(_ transcript: Data) -> Data {
        var message = Data("Trellis/1 sig\n".utf8)
        message.append(Data(SHA256.hash(data: transcript)))
        return message
    }
}

public protocol RandomSource: Sendable {
    func bytes(_ count: Int) -> Data
}

public struct SystemRandomSource: RandomSource {
    public init() {}
    public func bytes(_ count: Int) -> Data { SystemRandom.bytes(count) }
}

struct Hello {
    var identity: PeerPublicIdentity
    var xwingEphemeral: Data
    var challenge: Data
    var binding: Data

    init(identity: PeerPublicIdentity, xwingEphemeral: Data, challenge: Data, binding: Data) throws {
        guard xwingEphemeral.count == PQSizes.xwingPublicKey else {
            throw P2PError.malformedMessage("ephemeral X-Wing key")
        }
        guard challenge.count == PQSizes.challenge, binding.count == PQSizes.challenge else {
            throw P2PError.malformedMessage("challenge")
        }
        self.identity = identity
        self.xwingEphemeral = xwingEphemeral
        self.challenge = challenge
        self.binding = binding
    }

    func encode() -> Data {
        var writer = ByteWriter()
        writer.u8(ProtocolVersion.current)
        writer.u8(identity.suite.rawValue)
        writer.bytes(identity.peerID.bytes)
        writer.bytes(identity.mldsaPublicKey)
        writer.bytes(identity.mlkemStaticPublicKey)
        if let p256 = identity.p256PublicKey {
            writer.bytes(p256)
        }
        writer.bytes(xwingEphemeral)
        writer.bytes(challenge)
        writer.bytes(binding)
        return writer.data
    }

    init(decoding data: Data, policy: HandshakePolicy) throws {
        guard data.count >= 2 else { throw P2PError.malformedMessage("short hello") }
        let version = data[data.startIndex]
        guard version == ProtocolVersion.current else { throw P2PError.unsupportedVersion(version) }
        let suiteRaw = data[data.startIndex + 1]
        guard let suite = CipherSuite(rawValue: suiteRaw) else {
            throw P2PError.downgradeRejected("suite \(suiteRaw) is not a hybrid post-quantum suite")
        }
        guard policy.allows(suite) else {
            throw P2PError.downgradeRejected("suite \(suite) is not allowed by local policy")
        }
        var reader = ByteReader(data)
        _ = try reader.u8()
        _ = try reader.u8()
        let peerID = try PeerID(bytes: reader.take(PeerID.byteCount))
        let mldsa = try reader.take(PQSizes.mldsaPublicKey)
        let mlkem = try reader.take(PQSizes.mlkemPublicKey)
        let p256 = suite.requiresP256 ? try reader.take(PQSizes.p256PublicKey) : nil
        let ephemeral = try reader.take(PQSizes.xwingPublicKey)
        let challenge = try reader.take(PQSizes.challenge)
        let binding = try reader.take(PQSizes.challenge)
        guard reader.isEmpty else { throw P2PError.malformedMessage("trailing hello bytes") }
        let identity = try PeerPublicIdentity.make(
            suite: suite,
            mldsaPublicKey: mldsa,
            p256PublicKey: p256,
            mlkemStaticPublicKey: mlkem
        )
        guard identity.peerID == peerID else { throw P2PError.peerIDMismatch }
        self.identity = identity
        self.xwingEphemeral = ephemeral
        self.challenge = challenge
        self.binding = binding
    }
}

struct SignatureBundle {
    var mldsa: Data
    var p256: Data?

    func encode() -> Data {
        var writer = ByteWriter()
        write(into: &writer)
        return writer.data
    }

    func write(into writer: inout ByteWriter) {
        writer.bytes(mldsa)
        if let p256 {
            writer.bytes(p256)
        }
    }

    init(mldsa: Data, p256: Data?) {
        self.mldsa = mldsa
        self.p256 = p256
    }

    init(decoding data: Data, suite: CipherSuite) throws {
        let expected = PQSizes.mldsaSignature + (suite.requiresP256 ? PQSizes.p256Signature : 0)
        guard data.count == expected else {
            throw P2PError.malformedMessage("signature length \(data.count)")
        }
        self.mldsa = data.prefix(PQSizes.mldsaSignature)
        self.p256 = suite.requiresP256 ? data.suffix(PQSizes.p256Signature) : nil
    }
}

struct Response {
    var hello: Hello
    var encapsulatedStatic: Data
    var encapsulatedEphemeral: Data
    var signature: SignatureBundle

    func unsignedEncoding() -> Data {
        var writer = ByteWriter()
        writer.bytes(hello.encode())
        writer.bytes(encapsulatedStatic)
        writer.bytes(encapsulatedEphemeral)
        return writer.data
    }

    init(decoding data: Data, policy: HandshakePolicy) throws {
        guard data.count > 2 else { throw P2PError.downgradeRejected("empty response") }
        let suiteRaw = data[data.startIndex + 1]
        guard let suite = CipherSuite(rawValue: suiteRaw) else {
            throw P2PError.downgradeRejected("suite \(suiteRaw) is not a hybrid post-quantum suite")
        }
        let helloLength = Hello.encodedLength(suite: suite)
        let sigLength = PQSizes.mldsaSignature + (suite.requiresP256 ? PQSizes.p256Signature : 0)
        let expected = helloLength + PQSizes.mlkemCiphertext + PQSizes.xwingCiphertext + sigLength
        guard data.count == expected else {
            throw P2PError.malformedMessage("response length \(data.count) expected \(expected)")
        }
        let helloData = data.prefix(helloLength)
        self.hello = try Hello(decoding: helloData, policy: policy)
        var cursor = helloLength
        self.encapsulatedStatic = data.subdata(in: cursor..<(cursor + PQSizes.mlkemCiphertext))
        cursor += PQSizes.mlkemCiphertext
        self.encapsulatedEphemeral = data.subdata(in: cursor..<(cursor + PQSizes.xwingCiphertext))
        cursor += PQSizes.xwingCiphertext
        self.signature = try SignatureBundle(decoding: Data(data.suffix(from: cursor)), suite: suite)
    }
}

extension Hello {
    static func encodedLength(suite: CipherSuite) -> Int {
        2 + PeerID.byteCount + PQSizes.mldsaPublicKey + PQSizes.mlkemPublicKey
            + (suite.requiresP256 ? PQSizes.p256PublicKey : 0)
            + PQSizes.xwingPublicKey + PQSizes.challenge + PQSizes.challenge
    }
}
