import Foundation
import P2PCore
import P2PTransport
import Testing

@Test func framedStreamsStayIndependent() async throws {
    let limits = ResourceLimits(maxStreamsPerConnection: 8, maxPendingBytesPerStream: 64 * 1024)
    let (left, right) = FramedLink.pair(limits: limits)
    try await Task.sleep(for: .milliseconds(20))
    let outboundA = try await left.openStream(.bidirectional)
    let outboundB = try await left.openStream(.bidirectional)
    let inboundA = try await right.nextInbound()
    let inboundB = try await right.nextInbound()
    try await outboundA.send(Data("alpha".utf8))
    try await outboundB.send(Data("beta".utf8))
    let first = try await inboundA.channel.receive()
    let second = try await inboundB.channel.receive()
    #expect(first == Data("alpha".utf8))
    #expect(second == Data("beta".utf8))
    try await inboundA.channel.send(Data("reply".utf8))
    #expect(try await outboundA.receive() == Data("reply".utf8))
}

@Test func unidirectionalStreamRejectsReverseSend() async throws {
    let (left, right) = FramedLink.pair()
    try await Task.sleep(for: .milliseconds(20))
    let outbound = try await left.openStream(.unidirectional)
    let inbound = try await right.nextInbound()
    #expect(inbound.direction == .unidirectional)
    try await outbound.send(Data("one-way".utf8))
    #expect(try await inbound.channel.receive() == Data("one-way".utf8))
    await #expect(throws: P2PError.self) {
        try await inbound.channel.send(Data("nope".utf8))
    }
}

@Test func datagramsAreDeliveredAndOversizedDatagramsFail() async throws {
    let limits = ResourceLimits(maxDatagramBytes: 8)
    let (left, right) = FramedLink.pair(limits: limits)
    try await Task.sleep(for: .milliseconds(20))
    try await left.sendDatagram(Data("12345678".utf8))
    #expect(try await right.receiveDatagram() == Data("12345678".utf8))
    await #expect(throws: P2PError.self) {
        try await left.sendDatagram(Data("123456789".utf8))
    }
}

@Test func streamBackpressureBlocksUntilThePeerReads() async throws {
    let limits = ResourceLimits(maxPendingBytesPerStream: 4)
    let (left, right) = FramedLink.pair(limits: limits)
    try await Task.sleep(for: .milliseconds(20))
    let outbound = try await left.openStream(.bidirectional)
    let inbound = try await right.nextInbound()
    try await outbound.send(Data("abcd".utf8))
    let blocked = Task {
        try await outbound.send(Data("efgh".utf8))
        return true
    }
    try await Task.sleep(for: .milliseconds(50))
    #expect(blocked.isCancelled == false)
    #expect(try await inbound.channel.receive() == Data("abcd".utf8))
    #expect(try await blocked.value)
    #expect(try await inbound.channel.receive() == Data("efgh".utf8))
}
