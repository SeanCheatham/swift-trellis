import Foundation
import P2PCore
import P2PCrypto

/// Roles a connected peer may exercise. Basic connectivity is `connect`.
/// The other roles are the high-leverage ones a newly registered peer does not receive.
public struct PeerRoles: OptionSet, Sendable, Equatable {
    public let rawValue: UInt8

    public init(rawValue: UInt8) {
        self.rawValue = rawValue
    }

    public static let connect = PeerRoles(rawValue: 1 << 0)
    public static let routingSlot = PeerRoles(rawValue: 1 << 1)
    public static let peerExchange = PeerRoles(rawValue: 1 << 2)
    public static let relayPriority = PeerRoles(rawValue: 1 << 3)
    public static let elevatedBandwidth = PeerRoles(rawValue: 1 << 4)

    public static let all: PeerRoles = [
        .connect, .routingSlot, .peerExchange, .relayPriority, .elevatedBandwidth,
    ]
}

public struct AdmittedPeer: Sendable, Equatable {
    public var peer: PeerID
    public var assessment: TrustAssessment
    public var address: SocketAddress?
    /// Earlier values keep a scarce slot when two peers earned the same tier.
    public var admission: Int

    public init(peer: PeerID, assessment: TrustAssessment, address: SocketAddress? = nil, admission: Int) {
        self.peer = peer
        self.assessment = assessment
        self.address = address
        self.admission = admission
    }
}

public struct RoleAssignment: Sendable, Equatable {
    public var roles: PeerRoles
    public var relayPriority: Int
    public var bandwidthQuota: Int

    public init(roles: PeerRoles, relayPriority: Int, bandwidthQuota: Int) {
        self.roles = roles
        self.relayPriority = relayPriority
        self.bandwidthQuota = bandwidthQuota
    }
}

/// Caps that stop one Apple account, or one IP prefix, from filling the overlay.
///
/// A small server farm behind a single NAT shares an IPv4 /24 (or an IPv6 /48) and
/// therefore shares `maxSlotsPerIPPrefix` routing slots. Peers that only just registered
/// stay at basic connectivity even when those caps still have room.
public struct PeeringPolicy: Sendable, Equatable {
    public var routingTableSlots: Int
    public var maxSlotsPerAccount: Int
    public var maxSlotsPerIPPrefix: Int
    public var ipv4PrefixBits: Int
    public var ipv6PrefixBits: Int
    /// Bytes this role may send each second. `Int.max` is uncapped.
    public var basicBandwidthQuota: Int
    public var routingBandwidthQuota: Int
    public var elevatedBandwidthQuota: Int

    public init(
        routingTableSlots: Int = 16,
        maxSlotsPerAccount: Int = 2,
        maxSlotsPerIPPrefix: Int = 4,
        ipv4PrefixBits: Int = 24,
        ipv6PrefixBits: Int = 48,
        basicBandwidthQuota: Int = 256 * 1024,
        routingBandwidthQuota: Int = 2 * 1024 * 1024,
        elevatedBandwidthQuota: Int = 8 * 1024 * 1024
    ) {
        self.routingTableSlots = routingTableSlots
        self.maxSlotsPerAccount = maxSlotsPerAccount
        self.maxSlotsPerIPPrefix = maxSlotsPerIPPrefix
        self.ipv4PrefixBits = ipv4PrefixBits
        self.ipv6PrefixBits = ipv6PrefixBits
        self.basicBandwidthQuota = basicBandwidthQuota
        self.routingBandwidthQuota = routingBandwidthQuota
        self.elevatedBandwidthQuota = elevatedBandwidthQuota
    }

    public static let `default` = PeeringPolicy()

    public func assign(_ peers: [AdmittedPeer]) -> [PeerID: RoleAssignment] {
        let ordered = peers.sorted { lhs, rhs in
            if lhs.assessment.tier != rhs.assessment.tier {
                return lhs.assessment.tier > rhs.assessment.tier
            }
            return lhs.admission < rhs.admission
        }
        var assigned: [PeerID: RoleAssignment] = [:]
        var perAccount: [String: Int] = [:]
        var perPrefix: [String: Int] = [:]
        var slotsUsed = 0
        for peer in ordered {
            if !peer.assessment.enforceFairness {
                assigned[peer.peer] = RoleAssignment(roles: .all, relayPriority: 100, bandwidthQuota: Int.max)
                continue
            }
            var roles: PeerRoles = .connect
            let prefix = NetworkPrefix.key(
                host: peer.address?.host,
                ipv4Bits: ipv4PrefixBits,
                ipv6Bits: ipv6PrefixBits
            )
            let accountRoom: Bool
            if let account = peer.assessment.accountID {
                accountRoom = (perAccount[account] ?? 0) < maxSlotsPerAccount
            } else {
                accountRoom = peer.assessment.introduced
            }
            let prefixRoom = (perPrefix[prefix] ?? 0) < maxSlotsPerIPPrefix
            let tableRoom = slotsUsed < routingTableSlots
            if peer.assessment.tier >= .routing, accountRoom, prefixRoom, tableRoom {
                roles.insert(.routingSlot)
                roles.insert(.peerExchange)
                slotsUsed += 1
                if let account = peer.assessment.accountID {
                    perAccount[account, default: 0] += 1
                }
                perPrefix[prefix, default: 0] += 1
                if peer.assessment.tier >= .elevated {
                    roles.insert(.relayPriority)
                    roles.insert(.elevatedBandwidth)
                }
            }
            assigned[peer.peer] = RoleAssignment(
                roles: roles,
                relayPriority: priority(for: roles),
                bandwidthQuota: quota(for: roles)
            )
        }
        return assigned
    }

    private func priority(for roles: PeerRoles) -> Int {
        if roles.contains(.relayPriority) { return 100 }
        if roles.contains(.routingSlot) { return 40 }
        return 1
    }

    private func quota(for roles: PeerRoles) -> Int {
        if roles.contains(.elevatedBandwidth) { return elevatedBandwidthQuota }
        if roles.contains(.routingSlot) { return routingBandwidthQuota }
        return basicBandwidthQuota
    }
}

enum NetworkPrefix {
    static func key(host: String?, ipv4Bits: Int, ipv6Bits: Int) -> String {
        guard let host, !host.isEmpty else { return "unknown" }
        if host.contains(":") {
            guard let groups = expandIPv6(host) else { return "unknown" }
            let bits = min(max(ipv6Bits, 0), 128)
            let masked = mask(groups, bits: bits)
            let text = masked.map { String(format: "%x", $0) }.joined(separator: ":")
            return "v6:\(text)/\(bits)"
        }
        guard let value = parseIPv4(host) else { return "name:\(host)" }
        let bits = min(max(ipv4Bits, 0), 32)
        let masked: UInt32
        if bits == 0 {
            masked = 0
        } else {
            masked = value & (~UInt32(0) << (32 - bits))
        }
        let a = (masked >> 24) & 0xff
        let b = (masked >> 16) & 0xff
        let c = (masked >> 8) & 0xff
        let d = masked & 0xff
        return "v4:\(a).\(b).\(c).\(d)/\(bits)"
    }

    private static func parseIPv4(_ text: String) -> UInt32? {
        let parts = text.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var value: UInt32 = 0
        for part in parts {
            guard let octet = UInt8(part) else { return nil }
            value = (value << 8) | UInt32(octet)
        }
        return value
    }

    private static func expandIPv6(_ text: String) -> [UInt16]? {
        var host = text
        if host.hasPrefix("["), let end = host.firstIndex(of: "]") {
            host = String(host[host.index(after: host.startIndex)..<end])
        }
        if host.contains(":::") { return nil }
        let sides = host.split(separator: "::", omittingEmptySubsequences: false)
        guard sides.count <= 2 else { return nil }
        if sides.count == 1 {
            guard let groups = parseGroups(sides[0]), groups.count == 8 else { return nil }
            return groups
        }
        let head = parseGroups(sides[0]) ?? []
        let tail = parseGroups(sides[1]) ?? []
        let zeros = 8 - head.count - tail.count
        guard zeros >= 1 else { return nil }
        return head + Array(repeating: 0, count: zeros) + tail
    }

    private static func parseGroups(_ text: Substring) -> [UInt16]? {
        if text.isEmpty { return [] }
        var groups: [UInt16] = []
        for part in text.split(separator: ":") {
            guard (1...4).contains(part.count), let value = UInt16(part, radix: 16) else { return nil }
            groups.append(value)
        }
        return groups
    }

    private static func mask(_ groups: [UInt16], bits: Int) -> [UInt16] {
        var out = groups
        var remaining = bits
        for index in 0..<out.count {
            if remaining >= 16 {
                remaining -= 16
            } else if remaining == 0 {
                out[index] = 0
            } else {
                let shift = UInt16(16 - remaining)
                out[index] = groups[index] & (~UInt16(0) << shift)
                remaining = 0
            }
        }
        return out
    }
}
