import Foundation
import P2PCore
import P2PCrypto

public enum PeerIdentityError: Error, Sendable, Equatable, CustomStringConvertible {
    case slotLimit(Int)
    case immutableRecord(String)
    case creatorMismatch
    case recordNameMismatch
    case mutatedRecord(String)
    case webServicesForbidden
    case insecureRoles
    case invalidContainer(String)
    case cacheSignatureInvalid
    case cloudUnavailable(String)
    case notRegistered
    case keyMismatch
    case malformedRecord
    case invalidEpochProof

    public var isTransportFailure: Bool {
        if case .cloudUnavailable = self { return true }
        return false
    }

    public var description: String {
        switch self {
        case .slotLimit(let slots):
            return "account already holds \(slots) peer slots"
        case .immutableRecord(let name):
            return "refusing to overwrite \(name)"
        case .creatorMismatch:
            return "record creator does not match the slot owner"
        case .recordNameMismatch:
            return "record name does not match its slot"
        case .mutatedRecord(let name):
            return "record \(name) was modified after creation"
        case .webServicesForbidden:
            return "CloudKit Web Services must stay disabled"
        case .insecureRoles:
            return "CloudKit security roles must allow authenticated create and read, and must forbid write"
        case .invalidContainer(let identifier):
            return "container identifier \(identifier) is not an iCloud container"
        case .cacheSignatureInvalid:
            return "identity cache signature is invalid"
        case .cloudUnavailable(let reason):
            return "CloudKit is unavailable: \(reason)"
        case .notRegistered:
            return "peer has no CloudKit identity record"
        case .keyMismatch:
            return "CloudKit record is not bound to this ML-DSA-65 key"
        case .malformedRecord:
            return "CloudKit record is missing identity fields"
        case .invalidEpochProof:
            return "epoch proof is not a valid continuation of this peer's chain"
        }
    }
}

/// `peer-<creatorUserRecordID>-slot<0..N>`.
/// The user-record component is the name Apple stamps in `creatorUserRecordID`, which a client cannot forge.
public enum PeerRecordName {
    public static func make(userRecordID: String, slot: Int) -> String {
        "peer-\(userRecordID)-slot\(slot)"
    }

    public static func parse(_ name: String) -> (userRecordID: String, slot: Int)? {
        guard name.hasPrefix("peer-"), let marker = name.range(of: "-slot", options: .backwards) else {
            return nil
        }
        let userStart = name.index(name.startIndex, offsetBy: 5)
        guard userStart < marker.lowerBound else { return nil }
        let user = String(name[userStart..<marker.lowerBound])
        let slotText = name[marker.upperBound...]
        guard !user.isEmpty, let slot = Int(slotText), slot >= 0, String(slot) == slotText else {
            return nil
        }
        return (user, slot)
    }
}

public enum PeerIdentitySchema {
    public static let recordType = "PeerIdentity"
    /// Bytes. Mark this field queryable in the CloudKit dashboard so peers can be fetched by public key.
    public static let mldsaPublicKey = "mldsaPublicKey"
    public static let peerID = "peerID"
    public static let slot = "slot"
}

/// Dashboard security roles for the public database.
/// Authenticated users may create and read. In-place write is absent, so a key cannot be
/// swapped into a record whose `creationDate` Apple already stamped.
public enum CloudKitDatabasePrivilege: String, Sendable, Equatable, CaseIterable {
    case create
    case read
    case write
}

public enum CloudKitSecurityRoles {
    public static let authenticated: Set<CloudKitDatabasePrivilege> = [.create, .read]
    public static let world: Set<CloudKitDatabasePrivilege> = []

    public static func validate(
        authenticated: Set<CloudKitDatabasePrivilege>,
        world: Set<CloudKitDatabasePrivilege> = []
    ) throws {
        guard world.isEmpty, authenticated == Self.authenticated else {
            throw PeerIdentityError.insecureRoles
        }
    }
}

public enum CloudKitContainerScope: Sendable, Equatable {
    /// `CKContainer.default()`, the container named by this app's iCloud entitlement.
    case perApp
    /// A container shared by the team's apps, for example `iCloud.com.example.trellis`.
    case sharedTeam(String)

    public var containerIdentifier: String? {
        switch self {
        case .perApp:
            return nil
        case .sharedTeam(let identifier):
            return identifier
        }
    }
}

/// How long a signed cache entry may satisfy a handshake.
public struct IdentityCacheTTL: Sendable, Equatable {
    /// Skip CloudKit while the entry is younger than this.
    public var fresh: Duration
    /// Still accept the entry when CloudKit cannot be reached.
    public var offline: Duration

    public init(fresh: Duration = .seconds(6 * 60 * 60), offline: Duration = .seconds(7 * 24 * 60 * 60)) {
        self.fresh = fresh
        self.offline = offline
    }

    public static func contains(_ age: TimeInterval, limit: Duration) -> Bool {
        age >= 0 && age < DurationSeconds.timeInterval(limit)
    }
}

/// Birth age plus a run of consecutive epoch proofs. Either one alone stays at `basic`,
/// so a dormant pre-farmed account and a brand-new but chatty account both miss the high-leverage roles.
public struct TrustTierCriteria: Sendable, Equatable {
    public var routingMinAge: Duration
    public var routingMinEpochs: Int
    public var elevatedMinAge: Duration
    public var elevatedMinEpochs: Int
    public var epochLength: Duration
    /// A proof for the previous epoch is still accepted, so a boundary does not break the chain.
    public var epochSkew: Int

    public init(
        routingMinAge: Duration = .seconds(7 * 24 * 60 * 60),
        routingMinEpochs: Int = 4,
        elevatedMinAge: Duration = .seconds(30 * 24 * 60 * 60),
        elevatedMinEpochs: Int = 12,
        epochLength: Duration = .seconds(24 * 60 * 60),
        epochSkew: Int = 1
    ) {
        self.routingMinAge = routingMinAge
        self.routingMinEpochs = routingMinEpochs
        self.elevatedMinAge = elevatedMinAge
        self.elevatedMinEpochs = elevatedMinEpochs
        self.epochLength = epochLength
        self.epochSkew = epochSkew
    }

    public static let `default` = TrustTierCriteria()

    public func tier(bornAt: Date, now: Date, activeEpochs: Int) -> TrustTier {
        let age = now.timeIntervalSince(bornAt)
        if age >= DurationSeconds.timeInterval(elevatedMinAge), activeEpochs >= elevatedMinEpochs {
            return .elevated
        }
        if age >= DurationSeconds.timeInterval(routingMinAge), activeEpochs >= routingMinEpochs {
            return .routing
        }
        return .basic
    }

    public func epochIndex(at date: Date) -> UInt64 {
        let length = DurationSeconds.timeInterval(epochLength)
        guard length > 0 else { return 0 }
        let elapsed = date.timeIntervalSince1970
        guard elapsed > 0 else { return 0 }
        return UInt64(elapsed / length)
    }
}

public struct CloudKitTrustConfiguration: Sendable, Equatable {
    public var scope: CloudKitContainerScope
    public var maxSlotsPerAccount: Int
    public var cacheTTL: IdentityCacheTTL
    public var tierCriteria: TrustTierCriteria

    /// Web Services stay off. A throw here is the code-side half of that dashboard setting:
    /// only a signed app with the team's provisioning profile, inside an iCloud session, can use the container.
    public init(
        scope: CloudKitContainerScope = .perApp,
        maxSlotsPerAccount: Int = 4,
        cacheTTL: IdentityCacheTTL = IdentityCacheTTL(),
        tierCriteria: TrustTierCriteria = .default,
        allowsWebServices: Bool = false
    ) throws {
        if allowsWebServices { throw PeerIdentityError.webServicesForbidden }
        if maxSlotsPerAccount < 1 { throw PeerIdentityError.slotLimit(maxSlotsPerAccount) }
        if DurationSeconds.timeInterval(tierCriteria.epochLength) <= 0 {
            throw PeerIdentityError.malformedRecord
        }
        if case .sharedTeam(let identifier) = scope {
            guard identifier.hasPrefix("iCloud."), identifier.count > "iCloud.".count else {
                throw PeerIdentityError.invalidContainer(identifier)
            }
        }
        self.scope = scope
        self.maxSlotsPerAccount = maxSlotsPerAccount
        self.cacheTTL = cacheTTL
        self.tierCriteria = tierCriteria
    }
}

enum DurationSeconds {
    static func timeInterval(_ duration: Duration) -> TimeInterval {
        let parts = duration.components
        return TimeInterval(parts.seconds) + TimeInterval(parts.attoseconds) / 1e18
    }
}

public struct PeerIdentityDraft: Sendable, Equatable {
    public var recordName: String
    public var creatorUserRecordID: String
    public var slot: Int
    public var mldsaPublicKey: Data
    public var peerID: Data

    public init(
        recordName: String,
        creatorUserRecordID: String,
        slot: Int,
        mldsaPublicKey: Data,
        peerID: Data
    ) {
        self.recordName = recordName
        self.creatorUserRecordID = creatorUserRecordID
        self.slot = slot
        self.mldsaPublicKey = mldsaPublicKey
        self.peerID = peerID
    }
}

public struct PeerIdentityRecord: Sendable, Equatable {
    public var recordName: String
    public var creatorUserRecordID: String
    public var slot: Int
    public var mldsaPublicKey: Data
    public var peerID: Data
    /// Apple's server stamp. Replacing a key deletes this record and creates another, so this date changes.
    public var creationDate: Date
    public var modificationDate: Date

    public init(
        recordName: String,
        creatorUserRecordID: String,
        slot: Int,
        mldsaPublicKey: Data,
        peerID: Data,
        creationDate: Date,
        modificationDate: Date
    ) {
        self.recordName = recordName
        self.creatorUserRecordID = creatorUserRecordID
        self.slot = slot
        self.mldsaPublicKey = mldsaPublicKey
        self.peerID = peerID
        self.creationDate = creationDate
        self.modificationDate = modificationDate
    }
}
