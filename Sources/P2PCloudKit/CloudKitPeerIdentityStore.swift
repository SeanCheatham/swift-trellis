import CloudKit
import Foundation

/// Public-database client for `PeerIdentity` records.
///
/// Configure the container in the CloudKit dashboard before shipping:
/// - Security roles: authenticated `_create` and `_read` only. Leave `_write` unset.
///   `CloudKitSecurityRoles` is that same set. In-place write would let a client swap a
///   key into a slot and keep Apple's original `creationDate`.
/// - CloudKit Web Services: disabled. The public database is then reachable only from a
///   Developer ID–notarized Mac app, an iOS app, or a CLI inside an app bundle that carries
///   the team's provisioning profile, and only while an iCloud user is signed in.
///   App Store distribution is not required.
/// - Record type `PeerIdentity` in the public database, with `mldsaPublicKey` queryable.
///
/// `scope` selects `CKContainer.default()` or a shared team container such as
/// `iCloud.com.example.trellis`. This type is not linked by `P2PCore`, `P2PCrypto`, or `p2p-relay`.
public final class CloudKitPeerIdentityStore: PeerIdentityStore, @unchecked Sendable {
    private let container: CKContainer
    private let database: CKDatabase
    private let maxSlotsPerAccount: Int

    public init(configuration: CloudKitTrustConfiguration) {
        switch configuration.scope {
        case .perApp:
            container = .default()
        case .sharedTeam(let identifier):
            container = CKContainer(identifier: identifier)
        }
        database = container.publicCloudDatabase
        maxSlotsPerAccount = configuration.maxSlotsPerAccount
    }

    public func currentUserRecordID() async throws -> String {
        do {
            let identifier = try await container.userRecordID()
            return identifier.recordName
        } catch {
            throw PeerIdentityError.cloudUnavailable(String(describing: error))
        }
    }

    public func fetch(named recordName: String) async throws -> PeerIdentityRecord? {
        do {
            let record = try await database.record(for: CKRecord.ID(recordName: recordName))
            return try decode(record)
        } catch let error as CKError where error.code == .unknownItem {
            return nil
        } catch let error as PeerIdentityError {
            throw error
        } catch {
            throw transport(error)
        }
    }

    public func find(mldsaPublicKey: Data) async throws -> [PeerIdentityRecord] {
        let predicate = NSPredicate(format: "%K == %@", PeerIdentitySchema.mldsaPublicKey, mldsaPublicKey as NSData)
        let query = CKQuery(recordType: PeerIdentitySchema.recordType, predicate: predicate)
        do {
            let (matches, _) = try await database.records(matching: query, resultsLimit: 8)
            var found: [PeerIdentityRecord] = []
            for (_, result) in matches {
                switch result {
                case .success(let record):
                    found.append(try decode(record))
                case .failure(let error):
                    throw transport(error)
                }
            }
            return found
        } catch let error as PeerIdentityError {
            throw error
        } catch {
            throw transport(error)
        }
    }

    public func create(_ draft: PeerIdentityDraft) async throws -> PeerIdentityRecord {
        let user = try await currentUserRecordID()
        guard draft.creatorUserRecordID == user else { throw PeerIdentityError.creatorMismatch }
        guard draft.slot >= 0, draft.slot < maxSlotsPerAccount else {
            throw PeerIdentityError.slotLimit(maxSlotsPerAccount)
        }
        guard PeerRecordName.make(userRecordID: user, slot: draft.slot) == draft.recordName else {
            throw PeerIdentityError.recordNameMismatch
        }
        if try await fetch(named: draft.recordName) != nil {
            throw PeerIdentityError.immutableRecord(draft.recordName)
        }
        let recordID = CKRecord.ID(recordName: draft.recordName)
        let record = CKRecord(recordType: PeerIdentitySchema.recordType, recordID: recordID)
        record[PeerIdentitySchema.mldsaPublicKey] = draft.mldsaPublicKey as NSData
        record[PeerIdentitySchema.peerID] = draft.peerID as NSData
        record[PeerIdentitySchema.slot] = NSNumber(value: draft.slot)
        do {
            // `.ifServerRecordUnchanged` on a record we have never fetched cannot update an
            // existing row. A lost race comes back as `serverRecordChanged`, which we refuse.
            let saved = try await database.modifyRecords(
                saving: [record],
                deleting: [],
                savePolicy: .ifServerRecordUnchanged,
                atomically: true
            )
            guard let outcome = saved.saveResults[recordID] else {
                throw PeerIdentityError.cloudUnavailable("CloudKit returned no save result")
            }
            switch outcome {
            case .success(let stored):
                let decoded = try decode(stored)
                guard decoded.creatorUserRecordID == user else { throw PeerIdentityError.creatorMismatch }
                return decoded
            case .failure(let error):
                throw mapSaveError(error, recordName: draft.recordName)
            }
        } catch let error as PeerIdentityError {
            throw error
        } catch {
            throw mapSaveError(error, recordName: draft.recordName)
        }
    }

    public func delete(named recordName: String) async throws {
        do {
            _ = try await database.deleteRecord(withID: CKRecord.ID(recordName: recordName))
        } catch let error as CKError where error.code == .unknownItem {
            return
        } catch {
            throw transport(error)
        }
    }

    private func bytes(_ record: CKRecord, _ key: String) -> Data? {
        if let data = record[key] as? Data { return data }
        if let data = record[key] as? NSData { return data as Data }
        return nil
    }

    private func decode(_ record: CKRecord) throws -> PeerIdentityRecord {
        guard
            let key = bytes(record, PeerIdentitySchema.mldsaPublicKey),
            let peer = bytes(record, PeerIdentitySchema.peerID),
            let slotNumber = record[PeerIdentitySchema.slot] as? NSNumber,
            let created = record.creationDate,
            let modified = record.modificationDate,
            let creator = record.creatorUserRecordID?.recordName
        else {
            throw PeerIdentityError.malformedRecord
        }
        return PeerIdentityRecord(
            recordName: record.recordID.recordName,
            creatorUserRecordID: creator,
            slot: slotNumber.intValue,
            mldsaPublicKey: key,
            peerID: peer,
            creationDate: created,
            modificationDate: modified
        )
    }

    private func mapSaveError(_ error: Error, recordName: String) -> PeerIdentityError {
        if isConflict(error) { return .immutableRecord(recordName) }
        return transport(error)
    }

    private func isConflict(_ error: Error) -> Bool {
        guard let ck = error as? CKError else { return false }
        if ck.code == .serverRecordChanged || ck.code == .serverRejectedRequest || ck.code == .batchRequestFailed {
            return true
        }
        if let partial = ck.partialErrorsByItemID {
            for value in partial.values {
                if let item = value as? CKError,
                   item.code == .serverRecordChanged || item.code == .serverRejectedRequest {
                    return true
                }
            }
        }
        return false
    }

    private func transport(_ error: Error) -> PeerIdentityError {
        .cloudUnavailable(String(describing: error))
    }
}
