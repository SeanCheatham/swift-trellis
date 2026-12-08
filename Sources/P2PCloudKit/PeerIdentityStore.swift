import Foundation

/// The slice of CloudKit the policy needs. Tests supply a memory store.
/// `CloudKitPeerIdentityStore` talks to `CKContainer` and is what a notarized app uses.
public protocol PeerIdentityStore: Sendable {
    func currentUserRecordID() async throws -> String
    func fetch(named recordName: String) async throws -> PeerIdentityRecord?
    func find(mldsaPublicKey: Data) async throws -> [PeerIdentityRecord]
    /// Creates a record. An existing record name is an error; the store never updates one in place.
    func create(_ draft: PeerIdentityDraft) async throws -> PeerIdentityRecord
    func delete(named recordName: String) async throws
}
