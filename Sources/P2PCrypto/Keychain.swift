import Foundation
import P2PCore
import Security

public protocol KeychainStoring: Sendable {
    func save(account: String, data: Data) async throws
    func load(account: String) async throws -> Data?
    func delete(account: String) async throws
}

public actor MemoryKeychain: KeychainStoring {
    private var items: [String: Data] = [:]

    public init() {}

    public func save(account: String, data: Data) async throws {
        items[account] = data
    }

    public func load(account: String) async throws -> Data? {
        items[account]
    }

    public func delete(account: String) async throws {
        items[account] = nil
    }
}

/// Stores the identity record as a generic password that is not synchronized and
/// is available after the first unlock. Secure Enclave key bytes in that record are
/// opaque key references, not exportable seeds.
public struct SystemKeychain: KeychainStoring {
    public var service: String

    public init(service: String = "com.swift-trellis.identity") {
        self.service = service
    }

    public func save(account: String, data: Data) async throws {
        let query = base(account)
        SecItemDelete(query as CFDictionary)
        var insert = query
        insert[kSecValueData as String] = data
        insert[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        insert[kSecAttrSynchronizable as String] = false
        let status = SecItemAdd(insert as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw P2PError.identityPersistenceFailed("SecItemAdd status \(status)")
        }
    }

    public func load(account: String) async throws -> Data? {
        var query = base(account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else {
            throw P2PError.identityPersistenceFailed("SecItemCopyMatching status \(status)")
        }
        return data
    }

    public func delete(account: String) async throws {
        let status = SecItemDelete(base(account) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw P2PError.identityPersistenceFailed("SecItemDelete status \(status)")
        }
    }

    private func base(_ account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
    }
}
