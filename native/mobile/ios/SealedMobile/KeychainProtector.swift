import Foundation
import Security

public enum KeychainProtectorError: Error {
    case status(OSStatus)
    case missingItem
    case badUTF8
}

/// Device-only storage for opaque, already-wrapped envelopes. This is not
/// evidence of Secure Enclave backing, freshness, or hardware rollback protection.
public struct KeychainProtector {
    public let service: String
    public let account: String

    public init(service: String = "app.sealed.v2", account: String) {
        self.service = service
        self.account = account
    }

    private var identity: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: false
        ]
    }

    public func storeWrappedBlob(_ blob: Data) throws {
        guard !blob.isEmpty else { throw KeychainProtectorError.status(errSecParam) }
        let attributes: [String: Any] = [
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecValueData as String: blob
        ]
        let add = identity.merging(attributes) { _, new in new }
        var status = SecItemAdd(add as CFDictionary, nil)
        if status == errSecDuplicateItem {
            // A failed replacement must not remove the previous envelope.
            status = SecItemUpdate(identity as CFDictionary, attributes as CFDictionary)
        }
        guard status == errSecSuccess else { throw KeychainProtectorError.status(status) }
    }

    public func loadWrappedBlob() throws -> Data {
        var query = identity
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { throw KeychainProtectorError.missingItem }
        guard status == errSecSuccess else { throw KeychainProtectorError.status(status) }
        guard let data = item as? Data, !data.isEmpty else {
            throw KeychainProtectorError.status(errSecDecode)
        }
        return data
    }

    public func deleteWrappedBlob() throws {
        let status = SecItemDelete(identity as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainProtectorError.status(status)
        }
    }
}
