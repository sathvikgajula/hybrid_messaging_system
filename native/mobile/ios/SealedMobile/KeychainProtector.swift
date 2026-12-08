import Foundation
import Security

/// iOS Keychain adapter sketch for wrapped vault keys.
/// Does not claim Secure Enclave / hardware-backed PQ unless verified on device.
public enum KeychainProtectorError: Error {
    case status(OSStatus)
    case missingItem
    case badUTF8
}

public struct KeychainProtector {
    public let service: String
    public let account: String

    public init(service: String = "app.sealed.v2", account: String) {
        self.service = service
        self.account = account
    }

    /// Stores an opaque wrapping-key blob. Caller supplies already-wrapped bytes from native ABI.
    public func storeWrappedBlob(_ blob: Data) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecValueData as String: blob
        ]
        SecItemDelete(query as CFDictionary)
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else { throw KeychainProtectorError.status(status) }
    }

    public func loadWrappedBlob() throws -> Data {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data else {
            throw KeychainProtectorError.missingItem
        }
        return data
    }

    public func deleteWrappedBlob() throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainProtectorError.status(status)
        }
    }
}
