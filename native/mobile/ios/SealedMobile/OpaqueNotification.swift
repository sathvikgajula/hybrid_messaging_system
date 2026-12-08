import Foundation
import Security

/// Opaque wake token only — never encode account, device, peer, or key material.
public struct OpaqueNotification {
    public var token: Data  // exactly 16 bytes

    public init(token: Data) {
        precondition(token.count == 16)
        self.token = token
    }

    public static func random() -> OpaqueNotification {
        var bytes = [UInt8](repeating: 0, count: 16)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        precondition(status == errSecSuccess)
        return OpaqueNotification(token: Data(bytes))
    }
}
