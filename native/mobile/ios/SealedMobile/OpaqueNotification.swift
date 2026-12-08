import Foundation
import Security
import CSealedMobile

/// Opaque wake token only — never encode account, device, peer, or key material.
public struct OpaqueNotification: Equatable {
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

    public static func encode(token: Data) throws -> Data {
        guard token.count == 16 else { throw MobileSessionError.invalidArgs }
        var wake = sealed_mobile_wakeup()
        _ = withUnsafeMutableBytes(of: &wake.token) { dst in
            token.copyBytes(to: dst)
        }
        var out = Data(count: 64)
        var written: Int = 0
        let rc = out.withUnsafeMutableBytes { outBuf in
            sealed_mobile_wakeup_encode(&wake, outBuf.bindMemory(to: UInt8.self).baseAddress, outBuf.count, &written)
        }
        guard rc == Int32(SEALED_MOBILE_OK.rawValue) else { throw MobileSessionError.internalError }
        return out.prefix(written)
    }

    public static func decode(_ bytes: Data) throws -> Data {
        var wake = sealed_mobile_wakeup()
        let rc = bytes.withUnsafeBytes { inBuf in
            sealed_mobile_wakeup_decode(inBuf.bindMemory(to: UInt8.self).baseAddress, bytes.count, &wake)
        }
        guard rc == Int32(SEALED_MOBILE_OK.rawValue) else { throw MobileSessionError.internalError }
        return withUnsafeBytes(of: &wake.token) { Data($0) }
    }
}
