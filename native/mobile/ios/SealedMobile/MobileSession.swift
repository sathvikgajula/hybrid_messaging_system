import Foundation
import CSealedMobile

/// Swift wrapper around `sealed_mobile_abi.h`.
/// Vault keys are generated, wrapped, unwrapped, and cleansed strictly inside native C++
/// (`sealed-platform`) and NEVER cross into Swift memory.
public enum MobileSessionError: Error, Equatable {
    case locked
    case invalidArgs
    case authFailed
    case internalError
}

public final class MobileSession {
    private var handle: OpaquePointer?

    public init() throws {
        guard let h = sealed_mobile_session_create() else {
            throw MobileSessionError.internalError
        }
        self.handle = h
    }

    deinit {
        if let h = handle {
            sealed_mobile_session_destroy(h)
            handle = nil
        }
    }

    public var isUnlocked: Bool {
        guard let h = handle else { return false }
        return sealed_mobile_session_unlocked(h) != 0
    }

    public func lock() {
        if let h = handle {
            sealed_mobile_session_lock(h)
        }
    }

    public func assertUnlocked() throws {
        guard let h = handle else { throw MobileSessionError.locked }
        try Self.check(sealed_mobile_session_assert_unlocked(h))
    }

    /// Generates fresh random active+history vault keys inside native C++ and returns only the
    /// SLWK v2 Argon2id-wrapped envelope blob.
    public func provision(passphrase: Data) throws -> Data {
        guard let h = handle else { throw MobileSessionError.internalError }
        var out = Data(count: 1024)
        var written: Int = 0
        let rc: Int32 = passphrase.withUnsafeBytes { passBuf in
            out.withUnsafeMutableBytes { outBuf in
                sealed_mobile_session_provision_passphrase(
                    h,
                    passBuf.bindMemory(to: UInt8.self).baseAddress,
                    passphrase.count,
                    outBuf.bindMemory(to: UInt8.self).baseAddress,
                    outBuf.count,
                    &written
                )
            }
        }
        try Self.check(rc)
        return out.prefix(written)
    }

    public func unlock(passphrase: Data, wrappedBlob: Data) throws {
        guard let h = handle else { throw MobileSessionError.internalError }
        let rc: Int32 = passphrase.withUnsafeBytes { passBuf in
            wrappedBlob.withUnsafeBytes { wrapBuf in
                sealed_mobile_session_unlock_passphrase(
                    h,
                    passBuf.bindMemory(to: UInt8.self).baseAddress,
                    passphrase.count,
                    wrapBuf.bindMemory(to: UInt8.self).baseAddress,
                    wrappedBlob.count
                )
            }
        }
        try Self.check(rc)
    }

    public static func assertHistoryBackupOnly(path: String) throws {
        let rc = path.withCString { sealed_mobile_assert_history_backup_only($0) }
        try check(rc)
    }

    private static func check(_ rc: Int32) throws {
        switch rc {
        case Int32(SEALED_MOBILE_OK.rawValue): return
        case Int32(SEALED_MOBILE_ERR_LOCKED.rawValue): throw MobileSessionError.locked
        case Int32(SEALED_MOBILE_ERR_ARGS.rawValue): throw MobileSessionError.invalidArgs
        case Int32(SEALED_MOBILE_ERR_AUTH.rawValue): throw MobileSessionError.authFailed
        default: throw MobileSessionError.internalError
        }
    }
}
