import Foundation
import CSealedMobile

public struct VaultStatus: Codable, Equatable {
    public let account: String
    public let device: String
    public let label: String
    public let is_root: Bool
    public let direct: String
    public let group: String
    public let can_send_direct: Bool
    public let can_send_group: Bool
    public let retention_days: UInt32
    public let auto_lock_minutes: UInt32
    public let hide_previews: Bool
    public let no_clobber: Bool
}

public struct MobileContact: Codable, Equatable, Identifiable {
    public var id: String { peer }
    public let peer: String
    public let label: String
    public let trust: String
    public let key_changed: Bool?
    public let identity_pinned: Bool?
}

public struct MobileDevice: Codable, Equatable, Identifiable {
    public var id: String { device }
    public let device: String
    public let label: String
    public let role: String
    public let status: String
    public let is_self: Bool
}

public struct MobileDirectMessage: Codable, Equatable {
    public let dir: String
    public let status: String
    public let epoch: UInt64
    public let index: UInt64
    public let body: String
}

public struct MobileDirectReceiveResult: Equatable {
    public let plaintext: Data
    public let ackWire: Data
}

/// High-level Swift client over `sealed_mobile_vault` (SQLCipher + SLWK v2 Argon2id).
/// Raw vault keys and ML-DSA-65 private keys remain strictly inside native C++.
public final class SealedVaultClient {
    private var handle: OpaquePointer?

    private init(handle: OpaquePointer) {
        self.handle = handle
    }

    deinit {
        if let h = handle {
            sealed_mobile_vault_destroy(h)
            handle = nil
        }
    }

    public static func create(rootPath: String, passphrase: Data, label: String = "ios-local") throws -> SealedVaultClient {
        var h: OpaquePointer?
        let rc: Int32 = rootPath.withCString { rptr in
            label.withCString { lptr in
                passphrase.withUnsafeBytes { pbuf in
                    sealed_mobile_vault_create(
                        rptr,
                        pbuf.bindMemory(to: UInt8.self).baseAddress,
                        passphrase.count,
                        lptr,
                        &h
                    )
                }
            }
        }
        try check(rc)
        guard let vault = h else { throw MobileSessionError.internalError }
        return SealedVaultClient(handle: vault)
    }

    public static func open(rootPath: String, passphrase: Data) throws -> SealedVaultClient {
        var h: OpaquePointer?
        let rc: Int32 = rootPath.withCString { rptr in
            passphrase.withUnsafeBytes { pbuf in
                sealed_mobile_vault_open(
                    rptr,
                    pbuf.bindMemory(to: UInt8.self).baseAddress,
                    passphrase.count,
                    &h
                )
            }
        }
        try check(rc)
        guard let vault = h else { throw MobileSessionError.internalError }
        return SealedVaultClient(handle: vault)
    }

    public static func createPendingLink(
        rootPath: String,
        passphrase: Data,
        requestOutPath: String,
        label: String = "ios-linked",
        ttlSeconds: Int64 = 600
    ) throws -> SealedVaultClient {
        var h: OpaquePointer?
        let rc: Int32 = rootPath.withCString { rptr in
            requestOutPath.withCString { reqPtr in
                label.withCString { lptr in
                    passphrase.withUnsafeBytes { pbuf in
                        sealed_mobile_vault_create_pending_link(
                            rptr,
                            pbuf.bindMemory(to: UInt8.self).baseAddress,
                            passphrase.count,
                            reqPtr,
                            lptr,
                            ttlSeconds,
                            &h
                        )
                    }
                }
            }
        }
        try check(rc)
        guard let vault = h else { throw MobileSessionError.internalError }
        return SealedVaultClient(handle: vault)
    }

    public var isUnlocked: Bool {
        guard let h = handle else { return false }
        return sealed_mobile_vault_unlocked(h) != 0
    }

    public func lock() {
        if let h = handle {
            sealed_mobile_vault_lock(h)
        }
    }

    public func unlock(passphrase: Data) throws {
        guard let h = handle else { throw MobileSessionError.locked }
        let rc: Int32 = passphrase.withUnsafeBytes { pbuf in
            sealed_mobile_vault_unlock(h, pbuf.bindMemory(to: UInt8.self).baseAddress, passphrase.count)
        }
        try Self.check(rc)
    }

    public func status() throws -> VaultStatus {
        guard let h = handle else { throw MobileSessionError.locked }
        var cstr: UnsafeMutablePointer<CChar>?
        try Self.check(sealed_mobile_vault_status_json(h, &cstr))
        defer { sealed_mobile_free_string(cstr) }
        guard let ptr = cstr, let data = String(cString: ptr).data(using: .utf8) else {
            throw MobileSessionError.internalError
        }
        return try JSONDecoder().decode(VaultStatus.self, from: data)
    }

    public func upsertContact(peerHex64: String, label: String, locallyMarked: Bool) throws {
        guard let h = handle else { throw MobileSessionError.locked }
        let rc = peerHex64.withCString { p in
            label.withCString { l in
                sealed_mobile_vault_upsert_contact(h, p, l, locallyMarked ? 1 : 0)
            }
        }
        try Self.check(rc)
    }

    public func removeContact(peerHex64: String) throws {
        guard let h = handle else { throw MobileSessionError.locked }
        try Self.check(peerHex64.withCString { sealed_mobile_vault_remove_contact(h, $0) })
    }

    public func contacts() throws -> [MobileContact] {
        guard let h = handle else { throw MobileSessionError.locked }
        var cstr: UnsafeMutablePointer<CChar>?
        try Self.check(sealed_mobile_vault_contacts_json(h, &cstr))
        defer { sealed_mobile_free_string(cstr) }
        guard let ptr = cstr, let data = String(cString: ptr).data(using: .utf8) else {
            throw MobileSessionError.internalError
        }
        return try JSONDecoder().decode([MobileContact].self, from: data)
    }

    public func approveDeviceLink(requestPath: String, credentialOutPath: String, ttlSeconds: Int64 = 30 * 86400) throws {
        guard let h = handle else { throw MobileSessionError.locked }
        let rc = requestPath.withCString { rq in
            credentialOutPath.withCString { cr in
                sealed_mobile_vault_approve_link(h, rq, cr, ttlSeconds)
            }
        }
        try Self.check(rc)
    }

    public func completeDeviceLink(credentialPath: String) throws {
        guard let h = handle else { throw MobileSessionError.locked }
        try Self.check(credentialPath.withCString { sealed_mobile_vault_complete_link(h, $0) })
    }

    public func devices() throws -> [MobileDevice] {
        guard let h = handle else { throw MobileSessionError.locked }
        var cstr: UnsafeMutablePointer<CChar>?
        try Self.check(sealed_mobile_vault_devices_json(h, &cstr))
        defer { sealed_mobile_free_string(cstr) }
        guard let ptr = cstr, let data = String(cString: ptr).data(using: .utf8) else {
            throw MobileSessionError.internalError
        }
        return try JSONDecoder().decode([MobileDevice].self, from: data)
    }

    public func rotateDeviceKey() throws {
        guard let h = handle else { throw MobileSessionError.locked }
        try Self.check(sealed_mobile_vault_rotate_device(h))
    }

    public func revokeDevice(deviceHex64: String, revocationOutPath: String = "") throws {
        guard let h = handle else { throw MobileSessionError.locked }
        let rc = deviceHex64.withCString { d in
            revocationOutPath.withCString { r in
                sealed_mobile_vault_revoke_device(h, d, r)
            }
        }
        try Self.check(rc)
    }

    public func setPrivacy(retentionDays: UInt32, autoLockMinutes: UInt32, hidePreviews: Bool, noClobber: Bool) throws {
        guard let h = handle else { throw MobileSessionError.locked }
        try Self.check(
            sealed_mobile_vault_set_privacy(
                h,
                retentionDays,
                autoLockMinutes,
                hidePreviews ? 1 : 0,
                noClobber ? 1 : 0
            )
        )
    }

    public func exportHistoryBackup(destination: String, backupPassphrase: Data) throws {
        guard let h = handle else { throw MobileSessionError.locked }
        let rc: Int32 = destination.withCString { dst in
            backupPassphrase.withUnsafeBytes { pbuf in
                sealed_mobile_vault_backup_export(
                    h,
                    dst,
                    pbuf.bindMemory(to: UInt8.self).baseAddress,
                    backupPassphrase.count
                )
            }
        }
        try Self.check(rc)
    }

    public func importHistoryBackup(source: String, backupPassphrase: Data) throws -> UInt32 {
        guard let h = handle else { throw MobileSessionError.locked }
        var rows: UInt32 = 0
        let rc: Int32 = source.withCString { src in
            backupPassphrase.withUnsafeBytes { pbuf in
                sealed_mobile_vault_backup_import(
                    h,
                    src,
                    pbuf.bindMemory(to: UInt8.self).baseAddress,
                    backupPassphrase.count,
                    &rows
                )
            }
        }
        try Self.check(rc)
        return rows
    }

    public static func sealFile(inputPath: String, objectDir: String, keyOutPath: String) throws {
        let rc = inputPath.withCString { inp in
            objectDir.withCString { outd in
                keyOutPath.withCString { kp in
                    sealed_mobile_file_seal(inp, outd, kp)
                }
            }
        }
        try check(rc)
    }

    public static func repairFile(shardsDir: String, manifestPath: String, keyInPath: String) throws {
        let rc = shardsDir.withCString { sd in
            manifestPath.withCString { mp in
                keyInPath.withCString { kp in
                    sealed_mobile_file_repair(sd, mp, kp)
                }
            }
        }
        try check(rc)
    }

    public static func openFile(shardsDir: String, manifestPath: String, keyInPath: String, outputPath: String, noClobber: Bool = true) throws {
        let rc = shardsDir.withCString { sd in
            manifestPath.withCString { mp in
                keyInPath.withCString { kp in
                    outputPath.withCString { op in
                        sealed_mobile_file_open(sd, mp, kp, op, noClobber ? 1 : 0)
                    }
                }
            }
        }
        try check(rc)
    }

    // --- Owner-selected D2b direct-messaging dev candidate (zero private key export) ---

    public func exportRootVerifyKey() throws -> Data {
        guard let h = handle else { throw MobileSessionError.locked }
        var buf = Data(count: 2048)
        var outLen: Int = 0
        let rc: Int32 = buf.withUnsafeMutableBytes { ptr in
            sealed_mobile_vault_export_root_vk(h, ptr.bindMemory(to: UInt8.self).baseAddress, ptr.count, &outLen)
        }
        try Self.check(rc)
        return buf.prefix(outLen)
    }

    public func pinPeer(deviceHex64: String, rootVerifyKey: Data, label: String) throws {
        guard let h = handle else { throw MobileSessionError.locked }
        let rc: Int32 = deviceHex64.withCString { dptr in
            label.withCString { lptr in
                rootVerifyKey.withUnsafeBytes { rbuf in
                    sealed_mobile_vault_pin_peer(h, dptr, rbuf.bindMemory(to: UInt8.self).baseAddress, rootVerifyKey.count, lptr)
                }
            }
        }
        try Self.check(rc)
    }

    public func peerNumber(deviceHex64: String) throws -> String {
        guard let h = handle else { throw MobileSessionError.locked }
        var number: UnsafeMutablePointer<CChar>?
        try Self.check(deviceHex64.withCString { sealed_mobile_vault_peer_number(h, $0, &number) })
        guard let value = number else { throw MobileSessionError.internalError }
        defer { sealed_mobile_free_string(value) }
        return String(cString: value)
    }

    public func confirmPeer(deviceHex64: String, digits: String, sawChange: Bool) throws {
        guard let h = handle else { throw MobileSessionError.locked }
        guard !digits.utf8.contains(0), !deviceHex64.utf8.contains(0) else {
            throw MobileSessionError.internalError
        }
        let rc = deviceHex64.withCString { peer in
            digits.withCString { sealed_mobile_vault_confirm_peer(h, peer, $0, sawChange ? 1 : 0) }
        }
        try Self.check(rc)
    }

    public func exportPrekeyBundle() throws -> Data {
        guard let h = handle else { throw MobileSessionError.locked }
        var buf = Data(count: 32768)
        var outLen: Int = 0
        let rc: Int32 = buf.withUnsafeMutableBytes { ptr in
            sealed_mobile_vault_export_prekey_bundle(h, ptr.bindMemory(to: UInt8.self).baseAddress, ptr.count, &outLen)
        }
        try Self.check(rc)
        return buf.prefix(outLen)
    }

    public func sendDirectMessage(peerHex64: String, plaintext: Data, peerBundle: Data? = nil) throws -> Data {
        guard let h = handle else { throw MobileSessionError.locked }
        var wire = Data(count: max(65536, plaintext.count + 32768))
        var wireLen: Int = 0
        let rc: Int32 = peerHex64.withCString { pptr in
            plaintext.withUnsafeBytes { ptBuf in
                wire.withUnsafeMutableBytes { wBuf in
                    if let b = peerBundle {
                        return b.withUnsafeBytes { bBuf in
                            sealed_mobile_vault_dm_send(
                                h, pptr,
                                ptBuf.bindMemory(to: UInt8.self).baseAddress, plaintext.count,
                                bBuf.bindMemory(to: UInt8.self).baseAddress, b.count,
                                wBuf.bindMemory(to: UInt8.self).baseAddress, wBuf.count, &wireLen
                            )
                        }
                    } else {
                        return sealed_mobile_vault_dm_send(
                            h, pptr,
                            ptBuf.bindMemory(to: UInt8.self).baseAddress, plaintext.count,
                            nil, 0,
                            wBuf.bindMemory(to: UInt8.self).baseAddress, wBuf.count, &wireLen
                        )
                    }
                }
            }
        }
        try Self.check(rc)
        return wire.prefix(wireLen)
    }

    public func receiveDirectWire(_ wire: Data) throws -> MobileDirectReceiveResult {
        guard let h = handle else { throw MobileSessionError.locked }
        var pt = Data(count: max(4096, wire.count))
        var ack = Data(count: 256)
        var ptLen: Int = 0
        var ackLen: Int = 0
        let rc: Int32 = wire.withUnsafeBytes { wBuf in
            pt.withUnsafeMutableBytes { ptBuf in
                ack.withUnsafeMutableBytes { ackBuf in
                    sealed_mobile_vault_dm_recv(
                        h, wBuf.bindMemory(to: UInt8.self).baseAddress, wire.count,
                        ptBuf.bindMemory(to: UInt8.self).baseAddress, ptBuf.count, &ptLen,
                        ackBuf.bindMemory(to: UInt8.self).baseAddress, ackBuf.count, &ackLen
                    )
                }
            }
        }
        try Self.check(rc)
        return MobileDirectReceiveResult(plaintext: pt.prefix(ptLen), ackWire: ack.prefix(ackLen))
    }

    public func directHistory(peerHex64: String) throws -> [MobileDirectMessage] {
        guard let h = handle else { throw MobileSessionError.locked }
        var cstr: UnsafeMutablePointer<CChar>?
        try Self.check(peerHex64.withCString { sealed_mobile_vault_dm_history_json(h, $0, &cstr) })
        defer { sealed_mobile_free_string(cstr) }
        guard let ptr = cstr, let data = String(cString: ptr).data(using: .utf8) else {
            throw MobileSessionError.internalError
        }
        return try JSONDecoder().decode([MobileDirectMessage].self, from: data)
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
