import Darwin
import Foundation
import SealedMobile
import SwiftUI

func check(_ ok: Bool, _ label: String) throws {
    if !ok {
        throw NSError(domain: "SealedMobileSmoke", code: 1, userInfo: [NSLocalizedDescriptionKey: "FAIL: \(label)"])
    }
    print("ok \(label)")
}

@main
struct SealedMobileSmokeMain {
    @MainActor
    private static func checkSceneLock(_ root: URL) throws {
        let pass = "synthetic-scene-lock-pass"
        let model = SealedAppModel(vaultRoot: root.appendingPathComponent("scene").path, monitorSystem: false)
        model.unlockOrCreate(passphrase: pass)
        model.addContact(peerHex64: String(repeating: "b", count: 64), label: "Synthetic")
        let identity = model.status
        let contacts = model.contacts
        let devices = model.devices
        try check(model.isUnlocked && identity != nil && contacts.count == 1 && !devices.isEmpty,
                  "swift scene has populated synthetic account")

        for phase in [ScenePhase.inactive, .background] {
            model.lastError = "old session"
            model.handleScenePhase(phase)
            // No yield here. Lock and redaction must finish before the callback returns.
            try check(!model.isUnlocked && model.status == nil && model.contacts.isEmpty &&
                      model.devices.isEmpty, "swift \(phase) locks synchronously")
            try check(model.lastError == nil, "swift \(phase) clears previous errors")
            model.handleScenePhase(phase)
            model.handleScenePhase(.active)
            model.refresh()
            try check(!model.isUnlocked && model.status == nil && model.contacts.isEmpty &&
                      model.devices.isEmpty, "swift \(phase) stays locked after resume and native refresh")
            model.unlockOrCreate(passphrase: "incorrect")
            try check(!model.isUnlocked && model.lastError != nil && model.status == nil,
                      "swift \(phase) requires reauthentication")
            model.unlockOrCreate(passphrase: pass)
            try check(model.isUnlocked && model.status == identity && model.contacts == contacts &&
                      model.devices == devices && model.lastError == nil,
                      "swift \(phase) restores only after explicit unlock")
        }
        model.lockVault()
    }

    @MainActor
    static func main() {
        do {
            let fm = FileManager.default
            let baseDir = CommandLine.arguments.count > 1
                ? URL(fileURLWithPath: CommandLine.arguments[1])
                : fm.temporaryDirectory
            let scratch = baseDir.appendingPathComponent("sealed-swift-smoke-\(UUID().uuidString)")
            try fm.createDirectory(at: scratch, withIntermediateDirectories: true,
                                   attributes: [.posixPermissions: 0o700])
            defer { try? fm.removeItem(at: scratch) }
            // Foundation can shorten /private/var to the /var symlink even after
            // resolvingSymlinksInPath(). Keep SQLCipher's NOFOLLOW policy intact.
            guard let physical = realpath(scratch.path, nil) else {
                throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
            }
            defer { free(physical) }
            let root = URL(fileURLWithPath: String(cString: physical), isDirectory: true)
            try checkSceneLock(root)

            let pass = Data("swiftpm-production-argon2id-pass".utf8)
            let bpass = Data("swiftpm-backup-pass-99".utf8)
            let acctPath = root.appendingPathComponent("acct").path

            // 1. Account create, honest Gate D/G disabled status, background resign-active lock.
            let vault = try SealedVaultClient.create(rootPath: acctPath, passphrase: pass, label: "ios-root")
            try check(vault.isUnlocked, "swift vault created and unlocked")
            let st0 = try vault.status()
            try check(st0.is_root && st0.direct == "unavailable" && st0.group == "unavailable",
                      "swift honest gate D/G unavailable status")
            try check(!st0.can_send_direct && !st0.can_send_group, "swift send disabled while gates closed")

            let lifecycle = AppLifecycle()
            lifecycle.onWillResignActive { vault.lock() }
            lifecycle.markUnlocked()
            lifecycle.handleWillResignActive()
            try check(!vault.isUnlocked, "swift resign-active locked vault")

            var lockedRefused = false
            do { _ = try vault.status() } catch MobileSessionError.locked { lockedRefused = true }
            try check(lockedRefused, "swift locked vault fails closed")

            var wrongRefused = false
            do { try vault.unlock(passphrase: Data("wrong".utf8)) } catch { wrongRefused = true }
            try check(wrongRefused, "swift wrong passphrase refused")
            try vault.unlock(passphrase: pass)
            try check(vault.isUnlocked, "swift unlock succeeded")

            // 2. Contacts & encrypted privacy settings.
            let peerHex = String(repeating: "a", count: 64)
            try vault.upsertContact(peerHex64: peerHex, label: "Bob iOS", locallyMarked: true)
            try check((try vault.contacts()).count == 1, "swift contact stored")
            try vault.setPrivacy(retentionDays: 21, autoLockMinutes: 5, hidePreviews: true, noClobber: true)
            let st1 = try vault.status()
            try check(st1.retention_days == 21 && st1.auto_lock_minutes == 5, "swift encrypted privacy settings persisted")

            // 3. PoP device-link SLRQ1 -> SLCR1 -> complete -> revoke.
            let reqPath = root.appendingPathComponent("dev.slrq1").path
            let credPath = root.appendingPathComponent("dev.slcr1").path
            let linkedPath = root.appendingPathComponent("linked").path
            let linked = try SealedVaultClient.createPendingLink(
                rootPath: linkedPath, passphrase: pass, requestOutPath: reqPath, label: "ipad-linked", ttlSeconds: 600
            )
            try vault.approveDeviceLink(requestPath: reqPath, credentialOutPath: credPath)
            try linked.completeDeviceLink(credentialPath: credPath)
            let linkedSt = try linked.status()
            try check(!linkedSt.is_root && linkedSt.account == st0.account, "swift linked device activated without root seed")
            try vault.revokeDevice(deviceHex64: linkedSt.device)
            let devs = try vault.devices()
            try check(devs.contains(where: { $0.device == linkedSt.device && $0.status == "revoked" }), "swift device revoked")

            // 4. History-only encrypted backup & import (fresh-trust reset).
            let backupDir = root.appendingPathComponent("backup").path
            try vault.exportHistoryBackup(destination: backupDir, backupPassphrase: bpass)
            try MobileSession.assertHistoryBackupOnly(path: backupDir)
            _ = try vault.importHistoryBackup(source: backupDir, backupPassphrase: bpass)
            try check((try vault.contacts()).first?.trust == "unverified", "swift history import reset contact trust")

            // 5. Streaming encrypted file seal -> drop 2 shards -> repair -> open -> NoClobber refusal.
            let samplePath = root.appendingPathComponent("sample.bin")
            let payload = Data(repeating: 0x5A, count: 65536)
            try payload.write(to: samplePath)
            let objDir = root.appendingPathComponent("fobj")
            let keyPath = root.appendingPathComponent("fkey.hex").path
            try SealedVaultClient.sealFile(inputPath: samplePath.path, objectDir: objDir.path, keyOutPath: keyPath)
            let shardsDir = objDir.appendingPathComponent("shards")
            try fm.removeItem(at: shardsDir.appendingPathComponent("shard-1.bin"))
            try fm.removeItem(at: shardsDir.appendingPathComponent("shard-4.bin"))
            let manifestPath = objDir.appendingPathComponent("manifest.bin").path
            try SealedVaultClient.repairFile(shardsDir: shardsDir.path, manifestPath: manifestPath, keyInPath: keyPath)
            let recoveredPath = root.appendingPathComponent("recovered.bin")
            try SealedVaultClient.openFile(shardsDir: shardsDir.path, manifestPath: manifestPath, keyInPath: keyPath, outputPath: recoveredPath.path, noClobber: true)
            try check((try Data(contentsOf: recoveredPath)) == payload, "swift streaming file recovered exact bytes")
            var noClobberBlocked = false
            do {
                try SealedVaultClient.openFile(shardsDir: shardsDir.path, manifestPath: manifestPath, keyInPath: keyPath, outputPath: recoveredPath.path, noClobber: true)
            } catch { noClobberBlocked = true }
            try check(noClobberBlocked, "swift NoClobber refused overwrite")

            // 6. Opaque push wakeup roundtrip.
            let token = Data(repeating: 0x3C, count: 16)
            let enc = try OpaqueNotification.encode(token: token)
            let dec = try OpaqueNotification.decode(enc)
            try check(dec == token, "swift opaque wakeup roundtrip")

            // 7. End-to-end Swift-to-Swift D2b direct messaging (dev candidate, zero private key export).
            let bobPath = root.appendingPathComponent("bob-ios").path
            let bobVault = try SealedVaultClient.create(rootPath: bobPath, passphrase: pass, label: "bob-ios")
            let bobSt = try bobVault.status()
            let aliceVk = try vault.exportRootVerifyKey()
            let bobVk = try bobVault.exportRootVerifyKey()
            try vault.pinPeer(deviceHex64: bobSt.device, rootVerifyKey: bobVk, label: "Bob")
            try bobVault.pinPeer(deviceHex64: st0.device, rootVerifyKey: aliceVk, label: "Alice")
            let bobNumber = try bobVault.peerNumber(deviceHex64: st0.device)
            try check((try vault.peerNumber(deviceHex64: bobSt.device)) == bobNumber, "swift peer numbers match")
            try vault.confirmPeer(deviceHex64: bobSt.device, digits: bobNumber, sawChange: false)
            try check((try vault.contacts()).contains { $0.peer == bobSt.device && $0.trust == "local" },
                      "swift retained key confirmed")
            let bobBundle = try bobVault.exportPrekeyBundle()
            let wire0 = try vault.sendDirectMessage(peerHex64: bobSt.device, plaintext: Data("Hello Bob from Swift!".utf8), peerBundle: bobBundle)
            let recv0 = try bobVault.receiveDirectWire(wire0)
            try check(String(data: recv0.plaintext, encoding: .utf8) == "Hello Bob from Swift!", "swift D2b DM0 decrypted")
            _ = try vault.receiveDirectWire(recv0.ackWire)
            let hist = try vault.directHistory(peerHex64: bobSt.device)
            try check(hist.count == 1 && hist[0].status == "acked", "swift D2b ACK transitioned to acked")

            print("swift-mobile-smoke-ok")
        } catch {
            fputs("ERROR: \(error)\n", stderr)
            exit(1)
        }
    }
}
