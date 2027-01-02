package app.sealed.mobile

import android.app.Activity
import android.app.Instrumentation
import android.os.Bundle
import java.io.File
import java.security.KeyStore
import java.util.UUID
import org.json.JSONObject

/** Device-local, disposable data. Never use the application vault path. */
class OfflineQualification : Instrumentation() {
    override fun onCreate(args: Bundle?) {
        super.onCreate(args)
        start()
    }

    override fun onStart() {
        val id = "trial-" + UUID.randomUUID()
        val root = File(targetContext.noBackupFilesDir, id)
        val pass = "fixture-$id".toByteArray()
        val keys = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        var success = false
        var avc = "unmeasured"
        try {
            val network = checkNotNull(targetContext.getSystemService(android.net.ConnectivityManager::class.java))
            fun requireOffline() {
                check(android.provider.Settings.Global.getInt(targetContext.contentResolver,
                    android.provider.Settings.Global.AIRPLANE_MODE_ON) == 1)
                check(network.activeNetwork == null)
            }
            val deadline = android.os.SystemClock.elapsedRealtime() + 15_000L
            while (network.activeNetwork != null && android.os.SystemClock.elapsedRealtime() < deadline) {
                android.os.SystemClock.sleep(250)
            }
            requireOffline()
            val protector = KeystoreProtector(id)
            val packet = NativeSession().use { session ->
                check(!session.isUnlocked)
                val wrapped = checkNotNull(session.provisionPassphrase(pass))
                session.lock()
                check(!session.isUnlocked)
                val pair = protector.wrapBlob(wrapped)
                val opened = protector.unwrapBlob(pair.first, pair.second)
                check(opened.contentEquals(wrapped))
                check(session.unlockPassphrase(pass, opened) == 0 && session.isUnlocked)
                session.lock()
                val wrong = pair.second.clone()
                wrong[0] = (wrong[0].toInt() xor 1).toByte()
                check(runCatching { protector.unwrapBlob(pair.first, wrong) }.isFailure)
                pair
            }
            keys.deleteEntry(id)
            check(runCatching { protector.unwrapBlob(packet.first, packet.second) }.isFailure)
            check(!keys.containsAlias(id))
            check(OpaqueNotification.random().token.size == 16)
            check(runCatching { OpaqueNotification(ByteArray(15)) }.isFailure)
            val path = root.canonicalPath
            requireOffline()
            val publicRoot = checkNotNull(NativeVaultClient.create(path, pass)).use { client ->
                val status = JSONObject(checkNotNull(client.statusJson()))
                check(!status.getBoolean("can_send_direct") && !status.getBoolean("can_send_group"))
                val vk = checkNotNull(client.exportRootVk())
                val lifecycle = AppLifecycle()
                lifecycle.onEnterBackground { client.lock() }
                lifecycle.markUnlocked()
                lifecycle.handleEnterBackground()
                lifecycle.handleEnterForeground()
                check(!client.isUnlocked && !lifecycle.unlocked)
                check(!client.unlock("incorrect-password".toByteArray()))
                check(client.unlock(pass))
                vk
            }
            requireOffline()
            checkNotNull(NativeVaultClient.open(path, pass)).use {
                check(checkNotNull(it.exportRootVk()).contentEquals(publicRoot))
            }
            requireOffline()
            avc = AvcSurfaceTrial.run()
            requireOffline()
            success = true
        } catch (error: Throwable) {
            if (error.stackTrace.any { it.className.endsWith("AvcSurfaceTrial") || it.className.endsWith("SurfaceAvc") }) {
                sendStatus(1, Bundle().apply {
                    putString("surface_stage", error.stackTrace.first { it.className.contains("Avc") }.toString())
                })
            }
            sendStatus(1, Bundle().apply { putString("failure", error.javaClass.simpleName + " at " +
                error.stackTrace.firstOrNull { it.className == OfflineQualification::class.java.name }?.lineNumber) })
        } finally {
            pass.fill(0)
            if (keys.containsAlias(id)) keys.deleteEntry(id)
            if (root.exists() && !root.deleteRecursively()) success = false
        }
        finish(if (success) Activity.RESULT_OK else Activity.RESULT_CANCELED,
            Bundle().apply {
                putString("surface_avc", avc)
                putString("sealed", if (success) "offline-android-ok" else "failed")
            })
    }
}
