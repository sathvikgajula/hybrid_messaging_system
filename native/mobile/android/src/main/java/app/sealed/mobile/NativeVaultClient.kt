package app.sealed.mobile

/**
 * Full encrypted SQLCipher v6 + ML-DSA-65 device-linking + streaming-files JNI client.
 * Raw vault keys and ML-DSA-65 private keys remain strictly inside native C++.
 */
class NativeVaultClient private constructor(private var handle: Long) : AutoCloseable {

    val isUnlocked: Boolean
        get() = handle != 0L && nativeIsUnlocked(handle)

    fun lock() {
        if (handle != 0L) nativeLock(handle)
    }

    fun unlock(passphrase: ByteArray): Boolean {
        if (handle == 0L) return false
        return nativeUnlock(handle, passphrase) == 0
    }

    fun statusJson(): String? = if (handle != 0L) nativeStatusJson(handle) else null
    fun contactsJson(): String? = if (handle != 0L) nativeContactsJson(handle) else null
    fun devicesJson(): String? = if (handle != 0L) nativeDevicesJson(handle) else null

    fun upsertContact(peerHex64: String, label: String, locallyMarked: Boolean): Boolean =
        handle != 0L && nativeUpsertContact(handle, peerHex64, label, locallyMarked) == 0

    fun approveLink(reqIn: String, credOut: String, ttlSeconds: Long = 30L * 86400L): Boolean =
        handle != 0L && nativeApproveLink(handle, reqIn, credOut, ttlSeconds) == 0

    fun revokeDevice(deviceHex64: String, revOut: String = ""): Boolean =
        handle != 0L && nativeRevokeDevice(handle, deviceHex64, revOut) == 0

    fun setPrivacy(
        retentionDays: Int,
        autoLockMinutes: Int,
        hidePreviews: Boolean,
        noClobber: Boolean
    ): Boolean = handle != 0L && nativeSetPrivacy(
        handle,
        retentionDays,
        autoLockMinutes,
        hidePreviews,
        noClobber
    ) == 0

    override fun close() {
        if (handle != 0L) {
            nativeDestroy(handle)
            handle = 0L
        }
    }

    companion object {
        init {
            System.loadLibrary("sealed-mobile-jni")
        }

        fun create(root: String, passphrase: ByteArray, label: String = "android-local"): NativeVaultClient? {
            val h = nativeCreate(root, passphrase, label)
            return if (h != 0L) NativeVaultClient(h) else null
        }

        fun open(root: String, passphrase: ByteArray): NativeVaultClient? {
            val h = nativeOpen(root, passphrase)
            return if (h != 0L) NativeVaultClient(h) else null
        }

        fun sealFile(inFile: String, objDir: String, keyOut: String): Boolean =
            nativeFileSeal(inFile, objDir, keyOut) == 0

        fun openFile(shardsDir: String, manifest: String, keyIn: String, outFile: String, noClobber: Boolean = true): Boolean =
            nativeFileOpen(shardsDir, manifest, keyIn, outFile, noClobber) == 0

        @JvmStatic private external fun nativeCreate(root: String, pass: ByteArray, label: String): Long
        @JvmStatic private external fun nativeOpen(root: String, pass: ByteArray): Long
        @JvmStatic private external fun nativeDestroy(handle: Long)
        @JvmStatic private external fun nativeIsUnlocked(handle: Long): Boolean
        @JvmStatic private external fun nativeLock(handle: Long)
        @JvmStatic private external fun nativeUnlock(handle: Long, pass: ByteArray): Int
        @JvmStatic private external fun nativeStatusJson(handle: Long): String?
        @JvmStatic private external fun nativeUpsertContact(handle: Long, peerHex: String, label: String, locallyMarked: Boolean): Int
        @JvmStatic private external fun nativeContactsJson(handle: Long): String?
        @JvmStatic private external fun nativeDevicesJson(handle: Long): String?
        @JvmStatic private external fun nativeApproveLink(handle: Long, reqIn: String, credOut: String, ttlSeconds: Long): Int
        @JvmStatic private external fun nativeRevokeDevice(handle: Long, devHex: String, revOut: String): Int
        @JvmStatic private external fun nativeSetPrivacy(handle: Long, retentionDays: Int, autoLockMin: Int, hidePreviews: Boolean, noClobber: Boolean): Int
        @JvmStatic private external fun nativeFileSeal(inFile: String, objDir: String, keyOut: String): Int
        @JvmStatic private external fun nativeFileOpen(shardsDir: String, manifest: String, keyIn: String, outFile: String, noClobber: Boolean): Int
    }
}
