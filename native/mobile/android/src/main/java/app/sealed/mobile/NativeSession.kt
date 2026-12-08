package app.sealed.mobile

/**
 * Low-level JNI bridge over sealed_mobile_abi.h (SLWK v2 Argon2id key-wrap session).
 * Vault keys never cross JNI into the JVM heap.
 */
class NativeSession : AutoCloseable {
    private var handle: Long = nativeCreate()

    val isUnlocked: Boolean
        get() = handle != 0L && nativeIsUnlocked(handle)

    fun lock() {
        if (handle != 0L) nativeLock(handle)
    }

    fun provisionPassphrase(passphrase: ByteArray): ByteArray? {
        if (handle == 0L) return null
        return nativeProvisionPassphrase(handle, passphrase)
    }

    fun unlockPassphrase(passphrase: ByteArray, wrapped: ByteArray): Int {
        if (handle == 0L) return 1
        return nativeUnlockPassphrase(handle, passphrase, wrapped)
    }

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

        @JvmStatic private external fun nativeCreate(): Long
        @JvmStatic private external fun nativeDestroy(handle: Long)
        @JvmStatic private external fun nativeIsUnlocked(handle: Long): Boolean
        @JvmStatic private external fun nativeLock(handle: Long)
        @JvmStatic private external fun nativeProvisionPassphrase(handle: Long, passphrase: ByteArray): ByteArray?
        @JvmStatic private external fun nativeUnlockPassphrase(handle: Long, passphrase: ByteArray, wrapped: ByteArray): Int
    }
}
