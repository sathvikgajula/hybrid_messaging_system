package app.sealed.mobile

import java.io.Closeable

/**
 * Kotlin JNI facade over sealed_mobile_abi.h.
 * Raw vault keys remain strictly inside native C++ (sealed-platform) and never enter JVM memory.
 */
class NativeSession : Closeable {
    private var handle: Long = nativeCreate()

    init {
        require(handle != 0L) { "Failed to allocate native mobile session" }
    }

    val isUnlocked: Boolean
        get() = handle != 0L && nativeIsUnlocked(handle)

    fun lock() {
        if (handle != 0L) nativeLock(handle)
    }

    fun provisionPassphrase(passphraseUtf8: ByteArray): ByteArray {
        check(handle != 0L) { "Session closed" }
        return nativeProvisionPassphrase(handle, passphraseUtf8)
            ?: throw IllegalStateException("Passphrase provisioning failed")
    }

    fun unlockPassphrase(passphraseUtf8: ByteArray, wrappedBlob: ByteArray) {
        check(handle != 0L) { "Session closed" }
        val rc = nativeUnlockPassphrase(handle, passphraseUtf8, wrappedBlob)
        if (rc != 0) throw SecurityException("Vault unlock failed (code=$rc)")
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
        @JvmStatic private external fun nativeProvisionPassphrase(handle: Long, pass: ByteArray): ByteArray?
        @JvmStatic private external fun nativeUnlockPassphrase(handle: Long, pass: ByteArray, wrapped: ByteArray): Int
    }
}
