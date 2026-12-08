package app.sealed.mobile

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Android Keystore AES-GCM wrapper for a random wrapping key.
 * Does not claim StrongBox / hardware attestation unless verified on device.
 */
class KeystoreProtector(private val alias: String = "sealed-v2-wrap") {
    private val androidKeyStore = "AndroidKeyStore"

    fun ensureKey() {
        val ks = KeyStore.getInstance(androidKeyStore).apply { load(null) }
        if (ks.containsAlias(alias)) return
        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, androidKeyStore)
        val spec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(false)
            .build()
        keyGenerator.init(spec)
        keyGenerator.generateKey()
    }

    fun wrap(plaintext: ByteArray): ByteArray {
        ensureKey()
        val ks = KeyStore.getInstance(androidKeyStore).apply { load(null) }
        val key = (ks.getEntry(alias, null) as KeyStore.SecretKeyEntry).secretKey
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv
        val ct = cipher.doFinal(plaintext)
        return iv + ct
    }

    fun unwrap(blob: ByteArray): ByteArray {
        require(blob.size > 12) { "blob too short" }
        val ks = KeyStore.getInstance(androidKeyStore).apply { load(null) }
        val key = (ks.getEntry(alias, null) as KeyStore.SecretKeyEntry).secretKey
        val iv = blob.copyOfRange(0, 12)
        val ct = blob.copyOfRange(12, blob.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
        return cipher.doFinal(ct)
    }

    fun deleteKey() {
        val ks = KeyStore.getInstance(androidKeyStore).apply { load(null) }
        if (ks.containsAlias(alias)) ks.deleteEntry(alias)
    }
}
