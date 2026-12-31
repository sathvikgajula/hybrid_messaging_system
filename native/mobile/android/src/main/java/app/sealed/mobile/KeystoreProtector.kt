package app.sealed.mobile

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/** Local protection for an already-wrapped envelope. Device properties are not remote attestation. */
class KeystoreProtector(
    private val alias: String = "app.sealed.v2.wrapkey",
    private val requireStrongBox: Boolean = false
) {
    private fun load(create: Boolean): SecretKey = synchronized(lock) {
        check(Build.VERSION.SDK_INT >= 28) { "Unlocked-device key protection unavailable" }
        if (requireStrongBox) check(Build.VERSION.SDK_INT >= 31)
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val existing = ks.getKey(alias, null)
        val key = if (existing == null) {
            check(create && !ks.containsAlias(alias)) { "Wrapping key unavailable" }
            val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            gen.init(KeyGenParameterSpec.Builder(alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setUnlockedDeviceRequired(true)
                .setIsStrongBoxBacked(requireStrongBox)
                .build())
            gen.generateKey()
        } else existing as SecretKey
        val factory = SecretKeyFactory.getInstance(key.algorithm, "AndroidKeyStore")
        val info = factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
        check(key.encoded == null && info.keySize == 256 && key.algorithm == KeyProperties.KEY_ALGORITHM_AES)
        if (requireStrongBox) {
            check(Build.VERSION.SDK_INT >= 31 && info.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX)
        }
        key
    }

    fun wrapBlob(plainBlob: ByteArray): Pair<ByteArray, ByteArray> {
        require(plainBlob.isNotEmpty())
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, load(true))
        return Pair(cipher.iv, cipher.doFinal(plainBlob))
    }

    fun unwrapBlob(iv: ByteArray, ciphertext: ByteArray): ByteArray {
        require(iv.size == 12 && ciphertext.size > 16)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, load(false), GCMParameterSpec(128, iv))
        return cipher.doFinal(ciphertext)
    }

    private companion object { val lock = Any() }
}
