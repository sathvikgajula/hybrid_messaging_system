package app.sealed.mobile

import java.security.SecureRandom

/** Opaque wake token only — never encode account, device, peer, or key material. */
data class OpaqueNotification(val token: ByteArray) {
    init {
        require(token.size == 16) { "token must be 16 bytes" }
    }

    companion object {
        fun random(): OpaqueNotification {
            val bytes = ByteArray(16)
            SecureRandom().nextBytes(bytes)
            return OpaqueNotification(bytes)
        }
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is OpaqueNotification) return false
        return token.contentEquals(other.token)
    }

    override fun hashCode(): Int = token.contentHashCode()
}
