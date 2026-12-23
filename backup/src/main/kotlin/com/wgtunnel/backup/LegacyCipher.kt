package com.wgtunnel.backup

import java.nio.ByteBuffer
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * The encryption Android backups used before format 2. Kept only so those backups still restore,
 * new backups never use it.
 */
internal object LegacyCipher {
    private const val IV_LENGTH = 12
    private const val TAG_BITS = 128
    private const val KEY_BITS = 128
    private const val ITERATIONS = 65_536
    private const val CIPHER = "AES/GCM/NoPadding"

    // Only tests write this format, to check old backups still read
    internal fun encrypt(data: ByteArray, password: String): ByteArray {
        val iv = ByteArray(IV_LENGTH).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance(CIPHER)
        cipher.init(Cipher.ENCRYPT_MODE, key(password, iv), GCMParameterSpec(TAG_BITS, iv))
        val encrypted = cipher.doFinal(data)
        return ByteBuffer.allocate(Int.SIZE_BYTES + iv.size + encrypted.size)
            .putInt(iv.size)
            .put(iv)
            .put(encrypted)
            .array()
    }

    fun decrypt(data: ByteArray, password: String): ByteArray {
        require(data.size >= Int.SIZE_BYTES + IV_LENGTH + TAG_BITS / 8) { "short backup" }
        val buffer = ByteBuffer.wrap(data)
        val ivLength = buffer.int
        require(ivLength == IV_LENGTH) { "unexpected iv length" }
        val iv = ByteArray(ivLength).also { buffer.get(it) }
        val encrypted = ByteArray(buffer.remaining()).also { buffer.get(it) }
        val cipher = Cipher.getInstance(CIPHER)
        cipher.init(Cipher.DECRYPT_MODE, key(password, iv), GCMParameterSpec(TAG_BITS, iv))
        return cipher.doFinal(encrypted)
    }

    private fun key(password: String, iv: ByteArray): SecretKeySpec {
        val spec = PBEKeySpec(password.toCharArray(), iv, ITERATIONS, KEY_BITS)
        try {
            val encoded =
                SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1").generateSecret(spec).encoded
            return SecretKeySpec(encoded, "AES")
        } finally {
            spec.clearPassword()
        }
    }
}
