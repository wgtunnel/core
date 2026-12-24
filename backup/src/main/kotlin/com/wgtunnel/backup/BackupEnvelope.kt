package com.wgtunnel.backup

import java.nio.ByteBuffer
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters

/**
 * Password encryption for format v2, an Argon2id key and AES-256-GCM.
 *
 * Magic, version, KDF id, memory (KiB), passes, lanes, salt length, salt, nonce length, nonce, then
 * the ciphertext and tag. Everything before the ciphertext is authenticated along with the caller's
 * associated data, so editing the header or the manifest causes decryption to fail.
 */
internal object BackupEnvelope {
    private val MAGIC = "WGTB".encodeToByteArray()
    private const val VERSION: Byte = 1
    private const val KDF_ARGON2ID: Byte = 1
    private const val SALT_LENGTH = 16
    private const val NONCE_LENGTH = 12
    private const val TAG_BITS = 128
    private const val KEY_BYTES = 32
    private const val HEADER_LENGTH = 4 + 1 + 1 + 4 + 4 + 1 + 1 + SALT_LENGTH + 1 + NONCE_LENGTH
    private const val CIPHER = "AES/GCM/NoPadding"

    data class KdfParams(val memoryKiB: Int, val passes: Int, val lanes: Int)

    // OWASP's Argon2id baseline is 19 MiB and 2 passes, this goes past it and still runs in
    // about a second on a low-end phone
    val DEFAULT_KDF = KdfParams(memoryKiB = 19 * 1024, passes = 2, lanes = 1)

    // A crafted file could otherwise ask for gigabytes of memory or hours of work. The memory cap
    // fits small heaps (the desktop native app allows 96 MB) and still reads 1.18.0's 64 MiB.
    private val MEMORY_RANGE = 8 * 1024..64 * 1024
    private val PASSES_RANGE = 1..16
    private val LANES_RANGE = 1..8

    private val random = SecureRandom()

    class MalformedException(message: String) : Exception(message)

    fun seal(
        plain: ByteArray,
        password: String,
        associatedData: ByteArray,
        kdf: KdfParams = DEFAULT_KDF,
    ): ByteArray {
        val salt = ByteArray(SALT_LENGTH).also { random.nextBytes(it) }
        val nonce = ByteArray(NONCE_LENGTH).also { random.nextBytes(it) }
        val header =
            ByteBuffer.allocate(HEADER_LENGTH)
                .put(MAGIC)
                .put(VERSION)
                .put(KDF_ARGON2ID)
                .putInt(kdf.memoryKiB)
                .putInt(kdf.passes)
                .put(kdf.lanes.toByte())
                .put(SALT_LENGTH.toByte())
                .put(salt)
                .put(NONCE_LENGTH.toByte())
                .put(nonce)
                .array()
        val key = deriveKey(password, salt, kdf)
        try {
            val cipher = Cipher.getInstance(CIPHER)
            cipher.init(
                Cipher.ENCRYPT_MODE,
                SecretKeySpec(key, "AES"),
                GCMParameterSpec(TAG_BITS, nonce),
            )
            cipher.updateAAD(header)
            cipher.updateAAD(associatedData)
            return header + cipher.doFinal(plain)
        } finally {
            key.fill(0)
        }
    }

    /** Returns null for a wrong password or edited data, which GCM can't tell apart. */
    fun open(data: ByteArray, password: String, associatedData: ByteArray): ByteArray? {
        if (data.size < HEADER_LENGTH + TAG_BITS / 8) throw MalformedException("short envelope")
        val buffer = ByteBuffer.wrap(data)
        val magic = ByteArray(MAGIC.size).also { buffer.get(it) }
        if (!magic.contentEquals(MAGIC)) throw MalformedException("not a backup envelope")
        if (buffer.get() != VERSION) throw MalformedException("unsupported envelope version")
        if (buffer.get() != KDF_ARGON2ID) throw MalformedException("unsupported KDF")
        val kdf = KdfParams(buffer.int, buffer.int, buffer.get().toInt())
        if (
            kdf.memoryKiB !in MEMORY_RANGE ||
                kdf.passes !in PASSES_RANGE ||
                kdf.lanes !in LANES_RANGE
        ) {
            throw MalformedException("KDF parameters out of range")
        }
        if (buffer.get().toInt() != SALT_LENGTH) throw MalformedException("bad salt length")
        val salt = ByteArray(SALT_LENGTH).also { buffer.get(it) }
        if (buffer.get().toInt() != NONCE_LENGTH) throw MalformedException("bad nonce length")
        val nonce = ByteArray(NONCE_LENGTH).also { buffer.get(it) }
        val header = data.copyOfRange(0, HEADER_LENGTH)
        val encrypted = data.copyOfRange(HEADER_LENGTH, data.size)

        val key = deriveKey(password, salt, kdf)
        try {
            val cipher = Cipher.getInstance(CIPHER)
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(key, "AES"),
                GCMParameterSpec(TAG_BITS, nonce),
            )
            cipher.updateAAD(header)
            cipher.updateAAD(associatedData)
            return cipher.doFinal(encrypted)
        } catch (_: AEADBadTagException) {
            return null
        } finally {
            key.fill(0)
        }
    }

    private fun deriveKey(password: String, salt: ByteArray, kdf: KdfParams): ByteArray {
        val params =
            Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withSalt(salt)
                .withMemoryAsKB(kdf.memoryKiB)
                .withIterations(kdf.passes)
                .withParallelism(kdf.lanes)
                .build()
        val generator = Argon2BytesGenerator().apply { init(params) }
        val passwordBytes = password.encodeToByteArray()
        val key = ByteArray(KEY_BYTES)
        try {
            generator.generateBytes(passwordBytes, key)
        } finally {
            passwordBytes.fill(0)
        }
        return key
    }
}
