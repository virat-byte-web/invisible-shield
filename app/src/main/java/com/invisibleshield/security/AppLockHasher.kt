package com.invisibleshield.security

import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

/**
 * Pure Kotlin/JVM salted PBKDF2-HMAC-SHA256 PIN hasher for Invisible Shield's in-app backup PIN.
 * Plain-text PINs are never stored on disk.
 */
object AppLockHasher {
    private const val ALGORITHM = "PBKDF2WithHmacSHA256"
    private const val ITERATIONS = 12_000
    private const val KEY_LENGTH_BITS = 256
    private const val SALT_BYTES = 16

    fun isValidPinFormat(pin: String): Boolean {
        val cleaned = pin.trim()
        return cleaned.length in 4..6 && cleaned.all { it in '0'..'9' }
    }

    fun hashPin(pin: String, saltHexOverride: String? = null): Pair<String, String> {
        require(isValidPinFormat(pin)) { "PIN must be 4 to 6 digits." }
        val salt = if (saltHexOverride != null) {
            fromHex(saltHexOverride)
        } else {
            ByteArray(SALT_BYTES).also { SecureRandom().nextBytes(it) }
        }
        val derived = derive(pin.trim(), salt)
        return toHex(derived) to toHex(salt)
    }

    fun verifyPin(pin: String, storedHashHex: String, storedSaltHex: String): Boolean {
        if (pin.isBlank() || storedHashHex.isBlank() || storedSaltHex.isBlank()) return false
        val salt = runCatching { fromHex(storedSaltHex) }.getOrNull() ?: return false
        val expected = runCatching { fromHex(storedHashHex) }.getOrNull() ?: return false
        val actual = derive(pin.trim(), salt)
        return MessageDigest.isEqual(actual, expected)
    }

    private fun derive(pin: String, salt: ByteArray): ByteArray {
        val spec = PBEKeySpec(pin.toCharArray(), salt, ITERATIONS, KEY_LENGTH_BITS)
        return try {
            SecretKeyFactory.getInstance(ALGORITHM).generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
    }

    private fun toHex(bytes: ByteArray): String = buildString(bytes.size * 2) {
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            append(HEX_CHARS[v ushr 4])
            append(HEX_CHARS[v and 0x0F])
        }
    }

    private fun fromHex(hex: String): ByteArray {
        require(hex.length % 2 == 0) { "Invalid hex length" }
        val out = ByteArray(hex.length / 2)
        var i = 0
        while (i < hex.length) {
            out[i / 2] = hex.substring(i, i + 2).toInt(16).toByte()
            i += 2
        }
        return out
    }

    private val HEX_CHARS = "0123456789abcdef".toCharArray()
}
