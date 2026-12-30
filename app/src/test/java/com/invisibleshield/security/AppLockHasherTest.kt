package com.invisibleshield.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class AppLockHasherTest {

    @Test
    fun pinFormatValidation_acceptsFourToSixDigitsOnly() {
        assertTrue(AppLockHasher.isValidPinFormat("1234"))
        assertTrue(AppLockHasher.isValidPinFormat("908172"))
        assertFalse(AppLockHasher.isValidPinFormat("123"))
        assertFalse(AppLockHasher.isValidPinFormat("1234567"))
        assertFalse(AppLockHasher.isValidPinFormat("12ab"))
        assertFalse(AppLockHasher.isValidPinFormat(""))
    }

    @Test
    fun hashAndVerify_matchesOnlyCorrectPin() {
        val (hash, salt) = AppLockHasher.hashPin("4826")
        assertEquals(64, hash.length)
        assertEquals(32, salt.length)
        assertTrue(AppLockHasher.verifyPin("4826", hash, salt))
        assertFalse(AppLockHasher.verifyPin("4827", hash, salt))
    }

    @Test
    fun hashPin_usesUniqueSaltByDefault() {
        val (hash1, salt1) = AppLockHasher.hashPin("2468")
        val (hash2, salt2) = AppLockHasher.hashPin("2468")
        assertNotEquals(salt1, salt2)
        assertNotEquals(hash1, hash2)
        assertTrue(AppLockHasher.verifyPin("2468", hash1, salt1))
        assertTrue(AppLockHasher.verifyPin("2468", hash2, salt2))
    }

    @Test
    fun verifyPin_returnsFalseForEmptyStoredValues() {
        assertFalse(AppLockHasher.verifyPin("1234", "", ""))
    }
}
