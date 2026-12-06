package com.devchat.android

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class AndroidKeystoreVaultTest {
    @Test
    fun missingDekWithExistingKeystoreAliasFailsClosed() {
        assertThrows(SecurityException::class.java) {
            AndroidKeystoreVault.validateInitialInstallState(
                dekExists = false,
                kekAliasExists = true,
            )
        }
        // First-time install (neither sealed DEK nor Keystore KEK exists) is allowed.
        AndroidKeystoreVault.validateInitialInstallState(
            dekExists = false,
            kekAliasExists = false,
        )
    }

    @Test
    fun dekEnvelopeRoundtripAndCorruptionRejection() {
        val iv = ByteArray(12) { idx -> (idx + 1).toByte() }
        val ct = ByteArray(48) { idx -> (idx + 0x20).toByte() }
        val encoded = AndroidKeystoreVault.encodeDekEnvelope(iv, ct)
        val (decodedIv, decodedCt) = AndroidKeystoreVault.decodeDekEnvelope(encoded)
        assertArrayEquals(iv, decodedIv)
        assertArrayEquals(ct, decodedCt)

        // Truncated envelope must fail
        assertThrows(SecurityException::class.java) {
            AndroidKeystoreVault.decodeDekEnvelope(encoded.copyOf(16))
        }

        // Wrong header magic must fail
        val badHeader = encoded.copyOf()
        badHeader[0] = 'X'.code.toByte()
        assertThrows(SecurityException::class.java) {
            AndroidKeystoreVault.decodeDekEnvelope(badHeader)
        }
    }
}
