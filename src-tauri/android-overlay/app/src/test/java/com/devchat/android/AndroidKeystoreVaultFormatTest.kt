package com.devchat.android

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class AndroidKeystoreVaultFormatTest {
    @Test
    fun encodeAndDecodeDekEnvelopeRoundtrip() {
        val iv = ByteArray(12) { (it + 1).toByte() }
        val ciphertext = ByteArray(48) { (it + 10).toByte() }
        val encoded = AndroidKeystoreVault.encodeDekEnvelope(iv, ciphertext)
        val (decodedIv, decodedCiphertext) = AndroidKeystoreVault.decodeDekEnvelope(encoded)
        assertArrayEquals(iv, decodedIv)
        assertArrayEquals(ciphertext, decodedCiphertext)
    }

    @Test
    fun rejectCorruptedHeaderAndTruncatedEnvelope() {
        val iv = ByteArray(12) { 0x11 }
        val ciphertext = ByteArray(48) { 0x22 }
        val encoded = AndroidKeystoreVault.encodeDekEnvelope(iv, ciphertext)
        val badHeader = encoded.copyOf()
        badHeader[0] = 'X'.code.toByte()

        assertThrows(SecurityException::class.java) {
            AndroidKeystoreVault.decodeDekEnvelope(badHeader)
        }
        assertThrows(SecurityException::class.java) {
            AndroidKeystoreVault.decodeDekEnvelope(encoded.copyOf(16))
        }
    }
}
