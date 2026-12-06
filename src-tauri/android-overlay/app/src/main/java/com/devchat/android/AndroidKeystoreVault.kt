package com.devchat.android

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import androidx.annotation.Keep
import java.io.File
import java.io.FileOutputStream
import java.nio.charset.StandardCharsets
import java.security.InvalidKeyException
import java.security.KeyStore
import java.security.SecureRandom
import java.security.UnrecoverableKeyException
import java.util.Arrays
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Protects DevChat's 32-byte local vault DEK using a non-exportable AES-256-GCM
 * master KEK inside AndroidKeyStore. Sealed DEK ciphertext is persisted only under
 * `context.noBackupFilesDir`, never in SharedPreferences, external storage, or logs.
 */
@Keep
object AndroidKeystoreVault {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "devchat_master_kek_v1"
    private const val DEK_FILENAME = "devchat_vault_dek.bin"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private val HEADER_MAGIC = byteArrayOf(
        'D'.code.toByte(),
        'C'.code.toByte(),
        'K'.code.toByte(),
        '1'.code.toByte(),
    )
    private val DEK_AAD = "devchat-vault-dek-v1".toByteArray(StandardCharsets.UTF_8)
    private const val IV_LEN = 12
    private const val DEK_LEN = 32
    private const val GCM_TAG_BITS = 128
    private const val MAX_DEK_FILE_BYTES = 4096L
    private val lock = Any()

    internal fun validateInitialInstallState(dekExists: Boolean, kekAliasExists: Boolean) {
        if (!dekExists && kekAliasExists) {
            throw SecurityException(
                "Android Keystore master key exists, but the sealed vault DEK file is missing; refusing to generate a replacement DEK so existing encrypted data is preserved.",
            )
        }
    }

    @Keep
    @JvmStatic
    fun getOrCreateVaultDek(context: Context): ByteArray {
        val appCtx = context.applicationContext ?: context
        synchronized(lock) {
            val noBackupDir = appCtx.noBackupFilesDir
                ?: throw SecurityException("Android noBackupFilesDir is unavailable.")
            val dekFile = File(noBackupDir, DEK_FILENAME)
            if (dekFile.exists()) {
                return unsealExistingDek(dekFile)
            }
            val kekAliasExists = hasKekAlias()
            validateInitialInstallState(dekExists = false, kekAliasExists = kekAliasExists)
            return createAndSealNewDek(dekFile)
        }
    }

    @Keep
    @JvmStatic
    fun hasVaultDek(context: Context): Boolean {
        val appCtx = context.applicationContext ?: context
        synchronized(lock) {
            val noBackupDir = appCtx.noBackupFilesDir ?: return false
            return File(noBackupDir, DEK_FILENAME).exists()
        }
    }

    /**
     * Deletes both the sealed DEK file and the AndroidKeyStore master KEK entry.
     * Should ONLY be invoked during explicit destructive user reset/wipe.
     */
    @Keep
    @JvmStatic
    fun deleteVaultDek(context: Context): Boolean {
        val appCtx = context.applicationContext ?: context
        synchronized(lock) {
            var deleted = true
            val noBackupDir = appCtx.noBackupFilesDir
            if (noBackupDir != null) {
                val dekFile = File(noBackupDir, DEK_FILENAME)
                if (dekFile.exists()) {
                    deleted = dekFile.delete() && deleted
                }
                val tmpFile = File(noBackupDir, "$DEK_FILENAME.tmp")
                if (tmpFile.exists()) {
                    deleted = tmpFile.delete() && deleted
                }
            }
            try {
                val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
                if (ks.containsAlias(KEY_ALIAS)) {
                    ks.deleteEntry(KEY_ALIAS)
                }
            } catch (_: Throwable) {
                deleted = false
            }
            return deleted
        }
    }

    internal fun encodeDekEnvelope(iv: ByteArray, ciphertext: ByteArray): ByteArray {
        require(iv.size == IV_LEN) { "Unexpected GCM IV length: ${iv.size}" }
        require(ciphertext.isNotEmpty()) { "Ciphertext cannot be empty." }
        val envelope = ByteArray(HEADER_MAGIC.size + IV_LEN + ciphertext.size)
        System.arraycopy(HEADER_MAGIC, 0, envelope, 0, HEADER_MAGIC.size)
        System.arraycopy(iv, 0, envelope, HEADER_MAGIC.size, IV_LEN)
        System.arraycopy(ciphertext, 0, envelope, HEADER_MAGIC.size + IV_LEN, ciphertext.size)
        return envelope
    }

    internal fun decodeDekEnvelope(raw: ByteArray): Pair<ByteArray, ByteArray> {
        val headerAndIvLen = HEADER_MAGIC.size + IV_LEN
        if (raw.size <= headerAndIvLen) {
            throw SecurityException("Corrupted DevChat vault DEK file.")
        }
        for (i in HEADER_MAGIC.indices) {
            if (raw[i] != HEADER_MAGIC[i]) {
                throw SecurityException("Invalid DevChat vault DEK header.")
            }
        }
        val iv = raw.copyOfRange(HEADER_MAGIC.size, headerAndIvLen)
        val ciphertext = raw.copyOfRange(headerAndIvLen, raw.size)
        return Pair(iv, ciphertext)
    }

    private fun hasKekAlias(): Boolean {
        val ks = try {
            KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        } catch (e: Throwable) {
            throw SecurityException("Unable to inspect AndroidKeyStore state: ${e.message ?: "unavailable"}", e)
        }
        return ks.containsAlias(KEY_ALIAS)
    }

    private fun getExistingKek(): SecretKey? {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (!ks.containsAlias(KEY_ALIAS)) {
            return null
        }
        return ks.getKey(KEY_ALIAS, null) as? SecretKey
    }

    private fun generateFreshKek(): SecretKey {
        val keyGenerator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES,
            ANDROID_KEYSTORE,
        )
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .setUserAuthenticationRequired(false)
            .build()
        keyGenerator.init(spec)
        return keyGenerator.generateKey()
    }

    private fun unsealExistingDek(dekFile: File): ByteArray {
        if (!dekFile.isFile || !dekFile.canRead()) {
            throw SecurityException(
                "Sealed vault DEK file is unreadable; existing encrypted data preserved.",
            )
        }
        val fileLen = dekFile.length()
        if (fileLen <= 0L || fileLen > MAX_DEK_FILE_BYTES) {
            throw SecurityException(
                "Sealed vault DEK file has invalid size ($fileLen bytes); existing encrypted data preserved.",
            )
        }
        val kek = try {
            getExistingKek()
        } catch (e: UnrecoverableKeyException) {
            throw SecurityException("AndroidKeyStore key is unrecoverable.", e)
        } catch (e: Throwable) {
            throw SecurityException("Unable to load AndroidKeyStore master key.", e)
        }
            ?: throw SecurityException("AndroidKeyStore master key missing for existing sealed DEK.")
        val raw = dekFile.readBytes()
        val (iv, ciphertext) = decodeDekEnvelope(raw)
        val dek = try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, kek, GCMParameterSpec(GCM_TAG_BITS, iv))
            cipher.updateAAD(DEK_AAD)
            cipher.doFinal(ciphertext)
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw SecurityException(
                "AndroidKeyStore master key was permanently invalidated by device security changes; existing data preserved for explicit recovery.",
                e,
            )
        } catch (e: InvalidKeyException) {
            throw SecurityException("AndroidKeyStore master key is invalid for sealed DEK.", e)
        } catch (e: AEADBadTagException) {
            throw SecurityException("DevChat vault DEK failed GCM authentication.", e)
        } finally {
            Arrays.fill(iv, 0.toByte())
            Arrays.fill(ciphertext, 0.toByte())
            Arrays.fill(raw, 0.toByte())
        }
        if (dek.size != DEK_LEN) {
            dek.fill(0)
            throw SecurityException("Unexpected unsealed DEK length.")
        }
        return dek
    }

    private fun createAndSealNewDek(dekFile: File): ByteArray {
        val parentDir = dekFile.parentFile
            ?: throw SecurityException("Vault storage directory is unavailable.")
        if (!parentDir.exists() && !parentDir.mkdirs()) {
            throw SecurityException("Unable to create protected Android vault directory.")
        }
        val tmpFile = File(parentDir, "$DEK_FILENAME.tmp")
        if (tmpFile.exists()) {
            tmpFile.delete()
        }

        val kek = generateFreshKek()
        val dek = ByteArray(DEK_LEN)
        SecureRandom().nextBytes(dek)
        return try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, kek)
            cipher.updateAAD(DEK_AAD)
            val iv = cipher.iv
            if (iv == null || iv.size != IV_LEN) {
                throw SecurityException("AndroidKeyStore generated unexpected GCM IV length.")
            }
            val ciphertext = cipher.doFinal(dek)
            val envelope = encodeDekEnvelope(iv, ciphertext)

            FileOutputStream(tmpFile).use { out ->
                out.write(envelope)
                out.flush()
                out.fd.sync()
            }
            if (!tmpFile.renameTo(dekFile)) {
                tmpFile.delete()
                throw SecurityException("Atomic replacement of sealed vault DEK file failed.")
            }
            dek
        } catch (t: Throwable) {
            dek.fill(0)
            tmpFile.delete()
            // Clean up the newly generated KEK if committing the initial DEK failed before persistence,
            // so a failed first launch does not lock out retry as a partial-key recovery error.
            try {
                val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
                if (!dekFile.exists() && ks.containsAlias(KEY_ALIAS)) {
                    ks.deleteEntry(KEY_ALIAS)
                }
            } catch (_: Throwable) {
                // ignore secondary cleanup failure
            }
            throw t
        }
    }
}
