package app.vigil.security.core

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Hardware-backed (where available) AES-256-GCM keys in the Android Keystore.
 * Used for: the event log, honeypot state, and wrapping the vault key for biometric unlock.
 * Keys never leave the secure hardware; we only ever get Cipher handles.
 */
object KeystoreCrypto {
    private const val STORE = "AndroidKeyStore"
    const val KEY_LOG = "vigil_log_key"
    const val KEY_VAULT_BIO = "vigil_vault_bio_key"
    const val KEY_VAULT_HINTS = "vigil_vault_hints_key"
    private const val TAG_BITS = 128

    private fun keyStore() = KeyStore.getInstance(STORE).apply { load(null) }

    fun getOrCreate(alias: String, biometricBound: Boolean = false): SecretKey {
        val ks = keyStore()
        (ks.getKey(alias, null) as? SecretKey)?.let { return it }
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .apply {
                if (biometricBound) {
                    setUserAuthenticationRequired(true)
                    setInvalidatedByBiometricEnrollment(true)
                    if (android.os.Build.VERSION.SDK_INT >= 30) setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                    else @Suppress("DEPRECATION") setUserAuthenticationValidityDurationSeconds(-1)   // Android 10: a biometric for every use
                }
            }.build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE).run { init(spec); generateKey() }
    }

    fun delete(alias: String) = runCatching { keyStore().deleteEntry(alias) }

    fun exists(alias: String) = runCatching { keyStore().containsAlias(alias) }.getOrDefault(false)

    fun encryptCipher(alias: String, biometricBound: Boolean = false): Cipher =
        Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, getOrCreate(alias, biometricBound)) }

    fun decryptCipher(alias: String, iv: ByteArray, biometricBound: Boolean = false): Cipher =
        Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.DECRYPT_MODE, getOrCreate(alias, biometricBound), GCMParameterSpec(TAG_BITS, iv)) }

    /** iv(12) || ciphertext+tag */
    fun seal(alias: String, plain: ByteArray): ByteArray {
        val c = encryptCipher(alias)
        return c.iv + c.doFinal(plain)
    }

    fun open(alias: String, blob: ByteArray): ByteArray {
        val iv = blob.copyOfRange(0, 12)
        return decryptCipher(alias, iv).doFinal(blob, 12, blob.size - 12)
    }
}
