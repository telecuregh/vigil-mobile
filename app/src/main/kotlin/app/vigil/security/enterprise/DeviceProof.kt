package app.vigil.security.enterprise

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import app.vigil.security.core.CrashReporter
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Shows the server that this is the same phone as before. The phone's id is no secret, so the server also wants a signature by a
 * key that cannot leave this phone before it hands out this phone's connection, family and helpers. The server's side is
 * server/src/deviceKey.ts; [text] is exactly what both sign and check.
 */
object DeviceProof {
    const val KEY = "X-Device-Key"
    const val PROOF = "X-Device-Proof"
    const val SERVER_TIME = "X-Server-Time"

    /** The key's public half (X.509) and a signature over [text] (ECDSA with SHA-256, DER). */
    class Signed(val publicKey: ByteArray, val signature: ByteArray)

    fun text(method: String, path: String, deviceUid: String, at: Long) = "vigil-device-v1\n$method\n$path\n$deviceUid\n$at"

    /** Empty when the phone has no working key: the request then goes without proof, as from older versions. */
    fun headers(method: String, path: String, deviceUid: String, at: Long, sign: (ByteArray) -> Signed?): Map<String, String> {
        val s = runCatching { sign(text(method, path, deviceUid, at).toByteArray()) }.getOrNull() ?: return emptyMap()
        val b64 = Base64.getEncoder()
        return mapOf(KEY to b64.encodeToString(s.publicKey), PROOF to "$at.${b64.encodeToString(s.signature)}")
    }

    /** The time to sign with when the server refused only because of the clock. It answers 409 before it changed anything, so asking again is safe. */
    fun retryAt(code: Int, serverTime: String?): Long? = if (code != 409) null else serverTime?.trim()?.toLongOrNull()?.takeIf { it in 1_600_000_000_000L..9_999_999_999_999L }

    private const val ALIAS = "vigil_device_key"
    private const val STORE = "AndroidKeyStore"
    private val worker = Executors.newSingleThreadExecutor { r -> Thread(r, "vigil-device-key").apply { isDaemon = true } }

    /** By this phone's Keystore. Null when it fails or takes too long, because nothing may stop an activation. */
    fun byThisPhone(text: ByteArray): Signed? = runCatching {
        val job = worker.submit(Callable {
            val ks = KeyStore.getInstance(STORE).apply { load(null) }
            if (!ks.containsAlias(ALIAS)) KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, STORE).run {
                initialize(KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1")).setDigests(KeyProperties.DIGEST_SHA256).build())
                generateKeyPair()
            }
            val signature = Signature.getInstance("SHA256withECDSA").run { initSign(ks.getKey(ALIAS, null) as PrivateKey); update(text); sign() }
            Signed(ks.getCertificate(ALIAS).publicKey.encoded, signature)
        })
        try { job.get(10, TimeUnit.SECONDS) } catch (e: Exception) { job.cancel(true); throw e }
    }.onFailure { CrashReporter.recordCaught("DeviceProof", IllegalStateException((it.cause ?: it).javaClass.simpleName)) }.getOrNull()
}
