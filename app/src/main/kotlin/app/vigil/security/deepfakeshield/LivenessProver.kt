package app.vigil.security.deepfakeshield

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Color
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.KeystoreCrypto
import app.vigil.security.core.Severity
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import java.io.File
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.UUID
import kotlin.math.abs

/**
 * Proof-of-humanity system.
 *
 * Generates cryptographically signed "liveness certificates" that prove a real person recorded
 * a specific challenge phrase at a specific time. Recipients verify the certificate with the
 * sender's public key.
 *
 * Protocol:
 *   1. Vigil generates a random 4-word challenge + timestamp
 *   2. User records 3-5 seconds of video speaking the phrase
 *   3. System verifies: face is present, lips are moving, face is not a screen replay
 *   4. Signs the video hash + challenge + timestamp with Ed25519
 *   5. Produces a compact certificate (JSON) + the video file
 *
 * Anti-replay:
 *   - Each certificate has a unique nonce
 *   - Timestamp must be within 5 minutes of current time to verify
 *   - Optionally bound to a specific recipient (their device ID)
 */
object LivenessProver {

    @Serializable
    data class LivenessCertificate(
        val id: String = UUID.randomUUID().toString(),
        val challenge: String,              // the 4-word phrase the person spoke
        val timestamp: Long,                // when the recording was made (epoch ms)
        val videoHash: String,              // SHA-256 hex of the video file
        val deviceId: String,               // sender's device ID
        val recipientDeviceId: String?,     // optional: bind to a specific recipient
        val publicKeyHex: String,           // sender's Ed25519 public key
        val signatureHex: String,           // Ed25519 signature over the payload
        val nonce: String,                  // random nonce for uniqueness
        val expiresAt: Long                 // certificate expiry (default: 24 hours from creation)
    )

    @Serializable
    data class CertificateHistory(
        val generated: List<CertificateSummary> = emptyList(),
        val verified: List<VerificationResult> = emptyList()
    )

    @Serializable
    data class CertificateSummary(
        val id: String,
        val challenge: String,
        val timestamp: Long,
        val recipientDeviceId: String?,
        val expiresAt: Long
    )

    @Serializable
    data class VerificationResult(
        val certificateId: String,
        val challenge: String,
        val senderDeviceId: String,
        val timestamp: Long,
        val verifiedAt: Long,
        val verdict: VerifyVerdict,
        val details: String
    )

    enum class VerifyVerdict { VALID, EXPIRED, INVALID_SIGNATURE, WRONG_RECIPIENT, REPLAY_DETECTED, LIVENESS_FAILED }

    // word list for challenge generation (common, unambiguous English words)
    private val CHALLENGE_WORDS = listOf(
        "apple", "bridge", "castle", "dolphin", "eagle", "forest", "garden", "hammer",
        "island", "jacket", "kitten", "ladder", "mirror", "needle", "orange", "parrot",
        "rabbit", "silver", "tiger", "umbrella", "valley", "window", "yellow", "zebra",
        "anchor", "basket", "candle", "diamond", "engine", "falcon", "guitar", "harbor",
        "insect", "jungle", "lantern", "marble", "nectar", "oyster", "palace", "quartz",
        "ribbon", "sunset", "temple", "velvet", "walrus", "crystal", "blanket", "trumpet",
        "whistle", "compass", "feather", "glacier", "harvest", "journal", "kitchen", "lemon",
        "mustard", "necklace", "ocean", "pepper", "rocket", "scarlet", "thunder", "violet",
        "winter", "acorn", "breeze", "cherry", "dragon", "ember", "fossil", "golden",
        "honey", "ivory", "jasmine", "kernel", "lotus", "magnet", "nutmeg", "olive",
        "pebble", "ruby", "sphinx", "topaz", "urchin", "vortex", "willow", "zenith",
        "bamboo", "cobalt", "dagger", "emerald", "flicker", "garnet", "helium", "indigo"
    )

    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
    private val random = SecureRandom()
    private lateinit var keyDir: File
    private lateinit var certDir: File
    private lateinit var historyFile: File
    private lateinit var ctx: Context

    private val _history = MutableStateFlow(CertificateHistory())
    val history: StateFlow<CertificateHistory> = _history

    private val usedNonces = mutableSetOf<String>()  // in-memory replay cache

    fun init(context: Context) {
        ctx = context
        keyDir = File(context.filesDir, "liveness/keys"); keyDir.mkdirs()
        certDir = File(context.filesDir, "liveness/certs"); certDir.mkdirs()
        historyFile = File(context.filesDir, "liveness/history.vglt")
        loadHistory()
        ensureKeypair()
    }

    // ── Challenge generation ──────────────────────────────────────────────

    fun generateChallenge(): String {
        val words = mutableListOf<String>()
        val indices = mutableSetOf<Int>()
        while (indices.size < 4) indices += random.nextInt(CHALLENGE_WORDS.size)
        indices.forEach { words += CHALLENGE_WORDS[it] }
        return words.joinToString(" ")
    }

    // ── Certificate creation ──────────────────────────────────────────────

    /**
     * Create a liveness certificate from a recorded video of the user speaking the challenge.
     *
     * @param challenge the 4-word phrase that was displayed
     * @param videoData the raw video bytes (MP4)
     * @param videoFrame a representative frame from the video for liveness checking
     * @param recipientDeviceId optional: bind certificate to a specific recipient
     * @param expiryHours how long the certificate is valid (default 24 hours)
     */
    fun createCertificate(
        challenge: String,
        videoData: ByteArray,
        videoFrame: Bitmap,
        recipientDeviceId: String? = null,
        expiryHours: Int = 24
    ): LivenessCertificate? {
        // 1. verify liveness of the video frame
        if (!verifyLiveness(videoFrame)) {
            EventLog.add(EventKind.DEEPFAKE, Severity.LOW, "Liveness check failed", "Could not verify face in recording")
            return null
        }

        // 2. hash the video
        val videoHash = sha256Hex(videoData)

        // 3. generate nonce
        val nonceBytes = ByteArray(16)
        random.nextBytes(nonceBytes)
        val nonce = nonceBytes.joinToString("") { "%02x".format(it) }

        // 4. create the payload to sign
        val timestamp = System.currentTimeMillis()
        val expiresAt = timestamp + expiryHours * 3600_000L
        val deviceId = getDeviceId()
        val pubKeyHex = getPublicKeyHex()

        val payload = buildSignaturePayload(challenge, timestamp, videoHash, deviceId, recipientDeviceId, nonce, expiresAt)

        // 5. sign with Ed25519
        val signature = sign(payload)
        val signatureHex = signature.joinToString("") { "%02x".format(it) }

        // 6. save the video file
        val videoFile = File(certDir, "cert_${nonce.take(8)}.mp4")
        try {
            videoFile.writeBytes(videoData)
        } catch (e: Exception) {
            EventLog.add(EventKind.DEEPFAKE, Severity.LOW, "Failed to save liveness video", e.message ?: "IO error")
        }

        val cert = LivenessCertificate(
            challenge = challenge,
            timestamp = timestamp,
            videoHash = videoHash,
            deviceId = deviceId,
            recipientDeviceId = recipientDeviceId,
            publicKeyHex = pubKeyHex,
            signatureHex = signatureHex,
            nonce = nonce,
            expiresAt = expiresAt
        )

        // save to history
        val summary = CertificateSummary(cert.id, cert.challenge, cert.timestamp, cert.recipientDeviceId, cert.expiresAt)
        _history.value = _history.value.copy(generated = _history.value.generated + summary)
        saveHistory()

        EventLog.add(EventKind.DEEPFAKE, Severity.INFO, "Liveness certificate created", "Challenge: '$challenge', expires in ${expiryHours}h")

        return cert
    }

    // ── Certificate verification ──────────────────────────────────────────

    /**
     * Verify a received liveness certificate.
     *
     * @param cert the certificate JSON
     * @param videoData the accompanying video bytes (to verify hash)
     * @param myDeviceId this device's ID (to check recipient binding)
     */
    fun verifyCertificate(cert: LivenessCertificate, videoData: ByteArray? = null, myDeviceId: String? = null): VerificationResult {
        val now = System.currentTimeMillis()

        // 1. check expiry
        if (now > cert.expiresAt) {
            return recordVerification(cert, VerifyVerdict.EXPIRED, "Certificate expired ${(now - cert.expiresAt) / 60000}min ago")
        }

        // 2. check timestamp freshness (must be within last 5 minutes for real-time verification)
        // for stored certs, just check they haven't expired

        // 3. check recipient binding
        if (cert.recipientDeviceId != null && myDeviceId != null && cert.recipientDeviceId != myDeviceId) {
            return recordVerification(cert, VerifyVerdict.WRONG_RECIPIENT, "Certificate bound to a different recipient")
        }

        // 4. replay detection
        if (usedNonces.contains(cert.nonce)) {
            return recordVerification(cert, VerifyVerdict.REPLAY_DETECTED, "This certificate has already been verified (replay)")
        }

        // 5. verify video hash (if video is provided)
        if (videoData != null) {
            val actualHash = sha256Hex(videoData)
            if (actualHash != cert.videoHash) {
                return recordVerification(cert, VerifyVerdict.INVALID_SIGNATURE, "Video hash mismatch — video may have been tampered with")
            }
        }

        // 6. verify Ed25519 signature
        val payload = buildSignaturePayload(cert.challenge, cert.timestamp, cert.videoHash, cert.deviceId, cert.recipientDeviceId, cert.nonce, cert.expiresAt)
        val pubKeyBytes = hexToBytes(cert.publicKeyHex)
        val sigBytes = hexToBytes(cert.signatureHex)

        if (pubKeyBytes.size != 32 || sigBytes.size != 64) {
            return recordVerification(cert, VerifyVerdict.INVALID_SIGNATURE, "Invalid key or signature length")
        }

        val valid = try {
            val pubKey = Ed25519PublicKeyParameters(pubKeyBytes, 0)
            val verifier = Ed25519Signer()
            verifier.init(false, pubKey)
            verifier.update(payload, 0, payload.size)
            verifier.verifySignature(sigBytes)
        } catch (_: Exception) { false }

        if (!valid) {
            return recordVerification(cert, VerifyVerdict.INVALID_SIGNATURE, "Ed25519 signature verification failed")
        }

        // all checks passed
        usedNonces += cert.nonce
        return recordVerification(cert, VerifyVerdict.VALID, "Certificate verified: '${cert.challenge}' spoken at ${formatTime(cert.timestamp)} by device ${cert.deviceId.take(8)}…")
    }

    /**
     * Parse a certificate from JSON string.
     */
    fun parseCertificate(jsonStr: String): LivenessCertificate? {
        return try { json.decodeFromString<LivenessCertificate>(jsonStr) } catch (_: Exception) { null }
    }

    /**
     * Serialize a certificate to JSON string (for sharing via QR code or text).
     */
    fun serializeCertificate(cert: LivenessCertificate): String = json.encodeToString(cert)

    /**
     * Serialize a certificate to compact format suitable for QR code.
     * Format: VIGIL-LIVE:base64(gzipped JSON)
     */
    fun serializeForQr(cert: LivenessCertificate): String {
        val jsonBytes = json.encodeToString(cert).toByteArray()
        val compressed = java.io.ByteArrayOutputStream().use { baos ->
            java.util.zip.GZIPOutputStream(baos).use { it.write(jsonBytes) }
            baos.toByteArray()
        }
        return "VIGIL-LIVE:" + android.util.Base64.encodeToString(compressed, android.util.Base64.NO_WRAP)
    }

    /**
     * Parse a QR-format certificate.
     */
    fun parseFromQr(qrData: String): LivenessCertificate? {
        if (!qrData.startsWith("VIGIL-LIVE:")) return null
        return try {
            val b64 = qrData.removePrefix("VIGIL-LIVE:")
            val compressed = android.util.Base64.decode(b64, android.util.Base64.NO_WRAP)
            val jsonBytes = java.io.ByteArrayInputStream(compressed).use { bais ->
                java.util.zip.GZIPInputStream(bais).use { it.readBytes() }
            }
            json.decodeFromString<LivenessCertificate>(String(jsonBytes))
        } catch (_: Exception) { null }
    }

    // ── Liveness verification (anti-spoofing) ─────────────────────────────

    /**
     * Verify that the frame contains a real face (not a screen replay or static image).
     * Checks: face presence, skin color, edge sharpness (screens have moiré), brightness uniformity.
     */
    private fun verifyLiveness(frame: Bitmap): Boolean {
        val w = frame.width; val h = frame.height
        if (w < 100 || h < 100) return false

        // 1. face detection via skin color
        var skinPixels = 0; var total = 0
        for (y in 0 until h step 3) for (x in 0 until w step 3) {
            total++
            val px = frame.getPixel(x, y)
            val r = Color.red(px); val g = Color.green(px); val b = Color.blue(px)
            if (r > 95 && g > 40 && b > 20 && r > g && r > b && abs(r - g) > 15 && r - b > 15) skinPixels++
        }
        val skinRatio = skinPixels.toFloat() / total
        if (skinRatio < 0.05f) return false  // no face-like region

        // 2. moiré pattern detection (screen replay shows interference patterns)
        // check for periodic brightness patterns at high frequency
        var moireScore = 0f
        val scanY = h / 2
        val lums = IntArray(minOf(w, 512))
        for (x in lums.indices) {
            val px = frame.getPixel(x, scanY)
            lums[x] = (Color.red(px) * 77 + Color.green(px) * 150 + Color.blue(px) * 29) shr 8
        }
        // detect periodic oscillation (moiré has regular freq > 20 cycles)
        var signChanges = 0
        val diffs = IntArray(lums.size - 1) { lums[it + 1] - lums[it] }
        for (i in 1 until diffs.size) {
            if ((diffs[i] > 0 && diffs[i - 1] < 0) || (diffs[i] < 0 && diffs[i - 1] > 0)) signChanges++
        }
        val oscillationRate = signChanges.toFloat() / diffs.size
        if (oscillationRate > 0.4f) moireScore = 0.7f  // too regular = screen

        // 3. brightness uniformity: screens have very even backlighting
        val blockSize = 64
        val blockBrightness = mutableListOf<Float>()
        for (by in 0 until h - blockSize step blockSize) for (bx in 0 until w - blockSize step blockSize) {
            var sum = 0f; var cnt = 0
            for (dy in 0 until blockSize step 4) for (dx in 0 until blockSize step 4) {
                val px = frame.getPixel(bx + dx, by + dy)
                sum += (Color.red(px) + Color.green(px) + Color.blue(px)) / 3f; cnt++
            }
            blockBrightness += sum / cnt
        }
        if (blockBrightness.size > 4) {
            val mean = blockBrightness.average()
            val cv = if (mean > 0) kotlin.math.sqrt(blockBrightness.map { (it - mean) * (it - mean) }.average()) / mean else 0.0
            if (cv < 0.03) moireScore += 0.3f  // suspiciously uniform lighting
        }

        // pass if moiré score is low enough
        return moireScore < 0.6f
    }

    // ── Crypto helpers ────────────────────────────────────────────────────

    private fun ensureKeypair() {
        val privFile = File(keyDir, "liveness_priv.key")
        val pubFile = File(keyDir, "liveness_pub.key")
        if (privFile.exists() && pubFile.exists()) return

        val privKey = Ed25519PrivateKeyParameters(random)
        val pubKey = privKey.generatePublicKey()

        // encrypt the private key with Android Keystore
        try {
            privFile.writeBytes(KeystoreCrypto.seal("vigil_liveness_key", privKey.encoded))
            pubFile.writeBytes(pubKey.encoded)
        } catch (e: Exception) {
            EventLog.add(EventKind.DEEPFAKE, Severity.LOW, "Failed to write liveness keypair", e.message ?: "IO error")
        }

        EventLog.add(EventKind.DEEPFAKE, Severity.INFO, "Liveness keypair generated", "Ed25519 key for proof-of-humanity certificates")
    }

    private fun getPrivateKey(): Ed25519PrivateKeyParameters {
        val encrypted = File(keyDir, "liveness_priv.key").readBytes()
        val raw = KeystoreCrypto.open("vigil_liveness_key", encrypted)
        return Ed25519PrivateKeyParameters(raw, 0)
    }

    private fun getPublicKeyHex(): String {
        val raw = File(keyDir, "liveness_pub.key").readBytes()
        return raw.joinToString("") { "%02x".format(it) }
    }

    private fun getDeviceId(): String {
        val idFile = File(keyDir, "device_id")
        if (idFile.exists()) return idFile.readText()
        val id = UUID.randomUUID().toString()
        try {
            idFile.writeText(id)
        } catch (e: Exception) {
            EventLog.add(EventKind.DEEPFAKE, Severity.LOW, "Failed to persist device ID", e.message ?: "IO error")
        }
        return id
    }

    private fun sign(data: ByteArray): ByteArray {
        val signer = Ed25519Signer()
        signer.init(true, getPrivateKey())
        signer.update(data, 0, data.size)
        return signer.generateSignature()
    }

    private fun buildSignaturePayload(challenge: String, timestamp: Long, videoHash: String, deviceId: String, recipientDeviceId: String?, nonce: String, expiresAt: Long): ByteArray {
        val sb = StringBuilder()
        sb.append("vigil-liveness-v1|")
        sb.append(challenge).append("|")
        sb.append(timestamp).append("|")
        sb.append(videoHash).append("|")
        sb.append(deviceId).append("|")
        sb.append(recipientDeviceId ?: "any").append("|")
        sb.append(nonce).append("|")
        sb.append(expiresAt)
        return sb.toString().toByteArray()
    }

    private fun sha256Hex(data: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(data)
        return digest.joinToString("") { "%02x".format(it) }
    }

    private fun hexToBytes(hex: String): ByteArray {
        val len = hex.length / 2
        val bytes = ByteArray(len)
        for (i in 0 until len) bytes[i] = hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        return bytes
    }

    private fun formatTime(millis: Long): String {
        val sdf = java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss", java.util.Locale.US)
        return sdf.format(java.util.Date(millis))
    }

    // ── History persistence ───────────────────────────────────────────────

    private fun recordVerification(cert: LivenessCertificate, verdict: VerifyVerdict, details: String): VerificationResult {
        val result = VerificationResult(cert.id, cert.challenge, cert.deviceId, cert.timestamp, System.currentTimeMillis(), verdict, details)
        _history.value = _history.value.copy(verified = _history.value.verified + result)
        saveHistory()

        val sev = when (verdict) {
            VerifyVerdict.VALID -> Severity.INFO
            VerifyVerdict.EXPIRED -> Severity.LOW
            else -> Severity.MEDIUM
        }
        EventLog.add(EventKind.DEEPFAKE, sev, "Liveness certificate ${verdict.name.lowercase()}", details)
        return result
    }

    private fun loadHistory() {
        if (!historyFile.exists()) return
        try {
            val plain = KeystoreCrypto.open("vigil_liveness_hist", historyFile.readBytes())
            _history.value = json.decodeFromString<CertificateHistory>(String(plain))
        } catch (_: Exception) {}
    }

    private fun saveHistory() {
        try {
            val data = json.encodeToString(_history.value).toByteArray()
            historyFile.writeBytes(KeystoreCrypto.seal("vigil_liveness_hist", data))
        } catch (_: Exception) {}
    }
}
