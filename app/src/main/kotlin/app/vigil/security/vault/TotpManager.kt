package app.vigil.security.vault

import java.nio.ByteBuffer
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * RFC 6238 TOTP implementation with Steam Guard support.
 *
 * Generates time-based one-time passwords using HMAC-SHA1, HMAC-SHA256, or
 * HMAC-SHA512.  All computation is on-device; secrets never leave the phone.
 *
 * This file is pure Kotlin (no Android imports) so the RFC test vectors run in a plain unit test.
 * Reading `otpauth://` links lives in [OtpUri]; [parseUri] and [parseAny] are the entry points the screens use.
 */
object TotpManager {

    enum class Algorithm(val hmacName: String) {
        SHA1("HmacSHA1"),
        SHA256("HmacSHA256"),
        SHA512("HmacSHA512")
    }

    data class TotpEntry(
        val id: String,
        val secret: ByteArray,
        val algorithm: Algorithm = Algorithm.SHA1,
        val digits: Int = 6,
        val period: Int = 30,
        val issuer: String = "",
        val account: String = "",
        val steamGuard: Boolean = false
    ) {
        override fun equals(other: Any?) = other is TotpEntry && other.id == id
        override fun hashCode() = id.hashCode()
    }

    // Steam Guard uses a custom 26-character alphabet instead of decimal digits
    private const val STEAM_ALPHABET = "23456789BCDFGHJKMNPQRTVWXY"
    const val STEAM_CODE_LENGTH = 5

    // ── Code generation ──────────────────────────────────────────────────────

    /**
     * Generate a TOTP code for the given entry at the specified time.
     *
     * @param entry  The TOTP entry containing the secret and parameters.
     * @param time   The Unix timestamp in milliseconds (defaults to now).
     * @return       The OTP code as a string.
     */
    fun generateCode(entry: TotpEntry, time: Long = System.currentTimeMillis()): String {
        if (entry.secret.isEmpty() || entry.period <= 0) return "------"
        return codeForCounter(entry, Math.floorDiv(time, 1000L) / entry.period)
    }

    /**
     * The code for one moving-factor value (RFC 4226 section 5.3). A time-based code is this with the counter set
     * to the number of periods since 1970 (RFC 6238 section 4.2), which is why the RFC 4226 test values check it too.
     */
    fun codeForCounter(entry: TotpEntry, counter: Long): String {
        if (entry.secret.isEmpty()) return "------"
        val hash = hmac(entry.algorithm, entry.secret, counter)
        return if (entry.steamGuard) encodeSteam(hash) else encodeDecimal(hash, entry.digits)
    }

    // 10^0 .. 10^9. A 31-bit number has at most 10 digits, and the tenth would only ever be 0, 1 or 2.
    private val POW10 = intArrayOf(1, 10, 100, 1_000, 10_000, 100_000, 1_000_000, 10_000_000, 100_000_000, 1_000_000_000)

    /**
     * Standard RFC 4226 dynamic truncation → decimal OTP.
     */
    private fun encodeDecimal(hash: ByteArray, digits: Int): String {
        val d = digits.coerceIn(1, 9)
        val offset = hash[hash.size - 1].toInt() and 0x0F
        val binary = ((hash[offset].toInt() and 0x7F) shl 24) or
                ((hash[offset + 1].toInt() and 0xFF) shl 16) or
                ((hash[offset + 2].toInt() and 0xFF) shl 8) or
                (hash[offset + 3].toInt() and 0xFF)
        return (binary % POW10[d]).toString().padStart(d, '0')
    }

    /**
     * Steam Guard encoding: 5-character code from a 26-char alphabet.
     */
    private fun encodeSteam(hash: ByteArray): String {
        val offset = hash[hash.size - 1].toInt() and 0x0F
        var fullCode = ((hash[offset].toInt() and 0x7F) shl 24) or
                ((hash[offset + 1].toInt() and 0xFF) shl 16) or
                ((hash[offset + 2].toInt() and 0xFF) shl 8) or
                (hash[offset + 3].toInt() and 0xFF)

        val sb = StringBuilder(STEAM_CODE_LENGTH)
        for (i in 0 until STEAM_CODE_LENGTH) {
            sb.append(STEAM_ALPHABET[fullCode % STEAM_ALPHABET.length])
            fullCode /= STEAM_ALPHABET.length
        }
        return sb.toString()
    }

    /**
     * Compute HMAC for the given algorithm, secret, and counter value.
     */
    private fun hmac(algorithm: Algorithm, secret: ByteArray, counter: Long): ByteArray {
        val data = ByteBuffer.allocate(8).putLong(counter).array()
        val mac = Mac.getInstance(algorithm.hmacName)
        mac.init(SecretKeySpec(secret, algorithm.hmacName))
        return mac.doFinal(data)
    }

    // ── URI parsing ──────────────────────────────────────────────────────────

    /**
     * Parse an `otpauth://totp/...` link into a [TotpEntry].
     *
     * Format: `otpauth://totp/Issuer:account?secret=BASE32&issuer=Issuer&algorithm=SHA1&digits=6&period=30`
     * (the Key URI Format). The reading itself is in [OtpUri.parse], which also says why a link was refused.
     *
     * @return A [TotpEntry], or null if the link is not a time-based code Vigil can generate.
     */
    fun parseUri(uri: String): TotpEntry? = (OtpUri.parse(uri) as? OtpUri.Parsed.Ok)?.entry

    /**
     * Accepts what users actually paste into the authenticator box: either a full `otpauth://totp/...` link or a bare
     * Base32 setup key (spaces/dashes allowed). Returns null if it is neither, so the UI can reject it instead of
     * silently showing nothing.
     */
    fun parseAny(raw: String): TotpEntry? {
        val t = raw.trim()
        if (t.isEmpty()) return null
        if (t.startsWith("otpauth:", ignoreCase = true)) return parseUri(t)
        val secret = base32DecodeOrNull(t) ?: return null
        // Under 8 characters is not a real setup key; refusing it keeps a typed word from becoming a "code".
        if (secret.size < 5) return null
        return TotpEntry(id = java.util.UUID.randomUUID().toString(), secret = secret)
    }

    // ── Time helpers ─────────────────────────────────────────────────────────

    /**
     * Seconds remaining until the current TOTP code changes.
     */
    fun timeRemaining(period: Int, time: Long = System.currentTimeMillis()): Int {
        val p = period.coerceAtLeast(1)
        return (p - Math.floorMod(Math.floorDiv(time, 1000L), p.toLong())).toInt()
    }

    // ── Base32 ───────────────────────────────────────────────────────────────

    private const val BASE32_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    /**
     * Decode a Base32-encoded string (RFC 4648) to a byte array. Lenient: characters outside the alphabet are
     * skipped. Use [base32DecodeOrNull] for anything a person typed or scanned.
     */
    fun base32Decode(input: String): ByteArray {
        val sanitized = input.uppercase().replace("=", "").replace(" ", "").replace("-", "")
        val output = ByteArray(sanitized.length * 5 / 8)
        var buffer = 0
        var bitsLeft = 0
        var outIdx = 0

        for (ch in sanitized) {
            val value = BASE32_CHARS.indexOf(ch)
            if (value < 0) continue
            buffer = (buffer shl 5) or value
            bitsLeft += 5
            if (bitsLeft >= 8) {
                bitsLeft -= 8
                output[outIdx++] = (buffer shr bitsLeft).toByte()
                buffer = buffer and ((1 shl bitsLeft) - 1)
            }
        }
        return output.copyOf(outIdx)
    }

    /**
     * Strict Base32 for setup keys. Sites print keys in lower case, in groups separated by spaces or dashes, and
     * sometimes with `=` padding, so those are accepted. Any other character makes the whole key invalid (null):
     * skipping a mistyped 0, 1, 8 or 9 would quietly produce a different key and codes that never work.
     * Left-over bits after the last whole byte are ignored, as authenticator apps do.
     */
    fun base32DecodeOrNull(input: String): ByteArray? {
        val body = input.filterNot { it.isWhitespace() || it == '-' }.trimEnd('=').uppercase()
        if (body.isEmpty()) return null
        val output = ByteArray(body.length * 5 / 8)
        var buffer = 0
        var bitsLeft = 0
        var outIdx = 0
        for (ch in body) {
            val value = BASE32_CHARS.indexOf(ch)
            if (value < 0) return null
            buffer = (buffer shl 5) or value
            bitsLeft += 5
            if (bitsLeft >= 8) {
                bitsLeft -= 8
                output[outIdx++] = (buffer shr bitsLeft).toByte()
                buffer = buffer and ((1 shl bitsLeft) - 1)
            }
        }
        return if (outIdx == 0) null else output.copyOf(outIdx)
    }

    /**
     * Encode a byte array to a Base32 string (RFC 4648).
     */
    fun base32Encode(data: ByteArray): String {
        val sb = StringBuilder()
        var buffer = 0
        var bitsLeft = 0
        for (b in data) {
            buffer = (buffer shl 8) or (b.toInt() and 0xFF)
            bitsLeft += 8
            while (bitsLeft >= 5) {
                bitsLeft -= 5
                sb.append(BASE32_CHARS[(buffer shr bitsLeft) and 0x1F])
                buffer = buffer and ((1 shl bitsLeft) - 1)
            }
        }
        if (bitsLeft > 0) {
            sb.append(BASE32_CHARS[(buffer shl (5 - bitsLeft)) and 0x1F])
        }
        // Pad to multiple of 8
        while (sb.length % 8 != 0) sb.append('=')
        return sb.toString()
    }
}
