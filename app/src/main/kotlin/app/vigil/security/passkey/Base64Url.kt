package app.vigil.security.passkey

import java.util.Base64

/**
 * Base64url without padding (RFC 4648 section 5), the only binary encoding WebAuthn uses inside JSON.
 *
 * Decoding is strict on purpose: Android's own decoder skips characters it does not know, so a challenge sent in
 * ordinary base64 ("+" and "/") would silently decode to different bytes and the site would reject the sign-in
 * for no visible reason. Here such input is refused instead.
 */
object Base64Url {
    private val encoder = Base64.getUrlEncoder().withoutPadding()
    private val decoder = Base64.getUrlDecoder()

    fun encode(bytes: ByteArray): String = encoder.encodeToString(bytes)

    /** The decoded bytes, or null when [text] is not base64url. Trailing "=" padding is tolerated, nothing else. */
    fun decode(text: String): ByteArray? {
        val body = text.trimEnd('=')
        if (text.length - body.length > 2) return null
        if (body.length % 4 == 1) return null
        if (!body.all { it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_' }) return null
        return try { decoder.decode(body) } catch (_: IllegalArgumentException) { null }
    }
}
