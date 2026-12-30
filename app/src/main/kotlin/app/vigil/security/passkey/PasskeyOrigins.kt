package app.vigil.security.passkey

import java.net.URI

/** The rules for naming who asked for a passkey and which site a passkey belongs to. */
object PasskeyOrigins {
    private const val APP_ORIGIN_PREFIX = "android:apk-key-hash:"
    private val LABEL = Regex("[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")

    /**
     * The origin an Android app is known by: the SHA-256 of its signing certificate, base64url without padding. A
     * site's server compares this against the app it published, so only that app's real signature can produce it.
     */
    fun appOrigin(signingCertSha256: ByteArray): String {
        require(signingCertSha256.size == 32) { "expected a SHA-256 hash" }
        return APP_ORIGIN_PREFIX + Base64Url.encode(signingCertSha256)
    }

    /**
     * Whether [rpId] is a plain host name a passkey can be bound to: lower-case letters, digits and hyphens in
     * dot-separated labels (punycode for other alphabets), no scheme, port or path, and not an IP address. The check
     * is on the exact text because the site's server hashes the exact text: "Example.com" would never match.
     */
    fun isValidRpId(rpId: String): Boolean {
        if (rpId.isEmpty() || rpId.length > 253) return false
        val labels = rpId.split('.')
        if (labels.any { !LABEL.matches(it) }) return false
        // A last label made only of digits is how an IPv4 address looks; relying party ids are domain names.
        return !labels.last().all { it in '0'..'9' }
    }

    /**
     * The host of a web origin such as "https://login.example.com" or "https://example.com:8443", or null when the
     * text is not a web origin. Plain http is accepted for "localhost" only, which browsers allow for development.
     */
    fun hostOfWebOrigin(origin: String): String? {
        val uri = try { URI(origin) } catch (_: Exception) { return null }
        val host = uri.host?.lowercase() ?: return null
        if (uri.rawUserInfo != null || uri.rawQuery != null || uri.rawFragment != null) return null
        if (!uri.rawPath.isNullOrEmpty() && uri.rawPath != "/") return null
        return when (uri.scheme?.lowercase()) {
            "https" -> host
            "http" -> host.takeIf { it == "localhost" }
            else -> null
        }
    }
}
