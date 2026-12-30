package app.vigil.security.vault

import app.vigil.security.vault.TotpManager.Algorithm
import app.vigil.security.vault.TotpManager.TotpEntry
import java.io.ByteArrayOutputStream

/**
 * Reads and writes `otpauth://` links: the text inside the QR code a website shows when you turn on two-step
 * verification. The layout is the "Key URI Format" published with Google Authenticator:
 *
 *     otpauth://TYPE/LABEL?PARAMETERS
 *     label = accountname / issuer (":" / "%3A") *"%20" accountname
 *     secret (required, Base32 without padding), issuer, algorithm (SHA1 | SHA256 | SHA512, default SHA1),
 *     digits (6 | 8, default 6), period (seconds, default 30, time-based only), counter (counter-based only)
 *
 * Two rules decide every tolerance below:
 *  - Be forgiving about spelling. Real codes come in upper case, with spaces in the key, with `&amp;` between
 *    parameters, with `+` for a space in a parameter, or with an issuer only in the label or only in a parameter.
 *  - Never guess a value that changes the code. An unknown hash, digit count or period is refused with the reason,
 *    because a wrong guess gives codes the site rejects with no hint why.
 *
 * Pure Kotlin on purpose (no `android.net.Uri`), so it is unit-tested off the phone.
 */
object OtpUri {
    const val SCHEME = "otpauth://"

    /** Longest issuer or account kept. A QR code can not hold much more, and these become item titles. */
    const val MAX_NAME = 120

    /** One day. No site uses a step this long; anything above it is a damaged code. */
    const val MAX_PERIOD = 86_400

    enum class Problem {
        /** Not an `otpauth://` link at all. */
        NOT_OTPAUTH,
        /** `otpauth://hotp/`: a counter-based code (RFC 4226). Vigil does not support these; see [OtpScan]. */
        COUNTER_BASED,
        /** Some other type, such as `yaotp` or `motp`. */
        UNSUPPORTED_TYPE,
        NO_SECRET,
        BAD_SECRET,
        UNSUPPORTED_ALGORITHM,
        BAD_DIGITS,
        BAD_PERIOD,
    }

    sealed class Parsed {
        class Ok(val entry: TotpEntry) : Parsed()
        /** [detail] is the offending value, reduced to plain letters and digits so it is safe to show. */
        data class Bad(val problem: Problem, val detail: String = "") : Parsed()
    }

    fun parse(raw: String): Parsed {
        val text = raw.trim()
        if (!text.startsWith(SCHEME, ignoreCase = true)) return Parsed.Bad(Problem.NOT_OTPAUTH)
        val rest = text.substring(SCHEME.length)

        // A '#' only starts a fragment after the query; before it, an unescaped '#' is part of the label.
        val q = rest.indexOf('?')
        val pathPart = if (q >= 0) rest.substring(0, q) else rest
        val queryPart = if (q >= 0) rest.substring(q + 1).substringBefore('#') else ""

        val slash = pathPart.indexOf('/')
        val type = (if (slash >= 0) pathPart.substring(0, slash) else pathPart).trim().lowercase()
        when (type) {
            "totp", "steam" -> Unit
            "hotp" -> return Parsed.Bad(Problem.COUNTER_BASED)
            else -> return Parsed.Bad(Problem.UNSUPPORTED_TYPE, safeDetail(type))
        }

        val params = queryParams(queryPart)

        // In the path a '+' is a plus sign (alice+work@example.com); only %XX is decoded there.
        // The length limit is applied to the issuer and to the account, not to the label as a whole: a long issuer
        // must not push the account out.
        val label = percentDecode(if (slash >= 0) pathPart.substring(slash + 1).trimStart('/') else "").filterNot { it.isISOControl() }.trim()
        val colon = label.indexOf(':')
        val prefix = if (colon >= 0) clean(label.substring(0, colon)) else ""
        val afterColon = clean(if (colon >= 0) label.substring(colon + 1) else label)
        val issuerParam = clean(params["issuer"].orEmpty())
        val issuer: String
        val account: String
        when {
            issuerParam.isEmpty() -> { issuer = prefix; account = afterColon }
            prefix.isEmpty() || prefix.equals(issuerParam, ignoreCase = true) -> { issuer = issuerParam; account = afterColon }
            // The label names someone else than the issuer parameter. The parameter wins (as in Google
            // Authenticator), and the whole label stays visible as the account so nothing is hidden.
            else -> { issuer = issuerParam; account = clean(label) }
        }

        val secretText = params["secret"].orEmpty()
        if (secretText.isBlank()) return Parsed.Bad(Problem.NO_SECRET)
        val secret = TotpManager.base32DecodeOrNull(secretText) ?: return Parsed.Bad(Problem.BAD_SECRET)

        val algorithmText = params["algorithm"].orEmpty().trim()
        val algorithm = algorithmOf(algorithmText) ?: return Parsed.Bad(Problem.UNSUPPORTED_ALGORITHM, safeDetail(algorithmText))

        val steam = type == "steam" || params["encoder"].orEmpty().trim().equals("steam", ignoreCase = true) ||
            issuer.equals("Steam", ignoreCase = true)

        val digitsText = params["digits"].orEmpty().trim()
        val digits = if (digitsText.isEmpty()) 6 else digitsText.toIntOrNull()
        // RFC 4226 section 5.3: at least 6 digits, possibly 7 or 8. Steam Guard has its own 5-character form.
        if (!steam && (digits == null || digits !in 6..8)) return Parsed.Bad(Problem.BAD_DIGITS, safeDetail(digitsText))

        val periodText = params["period"].orEmpty().trim()
        val period = if (periodText.isEmpty()) 30 else periodText.toIntOrNull()
        if (period == null || period !in 1..MAX_PERIOD) return Parsed.Bad(Problem.BAD_PERIOD, safeDetail(periodText))

        return Parsed.Ok(
            TotpEntry(
                id = java.util.UUID.randomUUID().toString(),
                secret = secret,
                algorithm = algorithm,
                digits = if (steam) TotpManager.STEAM_CODE_LENGTH else digits ?: 6,
                period = period,
                issuer = issuer,
                account = account,
                steamGuard = steam,
            )
        )
    }

    /**
     * The link for [entry], written so that [parse] gives the same code back. This is what the vault stores for a
     * scanned code and what "Show setup QR code" draws. Every parameter is spelled out, so the app that scans it
     * never has to assume a default.
     */
    fun build(entry: TotpEntry): String {
        val issuer = clean(entry.issuer)
        val account = clean(entry.account)
        // The label is split at its first colon when read back, so a colon may only sit where that still works.
        val label = when {
            issuer.isEmpty() -> (if (':' in account) ":" else "") + percentEncode(account)
            ':' in issuer -> percentEncode(account)
            else -> percentEncode(issuer) + ":" + percentEncode(account)
        }
        val sb = StringBuilder(SCHEME).append("totp/").append(label)
            .append("?secret=").append(TotpManager.base32Encode(entry.secret).trimEnd('='))
        if (issuer.isNotEmpty()) sb.append("&issuer=").append(percentEncode(issuer))
        sb.append("&algorithm=").append(entry.algorithm.name)
            .append("&digits=").append(if (entry.steamGuard) TotpManager.STEAM_CODE_LENGTH else entry.digits)
            .append("&period=").append(entry.period)
        if (entry.steamGuard) sb.append("&encoder=steam")
        return sb.toString()
    }

    private fun algorithmOf(value: String): Algorithm? {
        if (value.isEmpty()) return Algorithm.SHA1
        return when (value.uppercase().replace("-", "").replace("_", "").removePrefix("HMAC")) {
            "SHA1" -> Algorithm.SHA1
            "SHA256" -> Algorithm.SHA256
            "SHA512" -> Algorithm.SHA512
            else -> null
        }
    }

    /**
     * Parameters by lower-case name. The first value of a repeated name wins, which is what
     * `android.net.Uri.getQueryParameter` (and so Google Authenticator on Android) does; that method also reads
     * `+` as a space, so values are decoded the same way here.
     */
    internal fun queryParams(query: String): Map<String, String> {
        val out = LinkedHashMap<String, String>()
        for (pair in query.split('&')) {
            val eq = pair.indexOf('=')
            if (eq <= 0) continue
            var name = pair.substring(0, eq)
            // A page that HTML-escaped the link before drawing it leaves "&amp;issuer=...".
            if (name.startsWith("amp;", ignoreCase = true)) name = name.substring(4)
            val key = percentDecode(name, plusIsSpace = true).trim().lowercase()
            if (key.isEmpty() || key in out) continue
            out[key] = percentDecode(pair.substring(eq + 1), plusIsSpace = true)
        }
        return out
    }

    /** The undecoded value of the first [name] parameter, or null. For values that must not have `+` turned into a space. */
    internal fun rawQueryValue(query: String, name: String): String? {
        for (pair in query.split('&')) {
            val eq = pair.indexOf('=')
            if (eq <= 0) continue
            var key = pair.substring(0, eq)
            if (key.startsWith("amp;", ignoreCase = true)) key = key.substring(4)
            if (key.trim().equals(name, ignoreCase = true)) return pair.substring(eq + 1)
        }
        return null
    }

    /**
     * Decodes `%XX` escapes as UTF-8 (RFC 3986 section 2.1). A `%` that is not followed by two hex digits is kept
     * as it is, and bytes that are not valid UTF-8 become U+FFFD, as `android.net.Uri.decode` does.
     */
    fun percentDecode(s: String, plusIsSpace: Boolean = false): String {
        if (s.indexOf('%') < 0 && !(plusIsSpace && s.indexOf('+') >= 0)) return s
        val out = ByteArrayOutputStream(s.length)
        var i = 0
        while (i < s.length) {
            val c = s[i]
            if (c == '%' && i + 2 < s.length) {
                val hi = hexValue(s[i + 1])
                val lo = hexValue(s[i + 2])
                if (hi >= 0 && lo >= 0) { out.write((hi shl 4) or lo); i += 3; continue }
            }
            if (c == '+' && plusIsSpace) { out.write(' '.code); i++; continue }
            val n = Character.charCount(s.codePointAt(i))
            val bytes = s.substring(i, i + n).toByteArray(Charsets.UTF_8)
            out.write(bytes, 0, bytes.size)
            i += n
        }
        return String(out.toByteArray(), Charsets.UTF_8)
    }

    /** Escapes everything except RFC 3986 "unreserved" characters and '@' (legal in a path and in a query, and what sites write). */
    fun percentEncode(s: String): String {
        val sb = StringBuilder(s.length + 8)
        for (b in s.toByteArray(Charsets.UTF_8)) {
            val c = (b.toInt() and 0xFF).toChar()
            if (c in 'A'..'Z' || c in 'a'..'z' || c in '0'..'9' || c == '-' || c == '.' || c == '_' || c == '~' || c == '@') sb.append(c)
            else sb.append('%').append(HEX[(b.toInt() shr 4) and 0xF]).append(HEX[b.toInt() and 0xF])
        }
        return sb.toString()
    }

    /** A name from a code, made safe to show and store: no control characters, trimmed, bounded. */
    internal fun clean(s: String): String {
        val t = s.filterNot { it.isISOControl() }.trim()
        if (t.length <= MAX_NAME) return t
        val cut = t.substring(0, MAX_NAME)
        // Do not leave half of a two-part character (an emoji, say) at the end.
        return (if (cut.last().isHighSurrogate()) cut.dropLast(1) else cut).trim()
    }

    private fun safeDetail(s: String): String = s.filter { it.isLetterOrDigit() || it == '-' || it == '_' || it == '.' }.take(16)

    private const val HEX = "0123456789ABCDEF"

    private fun hexValue(c: Char): Int = when (c) {
        in '0'..'9' -> c - '0'
        in 'a'..'f' -> c - 'a' + 10
        in 'A'..'F' -> c - 'A' + 10
        else -> -1
    }
}
