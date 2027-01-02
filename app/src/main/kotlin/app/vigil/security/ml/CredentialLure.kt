package app.vigil.security.ml

import java.text.Normalizer
import java.util.Locale

/** Paired sign-in fields from the public SMS evaluation. Never return their values. */
internal object CredentialLure {
    private val formatting = Regex("""[\p{Cf}\p{M}]""")
    private val user = Regex("""\b(?:user(?:name| id)?|log[ -]?in|account|acc?\*{2,7}(?:t|nt)|us?\*{2,7}(?:r|me|ame))\s*[:=]\s*\S""")
    private val secret = Regex("""\b(?:password|passcode|pwd|pa?s?\*{2,7}(?:word|ord|rr?d|od|d))\s*[:=]\s*\S""")
    private val amount = Regex("""\b\d[\d,]{0,16}\.\d{2,8}\b""")
    private fun normalized(text: String) = Normalizer.normalize(text, Normalizer.Form.NFKD)
        .replace(formatting, "").lowercase(Locale.ROOT)

    fun privateFields(text: String) = secret.containsMatchIn(normalized(text))

    fun review(text: String): String? {
        if (text.length !in 16..1200 || '.' !in text) return null
        // Parameters inside the URL are neither a supplied login nor a displayed balance.
        val clean = normalized(ScamAnalyzer.extractUrls(text).fold(text) { s, url -> s.replace(url, " ") })
        if (!secret.containsMatchIn(clean)) return null
        // A sign-in label alone is insufficient. Require a second field or a displayed
        // balance alongside the disguised password, plus an unfamiliar external site.
        if (!user.containsMatchIn(clean) && !('*' in clean && amount.containsMatchIn(clean))) return null
        if (ScamJudge.unknownSites(text).none { !UrlAnalyzer.isPrivateHost(it) }) return null
        return "A link to an unfamiliar site comes with sign-in details. Do not use the supplied login."
    }
}
