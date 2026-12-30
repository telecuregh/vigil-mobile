package app.vigil.security.threatintel

import kotlinx.serialization.Serializable
import java.net.IDN
import java.util.Locale

/*
 * Pure threat-intelligence logic: no Android imports, so every rule in this file is unit-tested on a plain JVM.
 * ThreatIntelEngine (the Android object the rest of the app calls) is a thin shell around these classes.
 */

/** What an indicator is. The names match ThreatIntelEngine.IndicatorType one for one. */
@Serializable
enum class IntelKind { URL, DOMAIN, IP, FILE_HASH, APK_HASH, CERT_FP, PHISHING, MALWARE, C2, VULNERABILITY, CAMPAIGN, PHONE }

/**
 * How much a listing is worth. The whole app uses these four steps and nothing else:
 *  - NONE: nothing is known. Unknown is never treated as bad, and never as safe.
 *  - HINT: weak evidence (fused score under 50, for example one low-confidence source). Shown as a note; it never alerts.
 *  - SUPPORT: likely (score 50 or more) but not proven. It backs up other findings and never alerts by itself.
 *  - PROOF: score 80 or more AND the list signed by Vigil's server itself rates the indicator 50 or more.
 * Data fetched straight from a third party, or typed in by the person, is not signed, so alone it can never reach PROOF.
 */
enum class IntelBand { NONE, HINT, SUPPORT, PROOF }

/** Where a piece of evidence came from, which decides how much it may count. */
enum class SourceClass {
    /** The knowledge pack, signed by Vigil's server and verified on the phone before it gets here. */
    SIGNED,
    /** Fetched directly from a third party (not signed by Vigil), or left over from an older version of the app. */
    UNSIGNED,
    /** The person's own report on this phone. */
    USER,
}

/** One source's statement about an indicator, as shown under "why" in a lookup. */
data class IntelEvidence(
    val source: String,
    /** 0 to 100 as the source stated it. */
    val confidence: Int,
    val sourceClass: SourceClass,
    val observedAt: Long,
    /** Unix ms; 0 means it does not expire. */
    val expiresAt: Long,
    val reference: String = "",
)

/** The fused answer for one indicator: one score from all sources, how many sources, and the band. */
data class IntelFinding(
    val kind: IntelKind,
    /** The normalized form that matched. For a site matched through a parent domain this is the listed parent. */
    val value: String,
    /** 0 to 100. */
    val score: Int,
    val band: IntelBand,
    /** Distinct source names, strongest evidence first. */
    val sources: List<String>,
    /** True when the signed list is part of the evidence. */
    val signed: Boolean,
    /** Short description from the list ("Phishing page", "Fake delivery text"), or blank. */
    val why: String,
    val evidence: List<IntelEvidence>,
    /** Version of the signed list that contributed, or -1. */
    val packVersion: Int = -1,
    val firstSeen: Long = 0,
    val lastSeen: Long = 0,
) {
    val sourceCount: Int get() = sources.size

    /** When the last piece of evidence stops counting; 0 if any of it never expires. */
    val expiresAt: Long get() = if (evidence.any { it.expiresAt == 0L }) 0L else evidence.maxOfOrNull { it.expiresAt } ?: 0L

    /** The plain evidence line every checker shows: "Listed by 2 threat sources: A, B". */
    fun listedText(): String {
        val n = sources.size
        val names = sources.take(4).joinToString(", ") + if (n > 4) " and ${n - 4} more" else ""
        return "Listed by $n threat source${if (n == 1) "" else "s"}: $names"
    }

    /** The same line for the middle of a sentence: "listed by 2 threat sources: A, B". */
    fun listedBy(): String = listedText().replaceFirstChar { it.lowercase() }
}

/** Turns several sources into one 0-100 score and a band. */
object IntelFusion {
    const val PROOF_SCORE = 80
    const val SUPPORT_SCORE = 50
    /** The signed list must itself rate an indicator at least this high before anything can become PROOF. */
    const val SIGNED_FLOOR = 50
    /** Most that one unsigned third-party source may count, however sure it says it is. */
    const val CAP_UNSIGNED = 60
    /** Most that the person's own report may count. */
    const val CAP_USER = 30
    const val USER_SOURCE = "user-report"
    const val KEV_SOURCE = "cisa-kev"

    fun classOfLocal(sourceName: String): SourceClass =
        if (sourceName.equals(USER_SOURCE, ignoreCase = true)) SourceClass.USER else SourceClass.UNSIGNED

    /** What a source's stated confidence counts for after the cap for its class. */
    fun weight(confidence: Int, cls: SourceClass): Int {
        val c = confidence.coerceIn(0, 100)
        return when (cls) {
            SourceClass.SIGNED -> c
            SourceClass.UNSIGNED -> minOf(c, CAP_UNSIGNED)
            SourceClass.USER -> minOf(c, CAP_USER)
        }
    }

    /**
     * Independent sources combine the way independent witnesses do: the chance that all of them are wrong is the
     * product of each being wrong. Two sources at 60 give 84; one source can never give more than it stated.
     */
    fun score(weights: List<Int>): Int {
        var allWrong = 1.0
        var best = 0
        for (w in weights) {
            val c = w.coerceIn(0, 100)
            if (c > best) best = c
            allWrong *= 1.0 - c / 100.0
        }
        if (best == 0) return 0
        return Math.round(100.0 * (1.0 - allWrong)).toInt().coerceIn(best, 100)
    }

    fun band(score: Int, signedConfidence: Int): IntelBand = when {
        score <= 0 -> IntelBand.NONE
        score >= PROOF_SCORE && signedConfidence >= SIGNED_FLOOR -> IntelBand.PROOF
        score >= SUPPORT_SCORE -> IntelBand.SUPPORT
        else -> IntelBand.HINT
    }

    /** Source names are shown to the person, so they are cleaned: printable, single-spaced, short. */
    fun cleanName(raw: String): String =
        raw.filter { !it.isISOControl() }.trim().replace(SPACES, " ").take(40)
    private val SPACES = Regex("\\s+")

    /** Plain names for the sources this phone records itself. Names from the signed list are shown as published. */
    fun displayName(name: String): String = when (name.lowercase()) {
        USER_SOURCE -> "Your own report"
        KEV_SOURCE -> "CISA exploited-flaw list"
        "threatfox" -> "ThreatFox"
        "misp" -> "MISP"
        else -> name
    }
}

/** One normal form per indicator type, so the same indicator from two sources is one entry. Null means "not valid". */
object IntelNorm {
    private val LABEL = Regex("[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")
    private val IPV4 = Regex("(25[0-5]|2[0-4]\\d|1?\\d?\\d)(\\.(25[0-5]|2[0-4]\\d|1?\\d?\\d)){3}")
    private val HEX = Regex("[0-9a-f]+")
    private val CVE = Regex("CVE-\\d{4}-\\d{4,7}")
    private val SCHEME = Regex("^[a-zA-Z][a-zA-Z0-9+.-]*://")
    const val MAX_URL_KEY = 2048

    fun isIpv4(s: String): Boolean = IPV4.matches(s)

    /** Lowercase ASCII host name (international names in their xn-- form), no trailing dot. Not for raw addresses. */
    fun host(raw: String): String? {
        var h = raw.trim().lowercase(Locale.ROOT).trimEnd('.')
        if (h.isEmpty() || h.length > 253) return null
        if (h.any { it.code > 127 }) h = ascii(h) ?: return null
        if (IPV4.matches(h) || '.' !in h) return null
        if (!h.split('.').all { LABEL.matches(it) }) return null
        return h
    }

    /** Hot-path form of [host] for names that are already host names (from the URL parser or a DNS question). */
    fun hostFast(raw: String): String? {
        var h = raw.lowercase(Locale.ROOT).trimEnd('.')
        if (h.isEmpty() || h.length > 253) return null
        if (h.any { it.code > 127 }) h = ascii(h) ?: return null
        return h
    }

    private fun ascii(h: String): String? =
        runCatching { IDN.toASCII(h, IDN.ALLOW_UNASSIGNED).lowercase(Locale.ROOT) }.getOrNull()?.takeIf { it.isNotEmpty() && it.length <= 253 }

    /** A domain indicator: the host without a leading "www.". A whole registry ("co.uk") is not a domain indicator. */
    fun domain(raw: String): String? =
        host(raw)?.let { if (it.startsWith("www.") && it.count { c -> c == '.' } >= 2) it.substring(4) else it }?.takeIf { !isRegistrySuffix(it) }

    /**
     * True for names such as "co.uk" or "com.au", under which a whole country registers its sites. Listing one would
     * condemn every site below it, so it is never accepted. Same rule of thumb as UrlFeaturizer.registeredDomain.
     */
    fun isRegistrySuffix(host: String): Boolean {
        val dot = host.indexOf('.')
        return dot > 0 && host.indexOf('.', dot + 1) < 0 && host.length - dot - 1 == 2 && host.substring(0, dot) in SECOND_LEVEL
    }
    private val SECOND_LEVEL = setOf("co", "com", "org", "net", "gov", "edu", "ac", "or", "ne")

    /**
     * A link indicator: host (plus a non-standard port) and path, lower case, without scheme, sign-in part, query,
     * fragment or trailing slash. Dropping the scheme means a page listed as http also matches when opened as https.
     * Dropping the query keeps personal tokens out of the index and out of the match history.
     */
    fun url(raw: String): String? {
        var u = raw.trim()
        if (u.isEmpty() || u.length > 4096) return null
        u = SCHEME.replaceFirst(u, "").substringBefore('#').substringBefore('?')
        val slash = u.indexOf('/')
        val authority = (if (slash < 0) u else u.substring(0, slash)).substringAfterLast('@')
        val path = if (slash < 0) "" else u.substring(slash)
        var hostPart = authority
        var port = ""
        if (!authority.startsWith("[")) {
            val colon = authority.lastIndexOf(':')
            if (colon >= 0) { hostPart = authority.substring(0, colon); port = authority.substring(colon + 1) }
        }
        hostPart = hostPart.lowercase(Locale.ROOT).trimEnd('.')
        if (hostPart.any { it.code > 127 }) hostPart = ascii(hostPart) ?: return null
        if (hostPart.isEmpty() || hostPart.any { it.isWhitespace() }) return null
        if (!hostPart.startsWith("[") && '.' !in hostPart) return null
        if (port == "80" || port == "443" || !port.all { it in '0'..'9' }) port = ""
        val key = hostPart + (if (port.isNotEmpty()) ":$port" else "") + path.trimEnd('/').lowercase(Locale.ROOT)
        return key.takeIf { it.length <= MAX_URL_KEY }
    }

    /** A file or certificate fingerprint: lowercase hex of an MD5, SHA-1 or SHA-256 length. */
    fun hash(raw: String): String? {
        val h = raw.trim().lowercase(Locale.ROOT).replace(":", "").replace(" ", "")
        return h.takeIf { (it.length == 64 || it.length == 40 || it.length == 32) && HEX.matches(it) }
    }

    /** A phone number in international form: "+" and 7 to 15 digits. Short codes and national forms are not indicators. */
    fun phone(raw: String): String? {
        val t = raw.trim()
        if (!t.startsWith("+")) return null
        val digits = t.filter { it in '0'..'9' }
        return if (digits.length in 7..15) "+$digits" else null
    }

    fun ip(raw: String): String? {
        var t = raw.trim().lowercase(Locale.ROOT)
        if (t.startsWith("[")) t = t.substringAfter('[').substringBefore(']')
        else if (t.count { it == ':' } == 1) t = t.substringBefore(':')
        return t.takeIf { IPV4.matches(it) || (it.count { c -> c == ':' } >= 2 && it.length <= 45 && it.all { c -> c in "0123456789abcdef:." }) }
    }

    fun cve(raw: String): String? = raw.trim().uppercase(Locale.ROOT).takeIf { CVE.matches(it) }

    fun key(kind: IntelKind, raw: String): String? = when (kind) {
        IntelKind.DOMAIN -> domain(raw)
        IntelKind.URL -> url(raw)
        IntelKind.FILE_HASH, IntelKind.APK_HASH, IntelKind.CERT_FP -> hash(raw)
        IntelKind.PHONE -> phone(raw)
        IntelKind.IP -> ip(raw)
        IntelKind.VULNERABILITY -> cve(raw)
        IntelKind.PHISHING, IntelKind.MALWARE, IntelKind.C2, IntelKind.CAMPAIGN ->
            raw.trim().lowercase(Locale.ROOT).takeIf { it.isNotEmpty() && it.length <= 512 }
    }
}

/** Works out what the person typed or pasted into the lookup box. */
object IntelQuery {
    data class Parsed(val kind: IntelKind, val text: String)

    fun classify(input: String): Parsed? {
        val t = input.trim()
        if (t.isEmpty() || t.length > 4096) return null
        IntelNorm.cve(t)?.let { return Parsed(IntelKind.VULNERABILITY, it) }
        IntelNorm.hash(t)?.let { return Parsed(IntelKind.FILE_HASH, it) }
        if (!t.contains('/')) IntelNorm.ip(t)?.let { return Parsed(IntelKind.IP, it) }
        phone(t)?.let { return Parsed(IntelKind.PHONE, it) }
        if (t.contains("://") || t.contains('/')) IntelNorm.url(t)?.let { return Parsed(IntelKind.URL, t) }
        IntelNorm.host(t)?.let { return Parsed(IntelKind.DOMAIN, it) }
        return null
    }

    /**
     * A typed phone number in international form. Follows the rule the rest of the app uses (NumberIntel.normalize):
     * ten digits without a country code are read as a US or Canadian number.
     */
    fun phone(text: String): String? {
        val t = text.trim()
        if (t.isEmpty() || !t.all { it in '0'..'9' || it in "+-(). " }) return null
        val digits = t.filter { it in '0'..'9' }
        return when {
            t.startsWith("+") -> IntelNorm.phone("+$digits")
            t.startsWith("00") && digits.length >= 9 -> IntelNorm.phone("+" + digits.substring(2))
            digits.length == 10 -> "+1$digits"
            digits.length == 11 && digits.startsWith("1") -> "+$digits"
            digits.length in 11..15 -> "+$digits"
            else -> null
        }
    }
}
