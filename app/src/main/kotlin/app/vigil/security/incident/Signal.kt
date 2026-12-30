package app.vigil.security.incident

import kotlinx.serialization.Serializable

/**
 * What one detector result means for an attack story. A detector writes an event in its own words; the story engine
 * needs to know what kind of step it is, how sure it is on its own, and which number, website or app it is about.
 * This file is plain Kotlin (no Android) so the rules can be unit-tested.
 */

/** PROOF: the detector established something concrete. HINT: worth a look, but it can have an innocent cause. */
@Serializable
enum class Strength { HINT, PROOF }

/**
 * The kinds of step the event log can really produce.
 *
 * [weight] is what one PROOF-strength signal of this type adds to a story's score (a HINT adds half).
 * [marker] types describe another signal of the same event (the message that also carried an AI instruction), so they
 * add to the score but never count as a second, different kind of evidence.
 * [textBorne] types are read out of one received message, email or page. Two of them seconds apart are usually the
 * same message seen by two detectors, not two separate things that happened.
 */
@Serializable
enum class SignalType(val weight: Int, val marker: Boolean = false, val textBorne: Boolean = false) {
    SCAM_MESSAGE(30, textBorne = true),
    SUSPICIOUS_MESSAGE(30, textBorne = true),
    SCAM_EMAIL(28, textBorne = true),
    SUSPICIOUS_EMAIL(28, textBorne = true),
    FLAGGED_CALL(28),
    RISKY_LINK(30, textBorne = true),
    DEEPFAKE_VOICE(35),
    OVERLAY(40),
    NEW_ACCESSIBILITY_SERVICE(35),
    NEW_DEVICE_ADMIN(35),
    NEW_NOTIFICATION_LISTENER(30),
    RISKY_APP_INSTALLED(30),
    REMOTE_ACCESS_APP(40),
    UNKNOWN_SOURCE_ALLOWED(25),
    RISKY_FILE(30),
    STALKERWARE(45),
    SUSPICIOUS_APP(30),
    DEFAULT_SMS_CHANGED(35),
    DEFAULT_DIALER_CHANGED(30),
    VPN_OR_DNS_CHANGED(25),
    CA_CERT_ADDED(40),
    USB_DEBUGGING_ON(15),
    PAYEE_NUMBER_CHANGE(40, textBorne = true),
    PAYEE_NEW_DESTINATION(40, textBorne = true),
    PAYEE_IMPERSONATION(45, textBorne = true),
    PAYMENT_ASK(20, textBorne = true),
    FAKE_RECEIPT(35, textBorne = true),
    FAKE_CELL_TOWER(40),
    EVIL_TWIN_WIFI(35),
    TRAFFIC_TAMPERING(40),
    HONEYPOT_TOUCHED(45),
    RANSOMWARE_ACTIVITY(50),
    TRACKER_FOLLOWING(35),
    UNKNOWN_USER(30),
    BREACH_HIT(25),
    AI_INJECTION(20, marker = true, textBorne = true),
    PACK_PATTERN(15, marker = true, textBorne = true),
    REMOTE_COMMAND(25),
    /** A serious alert from a detector that has no place in any chain. It is recorded and can link by number, site or app. */
    OTHER_ALERT(10),
}

/** Extra facts about a signal that a chain step can ask for. */
object Facet {
    /** The message or email carries a link Vigil did not rate safe. */
    const val LINK = "link"
    /** It asks for a code, password, PIN or card details. */
    const val CODE_ASK = "code_ask"
    /** It asks for money or an unusual way to pay. */
    const val PAYMENT_ASK = "payment_ask"
    /** It asks to install a remote-control app or share the screen. */
    const val REMOTE_ASK = "remote_ask"
    /** The browser confirmed a page became visible. A scan or a DNS block cannot establish this. */
    const val OPENED = "opened"
    /** The file is an app installer. */
    const val APK = "apk"
    /** A remote command that locks, wipes or unenrolls. */
    const val DESTRUCTIVE = "destructive"
}

/**
 * One step, taken from one event.
 *
 * [entities] are normalized keys ("phone:2025550101", "host:example.com", "pkg:com.x.y") used to link signals.
 * [subject] is who or what it is about, for sentences; an app is written as the token `{app:<package>}` so the screen
 * can show the app's name. [line] is the short plain line shown in the timeline.
 */
@Serializable
data class Signal(
    val eventId: Long,
    val ts: Long,
    val type: SignalType,
    val strength: Strength,
    val entities: List<String> = emptyList(),
    val line: String = "",
    val subject: String = "",
    val facets: List<String> = emptyList(),
    /** The event's kind name ("SMS", "CALL", ...), kept for the Cases list. */
    val kind: String = "",
    /** The event's severity ordinal (0 INFO to 4 CRITICAL). */
    val severity: Int = 0,
) {
    val proof: Boolean get() = strength == Strength.PROOF
    fun has(facet: String): Boolean = facet in facets
}

/** Normalizes the things signals are linked by, so "+1 (202) 555-0101" and "2025550101" are the same number. */
object Entities {
    const val PHONE = "phone:"
    const val HOST = "host:"
    const val PKG = "pkg:"
    const val HASH = "hash:"
    const val SENDER = "sender:"
    const val EMAIL = "email:"
    const val CAMPAIGN = "campaign:"
    const val ACTOR = "actor:"
    const val BRAND = "brand:"
    const val CELL = "cell:"
    const val MAC = "mac:"

    private val SHA256 = Regex("^[0-9a-fA-F]{64}$")
    private val MAC_RX = Regex("^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$")
    private val PACKAGE = Regex("^[a-z][a-z0-9_]*(\\.[a-z0-9_]+)+$")
    private val HOSTNAME = Regex("^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,24}$")
    private val EMAIL_RX = Regex("[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\\.[A-Za-z]{2,24})")
    private val URL_RX = Regex("https?://[^\\s<>\"']+", RegexOption.IGNORE_CASE)

    /** Second-level labels that are part of the public suffix under a two-letter country code (co.uk, com.au). Same rule as UrlFeaturizer. */
    private val TWO_LEVEL = setOf("co", "com", "org", "net", "gov", "edu", "ac", "or", "ne")

    /** App package names start with these; website names end with them. Used when a bare name could be either. */
    private val PACKAGE_FIRST_LABELS = setOf("com", "org", "net", "io", "app", "dev", "co", "me", "edu", "gov", "info", "tv",
        "us", "uk", "de", "fr", "ru", "cn", "in", "br", "jp", "kr", "it", "es", "nl", "se", "ch", "ca", "au", "air", "android", "eu", "xyz")

    /**
     * Sites that millions of unrelated messages share (mail providers, link shorteners, big platforms that host other
     * people's pages). Two alerts that both mention one of these are not connected by it.
     */
    private val SHARED_HOSTS = setOf(
        "gmail.com", "googlemail.com", "yahoo.com", "ymail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "icloud.com",
        "me.com", "aol.com", "proton.me", "protonmail.com", "gmx.com", "mail.com", "yandex.com", "zoho.com",
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rebrand.ly", "rb.gy", "shorturl.at", "tiny.cc", "lnkd.in",
        "google.com", "youtube.com", "facebook.com", "instagram.com", "whatsapp.com", "wa.me", "t.me", "telegram.me", "telegram.org",
        "apple.com", "microsoft.com", "office.com", "amazon.com", "linkedin.com", "x.com", "twitter.com", "tiktok.com",
        "github.io", "web.app", "firebaseapp.com", "pages.dev", "netlify.app", "vercel.app", "blogspot.com", "wordpress.com",
        "weebly.com", "wixsite.com", "sharepoint.com", "dropbox.com", "docusign.net",
    )

    /** "phone:" plus the last 10 digits, or null when there are fewer than 7 digits (short codes are senders, not numbers). */
    fun phone(raw: String): String? {
        val digits = raw.filter { it.isDigit() }
        return if (digits.length >= 7) PHONE + digits.takeLast(10) else null
    }

    /** True when the text is written like a phone number (digits and the usual punctuation only). */
    fun looksLikePhone(raw: String): Boolean {
        val s = raw.trim()
        return s.count { it.isDigit() } >= 7 && s.all { it.isDigit() || it in "+-() ." }
    }

    /** The part of a host name that someone registered: "login.paypa1-secure.co.uk" gives "paypa1-secure.co.uk". */
    fun registrable(host: String): String {
        val h = host.trim().trimEnd('.').lowercase().removePrefix("www.")
        val parts = h.split('.')
        if (parts.size < 2) return h
        if (parts.size >= 3 && parts[parts.size - 2] in TWO_LEVEL && parts.last().length == 2) return parts.takeLast(3).joinToString(".")
        return parts.takeLast(2).joinToString(".")
    }

    /** Host of a URL or bare host name, lowercase, without port, user info or "www."; null when it is not a host. */
    fun hostOf(raw: String): String? {
        var s = raw.trim().lowercase()
        if (s.isEmpty()) return null
        if ("://" in s) s = s.substringAfter("://")
        s = s.substringBefore('/').substringBefore('?').substringBefore('#').substringAfterLast('@').substringBefore(':').trimEnd('.')
        s = s.removePrefix("www.")
        return if (HOSTNAME.matches(s)) s else null
    }

    /** "host:" plus the registrable domain, or null for something that is not a host or is shared by everyone. */
    fun host(raw: String): String? {
        val reg = registrable(hostOf(raw) ?: return null)
        return if (reg in SHARED_HOSTS) null else HOST + reg
    }

    fun pkg(raw: String): String? {
        val s = raw.trim().lowercase()
        return if (PACKAGE.matches(s) && s.length <= 200) PKG + s else null
    }

    /** True when a bare dotted name reads as an app package ("com.whatsapp") and not as a website ("whatsapp.com"). */
    fun looksLikePackage(raw: String): Boolean {
        val s = raw.trim().lowercase()
        if (!PACKAGE.matches(s)) return false
        val labels = s.split('.')
        return labels.first() in PACKAGE_FIRST_LABELS && (labels.size >= 3 || labels.last() !in PACKAGE_FIRST_LABELS)
    }

    fun hash(raw: String): String? = raw.trim().takeIf { SHA256.matches(it) }?.let { HASH + it.lowercase() }
    fun mac(raw: String): String? = raw.trim().takeIf { MAC_RX.matches(it) }?.let { MAC + it.lowercase() }

    /** A sender that is a name, short code or brand ID rather than a full number. */
    fun sender(raw: String): String? {
        val s = raw.trim().lowercase().replace(Regex("\\s+"), " ")
        if (s.isEmpty() || s == "unknown" || s == "the sender" || s == "hidden number") return null
        return SENDER + s.take(60)
    }

    /** A company or service name, reduced to letters and digits so "Pay-Pal" and "paypal" match. */
    fun brand(raw: String): String? {
        val s = raw.lowercase().filter { it.isLetterOrDigit() }
        return if (s.length in 3..40) BRAND + s else null
    }

    /** Keys for an email "From": the address, and its domain unless that is a shared mail provider. */
    fun emailKeys(raw: String): List<String> {
        val m = EMAIL_RX.find(raw) ?: return emptyList()
        return listOfNotNull(EMAIL + m.value.lowercase(), host(m.groupValues[1]))
    }

    /** Every website named in a piece of text, as keys. */
    fun hostsIn(text: String): List<String> = URL_RX.findAll(text).mapNotNull { host(it.value) }.distinct().take(8).toList()

    /**
     * Keys for a contact address of unknown shape (an event's `source` for a message or call): a URL, an email
     * address, a phone number, or a sender name.
     */
    fun contact(raw: String): List<String> {
        val s = raw.trim()
        if (s.isEmpty()) return emptyList()
        if ("://" in s) return listOfNotNull(host(s))
        emailKeys(s).takeIf { it.isNotEmpty() }?.let { return it }
        if (looksLikePhone(s)) return listOfNotNull(phone(s))
        return listOfNotNull(sender(s))
    }

    /** How a key reads in a sentence: "phone:2025550101" becomes "the same number (ending 0101)". */
    fun describe(key: String): String = when {
        key.startsWith(PHONE) -> "the same number (ending ${key.takeLast(4)})"
        key.startsWith(HOST) -> "the same website (${key.removePrefix(HOST)})"
        key.startsWith(PKG) -> "the same app ({app:${key.removePrefix(PKG)}})"
        key.startsWith(HASH) -> "the same file"
        key.startsWith(SENDER) -> "the same sender"
        key.startsWith(EMAIL) -> "the same email address"
        key.startsWith(CAMPAIGN) -> "the same known scam campaign"
        key.startsWith(ACTOR) -> "the same known scam group"
        key.startsWith(BRAND) -> "the same company name"
        key.startsWith(CELL) -> "the same cell tower"
        key.startsWith(MAC) -> "the same device"
        else -> "the same detail"
    }
}
