package app.vigil.security.email

import app.vigil.security.ml.UrlFeaturizer
import java.util.Locale

/**
 * The result a mail server writes on top of an email after checking who sent it ("Authentication-Results", RFC 8601). Anyone can write
 * such a line into an email of their own. It is worth something only when the server that keeps the mailbox wrote it, and that server
 * names itself in front. Pure Kotlin.
 */
internal object AuthResults {
    private val FOLD = Regex("\\r?\\n[ \\t]+")
    /** A long header comes in several lines; this makes it one again. */
    fun unfold(header: String): String = FOLD.replace(header, " ").trim()

    /**
     * [header] without its comments and quoted words. Both can hold text of the sender (a bounce address is one), and a ";" inside them
     * ends nothing. What follows a bracket or quote that never closes is dropped.
     */
    fun bare(header: String): String {
        val out = StringBuilder(); var depth = 0; var quoted = false; var i = 0
        while (i < header.length) {
            val c = header[i]
            when {
                c == '\\' && (quoted || depth > 0) -> i++
                quoted -> if (c == '"') quoted = false
                c == '(' -> { if (depth++ == 0) out.append(' ') }
                c == ')' && depth > 0 -> depth--
                depth > 0 -> Unit
                c == '"' -> { quoted = true; out.append('_') }
                else -> out.append(c)
            }
            i++
        }
        return out.toString()
    }

    /** "spf=pass smtp.mailfrom=a@b.com", one for each check. */
    fun clauses(header: String): List<String> = bare(unfold(header).substringBefore('\n')).lowercase(Locale.ROOT).split(';').map { it.trim() }

    /** The server that wrote [header], or "" when it does not say so. */
    fun server(header: String): String = clauses(header).first().split(Regex("\\s+")).first().takeIf { '=' !in it }.orEmpty()

    /** What the big providers call themselves in this line. They remove lines in their own name that came with an email. */
    private val YAHOO = setOf("yahoo.com", "yahoo.net", "aol.com")
    private val PROVIDERS = mapOf(
        "imap.gmail.com" to setOf("google.com"), "imap.mail.yahoo.com" to YAHOO, "imap.aol.com" to YAHOO, "imap.mail.me.com" to setOf("icloud.com", "apple.com", "me.com"),
        // Microsoft leaves its name out.
        "outlook.office365.com" to setOf("", "outlook.com", "office365.com", "hotmail.com", "microsoft.com"),
    )
    const val GMAIL = "imap.gmail.com"
    const val OUTLOOK = "outlook.office365.com"
    fun provider(host: String): Boolean = host.lowercase(Locale.ROOT) in PROVIDERS

    /** [header] when the mailbox's own server wrote it, otherwise "". [learned]: the name that server uses, see [learn]. */
    fun trusted(header: String, host: String, learned: String = ""): String {
        if (header.isBlank()) return ""
        val h = unfold(header)
        if ('\r' in h || '\n' in h) return ""
        val by = server(h)
        val site = if (by.isBlank()) "" else UrlFeaturizer.siteOf(by)
        val mailbox = host.lowercase(Locale.ROOT).trimEnd('.')
        val names = PROVIDERS[mailbox]
        if (by.isBlank()) {
            // Outlook may start directly with a method. An empty or malformed first clause isn't a method.
            return if (mailbox == OUTLOOK && method.containsMatchIn(clauses(h).first())) h else ""
        }
        if (!hostname.matches(by)) return ""
        if (names != null) return if (site in names) h else ""
        // A repeated sender-supplied domain is not enough to establish who operates the mailbox.
        return if (learned.isNotBlank() && site.isNotBlank() && site == UrlFeaturizer.siteOf(learned) &&
            site == UrlFeaturizer.siteOf(mailbox)) h else ""
    }

    private val hostname = Regex("""[a-z0-9-]+(?:\.[a-z0-9-]+)+""")
    private val method = Regex("""^(?:spf|dkim|dmarc|compauth)=[a-z]+(?:\s|$)""")

    /** Only retain supplemental SPF details when the top trusted result corroborates them. */
    fun corroboratedSpf(auth: String, received: String): String {
        if (auth.isBlank() || received.isBlank()) return ""
        val text = unfold(received)
        if ('\n' in text || '\r' in text) return ""
        val status = text.takeWhile { !it.isWhitespace() && it != '(' }.lowercase(Locale.ROOT).removePrefix("spf=")
        return if (status.isNotBlank() && clauses(auth).any { it.substringBefore(' ') == "spf=$status" })
            text else ""
    }

    private const val ENOUGH = 8
    /**
     * The name a smaller mail host signs its checks with: the one on top of nearly every recent email, whoever sent them. [headers]: the
     * top line of each, "" where there is none. Null when there is no such name; then no line proves anything in that mailbox.
     */
    fun learn(headers: List<String>): String? {
        if (headers.size < ENOUGH) return null
        val best = headers.map(::server).groupingBy { it }.eachCount().maxByOrNull { it.value } ?: return null
        return best.key.takeIf { it.isNotBlank() && best.value * 5 >= headers.size * 4 }
    }
}
