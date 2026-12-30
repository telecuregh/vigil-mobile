package app.vigil.security.email

/**
 * The words a person really sees when they open an email. An email carries a designed (HTML) version and often a plain one that
 * mail apps never show. Scammers put "normal" or "no text" in the plain one to fool checkers, so the designed one is read.
 */
object MailBody {
    private val DROP = Regex("(?is)<(script|style|head|title)\\b.*?</\\1>|<!--.*?-->")
    private val LINK = Regex("""(?is)<a\b[^>]*?\bhref\s*=\s*["']?(https?:[^"'>\s]+)[^>]*>""")
    private val BREAK = Regex("(?i)<(?:br|/p|/div|/tr|/li|/h[1-6])\\b[^>]*>")
    private val TAG = Regex("<[^>]{1,5000}>")
    private val ENTITY = Regex("&(#\\d{1,7}|#[xX][0-9a-fA-F]{1,6}|[A-Za-z]{2,8});")
    private val NAMED = mapOf("amp" to "&", "lt" to "<", "gt" to ">", "quot" to "\"", "apos" to "'", "nbsp" to " ", "rsquo" to "'", "lsquo" to "'", "ldquo" to "\"", "rdquo" to "\"",
        "ndash" to "-", "mdash" to "-", "hellip" to "...", "bull" to "*", "middot" to "*", "copy" to "©", "reg" to "®", "trade" to "™", "euro" to "€", "pound" to "£", "zwnj" to "", "zwj" to "", "shy" to "",
        "ensp" to " ", "emsp" to " ", "thinsp" to " ", "eacute" to "é", "egrave" to "è", "agrave" to "à", "ccedil" to "ç", "ntilde" to "ñ", "oacute" to "ó", "aacute" to "á", "iacute" to "í", "uacute" to "ú", "uuml" to "ü", "ouml" to "ö", "auml" to "ä", "szlig" to "ß")

    fun looksHtml(t: String) = HTML.containsMatchIn(t.take(20_000))
    private val HTML = Regex("(?i)<(?:!doctype|html|body|div|table|p|br|span|td|a)\\b[^>]*>")

    /** [html] as text, with each link's address in front of its words. */
    fun text(html: String): String = html.take(400_000).replace(DROP, " ").replace(LINK, " $1 ").replace(BREAK, "\n").replace(TAG, " ")
        .let(::plain).replace(Regex("[ \\t\\u00A0\\u2007\\u202F]+"), " ").replace(Regex("\\s*\\n\\s*"), "\n").trim()

    /** [text] with its HTML signs ("&amp;", "&#64;") as the characters they stand for. */
    fun plain(text: String): String = text.replace(ENTITY) { m ->
        val e = m.groupValues[1]
        val code = when { e.startsWith("#x", true) -> e.drop(2).toIntOrNull(16); e.startsWith("#") -> e.drop(1).toIntOrNull(); else -> null }
        when { code != null -> if (Character.isValidCodePoint(code) && code > 31) String(Character.toChars(code)) else " "; else -> NAMED[e] ?: m.value }
    }

    /** The designed version when it says anything, otherwise the plain one. */
    fun seen(plain: String, html: String): String {
        if (html.isBlank()) return plain
        val t = text(html)
        return if (t.count { it.isLetter() } >= 20) t else if (plain.isBlank()) t else "$plain\n$t"
    }
}
