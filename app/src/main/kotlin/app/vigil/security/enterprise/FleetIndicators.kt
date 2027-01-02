package app.vigil.security.enterprise

/** A shared phone identity needs a country. Unknown national numbers stay local. */
internal object FleetIndicators {
    private val dialString = Regex("""\+?[0-9 ().-]+""")
    private val internationalNumber = Regex("""\+[1-9][0-9]{6,14}""")

    // Null means the encrypted history is still loading. An empty history after
    // loading is a real clear, and withdraws only this installation's reports.
    fun withdrawals(sent: Set<String>, current: Set<String>?): Set<String> =
        if (current == null) emptySet() else sent - current

    fun international(value: String) = internationalNumber.matches(value)

    fun sender(raw: String, normalize: (String) -> String): String {
        val value = raw.trim()
        return if (dialString.matches(value)) normalize(value) else value.lowercase()
    }

    /** Only risk-tagged destinations belong to an email event. Never parse the sender as a URL. */
    fun mailDestination(tags: List<String>): String? = tags.asSequence()
        .filter { it.startsWith("url:") }.mapNotNull { destination(it.removePrefix("url:")) }.firstOrNull()

    fun destination(raw: String): String? {
        val value = raw.trim()
        val uri = runCatching { java.net.URI(if ("://" in value) value else "https://$value") }.getOrNull() ?: return null
        if (uri.userInfo != null || uri.scheme.lowercase() !in setOf("https", "http")) return null
        return uri.host?.trimEnd('.')?.lowercase()?.removePrefix("www.")?.takeIf {
            it.length <= 253 && '.' in it && it.any(Char::isLetter)
        }
    }
}
