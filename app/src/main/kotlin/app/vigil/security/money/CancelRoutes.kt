package app.vigil.security.money

import java.net.URLEncoder
import java.util.Locale

/** A way to cancel. Vigil opens it; the owner does the last step. */
data class Route(val label: String, val uri: String, val email: Boolean = false)

/** A newsletter or promotion sender, with the unsubscribe way it declared itself. */
@kotlinx.serialization.Serializable
data class MailList(val name: String, val address: String, val mailto: String = "", val url: String = "", val count: Int = 1, val lastSeen: String = "", val asked: String = "",
    /** The sender takes RFC 8058 one-click requests at [url]. The mailbox that gets this list. When Vigil unsubscribed. */
    val oneClick: Boolean = false, val via: String = "", val done: String = "")

internal val MailList.listKey get() = listKey(address, via)
internal fun listKey(address: String, via: String) = via.trim().lowercase() + "\u0000" + address.trim().lowercase()
internal val MailList.inbox get() = via.ifBlank { "Mailbox unavailable" }

object CancelRoutes {
    const val PLAY = "https://play.google.com/store/account/subscriptions"
    const val APPLE = "https://apps.apple.com/account/subscriptions"

    private val SHARED = setOf("gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "icloud.com", "aol.com", "live.com", "google.com", "apple.com", "paypal.com")

    private val ENDINGS = setOf("com", "net", "org", "tv", "io", "app", "us")

    /** "netflix" names Netflix; "netflix-billing" does not. */
    fun domainNames(key: String, label: String): Boolean {
        val d = label.replace("-", "")
        val whole = key.replace(" ", "")
        return whole.length >= 3 && d == whole || d == key.substringBefore(' ') && d.length >= 4
    }

    fun forItem(item: Item): List<Route> {
        val out = ArrayList<Route>()
        val words = item.rows.joinToString(" ") { "${it.source} ${it.sender} ${it.quote}" }.lowercase(Locale.ROOT)
        if ("google play" in words || "googleplay-noreply@google.com" in words) out += Route("Google Play subscriptions", PLAY)
        if ("apple.com/bill" in words || "no_reply@email.apple.com" in words) out += Route("Apple subscriptions", APPLE)
        val address = item.sender.lowercase(Locale.ROOT)
        val domain = address.substringAfter('@', "").split('.').takeLast(2).joinToString(".")
        // Only a domain that carries the service's own name is offered: a sender's words never choose where to go.
        // Look-alikes are cheapest under unusual endings, so only the usual ones are offered.
        val own = domain !in SHARED && domain.substringAfterLast('.') in ENDINGS && domainNames(item.key, domain.substringBefore('.'))
        if (own) out += Route("Open $domain to sign in and cancel", "https://$domain")
        val to = if (own && !Regex("no[-_.]?reply|do[-_.]?not[-_.]?reply").containsMatchIn(address)) address else ""
        out += Route("Draft a cancellation email", mailto(to, "Cancel my ${clean(item.name)} subscription",
            "Hello,\n\nPlease cancel my ${clean(item.name)} subscription and stop any further charges. Please send me written confirmation.\n\nThank you."), true)
        return out
    }

    private fun enc(s: String) = URLEncoder.encode(s, "UTF-8").replace("+", "%20")
    fun mailto(to: String, subject: String, body: String) = "mailto:${enc(to).replace("%40", "@")}?subject=${enc(subject)}&body=${enc(body)}"

    /** A service name comes from a message, so only plain name characters go into an email or a task. */
    fun clean(name: String) = name.replace(Regex("""[^\p{L}\d +&'-]"""), " ").replace(Regex("""\s+"""), " ").trim().split(' ').take(5).joinToString(" ").take(40)

    fun task(name: String) = "Open the ${clean(name)} app or website and find where to cancel my subscription. " +
        "Stop before the final cancel button and wait for my tap."

    /** The List-Unsubscribe header: the mail and web ways it declares. Anything else is ignored. */
    fun listUnsubscribe(header: String): Pair<String, String> {
        val parts = Regex("<([^>\\s]{6,4000})>").findAll(header).map { it.groupValues[1] }.toList()
        val mail = parts.firstOrNull { it.startsWith("mailto:", true) && '@' in it }.orEmpty()
        val web = parts.firstOrNull { it.startsWith("https://", true) && '@' !in it.substringAfter("//").substringBefore('/') }.orEmpty()
        return mail to web
    }
}
