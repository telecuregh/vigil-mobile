package app.vigil.security.money

import java.net.URLEncoder
import java.util.Locale

/** A way to cancel. Vigil opens it; the owner does the last step. */
data class Route(val label: String, val uri: String, val email: Boolean = false, val recipient: String = "")

/** A newsletter or promotion sender, with the unsubscribe way it declared itself. */
@kotlinx.serialization.Serializable
data class MailList(val name: String, val address: String, val mailto: String = "", val url: String = "", val count: Int = 1, val lastSeen: String = "", val asked: String = "",
    /** The sender takes RFC 8058 one-click requests at [url]. The mailbox that gets this list. When Vigil unsubscribed. */
    val oneClick: Boolean = false, val via: String = "", val done: String = "",
    val receivedMs: Long = 0, val covered: Boolean = false, val userFinished: String = ""
) {
    override fun toString() = "MailList(redacted)"
}

internal val MailList.listKey get() = listKey(address, via)
internal fun listKey(address: String, via: String) = via.trim().lowercase() + "\u0000" + address.trim().lowercase()
internal val MailList.inbox get() = via.ifBlank { "Mailbox unavailable" }

object CancelRoutes {
    const val PLAY = "https://play.google.com/store/account/subscriptions"
    const val APPLE = "https://account.apple.com/account/manage/section/subscriptions"

    private val SHARED = setOf("gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "icloud.com", "aol.com", "live.com", "google.com", "apple.com", "paypal.com")

    private val ENDINGS = setOf("com", "net", "org", "tv", "io", "app", "us")

    /** "netflix" names Netflix; "netflix-billing" does not. */
    fun domainNames(key: String, label: String): Boolean {
        val d = label.replace("-", "")
        val whole = key.replace(" ", "")
        return whole.length >= 3 && d == whole || d == key.substringBefore(' ') && d.length >= 4
    }

    /** Only fixed, provider-published destinations. Never take a billing link from a message. */
    private fun provider(key: String): Route? = when (key) {
        "netflix" -> Route("Manage Netflix membership", "https://www.netflix.com/cancelplan")
        "creative fabrica", "creativefabrica" -> Route("Creative Fabrica subscriptions", "https://www.creativefabrica.com/my-account/subscriptions/")
        "spotify", "spotify duo", "spotify family" -> Route("Manage Spotify plan", "https://www.spotify.com/account/subscription/manage/")
        "youtube", "youtube music" -> Route("YouTube memberships", "https://www.youtube.com/paid_memberships")
        "microsoft 365", "office 365", "xbox game pass", "onedrive" -> Route("Microsoft subscriptions", "https://account.microsoft.com/services")
        "chatgpt", "chatgpt plus", "chatgpt pro", "openai chatgpt" -> Route("ChatGPT cancellation steps",
            "https://help.openai.com/en/articles/7232927-canceling-your-chatgpt-subscription")
        else -> null
    }

    fun forItem(item: Item): List<Route> {
        val words = item.rows.joinToString(" ") { "${it.source} ${it.sender} ${it.quote}" }.lowercase(Locale.ROOT)
        val play = Route("Google Play subscriptions", PLAY)
        val apple = Route("Apple subscriptions", APPLE)
        val out = arrayListOf<Route>()
        if ("google play" in words || "googleplay-noreply@google.com" in words || item.key == "google play") out += play
        if ("apple.com/bill" in words || "no_reply@email.apple.com" in words ||
            item.key in setOf("apple", "apple music", "apple tv+", "icloud", "icloud+")) out += apple
        provider(item.key)?.let { out += it }

        val address = item.sender.trim().lowercase(Locale.ROOT)
        val domain = address.substringAfter('@', "").split('.').takeLast(2).joinToString(".")
        val own = domain !in SHARED && domain.substringAfterLast('.') in ENDINGS &&
            domainNames(item.key, domain.substringBefore('.')) && validRecipient(address)
        // A sender alone cannot establish a safe sign-in site. Keep only independently known domains.
        if (own && domain in app.vigil.security.ml.BrandList.sites &&
            !app.vigil.security.email.EmailScanner.publicMailbox(domain)) {
            out += Route("Open $domain", "https://$domain")
        }
        // Manual bills often have no sender or receipt. Both store routes still work.
        out += play
        out += apple
        val to = address.takeIf { own && !Regex("no[-_.]?reply|do[-_.]?not[-_.]?reply").containsMatchIn(it) &&
            domain in app.vigil.security.ml.BrandList.sites && !app.vigil.security.email.EmailScanner.publicMailbox(domain) }.orEmpty()
        out += Route("Request by email", draft(item.name, to), true, to)
        return out.distinctBy { it.uri }
    }

    fun validRecipient(address: String): Boolean = address.length <= 254 &&
        Regex("""[A-Za-z0-9_+.%'-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,63}""").matches(address) &&
        ".." !in address && '%' !in address

    fun draft(name: String, to: String): String = mailto(to, "Cancel my ${clean(name)} subscription",
        "Hello,\n\nPlease cancel my ${clean(name)} subscription and stop any further charges. Please send me written confirmation.\n\nThank you.")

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
