package app.vigil.security.ai.phone

import app.vigil.security.autofill.PublicSuffixes
import app.vigil.security.autofill.SiteHosts

/**
 * Which sign-in page a name stands for. Only pages written here, addresses the person said, or addresses saved in their
 * own vault are ever opened: a site's address is never guessed from its name.
 */
object SignInSites {
    data class Site(val name: String, val url: String, val apps: List<String> = emptyList(), val mail: Boolean = false)
    /** A saved login, as far as finding its page needs: no user name and no password. */
    data class Saved(val title: String, val url: String?)

    private val MAIL = listOf(
        "gmail" to Site("Gmail", "https://accounts.google.com/ServiceLogin?service=mail", listOf("com.google.android.gm"), mail = true),
        "outlook" to Site("Outlook", "https://login.live.com/", listOf("com.microsoft.office.outlook"), mail = true),
        "yahoo" to Site("Yahoo Mail", "https://login.yahoo.com/", listOf("com.yahoo.mobile.client.android.mail"), mail = true),
        "aol" to Site("AOL Mail", "https://login.aol.com/", listOf("com.aol.mobile.aolapp"), mail = true),
        "proton" to Site("Proton Mail", "https://account.proton.me/login", listOf("ch.protonmail.android"), mail = true),
        "icloud" to Site("iCloud Mail", "https://www.icloud.com/mail", mail = true),
    )
    private val OTHER = listOf(
        "facebook" to "https://www.facebook.com/login", "instagram" to "https://www.instagram.com/accounts/login/", "amazon" to "https://www.amazon.com/",
        "netflix" to "https://www.netflix.com/login", "linkedin" to "https://www.linkedin.com/login", "twitter" to "https://x.com/i/flow/login",
        "x" to "https://x.com/i/flow/login", "github" to "https://github.com/login", "reddit" to "https://www.reddit.com/login",
        "ebay" to "https://signin.ebay.com/", "microsoft" to "https://login.live.com/", "yahoo" to "https://login.yahoo.com/",
    ).map { (key, url) -> key to Site(key.replaceFirstChar { it.uppercase() }, url) }

    private val ALIASES = mapOf("hotmail" to "outlook", "live" to "outlook", "protonmail" to "proton", "proton mail" to "proton", "i cloud" to "icloud")

    /** The host a saved address points at, with where its page opens. Always https, whatever was saved. */
    private fun page(url: String?): String? {
        val host = SiteHosts.hostOf(url) ?: return null
        val path = url!!.trim().substringAfter("://").dropWhile { it != '/' && it != '?' && it != '#' }.takeWhile { !it.isWhitespace() }
        return "https://$host" + if (path.startsWith("/")) path else ""
    }

    /**
     * [saved] is the person's logins, or null when the vault is locked. [installed] tells whether a mail app is on the
     * phone. Null when Vigil does not know the address.
     */
    fun find(what: String, saved: List<Saved>?, suffixes: PublicSuffixes?, installed: (String) -> Boolean = { false }): Site? {
        val name = ALIASES[what.lowercase().trim()] ?: what.lowercase().trim()
        if (name == "email") {
            // Their mail: the provider they have a login for, else the mail app that is on the phone, else Gmail.
            val mine = saved?.let { list -> MAIL.firstOrNull { (_, s) -> list.any { has(it, s, suffixes) } } }
            return (mine ?: MAIL.firstOrNull { (_, s) -> s.apps.any(installed) } ?: MAIL.first()).second
        }
        MAIL.firstOrNull { it.first == name }?.let { return it.second }
        saved?.firstOrNull { it.title.trim().equals(name, true) && page(it.url) != null }?.let { return Site(it.title.trim(), page(it.url)!!) }
        OTHER.firstOrNull { it.first == name }?.let { return it.second }
        // An address they said, such as "example.com".
        if ('.' in name && ' ' !in name) return SiteHosts.hostOf(name)?.let { Site(it, page(name)!!) }
        return null
    }

    private fun has(login: Saved, site: Site, suffixes: PublicSuffixes?): Boolean {
        val saved = SiteHosts.hostOf(login.url) ?: return false
        return SiteHosts.sameSite(saved, SiteHosts.hostOf(site.url)!!, suffixes)
    }

    /** Whether autofill has something to offer on [site]'s page. */
    fun hasLogin(saved: List<Saved>, site: Site, suffixes: PublicSuffixes?) = saved.any { has(it, site, suffixes) }
}
