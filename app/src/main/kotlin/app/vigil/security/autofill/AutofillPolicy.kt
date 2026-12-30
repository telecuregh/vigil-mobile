package app.vigil.security.autofill

/**
 * Decides who is asking for a login and which saved logins they may be offered. Pure rules, so they can be tested.
 *
 * The rule that matters most: a web address counts only when a browser Vigil trusts reports it. Any other app is known
 * by its package name and signing certificate, never by the address it says it is showing.
 */
object AutofillPolicy {

    /** Who the boxes on the screen belong to. */
    sealed interface Target {
        /** A page in a trusted browser. [host] is exact; [encrypted] is true only when the browser said https; a page it says nothing about counts as not encrypted. */
        data class Site(val host: String, val encrypted: Boolean) : Target
        /** An app asking for itself. [claimedHost] is a web address it says it is showing, which is only a claim. */
        data class App(val packageName: String, val certs: AppCerts, val claimedHost: String?) : Target
        /** Nobody Vigil can identify. Nothing is offered and nothing is saved. */
        data class Unknown(val why: Why) : Target
    }

    enum class Why { NO_ADDRESS, UNLISTED_BROWSER, UNREADABLE_SIGNATURE }

    /**
     * @param opensAnyWebsite the app is a browser as far as Android is concerned. One that is not on the trusted list gets
     *   nothing: matching it by package would offer the same login on every site it opens.
     */
    fun target(packageName: String, certs: AppCerts, trustedBrowser: Boolean, opensAnyWebsite: Boolean, webDomain: String?, webScheme: String?): Target {
        val host = SiteHosts.hostOf(webDomain)
        if (trustedBrowser) return if (host == null) Target.Unknown(Why.NO_ADDRESS) else Target.Site(host, encrypted = webScheme.equals("https", ignoreCase = true))
        if (opensAnyWebsite) return Target.Unknown(Why.UNLISTED_BROWSER)
        if (certs.current.isEmpty()) return Target.Unknown(Why.UNREADABLE_SIGNATURE)
        return Target.App(packageName, certs, host)
    }

    /** The parts of a saved login that decide where it may be used. */
    data class Login(
        val id: String,
        val url: String?,
        val username: String,
        val password: String,
        val apps: List<AppLink> = emptyList(),
        /** A package name saved without a certificate, for example by an import from another password manager. */
        val barePackage: String? = null,
        val favorite: Boolean = false,
        val updated: Long = 0L,
    )

    enum class Ask {
        /** Fill as soon as the person picks it. */
        NOTHING,
        /** The page is not encrypted, or the browser did not say that it is: anyone on the network could read what is filled. */
        NOT_ENCRYPTED,
        /** The package name was saved without a certificate, so this could be another app with the same name. */
        APP_NOT_CONFIRMED,
        /** The app shows a web page that is not the site this login was saved for. */
        OTHER_SITE_IN_APP,
    }

    data class Match(val id: String, val ask: Ask, val score: Int)

    /** The logins [target] may be offered, best first. Everything not in the list is never mentioned to anyone. */
    fun matches(target: Target, logins: List<Login>, suffixes: PublicSuffixes?): List<Match> {
        val out = ArrayList<Pair<Match, Login>>()
        for (l in logins) {
            val host = SiteHosts.hostOf(l.url)
            val m = when (target) {
                is Target.Unknown -> null
                is Target.Site -> if (host != null && SiteHosts.sameSite(host, target.host, suffixes) && !anyoneCanPublish(host, target.host))
                    Match(l.id, if (target.encrypted) Ask.NOTHING else Ask.NOT_ENCRYPTED, if (host == target.host) 100 else 90) else null
                is Target.App -> {
                    val linked = l.apps.any { it.packageName == target.packageName && target.certs.matches(it.certs) }
                    when {
                        linked && (target.claimedHost == null || (host != null && SiteHosts.sameSite(host, target.claimedHost, suffixes))) -> Match(l.id, Ask.NOTHING, 100)
                        linked -> Match(l.id, Ask.OTHER_SITE_IN_APP, 80)
                        // Only when no certificate was ever recorded for this package: a wrong certificate is a different app.
                        l.barePackage == target.packageName && l.apps.none { it.packageName == target.packageName } -> Match(l.id, Ask.APP_NOT_CONFIRMED, 70)
                        else -> null
                    }
                }
            }
            if (m != null) out += m to l
        }
        return out.sortedWith(compareByDescending<Pair<Match, Login>> { it.first.score }.thenByDescending { it.second.favorite }.thenByDescending { it.second.updated }).map { it.first }
    }

    /**
     * Hosts where anyone can put up a page under a big company's name. The public suffix list does not cover them, so a
     * login saved for google.com would otherwise be offered to a fake sign-in form on sites.google.com.
     */
    private val USER_PAGES = setOf("sites.google.com", "docs.google.com", "drive.google.com", "script.google.com", "groups.google.com", "forms.office.com", "sway.office.com")

    private fun anyoneCanPublish(saved: String, page: String) = page != saved && page in USER_PAGES

    /** What "Save" should do with a login the person just typed. */
    sealed interface SavePlan {
        data object AlreadySaved : SavePlan
        data object New : SavePlan
        /** The same user name with another password. */
        data class Update(val id: String) : SavePlan
        /** No user name could be read and there are logins for this place: the person says which one it is. */
        data class Choose(val ids: List<String>) : SavePlan
        /** Exactly this login is saved for somewhere else; the person may allow it in this app as well. */
        data class Link(val id: String) : SavePlan
    }

    fun savePlan(target: Target, username: String, password: String, logins: List<Login>, suffixes: PublicSuffixes?): SavePlan {
        val here = matches(target, logins, suffixes).mapNotNull { m -> logins.firstOrNull { it.id == m.id } }
        fun same(l: Login) = l.username.trim().equals(username.trim(), ignoreCase = true)
        if (target is Target.App) {
            // An app whose certificate is not on record yet still needs the link, even if name and password are known.
            val known = here.firstOrNull { same(it) && it.password == password }
            if (known != null) return if (known.apps.any { it.packageName == target.packageName && target.certs.matches(it.certs) }) SavePlan.AlreadySaved else SavePlan.Link(known.id)
        } else if (here.any { (same(it) || username.isBlank()) && it.password == password }) return SavePlan.AlreadySaved
        if (username.isBlank()) return if (here.isEmpty()) SavePlan.New else SavePlan.Choose(here.map { it.id })
        here.firstOrNull { same(it) }?.let { return SavePlan.Update(it.id) }
        if (target is Target.App) logins.firstOrNull { same(it) && it.password == password }?.let { return SavePlan.Link(it.id) }
        return SavePlan.New
    }
}

/** One app a login may be filled into: its package name and the certificates it was signed with when the person allowed it. */
data class AppLink(val packageName: String, val certs: Set<String>)

/** The vault field "android_apps": one app per line, "package certificate,certificate". */
object AppLinks {
    const val FIELD = "android_apps"
    /** Older or imported entries: a package name alone, which is never enough to fill without asking. */
    const val BARE_FIELD = "android_package"

    fun decode(text: String?): List<AppLink> = text.orEmpty().lineSequence().mapNotNull { line ->
        val p = line.trim().split(' ').filter { it.isNotEmpty() }
        if (p.size != 2) return@mapNotNull null
        val certs = p[1].split(',').map(BrowserTrust::normalize).filter { it.length == 64 }.toSet()
        if (certs.isEmpty()) null else AppLink(p[0], certs)
    }.toList()

    fun encode(links: List<AppLink>): String = links.joinToString("\n") { "${it.packageName} ${it.certs.sorted().joinToString(",")}" }

    /** [fields] with this app allowed. The newest answer for a package replaces an older one. */
    fun add(fields: Map<String, String>, packageName: String, certs: AppCerts): Map<String, String> {
        val links = decode(fields[FIELD]).filter { it.packageName != packageName } + AppLink(packageName, certs.current)
        return fields + (FIELD to encode(links))
    }
}
