package app.vigil.security.browser

import app.vigil.security.parental.ContentFilter
import app.vigil.security.parental.ScreenTimeManager

/** What a parent's rules do to an address typed or tapped in Vigil's own browser. */
internal sealed interface BrowserStep {
    data object Open : BrowserStep
    /** The same search with the search site's own family filter on. */
    data class Instead(val url: String) : BrowserStep
    data class Stop(val why: String) : BrowserStep
}

/** Vigil closes other browsers for a parent, so its own keeps the same rules. Nothing from Android. */
internal object BrowserRules {
    const val YOUTUBE = "YouTube stays closed in this browser while the web filter keeps it in restricted mode."
    private val YOUTUBE_SITES = setOf("youtube.com", "youtu.be", "youtube-nocookie.com")

    /** [timeUp]: why no browser may be used now. [filtered]: the category the web filter closes this site for. */
    fun step(url: String, timeUp: String?, filtered: String?, safeSearch: Boolean, youtubeRestricted: Boolean): BrowserStep {
        if (timeUp != null) return BrowserStep.Stop(timeUp)
        if (filtered != null) return BrowserStep.Stop("A parent's web filter closes this site.")
        val host = ContentFilter.extractDomain(url)?.removePrefix("www.").orEmpty()
        if (youtubeRestricted && YOUTUBE_SITES.any { host == it || host.endsWith(".$it") }) return BrowserStep.Stop(YOUTUBE)
        if (safeSearch) strict(url, host)?.let { return BrowserStep.Instead(it) }
        return BrowserStep.Open
    }

    private val GOOGLE = Regex("(?:[a-z0-9-]+\\.)*google\\.(?:com|[a-z]{2}|com?\\.[a-z]{2})")
    /** The address with the site's own safe search switched on, or null when it already is or this is no search page. */
    private fun strict(url: String, host: String): String? {
        val (name, value) = when {
            GOOGLE.matches(host) -> "safe" to "active"
            host == "bing.com" || host.endsWith(".bing.com") -> "adlt" to "strict"
            host == "duckduckgo.com" || host.endsWith(".duckduckgo.com") -> "kp" to "1"
            else -> return null
        }
        val page = url.substringBefore('#'); val after = url.substring(page.length)
        val query = page.substringAfter('?', "").split('&').filter { it.isNotEmpty() }
        if (query.none { it.startsWith("q=") } || query.count { it.substringBefore('=') == name } == 1 && "$name=$value" in query) return null
        return page.substringBefore('?') + "?" + (query.filter { it.substringBefore('=') != name } + "$name=$value").joinToString("&") + after
    }

    fun check(url: String): BrowserStep {
        if (app.vigil.security.BuildConfig.EDITION == "play" && !url.startsWith("https://", ignoreCase = true))
            return BrowserStep.Stop("This browser requires an HTTPS address. Check the address with the site owner.")
        val filter = ContentFilter.isActive(); val c = ContentFilter.getConfig()
        return step(url, ScreenTimeManager.ownBrowserBlocked(), if (filter) ContentFilter.checkUrl(url) else null, filter && c.safeSearchEnabled, filter && c.youtubeRestricted)
    }
}
