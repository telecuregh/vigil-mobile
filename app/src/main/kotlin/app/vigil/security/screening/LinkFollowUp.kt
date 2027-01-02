package app.vigil.security.screening

import app.vigil.security.traffic.openObservedConnection

import android.content.Context
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.Prefs
import app.vigil.security.email.DomainAge
import app.vigil.security.ml.ScamAnalyzer
import app.vigil.security.ml.SiteFacts
import app.vigil.security.ml.UrlAnalyzer
import app.vigil.security.ml.UrlFeaturizer
import java.net.HttpURLConnection
import java.net.URL

/**
 * Looks behind the links of a message that the checks on the phone did not flag: where a bit.ly or similar link really goes, and how long
 * ago the site was registered. For a short link only the short-link service is asked, with a request for the address alone; the site
 * it leads to is never contacted, so nobody there learns that the message was read. For the age only the bare name of the site is
 * sent (see [DomainAge]). Off when "Look up unfamiliar senders" is off. An alert never waits for this.
 */
internal object LinkFollowUp {
    private const val HOPS = 5
    private const val LINKS = 3

    /** Links worth a look: short ones, and sites Vigil does not know. */
    fun links(text: String): List<String> = ScamAnalyzer.extractUrls(text).distinct().take(12).filter { u ->
        val p = UrlFeaturizer.parse(u)
        !UrlAnalyzer.isPrivateHost(p.host) && (SiteFacts.short(u) && SiteFacts.target(u) == null || p.host !in UrlFeaturizer.SHORTENERS && UrlFeaturizer.hostReputationTier(p.host) == UrlFeaturizer.ReputationTier.UNKNOWN && SiteFacts.age(p.reg) == null)
    }.take(LINKS)

    fun needed(text: String) = Prefs.senderLookup && links(text).isNotEmpty()

    /** Blocking, some seconds at most. True when something was found out. */
    fun look(ctx: Context, text: String, ages: Boolean = true): Boolean = runCatching {
        if (!Prefs.senderLookup) return false
        var found = false
        for (u in links(text)) {
            var site = u
            if (SiteFacts.short(u)) site = follow(u)?.also { SiteFacts.setTarget(u, it); found = true } ?: continue
            val p = UrlFeaturizer.parse(site)
            if (ages && UrlFeaturizer.hostReputationTier(p.host) == UrlFeaturizer.ReputationTier.UNKNOWN && !UrlAnalyzer.isPrivateHost(p.host) && p.reg !in UrlFeaturizer.SHARED_HOSTS)
                DomainAge.days(ctx, p.reg)?.let { SiteFacts.setAge(p.reg, it); found = true }
        }
        found
    }.onFailure { CrashReporter.recordCaught("LinkFollowUp.look", it) }.getOrDefault(false)

    /** The address behind a short link, or null. [ask] gives the address a service answers with. */
    fun follow(short: String, ask: (String) -> String? = ::location): String? {
        var at = if ("://" in short) short.replaceFirst("http://", "https://") else "https://$short"
        repeat(HOPS) {
            if (!SiteFacts.short(at)) return at
            val next = ask(at) ?: return null
            at = runCatching { URL(URL(at), next).toString() }.getOrNull()?.takeIf { it.startsWith("http", true) } ?: return null
        }
        return at.takeIf { !SiteFacts.short(it) }
    }

    /** Asks the short-link service for the address and nothing else: no page is loaded and no cookie is kept. */
    private fun location(url: String): String? = runCatching {
        val c = (URL(url).openObservedConnection("Link check") as HttpURLConnection).apply {
            requestMethod = "HEAD"; instanceFollowRedirects = false; connectTimeout = 4_000; readTimeout = 4_000; useCaches = false
            setRequestProperty("User-Agent", "Mozilla/5.0 (link check)")
        }
        try { if (c.responseCode in 300..399) c.getHeaderField("Location") else null } finally { c.disconnect() }
    }.getOrNull()
}
