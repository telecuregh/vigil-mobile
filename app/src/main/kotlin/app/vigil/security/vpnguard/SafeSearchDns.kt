package app.vigil.security.vpnguard

import app.vigil.security.parental.ContentFilter
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread

/**
 * Network-level SafeSearch and YouTube Restricted Mode, the way Google, Microsoft and DuckDuckGo document it for schools
 * and families: lookups for the search sites are answered with the address of their enforced-safe service
 * (forcesafesearch.google.com, restrict.youtube.com, strict.bing.com, safe.duckduckgo.com). Every browser and app on the
 * phone then gets filtered results, and the setting can't be turned off from inside the browser.
 *
 * Works while Network Guard or the Vigil VPN is on, because those are what see the phone's DNS lookups.
 */
object SafeSearchDns {
    // Published enforcement addresses: forcesafesearch.google.com / restrict.youtube.com, and strict.bing.com.
    private val GOOGLE_V4 = listOf(ip("216.239.38.120"))
    private val GOOGLE_V6 = listOf(ip("2001:4860:4802:32::78"))
    private val BING_V4 = listOf(ip("204.79.197.220"))

    private val YOUTUBE = setOf("www.youtube.com", "m.youtube.com", "youtube.com", "youtubei.googleapis.com", "youtube.googleapis.com", "www.youtube-nocookie.com")
    private val BING = setOf("www.bing.com", "bing.com")
    private val DUCKDUCKGO = setOf("duckduckgo.com", "www.duckduckgo.com", "start.duckduckgo.com")
    private val GOOGLE_SEARCH = Regex("""^(www\.)?google\.(com|[a-z]{2}|co\.[a-z]{2}|com\.[a-z]{2})$""")

    // safe.duckduckgo.com has no fixed published address: look it up and keep it for an hour.
    @Volatile private var ddg: List<InetAddress> = emptyList()
    @Volatile private var ddgAt = 0L
    private val ddgLoading = AtomicBoolean(false)

    private enum class Target { GOOGLE, YOUTUBE, BING, DUCKDUCKGO }

    private fun target(host: String): Target? {
        val cfg = runCatching { ContentFilter.getConfig() }.getOrNull() ?: return null
        if (!cfg.enabled && !ContentFilter.profileOverride) return null
        return when {
            cfg.youtubeRestricted && host in YOUTUBE -> Target.YOUTUBE
            cfg.safeSearchEnabled && GOOGLE_SEARCH.matches(host) -> Target.GOOGLE
            cfg.safeSearchEnabled && host in BING -> Target.BING
            cfg.safeSearchEnabled && host in DUCKDUCKGO -> Target.DUCKDUCKGO
            else -> null
        }
    }

    /** True if a lookup for [domain] is answered by [answer] (so it must not be forwarded as-is). */
    fun handles(domain: String): Boolean = target(domain.trimEnd('.').lowercase()) != null

    /**
     * The DNS answer for a SafeSearch-enforced name, or null if [query] is not for one. A-record lookups get the safe
     * address; AAAA lookups get it too where one is published (otherwise an empty answer, so the phone uses IPv4); any
     * other lookup type (HTTPS/SVCB hints that could carry the real addresses) gets an empty answer.
     */
    fun answer(query: ByteArray): ByteArray? {
        val name = DnsQuery.extractQuestionName(query)?.trimEnd('.')?.lowercase() ?: return null
        val t = target(name) ?: return null
        val qtype = DnsQuery.questionType(query) ?: return null
        val addrs: List<InetAddress> = when (t) {
            Target.GOOGLE, Target.YOUTUBE -> if (qtype == 1) GOOGLE_V4 else if (qtype == 28) GOOGLE_V6 else emptyList()
            Target.BING -> if (qtype == 1) BING_V4 else emptyList()
            Target.DUCKDUCKGO -> {
                val a = duckDuckGoSafe()
                if (a.isEmpty()) return DnsQuery.buildNxdomain(query)   // refuse rather than let unfiltered search through
                if (qtype == 1) a.filterIsInstance<Inet4Address>() else if (qtype == 28) a.filterIsInstance<Inet6Address>() else emptyList()
            }
        }
        return DnsQuery.buildAnswer(query, qtype, addrs)
    }

    private fun duckDuckGoSafe(): List<InetAddress> {
        val now = System.currentTimeMillis()
        if (now - ddgAt > 3_600_000L && ddgLoading.compareAndSet(false, true)) {
            // Resolved on its own thread: this is called from the DNS path, which must never wait on a lookup of its own.
            thread(name = "vigil-safesearch-ddg", isDaemon = true) {
                runCatching { InetAddress.getAllByName("safe.duckduckgo.com").toList() }.getOrNull()?.takeIf { it.isNotEmpty() }?.let { ddg = it; ddgAt = System.currentTimeMillis() }
                ddgLoading.set(false)
            }
        }
        return ddg
    }

    private fun ip(s: String): InetAddress = InetAddress.getByName(s)   // literals only: never a network lookup
}
