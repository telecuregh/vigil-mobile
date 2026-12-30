package app.vigil.security.ml

import java.util.Collections
import java.util.Locale

/**
 * What was found out about links after they arrived: where a short link really goes, and how old a site is. Filled in the background
 * (see screening.LinkFollowUp) and read by [UrlAnalyzer]. In memory only: nothing here needs to outlive the check.
 */
internal object SiteFacts {
    private fun <V> small() = Collections.synchronizedMap(object : LinkedHashMap<String, V>(64, 0.75f, true) { override fun removeEldestEntry(e: MutableMap.MutableEntry<String, V>) = size > 400 })
    private val targets = small<String>(); private val ages = small<Int>()
    private fun key(url: String) = url.trim().removePrefix("https://").removePrefix("http://").removePrefix("www.").trimEnd('/')

    fun target(url: String): String? = targets[key(url)]
    fun setTarget(url: String, to: String) { targets[key(url)] = to }
    /** Days since the site's domain was registered, when that was looked up. */
    fun age(reg: String): Int? = ages[reg.lowercase(Locale.ROOT)]
    fun setAge(reg: String, days: Int) { ages[reg.lowercase(Locale.ROOT)] = days }
    fun clear() { targets.clear(); ages.clear() }

    fun short(url: String): Boolean = UrlFeaturizer.parse(url).let { it.host in UrlFeaturizer.SHORTENERS && it.path.trim('/').isNotEmpty() }
}
