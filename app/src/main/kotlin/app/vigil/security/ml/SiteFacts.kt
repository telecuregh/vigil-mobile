package app.vigil.security.ml

import java.util.Collections
import java.util.Locale

/**
 * What was found out about links after they arrived: where a short link really goes, and how old a site is. Filled in the background
 * (see screening.LinkFollowUp) and read by [UrlAnalyzer]. In memory only: nothing here needs to outlive the check.
 */
internal object SiteFacts {
    private fun <V> small() = Collections.synchronizedMap(object : LinkedHashMap<String, V>(64, 0.75f, true) { override fun removeEldestEntry(e: MutableMap.MutableEntry<String, V>) = size > 400 })
    private val targets = small<String>(); private val ages = small<Registration>()
    private fun key(url: String) = url.trim().removePrefix("https://").removePrefix("http://").removePrefix("www.").trimEnd('/')

    fun target(url: String): String? = targets[key(url)]
    fun setTarget(url: String, to: String) { targets[key(url)] = to }
    data class Registration(val days: Int?, val reported: Boolean?, val at: Long = System.currentTimeMillis(),
                            val community: Int = 0, val communityChecked: Boolean = false) {
        fun valid(now: Long) = now - at in 0L until (if (days == null && reported == null && community == 0) 600_000L else 86_400_000L)
    }
    fun registration(reg: String): Registration? = ages[reg.lowercase(Locale.ROOT)]?.takeIf { it.valid(System.currentTimeMillis()) }
    fun setRegistration(reg: String, result: Registration) { ages[reg.lowercase(Locale.ROOT)] = result }
    fun age(reg: String): Int? = registration(reg)?.days
    fun setAge(reg: String, days: Int) { setRegistration(reg, registration(reg)?.copy(days = days) ?: Registration(days, null)) }
    fun clear() { targets.clear(); ages.clear() }

    fun short(url: String): Boolean = UrlFeaturizer.parse(url).let { it.host in UrlFeaturizer.SHORTENERS && it.path.trim('/').isNotEmpty() }
}
