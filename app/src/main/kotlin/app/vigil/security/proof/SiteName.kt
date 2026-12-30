package app.vigil.security.proof

import app.vigil.security.ml.Brand
import app.vigil.security.ml.BrandList
import app.vigil.security.ml.HostNames
import app.vigil.security.ml.UrlFeaturizer

/**
 * Whose site an address really is, and whose it is made to look like. Only the end of a site's name says who owns it:
 * "paypal.com.secure-login.top" belongs to secure-login.top, whatever stands in front of it.
 */
internal object SiteName {
    /** [owner]: the part that decides. [ownerAt], [baitAt], [oddAt]: where in [host] the owner, a borrowed name and swapped letters stand. */
    class Look(val host: String, val owner: String, val ownerAt: Mark, val like: String?, val realSite: String?, val baitAt: Mark?, val oddAt: List<Mark>)

    private val LEET = mapOf('0' to 'o', '1' to 'l', '3' to 'e', '4' to 'a', '5' to 's', '7' to 't', '8' to 'b', '$' to 's', '@' to 'a')

    fun look(shown: String): Look {
        val host = shown.lowercase().removePrefix("www.").trimEnd('.')
        val owner = UrlFeaturizer.registeredDomain(host).ifBlank { host }
        val at = host.lastIndexOf(owner).coerceAtLeast(0)
        val plain = if (host.all { it.code < 128 }) host else HostNames.plainLetters(host)
        val same = plain.length == host.length
        val label = owner.substringBefore('.')
        fun result(b: String?, bait: Mark?, odd: List<Mark>): Look {
            val brand = b?.let(::brand)
            val real = brand?.let { x -> x.domains.firstOrNull { it.substringBefore('.') == b } ?: x.domains.firstOrNull() } ?: b?.let { "$it.com" }?.takeIf { it in UrlFeaturizer.KNOWN_GOOD }
            // The company's own site is not made to look like anything.
            if (real == null || owner == real || brand?.owns(host) == true || UrlFeaturizer.reputationTier(owner) != UrlFeaturizer.ReputationTier.UNKNOWN) return Look(host, owner, Mark(at, at + owner.length), null, null, null, emptyList())
            return Look(host, owner, Mark(at, at + owner.length), brand?.label ?: b!!.replaceFirstChar { it.uppercase() }, real, bait, odd)
        }
        // Letters of another alphabet: every one of them is marked.
        val foreign = if (same) host.indices.filter { host[it] != plain[it] }.map { Mark(it, it + 1) } else emptyList()
        // A brand's name written out in full, in front of or inside the name of somebody else's site.
        val words = Regex("[^.-]+").findAll(plain).toList()
        val whole = UrlFeaturizer.BRANDS.filter { it.length >= 3 }.sortedByDescending { it.length }.firstOrNull { b -> words.any { it.value == b } || (b.length >= 5 && b in plain) }
        if (whole != null) {
            val i = words.firstOrNull { it.value == whole }?.range?.first ?: plain.indexOf(whole)
            return result(whole, if (same) Mark(i, i + whole.length) else null, foreign)
        }
        // Digits for letters, or a letter or two off.
        val leet = label.map { LEET[it] ?: it }.joinToString("")
        val near = UrlFeaturizer.BRANDS.filter { it.length >= 4 && (leet != label && it in leet) }.maxByOrNull { it.length }
            ?: UrlFeaturizer.BRANDS.filter { it.length >= 5 }.map { it to UrlFeaturizer.lev(label, it) }.filter { it.second in 1..2 }.minByOrNull { it.second }?.first
        if (near != null) {
            val from = leet.indexOf(near).takeIf { it >= 0 } ?: 0
            val part = if (leet.indexOf(near) >= 0) label.substring(from, from + near.length) else label
            return result(near, null, odd(part, near).map { Mark(at + from + it.start, at + from + it.end) })
        }
        app.vigil.security.ml.BrandNames.misspelledPart(label)?.let { part ->
            val b = UrlFeaturizer.BRANDS.filter { it.length >= 5 }.map { it to UrlFeaturizer.lev(part, it) }.filter { it.second in 1..2 }.minByOrNull { it.second }?.first ?: return@let
            val from = label.indexOf(part)
            return result(b, null, odd(part, b).map { Mark(at + from + it.start, at + from + it.end) })
        }
        return result(null, null, foreign)
    }

    private fun brand(b: String): Brand? = BrandList.named(b)

    /** The letters of [word] that are not the ones [brand] has there. */
    internal fun odd(word: String, brand: String): List<Mark> {
        val n = word.length; val m = brand.length
        val d = Array(n + 1) { IntArray(m + 1) }
        for (i in 0..n) d[i][0] = i
        for (j in 0..m) d[0][j] = j
        for (i in 1..n) for (j in 1..m) d[i][j] = minOf(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + if (word[i - 1] == brand[j - 1]) 0 else 1)
        val out = ArrayList<Int>(); var i = n; var j = m
        while (i > 0 || j > 0) when {
            i > 0 && j > 0 && d[i][j] == d[i - 1][j - 1] + (if (word[i - 1] == brand[j - 1]) 0 else 1) -> { if (word[i - 1] != brand[j - 1]) out += i - 1; i--; j-- }
            i > 0 && d[i][j] == d[i - 1][j] + 1 -> { out += i - 1; i-- }
            else -> { if (n > 0) out += minOf(i, n - 1); j-- }   // a letter is missing here
        }
        return out.distinct().sorted().fold(ArrayList<Mark>()) { a, x -> if (a.isNotEmpty() && a.last().end == x) a[a.size - 1] = Mark(a.last().start, x + 1) else a += Mark(x, x + 1); a }
    }
}
