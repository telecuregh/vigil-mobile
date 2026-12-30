package app.vigil.security.ml

/** Decisions about the downloaded phishing list, apart from files and downloads so they can be tested. */
object PhishPolicy {
    private const val DAY = 86_400_000L
    /** Without a check on Wi-Fi for this long, mobile data may be used (if the person's switch allows it). */
    const val WIFI_ONLY_MS = 3 * DAY
    /** An older list is not used to block whole sites: hacked sites get cleaned up and would stay blocked. */
    const val MAX_BLOCK_AGE_MS = 14 * DAY
    /** Highest rate of accidental matches accepted before the list may block a site. The server builds for 1 in a million. */
    const val MAX_FALSE_HITS = 1e-5

    /** [lastCheck] is when the server last confirmed or sent a list, [firstSeen] when this phone first wanted one (0 = unknown). */
    fun mobileDue(switchOn: Boolean, now: Long, lastCheck: Long, firstSeen: Long): Boolean {
        if (!switchOn) return false
        val since = if (lastCheck > 0) lastCheck else firstSeen
        if (since <= 0) return false
        return since > now + DAY || now - since >= WIFI_ONLY_MS      // a clock that was far ahead must not block updates forever
    }

    /** Chance that a site that isn't on the list matches anyway: the share of bits that are set, to the power of [k]. */
    fun falseHitRate(bitsSet: Long, bits: Long, k: Int): Double =
        if (bits <= 0) 1.0 else Math.pow(bitsSet.toDouble() / bits, k.toDouble())

    fun canBlock(now: Long, builtAt: Long, falseHits: Double): Boolean =
        falseHits <= MAX_FALSE_HITS && builtAt > 0 && builtAt <= now + DAY && now - builtAt <= MAX_BLOCK_AGE_MS

    /**
     * The names to look up for [host] when a match would block a site: the host and each name above it, but never above the
     * registered site (so one entry can't block all of "co.uk") and never a service where anyone can publish pages.
     */
    fun blockCandidates(host: String): List<String> {
        val h = host.lowercase().trimEnd('.')
        if ('.' !in h || h.last().isDigit()) return emptyList()
        val site = UrlFeaturizer.registeredDomain(h)
        val out = ArrayList<String>(3)
        var n = h
        while (true) {
            if (n !in UrlFeaturizer.SHARED_HOSTS) out += n
            if (n == site || '.' !in n) return out
            n = n.substringAfter('.')
        }
    }

    /** "Updated 5 hours ago", for the settings screens. */
    fun ageText(now: Long, builtAt: Long): String {
        if (builtAt <= 0) return "Not downloaded yet"
        val h = ((now - builtAt).coerceAtLeast(0) / 3_600_000L).toInt()
        return when {
            h < 1 -> "Updated less than an hour ago"
            h == 1 -> "Updated 1 hour ago"
            h < 48 -> "Updated $h hours ago"
            else -> "Updated ${h / 24} days ago"
        }
    }
}
