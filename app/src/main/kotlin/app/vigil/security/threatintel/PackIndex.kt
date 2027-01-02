package app.vigil.security.threatintel

import app.vigil.security.knowledge.PackIndicator
import app.vigil.security.knowledge.PackLimits
import java.util.Locale

/** Why entries of a pack were left out of the index. Shown on the Threat intelligence screen, so nothing is hidden. */
data class PackSkipped(
    /** Unknown type or a value that is not a valid domain, link, SHA-256 or international phone number. */
    val invalid: Int = 0,
    /** Confidence missing or zero: the publisher did not vouch for it. */
    val noConfidence: Int = 0,
    /** Already past its expiry when the pack arrived. */
    val expired: Int = 0,
    /** Names a well-known site or a shared hosting platform as a whole; acting on it would block ordinary sites. */
    val protectedSite: Int = 0,
    /** Left out, lowest confidence first, because the pack was over the size limit. */
    val overLimit: Int = 0,
    /** The same indicator listed twice; the entries were merged into one. */
    val merged: Int = 0,
) {
    val total: Int get() = invalid + noConfidence + expired + protectedSite + overLimit
}

/**
 * The indicators of one signed knowledge pack, ready for fast lookups.
 *
 * It is immutable: a new pack builds a new index and the engine swaps one reference, so a lookup sees either the old
 * pack or the new one, never a mix. Per type the values sit in one sorted array with the details in parallel arrays
 * (a lookup is a binary search, about 17 string comparisons for 100,000 entries), and source lists and descriptions
 * are shared between entries, so a full 200,000-entry pack costs roughly 15 MB instead of several times that.
 */
class PackIndex private constructor(
    val version: Int,
    val issuedAt: Long,
    val builtAt: Long,
    private val keys: Array<Array<String>>,
    private val conf: Array<ByteArray>,
    private val srcSet: Array<IntArray>,
    private val whyId: Array<IntArray>,
    private val exp: Array<LongArray>,
    private val sourceSets: List<List<String>>,
    private val whys: List<String>,
    val skipped: PackSkipped,
) {
    val total: Int get() = keys.sumOf { it.size }
    val isEmpty: Boolean get() = total == 0

    fun size(kind: IntelKind): Int = slot(kind).let { if (it < 0) 0 else keys[it].size }

    /** Position of [key] among the entries of [kind], or -1. */
    fun find(kind: IntelKind, key: String): Int {
        val s = slot(kind)
        if (s < 0 || keys[s].isEmpty()) return -1
        val i = keys[s].binarySearch(key)
        return if (i >= 0) i else -1
    }

    fun confidence(kind: IntelKind, i: Int): Int = conf[slot(kind)][i].toInt()
    fun expires(kind: IntelKind, i: Int): Long = exp[slot(kind)][i]
    fun live(kind: IntelKind, i: Int, now: Long): Boolean = exp[slot(kind)][i].let { it == 0L || it > now }
    fun sources(kind: IntelKind, i: Int): List<String> = sourceSets[srcSet[slot(kind)][i]]
    fun why(kind: IntelKind, i: Int): String = whys[whyId[slot(kind)][i]]
    fun key(kind: IntelKind, i: Int): String = keys[slot(kind)][i]

    /** Entries of [kind] that have not expired. */
    fun liveCount(kind: IntelKind, now: Long): Int {
        val s = slot(kind)
        if (s < 0) return 0
        val e = exp[s]
        var n = 0
        for (i in e.indices) if (e[i] == 0L || e[i] > now) n++
        return n
    }

    /** Live entries the signed list alone rates as proof (80 or more). */
    fun strongCount(now: Long): Int {
        var n = 0
        for (s in keys.indices) {
            val c = conf[s]; val e = exp[s]
            for (i in c.indices) if (c[i] >= IntelFusion.PROOF_SCORE && (e[i] == 0L || e[i] > now)) n++
        }
        return n
    }

    /** How many live entries each source is named on, most first. */
    fun sourceCounts(now: Long): List<Pair<String, Int>> {
        val perSet = IntArray(sourceSets.size)
        for (s in keys.indices) {
            val ids = srcSet[s]; val e = exp[s]
            for (i in ids.indices) if (e[i] == 0L || e[i] > now) perSet[ids[i]]++
        }
        val out = HashMap<String, Int>()
        for (id in perSet.indices) if (perSet[id] > 0) for (name in sourceSets[id]) out[name] = (out[name] ?: 0) + perSet[id]
        return out.entries.sortedWith(compareByDescending<Map.Entry<String, Int>> { it.value }.thenBy { it.key }).map { it.key to it.value }
    }

    companion object {
        /** Name shown when a pack entry names no source of its own. */
        const val DEFAULT_SOURCE = "ShieldLark threat list"
        private const val MAX_SOURCES_PER_ENTRY = 8
        private const val MAX_WHY_CHARS = 160
        private val KINDS = arrayOf(IntelKind.DOMAIN, IntelKind.URL, IntelKind.FILE_HASH, IntelKind.PHONE)

        private fun slot(kind: IntelKind): Int = when (kind) {
            IntelKind.DOMAIN -> 0; IntelKind.URL -> 1; IntelKind.FILE_HASH -> 2; IntelKind.PHONE -> 3; else -> -1
        }

        val EMPTY: PackIndex = PackIndex(-1, 0, 0,
            Array(KINDS.size) { emptyArray<String>() }, Array(KINDS.size) { ByteArray(0) }, Array(KINDS.size) { IntArray(0) },
            Array(KINDS.size) { IntArray(0) }, Array(KINDS.size) { LongArray(0) }, emptyList(), emptyList(), PackSkipped())

        private class Raw(val slot: Int, val key: String, var conf: Int, var src: Int, var why: Int, var exp: Long)

        /**
         * Builds the index from a verified pack. Never throws on bad entries: each is counted in [PackSkipped] and left out.
         * [protectedDomain] names domains that must never be acted on as a whole (well-known sites, shared hosting).
         */
        fun build(
            indicators: List<PackIndicator>,
            version: Int,
            issuedAt: Long,
            now: Long,
            maxEntries: Int = PackLimits.MAX_INDICATORS,
            protectedDomain: (String) -> Boolean = { false },
        ): PackIndex {
            val sourceSets = ArrayList<List<String>>()
            val sourceIds = HashMap<List<String>, Int>()
            val whys = ArrayList<String>()
            val whyIds = HashMap<String, Int>()
            fun internSources(names: List<String>): Int = sourceIds.getOrPut(names) { sourceSets.add(names); sourceSets.size - 1 }
            fun internWhy(w: String): Int = whyIds.getOrPut(w) { whys.add(w); whys.size - 1 }

            var invalid = 0; var noConfidence = 0; var expired = 0; var protectedSite = 0; var merged = 0; var overLimit = 0
            var raws = ArrayList<Raw>(minOf(indicators.size, maxEntries + 1024))
            for (pi in indicators) {
                val kind = when (pi.type.trim().lowercase(Locale.ROOT)) {
                    "domain" -> IntelKind.DOMAIN; "url" -> IntelKind.URL; "sha256" -> IntelKind.FILE_HASH; "phone" -> IntelKind.PHONE
                    else -> { invalid++; continue }
                }
                if (pi.confidence <= 0) { noConfidence++; continue }
                if (pi.expires in 1..now) { expired++; continue }
                val key = IntelNorm.key(kind, pi.value)
                if (key == null || (kind == IntelKind.FILE_HASH && key.length != 64)) { invalid++; continue }
                if (kind == IntelKind.DOMAIN && protectedDomain(key)) { protectedSite++; continue }
                val names = pi.sources.map(IntelFusion::cleanName).filter { it.isNotEmpty() }.distinct().take(MAX_SOURCES_PER_ENTRY)
                    .ifEmpty { listOf(DEFAULT_SOURCE) }
                val why = pi.why.filter { !it.isISOControl() }.trim().take(MAX_WHY_CHARS)
                raws.add(Raw(slot(kind), key, pi.confidence.coerceAtMost(100), internSources(names), internWhy(why), maxOf(pi.expires, 0L)))
            }

            // One entry per indicator: the higher confidence wins, the sources are combined, the later expiry is kept.
            raws.sortWith(compareBy<Raw> { it.slot }.thenBy { it.key })
            val unique = ArrayList<Raw>(raws.size)
            for (r in raws) {
                val last = unique.lastOrNull()
                if (last != null && last.slot == r.slot && last.key == r.key) {
                    merged++
                    val names = (sourceSets[last.src] + sourceSets[r.src]).distinct().take(MAX_SOURCES_PER_ENTRY)
                    if (r.conf > last.conf) { last.conf = r.conf; last.why = r.why }
                    last.src = internSources(names)
                    last.exp = if (last.exp == 0L || r.exp == 0L) 0L else maxOf(last.exp, r.exp)
                } else unique.add(r)
            }
            raws = unique

            // Bounded: over the limit, the least certain entries go first.
            if (raws.size > maxEntries) {
                overLimit = raws.size - maxEntries
                raws.sortWith(compareByDescending<Raw> { it.conf }.thenBy { it.slot }.thenBy { it.key })
                raws = ArrayList(raws.subList(0, maxEntries))
                raws.sortWith(compareBy<Raw> { it.slot }.thenBy { it.key })
            }

            val sizes = IntArray(KINDS.size)
            for (r in raws) sizes[r.slot]++
            val keys = Array(KINDS.size) { arrayOfNulls<String>(sizes[it]) }
            val conf = Array(KINDS.size) { ByteArray(sizes[it]) }
            val src = Array(KINDS.size) { IntArray(sizes[it]) }
            val why = Array(KINDS.size) { IntArray(sizes[it]) }
            val exp = Array(KINDS.size) { LongArray(sizes[it]) }
            val at = IntArray(KINDS.size)
            for (r in raws) {
                val i = at[r.slot]++
                keys[r.slot][i] = r.key; conf[r.slot][i] = r.conf.toByte(); src[r.slot][i] = r.src; why[r.slot][i] = r.why; exp[r.slot][i] = r.exp
            }
            @Suppress("UNCHECKED_CAST")
            return PackIndex(version, issuedAt, now, keys as Array<Array<String>>, conf, src, why, exp, sourceSets, whys,
                PackSkipped(invalid, noConfidence, expired, protectedSite, overLimit, merged))
        }
    }
}
