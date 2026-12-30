package app.vigil.security.guardian

import kotlinx.serialization.Serializable

/** One active line. [id] is Android's own number for the SIM on this phone; no phone number or SIM number is kept. */
@Serializable data class SimLine(val id: Int, val carrier: String)

/** What is known from earlier looks. */
@Serializable data class SimMemory(val known: List<SimLine> = emptyList(), val learned: Boolean = false, val gone: Map<Int, Long> = emptyMap(), val silentSince: Long = 0, val toldSilent: Boolean = false)

/** One look at the phone. [service] is null when Android does not say. */
data class SimLook(val lines: List<SimLine>, val airplane: Boolean, val service: Boolean?, val wifi: Boolean, val codes: Boolean, val at: Long)

sealed interface SimNews {
    data class Added(val line: SimLine) : SimNews
    data class Removed(val line: SimLine) : SimNews
    /** The line went silent while sign-in codes nobody asked for came in: the pattern of a SIM swap. */
    data object Silent : SimNews
}

/**
 * Notices a changed SIM and the signs of a SIM swap. A line without signal alone is a tunnel or a cellar, so it is never
 * reported by itself. Pure Kotlin.
 */
object SimRules {
    /** A SIM that is restarting is gone for a moment. */
    const val GONE_FOR = 5 * 60_000L
    const val SILENT_FOR = 20 * 60_000L

    fun look(m: SimMemory, now: SimLook): Pair<List<SimNews>, SimMemory> {
        // Airplane mode and a phone that is starting show no lines. Nothing can be learned from that.
        if (now.airplane) return emptyList<SimNews>() to m.copy(gone = emptyMap(), silentSince = 0, toldSilent = false)
        if (!m.learned) return emptyList<SimNews>() to (if (now.lines.isEmpty()) m else SimMemory(now.lines, true))
        val news = ArrayList<SimNews>()
        val ids = now.lines.map { it.id }.toSet()
        val fresh = now.lines.filter { l -> m.known.none { it.id == l.id } }
        fresh.forEach { news += SimNews.Added(it) }
        val gone = HashMap<Int, Long>()
        val left = ArrayList<SimLine>()
        for (l in m.known.filter { it.id !in ids }) {
            val since = m.gone[l.id] ?: now.at
            if (now.at - since >= GONE_FOR) { news += SimNews.Removed(l); left += l } else gone[l.id] = since
        }
        val quiet = now.lines.isNotEmpty() && now.service == false && now.wifi
        val since = if (!quiet) 0 else if (m.silentSince == 0L) now.at else m.silentSince
        val tell = quiet && now.at - since >= SILENT_FOR && now.codes && !m.toldSilent
        if (tell) news += SimNews.Silent
        val known = (m.known - left.toSet()).map { k -> now.lines.firstOrNull { it.id == k.id } ?: k } + fresh
        return news to SimMemory(known, true, gone, since, quiet && (m.toldSilent || tell))
    }
}
