package app.vigil.security.threatintel

import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

/** One time something on this phone was on the threat list. */
@Serializable
data class IntelMatch(
    val ts: Long,
    val kind: IntelKind,
    /** The listed value that matched (a link is kept without its query, so no personal tokens are stored). */
    val value: String,
    val band: IntelBand,
    val score: Int,
    val sources: List<String>,
    /** Which check found it: one of the WHERE_ names below. */
    val where: String,
    /** How many times it matched within the repeat window. */
    val count: Int = 1,
)

/**
 * The newest matches, for the "Matches on this phone" list. Bounded, and a repeat of the same indicator from the same
 * check within [repeatWindowMs] is counted on the existing row instead of adding one: an app that retries a blocked
 * name forty times a minute must not push everything else out of the list.
 */
class IntelMatchLog(private val max: Int = 100, private val repeatWindowMs: Long = 6 * 3_600_000L) {
    private val json = Json { ignoreUnknownKeys = true }
    private val items = ArrayList<IntelMatch>()   // newest first

    /** Returns true when a new row was added (a repeat only raises a count). */
    @Synchronized fun record(f: IntelFinding, where: String, now: Long): Boolean {
        val i = items.indexOfFirst { it.kind == f.kind && it.value == f.value && it.where == where && now - it.ts < repeatWindowMs }
        if (i >= 0) {
            val old = items.removeAt(i)
            items.add(0, old.copy(ts = now, band = f.band, score = f.score, sources = f.sources.take(8), count = old.count + 1))
            return false
        }
        items.add(0, IntelMatch(now, f.kind, f.value, f.band, f.score, f.sources.take(8), where))
        while (items.size > max) items.removeAt(items.size - 1)
        return true
    }

    @Synchronized fun list(): List<IntelMatch> = items.toList()
    @Synchronized fun clear() = items.clear()
    @Synchronized fun encode(): String = json.encodeToString(items.toList())

    /** Replaces the list with a saved one. Throws if the text is not a saved list. */
    @Synchronized fun load(text: String) {
        val saved = json.decodeFromString<List<IntelMatch>>(text)
        items.clear()
        items.addAll(saved.sortedByDescending { it.ts }.take(max))
    }

    companion object {
        const val WHERE_LINK = "Link check"
        const val WHERE_FILE = "File scan"
        const val WHERE_DNS = "DNS Guard"
        const val WHERE_PHONE = "Call or text"
        const val BLOB = "threat_intel_matches.vjson"
    }
}
