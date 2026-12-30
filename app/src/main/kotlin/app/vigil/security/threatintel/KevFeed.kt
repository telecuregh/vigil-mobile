package app.vigil.security.threatintel

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * Reads CISA's public catalog of Known Exploited Vulnerabilities: software flaws that attackers are using right now.
 * It is the one list the phone may fetch directly, because it needs no account or key (checked December 2026: plain
 * HTTPS, about 2 MB, 1,863 entries). It is not signed by Vigil, so it only answers lookups of a CVE number; no
 * checker reads it and it can never raise an alert.
 */
object KevFeed {
    const val URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    const val SOURCE = IntelFusion.KEV_SOURCE
    const val MAX_BYTES = 16 * 1024 * 1024
    const val MAX_ENTRIES = 5_000
    /** CISA lists a flaw only once exploitation is confirmed, so its own statement is strong. The unsigned cap still applies. */
    const val CONFIDENCE = 95

    data class Catalog(val version: String, val entries: List<SourceEntry>)

    private val json = Json { ignoreUnknownKeys = true }
    private fun JsonObject.text(name: String): String = (this[name] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim().orEmpty()

    /**
     * Throws when the text is not the catalog or holds no usable entry. That matters: the caller replaces the stored
     * list with what this returns, and an error page or an empty reply must not wipe a good list.
     */
    fun parse(text: String): Catalog {
        val root = json.parseToJsonElement(text) as? JsonObject ?: error("not a catalog")
        val list = root["vulnerabilities"] as? JsonArray ?: error("no vulnerability list")
        val seen = HashSet<String>()
        val rows = ArrayList<Pair<String, SourceEntry>>()
        for (item in list) {
            val o = item as? JsonObject ?: continue
            val cve = IntelNorm.cve(o.text("cveID")) ?: continue
            if (!seen.add(cve)) continue
            val note = o.text("vulnerabilityName").ifEmpty { listOf(o.text("vendorProject"), o.text("product")).filter { it.isNotEmpty() }.joinToString(" ") }.take(200)
            // No per-entry reference: it would be the same catalog address 1,800 times over in the encrypted store.
            rows += o.text("dateAdded") to SourceEntry(IntelKind.VULNERABILITY, cve, CONFIDENCE, 0, note)
        }
        if (rows.isEmpty()) error("catalog has no entries")
        // Bounded: if the catalog ever outgrows the limit, the newest additions are the ones worth keeping.
        val kept = if (rows.size <= MAX_ENTRIES) rows else rows.sortedByDescending { it.first }.take(MAX_ENTRIES)
        return Catalog(root.text("catalogVersion"), kept.map { it.second })
    }
}
