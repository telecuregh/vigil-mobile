package app.vigil.security.knowledge

import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

/**
 * A structured answer taken straight from one playbook: what it is, the signs, what to do now, who to report to, and
 * where the facts came from. It is built by app code from vetted knowledge, never by a language model, so it reads the
 * same on every phone and works offline. [aiNote] is the one optional part a model may add, and it is shown as such.
 */
data class AnswerCard(
    val playbookId: String,
    val title: String,
    val category: String,
    val summary: String,
    val signsTitle: String,
    val signs: List<String>,
    val stepsTitle: String,
    val steps: List<String>,
    /** Only the contacts for this phone's country, plus those that apply everywhere. Country codes are stripped from labels. */
    val report: List<PackLink>,
    val sources: List<PackLink>,
    /** When this playbook was last updated (Unix ms; 0 if unknown). */
    val updated: Long,
    /** 0 means the knowledge built into the app. */
    val packVersion: Int,
    val packDate: Long,
    /** Set when the playbook was written for another country than the phone's, as a readable list ("GH"). */
    val writtenFor: String = "",
    /** Titles of other playbooks that also matched, offered as "Related". */
    val related: List<String> = emptyList(),
    /** Shown first when the question was about what is new: how recent this knowledge is. */
    val recency: String = "",
    /** A short answer to the exact question, written by the on-device model from this card's text only. */
    val aiNote: String? = null,
) {
    /** One line on where this came from and how old it is. */
    fun footer(): String = buildString {
        if (sources.isNotEmpty()) append("Source: ").append(sources.joinToString("; ") { it.label })
        val date = AnswerCards.date(if (updated > 0) updated else packDate)
        if (date.isNotEmpty()) { if (isNotEmpty()) append(". "); append("Updated ").append(date) }
        if (isNotEmpty()) append(". ")
        append(if (packVersion > 0) "Knowledge version $packVersion." else "Built-in knowledge.")
    }

    /** The whole card as plain text: used for reading aloud, saving a report and as the fallback display. */
    fun text(): String = buildString {
        if (recency.isNotEmpty()) appendLine(recency).appendLine()
        aiNote?.takeIf { it.isNotBlank() }?.let { appendLine("In short (on-device AI, check it against the steps below): $it").appendLine() }
        appendLine(title)
        if (writtenFor.isNotEmpty()) appendLine("This guidance was written for $writtenFor. Contacts and rules may differ where you are.")
        if (summary.isNotEmpty()) appendLine(summary)
        if (signs.isNotEmpty()) { appendLine().appendLine(signsTitle); signs.forEach { appendLine("• $it") } }
        if (steps.isNotEmpty()) { appendLine().appendLine(stepsTitle); steps.forEachIndexed { i, s -> appendLine("${i + 1}. $s") } }
        if (report.isNotEmpty()) {
            appendLine().appendLine("Who to report to")
            report.forEach { appendLine("• " + it.label + if (it.url.isNotEmpty() && it.url.removePrefix("https://").removePrefix("www.").trimEnd('/') !in it.label.lowercase()) " (${it.url})" else "") }
        }
        if (related.isNotEmpty()) appendLine().appendLine("Related: " + related.joinToString("; "))
        appendLine().append(footer())
    }.trim()
}

object AnswerCards {
    private val COUNTRY_PREFIX = Regex("^([A-Z]{2}) · (.+)$")
    private val DATE: DateTimeFormatter = DateTimeFormatter.ofPattern("MMMM d, yyyy", Locale.US)

    /** "December 22, 2026", or "" for an unknown date. */
    fun date(ms: Long, zone: ZoneId = ZoneId.systemDefault()): String =
        if (ms <= 0) "" else runCatching { DATE.format(Instant.ofEpochMilli(ms).atZone(zone)) }.getOrDefault("")

    /** Section headings fit the kind of playbook: a scam has warning signs, a topic has key points. */
    internal fun headings(category: String): Pair<String, String> = when (category) {
        "topic" -> "Key points" to "What to do"
        "howto" -> "Good to know" to "Steps"
        "incident" -> "Warning signs" to "What to do now"
        "term" -> "Key points" to "What to do"
        "reporting" -> "Good to know" to "Steps"
        else -> "Warning signs" to "What to do now"
    }

    /**
     * The report contacts to show on a phone in [country]. A label that starts with a country code and " · " belongs
     * to that country; a label without one applies everywhere. If the pack has contacts for this country, only those
     * and the worldwide ones are shown. If it has none for this country (or the country is unknown), every contact is
     * shown with its country spelled out, because a contact abroad is better than none.
     */
    fun reportFor(links: List<PackLink>, country: String): List<PackLink> {
        val where = country.trim().uppercase()
        val tagged = links.map { link -> COUNTRY_PREFIX.find(link.label)?.let { it.groupValues[1] to link.copy(label = it.groupValues[2]) } ?: ("" to link) }
        val local = tagged.filter { it.first == where && where.isNotEmpty() }
        val everywhere = tagged.filter { it.first.isEmpty() }
        if (local.isNotEmpty()) return (local + everywhere).map { it.second }
        return tagged.map { (code, link) -> if (code.isEmpty()) link else link.copy(label = "${countryName(code)}: ${link.label}") }
    }

    internal fun countryName(code: String): String = runCatching { Locale("", code).getDisplayCountry(Locale.US) }.getOrDefault(code).ifBlank { code }

    /** Builds the card for the best hit. [related] are the other confident hits, shown by title only. */
    fun build(hit: SearchHit, related: List<SearchHit>, country: String, packVersion: Int, packDate: Long, recency: String = ""): AnswerCard {
        val p = hit.playbook
        val (signsTitle, stepsTitle) = headings(p.category)
        return AnswerCard(
            playbookId = p.id, title = p.title, category = p.category, summary = p.summary,
            signsTitle = signsTitle, signs = p.signs, stepsTitle = stepsTitle, steps = p.steps,
            report = reportFor(p.report, country), sources = p.sources, updated = p.updated,
            packVersion = packVersion, packDate = packDate,
            writtenFor = if (hit.otherRegion) p.regions.filter { it != "*" }.joinToString(", ") { countryName(it.uppercase()) } else "",
            related = related.filter { it.playbook.id != p.id }.map { it.playbook.title }.take(2),
            recency = recency,
        )
    }

    /** What the assistant says first when asked what is new: how old its knowledge is, in plain words. */
    fun recencyLine(packVersion: Int, packDate: Long): String {
        val date = date(packDate)
        return when {
            date.isEmpty() -> "I can only answer from the security knowledge stored on this phone."
            packVersion > 0 -> "My security knowledge was last updated on $date (version $packVersion). I don't know about anything newer than that."
            else -> "I'm using the knowledge built into this version of ShieldLark, dated $date. No newer update has been downloaded yet, so I don't know about anything after that."
        }
    }

    /**
     * The text given to the on-device model as its only reference: at most [maxPlaybooks] playbooks, each trimmed, the
     * whole thing within [maxChars]. The model's prompt budget is about 900 tokens, so this stays well under it and
     * cuts at a line end rather than mid-sentence.
     */
    fun reference(playbooks: List<Playbook>, maxChars: Int, maxPlaybooks: Int = 2): String {
        val chosen = playbooks.take(maxPlaybooks.coerceAtLeast(1))
        if (chosen.isEmpty() || maxChars < 80) return ""
        val share = maxChars / chosen.size
        return chosen.joinToString("\n\n") { p ->
            val lines = ArrayList<String>()
            lines += p.title
            if (p.summary.isNotEmpty()) lines += p.summary
            if (p.signs.isNotEmpty()) { lines += "Signs:"; p.signs.forEach { lines += "- $it" } }
            if (p.steps.isNotEmpty()) { lines += "What to do:"; p.steps.forEach { lines += "- $it" } }
            val out = StringBuilder()
            for (line in lines) {
                val room = share - out.length - 1
                if (room <= 0) break
                if (line.length <= room) { if (out.isNotEmpty()) out.append('\n'); out.append(line); continue }
                // The summary may be cut at a sentence end; a list item is either whole or left out.
                if (out.isEmpty() || line === p.summary) {
                    val cut = line.take(room).substringBeforeLast(". ", "").let { if (it.isEmpty()) line.take(room).substringBeforeLast(' ') else "$it." }
                    if (cut.length > 20) { if (out.isNotEmpty()) out.append('\n'); out.append(cut) }
                }
                break
            }
            out.toString()
        }.take(maxChars)
    }
}
