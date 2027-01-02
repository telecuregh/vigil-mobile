package app.vigil.security.email

import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.SecurityEvent
import app.vigil.security.ml.ScamJudge

/**
 * Connect an alert from a notification to its later provider copy (or vice versa).
 * IDs, addresses and content are hashed in memory only. No prefix or fuzzy body matching.
 * When several deliveries fit, keep a separate event instead of guessing.
 */
internal class MailDeliveries {
    private data class Match(
        val provider: String?, val notice: String?, val variants: Set<String>,
        val address: String?, val arrival: Long, val logged: Long, val event: Long
    )
    private val recent = ArrayDeque<Match>()
    private val spaces = Regex("""\s+""")
    private fun digest(value: String, box: String, label: String) =
        ScamJudge.key(value, "mail-$label", false, listOf(box))

    data class Update(val event: SecurityEvent, val fresh: Boolean)

    /** A repeat requiring neither a new event nor stronger evidence returns null. */
    @Synchronized fun record(r: EmailReport, title: String, sender: String, text: String, providerId: String = "",
                             noticeId: String = "", arrived: Long = 0, now: Long = System.currentTimeMillis()): Update? {
        val box = r.source?.mailbox.orEmpty().trim().lowercase()
        val from = r.from.ifBlank { sender }.trim().lowercase()
        val addr = EmailScanner.addrOf(from)
        val name = EmailScanner.nameOf(from).ifBlank { from }
        val address = addr.takeIf { it.isNotEmpty() }?.let { digest(it, box, "address") }
        val provider = providerId.takeIf { it.isNotEmpty() }?.let { digest(it, box, "provider") }
        val notice = noticeId.takeIf { it.isNotEmpty() }?.let { digest(it, box, "notice") }
        val arrival = arrived.takeIf { it > 0 } ?: r.source?.sent ?: 0L
        val variants = mutableSetOf<String>()
        val body = r.source?.written?.takeIf { it.isNotBlank() && r.from.isNotBlank() } ?: text
        val parts = if (r.from.isBlank()) listOf(text) else listOf(body, r.subject + "\n" + body)
        if (box.isNotBlank() && body.isNotBlank()) for (who in setOf(name, addr).filter { it.isNotBlank() }) {
            for (part in parts) variants += ScamJudge.key(spaces.replace(part.trim(), " "), "mail-content", false, listOf(box, who))
        }
        recent.removeAll { now - it.logged !in 0L..30 * 60_000L }
        val previous = recent.singleOrNull { old ->
            when {
                old.provider != null && provider != null -> old.provider == provider
                old.address != null && address != null && old.address != address -> false
                old.notice != null && notice != null -> old.notice == notice
                old.provider == null && provider == null -> false
                arrival > 0 && old.arrival > 0 && kotlin.math.abs(arrival - old.arrival) > 120_000L -> false
                else -> variants.any { it in old.variants }
            }
        }
        val existing = previous?.let { m -> EventLog.events.value.firstOrNull { it.id == m.event } }
        if (previous != null && existing != null) {
            recent.remove(previous)
            recent.addLast(previous.copy(provider = provider ?: previous.provider, notice = notice ?: previous.notice,
                address = address ?: previous.address, variants = previous.variants + variants))
            if (r.severity <= existing.severity && (provider == null || previous.provider != null)) return null
            // A full provider view can add better evidence. Never lower an earlier warning.
            val updated = existing.copy(severity = maxOf(existing.severity, r.severity), score = maxOf(existing.score, r.score),
                source = r.from.ifBlank { existing.source }, title = title,
                detail = (r.findings + existing.detail.lines()).distinct().joinToString("\n").take(4000),
                tags = (existing.tags + r.eventTags).distinct(), warningBasis = r.basis ?: existing.warningBasis)
            if (EventLog.relabel({ it.id == existing.id }) { updated } > 0) return Update(updated, false)
            recent.removeLast()
        }
        val event = EventLog.add(EventKind.EMAIL, r.severity, title, r.findings.joinToString("\n"), sender, r.score, r.eventTags, r.basis)
        if (recent.size >= 300) recent.removeFirst()
        recent.addLast(Match(provider, notice, variants, address, arrival, now, event.id))
        return Update(event, true)
    }
}
