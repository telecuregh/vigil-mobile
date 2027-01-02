package app.vigil.security.detective

import app.vigil.security.core.*
import app.vigil.security.incident.*
import app.vigil.security.payment.*
import java.time.Instant
import java.util.Locale

/** Only identifiers explicitly recorded by the original detector can connect payment records. */
internal object Detective {
    data class Entry(val event: SecurityEvent, val signals: List<Signal>, val payment: VerificationCase?)
    data class Finding(val at: Long, val label: String)
    data class Case(val entries: List<Entry>, val changes: List<Finding>, val reason: String, val unknown: String)

    private val device = setOf(EventKind.PERMISSION, EventKind.OVERLAY, EventKind.BEHAVIORAL, EventKind.NETWORK, EventKind.SECURITY)
    fun recent(events: List<SecurityEvent>, now: Long, payments: List<VerificationCase> = emptyList()): List<SecurityEvent> {
        val confirmed = payments.filter { it.status == CaseStatus.VERIFIED.name }.flatMap { it.eventIds }.toSet()
        return events.filter {
            it.id !in confirmed &&
            it.ts in (now-CASE_KEEP_MS)..now && it.isThreat && it.severity >= Severity.LOW &&
            it.tags.none { t -> t == "story" || t.startsWith("story:") || t in setOf("ai-cleared","clean","payee:verified") }
        }.distinctBy { it.id }.sortedByDescending { it.ts }
    }

    fun investigate(anchor: Long, events: List<SecurityEvent>, stories: List<Story>, payments: List<VerificationCase>, now: Long): Case? {
        val current = recent(events, now, payments)
        val first = current.firstOrNull { it.id == anchor } ?: return null
        val mapped = stories.filter { !it.muted && it.closeReason !in setOf(CloseReason.THIS_WAS_ME, CloseReason.CLEARED) && anchor in it.eventIds && anchor !in it.clearedEventIds }
            .maxByOrNull { it.changedAt }
        val ids = mapped?.eventIds.orEmpty().minus(mapped?.clearedEventIds.orEmpty().toSet()).toSet()
        val linked = payments.filter { it.updatedAt in (now-CASE_KEEP_MS)..now }
        val account = linked.filter { anchor in it.eventIds }.mapNotNull { it.payeeId?.takeIf(String::isNotBlank) }.distinct().singleOrNull()
        val byEvent = linked.filter { anchor in it.eventIds || (account != null && it.payeeId == account) }
            .flatMap { p -> p.eventIds.map { it to p } }.toMap()
        val chain = current.filter { it.id == first.id || it.id in ids || it.id in byEvent }.sortedBy { it.ts }
        val entries = chain.map { ev ->
            Entry(ev, mapped?.signals.orEmpty().filter { it.eventId == ev.id && it.ts == ev.ts }, byEvent[ev.id])
        }
        val changes = current.filter { it.kind in device && it.ts >= first.ts && it.id != first.id && "payee" !in it.tags }
            .sortedBy { it.ts }.take(25).map { Finding(it.ts, it.title.take(120).ifBlank { it.kind.name.lowercase() } + " · " + it.severity.name.lowercase()) }
        val paymentLink = chain.any { it.id != anchor && it.id in byEvent }
        val reason = when {
            entries.size == 1 -> "One record selected. No further recorded connection."
            paymentLink && ids.size > 1 -> "Linked through recorded payment checks and an attack story."
            paymentLink -> "Linked through the same payment case or saved payee."
            else -> "ShieldLark grouped these observations in one attack story."
        }
        return Case(entries, changes, reason, "Links between records do not authenticate a sender or prove that money moved.")
    }

    fun compare(p: TrustedPayee, c: VerificationCase, now: Long): List<String> {
        if (p.id != c.payeeId) return emptyList()
        return buildList {
            if (p.coolingOff(now)) add("This payee was edited in the last 24 hours. Verify any new details independently.")
            if (c.numberChange) add("A phone number change was reported.")
            c.destinations.distinctBy { it.type to it.fp }.forEach { d ->
                val old = p.destinations.filter { it.type == d.type && it.verifiedAt > 0 && it.verifiedAt < c.openedAt && it.fp.isNotBlank() }
                val name = DestType.of(d.type)?.what ?: "destination"
                val suffix = d.last4.filter(Char::isLetterOrDigit).takeLast(4)
                val label = name.replaceFirstChar(Char::uppercase) + if (suffix.isBlank()) "" else " ••$suffix"
                val matching = old.filter { d.fp.isNotBlank() && it.fp == d.fp }.maxByOrNull { it.verifiedAt }
                add(when {
                    old.isEmpty() || d.fp.isBlank() -> "$label · No earlier callback-confirmed record to compare."
                    matching != null -> "$label · Matches a callback-confirmed record from ${Instant.ofEpochMilli(matching.verifiedAt).toString().take(10)}."
                    else -> "$label · Different from earlier confirmed details ending " + old.map { it.last4 }.distinct().take(4).joinToString() + ". Verify before paying."
                })
            }
        }
    }

    private val sensitive = Regex("""(?i)https?://\S+|www\.\S+|[\w.+-]+@[\w.-]+|(?:\+?\d[ ()-]?){4,}|\b[A-Z]{2}\d{2}[A-Z0-9]{8,}\b""")
    fun redact(value: String) = sensitive.replace(value, "[removed]")

    // A user must select each source. Never insert free text, original links or sender identifiers.
    fun draft(case: Case?, chosen: Set<Long>, steps: List<String>): String = buildString {
        appendLine("ShieldLark · Incident report draft")
        appendLine("Recorded observations (UTC)")
        val visible = case?.entries.orEmpty().filter { it.event.id in chosen }
        if (visible.isEmpty()) appendLine("No observations selected.")
        for ((event, signs, _) in visible) {
            appendLine("${Instant.ofEpochMilli(event.ts)} · ${event.kind.name} · ${event.severity.name}")
            signs.map { it.type.name.replace('_',' ').lowercase(Locale.ROOT) }.distinct().forEach { appendLine("  Indicator · $it") }
        }
        appendLine("These warnings do not establish identity or confirm fraud.")
        if (steps.isNotEmpty()) {
            appendLine("Steps marked complete by the user")
            steps.forEach { appendLine("• $it") }
        }
        appendLine("Additional facts I can confirm")
    }

    private val work = Regex("""(?i)\b(job|recruitment|salary|task[s]?|employment|vacanc[y]|hiring|interview)\b""")
    private val invest = Regex("""(?i)\b(investment|invest|forex|returns?|trading|withdrawal|profit[s]?)\b""")
    private val fee = Regex("""(?i)\b(fees?|deposit|top[ -]?up|registration|pay|crypto|usdt|activation|unlock)\b""")
    private val wallet = Regex("""(?i)\b(wallet|momo|mobile money|m-pesa|reversal)\b""")
    fun advice(body: String) = buildList {
        if (work.containsMatchIn(body)) add(if (fee.containsMatchIn(body))
            "Work and payment terms appear together. Check the employer’s own careers page before paying or sharing ID."
            else "Verify the role through the employer’s published recruitment channel.")
        if (invest.containsMatchIn(body) && fee.containsMatchIn(body))
            add("Verify the firm with the relevant regulator. A demand for money to release earnings warrants a pause.")
        if (wallet.containsMatchIn(body)) add("Check the actual wallet ledger. Ask the provider to handle any reversal.")
    }

    private val markers = listOf(
        "Contact change" to Regex("""(?i)\b(new|changed?) (number|account|phone|bank details)\b"""),
        "Secrecy" to Regex("""(?i)\b(secret|confidential|between us|don.t tell)\b"""),
        "Payment" to fee,
        "Private code" to Regex("""(?i)\b(otp|pin|password|verification code|security code)\b"""),
        "Remote access" to Regex("""(?i)\b(remote access|share your screen|screen sharing)\b""")
    )
    fun progression(body: String): List<String> {
        if ('\n' !in body) return emptyList()
        val lines = body.lines()
        return markers.mapNotNull { (label, pattern) ->
            lines.indexOfFirst { pattern.containsMatchIn(it) }.takeIf { it >= 0 }?.let { it+1 to label }
        }.sortedBy { it.first }.map { (n, label) -> "Line $n · First mention · $label" }
    }

    private val amount = Regex("""(?i)\b(GHS|USD|KES|NGN|EUR|GBP)\s*([0-9]{1,9}(?:\.[0-9]{1,2})?)(?![\d.,]\d|\d)""")
    private val reference = Regex("""(?i)\b(?:ref(?:erence)?(?: number| id)?|transaction id|txn id)(?:\s*[:#-]\s*|\s+)(?!number\b)([a-z0-9-]{5,40})(?![a-z0-9-])""")
    private val direction = Regex("""(?i)\b(received|credited|sent|debited)\b""")
    fun compareWallet(claim: String, record: String): List<String> {
        fun extract(rx: Regex, text: String, convert: (MatchResult) -> String) =
            rx.findAll(text).map(convert).distinct().singleOrNull()
        fun values(t: String) = listOf(
            extract(amount, t) { it.groupValues[1].uppercase(Locale.ROOT) + it.groupValues[2].toBigDecimal().stripTrailingZeros().toPlainString() },
            extract(reference, t) { it.groupValues[1] },
            extract(direction, t) { if (it.value.lowercase(Locale.ROOT) in setOf("credited","received")) "in" else "out" })
        val a = values(claim)
        val b = values(record)
        return listOf("Amount and currency","Reference","Direction").mapIndexed { i, k ->
            "$k · " + when { a[i] == null || b[i] == null -> "Missing or ambiguous"; a[i] == b[i] -> "Matches"; else -> "Different" }
        }
    }
}

internal enum class Recovery(val label: String, val steps: List<String>) {
    PAID("I sent money", listOf("Contact your payment provider through its official app immediately. Ask about a recall or reversal.", "Keep the transaction reference and provider case number.", "Check for further transfers and report unauthorized activity.")),
    SECRET("I shared a code or password", listOf("Contact the affected service through its official channel.", "Change the exposed password and any reused passwords from a trusted device.", "Review recovery information, sign out unfamiliar sessions and enable two-step verification.")),
    ACCESS("I granted access", listOf("End the remote session. Use a separate trusted device to contact your provider.", "Review recently installed apps and revoke unfamiliar access.", "Review affected accounts and secure them from a trusted device.")),
    ID("I shared identity documents", listOf("Notify the issuing authority through a verified contact.", "Check affected accounts and ask the provider about identity misuse protections.", "Keep the report reference and monitor new activity."))
}
