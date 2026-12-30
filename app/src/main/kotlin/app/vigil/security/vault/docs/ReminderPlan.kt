package app.vigil.security.vault.docs

import java.time.LocalDate
import java.time.temporal.ChronoUnit

/** What a document is. [key] is saved in the item's "doc_kind" field and never changes. */
enum class DocKind(val key: String, val label: String) {
    PASSPORT("passport", "Passport"), LICENSE("license", "Driver's license"), ID("id", "ID card"), INSURANCE("insurance", "Insurance card"),
    CARD("card", "Payment card"), CONTRACT("contract", "Contract"), OTHER("other", "Other document");

    /** What the reminder outside the vault may know: one of five kinds. */
    val outside: DocKind get() = if (this == ID || this == CONTRACT) OTHER else this

    companion object { fun of(key: String?) = entries.firstOrNull { it.key == key } }
}

/** How long before the date: calendar months for a passport ("6 months left" is counted that way), days for the rest. */
data class Lead(val months: Int, val days: Int) {
    val text get() = if (months > 0) "${months}m" else "$days"
    val label get() = when { months == 1 -> "1 month"; months > 0 -> "$months months"; days == 1 -> "1 day"; else -> "$days days" }
    fun on(due: LocalDate): LocalDate = due.minusMonths(months.toLong()).minusDays(days.toLong())
    companion object {
        fun of(text: String): Lead? = text.trim().let { t ->
            if (t.endsWith("m")) t.dropLast(1).toIntOrNull()?.takeIf { it in 1..24 }?.let { Lead(it, 0) } else t.toIntOrNull()?.takeIf { it in 1..730 }?.let { Lead(0, it) }
        }
    }
}

/**
 * When to remind. Before the date as chosen, then on the day and once after it. Everything here is a plain function of the date
 * today, so a phone that was off, a changed clock or another time zone can delay a reminder but not lose or repeat one.
 */
object ReminderPlan {
    /** The item's field for its choice: empty is the usual times, [OFF], or a list such as "9m,60,7". */
    const val FIELD = "remind"
    const val OFF = "off"
    /** A date this long gone is not news any more: only the vault's own list still shows it. */
    const val TOO_LATE_DAYS = 30L

    /*
     * The usual times. Passport: the US State Department says some destinations require at least 6 months of validity beyond the
     * trip (travel.state.gov, passport FAQ, page dated December 16, 2026), and routine renewal takes 4 to 6 weeks plus up to 2
     * weeks of mail each way (processing times page dated October 5, 2026). So: 9 months, to renew before the 6 months begin; 6
     * months; and 60 days, about the last moment for a routine renewal. The rest are Vigil's own choice. Checked December 29, 2026.
     */
    fun usual(kind: DocKind): List<Lead> = when (kind) {
        DocKind.PASSPORT -> listOf(Lead(9, 0), Lead(6, 0), Lead(0, 60))
        DocKind.LICENSE -> listOf(Lead(0, 60), Lead(0, 30), Lead(0, 7))
        DocKind.CARD -> listOf(Lead(0, 30))
        else -> listOf(Lead(0, 30), Lead(0, 7))
    }

    /** Null when reminders are off for the item. A choice that can't be read (from a newer version) falls back to the usual times. */
    fun leads(choice: String?, kind: DocKind): List<Lead>? {
        if (choice.isNullOrBlank()) return usual(kind)
        if (choice.trim() == OFF) return null
        return choice.split(',').mapNotNull(Lead::of).distinct().ifEmpty { usual(kind) }
    }
    fun choice(leads: List<Lead>): String = leads.distinct().sortedByDescending { it.months * 31 + it.days }.joinToString(",") { it.text }

    /** All that is kept outside the vault about one document. [id] is random to anyone without the vault. */
    data class Entry(val id: String, val kind: DocKind, val due: LocalDate, val leads: List<Lead>)
    /** A reminder that went out, or that a later one made unnecessary, and the day it was dealt with. */
    data class Sent(val key: String, val day: LocalDate)
    class Turn(val notices: List<Notice>, val sent: List<Sent>)
    data class Notice(val entry: Entry, val days: Long)

    private const val ON_DAY = "0"
    private const val AFTER = "after"
    private fun steps(e: Entry): List<Pair<String, LocalDate>> =
        (e.leads.map { it.text to it.on(e.due) } + (ON_DAY to e.due) + (AFTER to e.due.plusDays(1))).sortedBy { it.second }
    private fun key(e: Entry, step: String) = "${e.id}|${e.due}|$step"

    /**
     * What to say [today], given what was [sent]. Of several times that passed since the last look, only the newest is said and
     * all count as done. The caller keeps [Turn.sent] once the notices are really out.
     */
    fun turn(entries: List<Entry>, sent: List<Sent>, today: LocalDate): Turn {
        // Marked on a day that has not come yet: the clock ran ahead then, so it does not count. One day is only a time zone.
        val done = sent.filter { it.day <= today.plusDays(1) }
        val keys = done.mapTo(HashSet()) { it.key }
        val notices = ArrayList<Notice>(); val more = ArrayList<Sent>(); val live = HashSet<String>()
        for (e in entries) {
            val steps = steps(e); steps.mapTo(live) { key(e, it.first) }
            if (today > e.due.plusDays(TOO_LATE_DAYS)) continue
            val passed = steps.filter { it.second <= today }
            val newest = passed.lastOrNull() ?: continue
            if (key(e, newest.first) in keys) continue
            notices += Notice(e, ChronoUnit.DAYS.between(today, e.due))
            passed.mapNotNullTo(more) { s -> key(e, s.first).takeIf { it !in keys }?.let { Sent(it, today) } }
        }
        // What belongs to a document that is gone, or to its old date, is forgotten.
        return Turn(notices.sortedBy { it.days }, (done + more).filter { it.key in live })
    }

    // ---- Words -------------------------------------------------------------------------------------------------------------

    /** Names the kind only, never the item. */
    fun title(kind: DocKind, days: Long): String {
        val what = when (kind.outside) {
            DocKind.PASSPORT -> "Your passport"; DocKind.LICENSE -> "Your driver's license"; DocKind.CARD -> "A payment card in your vault"
            DocKind.INSURANCE -> "Your insurance card"; else -> "A document in your vault"
        }
        return when {
            days < 0 -> "$what has expired"
            days == 0L -> "$what expires today"
            days == 1L -> "$what expires tomorrow"
            days > 100 -> "$what expires in about ${Math.round(days / 30.44)} months"
            else -> "$what expires in $days days"
        }
    }
    fun advice(kind: DocKind, days: Long): String = when (kind.outside) {
        DocKind.PASSPORT -> if (days < 0) "You can't travel abroad with it. Tap to open it in your vault." else "Some countries want 6 months left on it, and renewing takes weeks. Tap to open it in your vault."
        DocKind.CARD -> "A new card usually comes by mail. Update the places that charge the old one. Tap to open it in your vault."
        else -> "Check what you need to renew it. Tap to open it in your vault."
    }
    /** Short, for a list inside the vault, where the item's own name stands beside it. */
    fun left(days: Long): String = when {
        days < -1 -> "Expired ${-days} days ago"; days == -1L -> "Expired yesterday"; days == 0L -> "Expires today"; days == 1L -> "Expires tomorrow"
        days > 100 -> "Expires in about ${Math.round(days / 30.44)} months"; else -> "Expires in $days days"
    }
}
