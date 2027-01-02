package app.vigil.security.money

import app.vigil.security.ai.Milestone
import app.vigil.security.ai.Subscription
import app.vigil.security.ai.SubscriptionDetector
import java.time.LocalDate
import java.time.temporal.ChronoUnit
import java.util.Locale
import kotlinx.serialization.Serializable

@Serializable data class Charge(val merchant: String, val cents: Long, val currency: String, val date: String, val source: String)

/** What the owner did about one service. */
@Serializable data class Mark(
    val key: String, val ignored: Boolean = false,
    /** ISO day the owner started cancelling, "" if not. */
    val cancelAsked: String = "",
    /** ISO day the owner said they saw the confirmation, "" if not. */
    val sawConfirmation: String = ""
)

enum class Status { ACTIVE, TRIAL, ENDING, NOT_CONFIRMED, CANCELLED, IGNORED }

/** [estimated] dates come from the last charge plus the cycle, not from a notice. */
data class Due(val date: LocalDate, val kind: Milestone, val estimated: Boolean, val source: String)

data class Item(
    val key: String, val name: String, val price: Long?, val currency: String, val priceSource: String,
    val cycle: Cycle, val cycleSource: String, val next: Due?, val status: Status, val statusNote: String,
    val was: Long?, val checked: Boolean, val rows: List<Subscription>, val charges: List<Charge>,
    val sender: String, val lastSeen: String
) {
    val counted get() = status != Status.CANCELLED && status != Status.IGNORED && status != Status.ENDING
    val yearly: Long? get() = price?.takeIf { cycle != Cycle.UNKNOWN }?.times(cycle.perYear)
}

/** Totals in one currency. */
data class Total(val currency: String, val monthly: Long, val yearly: Long, val count: Int, val unchecked: Int)
/** [unknown] services are not in the numbers. */
data class Totals(val byCurrency: List<Total>, val unknown: Int)

data class Suggestion(val key: String, val title: String, val evidence: String)
/** [id] makes it send once. */
data class Reminder(val id: String, val key: String, val text: String)

/** Everything the hub shows is worked out here from the stored notices and payments. */
object MoneyHub {
    private val FILLER = setOf("premium", "subscription", "membership", "plan", "inc", "llc", "com", "the", "www")

    fun key(name: String): String {
        val words = name.lowercase(Locale.ROOT).split(Regex("""[^\p{L}\d+]+""")).filter { it.isNotEmpty() }
        return words.filter { it !in FILLER }.ifEmpty { words }.joinToString(" ")
    }

    private fun day(s: String) = runCatching { LocalDate.parse(s) }.getOrNull()

    /** Cycle seen in the payments themselves: at least two of about the same amount, evenly spaced. */
    fun observedCycle(charges: List<Charge>): Cycle {
        val dates = charges.mapNotNull { day(it.date) }.distinct().sorted()
        if (dates.size < 2) return Cycle.UNKNOWN
        val last = charges.maxByOrNull { it.date }!!
        if (charges.any { Math.abs(it.cents - last.cents) > last.cents / 5 }) return Cycle.UNKNOWN
        val gaps = dates.zipWithNext { a, b -> ChronoUnit.DAYS.between(a, b) }.filter { it > 3 }
        if (gaps.isEmpty()) return Cycle.UNKNOWN
        return listOf(Cycle.WEEKLY to 6L..8L, Cycle.MONTHLY to 26L..35L, Cycle.QUARTERLY to 85L..97L,
            Cycle.HALF_YEARLY to 175L..190L, Cycle.YEARLY to 355L..375L).firstOrNull { (_, r) -> gaps.all { it in r } }?.first
            // A weekly habit (the same coffee) looks like a plan after two visits, so weekly needs four payments.
            ?.takeUnless { it == Cycle.WEEKLY && gaps.size < 3 } ?: Cycle.UNKNOWN
    }

    /** A sender belongs to the service when its domain carries the name, or it sent the earlier notices too. */
    fun sameSender(key: String, notice: Subscription, all: List<Subscription>): Boolean {
        val from = notice.sender.lowercase(Locale.ROOT)
        if (from.isEmpty()) return false
        val labels = from.substringAfter('@', "").split('.')
        if (labels.size >= 2 && CancelRoutes.domainNames(key, labels[labels.size - 2])) return true
        return all.any { it !== notice && !it.cancelNotice && it.sender.equals(from, true) }
    }

    fun items(rows: List<Subscription>, charges: List<Charge>, marks: List<Mark>, today: LocalDate): List<Item> {
        val named = rows.filter { it.service != SubscriptionDetector.UNKNOWN && key(it.service).isNotEmpty() }.groupBy { key(it.service) }
        val paid = charges.groupBy { key(it.merchant) }
        // A payment alone is shopping. It is a subscription when the service is already known or it repeats evenly.
        val keys = named.keys + paid.filter { observedCycle(it.value) != Cycle.UNKNOWN }.keys + marks.map { it.key }.filter { it in paid }
        return keys.filter { it.isNotEmpty() }.map { k -> item(k, named[k].orEmpty(), paid[k].orEmpty(), marks.firstOrNull { it.key == k }, today) }
            .sortedWith(compareBy<Item> { it.status == Status.CANCELLED || it.status == Status.IGNORED }.thenBy { it.next?.date ?: LocalDate.MAX }.thenBy { it.name.lowercase() })
    }

    private fun item(k: String, rows: List<Subscription>, charges: List<Charge>, mark: Mark?, today: LocalDate): Item {
        // The owner's own entry wins over anything read from a message; after that the newest.
        val ordered = rows.sortedWith(compareBy<Subscription> { it.confirmed }.thenBy { it.seen })
        val priced = ordered.lastOrNull { it.price != null }
        val lastCharge = charges.maxByOrNull { it.date }
        val useCharge = lastCharge != null && (priced == null || (!priced.confirmed && lastCharge.date > priced.seen))
        val price = if (useCharge) lastCharge!!.cents else priced?.price
        val currency = if (useCharge) lastCharge!!.currency else priced?.currency.orEmpty()
        val priceSource = if (useCharge) "${lastCharge!!.source}, ${lastCharge.date}" else priced?.let(::where).orEmpty()

        val stated = ordered.lastOrNull { it.cycle != Cycle.UNKNOWN }
        val seenCycle = observedCycle(charges + rows.filter { it.charged && it.price != null && it.seen.isNotEmpty() }
            .map { Charge(k, it.price!!, it.currency, it.seen, it.source) })
        val cycle = stated?.cycle ?: seenCycle
        val cycleSource = stated?.let(::where) ?: if (seenCycle != Cycle.UNKNOWN) "payments evenly spaced" else ""

        val dated = rows.mapNotNull { r -> day(r.date)?.let { r to it } }
        val upcoming = dated.filter { it.second >= today }.sortedWith(compareBy<Pair<Subscription, LocalDate>> { it.second }.thenBy { it.first.kind })
        val trial = upcoming.firstOrNull { it.first.kind == Milestone.TRIAL }
        val ending = upcoming.firstOrNull { it.first.kind == Milestone.END }
        val billing = upcoming.firstOrNull { it.first.kind == Milestone.RENEW || it.first.kind == Milestone.BILL }
        var next = listOfNotNull(trial, billing, ending).minByOrNull { it.second }?.let { Due(it.second, it.first.kind, false, where(it.first)) }
        if (next == null && cycle != Cycle.UNKNOWN) {
            val last = (charges.mapNotNull { day(it.date) } + rows.filter { it.charged }.mapNotNull { day(it.seen) }).maxOrNull()
            // Two missed charges and the estimate is no longer worth showing.
            if (last != null && ChronoUnit.DAYS.between(last, today) <= cycle.days * 2L) {
                var n = 1L
                while (cycle.after(last, n) < today) n++
                next = Due(cycle.after(last, n), Milestone.BILL, true, "last payment $last plus the ${cycle.label} cycle")
            }
        }

        val notices = rows.filter { it.cancelNotice }.sortedBy { it.seen }
        // An earlier cancellation cannot complete a later request for the renewed service.
        val started = mark?.cancelAsked.orEmpty()
        val proof = notices.lastOrNull { it.seen >= started && (it.confirmed || sameSender(k, it, rows)) }
        val since = listOfNotNull(proof?.seen, mark?.sawConfirmation).filter { it.isNotEmpty() }.maxOrNull()
        val after = since?.let { s -> (charges.map { it.date } + rows.filter { it.charged && !it.cancelNotice }.map { it.seen }).filter { it > s }.maxOrNull() }
        val (status, note) = when {
            mark?.ignored == true -> Status.IGNORED to "You hid this"
            after != null -> Status.NOT_CONFIRMED to "Charged on $after, after the cancellation on $since"
            proof != null -> Status.CANCELLED to "Cancellation message from ${proof.sender.ifEmpty { proof.source }}" + if (proof.seen.isEmpty()) "" else ", ${proof.seen}"
            !mark?.sawConfirmation.isNullOrEmpty() && mark!!.sawConfirmation >= started -> Status.CANCELLED to "You saw the confirmation on ${mark!!.sawConfirmation}"
            !mark?.cancelAsked.isNullOrEmpty() -> Status.NOT_CONFIRMED to "Cancellation started ${mark!!.cancelAsked}. No confirmation seen yet"
            notices.isNotEmpty() -> Status.NOT_CONFIRMED to "A message says it is cancelled, but the sender could not be matched"
            trial != null -> Status.TRIAL to ""
            ending != null && billing == null -> Status.ENDING to ""
            else -> Status.ACTIVE to ""
        }
        val name = ordered.lastOrNull()?.service ?: lastCharge?.merchant ?: k
        val older = ordered.filter { it.price != null && it.currency == currency && (it.cycle == cycle || it.cycle == Cycle.UNKNOWN) }
            .map { it.seen to it.price!! } + charges.filter { it.currency == currency }.map { it.date to it.cents }
        val was = price?.let { p -> priced?.wasPrice?.takeIf { it < p } ?: older.sortedBy { it.first }.map { it.second }.lastOrNull { it != p }?.takeIf { it < p } }
        return Item(k, name, price, currency, priceSource, cycle, cycleSource, next.takeIf { status != Status.CANCELLED },
            status, note, was, rows.any { it.confirmed }, rows, charges,
            ordered.lastOrNull { it.sender.isNotEmpty() && !it.cancelNotice }?.sender.orEmpty(),
            (rows.map { it.seen } + charges.map { it.date }).maxOrNull().orEmpty())
    }

    private fun where(r: Subscription) = (if (r.confirmed) "you, " else "") + r.source + (if (r.seen.isEmpty()) "" else ", ${r.seen}")

    fun totals(items: List<Item>): Totals {
        val live = items.filter { it.counted }
        val known = live.filter { it.yearly != null }
        return Totals(known.groupBy { it.currency }.map { (c, l) ->
            val year = l.sumOf { it.yearly!! }
            Total(c, (year + 6) / 12, year, l.size, l.count { !it.checked })
        }.sortedByDescending { it.yearly }, live.size - known.size)
    }

    /** Kinds of service where paying for two is often not meant. Matched on the whole name. */
    private val GROUPS = mapOf(
        "music" to setOf("spotify", "apple music", "youtube music", "tidal", "deezer", "pandora", "amazon music"),
        "video" to setOf("netflix", "hulu", "disney+", "disney plus", "max", "hbo max", "paramount+", "paramount plus", "peacock", "prime video", "apple tv+", "youtube tv"),
        "cloud storage" to setOf("google one", "dropbox", "icloud", "icloud+", "onedrive"),
    )

    /** The last pair of equal charges closer together than the cycle allows. */
    private fun twice(i: Item): Pair<Charge, Charge>? {
        if (i.cycle.days < 30) return null
        return i.charges.sortedBy { it.date }.zipWithNext().lastOrNull { (a, b) ->
            val x = day(a.date); val y = day(b.date)
            a.cents == b.cents && x != null && y != null && ChronoUnit.DAYS.between(x, y) in 3L..20L
        }
    }

    /** [idleDays]: days since the service's own app was opened, only for apps Android gave a usage record for. */
    fun suggestions(items: List<Item>, today: LocalDate, idleDays: Map<String, Int> = emptyMap()): List<Suggestion> {
        val out = ArrayList<Suggestion>()
        for (i in items.filter { it.status != Status.IGNORED }) {
            val cost = i.price?.let { MoneyText.format(it, i.currency) }
            if (i.status == Status.NOT_CONFIRMED) out += Suggestion(i.key, "Check that ${i.name} is really cancelled", i.statusNote)
            if (!i.counted) continue
            val next = i.next
            if (next != null && next.kind == Milestone.TRIAL && ChronoUnit.DAYS.between(today, next.date) <= 7)
                out += Suggestion(i.key, "${i.name} trial ends ${next.date}. Cancel before then if you don't want to pay", next.source)
            if (i.was != null && cost != null)
                out += Suggestion(i.key, "${i.name} costs more: ${MoneyText.format(i.was, i.currency)} before, $cost now", i.priceSource)
            twice(i)?.let { (a, b) ->
                out += Suggestion(i.key, "Check whether you pay ${i.name} twice", "${MoneyText.format(a.cents, a.currency)} on ${a.date} and again on ${b.date}")
            }
            idleDays[i.key]?.takeIf { it >= 30 }?.let {
                out += Suggestion(i.key, "Still using ${i.name}?", "Its app has not been opened for $it days on this phone" + (cost?.let { c -> ". Cost: $c ${i.cycle.label}" } ?: ""))
            }
            if (next != null && i.cycle == Cycle.YEARLY && ChronoUnit.DAYS.between(today, next.date) in 0L..30L && cost != null)
                out += Suggestion(i.key, "Yearly charge coming: ${i.name} $cost on ${next.date}", next.source)
        }
        for ((kind, names) in GROUPS) {
            val wanted = names.map(::key).toSet()
            val both = items.filter { it.counted && it.key in wanted }
            if (both.size > 1) out += Suggestion(both[0].key, "You have ${both.size} $kind services", both.joinToString { it.name })
        }
        return out
    }

    /** One reminder per service and date: 3 days ahead, a week ahead for trials, ends and yearly charges. */
    fun reminders(items: List<Item>, today: LocalDate, sent: Set<String>): List<Reminder> = items.mapNotNull { i ->
        val next = i.next ?: return@mapNotNull null
        if (i.status == Status.IGNORED || i.status == Status.CANCELLED) return@mapNotNull null
        val lead = if (next.kind == Milestone.TRIAL || next.kind == Milestone.END || i.cycle == Cycle.YEARLY) 7L else 3L
        val left = ChronoUnit.DAYS.between(today, next.date)
        val id = "${i.key}|${next.date}|${next.kind}"
        if (left !in 0L..lead || id in sent) return@mapNotNull null
        val cost = i.price?.let { " " + MoneyText.format(it, i.currency) } ?: ""
        Reminder(id, i.key, "${i.name}: ${next.kind.label} ${next.date}$cost" +
            (if (next.estimated) " (estimated)" else "") + if (i.checked) "" else ". Found automatically, please check")
    }

    /** Things that have no date of their own and are told once: a higher price, a double charge, a charge after cancelling. */
    fun warnings(items: List<Item>, sent: Set<String>): List<Reminder> = items.flatMap { i ->
        if (i.status == Status.IGNORED) return@flatMap emptyList<Reminder>()
        val out = ArrayList<Reminder>()
        val price = i.price
        if (i.counted && i.was != null && price != null)
            out += Reminder("${i.key}|up|$price", i.key, "${i.name} costs more: ${MoneyText.format(i.was, i.currency)} before, ${MoneyText.format(price, i.currency)} now")
        if (i.counted) twice(i)?.let { (_, b) -> out += Reminder("${i.key}|twice|${b.date}", i.key, "Check whether you pay ${i.name} twice") }
        if (i.status == Status.NOT_CONFIRMED && i.statusNote.startsWith("Charged on"))
            out += Reminder("${i.key}|after|${i.statusNote}", i.key, "${i.name}: ${i.statusNote}")
        out.filter { it.id !in sent }
    }

    fun line(i: Item): String = buildString {
        append(i.name).append(" · ")
        append(i.price?.let { MoneyText.format(it, i.currency) } ?: "price unknown").append(' ').append(i.cycle.label)
        val next = i.next
        if (next == null) append(" · next date unknown")
        else append(" · ").append(next.kind.label).append(' ').append(next.date).append(if (next.estimated) " (estimated)" else "")
        if (i.status == Status.NOT_CONFIRMED) append(" · cancellation not confirmed")
        if (i.status == Status.CANCELLED) append(" · cancelled")
        if (!i.checked) append(" · not checked by you")
    }

    /** The assistant's answer to "what am I paying for" and "what's due". */
    fun answer(items: List<Item>, question: String, today: LocalDate): String {
        val q = question.lowercase(Locale.ROOT)
        val soon = listOf("due", "soon", "this week", "next 7", "coming").any { it in q }
        val asked = " ${key(q)} "
        val named = items.filter { it.key.length >= 2 && " ${it.key} " in asked }
        val picked = when {
            named.isNotEmpty() -> named
            soon -> items.filter { i -> i.next?.let { ChronoUnit.DAYS.between(today, it.date) in 0L..7L } == true && i.status != Status.IGNORED }
            else -> items.filter { it.status != Status.IGNORED && it.status != Status.CANCELLED }
        }
        return buildString {
            if (picked.isEmpty()) appendLine(if (soon) "Nothing I know of is due in the next seven days." else "I have not found any subscriptions or bills yet.")
            picked.take(20).forEach { item ->
                appendLine(line(item))
                item.rows.filter { it.source == "Connected email" }.distinctBy { it.sender to it.mailbox }.forEach {
                    appendLine("From: " + it.sender.ifBlank { "Sender unavailable" })
                    appendLine("Received in: " + it.mailbox.ifBlank { "Mailbox unavailable" })
                }
            }
            if (picked.size > 20) appendLine("Open Subscriptions & bills for the full list.")
            if (!soon && named.isEmpty()) {
                val t = totals(items)
                t.byCurrency.forEach { appendLine("About ${MoneyText.format(it.monthly, it.currency)} a month, ${MoneyText.format(it.yearly, it.currency)} a year.") }
                if (t.unknown > 0) appendLine("Not counted, price or cycle unknown: ${t.unknown}.")
            }
            append("This is only what ShieldLark could read on this phone and your entries. Check with the provider.")
        }
    }
}
