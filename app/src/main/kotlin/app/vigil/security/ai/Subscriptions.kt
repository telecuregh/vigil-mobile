package app.vigil.security.ai

import android.content.Context
import app.vigil.security.core.PrivateRecords
import app.vigil.security.license.Licensing
import app.vigil.security.money.MoneyText
import java.io.File
import java.time.LocalDate
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

internal object Subscriptions {
    private val state = MutableStateFlow<List<Subscription>>(emptyList())
    val items = state.asStateFlow()
    private var storage: PrivateRecords? = null
    private fun prefs(ctx: Context) = ctx.getSharedPreferences("subscription_preferences", Context.MODE_PRIVATE)
    /** On unless the owner switched it off: it only reads what they already gave Vigil access to. */
    fun enabled(ctx: Context) = prefs(ctx).getBoolean("detect", true)
    fun enable(ctx: Context, on: Boolean) { prefs(ctx).edit().putBoolean("detect", on).apply() }

    @Synchronized fun load(ctx: Context): List<Subscription> {
        if (storage == null) {
            val file = PrivateRecords(File(ctx.noBackupFilesDir, "subscriptions.vjson"))
            state.value = file.read { Json.decodeFromString<List<Subscription>>(it) }.orEmpty()
            storage = file
        }
        return state.value
    }

    private fun write(rows: List<Subscription>) {
        checkNotNull(storage).write(Json.encodeToString(rows))
        state.value = rows
    }

    internal fun merge(current: List<Subscription>, additions: List<Subscription>): List<Subscription> {
        // A notice with no date and no news adds nothing to a service already on the list.
        val fresh = additions.filterNot { s -> s.date.isEmpty() && s.price == null && !s.cancelNotice && current.any { it.service.equals(s.service, true) && it.mailbox.equals(s.mailbox,true) } }
        // Price, and for undated notices the day, are part of what makes two notices different: that is the price history.
        val all = (current + fresh).distinctBy { listOf(it.service.lowercase(), it.mailbox.lowercase(), it.kind, it.date, it.price, it.cancelNotice, if (it.date.isEmpty()) it.seen else "") }
        return all.filter { it.confirmed } + all.filterNot { it.confirmed }.takeLast(400)
    }

    @Synchronized fun suggest(ctx: Context, additions: List<Subscription>) {
        if (additions.isEmpty()) return
        val current = load(ctx)
        val rows = merge(current, additions.map { it.copy(confirmed = false) })
        if (current != rows) {
            write(rows)
            // New facts: reminders and warnings are worked out now, not at the next scheduled pass.
            app.vigil.security.money.MoneyWorker.changed(ctx)
        }
    }

    /**
     * [risky]: Vigil's scam check found something in the message, so nothing is taken from it. Mail and messages are
     * other people's words: they can only add a notice to check, never an instruction.
     */
    fun observe(ctx: Context, text: String, source: String, observed: LocalDate? = null, sender: String = "", risky: Boolean = false, mailbox: String = "") {
        runCatching {
            if (risky || !enabled(ctx) || !Licensing.has(Licensing.Feature.AI_ASSISTANT)) return
            val today = LocalDate.now()
            val found = SubscriptionDetector.detect(text, source, observed, MoneyText.address(sender), MoneyText.displayName(sender))
                .map { it.copy(seen = it.seen.ifEmpty { today.toString() }, mailbox = mailbox) }
                // An old date with nothing else is history nobody needs; with a price it is how price changes are seen.
                .filter { it.days(today) >= 0 || it.price != null }
            if (enabled(ctx)) suggest(ctx, found)
        }
    }

    @Synchronized fun confirm(ctx: Context, row: Subscription) {
        require(row.service.isNotBlank() && row.service != SubscriptionDetector.UNKNOWN && row.service.length <= 64)
        require(row.date.isEmpty() || LocalDate.parse(row.date).year in 2000..2199)
        val rows = load(ctx).filterNot { it.id == row.id || (it.service.equals(row.service,true) && it.mailbox.equals(row.mailbox,true) &&
            ((it.date.isEmpty() && it.price == null) || (it.kind == row.kind && it.date == row.date))) }
        write(rows + row.copy(confirmed = true))
    }

    @Synchronized fun remove(ctx: Context, id: String) = write(load(ctx).filterNot { it.id == id })

    internal fun query(q: String): Boolean {
        if (Regex("""\b(fake|scam|fraud|suspicious)\b""").containsMatchIn(q)) return false
        return Regex("""\b(subscriptions?|memberships?|trials?|renewals?)\b""").containsMatchIn(q) ||
            Regex("""\b(?:what (?:am i|do i) pay(?:ing)? for|what(?:'s| is| are)(?: my)? (?:due|bills?)|my (?:monthly |recurring )?(?:bills|charges|payments)|how much (?:am i|do i) pay(?:ing)? (?:a|per|every) (?:month|year))\b""").containsMatchIn(q) ||
            Regex("""^when (?:does|will|is) .+ (?:expire|end|renew|due|expiring|ending|renewing)$""").matches(q)
    }

    fun due(rows: List<Subscription>, today: LocalDate) = rows.filter { it.confirmed && it.days(today) in 0L..7L }
    fun summary(rows: List<Subscription>, today: LocalDate, soon: Boolean = false): String {
        val selected = rows.filter { !soon || it.days(today) in 0L..7L }
        return buildString {
            if (selected.isEmpty()) appendLine(if (soon) "No recorded dates in the next seven days." else "No recorded subscription dates yet.")
            selected.sortedWith(compareBy<Subscription> { it.days(today) < 0 }.thenBy { it.date }).take(20).forEach {
                appendLine((if (it.confirmed) "" else "Review · ") + it.description(today))
            }
            if (selected.size > 20) appendLine("Open Subscriptions for the full list.")
            append("Dates come from notices or your entries. Renewal and billing dates do not establish when access ends.")
        }
    }
}
