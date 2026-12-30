package app.vigil.security.money

import android.content.Context
import app.vigil.security.ai.Milestone
import app.vigil.security.ai.Subscription
import app.vigil.security.ai.Subscriptions
import app.vigil.security.core.PrivateRecords
import app.vigil.security.license.Licensing
import java.io.File
import java.time.LocalDate
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

@Serializable data class MoneyState(
    val charges: List<Charge> = emptyList(), val marks: List<Mark> = emptyList(), val lists: List<MailList> = emptyList(),
    val sent: List<String> = emptyList(), val known: List<String> = emptyList(), val lastDeepScan: Long = 0L,
    /** Which mailboxes and texts the last look-back covered, so a newly connected one is read at once. */
    val scanned: String = "", val scanNote: String = ""
)

/** How the hub hands a task to the assistant. The app sets it at start; until then there is no such button. */
object MoneyAgent {
    @Volatile var ready: (Context) -> Boolean = { false }
    @Volatile var start: (Context, String) -> Unit = { _, _ -> }
}

/** The hub's stored state. The notices themselves stay in [Subscriptions]. Call off the main thread. */
object Money {
    private val flow = MutableStateFlow(MoneyState())
    val state = flow.asStateFlow()
    private var storage: PrivateRecords? = null
    private val json = Json { ignoreUnknownKeys = true }

    @Synchronized fun load(ctx: Context): MoneyState {
        if (storage == null) {
            val file = PrivateRecords(File(ctx.noBackupFilesDir, "money_state.vjson"))
            flow.value = file.read { json.decodeFromString<MoneyState>(it) } ?: MoneyState()
            storage = file
        }
        return flow.value
    }

    @Synchronized fun update(ctx: Context, change: (MoneyState) -> MoneyState) {
        val old = load(ctx)
        val new = change(old)
        if (new == old) return
        checkNotNull(storage).write(json.encodeToString(new))
        flow.value = new
    }

    fun allowed(ctx: Context) = Subscriptions.enabled(ctx) && Licensing.has(Licensing.Feature.AI_ASSISTANT)

    fun items(ctx: Context, today: LocalDate = LocalDate.now()): List<Item> {
        val s = load(ctx)
        return MoneyHub.items(Subscriptions.load(ctx), s.charges, s.marks, today)
    }

    /** For the assistant: "what am I paying for", "what's due". */
    fun answer(ctx: Context, question: String): String = MoneyHub.answer(items(ctx), question, LocalDate.now())

    /** A text or a payment app's notification. Only a clear completed payment is kept, and only its merchant and amount. */
    fun payment(ctx: Context, text: String, source: String, date: LocalDate = LocalDate.now()) {
        runCatching {
            if (!allowed(ctx)) return
            val p = MoneyText.payment(text) ?: return
            val before = load(ctx).charges
            update(ctx) { s -> s.copy(charges = addCharge(s.charges, Charge(p.merchant, p.cents, p.currency, date.toString(), source))) }
            if (load(ctx).charges != before) MoneyWorker.changed(ctx)
        }
    }

    /** The same payment is often reported by a text and a notification: one per merchant, amount and day. */
    internal fun addCharge(all: List<Charge>, c: Charge): List<Charge> =
        if (all.any { MoneyHub.key(it.merchant) == MoneyHub.key(c.merchant) && it.cents == c.cents && it.date == c.date }) all
        else (all + c).takeLast(1000)

    fun mark(ctx: Context, key: String, change: (Mark) -> Mark) = update(ctx) { s ->
        val old = s.marks.firstOrNull { it.key == key } ?: Mark(key)
        s.copy(marks = s.marks.filterNot { it.key == key } + change(old))
    }

    fun add(ctx: Context, name: String, cents: Long?, currency: String, cycle: Cycle, date: String, kind: Milestone) {
        Subscriptions.confirm(ctx, Subscription(name.trim(), date, kind, "Manual", price = cents,
            currency = if (cents == null) "" else currency, cycle = cycle, seen = LocalDate.now().toString()))
        // A new entry un-hides the service.
        mark(ctx, MoneyHub.key(name)) { it.copy(ignored = false) }
    }

    /** Removes the local record. It does not cancel anything. */
    fun forget(ctx: Context, item: Item) {
        item.rows.forEach { Subscriptions.remove(ctx, it.id) }
        update(ctx) { s -> s.copy(charges = s.charges.filterNot { MoneyHub.key(it.merchant) == item.key }, marks = s.marks.filterNot { it.key == item.key }) }
    }
}
