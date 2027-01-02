package app.vigil.security.enterprise

import android.content.Context
import app.vigil.security.core.*
import kotlinx.serialization.json.*

/** Cursors order by observation and event ID. A retry uses the same page even if new events arrive. */
internal object SyncDelivery {
    data class Page(val batch: String, val events: List<SecurityEvent>, val more: Boolean)
    fun page(events: List<SecurityEvent>, since: Long, lastId: Long, pending: Set<Long>?): List<SecurityEvent> =
        events.asSequence().filter { e ->
            EventLog.TAG_READ_ON_SCREEN !in e.tags &&
                if (pending != null) e.id in pending else e.ts > since || (e.ts == since && e.id > lastId)
        }.sortedWith(compareBy<SecurityEvent> { it.ts }.thenBy { it.id }).take(101).toList()

    private fun prefs(ctx: Context) = ctx.getSharedPreferences("delivery_v2", Context.MODE_PRIVATE)
    fun begin(ctx: Context, owner: String, entries: List<SecurityEvent>): Page {
        val p = prefs(ctx)
        val same = p.getString("owner", null) == owner
        val saved = if (same) p.getStringSet("pending", null)?.mapTo(hashSetOf()) { it.toLong() } else null
        val since = if (same) p.getLong("time", Prefs.orgLastSync) else Prefs.orgLastSync
        val id = if (same) p.getLong("id", Long.MAX_VALUE) else Long.MAX_VALUE
        val retry = saved?.let { page(entries, since, id, it) }.orEmpty()
        val next = retry.ifEmpty { page(entries, since, id, null) }
        val items = next.take(100)
        val batch = if (retry.isNotEmpty()) p.getString("batch", null)!! else java.util.UUID.randomUUID().toString()
        if (items.isNotEmpty() && retry.isEmpty()) {
            check(p.edit().putString("owner", owner).putLong("time", since).putLong("id", id)
                .putString("batch", batch).putStringSet("pending", items.mapTo(hashSetOf()) { it.id.toString() }).commit())
        }
        return Page(batch, items, next.size > 100 || retry.isNotEmpty())
    }

    fun accept(ctx: Context, page: Page, reply: JsonObject) {
        val last = page.events.lastOrNull() ?: return
        // Old servers reply without either v2 field. Never advance on a mismatched v2 acknowledgement.
        if ("familyAlertItems" in reply || "acceptedBatchId" in reply)
            check(reply["acceptedBatchId"]?.jsonPrimitive?.contentOrNull == page.batch) { "Missing check-in receipt" }
        check(prefs(ctx).edit().putLong("time", last.ts).putLong("id", last.id)
            .remove("pending").remove("batch").commit())
        Prefs.orgLastSync = last.ts
    }

    private fun key(token: String) = "alerts-" + EnterpriseClient.sha256(token)
    fun receipts(ctx: Context, token: String) = prefs(ctx).getStringSet(key(token), null).orEmpty()
        .mapNotNull { it.toLongOrNull() }.sortedDescending().take(100)

    /** Restoring the server can put older notices back in the queue. Acknowledge this page first. */
    fun retainReceipts(previous: Collection<Long>, handled: Collection<Long>): Set<String> =
        (handled.asSequence() + previous.sortedDescending().asSequence()).distinct().take(100)
            .mapTo(linkedSetOf()) { it.toString() }

    /** Both location and check-in may receive the same alert concurrently. Only acknowledge durable entries. */
    @Synchronized fun receive(ctx: Context, token: String, reply: JsonObject) {
        if (token != Prefs.orgToken) return
        val messages = reply["familyAlertItems"] as? JsonArray ?: return
        val known = receipts(ctx, token).toMutableSet()
        val handled = linkedSetOf<Long>()
        for (element in messages) {
            val row = element as? JsonObject ?: continue
            val id = row["id"]?.jsonPrimitive?.longOrNull?.takeIf { it > 0 } ?: continue
            val message = row["message"]?.jsonPrimitive?.contentOrNull?.takeIf { it.isNotBlank() } ?: continue
            if (id in known) {
                handled.add(id)
                continue
            }
            val created = row["createdAt"]?.jsonPrimitive?.longOrNull
            val text = if (created != null && created > 0L)
                java.text.DateFormat.getDateTimeInstance().format(java.util.Date(created))+" · "+message else message
            val tag = key(token) + "-" + id
            val saved = EventLog.reviewEvents() ?: continue
            if (saved.none { tag in it.tags && EventLog.stored(it.id) }) {
                val event = EventLog.add(EventKind.FAMILY, Severity.MEDIUM, "Family alert", text, tags = listOf(tag))
                runCatching { Notifier.alert(ctx, "Family alert", text, app.vigil.security.VigilApp.CH_FAMILY,
                    Severity.MEDIUM, "family", id = tag.hashCode()) }
                if (!EventLog.stored(event.id)) continue
            }
            known.add(id)
            handled.add(id)
        }
        if (handled.isNotEmpty()) check(prefs(ctx).edit().putStringSet(key(token), retainReceipts(known, handled)).commit())
    }
}
