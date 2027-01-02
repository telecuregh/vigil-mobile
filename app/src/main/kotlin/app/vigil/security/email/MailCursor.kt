package app.vigil.security.email

import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

/**
 * How far one mailbox has been checked. Everything that arrived after [mark] is looked at again on the next run, except the emails in
 * [done]. [fails]: how often an email could not be read. The mark moves only when nothing is left, so an email that arrives during a
 * run, does not fit into it or fails is never passed over. Pure Kotlin.
 */
@Serializable internal data class MailCursor(val mark: Long = 0L, val done: List<String> = emptyList(), val fails: Map<String, Int> = emptyMap(),
    val pending: List<String> = emptyList()) {
    fun text(): String = json.encodeToString(this)

    companion object {
        private val json = Json { ignoreUnknownKeys = true }
        /** At most this many new emails are listed. Beyond that the person is told that older ones were not checked. */
        const val LIST = 1_000
        /** At most this many are checked in one run; the rest follow in the next ones, a quarter of an hour apart. */
        const val CHECK = 100
        /** After so many tries an email that cannot be read is given up, and the person is told. */
        const val TRIES = 4
        /** The same for one that breaks the connection every time. That can also be the network, so it gets more tries: about two hours. */
        const val BROKEN_TRIES = 8
        /** Servers and phones do not have the same time. */
        const val SLACK_MS = 5 * 60_000L

        /** Advance the eligibility window without forgetting which eligible IDs were already checked. */
        fun resume(text: String?, connectedSince: Long, start: Long): MailCursor {
            val saved = read(text, connectedSince, start)
            return saved.copy(mark = maxOf(saved.mark, start - app.vigil.security.core.NewMessages.DAY))
        }

        /** [old]: the time that versions before this one kept. */
        fun read(text: String?, old: Long, start: Long): MailCursor {
            val c = text?.let { runCatching { json.decodeFromString<MailCursor>(it) }.getOrNull() } ?: MailCursor()
            val mark = maxOf(c.mark, old)
            // A mailbox that was connected again starts from there.
            return if (mark > c.mark) MailCursor(mark) else if (mark == 0L) MailCursor(start) else c
        }
    }

    /** [ids]: newest first. [complete]: the server gave all of them. [more]: there are more than [LIST]. */
    class Listing(val ids: List<String>, val complete: Boolean = true, val more: Boolean = false)
    /** GONE: deleted in the meantime. STOP: the mailbox cannot be reached any more, so the rest has to wait. BROKE: the same, but this one email may be the reason. */
    enum class Got { CHECKED, GONE, FAILED, BROKE, STOP }
    class End(val next: MailCursor, val checked: Int, val waiting: Int, val givenUp: Int, val skippedOlder: Boolean,
              val interrupted: Boolean = false, val unavailable: Int = 0)

    /** One run. [start]: the time before the server was asked. [listing]: null when it could not be. */
    fun run(start: Long, listing: Listing?, inTime: () -> Boolean, check: (String) -> Got): End {
        if (listing == null) return End(this, 0, pending.size, 0, false, interrupted = true)
        val here = LinkedHashSet(listing.ids); val old = done.toSet()
        val handled = LinkedHashSet<String>(here.filter { it in old })
        // A missing second page says nothing about IDs on that page.
        val failed = fails.filterKeys { !listing.complete || it in here }.toMutableMap()
        var interrupted = !listing.complete
        var checked = 0; var gaveUp = 0; var tried = 0; var disappeared = 0
        for (id in here) {
            if (id in handled) continue
            if (tried >= CHECK || !inTime()) break
            tried++
            when (check(id)) {
                Got.STOP -> { interrupted = true; break }
                Got.CHECKED -> { checked++; handled += id; failed -= id }
                Got.GONE -> { if (id in pending) disappeared++; handled += id; failed -= id }
                Got.BROKE -> { interrupted = true; val n = (failed[id] ?: 0) + 1; if (n >= BROKEN_TRIES) { gaveUp++; handled += id; failed -= id } else failed[id] = n; break }
                Got.FAILED -> { val n = (failed[id] ?: 0) + 1; if (n >= TRIES) { gaveUp++; handled += id; failed -= id } else failed[id] = n }
            }
        }
        val lost = pending.filterNot { it in here }
        val waiting = here.filterNot { it in handled }.toMutableList()
        if (!listing.complete) {
            handled.addAll(done)
            waiting.addAll(lost)
        }
        val finished = waiting.isEmpty() && listing.complete
        val next = MailCursor(if (finished) maxOf(mark, start - SLACK_MS) else mark,
            handled.take(LIST * 2), failed, waiting.take(LIST * 2))
        return End(next, checked, waiting.size, gaveUp, finished && listing.more,
            interrupted || failed.isNotEmpty(), disappeared + if (listing.complete) lost.size else 0)
    }
}
