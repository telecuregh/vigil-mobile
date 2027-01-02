package app.vigil.security.enterprise

import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.SecurityEvent
import app.vigil.security.core.Severity
import org.junit.Assert.*
import org.junit.Test

class SyncDeliveryTest {
    @Test fun restoredNoticesTakePriorityOverNewerReceipts() {
        val previous = (501L..600L).toList()
        val kept = SyncDelivery.retainReceipts(previous, listOf(21L, 21L, 501L, 24L))
        assertEquals(100, kept.size)
        assertTrue(kept.containsAll(listOf("21", "501", "24", "600")))
        assertFalse("502" in kept)
        assertEquals(kept, SyncDelivery.retainReceipts(kept.map(String::toLong), listOf(21L, 501L, 24L)))
    }

    @Test fun onlySuccessfullyHandledIdsAreAdded() {
        val previous = listOf(30L, 31L)
        assertEquals(setOf("30", "31"), SyncDelivery.retainReceipts(previous, emptyList()))
        assertEquals(setOf("30", "31", "2"), SyncDelivery.retainReceipts(previous, listOf(2L)))
    }

    private fun event(id: Long, at: Long = 10, kind: EventKind = EventKind.LINK, screen: Boolean = false) =
        SecurityEvent(id, at, kind, Severity.HIGH, "Fixture", "", tags = if (screen) listOf(EventLog.TAG_READ_ON_SCREEN) else emptyList())

    @Test fun routesAllKindsButNeverScreenContentEvenOnRetry() {
        val rows = EventKind.entries.mapIndexed { index, kind -> event(index.toLong() + 1, kind = kind) } +
            event(100L, kind = EventKind.MESSAGE, screen = true)
        val initial = SyncDelivery.page(rows, 0L, Long.MAX_VALUE, null)
        assertEquals(EventKind.entries.toList(), initial.map { it.kind })
        val retry = SyncDelivery.page(rows, 0L, Long.MAX_VALUE, rows.map { it.id }.toSet())
        assertEquals(initial, retry)
    }

    @Test fun sameMillisecondAcrossPagesDoesNotDropOrResendRows() {
        val rows = (1L..225L).map { event(it) }.reversed()
        val delivered = mutableListOf<Long>()
        var since = 0L
        var lastId = Long.MAX_VALUE
        for (expected in listOf(101, 101, 25, 0)) {
            val page = SyncDelivery.page(rows, since, lastId, null)
            assertEquals(expected, page.size)
            val sent = page.take(100)
            delivered += sent.map { it.id }
            sent.lastOrNull()?.let { since = it.ts; lastId = it.id }
        }
        assertEquals((1L..225L).toList(), delivered)
    }

    @Test fun retryUsesPendingIdsOnlyWhenNewEventsArrive() {
        val initial = listOf(event(1, 12), event(3, 11), event(2, 11))
        val page = SyncDelivery.page(initial, 11, 1, null)
        assertEquals(listOf(2L, 3L, 1L), page.map { it.id })
        val retry = SyncDelivery.page(initial + event(4, 13), 11, 1, page.map { it.id }.toSet())
        assertEquals(page, retry)
        assertEquals(listOf(4L), SyncDelivery.page(initial + event(4, 13), 12, 1, null).map { it.id })
    }
}
