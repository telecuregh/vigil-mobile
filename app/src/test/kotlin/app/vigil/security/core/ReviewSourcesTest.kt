package app.vigil.security.core

import app.vigil.security.ml.ScamAnalyzer
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

class ReviewSourcesTest {
    private val time = NewMessages.DAY * 2
    private val event = SecurityEvent(12, time, EventKind.SMS, Severity.INFO,
        "SMS screened: looks normal", "Generated summary", "Example Pay")
    private val message = "Please approve this payment."
    private val incoming = ReviewSms.Incoming(event.source, time - 250, message)

    private suspend fun ReviewSms.lookup(
        e: SecurityEvent = event, enabled: () -> Boolean = { true },
        now: () -> Long = { time + 5_000L }, since: (Long) -> Long = { it - NewMessages.DAY },
        single: (String, Long, Long) -> ReviewSms.Incoming? = { _, _, _ -> incoming }
    ) = read(e, enabled, now, since, single)

    @Test fun quietAndFailedSmsCanUseOneIsolatedInboxRow() = runBlocking<Unit> {
        for (e in listOf(event, event.copy(title = "SMS from saved contact: looks normal"),
            event.copy(title = "SMS appears promotional"),
            event.copy(title = "Look twice at this SMS from Example Pay", tags = listOf(ScamAnalyzer.TAG_TWICE)),
            event.copy(severity = Severity.LOW, title = "SMS could not be screened"))) {
            assertEquals(message, ReviewSms(listOf(e)).lookup(e) { sender, start, end ->
                assertEquals(e.source, sender)
                assertEquals(time - 30_000L, start)
                assertEquals(time + 5_000L, end)
                incoming
            })
        }
    }

    @Test fun unrelatedOrAmbiguousLogRowsNeverOpenTheInbox() = runBlocking<Unit> {
        for (e in listOf(
            event.copy(kind = EventKind.EMAIL), event.copy(kind = EventKind.MESSAGE),
            event.copy(severity = Severity.MEDIUM), event.copy(severity = Severity.HIGH),
            event.copy(source = ""), event.copy(source = "Example Pay "),
            event.copy(title = "Other message"), event.copy(tags = listOf(ScamAnalyzer.TAG_PART)),
            event.copy(tags = listOf(EventLog.TAG_READ_ON_SCREEN)))) {
            assertNull(ReviewSms(listOf(e)).lookup(e) { _, _, _ -> throw AssertionError("unexpected read") })
        }
        for (offset in listOf(-30_000L, 0L, 30_000L)) {
            val second = event.copy(id = 22, ts = time + offset, severity = Severity.HIGH)
            assertNull(ReviewSms(listOf(second, event)).lookup { _, _, _ -> throw AssertionError("ambiguous") })
        }
        val different = event.copy(id = 22, source = "Another sender")
        val sms = ReviewSms(listOf(event, different))
        assertEquals(message, sms.lookup())
        assertFalse(sms.isolated(listOf(different), event))
        assertFalse(sms.isolated(listOf(event, event), event))
        assertFalse(sms.isolated(listOf(event, different.copy(id = event.id)), event))
        assertNull(sms.lookup(event.copy(ts = time + 1)) { _, _, _ -> throw AssertionError("stale") })
    }

    @Test fun absenceAmbiguityAndTruncationNeverReturnGeneratedText() = runBlocking<Unit> {
        val sms = ReviewSms(listOf(event))
        // The provider adapter returns null for zero or multiple rows.
        assertNull(sms.lookup { _, _, _ -> null })
        assertNull(sms.lookup { _, _, _ -> throw SecurityException("revoked") })
        for (row in listOf(
            ReviewSms.Incoming("example pay", time, message),
            ReviewSms.Incoming(event.source, time - 10_001, message),
            ReviewSms.Incoming(event.source, time + 2_001, message),
            ReviewSms.Incoming(event.source, time, "New message"),
            ReviewSms.Incoming(event.source, time, "x".repeat(20_001)),
            ReviewSms.Incoming(event.source, time, "  "))) {
            assertNull(sms.lookup { _, _, _ -> row })
        }
    }

    @Test fun permissionsAndArrivalWindowMustHoldBeforeAndAfterReading() = runBlocking<Unit> {
        val sms = ReviewSms(listOf(event))
        assertNull(sms.lookup(enabled = { false }) { _, _, _ -> throw AssertionError("disabled") })
        assertNull(sms.lookup(since = { time + 1 }) { _, _, _ -> throw AssertionError("prior grant") })
        assertNull(sms.lookup(now = { time - 1 }) { _, _, _ -> throw AssertionError("future") })
        assertNull(sms.lookup(now = { time + NewMessages.DAY + 1 }) { _, _, _ -> throw AssertionError("old") })
        var enabled = true
        assertNull(sms.lookup(enabled = { enabled }) { _, _, _ -> enabled = false; incoming })
        var floor = time - 1_000
        assertNull(sms.lookup(since = { floor }) { _, start, _ ->
            assertEquals(floor, start)
            floor = time - 1
            incoming
        })
        assertNull(sms.lookup(since = { time - 20 }))
        assertNull(sms.lookup(now = { time }) { address, _, _ -> ReviewSms.Incoming(address, time + 1, message) })
    }

    @Test fun boundedMostRecentFirstAndCancellationPropagates() = runBlocking<Unit> {
        val recent = (1..300).map { event.copy(id = 100L + it, ts = time + it, source = "Service $it") }
        val sms = ReviewSms(recent + event)
        assertNull(sms.lookup { _, _, _ -> throw AssertionError("over budget") })
        try {
            sms.lookup(recent.first()) { _, _, _ -> throw CancellationException("stopped") }
            fail("Review cancellation must propagate")
        } catch (_: CancellationException) {
            // WorkManager must be able to stop a review before the next provider read.
        }
    }
}
