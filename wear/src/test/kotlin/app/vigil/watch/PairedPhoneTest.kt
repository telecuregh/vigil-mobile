package app.vigil.watch

import org.junit.Assert.*
import org.junit.Test

class PairedPhoneTest {
    private val started = 500L
    private val watch = PendingSos("attempt-2", "phone-A", started)
    private val sent = Reply(true, "Sent to 2 contacts", "sent", watch.request)
    private val waiting = Reply(false, "Retrying", "waiting", watch.request)

    @Test fun offlineOrAmbiguousPhoneNeverFallsBackToAnotherContactList() {
        assertEquals("phone-A", PairedPhone.target("phone-A", linkedSetOf("phone-B", "phone-A")))
        assertEquals("phone-A", PairedPhone.target(null, setOf("phone-A")))
        assertNull(PairedPhone.target("phone-A", setOf("phone-B")))
        assertNull(PairedPhone.target(null, setOf("phone-B", "phone-A")))
        assertNull(PairedPhone.target(null, emptySet()))
    }

    @Test fun oldOrInconsistentRepliesCannotConsumeThisAttempt() {
        val now = started + 10
        val ignored = PendingSos.Result.IGNORE
        assertEquals(ignored, watch.receive("phone-B", sent, now))
        assertEquals(ignored, watch.receive(watch.node, sent.copy(request = "attempt-1"), now))
        assertEquals(ignored, watch.receive(watch.node, sent.copy(request = ""), now))
        assertEquals(ignored, watch.receive(watch.node, sent.copy(ok = false), now))
        assertEquals(ignored, watch.receive(watch.node, sent.copy(state = "failed"), now))
        assertEquals(ignored, watch.receive(watch.node, sent.copy(state = "unknown"), now))
        assertEquals(ignored, watch.receive(watch.node, sent, started - 1))
        assertEquals(ignored, watch.receive(watch.node, sent, started + PendingSos.REPLY_WINDOW + 1))
        assertEquals(PendingSos.Result.FINAL, watch.receive(watch.node, sent, now))
    }

    @Test fun timeoutDoesNotCloseTheLateReplyWindow() {
        assertTrue(PendingSos.message(true, null).startsWith("Waiting"))
        assertEquals(PendingSos.Result.PENDING, watch.receive(watch.node, waiting, started + 25_000L))
        val restored = watch.copy(waiting = true)
        assertEquals(waiting.text, PendingSos.message(true, waiting))
        assertEquals(PendingSos.Result.IGNORE, restored.receive(watch.node, waiting, started + 27_000L))
        assertTrue(PendingSos.message(false, waiting).startsWith("SOS unconfirmed"))
        assertTrue(PendingSos.message(false, null).startsWith("SOS unconfirmed"))
        val late = started + PendingSos.CONFIRMATION_TIMEOUT + 120_000L
        assertEquals(PendingSos.Result.FINAL, restored.receive(watch.node, sent, late))
        assertEquals(sent.text, PendingSos.message(false, sent))
        val failure = Reply(false, "No contacts reached", "failed", watch.request)
        assertEquals(PendingSos.Result.FINAL, restored.receive(watch.node, failure, late))
        assertEquals(failure.text, PendingSos.message(false, failure))
    }

    @Test fun foreignOrDeletedSnapshotCannotOverwriteTheCurrentPhone() {
        assertFalse(PairedPhone.accepts("phone-A", "phone-B"))
        assertFalse(PairedPhone.newer("phone-A", "phone-B", 200, 400, 500))
        assertFalse(PairedPhone.newer("phone-A", "phone-A", 200, 100, 500))
        assertFalse(PairedPhone.newer(null, "phone-A", 200, 200, 500))
        assertTrue(PairedPhone.newer(null, "phone-A", 200, 300, 500))
        assertFalse(PairedPhone.newer(null, "phone-A", 0, 60_501, 500))
        assertTrue(PairedPhone.newer("phone-A", "phone-A", 70_000, 500, 500))
        assertFalse(PairedPhone.newer("phone-A", "phone-A", 510, 499, 500))
    }

    @Test fun delayedAndForeignCallAlertsStayQuiet() {
        assertFalse(PairedPhone.callCurrent("phone-A", "phone-B", 10, 20))
        assertFalse(PairedPhone.callCurrent("phone-A", "phone-A", 10, 90_011))
        assertFalse(PairedPhone.callCurrent("phone-A", "phone-A", 50_000, 20))
        assertTrue(PairedPhone.callCurrent("phone-A", "phone-A", 10, 20))
    }
}
