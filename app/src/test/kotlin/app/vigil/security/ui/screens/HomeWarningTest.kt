package app.vigil.security.ui.screens

import app.vigil.security.core.*
import app.vigil.security.incident.*
import org.junit.Assert.*
import org.junit.Test

class HomeWarningTest {
    private val sms = SecurityEvent(7, 1, EventKind.SMS, Severity.HIGH,
        "private-title", "private-body", "private-source", tags = listOf("reason:code"))
    private val call = sms.copy(id = 8, kind = EventKind.CALL, tags = listOf("Caller ID failed verification"))

    @Test fun channelsAndReasonsComeFromEvidenceOnly() {
        assertEquals("Suspicious code request", homeWarning(sms).heading)
        assertEquals("SMS warning", homeWarning(sms).channel)
        assertEquals("Check the payment request", homeWarning(sms.copy(tags = listOf("reason:reroute"))).heading)
        assertEquals("Caller ID failed verification", homeWarning(call).heading)
        assertEquals("Possible family impersonation",
            homeWarning(call.copy(tags = listOf("call-words", "impersonation"))).heading)
        assertEquals(WarningBasis.CALL.label, homeWarning(call.copy(tags = listOf("VoIP"))).heading)
        assertEquals(WarningBasis.AUTH.label, homeWarning(sms.copy(kind = EventKind.EMAIL,
            warningBasis = WarningBasis.AUTH, tags = emptyList())).heading)
        assertEquals(WarningBasis.MESSAGE.label, homeWarning(sms.copy(tags = listOf("code-flood"))).heading)
    }

    @Test fun previewsNeverEchoPrivateStrings() {
        for (kind in EventKind.entries) {
            val warning = homeWarning(sms.copy(kind = kind, tags = listOf("private-tag")))
            assertFalse(warning.toString().contains("private-"))
        }
    }

    @Test fun timelineRequiresTwoDistinctCurrentSignals() {
        val a = Signal(7, 1, SignalType.OTHER_ALERT, Strength.PROOF)
        val b = a.copy(eventId = 8)
        val story = Story("7", state = StoryState.ACTIVE, firstTs = 1, lastTs = 2, changedAt = 2,
            title = "", signals = listOf(a, b))
        fun linked(s: Story) = linkedWarnings(listOf(s), listOf(sms, call))
        assertTrue(linked(story))
        assertFalse(linked(story.copy(muted = true)))
        assertFalse(linked(story.copy(clearedEventIds = listOf(7L))))
        assertFalse(linked(story.copy(signals = listOf(a, a))))
        assertFalse(linkedWarnings(listOf(story), listOf(sms)))
    }
}
