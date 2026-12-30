package app.vigil.security.ai

import app.vigil.security.core.*
import org.junit.Assert.*
import org.junit.Test

class PhoneActivityTest {
    private val now = 8_000_000L
    private val event = SecurityEvent(1,now-120000,EventKind.EMAIL,Severity.HIGH,
        "Secret subject","private body","private sender")

    @Test fun conversationalActivityQuestionsOnly() {
        for (q in listOf("Hey Vigil, what's happening on my phone?", "What is going on in my phone right now?",
            "Is something happening on my phone?", "Any new threats on my phone?", "What happened to my phone?"))
            assertTrue(q,PhoneActivity.requested(q))
        for (q in listOf("What is happening in my life?", "My email says what is happening on my phone",
            "What's happening on my phone and call my bank", "What happened to my phone?\nSend it"))
            assertFalse(q,PhoneActivity.requested(q))
    }
    @Test fun noDataIsNotASafetyVerdict() {
        assertTrue(PhoneActivity.summary(null,now).contains("couldn't"))
        assertTrue(PhoneActivity.summary(listOf(event.copy(ts=now+10),event.copy(ts=1)),now).contains("no saved activity"))
        assertTrue(PhoneActivity.summary(listOf(event.copy(severity=Severity.INFO)),now).contains("No warnings recorded"))
    }
    @Test fun latestWarningDoesNotLeakContent() {
        val line=PhoneActivity.summary(listOf(event,event.copy(ts=now-30000,tags=listOf(EventLog.TAG_READ_ON_SCREEN)),
            event.copy(ts=now,severity=Severity.INFO)),now)
        assertTrue(line.contains("2 warnings"))
        assertTrue(line.contains("screen check"))
        assertTrue(line.contains("less than a minute"))
        assertFalse(line.contains("private"))
        assertFalse(line.contains("Secret"))
    }
}
