package app.vigil.security.incident

import app.vigil.security.core.*
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

/**
 * The engine's linking rule, through the same entry point as before attack stories were added. The assertions are
 * unchanged. The only edit is `!!`: `correlate` now returns null for an event that is not a signal (a working note
 * such as "SMS could not be screened"), and a flagged SMS always is one.
 */
class CorrelationTest {
    @Test fun onlyRelatedEventsWithinWindowMerge() = runBlocking {
        suspend fun record(id: Long, minute: Long, source: String, vararg tags: String) =
            IncidentCorrelationEngine.correlate(SecurityEvent(id, minute * 60_000, EventKind.SMS,
                Severity.HIGH, "test", "", source, tags = tags.toList()))!!
        val first = record(1, 100, "Alice", "url:example.test", "category:spam")
        val related = record(2, 102, "HTTPS://example.test/path")
        assertEquals(first.id, related.id)
        assertFalse(related.correlationExplanation.contains("alice"))
        assertNotEquals(first.id, record(3, 103, "Bob", "category:spam").id)
        assertNotEquals(first.id, record(4, 2, "Alice").id)
        assertNotEquals(first.id, record(5, 135, "Alice").id)
    }

    /** The older view of a story stays consistent for the assistant and the Cases list. */
    @Test fun aLoneEventIsRecordedQuietlyAndAnUnrelatedNoteIsNot() = runBlocking {
        val lone = IncidentCorrelationEngine.correlate(SecurityEvent(900, 9_000 * 60_000L, EventKind.CALL, Severity.CRITICAL,
            "Blocked scam-pattern call", "Reported as spam by 41 ShieldLark users", "+12025550190"))!!
        assertEquals(listOf(900L), lone.eventIds)
        assertEquals(IncidentCorrelationEngine.IncidentStatus.OPEN, lone.status)
        assertEquals(Severity.CRITICAL, lone.severity)
        assertEquals(IncidentCorrelationEngine.ConfidenceLevel.LOW, lone.confidence)
        assertEquals(listOf("CALL"), lone.detectionSources)
        assertTrue(lone.recommendedActions.isNotEmpty())
        assertEquals(lone.id, IncidentCorrelationEngine.get(lone.id)!!.id)
        assertTrue(IncidentCorrelationEngine.openIncidents().any { it.id == lone.id })
        assertTrue(IncidentCorrelationEngine.active.value.none { it.id == lone.id })

        assertNull(IncidentCorrelationEngine.correlate(SecurityEvent(901, 9_001 * 60_000L, EventKind.SMS, Severity.LOW, "SMS could not be screened", "timeout", "+12025550190")))
        assertNull("The engine's own alert is never read back in", IncidentCorrelationEngine.correlate(SecurityEvent(902, 9_002 * 60_000L, EventKind.SECURITY, Severity.CRITICAL,
            "Attack in progress: x", "", "+12025550190", tags = listOf("story", "story:${lone.id}"))))

        val resolved = IncidentCorrelationEngine.updateStatus(lone.id, IncidentCorrelationEngine.IncidentStatus.FALSE_POSITIVE, "user")!!
        assertEquals(IncidentCorrelationEngine.IncidentStatus.FALSE_POSITIVE, resolved.status)
        assertTrue(resolved.auditHistory.last().change.startsWith("closed: this was me"))
        assertTrue(IncidentCorrelationEngine.openIncidents().none { it.id == lone.id })
    }

    /** The store written before attack stories: one incident per event, most of them open for ever. */
    @Test fun anOlderStoreKeepsOnlyWhatThePersonDecided() {
        fun incident(id: String, status: String, events: String) = """{"id":"$id","createdAt":1000,"updatedAt":2000,"title":"SMS flagged: Likely scam",
            "summary":"Your parcel is on hold\n• SMS flagged: Likely scam","severity":"HIGH","confidence":"MEDIUM","status":"$status","eventIds":[$events],
            "indicators":["+12025550101","example.test"],"detectionSources":["SMS"],"correlationExplanation":"Single-event incident; awaiting corroborating signals.",
            "recommendedActions":["Review full event timeline"],"actionsPerformed":[],
            "auditHistory":[{"ts":1000,"actor":"system","change":"created from event 11"},{"ts":2000,"actor":"user","change":"status → $status"}],
            "affectedDevice":"local","tags":["urgency"]}"""
        val older = "[" + listOf(incident("inc-aaaaaaaaaaaa", "FALSE_POSITIVE", "11,12"), incident("inc-bbbbbbbbbbbb", "OPEN", "13"),
            incident("inc-cccccccccccc", "RESOLVED", "14")).joinToString(",") + "]"
        val book = IncidentCorrelationEngine.decode(older)
        assertEquals("Open ones are rebuilt from the event log instead", listOf("inc-aaaaaaaaaaaa", "inc-cccccccccccc"), book.stories.map { it.id })
        assertTrue(book.stories.all { it.state == StoryState.CLOSED && it.signals.isEmpty() })
        assertEquals(CloseReason.THIS_WAS_ME, book.stories[0].closeReason)
        assertEquals(CloseReason.RESOLVED, book.stories[1].closeReason)
        assertEquals(listOf(11L, 12L), book.stories[0].eventIds)
        assertEquals("Your parcel is on hold", book.stories[0].summary)

        // Reading history afterwards skips the events the person already ruled on, and takes in the rest.
        val engine = StoryEngine(book)
        fun sms(id: Long) = SignalMapper.fromEvent(id, 5_000 + id, "SMS", 3, "SMS flagged: Likely scam", "", "+1202555%04d".format(id), emptyList())
        assertEquals(1, engine.replay(listOf(sms(11), sms(12), sms(13), sms(14))))
        assertEquals("inc-aaaaaaaaaaaa", engine.storyOfEvent(12)!!.id)
        assertEquals(StoryState.FORMING, engine.storyOfEvent(13)!!.state)

        // The current format reads back as written.
        val now = kotlinx.serialization.json.Json.encodeToString(StoryBook.serializer(), engine.snapshot())
        assertEquals(engine.snapshot(), IncidentCorrelationEngine.decode(now))
    }
}
