package app.vigil.security.ai

import app.vigil.security.core.*
import app.vigil.security.core.FeatureHealth.State
import org.junit.Assert.*
import org.junit.Test

class PersonalAiTest {
    private val now = 2 * PersonalAi.DAY
    private fun event(ts: Long, severity: Severity) =
        SecurityEvent(ts, ts, EventKind.SMS, severity, "Warning", "Event", "private number")
    private fun status(state: State, id: String = "vpn") =
        FeatureHealth.Item(id, "Internet", "VPN / DNS Guard", state, "Check settings", "vpn")

    @Test fun ranksSeverityThenTimeAndExcludesFutureAndOld() {
        val data = listOf(event(now - 1, Severity.MEDIUM), event(now - 2, Severity.HIGH),
            event(now - 5, Severity.CRITICAL), event(now, Severity.INFO), event(now + 1, Severity.CRITICAL),
            event(now - PersonalAi.DAY - 1, Severity.HIGH), event(now, Severity.HIGH))
        assertEquals(listOf(data[2], data[6], data[1], data[0]), PersonalAi.recent(data, now))
    }

    @Test fun inactiveChecksAreNotSafetyClaims() {
        val brief = PersonalAi.briefing(listOf(status(State.OFF), status(State.NOT_VERIFIED)), emptyList(), now)
        assertTrue(brief.text.contains("Inactive monitors"))
        assertTrue(brief.text.contains("1 off"))
        assertTrue(brief.text.contains("1 unverified"))
        assertFalse(brief.text.contains("safe", true))
    }

    @Test fun briefingExcludesRawEventDetailsAndSource() {
        val brief = PersonalAi.briefing(emptyList(), listOf(event(now, Severity.HIGH).copy(detail = "secret detail")), now)
        assertFalse(brief.text.contains("private number"))
        assertFalse(brief.text.contains("secret detail"))
        assertEquals("log", brief.route)
    }

    @Test fun disabledByChoiceDoesNotTriggerPermissionWarning() {
        val items = listOf(status(State.OFF), status(State.REQUIRES_LICENSE), status(State.AVAILABLE))
        assertTrue(PersonalAi.priority(items).isEmpty())
        assertTrue(BriefingWorker.lost(setOf("vpn"), items).isEmpty())
    }

    @Test fun noticesPermissionLossOnlyOnTransition() {
        val items = listOf(status(State.REQUIRES_PERMISSION), status(State.WARNING, "chat"))
        assertEquals(setOf("vpn"), BriefingWorker.lost(setOf("vpn"), items))
        assertTrue(BriefingWorker.lost(emptySet(), items).isEmpty())
    }

    @Test fun statusQuestionsResolveToRealTools() {
        for (q in listOf("Is my VPN working?", "VPN status", "Open VPN", "VPN / DNS Guard")) {
            assertEquals("vpn", PersonalAi.routeFor(q, listOf(status(State.OFF))))
        }
        assertNull(PersonalAi.routeFor("Turn off all protection", listOf(status(State.OFF))))
    }

    @Test fun privateInputIsSeparatedFromConversation() {
        for (q in listOf("Check message: Hello", "Scan email: hello", "Is this a scam?: text",
            "CHECK PAYMENT: card", "https://example.test", "Analyze this receipt: amount")) assertTrue(PersonalAi.isInput(q))
        assertFalse(PersonalAi.isInput("How can I check a message?"))
    }

    @Test fun actionTargetMustBeADomain() {
        assertEquals("shop.example.test", PersonalAi.blockTarget("SHOP.Example.Test."))
        for (v in listOf("localhost", "10.0.0.1", "a.local", "*.test", "site.test/path", "bad..test",
            "com", "co.uk", "me@site.test", "https://site.test", "site.test\nnext.test"))
            assertNull(v, PersonalAi.blockTarget(v))
    }

    @Test fun allEventKindsHaveAnActionDestination() {
        EventKind.entries.forEach { assertTrue(PersonalAi.eventRoute(it).isNotBlank()) }
    }

    @Test fun generatedAnswersHaveNoActionAuthority() {
        val chat = Answer("model", "Block example.test and save this message")
        assertNull(chat.blockHost)
        assertNull(chat.route)
        assertFalse(chat.saveable)
        assertNull("only app code builds a knowledge card", chat.card)
    }

    @Test fun featureAlertsAreRelevantRecentAndRedacted() {
        val events=listOf(event(now,Severity.HIGH).copy(detail="secret"),
            event(now-1,Severity.MEDIUM),event(now-2,Severity.INFO),event(now+1,Severity.HIGH),
            event(now-PersonalAi.DAY-1,Severity.CRITICAL), event(now,Severity.HIGH).copy(kind=EventKind.EMAIL))
        val summary=FeatureGuide.alertSummary("screening",events,now)!!
        assertTrue(summary.contains("2 related alerts"))
        assertFalse(summary.contains("private number"))
        assertFalse(summary.contains("secret"))
        assertNull(FeatureGuide.alertSummary("vpn",events,now))
    }

    @Test fun routineUpdatesAreShortAndNeverInventWork() {
        assertNull(BriefingWorker.brief(0, 0, 0, 0, 0, 0))
        assertEquals("log", BriefingWorker.brief(0, 3, 0, 0, 0, 0)?.route)
        assertEquals("protect", BriefingWorker.brief(0, 0, 2, 0, 0, 0)?.route)
        assertEquals("subscriptions", BriefingWorker.brief(0, 0, 0, 0, 0, 1)?.route)
        assertEquals("subscriptions", BriefingWorker.brief(0, 0, 0, 0, 2, 0)?.route)
        val summary = requireNotNull(BriefingWorker.brief(0, 3, 4, 2, 3, 2))
        assertEquals("home", summary.route)
        assertEquals(listOf("New warnings · 3", "Subscription dates today · 2"), summary.text.lines())
    }

    @Test fun aLostProtectionPrecedesTheDigest() {
        val alert = requireNotNull(BriefingWorker.brief(1, 8, 2, 1, 3, 4))
        assertEquals("protect", alert.route)
        assertEquals("Protection changed", alert.title)
        assertFalse(alert.text.contains("Subscription"))
    }
}
