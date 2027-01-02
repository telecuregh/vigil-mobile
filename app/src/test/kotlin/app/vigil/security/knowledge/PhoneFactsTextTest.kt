package app.vigil.security.knowledge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Answers about this phone are built only from what the engines recorded, and never say "safe". */
class PhoneFactsTextTest {
    private val now = 100 * PhoneFactsText.DAY
    private val time = { ms: Long -> "T" + (now - ms) / 60_000 }
    private fun event(agoMinutes: Long, kind: String = "SMS", level: Int = 3, title: String = "SMS flagged", detail: String = "", source: String = "+15550100", tags: List<String> = emptyList()) =
        FactEvent(now - agoMinutes * 60_000, kind, level, title, detail, source, tags)

    @Test fun noAttackIsSaidPlainlyAndIsNotASafetyClaim() {
        val a = PhoneFactsText.attack(emptyList(), 0, time)
        assertTrue(a.text.startsWith("ShieldLark does not see an attack in progress."))
        assertTrue(a.text.contains("No separate warnings were recorded in the last 24 hours either."))
        assertTrue(a.text.contains("protection gaps"))
        assertFalse(a.text.contains("you are safe", true) || a.text.contains("phone is safe", true))
        assertEquals("incidents", a.route)
        assertFalse(a.saveable)
        assertTrue(PhoneFactsText.attack(emptyList(), 1, time).text.contains("1 separate warning was recorded"))
        assertTrue(PhoneFactsText.attack(emptyList(), 3, time).text.contains("3 separate warnings were recorded"))
    }

    @Test fun attackStoriesQuoteTheEnginesFindings() {
        val stories = listOf(
            StoryFact("Texts and a call from +15550100", 3, now - 60_000, 3, listOf("SMS", "CALL", "SMS"), "Same number: +15550100", "Do not call back"),
            StoryFact("New accessibility service after a bank call", 4, now - 120_000, 2, listOf("SECURITY"), "Same app: com.remote.help", "Remove the app"),
        )
        val a = PhoneFactsText.attack(stories, 5, time)
        assertTrue(a.text.startsWith("ShieldLark sees 2 possible attacks in progress."))
        assertTrue("the most severe first", a.text.indexOf("Critical · New accessibility service") < a.text.indexOf("High risk · Texts and a call"))
        assertTrue(a.text.contains("3 linked warnings · last one T1 · from SMS, CALL"))
        assertTrue(a.text.contains("Same number: +15550100"))
        assertTrue(a.text.contains("Do first: Remove the app"))
        assertTrue(a.text.contains("not proof"))
        assertTrue(a.saveable)
        assertTrue(PhoneFactsText.attack(stories.take(1), 0, time).text.startsWith("ShieldLark sees 1 possible attack in progress."))
        val many = PhoneFactsText.attack(List(5) { stories[0].copy(title = "Story $it") }, 0, time)
        assertTrue(many.text.contains("2 more in Attack stories."))
    }

    @Test fun changesComeFromTheBaselineOrItsRecordedEvents() {
        val none = PhoneFactsText.changes(null, emptyList(), now, time)
        assertTrue(none.text.startsWith("ShieldLark has not recorded any change"))
        assertEquals("baseline", none.route)
        assertFalse(none.saveable)

        val events = listOf(
            event(30, kind = "SECURITY", title = "New accessibility service: Quick Support", tags = listOf("drift", "drift:accessibility", "drift:added", "package:com.quick.support"), source = "com.quick.support"),
            event(8 * 24 * 60, kind = "SECURITY", title = "Old change", tags = listOf("drift")),
            event(10, kind = "SMS", title = "Not a change"),
        )
        val fromEvents = PhoneFactsText.changes(null, events, now, time)
        assertTrue(fromEvents.text.startsWith("1 change needs a look:"))
        assertTrue(fromEvents.text.contains("• T30 · High risk · New accessibility service: Quick Support"))
        assertFalse(fromEvents.text.contains("Old change") || fromEvents.text.contains("Not a change"))
        assertTrue(fromEvents.text.contains("This was me"))
        assertTrue(fromEvents.saveable)

        val view = BaselineView(learning = true, changes = listOf("Dec 20 · New device admin app: Helper", "Dec 19 · Default SMS app changed"), checkedAt = now - 60_000)
        val fromBaseline = PhoneFactsText.changes(view, events, now, time)
        assertTrue(fromBaseline.text.startsWith("ShieldLark is still learning what is normal"))
        assertTrue(fromBaseline.text.contains("2 changes need a look:"))
        assertTrue(fromBaseline.text.contains("• Dec 20 · New device admin app: Helper"))
        assertTrue(fromBaseline.text.contains("Last compared T1."))
        assertTrue("the engine's own list is used instead of the events", !fromBaseline.text.contains("Quick Support"))
        val clean = PhoneFactsText.changes(BaselineView(false, emptyList(), now), emptyList(), now, time)
        assertTrue(clean.text.startsWith("ShieldLark found no open change on this phone."))
    }

    @Test fun moneyRequestsListWhoAskedAndWhen() {
        val nothing = PhoneFactsText.money(emptyList(), now, time)
        assertTrue(nothing.text.startsWith("ShieldLark has not recorded anyone asking you for money in the last 14 days."))
        assertTrue(nothing.text.contains("Check payment:"))
        assertEquals("payment", nothing.route)

        val events = listOf(
            event(60, kind = "SECURITY", title = "A contact says their number changed and asks for money", source = "+233241234567", tags = listOf("payee", "payee:number_change", "phone:233241234567")),
            event(120, kind = "SECURITY", level = 2, title = "Payment instruction from unknown sender", source = "+15550111", tags = listOf("payment", "payment_instruction")),
            event(90, kind = "SECURITY", level = 0, title = "You confirmed this payee", source = "+15550122", tags = listOf("payee", "payee:verified")),
            event(30, kind = "SMS", title = "SMS flagged: asks for gift cards", detail = "buy 3 gift cards and send the codes", source = "+15550100"),
            event(20, kind = "SMS", level = 3, title = "SMS flagged: risky link", detail = "your parcel is waiting", source = "+15550133"),
            event(10, kind = "SMS", level = 0, title = "SMS screened: looks normal", detail = "please pay me back for lunch", source = "Mum"),
            event(20 * 24 * 60, kind = "SECURITY", title = "Old request", source = "+15550144", tags = listOf("payee")),
        )
        val a = PhoneFactsText.money(events, now, time)
        assertTrue(a.text, a.text.startsWith("In the last 14 days ShieldLark recorded 3 requests for money from 3 senders."))
        assertTrue(a.text.contains("• T60 · +233241234567 · High risk · A contact says their number changed"))
        assertTrue(a.text.contains("• T120 · +15550111 · Suspicious · Payment instruction"))
        assertTrue(a.text.contains("Flagged messages that mention a payment"))
        assertTrue(a.text.contains("• T30 · +15550100 · High risk · SMS flagged: asks for gift cards"))
        for (absent in listOf("You confirmed this payee", "risky link", "looks normal", "Old request", "Mum")) assertFalse(absent, a.text.contains(absent))
        assertTrue(a.text.contains("call them on a number you already had"))
        assertTrue(a.saveable)
        assertFalse("the message text itself is not repeated", a.text.contains("send the codes"))
    }

    @Test fun aNumberWithNoWarningIsNeverCalledSafe() {
        val a = PhoneFactsText.number("+12025550143", 0, emptyList(), inContacts = false, blocked = false, intel = null, events = emptyList(), now = now, time = time)
        assertTrue(a.text.contains("No local warnings."))
        assertTrue(a.text.contains("Caller ID can be spoofed."))
        assertFalse(a.text.contains("is safe.") || a.text.contains("number is safe to"))
        assertEquals("callerid", a.route)
        assertFalse(a.saveable)
        val contact = PhoneFactsText.number("+12025550143", 0, emptyList(), inContacts = true, blocked = false, intel = null, events = emptyList(), now = now, time = time)
        assertTrue(contact.text.contains("Saved contact"))
    }

    @Test fun nameFirstAndNoUnqualifiedAllClear() {
        val saved = PhoneFactsText.number("+12025550143", 0, listOf("Saved contact"), true, false, null,
            emptyList(), now, time, "Alex", "Saved contact")
        assertEquals("Alex · Saved contact", saved.text.lines().first())
        assertEquals(3, saved.text.lines().size)
        val warned = PhoneFactsText.number("+12025550143", 0, emptyList(), false, false, null,
            emptyList(), now, time, "Office", "Carrier name", reported = true)
        assertTrue(warned.text.contains("Possible spam"))
        assertFalse(warned.text.contains("No local warnings"))
    }

    @Test fun aFlaggedNumberShowsTheRiskAndLatestEvidence() {
        val events = listOf(
            event(60, title = "SMS flagged: asks for a code", source = "+1 (202) 555-0143"),
            event(600, kind = "CALL", level = 2, title = "Check this call", source = "2025550143"),
            event(30, kind = "SECURITY", title = "Number change claim", source = "Mum", tags = listOf("payee", "phone:12025550143")),
            event(10, title = "Another sender", source = "+12025550199"),
            event(5, level = 0, title = "Screened: looks normal", source = "+12025550143"),
            event(100 * 24 * 60, title = "Too old", source = "+12025550143"),
        )
        val a = PhoneFactsText.number("+12025550143", 3, listOf("Reported as a scam number", "Reported as a scam number"), inContacts = false, blocked = false,
            intel = "listed as malicious (source: vigil-reports)", events = events, now = now, time = time)
        assertTrue(a.text.contains("High risk"))
        assertEquals("reasons are not repeated", 1, Regex("Reported as a scam number").findAll(a.text).count())
        assertTrue(a.text.contains("listed as malicious (source: vigil-reports)"))
        assertTrue(a.text, a.text.contains("3 flagged · T30 · Number change claim"))
        assertTrue(a.text.contains("Do not call back, pay or share codes."))
        assertTrue(a.saveable)
        val blocked = PhoneFactsText.number("+12025550143", 0, emptyList(), false, blocked = true, intel = null, events = emptyList(), now = now, time = time)
        assertTrue(blocked.text.contains("Blocked"))
        val historyOnly = PhoneFactsText.number("+12025550143", 0, emptyList(), false, false, null, events, now, time)
        assertTrue(historyOnly.text.contains("Previous warnings"))
    }

    @Test fun numbersAreComparedByTheirLastDigits() {
        assertTrue(PhoneFactsText.about(event(1, source = "+1 (202) 555-0143"), "12025550143"))
        assertTrue(PhoneFactsText.about(event(1, source = "2025550143"), "12025550143"))
        assertTrue(PhoneFactsText.about(event(1, source = "Mum", tags = listOf("phone:+12025550143")), "2025550143"))
        assertFalse(PhoneFactsText.about(event(1, source = "+12025550144"), "12025550143"))
        assertFalse("a sender name with digits is not a number", PhoneFactsText.about(event(1, source = "BANK-2025550143"), "12025550143"))
        assertFalse(PhoneFactsText.about(event(1, source = "12345"), "12345"))
    }

    @Test fun withoutANumberTheAssistantAsksForOne() {
        val a = PhoneFactsText.numberNeeded()
        assertEquals("Which number should I check?", a.text)
    }

    @Test fun levelsUsePlainWords() {
        assertEquals(listOf("Info", "Low", "Suspicious", "High risk", "Critical"), (0..4).map(PhoneFactsText::level))
        assertEquals("Critical", PhoneFactsText.level(9))
        assertEquals("Info", PhoneFactsText.level(-1))
    }
}
