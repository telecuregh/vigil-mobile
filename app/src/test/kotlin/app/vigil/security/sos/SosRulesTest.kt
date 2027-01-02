package app.vigil.security.sos

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SosRulesTest {
    private val t0 = 1_800_000_000_000L
    private val ann = "+14135550101"; private val bob = "+14135550102"; private val cat = "+14135550103"
    private fun open(vararg to: String, now: Long = t0, place: Boolean = true, may: Boolean = true, can: Boolean = true, source: SosSource = SosSource.FAMILY, watch: String = "", id: Long = now) =
        SosRules.open(id, now, source, "Sam", "I need help \u2014 see my location below.", to.toList(), place, 40, may, can, watch)

    /** The phone: does what SosSender does, with a clock and a radio that can be told what to answer. */
    private inner class Phone(var alert: SosAlert, val pieces: Int = 2) {
        var now = alert.at
        var line = true
        var answer: (String) -> Int = { SosRules.SENT_OK }
        val handed = ArrayList<Triple<Long, String, Boolean>>()
        var parts = emptyList<Long>()
        val texts = ArrayList<String>()

        fun look() {
            alert = SosRules.followUps(SosRules.settle(alert, now), now)
            val due = SosRules.due(alert, now)
            alert = SosRules.rest(alert, due, now)
            for (i in due) {
                val t = alert.texts[i]
                val hold = SosRules.hold(t, alert, now, line, pieces, parts)
                if (hold != null) { set(i, t.copy(nextAt = hold)); continue }
                texts += SosWords.text(alert, t.follow, now)
                val h = SosRules.handed(t, now, pieces, SosRules.fresh(alert.place, now)); set(i, h); parts = parts + List(pieces) { now }
                handed += Triple(now, t.to, t.follow)
                val code = answer(t.to)
                if (code != NONE) for (p in 0 until pieces) alert = SosRules.answered(alert, i, h.tries, p, code, now + 1_000)
            }
        }
        private fun set(i: Int, x: SosSending) { alert = alert.copy(texts = alert.texts.mapIndexed { j, y -> if (i == j) x else y }) }
        fun ready() { alert = alert.copy(texts = alert.texts.map { it.copy(nextAt = now) }) }
        fun run(ms: Long, step: Long = 5_000) { val end = now + ms; while (now < end) { look(); now += step }; look() }
        val result get() = SosRules.result(alert)
    }
    private val NONE = 999

    // ---- QUALITY-1: "sent" is only what Android confirmed, and failures are tried again ----

    @Test fun handedOverIsNotSent() {
        val p = Phone(open(ann, bob)).apply { answer = { NONE }; ready(); look() }
        assertEquals(0, p.result.sent); assertEquals(2, p.result.waiting); assertFalse(p.result.answered)
        assertEquals("Sending your SOS text to 2 contact(s). It is not sent yet.", SosWords.status(p.result))
    }

    @Test fun everyPieceHasToLeave() {
        var a = open(ann).let { it.copy(texts = listOf(SosRules.handed(it.texts[0], t0, 3, false))) }
        a = SosRules.answered(a, 0, 1, 0, -1, t0); a = SosRules.answered(a, 0, 1, 0, -1, t0); a = SosRules.answered(a, 0, 1, 1, -1, t0)
        assertEquals("one piece told twice is still one", 0, SosRules.result(a).sent)
        assertEquals(1, SosRules.result(SosRules.answered(a, 0, 1, 2, -1, t0)).sent)
        val lost = SosRules.answered(a, 0, 1, 2, 1, t0)
        assertEquals(TextState.WAITING, lost.texts[0].state)
        assertEquals("the other pieces of a lost try change nothing", lost, SosRules.answered(lost, 0, 1, 1, 1, t0 + 9))
    }

    @Test fun airplaneModeThenSignalSendsEveryTextAndSaysSo() {
        val p = Phone(open(ann, bob, cat, place = false)).apply { line = false; answer = { 2 }; ready() }
        p.run(9 * 60_000L)
        assertEquals(0, p.result.sent)
        assertTrue(SosWords.status(p.result), SosWords.status(p.result).startsWith("NOT sent yet. Airplane mode is on"))
        assertTrue("the person hears about it", SosWords.loud(p.result))
        p.line = true; p.answer = { -1 }
        p.run(2 * 60_000L)
        assertEquals(3, p.result.sent); assertTrue(p.result.over)
        assertEquals("SOS text sent", SosWords.title(p.result))
        assertFalse(SosWords.loud(p.result))
    }

    @Test fun inADeadZoneOneTextTestsTheLineAndAndroidsLimitIsNotReached() {
        val p = Phone(open(ann, bob, cat, place = false), pieces = 3).apply { answer = { 4 }; ready() }   // Vigil is not told that there is no signal
        p.run(25 * 60_000L)
        assertTrue("${p.parts.size} pieces", p.parts.size <= SosRules.PARTS)
        assertTrue("keeps trying", p.handed.last().first > t0 + 10 * 60_000L)
        p.answer = { -1 }; p.run(12 * 60_000L)
        assertEquals("signal came back", 3, p.result.sent)
    }

    @Test fun withNoLineItStillTriesNowAndThen() {
        val p = Phone(open(ann, place = false)).apply { line = false; answer = { 4 }; ready() }   // Wi-Fi calling may work without a line
        p.run(60 * 60_000L)
        assertTrue("${p.handed.size}", p.handed.size in 3..6)
        assertEquals("the first try never waits for a line", t0, p.handed.first().first)
    }

    @Test fun noAnswerMeansTryAgainAndALateYesStillCounts() {
        val p = Phone(open(ann, place = false)).apply { answer = { NONE }; ready(); look() }
        p.now += SosRules.ANSWER; p.look()
        assertEquals(2, p.handed.size)
        var a = SosRules.answered(p.alert, 0, 1, 0, -1, p.now); a = SosRules.answered(a, 0, 1, 1, -1, p.now)
        assertEquals("the first try did leave", 1, SosRules.result(a).sent)
    }

    @Test fun aPhoneThatNeverAnswersDoesNotSendDozensOfCopies() {
        val p = Phone(open("+14135550101")).apply { answer = { NONE } }
        p.ready(); p.run(3 * 60 * 60_000L)
        assertTrue("tries: ${p.alert.texts[0].tries}", p.alert.texts[0].tries in 2..8)
        assertEquals(TextState.FAILED, p.alert.texts[0].state)
    }

    @Test fun afterTwoHoursItGivesUpLoudly() {
        val p = Phone(open(ann, place = false)).apply { answer = { 4 }; ready() }
        p.run(SosRules.GOOD_FOR + 60_000L, 30_000)
        assertEquals(1, p.result.failed); assertTrue(p.result.over)
        assertEquals("NO ONE was texted. There is no phone signal. If you are in danger, call your local emergency number.", SosWords.status(p.result))
        assertTrue(SosWords.loud(p.result)); assertNull(SosRules.nextAt(p.alert))
    }

    @Test fun aNumberThatCanNeverWorkIsNotTriedForHours() {
        val p = Phone(open(ann, "12", bob, place = false)).apply { answer = { if (it == bob) 6 else -1 }; ready(); run(60_000) }
        assertEquals(1, p.result.sent); assertEquals(2, p.result.failed); assertTrue(p.result.over)
        assertEquals("SOS text sent to some contacts", SosWords.title(p.result))
        assertTrue(SosWords.status(p.result), "Not sent: 2." in SosWords.status(p.result))
    }

    @Test fun onlyAFewAnswersAreFinal() {
        for (c in listOf(1, 2, 4, 5, 9, 10, 16, 17, 32, 100, 101, 116, 120, 124, 12345)) assertFalse("$c", SosRules.forGood(c))
        for (c in listOf(6, 7, 8, 14)) assertTrue("$c", SosRules.forGood(c))
        assertEquals(listOf(15_000L, 30_000L, 60_000L, 120_000L, 300_000L, 300_000L), (1..6).map(SosRules::pause))
    }

    @Test fun nobodyToTextIsSaidPlainly() {
        for (a in listOf(open(), open(ann, may = false), open(ann, can = false))) {
            val r = SosRules.result(a)
            assertTrue(r.answered && r.over); assertTrue(SosWords.loud(r))
            assertEquals("failed", SosWords.wire(r)); assertEquals("SOS text NOT sent", SosWords.title(r))
            assertTrue(SosWords.status(r), SosWords.status(r).startsWith("NO ONE was texted. "))
            assertNull(SosRules.nextAt(a))
        }
        assertTrue("There is no emergency contact." in SosWords.status(SosRules.result(open())))
        assertTrue("ShieldLark may not send texts." in SosWords.status(SosRules.result(open(ann, may = false))))
    }

    @Test fun onePersonSavedTwiceGetsOneText() = assertEquals(1, open("+1 (413) 555-0101", "413-555-0101").texts.size)

    @Test fun theTextsGoEvenIfVigilIsClosedWhileItLooksForThePlace() {
        val kept = Json.decodeFromString<SosBook>(Json.encodeToString(SosBook(listOf(open(ann)), listOf(t0)))).alerts.single()
        assertNotNull(SosRules.nextAt(kept))
        val p = Phone(kept).apply { now = t0 + 40 * 60_000L; look() }
        assertEquals(1, p.result.sent)
        assertTrue(p.texts.single(), Regex("This alert is from .* The phone could not send it sooner\\.").containsMatchIn(p.texts.single()))
    }

    @Test fun aRestartInTheMiddleOfATryLosesNothing() {
        val p = Phone(open(ann, place = false)).apply { answer = { 4 }; ready(); run(60_000) }
        val again = Json.decodeFromString<SosAlert>(Json.encodeToString(p.alert))
        assertEquals(p.alert, again)
        assertEquals(1, Phone(again).apply { now = t0 + 10 * 60_000L; look() }.result.sent)
    }

    // ---- ANDROID-2: a new call for help while an SOS is active ----

    @Test fun aNewCallForHelpDuringAnSosTextsAgain() {
        fun last(at: Long, sent: Int, waiting: Int = 0) = SosResult(1, SosSource.WATCH, at, 2, sent, waiting, 2 - sent - waiting, 0, true, null)
        assertEquals(SosRules.Trigger.START, SosRules.onTrigger(false, last(t0, 2), t0 + 1))
        assertEquals("a crash an hour later", SosRules.Trigger.AGAIN, SosRules.onTrigger(true, last(t0, 2), t0 + 3_600_000L))
        assertEquals("two taps on the watch", SosRules.Trigger.TOO_SOON, SosRules.onTrigger(true, last(t0, 2), t0 + 5_000))
        assertEquals("still on its way", SosRules.Trigger.TOO_SOON, SosRules.onTrigger(true, last(t0, 0, 2), t0 + 5_000))
        assertEquals("nobody was reached, so at once", SosRules.Trigger.AGAIN, SosRules.onTrigger(true, last(t0, 0), t0 + 5_000))
        assertEquals("nothing known", SosRules.Trigger.AGAIN, SosRules.onTrigger(true, null, t0))
        assertEquals("the clock was set back", SosRules.Trigger.AGAIN, SosRules.onTrigger(true, last(t0, 2), t0 - 5_000))
    }

    @Test fun anSosEndsByItself() {
        assertFalse(SosRules.ranOut(t0, t0 + SosRules.SOS_LASTS - 1)); assertTrue(SosRules.ranOut(t0, t0 + SosRules.SOS_LASTS))
        assertFalse(SosRules.ranOut(t0, t0 - 3_600_000L)); assertFalse(SosRules.ranOut(0, t0))
    }

    @Test fun aNewerAlertReplacesATextThatNeverLeft() {
        val old = open(ann, bob, place = false)
        val new = open(ann, now = t0 + 90_000)
        assertEquals(listOf(TextState.STOPPED, TextState.WAITING), SosRules.replaceOlder(old, new, t0 + 90_000).texts.map { it.state })
        assertEquals("nothing goes when the new one can't text", old, SosRules.replaceOlder(old, open(ann, may = false), t0))
        assertEquals("another kind of alert", old, SosRules.replaceOlder(old, open(ann, source = SosSource.STRANGER), t0))
    }

    @Test fun endingItStopsWhatHasNotLeft() {
        val p = Phone(open(ann, bob)).apply { answer = { if (it == ann) -1 else 4 }; ready(); look() }
        p.alert = SosRules.stop(p.alert, p.now)
        p.alert = SosRules.withPlace(p.alert, SosPlace(42.1, -72.5, p.now))
        val before = p.handed.size
        p.run(20 * 60_000L)
        assertEquals(before, p.handed.size); assertTrue(p.result.over); assertFalse(SosRules.searching(p.alert, p.now))
    }

    // ---- ANDROID-3: the watch ----

    @Test fun theWatchHearsSentOnlyWhenATextLeft() {
        fun wire(vararg to: String, may: Boolean = true, code: Int) = Phone(open(*to, may = may)).apply { answer = { code }; ready(); look() }.result.let { SosWords.wire(it) to (it.sent > 0) }
        assertEquals("sent" to true, wire(ann, bob, code = -1))
        assertEquals("waiting" to false, wire(ann, bob, code = 4))
        assertEquals("waiting" to false, wire(ann, code = NONE))
        assertEquals("failed" to false, wire(code = -1))
        assertEquals("failed" to false, wire(ann, may = false, code = -1))
    }

    @Test fun theWatchShowsWholeSentences() {   // it cuts at 200 letters
        val why = SosProblem.entries
        for (w in why + null) for (sent in 0..2) for (waiting in 0..(2 - sent)) for (first in listOf(true, false)) {
            val r = SosResult(1, SosSource.WATCH, t0, 2, sent, waiting, 2 - sent - waiting, 0, first, w)
            assertTrue(SosWords.status(r), SosWords.status(r).length <= 200)
            assertFalse(SosWords.status(r), "  " in SosWords.status(r))
            if (sent == 0) assertFalse(SosWords.status(r), "SOS text sent" in SosWords.status(r))
        }
    }

    // ---- QUALITY-3: the age of the place, and one later text ----

    @Test fun anOldPlaceIsNeverCalledTheCurrentOne() {
        val a = open(ann).copy(place = SosPlace(42.10151, -72.58982, t0 - 14 * 60_000L))
        val text = SosWords.text(a, false, t0)
        assertTrue(text, "My last known location, from 14 min ago: https://maps.google.com/?q=42.10151,-72.58982" in text)
        assertFalse(text, "My location: " in text)
        assertTrue("the age grows while the text waits", "from 44 min ago" in SosWords.text(a, false, t0 + 30 * 60_000L))
        assertTrue("My location: https" in SosWords.text(a.copy(place = SosPlace(42.1, -72.5, t0 - 30_000)), false, t0))
        assertEquals(listOf("1 min", "59 min", "3 h", "2 days"), listOf(0L, 59L * 60_000, 3L * 3_600_000 + 5, 50L * 3_600_000).map(SosWords::age))
    }

    @Test fun oneMoreTextWhenAFreshPlaceComes() {
        val p = Phone(open(ann, bob).copy(place = SosPlace(1.0, 1.0, t0 - 3_600_000L))).apply { ready(); look() }
        assertTrue(SosRules.searching(p.alert, p.now))
        p.now += 90_000
        p.alert = SosRules.withPlace(p.alert, SosPlace(42.1, -72.5, p.now)); p.run(60_000)
        p.alert = SosRules.withPlace(p.alert, SosPlace(42.2, -72.6, p.now)); p.run(60_000)
        assertEquals("one each, no more", listOf(ann, bob), p.handed.filter { it.third }.map { it.second })
        assertTrue(p.texts.last(), "Update to the emergency text" in p.texts.last() && "My location: https" in p.texts.last())
        assertFalse(SosRules.searching(p.alert, p.now))
        assertEquals("the later text does not change the count", 2, p.result.total)
    }

    @Test fun noSecondTextWhenTheFirstHadTheRightPlace() {
        val p = Phone(open(ann).copy(place = SosPlace(42.1, -72.5, t0))).apply { ready(); look() }
        p.now += 60_000; p.alert = SosRules.withPlace(p.alert, SosPlace(42.2, -72.6, p.now)); p.run(120_000)
        assertEquals(1, p.handed.size)
    }

    @Test fun aTextStillWaitingTakesTheFreshPlaceItself() {
        val p = Phone(open(ann)).apply { answer = { 4 }; ready(); look() }
        assertTrue("My location is not known yet." in p.texts.single())
        p.now += 60_000; p.alert = SosRules.withPlace(p.alert, SosPlace(42.1, -72.5, p.now)); p.answer = { -1 }; p.run(60_000)
        assertEquals(2, p.handed.size); assertTrue("My location: https" in p.texts.last())
    }

    @Test fun anOlderPlaceNeverReplacesANewerOne() {
        val a = open(ann).copy(place = SosPlace(1.0, 1.0, t0))
        assertEquals(a, SosRules.withPlace(a, SosPlace(2.0, 2.0, t0 - 1)))
        assertEquals(3L, SosRules.best(listOf(null, SosPlace(1.0, 1.0, 2), SosPlace(1.0, 1.0, 3)))!!.at)
    }

    @Test fun theTextFitsTheShortAlphabet() {
        val text = SosWords.text(open(ann).copy(place = SosPlace(42.1, -72.5, t0)), false, t0)
        assertTrue(text, text.all { it.code < 128 })
        assertTrue("${text.length}", text.length <= 306)   // two pieces
        assertTrue(text, text.startsWith("EMERGENCY SOS from Sam, sent by ShieldLark.\nI need help - see my location below."))
        assertTrue("no promise of a place that is not there", "I need help." in SosWords.text(open(ann, place = false), false, t0))
        assertEquals("ni\u00F1o", SosWords.plain("ni\u00F1o"))
    }

    @Test fun oldAlertsAreForgotten() {
        val b = SosBook(listOf(Phone(open(ann, place = false)).apply { ready(); look() }.alert, open(bob, now = t0 + 1)), listOf(t0))
        assertEquals(2, SosRules.keep(b, t0 + 60_000).alerts.size)
        assertEquals("one that still waits stays", listOf(bob), SosRules.keep(b, t0 + 25 * 3_600_000L).alerts.map { it.texts[0].to })
        assertTrue(SosRules.keep(b, t0 + 3_600_000L).parts.isEmpty())
    }
}
