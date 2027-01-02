package app.vigil.watch

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class WatchLogicTest {
    private fun alert(
        enabled: Boolean = true, premium: Boolean = true, knowsPhone: Boolean = true, nearby: Boolean = false,
        charging: Boolean = false, now: Long = 10_000L, snoozedUntil: Long = 0L, alerted: Boolean = false,
    ) = LeftBehindRule.shouldAlert(enabled, premium, knowsPhone, nearby, charging, now, snoozedUntil, alerted)

    @Test fun buzzesWhenThePhoneIsLeftBehind() = assertTrue(alert())

    @Test fun staysQuietOtherwise() {
        assertFalse("phone in Bluetooth reach", alert(nearby = true))
        assertFalse("turned off", alert(enabled = false))
        assertFalse("not on Premium", alert(premium = false))
        assertFalse("no phone with ShieldLark was ever paired", alert(knowsPhone = false))
        assertFalse("watch on the charger", alert(charging = true))
        assertFalse("snoozed", alert(now = 10_000L, snoozedUntil = 20_000L))
        assertFalse("already buzzed for this separation", alert(alerted = true))
        assertTrue("snooze over", alert(now = 30_000L, snoozedUntil = 20_000L))
    }

    @Test fun readsThePhonesState() {
        val s = WatchState.parse("""{"premium":true,"score":82,"threats7d":2,"alertTitle":"Suspicious incoming call","alertTime":5,"updated":9}""")!!
        assertTrue(s.premium); assertEquals(82, s.score); assertEquals(2, s.threats7d)
        assertEquals("Suspicious incoming call", s.alertTitle); assertEquals("Protected", s.label)
        assertEquals("Recent security warning", s.minimized().alertTitle)
        assertEquals("", s.copy(premium = false).minimized().alertTitle)
        assertEquals("Needs attention", s.copy(score = 50).label)
        assertEquals("At risk", s.copy(score = 49).label)
        assertEquals(100, WatchState.parse("""{"score":250}""")!!.score)       // clamped
        assertFalse(WatchState.parse("""{"score":10}""")!!.premium)           // missing means no
        assertNull(WatchState.parse("not json"))
        assertNull(WatchState.parse(null))
    }

    @Test fun readsWarningsAndReplies() {
        val w = CallWarning.parse("""{"number":"+12025550123","headline":"Likely scam call","reason":"Reported by 12 ShieldLark users","ts":1}""".toByteArray())!!
        assertEquals("+12025550123", w.number); assertEquals("Likely scam call", w.headline)
        assertNull(CallWarning.parse("garbage".toByteArray()))
        val r = Reply.parse("""{"ok":true,"text":"SOS sent to 3 contacts"}""".toByteArray())
        assertTrue(r.ok); assertEquals("SOS sent to 3 contacts", r.text)
        assertFalse(Reply.parse(ByteArray(0)).ok)
    }

    @Test fun usesLocalEmergencyAdviceForOlderPhones() {
        val advice = "If you are in danger, call your local emergency number."
        val legacy = """{"ok":false,"state":"waiting","text":"Retrying. Call someone, or call 000 if you are in danger."}"""
        assertEquals(Reply(false, "Retrying. $advice", "waiting"), Reply.parseSos(legacy.toByteArray(), advice))
        val current = """{"ok":false,"state":"failed","text":"NO ONE was texted. $advice"}"""
        assertEquals(Reply.parse(current.toByteArray()), Reply.parseSos(current.toByteArray(), advice))
    }

    @Test fun saysSosSentOnlyWhenThePhoneSaysATextLeft() {
        fun title(json: String) = Reply.parse(json.toByteArray()).sosTitle
        assertEquals("SOS sent", title("""{"ok":true,"text":"x","state":"sent"}"""))
        assertEquals("SOS not sent yet", title("""{"ok":false,"text":"x","state":"waiting"}"""))
        assertEquals("SOS NOT sent", title("""{"ok":false,"text":"x","state":"failed"}"""))
        // A phone with an older Vigil says ok here although nobody was texted.
        assertEquals("SOS: your phone's answer", title("""{"ok":true,"text":"SOS is active but NO ONE was texted"}"""))
        assertEquals("SOS needs attention", title("""{"ok":false,"text":"SMS was NOT sent"}"""))
        assertEquals("SOS needs attention", title(""))
    }

    @Test fun oldOrUnrelatedRepliesCannotConfirmSos() {
        val r = Reply.parse("""{"request":"a","state":"sent","ok":true}""".toByteArray())
        assertTrue(r.matches("a", "phone", "phone"))
        assertFalse(r.matches("b", "phone", "phone"))
        assertFalse(r.matches("a", "other", "phone"))
        assertFalse(r.copy(request = "").matches("", "phone", "phone"))
        assertFalse(r.copy(state = "").matches("a", "phone", "phone"))
    }

    @Test fun staleScoresAndBriefDisconnectsStayQuiet() {
        val s = WatchState.parse("""{"updated":500,"score":95,"missing":"Call screening"}""")!!
        assertEquals("Needs attention", s.label)
        assertFalse(s.fresh(499))
        assertTrue(s.fresh(500))
        assertFalse(s.fresh(1_800_501))
        assertFalse(LeftBehindRule.confirmed(0, 60_000))
        assertFalse(LeftBehindRule.confirmed(500, 45_499))
        assertTrue(LeftBehindRule.confirmed(500, 45_500))
    }
}
