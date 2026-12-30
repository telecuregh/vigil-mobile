package app.vigil.security.ml

import app.vigil.security.core.EventKind
import app.vigil.security.core.Insights
import app.vigil.security.core.SecurityEvent
import app.vigil.security.core.Severity
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.TimeZone

class InsightsTest {
    private val now = 1_800_000_000_000L
    private val h = 3_600_000L; private val d = 24 * h
    private var n = 0L
    private fun ev(kind: EventKind, ago: Long, source: String = "", sev: Severity = Severity.HIGH, detail: String = "", tags: List<String> = emptyList()) =
        SecurityEvent(++n, now - ago, kind, sev, "t", detail, source, 0.9f, tags)
    private fun ids(events: List<SecurityEvent>) = Insights.build(events, now, TimeZone.getTimeZone("UTC")).map { it.id.substringBefore('-') }

    @Test fun nothingIsClaimedFromOneAlertOrFromUnprovenOnes() {
        assertTrue(ids(emptyList()).isEmpty())
        assertTrue(ids(listOf(ev(EventKind.CALL, 2 * h, "+18085550142"))).isEmpty())
        // screened-and-normal items, "check this" notes and AI-cleared emails never count
        val quiet = listOf(ev(EventKind.CALL, 2 * h, "+18085550142", Severity.INFO), ev(EventKind.SMS, 3 * h, "8085550142", Severity.MEDIUM),
            ev(EventKind.EMAIL, 4 * h, sev = Severity.LOW, tags = listOf("ai-cleared")), ev(EventKind.SMS, 5 * h, "8085550142", Severity.MEDIUM))
        assertTrue(ids(quiet).toString(), ids(quiet).isEmpty())
        // two calls from one number is one tool seeing the same thing twice
        assertTrue(ids(listOf(ev(EventKind.CALL, 2 * h, "+18085550142"), ev(EventKind.CALL, 30 * h, "8085550142"))).isEmpty())
    }

    @Test fun sameNumberSameSiteAndAWave() {
        val evs = listOf(ev(EventKind.CALL, 2 * h, "+1 (808) 555-0142"), ev(EventKind.SMS, 20 * h, "8085550142", detail = "Risky link micros0ft-login.top"),
            ev(EventKind.EMAIL, 30 * h, "x@y.com", detail = "Risky link micros0ft-login.top: looks like microsoft. Also mentions google.com"))
        val out = Insights.build(evs, now, TimeZone.getTimeZone("UTC"))
        val number = out.first { it.id.startsWith("number") }
        assertTrue(number.body, "0142" in number.body && number.basedOn == "1 call, 1 text" && number.eventIds.size == 2)
        val site = out.first { it.id.startsWith("site") }
        assertTrue(site.body, "micros0ft-login.top" in site.body && site.basedOn == "1 text, 1 email")
        assertTrue(out.none { "google.com" in it.body })          // a real site that was only mentioned is never blamed
        assertTrue(out.any { it.id == "wave" && it.basedOn == "1 call, 1 text, 1 email" })
    }

    @Test fun attemptsThatRoseAfterABreach() {
        val breach = ev(EventKind.IDENTITY, 10 * d)
        val after = listOf(ev(EventKind.EMAIL, 9 * d), ev(EventKind.SMS, 8 * d, "111"), ev(EventKind.EMAIL, 5 * d))
        val out = Insights.build(after + breach + ev(EventKind.EMAIL, 20 * d), now, TimeZone.getTimeZone("UTC"))
        val i = out.first { it.id == "after-breach" }
        assertTrue(i.body, "caught 1;" in i.body && "caught 3" in i.body && i.eventIds.size == 4)
        // as many before as after: no rise, no claim
        val flat = after + breach + listOf(ev(EventKind.EMAIL, 12 * d), ev(EventKind.EMAIL, 13 * d), ev(EventKind.SMS, 15 * d, "222"))
        assertTrue(ids(flat).none { it == "after" })
    }

    @Test fun voiceLocationAndTimeOfDay() {
        assertTrue("voice" in ids(listOf(ev(EventKind.DEEPFAKE, 5 * h, "8085550100"), ev(EventKind.SMS, 20 * h, "8085559999"))))
        assertTrue("voice" !in ids(listOf(ev(EventKind.DEEPFAKE, 5 * h, "8085550100"), ev(EventKind.SMS, 9 * d, "8085559999"))))
        val loc = listOf(ev(EventKind.RADAR, 3 * d, sev = Severity.CRITICAL, tags = listOf("tracker")), ev(EventKind.NETWORK, 12 * d, sev = Severity.CRITICAL, tags = listOf("cell")))
        assertTrue("location" in ids(loc))
        assertTrue("location" !in ids(loc.take(1)) && "location" !in ids(listOf(loc[0], ev(EventKind.NETWORK, 12 * d, sev = Severity.MEDIUM, tags = listOf("cell")))))
        // now = 2027-01-15 08:00 UTC; five of six attempts land between 1 PM and 5 PM UTC on earlier days
        val base = now - (now % d)
        val times = listOf(13, 14, 14, 15, 16).mapIndexed { i, hr -> SecurityEvent(900L + i, base - (i + 2) * 2 * d + hr * h, EventKind.SMS, Severity.HIGH, "t", "", "55${i}0000") } +
            SecurityEvent(950, base - 20 * d + 3 * h, EventKind.EMAIL, Severity.HIGH, "t", "")
        val hours = Insights.build(times, now, TimeZone.getTimeZone("UTC")).first { it.id == "hours" }
        assertTrue(hours.title + " / " + hours.body, "1 PM and 5 PM" in hours.title && "5 of the 6" in hours.body)
    }
}
