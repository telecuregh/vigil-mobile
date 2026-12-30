package app.vigil.security.baseline

import app.vigil.security.core.Severity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The event contract other engines rely on, and the rules that fold requests for a check together. */
class BaselineRunTest {
    private val engine = BaselineEngine("app.vigil.security") { "t$it" }
    private val t0 = 1_000_000_000_000L
    private val hour = 3_600_000L

    private fun svc(pkg: String) = Item("$pkg/$pkg.Service", pkg.substringAfterLast('.'), pkg, mapOf(Attr.INSTALLER to "", Attr.SYSTEM to "0"))
    private fun app(pkg: String, installer: String = "") = Item(pkg, pkg, pkg, mapOf(
        Attr.VERSION to "1", Attr.SIGNER to "aa", Attr.INSTALLER to installer, Attr.SYSTEM to "0", Attr.RISKY to "", Attr.HIDDEN to "0"))
    private fun obs(at: Long, vararg readings: Pair<Facet, Reading>) = Observation(at, Trigger.SCHEDULED, "build-1", mapOf(*readings))

    private fun drifts(facet: Facet, before: List<Item>, after: List<Item>): List<Drift> {
        var s = engine.observe(BaselineState(), obs(t0, facet to Reading.Ok(before))).state
        s = engine.establish(s, t0 + 1)
        return engine.observe(s, obs(t0 + hour, facet to Reading.Ok(after))).created
    }

    // ---- event contract ----

    @Test fun anAppFindingCarriesTheContractTagsAndThePackageAsSource() {
        val d = drifts(Facet.ACCESSIBILITY, emptyList(), listOf(svc("com.some.app"))).single()
        assertEquals(listOf("drift", "drift:accessibility", "drift:added", "package:com.some.app"), DriftEvents.tags(d))
        assertEquals("com.some.app", DriftEvents.source(d))
        assertTrue(DriftEvents.shouldAlert(d))
    }

    @Test fun aSettingFindingUsesTheFacetKeyAsSource() {
        val off = Item(Policy.USB, "USB debugging", "", mapOf(Attr.VALUE to "off"))
        val on = Item(Policy.USB, "USB debugging", "", mapOf(Attr.VALUE to "on"))
        val d = drifts(Facet.USB_DEBUG, listOf(off), listOf(on)).single()
        assertEquals(listOf("drift", "drift:usb_debug", "drift:changed"), DriftEvents.tags(d))
        assertEquals("usb_debug", DriftEvents.source(d))
        // MEDIUM is written to the log but does not buzz the phone.
        assertEquals(Severity.MEDIUM, d.severity)
        assertFalse(DriftEvents.shouldAlert(d))
    }

    @Test fun everyFacetAndChangeProducesContractTags() {
        val facets = setOf("apps", "accessibility", "device_admin", "notification_listener", "default_sms", "default_dialer", "vpn",
            "private_dns", "ca_certs", "install_sources", "overlay", "usb_debug")
        val changes = setOf("added", "removed", "changed")
        for (f in Facet.entries) for (c in Change.entries) {
            val d = Drift(id = "x", facet = f.key, change = c, severity = Severity.MEDIUM, key = "k", label = "l", title = "t", detail = "d", firstAt = 1)
            val tags = DriftEvents.tags(d)
            assertEquals("drift", tags[0])
            assertTrue(tags[1].removePrefix("drift:") in facets)
            assertTrue(tags[2].removePrefix("drift:") in changes)
            assertEquals(3, tags.size)
        }
    }

    @Test fun aGroupedFindingNamesTheAppsWorthALook() {
        val many = (1..6).map { app("side.app$it") } + (1..6).map { app("store.app$it", "com.android.vending") }
        val created = drifts(Facet.APPS, listOf(app("a.one", "com.android.vending")), listOf(app("a.one", "com.android.vending")) + many)
        val review = created.single { it.group == BaselineEngine.GROUP_REVIEW }
        val tags = DriftEvents.tags(review)
        assertEquals(listOf("drift", "drift:apps", "drift:added"), tags.take(3))
        assertEquals((1..6).map { "package:side.app$it" }.toSet(), tags.drop(3).toSet())
        assertEquals("apps", DriftEvents.source(review))
        assertFalse(DriftEvents.shouldAlert(review))
        // No more than ten packages are named, however large the group.
        val huge = drifts(Facet.APPS, listOf(app("a.one", "com.android.vending")), listOf(app("a.one", "com.android.vending")) + (1..40).map { app("side.big$it") })
        assertEquals(13, DriftEvents.tags(huge.single()).size)
    }

    @Test fun alertsGoOutOncePerFindingAndNotAfterADecision() {
        var s = engine.observe(BaselineState(), obs(t0, Facet.CA_CERTS to Reading.Ok(emptyList()))).state
        val out = engine.observe(s, obs(t0 + hour, Facet.CA_CERTS to Reading.Ok(listOf(Item("ab", "Odd CA")))))
        val d = out.created.single()
        assertTrue(DriftEvents.shouldAlert(d))
        s = engine.markAnnounced(out.state, d.id, 9L, alerted = true)
        assertFalse(DriftEvents.shouldAlert(s.drifts.single()))
        assertFalse(DriftEvents.shouldAlert(engine.approve(out.state, d.id, t0 + hour + 1).drifts.single()))
        assertFalse(DriftEvents.shouldAlert(engine.reject(out.state, d.id, t0 + hour + 1).drifts.single()))
    }

    // ---- what the collector decides without Android ----

    @Test fun enabledServicesAreParsedTheWayAndroidStoresThem() {
        assertEquals(emptyList<Pair<String, String>>(), Readings.components(null))
        assertEquals(emptyList<Pair<String, String>>(), Readings.components(""))
        assertEquals(
            listOf("com.a" to "com.a.Svc", "com.b" to "org.other.Reader", "com.c" to "com.c.deep.Inner\$Svc"),
            Readings.components("com.a/.Svc:com.b/org.other.Reader: com.c/com.c.deep.Inner\$Svc "))
        // The short and the full spelling of one service are the same service.
        assertEquals(1, Readings.components("com.a/.Svc:com.a/com.a.Svc").size)
        // Malformed entries are skipped, not guessed.
        assertEquals(listOf("com.ok" to "com.ok.S"), Readings.components("nonsense:/x:com.bad/:com.ok/.S::"))
        assertEquals("com.a/com.a.Svc", Readings.componentKey("com.a", "com.a.Svc"))
    }

    @Test fun privateDnsIsOneOfThreeValues() {
        assertEquals("off", Readings.privateDns("off", null))
        assertEquals("off", Readings.privateDns("off", "dns.example.net"))
        assertEquals("automatic", Readings.privateDns("opportunistic", null))
        assertEquals("automatic", Readings.privateDns(null, null))             // unset: the phone's default
        assertEquals("automatic", Readings.privateDns("hostname", "  "))       // no server named: behaves as Automatic
        assertEquals("host:dns.example.net", Readings.privateDns("hostname", " DNS.Example.NET "))
        assertEquals("dns.example.net", Readings.privateDnsLabel("host:dns.example.net"))
        assertEquals("Off", Readings.privateDnsLabel("off"))
        assertEquals("Automatic", Readings.privateDnsLabel("automatic"))
    }

    @Test fun certificateNamesAreReadable() {
        assertEquals("Example Proxy CA", Readings.certificateName("CN=Example Proxy CA,O=Example,C=US"))
        assertEquals("Example, Inc.", Readings.certificateName("O=Example\\, Inc.,C=US"))
        assertEquals("Unit Nine", Readings.certificateName("OU=Unit Nine,C=US"))
        assertEquals("Root (test, 2024)", Readings.certificateName("C=US,CN=Root (test\\, 2024),O=Org"))
        assertEquals("C=US", Readings.certificateName("C=US"))
        // "CN" inside another field's value is not mistaken for the name.
        assertEquals("Real", Readings.certificateName("O=XCN=Fake,CN=Real"))
    }

    // ---- folding requests ----

    private fun schedule(p: CheckPlanner.Plan) = p as CheckPlanner.Plan.Schedule

    @Test fun requestsCloseTogetherBecomeOneCheck() {
        val p = CheckPlanner()
        val first = schedule(p.request(Trigger.APP_CHANGED, 1_000))
        assertEquals(Trigger.APP_CHANGED, first.reason)
        assertTrue(first.restart)
        // Within five seconds the check that was just scheduled covers the request.
        assertEquals(CheckPlanner.Plan.Skip, p.request(Trigger.APP_CHANGED, 2_000))
        assertEquals(CheckPlanner.Plan.Skip, p.request(Trigger.APP_CHANGED, 5_900))
        // Later requests push the timer back, so a burst is read once at its end.
        assertTrue(schedule(p.request(Trigger.APP_CHANGED, 6_100)).restart)
    }

    @Test fun aSteadyStreamCannotPostponeTheCheckForever() {
        val p = CheckPlanner()
        var restarts = 0
        var t = 0L
        while (t <= 5 * 60_000) {
            val plan = p.request(Trigger.APP_CHANGED, t)
            if (plan is CheckPlanner.Plan.Schedule && plan.restart) restarts++
            if (plan is CheckPlanner.Plan.Schedule && t >= CheckPlanner.MAX_WAIT_MS) assertFalse(plan.restart)
            t += 6_000
        }
        // The timer is restarted only during the first ninety seconds, so the check fires soon after that.
        assertEquals(15, restarts)
    }

    @Test fun theMostTellingReasonSurvivesFolding() {
        val p = CheckPlanner()
        p.request(Trigger.APP_OPENED, 0)
        // A stronger reason is passed on at once, even inside the five-second window.
        assertEquals(Trigger.CALL_ENDED, schedule(p.request(Trigger.CALL_ENDED, 1_000)).reason)
        // A weaker one joins quietly.
        assertEquals(CheckPlanner.Plan.Skip, p.request(Trigger.APP_CHANGED, 2_000))
        assertEquals(Trigger.CALL_ENDED, schedule(p.request(Trigger.APP_CHANGED, 9_000)).reason)
        // The queued work was created with a weaker reason: starting it still uses the strongest one seen.
        assertEquals(Trigger.CALL_ENDED, p.begin(Trigger.APP_OPENED))
        // After it starts the slate is clean.
        assertEquals(Trigger.APP_CHANGED, schedule(p.request(Trigger.APP_CHANGED, 30_000)).reason)
        assertEquals(Trigger.SCHEDULED, CheckPlanner().begin(Trigger.SCHEDULED))
    }

    @Test fun openingTheAppAgainSoonAfterACheckDoesNotReadThePhoneAgain() {
        val p = CheckPlanner()
        assertTrue(p.request(Trigger.APP_OPENED, 1_000) is CheckPlanner.Plan.Schedule)   // nothing has run yet
        p.begin(Trigger.APP_OPENED); p.finished(25_000)
        assertEquals(CheckPlanner.Plan.Skip, p.request(Trigger.APP_OPENED, 60_000))
        // Other triggers are never skipped this way.
        assertTrue(p.request(Trigger.CALL_ENDED, 61_000) is CheckPlanner.Plan.Schedule)
        p.begin(Trigger.CALL_ENDED); p.finished(90_000)
        assertTrue(p.request(Trigger.APP_OPENED, 90_000 + CheckPlanner.APP_OPEN_MIN_GAP_MS) is CheckPlanner.Plan.Schedule)
    }

    @Test fun theAppListIsReadWhenItMatters() {
        val now = t0
        val recent = now - 60_000; val old = now - CheckPlanner.APPS_MIN_GAP_MS
        // Never read, or the clock went backwards: read it.
        assertTrue(CheckPlanner.wantsAppList(Trigger.APP_OPENED, 0, false, now))
        assertTrue(CheckPlanner.wantsAppList(Trigger.APP_OPENED, now + 5_000, false, now))
        // Lighter triggers reuse a recent read.
        for (r in listOf(Trigger.APP_OPENED, Trigger.SETTING_CHANGED, Trigger.ACCESSIBILITY_CONNECTED, Trigger.STARTUP)) {
            assertFalse(r, CheckPlanner.wantsAppList(r, recent, false, now))
            assertTrue(r, CheckPlanner.wantsAppList(r, old, false, now))
            assertTrue(r, CheckPlanner.wantsAppList(r, recent, true, now))   // a system update: everything at once
        }
        // These always read everything.
        for (r in listOf(Trigger.CALL_ENDED, Trigger.AFTER_CALL, Trigger.APP_CHANGED, Trigger.SCHEDULED, Trigger.MANUAL, Trigger.RELEARN, "something else"))
            assertTrue(r, CheckPlanner.wantsAppList(r, recent, false, now))
    }

    @Test fun theReasonStringsTheAppPassesAreTheOnesTheRulesKnow() {
        // The hooks in the app pass these exact words.
        assertEquals("call ended", Trigger.CALL_ENDED)
        assertEquals("accessibility connected", Trigger.ACCESSIBILITY_CONNECTED)
        assertEquals("app opened", Trigger.APP_OPENED)
    }

    // ---- R2 m10: starting the process ----

    @Test fun aStartUpRequestNeverReplacesAQueuedCheck() {
        val plan = CheckPlanner().request(Trigger.STARTUP, 1_000) as CheckPlanner.Plan.Schedule
        assertFalse(plan.restart)
        assertTrue((CheckPlanner().request(Trigger.APP_CHANGED, 1_000) as CheckPlanner.Plan.Schedule).restart)
    }

    @Test fun aStartUpCheckIsSkippedWhenThePhoneWasJustLookedAt() {
        assertTrue(CheckPlanner.startupDue(0, t0))
        assertFalse(CheckPlanner.startupDue(t0 - 60_000, t0))
        assertTrue(CheckPlanner.startupDue(t0 - CheckPlanner.STARTUP_MIN_GAP_MS, t0))
        assertTrue("a clock set back does not switch the check off", CheckPlanner.startupDue(t0 + hour, t0))
    }
}
