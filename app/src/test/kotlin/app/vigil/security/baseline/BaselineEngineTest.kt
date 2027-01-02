package app.vigil.security.baseline

import app.vigil.security.core.Severity
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The learning, diff, grouping and lifecycle rules of the baseline engine. Severity rows are in BaselinePolicyTest. */
class BaselineEngineTest {
    private val own = "app.vigil.security"
    private val engine = BaselineEngine(own) { "t$it" }
    private val hour = 3_600_000L
    private val day = 24 * hour
    private val t0 = 1_000_000_000_000L
    private val play = "com.android.vending"

    private fun app(
        pkg: String, installer: String = play, system: Boolean = false, version: String = "1", signer: String = "aa",
        risky: String = "", hidden: Boolean = false, lineage: String = "", label: String = pkg.substringAfterLast('.'),
    ) = Item(pkg, label, pkg, buildMap {
        put(Attr.VERSION, version); put(Attr.SIGNER, signer); put(Attr.INSTALLER, installer)
        put(Attr.SYSTEM, if (system) "1" else "0"); put(Attr.RISKY, risky); put(Attr.HIDDEN, if (hidden) "1" else "0")
        if (lineage.isNotEmpty()) put(Attr.LINEAGE, lineage)
    })

    private fun svc(pkg: String, installer: String = "", system: Boolean = false, label: String = pkg.substringAfterLast('.')) =
        Item("$pkg/$pkg.Service", label, pkg, mapOf(Attr.INSTALLER to installer, Attr.SYSTEM to if (system) "1" else "0"))

    private fun setting(key: String, value: String, pkg: String = "", system: Boolean = false, label: String = key) =
        Item(key, label, pkg, mapOf(Attr.VALUE to value, Attr.VALUE_LABEL to value, Attr.SYSTEM to if (system) "1" else "0"))

    private fun ok(vararg items: Item): Reading = Reading.Ok(items.toList())
    private fun obs(at: Long, vararg readings: Pair<Facet, Reading>, reason: String = Trigger.SCHEDULED, fp: String = "build-1") =
        Observation(at, reason, fp, mapOf(*readings))

    /** A state whose facets have all finished learning, holding the given readings. */
    private fun established(vararg readings: Pair<Facet, Reading>): BaselineState {
        var s = engine.observe(BaselineState(), obs(t0, *readings)).state
        s = engine.observe(s, obs(t0 + 12 * hour, *readings)).state
        s = engine.observe(s, obs(t0 + 25 * hour, *readings)).state
        readings.forEach { (f, _) -> assertEquals(FacetStatus.ESTABLISHED, s.facet(f).status) }
        assertTrue(s.drifts.isEmpty())
        return s
    }
    private val later = t0 + 30 * hour

    // ---- diff ----

    @Test fun diffFindsAddedRemovedAndChanged() {
        val old = listOf(app("a.one"), app("a.two"), app("a.three", version = "1"))
        val new = listOf(app("a.one"), app("a.three", version = "2"), app("a.four"))
        val d = engine.diff(Facet.APPS, old, new)
        assertEquals(listOf("a.four"), d.added.map { it.key })
        assertEquals(listOf("a.two"), d.removed.map { it.key })
        assertEquals(listOf("a.three"), d.changed.map { it.new.key })
        assertEquals(listOf(Attr.VERSION), d.changed.single().attrs)
        assertFalse(d.isEmpty)
    }

    @Test fun diffIgnoresLabelsAndUntrackedAttributes() {
        val old = listOf(app("a.one", label = "One"))
        val new = listOf(app("a.one", label = "Uno").let { it.copy(attrs = it.attrs + (Attr.UPDATED_AT to "5")) })
        assertTrue(engine.diff(Facet.APPS, old, new).isEmpty)
    }

    @Test fun aSettingThatWasNotReadIsNotRemoved() {
        val d = engine.diff(Facet.USB_DEBUG, listOf(setting(Policy.USB, "off"), setting(Policy.USB_WIRELESS, "off")), listOf(setting(Policy.USB, "off")))
        assertTrue(d.isEmpty)
        // And the engine keeps the last known value, so a later "on" is still a change and not a first sighting.
        var s = established(Facet.USB_DEBUG to ok(setting(Policy.USB, "off"), setting(Policy.USB_WIRELESS, "off")))
        s = engine.observe(s, obs(later, Facet.USB_DEBUG to ok(setting(Policy.USB, "off")))).state
        assertEquals(2, s.facet(Facet.USB_DEBUG).items.size)
        assertTrue(s.drifts.isEmpty())
    }

    @Test fun aSettingSeenForTheFirstTimeIsTakenInSilently() {
        // A newer Android starts answering a question it refused before. There is no "before" to compare with.
        var s = established(Facet.USB_DEBUG to ok(setting(Policy.USB, "off")), Facet.VPN to ok())
        s = engine.lock(s, Facet.USB_DEBUG, later)
        val out = engine.observe(s, obs(later + hour,
            Facet.USB_DEBUG to ok(setting(Policy.USB, "off"), setting(Policy.USB_WIRELESS, "on")),
            Facet.VPN to ok(setting(Policy.VPN_ALWAYS_ON, "com.some.vpn", pkg = "com.some.vpn"))))
        assertTrue(out.created.isEmpty())
        assertEquals(2, out.state.facet(Facet.USB_DEBUG).items.size)
        // On a locked list the first value seen is the allowed one, and a later change away from it is flagged.
        assertTrue("wireless=on" in out.state.facet(Facet.USB_DEBUG).allowed)
        val next = engine.observe(out.state, obs(later + 2 * hour, Facet.VPN to ok(setting(Policy.VPN_ALWAYS_ON, "com.other.vpn", pkg = "com.other.vpn"))))
        assertEquals("vpn.always_on", next.created.single().why)
        assertEquals(Severity.MEDIUM, next.created.single().severity)
    }

    // ---- first snapshot and learning ----

    @Test fun firstSnapshotIsSilentForEveryFacet() {
        val readings = arrayOf(
            Facet.APPS to ok(app("evil.sideload", installer = "", hidden = true, risky = "sms,accessibility")),
            Facet.ACCESSIBILITY to ok(svc("evil.sideload")),
            Facet.DEVICE_ADMIN to ok(svc("evil.admin")),
            Facet.NOTIFICATION_LISTENER to ok(svc("evil.reader")),
            Facet.CA_CERTS to ok(Item("ab12", "Some CA")),
            Facet.USB_DEBUG to ok(setting(Policy.USB, "on")),
            Facet.DEFAULT_SMS to ok(setting(Policy.DEFAULT_KEY, "evil.sms", pkg = "evil.sms")),
        )
        val out = engine.observe(BaselineState(), obs(t0, *readings))
        assertTrue(out.created.isEmpty())
        assertTrue(out.announce.isEmpty())
        assertTrue(out.state.drifts.isEmpty())
        assertEquals(t0, out.state.lastCheckAt)
    }

    @Test fun criticalFacetsAreEstablishedAtOnceAndAppFacetsLearn() {
        val s = engine.observe(BaselineState(), obs(t0,
            Facet.APPS to ok(app("a.one")), Facet.OVERLAY to ok(), Facet.INSTALL_SOURCES to ok(),
            Facet.ACCESSIBILITY to ok(), Facet.DEVICE_ADMIN to ok(), Facet.NOTIFICATION_LISTENER to ok(),
            Facet.DEFAULT_SMS to ok(setting(Policy.DEFAULT_KEY, "")), Facet.DEFAULT_DIALER to ok(setting(Policy.DEFAULT_KEY, "")),
            Facet.VPN to ok(), Facet.PRIVATE_DNS to ok(setting(Policy.DNS_KEY, "off")), Facet.CA_CERTS to ok(),
            Facet.USB_DEBUG to ok(setting(Policy.USB, "off")))).state
        for (f in Facet.entries) {
            val expected = if (f.critical) FacetStatus.ESTABLISHED else FacetStatus.LEARNING
            assertEquals(f.key, expected, s.facet(f).status)
        }
        assertEquals(setOf(Facet.APPS, Facet.OVERLAY, Facet.INSTALL_SOURCES), Facet.entries.filter { !it.critical }.toSet())
    }

    @Test fun learningNeedsBothTwentyFourHoursAndThreeObservations() {
        val r = Facet.APPS to ok(app("a.one"))
        var s = engine.observe(BaselineState(), obs(t0, r)).state
        // Three observations but only two hours: still learning.
        s = engine.observe(s, obs(t0 + hour, r)).state
        s = engine.observe(s, obs(t0 + 2 * hour, r)).state
        assertEquals(FacetStatus.LEARNING, s.facet(Facet.APPS).status)
        // Enough time but only two observations: still learning.
        var slow = engine.observe(BaselineState(), obs(t0, r)).state
        slow = engine.observe(slow, obs(t0 + 30 * hour, r)).state
        assertEquals(FacetStatus.LEARNING, slow.facet(Facet.APPS).status)
        // Both: established.
        slow = engine.observe(slow, obs(t0 + 31 * hour, r)).state
        assertEquals(FacetStatus.ESTABLISHED, slow.facet(Facet.APPS).status)
        assertEquals(t0 + 31 * hour, slow.facet(Facet.APPS).establishedAt)
        assertEquals(Policy.LEARN_MIN_OBSERVATIONS, 3)
        assertEquals(Policy.LEARN_MIN_MS, day)
    }

    @Test fun duringLearningOnlyHighSurfaces() {
        var s = engine.observe(BaselineState(), obs(t0, Facet.APPS to ok(app("a.one", signer = "aa"), app("a.two")))).state
        val out = engine.observe(s, obs(t0 + hour, Facet.APPS to ok(
            app("a.one", signer = "zz"),                    // replaced by a copy signed by someone else: HIGH
            app("a.two"),
            app("side.loaded", installer = ""),             // MEDIUM: taken in while learning
            app("store.app"))))                             // INFO: taken in while learning
        assertEquals(listOf("a.one"), out.created.map { it.key })
        assertEquals(Severity.HIGH, out.created.single().severity)
        assertEquals(2, out.learned)
        assertEquals(1, out.announce.size)
        // What was taken in is part of the baseline now and is not flagged later.
        s = out.state
        val again = engine.observe(s, obs(t0 + 2 * hour, Facet.APPS to ok(app("a.one", signer = "zz"), app("a.two"), app("side.loaded", installer = ""), app("store.app"))))
        assertTrue(again.created.isEmpty())
    }

    @Test fun afterLearningEveryChangeIsReported() {
        val s = established(Facet.APPS to ok(app("a.one")))
        val out = engine.observe(s, obs(later, Facet.APPS to ok(app("a.one"), app("side.loaded", installer = ""), app("store.app"))))
        assertEquals(mapOf("side.loaded" to Severity.MEDIUM, "store.app" to Severity.INFO), out.created.associate { it.key to it.severity })
        assertEquals(listOf("side.loaded"), out.announce.map { it.key })
        assertEquals(0, out.learned)
    }

    @Test fun thePersonCanEndLearningEarly() {
        var s = engine.observe(BaselineState(), obs(t0, Facet.APPS to ok(app("a.one")))).state
        s = engine.establish(s, t0 + hour)
        assertEquals(FacetStatus.ESTABLISHED, s.facet(Facet.APPS).status)
        val out = engine.observe(s, obs(t0 + 2 * hour, Facet.APPS to ok(app("a.one"), app("side.loaded", installer = ""))))
        assertEquals(Severity.MEDIUM, out.created.single().severity)
    }

    // ---- reads that fail ----

    @Test fun aFacetThatCannotBeReadKeepsWhatWasKnown() {
        var s = established(Facet.ACCESSIBILITY to ok(svc("com.good.reader")))
        val out = engine.observe(s, obs(later, Facet.ACCESSIBILITY to Reading.Unavailable("Android would not answer.")))
        s = out.state
        assertTrue(out.created.isEmpty())
        assertFalse(s.facet(Facet.ACCESSIBILITY).available)
        assertEquals("Android would not answer.", s.facet(Facet.ACCESSIBILITY).unavailableReason)
        assertEquals(1, s.facet(Facet.ACCESSIBILITY).items.size)
        // When it can be read again, nothing is flagged for the gap and the facet is marked readable.
        val back = engine.observe(s, obs(later + hour, Facet.ACCESSIBILITY to ok(svc("com.good.reader"))))
        assertTrue(back.created.isEmpty())
        assertTrue(back.state.facet(Facet.ACCESSIBILITY).available)
    }

    @Test fun aFacetNeverReadStaysUnavailableWithoutASnapshot() {
        val s = engine.observe(BaselineState(), obs(t0, Facet.VPN to Reading.Unavailable("No."))).state
        assertEquals(0L, s.facet(Facet.VPN).firstAt)
        assertFalse(s.facet(Facet.VPN).available)
        // Its first real read is still a silent first snapshot.
        val out = engine.observe(s, obs(t0 + hour, Facet.VPN to ok(Item(Policy.VPN_APP_PREFIX + "x.vpn", "X", "x.vpn"))))
        assertTrue(out.created.isEmpty())
        assertEquals(FacetStatus.ESTABLISHED, out.state.facet(Facet.VPN).status)
    }

    @Test fun anEmptyReadOfALargeListIsAFailedReadNotAMassRemoval() {
        val many = (1..12).map { app("a.app$it") }.toTypedArray()
        var s = established(Facet.APPS to ok(*many))
        val out = engine.observe(s, obs(later, Facet.APPS to ok()))
        assertTrue(out.created.isEmpty())
        s = out.state
        assertEquals(12, s.facet(Facet.APPS).items.size)
        assertFalse(s.facet(Facet.APPS).available)
        // A small list really can become empty.
        var few = established(Facet.ACCESSIBILITY to ok(svc("com.good.reader")))
        few = engine.observe(few, obs(later, Facet.ACCESSIBILITY to ok())).state
        assertTrue(few.facet(Facet.ACCESSIBILITY).items.isEmpty())
        assertEquals(Change.REMOVED, few.drifts.single().change)
    }

    @Test fun facetsMissingFromAnObservationAreUntouched() {
        val s = established(Facet.APPS to ok(app("a.one")), Facet.ACCESSIBILITY to ok())
        val out = engine.observe(s, obs(later, Facet.ACCESSIBILITY to ok()))
        assertEquals(s.facet(Facet.APPS), out.state.facet(Facet.APPS))
        assertEquals(later, out.state.facet(Facet.ACCESSIBILITY).lastAt)
    }

    // ---- Vigil itself ----

    @Test fun vigilsOwnPackageAndServicesAreNeverDrift() {
        var s = established(
            Facet.APPS to ok(app("a.one")), Facet.ACCESSIBILITY to ok(), Facet.NOTIFICATION_LISTENER to ok(),
            Facet.DEVICE_ADMIN to ok(), Facet.VPN to ok(setting(Policy.VPN_ALWAYS_ON, "")), Facet.OVERLAY to ok(), Facet.INSTALL_SOURCES to ok())
        val out = engine.observe(s, obs(later,
            Facet.APPS to ok(app("a.one"), app(own, installer = "", risky = "sms,accessibility,admin")),
            Facet.ACCESSIBILITY to ok(svc(own), Item("$own/.overlay.VigilAccessibilityService", "ShieldLark", "")),
            Facet.NOTIFICATION_LISTENER to ok(svc(own)),
            Facet.DEVICE_ADMIN to ok(svc(own)),
            Facet.VPN to ok(Item(Policy.VPN_APP_PREFIX + own, "ShieldLark", own), setting(Policy.VPN_ALWAYS_ON, own, pkg = own)),
            Facet.OVERLAY to ok(app(own, installer = "")),
            Facet.INSTALL_SOURCES to ok(app(own, installer = ""))))
        assertTrue(out.created.toString(), out.created.isEmpty())
        s = out.state
        assertTrue(s.facet(Facet.ACCESSIBILITY).items.isEmpty())
        assertTrue(s.facet(Facet.APPS).items.none { it.key == own })
        // A look-alike package name gets no such pass.
        val fake = engine.observe(s, obs(later + hour, Facet.ACCESSIBILITY to ok(svc("$own.helper"))))
        assertEquals(Severity.HIGH, fake.created.single().severity)
    }

    // ---- many changes at once ----

    @Test fun manyLowerRatedChangesAtOnceBecomeOneEntry() {
        val s = established(Facet.APPS to ok(app("a.one")))
        val restored = (1..7).map { app("store.app$it") } + (1..6).map { app("side.app$it", installer = "") }
        val out = engine.observe(s, obs(later, Facet.APPS to ok(app("a.one"), *restored.toTypedArray())))
        assertEquals(2, out.created.size)
        val review = out.created.single { it.group == BaselineEngine.GROUP_REVIEW }
        val routine = out.created.single { it.group == BaselineEngine.GROUP_ROUTINE }
        assertEquals(6, review.members.size)
        assertEquals(Severity.MEDIUM, review.severity)
        assertEquals("6 apps changed at once", review.title)
        assertEquals(7, routine.members.size)
        assertEquals(Severity.INFO, routine.severity)
        // One security event for the whole restore, not one per app.
        assertEquals(listOf(review.id), out.announce.map { it.id })
        assertEquals(Change.ADDED, review.change)
        assertEquals(1, engine.needsReview(out.state).size)
    }

    @Test fun fewerThanTheBurstMinimumStayIndividual() {
        val s = established(Facet.APPS to ok(app("a.one")))
        val out = engine.observe(s, obs(later, Facet.APPS to ok(app("a.one"), *(1..4).map { app("side.app$it", installer = "") }.toTypedArray())))
        assertEquals(4, out.created.size)
        assertTrue(out.created.all { it.group.isEmpty() })
        assertEquals(5, Policy.BURST_MIN)
    }

    @Test fun highFindingsAreNeverFoldedIntoAGroup() {
        val s = established(Facet.APPS to ok(app("a.bank", signer = "aa")))
        val out = engine.observe(s, obs(later, Facet.APPS to ok(app("a.bank", signer = "zz"), *(1..6).map { app("side.app$it", installer = "") }.toTypedArray())))
        val high = out.created.single { it.severity == Severity.HIGH }
        assertEquals("a.bank", high.key)
        assertTrue(high.group.isEmpty())
        assertEquals(1, out.created.count { it.group == BaselineEngine.GROUP_REVIEW })
        assertTrue(out.created.single { it.group == BaselineEngine.GROUP_REVIEW }.members.none { it.key == "a.bank" })
    }

    @Test fun aGroupKeepsCollectingWhatArrivesSoonAfter() {
        val base = app("a.one")
        var s = established(Facet.APPS to ok(base))
        val first = (1..5).map { app("store.app$it") }
        var out = engine.observe(s, obs(later, Facet.APPS to ok(base, *first.toTypedArray())))
        val id = out.created.single().id
        s = out.state
        // Two more a few minutes later join the same entry.
        val second = first + listOf(app("store.app6"), app("store.app7"))
        out = engine.observe(s, obs(later + 5 * 60_000, Facet.APPS to ok(base, *second.toTypedArray())))
        assertTrue(out.created.isEmpty())
        s = out.state
        assertEquals(7, s.drifts.single { it.id == id }.members.size)
        assertEquals("7 apps changed at once", s.drifts.single { it.id == id }.title)
        // After the window a single change is its own entry again.
        val third = second + app("store.app8")
        out = engine.observe(s, obs(later + 5 * 60_000 + Policy.BURST_WINDOW_MS + 1, Facet.APPS to ok(base, *third.toTypedArray())))
        assertEquals("store.app8", out.created.single().key)
    }

    @Test fun aGroupThatGainsASeriousMemberIsAnnouncedOnce() {
        val base = app("a.one")
        var s = established(Facet.OVERLAY to ok(base))
        // Five store apps that can show over other apps: LOW each, so the group is not announced.
        val five = (1..5).map { app("store.app$it") }
        var out = engine.observe(s, obs(later, Facet.OVERLAY to ok(base, *five.toTypedArray())))
        assertEquals(Severity.LOW, out.created.single().severity)
        assertTrue(out.announce.isEmpty())
        s = out.state
        // One from outside a store joins: the entry is MEDIUM now and needs its event.
        out = engine.observe(s, obs(later + 60_000, Facet.OVERLAY to ok(base, *five.toTypedArray(), app("side.app", installer = ""))))
        assertEquals(Severity.MEDIUM, out.announce.single().severity)
        s = engine.markAnnounced(out.state, out.announce.single().id, 77L, alerted = false)
        assertTrue(engine.pendingAnnouncements(s).isEmpty())
        assertEquals(77L, s.drifts.first().eventId)
    }

    @Test fun groupsStoreABoundedNumberOfMembers() {
        val s = established(Facet.APPS to ok(app("a.one")))
        val flood = (1..200).map { app("store.app$it") }
        val out = engine.observe(s, obs(later, Facet.APPS to ok(app("a.one"), *flood.toTypedArray())))
        val g = out.created.single()
        assertEquals(Limits.MAX_MEMBERS, g.members.size)
        assertEquals(200 - Limits.MAX_MEMBERS, g.more)
        assertEquals("200 apps changed at once", g.title)
    }

    // ---- system update ----

    @Test fun aSystemUpdateRelearnsBuiltInAppsQuietly() {
        val s = established(
            Facet.APPS to ok(app("com.android.phone", system = true, version = "1", installer = ""), app("user.app")),
            Facet.ACCESSIBILITY to ok())
        val out = engine.observe(s, obs(later, fp = "build-2", readings = arrayOf(
            Facet.APPS to ok(
                app("com.android.phone", system = true, version = "2", installer = ""),   // changed with the update
                app("com.android.newthing", system = true, installer = ""),               // added by the update
                app("user.app"),
                app("side.loaded", installer = "")),                                      // not built in: still flagged
            Facet.ACCESSIBILITY to ok(svc("com.android.newthing", system = true)))))
        assertEquals(3, out.systemAbsorbed)
        val note = out.created.single { it.why == BaselineEngine.WHY_SYSTEM_UPDATE }
        assertEquals("Android was updated", note.title)
        assertEquals(Severity.INFO, note.severity)
        assertEquals(DriftStatus.APPROVED, note.status)
        assertTrue(note.detail.contains("3 built-in items"))
        assertEquals(listOf("side.loaded"), out.created.filter { it.why != BaselineEngine.WHY_SYSTEM_UPDATE }.map { it.key })
        assertEquals(listOf("side.loaded"), out.announce.map { it.key })
        assertEquals("build-2", out.state.fingerprint)
        // The next check on the same build flags built-in changes again.
        val next = engine.observe(out.state, obs(later + hour, fp = "build-2", readings = arrayOf(
            Facet.ACCESSIBILITY to ok(svc("com.android.newthing", system = true), svc("com.android.other", system = true)))))
        assertEquals("com.android.other/com.android.other.Service", next.created.single().key)
    }

    @Test fun aFacetReadLaterThanTheUpdateStillRelearnsQuietly() {
        var s = established(Facet.APPS to ok(app("com.android.phone", system = true, version = "1", installer = "")), Facet.USB_DEBUG to ok(setting(Policy.USB, "off")))
        // The first check after the update only reads the quick facets.
        var out = engine.observe(s, obs(later, fp = "build-2", readings = arrayOf(Facet.USB_DEBUG to ok(setting(Policy.USB, "off")))))
        assertEquals(1, out.created.count { it.why == BaselineEngine.WHY_SYSTEM_UPDATE })
        s = out.state
        // The app list is read an hour later: its built-in changes are still taken in, and counted on the same note.
        out = engine.observe(s, obs(later + hour, fp = "build-2", readings = arrayOf(Facet.APPS to ok(app("com.android.phone", system = true, version = "2", installer = "")))))
        assertEquals(1, out.systemAbsorbed)
        assertTrue(out.created.isEmpty())
        assertEquals(1, out.state.drifts.count { it.why == BaselineEngine.WHY_SYSTEM_UPDATE })
        assertTrue(out.state.drifts.single().detail.contains("1 built-in item "))
    }

    // ---- lifecycle ----

    @Test fun approveMakesItPartOfTheBaseline() {
        var s = established(Facet.ACCESSIBILITY to ok())
        val out = engine.observe(s, obs(later, Facet.ACCESSIBILITY to ok(svc("com.new.helper"))))
        val d = out.created.single()
        assertEquals(DriftStatus.OPEN, d.status)
        assertEquals(1, engine.needsReview(out.state).size)
        s = engine.approve(out.state, d.id, later + 1)
        assertEquals(DriftStatus.APPROVED, s.drifts.single().status)
        assertEquals("me", s.drifts.single().resolution)
        assertEquals(later + 1, s.drifts.single().decidedAt)
        assertTrue(engine.needsReview(s).isEmpty())
        assertEquals(1, engine.recent(s).size)
        // Still there at the next check: nothing new, and the approval stands.
        val next = engine.observe(s, obs(later + hour, Facet.ACCESSIBILITY to ok(svc("com.new.helper"))))
        assertTrue(next.created.isEmpty())
        assertEquals(DriftStatus.APPROVED, next.state.drifts.single().status)
    }

    @Test fun rejectStaysFlaggedUntilTheItemIsGoneThenClosesByItself() {
        var s = established(Facet.NOTIFICATION_LISTENER to ok())
        var out = engine.observe(s, obs(later, Facet.NOTIFICATION_LISTENER to ok(svc("store.reader", installer = play))))
        val d = out.created.single()
        assertEquals(Severity.MEDIUM, d.severity)
        s = engine.reject(out.state, d.id, later + 1)
        // "Not me" from the owner is strong evidence: at least HIGH.
        assertEquals(DriftStatus.REJECTED, s.drifts.single().status)
        assertEquals(Severity.HIGH, s.drifts.single().severity)
        assertEquals(Severity.MEDIUM, s.drifts.single().raisedFrom)
        // Still on the phone: still flagged, check after check.
        repeat(3) { i ->
            out = engine.observe(s, obs(later + (i + 1) * hour, Facet.NOTIFICATION_LISTENER to ok(svc("store.reader", installer = play))))
            s = out.state
            assertTrue(out.created.isEmpty())
            assertEquals(DriftStatus.REJECTED, s.drifts.single().status)
            assertEquals(1, engine.needsReview(s).size)
        }
        // Gone: closes by itself, and no separate "removed" line repeats it.
        out = engine.observe(s, obs(later + 5 * hour, Facet.NOTIFICATION_LISTENER to ok()))
        s = out.state
        assertEquals(1, s.drifts.size)
        assertEquals(DriftStatus.GONE, s.drifts.single().status)
        assertEquals("gone", s.drifts.single().resolution)
        assertEquals(later + 5 * hour, s.drifts.single().closedAt)
        assertEquals(listOf(d.id), out.closed.map { it.id })
        assertTrue(engine.needsReview(s).isEmpty())
    }

    @Test fun anUndecidedSeriousEntryAlsoClosesWhenTheItemLeaves() {
        var s = established(Facet.ACCESSIBILITY to ok())
        s = engine.observe(s, obs(later, Facet.ACCESSIBILITY to ok(svc("com.new.helper")))).state
        s = engine.observe(s, obs(later + hour, Facet.ACCESSIBILITY to ok())).state
        assertEquals(DriftStatus.GONE, s.drifts.single().status)
    }

    @Test fun aChangeThatGoesBackClosesAsReverted() {
        var s = established(Facet.USB_DEBUG to ok(setting(Policy.USB, "off")))
        s = engine.observe(s, obs(later, Facet.USB_DEBUG to ok(setting(Policy.USB, "on")))).state
        val d = s.drifts.single()
        assertEquals(Change.CHANGED, d.change)
        assertEquals(mapOf(Attr.VALUE to "off"), d.before)
        assertEquals(mapOf(Attr.VALUE to "on"), d.after)
        s = engine.observe(s, obs(later + hour, Facet.USB_DEBUG to ok(setting(Policy.USB, "off")))).state
        val closed = s.drifts.single { it.id == d.id }
        assertEquals(DriftStatus.GONE, closed.status)
        assertEquals("reverted", closed.resolution)
        // Turning it off is recorded as a routine note, not something to review.
        assertTrue(engine.needsReview(s).isEmpty())
    }

    @Test fun aChangeThatChangesAgainIsReplacedByTheNewOne() {
        var s = established(Facet.DEFAULT_SMS to ok(setting(Policy.DEFAULT_KEY, "com.first", pkg = "com.first")))
        s = engine.observe(s, obs(later, Facet.DEFAULT_SMS to ok(setting(Policy.DEFAULT_KEY, "com.second", pkg = "com.second")))).state
        val first = s.drifts.single()
        s = engine.reject(s, first.id, later + 1)
        s = engine.observe(s, obs(later + hour, Facet.DEFAULT_SMS to ok(setting(Policy.DEFAULT_KEY, "com.third", pkg = "com.third")))).state
        assertEquals("replaced", s.drifts.single { it.id == first.id }.resolution)
        val second = s.drifts.single { it.id != first.id }
        assertEquals(DriftStatus.OPEN, second.status)
        assertEquals(mapOf(Attr.VALUE to "com.second"), second.before)
    }

    @Test fun thePersonCanChangeTheirMind() {
        var s = established(Facet.OVERLAY to ok())
        s = engine.observe(s, obs(later, Facet.OVERLAY to ok(app("side.app", installer = "")))).state
        val id = s.drifts.single().id
        s = engine.reject(s, id, later + 1)
        assertEquals(Severity.HIGH, s.drifts.single().severity)
        s = engine.approve(s, id, later + 2)
        assertEquals(DriftStatus.APPROVED, s.drifts.single().status)
        assertEquals(Severity.MEDIUM, s.drifts.single().severity)   // back to the rule's own rating
        assertNull(s.drifts.single().raisedFrom)
        s = engine.reject(s, id, later + 3)
        assertEquals(DriftStatus.REJECTED, s.drifts.single().status)
    }

    @Test fun routineNotesCanBeRejectedButClosedOnesCannot() {
        var s = established(Facet.APPS to ok(app("a.one"), app("a.two")))
        s = engine.observe(s, obs(later, Facet.APPS to ok(app("a.one"), app("store.app")))).state
        val added = s.drifts.single { it.change == Change.ADDED }
        val removed = s.drifts.single { it.change == Change.REMOVED }
        assertEquals(DriftStatus.GONE, removed.status)
        assertEquals("removed", removed.resolution)
        assertEquals(Severity.INFO, removed.severity)
        // A store install the owner did not make becomes a flagged entry.
        s = engine.reject(s, added.id, later + 1)
        assertEquals(DriftStatus.REJECTED, s.drifts.single { it.id == added.id }.status)
        assertEquals(1, engine.needsReview(s).size)
        // A removal has nothing left to flag.
        assertEquals(s, engine.reject(s, removed.id, later + 2))
        assertEquals(s, engine.approve(s, removed.id, later + 2))
        assertEquals(s, engine.approve(s, "no-such-id", later + 2))
    }

    @Test fun groupsAreApprovedAsOneAndCloseWhenEveryMemberIsGone() {
        val base = app("a.one")
        var s = established(Facet.APPS to ok(base))
        val side = (1..5).map { app("side.app$it", installer = "") }
        s = engine.observe(s, obs(later, Facet.APPS to ok(base, *side.toTypedArray()))).state
        val g = s.drifts.single()
        s = engine.reject(s, g.id, later + 1)
        // Three of five removed: still flagged, and the entry shows which are gone.
        s = engine.observe(s, obs(later + hour, Facet.APPS to ok(base, side[0], side[1]))).state
        val part = s.drifts.single { it.id == g.id }
        assertEquals(DriftStatus.REJECTED, part.status)
        assertEquals(3, part.members.count { it.gone })
        // All removed: closed.
        s = engine.observe(s, obs(later + 2 * hour, Facet.APPS to ok(base))).state
        assertEquals(DriftStatus.GONE, s.drifts.single { it.id == g.id }.status)
        assertEquals(1, s.drifts.size)
    }

    // ---- locked lists ----

    @Test fun aLockedListFlagsEveryAdditionAtHigh() {
        var s = established(Facet.ACCESSIBILITY to ok(svc("com.google.android.marvin.talkback", installer = play)))
        s = engine.lock(s, Facet.ACCESSIBILITY, later)
        assertTrue(s.facet(Facet.ACCESSIBILITY).locked)
        assertEquals(1, s.facet(Facet.ACCESSIBILITY).allowed.size)
        // A built-in service and a known assistant would both be LOW without the lock.
        val out = engine.observe(s, obs(later + hour, Facet.ACCESSIBILITY to ok(
            svc("com.google.android.marvin.talkback", installer = play),
            svc("com.android.builtin", system = true),
            svc("com.x8bit.bitwarden", installer = play))))
        assertEquals(2, out.created.size)
        assertTrue(out.created.all { it.severity == Severity.HIGH && it.why == "locked" })
        assertTrue(out.created.all { it.detail.contains("not on the list you locked") })
    }

    @Test fun approvingOnALockedListAddsToItAndRejectingKeepsItOff() {
        var s = established(Facet.DEVICE_ADMIN to ok())
        s = engine.lock(s, Facet.DEVICE_ADMIN, later)
        s = engine.observe(s, obs(later + hour, Facet.DEVICE_ADMIN to ok(svc("com.work.mdm"), svc("com.bad.admin")))).state
        val work = s.drifts.single { it.pkg == "com.work.mdm" }
        val bad = s.drifts.single { it.pkg == "com.bad.admin" }
        s = engine.approve(s, work.id, later + hour + 1)
        s = engine.reject(s, bad.id, later + hour + 2)
        assertEquals(listOf("com.work.mdm/com.work.mdm.Service"), s.facet(Facet.DEVICE_ADMIN).allowed)
        // Removed and added again: the approved one is quiet-rated by its own rule, the other is a lock hit again.
        s = engine.observe(s, obs(later + 2 * hour, Facet.DEVICE_ADMIN to ok())).state
        val back = engine.observe(s, obs(later + 3 * hour, Facet.DEVICE_ADMIN to ok(svc("com.work.mdm"), svc("com.bad.admin"))))
        assertEquals("device_admin.new", back.created.single { it.pkg == "com.work.mdm" }.why)
        assertEquals("locked", back.created.single { it.pkg == "com.bad.admin" }.why)
    }

    @Test fun lockingLeavesOutWhatIsStillWaitingForADecision() {
        var s = established(Facet.ACCESSIBILITY to ok(svc("com.good.reader")))
        s = engine.observe(s, obs(later, Facet.ACCESSIBILITY to ok(svc("com.good.reader"), svc("com.unknown.thing")))).state
        s = engine.lock(s, Facet.ACCESSIBILITY, later + 1)
        assertEquals(listOf("com.good.reader/com.good.reader.Service"), s.facet(Facet.ACCESSIBILITY).allowed)
        s = engine.unlock(s, Facet.ACCESSIBILITY)
        assertFalse(s.facet(Facet.ACCESSIBILITY).locked)
        assertTrue(s.facet(Facet.ACCESSIBILITY).allowed.isEmpty())
    }

    @Test fun aLockedSettingFlagsANewValueButNeverTurningDebuggingOff() {
        var s = established(
            Facet.DEFAULT_DIALER to ok(setting(Policy.DEFAULT_KEY, "com.android.dialer", pkg = "com.android.dialer", system = true)),
            Facet.USB_DEBUG to ok(setting(Policy.USB, "on")))
        s = engine.lock(s, Facet.DEFAULT_DIALER, later)
        s = engine.lock(s, Facet.USB_DEBUG, later)
        val out = engine.observe(s, obs(later + hour,
            Facet.DEFAULT_DIALER to ok(setting(Policy.DEFAULT_KEY, "com.google.dialer", pkg = "com.google.dialer", system = true)),
            Facet.USB_DEBUG to ok(setting(Policy.USB, "off"))))
        val dialer = out.created.single { it.facet == Facet.DEFAULT_DIALER.key }
        assertEquals(Severity.HIGH, dialer.severity)   // a built-in dialer would be LOW without the lock
        assertEquals("locked", dialer.why)
        assertEquals(Severity.INFO, out.created.single { it.facet == Facet.USB_DEBUG.key }.severity)
        // Going back to the locked value closes the entry and raises nothing new.
        val back = engine.observe(out.state, obs(later + 2 * hour,
            Facet.DEFAULT_DIALER to ok(setting(Policy.DEFAULT_KEY, "com.android.dialer", pkg = "com.android.dialer", system = true))))
        assertEquals("reverted", back.state.drifts.single { it.id == dialer.id }.resolution)
        assertTrue(back.created.none { it.severity >= Severity.MEDIUM })
    }

    @Test fun onlyCriticalFacetsWithASnapshotCanBeLocked() {
        val s = established(Facet.APPS to ok(app("a.one")))
        assertEquals(s, engine.lock(s, Facet.APPS, later))
        assertEquals(s, engine.lock(s, Facet.CA_CERTS, later))   // never read
    }

    @Test fun aLockWinsOverLearningAndSystemUpdates() {
        var s = established(Facet.ACCESSIBILITY to ok())
        s = engine.lock(s, Facet.ACCESSIBILITY, later)
        val out = engine.observe(s, obs(later + hour, fp = "build-2", readings = arrayOf(Facet.ACCESSIBILITY to ok(svc("com.android.builtin", system = true)))))
        assertEquals("locked", out.created.single { it.why != BaselineEngine.WHY_SYSTEM_UPDATE }.why)
        assertEquals(0, out.systemAbsorbed)
    }

    // ---- re-learn ----

    @Test fun relearnStartsOverSilentlyButKeepsWhatWasRejected() {
        var s = established(Facet.APPS to ok(app("a.one")), Facet.ACCESSIBILITY to ok())
        s = engine.observe(s, obs(later, Facet.APPS to ok(app("a.one"), app("side.one", installer = ""), app("side.two", installer = "")),
            Facet.ACCESSIBILITY to ok(svc("com.unknown.thing")))).state
        val notMine = s.drifts.single { it.key == "side.two" }
        s = engine.reject(s, notMine.id, later + 1)
        s = engine.relearn(s, later + 2)
        assertEquals(0L, s.facet(Facet.APPS).firstAt)
        assertTrue(s.facet(Facet.APPS).items.isEmpty())
        assertEquals(DriftStatus.REJECTED, s.drifts.single { it.id == notMine.id }.status)
        assertTrue(s.drifts.filter { it.id != notMine.id }.all { it.status == DriftStatus.APPROVED && it.resolution == "relearn" })
        // The next snapshot is a first snapshot again: silent, and the app lists learn again.
        val out = engine.observe(s, obs(later + hour, Facet.APPS to ok(app("a.one"), app("side.one", installer = ""), app("side.two", installer = ""), app("side.three", installer = "")),
            Facet.ACCESSIBILITY to ok(svc("com.unknown.thing"), svc("com.another.thing"))))
        assertTrue(out.created.isEmpty())
        assertEquals(FacetStatus.LEARNING, out.state.facet(Facet.APPS).status)
        assertEquals(FacetStatus.ESTABLISHED, out.state.facet(Facet.ACCESSIBILITY).status)
        assertEquals(listOf(notMine.id), engine.needsReview(out.state).map { it.id })
        // The rejected app closes once it is removed, even across the re-learn.
        val gone = engine.observe(out.state, obs(later + 2 * hour, Facet.APPS to ok(app("a.one"), app("side.one", installer = ""), app("side.three", installer = ""))))
        assertEquals(DriftStatus.GONE, gone.state.drifts.single { it.id == notMine.id }.status)
    }

    @Test fun relearnOnALockedListExtendsTheLockToWhatIsThereExceptRejected() {
        var s = established(Facet.ACCESSIBILITY to ok(svc("com.good.reader")))
        s = engine.lock(s, Facet.ACCESSIBILITY, later)
        s = engine.observe(s, obs(later + 1, Facet.ACCESSIBILITY to ok(svc("com.good.reader"), svc("com.mine.too"), svc("com.not.mine")))).state
        s = engine.reject(s, s.drifts.single { it.pkg == "com.not.mine" }.id, later + 2)
        s = engine.relearn(s, later + 3)
        s = engine.observe(s, obs(later + hour, Facet.ACCESSIBILITY to ok(svc("com.good.reader"), svc("com.mine.too"), svc("com.not.mine")))).state
        val allowed = s.facet(Facet.ACCESSIBILITY).allowed.toSet()
        assertTrue(allowed.contains("com.mine.too/com.mine.too.Service"))
        assertFalse(allowed.contains("com.not.mine/com.not.mine.Service"))
        assertTrue(s.facet(Facet.ACCESSIBILITY).locked)
    }

    // ---- announcements ----

    @Test fun onlyMediumAndAboveAreAnnouncedAndOnlyOnce() {
        var s = established(Facet.APPS to ok(app("a.one")), Facet.ACCESSIBILITY to ok())
        val out = engine.observe(s, obs(later,
            Facet.APPS to ok(app("a.one"), app("store.app"), app("side.app", installer = "")),
            Facet.ACCESSIBILITY to ok(svc("com.unknown.thing"), svc("com.android.builtin", system = true))))
        assertEquals(setOf(Severity.MEDIUM, Severity.HIGH), out.announce.map { it.severity }.toSet())
        assertEquals(4, out.created.size)
        s = out.state
        // Not marked yet (say the app was stopped before the events were written): still pending after the next check.
        val again = engine.observe(s, obs(later + hour,
            Facet.APPS to ok(app("a.one"), app("store.app"), app("side.app", installer = "")),
            Facet.ACCESSIBILITY to ok(svc("com.unknown.thing"), svc("com.android.builtin", system = true))))
        assertEquals(2, again.announce.size)
        s = again.state
        again.announce.forEach { s = engine.markAnnounced(s, it.id, 5L, alerted = it.severity >= Severity.HIGH) }
        assertTrue(engine.pendingAnnouncements(s).isEmpty())
        assertEquals(1, s.drifts.count { it.alerted })
        // An entry the person already decided is not announced afterwards.
        var t = out.state
        t = engine.approve(t, out.announce.first().id, later + 1)
        assertEquals(1, engine.pendingAnnouncements(t).size)
    }

    // ---- the case this feature exists for ----

    @Test fun aNewAccessibilityServiceRightAfterACallIsHighAndSaysSo() {
        val s = established(Facet.ACCESSIBILITY to ok(svc("com.google.android.marvin.talkback", installer = play)))
        val out = engine.observe(s, obs(later, reason = Trigger.CALL_ENDED, readings = arrayOf(Facet.ACCESSIBILITY to ok(
            svc("com.google.android.marvin.talkback", installer = play),
            svc("com.anydesk.anydeskandroid", installer = play, label = "AnyDesk")))))
        val d = out.created.single()
        assertEquals(Severity.HIGH, d.severity)
        assertEquals("accessibility.remote_tool", d.why)
        assertEquals("New accessibility service turned on: AnyDesk", d.title)
        assertEquals(Trigger.CALL_ENDED, d.trigger)
        assertEquals("com.anydesk.anydeskandroid", d.pkg)
        val lines = d.detail.lines()
        assertTrue(lines[0].startsWith("Noticed t$later."))                               // when
        assertTrue(lines[0].contains("t${t0 + 25 * hour}"))                               // and since when
        assertTrue(lines[1].contains("remote-control app"))                               // what changed
        assertTrue(lines[2].contains("read everything on your screen"))                   // what the power allows
        assertTrue(lines[3].contains("Settings > Accessibility"))                         // what to do
        assertTrue(d.detail.contains("when a phone call ends"))
        assertTrue(d.detail.contains("App ID: com.anydesk.anydeskandroid"))
        assertTrue(d.summary.endsWith("Tap to review."))
        assertEquals(listOf(d.id), out.announce.map { it.id })
    }

    @Test fun theSameChangeFiveMinutesAfterTheCallStillPointsAtTheCall() {
        // The call has ended; the service is switched on five minutes later and the settings watcher starts the check.
        val s = established(Facet.ACCESSIBILITY to ok())
        val callEnded = later - 5 * 60_000
        val out = engine.observe(s, Observation(later, Trigger.SETTING_CHANGED, "build-1",
            mapOf(Facet.ACCESSIBILITY to ok(svc("com.unknown.helper", label = "Helper"))), callEndedAt = callEnded))
        val d = out.created.single()
        assertEquals(Severity.HIGH, d.severity)
        assertTrue(d.detail.contains("5 minutes after a phone call ended (t$callEnded)"))
        assertTrue(d.detail.contains("do not follow their instructions"))
    }

    // ---- bounds ----

    @Test fun theDriftListStaysBoundedAndKeepsLiveEntriesLongest() {
        var s = established(Facet.OVERLAY to ok(), Facet.ACCESSIBILITY to ok())
        s = engine.observe(s, obs(later, Facet.ACCESSIBILITY to ok(svc("com.unknown.thing")))).state
        val keep = s.drifts.single().id
        // 600 routine notes, a few at a time so nothing is grouped.
        var present = listOf<Item>()
        var at = later
        repeat(150) { round ->
            at += Policy.BURST_WINDOW_MS + 1000
            present = (1..4).map { app("store.r${round}n$it") }
            s = engine.observe(s, obs(at, Facet.OVERLAY to ok(*present.toTypedArray()))).state
        }
        assertTrue(s.drifts.size <= Limits.MAX_DRIFTS)
        assertEquals(Limits.MAX_DRIFTS, s.drifts.size)
        assertNotNull(s.drifts.firstOrNull { it.id == keep })
        // The newest notes are the ones kept.
        assertTrue(s.drifts.any { it.key == "store.r149n4" })
        assertTrue(s.drifts.none { it.key == "store.r0n1" })
    }

    @Test fun routineNotesNeverCrowdOutTheHistoryThatMatters() {
        var s = established(Facet.APPS to ok(app("a.one")), Facet.USB_DEBUG to ok(setting(Policy.USB, "off")))
        // One decision worth keeping...
        s = engine.observe(s, obs(later, Facet.USB_DEBUG to ok(setting(Policy.USB, "on")))).state
        val decided = s.drifts.single().id
        s = engine.approve(s, decided, later + 1)
        // ...then months of store updates, a few at a time.
        var at = later
        var version = 1
        repeat(120) {
            at += Policy.BURST_WINDOW_MS + 1000
            version++
            s = engine.observe(s, obs(at, Facet.APPS to ok(app("a.one", version = version.toString()), app("a.two$it")))).state
        }
        assertEquals(Limits.MAX_ROUTINE, s.drifts.count { it.routine })
        assertNotNull(s.drifts.firstOrNull { it.id == decided })
        assertEquals(listOf(decided), engine.recent(s).map { it.id })
        assertEquals(40, engine.routine(s).size)
        assertTrue(engine.routine(s).first().lastAt >= engine.routine(s).last().lastAt)
        assertTrue(engine.routine(s, 500).all { it.severity == Severity.INFO })
    }

    @Test fun aChangeInHowVigilReadsThePhoneIsNotDrift() {
        // A Vigil update describes apps differently (say, a new sensitive-power code). Nothing on the phone changed.
        var s = established(Facet.APPS to ok(app("a.one", risky = ""), app("side.app", installer = "", risky = "")), Facet.ACCESSIBILITY to ok(svc("com.good.reader")))
        s = engine.lock(s, Facet.ACCESSIBILITY, later)
        val reshaped = Observation(later + hour, Trigger.SCHEDULED, "build-1", mapOf(
            Facet.APPS to ok(app("a.one", risky = "newcode"), app("side.app", installer = "", risky = "accessibility,newcode")),
            Facet.ACCESSIBILITY to ok(Item("com.good.reader#Service", "reader", "com.good.reader", mapOf(Attr.SYSTEM to "0", Attr.INSTALLER to "")))),
            shape = 2)
        val out = engine.observe(s, reshaped)
        assertTrue(out.created.isEmpty())
        assertTrue(out.announce.isEmpty())
        s = out.state
        assertEquals(2, s.facet(Facet.APPS).shape)
        assertEquals("newcode", s.facet(Facet.APPS).items.first { it.key == "a.one" }.attr(Attr.RISKY))
        assertEquals(FacetStatus.ESTABLISHED, s.facet(Facet.APPS).status)
        // The locked list still covers what it covered, under the new key.
        assertTrue(s.facet(Facet.ACCESSIBILITY).locked)
        assertEquals(listOf("com.good.reader#Service"), s.facet(Facet.ACCESSIBILITY).allowed)
        // From then on changes are compared in the new shape and reported as usual.
        val next = engine.observe(s, reshaped.copy(at = later + 2 * hour, readings = mapOf(
            Facet.APPS to ok(app("a.one", risky = "newcode"), app("side.app", installer = "", risky = "accessibility,newcode"), app("side.new", installer = "")),
            Facet.ACCESSIBILITY to ok(Item("com.good.reader#Service", "reader", "com.good.reader"), Item("com.bad#Service", "bad", "com.bad")))))
        assertEquals(mapOf("side.new" to "apps.sideload", "com.bad#Service" to "locked"), next.created.associate { it.key to it.why })
    }

    @Test fun oldRoutineNotesAreDropped() {
        var s = established(Facet.APPS to ok(app("a.one")))
        s = engine.observe(s, obs(later, Facet.APPS to ok(app("a.one"), app("store.app")))).state
        assertEquals(1, s.drifts.size)
        s = engine.observe(s, obs(later + Limits.NOTE_MAX_AGE_MS + hour, Facet.APPS to ok(app("a.one"), app("store.app")))).state
        assertTrue(s.drifts.isEmpty())
    }

    @Test fun oversizedInputIsBoundedOrRefused() {
        val longText = "x".repeat(5000)
        var s = engine.observe(BaselineState(), obs(t0, Facet.CA_CERTS to ok(
            Item("k".repeat(1000), longText, longText, (1..40).associate { "a$it" to longText })))).state
        val item = s.facet(Facet.CA_CERTS).items.single()
        assertEquals(Limits.MAX_KEY, item.key.length)
        assertEquals(Limits.MAX_LABEL, item.label.length)
        assertEquals(Limits.MAX_ATTRS, item.attrs.size)
        assertTrue(item.attrs.values.all { it.length == Limits.MAX_ATTR_VALUE })
        // A list too long to track is refused as a whole, never cut short (a cut list would look like removals).
        val huge = (0..Limits.MAX_ITEMS_PER_FACET).map { Item("cert$it", "c") }
        s = engine.observe(s, obs(t0 + hour, Facet.CA_CERTS to Reading.Ok(huge))).state
        assertFalse(s.facet(Facet.CA_CERTS).available)
        assertEquals(1, s.facet(Facet.CA_CERTS).items.size)
        assertTrue(s.drifts.isEmpty())
    }

    @Test fun duplicateAndBlankKeysAreDropped() {
        val s = engine.observe(BaselineState(), obs(t0, Facet.CA_CERTS to ok(Item("a", "first"), Item("a", "second"), Item(" ", "blank"), Item("b", "")))).state
        assertEquals(listOf("a" to "first", "b" to "b"), s.facet(Facet.CA_CERTS).items.map { it.key to it.label })
    }

    @Test fun longTextsAreCapped() {
        val s = established(Facet.CA_CERTS to ok())
        val out = engine.observe(s, obs(later, Facet.CA_CERTS to ok(Item("ab", "n".repeat(119), "", mapOf(Attr.SUBTITLE to "s".repeat(400))))))
        assertTrue(out.created.single().detail.length <= Limits.MAX_TEXT)
        assertTrue(out.created.single().title.length <= Limits.MAX_LABEL + 80)
    }

    // ---- views ----

    @Test fun summaryCountsRealThings() {
        assertFalse(engine.summary(BaselineState()).everChecked)
        var s = engine.observe(BaselineState(), obs(t0,
            Facet.APPS to ok(app("a.one"), app("a.two")), Facet.ACCESSIBILITY to ok(svc("com.good.reader")),
            Facet.VPN to Reading.Unavailable("No."))).state
        var sum = engine.summary(s)
        assertTrue(sum.everChecked)
        assertEquals(3, sum.watchedItems)
        assertEquals(2, sum.facetsRead)
        assertEquals(1, sum.facetsUnavailable)
        assertTrue(sum.learning)
        assertEquals(t0 + day, sum.learningEndsAt)
        assertEquals(0, sum.needsReview)
        s = engine.lock(s, Facet.ACCESSIBILITY, t0 + 1)
        s = engine.observe(s, obs(t0 + hour, Facet.ACCESSIBILITY to ok(svc("com.good.reader"), svc("com.unknown.thing")))).state
        sum = engine.summary(s)
        assertEquals(1, sum.needsReview)
        assertEquals(1, sum.lockedFacets)
        assertEquals(4, sum.watchedItems)
    }

    @Test fun reviewListPutsTheMostSeriousFirst() {
        var s = established(Facet.OVERLAY to ok(), Facet.CA_CERTS to ok())
        s = engine.observe(s, obs(later, Facet.OVERLAY to ok(app("side.app", installer = "")))).state
        s = engine.observe(s, obs(later + hour, Facet.OVERLAY to ok(app("side.app", installer = "")), Facet.CA_CERTS to ok(Item("ab", "Odd CA")))).state
        assertEquals(listOf(Severity.HIGH, Severity.MEDIUM), engine.needsReview(s).map { it.severity })
        assertTrue(engine.recent(s).isEmpty())
    }

    // ---- storage format ----

    @Test fun stateSurvivesJson() {
        val json = Json { ignoreUnknownKeys = true }
        var s = established(Facet.APPS to ok(app("a.one")), Facet.ACCESSIBILITY to ok())
        s = engine.lock(s, Facet.ACCESSIBILITY, later)
        s = engine.observe(s, obs(later + 1, Facet.APPS to ok(app("a.one"), *(1..6).map { app("side.app$it", installer = "") }.toTypedArray()),
            Facet.ACCESSIBILITY to ok(svc("com.unknown.thing")))).state
        s = engine.reject(s, s.drifts.first { it.facet == Facet.ACCESSIBILITY.key }.id, later + 2)
        val text = json.encodeToString(s)
        assertEquals(s, json.decodeFromString<BaselineState>(text))
        // A file written by a later version with fields this one does not know still opens.
        val withExtra = text.replaceFirst("{", "{\"futureField\":123,")
        assertEquals(s, json.decodeFromString<BaselineState>(withExtra))
        assertEquals(BaselineState(), json.decodeFromString<BaselineState>("{}"))
    }

    // ---- R2 M3: doing what Vigil advises is never a new finding --------------------------------------------------------

    private fun stored(key: String, value: String, pkg: String = "", installer: String = "") =
        Item(key, key, pkg, mapOf(Attr.VALUE to value, Attr.VALUE_LABEL to value, Attr.SYSTEM to "0", Attr.INSTALLER to installer))

    @Test fun switchingTheTextingAppBackIsHistoryNotANewFinding() {
        // Normal: a texting app the person installed from a store (not part of the system image).
        val mine = stored(Policy.DEFAULT_KEY, "com.textra", pkg = "com.textra", installer = play)
        var s = established(Facet.DEFAULT_SMS to ok(mine))
        val taken = engine.observe(s, obs(later, Facet.DEFAULT_SMS to ok(stored(Policy.DEFAULT_KEY, "com.evil.sms", pkg = "com.evil.sms"))))
        val flagged = taken.created.single()
        assertEquals(Severity.HIGH, flagged.severity)
        s = engine.reject(taken.state, flagged.id, later + 1)

        // The person does what the entry says: switches back in Settings.
        val back = engine.observe(s, obs(later + hour, Facet.DEFAULT_SMS to ok(mine)))
        val old = back.state.drifts.first { it.id == flagged.id }
        assertEquals(DriftStatus.GONE, old.status); assertEquals("reverted", old.resolution)
        val note = back.created.single()
        assertEquals(Severity.INFO, note.severity)
        assertEquals(Policy.WHY_REVERTED, note.why)
        assertEquals("Default texting app is back to com.textra", note.title)
        assertTrue(note.detail.contains("Nothing to do."))
        assertFalse(note.detail.contains("uninstall"))
        // No security event, no notification, nothing waiting for review.
        assertTrue(back.announce.isEmpty())
        assertFalse(DriftEvents.shouldAlert(note))
        assertTrue(engine.needsReview(back.state).isEmpty())
        assertTrue(DriftEvents.tags(note).contains("drift:reverted"))
    }

    @Test fun puttingYourOwnDnsServerBackIsHistoryNotANewFinding() {
        var s = established(Facet.PRIVATE_DNS to ok(stored(Policy.DNS_KEY, "host:dns.adguard.com")))
        val bad = engine.observe(s, obs(later, Facet.PRIVATE_DNS to ok(stored(Policy.DNS_KEY, "host:evil.example"))))
        assertEquals(Severity.MEDIUM, bad.created.single().severity)
        val back = engine.observe(bad.state, obs(later + hour, Facet.PRIVATE_DNS to ok(stored(Policy.DNS_KEY, "host:dns.adguard.com"))))
        assertEquals(Severity.INFO, back.created.single().severity)
        assertEquals("Private DNS is back to dns.adguard.com", back.created.single().title)
        assertTrue(engine.needsReview(back.state).isEmpty())
        assertTrue(back.announce.isEmpty())
    }

    @Test fun anAlwaysOnVpnGoingBackIsHistoryNotANewFinding() {
        // Android 10 and 11, where the always-on app can be read.
        val mine = stored(Policy.VPN_ALWAYS_ON, "com.my.vpn", pkg = "com.my.vpn", installer = play)
        var s = established(Facet.VPN to ok(mine))
        val bad = engine.observe(s, obs(later, Facet.VPN to ok(stored(Policy.VPN_ALWAYS_ON, "com.other.vpn", pkg = "com.other.vpn"))))
        assertEquals(Severity.MEDIUM, bad.created.single().severity)
        val back = engine.observe(bad.state, obs(later + hour, Facet.VPN to ok(mine)))
        assertEquals(Severity.INFO, back.created.single().severity)
        assertEquals("Always-on VPN is back to com.my.vpn", back.created.single().title)
        assertTrue(back.announce.isEmpty())
    }

    @Test fun goingBackToSomethingThatWasFlaggedAndNeverAcceptedIsStillFlagged() {
        // Evil takes the role (flagged), a second app takes it from Evil (flagged), then it goes "back" to Evil.
        // Evil was never what is normal here, so its return is a finding like the first time.
        var s = established(Facet.DEFAULT_SMS to ok(stored(Policy.DEFAULT_KEY, "com.textra", pkg = "com.textra", installer = play)))
        s = engine.observe(s, obs(later, Facet.DEFAULT_SMS to ok(stored(Policy.DEFAULT_KEY, "com.evil.sms", pkg = "com.evil.sms")))).state
        s = engine.observe(s, obs(later + hour, Facet.DEFAULT_SMS to ok(stored(Policy.DEFAULT_KEY, "com.evil.two", pkg = "com.evil.two")))).state
        val again = engine.observe(s, obs(later + 2 * hour, Facet.DEFAULT_SMS to ok(stored(Policy.DEFAULT_KEY, "com.evil.sms", pkg = "com.evil.sms"))))
        val entry = again.created.single()
        assertEquals(Severity.HIGH, entry.severity)
        assertEquals("default_sms.changed", entry.why)
        assertEquals(listOf(entry.id), again.announce.map { it.id })
    }

    @Test fun aChangeTheOwnerAcceptedAndLaterUndidIsANewChangeAsBefore() {
        // "This was me" made the new app normal. Leaving it later is a change of its own, rated by the usual rule.
        var s = established(Facet.DEFAULT_SMS to ok(stored(Policy.DEFAULT_KEY, "com.textra", pkg = "com.textra", installer = play)))
        val first = engine.observe(s, obs(later, Facet.DEFAULT_SMS to ok(stored(Policy.DEFAULT_KEY, "com.other.sms", pkg = "com.other.sms", installer = play))))
        s = engine.approve(first.state, first.created.single().id, later + 1)
        val second = engine.observe(s, obs(later + day, Facet.DEFAULT_SMS to ok(stored(Policy.DEFAULT_KEY, "com.textra", pkg = "com.textra", installer = play))))
        assertEquals(Severity.HIGH, second.created.single().severity)
    }

    @Test fun aLockedListAcceptsTheValueItWentBackTo() {
        val mine = stored(Policy.DEFAULT_KEY, "com.textra", pkg = "com.textra", installer = play)
        var s = established(Facet.DEFAULT_SMS to ok(mine))
        s = engine.lock(s, Facet.DEFAULT_SMS, later - 1)
        val taken = engine.observe(s, obs(later, Facet.DEFAULT_SMS to ok(stored(Policy.DEFAULT_KEY, "com.evil.sms", pkg = "com.evil.sms"))))
        assertEquals("locked", taken.created.single().why)
        val back = engine.observe(taken.state, obs(later + hour, Facet.DEFAULT_SMS to ok(mine)))
        assertEquals(Severity.INFO, back.created.single().severity)
        assertTrue(back.state.facet(Facet.DEFAULT_SMS).allowed.contains(mine.identity))
        // And the app that took the role is still not on the list: a second try is flagged at HIGH again.
        val again = engine.observe(back.state, obs(later + 2 * hour, Facet.DEFAULT_SMS to ok(stored(Policy.DEFAULT_KEY, "com.evil.sms", pkg = "com.evil.sms"))))
        assertEquals(Severity.HIGH, again.created.single().severity)
    }

    @Test fun aCopySignedBySomeoneElseStaysFlaggedWhenItUpdatesAndClosesWhenTheRealAppIsBack() {
        var s = established(Facet.APPS to ok(app("com.bank", version = "5", signer = "real")))
        val fake = engine.observe(s, obs(later, Facet.APPS to ok(app("com.bank", version = "9", signer = "fake", installer = ""))))
        val flagged = fake.created.single()
        assertEquals("apps.signer", flagged.why)
        // The fake copy updates itself: the finding must not close just because the version number moved.
        s = engine.observe(fake.state, obs(later + hour, Facet.APPS to ok(app("com.bank", version = "10", signer = "fake", installer = "")))).state
        assertEquals(DriftStatus.OPEN, s.drifts.first { it.id == flagged.id }.status)
        // The person reinstalls the real app from the store (a newer version than before): back to its maker.
        val real = engine.observe(s, obs(later + 2 * hour, Facet.APPS to ok(app("com.bank", version = "6", signer = "real"))))
        assertEquals("reverted", real.state.drifts.first { it.id == flagged.id }.resolution)
        assertTrue(real.created.all { it.severity == Severity.INFO })
        assertTrue(real.announce.isEmpty())
    }

    @Test fun vigilsOwnKillSwitchIsANoteNotAFinding() {
        // Android 12+: only the switch can be read, not which VPN it belongs to. The collector marks it when Vigil's own
        // VPN is the connected or always-on one.
        fun lockdown(value: String, own: Boolean) = Item(Policy.VPN_LOCKDOWN, "Block connections without VPN", "",
            buildMap { put(Attr.VALUE, value); put(Attr.VALUE_LABEL, value); if (own) put(Attr.OWN, "1") })
        val s = established(Facet.VPN to ok(lockdown("off", own = false)))
        val ours = engine.observe(s, obs(later, Facet.VPN to ok(lockdown("on", own = true))))
        val note = ours.created.single()
        assertEquals(Severity.INFO, note.severity)
        assertEquals(Policy.WHY_LOCKDOWN_OWN, note.why)
        assertTrue(note.title.contains("ShieldLark's VPN"))
        assertTrue(ours.announce.isEmpty())
        assertTrue(engine.needsReview(ours.state).isEmpty())
        // Not marked (another VPN, or Vigil could not tell): still worth a look, as before.
        val theirs = engine.observe(s, obs(later, Facet.VPN to ok(lockdown("on", own = false))))
        assertEquals(Severity.MEDIUM, theirs.created.single().severity)
        assertEquals("vpn", DriftEvents.source(theirs.created.single()))
        // A locked VPN list does not turn Vigil's own kill switch into an alarm either.
        val locked = engine.lock(s, Facet.VPN, later - 1)
        assertEquals(Severity.INFO, engine.observe(locked, obs(later, Facet.VPN to ok(lockdown("on", own = true)))).created.single().severity)
        assertEquals(Severity.HIGH, engine.observe(locked, obs(later, Facet.VPN to ok(lockdown("on", own = false)))).created.single().severity)
        // The mark alone is never a change.
        val marked = engine.observe(theirs.state, obs(later + hour, Facet.VPN to ok(lockdown("on", own = true))))
        assertTrue(marked.created.isEmpty())
    }

    @Test fun triggerKeepsTheMostTellingReason() {
        assertEquals(Trigger.CALL_ENDED, Trigger.stronger(Trigger.APP_OPENED, Trigger.CALL_ENDED))
        assertEquals(Trigger.CALL_ENDED, Trigger.stronger(Trigger.CALL_ENDED, Trigger.APP_CHANGED))
        assertEquals(Trigger.SETTING_CHANGED, Trigger.stronger(Trigger.APP_CHANGED, Trigger.SETTING_CHANGED))
        assertEquals(Trigger.APP_OPENED, Trigger.stronger(Trigger.APP_OPENED, Trigger.SCHEDULED))
    }

    @Test fun facetKeysMatchTheContract() {
        assertEquals(
            listOf("apps", "accessibility", "device_admin", "notification_listener", "default_sms", "default_dialer", "vpn",
                "private_dns", "ca_certs", "install_sources", "overlay", "usb_debug"),
            Facet.entries.map { it.key })
        assertEquals(listOf("added", "removed", "changed"), Change.entries.map { it.tag })
        assertEquals(Facet.VPN, Facet.of("vpn"))
        assertNull(Facet.of("nope"))
    }
}
