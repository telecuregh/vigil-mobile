package app.vigil.security.guardian

import app.vigil.security.guardian.Protection.*
import app.vigil.security.vpnguard.FilterState
import app.vigil.security.vpnguard.GuardEnd
import app.vigil.security.vpnguard.GuardState
import app.vigil.security.vpnguard.GuardStatus
import app.vigil.security.vpnguard.VpnState
import org.junit.Assert.*
import org.junit.Test

class WatchEngineTest {
    private val t0 = 1_800_000_000_000L
    private val day = 86_400_000L
    private fun on(vararg p: Protection) = p.map { Reading(it, State.WORKING) }
    private fun lost(p: Protection, why: Why = Why.PERMISSION) = Reading(p, State.STOPPED, why)
    private fun see(m: Map<String, Memory>, now: Long, vararg r: Reading, canNotify: Boolean = true, restart: Boolean = false) =
        WatchEngine.observe(m, r.toList(), now, canNotify, restart)
    private fun working(vararg p: Protection) = WatchEngine.observe(emptyMap(), on(*p), t0).memory
    /** Stopped at [at] and confirmed a minute later. */
    private fun confirmed(m: Map<String, Memory>, at: Long, vararg r: Reading) = see(see(m, at, *r).memory, at + 60_000, *r)

    @Test fun `never set up is never reported`() {
        val r = confirmed(emptyMap(), t0, lost(CALLS, Why.ROLE), lost(TEXTS))
        assertTrue(r.stops.isEmpty()); assertNull(r.notice); assertTrue(r.tellFamily.isEmpty())
    }
    @Test fun `a stop waits, then gives one loud notice and no more`() {
        val first = see(working(CALLS), t0 + day, lost(CALLS, Why.ROLE))
        assertNull(first.notice); assertTrue(first.stops.isEmpty())
        assertTrue(first.recheckInMs!! in 30_000..35_000)
        val second = see(first.memory, t0 + day + first.recheckInMs!!, lost(CALLS, Why.ROLE))
        assertTrue(second.notice!!.loud); assertEquals(1, second.newStops.size)
        var m = second.memory
        for (i in 1..200) {
            val r = see(m, t0 + day + i * 3 * 3_600_000L, lost(CALLS, Why.ROLE))
            assertFalse("nagged at check $i", r.notice!!.loud); assertTrue(r.newStops.isEmpty()); assertTrue(r.tellFamily.isEmpty()); m = r.memory
        }
    }
    @Test fun `off and on again within the settling time says nothing`() {
        val a = see(working(SCREEN), t0 + 1000, lost(SCREEN, Why.ACCESS))
        val b = see(a.memory, t0 + 11_000, Reading(SCREEN, State.WORKING))
        assertNull(b.notice); assertTrue(b.back.isEmpty()); assertTrue(b.clearNotice)
        // The wait starts over, so the earlier blip does not count.
        assertNull(see(b.memory, t0 + 40_000, lost(SCREEN, Why.ACCESS)).notice)
    }
    @Test fun `switched off in ShieldLark is a choice, and clears a notice`() {
        val r = confirmed(working(TEXTS), t0, lost(TEXTS))
        val off = see(r.memory, t0 + day, Reading(TEXTS, State.CHOSEN_OFF))
        assertTrue(off.stops.isEmpty()); assertTrue(off.clearNotice); assertTrue(off.back.isEmpty())
        // Turning the switch on without the permission is "not set up yet", not a new stop.
        assertTrue(confirmed(off.memory, t0 + 2 * day, lost(TEXTS)).stops.isEmpty())
    }
    @Test fun `several stops share one notice`() {
        val r = confirmed(working(CALLS, TEXTS, SCREEN), t0, lost(CALLS, Why.ROLE), lost(TEXTS), lost(SCREEN, Why.ACCESS))
        assertEquals(3, r.notice!!.stops.size)
        assertEquals("3 protections have stopped", GuardianText.title(r.notice!!.stops))
        assertTrue(GuardianText.text(r.notice!!.stops).startsWith("Call screening, Text message screening and Screen protection."))
    }
    @Test fun `a second, different stop is still said out loud`() {
        val a = confirmed(working(CALLS, SCREEN), t0, lost(CALLS, Why.ROLE), Reading(SCREEN, State.WORKING))
        val b = confirmed(a.memory, t0 + 3_600_000, lost(CALLS, Why.ROLE), lost(SCREEN, Why.ACCESS))
        assertTrue(b.notice!!.loud); assertEquals(2, b.notice!!.stops.size)
    }
    @Test fun `a guard that keeps dying makes a sound at most once a week`() {
        var m = working(CELL); var loud = 0
        for (d in 0 until 14) {
            val at = t0 + d * day
            val r = confirmed(m, at, lost(CELL, Why.NOT_RUNNING)); if (r.notice?.loud == true) loud++
            m = see(r.memory, at + 3_600_000, Reading(CELL, State.WORKING)).memory
        }
        assertEquals(2, loud)
    }
    @Test fun `leave it off stays quiet until it works again`() {
        val r = confirmed(working(CHATS), t0, lost(CHATS, Why.ACCESS))
        val left = WatchEngine.leaveOff(r.memory, CHATS)
        val later = see(left, t0 + 30 * day, lost(CHATS, Why.ACCESS))
        assertTrue(later.stops.isEmpty()); assertTrue(later.clearNotice)
        val back = see(later.memory, t0 + 31 * day, Reading(CHATS, State.WORKING))
        assertTrue(confirmed(back.memory, t0 + 40 * day, lost(CHATS, Why.ACCESS)).notice!!.loud)
    }
    @Test fun `while Android blocks notices nothing counts as said`() {
        val gone = arrayOf(lost(CALLS, Why.ROLE), lost(ALERTS, Why.BLOCKED))
        val a = see(working(CALLS, ALERTS), t0, *gone, canNotify = false)
        val b = see(a.memory, t0 + 60_000, *gone, canNotify = false)
        assertNull(b.notice); assertEquals(2, b.stops.size); assertFalse(b.clearNotice)
        val c = see(b.memory, t0 + day, lost(CALLS, Why.ROLE), Reading(ALERTS, State.WORKING))
        assertTrue(c.notice!!.loud); assertEquals(listOf(ALERTS), c.back)
    }
    @Test fun `family hears once, only about core protections a person can turn off`() {
        val r = confirmed(working(CALLS, SCREEN, CELL, NETWORK), t0, lost(CALLS, Why.ROLE), lost(SCREEN, Why.ADVANCED_PROTECTION), lost(CELL, Why.NOT_RUNNING), lost(NETWORK, Why.OTHER_VPN))
        assertEquals(listOf(CALLS), r.tellFamily.map { it.protection })
        assertTrue(see(r.memory, t0 + day, lost(CALLS, Why.ROLE)).tellFamily.isEmpty())
    }
    @Test fun `after a restart a guard that is down asks for a tap at once`() {
        // No memory at all: the guard's own switch says it is wanted.
        val r = see(emptyMap(), t0, lost(TRACKERS, Why.NOT_RUNNING), lost(CALLS, Why.ROLE), restart = true)
        assertEquals(listOf(TRACKERS), r.stops.map { it.protection }); assertTrue(r.notice!!.loud)
        assertEquals("Tap to resume Tracker Watch", GuardianText.title(r.stops))
        val again = see(r.memory, t0 + day, lost(TRACKERS, Why.NOT_RUNNING), restart = true)
        assertTrue("each restart asks once", again.notice!!.loud)
        assertFalse(see(again.memory, t0 + day + 60_000, lost(TRACKERS, Why.NOT_RUNNING)).notice!!.loud)
    }
    @Test fun `unreadable changes nothing`() {
        val m = working(CALLS)
        assertEquals(m, see(m, t0 + day, Reading(CALLS, State.UNKNOWN)).memory)
    }
    @Test fun `clock moved back does not confirm early or get stuck`() {
        val a = see(working(CALLS), t0 + day, lost(CALLS, Why.ROLE))
        val b = see(a.memory, t0, lost(CALLS, Why.ROLE)); assertTrue(b.stops.isEmpty())
        assertEquals(1, see(b.memory, t0 + 40_000, lost(CALLS, Why.ROLE)).stops.size)
    }
    @Test fun `memory survives saving, and bad text starts over`() {
        val m = confirmed(working(CALLS), t0, lost(CALLS, Why.ROLE)).memory
        assertEquals(m, WatchEngine.decode(WatchEngine.encode(m)))
        assertTrue(WatchEngine.decode("{broken").isEmpty()); assertTrue(WatchEngine.decode(null).isEmpty())
    }
    @Test fun `network guard reads who ended it`() {
        fun n(sw: Boolean = false, run: Boolean = false, ours: Boolean = false, other: Boolean = false, err: Boolean = false, lic: Boolean = true) = ReadRules.network(lic, sw,
            FilterState(GuardStatus(if (run) GuardState.ACTIVE else GuardState.OFF), run, if (ours) VpnState.CONNECTED else VpnState.DISCONNECTED), other, if (err) GuardEnd.FAILED else GuardEnd.NONE)
        assertEquals(State.WORKING, n(sw = true, run = true, other = true).state)
        assertEquals("the person switched it off", State.CHOSEN_OFF, n().state)
        assertEquals("switched off in ShieldLark, then another VPN used: no stop", State.CHOSEN_OFF, n(other = true).state)
        assertEquals(Why.OTHER_VPN, n(sw = true, other = true).why)
        assertEquals(Why.NOT_RUNNING, n(sw = true).why)
        assertEquals(Why.FAILED, n(err = true).why)
        assertEquals(State.UNKNOWN, n(ours = true, other = true).state)
        assertEquals(State.CHOSEN_OFF, n(sw = true, lic = false).state)
    }
    @Test fun `resume only what Android allows`() {
        assertTrue(ResumeRules.location(true, false, true, true))
        assertFalse(ResumeRules.location(true, false, true, allTheTime = false))
        assertFalse(ResumeRules.location(false, false, true, true)); assertFalse(ResumeRules.location(true, true, true, true))
        assertTrue("also with no Wi-Fi yet after a restart: the guard waits for a network by itself", ResumeRules.network(true, false, false))
        assertFalse("must not take the slot from another VPN", ResumeRules.network(true, false, anyVpnUp = true))
        assertFalse(ResumeRules.network(true, running = true, anyVpnUp = false))
    }
    @Test fun `network guard's own states are never blamed on another app`() {
        // Its own tunnel is a VPN to Android, so "a VPN is up" is true in all of these.
        fun r(s: GuardState, end: GuardEnd = GuardEnd.NONE, other: Boolean = false, sw: Boolean = true) =
            ReadRules.network(true, sw, FilterState(GuardStatus(s), s != GuardState.OFF, VpnState.DISCONNECTED), other, end)
        for (s in listOf(GuardState.STARTING, GuardState.CHECKING, GuardState.NO_NETWORK)) assertEquals("$s", State.UNKNOWN, r(s).state)
        assertEquals(Why.PRIVATE_DNS, r(GuardState.PRIVATE_DNS).why); assertEquals(Why.PAUSED, r(GuardState.PAUSED).why); assertEquals(Why.LOCKDOWN, r(GuardState.LOCKDOWN).why)
        assertEquals("another VPN was up for a minute and is gone again", Why.OTHER_VPN, r(GuardState.OFF, GuardEnd.OTHER_VPN, sw = false).why)
        assertEquals(Why.DISCONNECTED, r(GuardState.OFF, GuardEnd.DISCONNECTED, sw = false).why)
        // A night in airplane mode: no notice, and still known as working before.
        var m = working(NETWORK)
        for (i in 1..40) { val x = see(m, t0 + i * 900_000L, r(GuardState.NO_NETWORK)); assertNull(x.notice); assertTrue(x.stops.isEmpty()); m = x.memory }
        assertEquals(1, confirmed(m, t0 + day, r(GuardState.PRIVATE_DNS)).stops.size)
    }
    @Test fun `a short pause of network guard is not a stop, a lasting one is`() {
        val paused = Reading(NETWORK, State.STOPPED, Why.PAUSED)
        val a = see(working(NETWORK), t0 + 1_000, paused)
        assertTrue(a.recheckInMs!! > 15 * 60_000L)
        assertTrue(see(a.memory, t0 + 300_000, paused).stops.isEmpty())
        assertTrue("back by itself", see(a.memory, t0 + 400_000, Reading(NETWORK, State.WORKING)).stops.isEmpty())
        assertEquals(1, see(a.memory, t0 + 1_000 + WatchEngine.PAUSE_SETTLE_MS, paused).newStops.size)
    }
    @Test fun `every sentence is complete and family text names no one`() {
        for (p in Protection.entries) for (w in Why.entries.filter { it != Why.NONE }) {
            val s = Stop(p, w, t0)
            for (x in listOf(GuardianText.title(listOf(s)), GuardianText.text(listOf(s)), GuardianText.detail(s))) { assertTrue(x.length in 8..260); assertFalse(x.contains("  ")) }
        }
        val all = GuardianText.familyStopped(Protection.entries.filter { it.tellFamily }.map { Stop(it, Why.ACCESS, t0) })
        assertTrue("server keeps 200 characters, was ${all.length}", all.length <= 200)
        for (i in GateItem.entries) assertTrue(GuardianText.familySwitched(i, true).length <= 200)
        assertTrue(GuardianText.FAMILY_KIND.length <= 20)
    }

    @Test fun `the blocked internet setting is listed but not announced twice`() {
        val p = Protection.NETWORK
        val working = WatchEngine.observe(emptyMap(), listOf(Reading(p, State.WORKING)), 1_000).memory
        val seen = WatchEngine.observe(working, listOf(Reading(p, State.STOPPED, Why.LOCKDOWN)), 2_000).memory
        val r = WatchEngine.observe(seen, listOf(Reading(p, State.STOPPED, Why.LOCKDOWN)), 2_000 + WatchEngine.SETTLE_MS)
        assertEquals(listOf(p), r.stops.map { it.protection }); assertFalse(r.notice!!.loud)
    }
}
