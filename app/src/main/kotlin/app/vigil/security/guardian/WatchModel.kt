package app.vigil.security.guardian

import app.vigil.security.vpnguard.FilterState
import app.vigil.security.vpnguard.GuardEnd
import app.vigil.security.vpnguard.GuardState
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.MapSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json

/** A protection the watch keeps an eye on. [guard] ones are services that must keep running; the rest are Android permissions. */
enum class Protection(val key: String, val label: String, val guard: Boolean = false, val tellFamily: Boolean = false) {
    CALLS("calls", "Call screening", tellFamily = true),
    TEXTS("texts", "Text message screening", tellFamily = true),
    CHATS("chats", "Chat and email screening", tellFamily = true),
    SCREEN("screen", "Screen protection", tellFamily = true),
    ALERTS("alerts", "ShieldLark's alerts", tellFamily = true),
    NETWORK("network", "Network Guard", guard = true),
    CELL("cell", "Cell Guard", guard = true),
    TRACKERS("trackers", "Tracker Watch", guard = true),
    DRIVES("drives", "Drive safety", guard = true),
    DOWNLOADS("downloads", "Download checks"),
    ;
    companion object { fun of(key: String?): Protection? = entries.firstOrNull { it.key == key } }
}

/** What the phone says right now. CHOSEN_OFF: switched off in Vigil, or not in this plan. UNKNOWN: could not be read. */
enum class State { WORKING, CHOSEN_OFF, STOPPED, UNKNOWN }

enum class Why {
    NONE, ROLE, PERMISSION, ACCESS, BLOCKED, NOT_RUNNING, OTHER_VPN, FAILED, ADVANCED_PROTECTION, DISCONNECTED, PRIVATE_DNS, PAUSED, LOCKDOWN;
    /** Someone changed a setting. The others are Android or another app stopping a service, which is no news for a family. */
    val byPerson: Boolean get() = this == ROLE || this == PERMISSION || this == ACCESS || this == BLOCKED
}

data class Reading(val protection: Protection, val state: State, val why: Why = Why.NONE)

/** What is remembered about one protection. Times are wall-clock milliseconds; 0 means "never" or "not now". */
@Serializable
data class Memory(
    val workingAt: Long = 0,
    val stoppedAt: Long = 0,
    val why: Why = Why.NONE,
    /** Passed the settling time, so it is shown. */
    val confirmed: Boolean = false,
    /** This stop has already had its one notice. */
    val announced: Boolean = false,
    /** Last time this protection made a notice sound. */
    val noticedAt: Long = 0,
    /** The person said "Leave it off". */
    val left: Boolean = false,
    /** This stop was already passed on to the family step (whether or not sharing was on). */
    val told: Boolean = false,
)

data class Stop(val protection: Protection, val why: Why, val since: Long)

/** The one grouped notice. [loud] false means only update a notice that is still showing. */
data class Notice(val stops: List<Stop>, val loud: Boolean)

data class WatchResult(
    val memory: Map<String, Memory>,
    /** Everything that is stopped, confirmed and not left off on purpose. Drives the card in the app. */
    val stops: List<Stop>,
    val notice: Notice?,
    val clearNotice: Boolean,
    val newStops: List<Stop>,
    val back: List<Protection>,
    val tellFamily: List<Stop>,
    /** Look again after this long, because something is stopped but has not settled yet. */
    val recheckInMs: Long?,
)

/**
 * Decides when a protection has really stopped and whether to say so.
 *
 * A protection counts only if it was seen working before, so nobody is nagged about something they never set up. A stop
 * must still be there after [SETTLE_MS] (an app update or a quick off-and-on is not a stop). Each stop gets one notice,
 * and the same protection makes a sound at most once in [QUIET_MS].
 */
object WatchEngine {
    const val SETTLE_MS = 30_000L
    /** Network Guard steps aside and comes back by itself after a minute or a few; only a pause that lasts is a stop. */
    const val PAUSE_SETTLE_MS = 20 * 60_000L
    const val QUIET_MS = 7 * 86_400_000L

    fun observe(
        old: Map<String, Memory>, readings: List<Reading>, now: Long,
        canNotify: Boolean = true, afterRestart: Boolean = false,
    ): WatchResult {
        val mem = LinkedHashMap(old)
        val newStops = ArrayList<Stop>(); val back = ArrayList<Protection>(); val family = ArrayList<Stop>()
        var recheck: Long? = null
        for (r in readings) {
            val p = r.protection
            val m = mem[p.key]
            when (r.state) {
                State.UNKNOWN -> Unit
                State.CHOSEN_OFF -> mem.remove(p.key)
                State.WORKING -> {
                    if (m?.confirmed == true && !m.left) back += p
                    mem[p.key] = Memory(workingAt = now, noticedAt = m?.noticedAt ?: 0)
                }
                State.STOPPED -> {
                    // After a restart a guard's own switch is proof enough that the person wants it running.
                    val resume = afterRestart && p.guard
                    if ((m == null || m.workingAt == 0L) && m?.confirmed != true && !resume) continue
                    val was = m ?: Memory()
                    // A stop time in the future means the clock was moved back: start counting again.
                    val since = if (was.stoppedAt in 1..now) was.stoppedAt else now
                    val settle = if (r.why == Why.PAUSED) PAUSE_SETTLE_MS else SETTLE_MS
                    val sure = was.confirmed || (resume && r.why != Why.PAUSED) || now - since >= settle
                    var next = was.copy(stoppedAt = since, why = r.why, confirmed = sure)
                    if (!sure) recheck = minOf(recheck ?: Long.MAX_VALUE, settle - (now - since) + 2_000)
                    else {
                        if (resume && !was.left) next = next.copy(announced = false)
                        if (!was.confirmed) newStops += Stop(p, r.why, since)
                        if (!next.told) {
                            next = next.copy(told = true)
                            if (p.tellFamily && r.why.byPerson) family += Stop(p, r.why, since)
                        }
                    }
                    mem[p.key] = next
                }
            }
        }
        val stops = Protection.entries.mapNotNull { p -> mem[p.key]?.takeIf { it.confirmed && !it.left }?.let { Stop(p, it.why, it.stoppedAt) } }
        var loud = false
        // When Android blocks notices nothing is marked as said, so it is still said once they are allowed again.
        if (canNotify) for (s in stops) {
            val m = mem.getValue(s.protection.key)
            if (m.announced) continue
            val quietOver = m.noticedAt == 0L || m.noticedAt > now || now - m.noticedAt >= QUIET_MS
            // Network Guard tells about this one itself, at once, so Protection watch only lists it.
            if (s.why != Why.LOCKDOWN && (quietOver || (afterRestart && s.protection.guard))) { loud = true; mem[s.protection.key] = m.copy(announced = true, noticedAt = now) }
            else mem[s.protection.key] = m.copy(announced = true)
        }
        return WatchResult(mem, stops, if (stops.isEmpty() || !canNotify) null else Notice(stops, loud), stops.isEmpty(), newStops, back, family, recheck)
    }

    /** "Leave it off": no more notices about this stop. It is watched again the next time it is seen working. */
    fun leaveOff(old: Map<String, Memory>, p: Protection): Map<String, Memory> {
        val m = old[p.key] ?: return old
        return if (m.stoppedAt == 0L) old else old + (p.key to m.copy(left = true, announced = true))
    }

    private val json = Json { ignoreUnknownKeys = true; coerceInputValues = true }
    private val ser = MapSerializer(String.serializer(), Memory.serializer())
    fun encode(m: Map<String, Memory>): String = json.encodeToString(ser, m)
    /** Unreadable text starts over: the next check learns again what is working. */
    fun decode(s: String?): Map<String, Memory> = if (s.isNullOrBlank()) emptyMap() else runCatching { json.decodeFromString(ser, s) }.getOrDefault(emptyMap())
}

/** What the phone reports about one permission-style protection. */
object ReadRules {
    /** @param wanted its switch in Vigil is on and the plan includes it. */
    fun granted(p: Protection, wanted: Boolean, works: Boolean?, why: Why): Reading = when {
        !wanted -> Reading(p, State.CHOSEN_OFF)
        works == null -> Reading(p, State.UNKNOWN)
        works -> Reading(p, State.WORKING)
        else -> Reading(p, State.STOPPED, why)
    }

    /** A guard whose permission is gone cannot be resumed by a tap alone, so the missing permission is the reason to show. */
    fun guard(p: Protection, wanted: Boolean, running: Boolean, permitted: Boolean): Reading = when {
        !wanted -> Reading(p, State.CHOSEN_OFF)
        running -> Reading(p, State.WORKING)
        !permitted -> Reading(p, State.STOPPED, Why.PERMISSION)
        else -> Reading(p, State.STOPPED, Why.NOT_RUNNING)
    }

    /**
     * Network Guard says itself what it is doing ([filter]). It clears its own switch whenever it ends, so [end] tells
     * whether that was the person's choice in Vigil.
     */
    fun network(licensed: Boolean, switchOn: Boolean, filter: FilterState, otherVpnUp: Boolean, end: GuardEnd): Reading {
        fun stopped(w: Why) = Reading(Protection.NETWORK, State.STOPPED, w)
        return when {
            !licensed -> Reading(Protection.NETWORK, State.CHOSEN_OFF)
            filter.guard.active -> Reading(Protection.NETWORK, State.WORKING)
            filter.vpnWanted -> Reading(Protection.NETWORK, State.UNKNOWN)   // ShieldLark's own VPN filters the same lookups while it is up
            else -> when (filter.guard.state) {
                // Not proven at this moment, and not stopped either: no network yet, or its test is still running.
                GuardState.ACTIVE, GuardState.STARTING, GuardState.CHECKING, GuardState.NO_NETWORK -> Reading(Protection.NETWORK, State.UNKNOWN)
                GuardState.PRIVATE_DNS -> stopped(Why.PRIVATE_DNS)
                GuardState.PAUSED -> stopped(Why.PAUSED)
                GuardState.LOCKDOWN -> stopped(Why.LOCKDOWN)
                GuardState.OFF -> when {
                    end == GuardEnd.OTHER_VPN || (otherVpnUp && (switchOn || end != GuardEnd.NONE)) -> stopped(Why.OTHER_VPN)
                    end == GuardEnd.DISCONNECTED -> stopped(Why.DISCONNECTED)
                    end == GuardEnd.FAILED -> stopped(Why.FAILED)
                    switchOn -> stopped(Why.NOT_RUNNING)
                    else -> Reading(Protection.NETWORK, State.CHOSEN_OFF)
                }
            }
        }
    }
}

/** What may be started again without the person, after a restart or an update of Vigil. */
object ResumeRules {
    /** Android starts a location service from the background only when location is allowed all the time. */
    fun location(wanted: Boolean, running: Boolean, permitted: Boolean, allTheTime: Boolean) = wanted && !running && permitted && allTheTime

    /** Never while another VPN is up: asking Android for the VPN slot would disconnect it. Without a network the guard waits for one by itself. */
    fun network(wanted: Boolean, running: Boolean, anyVpnUp: Boolean) = wanted && !running && !anyVpnUp
}
