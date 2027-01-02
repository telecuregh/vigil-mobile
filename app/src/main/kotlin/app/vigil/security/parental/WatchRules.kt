package app.vigil.security.parental

import kotlinx.serialization.Serializable

/**
 * What a paired parent can be told. Only these fixed kinds ever leave the phone: never an app name, a website, a
 * message or a place. The server holds the same list (server/src/routes/parental.ts) and writes the wording itself.
 * [local] is what the child's own phone shows for the same event.
 */
enum class ParentEvent(val local: String) {
    CONTROLS_ON("Parental controls were turned on"),
    CONTROLS_OFF("Parental controls were turned off"),
    ACCESSIBILITY_OFF("ShieldLark's accessibility access was turned off, so apps can't be limited"),
    USAGE_ACCESS_OFF("ShieldLark's usage access was turned off, so screen time can't be measured"),
    DEVICE_ADMIN_OFF("ShieldLark's device admin was turned off"),
    WEB_FILTER_OFF("The web filter stopped covering the whole phone"),
    SETTINGS_OPENED("Someone opened the Android settings that switch ShieldLark off"),
    CLOCK_CHANGED("The phone's clock or time zone was changed by hand. Limits go on by the old time"),
    PIN_LOCKOUT("Someone entered a wrong parental PIN or code too many times"),
    PIN_RESET_STARTED("Someone started a slow parental PIN reset"),
    PIN_RESET("The parental PIN was reset"),
    PIN_REMOVED("The parental PIN was removed"),
    NOTICE_HIDDEN("The \"controls are on\" notice was hidden on this phone, so ShieldLark stopped sending updates"),
}

/** What the phone looks like right now. */
data class PhoneState(
    val controlsOn: Boolean,
    val accessibility: Boolean,
    val usageAccess: Boolean,
    val deviceAdmin: Boolean,
    /** The parent asked for website filtering. */
    val webFilterWanted: Boolean,
    /** Network Guard or the Vigil VPN is in place (FilterState.inPlace), so the filter covers every app, also while there is no network. */
    val webFilterNetwork: Boolean,
)

/** What was true at the last check. Kept on the phone so a change made while Vigil was closed is still noticed. */
@Serializable
data class WatchMemory(
    val controlsOn: Boolean = false,
    val accessibility: Boolean = false,
    val usageAccess: Boolean = false,
    val deviceAdmin: Boolean = false,
    val webNetwork: Boolean = false,
    val webDownSince: Long = 0,
)

object WatchRules {
    /** A VPN drops for a moment when Wi-Fi changes; only a lasting stop is worth telling a parent. */
    const val WEB_GRACE_MS = 10 * 60_000L
    /** The same kind of event is sent at most once in this time. */
    const val REPEAT_MS = 10 * 60_000L

    /** Compares the phone with the last check. Something that was never on is not "turned off", so it isn't reported. */
    fun compare(last: WatchMemory, now: PhoneState, timeMs: Long): Pair<List<ParentEvent>, WatchMemory> {
        val events = ArrayList<ParentEvent>()
        if (!now.controlsOn) {
            if (last.controlsOn) events += ParentEvent.CONTROLS_OFF
            return events to WatchMemory()
        }
        if (!last.controlsOn) events += ParentEvent.CONTROLS_ON
        else {
            if (last.accessibility && !now.accessibility) events += ParentEvent.ACCESSIBILITY_OFF
            if (last.usageAccess && !now.usageAccess) events += ParentEvent.USAGE_ACCESS_OFF
            if (last.deviceAdmin && !now.deviceAdmin) events += ParentEvent.DEVICE_ADMIN_OFF
        }
        var network = now.webFilterWanted && now.webFilterNetwork
        var downSince = 0L
        if (last.controlsOn && last.webNetwork && now.webFilterWanted && !now.webFilterNetwork) {
            val since = if (last.webDownSince in 1..timeMs) last.webDownSince else timeMs
            if (timeMs - since >= WEB_GRACE_MS) events += ParentEvent.WEB_FILTER_OFF
            else { network = true; downSince = since }     // still waiting: remember that it had been running
        }
        return events to WatchMemory(true, now.accessibility, now.usageAccess, now.deviceAdmin, network, downSince)
    }

    fun mayRepeat(lastSentMs: Long?, nowMs: Long): Boolean = lastSentMs == null || nowMs < lastSentMs || nowMs - lastSentMs >= REPEAT_MS
}

/**
 * The made-up name the web filter check looks up. Not the same beginning as Network Guard's own test ([SelfCheck] in
 * vpnguard, "vigil-check-"): the guard answers its own names first, and then this check would never see its lookup arrive.
 */
object FilterProbe {
    private const val PREFIX = "vigil-filter-test-"
    fun newName(): String = PREFIX + java.util.UUID.randomUUID().toString().take(8) + ".invalid"
    fun isProbe(name: String) = name.startsWith(PREFIX) && name.endsWith(".invalid")
}

/** What the web filter is really doing. Only [EVERY_APP] and [BROWSERS] may be shown as filtering. */
enum class WebFilterState { OFF, NOT_IN_PLAN, NOT_FILTERING, BROWSERS, CHECKING, EVERY_APP }

object WebFilterRules {
    /**
     * [networkSeen] is proof, not a setting: a lookup from this phone really reached Vigil's filter a moment ago. Null
     * while that check is still running. With a private DNS provider set in Android, lookups go straight to that
     * provider, so the network filter can't be working whatever else is switched on.
     */
    fun state(on: Boolean, inPlan: Boolean, readsBrowsers: Boolean, networkOn: Boolean, networkSeen: Boolean?, privateDnsProvider: Boolean): WebFilterState = when {
        !on -> WebFilterState.OFF
        !inPlan -> WebFilterState.NOT_IN_PLAN
        networkOn && !privateDnsProvider && networkSeen == true -> WebFilterState.EVERY_APP
        networkOn && !privateDnsProvider && networkSeen == null -> WebFilterState.CHECKING
        readsBrowsers -> WebFilterState.BROWSERS
        else -> WebFilterState.NOT_FILTERING
    }
}
