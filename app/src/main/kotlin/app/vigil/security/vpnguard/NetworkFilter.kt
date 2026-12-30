package app.vigil.security.vpnguard

import android.content.Context
import androidx.core.content.edit

/**
 * What Vigil's two network filters (Network Guard and the Vigil VPN) are doing, as one answer.
 *
 * Parental controls, Protection watch, Change Watch and the web filter check all ask here. They used to ask in their own
 * ways and read "not proven at this moment" as "switched off", for example in airplane mode.
 */
data class FilterState(val guard: GuardStatus, val guardHoldsVpn: Boolean, val vpn: VpnState) {
    /** Lookups are known to pass through Vigil right now. The only state that may be shown as protecting. */
    val proven: Boolean get() = guard.active || vpn == VpnState.CONNECTED

    /**
     * Switched on and in place: working, or only waiting for a network or for its own test. False when lookups go around
     * it (Private DNS, stepped aside) and when it is off.
     */
    val inPlace: Boolean get() = vpn == VpnState.CONNECTED || vpn == VpnState.RECONNECTING || when (guard.state) {
        GuardState.STARTING, GuardState.CHECKING, GuardState.ACTIVE, GuardState.NO_NETWORK, GuardState.LOCKDOWN -> true
        GuardState.OFF, GuardState.PRIVATE_DNS, GuardState.PAUSED -> false
    }

    /** Android's one VPN slot is Vigil's, so a VPN on this phone is not somebody else's. */
    val holdsVpn: Boolean get() = guardHoldsVpn || vpn == VpnState.CONNECTED || vpn == VpnState.RECONNECTING

    /** The Vigil VPN is up or on its way, which replaces Network Guard. */
    val vpnWanted: Boolean get() = vpn == VpnState.CONNECTED || vpn == VpnState.CONNECTING || vpn == VpnState.RECONNECTING
}

object NetworkFilter {
    fun now() = FilterState(LocalVpnService.status.value, LocalVpnService.holdsVpn, VigilVpnService.connectionState.value)
}

/** How Network Guard ended, when it was not switched off in Vigil. */
enum class GuardEnd { NONE, DISCONNECTED, OTHER_VPN, FAILED }

/**
 * Remembers [GuardEnd] on the phone. The guard's own switch goes off whenever it ends, so the switch alone can't tell "the
 * person turned it off" from "another VPN took its place for a minute".
 */
object GuardMemory {
    private fun sp(ctx: Context) = ctx.applicationContext.getSharedPreferences("vigil_network_guard", Context.MODE_PRIVATE)
    fun end(ctx: Context): GuardEnd = sp(ctx).getString("end", null).let { s -> GuardEnd.entries.firstOrNull { it.name == s } ?: GuardEnd.NONE }
    fun setEnd(ctx: Context, e: GuardEnd) = sp(ctx).edit { putString("end", e.name) }
}
