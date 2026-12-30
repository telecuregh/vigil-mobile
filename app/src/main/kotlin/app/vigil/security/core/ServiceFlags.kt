package app.vigil.security.core

import kotlinx.coroutines.flow.MutableStateFlow

/**
 * Services Vigil's server can switch off for everyone from the admin console. While Vigil VPN is off it is hidden
 * everywhere in the app (VPN screen, plans, paywall, Protect hub) and can't connect. Remembered between launches;
 * refreshed from the server at start, when the VPN screen opens, and from any "off" answer.
 */
object ServiceFlags {
    val vigilVpn = MutableStateFlow(true)
    fun load() { vigilVpn.value = runCatching { Prefs.vigilVpnOffered }.getOrDefault(true) }
    fun setVigilVpn(on: Boolean) {
        runCatching { if (Prefs.vigilVpnOffered != on) Prefs.vigilVpnOffered = on }
        vigilVpn.value = on
    }
}
