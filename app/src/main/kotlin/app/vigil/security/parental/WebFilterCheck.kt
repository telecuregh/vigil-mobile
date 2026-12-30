package app.vigil.security.parental

import android.content.Context
import android.net.ConnectivityManager
import android.os.SystemClock
import android.provider.Settings
import app.vigil.security.license.Licensing
import app.vigil.security.overlay.VigilAccessibilityService
import app.vigil.security.vpnguard.NetworkFilter
import app.vigil.security.vpnguard.VpnState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.InetAddress

/**
 * Finds out whether the whole-phone web filter really sees this phone's lookups, instead of trusting that a switch is on.
 *
 * With Network Guard, Vigil looks up a made-up name and waits for it to come past its own filter. The name ends in
 * ".invalid", which is reserved and can never exist, and the filter answers it itself, so nothing leaves the phone.
 * The Vigil VPN carries every app except Vigil, so there the proof is that another app's lookup came past recently.
 */
object WebFilterCheck {
    private const val FRESH_MS = 10 * 60_000L
    @Volatile private var lastLookup = 0L
    @Volatile private var lastProbe = ""

    /** Called by the DNS filter for every name. True when the name is Vigil's own probe. */
    internal fun sawLookup(domain: String): Boolean {
        val d = domain.trimEnd('.').lowercase()
        if (FilterProbe.isProbe(d)) { lastProbe = d; return true }
        lastLookup = SystemClock.elapsedRealtime()
        return false
    }

    /** What to show before the check is done: never "filtering every app" without proof. */
    fun quick(ctx: Context): WebFilterState = state(ctx, null)

    suspend fun run(ctx: Context): WebFilterState = withContext(Dispatchers.IO) {
        val f = NetworkFilter.now()
        val seen = when {
            f.guard.active -> probe()
            f.inPlace && f.vpn != VpnState.CONNECTED -> null      // waiting for a network or its own test: neither proven nor broken
            f.vpn == VpnState.CONNECTED -> lastLookup > 0 && SystemClock.elapsedRealtime() - lastLookup < FRESH_MS
            else -> false
        }
        state(ctx, seen)
    }

    private fun probe(): Boolean {
        val name = FilterProbe.newName()
        runCatching { InetAddress.getByName(name) }        // always fails; what matters is whether the filter saw it
        return lastProbe == name
    }

    private fun state(ctx: Context, seen: Boolean?) = WebFilterRules.state(
        on = ContentFilter.getConfig().enabled || ContentFilter.profileOverride,
        inPlan = Licensing.has(Licensing.Feature.PARENTAL),
        readsBrowsers = VigilAccessibilityService.connected.value,
        networkOn = NetworkFilter.now().inPlace,
        networkSeen = seen,
        privateDnsProvider = privateDnsProvider(ctx),
    )

    /** Someone chose a private DNS provider in Android: lookups then go straight to it, around any filter on the phone. */
    fun privateDnsProvider(ctx: Context): Boolean {
        if (runCatching { Settings.Global.getString(ctx.contentResolver, "private_dns_mode") }.getOrNull() == "hostname") return true
        val cm = ctx.getSystemService(ConnectivityManager::class.java) ?: return false
        return runCatching { cm.getLinkProperties(cm.activeNetwork)?.privateDnsServerName != null }.getOrDefault(false)
    }
}
