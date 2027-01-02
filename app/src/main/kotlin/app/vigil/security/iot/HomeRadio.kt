package app.vigil.security.iot

import android.Manifest
import android.annotation.TargetApi
import android.content.Context
import android.content.pm.PackageManager
import android.location.LocationManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

internal sealed interface WifiSelection

// Only the screen may show the current SSID. Store neither the name nor the address.
internal data class HomeWifi(val network: Network, val key: String, val label: String) : WifiSelection {
    override fun toString() = "HomeWifi(redacted)"
}

internal enum class WifiIssue : WifiSelection {
    OFF, DISCONNECTED, VPN, LOCATION_OFF, PRECISE, HIDDEN, CHANGED, UNAVAILABLE
}

internal fun wifiIssue(wifiOn: Boolean, wifiRoute: Boolean, vpn: Boolean, locationOn: Boolean,
                       precise: Boolean): WifiIssue? = when {
    !wifiOn -> WifiIssue.OFF
    vpn -> WifiIssue.VPN
    !wifiRoute -> WifiIssue.DISCONNECTED
    !locationOn -> WifiIssue.LOCATION_OFF
    !precise -> WifiIssue.PRECISE
    else -> null
}

internal object HomeRadio {
    private fun issue(ctx: Context, wifi: WifiManager, caps: NetworkCapabilities?): WifiIssue? =
        wifiIssue(
            wifi.isWifiEnabled,
            caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true,
            caps != null && (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
                !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)),
            ctx.getSystemService(LocationManager::class.java)?.isLocationEnabled == true,
            ctx.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
        )

    private fun reading(net: Network, info: WifiInfo?): HomeWifi? {
        val name = info?.ssid ?: return null
        val key = wifiKey(name, info.bssid) ?: return null
        val label = homeText(name.removeSurrounding("\""))
        return if (label.isBlank()) null else HomeWifi(net, key, label)
    }

    /** Android 12+ redacts WifiInfo by default. Ask for the selected network only and unregister
     * promptly, including on navigation, timeout, or a switch to another access point. */
    @TargetApi(31)
    private suspend fun fromCallback(cm: ConnectivityManager, expected: Network): HomeWifi? {
        val answer = CompletableDeferred<HomeWifi?>()
        val callback = object : ConnectivityManager.NetworkCallback(ConnectivityManager.NetworkCallback.FLAG_INCLUDE_LOCATION_INFO) {
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                if (network != expected || !caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                    !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                    answer.complete(null)
                    return
                }
                // A reconnect can deliver redacted data first. Wait briefly for a usable update.
                reading(network, caps.transportInfo as? WifiInfo)?.let { answer.complete(it) }
            }
            override fun onLost(network: Network) {
                if (network == expected) answer.complete(null)
            }
        }
        cm.registerDefaultNetworkCallback(callback)
        return try {
            withTimeoutOrNull(1800) { answer.await() }
        } finally {
            runCatching { cm.unregisterNetworkCallback(callback) }
            answer.cancel()
        }
    }

    @Suppress("DEPRECATION")
    suspend fun identify(ctx: Context): WifiSelection = withContext(Dispatchers.IO) {
        try {
            val cm = ctx.getSystemService(ConnectivityManager::class.java) ?: return@withContext WifiIssue.UNAVAILABLE
            val wifi = ctx.applicationContext.getSystemService(WifiManager::class.java)
                ?: return@withContext WifiIssue.UNAVAILABLE
            val net = cm.activeNetwork
            issue(ctx, wifi, net?.let(cm::getNetworkCapabilities))?.let { return@withContext it }
            if (net == null) return@withContext WifiIssue.DISCONNECTED
            val modern = if (Build.VERSION.SDK_INT >= 31) {
                try { fromCallback(cm, net) }
                catch (e: CancellationException) { throw e }
                catch (_: RuntimeException) { null }
            } else null
            // Android 10/11 and vendor implementations without usable transportInfo.
            val result = modern ?: reading(net, wifi.connectionInfo)
            if (cm.activeNetwork != net) return@withContext WifiIssue.CHANGED
            issue(ctx, wifi, cm.getNetworkCapabilities(net)) ?: result ?: WifiIssue.HIDDEN
        } catch (e: CancellationException) { throw e }
        catch (_: SecurityException) {
            if (ctx.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) != PackageManager.PERMISSION_GRANTED)
                WifiIssue.PRECISE else WifiIssue.HIDDEN
        } catch (_: RuntimeException) { WifiIssue.UNAVAILABLE }
    }

    suspend fun current(ctx: Context): HomeWifi? = identify(ctx) as? HomeWifi

    // Network-scoped Android discovery only. No service resolution, sockets, connection
    // attempts or Bluetooth. Older Android discovery could include unrelated networks.
    suspend fun advertised(ctx: Context, home: HomeWifi, allowed: () -> Boolean): Set<Pair<String,String>>? {
        if (Build.VERSION.SDK_INT < 33) return null
        val nsd = ctx.getSystemService(NsdManager::class.java) ?: return null
        val found = ConcurrentHashMap.newKeySet<Pair<String,String>>()
        val running = ConcurrentHashMap.newKeySet<String>()
        val listeners = mutableListOf<NsdManager.DiscoveryListener>()
        val done = AtomicBoolean()
        try {
            for (type in HomeLedger.TYPES.keys) {
                if (!allowed()) return null
                val listener = object : NsdManager.DiscoveryListener {
                    override fun onDiscoveryStarted(serviceType: String) { running.add(type) }
                    override fun onDiscoveryStopped(serviceType: String) { running.remove(type) }
                    override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) { running.remove(type) }
                    override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) = Unit
                    override fun onServiceFound(info: NsdServiceInfo) {
                        if (!done.get() && info.network == home.network && found.size < 96)
                            found.add(homeText(info.serviceName) to type)
                    }
                    override fun onServiceLost(info: NsdServiceInfo) {
                        found.remove(homeText(info.serviceName) to type)
                    }
                }
                runCatching {
                    nsd.discoverServices(type, NsdManager.PROTOCOL_DNS_SD, home.network, ctx.mainExecutor, listener)
                    listeners.add(listener)
                }
            }
            if (listeners.isEmpty()) return null
            repeat(5) {
                delay(1000)
                if (!allowed() || current(ctx) != home) return null
            }
            if (running.isEmpty()) return null
            return found.toSet()
        } finally {
            done.set(true)
            listeners.forEach { runCatching { nsd.stopServiceDiscovery(it) } }
        }
    }
}
