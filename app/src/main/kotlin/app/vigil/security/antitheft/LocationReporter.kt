package app.vigil.security.antitheft

import android.content.Context
import android.location.Location
import android.location.LocationListener
import android.location.LocationManager
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import androidx.core.content.ContextCompat
import app.vigil.security.sos.SosPlace
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume

/**
 * One-shot location fix using the plain Android LocationManager — deliberately NOT Google Play
 * Services FusedLocationProvider: this codebase has no GMS dependency anywhere (see build.gradle.kts),
 * so every other security app someone might not trust is not pulled in as a side effect of anti-theft.
 * Only ever called after a LOCATE command or the user tapping "find my device" — never a background poll.
 */
object LocationReporter {
    private const val TIMEOUT_MS = 20_000L

    /** Where that is and how old it is, measured with the clock that nobody can set. */
    fun place(l: Location) = SosPlace(l.latitude, l.longitude, System.currentTimeMillis() - (SystemClock.elapsedRealtimeNanos() - l.elapsedRealtimeNanos).coerceAtLeast(0) / 1_000_000L)

    /** The last place Android remembers, however old. */
    fun lastKnown(ctx: Context): SosPlace? {
        val lm = ctx.getSystemService(LocationManager::class.java) ?: return null
        return listOf(LocationManager.GPS_PROVIDER, LocationManager.NETWORK_PROVIDER, LocationManager.PASSIVE_PROVIDER)
            .mapNotNull { runCatching { @Suppress("MissingPermission") lm.getLastKnownLocation(it) }.getOrNull() }.map(::place).maxByOrNull { it.at }
    }

    suspend fun getOneShotLocation(ctx: Context, timeoutMs: Long = TIMEOUT_MS): Location? {
        if (ContextCompat.checkSelfPermission(ctx, android.Manifest.permission.ACCESS_FINE_LOCATION) != android.content.pm.PackageManager.PERMISSION_GRANTED &&
            ContextCompat.checkSelfPermission(ctx, android.Manifest.permission.ACCESS_COARSE_LOCATION) != android.content.pm.PackageManager.PERMISSION_GRANTED) return null
        val lm = ctx.getSystemService(LocationManager::class.java) ?: return null
        val providers = listOf(LocationManager.GPS_PROVIDER, LocationManager.NETWORK_PROVIDER, LocationManager.PASSIVE_PROVIDER).filter { runCatching { lm.isProviderEnabled(it) }.getOrDefault(false) }
        if (providers.isEmpty()) return null

        // Prefer a cached last-known fix if it's recent enough — faster, and doesn't need to wait for a new GPS lock.
        val cached = providers.mapNotNull { runCatching { lm.getLastKnownLocation(it) }.getOrNull() }.maxByOrNull { it.time }
        if (cached != null && System.currentTimeMillis() - cached.time < 2 * 60_000) return cached

        return suspendCancellableCoroutine { cont ->
            val resolved = java.util.concurrent.atomic.AtomicBoolean()
            val clock = Handler(Looper.getMainLooper())
            val listeners = mutableListOf<Pair<String, LocationListener>>()
            fun finish(loc: Location?) {
                if (!resolved.compareAndSet(false, true)) return
                listeners.forEach { (_, l) -> runCatching { lm.removeUpdates(l) } }
                clock.removeCallbacksAndMessages(null)
                if (cont.isActive) cont.resume(loc)
            }
            providers.forEach { provider ->
                val listener = object : LocationListener {
                    override fun onLocationChanged(location: Location) = finish(location)
                    @Deprecated("Deprecated in Java") override fun onStatusChanged(p: String?, s: Int, e: Bundle?) {}
                    override fun onProviderEnabled(p: String) {}
                    override fun onProviderDisabled(p: String) {}
                }
                listeners += provider to listener
                runCatching { lm.requestLocationUpdates(provider, 0L, 0f, listener, Looper.getMainLooper()) }
            }
            clock.postDelayed({ finish(cached) }, timeoutMs)
            cont.invokeOnCancellation { clock.removeCallbacksAndMessages(null); listeners.forEach { (_, l) -> runCatching { lm.removeUpdates(l) } } }
        }
    }
}
