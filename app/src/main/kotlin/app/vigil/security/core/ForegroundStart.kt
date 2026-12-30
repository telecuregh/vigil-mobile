package app.vigil.security.core

import android.Manifest
import android.app.ActivityManager
import android.app.Notification
import android.app.Service
import android.content.Context
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Build
import androidx.core.content.ContextCompat

/**
 * Once startForegroundService has been called, Android closes the whole app unless the service calls startForeground,
 * even if the service then stops itself. These keep that promise in the cases where the wanted kind of service is refused.
 */
object ForegroundStart {
    private fun has(ctx: Context, permission: String) = ContextCompat.checkSelfPermission(ctx, permission) == PackageManager.PERMISSION_GRANTED

    /** Android accepts a location service now: location is allowed, and Vigil is on screen or may use location all the time. */
    fun locationAllowed(ctx: Context): Boolean {
        if (!has(ctx, Manifest.permission.ACCESS_FINE_LOCATION) && !has(ctx, Manifest.permission.ACCESS_COARSE_LOCATION)) return false
        if (Build.VERSION.SDK_INT < 29 || has(ctx, Manifest.permission.ACCESS_BACKGROUND_LOCATION)) return true
        val state = ActivityManager.RunningAppProcessInfo()
        ActivityManager.getMyMemoryState(state)
        return state.importance <= ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND
    }

    /**
     * For a service that is about to give up: enters the foreground as a "short service", which needs no permission, and
     * leaves it at once. Its manifest entry must list shortService.
     */
    fun satisfy(service: Service, id: Int, notification: () -> Notification) {
        if (Build.VERSION.SDK_INT < 34) return
        runCatching {
            service.startForeground(id, notification(), ServiceInfo.FOREGROUND_SERVICE_TYPE_SHORT_SERVICE)
            service.stopForeground(Service.STOP_FOREGROUND_REMOVE)
        }.onFailure { CrashReporter.recordCaught("ForegroundStart.satisfy", it) }
    }
}
