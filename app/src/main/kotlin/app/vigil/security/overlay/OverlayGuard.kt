package app.vigil.security.overlay

import android.app.Activity
import android.content.ComponentName
import android.content.Context
import android.os.Build
import android.provider.Settings
import android.view.WindowManager

/** Hardening for Vigil's own windows: no screenshots/screen-recording of the vault, no overlays above it, no obscured touches. */
object OverlayGuard {
    fun harden(activity: Activity, sensitive: () -> Boolean = { true }) {
        ObscuredGesture.attach(activity, sensitive)
        setCaptureBlocked(activity, true)
        if (Build.VERSION.SDK_INT >= 31) runCatching { activity.window.setHideOverlayWindows(true) }
        activity.window.decorView.filterTouchesWhenObscured = true
    }
    internal fun captureBlocked(activity: Activity) =
        activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0

    /** Capture permission is independent of overlay and obscured-touch protection. */
    internal fun setCaptureBlocked(activity: Activity, blocked: Boolean) {
        if (captureBlocked(activity) == blocked) return
        if (blocked) activity.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        else activity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }
    fun isAccessibilityEnabled(ctx: Context): Boolean {
        val enabled = Settings.Secure.getString(ctx.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES) ?: return false
        val me = ComponentName(ctx, VigilAccessibilityService::class.java).flattenToString()
        return enabled.split(':').any { it.equals(me, true) || it.equals(ComponentName(ctx, VigilAccessibilityService::class.java).flattenToShortString(), true) }
    }
    fun isNotificationListenerEnabled(ctx: Context): Boolean {
        val enabled = Settings.Secure.getString(ctx.contentResolver, "enabled_notification_listeners") ?: return false
        val target = android.content.ComponentName(ctx,app.vigil.security.screening.VigilNotificationListener::class.java)
        return enabled.split(':').any { android.content.ComponentName.unflattenFromString(it) == target }
    }
}
