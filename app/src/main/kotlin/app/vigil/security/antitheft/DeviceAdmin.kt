package app.vigil.security.antitheft

import android.app.admin.DeviceAdminReceiver
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Severity

/**
 * Anti-theft (task #3). An empty DeviceAdminReceiver is the one Android API that lets a normal,
 * non-system app lock the whole screen or wipe the whole device on command — the same permission
 * level as "Find My Device". The user must explicitly activate it (Settings throws up its own
 * confirmation UI); Vigil never does anything with it unless an org admin sends LOCK_DEVICE or
 * WIPE_DEVICE, both logged locally before acting. Those commands reach this code only after the phone's
 * own brake has accepted them (enterprise/CommandBrake.kt): signed by the Vigil server for this phone,
 * not older than 24 hours, never carried out twice, and at most one erase an hour.
 */
class VigilDeviceAdminReceiver : DeviceAdminReceiver() {
    override fun onEnabled(ctx: Context, intent: Intent) {
        EventLog.add(EventKind.SYSTEM, Severity.INFO, "Device admin activated", "Remote lock/wipe (anti-theft) is now available to your organization, if enrolled.")
    }
    /** Shown by Android on the "Deactivate this device admin app?" screen, before anything is turned off. */
    override fun onDisableRequested(ctx: Context, intent: Intent): CharSequence {
        runCatching { app.vigil.security.parental.ParentalPin.init(ctx); app.vigil.security.parental.ParentalPin.onAdminDeactivateAttempt() }
        return "Turning this off stops remote lock, wipe and find-my-phone for this phone. If parental controls are on, this is recorded as a tamper attempt."
    }
    override fun onDisabled(ctx: Context, intent: Intent) {
        EventLog.add(EventKind.SYSTEM, Severity.MEDIUM, "Device admin deactivated", "Remote lock/wipe is no longer available.")
    }
}

object DeviceAdmin {
    private fun component(ctx: Context) = ComponentName(ctx, VigilDeviceAdminReceiver::class.java)
    private fun dpm(ctx: Context) = ctx.getSystemService(DevicePolicyManager::class.java)

    fun isActive(ctx: Context): Boolean = runCatching { dpm(ctx).isAdminActive(component(ctx)) }.getOrDefault(false)

    /** Launches the system's own "Activate this device admin app?" screen — Vigil cannot skip this confirmation. */
    fun requestActivationIntent(ctx: Context): Intent = Intent(DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN).apply {
        putExtra(DevicePolicyManager.EXTRA_DEVICE_ADMIN, component(ctx))
        // Shown by Android on its own confirmation screen, so it says plainly what turning this on allows.
        putExtra(DevicePolicyManager.EXTRA_ADD_EXPLANATION, "Lets your organization lock this phone, or erase everything on it, from the ShieldLark console if it is lost or stolen. Erasing cannot be undone. " +
            "ShieldLark only obeys a lock or erase command that the ShieldLark server signed for this phone, and it tells you each time. You can turn this off again in Android's Settings under Device admin apps.")
        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }

    /** LOCK_DEVICE command: locks the screen immediately, same as pressing the power button + requiring the real unlock method. */
    fun lockNow(ctx: Context): String {
        if (!isActive(ctx)) return "device admin not activated — cannot lock the device (vault-only lock still available)"
        return runCatching { dpm(ctx).lockNow(); "device locked" }.getOrElse { "lock failed: ${it.message}" }
    }

    /** WIPE_DEVICE command: full factory reset. Irreversible — only ever queued by an org admin, never by this app on its own, and only acted on when this user already activated device admin. */
    fun wipeDevice(ctx: Context): String {
        if (!isActive(ctx)) return "device admin not activated — cannot wipe the device (vault-only wipe still available)"
        EventLog.add(EventKind.SYSTEM, Severity.CRITICAL, "Remote wipe triggered", "An administrator remotely wiped this device via anti-theft.")
        return runCatching {
            // Android 14+ only factory-resets through wipeDevice(); wipeData() there just tries to remove the user and fails on the main user.
            if (android.os.Build.VERSION.SDK_INT >= 34) dpm(ctx).wipeDevice(0) else @Suppress("DEPRECATION") dpm(ctx).wipeData(0)
            "wipe initiated"
        }.getOrElse { "wipe failed: ${it.message}" }
    }
}
