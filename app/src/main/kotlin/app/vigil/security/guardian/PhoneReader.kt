package app.vigil.security.guardian

import android.Manifest
import android.app.role.RoleManager
import android.content.Context
import android.content.pm.PackageManager
import android.media.AudioManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.telephony.TelephonyManager
import androidx.core.content.ContextCompat
import app.vigil.security.core.Notifier
import app.vigil.security.core.Prefs
import app.vigil.security.driving.DriveMonitorService
import app.vigil.security.files.DownloadWatcher
import app.vigil.security.license.Licensing
import app.vigil.security.overlay.OverlayGuard
import app.vigil.security.parental.ParentalPin
import app.vigil.security.parental.ParentalWatch
import app.vigil.security.radar.BluetoothTracker
import app.vigil.security.radar.CellGuard
import app.vigil.security.vpnguard.GuardEnd
import app.vigil.security.vpnguard.GuardMemory
import app.vigil.security.vpnguard.NetworkFilter

/** Reads the phone's real permissions, roles and running guards. Nothing here is remembered or assumed. */
internal object PhoneReader {
    fun has(ctx: Context, p: String) = ContextCompat.checkSelfPermission(ctx, p) == PackageManager.PERMISSION_GRANTED

    /** Vigil's accessibility access, or null when the setting can't be read. */
    fun screenAccess(ctx: Context): Boolean? = runCatching { OverlayGuard.isAccessibilityEnabled(ctx) }.getOrNull()

    fun screenWanted(): Boolean {
        return (Prefs.overlayGuard && Licensing.has(Licensing.Feature.OVERLAY_GUARD)) || (Prefs.linkScanOnScreen && Licensing.has(Licensing.Feature.LINK_SCREEN_SCAN)) ||
            (Prefs.emailScreenScan && Licensing.has(Licensing.Feature.EMAIL)) ||
            (Prefs.screenMessageScan && Licensing.has(Licensing.Feature.NOTIFICATION_GUARD)) ||
            (Prefs.lockedApps.isNotEmpty() && Licensing.has(Licensing.Feature.APP_LOCK)) ||
            (Licensing.has(Licensing.Feature.PARENTAL) && runCatching { ParentalPin.isSetup }.getOrDefault(false)) ||
            GuardianPrefs.bankPause
    }

    fun readAll(ctx: Context): List<Reading> = Protection.entries.map { p ->
        // One unreadable item must not hide the others.
        runCatching { read(ctx, p) }.getOrDefault(Reading(p, State.UNKNOWN))
    }

    private fun read(ctx: Context, p: Protection): Reading = when (p) {
        Protection.CALLS -> ReadRules.granted(p, Prefs.callScreening,
            ctx.getSystemService(RoleManager::class.java)?.isRoleHeld(RoleManager.ROLE_CALL_SCREENING), Why.ROLE)
        Protection.TEXTS -> ReadRules.granted(p, Prefs.smsScreening, has(ctx, Manifest.permission.RECEIVE_SMS), Why.PERMISSION)
        Protection.CHATS -> ReadRules.granted(p, Prefs.notifScreening, OverlayGuard.isNotificationListenerEnabled(ctx), Why.ACCESS).let {
            if (it.state == State.WORKING && !app.vigil.security.screening.VigilNotificationListener.connected)
                Reading(p, State.UNKNOWN) else it
        }
        // With parental controls on, their own watch tells about this, so that one event never gives two notices.
        Protection.SCREEN -> if (screenAccess(ctx) != true && ParentalWatch.controlsOn()) Reading(p, State.UNKNOWN) else ReadRules.granted(p, screenWanted(), screenAccess(ctx),
            if (AdvancedProtection.blocksAccessibility(ctx)) Why.ADVANCED_PROTECTION else Why.ACCESS)
        Protection.ALERTS -> ReadRules.granted(p, true, Notifier.canNotify(ctx), Why.BLOCKED)
        // The same for the web filter: parental watch says it stopped covering the phone.
        Protection.NETWORK -> if (ParentalWatch.controlsOn() && app.vigil.security.parental.ContentFilter.getConfig().enabled && !NetworkFilter.now().inPlace) Reading(p, State.UNKNOWN) else ReadRules.network(
            licensed = Licensing.has(Licensing.Feature.VPN_GUARD), switchOn = Prefs.vpnGuardEnabled, filter = NetworkFilter.now(), otherVpnUp = otherVpnUp(ctx), end = guardEnd(ctx))
        Protection.CELL -> ReadRules.guard(p, Prefs.cellGuard, CellGuard.running.value, CellGuard.hasPermissions(ctx))
        Protection.TRACKERS -> ReadRules.guard(p, Prefs.trackerWatch, BluetoothTracker.monitoring.value, trackerPermissions(ctx))
        Protection.DRIVES -> ReadRules.guard(p, Prefs.driveDetection && Licensing.has(Licensing.Feature.DRIVE_SAFETY),
            DriveMonitorService.running.value, has(ctx, Manifest.permission.ACCESS_FINE_LOCATION))
        Protection.DOWNLOADS -> ReadRules.granted(p,
            Prefs.fileWatch && DownloadWatcher.supported() && Licensing.has(Licensing.Feature.FILE_SCAN), DownloadWatcher.hasAccess(), Why.ACCESS)
    }

    fun trackerPermissions(ctx: Context) = has(ctx, Manifest.permission.ACCESS_FINE_LOCATION) && BluetoothTracker.hasScanPermission(ctx)
    fun locationAllTheTime(ctx: Context) = has(ctx, Manifest.permission.ACCESS_BACKGROUND_LOCATION)

    /** How Network Guard ended. Android only says that its VPN was taken away; seeing another VPN now settles who did it. */
    private fun guardEnd(ctx: Context): GuardEnd {
        val end = GuardMemory.end(ctx)
        if (end != GuardEnd.DISCONNECTED || !otherVpnUp(ctx)) return end
        GuardMemory.setEnd(ctx, GuardEnd.OTHER_VPN)
        return GuardEnd.OTHER_VPN
    }

    /** Another app's VPN. Vigil's own tunnel looks the same to Android, so it is ruled out first. */
    fun otherVpnUp(ctx: Context): Boolean {
        if (NetworkFilter.now().holdsVpn) return false
        val cm = ctx.getSystemService(ConnectivityManager::class.java) ?: return false
        @Suppress("DEPRECATION")
        return cm.allNetworks.any { cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true }
    }

    /** A phone call or an app call (WhatsApp and similar). Works without any permission; the phone state is used when allowed. */
    fun inCall(ctx: Context): Boolean {
        val mode = runCatching { ctx.getSystemService(AudioManager::class.java)?.mode }.getOrNull()
        return mode == AudioManager.MODE_IN_CALL || mode == AudioManager.MODE_IN_COMMUNICATION || offHook(ctx)
    }

    /** False also when Android does not let Vigil read the phone state. */
    fun offHook(ctx: Context): Boolean = runCatching {
        // The newer per-subscription call only knows the default SIM. This one covers every call on the phone, either SIM.
        @Suppress("DEPRECATION")
        ctx.getSystemService(TelephonyManager::class.java).callState == TelephonyManager.CALL_STATE_OFFHOOK
    }.getOrDefault(false)
}
