package app.vigil.security.privacy

import android.app.AppOpsManager
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Process
import android.provider.Settings
import app.vigil.security.core.Severity

data class PermGroup(val id: String, val label: String, val weight: Int, val perms: Set<String>)

data class AppAudit(
    val pkg: String, val label: String, val system: Boolean, val installer: String?, val installedAt: Long, val updatedAt: Long,
    val granted: List<PermGroup>, val requestedOnly: List<PermGroup>,
    val overlay: Boolean, val accessibility: Boolean, val notifListener: Boolean, val deviceAdmin: Boolean, val usageStats: Boolean, val installUnknown: Boolean,
    val hiddenIcon: Boolean, val riskScore: Int, val severity: Severity, val flags: List<String>,
)

/** Feature 5. Local-only audit of every app's permissions and special accesses, with one-tap revoke routes. */
object PermissionAuditor {
    val GROUPS = listOf(
        PermGroup("sms", "SMS", 5, setOf("android.permission.READ_SMS", "android.permission.RECEIVE_SMS", "android.permission.SEND_SMS", "android.permission.RECEIVE_MMS", "android.permission.RECEIVE_WAP_PUSH")),
        PermGroup("phone", "Phone & call log", 4, setOf("android.permission.READ_PHONE_STATE", "android.permission.CALL_PHONE", "android.permission.READ_CALL_LOG", "android.permission.WRITE_CALL_LOG", "android.permission.ANSWER_PHONE_CALLS", "android.permission.PROCESS_OUTGOING_CALLS", "android.permission.READ_PHONE_NUMBERS")),
        PermGroup("contacts", "Contacts", 3, setOf("android.permission.READ_CONTACTS", "android.permission.WRITE_CONTACTS", "android.permission.GET_ACCOUNTS")),
        PermGroup("location", "Location", 3, setOf("android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION", "android.permission.ACCESS_BACKGROUND_LOCATION")),
        PermGroup("mic", "Microphone", 3, setOf("android.permission.RECORD_AUDIO")),
        PermGroup("camera", "Camera", 3, setOf("android.permission.CAMERA")),
        PermGroup("storage", "Files & media", 2, setOf("android.permission.READ_EXTERNAL_STORAGE", "android.permission.WRITE_EXTERNAL_STORAGE", "android.permission.MANAGE_EXTERNAL_STORAGE", "android.permission.READ_MEDIA_IMAGES", "android.permission.READ_MEDIA_VIDEO", "android.permission.READ_MEDIA_AUDIO")),
        PermGroup("calendar", "Calendar", 1, setOf("android.permission.READ_CALENDAR", "android.permission.WRITE_CALENDAR")),
        PermGroup("body", "Body sensors / health", 2, setOf("android.permission.BODY_SENSORS", "android.permission.ACTIVITY_RECOGNITION", "android.permission.BODY_SENSORS_BACKGROUND")),
        PermGroup("nearby", "Nearby devices / Bluetooth", 1, setOf("android.permission.BLUETOOTH_CONNECT", "android.permission.BLUETOOTH_SCAN", "android.permission.NEARBY_WIFI_DEVICES")),
        PermGroup("notifs", "Notifications", 0, setOf("android.permission.POST_NOTIFICATIONS")),
    )

    fun audit(ctx: Context, includeSystem: Boolean = false): List<AppAudit> {
        val pm = ctx.packageManager
        val flags = PackageManager.GET_PERMISSIONS
        val pkgs = if (Build.VERSION.SDK_INT >= 33) pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags.toLong())) else @Suppress("DEPRECATION") pm.getInstalledPackages(flags)
        val accessibility = enabledComponents(ctx, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)
        val listeners = enabledComponents(ctx, "enabled_notification_listeners")
        val admins = (ctx.getSystemService(DevicePolicyManager::class.java).activeAdmins ?: emptyList()).map { it.packageName }.toSet()
        val launchable = pm.queryIntentActivities(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER), 0).map { it.activityInfo.packageName }.toSet()
        val appOps = ctx.getSystemService(AppOpsManager::class.java)
        return pkgs.mapNotNull { pi -> auditOne(ctx, pm, appOps, pi, accessibility, listeners, admins, launchable, includeSystem) }
            .sortedWith(compareByDescending<AppAudit> { it.riskScore }.thenBy { it.label.lowercase() })
    }

    private fun auditOne(ctx: Context, pm: PackageManager, ops: AppOpsManager, pi: PackageInfo, acc: Set<String>, listeners: Set<String>, admins: Set<String>, launchable: Set<String>, includeSystem: Boolean): AppAudit? {
        val ai = pi.applicationInfo ?: return null
        if (pi.packageName == ctx.packageName) return null
        val system = ai.flags and ApplicationInfo.FLAG_SYSTEM != 0 && ai.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP == 0
        if (system && !includeSystem) return null
        val req = pi.requestedPermissions ?: emptyArray()
        val reqFlags = pi.requestedPermissionsFlags ?: IntArray(req.size)
        val grantedSet = HashSet<String>(); val requestedSet = HashSet<String>()
        for (i in req.indices) { requestedSet += req[i]; if (((reqFlags.getOrNull(i) ?: 0) and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0) grantedSet += req[i] }
        val granted = GROUPS.filter { g -> g.perms.any { it in grantedSet } }
        val requestedOnly = GROUPS.filter { g -> g !in granted && g.perms.any { it in requestedSet } }
        fun op(opStr: String, perm: String): Boolean {
            if (perm !in requestedSet) return false
            return runCatching { ops.unsafeCheckOpNoThrow(opStr, ai.uid, pi.packageName) == AppOpsManager.MODE_ALLOWED }.getOrDefault(false)
        }
        val overlay = op(AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, "android.permission.SYSTEM_ALERT_WINDOW")
        val usage = op(AppOpsManager.OPSTR_GET_USAGE_STATS, "android.permission.PACKAGE_USAGE_STATS")
        val installUnknown = op("android:request_install_packages", "android.permission.REQUEST_INSTALL_PACKAGES")
        val a11y = pi.packageName in acc; val listener = pi.packageName in listeners; val admin = pi.packageName in admins
        val hidden = pi.packageName !in launchable && !system
        val installer = runCatching { if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(pi.packageName).installingPackageName else @Suppress("DEPRECATION") pm.getInstallerPackageName(pi.packageName) }.getOrNull()

        // FIX: Rewrote all risk descriptions in plain English that a non-technical user can
        // understand. Each flag now explains "what this means" and "what to do" clearly.
        val flags = ArrayList<String>()
        var score = granted.sumOf { it.weight }
        if (overlay) {
            score += 5
            flags += "Can show pop-ups on top of other apps. What this means: it can cover buttons or fake login screens. What to do: turn this off unless the app needs it (like a chat bubble)."
        }
        if (a11y) {
            score += 8
            flags += "Has accessibility access (can see and interact with everything on your screen). What this means: it can read passwords, tap buttons, and watch everything you do. What to do: only trusted apps like screen readers should have this."
        }
        if (listener) {
            score += 5
            flags += "Can read all your notifications. What this means: it sees every notification from every app, including message previews and verification codes. What to do: remove this access unless you intentionally set it up."
        }
        if (admin) {
            score += 5
            flags += "Has device admin powers (can lock or erase your phone). What this means: this app has deep control over your device. What to do: only your employer's management app or a trusted security app should have this."
        }
        if (usage) {
            score += 2
            flags += "Can see which apps you use and how often. What this means: it knows your app habits. What to do: remove this unless the app needs it for screen time or parental controls."
        }
        if (installUnknown) {
            score += 3
            flags += "Can install other apps on your phone. What this means: it could download and install apps without going through the Play Store. What to do: turn this off unless you specifically need it."
        }
        if (hidden) {
            score += 6
            flags += "This app has no icon in your app drawer (hidden). What this means: someone may have installed it without your knowledge, or it could be spyware. What to do: if you don't recognize it, consider uninstalling it."
        }
        if (installer == null && !system) {
            score += 4
            flags += "Installed from outside an app store (sideloaded). What this means: it didn't go through Play Store safety checks. What to do: this is fine if you installed it yourself on purpose (like Vigil), but suspicious if you don't remember doing it."
        }
        val sms = granted.any { it.id == "sms" }
        if (sms && (overlay || a11y)) {
            score += 10
            flags += "Has SMS access combined with screen overlay or accessibility powers. What this means: this is the exact combination used by banking trojans to intercept your verification codes and fake login screens. What to do: unless this is a well-known app you trust, uninstall it immediately."
        }
        if (a11y && overlay) {
            score += 6
            flags += "Has both accessibility and overlay powers. What this means: it can read what's on your screen AND show fake windows on top -- a combination that can steal passwords. What to do: only allow this for apps you fully trust."
        }
        if (System.currentTimeMillis() - pi.firstInstallTime < 3 * 86400_000L && !system) {
            score += 2
            flags += "Installed in the last 3 days. What this means: new apps deserve extra scrutiny. What to do: keep an eye on it and review its permissions."
        }
        val sev = when { score >= 25 -> Severity.CRITICAL; score >= 16 -> Severity.HIGH; score >= 9 -> Severity.MEDIUM; score >= 4 -> Severity.LOW; else -> Severity.INFO }
        return AppAudit(pi.packageName, pm.getApplicationLabel(ai).toString(), system, installer, pi.firstInstallTime, pi.lastUpdateTime,
            granted, requestedOnly, overlay, a11y, listener, admin, usage, installUnknown, hidden, score, sev, flags)
    }

    private fun enabledComponents(ctx: Context, key: String): Set<String> =
        (Settings.Secure.getString(ctx.contentResolver, key) ?: "").split(':').mapNotNull { ComponentName.unflattenFromString(it)?.packageName }.toSet()

    // ---- Revoke routes (Android does not let apps revoke others' permissions; we deep-link to the exact screen) ----
    fun appDetails(pkg: String) = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$pkg")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    fun overlaySettings(pkg: String) = Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, Uri.parse("package:$pkg")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    fun accessibilitySettings() = Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    fun notificationListenerSettings() = Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    fun deviceAdminSettings() = Intent(Settings.ACTION_SECURITY_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    fun usageAccessSettings(pkg: String) = Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    fun uninstall(pkg: String) = Intent(Intent.ACTION_DELETE, Uri.parse("package:$pkg")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    fun autoRevoke(pkg: String) = Intent(Intent.ACTION_AUTO_REVOKE_PERMISSIONS, Uri.parse("package:$pkg")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)

    fun ownUid() = Process.myUid()
}
