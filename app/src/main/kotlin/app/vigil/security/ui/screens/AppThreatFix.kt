@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import app.vigil.security.i18n.tr
import app.vigil.security.i18n.raw
import android.Manifest
import android.app.AppOpsManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import app.vigil.security.core.Prefs
import app.vigil.security.radar.StalkerwareScanner
import java.text.DateFormat
import java.util.Date
import app.vigil.security.ui.theme.readable

private val RED: Color @Composable @ReadOnlyComposable get() = Color(0xFFC62828).readable(); private val AMBER: Color @Composable @ReadOnlyComposable get() = Color(0xFFEF6C00).readable(); private val GREEN: Color @Composable @ReadOnlyComposable get() = Color(0xFF2E7D32).readable()

/** A power an app holds, in plain words, and how much it could hurt you if misused (3 = can spy on you). */
private data class Power(val text: String, val weight: Int)

/** Permissions → what the app can actually do with them. */
private val PERM_POWERS = linkedMapOf(
    Manifest.permission.RECORD_AUDIO to Power("Microphone: can listen and record what is said near the phone", 3),
    Manifest.permission.CAMERA to Power("Camera: can take photos and video", 3),
    Manifest.permission.ACCESS_BACKGROUND_LOCATION to Power("Location all the time: knows where you are even when the app is closed", 3),
    Manifest.permission.ACCESS_FINE_LOCATION to Power("Precise location: knows where you are while it's running", 2),
    Manifest.permission.READ_SMS to Power("Text messages: can read your SMS, including login codes", 3),
    Manifest.permission.RECEIVE_SMS to Power("Incoming texts: sees each SMS as it arrives", 3),
    Manifest.permission.SEND_SMS to Power("Send texts: can send SMS from your number (can cost money)", 2),
    Manifest.permission.READ_CALL_LOG to Power("Call history: who you call and when", 2),
    Manifest.permission.CALL_PHONE to Power("Make calls: can place phone calls", 1),
    Manifest.permission.READ_CONTACTS to Power("Contacts: can read your address book", 2),
    Manifest.permission.READ_PHONE_STATE to Power("Phone info: your number and when you're on a call", 1),
    Manifest.permission.READ_CALENDAR to Power("Calendar: your appointments", 1),
    Manifest.permission.BODY_SENSORS to Power("Body sensors: heart rate and health sensors", 1),
    "android.permission.READ_MEDIA_IMAGES" to Power("Photos: can see your pictures", 2),
    "android.permission.READ_MEDIA_VIDEO" to Power("Videos: can see your videos", 2),
    Manifest.permission.READ_EXTERNAL_STORAGE to Power("Files: can read photos and files on your phone", 2),
    "android.permission.MANAGE_EXTERNAL_STORAGE" to Power("All files: can read and change every file on your phone", 3),
    Manifest.permission.RECEIVE_BOOT_COMPLETED to Power("Starts itself when the phone turns on", 0),
)

private data class AppFacts(
    val installed: Boolean,
    val version: String = "", val installedOn: Long = 0, val updatedOn: Long = 0,
    val source: String = "", val fromStore: Boolean = false, val system: Boolean = false, val hidden: Boolean = false,
    val category: String = "",
    val powers: List<Power> = emptyList(),
    val requestedNotGranted: Int = 0,
    val isAdmin: Boolean = false, val hasAccessibility: Boolean = false, val hasNotifAccess: Boolean = false,
)

private fun appOpAllowed(ctx: Context, op: String, uid: Int, pkg: String): Boolean = runCatching {
    val aom = ctx.getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
    val mode = if (Build.VERSION.SDK_INT >= 29) aom.unsafeCheckOpNoThrow(op, uid, pkg) else @Suppress("DEPRECATION") aom.checkOpNoThrow(op, uid, pkg)
    mode == AppOpsManager.MODE_ALLOWED
}.getOrDefault(false)

private fun facts(ctx: Context, pkg: String): AppFacts {
    val pm = ctx.packageManager
    val flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES
    val info: PackageInfo = try {
        if (Build.VERSION.SDK_INT >= 33) pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(flags.toLong()))
        else @Suppress("DEPRECATION") pm.getPackageInfo(pkg, flags)
    } catch (_: Exception) { return AppFacts(false) }
    val ai = info.applicationInfo
    val uid = ai?.uid ?: 0
    val req = info.requestedPermissions.orEmpty()
    val rf = info.requestedPermissionsFlags ?: IntArray(0)
    val granted = req.indices.filter { (rf.getOrNull(it) ?: 0) and PackageInfo.REQUESTED_PERMISSION_GRANTED != 0 }.map { req[it] }.toSet()
    val powers = ArrayList<Power>()
    PERM_POWERS.forEach { (perm, p) -> if (perm in granted) powers += p }
    // Special accesses the user grants in Settings: the most powerful ones.
    fun sec(key: String) = Settings.Secure.getString(ctx.contentResolver, key) ?: ""
    val acc = sec(Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES).contains("$pkg/")
    val notif = sec("enabled_notification_listeners").contains("$pkg/")
    if (acc) powers.add(0, Power("Accessibility: can read everything on your screen (messages, passwords as you type) and tap for you", 3))
    if (notif) powers.add(0, Power("Notification access: reads every notification, including messages and login codes", 3))
    if (appOpAllowed(ctx, AppOpsManager.OPSTR_GET_USAGE_STATS, uid, pkg)) powers += Power("Usage access: sees which apps you use and for how long", 2)
    if (appOpAllowed(ctx, "android:system_alert_window", uid, pkg)) powers += Power("Draw over other apps: can put windows on top of your screen (used to fake login pages)", 2)
    if (appOpAllowed(ctx, "android:request_install_packages", uid, pkg)) powers += Power("Install apps: can install other apps", 2)
    if (info.services.orEmpty().any { it.permission == "android.permission.BIND_VPN_SERVICE" })
        powers += Power("VPN: can route your internet traffic through itself", 2)
    if (runCatching { (ctx.getSystemService(Context.POWER_SERVICE) as PowerManager).isIgnoringBatteryOptimizations(pkg) }.getOrDefault(false))
        powers += Power("Always running: battery limits are turned off for it", 1)
    val dpm = ctx.getSystemService(Context.DEVICE_POLICY_SERVICE) as android.app.admin.DevicePolicyManager
    val admin = dpm.activeAdmins.orEmpty().any { it.packageName == pkg }
    if (admin) powers.add(0, Power("Device admin: can lock or wipe your phone and block its own removal", 3))

    val installer = runCatching {
        if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(pkg).installingPackageName else @Suppress("DEPRECATION") pm.getInstallerPackageName(pkg)
    }.getOrNull()
    val system = ai != null && (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0
    val stores = setOf("com.android.vending", "com.sec.android.app.samsungapps", "com.amazon.venezia")
    val source = when {
        system -> "Came with your phone"
        installer == "com.android.vending" -> "Google Play Store"
        installer == "com.sec.android.app.samsungapps" -> "Samsung Galaxy Store"
        installer == "com.amazon.venezia" -> "Amazon Appstore"
        installer.isNullOrBlank() || installer.contains("packageinstaller") -> "Installed from a downloaded file, not an app store"
        else -> "Installed by ${runCatching { pm.getApplicationLabel(pm.getApplicationInfo(installer, 0)).toString() }.getOrDefault(installer)}"
    }
    val category = if (Build.VERSION.SDK_INT >= 26 && ai != null) when (ai.category) {
        ApplicationInfo.CATEGORY_GAME -> "Game"; ApplicationInfo.CATEGORY_AUDIO -> "Music & audio"; ApplicationInfo.CATEGORY_VIDEO -> "Video"
        ApplicationInfo.CATEGORY_IMAGE -> "Photos"; ApplicationInfo.CATEGORY_SOCIAL -> "Social / messaging"; ApplicationInfo.CATEGORY_NEWS -> "News"
        ApplicationInfo.CATEGORY_MAPS -> "Maps & navigation"; ApplicationInfo.CATEGORY_PRODUCTIVITY -> "Productivity"
        else -> ""
    } else ""
    return AppFacts(
        installed = true, version = info.versionName ?: "", installedOn = info.firstInstallTime, updatedOn = info.lastUpdateTime,
        source = source, fromStore = installer in stores, system = system,
        hidden = pm.getLaunchIntentForPackage(pkg) == null, category = category,
        powers = powers.distinctBy { it.text }, requestedNotGranted = req.count { it in PERM_POWERS.keys && it !in granted },
        isAdmin = admin, hasAccessibility = acc, hasNotifAccess = notif,
    )
}

/** Risk in plain words: how bad it would be if this app is what Vigil suspects. */
@Composable @ReadOnlyComposable
private fun risk(t: StalkerwareScanner.AppThreat, f: AppFacts): Triple<String, Color, String> {
    val spy = f.powers.count { it.weight >= 3 }
    return when {
        t.category == "known_malware" ->
            Triple("Critical risk", RED, "This exact app is on a malware list. Uninstall it.")
        t.category == "known_stalkerware" || t.threatLevel == StalkerwareScanner.ThreatLevel.CRITICAL ->
            Triple("Critical risk", RED, "This app is on a public list of apps used to watch someone's phone in secret.")
        spy >= 2 && (f.hidden || !f.fromStore) ->
            Triple("High risk", RED, "It can watch you in $spy ways and it ${if (f.hidden) "hides its icon" else "didn't come from an app store"}. That combination is how spy apps work.")
        t.threatLevel >= StalkerwareScanner.ThreatLevel.STALKERWARE || spy >= 2 ->
            Triple("Medium risk", AMBER, "It has powers that could be used to watch you. If you installed it and use it, it's probably fine. If you don't recognize it, remove it.")
        spy == 1 -> Triple("Low risk", AMBER, "It has one sensitive power. Check that it needs it for what it does.")
        else -> Triple("Low risk", GREEN, "It has no spying powers turned on right now.")
    }
}

/** Plain-language report, to share with someone, report, or keep. */
private fun reportText(t: StalkerwareScanner.AppThreat, f: AppFacts, riskLabel: String, riskWhy: String): String = buildString {
    val df = DateFormat.getDateInstance(DateFormat.MEDIUM)
    appendLine("ShieldLark app report: ${t.appName}")
    appendLine("App ID: ${t.packageName}${if (f.version.isNotBlank()) " (version ${f.version})" else ""}")
    appendLine("From: ${f.source}")
    if (f.installedOn > 0) appendLine("Installed: ${df.format(Date(f.installedOn))}, last updated: ${df.format(Date(f.updatedOn))}")
    if (f.hidden) appendLine("Hidden: no icon in the app list")
    appendLine("Risk: $riskLabel. $riskWhy")
    appendLine(); appendLine("Why it was flagged:"); t.reasons.forEach { appendLine("- $it") }
    appendLine(); appendLine("What it can do right now:")
    if (f.powers.isEmpty()) appendLine("- Nothing sensitive is turned on") else f.powers.forEach { appendLine("- ${it.text}") }
}

/**
 * Tap a flagged app → a plain-language report: what the app is, why it was flagged, what it can do on this phone
 * right now, how risky that is, and one tap to Turn off powers / Stop / Uninstall / Report / Trust.
 * Refreshes every time you come back from Android's settings.
 */
@Composable
fun AppThreatFixSheet(threat: StalkerwareScanner.AppThreat, onClose: () -> Unit) {
    val ctx = LocalContext.current
    val pkg = threat.packageName
    var f by remember { mutableStateOf(facts(ctx, pkg)) }
    val owner = LocalLifecycleOwner.current
    DisposableEffect(owner) {
        val obs = LifecycleEventObserver { _, e -> if (e == Lifecycle.Event.ON_RESUME) f = facts(ctx, pkg) }
        owner.lifecycle.addObserver(obs)
        onDispose { owner.lifecycle.removeObserver(obs) }
    }
    LaunchedEffect(f.installed) { if (!f.installed) StalkerwareScanner.dropFromResult(pkg) }
    fun go(i: Intent) { runCatching { ctx.startActivity(i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) } }
    val appInfo = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$pkg"))
    val known = threat.category == "known_stalkerware"
    val malware = threat.category == "known_malware"
    val (riskLabel, riskColor, riskWhy) = risk(threat, f)
    val df = DateFormat.getDateInstance(DateFormat.MEDIUM)
    val hint = MaterialTheme.colorScheme.onSurfaceVariant

    AlertDialog(
        onDismissRequest = onClose,
        confirmButton = { TextButton(onClose) { Text("Done") } },
        title = { Text(raw(threat.appName), fontWeight = FontWeight.Bold) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (!f.installed) {
                    Text("✅ Removed. This app is no longer on your phone.", color = GREEN, fontWeight = FontWeight.Medium)
                    return@Column
                }
                Surface(color = riskColor.copy(alpha = 0.12f), shape = MaterialTheme.shapes.small) {
                    Column(Modifier.fillMaxWidth().padding(10.dp)) {
                        Text(riskLabel, color = riskColor, fontWeight = FontWeight.Bold)
                        Text(riskWhy, style = MaterialTheme.typography.bodySmall)
                    }
                }

                Text("What this app is", fontWeight = FontWeight.SemiBold)
                Text(buildString {
                    append("• From: ${f.source}\n")
                    if (f.category.isNotBlank()) append("• Type: ${f.category}\n")
                    if (f.installedOn > 0) append("• Installed ${df.format(Date(f.installedOn))}" +
                        (if (f.updatedOn > f.installedOn + 60_000) ", updated ${df.format(Date(f.updatedOn))}" else "") + "\n")
                    if (f.hidden) append("• It has no icon in your app list, so you can't see or open it normally\n")
                    append("• App ID: $pkg" + (if (f.version.isNotBlank()) " (v${f.version})" else ""))
                }, style = MaterialTheme.typography.bodySmall)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    if (f.fromStore) OutlinedButton({ go(Intent(Intent.ACTION_VIEW, Uri.parse("https://play.google.com/store/apps/details?id=$pkg"))) }) { Text("Store page") }
                    OutlinedButton({ go(Intent(Intent.ACTION_VIEW, Uri.parse("https://www.google.com/search?q=" + Uri.encode("\"$pkg\" app")))) }) { Text("Look it up") }
                }

                Text("Why ShieldLark flagged it", fontWeight = FontWeight.SemiBold)
                threat.reasons.ifEmpty { listOf("It holds powers that can be used to watch you.") }
                    .forEach { Text("• $it", style = MaterialTheme.typography.bodySmall) }

                Text("What it can do on your phone right now", fontWeight = FontWeight.SemiBold)
                if (f.powers.isEmpty()) Text("✅ Nothing sensitive is turned on.", color = GREEN, style = MaterialTheme.typography.bodySmall)
                f.powers.sortedByDescending { it.weight }.forEach { p ->
                    Text("• ${p.text}", color = when (p.weight) { 3 -> RED; 2 -> AMBER; else -> MaterialTheme.colorScheme.onSurface },
                        style = MaterialTheme.typography.bodySmall)
                }
                if (f.requestedNotGranted > 0) Text("It also asks for ${f.requestedNotGranted} more that you haven't allowed.",
                    style = MaterialTheme.typography.labelSmall, color = hint)

                HorizontalDivider()
                // Before every button that switches the app off or removes it: that is what the other person may notice.
                if (known) Surface(color = AMBER.copy(alpha = 0.12f), shape = MaterialTheme.shapes.small) {
                    Column(Modifier.fillMaxWidth().padding(10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Your safety comes first", fontWeight = FontWeight.Bold)
                        Text(app.vigil.security.radar.SpyAdvice.BEFORE_REMOVAL, style = MaterialTheme.typography.bodySmall)
                        Text(app.vigil.security.radar.SpyAdvice.HELP, style = MaterialTheme.typography.bodySmall)
                    }
                }
                Text("What you can do", fontWeight = FontWeight.SemiBold)
                if (f.powers.any { it.weight >= 1 }) {
                    Button({ go(appInfo) }, Modifier.fillMaxWidth()) { Text("Turn off its permissions") }
                    Text("Keeps the app but takes its powers away. In the screen that opens: Permissions → set each to \"Don't allow\".",
                        style = MaterialTheme.typography.labelSmall, color = hint)
                }
                if (f.hasAccessibility) OutlinedButton({ go(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)) }, Modifier.fillMaxWidth()) { Text("Turn off its screen reading (Accessibility)") }
                if (f.hasNotifAccess) OutlinedButton({ go(Intent("android.settings.ACTION_NOTIFICATION_LISTENER_SETTINGS")) }, Modifier.fillMaxWidth()) { Text("Turn off its notification access") }
                if (f.isAdmin) OutlinedButton({ go(StalkerwareScanner.deviceAdminSettingsIntent()) }, Modifier.fillMaxWidth()) { Text("Remove device admin (needed before uninstall)") }
                OutlinedButton({ go(appInfo) }, Modifier.fillMaxWidth()) { Text("Stop it now (Force stop)") }
                Button({ go(StalkerwareScanner.uninstallIntent(pkg)) }, Modifier.fillMaxWidth(), enabled = !f.isAdmin,
                    colors = ButtonDefaults.buttonColors(containerColor = RED)) { Text(if (f.isAdmin) "Uninstall (remove device admin first)" else "Uninstall") }
                OutlinedButton({
                    go(Intent.createChooser(Intent(Intent.ACTION_SEND).setType("text/plain")
                        .putExtra(Intent.EXTRA_SUBJECT, "Suspicious app: ${threat.appName}")
                        .putExtra(Intent.EXTRA_TEXT, reportText(threat, f, riskLabel, riskWhy)), tr("Report or save")))
                }, Modifier.fillMaxWidth()) { Text("Report / save this report") }
                if (f.fromStore) Text("To report it to Google: Store page → ⋮ → Flag as inappropriate.", style = MaterialTheme.typography.labelSmall, color = hint)

                if (!known && !malware) {
                    TextButton({
                        StalkerwareScanner.trust(pkg); onClose()
                    }, Modifier.align(Alignment.CenterHorizontally)) { Text("I know this app. Stop flagging it") }
                }
            }
        }
    )
}
