package app.vigil.security.radar

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import android.view.accessibility.AccessibilityManager
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Severity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader

/**
 * Scans the device for stalkerware, spyware, and other surveillance software.
 *
 * Detection methods:
 * 1. **Public list**: app IDs and signing certificates from Echap's stalkerware indicators ([SpyList]).
 * 2. **Behavioral analysis**: Catches unknown spyware by examining permission combos,
 *    hidden launcher activity, persistent background services, etc.
 * 3. **Accessibility audit**: Lists all apps with accessibility service access.
 * 4. **Device admin audit**: Lists all device administrators.
 * 5. **Root/integrity check**: Detects rooting (often required by stalkerware).
 */
object StalkerwareScanner {

    enum class ThreatLevel { SAFE, SUSPICIOUS, STALKERWARE, CRITICAL }

    data class AppThreat(
        val packageName: String,
        val appName: String,
        val threatLevel: ThreatLevel,
        val category: String, // "known_stalkerware", "behavioral", "hidden_app", "suspicious_admin", "suspicious_accessibility"
        val reasons: List<String>,
        val permissions: List<String> = emptyList(),
        val isSystemApp: Boolean = false,
        val hasLauncherIcon: Boolean = true,
        val isDeviceAdmin: Boolean = false,
        val hasAccessibility: Boolean = false,
        val canUninstall: Boolean = true
    )

    data class ScanResult(
        val threats: List<AppThreat>,
        val totalAppsScanned: Int,
        val rootDetected: Boolean,
        val integrityIssues: List<String>,
        val scanDurationMs: Long,
        val timestampMs: Long = System.currentTimeMillis(),
        /** Listed family and parental apps that show themselves: worth knowing about, not threats. */
        val monitoringApps: List<MonitoringApp> = emptyList(),
        /** The date of the stalkerware list used, or "" when it could not be read and names were not checked. */
        val listDate: String = "",
    )

    data class MonitoringApp(val packageName: String, val appName: String, val note: String)

    // ── State ───────────────────────────────────────────────────────────────

    private val _scanning = MutableStateFlow(false)
    val scanning: StateFlow<Boolean> = _scanning

    private val _lastResult = MutableStateFlow<ScanResult?>(null)
    val lastResult: StateFlow<ScanResult?> = _lastResult

    private val _progress = MutableStateFlow(0f)
    val progress: StateFlow<Float> = _progress

    // ── Known stalkerware ───────────────────────────────────────────────────

    @Volatile private var list: SpyList = SpyList.EMPTY

    /** The shipped list, read once. A list that cannot be read is reported and said on screen, never passed off as "nothing found". */
    fun spyList(ctx: Context): SpyList = list.takeIf { it.loaded } ?: synchronized(this) {
        if (!list.loaded) try {
            list = SpyList.parse(ctx.assets.open(SpyList.ASSET).bufferedReader().use { it.readText() })
        } catch (e: Exception) { app.vigil.security.core.CrashReporter.recordCaught("StalkerwareScanner.spyList", e) }
        list
    }

    /** Every installed app on the public list, visible monitoring apps included. Reads only app IDs and certificates. */
    private fun listed(ctx: Context, pm: PackageManager, app: ApplicationInfo, platform: Set<String>): SpyList.Match? {
        if (app.packageName == ctx.packageName) return null
        val certs = signerSha1(pm, app.packageName)
        val origin = when {
            // The maker's key only proves something when it is not one of the example keys anybody can sign with.
            platform.isNotEmpty() && platform.none { it in SpyList.PUBLIC_TEST_KEYS } && certs.any { it in platform } -> SpyList.Origin.SYSTEM_SIGNED
            (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0 -> SpyList.Origin.SYSTEM_PARTITION
            else -> SpyList.Origin.INSTALLED
        }
        return spyList(ctx).match(app.packageName, certs, origin)
    }

    /** SHA-1 of the certificates an installed app is signed with, earlier ones it has proven to own included. */
    private fun signerSha1(pm: PackageManager, pkg: String): Set<String> = try {
        val s = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo
        (if (s == null) null else if (s.hasMultipleSigners()) s.apkContentsSigners else s.signingCertificateHistory)
            .orEmpty().map { SpyList.sha1(it.toByteArray()) }.toSet()
    } catch (_: Exception) { emptySet() }

    /** The installed apps on the list that are built to hide. For the quiet check: no behavior rules, no guesses. */
    fun findListed(ctx: Context): List<AppThreat> {
        val pm = ctx.packageManager
        val platform = signerSha1(pm, "android")
        return pm.getInstalledApplications(0).mapNotNull { app ->
            val m = listed(ctx, pm, app, platform)?.takeIf { !it.visible } ?: return@mapNotNull null
            listedThreat(ctx, pm, app, m, emptyList(), isAdmin = false, hasAccessibility = false)
        }
    }

    private fun listedThreat(ctx: Context, pm: PackageManager, app: ApplicationInfo, m: SpyList.Match, perms: List<String>, isAdmin: Boolean, hasAccessibility: Boolean): AppThreat {
        val system = (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0
        return AppThreat(
            packageName = app.packageName,
            appName = runCatching { pm.getApplicationLabel(app).toString() }.getOrDefault(app.packageName),
            threatLevel = ThreatLevel.STALKERWARE,
            category = "known_stalkerware",
            reasons = listOf(SpyAdvice.reason(m, spyList(ctx).date), SpyAdvice.OWN_CHOICE),
            permissions = perms,
            isSystemApp = system,
            hasLauncherIcon = pm.getLaunchIntentForPackage(app.packageName) != null,
            isDeviceAdmin = isAdmin,
            hasAccessibility = hasAccessibility,
            canUninstall = !system,
        )
    }

    /** Permission combinations that indicate surveillance capability. */
    private val SURVEILLANCE_PERMISSIONS = listOf(
        android.Manifest.permission.RECORD_AUDIO,
        android.Manifest.permission.ACCESS_FINE_LOCATION,
        android.Manifest.permission.READ_CONTACTS,
        android.Manifest.permission.READ_SMS,
        android.Manifest.permission.READ_CALL_LOG,
        android.Manifest.permission.CAMERA,
        android.Manifest.permission.READ_PHONE_STATE,
    )

    private val PERM_LABELS = mapOf(
        android.Manifest.permission.RECORD_AUDIO to "microphone", android.Manifest.permission.ACCESS_FINE_LOCATION to "location",
        android.Manifest.permission.READ_CONTACTS to "contacts", android.Manifest.permission.READ_SMS to "SMS",
        android.Manifest.permission.READ_CALL_LOG to "call log", android.Manifest.permission.CAMERA to "camera",
        android.Manifest.permission.READ_PHONE_STATE to "phone",
    )

    /** Popular apps that legitimately need these permissions; never flagged when installed from a store and visible. */
    private val WELL_KNOWN_APPS = setOf(
        "com.whatsapp", "com.whatsapp.w4b", "org.telegram.messenger", "org.telegram.messenger.web", "org.thoughtcrime.securesms",
        "com.facebook.orca", "com.facebook.katana", "com.instagram.android", "com.snapchat.android", "com.zhiliaoapp.musically",
        "com.viber.voip", "com.skype.raider", "us.zoom.videomeetings", "com.microsoft.teams", "com.google.android.apps.meetings",
        "com.discord", "com.Slack", "jp.naver.line.android", "com.tencent.mm", "com.kakao.talk", "com.imo.android.imoim",
        "com.google.android.apps.maps", "com.waze", "com.ubercab", "com.lyft.android", "com.truecaller", "com.google.android.dialer",
        "com.google.android.apps.messaging", "com.samsung.android.messaging", "com.textnow", "com.google.android.apps.googlevoice",
        "com.life360.android.safetymapd", "com.google.android.apps.photos", "com.twitter.android", "com.linkedin.android",
    )

    /** True when the app came from Google Play, Galaxy Store, Amazon or another device store. */
    private fun installedFromStore(pm: PackageManager, pkg: String): Boolean = app.vigil.security.files.AppSource.fromStore(pm, pkg)

    /** Minimum surveillance permissions to flag an app behaviorally. */
    private const val SURVEILLANCE_PERMISSION_THRESHOLD = 4

    // ── Scan ────────────────────────────────────────────────────────────────

    private val scanMutex = kotlinx.coroutines.sync.Mutex()
    @Volatile private var lastLoggedFindings: String = app.vigil.security.core.Prefs.lastSpyFindings
        set(v) { field = v; app.vigil.security.core.Prefs.lastSpyFindings = v }

    /** Runs a full scan. A second call while one is running waits for it and then scans again. */
    suspend fun runFullScan(ctx: Context): ScanResult = scanMutex.withLock {
        _scanning.value = true
        _progress.value = 0f
        try {
            withContext(Dispatchers.IO) { doScan(ctx.applicationContext) }
        } finally {
            _scanning.value = false
        }
    }

    private fun doScan(ctx: Context): ScanResult {
        val startTime = System.currentTimeMillis()

        val threats = mutableListOf<AppThreat>()
        val monitoring = mutableListOf<MonitoringApp>()
        val pm = ctx.packageManager
        val platform = signerSha1(pm, "android")
        val installedApps = pm.getInstalledApplications(PackageManager.GET_META_DATA)
        val totalApps = installedApps.size

        // Get device admins
        val dpm = ctx.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
        val activeAdmins = dpm.activeAdmins?.map { it.packageName }?.toSet() ?: emptySet()

        // Get accessibility services
        val accessibilityApps = getAccessibilityApps(ctx)

        for ((index, appInfo) in installedApps.withIndex()) {
            _progress.value = index.toFloat() / totalApps

            val pkgName = appInfo.packageName
            val appName = try { pm.getApplicationLabel(appInfo).toString() } catch (_: Exception) { pkgName }
            val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            val hasLauncher = pm.getLaunchIntentForPackage(pkgName) != null
            val isAdmin = activeAdmins.contains(pkgName)
            val hasAccessibility = accessibilityApps.contains(pkgName)

            // Get permissions
            // Only permissions the user has actually granted (not merely declared in the manifest)
            val grantedPerms = try {
                val pi = pm.getPackageInfo(pkgName, PackageManager.GET_PERMISSIONS)
                val req = pi.requestedPermissions
                val flags = pi.requestedPermissionsFlags
                if (req == null) emptyList()
                else req.filterIndexed { i, _ ->
                    ((flags?.getOrNull(i) ?: 0) and android.content.pm.PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
                }
            } catch (_: Exception) { emptyList() }

            // ── 1. Public stalkerware list and known harmful files ──
            val match = listed(ctx, pm, appInfo, platform)
            if (match != null && !match.visible) {
                threats.add(listedThreat(ctx, pm, appInfo, match, grantedPerms, isAdmin, hasAccessibility))
                continue // No need for behavioral analysis
            }
            if (match != null) monitoring.add(MonitoringApp(pkgName, appName, SpyAdvice.visibleNote(appName)))
            val malware = app.vigil.security.files.AppWatch.knownMalware(ctx, appInfo)
            if (malware != null) {
                threats.add(AppThreat(pkgName, appName, ThreatLevel.CRITICAL, "known_malware",
                    listOf(malware), grantedPerms, isSystem, hasLauncher, isAdmin, hasAccessibility, !isSystem))
                continue
            }

            // Skip our own app and known safe system packages
            if (pkgName == "app.vigil.security" || pkgName.startsWith("app.vigil.security.")) continue
            if (SAFE_SYSTEM_PACKAGES.any { pkgName.startsWith(it) } && isSystem) continue

            // ── 2. Behavioral analysis ──────────────────────────────
            val reasons = mutableListOf<String>()
            var suspicionScore = 0f

            // Surveillance-capable permissions are normal for messengers, cameras, maps... (WhatsApp, Telegram, Signal).
            // They only count as evidence together with a STEALTH signal below, and count less for store-installed apps.
            val survPerms = SURVEILLANCE_PERMISSIONS.filter { grantedPerms.contains(it) }
            val fromStore = installedFromStore(pm, pkgName)
            var stealth = 0

            // Hidden from launcher
            if (!hasLauncher && !isSystem) {
                stealth++; suspicionScore += 0.25f
                reasons.add("App has no launcher icon (hidden from app drawer)")
            }

            // Device admin but not a well-known MDM
            if (isAdmin && !isSystem && !KNOWN_MDM_PACKAGES.contains(pkgName)) {
                stealth++; suspicionScore += 0.2f
                reasons.add("Active device administrator (can lock screen, wipe data)")
            }

            // Accessibility service from unknown app
            if (hasAccessibility && !isSystem && !KNOWN_ACCESSIBILITY_APPS.contains(pkgName)) {
                stealth++; suspicionScore += 0.2f
                reasons.add("Has accessibility service access (can read screen content)")
            }

            // Boot receiver + background service + no launcher = very suspicious
            val hasBootReceiver = grantedPerms.contains(android.Manifest.permission.RECEIVE_BOOT_COMPLETED)
            if (hasBootReceiver && !hasLauncher && !isSystem) {
                // Same fact as "no icon" seen from another side, so it adds weight but is not a second, independent sign.
                suspicionScore += 0.15f
                reasons.add("Starts on boot but has no visible UI")
            }

            // Name looks like it's trying to disguise as a system app
            val suspiciousNames = listOf("System Service", "System Update", "Battery Manager",
                "WiFi Service", "Backup Service", "Phone Manager", "Security Service",
                "Settings Manager", "Connectivity", "Device Manager", "Update Service")
            if (suspiciousNames.any { appName.equals(it, ignoreCase = true) } && !isSystem) {
                stealth++; suspicionScore += 0.2f
                reasons.add("Name \"$appName\" mimics a system component but is not a system app")
            }

            if (stealth > 0 && survPerms.size >= SURVEILLANCE_PERMISSION_THRESHOLD && !(fromStore && pkgName in WELL_KNOWN_APPS)) {
                suspicionScore += if (fromStore) 0.15f else 0.3f
                reasons.add("Can also use ${survPerms.size} spying-capable permissions: " +
                    survPerms.joinToString(", ") { PERM_LABELS[it] ?: it.substringAfterLast('.') })
            }
            if (fromStore && hasLauncher && pkgName in WELL_KNOWN_APPS) continue   // a normal, visible, store-installed app
            // System apps (Bixby, Google, carrier apps) and store-installed apps need two independent stealth signals,
            // so assistants, AI apps and keyboards with mic/accessibility access are not called stalkerware.
            if (isSystem) continue
            val minStealth = if (fromStore) 2 else 1
            if (stealth >= minStealth && reasons.isNotEmpty() && suspicionScore >= 0.4f) {
                val level = when {
                    suspicionScore >= 0.7f -> ThreatLevel.STALKERWARE
                    suspicionScore >= 0.4f -> ThreatLevel.SUSPICIOUS
                    else -> ThreatLevel.SUSPICIOUS
                }
                threats.add(AppThreat(
                    packageName = pkgName,
                    appName = appName,
                    threatLevel = level,
                    category = if (!hasLauncher) "hidden_app" else "behavioral",
                    reasons = reasons,
                    permissions = grantedPerms,
                    isSystemApp = isSystem,
                    hasLauncherIcon = hasLauncher,
                    isDeviceAdmin = isAdmin,
                    hasAccessibility = hasAccessibility,
                    canUninstall = !isSystem
                ))
            }
        }

        _progress.value = 0.9f

        // ── Root / integrity checks ─────────────────────────────────────
        val rootDetected = checkRoot()
        val integrityIssues = mutableListOf<String>()
        if (rootDetected) {
            integrityIssues.add("Device appears to be rooted — stalkerware often requires root access")
        }
        if (checkDeveloperOptions(ctx)) {
            integrityIssues.add("Developer options are enabled — USB debugging could allow sideloading spyware")
        }
        if (checkUnknownSources(ctx)) {
            integrityIssues.add("Unknown sources / sideloading is enabled — spyware can be installed from APK files")
        }

        if (ctx.checkSelfPermission("android.permission.QUERY_ALL_PACKAGES") != PackageManager.PERMISSION_GRANTED) {
            integrityIssues.add("Android hides some installed apps from ShieldLark on this version, so a fully hidden app may not appear in this scan")
        }

        val spyList = spyList(ctx)
        if (!spyList.loaded) {
            integrityIssues.add("ShieldLark could not read its list of known spy apps, so only behavior was checked. Reinstall or update ShieldLark")
        }

        _progress.value = 1f

        threats.removeAll { it.packageName in app.vigil.security.core.Prefs.trustedApps && it.category !in SOURCED }
        val result = ScanResult(
            threats = threats.sortedByDescending { it.threatLevel.ordinal },
            totalAppsScanned = totalApps,
            rootDetected = rootDetected,
            integrityIssues = integrityIssues,
            scanDurationMs = System.currentTimeMillis() - startTime,
            monitoringApps = monitoring,
            listDate = spyList.date,
        )
        _lastResult.value = result

        // Sourced findings are logged once per app, whether this scan or the quiet check saw them first.
        app.vigil.security.files.AppWatch.report(ctx, threats.filter { it.category in SOURCED }, notify = false)

        // What is left are behavior signs: worth reading, but a guess. They are logged as "suspicious", never as
        // stalkerware, once each time they change. Re-scanning the same phone must not fill the alert list with repeats.
        val guesses = threats.filter { it.category !in SOURCED }
        val fingerprint = fingerprintOf(guesses)
        val changed = fingerprint != lastLoggedFindings
        lastLoggedFindings = fingerprint
        if (!changed || guesses.isEmpty()) return result
        // The apps go in `package:` tags, so another finding about the same app (a new device admin, an overlay) can be
        // linked to this one in an attack story. `source` names the app only when the finding is about exactly one,
        // because trust() removes every alert whose source is the app the person just said they know.
        val pkgs = guesses.map { it.packageName }.distinct().take(10)
        EventLog.add(EventKind.RADAR, Severity.MEDIUM,
            "Suspicious apps detected",
            "${guesses.size} app(s) on this phone behave the way spy apps do. That is not proof. Check whether you know them.",
            source = pkgs.singleOrNull().orEmpty(), tags = pkgs.map { "package:$it" })

        return result
    }

    /** Categories backed by a named source. Everything else is a sign, not proof. */
    private val SOURCED = setOf("known_stalkerware", "known_malware")

    private fun fingerprintOf(guesses: List<AppThreat>) = guesses.map { it.packageName + ":" + it.threatLevel }.sorted().joinToString("|")

    // ── Accessibility audit ─────────────────────────────────────────────────

    private fun getAccessibilityApps(ctx: Context): Set<String> {
        val enabledServices = Settings.Secure.getString(ctx.contentResolver,
            Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES) ?: return emptySet()
        return enabledServices.split(":")
            .mapNotNull { it.split("/").firstOrNull() }
            .filter { it.isNotBlank() }
            .toSet()
    }

    // ── Root detection ──────────────────────────────────────────────────────

    private fun checkRoot(): Boolean {
        // 1. Check for su binary
        val suPaths = listOf(
            "/system/bin/su", "/system/xbin/su", "/sbin/su",
            "/data/local/bin/su", "/data/local/xbin/su",
            "/system/sd/xbin/su", "/system/bin/failsafe/su",
            "/su/bin/su", "/magisk/.core/bin/su"
        )
        if (suPaths.any { File(it).exists() }) return true

        // 2. Check build tags
        val buildTags = Build.TAGS ?: ""
        if (buildTags.contains("test-keys")) return true

        // 3. Check for Magisk
        val magiskPaths = listOf(
            "/sbin/.magisk", "/data/adb/magisk", "/cache/.disable_magisk",
            "/dev/magisk/mirror", "/data/magisk.apk"
        )
        if (magiskPaths.any { File(it).exists() }) return true

        // 4. Check for SuperSU
        if (File("/system/app/Superuser.apk").exists()) return true
        if (File("/system/etc/init.d/99SuperSUDaemon").exists()) return true

        // 5. Check for Xposed
        val xposedPaths = listOf(
            "/system/framework/XposedBridge.jar",
            "/data/data/de.robv.android.xposed.installer",
            "/data/data/io.va.exposed"
        )
        if (xposedPaths.any { File(it).exists() }) return true

        // 6. Try running su
        return try {
            val p = Runtime.getRuntime().exec(arrayOf("su", "-c", "id"))
            try {
                if (!p.waitFor(2, java.util.concurrent.TimeUnit.SECONDS)) {
                    false // a su prompt that nobody answers: do not hang the scan
                } else {
                    val output = BufferedReader(InputStreamReader(p.inputStream)).use { it.readLine() }
                    output?.contains("uid=0") == true
                }
            } finally {
                p.destroy()
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun checkDeveloperOptions(ctx: Context): Boolean {
        return try {
            Settings.Global.getInt(ctx.contentResolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1
        } catch (_: Exception) { false }
    }

    private fun checkUnknownSources(ctx: Context): Boolean {
        return try {
            @Suppress("DEPRECATION")
            Settings.Secure.getInt(ctx.contentResolver, Settings.Secure.INSTALL_NON_MARKET_APPS, 0) == 1
        } catch (_: Exception) { false }
    }

    // ── Remediation ─────────────────────────────────────────────────────────

    /** Generate an intent to uninstall a package. */
    fun uninstallIntent(packageName: String): Intent {
        return Intent(Intent.ACTION_DELETE).apply {
            data = android.net.Uri.parse("package:$packageName")
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
    }

    /** Removes one app from the last result (after it was uninstalled or trusted), so the list updates right away. */
    /**
     * "I know this app": stop flagging it everywhere, right away. It leaves this scan's list, its alerts leave the
     * activity log (and the "suspicious apps" alert too when nothing else is left), and later scans skip it.
     * Apps on the stalkerware list or a malware list are never trusted this way.
     */
    fun trust(packageName: String) {
        app.vigil.security.core.Prefs.trustedApps = app.vigil.security.core.Prefs.trustedApps + packageName
        dropFromResult(packageName)
        val left = _lastResult.value?.threats.orEmpty()
        lastLoggedFindings = fingerprintOf(left.filter { it.category !in SOURCED })
        EventLog.dismissWhere { it.source == packageName || packageName in it.tags }
        if (left.none { it.category !in SOURCED }) {
            EventLog.dismissWhere { it.kind == EventKind.RADAR && it.title == "Suspicious apps detected" }
        }
    }

    fun dropFromResult(packageName: String) {
        val r = _lastResult.value ?: return
        _lastResult.value = r.copy(threats = r.threats.filter { it.packageName != packageName })
    }

    /** Generate an intent to open device admin settings (to deactivate an admin). */
    fun deviceAdminSettingsIntent(): Intent {
        return Intent(Settings.ACTION_SECURITY_SETTINGS).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
    }

    /** Generate an intent to open accessibility settings. */
    fun accessibilitySettingsIntent(): Intent {
        return Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
    }

    /** Generate a text report for sharing (e.g., with a domestic violence helpline). */
    fun generateReport(): String {
        val result = _lastResult.value ?: return "No scan has been run yet."
        val sb = StringBuilder()
        sb.appendLine("═══ SHIELDLARK STALKERWARE SCAN REPORT ═══")
        sb.appendLine("Date: ${java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss z", java.util.Locale.US).format(java.util.Date(result.timestampMs))}")
        sb.appendLine("Apps scanned: ${result.totalAppsScanned}")
        sb.appendLine("Scan duration: ${result.scanDurationMs}ms")
        sb.appendLine("Root detected: ${if (result.rootDetected) "YES" else "No"}")
        sb.appendLine()

        if (result.integrityIssues.isNotEmpty()) {
            sb.appendLine("INTEGRITY ISSUES:")
            result.integrityIssues.forEach { sb.appendLine("  ! $it") }
            sb.appendLine()
        }

        if (result.threats.isEmpty()) {
            sb.appendLine("Nothing matched. No scan can prove a phone is clean.")
        } else {
            sb.appendLine("THREATS FOUND: ${result.threats.size}")
            sb.appendLine("─────────────────────────────────────")
            for ((i, t) in result.threats.withIndex()) {
                sb.appendLine("${i + 1}. [${t.threatLevel}] ${t.appName}")
                sb.appendLine("   Package: ${t.packageName}")
                sb.appendLine("   Category: ${t.category}")
                t.reasons.forEach { sb.appendLine("   - $it") }
                if (t.isDeviceAdmin) sb.appendLine("   ⚠ Active device administrator")
                if (t.hasAccessibility) sb.appendLine("   ⚠ Has accessibility access")
                if (!t.hasLauncherIcon) sb.appendLine("   ⚠ Hidden from app drawer")
                sb.appendLine()
            }
        }

        sb.appendLine("─────────────────────────────────────")
        if (result.threats.any { it.category == "known_stalkerware" }) { sb.appendLine(SpyAdvice.BEFORE_REMOVAL); sb.appendLine() }
        sb.appendLine("If you believe someone put a spy app on this phone without your consent:")
        sb.appendLine(SpyAdvice.HELP)
        if (result.listDate.isNotEmpty()) sb.appendLine("Names checked against ${SpyList.SOURCE} (CC BY 4.0), dated ${result.listDate}.")
        sb.appendLine()
        sb.appendLine("This report was generated by ShieldLark Security.")
        return sb.toString()
    }

    // ── Safe package lists (to reduce false positives) ───────────────────────

    private val SAFE_SYSTEM_PACKAGES = listOf(
        "com.google.", "com.android.", "com.samsung.", "com.sec.",
        "com.qualcomm.", "com.motorola.", "com.oneplus.", "com.oppo.",
        "com.xiaomi.", "com.miui.", "com.huawei.", "com.lge.",
        "com.sonymobile.", "com.asus.", "com.nothing.", "com.realme.",
        "org.lineageos.", "com.cyanogenmod.",
        "androidx.", "android.",
    )

    private val KNOWN_MDM_PACKAGES = setOf(
        "com.airwatch.androidagent", // VMware Workspace ONE
        "com.mobileiron", "com.mobileiron.receiver",
        "com.microsoft.intune.mam", "com.microsoft.scmdm",
        "com.jamf.trust",
        "com.google.android.apps.work.cloud",
        "com.soti.mobicontrol",
        "com.hexnode",
        "com.manageengine.mdm",
        "com.meraki.sm",
        "com.blackberry.uem",
        "app.vigil.security", // Ourselves, when managed via org
    )

    private val KNOWN_ACCESSIBILITY_APPS = setOf(
        "com.google.android.apps.accessibility.voiceaccess",
        "com.google.android.talkback",
        "com.samsung.accessibility",
        "com.lastpass.lpandroid",
        "com.bitwarden.mobile", "com.x8bit.bitwarden",
        "com.agilebits.onepassword", "com.onepassword.android",
        "com.dashlane", "com.nordpass.android", "com.keepersecurity.passwordmanager", "com.kunzisoft.keepass.free", "com.kunzisoft.keepass.libre",
        "com.google.android.marvin.talkback", "com.google.android.accessibility.switchaccess", "com.google.android.apps.accessibility.maui.actionblocks",
        "com.google.audio.hearing.visualization.accessibility.scribe", "com.google.android.accessibility.soundamplifier",
        "com.microsoft.appmanager", "com.microsoft.launcher", "com.teslacoilsw.launcher",
        "net.dinglisch.android.taskerm", "com.arlosoft.macrodroid", "com.llamalab.automate",
        "com.teamviewer.quicksupport.market", "com.teamviewer.host.market", "com.anydesk.anydeskandroid",
        "com.touchtype.swiftkey", "com.grammarly.android.keyboard",
        "app.vigil.security",
    )
}
