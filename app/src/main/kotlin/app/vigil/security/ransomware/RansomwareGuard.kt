package app.vigil.security.ransomware

import android.content.Context
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Notifier
import app.vigil.security.core.Prefs
import app.vigil.security.core.SecurityEvent
import app.vigil.security.core.Severity
import app.vigil.security.honeypot.DecoyFolder
import app.vigil.security.honeypot.HoneypotManager
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Ransomware behavior detection (task #5), part of Vigil Premium (Licensing.Feature.RANSOMWARE).
 *
 * WHAT IT CAN SEE: Android lets no app watch other apps' files. Vigil watches four decoy files of its own in
 * ${DecoyFolder.displayPath} ([DecoyFolder]), a place an app with All files access can change. Ransomware that goes through
 * shared storage scrambles these with everything else. Ransomware without that access can't reach them, and can't reach
 * the person's files either; the kind that only locks the screen is not seen here.
 *
 * WHEN: while Vigil is running, changes are noticed as they happen. Each time Vigil starts, the decoys are read back, so
 * damage done in between is found then.
 *
 * PROOF BEFORE ALARM: backup, sync and file-manager apps also save files again in quick bursts. So a burst is only the
 * trigger to look: two seconds later Vigil reads the decoys back. Only when two or more no longer hold what Vigil wrote
 * (scrambled, or renamed to something like .locked) does it raise the alarm. Everything else is at most a quiet note.
 */
object RansomwareGuard {
    private const val SETTLE_MS = 2_000L  // let the writer finish before reading the files back
    private const val TEST_WAIT_MS = 15_000L
    private const val ALERT_TITLE = "Possible ransomware activity detected"
    private const val QUIET_TITLE = "Decoy files were saved again (not ransomware)"
    private const val PREFS = "vigil_ransomware"
    private const val KEY_REPORTED = "reported"
    private val burst = GuardRules.Burst()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val checking = AtomicBoolean(false)
    @Volatile private var lastQuietNote = 0L
    private class Test(val names: Set<String>) { val alerted = CompletableDeferred<Unit>() }
    @Volatile private var test: Test? = null

    fun start(ctx: Context) {
        burst.clear()
        val on = Prefs.ransomwareGuardEnabled && licensed()
        DecoyFolder.useForGuard(ctx, on)
        if (on) { val app = ctx.applicationContext ?: ctx; scope.launch { runCatching { retireDisproved(app) } } }
    }

    fun stop() { burst.clear(); DecoyFolder.useForGuard(app.vigil.security.VigilApp.instance, false) }

    private fun licensed() = app.vigil.security.license.Licensing.has(app.vigil.security.license.Licensing.Feature.RANSOMWARE)

    /** A decoy was changed, deleted or renamed (from the folder's watcher, on its thread). */
    fun onChanged(ctx: Context, fileName: String) {
        if (!Prefs.ransomwareGuardEnabled || !licensed()) return
        if (!burst.touch(fileName, System.currentTimeMillis()) || !checking.compareAndSet(false, true)) return
        val app = ctx.applicationContext ?: ctx
        scope.launch {
            try { delay(SETTLE_MS); burst.clear(); check(app, live = true) }
            catch (t: Throwable) { CrashReporter.recordCaught("RansomwareGuard", t) }
            finally { checking.set(false) }
        }
    }

    /** Reads the decoys back and decides from what is actually in them. [live]: called because they were just changed. */
    fun check(ctx: Context, live: Boolean) {
        val copies = DecoyFolder.read(ctx)
        val damaged = GuardRules.damaged(copies)
        val running = test
        val tested = running?.let { GuardRules.testDamage(copies, it.names) }.orEmpty()
        if (running != null && tested.size >= GuardRules.MIN_FILES) {
            EventLog.add(EventKind.RANSOMWARE, Severity.INFO, "Self-test: ransomware alert raised",
                "You started this test. ShieldLark scrambled ${tested.size} of its own decoy files, noticed it and raised this alert. No other files were changed.", "", 0f, tested)
            Notifier.alert(ctx, "Test: possible ransomware activity", "This is the self-test you started. A real alert looks like this and tells you to turn off Wi-Fi and mobile data.", Severity.CRITICAL, route = "ransomware")
            running.alerted.complete(Unit)
            return
        }
        val prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        if (damaged.size >= GuardRules.MIN_FILES) {
            // The same damage is still there each time Vigil starts, until the person makes new decoys: say it once.
            val key = damaged.sorted().joinToString("|") { n -> n + ":" + copies.first { it.name == n }.bytes.contentHashCode() }
            if (prefs.getString(KEY_REPORTED, null) == key) return
            prefs.edit().putString(KEY_REPORTED, key).apply()
            val apps = appsWithAccess(ctx)
            val detail = "${damaged.size} decoy files " + (if (live) "were overwritten within seconds and" else "were overwritten while ShieldLark was not running and") +
                " no longer hold what ShieldLark wrote (scrambled or renamed, the way ransomware encrypts files): ${damaged.joinToString()}. " +
                "Other files in shared storage may be affected too." +
                (if (apps.isNotEmpty()) " Apps here that can change files in Downloads: ${apps.joinToString()}." else "")
            EventLog.add(EventKind.RANSOMWARE, Severity.CRITICAL, ALERT_TITLE, detail, "", 1f, damaged)
            Notifier.alert(ctx, "🔒 Possible ransomware activity", "ShieldLark's decoy files were scrambled. That is how ransomware behaves. Turn off Wi-Fi and mobile data now and check your files.", Severity.CRITICAL, route = "ransomware")
            return
        }
        if (damaged.isEmpty()) prefs.edit().remove(KEY_REPORTED).apply()
        if (!live || running != null) return
        val now = System.currentTimeMillis()
        if (now - lastQuietNote < 3_600_000L) return
        lastQuietNote = now
        val intact = copies.filter(GuardRules::intact).mapNotNull { GuardRules.baseOf(it.name) }.distinct().size
        if (intact == HoneypotManager.DECOY_NAMES.size) EventLog.add(EventKind.RANSOMWARE, Severity.INFO, QUIET_TITLE,
            "Decoy files were saved again within seconds, but ShieldLark read them back and they still hold exactly what it wrote, " +
                "so nothing was encrypted. This is usually a backup, sync or file manager app.")
        else EventLog.add(EventKind.RANSOMWARE, Severity.LOW, "Decoy files were changed or removed",
            "$intact of ${HoneypotManager.DECOY_NAMES.size} decoys are left. That is what happens when you clean up Downloads, so there is no alarm. " +
                "If you did not do this, check that your photos and documents still open.")
    }

    /** Scrambles two decoys the way ransomware would, waits for the real watcher to raise its alert, and puts them back. */
    suspend fun selfTest(ctx: Context): String {
        val app = ctx.applicationContext ?: ctx
        if (!Prefs.ransomwareGuardEnabled || !licensed()) return "Turn the guard on first."
        if (test != null) return "A test is already running."
        if (!DecoyFolder.live.value) return "Android does not let ShieldLark watch this folder live on this phone, so there is no alert to test. The decoys are checked each time ShieldLark starts."
        if (!Notifier.canNotify(app)) return "Notifications are off for ShieldLark, so an alert could not reach you. Allow them and try again."
        val result = try {
            GuardRules.selfTest(DecoyFolder.testDisk(app), { n -> ByteArray(n).also { SecureRandom().nextBytes(it) } }) { names, scramble ->
                val t = Test(names); test = t
                burst.clear(); scramble()
                withTimeoutOrNull(TEST_WAIT_MS) { t.alerted.await() } != null
            }
        } finally { test = null; burst.clear() }
        // Anything else that is damaged was not the test's doing: it gets the real check, which reports new damage once.
        val left = GuardRules.leftovers(DecoyFolder.read(app))
        if (left.isNotEmpty()) check(app, live = false)
        val tidy = if (left.isEmpty()) "" else " Damaged files from before are still in ${DecoyFolder.displayPath}: ${left.joinToString()}. If you have dealt with that alert, delete them."
        return when {
            !result.ran -> "Fewer than two decoys are in place. Tap Make new decoys and try again."
            !result.restored -> "The test could not put the decoys back. Tap Make new decoys."
            result.alertRaised -> "Passed: ShieldLark noticed the change and raised a test alert. The decoys are back as they were."
            else -> "Failed: this phone did not report the change to ShieldLark in time. The decoys are only checked each time ShieldLark starts. They are back as they were."
        } + tidy
    }

    /** How many different decoys are in place and hold what Vigil wrote. */
    fun intactDecoys(ctx: Context): Int = DecoyFolder.read(ctx).filter(GuardRules::intact).mapNotNull { GuardRules.baseOf(it.name) }.distinct().size

    /**
     * Older versions alarmed on the burst alone. If every decoy still holds what Vigil wrote, nothing was ever encrypted,
     * so those alarms are relabeled as what they were.
     */
    private fun retireDisproved(ctx: Context) {
        fun isOldAlarm(e: SecurityEvent) = e.kind == EventKind.RANSOMWARE && e.severity == Severity.CRITICAL && e.title == ALERT_TITLE &&
            e.detail.contains("decoy files were modified/deleted")
        if (EventLog.events.value.none(::isOldAlarm)) return
        val copies = DecoyFolder.read(ctx)
        if (copies.none(GuardRules::intact) || GuardRules.damaged(copies).isNotEmpty()) return
        EventLog.relabel(::isOldAlarm) {
            it.copy(severity = Severity.INFO, title = QUIET_TITLE,
                detail = "ShieldLark checked the decoy files afterwards: they still hold exactly what it wrote, so nothing was encrypted. " +
                    "They were only saved again, usually by a backup, sync or file manager app.")
        }
    }

    /** Installed apps that can change files in shared storage, Vigil's decoys included. System apps are left out. */
    fun appsWithAccess(ctx: Context): List<String> = runCatching {
        val pm = ctx.packageManager
        val ops = ctx.getSystemService(android.app.AppOpsManager::class.java)
        @Suppress("DEPRECATION")
        pm.getInstalledPackages(android.content.pm.PackageManager.GET_PERMISSIONS).filter { p ->
            val ai = p.applicationInfo ?: return@filter false
            if (p.packageName == ctx.packageName || (ai.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0) return@filter false
            if (android.os.Build.VERSION.SDK_INT < 30)
                return@filter pm.checkPermission(android.Manifest.permission.WRITE_EXTERNAL_STORAGE, p.packageName) == android.content.pm.PackageManager.PERMISSION_GRANTED
            p.requestedPermissions?.contains(android.Manifest.permission.MANAGE_EXTERNAL_STORAGE) == true && runCatching {
                ops.unsafeCheckOpNoThrow("android:manage_external_storage", ai.uid, p.packageName) == android.app.AppOpsManager.MODE_ALLOWED
            }.getOrDefault(true)
        }.map { p -> p.applicationInfo?.let { pm.getApplicationLabel(it).toString() } ?: p.packageName }.sorted().take(8)
    }.getOrDefault(emptyList())
}
