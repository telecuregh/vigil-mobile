package app.vigil.security.files

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.os.Build
import androidx.core.content.ContextCompat
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Notifier
import app.vigil.security.core.Prefs
import app.vigil.security.core.Severity
import app.vigil.security.knowledge.KnowledgeHub
import app.vigil.security.license.Licensing
import app.vigil.security.malware.AppCheck
import app.vigil.security.malware.AppCheckText
import app.vigil.security.malware.AppLevel
import app.vigil.security.radar.SpyAdvice
import app.vigil.security.radar.StalkerwareScanner
import app.vigil.security.threatintel.IntelBand
import app.vigil.security.threatintel.IntelConsult
import app.vigil.security.threatintel.ThreatIntelEngine
import java.io.File
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.withContext

/** Where an installed app came from. */
internal object AppSource {
    fun fromStore(pm: PackageManager, pkg: String): Boolean = try {
        if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(pkg).let { AppCheckRules.fromStore(it.installingPackageName, it.initiatingPackageName) }
        else @Suppress("DEPRECATION") AppCheckRules.fromStore(pm.getInstallerPackageName(pkg), null)
    } catch (_: Exception) { false }
}

/**
 * The quiet check of installed apps: after every install or update, and once a day.
 *  - Every app is compared with the public stalkerware list. No network.
 *  - Apps that did not come from a store get a fingerprint of their package file, compared with Vigil's signed threat
 *    list on the phone. Only when the person switches it on, the fingerprint is also sent to Vigil's server, which
 *    knows more malware. That tells the server which apps are on this phone, so it is off until they choose it.
 *  - Every app someone added is taken apart once after each install or update ([AppCheck]). No network.
 * It alerts when a named source lists the app, and gives a calmer notice, once, when an app from outside a store is
 * built the way harmful apps are and hides it. Anything less stays on the screens the person opens. This is not an
 * antivirus: how much malware it finds has not been measured.
 */
object AppWatch {
    private const val PREFS = "app_check"
    private const val KEY_ONLINE = "online_lookup"
    private const val KEY_LAST = "last_run"
    private const val KEY_APPS = "last_apps"
    private const val KEY_HASHED = "last_hashed"
    private const val KEY_UNREAD = "last_unread"
    private const val KEY_ASKED = "last_asked"
    private const val KEY_LIST = "last_list"
    private const val KEY_REPORTED = "reported"
    private const val KEY_NOTIFIED = "notified"
    private const val KEY_FOUND_AT = "found_at"
    private const val APP = "app:"
    private const val BEHAVES = "behaves_harmful"
    private const val WORK_DAILY = "vigil_app_check"
    private const val WORK_SOON = "vigil_app_check_soon"
    private const val DEBOUNCE_SECONDS = 10L
    /** One fixed number, so a second finding replaces the first notice instead of stacking up. Protection watch has its own. */
    internal const val NOTICE_ID = app.vigil.security.core.NoticeIds.APP_WATCH

    /** Set by the app's start-up code. When false nothing is read, logged or shown. */
    @Volatile var allowed: () -> Boolean = { true }

    /** What the last finished check did. [at] is 0 until one has finished. */
    data class Status(
        val at: Long, val apps: Int,
        /** Apps from outside a store: with a fingerprint, and those whose file could not be read. */
        val fingerprinted: Int, val unread: Int,
        /** How many fingerprints the server has answered for. */
        val answered: Int,
        val listDate: String, val online: Boolean,
    )

    private val _status = MutableStateFlow<Status?>(null)
    val status: StateFlow<Status?> = _status

    private val started = AtomicBoolean(false)
    private val queued = AtomicBoolean(false)
    private val lock = Any()

    private fun prefs(ctx: Context) = ctx.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun onlineLookup(ctx: Context): Boolean = prefs(ctx).getBoolean(KEY_ONLINE, false)
    fun setOnlineLookup(ctx: Context, on: Boolean) {
        prefs(ctx).edit().putBoolean(KEY_ONLINE, on).apply()
        _status.value = readStatus(ctx)
        if (on) checkSoon(ctx)
    }

    /** Fast and safe to call once at start-up, after WorkManager is initialized. */
    fun start(ctx: Context) {
        if (!started.compareAndSet(false, true)) return
        val app = ctx.applicationContext
        _status.value = readStatus(app)
        try {
            WorkManager.getInstance(app).enqueueUniquePeriodicWork(WORK_DAILY, ExistingPeriodicWorkPolicy.KEEP,
                PeriodicWorkRequestBuilder<AppCheckWorker>(24, TimeUnit.HOURS).build())
        } catch (t: Throwable) { CrashReporter.recordCaught("AppWatch.daily", t) }
        // Android does not deliver these to a closed app, not even through the manifest. The catch-up below and the daily check cover that.
        try {
            ContextCompat.registerReceiver(app, object : BroadcastReceiver() {
                override fun onReceive(context: Context, intent: Intent) {
                    if (intent.data?.schemeSpecificPart != app.packageName) checkSoon(app)
                }
            }, IntentFilter().apply { addAction(Intent.ACTION_PACKAGE_ADDED); addAction(Intent.ACTION_PACKAGE_REPLACED); addDataScheme("package") },
                ContextCompat.RECEIVER_NOT_EXPORTED)
        } catch (t: Throwable) { CrashReporter.recordCaught("AppWatch.watch", t) }
        Thread({
            val last = prefs(app).getLong(KEY_LAST, 0L)
            val missed = runCatching { app.packageManager.getInstalledPackages(0).any { it.lastUpdateTime > last && it.packageName != app.packageName } }.getOrDefault(false)
            if (missed) checkSoon(app)
        }, "vigil-app-check").start()
    }

    /** One check for a burst of installs. A check that is already running is followed by another, so no app is missed. */
    fun checkSoon(ctx: Context) {
        if (!queued.compareAndSet(false, true)) return
        try {
            WorkManager.getInstance(ctx.applicationContext).enqueueUniqueWork(WORK_SOON, ExistingWorkPolicy.APPEND_OR_REPLACE,
                OneTimeWorkRequestBuilder<AppCheckWorker>().setInitialDelay(DEBOUNCE_SECONDS, TimeUnit.SECONDS).build())
        } catch (t: Throwable) { queued.set(false); CrashReporter.recordCaught("AppWatch.checkSoon", t) }
    }

    /** One quiet check. Blocking; [stopped] is asked between apps. */
    internal fun run(ctx: Context, stopped: () -> Boolean = { false }) {
        // Cleared before anything is read: an app installed from here on asks for its own check.
        queued.set(false)
        if (!allowed()) return
        val app = ctx.applicationContext
        val startedAt = System.currentTimeMillis()
        val spying = StalkerwareScanner.findListed(app)
        report(app, spying, notify = true)
        // Those are told about once, in words that name nothing. No other check may name them in a notice afterwards.
        val spyPackages = spying.map { it.packageName }.toSet()

        val installed = app.packageManager.getInstalledApplications(0)
        var unread = 0
        val records = HashMap<String, AppCheckRules.Record>()
        if (Licensing.has(Licensing.Feature.FILE_SCAN)) {
            for (a in installed.filter { sideloaded(app, it) }) {
                if (stopped()) return
                val r = record(app, a)
                if (r == null) unread++ else records[a.packageName] = r
            }
            for (pkg in AppCheckRules.toAsk(records, System.currentTimeMillis(), onlineLookup(app), licensed = true, network = mayUseNetwork(app))) {
                if (stopped()) return
                val r = records.getValue(pkg)
                val answer = FileIntel.ask(app, r.sha256)
                if (!answer.answered) break   // offline, or the server has nothing to compare with: the next check asks again
                val asked = r.copy(askedAt = System.currentTimeMillis(), malware = answer.malware.orEmpty())
                records[pkg] = asked
                prefs(app).edit().putString(APP + pkg, asked.encode()).apply()
            }
            report(app, installed.filter { it.packageName !in spyPackages }.mapNotNull { a -> records[a.packageName]?.let { harm(it) }?.let { harmful(app, a, it) } }, notify = true)
            KnowledgeHub.waitUntilReady()   // so corrections to the rules count from the start
            for (a in installed.filter { AppCheck.worthChecking(app, it) && it.packageName !in spyPackages }) {
                if (stopped()) return
                val f = try { AppCheck.installed(app, a) } catch (e: Exception) { CrashReporter.recordCaught("AppWatch.app", e); null } ?: continue
                if (f.level == AppLevel.KNOWN_HARMFUL && records[a.packageName]?.let { harm(it) } == null) report(app, listOf(harmful(app, a, f.proof + " Uninstall it.")), notify = true)
                if (f.level == AppLevel.BEHAVES_LIKE_HARMFUL && !f.fromStore && a.packageName !in Prefs.trustedApps)
                    report(app, listOf(harmful(app, a, AppCheckText.BEHAVES + " " + f.notes.joinToString(" ") { it.text }).copy(threatLevel = StalkerwareScanner.ThreatLevel.SUSPICIOUS, category = BEHAVES)), notify = true)
            }
        }
        forgetRemoved(app, installed.map { it.packageName }.toSet())
        AppCheck.forget(app, installed.map { it.packageName }.toSet())
        prefs(app).edit().putLong(KEY_LAST, startedAt).putInt(KEY_APPS, installed.size).putInt(KEY_HASHED, records.size)
            .putInt(KEY_UNREAD, unread).putInt(KEY_ASKED, records.values.count { it.askedAt > 0 })
            .putString(KEY_LIST, StalkerwareScanner.spyList(app).date).apply()
        _status.value = readStatus(app)
    }

    private fun readStatus(ctx: Context): Status = prefs(ctx).let {
        Status(it.getLong(KEY_LAST, 0L), it.getInt(KEY_APPS, 0), it.getInt(KEY_HASHED, 0), it.getInt(KEY_UNREAD, 0),
            it.getInt(KEY_ASKED, 0), it.getString(KEY_LIST, "").orEmpty(), it.getBoolean(KEY_ONLINE, false))
    }

    private fun sideloaded(ctx: Context, a: ApplicationInfo) = (a.flags and ApplicationInfo.FLAG_SYSTEM) == 0 &&
        a.packageName != ctx.packageName && !AppSource.fromStore(ctx.packageManager, a.packageName)

    /** The app's fingerprint: remembered, or read now when the app is new or was updated. Null when the file can't be read. */
    private fun record(ctx: Context, a: ApplicationInfo): AppCheckRules.Record? = runCatching {
        val file = File(a.sourceDir)
        val updated = ctx.packageManager.getPackageInfo(a.packageName, 0).lastUpdateTime
        AppCheckRules.Record.decode(prefs(ctx).getString(APP + a.packageName, null))?.takeIf { it.matches(updated, file.length()) }
            ?: file.inputStream().use { FileHash.sha256(it) }?.let { sha ->
                AppCheckRules.Record(updated, file.length(), sha).also { prefs(ctx).edit().putString(APP + a.packageName, it.encode()).apply() }
            }
    }.getOrNull()

    /** Why this file is known to be harmful, or null. Only a proven listing counts; a weaker one is not a reason to alarm anyone. */
    private fun harm(r: AppCheckRules.Record): String? {
        AppCheckRules.currentListing(r, System.currentTimeMillis())?.let {
            return "The last online check listed this file as $it. Confirm the current result before removing the app."
        }
        return ThreatIntelEngine.checkFile(r.sha256)?.takeIf { it.band == IntelBand.PROOF }?.let { IntelConsult.fileText(it).removeSuffix("Don't open it.").trimEnd() + " Uninstall it." }
    }

    /** For the scan the person starts: what earlier checks proved about this app. Reads no file and asks no server. */
    internal fun knownMalware(ctx: Context, a: ApplicationInfo): String? {
        val r = AppCheckRules.Record.decode(prefs(ctx).getString(APP + a.packageName, null))
        val same = r != null && runCatching { r.matches(ctx.packageManager.getPackageInfo(a.packageName, 0).lastUpdateTime, File(a.sourceDir).length()) }.getOrDefault(false)
        return (if (same) harm(r!!) else null) ?: AppCheck.knownHarmful(ctx, a)?.let { "$it Uninstall it." }
    }

    private fun harmful(ctx: Context, a: ApplicationInfo, why: String) = StalkerwareScanner.AppThreat(
        packageName = a.packageName, appName = runCatching { ctx.packageManager.getApplicationLabel(a).toString() }.getOrDefault(a.packageName),
        threatLevel = StalkerwareScanner.ThreatLevel.CRITICAL, category = "known_malware", reasons = listOf(why))

    /**
     * Logs each sourced finding once for as long as the app stays installed, and notifies when [notify] is set. A scan
     * on screen passes false: the person is already looking at the result.
     */
    internal fun report(ctx: Context, found: List<StalkerwareScanner.AppThreat>, notify: Boolean) {
        val fresh = synchronized(lock) {
            val seen = prefs(ctx).getStringSet(KEY_REPORTED, null).orEmpty()
            val new = found.filter { key(it) !in seen }
            if (new.isNotEmpty()) prefs(ctx).edit().putStringSet(KEY_REPORTED, seen + new.map(::key))
                .apply { if (notify) putLong(KEY_FOUND_AT, System.currentTimeMillis()) }.apply()
            new
        }
        val (behaves, sourced) = fresh.partition { it.category == BEHAVES }
        val (spies, harmful) = sourced.partition { it.category == "known_stalkerware" }
        for (t in spies) EventLog.add(EventKind.RADAR, Severity.CRITICAL, "Stalkerware detected",
            "${t.appName}\n${t.reasons.joinToString("\n")}\n\n${SpyAdvice.BEFORE_REMOVAL}\n\n${SpyAdvice.HELP}",
            source = t.packageName, score = 0.95f, tags = listOf("package:${t.packageName}", SpyAdvice.TAG_PRIVATE))
        for (t in harmful) EventLog.add(EventKind.SECURITY, Severity.HIGH, "Harmful app: ${t.appName}", t.reasons.joinToString("\n"),
            source = t.packageName, score = 0.95f, tags = listOf("package:${t.packageName}"))
        for (t in behaves) EventLog.add(EventKind.SECURITY, Severity.MEDIUM, "Check this app: ${t.appName}", t.reasons.joinToString("\n") + "\n\n" + AppCheckText.advice(AppLevel.BEHAVES_LIKE_HARMFUL),
            source = t.packageName, score = 0.6f, tags = listOf("package:${t.packageName}"))
        // Kept apart from the log entry: a finding made while Vigil's notices are blocked is still announced once they are allowed.
        if (notify && !Notifier.canNotify(ctx)) return
        val unsaid = synchronized(lock) {
            val said = prefs(ctx).getStringSet(KEY_NOTIFIED, null).orEmpty()
            val new = found.filter { key(it) !in said }
            if (new.isNotEmpty()) prefs(ctx).edit().putStringSet(KEY_NOTIFIED, said + new.map(::key)).apply()
            new
        }
        if (!notify) return
        for (t in unsaid.filter { it.category == BEHAVES }) Notifier.alert(ctx, "Check this app: ${t.appName}", AppCheckText.BEHAVES, Severity.MEDIUM, route = "app_check")
        val route = if (Licensing.has(Licensing.Feature.THREAT_RADAR)) "threat_radar" else "log"
        if (unsaid.any { it.category == "known_stalkerware" }) Notifier.alert(ctx, SpyAdvice.NOTICE_TITLE, SpyAdvice.NOTICE_TEXT, Severity.HIGH, route = route, id = NOTICE_ID)
        for (t in unsaid.filter { it.category != "known_stalkerware" && it.category != BEHAVES }) Notifier.alert(ctx, "Harmful app: ${t.appName}", t.reasons.first(), Severity.HIGH, route = route)
    }

    /** True while an app that was reported is still installed, as far as the last check knows. */
    fun hasOpenFinding(ctx: Context): Boolean = prefs(ctx).getStringSet(KEY_REPORTED, null).orEmpty().any { !it.startsWith("$BEHAVES:") }

    /** True when the last scan on screen ([scannedAt]) is older than something the quiet check has found since, also when no notice could be shown. */
    fun newerThan(ctx: Context, scannedAt: Long): Boolean = hasOpenFinding(ctx) && prefs(ctx).getLong(KEY_FOUND_AT, 0L) > scannedAt

    private fun key(t: StalkerwareScanner.AppThreat) = t.category + ":" + t.packageName

    /** An app that comes back after it was removed is new again, and nothing is kept about apps that are gone. */
    private fun forgetRemoved(ctx: Context, installed: Set<String>) = synchronized(lock) {
        val p = prefs(ctx); val e = p.edit()
        val seen = p.getStringSet(KEY_REPORTED, null).orEmpty()
        val keep = seen.filter { it.substringAfter(':') in installed }.toSet()
        if (keep.size != seen.size) e.putStringSet(KEY_REPORTED, keep)
        val said = p.getStringSet(KEY_NOTIFIED, null).orEmpty()
        said.filter { it.substringAfter(':') in installed }.toSet().let { if (it.size != said.size) e.putStringSet(KEY_NOTIFIED, it) }
        p.all.keys.filter { it.startsWith(APP) && it.removePrefix(APP) !in installed }.forEach { e.remove(it) }
        e.apply()
    }

    /** Wi-Fi, or mobile data when the person allowed Vigil's updates to use it. */
    private fun mayUseNetwork(ctx: Context): Boolean = runCatching {
        val cm = ctx.getSystemService(ConnectivityManager::class.java)
        cm.activeNetwork != null && (!cm.isActiveNetworkMetered || app.vigil.security.knowledge.KnowledgeSync.mobileData(ctx))
    }.getOrDefault(false)
}

class AppCheckWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result {
        try {
            withContext(Dispatchers.IO) { AppWatch.run(applicationContext) { isStopped } }
        } catch (e: CancellationException) {
            throw e
        } catch (t: Throwable) {
            CrashReporter.recordCaught("AppCheckWorker", t)
        }
        // Never retried: the next install or tomorrow's check covers a run that failed.
        return Result.success()
    }
}
