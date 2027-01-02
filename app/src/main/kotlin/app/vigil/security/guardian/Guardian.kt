package app.vigil.security.guardian

import app.vigil.security.core.Quiet.hush
import app.vigil.security.i18n.tr
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.database.ContentObserver
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import app.vigil.security.R
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Notifier
import app.vigil.security.core.Prefs
import app.vigil.security.core.Severity
import app.vigil.security.driving.DriveMonitorService
import app.vigil.security.enterprise.EnterpriseClient
import app.vigil.security.family.Caregiver
import app.vigil.security.license.Licensing
import app.vigil.security.radar.BluetoothTracker
import app.vigil.security.radar.CellGuard
import app.vigil.security.radar.CellGuardService
import app.vigil.security.radar.TrackerWatchService
import app.vigil.security.ui.MainActivity
import app.vigil.security.vpnguard.GuardEnd
import app.vigil.security.vpnguard.GuardMemory
import app.vigil.security.vpnguard.LocalVpnService
import app.vigil.security.vpnguard.NetworkFilter
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.withContext
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Protection watch: notices when a protection that was really working stops, and says so once, calmly. Free on every plan.
 *
 * It looks when Vigil's accessibility service disconnects, when one of the two access lists changes, when Vigil is
 * opened, after a restart or an update, and about every three hours. Android tells an app nothing when it is
 * force-stopped or uninstalled, so those two can never be reported from this phone.
 */
object Guardian {
    const val ROUTE = "guardian"
    private const val CHANNEL = "protection_watch"
    internal const val NOTICE_ID = app.vigil.security.core.NoticeIds.PROTECTION_WATCH
    private const val WORK_PERIODIC = "vigil_protection_watch"
    private const val WORK_SOON = "vigil_protection_watch_soon"
    private const val WORK_RESTART = "vigil_protection_watch_restart"
    private const val WORK_FAMILY = "vigil_protection_family"
    private const val PERIOD_HOURS = 3L

    private val _stops = MutableStateFlow<List<Stop>>(emptyList())
    /** What is stopped right now, for the card on Home and the Protection watch screen. */
    val stops: StateFlow<List<Stop>> get() = _stops

    private val lock = Any()
    private val io = Executors.newSingleThreadExecutor { r -> Thread(r, "vigil-guardian").apply { isDaemon = true } }

    /** Call once from the application's onCreate, after WorkManager is initialized. Fast; never throws. */
    fun init(ctx: Context) {
        val app = ctx.applicationContext ?: ctx
        guard("Guardian.schedule") {
            WorkManager.getInstance(app).enqueueUniquePeriodicWork(WORK_PERIODIC, ExistingPeriodicWorkPolicy.KEEP,
                PeriodicWorkRequestBuilder<GuardianWorker>(PERIOD_HOURS, TimeUnit.HOURS).build())
        }
        guard("Guardian.watch") {
            val obs = object : ContentObserver(Handler(Looper.getMainLooper())) { override fun onChange(selfChange: Boolean) = checkSoon(app) }
            for (key in listOf(Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES, "enabled_notification_listeners"))
                app.contentResolver.registerContentObserver(Settings.Secure.getUriFor(key), false, obs)
        }
        AdvancedProtection.watch(app) { checkSoon(app) }
        io.execute { guard("Guardian.load") { publish(GuardianPrefs.memory) } }
    }

    /** Looks at the phone now, in the background. A stop is only announced after it has lasted half a minute. */
    fun checkSoon(ctx: Context) {
        val app = ctx.applicationContext ?: ctx
        io.execute { guard("Guardian.check") { checkNow(app) } }
    }

    internal fun checkRecovery(ctx: Context, testModel:Boolean=false) {
        val app = ctx.applicationContext ?: ctx
        io.execute { guard("Guardian.recovery") { SelfCare.check(app,force=true,testModel=testModel) } }
    }

    /** Call from MainActivity.onResume: Vigil is on screen, so Android allows Network Guard to start again. */
    fun onAppOpened(ctx: Context) {
        val app = ctx.applicationContext ?: ctx
        io.execute { guard("Guardian.resumeNetwork") { resumeNetwork(app) } }
        checkSoon(app)
    }

    /** Call from BootReceiver, inside onReceive: that is when Android lets an app start its services after a restart. */
    fun onRestart(ctx: Context) {
        val app = ctx.applicationContext ?: ctx
        guard("Guardian.resume") { resumeGuards(app) }
        // The guards get time to start; whatever is still down then needs a tap.
        guard("Guardian.afterRestart") {
            WorkManager.getInstance(app).enqueueUniqueWork(WORK_RESTART, ExistingWorkPolicy.REPLACE,
                OneTimeWorkRequestBuilder<GuardianWorker>().setInitialDelay(20, TimeUnit.SECONDS).setInputData(workDataOf(GuardianWorker.RESTART to true)).build())
        }
    }

    private fun resumeGuards(app: Context) {
        val always = PhoneReader.locationAllTheTime(app)
        if (ResumeRules.location(Prefs.cellGuard, CellGuard.running.value, CellGuard.hasPermissions(app), always))
            guard("Guardian.cellGuard") { CellGuardService.start(app) }
        if (ResumeRules.location(Prefs.trackerWatch, BluetoothTracker.monitoring.value, PhoneReader.trackerPermissions(app), always))
            guard("Guardian.trackerWatch") { TrackerWatchService.start(app) }
        if (ResumeRules.location(Prefs.driveDetection && Licensing.has(Licensing.Feature.DRIVE_SAFETY), DriveMonitorService.running.value, DriveMonitorService.canStartInBackground(app), always))
            guard("Guardian.driveMonitor") { DriveMonitorService.start(app) }
        guard("Guardian.networkGuard") { resumeNetwork(app) }
    }

    /** Starts Network Guard only if it was on and nothing else holds the phone's VPN slot. */
    private fun resumeNetwork(app: Context): Boolean {
        if (!ResumeRules.network(Prefs.vpnGuardEnabled && Licensing.has(Licensing.Feature.VPN_GUARD), LocalVpnService.status.value.on, PhoneReader.otherVpnUp(app) || NetworkFilter.now().vpnWanted)) return false
        if (VpnService.prepare(app) != null) return false   // Android wants the person's OK again: that needs a tap
        // Throws when Android refuses a start from the background; the notice then asks for a tap.
        return runCatching { ContextCompat.startForegroundService(app, Intent(app, LocalVpnService::class.java)); true }.getOrDefault(false)
    }

    internal fun checkNow(app: Context, afterRestart: Boolean = false) {
        if (!Prefs.onboarded) return   // nothing has been set up yet
        val r = synchronized(lock) {
            WatchEngine.observe(GuardianPrefs.memory, PhoneReader.readAll(app), System.currentTimeMillis(), Notifier.canNotify(app), afterRestart)
                .also { GuardianPrefs.memory = it.memory }
        }
        guard("Guardian.recovery") { SelfCare.check(app) }
        _stops.value = r.stops
        for (s in r.newStops) EventLog.add(EventKind.SYSTEM, Severity.MEDIUM, "${s.protection.label} stopped", GuardianText.detail(s), tags = listOf("protection-off"))
        for (p in r.back) EventLog.add(EventKind.SYSTEM, Severity.INFO, "${p.label} is working again", "", tags = listOf("protection-on"))
        if (r.clearNotice) NotificationManagerCompat.from(app).cancel(NOTICE_ID) else r.notice?.let { show(app, it) }
        if (r.tellFamily.isNotEmpty()) tellFamily(app, GuardianText.FAMILY_KIND, GuardianText.FAMILY_TITLE, GuardianText.familyStopped(r.tellFamily))
        r.recheckInMs?.let {
            WorkManager.getInstance(app).enqueueUniqueWork(WORK_SOON, ExistingWorkPolicy.REPLACE,
                OneTimeWorkRequestBuilder<GuardianWorker>().setInitialDelay(it, TimeUnit.MILLISECONDS).build())
        }
    }

    private fun publish(m: Map<String, Memory>) {
        _stops.value = Protection.entries.mapNotNull { p -> m[p.key]?.takeIf { it.confirmed && !it.left }?.let { Stop(p, it.why, it.stoppedAt) } }
    }

    private fun show(app: Context, n: Notice) {
        val nm = app.getSystemService(NotificationManager::class.java)
        // A quiet change only updates a notice that is still there; one the person swiped away stays away.
        if (!n.loud && nm.activeNotifications.none { it.id == NOTICE_ID }) return
        nm.createNotificationChannel(NotificationChannel(CHANNEL, tr("Protection watch"), NotificationManager.IMPORTANCE_DEFAULT).apply {
            description = tr("Tells you once when a ShieldLark protection stops working")
        })
        // One stopped item opens its own fix; several open the list. Guards only need Vigil on screen.
        val one = n.stops.singleOrNull()
        val open = if (one != null && one.why != Why.ADVANCED_PROTECTION) FixActivity.intent(app, one.protection)
            else Intent(app, MainActivity::class.java).putExtra("route", ROUTE).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        val text = GuardianText.text(n.stops)
        val b = NotificationCompat.Builder(app, CHANNEL).setSmallIcon(R.drawable.ic_notif)
            .setContentTitle(tr(GuardianText.title(n.stops))).setContentText(tr(text)).setStyle(NotificationCompat.BigTextStyle().bigText(tr(text)))
            .setContentIntent(PendingIntent.getActivity(app, NOTICE_ID, open, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE))
            .setAutoCancel(true).setOnlyAlertOnce(!n.loud).setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .setCategory(NotificationCompat.CATEGORY_STATUS).setVisibility(NotificationCompat.VISIBILITY_PRIVATE).hush(app, GuardianText.title(n.stops))
        try { NotificationManagerCompat.from(app).notify(NOTICE_ID, b.build()) } catch (_: SecurityException) { }
    }

    /** "Leave it off". For a guard this is its own switch, so it also stops asking after a restart. */
    fun leaveOff(ctx: Context, p: Protection) {
        val app = ctx.applicationContext ?: ctx
        io.execute {
            guard("Guardian.leaveOff") {
                when (p) {
                    Protection.CELL -> CellGuardService.stop(app)
                    Protection.TRACKERS -> TrackerWatchService.stop(app)
                    Protection.DRIVES -> { Prefs.driveDetection = false; DriveMonitorService.stop(app) }
                    Protection.NETWORK -> {
                        Prefs.vpnGuardEnabled = false
                        GuardMemory.setEnd(app, GuardEnd.NONE)
                        // A guard that is only waiting or paused would come back by itself.
                        if (LocalVpnService.status.value.on) app.startService(Intent(app, LocalVpnService::class.java).setAction(LocalVpnService.ACTION_STOP))
                    }
                    Protection.DOWNLOADS -> Prefs.fileWatch = false
                    else -> Unit
                }
                synchronized(lock) { GuardianPrefs.memory = WatchEngine.leaveOff(GuardianPrefs.memory, p) }
                EventLog.add(EventKind.SYSTEM, Severity.INFO, "You chose to leave ${p.label} off", "", tags = listOf("protection-off"))
                checkNow(app)
            }
        }
    }

    /** Called by [ProtectionGate] once the owner has confirmed and the switch is off. */
    internal fun switchedOff(ctx: Context, item: GateItem, duringCall: Boolean) {
        val app = ctx.applicationContext ?: ctx
        if (duringCall) CallStoryWatch.note(app, Sign.PROTECTION_OFF)
        io.execute {
            guard("Guardian.switchedOff") {
                EventLog.add(EventKind.SYSTEM, Severity.INFO, "${item.label} turned off in ShieldLark", if (duringCall) "This was during a call." else "", tags = listOf("protection-off"))
                if (item.tellsFamily) tellFamily(app, GuardianText.FAMILY_KIND, GuardianText.FAMILY_TITLE, GuardianText.familySwitched(item, duringCall))
                checkNow(app)
            }
        }
    }

    fun familyTold() = Caregiver.sharesProtection()

    /**
     * Sends one short notice to this person's family, if they agreed to it. Waits for a connection, and gives up after a
     * day because old news would only alarm people. Never put message text, contact names or a location in [detail].
     */
    fun tellFamily(ctx: Context, kind: String, title: String, detail: String) {
        if (!app.vigil.security.edition.Edition.FULL) return   // the Google Play edition tells nobody else about this phone
        if (!Caregiver.sharesProtection()) return
        guard("Guardian.tellFamily") {
            WorkManager.getInstance(ctx.applicationContext ?: ctx).enqueueUniqueWork(WORK_FAMILY, ExistingWorkPolicy.APPEND_OR_REPLACE,
                OneTimeWorkRequestBuilder<FamilyNoticeWorker>()
                    .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
                    .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 1, TimeUnit.MINUTES)
                    .setInputData(workDataOf("kind" to kind, "title" to title, "detail" to detail, "at" to System.currentTimeMillis())).build())
        }
    }

    internal inline fun guard(tag: String, block: () -> Unit) { try { block() } catch (t: Throwable) { CrashReporter.recordCaught(tag, t) } }
}

class GuardianWorker(ctx: Context, p: WorkerParameters) : CoroutineWorker(ctx, p) {
    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        Guardian.guard("GuardianWorker") { Guardian.checkNow(applicationContext, inputData.getBoolean(RESTART, false)) }
        Result.success()
    }
    companion object { internal const val RESTART = "restart" }
}

class FamilyNoticeWorker(ctx: Context, p: WorkerParameters) : CoroutineWorker(ctx, p) {
    override suspend fun doWork(): Result {
        if (!app.vigil.security.edition.Edition.FULL) return Result.success()
        if (System.currentTimeMillis() - inputData.getLong("at", 0) > 86_400_000L) return Result.success()
        return Caregiver.reportProtection(inputData.getString("kind").orEmpty(), inputData.getString("title").orEmpty(), inputData.getString("detail").orEmpty())
            // Only a missing connection is worth another try; a refusal by the server is an answer.
            .fold({ Result.success() }, { if (it is EnterpriseClient.Offline) Result.retry() else Result.success() })
    }
}
