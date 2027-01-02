package app.vigil.security.driving

import app.vigil.security.i18n.tr
import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import android.location.Location
import android.os.Build
import android.os.IBinder
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import app.vigil.security.R
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Prefs
import app.vigil.security.core.Notifier
import app.vigil.security.core.SafetyPrompt
import app.vigil.security.core.Severity
import app.vigil.security.family.Caregiver
import app.vigil.security.sos.SosSource
import com.google.android.gms.location.*
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlin.math.max
import kotlin.math.sqrt

/** Snapshot of the drive in progress, for the Driving screen. */
data class LiveDrive(val startedAt: Long, val distanceKm: Double, val kmh: Double, val maxKmh: Double, val hardBrakes: Int, val hardAccels: Int)

/**
 * Drive detection, drive reports and crash detection.
 *
 * A drive starts when the phone moves faster than ~11 mph for 20 s and ends after 3 minutes below walking speed.
 * While driving the accelerometer is watched; a probable crash needs BOTH a violent jolt (> 4 g) AND the car's speed
 * collapsing from highway/city speed to nearly stopped within 6 s. That pair avoids false alarms from dropped phones.
 * Automatic alerts require an available cancellation prompt during the 30-second countdown.
 * With separate consent the family can see summaries of subsequent drives, excluding the route.
 */
class DriveMonitorService : Service(), SensorEventListener {
    companion object {
        private const val CH = "vigil_driving"; private const val NID = app.vigil.security.core.NoticeIds.DRIVE; const val NID_CRASH = app.vigil.security.core.NoticeIds.CRASH
        const val ACTION_START = "app.vigil.security.driving.START"; const val ACTION_STOP = "app.vigil.security.driving.STOP"
        const val ACTION_OK = "app.vigil.security.driving.OK"; const val ACTION_HELP = "app.vigil.security.driving.HELP"
        private const val START_MS = 5.0; private const val STOP_MS = 1.5
        private const val CRASH_G = 4.0 * 9.81; private const val HARD_DECEL = 3.5; private const val HIGH_SPEED_KMH = 120.0
        private val _questionOpen = MutableStateFlow(false)
        val questionOpen: StateFlow<Boolean> get() = _questionOpen
        private val _running = MutableStateFlow(false); val running: StateFlow<Boolean> get() = _running
        private val _live = MutableStateFlow<LiveDrive?>(null); val live: StateFlow<LiveDrive?> get() = _live
        private val _status = MutableStateFlow("Off"); val status: StateFlow<String> get() = _status

        fun hasPermission(ctx: Context) = ContextCompat.checkSelfPermission(ctx, Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
        /** Android only lets a location service start while Vigil is in the background if location is "Allow all the time". */
        fun canStartInBackground(ctx: Context) = hasPermission(ctx) && (Build.VERSION.SDK_INT < 29 ||
            ContextCompat.checkSelfPermission(ctx, Manifest.permission.ACCESS_BACKGROUND_LOCATION) == PackageManager.PERMISSION_GRANTED)
        fun start(ctx: Context): Boolean {
            if (!app.vigil.security.license.Licensing.has(app.vigil.security.license.Licensing.Feature.DRIVE_SAFETY)) { _status.value = "Drive safety is part of the ShieldLark Family plan."; return false }
            if (!hasPermission(ctx)) { _status.value = "Location permission is needed to detect drives."; return false }
            if (!app.vigil.security.core.ForegroundStart.locationAllowed(ctx)) { _status.value = "Paused: open ShieldLark to start it again."; return false }
            return runCatching { ContextCompat.startForegroundService(ctx.applicationContext, Intent(ctx.applicationContext, DriveMonitorService::class.java).setAction(ACTION_START)); true }.getOrElse { _status.value = "Android blocked the service: ${it.message}"; false }
        }
        fun stop(ctx: Context) { runCatching { ctx.applicationContext.startService(Intent(ctx.applicationContext, DriveMonitorService::class.java).setAction(ACTION_STOP)) } }
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private lateinit var fused: FusedLocationProviderClient
    private lateinit var sm: SensorManager
    private var driving = false
    private var aboveSince = 0L; private var belowSince = 0L
    private var startedAt = 0L; private var distM = 0.0; private var maxMs = 0.0
    private var hardBrakes = 0; private var hardAccels = 0; private var highSpeedS = 0
    private var last: Location? = null; private var lastSpeed = 0.0; private var lastSpeedTs = 0L
    private var speedRing = ArrayDeque<Pair<Long, Double>>()   // last few seconds of speed for the crash test
    private var peakG = 0.0; private var peakTs = 0L
    private var crashPending = false
    private var crashJob: Job? = null
    private var pendingImpact: Float? = null
    private var lock: PowerManager.WakeLock? = null
    private val awake = DriveAwake({ ms ->
        val l = lock ?: getSystemService(PowerManager::class.java).newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "vigil:drive").apply { setReferenceCounted(false) }.also { lock = it }
        runCatching { l.acquire(ms) }
    }, { runCatching { lock?.let { if (it.isHeld) it.release() } } })
    /** A crash question that nobody answered yet, kept in case Android closes Vigil in the middle of it. */
    private val question by lazy { getSharedPreferences("drive_crash", MODE_PRIVATE) }
    private fun asked(impact: Float?) { _questionOpen.value = impact != null; question.edit().apply { if (impact == null) clear() else putFloat("impact", impact).putLong("at", System.currentTimeMillis()) }.commit() }

    private val cb = object : LocationCallback() {
        override fun onLocationResult(r: LocationResult) { for (l in r.locations) onFix(l) }
    }

    override fun onBind(i: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> { shutdown(); return START_NOT_STICKY }
            ACTION_OK, ACTION_HELP -> {
                // The question may be from before Vigil was closed and started again.
                val impact = pendingImpact ?: if (question.contains("at")) question.getFloat("impact", 0f) else return START_NOT_STICKY
                pendingImpact = null
                asked(null)
                crashJob?.cancel()
                if (intent.action == ACTION_HELP) {
                    crashJob = scope.launch(Dispatchers.Main.immediate) { sendCrash(true, impact) }
                } else {
                    crashPending = false
                    NotificationManagerCompat.from(this).cancel(NID_CRASH)
                    awake.update(driving, false)
                }
                return START_STICKY
            }
        }
        if (!hasPermission(this) || !startForegroundCompat()) {
            // Started from the background without "Allow all the time" location (or permission was removed):
            // Android refuses, so stop quietly instead of crashing. It starts again next time Vigil is opened.
            _running.value = false
            _status.value = if (app.vigil.security.edition.Edition.FULL) "Paused: open ShieldLark, or set Location to \"Allow all the time\" so drives are detected in the background." else "Paused: open ShieldLark to start it again."
            app.vigil.security.core.ForegroundStart.satisfy(this, NID) {
                getSystemService(NotificationManager::class.java).createNotificationChannel(NotificationChannel(CH, tr("Drive detection"), NotificationManager.IMPORTANCE_LOW))
                baseNotif("Drive detection", "Paused: open ShieldLark to start it again.")
            }
            stopSelf(); return START_NOT_STICKY
        }
        if (!_running.value) {
            fused = LocationServices.getFusedLocationProviderClient(this); sm = getSystemService(SENSOR_SERVICE) as SensorManager
            requestLocation(idle = true); _running.value = true; _status.value = "Watching for drives"
            // Vigil was closed during a crash question: ask again, with the full 30 seconds, instead of forgetting it.
            if (System.currentTimeMillis() - question.getLong("at", 0L) in 0L..10 * 60_000L) onProbableCrash(question.getFloat("impact", 0f)) else asked(null)
        }
        return START_STICKY
    }

    private fun startForegroundCompat(): Boolean = try {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CH, tr("Drive detection"), NotificationManager.IMPORTANCE_LOW))
        val n = baseNotif("ShieldLark drive safety is on", "Detects drives and possible crashes")
        // If SOS audio recording is on, also claim the microphone now (Android only allows that while Vigil is open), so a
        // crash SOS can really record from a pocket. Falls back to location only if Android refuses.
        val wantMic = app.vigil.security.edition.Edition.FULL && Build.VERSION.SDK_INT >= 30 && app.vigil.security.family.FamilySosManager.recordAudio(this) &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED
        if (wantMic) {
            try { startForeground(NID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_LOCATION or ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE) }
            catch (_: Exception) { startForeground(NID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_LOCATION) }
        } else if (Build.VERSION.SDK_INT >= 29) startForeground(NID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_LOCATION) else startForeground(NID, n)
        true
    } catch (e: Exception) {   // SecurityException / ForegroundServiceStartNotAllowedException
        app.vigil.security.core.CrashReporter.recordCaught("DriveMonitor.startForeground", e); false
    }
    private fun baseNotif(t: String, x: String): Notification = NotificationCompat.Builder(this, CH).setSmallIcon(R.drawable.ic_notif).setContentTitle(tr(t)).setContentText(tr(x)).setOngoing(true).setPriority(NotificationCompat.PRIORITY_LOW).build()

    @Suppress("MissingPermission")
    private fun requestLocation(idle: Boolean) {
        if (!hasPermission(this)) return
        runCatching { fused.removeLocationUpdates(cb) }
        val req = if (idle) LocationRequest.Builder(Priority.PRIORITY_BALANCED_POWER_ACCURACY, 20_000L).setMinUpdateIntervalMillis(10_000L).build()
                  else LocationRequest.Builder(Priority.PRIORITY_HIGH_ACCURACY, 2_000L).setMinUpdateIntervalMillis(1_000L).build()
        runCatching { fused.requestLocationUpdates(req, cb, Looper.getMainLooper()) }
    }

    private fun speedOf(l: Location): Double = if (l.hasSpeed()) l.speed.toDouble() else last?.let { p -> val dt = (l.elapsedRealtimeNanos - p.elapsedRealtimeNanos) / 1e9; if (dt > 0) p.distanceTo(l) / dt else 0.0 } ?: 0.0

    private fun onFix(l: Location) {
        if (last != null && l.elapsedRealtimeNanos <= last!!.elapsedRealtimeNanos) return
        val now = System.currentTimeMillis()
        val sampleTime = l.elapsedRealtimeNanos / 1_000_000L
        if (SystemClock.elapsedRealtime() - sampleTime !in 0L..30_000L) return
        val v = speedOf(l)
        if (!v.isFinite() || v < 0) return
        speedRing.addLast(sampleTime to v); while (speedRing.isNotEmpty() && (speedRing.size > 128 || sampleTime - speedRing.first().first > 8000)) speedRing.removeFirst()
        if (!driving) {
            if (v >= START_MS) { if (aboveSince == 0L) aboveSince = now; if (now - aboveSince >= 20_000) beginDrive(now, l) } else aboveSince = 0L
        } else {
            last?.let { p -> distM += p.distanceTo(l) }
            maxMs = max(maxMs, v)
            if (lastSpeedTs > 0) { val dt = (sampleTime - lastSpeedTs) / 1000.0
                if (dt in 0.5..6.0) { val a = (v - lastSpeed) / dt; if (a <= -HARD_DECEL) hardBrakes++; if (a >= HARD_DECEL) hardAccels++ ; if (v * 3.6 > HIGH_SPEED_KMH) highSpeedS += dt.toInt() } }
            _live.value = LiveDrive(startedAt, distM / 1000.0, v * 3.6, maxMs * 3.6, hardBrakes, hardAccels)
            if (v < STOP_MS) { if (belowSince == 0L) belowSince = now; if (now - belowSince >= 180_000) endDrive(now) } else belowSince = 0L
            checkCrash(sampleTime, v)
            awake.update(driving, crashPending)
        }
        last = l; lastSpeed = v; lastSpeedTs = sampleTime
    }

    private fun beginDrive(now: Long, l: Location) {
        aboveSince = 0L
        driving = true; startedAt = now - 20_000; distM = 0.0; maxMs = 0.0; hardBrakes = 0; hardAccels = 0; highSpeedS = 0; belowSince = 0L; last = l
        requestLocation(idle = false)
        sm.getDefaultSensor(Sensor.TYPE_ACCELEROMETER)?.let { sm.registerListener(this, it, SensorManager.SENSOR_DELAY_GAME) }
        awake.update(true, crashPending)
        _status.value = "Driving — drive safety active"
        EventLog.add(EventKind.FAMILY, Severity.INFO, "Drive started", "Drive detection began recording this trip.")
    }

    private fun endDrive(now: Long) {
        aboveSince = 0L; belowSince = 0L; peakG = 0.0; speedRing.clear()
        driving = false; runCatching { sm.unregisterListener(this) }; requestLocation(idle = true); awake.update(false, crashPending)
        val km = distM / 1000.0; val mins = max(1.0, (now - startedAt - 180_000) / 60000.0)
        _live.value = null; _status.value = "Watching for drives"
        if (km < 1.0) return
        val score = (100 - hardBrakes * 4 - hardAccels * 3 - (highSpeedS / 60) * 3).coerceIn(0, 100)
        val consent = Prefs.shareDrivesSince
        if (Prefs.familyLocationSharing && consent in 1L..startedAt) {
            val summary = buildJsonObject {
                put("startedAt", startedAt); put("endedAt", now - 180_000); put("distanceKm", km)
                put("maxKmh", maxMs * 3.6); put("avgKmh", km / (mins / 60.0))
                put("hardBrakes", hardBrakes); put("hardAccels", hardAccels); put("speedingS", highSpeedS); put("score", score)
            }
            scope.launch {
                if (!Prefs.familyLocationSharing || Prefs.shareDrivesSince != consent) return@launch
                if (app.vigil.security.edition.Edition.FULL) Caregiver.postDrive(summary)
                    .onFailure { _status.value = "Drive summary could not be shared" }
            }
        }
        EventLog.add(EventKind.FAMILY, Severity.INFO, "Drive finished", "${app.vigil.security.core.Units.distance(km)}, top speed ${app.vigil.security.core.Units.speed(maxMs * 3.6)}, score $score")
    }

    // ---- crash detection ----
    override fun onAccuracyChanged(s: Sensor?, a: Int) {}
    override fun onSensorChanged(e: SensorEvent) {
        val g = sqrt((e.values[0] * e.values[0] + e.values[1] * e.values[1] + e.values[2] * e.values[2]).toDouble())
        val time = e.timestamp / 1_000_000L
        if (!crashPending && g.isFinite() && g > CRASH_G && (g > peakG || time - peakTs > 6000)) {
            peakG = g
            peakTs = time
        }
    }
    private fun checkCrash(now: Long, v: Double) {
        if (crashPending || peakG <= 0 || now - peakTs > 6000) { if (now - peakTs > 6000) peakG = 0.0; return }
        if (probableStop(speedRing, peakTs, now, v, SystemClock.elapsedRealtime())) onProbableCrash((peakG / 9.81).toFloat())
    }
    private fun noPrompt() {
        asked(null)
        crashPending = false
        pendingImpact = null
        awake.update(driving, false)
        runCatching { NotificationManagerCompat.from(this).cancel(NID_CRASH) }
        _status.value = "Crash alerts paused. Enable Alerts to allow cancellation."
        EventLog.add(EventKind.FAMILY, Severity.HIGH, "Crash alert paused", "The cancellation prompt was unavailable. No automatic SOS was sent.")
    }

    private fun onProbableCrash(impact: Float) {
        peakG = 0.0
        if (!Notifier.canAlert(this)) return noPrompt()
        crashPending = true
        pendingImpact = impact
        awake.update(driving, true)
        asked(impact)
        peakG = 0.0
        EventLog.add(EventKind.FAMILY, Severity.HIGH, "Possible crash detected", "A sudden impact and stop were detected. Waiting 30 s for you to confirm you're OK.")
        val ok = PendingIntent.getService(this, 1, Intent(this, DriveMonitorService::class.java).setAction(ACTION_OK), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val help = PendingIntent.getService(this, 2, Intent(this, DriveMonitorService::class.java).setAction(ACTION_HELP), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val n = NotificationCompat.Builder(this, app.vigil.security.VigilApp.CH_ALERTS).setSmallIcon(R.drawable.ic_notif).setContentTitle(tr("Crash detected — are you OK?"))
            .setContentText(tr(if (app.vigil.security.edition.Edition.FULL) "ShieldLark will try to alert your family in 30 seconds unless you tap I'm OK." else "ShieldLark will try to text your SOS contacts in 30 seconds unless you tap I'm OK.")).setPriority(NotificationCompat.PRIORITY_MAX).setCategory(NotificationCompat.CATEGORY_ALARM)
            .addAction(0, tr("I'm OK"), ok).addAction(0, tr("I need help"), help).setOngoing(true).setTimeoutAfter(SafetyPrompt.TIMEOUT_MS)
            .setContentIntent(PendingIntent.getActivity(this, 3, Intent(this, app.vigil.security.ui.MainActivity::class.java).putExtra("route", "driving")
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)).build()
        runCatching { NotificationManagerCompat.from(this).notify(NID_CRASH, n) }.onFailure { return noPrompt() }
        val started = SystemClock.elapsedRealtime()
        val deadline = started + 30_000L
        crashJob = scope.launch(Dispatchers.Main.immediate) {
            do {
                delay((deadline - SystemClock.elapsedRealtime()).coerceIn(1L, 1_000L))
                val available = Notifier.canAlert(this@DriveMonitorService) &&
                    runCatching { getSystemService(NotificationManager::class.java).activeNotifications.any { it.id == NID_CRASH } }.getOrDefault(false)
                val now = SystemClock.elapsedRealtime()
                if (SafetyPrompt.mustPause(now - started, available)) {
                    noPrompt()
                    return@launch
                }
            } while (now < deadline)
            pendingImpact = null
            asked(null)
            sendCrash(false, impact)
        }
    }
    @Suppress("MissingPermission")
    private suspend fun sendCrash(needsHelp: Boolean, g: Float) {
        runCatching { NotificationManagerCompat.from(this).cancel(NID_CRASH) }
        val loc = last
        // Start the configured local response without waiting on the family server.
        runCatching { app.vigil.security.family.FamilySosManager.activateImmediate(applicationContext, source = SosSource.CRASH, place = loc?.let(app.vigil.security.antitheft.LocationReporter::place)) }
            .onFailure { EventLog.add(EventKind.FAMILY, Severity.CRITICAL, "Local SOS could not start", "Check SOS settings and permissions.") }
        if (!app.vigil.security.edition.Edition.FULL) { crashPending = false; awake.update(driving, false); return }   // the SOS texts above are the whole alert
        val posted = Caregiver.postCrash(loc?.latitude, loc?.longitude, g)
        val id = posted.getOrNull()
        val helpFailed = id != null && needsHelp && Caregiver.resolveCrash(id, true).isFailure
        EventLog.add(EventKind.FAMILY, Severity.CRITICAL, when {
            id == null -> "Family server did not confirm the crash alert"
            helpFailed -> "Crash reported, help request unconfirmed"
            else -> "Family server accepted the crash alert"
        }, if (needsHelp) "You asked for help." else "No response within 30 seconds.")
        crashPending = false
        awake.update(driving, false)
    }

    private fun shutdown() {
        asked(null)
        runCatching { NotificationManagerCompat.from(this).cancel(NID_CRASH) }
        runCatching { fused.removeLocationUpdates(cb) }; runCatching { sm.unregisterListener(this) }; scope.coroutineContext.cancelChildren()
        _running.value = false; _live.value = null; _status.value = "Off"; stopForeground(STOP_FOREGROUND_REMOVE); stopSelf()
    }
    override fun onDestroy() {
        _questionOpen.value = false
        if (::fused.isInitialized) runCatching { fused.removeLocationUpdates(cb) }
        if (::sm.isInitialized) sm.unregisterListener(this)
        _running.value = false
        _live.value = null
        awake.update(false, false)
        scope.cancel()
        super.onDestroy()
    }
}

/** All times use elapsed realtime milliseconds, including batched sensor and location samples. */
internal fun probableStop(speeds: Iterable<Pair<Long, Double>>, peak: Long, fix: Long, speed: Double, now: Long): Boolean =
    now - peak in 0L..5999L && fix in peak..now && speed >= 0.0 && speed < 2.0 &&
        speeds.any { (time, value) -> time in (peak - 3000)..minOf(fix, peak + 1000) && value.isFinite() && value >= 8.0 }
