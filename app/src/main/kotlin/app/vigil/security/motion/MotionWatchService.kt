package app.vigil.security.motion

import app.vigil.security.core.SafetyPrompt

import android.app.KeyguardManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import android.media.AudioAttributes
import android.media.AudioManager
import android.media.Ringtone
import android.media.RingtoneManager
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.PowerManager
import android.os.SystemClock
import android.os.VibrationEffect
import android.os.Vibrator
import android.provider.Settings
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import app.vigil.security.R
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Prefs
import app.vigil.security.core.Severity
import app.vigil.security.i18n.tr
import app.vigil.security.sos.SosManager
import app.vigil.security.sos.SosSource
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlin.math.sqrt

/**
 * Runs while snatch lock or fall alert is on. Sensors are registered only when one of them can use them: snatch lock
 * needs the screen on and unlocked; fall alert needs them all the time.
 */
class MotionWatchService : Service(), SensorEventListener {
    /** What is really being watched now, so the screen never claims more. */
    data class State(val snatch: Boolean = false, val fall: Boolean = false, val location: Boolean = false)

    companion object {
        private const val CH = "vigil_motion"
        private const val CH_FALL = "vigil_fall_alert"
        private const val CH_RESULT = "vigil_fall_result"
        private const val NID = app.vigil.security.core.NoticeIds.MOTION
        private const val NID_FALL = app.vigil.security.core.NoticeIds.FALL
        private const val NID_RESULT = app.vigil.security.core.NoticeIds.FALL_RESULT
        private const val ACTION_SYNC = "app.vigil.security.motion.SYNC"
        const val ACTION_OK = "app.vigil.security.motion.OK"
        const val ACTION_HELP = "app.vigil.security.motion.HELP"

        private val _state = MutableStateFlow(State())
        val state: StateFlow<State> get() = _state
        private val _countdown = MutableStateFlow<Int?>(null)
        /** Seconds left before the SOS texts go, or null when no fall alert is waiting. */
        internal val visiblePrompts = java.util.concurrent.atomic.AtomicInteger()
        val countdown: StateFlow<Int?> get() = _countdown

        fun hasAccelerometer(ctx: Context) = ctx.getSystemService(SensorManager::class.java).getDefaultSensor(Sensor.TYPE_ACCELEROMETER) != null
        fun hasGyroscope(ctx: Context) = ctx.getSystemService(SensorManager::class.java).getDefaultSensor(Sensor.TYPE_GYROSCOPE) != null
        /** False means the phone must be kept partly awake to feel a fall with the screen off, which uses more battery. */
        fun hasWakeUpAccelerometer(ctx: Context) = ctx.getSystemService(SensorManager::class.java).getDefaultSensor(Sensor.TYPE_ACCELEROMETER, true) != null

        /** Whether a countdown can put an I'm OK button in front of the person without them opening Vigil. */
        fun canShowAlert(ctx: Context) = Settings.canDrawOverlays(ctx) || (NotificationManagerCompat.from(ctx).areNotificationsEnabled() &&
            ctx.getSystemService(NotificationManager::class.java).getNotificationChannel(CH_FALL)?.importance != NotificationManager.IMPORTANCE_NONE)

        fun fallProblem(ctx: Context): String? = MotionWording.fallProblem(SosManager.hasPermissions(ctx), Prefs.sosContacts.size, canShowAlert(ctx))

        /** Starts, updates or stops the service to match the switches. Safe to call at app start; never throws. */
        fun sync(ctx: Context) {
            val app = ctx.applicationContext
            runCatching {
                val intent = Intent(app, MotionWatchService::class.java)
                if (MotionPrefs.snatch(app) || MotionPrefs.fall(app)) ContextCompat.startForegroundService(app, intent.setAction(ACTION_SYNC))
                else app.stopService(intent)
            }.onFailure { CrashReporter.recordCaught("MotionWatch.sync", it) }   // Android can refuse a start from the background
        }
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private lateinit var sensors: SensorManager
    private var thread: HandlerThread? = null
    private var handler: Handler? = null
    private val snatch = SnatchDetector()
    private val fall = FallDetector()
    private val countdownRule = FallCountdown()
    private var countdownJob: Job? = null
    private var ringtone: Ringtone? = null
    private var screenOffLock: PowerManager.WakeLock? = null
    private var alertLock: PowerManager.WakeLock? = null
    @Volatile private var snatchLive = false
    @Volatile private var fallLive = false
    private var registered: String? = null
    private var listening = false   // Android accepted the last registration
    private var locating = false    // the service holds the location type, so a fall text can look up where the phone is

    private val screen = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) = watch()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        sensors = getSystemService(SensorManager::class.java)
        thread = HandlerThread("vigil-motion").also { it.start(); handler = Handler(it.looper) }
        ContextCompat.registerReceiver(this, screen, IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_ON); addAction(Intent.ACTION_SCREEN_OFF); addAction(Intent.ACTION_USER_PRESENT)
        }, ContextCompat.RECEIVER_NOT_EXPORTED)
        restoreVolume()
        // Android ended Vigil in the middle of a countdown: take the frozen question down and say what did not happen.
        NotificationManagerCompat.from(this).cancel(NID_FALL)
        if (MotionPrefs.counting(this)) {
            MotionPrefs.setCounting(this, false)
            showResult("ShieldLark was stopped during a fall countdown. Nobody was texted.")
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (!foreground()) {
            app.vigil.security.core.ForegroundStart.satisfy(this, NID) { NotificationCompat.Builder(this, CH).setSmallIcon(R.drawable.ic_notif).setContentTitle(tr("Motion watch")).build() }
            stopSelf(); return START_NOT_STICKY
        }
        when (intent?.action) {
            ACTION_OK -> if (countdownRule.cancel()) {
                endAlarm()
                EventLog.add(EventKind.SYSTEM, Severity.INFO, "Fall alert cancelled", "You tapped I'm OK. Nobody was texted.")
            }
            ACTION_HELP -> if (countdownRule.send(SystemClock.elapsedRealtime(), askedForHelp = true)) textContacts()
            else -> {}
        }
        if (!MotionPrefs.snatch(this) && !MotionPrefs.fall(this) && !countdownRule.running) { stopSelf(); return START_NOT_STICKY }
        watch()
        return START_STICKY
    }

    private fun foreground(): Boolean = try {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CH, tr("Motion watch"), NotificationManager.IMPORTANCE_LOW))
        val falls = MotionPrefs.fall(this)
        val text = when {
            falls && fallProblem(this) != null -> "Fall alert can't help right now. Open ShieldLark."
            MotionPrefs.snatch(this) && falls -> "Snatch lock and fall alert are on"
            falls -> "Fall alert is on"
            else -> "Snatch lock is on"
        }
        val n: Notification = NotificationCompat.Builder(this, CH).setSmallIcon(R.drawable.ic_notif)
            .setContentTitle(tr(text)).setContentIntent(openApp()).setOngoing(true).setPriority(NotificationCompat.PRIORITY_LOW).build()
        val wantLocation = falls && Prefs.sosShareLocation && SosManager.hasLocationPermission(this)
        when {
            // Asking again from the background could lose the location type granted while Vigil was open, so only the words change.
            wantLocation && locating -> nm.notify(NID, n)
            Build.VERSION.SDK_INT < 29 -> startForeground(NID, n)
            else -> {
                val special = if (Build.VERSION.SDK_INT >= 34) ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE else 0
                locating = wantLocation && runCatching { startForeground(NID, n, special or ServiceInfo.FOREGROUND_SERVICE_TYPE_LOCATION) }.isSuccess
                // Android refuses the location type to a start from the background without "Allow all the time".
                if (!locating) { if (special != 0) startForeground(NID, n, special) else startForeground(NID, n) }
            }
        }
        true
    } catch (e: Exception) { CrashReporter.recordCaught("MotionWatch.foreground", e); false }

    private fun openApp(): PendingIntent = PendingIntent.getActivity(this, 40,
        Intent(this, app.vigil.security.ui.MainActivity::class.java).putExtra("route", "motion")
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)

    /** Registers exactly the sensors the switches and the screen state call for. */
    private fun watch() {
        val power = getSystemService(PowerManager::class.java)
        val inUse = power.isInteractive && !getSystemService(KeyguardManager::class.java).isKeyguardLocked
        val wantSnatch = MotionPrefs.snatch(this) && inUse && hasAccelerometer(this) && hasGyroscope(this)
        val wantFall = MotionPrefs.fall(this) && hasAccelerometer(this)
        val wakeUp = wantFall && !power.isInteractive && hasWakeUpAccelerometer(this)
        val key = "$wantSnatch $wantFall $wakeUp"
        if (key != registered) {
            sensors.unregisterListener(this)
            handler?.post { if (wantSnatch != snatchLive) snatch.reset(); snatchLive = wantSnatch; if (!wantFall) fall.reset(); fallLive = wantFall }
            var ok = false
            if (wantSnatch || wantFall) {
                val accel = (if (wakeUp) sensors.getDefaultSensor(Sensor.TYPE_ACCELEROMETER, true) else null) ?: sensors.getDefaultSensor(Sensor.TYPE_ACCELEROMETER)
                // Snatch lock must react at once; fall alert alone can take its readings in batches.
                val batch = if (wantSnatch) 0 else 2_000_000
                ok = accel != null && sensors.registerListener(this, accel, PERIOD_US, batch, handler)
                if (ok && wantSnatch) ok = sensors.getDefaultSensor(Sensor.TYPE_GYROSCOPE)?.let { sensors.registerListener(this, it, PERIOD_US, 0, handler) } == true
            }
            listening = ok
            registered = key
        }
        // Snatch lock with the screen off is on and waiting; anything that should be reading sensors must really be.
        _state.value = State(
            snatch = MotionPrefs.snatch(this) && hasAccelerometer(this) && hasGyroscope(this) && (listening || !wantSnatch),
            fall = wantFall && listening,
            location = locating)

        val keepAwake = wantFall && !power.isInteractive && !hasWakeUpAccelerometer(this)
        if (keepAwake && screenOffLock == null) screenOffLock = power.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "vigil:fall").also { it.acquire() }
        if (!keepAwake) releaseScreenOffLock()
    }

    private fun releaseScreenOffLock() { screenOffLock?.let { if (it.isHeld) it.release() }; screenOffLock = null }

    override fun onAccuracyChanged(sensor: Sensor?, accuracy: Int) {}

    override fun onSensorChanged(e: SensorEvent) {
        val x = e.values[0].toDouble(); val y = e.values[1].toDouble(); val z = e.values[2].toDouble()
        val t = e.timestamp / 1_000_000L
        val magnitude = sqrt(x * x + y * y + z * z)
        if (e.sensor.type == Sensor.TYPE_GYROSCOPE) { if (snatchLive) snatch.onGyro(t, magnitude); return }
        if (snatchLive && snatch.onAccel(t, magnitude)) scope.launch { SnatchLock.lockAll(applicationContext) }
        if (fallLive && fall.onAccel(t, x, y, z)) scope.launch { startFallAlert() }
    }

    // ---- fall alert ----
    private fun startFallAlert() {
        val started = SystemClock.elapsedRealtime()
        if (!countdownRule.start(started)) return
        alertLock = getSystemService(PowerManager::class.java).newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "vigil:fall-alert").also { it.acquire(90_000) }
        EventLog.add(EventKind.SYSTEM, Severity.HIGH, "Possible fall", "ShieldLark is waiting 30 seconds for you to tap I'm OK.")
        MotionPrefs.setCounting(this, true)
        startSound()
        _countdown.value = countdownRule.secondsLeft(SystemClock.elapsedRealtime())
        runCatching { showAlert() }
        // Android only lets a background app open a screen when it may display over other apps; otherwise the notification is the way in.
        if (Settings.canDrawOverlays(this)) runCatching { startActivity(Intent(this, FallAlertActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
        countdownJob = scope.launch {
            while (countdownRule.running) {
                delay(500)
                val now = SystemClock.elapsedRealtime()
                val shown = visiblePrompts.get() > 0 || (app.vigil.security.core.Notifier.canAlert(this@MotionWatchService, CH_FALL) &&
                    runCatching { getSystemService(NotificationManager::class.java).activeNotifications.any { it.id == NID_FALL } }.getOrDefault(false))
                if (SafetyPrompt.mustPause(now - started, shown) && countdownRule.cancel()) {
                    endAlarm()
                    EventLog.add(EventKind.SYSTEM, Severity.HIGH, "Fall alert paused", "The cancellation prompt was unavailable. No automatic SOS was sent.")
                    break
                }
                if (countdownRule.send(now)) { textContacts(); break }
                val left = countdownRule.secondsLeft(now)
                if (countdownRule.running && left != _countdown.value) { _countdown.value = left; runCatching { showAlert() } }
            }
        }
    }

    private fun showAlert() {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CH_FALL, tr("Fall alert countdown"), NotificationManager.IMPORTANCE_HIGH).apply {
            setSound(null, null)   // the service plays the alarm itself, so it sounds even when notifications are silenced
            enableVibration(true); lockscreenVisibility = Notification.VISIBILITY_PUBLIC
        })
        fun action(a: String, code: Int) = PendingIntent.getService(this, code, Intent(this, MotionWatchService::class.java).setAction(a),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val open = PendingIntent.getActivity(this, 43, Intent(this, FallAlertActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val left = _countdown.value ?: return
        val n = NotificationCompat.Builder(this, CH_FALL).setSmallIcon(R.drawable.ic_notif).setContentTitle(tr("Did you fall?"))
            .setContentText(tr(fallProblem(this) ?: "Texting your SOS contacts in $left seconds.")).setContentIntent(open)
            .setTimeoutAfter(left * 1000L + SafetyPrompt.TIMEOUT_MS - FallCountdown.DURATION_MS)
            .setCategory(NotificationCompat.CATEGORY_ALARM).setPriority(NotificationCompat.PRIORITY_MAX).setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setOngoing(true).setOnlyAlertOnce(true)
            .addAction(0, tr("I'm OK"), action(ACTION_OK, 41)).addAction(0, tr("I need help"), action(ACTION_HELP, 42)).build()
        runCatching { NotificationManagerCompat.from(this).notify(NID_FALL, n) }
    }

    private fun startSound() {
        runCatching {
            val am = getSystemService(AudioManager::class.java)
            if (MotionPrefs.savedVolume(this) < 0) MotionPrefs.setSavedVolume(this, am.getStreamVolume(AudioManager.STREAM_ALARM))
            am.setStreamVolume(AudioManager.STREAM_ALARM, am.getStreamMaxVolume(AudioManager.STREAM_ALARM), 0)
        }
        runCatching {
            val uri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_ALARM) ?: RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE)
            ringtone = RingtoneManager.getRingtone(this, uri)?.apply {
                audioAttributes = AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_ALARM).setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION).build()
                isLooping = true
                play()
            }
        }
        runCatching { getSystemService(Vibrator::class.java).vibrate(VibrationEffect.createWaveform(longArrayOf(0, 800, 400), 0)) }
    }

    private fun restoreVolume() {
        val v = MotionPrefs.savedVolume(this)
        if (v < 0) return
        runCatching { getSystemService(AudioManager::class.java).setStreamVolume(AudioManager.STREAM_ALARM, v, 0) }
        MotionPrefs.setSavedVolume(this, -1)
    }

    private fun endAlarm() {
        countdownJob?.cancel(); countdownJob = null
        runCatching { ringtone?.stop() }; ringtone = null
        runCatching { getSystemService(Vibrator::class.java).cancel() }
        restoreVolume()
        NotificationManagerCompat.from(this).cancel(NID_FALL)
        MotionPrefs.setCounting(this, false)
        _countdown.value = null
        alertLock?.let { if (it.isHeld) it.release() }; alertLock = null
    }

    /** The same texts as the SOS button, to the same contacts, in every edition. Never calls anyone. */
    private fun textContacts() {
        // Before endAlarm() lets the processor sleep. The sender tells the person what became of the texts, and tries again.
        SosManager.start(applicationContext, SosSource.FALL)
        endAlarm()
    }

    private fun showResult(text: String) {
        getSystemService(NotificationManager::class.java)
            .createNotificationChannel(NotificationChannel(CH_RESULT, tr("Fall alert result"), NotificationManager.IMPORTANCE_HIGH))
        runCatching {
            NotificationManagerCompat.from(this).notify(NID_RESULT,
                NotificationCompat.Builder(this, CH_RESULT).setSmallIcon(R.drawable.ic_notif).setContentTitle(tr("Fall alert"))
                    .setContentText(tr(text)).setStyle(NotificationCompat.BigTextStyle().bigText(tr(text))).setContentIntent(openApp()).setAutoCancel(true).build())
        }
    }

    override fun onDestroy() {
        runCatching { unregisterReceiver(screen) }
        sensors.unregisterListener(this)
        endAlarm()
        countdownRule.cancel()
        releaseScreenOffLock()
        thread?.quitSafely(); thread = null
        _state.value = State()
        super.onDestroy()
    }
}

private const val PERIOD_US = 20_000   // 50 readings a second
