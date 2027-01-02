package app.vigil.security.family

import app.vigil.security.traffic.Outbound
import app.vigil.security.traffic.observedStatus

import app.vigil.security.i18n.tr
import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.location.Location
import android.os.BatteryManager
import android.os.Build
import android.os.IBinder
import android.os.Looper
import android.os.PowerManager
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import app.vigil.security.R
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Prefs
import app.vigil.security.core.Severity
import app.vigil.security.ui.MainActivity
import com.google.android.gms.location.FusedLocationProviderClient
import com.google.android.gms.location.LocationCallback
import com.google.android.gms.location.LocationRequest
import com.google.android.gms.location.LocationResult
import com.google.android.gms.location.LocationServices
import com.google.android.gms.location.Priority
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import org.json.JSONArray
import java.text.DateFormat
import java.util.Date
import org.json.JSONObject
import app.vigil.security.core.SecureHttp
import app.vigil.security.enterprise.EnterpriseClient
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Foreground service that records this device's location for the family circle.
 *
 * Behaviour:
 * - Screen on: every 30 s, high accuracy. Screen off: every 5 min, balanced. Battery < 20 %: every 10 min, low power.
 * - SOS mode: every 10 s, high accuracy (triggered by FamilySosManager).
 * - Every fix is stored locally (family history works offline) and checked against local geofences.
 *
 * SYNC (honest scope): a fix is sent to the Vigil console only when this device is enrolled
 * (an organization token exists) AND the user has sharing consent on. It goes to the same endpoint the rest of the
 * app uses (POST /api/device/location) at most once a minute (every 10 s in SOS mode). The server answers with
 * geofence crossings and family alerts, which are shown as notifications. There is no endpoint that returns OTHER
 * members' positions to this phone, so only this device's own track appears on the local map. [syncStatus] always
 * says which of "local only / synced / failed" is true.
 */
class FamilyLocationService : Service() {

    companion object {
        private const val TAG = "FamilyLocSvc"
        private const val CHANNEL_ID = "vigil_family_location"
        private const val NOTIF_ID = app.vigil.security.core.NoticeIds.FAMILY_LOCATION
        private const val INTERVAL_ACTIVE_MS = 30_000L
        private const val INTERVAL_BG_MS = 300_000L
        private const val INTERVAL_LOW_BAT_MS = 600_000L
        private const val INTERVAL_SOS_MS = 10_000L
        private const val INTERVAL_LIVE_MS = 5_000L
        private const val ACTION_LIVE = "app.vigil.security.family.LIVE"
        /** A family member is watching this phone live until this time (epoch ms). */
        private val liveUntil = java.util.concurrent.atomic.AtomicLong(0)
        fun isLive() = System.currentTimeMillis() < liveUntil.get()

        /** Someone in the family opened this person's live view: report every few seconds until [until]. */
        fun goLive(ctx: Context, until: Long) {
            if (until <= liveUntil.get()) return
            if (!isLive()) EventLog.add(EventKind.FAMILY, Severity.INFO, "A family member opened your live location", "")
            liveUntil.set(until)
            if (!Prefs.familyLocationSharing || !app.vigil.security.core.ForegroundStart.locationAllowed(ctx)) return
            runCatching { ContextCompat.startForegroundService(ctx.applicationContext, Intent(ctx.applicationContext, FamilyLocationService::class.java).setAction(ACTION_LIVE)) }
        }
        private const val SPEED_ALERT_THRESHOLD_MPH = 80f
        private const val SYNC_MIN_GAP_MS = 60_000L
        private const val SPEED_ALERT_GAP_MS = 10 * 60_000L

        const val ACTION_START = "app.vigil.security.family.START"
        const val ACTION_STOP = "app.vigil.security.family.STOP"
        const val ACTION_SOS_MODE = "app.vigil.security.family.SOS_MODE"
        const val ACTION_NORMAL_MODE = "app.vigil.security.family.NORMAL_MODE"

        private val _running = MutableStateFlow(false)
        val running: StateFlow<Boolean> get() = _running

        private val _lastLocation = MutableStateFlow<LocationPoint?>(null)
        val lastLocation: StateFlow<LocationPoint?> get() = _lastLocation

        private val _sosActive = MutableStateFlow(false)
        val sosActive: StateFlow<Boolean> get() = _sosActive

        private val _syncStatus = MutableStateFlow(computeIdleStatus())
        /** Plain-language state of the console sync: local-only, last success time, or the last failure. */
        val syncStatus: StateFlow<String> get() = _syncStatus

        private val _lastError = MutableStateFlow<String?>(null)
        /** Why the service is not running / could not start (permission, OS restriction), or null. */
        val lastError: StateFlow<String?> get() = _lastError

        private fun computeIdleStatus(): String = when {
            Prefs.orgToken.isBlank() -> "Local only. This device is not enrolled with a ShieldLark console, so nothing leaves the phone."
            else -> "Console sync ready. Locations are sent while sharing is on."
        }

        fun hasLocationPermission(ctx: Context) =
            ContextCompat.checkSelfPermission(ctx, Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED ||
                ContextCompat.checkSelfPermission(ctx, Manifest.permission.ACCESS_COARSE_LOCATION) == PackageManager.PERMISSION_GRANTED

        /** Whether the notice that says this phone shares its place can be seen by the person holding it. */
        fun noticeCanShow(ctx: Context): Boolean = app.vigil.security.core.Notifier.canNotify(ctx) &&
            ctx.getSystemService(NotificationManager::class.java)?.getNotificationChannel(CHANNEL_ID)?.importance != NotificationManager.IMPORTANCE_NONE

        /** Starts sharing. Returns false (and sets [lastError]) if the OS or missing permission prevents it. */
        fun start(ctx: Context): Boolean {
            if (!hasLocationPermission(ctx)) {
                _lastError.value = "Location permission is required to share your location."
                return false
            }
            if (!noticeCanShow(ctx)) {
                _lastError.value = "Allow ShieldLark's notifications first, Family Location too. This phone has to show that it is sharing its location."
                return false
            }
            if (!app.vigil.security.core.ForegroundStart.locationAllowed(ctx)) {
                _lastError.value = "Open ShieldLark to start sharing, or set Location to \"Allow all the time\"."
                return false
            }
            return try {
                ContextCompat.startForegroundService(ctx.applicationContext, Intent(ctx.applicationContext, FamilyLocationService::class.java).setAction(ACTION_START))
                _lastError.value = null
                true
            } catch (e: Exception) {
                // e.g. ForegroundServiceStartNotAllowedException when started from the background
                _lastError.value = "Android would not start the location service: ${e.message}"
                false
            }
        }

        fun stop(ctx: Context) {
            runCatching { ctx.applicationContext.startService(Intent(ctx.applicationContext, FamilyLocationService::class.java).setAction(ACTION_STOP)) }
                .onFailure { runCatching { ctx.applicationContext.stopService(Intent(ctx.applicationContext, FamilyLocationService::class.java)) } }
        }

        fun enterSosMode(ctx: Context) {
            runCatching { ctx.applicationContext.startService(Intent(ctx.applicationContext, FamilyLocationService::class.java).setAction(ACTION_SOS_MODE)) }
                .onFailure {
                    // From the background Android wants it asked this way. Not start(): an SOS must not leave the family switch on.
                    if (app.vigil.security.core.ForegroundStart.locationAllowed(ctx)) runCatching { ContextCompat.startForegroundService(ctx.applicationContext, Intent(ctx.applicationContext, FamilyLocationService::class.java).setAction(ACTION_SOS_MODE)) }
                }
        }

        fun exitSosMode(ctx: Context) {
            if (!_running.value) { FamilySharing.sos(ctx, false); return }
            runCatching { ctx.applicationContext.startService(Intent(ctx.applicationContext, FamilyLocationService::class.java).setAction(ACTION_NORMAL_MODE)) }
                .onFailure { app.vigil.security.core.CrashReporter.recordCaught("FamilyLocation.exitSos", it) }
        }
    }

    private lateinit var fusedClient: FusedLocationProviderClient
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var locationCallback: LocationCallback? = null
    private var currentInterval = INTERVAL_ACTIVE_MS
    private val isSos = AtomicBoolean(false)
    private val started = AtomicBoolean(false)
    private var batteryReceiver: BroadcastReceiver? = null
    @Volatile private var lastSyncAt = 0L
    @Volatile private var lastSpeedAlertAt = 0L

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        fusedClient = LocationServices.getFusedLocationProviderClient(this)
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // A null intent means the OS restarted us after the process was killed: go on as before. Sharing that the person did not switch on does not start.
        val action = intent?.action ?: when { FamilySharing.inSos(this) && FamilySosManager.resume(this) -> ACTION_SOS_MODE; Prefs.familyLocationSharing -> ACTION_START; else -> ACTION_STOP }
        when (action) {
            ACTION_START -> {
                if (!beginForeground()) return START_NOT_STICKY
                if (started.compareAndSet(false, true)) {
                    registerBatteryReceiver()
                    scope.launch { runCatching { FamilyLocationStore.pruneOldLocations() } }
                    EventLog.add(EventKind.FAMILY, Severity.INFO, "Family location sharing started", "")
                }
                _running.value = true
                // Off until now: the person has just switched it on. The server lets the family see this phone only after that.
                if (!Prefs.familyLocationSharing) FamilySharing.chosen(this, true)
                Prefs.familyLocationSharing = true
                _syncStatus.value = computeIdleStatus()
                requestLocationUpdates(pickInterval())
            }
            ACTION_STOP -> {
                started.set(false)
                stopLocationUpdates()
                _running.value = false
                _sosActive.value = false
                isSos.set(false)
                Prefs.familyLocationSharing = false
                FamilySharing.sos(this, false)
                if (intent != null) FamilySharing.chosen(this, false)
                FamilySosManager.sharingStopped(this)
                _syncStatus.value = computeIdleStatus()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_SOS_MODE -> {
                if (!started.get()) { if (!beginForeground()) return START_NOT_STICKY; started.set(true); registerBatteryReceiver(); _running.value = true }
                isSos.set(true)
                FamilySharing.sos(this, true)
                _sosActive.value = true
                requestLocationUpdates(INTERVAL_SOS_MS)
                updateNotification("SOS active: sharing location every 10 s")
                EventLog.add(EventKind.FAMILY, Severity.HIGH, "SOS mode activated", "High-frequency location sharing")
            }
            ACTION_LIVE -> {
                if (!started.get()) { if (!beginForeground()) return START_NOT_STICKY; started.set(true); registerBatteryReceiver(); _running.value = true }
                requestLocationUpdates(INTERVAL_LIVE_MS)
                updateNotification("A family member is viewing your live location")
            }
            ACTION_NORMAL_MODE -> {
                isSos.set(false)
                _sosActive.value = false
                FamilySharing.sos(this, false)
                if (started.get() && !Prefs.familyLocationSharing) {
                    // The SOS is over and the family switch is off, so this phone stops telling where it is.
                    started.set(false); stopLocationUpdates(); _running.value = false; _syncStatus.value = computeIdleStatus()
                    stopForeground(STOP_FOREGROUND_REMOVE); stopSelf()
                    return START_NOT_STICKY
                }
                if (started.get()) {
                    requestLocationUpdates(pickInterval())
                    updateNotification("Sharing location with family")
                }
            }
        }
        return START_STICKY
    }

    override fun onDestroy() {
        stopLocationUpdates()
        unregisterBatteryReceiver()
        scope.cancel()
        started.set(false)
        _running.value = false
        _sosActive.value = false
        super.onDestroy()
    }

    // ── Foreground notification ─────────────────────────────────────────────────

    private fun createNotificationChannel() {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        if (nm.getNotificationChannel(CHANNEL_ID) == null) {
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, tr("Family Location"), NotificationManager.IMPORTANCE_LOW).apply {
                    description = tr("Shows while ShieldLark shares your location with family")
                    setShowBadge(false)
                }
            )
        }
    }

    private fun buildNotification(text: String): Notification {
        val pi = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java).putExtra("route", "family_location"),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notif)
            .setContentTitle(tr("ShieldLark Family"))
            .setContentText(tr(text))
            .setOngoing(true)
            .setContentIntent(pi)
            .apply { if (isSos.get()) addAction(R.drawable.ic_notif, tr("End SOS"),
                PendingIntent.getBroadcast(this@FamilyLocationService, 0, Intent(this@FamilyLocationService, app.vigil.security.sos.SosReceiver::class.java).setAction(app.vigil.security.sos.SosSender.ACTION_END), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)) }
            // With the family switch off, End SOS already stops everything.
            .apply { if (!isSos.get() || Prefs.familyLocationSharing) addAction(
                R.drawable.ic_notif, tr("Stop sharing"),
                PendingIntent.getService(
                    this@FamilyLocationService, 1,
                    Intent(this@FamilyLocationService, FamilyLocationService::class.java).setAction(ACTION_STOP),
                    PendingIntent.FLAG_IMMUTABLE
                )
            ) }
            .build()
    }

    /** Enters the foreground with the location type. Returns false (service stops itself) if that is not allowed. */
    private fun beginForeground(): Boolean {
        if (!hasLocationPermission(this)) {
            _lastError.value = "Location permission was revoked. Sharing stopped."
            _running.value = false
            app.vigil.security.core.ForegroundStart.satisfy(this, NOTIF_ID) { buildNotification("Location permission is required to share your location.") }
            stopSelf()
            return false
        }
        return try {
            val notif = buildNotification("Sharing location with family")
            if (Build.VERSION.SDK_INT >= 29) {
                startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_LOCATION)
            } else {
                startForeground(NOTIF_ID, notif)
            }
            _lastError.value = null
            true
        } catch (e: Exception) {
            Log.e(TAG, "startForeground refused", e)
            _lastError.value = "Android refused to run the location service: ${e.message}"
            _running.value = false
            app.vigil.security.core.ForegroundStart.satisfy(this, NOTIF_ID) { buildNotification("Android refused to run the location service") }
            stopSelf()
            false
        }
    }

    private fun updateNotification(text: String) {
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED && Build.VERSION.SDK_INT >= 33) return
        runCatching { getSystemService(NotificationManager::class.java)?.notify(NOTIF_ID, buildNotification(text)) }
    }

    // ── Location updates ────────────────────────────────────────────────────────

    private fun batteryPct(): Int = runCatching {
        (getSystemService(Context.BATTERY_SERVICE) as BatteryManager).getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY)
    }.getOrDefault(-1)

    private fun pickInterval(): Long {
        if (isSos.get()) return INTERVAL_SOS_MS
        if (isLive()) return INTERVAL_LIVE_MS
        val pct = batteryPct()
        return when {
            pct in 1..19 -> INTERVAL_LOW_BAT_MS
            isScreenOff() -> INTERVAL_BG_MS
            else -> INTERVAL_ACTIVE_MS
        }
    }

    private fun isScreenOff(): Boolean {
        val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return false
        return !pm.isInteractive
    }

    private fun requestLocationUpdates(intervalMs: Long) {
        if (!hasLocationPermission(this)) {
            _lastError.value = "Location permission was revoked. Sharing stopped."
            Prefs.familyLocationSharing = false
            stopSelf()
            return
        }

        stopLocationUpdates()
        currentInterval = intervalMs

        val priority = when {
            isSos.get() -> Priority.PRIORITY_HIGH_ACCURACY
            intervalMs <= INTERVAL_ACTIVE_MS -> Priority.PRIORITY_HIGH_ACCURACY
            intervalMs <= INTERVAL_BG_MS -> Priority.PRIORITY_BALANCED_POWER_ACCURACY
            else -> Priority.PRIORITY_LOW_POWER
        }

        val request = LocationRequest.Builder(priority, intervalMs)
            .setMinUpdateIntervalMillis(intervalMs / 2)
            .setMaxUpdateDelayMillis(if (isSos.get()) 0L else intervalMs * 2)   // an SOS never waits for a batch
            .setWaitForAccurateLocation(false)
            .build()

        val cb = object : LocationCallback() {
            override fun onLocationResult(result: LocationResult) {
                result.lastLocation?.let { onNewLocation(it) }
            }
        }
        locationCallback = cb

        try {
            fusedClient.requestLocationUpdates(request, cb, Looper.getMainLooper())
        } catch (e: SecurityException) {
            Log.e(TAG, "Location permission lost", e)
            _lastError.value = "Location permission was revoked. Sharing stopped."
            stopSelf()
        }
    }

    private fun stopLocationUpdates() {
        locationCallback?.let { runCatching { fusedClient.removeLocationUpdates(it) } }
        locationCallback = null
    }

    // ── Process each location fix ───────────────────────────────────────────────

    private fun onNewLocation(loc: Location) {
        // Runs on the main looper: hand all DB / network / geocoder work to the IO scope.
        val pct = batteryPct()
        val charging = runCatching { (getSystemService(Context.BATTERY_SERVICE) as BatteryManager).isCharging }.getOrDefault(false)
        if (FamilySosManager.expireIfDue(this)) return
        val sos = isSos.get()
        val seenAt = app.vigil.security.antitheft.LocationReporter.place(loc).at   // when the place was measured, not when it came here

        scope.launch {
            try {
                val self = FamilyLocationStore.getSelf() ?: FamilyLocationStore.ensureSelf()
                val point = LocationPoint(
                    memberId = self.id,
                    latitude = loc.latitude,
                    longitude = loc.longitude,
                    altitude = loc.altitude,
                    accuracy = loc.accuracy,
                    speed = if (loc.hasSpeed()) loc.speed else 0f,
                    bearing = if (loc.hasBearing()) loc.bearing else 0f,
                    batteryPct = pct,
                    isCharging = charging,
                    timestamp = seenAt,
                )
                FamilyLocationStore.insertLocation(point)
                _lastLocation.value = point

                val addr = FamilyLocationStore.reverseGeocode(this@FamilyLocationService, loc.latitude, loc.longitude)
                val enriched = point.copy(address = addr)
                _lastLocation.value = enriched

                GeofenceManager.checkLocation(this@FamilyLocationService, enriched)

                val speedMph = enriched.speed * 2.23694f
                val now = System.currentTimeMillis()
                if (speedMph > SPEED_ALERT_THRESHOLD_MPH && now - lastSpeedAlertAt > SPEED_ALERT_GAP_MS) {
                    lastSpeedAlertAt = now
                    notifySpeedAlert(self.name, speedMph)
                }

                if (self.sharingConsent) pushLocationToServer(enriched, sos)
                FamilySync.pull(this@FamilyLocationService)
            } catch (e: Exception) {
                Log.w(TAG, "Failed to process location fix", e)
            }
            // Adjust interval based on battery / screen state
            val ideal = pickInterval()
            if (ideal != currentInterval) withContext(Dispatchers.Main) {
                if (started.get()) {
                    if (currentInterval == INTERVAL_LIVE_MS && !isSos.get()) updateNotification("Sharing location with family")
                    requestLocationUpdates(ideal)
                }
            }
        }
    }

    // ── Console sync ────────────────────────────────────────────────────────────

    private fun timeNow() = DateFormat.getTimeInstance(DateFormat.SHORT).format(Date())

    private fun pushLocationToServer(loc: LocationPoint, sos: Boolean) {
        val visible = noticeCanShow(this)
        if (Prefs.familyLocationSharing) FamilySharing.hold(this, !visible)
        if (!FamilySharing.mayShare(visible, sos)) {
            _syncStatus.value = "Paused: ShieldLark's notifications are off, so this phone could not show that it is sharing. Allow them to go on."
            return
        }
        if (!app.vigil.security.license.Licensing.has(app.vigil.security.license.Licensing.Feature.FAMILY_LOCATION)) {
            _syncStatus.value = "Local only. Sharing your location with family is part of the ShieldLark Family plan, so nothing leaves the phone."
            return
        }
        val token = Prefs.orgToken
        val baseUrl = runCatching { EnterpriseClient.baseUrl() }.getOrDefault("")
        if (token.isBlank() || baseUrl.isBlank()) {
            _syncStatus.value = "Local only. This device is not enrolled with a ShieldLark console, so nothing leaves the phone."
            return
        }
        val now = System.currentTimeMillis()
        val gap = if (isLive()) 4_000L else SYNC_MIN_GAP_MS
        if (!sos && now - lastSyncAt < gap) return
        lastSyncAt = now
        // The server first has to know that the family may see this phone.
        if (FamilySharing.late.value) FamilySharing.retry(this)

        val payload = JSONObject().apply {
            put("lat", loc.latitude)
            put("lon", loc.longitude)
            put("accuracyM", loc.accuracy.toDouble())
            put("observedAt", loc.timestamp)
            put("familyAlertAcks", org.json.JSONArray(app.vigil.security.enterprise.SyncDelivery.receipts(this@FamilyLocationService, token)))
            put("reason", if (sos) "sos" else "family")
        }
        try {
            val conn = SecureHttp.openConnection("$baseUrl/api/device/location")
            try {
                conn.instanceFollowRedirects = false
                conn.requestMethod = "POST"
                conn.setRequestProperty("Content-Type", "application/json")
                conn.setRequestProperty("Authorization", "Bearer $token")
                conn.doOutput = true
                OutputStreamWriter(conn.outputStream, Charsets.UTF_8).use { it.write(payload.toString()) }
                val code = conn.observedStatus(Outbound.LOCATION)
                if (code in 200..299) {
                    val body = BufferedReader(InputStreamReader(conn.inputStream)).use { it.readText() }
                    _syncStatus.value = "Synced to your ShieldLark console at ${timeNow()}."
                    if (token == Prefs.orgToken) {
                        app.vigil.security.enterprise.SyncDelivery.receive(this, token,
                            kotlinx.serialization.json.Json.parseToJsonElement(body) as kotlinx.serialization.json.JsonObject)
                        handleServerReply(body)
                    }
                } else {
                    _syncStatus.value = when (code) {
                        401, 403 -> "Console rejected this device (HTTP $code). Re-enroll in Organization settings."
                        404 -> "Console has no location endpoint (HTTP 404). Staying local only."
                        else -> "Console sync failed (HTTP $code). Will retry."
                    }
                }
            } finally { conn.disconnect() }
        } catch (e: Exception) {
            _syncStatus.value = "Console unreachable (${e.javaClass.simpleName}). Location is saved on this phone only. Will retry."
            Log.d(TAG, "Server push failed: ${e.message}")
        }
    }

    /** The server's answer to POST /api/device/location: geofence crossings for THIS device and alerts about the family. */
    private fun handleServerReply(body: String) {
        val obj = runCatching { JSONObject(body) }.getOrNull() ?: return
        if (!obj.optBoolean("locationAccepted", true)) _syncStatus.value = "This fix was out of date. The server kept its previous location."
        obj.optLong("liveUntil", 0L).takeIf { it > System.currentTimeMillis() }?.let { goLive(this, it) }
        obj.optJSONArray("geofenceTransitions")?.let { arr ->
            for (i in 0 until arr.length()) {
                val t = arr.optJSONObject(i) ?: continue
                val name = t.optString("name", "a place")
                val msg = if (t.optString("event") == "enter") "You arrived at $name" else "You left $name"
                EventLog.add(EventKind.FAMILY, Severity.INFO, msg, "")
                notifyFamilyAlert("Geofence", msg)
            }
        }
        obj.optJSONArray("familyAlerts")?.let { arr ->
            for (i in 0 until arr.length()) {
                val a = arr.opt(i)
                val (title, text) = when (a) {
                    is JSONObject -> (a.optString("title").ifBlank { "Family alert" }) to
                        a.optString("message").ifBlank { a.optString("text").ifBlank { a.toString() } }
                    else -> "Family alert" to a.toString()
                }
                EventLog.add(EventKind.FAMILY, Severity.MEDIUM, title, text)
                notifyFamilyAlert(title, text)
            }
        }
    }

    // ── Notifications ───────────────────────────────────────────────────────────

    private fun canNotify() = Build.VERSION.SDK_INT < 33 ||
        ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED

    private fun notifySpeedAlert(name: String, speedMph: Float) =
        notifyFamilyAlert("Speed alert", "$name is traveling at ${app.vigil.security.core.Units.speed(speedMph / 0.621371)}")

    private fun notifyFamilyAlert(title: String, text: String) {
        if (!canNotify()) return
        runCatching {
            val nm = getSystemService(NotificationManager::class.java) ?: return
            ensureAlertChannel(nm)
            val notif = NotificationCompat.Builder(this, "vigil_family_alerts")
                .setSmallIcon(R.drawable.ic_notif)
                .setContentTitle(tr(title))
                .setContentText(tr(text))
                .setStyle(NotificationCompat.BigTextStyle().bigText(tr(text)))
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setAutoCancel(true)
                .setContentIntent(
                    PendingIntent.getActivity(
                        this, 2,
                        Intent(this, MainActivity::class.java).putExtra("route", "family_location"),
                        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
                    )
                )
                .build()
            nm.notify(app.vigil.security.core.NoticeIds.FAMILY_TAG, (title + text).hashCode(), notif)
        }
    }

    private fun ensureAlertChannel(nm: NotificationManager) {
        if (nm.getNotificationChannel("vigil_family_alerts") == null) {
            nm.createNotificationChannel(
                NotificationChannel("vigil_family_alerts", tr("Family Alerts"), NotificationManager.IMPORTANCE_HIGH).apply {
                    description = tr("Speed, geofence and family alerts")
                }
            )
        }
    }

    // ── Battery monitoring ──────────────────────────────────────────────────────

    private fun registerBatteryReceiver() {
        if (batteryReceiver != null) return
        batteryReceiver = object : BroadcastReceiver() {
            override fun onReceive(ctx: Context, intent: Intent) {
                if (!started.get()) return
                val ideal = pickInterval()
                if (ideal != currentInterval) requestLocationUpdates(ideal)
            }
        }
        // ACTION_BATTERY_CHANGED is a system broadcast: the receiver must not be exported.
        ContextCompat.registerReceiver(this, batteryReceiver, IntentFilter(Intent.ACTION_BATTERY_CHANGED), ContextCompat.RECEIVER_NOT_EXPORTED)
    }

    private fun unregisterBatteryReceiver() {
        batteryReceiver?.let { try { unregisterReceiver(it) } catch (_: Exception) {} }
        batteryReceiver = null
    }
}
