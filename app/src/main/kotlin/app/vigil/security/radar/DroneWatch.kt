package app.vigil.security.radar

import android.annotation.SuppressLint
import android.bluetooth.BluetoothManager
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.location.LocationManager
import android.net.wifi.WifiManager
import android.os.Build
import android.os.ParcelUuid
import app.vigil.security.VigilApp
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Notifier
import app.vigil.security.core.Severity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.text.DateFormat
import java.util.Date
import java.util.concurrent.ConcurrentHashMap

/** One drone Vigil can hear right now, built up from the Remote ID messages it broadcasts. */
data class Drone(
    /** The radio address the broadcast comes from; the drone's own ID arrives in a separate message. */
    val key: String,
    val id: String = "", val uaType: Int = 0,
    val lat: Double? = null, val lon: Double? = null, val altM: Double? = null, val heightM: Double? = null,
    val speedMs: Double? = null, val heading: Int? = null, val status: Int = 0,
    val pilotLat: Double? = null, val pilotLon: Double? = null, val operatorId: String = "",
    val rssi: Int = 0, val via: String = "Bluetooth",
    val firstSeen: Long = 0, val lastSeen: Long = 0,
    /** Meters from this phone, when both positions are known. */
    val distanceM: Double? = null,
    /** When the current unbroken stay within [DroneRules.NEAR_M] of this phone began. */
    val nearSince: Long? = null,
) {
    val name get() = id.ifBlank { "ID not received yet" }
}

/**
 * Drone Watch: listens for the Remote ID that drones broadcast and tells the person what is flying near them, where the
 * pilot is, and when one drone keeps hanging around. It only listens. It cannot and does not jam, take over or disable
 * a drone: that is against federal law for everyone outside a few government agencies.
 */
@SuppressLint("MissingPermission")
object DroneWatch {
    private const val GONE_AFTER_MS = 90_000L
    private val SERVICE = ParcelUuid.fromString("0000fffa-0000-1000-8000-00805f9b34fb")
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val seen = ConcurrentHashMap<String, Drone>()
    private val alerted = ConcurrentHashMap<String, Long>()
    private var job: Job? = null
    @Volatile private var here: Pair<Double, Double>? = null
    @Volatile private var appCtx: Context? = null
    @Volatile private var lastLocate = 0L

    private val _drones = MutableStateFlow<List<Drone>>(emptyList())
    val drones: StateFlow<List<Drone>> = _drones
    private val _scanning = MutableStateFlow(false)
    val scanning: StateFlow<Boolean> = _scanning
    private val _error = MutableStateFlow<String?>(null)
    val error: StateFlow<String?> = _error

    private val callback = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) { onBluetooth(result) }
        override fun onBatchScanResults(results: MutableList<ScanResult>) { results.forEach { onBluetooth(it) } }
        override fun onScanFailed(errorCode: Int) { _error.value = "Bluetooth scan failed (code $errorCode)."; _scanning.value = false }
    }

    /** Also called by the tracker radar's own scan, so drones are noticed whenever that is running in the background. */
    fun onBluetooth(result: ScanResult, ctx: Context? = null) {
        val data = result.scanRecord?.getServiceData(SERVICE) ?: return
        val msgs = RemoteId.parseServiceData(data)
        if (msgs.isEmpty()) return
        if (ctx != null) {
            if (appCtx == null) appCtx = ctx.applicationContext
            // Heard in the background: refresh this phone's own position now and then, so distance can be judged.
            val now = System.currentTimeMillis()
            if (now - lastLocate > 60_000L) { lastLocate = now; locate(ctx.applicationContext) }
        }
        merge(result.device?.address ?: return, msgs, result.rssi, "Bluetooth")
    }

    internal fun merge(key: String, msgs: List<RemoteId.Msg>, rssi: Int, via: String, now: Long = System.currentTimeMillis()) {
        var d = seen[key]?.takeIf { now - it.lastSeen < GONE_AFTER_MS } ?: Drone(key, firstSeen = now, via = via)
        for (m in msgs) d = when (m) {
            is RemoteId.BasicId -> d.copy(id = m.id, uaType = m.uaType)
            is RemoteId.Location -> d.copy(lat = m.lat, lon = m.lon, altM = m.altM, heightM = m.heightM, speedMs = m.speedMs, heading = m.heading, status = m.status)
            is RemoteId.Pilot -> d.copy(pilotLat = m.lat, pilotLon = m.lon)
            is RemoteId.OperatorId -> d.copy(operatorId = m.id)
        }
        val me = here
        val dist = if (me != null && d.lat != null && d.lon != null) DroneRules.distanceM(me.first, me.second, d.lat!!, d.lon!!) else null
        val near = dist != null && dist <= DroneRules.NEAR_M
        d = d.copy(rssi = rssi, lastSeen = now, distanceM = dist, nearSince = if (near) d.nearSince ?: now else null)
        seen[key] = d
        publish(now)
        if (near && d.id.isNotBlank()) judge(d, now)
    }

    private fun publish(now: Long) {
        seen.values.removeAll { now - it.lastSeen >= GONE_AFTER_MS }
        _drones.value = seen.values.sortedWith(compareBy<Drone> { it.distanceM ?: Double.MAX_VALUE }.thenByDescending { it.rssi })
    }

    /** Remembers the days each drone was near this phone and raises an alert only for the two patterns in [DroneRules]. */
    private fun judge(d: Drone, now: Long) {
        val ctx = appCtx ?: return
        val today = now / 86_400_000L
        val sp = ctx.getSharedPreferences("drone_watch", Context.MODE_PRIVATE)
        val days = runCatching { sp.getString(d.id, "").orEmpty().split(',').mapNotNull { it.toLongOrNull() } }.getOrDefault(emptyList())
            .filter { today - it in 0 until DroneRules.WINDOW_DAYS }.toMutableSet()
        if (days.add(today)) runCatching { if (sp.all.size < 500 || sp.contains(d.id)) sp.edit().putString(d.id, days.joinToString(",")).apply() }
        val why = DroneRules.reason(d.nearSince, now, days) ?: return
        val mark = "${d.id}|$why"
        if (alerted[mark] == today) return
        if (sp.getLong("alert|$mark", -1) == today) { alerted[mark] = today; return }
        alerted[mark] = today; runCatching { sp.edit().putLong("alert|$mark", today).apply() }
        val (title, lead) = when (why) {
            DroneRules.Reason.HOVERING -> "A drone has stayed near you" to "Drone ${d.id} has been within ${DroneRules.NEAR_M.toInt()} m of you for ${DroneRules.HOVER_MINUTES} minutes."
            DroneRules.Reason.KEEPS_COMING_BACK -> "The same drone keeps coming back" to "Drone ${d.id} has been within ${DroneRules.NEAR_M.toInt()} m of you on ${days.size} different days."
        }
        val detail = "$lead\n${evidence(d)}"
        EventLog.add(EventKind.RADAR, Severity.HIGH, title, detail, d.id, 0f, listOf("drone"))
        runCatching { Notifier.alert(ctx, title, lead + " Tap to see where it is and where its pilot is.", VigilApp.CH_RADAR, Severity.HIGH, "drone_watch") }
    }

    /** True when Vigil already raised its alert about this drone today. */
    internal fun alertedToday(d: Drone): Boolean =
        d.id.isNotBlank() && (System.currentTimeMillis() / 86_400_000L).let { today -> alerted.any { it.value == today && it.key.startsWith("${d.id}|") } }

    /** Everything known about one drone, in a form someone can hand to the police or the FAA. */
    fun evidence(d: Drone): String = buildString {
        fun p(lat: Double?, lon: Double?) = if (lat != null && lon != null) "%.6f, %.6f".format(lat, lon) else "not broadcast"
        append("Drone Remote ID: ").append(d.name).append('\n')
        append("Type: ").append(RemoteId.uaTypeName(d.uaType)).append('\n')
        if (d.operatorId.isNotBlank()) append("Operator ID: ").append(d.operatorId).append('\n')
        append("Drone position: ").append(p(d.lat, d.lon)).append('\n')
        d.heightM?.let { append("Height above takeoff: ").append(it.toInt()).append(" m\n") }
        d.altM?.let { append("Altitude: ").append(it.toInt()).append(" m\n") }
        d.speedMs?.let { append("Speed: ").append("%.1f".format(it)).append(" m/s\n") }
        append("Pilot position: ").append(p(d.pilotLat, d.pilotLon)).append('\n')
        d.distanceM?.let { append("Distance from me: ").append(it.toInt()).append(" m\n") }
        val f = DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.LONG)
        append("First heard: ").append(f.format(Date(d.firstSeen))).append('\n')
        append("Last heard: ").append(f.format(Date(d.lastSeen))).append('\n')
        append("Received over ").append(d.via).append(" by ShieldLark. Remote ID is a public broadcast required by aviation rules.")
    }

    /** Starts listening while the Drone Watch screen is open. Bluetooth 4, Bluetooth 5 long range, and Wi-Fi beacons. */
    fun start(ctx: Context): Boolean {
        val app = ctx.applicationContext; appCtx = app
        if (_scanning.value) return true
        _error.value = null
        val scanner = runCatching { (app.getSystemService(Context.BLUETOOTH_SERVICE) as BluetoothManager).adapter?.takeIf { it.isEnabled }?.bluetoothLeScanner }.getOrNull()
        if (scanner == null) { _error.value = "Turn on Bluetooth to listen for drones."; return false }
        val settings = ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).setReportDelay(0)
            // Bluetooth 5 long-range broadcasts are "extended" advertisements on the coded radio mode.
            .setLegacy(false).setPhy(ScanSettings.PHY_LE_ALL_SUPPORTED).build()
        val ok = runCatching { scanner.startScan(listOf(ScanFilter.Builder().setServiceData(SERVICE, byteArrayOf(RemoteId.APP_CODE.toByte()), byteArrayOf(0xFF.toByte())).build()), settings, callback) }
            .onFailure { _error.value = "ShieldLark needs the Nearby devices and Location permissions to listen for drones." }.isSuccess
        if (!ok) return false
        _scanning.value = true
        job = scope.launch {
            var round = 0
            while (isActive) {
                locate(app)
                // Android allows only a few Wi-Fi scans every two minutes, so ask on every other round.
                if (round++ % 2 == 0) wifi(app, ask = true) else wifi(app, ask = false)
                publish(System.currentTimeMillis())
                delay(15_000)
            }
        }
        return true
    }

    fun stop(ctx: Context) {
        job?.cancel(); job = null
        runCatching { (ctx.applicationContext.getSystemService(Context.BLUETOOTH_SERVICE) as BluetoothManager).adapter?.bluetoothLeScanner?.stopScan(callback) }
        _scanning.value = false
    }

    private fun locate(ctx: Context) {
        runCatching {
            val lm = ctx.getSystemService(Context.LOCATION_SERVICE) as LocationManager
            val best = lm.getProviders(true).mapNotNull { runCatching { lm.getLastKnownLocation(it) }.getOrNull() }
                .filter { System.currentTimeMillis() - it.time < 10 * 60_000L }.minByOrNull { it.accuracy }
            here = best?.let { it.latitude to it.longitude }
        }
    }

    /** Wi-Fi beacons: the Remote ID rides in a vendor element of the beacon, which Android exposes from Android 11. */
    private fun wifi(ctx: Context, ask: Boolean) {
        if (Build.VERSION.SDK_INT < 30) return
        runCatching {
            val wm = ctx.getSystemService(Context.WIFI_SERVICE) as WifiManager
            @Suppress("DEPRECATION") if (ask) wm.startScan()
            for (r in wm.scanResults) {
                for (ie in r.informationElements) {
                    if (ie.id != 221) continue
                    val buf = ie.bytes; val body = ByteArray(buf.remaining()); buf.get(body)
                    val msgs = RemoteId.parseVendorElement(body)
                    if (msgs.isNotEmpty()) merge(r.BSSID ?: continue, msgs, r.level, "Wi-Fi")
                }
            }
        }
    }
}
