package app.vigil.security.radar

import android.Manifest
import android.bluetooth.BluetoothManager
import android.bluetooth.le.BluetoothLeScanner
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.content.pm.PackageManager
import android.location.Location
import android.location.LocationListener
import android.location.LocationManager
import android.os.Build
import android.os.Looper
import androidx.core.content.ContextCompat
import app.vigil.security.VigilApp
import android.os.ParcelUuid
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Notifier
import app.vigil.security.core.Severity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.util.UUID

/**
 * Detects unknown Bluetooth trackers following the user. Covers:
 * - Apple AirTag (Find My network)
 * - Samsung SmartTag
 * - Tile
 * - Chipolo
 * - Any unknown BLE device seen at multiple locations over time
 *
 * Works by continuously scanning BLE advertisements and correlating device
 * appearances with location over a rolling 24-hour window.
 */
object BluetoothTracker {

    enum class AlertLevel { NONE, NOTICE, WARNING, ALERT }
    enum class TrackerType { AIRTAG, SMARTTAG, TILE, CHIPOLO, GOOGLE_FIND_MY, FIND_MY_TAG, AIRPODS, APPLE_DEVICE, UNKNOWN }

    private val TAGS = TrackerWords.TAGS

    /** A tag made to be attached to things (and so to be hidden on a person). */
    fun isTag(t: TrackerType) = t in TAGS

    /** Can follow you: tags, plus AirPods away from their owner (Apple's own alerts cover those too). Phones, iPads and Macs can't. */
    fun canTrack(t: TrackerType) = t in TAGS || t == TrackerType.AIRPODS

    data class TrackedDevice(
        val mac: String,
        val name: String?,
        val type: TrackerType,
        val firstSeenMs: Long,
        val lastSeenMs: Long,
        val sightings: List<Sighting>,
        val alertLevel: AlertLevel,
        val dismissed: Boolean = false,
        /** Most recent signal strength (dBm); 0 when unknown. */
        val lastRssi: Int = 0,
        /** Median RSSI over all retained sightings. */
        val medianRssi: Int = 0,
        /** Calibrated 1 m power advertised by the device, or Int.MIN_VALUE when it does not say. */
        val txPower: Int = Int.MIN_VALUE,
        /** Number of places (>= 100 m apart) the device has been seen. 0 when location was unavailable. */
        val distinctLocations: Int = 0,
        /** True when the last sighting was within the last 45 seconds. */
        val inRange: Boolean = false,
        /** Why this level was assigned, in plain language. */
        val reason: String = "",
        /** What the device is, from what it broadcasts, with the evidence. */
        val identity: Identity? = null
    ) {
        /** Distance estimate from RSSI (log-distance model). Rough: walls, bodies and pockets distort it. */
        val estimatedDistanceM: Double get() = TrackerMath.distanceFromRssi(lastRssi, txPower)
    }

    data class Sighting(
        val timestampMs: Long,
        val latitude: Double,
        val longitude: Double,
        val rssi: Int
    )

    @Serializable
    data class PersistedDevice(
        val mac: String,
        val name: String?,
        val type: String,
        val firstSeenMs: Long,
        val lastSeenMs: Long,
        val sightings: List<PersistedSighting>,
        val dismissed: Boolean = false,
        val idTitle: String? = null,
        val idKind: String? = null,
        val idMaker: String? = null,
        val idHow: String? = null,
        val idRank: Int = 0
    )

    @Serializable
    data class PersistedSighting(
        val timestampMs: Long,
        val latitude: Double,
        val longitude: Double,
        val rssi: Int
    )

    // ── Known tracker BLE signatures ────────────────────────────────────────

    /** Apple's company ID. Its Find My payload (0x12, 0x19 …) is decoded by [TrackerMath.appleFindMyType]. */
    private const val APPLE_COMPANY_ID = 0x004C

    /**
     * Samsung SmartTag: uses Samsung's company ID with a specific
     * advertisement format.
     */
    private const val SAMSUNG_COMPANY_ID = 0x0075
    private val SAMSUNG_SMARTTAG_UUID = ParcelUuid.fromString("0000FD5A-0000-1000-8000-00805F9B34FB")

    /**
     * Tile: uses a known service UUID in its BLE advertisements.
     */
    private val TILE_SERVICE_UUID = ParcelUuid.fromString("0000FEED-0000-1000-8000-00805F9B34FB")
    private val TILE_UUID_ALT = ParcelUuid.fromString("0000FEEC-0000-1000-8000-00805F9B34FB")

    /**
     * Chipolo: uses these service UUIDs.
     */
    private val CHIPOLO_SERVICE_UUID = ParcelUuid.fromString("0000FE33-0000-1000-8000-00805F9B34FB")

    /**
     * Google Find My Device network tags (Pebblebee, Chipolo POINT, Moto Tag...): Eddystone service FEAA with
     * frame type 0x40 (normal) or 0x41 (separated from owner / unwanted-tracking mode).
     */
    private val EDDYSTONE_UUID = ParcelUuid.fromString("0000FEAA-0000-1000-8000-00805F9B34FB")

    /** Trackers that change their Bluetooth address every few minutes to hours; linked across changes. */
    private val ROTATING = setOf(TrackerType.SMARTTAG, TrackerType.GOOGLE_FIND_MY, TrackerType.AIRTAG, TrackerType.FIND_MY_TAG, TrackerType.AIRPODS)

    // ── Alert thresholds ────────────────────────────────────────────────────

    /** Minimum number of distinct locations to trigger a WARNING. */
    internal const val WARNING_LOCATION_COUNT = 3

    /** Minimum time span (ms) across sightings to consider it following. */
    internal const val WARNING_TIME_SPAN_MS = 30 * 60 * 1000L // 30 minutes

    /** Minimum distance between sightings (meters) to count as distinct locations. */
    private const val DISTINCT_LOCATION_DISTANCE_M = 300f

    /** Location fixes less accurate than this are not used to count places. */
    private const val MAX_FIX_ACCURACY_M = 60f

    /** Sightings older than this are pruned. */
    private const val SIGHTING_RETENTION_MS = 24 * 60 * 60 * 1000L // 24 hours

    /** How often to run the follower analysis. */
    private const val ANALYSIS_INTERVAL_MS = 60_000L // 1 minute

    // ── State ───────────────────────────────────────────────────────────────

    private val _monitoring = MutableStateFlow(false)
    val monitoring: StateFlow<Boolean> = _monitoring

    private val _devices = MutableStateFlow<List<TrackedDevice>>(emptyList())
    val devices: StateFlow<List<TrackedDevice>> = _devices

    private val _alerts = MutableStateFlow<List<TrackedDevice>>(emptyList())
    val alerts: StateFlow<List<TrackedDevice>> = _alerts

    private val deviceMap = mutableMapOf<String, MutableList<Sighting>>() // MAC -> sightings
    private val deviceNames = mutableMapOf<String, String?>()
    private val deviceTypes = mutableMapOf<String, TrackerType>()
    private val identities = mutableMapOf<String, Identity>()
    private val dismissedMacs = mutableSetOf<String>()
    private val pairedMacs = mutableSetOf<String>()

    private val _locationAvailable = MutableStateFlow(false)
    /** True while a real location fix is feeding the following analysis. */
    val locationAvailable: StateFlow<Boolean> = _locationAvailable

    private val _lastError = MutableStateFlow<String?>(null)
    /** Why monitoring could not start (permission, Bluetooth off, ...), or null. */
    val lastError: StateFlow<String?> = _lastError

    private val _lastScanResultMs = MutableStateFlow(0L)
    /** Time the last advertisement was received, 0 if none yet. */
    val lastScanResultMs: StateFlow<Long> = _lastScanResultMs

    private val txPowers = mutableMapOf<String, Int>()
    private val canonical = mutableMapOf<String, String>()                          // current address -> tracked key
    private val latestAddr = mutableMapOf<String, String>()                         // tracked key -> newest address
    private val linkedAt = mutableMapOf<String, Long>()                             // tracked key -> when it last took a new address
    private val lastBtDevice = mutableMapOf<String, android.bluetooth.BluetoothDevice>() // address -> device seen in a scan
    private val merged = mutableMapOf<String, String>()                             // folded key -> key it now lives under
    private const val HANDOFF_WINDOW_MS = 15 * 60_000L

    /** The scanned Bluetooth device for a tracked tag's newest address (keeps the right address type for connecting). */
    fun bluetoothDeviceFor(key: String): android.bluetooth.BluetoothDevice? = synchronized(deviceMap) {
        lastBtDevice[latestAddr[key] ?: key]
    }

    /**
     * Tags hide from stalker-detection by changing their Bluetooth address (SmartTag and Google tags every ~15 min,
     * a separated AirTag about once a day). When exactly one tag of the same kind went quiet in the last few minutes
     * and a new one of that kind appears, it is the same tag with a new address: keep one history for both.
     */
    private fun resolveKey(addr: String, type: TrackerType, now: Long): String {
        canonical[addr]?.let { return it }
        var key = addr
        if (type in ROTATING) {
            val candidates = deviceMap.filter { (k, s) ->
                deviceTypes[k] == type && s.isNotEmpty() && (now - s.last().timestampMs) in 15_000L..300_000L &&
                    now - (linkedAt[k] ?: 0L) > 60_000L && latestAddr[k] != addr
            }.keys
            if (candidates.size == 1) { key = candidates.first(); linkedAt[key] = now }
        }
        canonical[addr] = key
        latestAddr[key] = addr
        return key
    }

    /** The entry a key now lives under: a device that moved to a new address is folded into its first entry. */
    fun keyFor(mac: String): String = synchronized(deviceMap) { rootOf(mac) }

    private fun rootOf(k: String): String {
        var x = k
        repeat(50) { x = merged[x] ?: return x }
        return x
    }

    /** What a person would call this device, to spot it again on a new address. Null when there is too little to tell. */
    private fun lookOf(key: String): String? {
        if (canTrack(deviceTypes[key] ?: TrackerType.UNKNOWN)) return null   // tags keep their own, stricter linking
        val id = identities[key]
        val name = deviceNames[key]?.trim()?.takeIf { it.length >= 2 }
        if (name == null && (id == null || id.rank < DeviceIdentity.R_MAKER)) return null
        return "${name.orEmpty()}|${id?.title.orEmpty()}|${id?.kind.orEmpty()}|${id?.maker.orEmpty()}"
    }

    /** Fold devices that moved to a new private address back into one entry (see TrackerMath.handoffs). Lock held. */
    private fun linkHandoffs(now: Long) {
        val recent = deviceMap.mapNotNull { (k, s) ->
            if (s.isEmpty() || now - s.last().timestampMs > HANDOFF_WINDOW_MS) null
            else Seen(k, lookOf(k), s.first().timestampMs, s.last().timestampMs, s.first().rssi, s.last().rssi)
        }
        val links = TrackerMath.handoffs(recent, now)
        // Oldest first, so a device that changed twice folds C into B into A.
        for (from in links.keys.sortedBy { deviceMap[it]?.firstOrNull()?.timestampMs ?: 0L }) fold(from, rootOf(links.getValue(from)), now)
    }

    /** One device, two addresses: move [from]'s history into [into]. Lock held. */
    private fun fold(from: String, into: String, now: Long) {
        if (from == into) return
        val src = deviceMap.remove(from) ?: return
        val dst = deviceMap.getOrPut(into) { mutableListOf() }
        dst.addAll(src); dst.sortBy { it.timestampMs }
        while (dst.size > 2_000) dst.removeAt(0)
        deviceNames.remove(from)?.let { if (deviceNames[into] == null) deviceNames[into] = it }
        identities.remove(from)?.let { id -> if ((identities[into]?.rank ?: -1) < id.rank) identities[into] = id }
        deviceTypes.remove(from)?.let { t -> if ((deviceTypes[into] ?: TrackerType.UNKNOWN) == TrackerType.UNKNOWN) deviceTypes[into] = t }
        txPowers.remove(from)?.let { txPowers[into] = it }
        live.remove(from)?.let { q -> live[into] = ArrayDeque(((live[into] ?: ArrayDeque()) + q).sortedBy { it.ts }.takeLast(LIVE_MAX)) }
        if (dismissedMacs.remove(from)) dismissedMacs.add(into)   // "mine / safe" stays true on the new address
        latestAddr.remove(from)?.let { latestAddr[into] = it }
        linkedAt.remove(from); linkedAt[into] = now
        canonical.entries.forEach { e -> if (e.value == from) e.setValue(into) }
        merged.entries.forEach { e -> if (e.value == from) e.setValue(into) }
        merged[from] = into
        if (merged.size > 5_000) merged.clear()
    }
    private val lastAlertNotified = mutableMapOf<String, Long>()

    // ── Live map ────────────────────────────────────────────────────────────
    private val live = mutableMapOf<String, ArrayDeque<Reading>>()   // tracked key -> located readings, last 10 minutes
    private const val LIVE_KEEP_MS = 10 * 60_000L
    private const val LIVE_MAX = 150
    @Volatile private var liveMode = false
    @Volatile private var currentAcc = 0f

    data class MyFix(val lat: Double, val lng: Double, val accM: Float, val ts: Long)
    private val _myFix = MutableStateFlow<MyFix?>(null)
    /** The phone's latest usable location fix (null until one arrives). */
    val myFix: StateFlow<MyFix?> = _myFix

    /** Located readings of one device from the last few minutes, oldest first. */
    fun liveReadings(key: String): List<Reading> = synchronized(deviceMap) { live[key]?.toList().orEmpty() }

    /** Where [d] probably is right now, from where you were each time Vigil heard it. Null until a location fix arrives. */
    fun estimateFor(d: TrackedDevice): Estimate? = TrackerMath.estimate(liveReadings(d.mac), d.txPower)

    /**
     * While the live map is open: location every 2 seconds and the fastest Bluetooth scanning, so the map moves as you
     * walk. Back to the battery-friendly pace when it closes.
     */
    fun setLiveMode(ctx: Context, on: Boolean) = synchronized(this) {
        if (liveMode == on) return@synchronized
        liveMode = on
        if (!_monitoring.value) return@synchronized
        stopLocation(); startLocation(ctx.applicationContext)
        stopBleScan(); startBleScan()
    }
    private var scanner: BluetoothLeScanner? = null
    private var analysisJob: Job? = null
    private val scope = CoroutineScope(Dispatchers.Default)
    @Volatile private var currentLat = 0.0
    @Volatile private var currentLng = 0.0
    @Volatile private var lastFixMs = 0L
    private var appCtx: Context? = null
    private var dataFile: File? = null
    private var locationManager: LocationManager? = null
    private var lastRebuildMs = 0L
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }

    private const val LOCATION_FRESH_MS = 3 * 60_000L
    private const val NOTIFY_COOLDOWN_MS = 6 * 60 * 60_000L

    /** Log-distance path-loss estimate. Returns meters, clamped to 0.1..100. */
    fun distanceFromRssi(rssi: Int, txPower: Int = Int.MIN_VALUE): Double = TrackerMath.distanceFromRssi(rssi, txPower)

    // ── Init ────────────────────────────────────────────────────────────────

    @Synchronized
    fun init(ctx: Context) {
        if (dataFile != null) return
        val app = ctx.applicationContext
        DeviceIdentity.init(app)
        appCtx = app
        val f = File(app.filesDir, "radar/bt_tracker.json")
        f.parentFile?.mkdirs()
        dataFile = f

        // Load persisted data
        if (f.exists()) {
            runCatching {
                val persisted = json.decodeFromString<List<PersistedDevice>>(f.readText())
                synchronized(deviceMap) {
                    for (pd in persisted) {
                        deviceMap[pd.mac] = pd.sightings.map {
                            Sighting(it.timestampMs, it.latitude, it.longitude, it.rssi)
                        }.toMutableList()
                        deviceNames[pd.mac] = pd.name
                        deviceTypes[pd.mac] = runCatching { TrackerType.valueOf(pd.type) }.getOrDefault(TrackerType.UNKNOWN)
                        if (pd.dismissed) dismissedMacs.add(pd.mac)
                        if (pd.idTitle != null && pd.idKind != null && pd.idHow != null) identities[pd.mac] = Identity(pd.idTitle, pd.idKind, pd.idMaker, pd.idHow, pd.idRank)
                    }
                }
                // Version 1 called every Apple device away from its owner (iPad, Mac, AirPods) an "AirTag" and counted Google
                // tags sitting with their owner. Drop those labels; a real tag gets its label back from its next advertisement.
                val v2 = File(f.parentFile, "classifier_v2")
                if (!v2.exists()) {
                    synchronized(deviceMap) {
                        for (k in deviceTypes.keys.toList()) if (deviceTypes[k] == TrackerType.AIRTAG || deviceTypes[k] == TrackerType.GOOGLE_FIND_MY) deviceTypes[k] = TrackerType.UNKNOWN
                    }
                    runCatching { v2.writeText("1") }
                }
                rebuildDeviceList()
            }
        }
        refreshPaired(app)
    }

    private fun refreshPaired(ctx: Context) {
        // Bonded devices are the user's own; exclude them. Needs BLUETOOTH_CONNECT on Android 12+.
        if (Build.VERSION.SDK_INT >= 31 &&
            ContextCompat.checkSelfPermission(ctx, Manifest.permission.BLUETOOTH_CONNECT) != PackageManager.PERMISSION_GRANTED) return
        val btManager = ctx.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
        try {
            val bonded = btManager?.adapter?.bondedDevices?.map { it.address }.orEmpty()
            synchronized(deviceMap) { pairedMacs.clear(); pairedMacs.addAll(bonded) }
        } catch (_: SecurityException) {}
    }

    /** True when the permissions needed to scan are granted. */
    fun hasScanPermission(ctx: Context): Boolean =
        if (Build.VERSION.SDK_INT >= 31)
            ContextCompat.checkSelfPermission(ctx, Manifest.permission.BLUETOOTH_SCAN) == PackageManager.PERMISSION_GRANTED
        else
            ContextCompat.checkSelfPermission(ctx, Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED

    private fun hasLocationPermission(ctx: Context) =
        ContextCompat.checkSelfPermission(ctx, Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED

    // ── Public API ──────────────────────────────────────────────────────────

    /** Starts real BLE scanning and location tracking. Returns false (and sets [lastError]) if it cannot start. */
    @Synchronized
    fun startMonitoring(ctx: Context): Boolean {
        if (_monitoring.value) return true
        val app = ctx.applicationContext
        init(app)
        if (!hasScanPermission(app)) {
            _lastError.value = "Bluetooth scan permission is not granted."
            return false
        }
        val btManager = app.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
        val adapter = btManager?.adapter
        if (adapter == null) { _lastError.value = "This device has no Bluetooth."; return false }
        if (!adapter.isEnabled) { _lastError.value = "Bluetooth is turned off."; return false }
        val sc = adapter.bluetoothLeScanner
        if (sc == null) { _lastError.value = "Bluetooth LE scanner is unavailable."; return false }
        scanner = sc
        _lastError.value = null
        refreshPaired(app)
        if (!startBleScan()) return false
        _monitoring.value = true
        startLocation(app)
        startAnalysis(app)
        return true
    }

    @Synchronized
    fun stopMonitoring() {
        val was = _monitoring.value
        _monitoring.value = false
        stopBleScan()
        stopLocation()
        analysisJob?.cancel()
        analysisJob = null
        scanner = null
        if (was) scope.launch { persist() }
    }

    /** Update current location for correlating with device sightings. */
    fun updateLocation(lat: Double, lng: Double, accuracyM: Float = 0f) {
        currentLat = lat
        currentLng = lng
        currentAcc = accuracyM
        lastFixMs = System.currentTimeMillis()
        _locationAvailable.value = true
        _myFix.value = MyFix(lat, lng, accuracyM, lastFixMs)
    }

    // ── Location ────────────────────────────────────────────────────────────

    private val locationListener = object : LocationListener {
        override fun onLocationChanged(location: Location) {
            // A rough fix (cell/Wi-Fi guess, indoors) can jump hundreds of meters and fake a "new place". Ignore it.
            if (location.hasAccuracy() && location.accuracy > MAX_FIX_ACCURACY_M) return
            updateLocation(location.latitude, location.longitude, if (location.hasAccuracy()) location.accuracy else 0f)
        }
    }

    private fun startLocation(ctx: Context) {
        if (!hasLocationPermission(ctx)) { _locationAvailable.value = false; return }
        val lm = ctx.getSystemService(Context.LOCATION_SERVICE) as? LocationManager ?: return
        locationManager = lm
        try {
            for (provider in listOf(LocationManager.GPS_PROVIDER, LocationManager.NETWORK_PROVIDER)) {
                if (!lm.isProviderEnabled(provider)) continue
                lm.getLastKnownLocation(provider)?.takeIf { System.currentTimeMillis() - it.time < LOCATION_FRESH_MS && (!it.hasAccuracy() || it.accuracy <= MAX_FIX_ACCURACY_M) }
                    ?.let { updateLocation(it.latitude, it.longitude, if (it.hasAccuracy()) it.accuracy else 0f) }
                if (liveMode) lm.requestLocationUpdates(provider, 2_000L, 0f, locationListener, Looper.getMainLooper())
                else lm.requestLocationUpdates(provider, 20_000L, 25f, locationListener, Looper.getMainLooper())
            }
        } catch (_: SecurityException) {
        } catch (_: IllegalArgumentException) {
        }
    }

    private fun stopLocation() {
        try { locationManager?.removeUpdates(locationListener) } catch (_: Exception) {}
        locationManager = null
        _locationAvailable.value = false
    }

    private fun locationIsFresh() = lastFixMs != 0L && System.currentTimeMillis() - lastFixMs < LOCATION_FRESH_MS

    /** Mark a device as dismissed (user found and dealt with it). */
    fun dismissDevice(mac: String) = dismissDevices(listOf(mac))

    /** Dismiss several at once (look-alike signals shown as one row). */
    fun dismissDevices(macs: List<String>) {
        val keys = synchronized(deviceMap) { macs.map { rootOf(it) }.toSet().also { dismissedMacs.addAll(it) } }
        rebuildDeviceList()
        _alerts.value = _alerts.value.filter { it.mac !in keys }
        scope.launch { persist() }
    }

    /** Undismiss a device. */
    fun undismissDevice(mac: String) {
        synchronized(deviceMap) { dismissedMacs.remove(rootOf(mac)) }
        rebuildDeviceList()
    }

    /** Clear all tracking data. */
    fun clearAll() {
        synchronized(deviceMap) {
            deviceMap.clear(); deviceNames.clear(); deviceTypes.clear(); dismissedMacs.clear(); txPowers.clear(); live.clear(); identities.clear(); merged.clear()
        }
        _devices.value = emptyList()
        _alerts.value = emptyList()
        runCatching { dataFile?.delete() }
    }

    // ── BLE scanning ────────────────────────────────────────────────────────

    private val scanCallback = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            processResult(result)
        }

        override fun onBatchScanResults(results: MutableList<ScanResult>) {
            results.forEach { processResult(it) }
        }

        override fun onScanFailed(errorCode: Int) {
            _lastError.value = "Bluetooth scan failed (code $errorCode)."
            // Retry once after a delay while monitoring is still wanted.
            scope.launch {
                delay(5_000)
                if (_monitoring.value && !startBleScan()) _monitoring.value = false
            }
        }
    }

    private fun startBleScan(): Boolean {
        val s = scanner ?: return false
        val settings = ScanSettings.Builder()
            .setScanMode(if (liveMode) ScanSettings.SCAN_MODE_LOW_LATENCY else ScanSettings.SCAN_MODE_BALANCED)
            .setReportDelay(0) // deliver every advertisement immediately; batching starved the UI
            .build()
        // Scan for all BLE devices: we classify them ourselves
        return try {
            _lastError.value = null
            s.startScan(null, settings, scanCallback)
            true
        } catch (e: SecurityException) {
            _lastError.value = "Bluetooth scan permission was revoked."
            false
        } catch (e: IllegalStateException) {
            _lastError.value = "Bluetooth is not available."
            false
        }
    }

    private fun stopBleScan() {
        try { scanner?.stopScan(scanCallback) } catch (_: Exception) {}
    }

    private fun processResult(result: ScanResult) {
        val addr = result.device?.address ?: return
        // A drone's Remote ID arrives on the same scan: hand it to Drone Watch.
        runCatching { DroneWatch.onBluetooth(result, appCtx) }
        val now = System.currentTimeMillis()
        _lastScanResultMs.value = now

        // Classify device type
        val type = classifyDevice(result)
        val name = try { result.scanRecord?.deviceName ?: result.device.name } catch (_: SecurityException) { result.scanRecord?.deviceName }
        val tx = result.scanRecord?.txPowerLevel ?: Int.MIN_VALUE
        val lat = if (locationIsFresh()) currentLat else 0.0
        val lng = if (locationIsFresh()) currentLng else 0.0

        val sighting = Sighting(timestampMs = now, latitude = lat, longitude = lng, rssi = result.rssi)
        val ident = runCatching { DeviceIdentity.identify(result.scanRecord?.bytes) }.getOrNull()

        synchronized(deviceMap) {
            // Skip paired devices
            if (pairedMacs.contains(addr)) return
            lastBtDevice[addr] = result.device
            if (lastBtDevice.size > 4_000) lastBtDevice.clear()
            val mac = resolveKey(addr, if (type != TrackerType.UNKNOWN) type else (deviceTypes[canonical[addr] ?: addr] ?: type), now)
            val sightings = deviceMap.getOrPut(mac) { mutableListOf() }
            val last = sightings.lastOrNull()
            // Keep one sighting per 30 s unless the user moved 20 m or more; always refresh the live RSSI.
            if (last == null || now - last.timestampMs > 30_000 ||
                distanceBetween(last.latitude, last.longitude, lat, lng) > 20f) {
                sightings.add(sighting)
                if (sightings.size > 2_000) sightings.removeAt(0)
            } else {
                sightings[sightings.lastIndex] = last.copy(timestampMs = now, rssi = result.rssi)
            }
            if (lat != 0.0 || lng != 0.0) {
                val q = live.getOrPut(mac) { ArrayDeque() }
                val prev = q.lastOrNull()
                if (prev == null || now - prev.ts >= 1_500 || distanceBetween(prev.lat, prev.lng, lat, lng) >= 3f) {
                    q.addLast(Reading(now, lat, lng, currentAcc, result.rssi))
                    while (q.size > LIVE_MAX || (q.isNotEmpty() && now - q.first().ts > LIVE_KEEP_MS)) q.removeFirst()
                } else q[q.lastIndex] = prev.copy(rssi = (prev.rssi + result.rssi) / 2) // smooth jitter at the same spot
            }
            deviceNames[mac] = name ?: deviceNames[mac]
            // Keep the best evidence seen so far (the name often comes only in some advertisements).
            if (ident != null) identities[mac].let { prev -> if (prev == null || ident.rank >= prev.rank) identities[mac] = ident }
            // Never downgrade a classified tracker to UNKNOWN because one advertisement was sparse.
            if (type != TrackerType.UNKNOWN || deviceTypes[mac] == null) deviceTypes[mac] = type
            if (tx != Int.MIN_VALUE) txPowers[mac] = tx
        }
        if (now - lastRebuildMs > 2_000) { lastRebuildMs = now; rebuildDeviceList() }
    }

    private fun classifyDevice(result: ScanResult): TrackerType {
        val record = result.scanRecord ?: return TrackerType.UNKNOWN

        // Apple Find My: only the full advertisement of a device away from its owner, and only an AirTag is called an AirTag.
        TrackerMath.appleFindMyType(record.getManufacturerSpecificData(APPLE_COMPANY_ID))?.let { return it }

        // Check Samsung SmartTag
        // (Samsung's company ID alone is on every Galaxy phone, watch and earbud, so only the SmartTag service counts.)
        if (record.serviceUuids?.contains(SAMSUNG_SMARTTAG_UUID) == true || record.getServiceData(SAMSUNG_SMARTTAG_UUID) != null) return TrackerType.SMARTTAG

        // Google Find My Device network tag, only once it is away from its owner
        TrackerMath.googleFindMyType(record.getServiceData(EDDYSTONE_UUID))?.let { return it }

        // Check Tile
        val serviceUuids = record.serviceUuids ?: emptyList()
        if (serviceUuids.contains(TILE_SERVICE_UUID) || serviceUuids.contains(TILE_UUID_ALT)) {
            return TrackerType.TILE
        }

        // Check Chipolo
        if (serviceUuids.contains(CHIPOLO_SERVICE_UUID)) return TrackerType.CHIPOLO

        // Check by name (whole words)
        val name = try { record.deviceName ?: result.device.name } catch (_: SecurityException) { record.deviceName }
        TrackerMath.typeFromName(name)?.let { return it }

        return TrackerType.UNKNOWN
    }

    // ── Follower analysis ───────────────────────────────────────────────────

    private fun startAnalysis(ctx: Context) {
        analysisJob = scope.launch {
            while (isActive && _monitoring.value) {
                analyseDevices(ctx)
                delay(ANALYSIS_INTERVAL_MS)
            }
        }
    }

    private fun analyseDevices(ctx: Context) {
        val now = System.currentTimeMillis()

        synchronized(deviceMap) {
            // Prune old sightings and devices with nothing left
            val iter = deviceMap.iterator()
            while (iter.hasNext()) {
                val e = iter.next()
                e.value.removeAll { sg -> now - sg.timestampMs > SIGHTING_RETENTION_MS }
                if (e.value.isEmpty()) {
                    iter.remove(); deviceNames.remove(e.key); deviceTypes.remove(e.key); txPowers.remove(e.key); identities.remove(e.key)
                    latestAddr.remove(e.key); linkedAt.remove(e.key); canonical.values.removeAll { it == e.key }; merged.values.removeAll { it == e.key }
                }
            }
            live.entries.removeAll { (_, q) -> q.isEmpty() || now - q.last().ts > LIVE_KEEP_MS }
        }

        rebuildDeviceList()

        // Check for new alerts
        val alertDevices = _devices.value.filter {
            it.alertLevel >= AlertLevel.WARNING && !it.dismissed
        }

        val prev = _alerts.value.map { it.mac }.toSet()
        for (alert in alertDevices.filter { it.mac !in prev }) {
            val last = lastAlertNotified[alert.mac] ?: 0L
            if (now - last < NOTIFY_COOLDOWN_MS) continue
            lastAlertNotified[alert.mac] = now
            val typeLabel = trackerTypeLabel(alert.type)
            val minutes = (alert.lastSeenMs - alert.firstSeenMs) / 60_000
            val detail = "$typeLabel has been near you at ${alert.distinctLocations} places over $minutes minutes. ${alert.reason}"
            val sev = if (alert.alertLevel == AlertLevel.ALERT) Severity.CRITICAL else Severity.HIGH
            EventLog.add(EventKind.RADAR, sev, "Possible tracker following you", detail, alert.mac, 0f, listOf("tracker"))
            runCatching { TrackerAlarm.ring(ctx, "A tracker is following you", detail) }
                .onFailure { runCatching { Notifier.alert(ctx, "Possible tracker following you", detail, VigilApp.CH_RADAR, sev, "followed") } }
        }
        _alerts.value = alertDevices

        persist()
    }

    private fun rebuildDeviceList() {
        val devices = mutableListOf<TrackedDevice>()
        val now = System.currentTimeMillis()

        synchronized(deviceMap) {
            linkHandoffs(now)
            for ((mac, sightings) in deviceMap) {
                if (sightings.isEmpty()) continue

                val type = deviceTypes[mac] ?: TrackerType.UNKNOWN
                val distinctLocs = sightings.distinctLocations()
                val located = sightings.any { it.latitude != 0.0 || it.longitude != 0.0 }
                val timeSpan = sightings.last().timestampMs - sightings.first().timestampMs
                val rssis = sightings.map { it.rssi }.sorted()
                val median = rssis[rssis.size / 2]
                // A follower stays close. Distant, weak devices (neighbors, shops) must not trigger alerts.
                val close = median >= if (type == TrackerType.UNKNOWN) -75 else -85
                // Only tags (AirTag, Find My tags, SmartTag, Tile, Chipolo, Google Find My) and AirPods away from their owner can
                // raise an alert. Phones, iPads, Macs, TVs and other gadgets that ride the same bus are never called a follower.
                val ignoreUnknown = !canTrack(type)

                var reason = ""
                val alertLevel = when {
                    ignoreUnknown -> AlertLevel.NONE
                    !located || !close -> {
                        reason = if (!located) "Location was unavailable, so movement could not be verified." else "Signal is weak, so it is probably not on you."
                        if (isTag(type)) AlertLevel.NOTICE else AlertLevel.NONE
                    }
                    distinctLocs >= WARNING_LOCATION_COUNT + 2 && timeSpan > WARNING_TIME_SPAN_MS * 2 -> {
                        reason = "Strong signal at every stop."; AlertLevel.ALERT
                    }
                    distinctLocs >= WARNING_LOCATION_COUNT && timeSpan > WARNING_TIME_SPAN_MS -> {
                        reason = "Strong signal at every stop."; AlertLevel.WARNING
                    }
                    // Below this, nothing is "following": known tracker tags are shown as nearby, everything else is ignored.
                    isTag(type) -> AlertLevel.NOTICE
                    else -> AlertLevel.NONE
                }

                devices.add(TrackedDevice(
                    mac = mac,
                    name = deviceNames[mac],
                    type = type,
                    firstSeenMs = sightings.first().timestampMs,
                    lastSeenMs = sightings.last().timestampMs,
                    sightings = sightings.toList(),
                    alertLevel = alertLevel,
                    dismissed = dismissedMacs.contains(mac),
                    lastRssi = sightings.last().rssi,
                    medianRssi = median,
                    txPower = txPowers[mac] ?: Int.MIN_VALUE,
                    distinctLocations = if (located) distinctLocs else 0,
                    inRange = now - sightings.last().timestampMs < 45_000,
                    reason = reason,
                    identity = identities[mac]
                ))
            }
        }

        _devices.value = devices.sortedWith(compareByDescending<TrackedDevice> { it.alertLevel.ordinal }.thenByDescending { it.lastSeenMs })
        // Keep the alert list live between analysis passes (e.g. after a dismiss)
        _alerts.value = _alerts.value.filter { a -> devices.any { it.mac == a.mac && !it.dismissed && it.alertLevel >= AlertLevel.WARNING } }
    }

    // ── Utility ─────────────────────────────────────────────────────────────

    private fun List<Sighting>.distinctLocations(): Int {
        val located = filter { it.latitude != 0.0 || it.longitude != 0.0 }
        if (located.isEmpty()) return 0
        val locations = mutableListOf(located.first())
        for (s in located.drop(1)) {
            if (locations.none { distanceBetween(it.latitude, it.longitude, s.latitude, s.longitude) < DISTINCT_LOCATION_DISTANCE_M }) {
                locations.add(s)
            }
        }
        return locations.size
    }

    private fun distanceBetween(lat1: Double, lng1: Double, lat2: Double, lng2: Double): Float {
        if (lat1 == 0.0 && lng1 == 0.0) return 0f
        if (lat2 == 0.0 && lng2 == 0.0) return 0f
        val results = FloatArray(1)
        Location.distanceBetween(lat1, lng1, lat2, lng2, results)
        return results[0]
    }

    /** What to call a device: a tracker tag by its tag type, anything else by what it broadcasts about itself. */
    fun labelFor(d: TrackedDevice): String = when {
        isTag(d.type) -> trackerTypeLabel(d.type)
        d.identity != null && d.identity.rank > 0 -> d.identity.title
        d.name != null -> d.name
        else -> d.identity?.title ?: "Unidentified Bluetooth device"
    }

    /**
     * Rows that look the same to a person (same name and kind line) are shown as one, with how many signals it stands for:
     * phones, watches and earbuds often send several at once. Tags, AirPods and alerts are never grouped.
     */
    fun lookAlikeKey(d: TrackedDevice): String =
        if (canTrack(d.type) || d.alertLevel >= AlertLevel.WARNING) "one:" + d.mac else "look:" + labelFor(d) + "|" + kindLine(d)

    /** "Headphones or earbuds · made by Apple". Empty when nothing is known. */
    fun kindLine(d: TrackedDevice): String {
        val id = d.identity ?: return ""
        return listOfNotNull(id.kind.takeIf { it != "Unidentified" && it != labelFor(d) }, id.maker?.let { "made by $it" }).joinToString(" · ")
    }

    fun trackerTypeLabel(type: TrackerType): String = TrackerWords.label(type)

    private fun persist() {
        val f = dataFile ?: return
        runCatching {
            val data = synchronized(deviceMap) {
                deviceMap.map { (mac, sightings) ->
                    PersistedDevice(
                        mac = mac,
                        name = deviceNames[mac],
                        type = (deviceTypes[mac] ?: TrackerType.UNKNOWN).name,
                        firstSeenMs = sightings.firstOrNull()?.timestampMs ?: 0,
                        lastSeenMs = sightings.lastOrNull()?.timestampMs ?: 0,
                        sightings = sightings.map { PersistedSighting(it.timestampMs, it.latitude, it.longitude, it.rssi) },
                        dismissed = dismissedMacs.contains(mac),
                        idTitle = identities[mac]?.title, idKind = identities[mac]?.kind, idMaker = identities[mac]?.maker,
                        idHow = identities[mac]?.how, idRank = identities[mac]?.rank ?: 0
                    )
                }
            }
            val tmp = File(f.parentFile, f.name + ".tmp")
            tmp.writeText(json.encodeToString(data))
            if (!tmp.renameTo(f)) { f.writeText(tmp.readText()); tmp.delete() }
        }
    }
}
