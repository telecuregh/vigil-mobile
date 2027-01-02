package app.vigil.security.radar

import android.Manifest
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.content.ContextCompat
import app.vigil.security.VigilApp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import android.location.Location
import android.nfc.NfcAdapter
import android.nfc.Tag
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Severity
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import kotlin.math.abs
import kotlin.math.sqrt

/**
 * Detects ATM/gas-pump card skimming devices using three physical indicators:
 *
 * 1. **Bluetooth**: many gas pump skimmers hand over the stolen card data through a cheap Bluetooth module. [SkimmerRules]
 *    says which devices look like one, and [follow] shows whether the signal gets stronger, to find the pump it is in.
 *
 * 2. **NFC anomaly**: A skimmer overlay on a contactless terminal may produce a second NFC field.
 *    If the phone detects an NFC tag/field when the user isn't actively tapping to pay, or detects
 *    unusual NFC activity, it flags it.
 *
 * 3. **Magnetometer**: Skimmer overlays contain magnetic stripe readers with small magnets and
 *    coils. An abnormally strong or fluctuating magnetic field near a card reader suggests a
 *    foreign device is attached.
 */
object SkimmerDetector {

    enum class RiskLevel { CLEAR, LOW, MEDIUM, HIGH }
    enum class IndicatorType { BLUETOOTH_SKIMMER, NFC_ANOMALY, MAGNETIC_ANOMALY }

    data class SkimmerIndicator(
        val type: IndicatorType,
        val description: String,
        val deviceName: String? = null,
        val macAddress: String? = null,
        val signalStrength: Int? = null, // RSSI dBm
        val confidence: Float = 0.5f
    )

    @Serializable
    data class SkimmerReport(
        val timestampMs: Long,
        val latitude: Double,
        val longitude: Double,
        val riskLevel: String,
        val indicators: List<SerializableIndicator>,
        val notes: String = ""
    )

    @Serializable
    data class SerializableIndicator(
        val type: String,
        val description: String,
        val deviceName: String? = null,
        val macAddress: String? = null,
        val signalStrength: Int? = null
    )

    // ── Magnetometer thresholds ─────────────────────────────────────────────

    /** Earth's magnetic field is typically 25-65 microtesla. Values above this suggest foreign magnets. */
    internal const val MAGNETIC_ANOMALY_THRESHOLD = 150f // microtesla

    /** Rapid fluctuation in magnetic field suggests an electronic device with switching components. */
    private const val MAGNETIC_FLUCTUATION_THRESHOLD = 30f // microtesla/second

    // ── State ───────────────────────────────────────────────────────────────

    private val _scanning = MutableStateFlow(false)
    val scanning: StateFlow<Boolean> = _scanning

    private val _riskLevel = MutableStateFlow(RiskLevel.CLEAR)
    val riskLevel: StateFlow<RiskLevel> = _riskLevel

    private val _indicators = MutableStateFlow<List<SkimmerIndicator>>(emptyList())
    val indicators: StateFlow<List<SkimmerIndicator>> = _indicators

    private val _magneticReading = MutableStateFlow(0f)
    val magneticReading: StateFlow<Float> = _magneticReading

    private val _reports = MutableStateFlow<List<SkimmerReport>>(emptyList())
    val reports: StateFlow<List<SkimmerReport>> = _reports

    private val _lastError = MutableStateFlow<String?>(null)
    /** Why a sensor could not run (permission, Bluetooth off, no magnetometer), or null. */
    val lastError: StateFlow<String?> = _lastError

    private val _bluetoothActive = MutableStateFlow(false)
    /** True only while a real Bluetooth discovery is running. */
    val bluetoothActive: StateFlow<Boolean> = _bluetoothActive

    private val _magnetometerActive = MutableStateFlow(false)
    /** True only while the magnetometer is really delivering readings. */
    val magnetometerActive: StateFlow<Boolean> = _magnetometerActive

    private val _devicesSeen = MutableStateFlow(0)
    /** How many distinct Bluetooth devices have been examined (not just flagged), so "0 flagged" is distinguishable from "nothing heard". */
    val devicesSeen: StateFlow<Int> = _devicesSeen
    private val seenMacs = HashSet<String>()

    /** One Bluetooth device that fits a skimmer, or ordinary equipment with the same radio. */
    data class Signal(val mac: String, val name: String?, val grade: SkimmerRules.Grade, val why: List<String>, val level: Int?, val best: Int?, val trend: SignalFollower.Trend)
    /** A strength the person saved at one pump or machine. */
    data class Spot(val number: Int, val level: Int)

    private class Heard(var name: String?, var kind: Int?, var lowEnergyOnly: Boolean, val follower: SignalFollower = SignalFollower())
    private val heard = HashMap<String, Heard>()
    private val _signals = MutableStateFlow<List<Signal>>(emptyList())
    val signals: StateFlow<List<Signal>> = _signals
    private val _following = MutableStateFlow<String?>(null)
    /** The address of the signal being followed, or null. */
    val following: StateFlow<String?> = _following
    private val _spots = MutableStateFlow<List<Spot>>(emptyList())
    val spots: StateFlow<List<Spot>> = _spots
    private val _startedAt = MutableStateFlow(0L)
    val startedAt: StateFlow<Long> = _startedAt
    /** In the study, four in five skimmers were heard within a minute. */
    const val ENOUGH_MS = 60_000L
    private val main = android.os.Handler(android.os.Looper.getMainLooper())

    /** Follows one signal: it is listened for more often, so the strength keeps up with walking. Null stops. */
    fun follow(mac: String?) { _following.value = mac; _spots.value = emptyList() }
    fun saveSpot() {
        val level = _signals.value.firstOrNull { it.mac == _following.value }?.level ?: return
        _spots.value = _spots.value + Spot((_spots.value.lastOrNull()?.number ?: 0) + 1, level)
    }

    /**
     * NFC field detection is not implemented: Android only exposes NFC tags to a foreground activity
     * in reader mode and the app does not hold the NFC permission, so no NFC data is ever collected.
     * The UI must show "not monitored" rather than "clear".
     */
    const val NFC_MONITORED = false

    private var reportFile: File? = null
    private val ioScope = CoroutineScope(Dispatchers.IO)
    private var lastRisk = RiskLevel.CLEAR
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true; prettyPrint = true }

    private var sensorManager: SensorManager? = null
    private var magListener: SensorEventListener? = null
    private val magReadings = mutableListOf<Float>()
    private var lastMagTime = 0L
    private var btReceiver: BroadcastReceiver? = null
    private var discoveredDevices = mutableListOf<SkimmerIndicator>()
    private var bonded: Set<String> = emptySet()

    // ── Init ────────────────────────────────────────────────────────────────

    @Synchronized
    fun init(ctx: Context) {
        if (reportFile != null) return
        val f = File(ctx.applicationContext.filesDir, "radar/skimmer_reports.json")
        f.parentFile?.mkdirs()
        reportFile = f
        if (f.exists()) {
            runCatching {
                _reports.value = json.decodeFromString<List<SkimmerReport>>(f.readText())
            }
        }
    }

    // ── Public API ──────────────────────────────────────────────────────────

    fun startScan(ctx: Context) {
        if (_scanning.value) return
        val app = ctx.applicationContext
        init(app)
        _scanning.value = true
        _lastError.value = null
        discoveredDevices.clear()
        heard.clear()
        _signals.value = emptyList()
        follow(null)
        _startedAt.value = System.currentTimeMillis()
        seenMacs.clear()
        _devicesSeen.value = 0
        lastRisk = RiskLevel.CLEAR
        _indicators.value = emptyList()
        _riskLevel.value = RiskLevel.CLEAR

        startBluetoothScan(app)
        startMagnetometerMonitor(app)
        if (!_bluetoothActive.value && !_magnetometerActive.value) _scanning.value = false
    }

    fun stopScan(ctx: Context) {
        _scanning.value = false
        stopBluetoothScan(ctx.applicationContext)
        stopMagnetometerMonitor()
    }



    /**
     * Generate a text report suitable for sharing with law enforcement.
     */
    fun generateReport(): String {
        val inds = _indicators.value
        if (inds.isEmpty()) return "No skimmer indicators detected."

        val sb = StringBuilder()
        sb.appendLine("═══ SHIELDLARK SKIMMER DETECTION REPORT ═══")
        sb.appendLine("Date: ${java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss z", java.util.Locale.US).format(java.util.Date())}")
        sb.appendLine("Risk Level: ${_riskLevel.value}")
        sb.appendLine()
        sb.appendLine("INDICATORS DETECTED:")
        sb.appendLine("─────────────────────────────────────")
        inds.forEachIndexed { i, ind ->
            sb.appendLine("${i + 1}. [${ind.type}] ${ind.description}")
            ind.deviceName?.let { sb.appendLine("   Device Name: $it") }
            ind.macAddress?.let { sb.appendLine("   MAC Address: $it") }
            ind.signalStrength?.let { sb.appendLine("   Signal Strength: ${it} dBm") }
            sb.appendLine("   Confidence: ${(ind.confidence * 100).toInt()}%")
            sb.appendLine()
        }
        sb.appendLine("─────────────────────────────────────")
        sb.appendLine("This report was generated by ShieldLark Security.")
        sb.appendLine("Please share this information with local law enforcement if you suspect a skimmer.")
        return sb.toString()
    }

    // ── Bluetooth scanning ──────────────────────────────────────────────────

    private fun startBluetoothScan(ctx: Context) {
        val granted = if (Build.VERSION.SDK_INT >= 31)
            ContextCompat.checkSelfPermission(ctx, Manifest.permission.BLUETOOTH_SCAN) == PackageManager.PERMISSION_GRANTED
        else ContextCompat.checkSelfPermission(ctx, Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
        if (!granted) { _lastError.value = "Bluetooth scan permission is not granted."; return }
        val btManager = ctx.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
        val adapter = btManager?.adapter
        if (adapter == null) { _lastError.value = "This device has no Bluetooth."; return }
        if (!adapter.isEnabled) { _lastError.value = "Bluetooth is turned off, so skimmer radios cannot be detected."; return }
        bonded = try {
            if (Build.VERSION.SDK_INT >= 31 &&
                ContextCompat.checkSelfPermission(ctx, Manifest.permission.BLUETOOTH_CONNECT) != PackageManager.PERMISSION_GRANTED) emptySet()
            else adapter.bondedDevices?.map { it.address }?.toSet().orEmpty()
        } catch (_: SecurityException) { emptySet() }

        btReceiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                when (intent.action) {
                    BluetoothDevice.ACTION_FOUND -> {
                        @Suppress("DEPRECATION")
                        val device = intent.getParcelableExtra<BluetoothDevice>(BluetoothDevice.EXTRA_DEVICE)
                        val kind = runCatching { @Suppress("DEPRECATION") intent.getParcelableExtra<android.bluetooth.BluetoothClass>(BluetoothDevice.EXTRA_CLASS)?.majorDeviceClass }.getOrNull()
                        val rssi = intent.getShortExtra(BluetoothDevice.EXTRA_RSSI, Short.MIN_VALUE).toInt()
                        device?.let { hear(it, intent.getStringExtra(BluetoothDevice.EXTRA_NAME), kind, rssi) }
                    }
                    // The name often comes after the device itself.
                    BluetoothDevice.ACTION_NAME_CHANGED -> {
                        @Suppress("DEPRECATION")
                        val device = intent.getParcelableExtra<BluetoothDevice>(BluetoothDevice.EXTRA_DEVICE)
                        device?.let { hear(it, intent.getStringExtra(BluetoothDevice.EXTRA_NAME), null, null) }
                    }
                    BluetoothAdapter.ACTION_DISCOVERY_FINISHED -> {
                        // Restart discovery for continuous scanning
                        if (_scanning.value) {
                            main.removeCallbacksAndMessages(null)
                            listen(adapter, 0)
                        }
                    }
                }
            }
        }

        val filter = IntentFilter().apply {
            addAction(BluetoothDevice.ACTION_FOUND)
            addAction(BluetoothDevice.ACTION_NAME_CHANGED)
            addAction(BluetoothAdapter.ACTION_DISCOVERY_FINISHED)
        }
        ContextCompat.registerReceiver(ctx, btReceiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)

        val started = try { adapter.startDiscovery() } catch (_: SecurityException) { false }
        if (!started) {
            _lastError.value = "Bluetooth discovery could not start (another scan may be running)."
            stopBluetoothScan(ctx)
        } else _bluetoothActive.value = true
    }

    /** One round of listening. While a signal is followed a round is cut short after 5 seconds, which gives a new reading each time. */
    private fun listen(adapter: BluetoothAdapter, tries: Int) {
        if (!_scanning.value) return
        val ok = try { adapter.startDiscovery() } catch (_: SecurityException) { false }
        refreshSignals()
        when {
            ok -> { _bluetoothActive.value = true
                if (_following.value != null) main.postDelayed({ try { adapter.cancelDiscovery() } catch (_: SecurityException) {} }, 5_000) }
            tries < 5 -> main.postDelayed({ listen(adapter, tries + 1) }, 1_000)
            else -> { _bluetoothActive.value = false; _lastError.value = "Bluetooth stopped listening. Turn Bluetooth on and start the scan again." }
        }
    }

    private fun stopBluetoothScan(ctx: Context) {
        main.removeCallbacksAndMessages(null)
        btReceiver?.let {
            try { ctx.unregisterReceiver(it) } catch (_: Exception) {}
        }
        btReceiver = null
        _bluetoothActive.value = false
        val adapter = (ctx.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager)?.adapter
        try { adapter?.cancelDiscovery() } catch (_: SecurityException) {}
    }

    private fun hear(device: BluetoothDevice, newName: String?, kind: Int?, rssi: Int?) {
        val mac = try { device.address } catch (_: SecurityException) { return }
        if (mac in bonded) return // the user's own paired devices
        val lowEnergyOnly = try { device.type == BluetoothDevice.DEVICE_TYPE_LE } catch (_: SecurityException) { false }
        val h = heard[mac] ?: if (rssi == null || heard.size >= 500) return else Heard(null, null, lowEnergyOnly).also { heard[mac] = it }
        if (seenMacs.add(mac)) _devicesSeen.value = seenMacs.size
        (newName ?: try { device.name } catch (_: SecurityException) { null })?.takeIf { it.isNotBlank() }?.let { h.name = it }
        if (kind != null) h.kind = kind
        h.lowEnergyOnly = lowEnergyOnly
        if (rssi != null) h.follower.add(rssi, System.currentTimeMillis())
        refreshSignals()
    }

    /** Judges every device again with all that is known of it now, and brings the strengths up to date. */
    private fun refreshSignals() {
        val now = System.currentTimeMillis()
        val list = heard.mapNotNull { (mac, h) ->
            val r = SkimmerRules.judge(h.name, mac, h.kind, h.lowEnergyOnly)
            if (r.grade == SkimmerRules.Grade.NONE) null
            else Signal(mac, h.name, r.grade, r.why, h.follower.level(now), h.follower.best, h.follower.trend(now))
        }.sortedWith(compareByDescending<Signal> { it.grade }.thenByDescending { it.best ?: -120 })
        if (list == _signals.value) return
        _signals.value = list
        discoveredDevices.removeAll { it.type == IndicatorType.BLUETOOTH_SKIMMER }
        for (s in list) if (s.grade == SkimmerRules.Grade.SUSPECT) discoveredDevices.add(SkimmerIndicator(
            type = IndicatorType.BLUETOOTH_SKIMMER,
            description = "Bluetooth device that fits a skimmer. " + s.why.joinToString(" "),
            deviceName = s.name, macAddress = s.mac, signalStrength = s.level ?: s.best,
            // Strong where the person stands: it is likely in the machine in front of them and not across the street.
            confidence = if ((s.best ?: -120) >= SignalFollower.NEAR) 0.75f else 0.6f,
        ))
        updateIndicators()
    }

    // ── Magnetometer ────────────────────────────────────────────────────────

    private fun startMagnetometerMonitor(ctx: Context) {
        val sm = ctx.getSystemService(Context.SENSOR_SERVICE) as? SensorManager
        val magSensor = sm?.getDefaultSensor(Sensor.TYPE_MAGNETIC_FIELD)
        if (sm == null || magSensor == null) {
            if (_lastError.value == null) _lastError.value = "This phone has no magnetometer."
            return
        }
        sensorManager = sm

        magReadings.clear()
        lastMagTime = 0L

        magListener = object : SensorEventListener {
            override fun onSensorChanged(event: SensorEvent) {
                val magnitude = sqrt(
                    event.values[0] * event.values[0] +
                    event.values[1] * event.values[1] +
                    event.values[2] * event.values[2]
                )
                _magneticReading.value = magnitude

                val now = System.currentTimeMillis()
                magReadings.add(magnitude)
                if (magReadings.size > 50) magReadings.removeAt(0) // rolling window

                // Check for anomalous readings
                if (magReadings.size >= 10) {
                    val avg = magReadings.average().toFloat()

                    // Static anomaly: overall field strength is unusually high
                    if (avg > MAGNETIC_ANOMALY_THRESHOLD) {
                        val existing = discoveredDevices.filter { it.type == IndicatorType.MAGNETIC_ANOMALY && it.description.startsWith("Abnormally") }
                        if (existing.isEmpty()) {
                            discoveredDevices.add(SkimmerIndicator(
                                type = IndicatorType.MAGNETIC_ANOMALY,
                                description = "Strong magnetic field (${avg.toInt()} µT, normal: 25-65 µT). Card readers, speakers and magnetic phone cases cause this too, so on its own it proves nothing.",
                                confidence = ((avg - MAGNETIC_ANOMALY_THRESHOLD) / 400f).coerceIn(0.15f, 0.35f)
                            ))
                            updateIndicators()
                        }
                    }

                    // Dynamic anomaly: rapid fluctuation suggests electronic components
                    if (magReadings.size >= 20) {
                        val recent = magReadings.takeLast(10)
                        val maxDelta = recent.zipWithNext { a, b -> abs(a - b) }.maxOrNull() ?: 0f
                        if (maxDelta > MAGNETIC_FLUCTUATION_THRESHOLD) {
                            val existing = discoveredDevices.filter {
                                it.type == IndicatorType.MAGNETIC_ANOMALY && it.description.contains("fluctuation")
                            }
                            if (existing.isEmpty()) {
                                discoveredDevices.add(SkimmerIndicator(
                                    type = IndicatorType.MAGNETIC_ANOMALY,
                                    description = "Rapid magnetic field fluctuation (${maxDelta.toInt()} µT/reading). Suggests active electronic device nearby.",
                                    confidence = (maxDelta / 200f).coerceIn(0.15f, 0.35f) // hand motion alone can cause this, so it never raises risk on its own
                                ))
                                updateIndicators()
                            }
                        }
                    }
                }

                lastMagTime = now
            }

            override fun onAccuracyChanged(sensor: Sensor, accuracy: Int) {}
        }

        val ok = sm.registerListener(magListener, magSensor, SensorManager.SENSOR_DELAY_UI)
        _magnetometerActive.value = ok
        if (!ok) { magListener = null; _lastError.value = "Could not start the magnetometer." }
    }

    private fun stopMagnetometerMonitor() {
        magListener?.let { sensorManager?.unregisterListener(it) }
        magListener = null
        sensorManager = null
        _magnetometerActive.value = false
        _magneticReading.value = 0f
    }

    // ── NFC anomaly (called externally when NFC activity detected) ───────


    // ── Risk calculation ────────────────────────────────────────────────────

    private fun updateIndicators() {
        _indicators.value = discoveredDevices.toList()
        _riskLevel.value = calculateRisk(discoveredDevices)

        if (_riskLevel.value >= RiskLevel.MEDIUM && _riskLevel.value > lastRisk) {
            EventLog.add(
                EventKind.RADAR,
                if (_riskLevel.value == RiskLevel.HIGH) Severity.CRITICAL else Severity.HIGH,
                "Skimmer risk: ${_riskLevel.value}",
                discoveredDevices.filter { it.type == IndicatorType.BLUETOOTH_SKIMMER }.joinToString("\n") { it.description + " A match is a reason to look, not proof." }
            )
        }
        lastRisk = _riskLevel.value
    }

    private fun calculateRisk(indicators: List<SkimmerIndicator>): RiskLevel {
        if (indicators.isEmpty()) return RiskLevel.CLEAR

        // Only a radio signature (a serial Bluetooth module of the kind skimmers use) or an NFC anomaly is evidence of a
        // skimmer. A magnetic reading by itself never is: it can only add weight to a radio finding.
        val radio = indicators.filter { it.type != IndicatorType.MAGNETIC_ANOMALY }
        if (radio.isEmpty()) return RiskLevel.LOW
        val maxConfidence = radio.maxOf { it.confidence }
        val typeCount = indicators.map { it.type }.distinct().size

        return when {
            // Multiple indicator types = very high risk
            typeCount >= 3 -> RiskLevel.HIGH
            typeCount >= 2 && maxConfidence > 0.5f -> RiskLevel.HIGH
            // Single strong indicator
            maxConfidence > 0.7f -> RiskLevel.HIGH
            maxConfidence > 0.4f || typeCount >= 2 -> RiskLevel.MEDIUM
            else -> RiskLevel.LOW
        }
    }

    // ── Scan tips ───────────────────────────────────────────────────────────

    val scanTips = listOf(
        "Stand within 3 feet of the ATM or card reader",
        "Give the Bluetooth scan a full minute",
        "Move your phone slowly around the card slot area for magnetic readings",
        "If the risk level is MEDIUM or HIGH, do NOT insert your card",
        "Report suspicious findings to the business and local police",
        "Take a photo of the suspicious device for evidence"
    )
}
