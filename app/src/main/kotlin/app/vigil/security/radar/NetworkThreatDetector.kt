package app.vigil.security.radar

import app.vigil.security.traffic.openObservedConnection

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import androidx.core.content.ContextCompat
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.ScanResult
import android.net.wifi.WifiManager
import android.os.Build
import android.telephony.CellIdentityGsm
import android.telephony.CellIdentityLte
import android.telephony.CellIdentityNr
import android.telephony.CellIdentityWcdma
import android.telephony.CellInfo
import android.telephony.CellInfoGsm
import android.telephony.CellInfoLte
import android.telephony.CellInfoNr
import android.telephony.CellInfoWcdma
import android.telephony.TelephonyManager
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Severity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.net.URL
import javax.net.ssl.HttpsURLConnection

/**
 * Detects wireless network-level threats:
 *
 * 1. **Evil twin**: Two APs with the same SSID but different BSSIDs/encryption, one open.
 * 2. **Rogue AP**: Unusually strong signal or AP mimicking a known network.
 * 3. **SSL stripping**: Test connections to known HTTPS sites; flag if downgraded or cert mismatch.
 * 4. **IMSI catcher (Stingray)**: Monitor cell towers for anomalous towers, encryption downgrade
 *    from 4G/5G to 2G, unknown tower IDs, unusually strong tower signal.
 *
 * All detection is local and passive. No data leaves the device.
 */
object NetworkThreatDetector {

    enum class ThreatType { EVIL_TWIN, ROGUE_AP, SSL_STRIP, IMSI_CATCHER, ENCRYPTION_DOWNGRADE }
    enum class ThreatSeverity { INFO, WARNING, CRITICAL }

    data class NetworkThreat(
        val type: ThreatType,
        val severity: ThreatSeverity,
        val title: String,
        val description: String,
        val details: Map<String, String> = emptyMap(),
        val timestampMs: Long = System.currentTimeMillis()
    )

    data class WifiApInfo(
        val ssid: String,
        val bssid: String,
        val rssi: Int,
        val frequency: Int,
        val capabilities: String, // encryption info string
        val isSafe: Boolean = true,
        val threat: NetworkThreat? = null
    )

    data class CellTowerInfo(
        val type: String, // "LTE", "NR", "WCDMA", "GSM"
        val mcc: Int,
        val mnc: Int,
        val cellId: Long,
        val lac: Int, // Location Area Code (or TAC for LTE)
        val signalDbm: Int,
        val isRegistered: Boolean,
        val isKnown: Boolean = true // true if in our learned database
    )

    @Serializable
    data class KnownTower(val type: String, val mcc: Int, val mnc: Int, val cellId: Long, val lac: Int, val firstSeen: Long)

    // ── State ───────────────────────────────────────────────────────────────

    private val _monitoring = MutableStateFlow(false)
    val monitoring: StateFlow<Boolean> = _monitoring

    private val _threats = MutableStateFlow<List<NetworkThreat>>(emptyList())
    val threats: StateFlow<List<NetworkThreat>> = _threats

    private val _wifiAps = MutableStateFlow<List<WifiApInfo>>(emptyList())
    val wifiAps: StateFlow<List<WifiApInfo>> = _wifiAps

    private val _cellTowers = MutableStateFlow<List<CellTowerInfo>>(emptyList())
    val cellTowers: StateFlow<List<CellTowerInfo>> = _cellTowers

    private val _currentWifiSafe = MutableStateFlow(true)
    val currentWifiSafe: StateFlow<Boolean> = _currentWifiSafe

    private val _threatHistory = MutableStateFlow<List<NetworkThreat>>(emptyList())
    val threatHistory: StateFlow<List<NetworkThreat>> = _threatHistory

    private val _scanning = MutableStateFlow(false)
    /** True while a scan (including the certificate tests) is really running. */
    val scanning: StateFlow<Boolean> = _scanning

    private val _lastScanMs = MutableStateFlow(0L)
    /** Completion time of the last scan, 0 if none has run. */
    val lastScanMs: StateFlow<Long> = _lastScanMs

    private val _notes = MutableStateFlow<List<String>>(emptyList())
    /** Things the last scan could NOT check (permission missing, Wi-Fi off, no SIM, no internet), in plain language. */
    val notes: StateFlow<List<String>> = _notes

    private val scanMutex = Mutex()
    @Volatile private var sslThreats: List<NetworkThreat> = emptyList()
    private val scanNotes = java.util.Collections.synchronizedList(mutableListOf<String>())

    private var monitorJob: Job? = null
    private var knownTowers = java.util.Collections.synchronizedSet(mutableSetOf<String>()) // "type:mcc:mnc:cellId:lac"
    private var towerDbFile: File? = null
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
    private val scope = CoroutineScope(Dispatchers.IO)

    /** Well-known public Wi-Fi SSIDs that are commonly spoofed. */
    private val COMMON_SPOOFED_SSIDS = setOf(
        "Free WiFi", "Free Wi-Fi", "FREE WIFI", "Free_WiFi",
        "Airport WiFi", "Airport Free WiFi", "Airport_WiFi",
        "Hotel WiFi", "Hotel_WiFi", "Guest WiFi", "Guest_WiFi",
        "Starbucks WiFi", "Starbucks Free WiFi",
        "attwifi", "AT&T Wi-Fi", "xfinitywifi", "Xfinity WiFi",
        "Google Starbucks", "McDonald's Free WiFi", "McDonalds WiFi",
        "CableWiFi", "TWCWiFi", "optimumwifi",
    )

    /** Sites to test for SSL stripping. */
    private val SSL_TEST_SITES = listOf(
        "https://www.google.com",
        "https://www.apple.com",
        "https://www.microsoft.com",
        "https://www.cloudflare.com",
        "https://www.github.com"
    )

    // ── Init ────────────────────────────────────────────────────────────────

    @Synchronized
    fun init(ctx: Context) {
        if (towerDbFile != null) return
        val dir = File(ctx.applicationContext.filesDir, "radar")
        dir.mkdirs()
        val f = File(dir, "known_towers.json")
        towerDbFile = f

        // Load known towers (history of threats lives in EventLog; this session's list is in memory)
        if (f.exists()) {
            runCatching {
                val towers = json.decodeFromString<List<KnownTower>>(f.readText())
                knownTowers.addAll(towers.map { "${it.type}:${it.mcc}:${it.mnc}:${it.cellId}:${it.lac}" })
            }
        }
    }

    // ── Public API ──────────────────────────────────────────────────────────

    fun startMonitoring(ctx: Context, intervalMs: Long = 30_000L) {
        if (_monitoring.value) return
        val app = ctx.applicationContext
        init(app)
        _monitoring.value = true

        monitorJob = scope.launch {
            while (isActive && _monitoring.value) {
                runCatching { scanNow(app) }
                delay(intervalMs)
            }
        }
    }

    fun stopMonitoring() {
        _monitoring.value = false
        monitorJob?.cancel()
        monitorJob = null
    }

    /**
     * Full scan: Wi-Fi, cell towers and the certificate tests, awaited to completion. Safe to call from any
     * dispatcher. Results are in [threats]; anything that could not be checked is in [notes].
     */
    suspend fun scanNow(ctx: Context): List<NetworkThreat> = scanReport(ctx).findings

    internal data class ScanReport(val findings: List<NetworkThreat>, val limitations: List<String>)

    // Read findings and limitations under the same lock, before the next scan starts.
    internal suspend fun scanReport(ctx: Context): ScanReport = scanMutex.withLock {
        val app = ctx.applicationContext
        init(app)
        _scanning.value = true
        try {
            withContext(Dispatchers.IO) {
                scanNotes.clear()
                val local = mutableListOf<NetworkThreat>()
                local.addAll(scanWifi(app))
                local.addAll(scanCellTowers(app))
                sslThreats = testSslStripping(app)
                publish(local)
                addToHistory(local + sslThreats)
                _notes.value = scanNotes.toList()
                _lastScanMs.value = System.currentTimeMillis()
            }
            ScanReport(_threats.value, _notes.value)
        } finally {
            _scanning.value = false
        }
    }

    /**
     * Compatibility launcher. Wi-Fi and cell results are published synchronously on the calling thread (they are fast);
     * the certificate tests finish a few seconds later and are merged into [threats]. Prefer [scanNow].
     */
    fun runScan(ctx: Context) {
        val app = ctx.applicationContext
        init(app)
        scanNotes.clear()
        val local = mutableListOf<NetworkThreat>()
        local.addAll(scanWifi(app))
        local.addAll(scanCellTowers(app))
        publish(local)
        addToHistory(local)
        _notes.value = scanNotes.toList()
        scope.launch {
            scanMutex.withLock {
                _scanning.value = true
                try {
                    val ssl = testSslStripping(app)
                    sslThreats = ssl
                    publish(local)
                    addToHistory(ssl)
                    _notes.value = scanNotes.toList()
                    _lastScanMs.value = System.currentTimeMillis()
                } finally { _scanning.value = false }
            }
        }
    }

    private fun publish(local: List<NetworkThreat>) {
        val all = local + sslThreats
        _threats.value = all
        _currentWifiSafe.value = all.none { it.severity == ThreatSeverity.CRITICAL }
    }

    // ── Wi-Fi scanning ──────────────────────────────────────────────────────

    private fun scanWifi(ctx: Context): List<NetworkThreat> {
        val wifiManager = ctx.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
        if (wifiManager == null) { scanNotes.add("Wi-Fi checks skipped: this device has no Wi-Fi."); return emptyList() }
        if (ContextCompat.checkSelfPermission(ctx, Manifest.permission.ACCESS_FINE_LOCATION) != PackageManager.PERMISSION_GRANTED) {
            scanNotes.add("Wi-Fi checks skipped: location permission is needed to read nearby networks.")
            return emptyList()
        }
        if (!wifiManager.isWifiEnabled) { scanNotes.add("Wi-Fi checks skipped: Wi-Fi is turned off."); _wifiAps.value = emptyList(); return emptyList() }

        val threats = mutableListOf<NetworkThreat>()

        // Ask for a fresh scan (Android throttles this to a few per 2 minutes); results come from the system's latest list
        try { wifiManager.startScan() } catch (_: Exception) {}
        val nowUs = android.os.SystemClock.elapsedRealtime() * 1000
        val results = try { wifiManager.scanResults.filter { nowUs - it.timestamp < 90_000_000L } } catch (_: SecurityException) {
            scanNotes.add("Wi-Fi checks skipped: permission denied."); return emptyList()
        }
        if (results.isEmpty()) { scanNotes.add("No Wi-Fi networks were visible, or location services are off."); _wifiAps.value = emptyList(); return emptyList() }

        @Suppress("DEPRECATION") val connectedSsid = runCatching { wifiManager.connectionInfo?.ssid?.trim('"') }.getOrNull()
        @Suppress("DEPRECATION") val connectedBssid = runCatching { wifiManager.connectionInfo?.bssid }.getOrNull()
        // Group by SSID
        val bySSID = results.groupBy { extractSSID(it) }

        val apInfos = mutableListOf<WifiApInfo>()

        for ((ssid, aps) in bySSID) {
            if (ssid.isBlank()) continue

            // ── Evil twin detection ─────────────────────────────────────
            if (aps.size >= 2) {
                val encTypes = aps.map { classifyEncryption(it.capabilities) }.distinct()
                val transitionPair = encTypes.toSet() == setOf("OPEN", "OWE") &&
                    aps.filter { classifyEncryption(it.capabilities) == "OPEN" }.all { "OWE_TRANSITION" in it.capabilities }
                val hasMixedEncryption = encTypes.size > 1 && !transitionPair

                // One open + one encrypted = classic evil twin
                if (hasMixedEncryption && encTypes.contains("OPEN")) {
                    val openAp = aps.first { classifyEncryption(it.capabilities) == "OPEN" }
                    // Venues sometimes run an open guest copy themselves, so being near one is a warning. Being connected
                    // to the open copy while a secured network of the same name is in range is the real danger.
                    val onOpenCopy = ssid == connectedSsid && aps.any { it.BSSID.equals(connectedBssid, ignoreCase = true) && classifyEncryption(it.capabilities) == "OPEN" }
                    val threat = NetworkThreat(
                        type = ThreatType.EVIL_TWIN,
                        severity = if (onOpenCopy) ThreatSeverity.CRITICAL else ThreatSeverity.WARNING,
                        title = "Evil Twin: \"$ssid\"",
                        description = if (onOpenCopy) "You're connected to an open network named \"$ssid\" while an encrypted network with the same name is nearby. " +
                            "Someone may be running the open one to read your traffic. Disconnect, forget it, and join the encrypted one."
                        else "Two networks named \"$ssid\" detected — one is encrypted and one is open. " +
                            "An attacker may be running the open one to intercept your traffic. " +
                            "Do NOT connect to the open network.",
                        details = mapOf(
                            "Open AP BSSID" to openAp.BSSID,
                            "Open AP Signal" to "${openAp.level} dBm",
                            "Total APs with this name" to aps.size.toString()
                        )
                    )
                    threats.add(threat)
                    apInfos.addAll(aps.map {
                        WifiApInfo(ssid, it.BSSID, it.level, it.frequency, it.capabilities,
                            isSafe = classifyEncryption(it.capabilities) != "OPEN", threat = threat)
                    })
                    continue
                }

                // Multiple APs same SSID but wildly different signal strengths — possible rogue
                val signals = aps.map { it.level }
                val maxSignal = signals.max()
                val minSignal = signals.min()
                if (maxSignal - minSignal > 30 && aps.size > 2) {
                    // This is borderline — many APs is normal for large venues
                    // but flag the unusually strong one
                    val strongAp = aps.first { it.level == maxSignal }
                    // Home mesh systems and offices are strongest next to you; only an OPEN copy close by is suspicious.
                    if (maxSignal > -30 && classifyEncryption(strongAp.capabilities) == "OPEN") { // Unusually strong
                        threats.add(NetworkThreat(
                            type = ThreatType.ROGUE_AP,
                            severity = ThreatSeverity.WARNING,
                            title = "Suspicious AP: \"$ssid\"",
                            description = "One access point for \"$ssid\" has an unusually strong signal " +
                                "(${maxSignal} dBm) compared to others. This could be a rogue AP " +
                                "positioned very close to you to lure connections.",
                            details = mapOf(
                                "Strong AP BSSID" to strongAp.BSSID,
                                "Signal" to "$maxSignal dBm"
                            )
                        ))
                    }
                }
            }

            // ── Rogue AP: open network with a commonly-spoofed name ─────
            for (ap in aps) {
                val enc = classifyEncryption(ap.capabilities)
                // Real hotspots like "xfinitywifi" or "Google Starbucks" are everywhere; their being in range is not a threat.
                // It only matters if this phone is actually connected to such an open network.
                if (enc == "OPEN" && ssid == connectedSsid && ap.BSSID.equals(connectedBssid, ignoreCase = true) && COMMON_SPOOFED_SSIDS.any { ssid.contains(it, ignoreCase = true) }) {
                    threats.add(NetworkThreat(
                        type = ThreatType.ROGUE_AP,
                        severity = ThreatSeverity.WARNING,
                        title = "Open network: \"$ssid\"",
                        description = "\"$ssid\" is an open (unencrypted) network with a commonly-spoofed name. " +
                            "It may be legitimate, but attackers frequently create fake networks with this name. " +
                            "Avoid accessing sensitive accounts while connected.",
                        details = mapOf(
                            "BSSID" to ap.BSSID,
                            "Signal" to "${ap.level} dBm",
                            "Encryption" to "NONE"
                        )
                    ))
                }
            }

            apInfos.addAll(aps.map { ap ->
                val existing = threats.firstOrNull { t ->
                    t.details["Open AP BSSID"] == ap.BSSID || t.details["Strong AP BSSID"] == ap.BSSID || t.details["BSSID"] == ap.BSSID
                }
                WifiApInfo(ssid, ap.BSSID, ap.level, ap.frequency, ap.capabilities,
                    isSafe = existing == null, threat = existing)
            })
        }

        _wifiAps.value = apInfos.sortedByDescending { it.rssi }
        return threats
    }

    private fun extractSSID(sr: ScanResult): String {
        return if (Build.VERSION.SDK_INT >= 33) {
            sr.wifiSsid?.toString()?.removeSurrounding("\"") ?: ""
        } else {
            @Suppress("DEPRECATION")
            sr.SSID?.removeSurrounding("\"") ?: ""
        }
    }

    internal fun classifyEncryption(capabilities: String): String = when {
        capabilities.contains("SAE") || capabilities.contains("WPA3") -> "WPA3"
        capabilities.replace("OWE_TRANSITION", "").contains("OWE") -> "OWE" // The transition flag alone does not indicate encryption.
        capabilities.contains("EAP") -> "ENTERPRISE"
        capabilities.contains("RSN") || capabilities.contains("WPA2") -> "WPA2"
        capabilities.contains("WPA") -> "WPA"
        capabilities.contains("WEP") -> "WEP"
        else -> "OPEN"
    }

    // ── Cell tower analysis ─────────────────────────────────────────────────

    private fun scanCellTowers(ctx: Context): List<NetworkThreat> {
        val tm = ctx.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
        if (tm == null || tm.phoneType == TelephonyManager.PHONE_TYPE_NONE) {
            scanNotes.add("Cell tower checks skipped: this device has no cellular radio."); _cellTowers.value = emptyList(); return emptyList()
        }
        if (ContextCompat.checkSelfPermission(ctx, Manifest.permission.ACCESS_FINE_LOCATION) != PackageManager.PERMISSION_GRANTED ||
            ContextCompat.checkSelfPermission(ctx, Manifest.permission.READ_PHONE_STATE) != PackageManager.PERMISSION_GRANTED) {
            scanNotes.add("Cell tower checks skipped: location and phone-state permissions are needed to read towers.")
            return emptyList()
        }
        val threats = mutableListOf<NetworkThreat>()

        val cellInfoList = try { tm.allCellInfo } catch (_: SecurityException) {
            scanNotes.add("Cell tower checks skipped: permission denied."); return emptyList()
        }
        if (cellInfoList.isNullOrEmpty()) {
            scanNotes.add("Cell tower checks: the phone reported no towers (no SIM, airplane mode, or location services off).")
            _cellTowers.value = emptyList()
            return emptyList()
        }

        val towers = mutableListOf<CellTowerInfo>()
        val prevDowngradeMs = lastDowngradeSeenMs
        var sawDowngrade = false

        for (ci in cellInfoList) {
            val tower = extractCellTower(ci) ?: continue
            val key = "${tower.type}:${tower.mcc}:${tower.mnc}:${tower.cellId}:${tower.lac}"

            val isKnown = knownTowers.contains(key)
            towers.add(tower.copy(isKnown = isKnown))

            // Learn new towers passively
            if (!isKnown && tower.isRegistered) {
                knownTowers.add(key)
                saveTowerDb()
            }

            // ── IMSI catcher indicators ─────────────────────────────
            // A new tower on its own is normal (you moved), and so is a strong signal next to a small cell. Each only
            // counts as evidence together with another sign, so driving around never produces "Stingray" warnings.
            if (!tower.isRegistered) continue
            val learned = knownTowers.size > 10
            val unknown = !isKnown && learned
            val veryStrong = tower.signalDbm != UNAVAILABLE_DBM && tower.signalDbm > -50
            val onGsm = tower.type == "GSM"
            val modernVisible = cellInfoList.any { info -> extractCellTower(info)?.let { (it.type == "LTE" || it.type == "NR") && !it.isRegistered } == true }
            // A phone also drops to 2G for a moment during a call where the carrier has no 4G calling (normal), and for a few
            // seconds while changing towers. Only a downgrade outside a call that is still there on the next scan counts.
            val inCall = runCatching { tm.callState != TelephonyManager.CALL_STATE_IDLE }.getOrDefault(false) ||
                runCatching { (ctx.getSystemService(Context.AUDIO_SERVICE) as android.media.AudioManager).mode == android.media.AudioManager.MODE_IN_CALL }.getOrDefault(false)
            val downgradeNow = onGsm && modernVisible && !inCall
            val downgraded = downgradeNow && System.currentTimeMillis() - prevDowngradeMs < 6 * 60_000L
            if (downgradeNow) sawDowngrade = true
            val details = mapOf(
                "Type" to tower.type, "Cell ID" to tower.cellId.toString(), "LAC/TAC" to tower.lac.toString(),
                "MCC/MNC" to "${tower.mcc}/${tower.mnc}", "Signal" to "${tower.signalDbm} dBm"
            )
            when {
                downgraded -> threats.add(NetworkThreat(
                    type = ThreatType.ENCRYPTION_DOWNGRADE,
                    severity = if (unknown || veryStrong) ThreatSeverity.CRITICAL else ThreatSeverity.WARNING,
                    title = "Phone pushed down to 2G",
                    description = "Your phone is on 2G (GSM) even though 4G/5G towers are in range. 2G encryption can be broken, and fake cell towers " +
                        "(IMSI catchers, \"Stingrays\") force phones onto it. " +
                        (if (unknown || veryStrong) "The tower is also ${if (unknown) "one ShieldLark has never seen" else "unusually close"}, which makes a fake tower more likely. " else "") +
                        "Avoid calls and texts with private details until it goes back to 4G/5G. Turning on Android's \"Allow 2G: off\" setting blocks this.",
                    details = details + ("Available" to "4G/5G towers visible but not used")
                ))
                unknown && veryStrong -> threats.add(NetworkThreat(
                    type = ThreatType.IMSI_CATCHER,
                    severity = ThreatSeverity.WARNING,
                    title = "Unfamiliar tower, unusually close",
                    description = "Your phone joined a cell tower ShieldLark has never seen, and its signal (${tower.signalDbm} dBm) is far stronger than a normal tower. " +
                        "Portable fake towers (IMSI catchers) look like this. It can also be a new small cell. Watch for it pushing you to 2G.",
                    details = details
                ))
            }
        }

        lastDowngradeSeenMs = if (sawDowngrade) System.currentTimeMillis() else 0L
        _cellTowers.value = towers
        return threats
    }

    /** When the last 2G downgrade (outside a call) was seen, so one has to persist across two scans before it counts. */
    @Volatile private var lastDowngradeSeenMs = 0L

    /** Signal reported as unavailable by the modem (CellInfo.UNAVAILABLE is Int.MAX_VALUE). */
    const val UNAVAILABLE_DBM = -999

    private fun dbmOf(raw: Int) = if (raw == Int.MAX_VALUE || raw == Int.MIN_VALUE) UNAVAILABLE_DBM else raw

    /** Returns null when the modem did not report a usable identity (all-unavailable fields would produce bogus "unknown tower" results). */
    private fun extractCellTower(ci: CellInfo): CellTowerInfo? {
        val tower = when (ci) {
            is CellInfoLte -> {
                val id = ci.cellIdentity
                CellTowerInfo("LTE", id.mcc, id.mnc, id.ci.toLong(), id.tac,
                    dbmOf(ci.cellSignalStrength.dbm), ci.isRegistered)
            }
            is CellInfoWcdma -> {
                val id = ci.cellIdentity
                CellTowerInfo("WCDMA", id.mcc, id.mnc, id.cid.toLong(), id.lac,
                    dbmOf(ci.cellSignalStrength.dbm), ci.isRegistered)
            }
            is CellInfoGsm -> {
                val id = ci.cellIdentity
                CellTowerInfo("GSM", id.mcc, id.mnc, id.cid.toLong(), id.lac,
                    dbmOf(ci.cellSignalStrength.dbm), ci.isRegistered)
            }
            is CellInfoNr -> {
                if (Build.VERSION.SDK_INT >= 29) {
                    val id = ci.cellIdentity as CellIdentityNr
                    CellTowerInfo("NR", id.mccString?.toIntOrNull() ?: Int.MAX_VALUE,
                        id.mncString?.toIntOrNull() ?: Int.MAX_VALUE, id.nci, id.tac,
                        dbmOf(ci.cellSignalStrength.dbm), ci.isRegistered)
                } else null
            }
            else -> null
        } ?: return null
        if (tower.mcc == Int.MAX_VALUE || tower.mnc == Int.MAX_VALUE || tower.cellId == Int.MAX_VALUE.toLong() ||
            tower.cellId == Long.MAX_VALUE || tower.cellId < 0 || tower.lac == Int.MAX_VALUE) return null
        return tower
    }

    private fun saveTowerDb() {
        runCatching {
            val towers = synchronized(knownTowers) { knownTowers.toList() }.map { key ->
                val parts = key.split(":")
                KnownTower(parts[0], parts[1].toInt(), parts[2].toInt(), parts[3].toLong(), parts[4].toInt(), System.currentTimeMillis())
            }
            towerDbFile?.writeText(json.encodeToString(towers))
        }
    }

    // ── SSL stripping detection ─────────────────────────────────────────────

    private enum class SslOutcome { OK, TLS_FAILED, NO_NETWORK }

    private data class SslResult(val site: String, val outcome: SslOutcome, val detail: String = "")

    /**
     * Opens real HTTPS connections to well-known sites. The platform validates each certificate chain against the
     * system trust store, so any failure to establish TLS is real evidence of interception or a captive portal.
     * (An attacker whose CA was installed on the phone would pass; this cannot detect that.)
     */
    private suspend fun testSslStripping(ctx: Context): List<NetworkThreat> {
        val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val caps = cm?.getNetworkCapabilities(cm.activeNetwork)
        if (caps == null || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
            scanNotes.add("Certificate tests skipped: the phone is not connected to the internet.")
            return emptyList()
        }

        val results = coroutineScope {
            SSL_TEST_SITES.map { siteUrl ->
                async(Dispatchers.IO) {
                    var conn: HttpsURLConnection? = null
                    try {
                        conn = URL(siteUrl).openObservedConnection("Network check") as HttpsURLConnection
                        conn.connectTimeout = 5000
                        conn.readTimeout = 5000
                        conn.instanceFollowRedirects = false
                        conn.requestMethod = "HEAD"
                        conn.connect() // performs the TLS handshake and chain validation
                        SslResult(siteUrl, SslOutcome.OK)
                    } catch (e: javax.net.ssl.SSLException) {
                        // Only a certificate that doesn't check out is evidence of interception. A dropped or reset
                        // connection during the handshake is just a bad network moment.
                        if (certFailure(e)) SslResult(siteUrl, SslOutcome.TLS_FAILED, e.message ?: "certificate could not be verified")
                        else SslResult(siteUrl, SslOutcome.NO_NETWORK)
                    } catch (_: Exception) {
                        SslResult(siteUrl, SslOutcome.NO_NETWORK)
                    } finally {
                        try { conn?.disconnect() } catch (_: Exception) {}
                    }
                }
            }.awaitAll()
        }

        val ok = results.count { it.outcome == SslOutcome.OK }
        // Test each failing site once more: a one-off failure is not evidence.
        val failed = results.filter { it.outcome == SslOutcome.TLS_FAILED }.filter { r ->
            kotlinx.coroutines.delay(1_500)
            withContext(Dispatchers.IO) { runCatching {
                (URL(r.site).openObservedConnection("Network check") as HttpsURLConnection).run {
                    connectTimeout = 5000; readTimeout = 5000; instanceFollowRedirects = false; requestMethod = "HEAD"
                    try { connect(); false } finally { disconnect() }
                }
            }.getOrElse { e -> certFailure(e) } }
        }
        if (ok == 0 && failed.isEmpty()) {
            scanNotes.add("Certificate tests could not reach any test site (network blocked or offline).")
            return emptyList()
        }
        if (failed.isEmpty()) return emptyList()

        return failed.map { r ->
            val host = URL(r.site).host
            // Some sites verify while others fail: selective interception. All fail: more likely a captive portal / proxy.
            val selective = ok > 0
            NetworkThreat(
                type = ThreatType.SSL_STRIP,
                severity = if (selective) ThreatSeverity.CRITICAL else ThreatSeverity.WARNING,
                title = "Secure connection to $host failed",
                description = "The secure (TLS) connection to $host could not be verified: ${r.detail}. " +
                    if (selective) "Other sites verified fine, which points to this network tampering with certain connections. Do not enter passwords on this network."
                    else "Every test site failed, which is typical of a captive portal (sign-in page) or a filtering proxy. Finish signing in to the network and scan again.",
                details = mapOf("Site" to r.site, "Error" to r.detail, "Sites verified" to "$ok of ${results.size}")
            )
        }
    }

    /** True when the TLS failure is about the certificate (wrong, untrusted or forged), not a dropped connection. */
    private fun certFailure(e: Throwable): Boolean {
        var c: Throwable? = e
        repeat(6) {
            if (c is java.security.cert.CertificateException || c is java.security.cert.CertPathValidatorException ||
                c is javax.net.ssl.SSLPeerUnverifiedException) return true
            c = c?.cause ?: return false
        }
        return false
    }

    // ── History ─────────────────────────────────────────────────────────────

    private val recentlyLogged = java.util.concurrent.ConcurrentHashMap<String, Long>()

    private fun addToHistory(threats: List<NetworkThreat>) {
        if (threats.isEmpty()) return
        val now = System.currentTimeMillis()
        // The same finding is re-detected on every scan; record it once per 10 minutes
        val fresh = threats.filter { t ->
            val key = "${t.type}|${t.title}|${t.details.values.joinToString(",")}"
            val prev = recentlyLogged[key]
            if (prev != null && now - prev < 10 * 60_000L) false else { recentlyLogged[key] = now; true }
        }
        if (fresh.isEmpty()) return
        synchronized(this) {
            val hist = _threatHistory.value.toMutableList()
            hist.addAll(0, fresh)
            if (hist.size > 500) hist.subList(500, hist.size).clear()
            _threatHistory.value = hist
        }

        // Also log significant threats
        for (t in fresh) {
            if (t.severity == ThreatSeverity.CRITICAL) {
                EventLog.add(EventKind.RADAR, Severity.CRITICAL, t.title, t.description, tags = listOf("net", "net:" + t.type.name.lowercase()))
            }
        }
    }

    fun clearHistory() {
        _threatHistory.value = emptyList()
    }

    /** Number of known cell towers learned (used in UI to show learning progress). */
    fun knownTowerCount(): Int = knownTowers.size
}
