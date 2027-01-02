package app.vigil.security.radar

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.hardware.Sensor
import android.hardware.SensorManager
import android.hardware.TriggerEvent
import android.hardware.TriggerEventListener
import android.location.Location
import android.location.LocationListener
import android.location.LocationManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.telephony.CellIdentityNr
import android.telephony.CellInfo
import android.telephony.CellInfoCdma
import android.telephony.CellInfoGsm
import android.telephony.CellInfoLte
import android.telephony.CellInfoNr
import android.telephony.CellInfoTdscdma
import android.telephony.CellInfoWcdma
import android.telephony.CellSignalStrengthNr
import android.telephony.PhoneStateListener
import android.telephony.TelephonyCallback
import android.telephony.TelephonyDisplayInfo
import android.telephony.TelephonyManager
import androidx.core.content.ContextCompat
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Notifier
import app.vigil.security.core.Severity
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.util.concurrent.Executors

/**
 * Cell Guard: watches the phone's own cell connection for fake towers (IMSI catchers) and forced 2G, using only what
 * Android already reports to apps (network type, serving and nearby cells, network and area codes, signal). The decisions
 * are in [CellRules]; this object reads the radio, keeps the history on the phone and raises alerts.
 *
 * Battery: it listens for the changes the modem reports anyway, asks for one fresh reading every 90 seconds, takes
 * locations only when another app has already asked for one (passive), and uses the low-power motion sensor.
 */
object CellGuard {
    data class Live(val gen: String, val operator: String?, val plmn: String?, val area: Int?, val cid: Long?, val dbm: Int?, val known: Boolean, val ts: Long)

    /** One step of the history: what the phone was connected to from [ts] on. Locations rounded to about 1 km. */
    @Serializable
    data class Step(val ts: Long, val gen: Int, val plmn: String? = null, val op: String? = null, val area: Int? = null, val cid: Long? = null,
                    val dbm: Int? = null, val lat: Double? = null, val lng: Double? = null)

    data class Report(val days: Int, val genMinutes: Map<String, Long>, val towers: Int, val networks: List<String>, val countries: List<String>,
                      val twoGEpisodes: Int, val twoGMinutes: Long, val alerts: Int, val warnings: Int)

    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true; allowStructuredMapKeys = true }
    private var state = CellState()
    private val timeline = ArrayList<Step>()
    private val _findings = MutableStateFlow<List<CgFinding>>(emptyList())
    val findings: StateFlow<List<CgFinding>> = _findings
    private val _live = MutableStateFlow<Live?>(null)
    val live: StateFlow<Live?> = _live
    private val _running = MutableStateFlow(false)
    val running: StateFlow<Boolean> = _running

    private var appCtx: Context? = null
    private var dir: File? = null
    private val main = Handler(Looper.getMainLooper())
    private val io = Executors.newSingleThreadExecutor()
    @Volatile private var inCall = false
    @Volatile private var nr5gIcon = false
    @Volatile private var lastFix: Location? = null
    @Volatile private var lastMotionMs = 0L
    @Volatile private var lastSaveMs = 0L
    private var cb: Any? = null

    fun init(ctx: Context) {
        if (dir != null) return
        val app = ctx.applicationContext; appCtx = app
        val d = File(app.filesDir, "cellguard").apply { mkdirs() }; dir = d
        runCatching { state = json.decodeFromString(File(d, "state.json").readText()) }
        runCatching { timeline.addAll(json.decodeFromString<List<Step>>(File(d, "timeline.json").readText())) }
        runCatching { _findings.value = json.decodeFromString(File(d, "findings.json").readText()) }
    }

    fun hasPermissions(ctx: Context) = granted(ctx, Manifest.permission.ACCESS_FINE_LOCATION) && granted(ctx, Manifest.permission.READ_PHONE_STATE)
    fun hasBackgroundLocation(ctx: Context) = granted(ctx, Manifest.permission.ACCESS_BACKGROUND_LOCATION)
    private fun granted(ctx: Context, p: String) = ContextCompat.checkSelfPermission(ctx, p) == PackageManager.PERMISSION_GRANTED

    /** Starts listening. Call on the main thread (from the service). False when permissions or the radio are missing. */
    @SuppressLint("MissingPermission")
    @Synchronized
    fun start(ctx: Context): Boolean {
        if (_running.value) return true
        init(ctx)
        val app = ctx.applicationContext
        if (!hasPermissions(app)) return false
        val tm = app.getSystemService(TelephonyManager::class.java) ?: return false
        if (tm.phoneType == TelephonyManager.PHONE_TYPE_NONE) return false
        runCatching {
            if (Build.VERSION.SDK_INT >= 31) {
                val c = Callback31(app); tm.registerTelephonyCallback(io, c); cb = c
            } else {
                @Suppress("DEPRECATION")
                val l = object : PhoneStateListener() {
                    @Deprecated("Deprecated in Java") override fun onCellInfoChanged(cellInfo: MutableList<CellInfo>?) { io.execute { read(app, cellInfo) } }
                    @Deprecated("Deprecated in Java") override fun onCallStateChanged(state: Int, phoneNumber: String?) { inCall = state != TelephonyManager.CALL_STATE_IDLE }
                }
                @Suppress("DEPRECATION") tm.listen(l, PhoneStateListener.LISTEN_CELL_INFO or PhoneStateListener.LISTEN_CALL_STATE); cb = l
            }
        }.onFailure { return false }
        // Locations only when another app already asked for one: no extra GPS use.
        runCatching {
            val lm = app.getSystemService(LocationManager::class.java)
            lm.getLastKnownLocation(LocationManager.GPS_PROVIDER)?.let { lastFix = it }
            lm.requestLocationUpdates(LocationManager.PASSIVE_PROVIDER, 30_000L, 0f, locListener, Looper.getMainLooper())
        }
        lastMotionMs = System.currentTimeMillis()
        armMotion(app)
        _running.value = true
        main.post(refresh)
        return true
    }

    @Synchronized
    fun stop() {
        val app = appCtx ?: return
        main.removeCallbacks(refresh)
        runCatching {
            val tm = app.getSystemService(TelephonyManager::class.java)
            val c = cb
            if (Build.VERSION.SDK_INT >= 31 && c is TelephonyCallback) tm.unregisterTelephonyCallback(c)
            else if (c is PhoneStateListener) @Suppress("DEPRECATION") tm.listen(c, PhoneStateListener.LISTEN_NONE)
        }
        cb = null
        runCatching { app.getSystemService(LocationManager::class.java).removeUpdates(locListener) }
        runCatching { app.getSystemService(SensorManager::class.java).let { sm -> sm.getDefaultSensor(Sensor.TYPE_SIGNIFICANT_MOTION)?.let { sm.cancelTriggerSensor(motion, it) } } }
        _running.value = false
        save(force = true)
    }

    private val locListener = LocationListener { l -> lastFix = l }

    private val motion = object : TriggerEventListener() {
        override fun onTrigger(event: TriggerEvent?) { lastMotionMs = System.currentTimeMillis(); appCtx?.let { armMotion(it) } }
    }
    private fun armMotion(ctx: Context) { runCatching { ctx.getSystemService(SensorManager::class.java).let { sm -> sm.getDefaultSensor(Sensor.TYPE_SIGNIFICANT_MOTION)?.let { sm.requestTriggerSensor(motion, it) } } } }
    private fun hasMotionSensor(ctx: Context) = runCatching { ctx.getSystemService(SensorManager::class.java).getDefaultSensor(Sensor.TYPE_SIGNIFICANT_MOTION) != null }.getOrDefault(false)

    /** One fresh reading every 90 seconds (the modem reports changes in between). */
    private val refresh: Runnable = object : Runnable {
        @SuppressLint("MissingPermission")
        override fun run() {
            val app = appCtx ?: return
            if (!_running.value) return
            runCatching {
                app.getSystemService(TelephonyManager::class.java).requestCellInfoUpdate(io, object : TelephonyManager.CellInfoCallback() {
                    override fun onCellInfo(cellInfo: MutableList<CellInfo>) { read(app, cellInfo) }
                })
            }.onFailure { io.execute { read(app, null) } }
            main.postDelayed(this, 90_000L)
        }
    }

    @androidx.annotation.RequiresApi(31)
    private class Callback31(val app: Context) : TelephonyCallback(), TelephonyCallback.CellInfoListener, TelephonyCallback.CallStateListener,
        TelephonyCallback.DisplayInfoListener {
        override fun onCellInfoChanged(cellInfo: MutableList<CellInfo>) { read(app, cellInfo) }
        override fun onCallStateChanged(state: Int) { inCall = state != TelephonyManager.CALL_STATE_IDLE }
        override fun onDisplayInfoChanged(info: TelephonyDisplayInfo) {
            nr5gIcon = info.overrideNetworkType == TelephonyDisplayInfo.OVERRIDE_NETWORK_TYPE_NR_NSA ||
                info.overrideNetworkType == TelephonyDisplayInfo.OVERRIDE_NETWORK_TYPE_NR_ADVANCED
        }
    }

    @SuppressLint("MissingPermission")
    private fun read(app: Context, given: List<CellInfo>?) {
        val tm = app.getSystemService(TelephonyManager::class.java) ?: return
        val infos = given ?: runCatching { tm.allCellInfo }.getOrNull() ?: return
        val obs = infos.mapNotNull { toObs(it) }
        val serving = obs.firstOrNull { it.registered }
        val fix = lastFix?.takeIf { System.currentTimeMillis() - it.time < 120_000 }
        val now = System.currentTimeMillis()
        val callNow = inCall || runCatching { (app.getSystemService(Context.AUDIO_SERVICE) as android.media.AudioManager).mode == android.media.AudioManager.MODE_IN_CALL }.getOrDefault(false)
        val snap = Snapshot(now, serving, obs.filter { it !== serving }, fix?.latitude, fix?.longitude, fix?.let { if (it.hasAccuracy()) it.accuracy else null },
            callNow, if (hasMotionSensor(app)) now - lastMotionMs else null)
        val found: List<CgFinding>
        val wasKnown: Boolean
        synchronized(this) {
            wasKnown = serving?.id?.key?.let { it in state.towers } ?: false
            found = CellRules.evaluate(state, snap)
            if (serving != null) record(serving, tm, snap)
            if (found.isNotEmpty()) _findings.value = (found.reversed() + _findings.value).take(300)
        }
        val op = runCatching { tm.networkOperatorName }.getOrNull()?.takeIf { it.isNotBlank() }
        _live.value = serving?.let { s ->
            val gen = if (s.id.rat == Rat.LTE && nr5gIcon) "5G" else s.id.rat.label
            Live(gen, op, s.id.plmn ?: runCatching { tm.networkOperator }.getOrNull()?.let { if (it.length >= 5) it.substring(0, 3) + "-" + it.substring(3) else null },
                s.id.area, s.id.cid, s.dbm, wasKnown, now)
        } ?: _live.value?.copy(gen = "No service", dbm = null, ts = now)
        for (f in found) report(app, f)
        save(force = found.isNotEmpty())
    }

    private fun record(serving: CellObs, tm: TelephonyManager, s: Snapshot) {
        val last = timeline.lastOrNull()
        val key = serving.id
        val gen = if (key.rat == Rat.LTE && nr5gIcon) 5 else key.rat.gen
        if (last == null || last.cid != key.cid || last.area != key.area || last.gen != gen || s.ts - last.ts > 10 * 60_000L) {
            timeline += Step(s.ts, gen, key.plmn, runCatching { tm.networkOperatorName }.getOrNull(), key.area, key.cid, serving.dbm,
                s.lat?.let { Math.round(it * 100) / 100.0 }, s.lng?.let { Math.round(it * 100) / 100.0 })
            if (timeline.size > 6_000) timeline.subList(0, timeline.size - 6_000).clear()
        }
    }

    private fun report(app: Context, f: CgFinding) {
        when (f.level) {
            CgLevel.ALERT -> {
                EventLog.add(EventKind.NETWORK, Severity.CRITICAL, f.title, f.proof, f.cell ?: "", 1f, listOf("cell"))
                Notifier.alert(app, "📶 " + f.title, f.proof, Severity.CRITICAL, route = "cell_guard")
            }
            CgLevel.WARNING -> EventLog.add(EventKind.NETWORK, Severity.MEDIUM, f.title, f.proof, f.cell ?: "", 0.5f, listOf("cell"))
            CgLevel.INFO -> EventLog.add(EventKind.NETWORK, Severity.INFO, f.title, f.proof, f.cell ?: "", 0f, listOf("cell"))
        }
    }

    private fun save(force: Boolean) {
        val now = System.currentTimeMillis()
        if (!force && now - lastSaveMs < 5 * 60_000L) return
        lastSaveMs = now
        val d = dir ?: return
        synchronized(this) {
            runCatching { write(File(d, "state.json"), json.encodeToString(state)) }
            runCatching { write(File(d, "timeline.json"), json.encodeToString(timeline.toList())) }
            runCatching { write(File(d, "findings.json"), json.encodeToString(_findings.value)) }
        }
    }
    private fun write(f: File, text: String) { val t = File(f.parentFile, f.name + ".tmp"); t.writeText(text); if (!t.renameTo(f)) { f.writeText(text); t.delete() } }

    /** Forget every tower, step and finding (history and alerts). */
    @Synchronized
    fun clearHistory() {
        state = CellState(); timeline.clear(); _findings.value = emptyList()
        save(force = true)
    }

    // ── Cell Guard Pro ──────────────────────────────────────────────────────

    /** What the last [days] days looked like: time per network type, towers, networks and countries, 2G episodes. */
    @Synchronized
    fun report(days: Int = 7): Report {
        val since = System.currentTimeMillis() - days * 86_400_000L
        val steps = timeline.filter { it.ts >= since }
        val minutes = LinkedHashMap<String, Long>()
        var twoGEpisodes = 0; var twoGMs = 0L
        for ((i, st) in steps.withIndex()) {
            val end = steps.getOrNull(i + 1)?.ts ?: System.currentTimeMillis()
            val dur = (end - st.ts).coerceIn(0, 10 * 60_000L)    // a gap longer than a step means the watch was off
            val label = when (st.gen) { 5 -> "5G"; 4 -> "4G"; 3 -> "3G"; 2 -> "2G"; else -> "Other" }
            minutes[label] = (minutes[label] ?: 0) + dur / 60_000
            if (st.gen == 2) { twoGMs += dur; if (steps.getOrNull(i - 1)?.gen != 2) twoGEpisodes++ }
        }
        val nets = steps.mapNotNull { s -> s.plmn?.let { p -> (s.op?.takeIf { it.isNotBlank() }?.let { "$it ($p)" } ?: p) } }.distinct()
        val countries = steps.mapNotNull { it.plmn?.substringBefore('-')?.let(::countryFor) }.distinct()
        val f = _findings.value.filter { it.ts >= since }
        return Report(days, minutes, steps.mapNotNull { it.cid }.distinct().size, nets, countries, twoGEpisodes, twoGMs / 60_000,
            f.count { it.level == CgLevel.ALERT }, f.count { it.level == CgLevel.WARNING })
    }

    /** A plain-text record to keep or give to an employer, a journalist's security team or the police. */
    fun evidenceText(days: Int = 30): String {
        val r = report(days)
        val df = java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss z", java.util.Locale.US)
        return buildString {
            appendLine("ShieldLark Cell Guard report (last $days days)")
            appendLine("Created ${df.format(java.util.Date())}")
            appendLine()
            appendLine("Networks: ${r.networks.joinToString().ifBlank { "none recorded" }}")
            appendLine("Countries: ${r.countries.joinToString().ifBlank { "unknown" }}")
            appendLine("Distinct towers: ${r.towers}")
            appendLine("Time by network type (minutes): ${r.genMinutes.entries.joinToString { "${it.key} ${it.value}" }}")
            appendLine("2G episodes: ${r.twoGEpisodes} (${r.twoGMinutes} min)")
            appendLine()
            val since = System.currentTimeMillis() - days * 86_400_000L
            val list = _findings.value.filter { it.ts >= since && it.level != CgLevel.INFO }
            appendLine("Findings: ${list.size}")
            for (f in list.sortedBy { it.ts }) {
                appendLine("- ${df.format(java.util.Date(f.ts))} [${f.level}] ${f.title}")
                appendLine("  ${f.proof}")
                f.cell?.let { appendLine("  Cell: $it") }
            }
            appendLine()
            appendLine("What Android lets apps read: network type, serving and nearby cells, network and area codes, signal. It does not show")
            appendLine("encryption, paging or identity requests, so those are not part of this report. Locations are rounded to about 1 km.")
        }
    }

    private val MCC = mapOf(
        "310" to "United States", "311" to "United States", "312" to "United States", "313" to "United States", "314" to "United States",
        "315" to "United States", "316" to "United States", "302" to "Canada", "334" to "Mexico", "330" to "Puerto Rico", "338" to "Jamaica",
        "234" to "United Kingdom", "235" to "United Kingdom", "272" to "Ireland", "208" to "France", "262" to "Germany", "222" to "Italy",
        "214" to "Spain", "268" to "Portugal", "204" to "Netherlands", "206" to "Belgium", "228" to "Switzerland", "232" to "Austria",
        "238" to "Denmark", "240" to "Sweden", "242" to "Norway", "244" to "Finland", "260" to "Poland", "202" to "Greece", "286" to "Turkey",
        "250" to "Russia", "255" to "Ukraine", "404" to "India", "405" to "India", "410" to "Pakistan", "460" to "China", "454" to "Hong Kong",
        "466" to "Taiwan", "440" to "Japan", "441" to "Japan", "450" to "South Korea", "452" to "Vietnam", "520" to "Thailand",
        "502" to "Malaysia", "525" to "Singapore", "510" to "Indonesia", "515" to "Philippines", "505" to "Australia", "530" to "New Zealand",
        "602" to "Egypt", "603" to "Algeria", "604" to "Morocco", "605" to "Tunisia", "620" to "Ghana", "621" to "Nigeria", "624" to "Cameroon",
        "612" to "Côte d'Ivoire", "608" to "Senegal", "615" to "Togo", "616" to "Benin", "639" to "Kenya", "640" to "Tanzania",
        "641" to "Uganda", "645" to "Zambia", "648" to "Zimbabwe", "655" to "South Africa", "636" to "Ethiopia", "635" to "Rwanda",
        "424" to "United Arab Emirates", "420" to "Saudi Arabia", "425" to "Israel", "416" to "Jordan", "418" to "Iraq", "432" to "Iran",
        "724" to "Brazil", "722" to "Argentina", "730" to "Chile", "732" to "Colombia", "716" to "Peru", "734" to "Venezuela", "740" to "Ecuador",
        "001" to "Test network", "999" to "Internal network",
    )
    fun countryFor(mcc: String): String = MCC[mcc] ?: "MCC $mcc"

    // ── Reading Android's cell info ─────────────────────────────────────────

    private fun Int.ok(): Int? = takeIf { it != CellInfo.UNAVAILABLE && it != Int.MIN_VALUE }
    private fun Long.ok(): Long? = takeIf { it != CellInfo.UNAVAILABLE_LONG && it != Long.MIN_VALUE }
    private fun Int.dbm(): Int? = ok()?.takeIf { it in -160..-20 }

    private fun toObs(ci: CellInfo): CellObs? = runCatching {
        when (ci) {
            is CellInfoNr -> {
                val id = ci.cellIdentity as CellIdentityNr; val ss = ci.cellSignalStrength as CellSignalStrengthNr
                CellObs(CellId(Rat.NR, id.mccString, id.mncString, id.tac.ok(), id.nci.ok()), ss.ssRsrp.dbm(), ci.isRegistered)
            }
            is CellInfoLte -> CellObs(CellId(Rat.LTE, ci.cellIdentity.mccString, ci.cellIdentity.mncString, ci.cellIdentity.tac.ok(), ci.cellIdentity.ci.ok()?.toLong()),
                ci.cellSignalStrength.rsrp.dbm(), ci.isRegistered)
            is CellInfoWcdma -> CellObs(CellId(Rat.WCDMA, ci.cellIdentity.mccString, ci.cellIdentity.mncString, ci.cellIdentity.lac.ok(), ci.cellIdentity.cid.ok()?.toLong()),
                ci.cellSignalStrength.dbm.dbm(), ci.isRegistered)
            is CellInfoTdscdma -> CellObs(CellId(Rat.TDSCDMA, ci.cellIdentity.mccString, ci.cellIdentity.mncString, ci.cellIdentity.lac.ok(), ci.cellIdentity.cid.ok()?.toLong()),
                ci.cellSignalStrength.dbm.dbm(), ci.isRegistered)
            is CellInfoGsm -> CellObs(CellId(Rat.GSM, ci.cellIdentity.mccString, ci.cellIdentity.mncString, ci.cellIdentity.lac.ok(), ci.cellIdentity.cid.ok()?.toLong()),
                ci.cellSignalStrength.dbm.dbm(), ci.isRegistered)
            is CellInfoCdma -> CellObs(CellId(Rat.CDMA, null, ci.cellIdentity.systemId.ok()?.toString(), ci.cellIdentity.networkId.ok(), ci.cellIdentity.basestationId.ok()?.toLong()),
                ci.cellSignalStrength.dbm.dbm(), ci.isRegistered)
            else -> null
        }
    }.getOrNull()
}
