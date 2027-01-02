package app.vigil.security.ai.live

import app.vigil.security.lookat.CodeKind
import app.vigil.security.lookat.LookLevel
import app.vigil.security.lookat.LookReport
import app.vigil.security.malware.AppCheck
import app.vigil.security.malware.AppLevel
import app.vigil.security.radar.BluetoothTracker
import app.vigil.security.radar.BluetoothTracker.AlertLevel
import app.vigil.security.radar.CellGuard
import app.vigil.security.radar.CellRules
import app.vigil.security.radar.CgFinding
import app.vigil.security.radar.CgKind
import app.vigil.security.radar.CgLevel
import app.vigil.security.radar.Drone
import app.vigil.security.radar.DroneRules
import app.vigil.security.radar.HiddenCameraDetector
import app.vigil.security.radar.HiddenCameraDetector.ScanMode
import app.vigil.security.radar.NetworkThreatDetector
import app.vigil.security.radar.NetworkThreatDetector.ThreatSeverity
import app.vigil.security.radar.NetworkThreatDetector.ThreatType
import app.vigil.security.radar.RemoteId
import app.vigil.security.radar.SkimmerDetector
import app.vigil.security.radar.SkimmerDetector.IndicatorType
import app.vigil.security.radar.StalkerwareScanner
import app.vigil.security.radar.StalkerwareScanner.ThreatLevel
import app.vigil.security.radar.TrackerWords
import app.vigil.security.vision.Band

/** Which way a signal is going, from the last readings. One per screen; readings of another thing ([of]) start it again. */
internal class SignalTrend(private val step: Int = 5, private val windowMs: Long = 20_000) {
    private var of: Any? = null
    private val readings = ArrayDeque<Pair<Long, Int>>()

    @Synchronized fun add(what: Any?, value: Int, now: Long): String {
        if (what != of) { of = what; readings.clear() }
        readings.addLast(now to value)
        while (readings.size > 60 || now - readings.first().first > windowMs) readings.removeFirst()
        if (now - readings.first().first < windowMs / 4 || readings.size < 4) return "not known yet"
        val half = readings.size / 2
        val change = readings.drop(half).map { it.second }.average() - readings.take(half).map { it.second }.average()
        return if (change >= step) "getting stronger" else if (change <= -step) "getting weaker" else "steady"
    }
}

/**
 * What Vigil's detectors say, as short lines for the on-phone AI. Everything here is Vigil's own wording and numbers. A name
 * that somebody else chose (a network, a Bluetooth device, an app, a tower's operator, a drone's ID, a page) and any text a
 * detector copied from outside must never be put in: it could hold orders for the model. So these functions only count,
 * measure and sort, and [LiveScene.risk] is always the detector's own warning, never a new judgment. No facts: nothing runs.
 */
internal object LiveFacts {
    /** Lines that change all the time and are no reason for a new look by themselves. */
    val TICKING = listOf("Frames analyzed", "Minutes watched", "Minutes near you", "Minutes ago", "Magnetic field", "Brightness", "Where in the view", "Progress")
    fun ticks(fact: String) = TICKING.any { fact.startsWith(it) }

    private fun minutes(from: Long, to: Long) = ((to - from) / 60_000).coerceAtLeast(0)
    private fun yes(b: Boolean) = if (b) "yes" else "no"

    // ---- Cameras ----

    fun camera(scanning: Boolean, mode: ScanMode, status: String, frames: Int, spots: List<HiddenCameraDetector.Anomaly>, session: Int): LiveScene {
        val kind = if (mode == ScanMode.IR) LiveKind.CAMERA_IR else LiveKind.CAMERA_LENS
        if (!scanning) return LiveScene(kind, emptyList())
        val best = spots.maxByOrNull { it.confidence }
        return LiveScene(kind, listOfNotNull(
            "Detector: ${cameraState(status)}",
            "Frames analyzed: $frames",
            "Spots confirmed in view now: ${spots.size}",
            best?.let { "Surest spot, confidence: ${(it.confidence * 100).toInt()} percent" },
            best?.let { "Where in the view: ${place(it.x, it.y)}" },
            "Spots confirmed this session: $session",
            "A spot must hold for ${HiddenCameraDetector.CONFIRM_FRAMES} analyzed frames before it counts",
            "Light: " + if (mode == ScanMode.IR) "the room should be dark" else "the phone's flash is on",
            if (mode == ScanMode.IR) "Limit: many phone cameras block infrared, so finding nothing proves nothing" else "Limit: screws, chrome and glass glint like a lens",
        ), risk = spots.isNotEmpty(), busy = true)
    }

    /** The detector's status can hold Android's own error text, so only its known states pass, reworded. */
    private fun cameraState(s: String) = when {
        s.startsWith("Scene too bright") -> "too bright to tell anything apart"
        s.startsWith("Too many lights") -> "too many lights in view to tell anything apart"
        s.startsWith("Camera starting") -> "starting"
        s.startsWith("Scanning (this phone has no flash") -> "scanning without a flash, reflections are weak"
        s.startsWith("Scanning (this phone cannot lock") -> "scanning with limited infrared sensitivity"
        s.startsWith("Scanning") -> "scanning"
        else -> "not working"
    }

    private fun place(x: Float, y: Float): String {
        val row = if (y < 0.33f) "upper" else if (y > 0.67f) "lower" else "middle"
        val col = if (x < 0.33f) "left" else if (x > 0.67f) "right" else "center"
        return "$row $col"
    }

    fun vision(running: Boolean, band: Band, front: Boolean, average: Int, peak: Int): LiveScene {
        if (!running) return LiveScene(LiveKind.SENSOR_VISION, emptyList())
        return LiveScene(LiveKind.SENSOR_VISION, listOfNotNull(
            "View: " + when (band) {
                Band.SOURCE -> "plain brightness"; Band.DARK -> "low light, brightened"; Band.EDGES -> "edges"
                Band.CHANGE -> "motion, changes are marked"; Band.LIGHT -> "bright spots are marked"
            },
            "Lens: " + if (front) "front" else "rear",
            if (average >= 0) "Brightness: average $average, brightest $peak, of 255" else null,
            "The picture is black and white and has been changed to bring out detail",
            "Limit: it cannot measure heat, distance or infrared",
        ), busy = true)
    }

    fun picture(checked: Int, busy: Boolean, report: LookReport?): LiveScene {
        if (report == null) return LiveScene(LiveKind.LOOK, emptyList())
        val codes = report.codes.groupingBy { it.kind }.eachCount()
        return LiveScene(LiveKind.LOOK, listOfNotNull(
            "Pictures checked: $checked",
            "ShieldLark's rules: " + when (report.level) {
                LookLevel.DANGER -> "danger, signs of a scam"; LookLevel.CAUTION -> "caution"
                LookLevel.NOTHING_FOUND -> "nothing found, which is not proof"; LookLevel.NOTHING_READ -> "nothing could be read"
            },
            "Warning signs found: ${report.findings.count { it.level == LookLevel.DANGER || it.level == LookLevel.CAUTION }}",
            "Words read: ${report.text.split(Regex("\\s+")).count { it.isNotBlank() }}",
            if (codes.isEmpty()) "Codes in the picture: 0" else "Codes in the picture: " + codes.entries.joinToString { "${it.value} ${codeWord(it.key)}" },
            if (report.notChecked.isEmpty()) null else "Checks that did not run: ${report.notChecked.size}",
        ), risk = report.level == LookLevel.DANGER || report.level == LookLevel.CAUTION, busy = busy)
    }

    private fun codeWord(k: CodeKind) = when (k) {
        CodeKind.WEB -> "opens a web page"; CodeKind.PHONE -> "calls a number"; CodeKind.TEXT_MESSAGE -> "writes a text message"
        CodeKind.EMAIL -> "writes an email"; CodeKind.WIFI -> "joins a Wi-Fi network"; CodeKind.CRYPTO -> "pays in cryptocurrency"
        CodeKind.PAY_APP -> "opens a payment"; CodeKind.SECRET -> "holds a sign-in secret"; CodeKind.PASSKEY -> "signs in with a passkey"
        CodeKind.CONTACT -> "adds a contact"; CodeKind.APP -> "opens an app"; CodeKind.PLAIN -> "holds plain text"
    }

    // ---- Radio ----

    /** [spyApps] and [locationApps]: only on the "Am I being followed?" screen, which checks those too. */
    fun trackers(watching: Boolean, devices: List<BluetoothTracker.TrackedDevice>, location: Boolean, now: Long, trend: SignalTrend,
                 spyApps: Int? = null, spyRisk: Boolean = false, locationApps: Int? = null): LiveScene {
        val mine = devices.filter { !it.dismissed }
        val near = mine.filter { it.inRange }
        val following = mine.filter { it.alertLevel >= AlertLevel.WARNING }.sortedByDescending { it.alertLevel }
        if (!watching && near.isEmpty() && following.isEmpty() && (spyApps ?: 0) == 0) return LiveScene(LiveKind.TRACKERS, emptyList())
        val tags = near.filter { it.type in TrackerWords.TAGS }
        val main = following.firstOrNull() ?: tags.maxByOrNull { it.lastRssi }
        return LiveScene(LiveKind.TRACKERS, listOfNotNull(
            "Tracker watch: " + if (watching) "on" else "off",
            "Bluetooth devices in range: ${near.size}",
            "Tracker tags in range: ${tags.size}" + kinds(tags),
            "Tags that seem to follow the person: ${following.size}" + kinds(following),
            main?.let { "The tag to look at first: ${TrackerWords.label(it.type)}, seen at ${it.distinctLocations} places" },
            main?.let { "Minutes watched for that tag: ${minutes(it.firstSeenMs, it.lastSeenMs)}" },
            main?.takeIf { it.inRange && it.lastRssi != 0 }?.let { "Its signal: ${it.lastRssi} dBm" },
            main?.takeIf { it.inRange && it.lastRssi != 0 }?.let { "Its signal is ${trend.add(it.mac, it.lastRssi, now)}" },
            "Location: " + if (location) "on" else "no fix, so following cannot be judged",
            "ShieldLark warns at ${BluetoothTracker.WARNING_LOCATION_COUNT} places over ${BluetoothTracker.WARNING_TIME_SPAN_MS / 60_000} minutes",
            spyApps?.let { "Spy app findings on this phone: $it" },
            locationApps?.let { "Other apps that can always see the location: $it" },
        ), risk = following.isNotEmpty() || spyRisk, busy = watching)
    }

    private fun kinds(d: List<BluetoothTracker.TrackedDevice>) = if (d.isEmpty()) "" else
        d.groupingBy { it.type }.eachCount().entries.sortedBy { it.key }.joinToString(prefix = " (", postfix = ")") { "${it.value} ${TrackerWords.label(it.key)}" }

    fun skimmer(scanning: Boolean, bluetooth: Boolean, magnet: Boolean, seen: Int, field: Float, indicators: List<SkimmerDetector.SkimmerIndicator>, risk: SkimmerDetector.RiskLevel): LiveScene {
        if (!scanning && indicators.isEmpty()) return LiveScene(LiveKind.SKIMMER, emptyList())
        val radio = indicators.filter { it.type == IndicatorType.BLUETOOTH_SKIMMER }
        return LiveScene(LiveKind.SKIMMER, listOfNotNull(
            "Bluetooth check: " + if (bluetooth) "listening" else "not running",
            "Bluetooth devices examined: $seen",
            "Radio modules of the kind skimmers use: ${radio.size}",
            radio.mapNotNull { it.signalStrength }.maxOrNull()?.let { "Strongest of them: $it dBm" },
            if (magnet) "Magnetic field: ${field.toInt()} microtesla" else "Magnet check: not running",
            if (magnet) "Magnet reading is " + (if (field >= SkimmerDetector.MAGNETIC_ANOMALY_THRESHOLD) "over" else "under") + " ShieldLark's limit of ${SkimmerDetector.MAGNETIC_ANOMALY_THRESHOLD.toInt()} microtesla" else null,
            "ShieldLark's risk level: ${risk.name.lowercase()}",
            "Limit: a magnet alone proves nothing, and many skimmers send no radio signal",
        ), risk = risk >= SkimmerDetector.RiskLevel.MEDIUM || radio.isNotEmpty(), busy = scanning)
    }

    fun network(scanning: Boolean, checked: Boolean, networks: Int, towers: Int, knownTowers: Int, notChecked: Int, threats: List<NetworkThreatDetector.NetworkThreat>): LiveScene {
        if (!scanning && !checked) return LiveScene(LiveKind.NETWORK, emptyList())
        fun n(vararg t: ThreatType) = threats.count { it.type in t && it.severity != ThreatSeverity.INFO }
        return LiveScene(LiveKind.NETWORK, listOfNotNull(
            "Check: " + if (scanning) "running now" else "finished",
            "Wi-Fi networks in range: $networks",
            "Cell towers in range: $towers",
            "Towers ShieldLark has learned: $knownTowers",
            "Warnings of a copied Wi-Fi network: ${n(ThreatType.EVIL_TWIN)}",
            "Warnings of a suspicious access point: ${n(ThreatType.ROGUE_AP)}",
            "Warnings of a tampered secure connection: ${n(ThreatType.SSL_STRIP)}",
            "Warnings of a fake cell tower: ${n(ThreatType.IMSI_CATCHER, ThreatType.ENCRYPTION_DOWNGRADE)}",
            "Critical warnings: ${threats.count { it.severity == ThreatSeverity.CRITICAL }}",
            if (notChecked > 0) "Checks that could not run: $notChecked" else null,
        ), risk = threats.any { it.severity != ThreatSeverity.INFO }, busy = scanning)
    }

    fun drones(listening: Boolean, drones: List<Drone>, now: Long, trend: SignalTrend, alerted: (Drone) -> Boolean): LiveScene {
        if (!listening && drones.isEmpty()) return LiveScene(LiveKind.DRONES, emptyList())
        val d = drones.minByOrNull { it.distanceM ?: Double.MAX_VALUE }
        return LiveScene(LiveKind.DRONES, listOfNotNull(
            "Listening: ${yes(listening)}",
            "Drones broadcasting nearby: ${drones.size}",
            d?.let { "Nearest: " + (it.distanceM?.let { m -> "${m.toInt()} meters away" } ?: "distance not known") },
            d?.let { "Type: ${RemoteId.uaTypeName(it.uaType)}" + RemoteId.statusName(it.status).let { s -> if (s.isBlank()) "" else ", ${s.lowercase()}" } },
            d?.heightM?.let { "Height: ${it.toInt()} meters above its start" },
            d?.speedMs?.let { "Speed: ${(it * 2.237).toInt()} miles per hour" },
            d?.takeIf { it.rssi != 0 }?.let { "Its signal is ${trend.add(it.key, it.rssi, now)}" },
            d?.nearSince?.let { "Minutes near you without a break: ${minutes(it, now)}" },
            d?.let { "Pilot's position received: ${yes(it.pilotLat != null)}" },
            "ShieldLark warns when one stays within ${DroneRules.NEAR_M.toInt()} meters for ${DroneRules.HOVER_MINUTES} minutes or returns on ${DroneRules.REPEAT_DAYS} days",
            "Limit: a drone with its broadcast switched off cannot be heard",
        ), risk = drones.any { alerted(it) || DroneRules.reason(it.nearSince, now, emptySet()) != null }, busy = listening)
    }

    /** [report]: the history numbers of Cell Guard Pro, or null on the free screen. */
    fun cell(watching: Boolean, live: CellGuard.Live?, findings: List<CgFinding>, now: Long, trend: SignalTrend, report: CellGuard.Report? = null): LiveScene {
        val recent = findings.filter { it.level != CgLevel.INFO && now - it.ts < RECENT_MS }
        val last = recent.maxByOrNull { it.ts }
        val connection = live?.takeIf { watching }
        val history = report?.takeIf { it.towers > 0 || it.genMinutes.isNotEmpty() }
        if (!watching && recent.isEmpty() && history == null) return LiveScene(LiveKind.CELL, emptyList())
        return LiveScene(LiveKind.CELL, listOfNotNull(
            "Cell Guard: " + if (watching) "watching" else "off",
            connection?.let { "Connection: ${generation(it.gen)}" },
            connection?.dbm?.let { "Cell signal: $it dBm" },
            connection?.dbm?.let { "The signal is ${trend.add(connection.cid, it, now)}" },
            connection?.takeIf { it.cid != null }?.let { "This tower: " + if (it.known) "seen before" else "new to ShieldLark" },
            "Alerts in the last hour: ${recent.count { it.level == CgLevel.ALERT }}",
            "Warnings in the last hour: ${recent.count { it.level == CgLevel.WARNING }}",
            last?.let { "Newest one: ${finding(it.kind)}" },
            last?.let { "Minutes ago: ${minutes(it.ts, now)}" },
            history?.let { "Last ${it.days} days: ${it.towers} towers, ${it.twoGEpisodes} times on 2G for ${it.twoGMinutes} minutes, ${it.alerts} alerts, ${it.warnings} warnings" },
            "ShieldLark warns after ${CellRules.DOWNGRADE_HOLD_MS / 1000} seconds on 2G while 4G or 5G is in reach",
            "Limit: Android does not show apps whether the connection is encrypted",
        ), risk = recent.isNotEmpty(), busy = watching)
    }

    private fun generation(g: String) = if (g in setOf("5G", "4G", "3G", "2G")) g else if (g == "No service") "no service" else "not known"
    private fun finding(k: CgKind) = when (k) {
        CgKind.TEST_NETWORK -> "a test network code that no carrier uses"; CgKind.DOWNGRADE_2G -> "the phone was forced down to 2G"
        CgKind.CLONED_TOWER -> "the same tower ID in two places"; CgKind.AREA_JUMP -> "the tower area changed while standing still"
        CgKind.STRONG_UNKNOWN -> "an unfamiliar tower with a very strong signal"
    }

    // ---- Apps and devices ----

    fun spyApps(scanning: Boolean, progress: Float, r: StalkerwareScanner.ScanResult?): LiveScene {
        if (r == null && !scanning) return LiveScene(LiveKind.SPY_APPS, emptyList())
        val t = r?.threats.orEmpty()
        return LiveScene(LiveKind.SPY_APPS, listOfNotNull(
            "Scan: " + if (scanning) "running now" else "finished",
            if (scanning) "Progress: ${(progress * 100).toInt()} percent" else null,
            r?.let { "Apps checked: ${it.totalAppsScanned}" },
            r?.let { "On the public list of spy apps: ${t.count { a -> a.category == "known_stalkerware" }}" },
            r?.let { "Known harmful: ${t.count { a -> a.category == "known_malware" }}" },
            r?.let { "Suspicious by what they can do: ${t.count { a -> a.category != "known_stalkerware" && a.category != "known_malware" }}" },
            r?.let { "Of these, hidden from the app list: ${t.count { a -> !a.hasLauncherIcon }}, can read the screen: ${t.count { a -> a.hasAccessibility }}, control the device: ${t.count { a -> a.isDeviceAdmin }}" },
            r?.let { "Family or monitoring apps that show themselves: ${it.monitoringApps.size}" },
            r?.let { "Phone is rooted: ${yes(it.rootDetected)}" },
            r?.let { "Other phone settings worth checking: ${it.integrityIssues.size}" },
            r?.takeIf { it.listDate.isEmpty() }?.let { "The list of spy app names could not be read, so names were not checked" },
        ), risk = t.any { it.threatLevel != ThreatLevel.SAFE }, busy = scanning)
    }

    fun allApps(busy: Boolean, progress: Pair<Int, Int>?, r: AppCheck.Report?, trusted: Set<String>): LiveScene {
        if (r == null && !busy) return LiveScene(LiveKind.SPY_APPS, emptyList())
        val harmful = r?.findings.orEmpty().filter { it.level == AppLevel.KNOWN_HARMFUL }
        val like = r?.findings.orEmpty().filter { it.level == AppLevel.BEHAVES_LIKE_HARMFUL && it.packageName !in trusted }
        return LiveScene(LiveKind.SPY_APPS, listOfNotNull(
            "Check of every app's file: " + if (busy) "running now" else "finished",
            progress?.takeIf { busy }?.let { "Progress: ${it.first} of ${it.second} apps" },
            r?.let { "Apps checked: ${it.checked}" },
            r?.let { "Apps that could not be read in full: ${it.unread}" },
            r?.let { "Known harmful: ${harmful.size}, of these spy apps: ${harmful.count { f -> f.spying }}" },
            r?.let { "Built like harmful apps: ${like.size}" },
            r?.let { "Of all these, not from an app store: ${(harmful + like).count { f -> !f.fromStore }}" },
            r?.let { "Other apps with notes, which are not warnings: ${it.findings.size - harmful.size - like.size}" },
            "Limit: apps that came with the phone are not checked",
        ), risk = harmful.isNotEmpty() || like.isNotEmpty(), busy = busy)
    }

    /** What the scan and the check of the found devices came to, in numbers. */
    data class Devices(val joined: Int = 0, val nearby: Int = 0, val severe: Int = 0, val issues: Int = 0, val oldFirmware: Int = 0,
                       val passwordReviews: Int = 0, val possibleSetups: Int = 0, val checked: Boolean = false, val advisories: Int = 0, val factoryListed: Int = 0)

    fun devices(scanning: Boolean, checking: Boolean, d: Devices?): LiveScene {
        if (d == null && !scanning) return LiveScene(LiveKind.DEVICES, emptyList())
        return LiveScene(LiveKind.DEVICES, listOfNotNull(
            "Scan: " + if (scanning) "running now" else "finished",
            d?.let { "Devices on this network: ${it.joined}" },
            d?.let { "Devices nearby that have not joined it: ${it.nearby}" },
            d?.let { "Check for known problems: " + if (checking) "running now" else if (it.checked) "done" else "not done" },
            d?.takeIf { it.checked || it.issues > 0 }?.let { "Items to review: ${it.issues}, serious: ${it.severe}" },
            d?.takeIf { it.checked }?.let { "Devices with an update waiting: ${it.oldFirmware}" },
            d?.takeIf { it.factoryListed > 0 }?.let { "Models documented with a factory password, current use unknown: ${it.factoryListed}" },
            d?.takeIf { it.checked || it.passwordReviews > 0 }?.let { "Additional devices with login hints: ${it.passwordReviews}" },
            d?.takeIf { it.checked || it.advisories > 0 }?.let { "Possible password advisory matches: ${it.advisories}" },
            d?.takeIf { it.checked && it.possibleSetups > 0 }?.let { "Nearby names suggesting setup mode, ownership unknown: ${it.possibleSetups}" },
            "ShieldLark never logs in. The current password and whether it changed are unknown.",
        ), risk = d != null && d.issues > 0, busy = scanning || checking)
    }

    // ---- All of Threat Radar ----

    /** The counts the radar itself shows, null for a part that has not been checked. */
    data class Radar(val scanning: Boolean, val watching: Boolean, val inRange: Int, val tags: Int, val trackers: Int?, val cameras: Int?,
                     val skimmers: Int?, val network: Int?, val apps: Int?)

    fun radar(r: Radar): LiveScene {
        val parts = listOf("tracker" to r.trackers, "hidden camera" to r.cameras, "card skimmer" to r.skimmers, "network" to r.network, "spy app" to r.apps)
        if (!r.scanning && !r.watching && parts.all { it.second == null }) return LiveScene(LiveKind.THREATS, emptyList())
        val open = parts.filter { it.second == null }.map { it.first }
        val total = parts.sumOf { it.second ?: 0 }
        return LiveScene(LiveKind.THREATS, listOfNotNull(
            "Full scan: " + if (r.scanning) "running now" else "not running",
            "Tracker watch: " + if (r.watching) "on" else "off",
            "Bluetooth devices in range: ${r.inRange}",
            "Tracker tags in range: ${r.tags}",
        ) + parts.mapNotNull { (name, n) -> n?.let { "ShieldLark's $name warnings: $it" } } + listOfNotNull(
            "Warnings in total: $total",
            if (open.isEmpty()) null else "Not checked yet: ${open.joinToString()}",
        ), risk = total > 0, busy = r.scanning || r.watching)
    }

    /** Cell Guard's alerts stay on its screen for 30 days; only those of the last hour are "now". */
    const val RECENT_MS = 60 * 60_000L
}
