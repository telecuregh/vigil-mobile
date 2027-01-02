package app.vigil.security.ai.features

import android.Manifest
import android.content.Context
import app.vigil.security.ai.PersonalAi
import app.vigil.security.ai.features.Life.outside
import app.vigil.security.ai.features.Life.say
import app.vigil.security.core.ForegroundStart
import app.vigil.security.core.Prefs
import app.vigil.security.core.RadarPermissions
import app.vigil.security.edition.Edition
import app.vigil.security.i18n.raw
import app.vigil.security.iot.DiscoveredDevice
import app.vigil.security.iot.IotDiscovery
import app.vigil.security.license.Licensing
import app.vigil.security.license.Licensing.Feature
import app.vigil.security.radar.BluetoothTracker
import app.vigil.security.radar.CellGuard
import app.vigil.security.radar.CellGuardService
import app.vigil.security.radar.CgLevel
import app.vigil.security.radar.DroneWatch
import app.vigil.security.radar.NetworkThreatDetector
import app.vigil.security.radar.SkimmerDetector
import app.vigil.security.radar.StalkerwareScanner
import app.vigil.security.radar.TrackerWatchService
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import java.io.File

/** Checks of the air around the phone: networks, trackers, drones, cell towers and smart devices. */
internal object LifeRadar {
    private const val DAY = 86_400_000L
    private const val ON_SCREEN = "Android lets this start only while ShieldLark is on screen. Open it and turn it on here."
    /** Where Vigil asks for the radar permissions: Threat Radar when the plan has it. */
    private fun radarRoute(own: String) = if (Licensing.has(Feature.THREAT_RADAR)) "threat_radar" else own

    private val radar = FeatureLink("threat_radar", listOf("radar", "network check"),
        facts = Life.facts(Feature.THREAT_RADAR) {
            NetworkThreatDetector.lastScanMs.value.let { at ->
                if (at == 0L) say("The network has not been checked since ShieldLark started.")
                else { say("Network last checked: ${PersonalAi.time(at)}"); say("Problems found on the network: ${NetworkThreatDetector.threats.value.size}") }
            }
            say("Cell towers learned so far: ${NetworkThreatDetector.knownTowerCount()}")
            StalkerwareScanner.lastResult.value?.let { say("Apps checked for spyware: ${it.totalAppsScanned} · Findings: ${it.threats.size}") }
            SkimmerDetector.reports.value.takeIf { it.isNotEmpty() }?.let { say("Card skimmer warnings saved: ${it.size}") }
        },
        actions = listOf(
            FeatureAction("network", "Check my network", listOf("network scan", "check this network", "scan my network", "check this wifi", "check my wifi", "scan this wifi", "is this wifi safe", "check for fake wifi")) { ctx ->
                when {
                    !Licensing.has(Feature.THREAT_RADAR) -> Life.noPlan(Feature.THREAT_RADAR)
                    !Life.granted(ctx, Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.READ_PHONE_STATE) ->
                        Outcome.NeedsYou("Android shows nearby networks and cell towers only with the Location and Phone permissions. Allow them here first.", "threat_radar")
                    else -> { val found = NetworkThreatDetector.scanNow(ctx); Outcome.Done(network(found.map { it.type }, NetworkThreatDetector.notes.value)) }
                }
            },
            FeatureAction("skimmer", "Check for card skimmers", listOf("skimmer check", "skimmer scan", "scan for skimmers", "scan for card skimmers", "check this atm", "check this card reader")) { ctx ->
                if (!Licensing.has(Feature.THREAT_RADAR)) Life.noPlan(Feature.THREAT_RADAR)
                else if (RadarPermissions.missing(ctx).isNotEmpty()) Outcome.NeedsYou("This check listens for Bluetooth. Allow the permissions it needs here first.", "threat_radar")
                else skimmers(ctx)
            }))

    internal fun network(found: List<NetworkThreatDetector.ThreatType>, notes: List<String>): String {
        fun n(vararg t: NetworkThreatDetector.ThreatType) = found.count { it in t }
        return if (found.isEmpty()) Life.lines(if (notes.isEmpty()) "No fake Wi-Fi, fake cell tower or tampered connection was found. That is not proof that this network is safe." else "Nothing was found, but not everything could be checked.", *notes.take(3).toTypedArray())
        else Life.lines("Problems found on the network: ${found.size}",
            n(NetworkThreatDetector.ThreatType.EVIL_TWIN, NetworkThreatDetector.ThreatType.ROGUE_AP).let { if (it > 0) "Suspicious Wi-Fi networks: $it" else null },
            n(NetworkThreatDetector.ThreatType.SSL_STRIP).let { if (it > 0) "Tampered secure connections: $it" else null },
            n(NetworkThreatDetector.ThreatType.IMSI_CATCHER, NetworkThreatDetector.ThreatType.ENCRYPTION_DOWNGRADE).let { if (it > 0) "Suspicious cell towers: $it" else null },
            "Open Threat Radar, Network, for the details.", *notes.take(3).toTypedArray())
    }

    private suspend fun skimmers(ctx: Context): Outcome {
        val mine = !SkimmerDetector.scanning.value
        if (mine) Life.onMain { SkimmerDetector.startScan(ctx) }
        try {
            if (!SkimmerDetector.scanning.value) return Outcome.Cannot("The check could not start. Turn on Bluetooth and try again.", "threat_radar")
            // Most skimmers that can be heard are heard within a minute, half of them within seconds. Ends early on a find.
            val from = System.currentTimeMillis()
            while (System.currentTimeMillis() - from < 40_000 && SkimmerDetector.scanning.value && SkimmerDetector.riskLevel.value < SkimmerDetector.RiskLevel.MEDIUM) delay(1_000)
            val radio = SkimmerDetector.bluetoothActive.value
            return Outcome.Done(Life.lines(when (SkimmerDetector.riskLevel.value) {
                SkimmerDetector.RiskLevel.CLEAR -> "No sign of a card skimmer right now. That is not proof. Still pull on the card slot and cover the keypad."
                SkimmerDetector.RiskLevel.LOW -> "The magnetic field here is unusual. Card readers and phone cases cause that too. Look closely before you use this card reader."
                else -> "A Bluetooth radio that fits a card skimmer is near. That is not proof, but do not use this card reader. Open Threat Radar to find where it is strongest."
            }, "Bluetooth devices heard: ${SkimmerDetector.devicesSeen.value}", if (radio) null else "Bluetooth is off or not allowed, so only the magnetic field was checked."))
        } finally { if (mine) Life.onMain { SkimmerDetector.stopScan(ctx) } }
    }

    // ── Smart devices ────────────────────────────────────────────────

    /** The assistant keeps only totals. The separate encrypted home history is opt-in. */
    @Volatile private var iotLast: Triple<Long, Int, Int>? = null
    private val iot = FeatureLink("iot", listOf("smart home scanner", "smart devices", "smart device scanner", "devices on my network", "iot passwords", "smart device passwords", "factory passwords", "factory password", "default credentials", "default password", "default passwords"),
        facts = Life.facts(Feature.IOT_SCANNER) { ctx ->
            iotLast?.let { (at, net, near) -> say("Last device scan by the assistant: ${PersonalAi.time(at)}"); say("Devices on your network: $net"); say("Other devices nearby: $near") }
                ?: say("The assistant has no device count for this session.")
            val watch = app.vigil.security.iot.HomeGuardian.status.value
            when {
                watch.error -> say("Home Guardian could not open its history.")
                !watch.loaded -> say("Home Guardian status is unavailable.")
                watch.home == null -> say("Home Guardian is off.")
                else -> {
                    if (app.vigil.security.identity.PrivacyActivity.paused.value) say("Optional home checks are paused.")
                    say("Saved device profiles: ${watch.home.devices.size}. Home changes to review: ${watch.home.pending}.")
                    val devices = watch.home.devices
                    val review = devices.count { it.passwordSignal.risk != null || it.factoryListed }
                    val documented = devices.count { it.factoryListed }
                    if (documented > 0) say("Models supplied with a factory password according to the maker: $documented.")
                    val factory = devices.count { it.passwordNote?.choice == app.vigil.security.iot.PasswordChoice.FACTORY }
                    say("Saved password warnings: $review. Profiles you marked as using factory settings: $factory.")
                    say("ShieldLark never logs in. Current device passwords are unverified.")
                    if (watch.home.lastLook != 0L) say("Last home service check: ${PersonalAi.time(watch.home.lastLook)}")
                    say("A service can belong to an existing device. The scan cannot confirm a break-in.")
                }
            }
            if (RadarPermissions.missingForHome(ctx).isNotEmpty()) say("Some permissions this scan needs are missing, so it would not see everything.")
        },
        actions = listOf(FeatureAction("scan", "Scan my smart devices", listOf("smart home scan", "smart device scan", "iot scan", "scan for smart devices", "scan my smart home", "check my smart devices", "check my smart home", "what is on my network", "scan the devices on my network")) { ctx ->
            when {
                !Licensing.has(Feature.IOT_SCANNER) -> Life.noPlan(Feature.IOT_SCANNER)
                RadarPermissions.missingForHome(ctx).isNotEmpty() -> Outcome.NeedsYou("This scan needs a few permissions. Open IoT scan and tap Scan now to allow them.", "iot")
                else -> try {
                    val found = IotDiscovery.scan(ctx)
                    iotLast = Triple(System.currentTimeMillis(), found.count { it.onNetwork }, found.count { !it.onNetwork })
                    Outcome.Done(devices(found, IotDiscovery.lastScanNotes))
                } catch (e: CancellationException) { throw e } catch (_: Exception) { Outcome.Cannot("The scan did not finish. Nothing was confirmed.", "iot") }
            }
        }))
    internal fun devices(found: List<DiscoveredDevice>, notes: List<String>) = Life.lines("Devices on your network: ${found.count { it.onNetwork }}", "Other devices nearby: ${found.count { !it.onNetwork }}",
        // A note with an error from Android in it says nothing to a person.
        *notes.filter { "failed" !in it }.take(3).toTypedArray(),
        "They were only counted. For firmware and factory password warnings, open IoT scan and tap Scan now. That asks ShieldLark's server.")

    // ── Trackers ─────────────────────────────────────────────────────

    private fun following() = BluetoothTracker.devices.value.count { !it.dismissed && it.alertLevel >= BluetoothTracker.AlertLevel.WARNING }
    private fun tagsNear() = BluetoothTracker.devices.value.count { !it.dismissed && it.inRange && BluetoothTracker.isTag(it.type) }

    private val followed = FeatureLink("followed", listOf("trackers", "tracker check", "hidden trackers", "airtag check"),
        facts = Life.facts {
            say(if (BluetoothTracker.monitoring.value) "ShieldLark is watching for tracker tags now." else "ShieldLark is not watching for tracker tags now.")
            say("Trackers that seem to follow you: ${following()}")
            if (BluetoothTracker.monitoring.value) say("Tracker tags near you now: ${tagsNear()}")
            if (BluetoothTracker.lastScanResultMs.value > 0) say("Last heard a Bluetooth device: ${PersonalAi.time(BluetoothTracker.lastScanResultMs.value)}")
            StalkerwareScanner.lastResult.value?.let { say("Spy app check, last run: ${PersonalAi.time(it.timestampMs)}") }
        },
        switches = listOf(FeatureSwitch("watch", "Tracker watch", listOf("tracker monitoring", "tracker detection", "watching for trackers", "tracker alerts", "airtag alerts", "airtag detection"),
            { (Prefs.trackerWatch && BluetoothTracker.monitoring.value) || Life.starting("trackers") },
            { ctx ->
                if (!BluetoothTracker.hasScanPermission(ctx) || !Life.granted(ctx, Manifest.permission.ACCESS_FINE_LOCATION))
                    Outcome.NeedsYou("Tracker watch needs the Location and Nearby devices permissions. Allow them for ShieldLark first.", radarRoute("followed"))
                else if (!ForegroundStart.locationAllowed(ctx)) Outcome.NeedsYou(ON_SCREEN, "followed")
                else Life.service("trackers", { BluetoothTracker.monitoring.value }, { TrackerWatchService.start(ctx) }, "Tracker watch is on. You will only hear from ShieldLark if a tracker follows you.",
                    { Outcome.NeedsYou("Tracker watch could not start. Check that Bluetooth is on, then try here.", "followed") })
            })),
        actions = listOf(FeatureAction("scan", "Scan for trackers", listOf("tracker scan", "check for trackers", "look for trackers", "bluetooth tracker scan", "scan for airtags", "check for airtags", "find trackers near me")) { ctx ->
            if (!BluetoothTracker.hasScanPermission(ctx)) Outcome.NeedsYou("A tracker scan needs the Nearby devices permission. Allow it for ShieldLark first.", radarRoute("followed")) else trackers(ctx)
        }))

    private suspend fun trackers(ctx: Context): Outcome {
        val mine = !BluetoothTracker.monitoring.value
        if (mine && !Life.onMain { BluetoothTracker.startMonitoring(ctx) }) return Outcome.Cannot("The tracker scan could not start. Turn on Bluetooth and try again.", "followed")
        val from = System.currentTimeMillis()
        try {
            delay(if (mine) 10_000 else 4_000)
            return Outcome.Done(tracked(following(), tagsNear(), BluetoothTracker.lastScanResultMs.value >= from, Prefs.trackerWatch))
        } finally { if (mine && !Prefs.trackerWatch) Life.onMain { BluetoothTracker.stopMonitoring() } }
    }
    internal fun tracked(following: Int, near: Int, heard: Boolean, watching: Boolean) = Life.lines(
        if (following > 0) "A tracker seems to be following you. Open Tracker checks to find it." else "No tracker is known to follow you.",
        "Tracker tags near you now: $near",
        if (heard) null else "No Bluetooth device answered during this scan, so it may have missed one.",
        if (watching) null else "One scan cannot tell whether a tag moves with you. Turn on tracker watch for that.")

    private val trackerMap = FeatureLink("tracker_map", listOf("map of trackers", "device map", "live tracker map"),
        facts = Life.facts(Feature.THREAT_RADAR) { ctx ->
            val all = BluetoothTracker.devices.value.filter { !it.dismissed }
            say("Tracker tags on record: ${all.count { BluetoothTracker.isTag(it.type) }}")
            say("Devices heard at more than one place: ${all.count { it.distinctLocations > 1 }}")
            if (!Life.granted(ctx, Manifest.permission.ACCESS_FINE_LOCATION)) say("Location is not allowed for ShieldLark, so nothing can be put on the map.")
        })

    private val map = FeatureLink("map", listOf("offline map", "map", "aerial map"),
        facts = Life.facts { ctx ->
            val bytes = File(ctx.filesDir, "osmdroid/tiles").listFiles().orEmpty().sumOf { it.length() }
            say("Map pictures kept on this phone, in MB: ${bytes / 1_048_576}")
            say(if (Life.granted(ctx, Manifest.permission.ACCESS_FINE_LOCATION)) "The map can show where you are." else "Location is not allowed for ShieldLark, so the map cannot show where you are.")
            say("Saved areas work without a signal. Aerial pictures are detailed only in the United States.")
        })

    private val drones = FeatureLink("drone_watch", listOf("drones", "drone detector"),
        facts = Life.facts(Feature.THREAT_RADAR) {
            say(if (DroneWatch.scanning.value) "ShieldLark is listening for drones now." else "ShieldLark is not listening for drones now.")
            say("Drones heard near you: ${DroneWatch.drones.value.size}")
            say(if (Prefs.trackerWatch) "Tracker watch is on, and it also listens for drones in the background." else "In the background, drones are heard only while tracker watch is on.")
        },
        actions = listOf(FeatureAction("listen", "Listen for drones", listOf("scan for drones", "drone scan", "check for drones", "look for drones", "is there a drone near me", "drone check")) { ctx ->
            when {
                !Licensing.has(Feature.THREAT_RADAR) -> Life.noPlan(Feature.THREAT_RADAR)
                RadarPermissions.missing(ctx).isNotEmpty() -> Outcome.NeedsYou("Listening for drones needs a few permissions. Tap Listen for drones here to allow them.", "drone_watch")
                else -> listenForDrones(ctx)
            }
        }))
    private suspend fun listenForDrones(ctx: Context): Outcome {
        val mine = !DroneWatch.scanning.value
        if (mine && !Life.onMain { DroneWatch.start(ctx) }) return Outcome.Cannot("ShieldLark could not listen for drones. Turn on Bluetooth and try again.", "drone_watch")
        try { delay(17_000) } finally { if (mine) Life.onMain { DroneWatch.stop(ctx) } }
        return Outcome.Done(DroneWatch.drones.value.size.let { if (it == 0) "No drone is broadcasting near you. A drone with its ID switched off cannot be heard." else Life.lines("Drones broadcasting near you: $it", "Open Drone Watch and listen there to see where they and their pilots are.") })
    }

    // ── Cell towers ──────────────────────────────────────────────────

    private val cell = FeatureLink("cell_guard", listOf("fake tower guard", "cell towers", "stingray guard"),
        facts = Life.facts { ctx ->
            CellGuard.init(ctx)
            say(if (CellGuard.running.value) "ShieldLark is watching your cell connection now." else "ShieldLark is not watching your cell connection now.")
            CellGuard.live.value?.let { l -> outside("Connected now: ${raw(listOfNotNull(l.gen, l.operator?.takeIf { it.isNotBlank() }).joinToString())}") }
            val recent = CellGuard.findings.value.filter { it.level != CgLevel.INFO && System.currentTimeMillis() - it.ts < 30 * DAY }
            say("Alerts and warnings in the last 30 days: ${recent.size}")
            recent.maxOfOrNull { it.ts }?.let { say("Newest cell warning: ${PersonalAi.time(it)}") }
            if (Edition.FULL && Prefs.cellGuard && !CellGuard.hasBackgroundLocation(ctx)) say("Allow location all the time for ShieldLark, so it keeps watching with the screen off.")
        },
        switches = listOf(FeatureSwitch("watch", "Watch my cell connection", listOf("cell guard", "cell tower watch", "fake tower alerts", "fake cell tower alerts", "stingray detection", "2g alerts"),
            { CellGuard.running.value || Life.starting("cell") },
            { ctx ->
                if (!CellGuard.hasPermissions(ctx)) Outcome.NeedsYou("Cell Guard needs the Location and Phone permissions to read your cell connection. Allow them here first.", "cell_guard")
                else if (!ForegroundStart.locationAllowed(ctx)) Outcome.NeedsYou(ON_SCREEN, "cell_guard")
                else Life.service("cell", { CellGuard.running.value }, { CellGuardService.start(ctx) }, "Cell Guard is on. It watches for fake towers and forced 2G.",
                    { Outcome.NeedsYou("Cell Guard could not start. This phone may have no cellular radio.", "cell_guard") })
            })))

    internal fun travel(r: CellGuard.Report): List<String> = listOf("Cell towers used: ${r.towers}", "Times on 2G: ${r.twoGEpisodes} · Minutes on 2G: ${r.twoGMinutes}", "Cell alerts: ${r.alerts} · Cell warnings: ${r.warnings}")
    private val cellPro = FeatureLink("cell_guard_pro", listOf("cell guard history", "cell travel history"),
        facts = Life.facts(Feature.CELL_GUARD_PRO) { ctx ->
            CellGuard.init(ctx)
            val r = CellGuard.report(7)
            if (r.towers == 0 && r.genMinutes.isEmpty()) say("Nothing recorded in the last 7 days. Cell Guard records only while it is on.") else {
                say("These numbers are for the last 7 days.")
                travel(r).forEach { say(it) }
                if (r.networks.isNotEmpty()) r.networks.take(5).joinToString { raw(it) }.let { outside("Networks: $it") }
            }
        },
        actions = listOf(FeatureAction("report", "Cell travel report", listOf("travel report", "cell report", "cell tower report", "check my cell history")) { ctx ->
            if (!Licensing.has(Feature.CELL_GUARD_PRO)) Life.noPlan(Feature.CELL_GUARD_PRO) else {
                CellGuard.init(ctx)
                val r = CellGuard.report(30)
                if (r.towers == 0 && r.genMinutes.isEmpty()) Outcome.Done("Nothing recorded in the last 30 days. Cell Guard records only while it is on.")
                else Outcome.Done(Life.lines("These numbers are for the last 30 days.", *travel(r).toTypedArray(), "Networks seen: ${r.networks.size} · Countries seen: ${r.countries.size}", "Open Cell Guard Pro to share an evidence report."))
            }
        }))

    val all: List<FeatureLink> = listOf(radar, iot, followed, map, trackerMap, drones, cell, cellPro)
}
