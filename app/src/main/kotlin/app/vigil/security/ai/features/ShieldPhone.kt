package app.vigil.security.ai.features

import android.content.Context
import android.content.pm.PackageManager
import android.hardware.Sensor
import android.hardware.SensorManager
import android.hardware.usb.UsbManager
import android.provider.Settings
import app.vigil.security.ai.features.ShieldKit.count
import app.vigil.security.ai.features.ShieldKit.hand
import app.vigil.security.ai.features.ShieldKit.has
import app.vigil.security.ai.features.ShieldKit.last
import app.vigil.security.ai.features.ShieldKit.noPlan
import app.vigil.security.ai.features.ShieldKit.screenSwitch
import app.vigil.security.ai.features.ShieldKit.seen
import app.vigil.security.ai.features.ShieldKit.you
import app.vigil.security.core.EventKind
import app.vigil.security.core.Prefs
import app.vigil.security.core.Severity
import app.vigil.security.files.AppWatch
import app.vigil.security.files.DownloadWatcher
import app.vigil.security.files.FileScanner
import app.vigil.security.honeypot.DecoyFolder
import app.vigil.security.honeypot.HoneypotManager
import app.vigil.security.identity.BreachSeverity
import app.vigil.security.identity.DataBrokerRemoval
import app.vigil.security.identity.IdentityStore
import app.vigil.security.identity.IdentityType
import app.vigil.security.license.Licensing.Feature
import app.vigil.security.malware.AppCheck
import app.vigil.security.malware.AppCheckText
import app.vigil.security.malware.AppLevel
import app.vigil.security.motion.MotionPrefs
import app.vigil.security.motion.MotionWatchService
import app.vigil.security.privacy.PermissionAuditor
import app.vigil.security.radar.BluetoothTracker
import app.vigil.security.radar.StalkerwareScanner
import app.vigil.security.ransomware.RansomwareGuard
import app.vigil.security.vision.thermalInputs
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive

/** The phone itself: its apps, files, decoys, sensors, and the person's leaked data. */
internal object ShieldPhone {
    private val scan: FeatureLink = FeatureLink("scan", listOf("security scan", "scan hub"),
        facts = {
            val r = StalkerwareScanner.lastResult.value; val w = AppWatch.status.value
            listOfNotNull(
                last("Last app scan since ShieldLark started", r?.timestampMs ?: 0L, "No app scan has been run since ShieldLark started."),
                r?.let { count("Apps checked in that scan", it.totalAppsScanned) },
                last("Last quiet app check", w?.at ?: 0L, "The first quiet app check has not finished yet."),
                count("Tracker alerts", BluetoothTracker.alerts.value.size),
            )
        },
        actions = listOf(
            FeatureAction("spy", "Scan for spy apps", listOf("spyware scan", "spy app scan", "scan for spyware", "look for spy apps", "check for spy apps", "check for spyware", "stalkerware check", "check for stalkerware")) { ctx ->
                ShieldKit.spyScan(StalkerwareScanner.runFullScan(ctx), Prefs.trustedApps)
            },
            hand("full", "Full security scan", listOf("full phone scan", "complete scan", "full device scan"),
                "The full scan also looks at the Wi-Fi and cell networks around you and asks for the permissions it needs. Tap the scan button there.", "scan"),
        ))

    private fun sensor(ctx: Context, type: Int) = ctx.getSystemService(SensorManager::class.java)?.getDefaultSensor(type) != null

    private val sensorVision: FeatureLink = FeatureLink("sensor_vision",
        facts = { ctx ->
            val bridge = runCatching { ctx.getSystemService(UsbManager::class.java)?.deviceList?.values?.any { it.thermalInputs().isNotEmpty() } == true }.getOrDefault(false)
            listOf(
                Fact(if (ctx.packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)) "This phone has a camera for low light, motion and edges." else "This phone has no camera."),
                Fact(if (sensor(ctx, Sensor.TYPE_MAGNETIC_FIELD)) "This phone has a magnetic sensor." else "This phone has no magnetic sensor."),
                Fact(if (bridge) "A USB device that may be the thermal bridge is connected." else "No thermal bridge is connected. A heat map needs one."),
            )
        },
        actions = listOf(
            hand("camera", "Low-light camera", listOf("night vision", "night vision camera", "motion camera", "edge camera"), "Tap Start camera there, then choose what to bring out. The camera still needs some light.", "sensor_vision"),
            hand("magnet", "Magnetic field meter", listOf("magnetic meter", "metal detector", "measure the magnetic field"), "Open the Magnetic tab to see live readings. Move the phone away from metal first.", "sensor_vision"),
            hand("thermal", "Thermal viewer", listOf("thermal camera", "thermal vision", "heat map"), "Open the Thermal tab with the ShieldLark thermal bridge plugged in. The phone's own camera can't see heat.", "sensor_vision"),
        ))

    private val privacy: FeatureLink = FeatureLink("privacy", listOf("permission dashboard", "app privacy"),
        facts = { ctx ->
            val readers = Settings.Secure.getString(ctx.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES).orEmpty()
                .split(':').map { it.substringBefore('/') }.filter { it.isNotBlank() && it != ctx.packageName }.distinct()
            listOf(
                count("Other apps that can read your screen", readers.size),
                count("Apps guarded against fake screens", Prefs.sensitiveApps.size),
                count("Fake screen alerts in the last 7 days", seen(EventKind.OVERLAY, from = Severity.MEDIUM)),
                count("Apps you said you know", Prefs.trustedApps.size),
            )
        },
        switches = listOf(screenSwitch("overlay", "Overlay Guard", listOf("fake screen guard", "fake screen protection", "overlay protection", "overlay alerts"),
            Feature.OVERLAY_GUARD, "settings", { Prefs.overlayGuard }, { Prefs.overlayGuard = it }, orgKey = "overlayGuard")),
        actions = listOf(FeatureAction("audit", "Permission audit", listOf("audit app permissions", "app permission audit", "check permissions", "check what apps can see", "which apps can spy on me")) { ctx ->
            if (!has(Feature.PRIVACY)) noPlan(Feature.PRIVACY) else {
                val a = PermissionAuditor.audit(ctx)
                Outcome.Done("Apps checked: ${a.size}. With high-risk permissions: ${a.count { it.severity >= Severity.HIGH }}. Can read the screen: ${a.count { it.accessibility }}. " +
                    "Can show over other apps: ${a.count { it.overlay }}. Can read notifications: ${a.count { it.notifListener }}. The dashboard shows which ones.")
            }
        }))

    private val ransomware: FeatureLink = FeatureLink("ransomware", listOf("ransomware protection", "file guard"),
        facts = {
            listOf(
                Fact(if (DecoyFolder.live.value) "The decoy files are watched live while ShieldLark runs." else "The decoy files are not watched live now. They are checked each time ShieldLark starts."),
                count("Decoy files", HoneypotManager.DECOY_NAMES.size),
                count("Ransomware alerts in the last 7 days", seen(EventKind.RANSOMWARE, from = Severity.HIGH)),
            )
        },
        switches = listOf(FeatureSwitch("guard", "Ransomware Guard", listOf("ransomware watch", "ransomware protection", "ransomware monitoring"), { Prefs.ransomwareGuardEnabled && has(Feature.RANSOMWARE) }, { ctx ->
            if (!has(Feature.RANSOMWARE)) noPlan(Feature.RANSOMWARE) else { Prefs.ransomwareGuardEnabled = true; RansomwareGuard.start(ctx); Outcome.Done("Ransomware Guard is on. It watches ShieldLark's own decoy files in Downloads.") }
        })),
        actions = listOf(
            FeatureAction("decoys", "Check the decoy files", listOf("ransomware check", "check for ransomware", "check decoys", "check decoy files")) { ctx ->
                when {
                    !has(Feature.RANSOMWARE) -> noPlan(Feature.RANSOMWARE)
                    !Prefs.ransomwareGuardEnabled -> Outcome.Done("Ransomware Guard is off, so nothing is being watched.")
                    else -> {
                        val good = RansomwareGuard.intactDecoys(ctx); val total = HoneypotManager.DECOY_NAMES.size
                        val can = RansomwareGuard.appsWithAccess(ctx).size
                        if (good < total) you("Decoy files in place and unchanged: $good of $total. If you did not delete any, check that your photos and documents still open. You can make new decoys there.", "ransomware")
                        else Outcome.Done("Decoy files in place and unchanged: $good of $total. Apps that can change your files: $can.")
                    }
                }
            },
            hand("test", "Ransomware self-test", listOf("test ransomware guard", "ransomware test"), "The self-test scrambles two decoy files, raises a test alert and puts them back. Tap Run self-test there.", "ransomware", Feature.RANSOMWARE),
        ))

    private val honeypot: FeatureLink = FeatureLink("honeypot", listOf("digital decoys", "decoys", "decoy files"),
        facts = {
            listOf(
                count("Times an app read the decoy passwords, last 7 days", seen(EventKind.HONEYPOT, from = Severity.CRITICAL)),
                count("Times a decoy file was touched, last 7 days", seen(EventKind.HONEYPOT) - seen(EventKind.HONEYPOT, from = Severity.CRITICAL)),
                Fact("Decoys are an extra tripwire. No trip does not mean there is no spyware."),
            )
        },
        switches = listOf(FeatureSwitch("armed", "Honeypot armed", listOf("honeypot", "honeypot decoys", "digital decoys", "decoys"), { Prefs.honeypotEnabled && has(Feature.HONEYPOT) }, { ctx ->
            if (!has(Feature.HONEYPOT)) noPlan(Feature.HONEYPOT) else { Prefs.honeypotEnabled = true; HoneypotManager.startWatching(ctx); Outcome.Done("The honeypot is armed.") }
        })))

    private fun active() = IdentityStore.breaches.value.filter { !it.dismissed && !it.resolved }

    private val breach: FeatureLink = FeatureLink("breach", listOf("breach checks", "leak monitor", "data leak monitor"),
        facts = {
            val open = active()
            listOf(
                count("Email addresses watched", IdentityStore.identities.value.count { it.type == IdentityType.EMAIL }),
                count("Open breaches", open.size),
                count("Of those, with a password exposed", open.count { it.severity == BreachSeverity.CRITICAL }),
                last("Last full check", IdentityStore.lastFullScan.value, "No full check has finished yet."),
            )
        },
        actions = listOf(
            hand("check", "Check for breaches", listOf("breach check", "breach scan", "was i hacked", "check if my email was leaked", "check for data leaks"),
                "This looks up your email addresses on ShieldLark's server, so it needs your tap. Tap Check Now there.", "breach", Feature.BREACH_MONITOR),
            hand("add", "Watch an email address for breaches", listOf("monitor an email address", "add an email to breach monitor"), "Tap Add Identity there and type the address.", "breach", Feature.BREACH_MONITOR),
        ))

    /** Only about the list itself: which accounts match is never a fact here, because a fact can reach a brain outside the phone. */
    private val hacked: FeatureLink = FeatureLink("hacked_sites", listOf("hacked company list", "hacked company alerts"),
        facts = {
            val list = app.vigil.security.breachlist.BreachWatch.list.value
            listOf(
                if (list.present) count("Companies on the list", list.companies.size) else Fact("This phone has no list of hacked companies yet."),
                last("List made", list.issuedAt, "The list arrives with the knowledge updates."),
                Fact("No list knows every hack, so a login that is not on it is not proven safe."),
            )
        },
        actions = listOf(hand("compare", "Compare my logins with hacked companies", listOf("check my logins for hacks", "which passwords should i change", "was a company i use hacked"),
            "The vault has to be open for this, so it needs your tap.", "hacked_sites", Feature.VAULT)))

    private val identity: FeatureLink = FeatureLink("identity", listOf("identity monitor", "identity checks"),
        facts = {
            val b = DataBrokerRemoval.getStats(); val at = IdentityStore.lastFullScan.value
            listOfNotNull(
                Fact(if (at > 0) "Identity health: ${IdentityStore.healthScore()} out of 100" else "No scan has finished yet, so nothing is known about your exposure."),
                count("Open breaches", active().size),
                count("Passwords found in leaks at the last check", IdentityStore.passwordBreaches.value.count { it.breachCount > 0 }),
                Fact("Data brokers you opted out of: ${b.confirmed} of ${b.total}, waiting: ${b.requested + b.pending}"),
            )
        },
        actions = listOf(
            hand("scan", "Identity scan", listOf("scan my identity", "check my identity", "identity check"),
                "This looks up your email addresses and the first characters of password fingerprints online, so it needs your tap. Unlock the vault if you want passwords included, then tap Scan now.", "identity", Feature.IDENTITY),
            hand("brokers", "Data broker opt-outs", listOf("remove me from data brokers", "data broker removal", "opt out of data brokers"),
                "Open Data Broker Removal under Scan. Search by name or address, then confirm your listing.", "brokers"),
        ))

    private val look: FeatureLink = FeatureLink("look", listOf("camera check"),
        facts = { ctx ->
            listOf(
                Fact(if (ShieldKit.allowed(ctx, android.Manifest.permission.CAMERA)) "The camera is allowed for ShieldLark." else "The camera is not allowed for ShieldLark yet. It asks when you take a picture."),
                Fact(if (app.vigil.security.ai.AiScamCheck.available(ctx)) "ShieldLark's AI also reads the words it finds in a picture." else "Only ShieldLark's rules check the words in a picture. No AI can read them right now."),
            )
        },
        actions = listOf(hand("look", "Check something with the camera", listOf("check a letter", "check a sign", "check a qr code", "scan a qr code", "scan a letter", "scan a bill", "check a bill"),
            "Take a picture of the letter, sign, code or bill there, or pick one you already have.", "look")))

    private val safeShare: FeatureLink = FeatureLink("safe_share", listOf("photo cleaner"),
        facts = { listOf(Fact("Works on this phone only. Nothing found in a photo or PDF is kept.")) },
        actions = listOf(hand("clean", "Make a safe copy of a photo or PDF", listOf("clean a photo", "clean a pdf", "clean a photo before sharing", "black out a photo", "black out a pdf"),
            "Choose the photo or PDF there. ShieldLark shows what it found, and you decide what is covered before the copy is made.", "safe_share")))

    private val motion: FeatureLink = FeatureLink("motion", listOf("motion watch"),
        facts = { ctx ->
            val s = MotionWatchService.state.value
            listOfNotNull(
                Fact(when { s.snatch && s.fall -> "Watching for a snatch and a fall now."; s.snatch -> "Watching for a snatch now."; s.fall -> "Watching for a fall now."; else -> "Nothing is being watched right now." }),
                if ((MotionPrefs.snatch(ctx) && !s.snatch) || (MotionPrefs.fall(ctx) && !s.fall)) Fact("A switch is on but its watch is not running. Close and open ShieldLark.") else null,
                if (MotionPrefs.fall(ctx)) MotionWatchService.fallProblem(ctx)?.let { Fact(it) } else null,
                count("SOS contacts a fall alert would text", Prefs.sosContacts.size),
            )
        },
        switches = listOf(
            FeatureSwitch("snatch", "Snatch lock", listOf("snatch protection", "grab lock", "snatch detection"), { MotionPrefs.snatch(it) && MotionWatchService.state.value.snatch }, { ctx ->
                when {
                    !MotionWatchService.hasAccelerometer(ctx) || !MotionWatchService.hasGyroscope(ctx) -> Outcome.Cannot("This phone lacks a motion sensor this needs, so snatch lock can't work here.")
                    !ShieldKit.canPost(ctx) -> you("ShieldLark needs to be allowed to show notifications for this. Turn Snatch lock on there and tap Allow.", "motion")
                    else -> {
                        MotionPrefs.setSnatch(ctx, true); MotionWatchService.sync(ctx)
                        if (ShieldKit.settle { MotionWatchService.state.value.snatch }) Outcome.Done("Snatch lock is on.")
                        else you("Snatch lock is switched on but not running yet. Open the screen to start it.", "motion")
                    }
                }
            }),
            FeatureSwitch("fall", "Fall alert", listOf("fall detection", "fall alerts", "fall protection", "fall detector"), { MotionPrefs.fall(it) && MotionWatchService.state.value.fall }, { ctx ->
                if (!MotionWatchService.hasAccelerometer(ctx)) Outcome.Cannot("This phone has no motion sensor, so fall alert can't work here.")
                else MotionWatchService.fallProblem(ctx)?.let { you(it, "motion") }
                    ?: you("Fall alert texts your SOS contacts by itself when you don't answer. Read that and turn it on there yourself.", "motion")
            }),
        ))

    /** Counts only. A listed spy app is never named or counted out loud; see [ShieldKit.spyScan]. */
    private fun appFacts(ctx: Context): List<Fact> {
        val r = AppCheck.report.value
        return listOfNotNull(
            last("Last check of all apps", AppCheck.lastFull(ctx), "The apps have not all been checked yet."),
            r?.let { count("Apps checked", it.checked) },
            r?.let { count("Apps to look at", it.findings.count { f -> serious(f) && !f.spying }) },
            if (r?.findings?.any { it.spying } == true) Fact("There is something for you to read here when you have a private moment.") else null,
            r?.let { Fact("The rules are dated ${it.listDate}.") },
        )
    }
    private fun serious(f: AppCheck.Finding) = f.level == AppLevel.KNOWN_HARMFUL || (f.level == AppLevel.BEHAVES_LIKE_HARMFUL && f.packageName !in Prefs.trustedApps)

    internal fun allApps(r: AppCheck.Report, trusted: Set<String>): Outcome {
        if (r.findings.any { it.spying }) return you(ShieldKit.PRIVATE, "app_check")
        val harmful = r.findings.count { it.level == AppLevel.KNOWN_HARMFUL }
        val behaves = r.findings.count { it.level == AppLevel.BEHAVES_LIKE_HARMFUL && it.packageName !in trusted }
        val text = AppCheckText.summary(r.checked, r.unread, harmful, behaves)
        return if (harmful + behaves > 0) you("$text Open the list to see which.", "app_check") else Outcome.Done("$text ${AppCheckText.LIMITS}")
    }

    private val appCheck: FeatureLink = FeatureLink("app_check", listOf("app checks", "app scanner", "app scan"),
        facts = ::appFacts,
        actions = listOf(FeatureAction("all", "Check visible apps", listOf("scan all apps", "scan apps", "check apps", "scan installed apps", "check for harmful apps", "check for bad apps", "check for malware", "malware check")) { ctx ->
            if (!has(Feature.FILE_SCAN)) noPlan(Feature.FILE_SCAN) else {
                val job = currentCoroutineContext()
                val r = AppCheck.all(ctx) { !job.isActive }
                job.ensureActive()   // stopped by the person: that is not a missing rules file
                if (r == null) Outcome.Cannot("ShieldLark could not read its rules for checking apps, so nothing was checked. Update or reinstall ShieldLark.")
                else allApps(r, Prefs.trustedApps)
            }
        }))

    private val fileScan: FeatureLink = FeatureLink("filescan", listOf("file checks", "document scanner", "download scanner"),
        facts = {
            val s = AppWatch.status.value; val recent = DownloadWatcher.recent.value
            listOfNotNull(
                count("Files checked since ShieldLark started", recent.size),
                count("Of those, needing your attention", recent.count { it.level != FileScanner.Level.CLEAN }),
                last("Last check of apps from outside a store", s?.at ?: 0L, "The first check of apps from outside a store has not finished yet."),
                s?.takeIf { it.at > 0 }?.let { count("Apps from outside a store", it.fingerprinted + it.unread) },
                if (!DownloadWatcher.supported()) Fact("This version of ShieldLark can't watch your downloads by itself. Share a file to ShieldLark to check it.") else null,
            )
        },
        switches = listOf(
            FeatureSwitch("downloads", "Check downloads automatically", listOf("download checks", "download scanning", "download watch", "automatic download checks"),
                { Prefs.fileWatch && has(Feature.FILE_SCAN) && DownloadWatcher.supported() && DownloadWatcher.hasAccess() }, { ctx ->
                    when {
                        !has(Feature.FILE_SCAN) -> noPlan(Feature.FILE_SCAN)
                        !DownloadWatcher.supported() -> Outcome.Cannot("This version of ShieldLark can't watch your downloads by itself. Share a file to ShieldLark to check it.", "filescan")
                        !DownloadWatcher.hasAccess() -> you("ShieldLark needs Android's All files access to read new downloads. Tap Allow file access there.", "filescan")
                        else -> { Prefs.fileWatch = true; DownloadWatcher.start(ctx); Outcome.Done("New downloads are now checked as they finish saving.") }
                    }
                }),
            FeatureSwitch("server", "Check outside apps with ShieldLark's server", listOf("server app check", "online app check", "app fingerprint check"), { AppWatch.onlineLookup(it) && has(Feature.FILE_SCAN) }, {
                if (!has(Feature.FILE_SCAN)) noPlan(Feature.FILE_SCAN)
                else you("This sends the fingerprints of apps from outside a store to ShieldLark's server, which can show which apps are on this phone. Read that and turn it on there yourself.", "filescan")
            }),
        ),
        actions = listOf(
            hand("file", "Check a file", listOf("scan a file", "scan a document", "check a document", "check a pdf", "check an apk", "scan a download"),
                "Tap Choose a file to scan. From another app you can also share the file to ShieldLark.", "filescan", Feature.FILE_SCAN),
            hand("folders", "Scan my downloads", listOf("scan downloads", "check downloads", "scan the download folder"),
                "This compares the fingerprint of each file with ShieldLark's server, so it needs your tap. Tap Scan my downloads now there.", "filescan", Feature.FILE_SCAN),
        ))

    val all: List<FeatureLink> = listOf(scan, sensorVision, privacy, ransomware, honeypot, breach, hacked, identity, look, safeShare, motion, appCheck, fileScan)
}
