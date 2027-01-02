package app.vigil.security

import android.app.Instrumentation
import android.content.Intent
import android.net.ConnectivityManager
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.provider.Settings
import android.view.accessibility.AccessibilityNodeInfo
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Surface
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.navigation.compose.rememberNavController
import app.vigil.security.browser.SecureBrowserScreen
import app.vigil.security.email.EmailScanner
import app.vigil.security.files.FileScanner
import app.vigil.security.iot.*
import app.vigil.security.license.Licensing
import app.vigil.security.ml.ScamAnalyzer
import app.vigil.security.ui.MainActivity
import app.vigil.security.ui.screens.*
import app.vigil.security.ui.theme.VigilTheme
import org.json.JSONArray
import java.security.MessageDigest

/** Component tests only. Run on a disposable, offline, unlicensed emulator.
 * No change to licensing, no user accounts, no phone or messaging privileges. */
internal fun Instrumentation.checkOfflinePhone(suite: String, log: Bundle) {
    val ctx = targetContext
    check(ctx.packageName.endsWith(".debug") && Build.HARDWARE.startsWith("ranchu"))
    check(Settings.Global.getInt(ctx.contentResolver, Settings.Global.AIRPLANE_MODE_ON) == 1)
    check(ctx.getSystemService(ConnectivityManager::class.java)?.activeNetwork == null)
    check(!Licensing.paid)
    if (suite in setOf("archives", "messages", "documents")) {
        val dir = ctx.cacheDir.resolve("phone-qa")
        if (suite != "messages") {
            val pdfs = (0..18).map { dir.resolve("$it.pdf") }
            fun digest(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
            val hashes = pdfs.map { check(it.length() in 1..10_000_000); digest(it.readBytes()) }
            check(digest(hashes.sorted().joinToString("\n").toByteArray()) == "bb9cfe13a96c7b073586c2f1ec545adf8857497d86ca974999d270ef4258553f")
            val pdf = pdfs.mapIndexed { index, file ->
                val start = SystemClock.elapsedRealtime()
                sendStatus(1, Bundle().apply { putInt("pdfStarted", index) })
                val result = FileScanner.scanBytes(ctx, "reference.pdf", file.readBytes())
                check("PDF" in result.type)
                sendStatus(1, Bundle().apply {
                    putString("pdfFinished", "$index ${result.level} ${SystemClock.elapsedRealtime()-start}ms")
                })
                result.level
            }.groupingBy { it }.eachCount()
            log.putString("referencePDF", pdf.toString())
        }
        if (suite == "documents") return
        for ((group,count) in listOf("ham" to 60, "phishing" to 60, "mail" to 40)) {
            val input = JSONArray(dir.resolve("$group.json").readText())
            check(input.length() == count)
            val scores = (0 until count).map {
                if (it % 10 == 0) sendStatus(1, Bundle().apply { putString("batch", "$group $it") })
                val body = input.getString(it)
                if (group == "mail") EmailScanner.scanRaw(ctx, "", "", body).severity
                else ScamAnalyzer.analyze(ctx, body, stranger = true).also { result ->
                    if (result.isScam != (group == "phishing")) {
                        log.putString("mismatch_${group}_$it", "${result.severity} ${result.proofIds} ${result.verdictStage}")
                    }
                }.severity
            }.groupingBy { it }.eachCount()
            log.putString(group, scores.toString())
        }
        return
    }
    val before = app.vigil.security.core.Prefs.onboarded
    val screen = startActivitySync(Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) as MainActivity
    try {
        val robot = PhoneRobot(this, screen)
        if (suite == "components") {
            check(kotlinx.coroutines.runBlocking { HomeRadio.current(ctx) == null && HomeGuardian.session(ctx) == null })
            check(!HomeGuardian.status.value.error && HomeGuardian.status.value.home == null)
            log.putString("homeOffline","No active Wi-Fi or enrolled home")
            val views = listOf("iot","email","callerid","vault_hub","vault","vault_manager","hacked_sites",
                "breach","identity","privacy","applock","behavioral","baseline","subscriptions","knowledge",
                "assistant","filescan","receipt","deepfake_shield","scam_intel","app_check","ransomware","honeypot",
                "browser","vpn","cell_guard_pro","drone_watch","tracker_map","threat_radar","family","family_location",
                "caregiver","driving","parental","remotehelp")
            for (name in views) {
                android.util.Log.i("VigilQA","Component $name")
                robot.show(name)
                robot.record(name)
                log.putString("component_$name","rendered")
            }
        } else when (suite) {
            "payments" -> {
                robot.show("receipt")
                robot.waitFor("Check payment text", 16000)
                val field = robot.nodes().first { it.isEditable }
                check(field.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, Bundle().apply {
                    putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE,
                        "MoMo: You have received GHS 450. Please refund me to this number.")
                }))
                waitForIdleSync()
                Thread.sleep(450)
                robot.tap("Check payment text")
                robot.waitFor("SUSPICIOUS", 25000)
                robot.waitFor("Payment unconfirmed. Check the transaction in your own account.", 10000)
                check(robot.nodes().none { robot.label(it) == "NO TAMPERING FOUND" })
                robot.select("History")
                robot.waitFor("SUSPICIOUS", 14000)
                check(robot.nodes().none { robot.label(it).contains("GHS 450") })
                log.putString("payments", "Pasted mobile money warning, independent verification advice and history passed")
            }
            "homePanels" -> robot.checkHomePanels(log)
            "setup" -> checkFeatureSetup(robot, screen, log)
            "plans" -> checkPlanScreens(robot, screen, log)
            "iotReview" -> checkPasswordReview(robot,screen,log)
            "subscriptions" -> checkSubscriptionFlows(robot, log)
            "brokers" -> checkBrokerFlows(robot, screen, log)
            "trafficPreview" -> previewTraffic(robot, screen)
            "liveTraffic", "trafficTimer" -> checkTraffic(robot, log, suite == "trafficTimer")
            "usCaller" -> checkUsCaller(robot,screen,log)
            "tabs" -> robot.tabs(log)
            "tracker" -> {
                check(!app.vigil.security.radar.BluetoothTracker.hasScanPermission(ctx))
                val wanted = app.vigil.security.core.Prefs.trackerWatch
                robot.show("followed")
                robot.waitFor("Tracker detection is off")
                robot.waitFor("No spy apps found in the apps checked.", 30000)
                check(robot.nodes().none { robot.label(it).contains("No electronic tracking") })
                check(app.vigil.security.core.Prefs.trackerWatch == wanted)
                log.putString("tracker", "disabled after app scan")
            }
            "interactions" -> {
                val paused = app.vigil.security.identity.PrivacyActivity.paused.value
                try {
                    robot.interactions(log)
                } finally {
                    if (paused != app.vigil.security.identity.PrivacyActivity.paused.value)
                        app.vigil.security.identity.PrivacyActivity.pause(ctx, paused)
                }
            }
            else -> error("Unknown suite")
        }
        check(!Licensing.paid)
    } finally {
        runOnMainSync { screen.finish() }
        app.vigil.security.core.Prefs.onboarded = before
    }
}

/** Only the test process can host these individual Compose views. All in-view guards stay intact. */
internal class PhoneRobot(val runner: Instrumentation, private val screen: MainActivity, hostComponents: Boolean = true) {
    private val ctx get() = runner.targetContext
    private var page by mutableStateOf("")
    init {
        if (hostComponents) runner.runOnMainSync {
            screen.setContent { VigilTheme { Surface(Modifier.fillMaxSize()) {
                key(page) {
                    val nav = rememberNavController()
                    when (page) {
                        "panel-warning", "panel-voice", "panel-network" -> HomePanelFixture(page)
                        "plans" -> PlanScreen(onClose = {}, onHome = {})
                        "plan-gate" -> Paywall(Licensing.Feature.FILE_SCAN)
                        "iot" -> IotScreen()
                        "iotReview" -> PasswordReviewFixture()
                        "iotGuides" -> SetupGuideFixture()
                        "setup_email", "setup_calls", "setup_caller", "setup_links", "setup_sos", "setup_home", "setup_files", "setup_network" ->
                            SetupContent(FeatureSetup.entries.first { it.route == page }, remember { mutableStateOf<Intent?>(null) })
                        "links" -> LinksScreen(remember { mutableStateOf<Intent?>(null) })
                        "screening" -> ScreeningScreen()
                        "sos" -> SosScreen()
                        "email" -> EmailScreen(remember { mutableStateOf<Intent?>(null) })
                        "callerid" -> CallerIdScreen()
                        "vault_hub","vault","vault_manager","hacked_sites" -> VaultScreen(hacked = page == "hacked_sites")
                        "breach" -> BreachMonitorScreen()
                        "identity" -> IdentityProtectionScreen()
                        "brokers" -> BrokerFixturePage()
                        "brokersOffline" -> BrokerRemovalScreen {}
                        "brokersReminder" -> BrokerRemovalScreen(startInTracker = true) {}
                        "trafficPreview" -> TrafficPreview()
                        "live_traffic" -> LiveTrafficScreen({}, {})
                        "ad_privacy" -> AppNoticeScreen(startAds = true) {}
                        "privacy" -> PrivacyScreen()
                        "applock" -> AppLockScreen(nav)
                        "behavioral" -> BehavioralAuthScreen(onBack = {})
                        "baseline" -> app.vigil.security.baseline.BaselineScreen(onBack = {})
                        "subscriptions" -> app.vigil.security.money.MoneyScreen(onBack = {})
                        "knowledge" -> app.vigil.security.knowledge.KnowledgeScreen(onBack = {})
                        "assistant" -> AiAssistantScreen()
                        "filescan" -> FileScanScreen()
                        "receipt" -> ReceiptVerifierScreen()
                        "deepfake_shield" -> DeepfakeShieldScreen()
                        "scam_intel" -> ScamIntelScreen()
                        "app_check" -> app.vigil.security.malware.AppCheckScreen(onBack = {})
                        "ransomware" -> RansomwareScreen()
                        "honeypot" -> HoneypotScreen()
                        "browser" -> SecureBrowserScreen()
                        "vpn" -> VpnScreen()
                        "cell_guard_pro" -> Column(Modifier.verticalScroll(rememberScrollState())) { CellGuardProSection() }
                        "drone_watch" -> DroneWatchScreen()
                        "tracker_map" -> TrackerMapScreen()
                        "threat_radar" -> ThreatRadarScreen(onBack = {})
                        "family" -> FamilyScreen()
                        "family_location" -> FamilyLocationScreen()
                        "caregiver" -> CaregiverScreen()
                        "driving" -> DrivingScreen()
                        "parental" -> ParentalControlScreen()
                        "remotehelp" -> RemoteHelpScreen()
                        "privacy_activity" -> PrivacyActivityScreen({}, { page = "live_traffic" })
                        "followed" -> FollowedCheckScreen()
                    }
                }
            } } }
        }
    }

    fun show(name: String) {
        runner.runOnMainSync { page = "" }
        runner.waitForIdleSync()
        Thread.sleep(90)
        runner.runOnMainSync { page = name }
        runner.waitForIdleSync()
        Thread.sleep(440)
    }

    fun nodes(): List<AccessibilityNodeInfo> {
        if (Build.VERSION.SDK_INT >= 33) runner.uiAutomation.clearCache()
        val root = runner.uiAutomation.rootInActiveWindow ?: return emptyList()
        if (root.packageName != ctx.packageName) return emptyList()
        val list = ArrayList<AccessibilityNodeInfo>()
        fun visit(n: AccessibilityNodeInfo?) {
            if (n == null || list.size > 600) return
            list += n
            for (i in 0 until n.childCount) visit(n.getChild(i))
        }
        visit(root)
        return list
    }

    fun label(n: AccessibilityNodeInfo) = (n.text ?: n.contentDescription)?.toString().orEmpty()
    fun waitFor(label: String, ms: Long = 7500): AccessibilityNodeInfo {
        val end = SystemClock.elapsedRealtime() + ms
        do {
            nodes().firstOrNull { label(it) == label }?.let { return it }
            Thread.sleep(180)
        } while (SystemClock.elapsedRealtime() < end)
        error("Missing control on $page: $label")
    }
    fun tap(label: String) {
        val control = generateSequence(waitFor(label)) { it.parent }.first { it.isClickable && it.isEnabled }
        check(control.performAction(AccessibilityNodeInfo.ACTION_CLICK)) { "Cannot press $label" }
        runner.waitForIdleSync()
        Thread.sleep(350)
    }
    fun select(label: String) {
        // A selected Compose tab has no click action, and the accessibility
        // tree may briefly describe the preceding tab after a change.
        fun selected() = nodes().filter { label(it) == label }.any { node ->
            generateSequence(node) { it.parent }.any { it.isSelected }
        }
        waitFor(label)
        if (selected()) return
        Thread.sleep(250)
        if (!selected()) tap(label)
        repeat(16) {
            if (selected()) return
            Thread.sleep(150)
        }
        error("Tab was not selected: $page $label")
    }
    fun record(name: String) {
        val end = SystemClock.elapsedRealtime()+17000
        do {
            // Permission dialogs can close between frames. A global Back can hit the
            // resumed activity and quietly close the entire test host.
            if (Build.VERSION.SDK_INT >= 33) runner.uiAutomation.clearCache()
            val window = runner.uiAutomation.rootInActiveWindow
            val pkg = window?.packageName?.toString()
            if (window != null && (pkg == "com.google.android.permissioncontroller" || pkg == "com.android.permissioncontroller")) {
                val deny = window.findAccessibilityNodeInfosByViewId("$pkg:id/permission_deny_button") +
                    window.findAccessibilityNodeInfosByText("Don’t allow") +
                    window.findAccessibilityNodeInfosByText("Don't allow")
                deny.firstOrNull { it.packageName == pkg && it.isVisibleToUser && it.isEnabled && it.isClickable &&
                    (it.viewIdResourceName == "$pkg:id/permission_deny_button" ||
                        label(it).replace('’', '\'').equals("Don't allow", ignoreCase = true)) }
                    ?.performAction(AccessibilityNodeInfo.ACTION_CLICK)
                Thread.sleep(350)
                continue
            }
            val values = nodes().filterNot { it.isPassword || it.isEditable }.map(::label).filter { it.isNotBlank() }
            val headingMatches = name != "family" || values.any { it == "Family & location" || it == "Family" }
            if (values.isNotEmpty() && headingMatches) {
                ctx.cacheDir.resolve("ui-$name.json").writeText(JSONArray(values).toString())
                return
            }
            Thread.sleep(200)
        } while (SystemClock.elapsedRealtime()<end)
        val foreground = runner.uiAutomation.rootInActiveWindow?.packageName
        error("No expected controls for $name (foreground=$foreground, finishing=${screen.isFinishing}, destroyed=${screen.isDestroyed})")
    }
}

private fun PhoneRobot.tabs(log: Bundle) {
    val sections = mapOf(
        "identity" to listOf("Overview", "Breaches", "Passwords", "Data Brokers"),
        "receipt" to listOf("Check", "History", "Providers", "Settings"),
        "subscriptions" to listOf("Overview", "Review", "Mailing lists", "Settings"),
        "scam_intel" to listOf("Dashboard", "Detections", "Learn", "Settings"),
        "deepfake_shield" to listOf("Dashboard", "Video", "Voice", "Images", "Liveness"),
        "family_location" to listOf("Map", "Family", "Zones", "Activity"),
        "parental" to listOf("Dashboard", "Limits", "Schedule", "Content", "Apps", "Safety")
    )
    val failures = mutableListOf<String>()
    sections.forEach { (route, tabs) ->
        try {
            show(route)
            if (route == "parental") tap("Skip for now")
            Thread.sleep(450)
            for ((index, label) in tabs.withIndex()) {
                select(label)
                record("tab-$route-$index")
                log.putString("tab_${route}_$index", label)
            }
        } catch (ex: Exception) {
            failures.add("$route ${ex.message}".take(130))
        }
    }
    check(failures.isEmpty()) { failures.joinToString() }
}

private fun PhoneRobot.interactions(log: Bundle) {
    show("iot")
    waitFor("Set up Home Wi-Fi")
    tap("History")
    waitFor("Save your Wi-Fi to start a private history.")
    tap("IoT scan")
    waitFor("Scan now")
    tap("Overview")
    tap("Open IoT scanner")
    waitFor("Scan now")
    log.putString("homeTabs","overview, history, scan and scanner shortcut")
    show("privacy_activity")
    waitFor("Pause optional checks")
    tap("Pause optional checks")
    waitFor("Resume optional checks")
    show("setup_home")
    val save = waitFor("Choose current Wi-Fi")
    check(!generateSequence(save) { it.parent }.first { it.isClickable }.isEnabled)
    show("privacy_activity")
    tap("Resume optional checks")
    waitFor("Pause optional checks")
    show("setup_home")
    check(generateSequence(waitFor("Choose current Wi-Fi")) { it.parent }.first { it.isClickable }.isEnabled)
    log.putString("privacyPause","blocks and restores home setup")
}
