package app.vigil.security.ui

import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.launch
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.animation.EnterTransition
import androidx.compose.animation.ExitTransition
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.layout.*
import androidx.compose.ui.Alignment
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import androidx.navigation.NavHostController
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import app.vigil.security.browser.SecureBrowserScreen
import app.vigil.security.core.Prefs
import app.vigil.security.edition.Edition
import app.vigil.security.edition.EditionRules
import app.vigil.security.license.Licensing
import app.vigil.security.overlay.OverlayGuard
import app.vigil.security.ui.screens.*
import app.vigil.security.ui.theme.VigilTheme
import app.vigil.security.vault.VaultStore

/** Single-activity app. Also the entry point for shared text/.eml (email scanner) and http(s) links (link checker). */
class MainActivity : FragmentActivity() {
    internal var sensitiveScreen = true
    internal val capture = CaptureWindow(this)
    private val detectiveShare = mutableStateOf<Intent?>(null)
    private val pendingIntent = mutableStateOf<Intent?>(null)
    private val startRoute = mutableStateOf<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        runCatching { app.vigil.security.behavioral.BehavioralCollector.attach(this) }
        VaultStore.init(this)
        OverlayGuard.harden(this) { sensitiveScreen }
        if (android.os.Build.VERSION.SDK_INT >= 33) setRecentsScreenshotEnabled(false)
        consume(intent)
        val report = app.vigil.security.core.CrashReporter
        if (report.crashLoop(this)) report.showPlain(this) { showScreens() } else showScreens()
    }

    private fun showScreens() {
        setContent {
            // Status and navigation bar icons follow the theme picked in Settings, not only the phone's own setting.
            val dark = app.vigil.security.ui.theme.isVigilDark()
            LaunchedEffect(dark) {
                val t = android.graphics.Color.TRANSPARENT
                val style = if (dark) androidx.activity.SystemBarStyle.dark(t) else androidx.activity.SystemBarStyle.light(t, t)
                enableEdgeToEdge(statusBarStyle = style, navigationBarStyle = style)
            }
            VigilTheme { Root(pendingIntent, startRoute, detectiveShare = detectiveShare); app.vigil.security.core.CrashReportDialog(); app.vigil.security.motion.FallCountdownOverlay() }
        }
    }

    override fun onNewIntent(intent: Intent) { super.onNewIntent(intent); setIntent(intent); consume(intent) }

    /** Any app can send Vigil an intent, so a badly formed one is recorded and ignored. */

    private fun consume(i: Intent?) {
        i ?: return
        app.vigil.security.core.CrashReporter.guard("MainActivity.consume") { route(i) }
    }

    private fun route(i: Intent) {
        when {
            i.action == Intent.ACTION_VIEW && i.data?.scheme == "vigil" -> {
                val uri = i.data!!
                when (uri.host) {
                    "enroll" -> {
                        val code = uri.getQueryParameter("code") ?: ""
                        val url = uri.getQueryParameter("url") ?: ""
                        if (code.isNotBlank() && EditionRules.keepsEnrollCode(Edition.FULL)) { Prefs.pendingEnrollCode = code; Prefs.pendingEnrollUrl = url }
                        startRoute.value = "org"
                    }
                    "family" -> {
                        if (uri.path?.startsWith("/join") == true) {
                            val token = uri.getQueryParameter("token") ?: ""
                            val url = uri.getQueryParameter("url") ?: ""
                            if (token.isNotBlank()) {
                                Prefs.pendingFamilyToken = token
                                if (url.isNotBlank()) Prefs.pendingEnrollUrl = url
                            }
                        }
                        startRoute.value = "family"
                    }
                }
            }
            // OAuth2 redirect for email sign-in (Microsoft): must reach the email screen, not the link checker
            i.action == Intent.ACTION_VIEW && i.data?.scheme == "app.vigil.security" && (i.data?.host == "oauth2callback" || i.data?.path == "/oauth2callback") -> { pendingIntent.value = i; startRoute.value = FeatureSetup.EMAIL.route }
            i.action == Intent.ACTION_VIEW && (i.data?.scheme == "http" || i.data?.scheme == "https") -> { pendingIntent.value = i; startRoute.value = "links" }
            i.action == Intent.ACTION_SEND || i.action == Intent.ACTION_PROCESS_TEXT -> {
                val forDetective = i.action == Intent.ACTION_PROCESS_TEXT || i.type?.startsWith("image/") == true ||
                    (i.type == "text/plain" && !i.hasExtra(Intent.EXTRA_STREAM) && !i.hasExtra(Intent.EXTRA_SUBJECT))
                if (forDetective) detectiveShare.value = i else pendingIntent.value = i
                startRoute.value = if (forDetective) "detective" else "email"
            }
            i.action == Intent.ACTION_ASSIST -> { app.vigil.security.voice.AppOpens.asked = true; startRoute.value = "home" }
            i.hasExtra("route") -> startRoute.value = i.getStringExtra("route")
        }
    }

    override fun onResume() {
        super.onResume()
        app.vigil.security.license.StorePlans.resume(this)
        app.vigil.security.voice.AppOpens.watch(this)
        runCatching { app.vigil.security.behavioral.BehavioralCollector.activate(this) }
        runCatching { app.vigil.security.update.UpdateManager.onAppResumed(this) }
        runCatching { app.vigil.security.update.UpdateManager.checkIfDue(this) }
        runCatching { app.vigil.security.baseline.Baseline.checkSoon(this, app.vigil.security.baseline.Trigger.APP_OPENED) }
        runCatching { app.vigil.security.guardian.Guardian.onAppOpened(this) }
        lifecycleScope.launch(kotlinx.coroutines.Dispatchers.IO) {
            app.vigil.security.iot.HomeGuardian.check(applicationContext, appOpened = true)
        }
        // Drive detection resumes here (Vigil is on screen, so Android allows the location service to start).
        if (Prefs.driveDetection && !app.vigil.security.driving.DriveMonitorService.running.value)
            runCatching { app.vigil.security.driving.DriveMonitorService.start(this) }
        if (Prefs.trackerWatch && !app.vigil.security.radar.BluetoothTracker.monitoring.value)
            runCatching { app.vigil.security.radar.TrackerWatchService.start(this) }
        if (Prefs.cellGuard && !app.vigil.security.radar.CellGuard.running.value)
            runCatching { app.vigil.security.radar.CellGuardService.start(this) }
        // With Vigil on screen Android lets motion watch add location, so a fall text can carry it.
        app.vigil.security.motion.MotionWatchService.sync(this)
        // A microphone service may only start while Vigil is on screen.
        if (app.vigil.security.edition.Edition.FULL) runCatching { app.vigil.security.voice.BackgroundListening.resumeIfWanted(this) }
        lifecycleScope.launch(kotlinx.coroutines.Dispatchers.IO) { runCatching { app.vigil.security.ai.LocalLlm.fetchDefault(applicationContext) } }
        lifecycleScope.launch(kotlinx.coroutines.Dispatchers.IO) {
            app.vigil.security.agent.Outbox.onAppOpened(applicationContext)
            app.vigil.security.core.CrashReporter.guard("SimWatch.open") { app.vigil.security.guardian.SimWatch.look(applicationContext) }
        }
        // Is Vigil VPN offered right now? (An admin can switch it off; it's then hidden everywhere in the app.)
        lifecycleScope.launch { app.vigil.security.enterprise.EnterpriseClient.refreshServices() }
    }

    override fun onPause() {
        super.onPause()
        runCatching { app.vigil.security.behavioral.BehavioralCollector.deactivate() }
        if (VaultStore.unlocked.value) VaultStore.touch()
    }
}

/* ── Bottom navigation destinations ────────────────────────────────── */

data class Dest(val route: String, val label: String, val icon: ImageVector, val selectedIcon: ImageVector)

val DESTS = listOf(
    Dest("home", "Home", Icons.Outlined.Home, Icons.Filled.Home),
    Dest("scan", "Scan", Icons.Outlined.CropFree, Icons.Filled.CropFree),
    Dest("assistant", "Ask AI", Icons.Outlined.AutoAwesome, Icons.Filled.AutoAwesome),
    Dest("cases", "Cases", Icons.Outlined.Notifications, Icons.Filled.Notifications),
    Dest("protect", "Protect", Icons.Outlined.Shield, Icons.Filled.Shield),
)

private val bottomRoutes = DESTS.map { it.route }.toSet()

/** A tool can be opened from several tabs. Respect the actual parent before guessing from its name. */
private fun bottomSelection(current: String?, parent: String?): String = when {
    current == null -> "home"
    current in bottomRoutes -> current
    parent != null && parent in bottomRoutes && parent != "home" -> parent
    current in setOf("more", "license", "settings", "updates") || FeatureSetup.entries.any { it.route == current } -> "home"
    current in setOf("log", "changed_ratings", "proof", "incidents", "detective", "evidence") -> "cases"
    current in setOf("links", "filescan", "app_check", "look", "safe_share", "receipt", "deepfake_shield",
        "brokers", "broker_tracker", "privacy_activity", "app_notices") -> "scan"
    else -> "protect"
}

private fun NavHostController.openBottomTab(route: String) {
    // Read the controller at tap time. During a fast switch the last composition can be one tap behind.
    val from = currentDestination?.route ?: return
    if (from == route) {
        currentBackStackEntry?.closeFeatureGroup()
        return
    }
    val parent = previousBackStackEntry?.destination?.route
    if (route != "home" && parent == route) {
        previousBackStackEntry?.closeFeatureGroup()
        popBackStack()
        return
    }
    // Only save a standalone tab. Restoring [Scan, tool] for a tap on Scan reopens the tool.
    val saveTab = parent == "home" && from in bottomRoutes
    if (route == "home") {
        popBackStack("home", inclusive = false, saveState = saveTab)
        return
    }
    navigate(route) {
        popUpTo("home") { saveState = saveTab }
        launchSingleTop = true
        restoreState = true
    }
}

/* ── Root composable ───────────────────────────────────────────────── */

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun Root(pending: MutableState<Intent?>, startRoute: MutableState<String?>, nav: NavHostController = rememberNavController(), detectiveShare: MutableState<Intent?> = remember { mutableStateOf(null) }) {
    val back by nav.currentBackStackEntryAsState()
    val current = back?.destination?.route

    var onboarded by remember { mutableStateOf(Prefs.onboarded) }
    MirrorPolicy(nav, onboarding = !onboarded, current = current)
    val hostActivity = androidx.compose.ui.platform.LocalContext.current as? MainActivity
    androidx.compose.runtime.SideEffect {
        hostActivity?.sensitiveScreen = !onboarded || app.vigil.security.overlay.ObscuredGesture.sensitive(current)
    }

    // Deep links / notification taps. The NavHost only exists once onboarding is finished, so keep the
    // request pending until then, and never navigate to a route that is not registered (that would crash).
    LaunchedEffect(startRoute.value, onboarded) {
        val wanted = startRoute.value ?: return@LaunchedEffect
        // "proof/123": the screen is always the same, the number says which alert.
        if (wanted == "proof" || wanted.startsWith("proof/")) app.vigil.security.ui.screens.ProofFocus.id.value = wanted.substringAfter('/', "").toLongOrNull()
        app.vigil.security.vault.docs.ReminderTap.from(wanted)   // "vault/<id>": the document a reminder is about
        val r = EditionRules.destination(wanted.substringBefore('/'), Edition.FULL)
        if (!onboarded) return@LaunchedEffect
        // Give the NavHost a moment to install its graph (first frame after a cold start / finishing onboarding)
        var tries = 0
        while (!nav.isRouteRegistered(r) && tries < 20) { kotlinx.coroutines.delay(50); tries++ }
        startRoute.value = null
        // Replacing the active destination would discard the share just consumed by its screen.
        if (r !in setOf("detective", "email", FeatureSetup.EMAIL.route) || nav.currentDestination?.route != r) nav.go(r)
    }

    // Buttons inside alert details ("Open Threat Radar"...) ask for a screen through EventNav.
    val navReq = EventNav.request.value
    LaunchedEffect(navReq) { if (navReq != null) { EventNav.request.value = null; startRoute.value = navReq } }

    if (!onboarded) {
        // The navigation scaffold is absent during setup. Paint the selected theme over
        // the splash window and keep the welcome controls clear of the system bars.
        Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background,
            contentColor = MaterialTheme.colorScheme.onBackground) {
            Box(Modifier.safeDrawingPadding()) {
                OnboardingScreen { Prefs.onboarded = true; onboarded = true }
            }
        }
        return
    }

    Scaffold(
        bottomBar = {
            if (!WindowInsets.isImeVisible) NavigationBar(
                containerColor = MaterialTheme.colorScheme.surface,
                tonalElevation = 0.dp,
            ) {
                val useShortLabels = androidx.compose.ui.platform.LocalDensity.current.fontScale >= 1.65f
                val selectedRoute = remember(back) {
                    bottomSelection(current, nav.previousBackStackEntry?.destination?.route)
                }
                // Material's default space between items is outside both hit targets. One row divides
                // the full usable width into five adjacent buttons while the bar handles system insets.
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    DESTS.forEach { d ->
                        val selected = d.route == selectedRoute
                        NavigationBarItem(
                            selected = selected,
                            onClick = { nav.openBottomTab(d.route) },
                            icon = {
                                Icon(
                                    if (selected) d.selectedIcon else d.icon,
                                    contentDescription = if (useShortLabels) d.label else null,
                                    modifier = Modifier.size(24.dp),
                                )
                            },
                            label = if (useShortLabels) null else { {
                                Text(
                                    d.label,
                                    fontSize = 12.sp,
                                    fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
                                    maxLines = 2,
                                    textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                                )
                            } },
                            colors = NavigationBarItemDefaults.colors(
                                selectedIconColor = MaterialTheme.colorScheme.primary,
                                selectedTextColor = MaterialTheme.colorScheme.primary,
                                indicatorColor = MaterialTheme.colorScheme.primaryContainer,
                                unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
                                unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant,
                            ),
                        )
                    }
                }
            }
        },
    ) { pad ->
        // Consume system insets once. Keep map, camera and live sensor canvases full width.
        val immersive = current in setOf("map", "tracker_map", "look", "sensor_vision", "browser", "drone_watch", "threat_radar", "assistant")
        val frame = Modifier.padding(pad).consumeWindowInsets(pad).imePadding().fillMaxSize()
            .wrapContentWidth(Alignment.CenterHorizontally)
            .then(if (immersive) Modifier else Modifier.widthIn(max = 840.dp))
            .fillMaxWidth()
        NavHost(
            nav, startDestination = "home", modifier = frame,
            enterTransition = { if (targetState.destination.route in bottomRoutes) EnterTransition.None else fadeIn() },
            exitTransition = { if (targetState.destination.route in bottomRoutes) ExitTransition.None else fadeOut() },
        ) {

            /* ── Core tab destinations ─────────────────────────────── */
            composable("cases") { CasesHub(nav) }
            composable("home")     { HomeScreen(nav) }
            composable("protect")  { ProtectHubScreen(nav) }
            composable("scan")     { ScanHubScreen(nav) }
            composable("sensor_vision") { VisionScreen() }
            composable("vault_hub") { Gated(Licensing.Feature.VAULT) { VaultScreen() } }
            composable("more")     { SettingsGate { MoreScreen(nav) } }

            /* ── Original features ─────────────────────────────────── */
            composable("screening")  { ScreeningScreen() }
            composable("callerid")   { Gated(Licensing.Feature.CALLER_ID) { CallerIdScreen() } }
            composable("remotehelp") { Gated(Licensing.Feature.REMOTE_HELP) { RemoteHelpScreen() } }
            // Not in the Google Play edition (EditionRules). The second test, inside the braces, is needed: Compose keeps such blocks in one
            // shared class, so without it the screen's code would stay in the Play file although nothing opens it.
            if (Edition.FULL) composable("caregiver")  { Gated(Licensing.Feature.CAREGIVER) { if (Edition.FULL) CaregiverScreen() } }
            composable("driving")    { Gated(Licensing.Feature.DRIVE_SAFETY) { DrivingScreen() } }
            composable("links")      { LinksScreen(pending) }
            composable("email")      { Gated(Licensing.Feature.EMAIL) { EmailScreen(pending) } }
            composable("deepfake")   { Gated(Licensing.Feature.DEEPFAKE) { DeepfakeScreen() } }
            composable("vault")      { Gated(Licensing.Feature.VAULT) { VaultScreen() } }
            composable("privacy")    { Gated(Licensing.Feature.PRIVACY) { PrivacyScreen() } }
            composable("honeypot")   { Gated(Licensing.Feature.HONEYPOT) { HoneypotScreen() } }
            composable("settings")   { SettingsGate { SettingsScreen(nav) } }
            for (area in FeatureSetup.entries) composable(area.route) {
                SetupDestination(area, pending) { nav.popBackStack() }
            }
            composable("crash_reports") { app.vigil.security.core.CrashReportScreen() }
            if (Edition.FULL) composable("updates")    { if (Edition.FULL) UpdatesScreen() }
            composable("log")        { LogScreen() }
            composable("changed_ratings") { LogScreen(changes = true) }
            composable("train")      { app.vigil.security.ui.screens.TrainScreen() }
            composable("license")    { PlanScreen(onClose = { nav.popBackStack() }, onHome = { nav.openBottomTab("home") }) }
            if (Edition.FULL) composable("org")        { if (Edition.FULL) OrganizationScreen() }
            composable("applock")    { Gated(Licensing.Feature.APP_LOCK) { SettingsGate { AppLockScreen(nav) } } }
            composable("ransomware") { Gated(Licensing.Feature.RANSOMWARE) { RansomwareScreen() } }
            composable("sos")        { SosScreen() }
            composable("browser")    { Gated(Licensing.Feature.SECURE_BROWSER) { SecureBrowserScreen() } }
            composable("assistant") {
                if (app.vigil.security.ai.AiLab.enabled) AiAssistantScreen()
                else Gated(Licensing.Feature.AI_ASSISTANT) { AiAssistantScreen() }
            }
            composable("hacked_sites") { Gated(Licensing.Feature.VAULT) { VaultScreen(hacked = true) } }
            composable("breach")     { Gated(Licensing.Feature.BREACH_MONITOR) { BreachMonitorScreen() } }
            composable("iot")        { Gated(Licensing.Feature.IOT_SCANNER) { IotScreen() } }

            /* ── v2 features ───────────────────────────────────────── */
            if (Edition.FULL) composable("family_location") { Gated(Licensing.Feature.FAMILY_LOCATION) { if (Edition.FULL) FamilyLocationScreen() } }
            if (!Edition.FULL) composable(EditionRules.ROUTE) { app.vigil.security.edition.EditionScreen() }
            composable("family")          { Gated(Licensing.Feature.FAMILY_LOCATION) { FamilyScreen() } }
            composable("brokers") { BrokerRemovalScreen { nav.popBackStack() } }
            composable("broker_tracker") { BrokerRemovalScreen(startInTracker = true) { nav.popBackStack() } }
            composable("privacy_activity") { PrivacyActivityScreen({ nav.popBackStack() }, { nav.go("live_traffic") }) }
            composable("live_traffic") { LiveTrafficScreen({ nav.popBackStack() }, { nav.go(it) }) }
            composable("app_notices") { AppNoticeScreen { nav.popBackStack() } }
            composable("ad_privacy") { AppNoticeScreen(startAds = true) { nav.popBackStack() } }
            composable("identity")        { Gated(Licensing.Feature.IDENTITY) { IdentityProtectionScreen() } }
            composable("vpn")             { Gated(Licensing.Feature.VPN_GUARD) { VpnScreen() } }
            composable("parental")        { Gated(Licensing.Feature.PARENTAL) { ParentalControlScreen() } }
            composable("vault_manager")   { Gated(Licensing.Feature.VAULT) { VaultScreen() } }

            /* ── v3 futuristic features ────────────────────────────── */
            composable("behavioral")      { Gated(Licensing.Feature.BEHAVIORAL) { SettingsGate { BehavioralAuthScreen(onBack = { nav.popBackStack() }) } } }
            composable("threat_radar")    { Gated(Licensing.Feature.THREAT_RADAR) { ThreatRadarScreen(onBack = { nav.popBackStack() }) } }
            composable("followed")        { FollowedCheckScreen() }
            composable("map")             { app.vigil.security.ui.screens.MapScreen() }
            composable("drone_watch")     { Gated(Licensing.Feature.THREAT_RADAR) { app.vigil.security.ui.screens.DroneWatchScreen() } }
            composable("tracker_map")     { Gated(Licensing.Feature.THREAT_RADAR) { TrackerMapScreen() } }
            composable("cell_guard")      { CellGuardScreen() }
            composable("cell_guard_pro")  { Gated(Licensing.Feature.CELL_GUARD_PRO) { Column(Modifier.verticalScroll(rememberScrollState()).padding(16.dp)) { CellGuardProSection() } } }
            composable("filescan")        { Gated(Licensing.Feature.FILE_SCAN) { FileScanScreen() } }
            composable("motion")          { app.vigil.security.motion.MotionScreen(onBack = { nav.popBackStack() }) }
            composable("proof")           { app.vigil.security.ui.screens.ProofScreen(onBack = { nav.popBackStack() }) }
            composable("look")            { app.vigil.security.lookat.LookAtThisScreen(onBack = { nav.popBackStack() }) }
            composable("safe_share")      { app.vigil.security.safeshare.SafeShareScreen(onBack = { nav.popBackStack() }) }
            composable("app_check")       { Gated(Licensing.Feature.FILE_SCAN) { app.vigil.security.malware.AppCheckScreen(onBack = { nav.popBackStack() }) } }
            composable("deepfake_shield") { Gated(Licensing.Feature.DEEPFAKE_MEDIA) { DeepfakeShieldScreen() } }

            /* ── v4 features ───────────────────────────────────────── */
            composable("receipt")    { Gated(Licensing.Feature.RECEIPT) { ReceiptVerifierScreen() } }
            composable("scam_intel") { Gated(Licensing.Feature.SCAM_INTEL) { ScamIntelScreen() } }

            /* ── v5 independent security engines ───────────────────── */
            composable("detective") { app.vigil.security.detective.DetectiveScreen(nav, detectiveShare) }
            composable("incidents")  { app.vigil.security.incident.AttackStoryScreen(onBack = { nav.popBackStack() }) }
            composable("evidence")   { EvidenceCenterScreen(onBack = { nav.popBackStack() }) }
            composable("threat_intel") { app.vigil.security.threatintel.ThreatIntelCenterScreen(onBack = { nav.popBackStack() }) }
            composable("ai_gateway") { AiGatewayScreen(onBack = { nav.popBackStack() }, openIdentity = { nav.navigate("identity") }) }
            composable("knowledge") { Gated(Licensing.Feature.AI_ASSISTANT) { app.vigil.security.knowledge.KnowledgeScreen(onBack = { nav.popBackStack() }) } }
            composable("subscriptions") { Gated(Licensing.Feature.AI_ASSISTANT) { app.vigil.security.money.MoneyScreen(onBack = { nav.popBackStack() }) } }
            composable("guardian") { SettingsGate { app.vigil.security.guardian.GuardianScreen(onBack = { nav.popBackStack() }) } }
            composable("baseline") { Gated(Licensing.Feature.BASELINE) { app.vigil.security.baseline.BaselineScreen(onBack = { nav.popBackStack() }) } }
            composable("codeword")   { app.vigil.security.family.CodeWordScreen(onBack = { nav.popBackStack() }) }
            if (Edition.FULL) composable("outbox") { app.vigil.security.agent.OutboxScreen(onBack = { nav.popBackStack() }) }
            composable("payment")    { app.vigil.security.payment.TrustedPayeesScreen(onBack = { nav.popBackStack() }) }
        }
    }
}

/* ── Navigation helper ─────────────────────────────────────────────── */

/** True only if [route] is registered in the current NavHost graph (navigating to anything else throws). */
fun NavHostController.isRouteRegistered(route: String): Boolean = runCatching { graph.findNode(route) != null }.getOrDefault(false)

/** Safe navigation: unregistered routes are ignored instead of crashing the app. */
fun NavHostController.go(wanted: String) {
    val route = EditionRules.destination(wanted, Edition.FULL)
    if (!isRouteRegistered(route)) { android.util.Log.w("ShieldLark", "Ignoring navigation to unregistered route: $route"); return }
    navigate(route) { launchSingleTop = true }
}
