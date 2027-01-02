package app.vigil.security.ui.screens

import app.vigil.security.deepfake.CallAudioService
import app.vigil.security.i18n.shownDetail
import android.Manifest
import android.content.Intent
import android.provider.Settings
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ReceiptLong
import androidx.compose.material.icons.filled.*
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.navigation.NavHostController
import app.vigil.security.core.EventLog
import app.vigil.security.core.Prefs
import app.vigil.security.core.isThreat
import app.vigil.security.core.SecurityScore
import app.vigil.security.core.Severity
import app.vigil.security.license.Licensing
import app.vigil.security.license.PlanCatalog
import app.vigil.security.license.Tier
import app.vigil.security.i18n.tr
import androidx.compose.foundation.selection.selectable
import androidx.compose.runtime.saveable.rememberSaveable
import app.vigil.security.overlay.OverlayGuard
import app.vigil.security.family.FamilyLocationStore
import app.vigil.security.vault.VaultStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import app.vigil.security.vpnguard.VigilVpnService
import app.vigil.security.vpnguard.VpnState
import app.vigil.security.ui.*
import app.vigil.security.ui.theme.Mint
import app.vigil.security.ui.theme.readable
import androidx.compose.ui.semantics.*

// ============================================================================
// HomeScreen — Premium Dashboard
// ============================================================================

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HomeScreen(nav: NavHostController) {
    val phoneReview by app.vigil.security.ai.PhoneDetection.review.collectAsState()
    LaunchedEffect(Unit) { app.vigil.security.ai.PhoneDetection.whileVisible() }
    val updateState by app.vigil.security.update.UpdateManager.state.collectAsState()
    var updatePutOff by remember { mutableIntStateOf(Prefs.dismissedUpdateVersion) }
    var deviceRiskOff by remember { mutableStateOf(Prefs.dismissedDeviceRisk) }
    val ctx = LocalContext.current
    val history by EventLog.events.collectAsState()
    val savedReview by app.vigil.security.core.UpdateReview.report.collectAsState()
    val events = remember(history,savedReview) { app.vigil.security.core.UpdateReview.current(history,savedReview) }
    val uncertain = remember(history,savedReview) { history.count { app.vigil.security.core.NewMessages.visible(it) && savedReview?.unverified(it)==true } }
    val attacks by app.vigil.security.incident.IncidentCorrelationEngine.active.collectAsState()
    val license by Licensing.current.collectAsState()
    var tick by remember { mutableIntStateOf(0) }
    rememberOnResume { tick++ }

    val now by produceState(System.currentTimeMillis(), tick) {
        while (true) { value = System.currentTimeMillis(); kotlinx.coroutines.delay(30_000) }
    }
    val weekAgo = now - 7 * 86_400_000L
    // Threats = real MEDIUM+ events recorded in the last 7 days (not capped by the list we display)
    val threatEvents = events.filter { it.ts > weekAgo && it.severity >= Severity.MEDIUM && it.isThreat }
    var showOverview by rememberSaveable { mutableStateOf(false) }
    val threats7d = events.count { it.ts > weekAgo && it.severity >= Severity.HIGH && it.isThreat }
    // What the tools found when their results are read together (see Insights): only proven alerts, at least two per finding.
    val insights = remember(events) { app.vigil.security.core.Insights.build(events) }
    // Score reflects what is ACTUALLY running (permissions / system services), not just the preference toggles
    val listener by app.vigil.security.screening.VigilNotificationListener.connectionState.collectAsState()
    val accessibility by app.vigil.security.overlay.VigilAccessibilityService.connected.collectAsState()
    val paused by app.vigil.security.identity.PrivacyActivity.paused.collectAsState()
    val (score, factors) = remember(tick, threats7d, license, listener, accessibility, paused) { SecurityScore.compute(ctx, threats7d) }


    // Live status — every value comes from the real engine/store
    val tier = Licensing.tier
    val vaultAccess = Licensing.permits(tier, Licensing.Feature.VAULT)
    val familyAccess = app.vigil.security.edition.Edition.FULL && Licensing.permits(tier, Licensing.Feature.FAMILY_LOCATION)
    val vpnState by VigilVpnService.connectionState.collectAsState()
    val vpnConnected = vpnState == VpnState.CONNECTED
    val vaultValue = when {
        !vaultAccess || !VaultStore.exists() -> "Not set up"
        !VaultStore.unlocked.collectAsState().value -> "Locked"
        else -> "${VaultStore.items.collectAsState().value.size} items"
    }
    val familyMembers = if (familyAccess) FamilyLocationStore.members.collectAsState().value else emptyList()
    val familyOthers = familyMembers.filter { !it.isSelf }
    // Latest-fix lookups hit SQLite, so they run off the main thread
    val familyOnline = if (!familyAccess) 0 else produceState(0, familyOthers, tick) {
        value = withContext(Dispatchers.IO) {
            val cutoff = System.currentTimeMillis() - 15 * 60_000L
            runCatching { familyOthers.count { m -> (FamilyLocationStore.getLatestLocation(m.id)?.timestamp ?: 0L) > cutoff } }.getOrDefault(0)
        }
    }.value
    val familyValue = if (familyOthers.isEmpty()) "None added" else "$familyOnline of ${familyOthers.size} online"

    val voice = rememberVoiceTalk()
    HomeMeterSession()
    val checking = voiceCheckActive()
    // Keep the whole session private even if the voice meter scrolls out of view.
    if (checking || voice.phase != app.vigil.security.voice.Phase.IDLE) app.vigil.security.ui.PrivateContent()
    var askVoice by rememberSaveable { mutableStateOf(false) }
    var showResult by remember { mutableStateOf(false) }
    var detailId by rememberSaveable { mutableStateOf<Long?>(null) }
    val urgent = threatEvents.maxWithOrNull(compareBy({ it.severity }, { it.ts }))
    val related = linkedWarnings(attacks, threatEvents)
    val review = phoneReview?.takeIf { it.reason != null && it.ids.isNotEmpty() && it.ids.all { id -> events.any { it.id == id } } }
    val list = androidx.compose.foundation.lazy.rememberLazyListState()
    LaunchedEffect(checking) {
        if (checking) {
            askVoice = false
            showResult = true
            list.scrollToItem(0)
        }
    }
    if (askVoice && !checking) HomeCheckDialog({ askVoice = false }) { nav.go(it) }
    if (detailId != null) events.firstOrNull { it.id == detailId }?.let { e ->
        EventDetailDialog(e) { detailId = null }
    }

    val pastVoicePanel by remember { derivedStateOf { list.firstVisibleItemIndex > 1 } }
    Scaffold(
        bottomBar = {
            // Keep an exit visible even if an active session scrolls out of view.
            if (checking && pastVoicePanel) {
                Button({ CallAudioService.stop(ctx) }, Modifier.fillMaxWidth().padding(horizontal = 16.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)) {
                    Icon(Icons.Outlined.Stop, null)
                    Text("Stop voice check")
                }
            } else if (voice.phase != app.vigil.security.voice.Phase.IDLE) {
                OutlinedButton({ voice.stop() }, Modifier.fillMaxWidth().padding(horizontal = 16.dp)) {
                    Icon(Icons.Outlined.Stop, null)
                    Text("Stop voice assistant")
                }
            }
        },
        topBar = {
            TopAppBar(
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        BrandMark()
                        Spacer(Modifier.width(10.dp))
                        Text(
                            "ShieldLark", modifier = Modifier.asHeading(),
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold,
                            maxLines = 1, overflow = TextOverflow.Ellipsis,
                        )
                        if (license?.tier == Tier.ENTERPRISE && !largeText() && androidx.compose.ui.platform.LocalConfiguration.current.screenWidthDp >= 440) {
                            Spacer(Modifier.width(8.dp))
                            Surface(
                                shape = RoundedCornerShape(6.dp),
                                color = MaterialTheme.colorScheme.primary,
                                tonalElevation = 2.dp,
                            ) {
                                Text(
                                    "ENTERPRISE",
                                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                                    style = MaterialTheme.typography.labelSmall,
                                    fontWeight = FontWeight.Bold,
                                    color = MaterialTheme.colorScheme.onPrimary,
                                )
                            }
                        }
                    }
                },
                actions = {
                    IconButton(onClick = { nav.go("log") }) {
                        BadgedBox(badge = { if (urgent != null || related || review != null) Badge() }) {
                            Icon(Icons.Outlined.Notifications, "Alerts")
                        }
                    }
                    IconButton(onClick = { nav.go("more") }) { Icon(Icons.Outlined.AccountCircle,"Account and more") }
                    IconButton(onClick = { nav.go("settings") }) {
                        Icon(Icons.Outlined.Settings, "Settings")
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.surface),
            )
        },
    ) { pad ->
        LazyColumn(
            Modifier
                .fillMaxSize()
                .padding(pad),
            state = list,
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 6.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            item("status") {
                HomeScreening(factors, voice, checking, { askVoice = true }, { nav.go(FeatureSetup.CALLS.route) })
            }
            if (checking) item("voice") { HomeVoiceSession() }
            if (urgent != null) item(key = urgent.id) {
                ThreatCard(urgent, onOpen = { detailId = urgent.id },
                    onDismiss = { Thread { runCatching { EventLog.dismiss(urgent.id) } }.start() })
            }
            if (related) item("related") {
                Portal("Review related warnings", Icons.Outlined.Timeline) { nav.go("incidents") }
            } else if (urgent == null && review != null) item("review") {
                Portal("Review recent warnings", Icons.Outlined.Flag) { nav.go("log") }
            }
            if (!checking && showResult) item("result") {
                val result by CallAudioService.state.collectAsState()
                if (result.message.isNotEmpty()) Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(result.message, Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
                    IconButton({ showResult = false }) { Icon(Icons.Outlined.Close, "Dismiss") }
                }
            }
            item("network") {
                HomeTraffic(checking || urgent != null || related || review != null) { nav.go("live_traffic") }
            }
            item("actions") { EverydayActions(nav, tier) { askVoice = true } }
            item("overview") {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    TextButton({ showOverview = !showOverview }, Modifier.weight(1f).expands(showOverview)) {
                        Text(if (showOverview) "Hide overview" else "Protection overview")
                        Icon(if (showOverview) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore, null)
                    }
                    if (urgent != null || review != null) {
                        TextButton({ nav.go("log") }) { Text("Review warnings") }
                    }
                }
            }
            if (showOverview) item {
                ProtectionSummary(score, factors, threatEvents.size, threats7d,
                    onFix = { fixProtection(ctx, nav, it) }, open = { nav.go(it) })
            }
            if (uncertain > 0) item {
                TextButton({ nav.go("log") }) { Text("Needs review · $uncertain older warnings") }
            }

            // ---- A protection that stopped working (draws nothing when all is well) ----
            item { app.vigil.security.guardian.ProtectionWatchCard(onOpen = { nav.go("guardian") }) }

            // ---- Device-risk warning (rooted / instrumented phone) ----
            if (showDeviceRiskBanner() && !deviceRiskOff) item {
                DeviceRiskBanner(onDismiss = { Prefs.dismissedDeviceRisk = true; deviceRiskOff = true })
            }

            // ---- Update card (one tap: download, verify, install) ----
            if (showUpdateBanner(updateState, updatePutOff)) item {
                UpdateBanner(updateState) { vc -> Prefs.dismissedUpdateVersion = vc; updatePutOff = vc }
            }

            // Only show the status strip for services on this plan.
            if (vaultAccess) item {
                SideBySide(spacing = 8.dp, pieces = arrayOf<@Composable (Modifier) -> Unit>({
                    StatusPill(
                        label = "VPN",
                        value = when (vpnState) { VpnState.CONNECTED -> "Connected"; VpnState.CONNECTING -> "Connecting"; VpnState.ERROR -> "Error"; else -> "Off" },
                        color = if (vpnConnected) Color(0xFF4CAF50).readable() else MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = it.clickable(role = Role.Button) { nav.go("vpn") },
                    )
                }, {
                    StatusPill(
                        label = "Vault",
                        value = vaultValue,
                        color = Mint,
                        modifier = it.clickable(role = Role.Button) { nav.go("vault_hub") },
                    )
                }) + (if (!familyAccess) emptyArray() else arrayOf<@Composable (Modifier) -> Unit>({
                    StatusPill(
                        label = "Family",
                        value = familyValue,
                        color = MaterialTheme.colorScheme.primary,
                        modifier = it.clickable(role = Role.Button) { nav.go("family") },
                    )
                })))
            }

            // ---- What the detectors found and dates coming up (draws nothing when there is nothing) ----
            item { app.vigil.security.agent.AgentFindingsCard() }
            if (app.vigil.security.license.Licensing.has(app.vigil.security.license.Licensing.Feature.AI_ASSISTANT)) item { app.vigil.security.money.MoneyCard(onOpen = { nav.go("subscriptions") }) }

            if (insights.isNotEmpty()) item { InsightsCard(insights) }

            // Bottom spacer for nav bar
            item { Spacer(Modifier.height(16.dp)) }
        }
    }
}

@Composable
private fun ProtectionSummary(
    score: Int, factors: List<SecurityScore.Factor>, alerts: Int, highAlerts: Int,
    onFix: (String) -> Unit, open: (String) -> Unit,
) {
    val gaps = factors.filter { !it.ok && it.inPlan }.sortedByDescending { it.weight }
    var showAll by androidx.compose.runtime.saveable.rememberSaveable { mutableStateOf(false) }
    SecurityPanel {
        val accent = MaterialTheme.colorScheme.primary
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f),verticalArrangement = Arrangement.spacedBy(5.dp)) {
                Text("Protection overview", Modifier.asHeading(), style = MaterialTheme.typography.titleMedium, color = accent)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("$score", style = MaterialTheme.typography.displayMedium, color = Color.White)
                    Text(" / 100", style = MaterialTheme.typography.titleSmall)
                }
                Text("Protections active in your plan: "+factors.count { it.inPlan && it.ok }+" / "+factors.count { it.inPlan },
                    style = MaterialTheme.typography.bodySmall)
                Text(when {
                    alerts > 0 -> "Warnings in the last 7 days · $alerts"
                    gaps.isNotEmpty() -> "Inactive protections in your plan · ${gaps.size}"
                    else -> "No recent warnings."
                }, style = MaterialTheme.typography.bodySmall)
            }
            if (!largeText()) VigilShield(Modifier.size(108.dp))
        }
        Button({ open("scan") }, Modifier.fillMaxWidth().heightIn(min = 48.dp),
            shape = MaterialTheme.shapes.small,
            colors = ButtonDefaults.buttonColors(containerColor = SignalBlue, contentColor = Color.White)) {
            Icon(Icons.Outlined.CropFree,null)
            Spacer(Modifier.width(8.dp))
            Text("Scan this device")
        }
        val next = gaps.firstOrNull()
        if (alerts > 0 || next != null) {
            TextButton({
                if (alerts > 0) open("log") else next?.let { onFix(it.label) }
            }, Modifier.fillMaxWidth()) {
                Text(if (alerts > 0) "Review warnings" else "Review ${next?.label}",color=Color.White)
                Icon(Icons.Filled.ChevronRight,null)
            }
        }
    }
    TextButton({ showAll = !showAll }, Modifier.fillMaxWidth().expands(showAll)) {
        Text(if (showAll) "Hide protection details" else "Review protection and coverage")
    }
    if (showAll) {
        app.vigil.security.ui.PrivateContent()
        val ctx = LocalContext.current
        val report by app.vigil.security.malware.AppCheck.report.collectAsState()
        val progress by app.vigil.security.malware.AppCheck.progress.collectAsState()
        val enabled = factors.filter { it.inPlan }
        val points = enabled.sumOf { it.weight }.coerceAtLeast(1)
        Text("Score based on enabled protections. Recent high or critical warnings deduct up to 15 points.",
            style = MaterialTheme.typography.bodySmall)
        Text("High or critical in 7 days: $highAlerts · −"+highAlerts.coerceIn(0,5)*3)
        for (factor in enabled.sortedBy { it.ok }) {
            TextButton({ onFix(factor.label) }, Modifier.fillMaxWidth()) {
                Text(factor.label, Modifier.weight(1f))
                Text(if (factor.ok) "Active" else "Inactive", color = if (factor.ok)
                    MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error)
                Text(" · "+(factor.weight * 100 / points)+"%")
                Icon(Icons.Filled.ChevronRight, null)
            }
        }
        Text("Coverage outside the score", Modifier.asHeading(), style = MaterialTheme.typography.titleMedium)
        for ((channel, name) in listOf(app.vigil.security.VigilApp.CH_ALERTS to "Scam alerts",
                app.vigil.security.VigilApp.CH_FAMILY to "Family alerts")) {
            val available = app.vigil.security.core.Notifier.canAlert(ctx, channel)
            TextButton({
                val intent = if (app.vigil.security.core.Notifier.canNotify(ctx))
                    Intent(Settings.ACTION_CHANNEL_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_CHANNEL_ID, channel)
                else Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                runCatching { ctx.startActivity(intent.putExtra(Settings.EXTRA_APP_PACKAGE, ctx.packageName)) }
                    .onFailure { open("settings") }
            }, Modifier.fillMaxWidth()) {
                Text(name, Modifier.weight(1f))
                Text(if (available) "Allowed" else "Blocked")
                Icon(Icons.Filled.ChevronRight, null)
            }
        }
        if (Licensing.has(Licensing.Feature.FILE_SCAN)) {
            val status = report
            val running = progress
            TextButton({ open("app_check") }, Modifier.fillMaxWidth()) {
                Text(when {
                    running != null -> "Checking apps · "+running.first+" / "+running.second
                    status == null -> "Check installed apps · No scan this session"
                    else -> "App scan · "+(status.checked-status.unread)+" / "+status.checked+
                        " fully read · "+java.text.DateFormat.getTimeInstance().format(java.util.Date(status.at))
                }, Modifier.weight(1f))
                Icon(Icons.Filled.ChevronRight, null)
            }
        }
        if (Licensing.has(Licensing.Feature.LIVE_LINKS)) {
            val age = app.vigil.security.ml.PhishList.ageText()
            TextButton({ open("setup_links") }, Modifier.fillMaxWidth()) {
                Text("Phishing list · $age", Modifier.weight(1f))
                Icon(Icons.Filled.ChevronRight, null)
            }
        }
        TextButton({ open("sos") }, Modifier.fillMaxWidth()) {
            Text(if (!app.vigil.security.sos.SosManager.hasPermissions(ctx)) "SOS · SMS permission needed"
                else if (Prefs.sosContacts.isEmpty()) "SOS · Choose emergency contacts"
                else "SOS · Review contacts and message", Modifier.weight(1f))
            Icon(Icons.Filled.ChevronRight, null)
        }
        Licensing.recheckBy()?.let { time ->
            TextButton({ open("license") }, Modifier.fillMaxWidth()) {
                Text("Plan · Verify online by "+java.text.DateFormat.getDateInstance().format(java.util.Date(time)), Modifier.weight(1f))
                Icon(Icons.Filled.ChevronRight, null)
            }
        }
    }
}

// ---- Status Pill ----
@Composable
private fun StatusPill(
    label: String,
    value: String,
    color: Color,
    modifier: Modifier = Modifier,
) {
    Surface(
        modifier = modifier.semantics(mergeDescendants = true) { },
        shape = RoundedCornerShape(12.dp),
        color = color.copy(alpha = 0.12f),
        tonalElevation = 0.dp,
    ) {
        Column(
            Modifier.padding(horizontal = 8.dp, vertical = 10.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text(
                label,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = roomyLines(1),
            )
            Spacer(Modifier.height(2.dp))
            Text(
                value,
                style = MaterialTheme.typography.labelMedium,
                fontWeight = FontWeight.SemiBold,
                color = color,
                textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                maxLines = roomyLines(2),
            )
        }
    }
}

// ---- Threat Card ----
@Composable
@OptIn(ExperimentalMaterial3Api::class)
private fun ThreatCard(event: app.vigil.security.core.SecurityEvent, onOpen: () -> Unit, onDismiss: () -> Unit) {
    val swipe = rememberSwipeToDismissBoxState(confirmValueChange = { v -> if (v != SwipeToDismissBoxValue.Settled) { onDismiss(); true } else false })
    SwipeToDismissBox(state = swipe, backgroundContent = {}) { ThreatCardBody(event, onOpen, onDismiss) }
}

@Composable
internal fun ThreatCardBody(event: app.vigil.security.core.SecurityEvent, onOpen: () -> Unit, onDismiss: () -> Unit) {
    val warning = homeWarning(event)
    val dark = MaterialTheme.colorScheme.surface.luminance() < .5f
    val accent = if (dark) Color(0xffffcb81) // a11y-on: #332817
                 else Color(0xff8b4200) // a11y-on: #fff8ec
    val warningBackground = if (dark) Color(0xff332817) // a11y-on: #ffffff
                            else Color(0xfffff8ec) // a11y-on: #0b2140
    Surface(shape = RoundedCornerShape(20.dp), color = warningBackground,
        contentColor = if (dark) Color.White else Color(0xff0b2140), // a11y-on: #fff8ec
        border = androidx.compose.foundation.BorderStroke(1.dp, accent.copy(alpha = .35f))) {
        Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp).padding(bottom = 14.dp),
            verticalArrangement = Arrangement.spacedBy(5.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Outlined.Flag, null, tint = accent)
                Spacer(Modifier.width(6.dp))
                Text(warning.channel, Modifier.weight(1f), color = accent,
                    style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.Bold)
                Text(formatTimeAgo(event.ts), style = MaterialTheme.typography.bodySmall, color = accent)
                IconButton(onClick = onDismiss) { Icon(Icons.Filled.Close, "Dismiss", tint = accent) }
            }
            Text(warning.heading, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            Text(warning.advice, style = MaterialTheme.typography.bodyMedium)
            Button(onOpen, Modifier.fillMaxWidth().heightIn(min = 48.dp), shape = RoundedCornerShape(12.dp)) {
                Text("Review warning")
                Icon(Icons.Outlined.ChevronRight, null)
            }
        }
    }
}

// ---- Feature Grid Card ----
@Composable
private fun FeatureGridCard(
    icon: ImageVector,
    title: String,
    subtitle: String,
    modifier: Modifier = Modifier,
    onClick: () -> Unit,
) {
    Card(
        modifier = modifier,
        shape = RoundedCornerShape(16.dp),
        onClick = onClick,
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
        ),
        elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
    ) {
        Column(
            Modifier
                .fillMaxWidth()
                .padding(16.dp),
        ) {
            Box(
                modifier = Modifier
                    .size(44.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.12f)),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    icon,
                    contentDescription = null,
                    modifier = Modifier.size(22.dp),
                    tint = MaterialTheme.colorScheme.primary,
                )
            }
            Spacer(Modifier.height(12.dp))
            Text(
                title,
                style = MaterialTheme.typography.bodyLarge,
                fontWeight = FontWeight.Medium,
            )
            Text(
                subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = roomyLines(1),
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

// ---- Event Row ----
@Composable
private fun EventRow(event: app.vigil.security.core.SecurityEvent) {
    val sevColor = when (event.severity) {
        Severity.CRITICAL -> Color(0xFFFF1744).readable()
        Severity.HIGH -> Color(0xFFFF5252).readable()
        Severity.MEDIUM -> Color(0xFFFFC107).readable()
        Severity.LOW -> Color(0xFF4CAF50).readable()
        Severity.INFO -> MaterialTheme.colorScheme.onSurfaceVariant
    }
    val icon = when (event.kind) {
        app.vigil.security.core.EventKind.CALL -> Icons.Outlined.Phone
        app.vigil.security.core.EventKind.SMS -> Icons.Outlined.Sms
        app.vigil.security.core.EventKind.LINK -> Icons.Outlined.Link
        app.vigil.security.core.EventKind.DEEPFAKE -> Icons.Outlined.Face
        app.vigil.security.core.EventKind.OVERLAY -> Icons.Outlined.Layers
        app.vigil.security.core.EventKind.HONEYPOT -> Icons.Outlined.BugReport
        app.vigil.security.core.EventKind.VAULT -> Icons.Outlined.Lock
        app.vigil.security.core.EventKind.RANSOMWARE -> Icons.Outlined.Warning
        app.vigil.security.core.EventKind.SOS -> Icons.Outlined.Sos
        app.vigil.security.core.EventKind.IDENTITY -> Icons.Outlined.VerifiedUser
        app.vigil.security.core.EventKind.NETWORK -> Icons.Outlined.Wifi
        app.vigil.security.core.EventKind.RADAR -> Icons.Outlined.Radar
        app.vigil.security.core.EventKind.BEHAVIORAL -> Icons.Outlined.Fingerprint
        else -> Icons.Outlined.Info
    }

    var open by remember(event.id) { mutableStateOf(false) }
    if (open) app.vigil.security.ui.EventDetailDialog(event) { open = false }
    Row(
        modifier = Modifier.fillMaxWidth().clickable(role = Role.Button) { open = true },
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Box(
            Modifier
                .size(36.dp)
                .clip(RoundedCornerShape(10.dp))
                .background(sevColor.copy(alpha = 0.12f)),
            contentAlignment = Alignment.Center,
        ) {
            Icon(icon, null, modifier = Modifier.size(18.dp), tint = sevColor)
        }
        Column(Modifier.weight(1f)) {
            Text(
                event.title,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.Medium,
                maxLines = roomyLines(1),
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                shownDetail(event),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = roomyLines(1),
                overflow = TextOverflow.Ellipsis,
            )
        }
        Text(
            formatTimeAgo(event.ts),
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

private fun formatTimeAgo(ts: Long): String {
    val diff = System.currentTimeMillis() - ts
    return when {
        diff < 60_000 -> "now"
        diff < 3_600_000 -> "${diff / 60_000}m ago"
        diff < 86_400_000 -> "${diff / 3_600_000}h ago"
        else -> "${diff / 86_400_000}d ago"
    }
}


/** Where to send the user to turn a protection on. */
/** Takes the person to the exact place that turns a protection on: Android's own setting when that's what is missing
 *  (Accessibility, notification access), the right Vigil screen otherwise, or the plans for one their plan lacks. */
private fun fixProtection(ctx: android.content.Context, nav: NavHostController, label: String) {
    val og = app.vigil.security.overlay.OverlayGuard
    fun needs(f: app.vigil.security.license.Licensing.Feature) = !app.vigil.security.license.Licensing.has(f)
    when (label) {
        "Overlay guard" -> when {
            needs(app.vigil.security.license.Licensing.Feature.OVERLAY_GUARD) -> nav.go("license")
            Prefs.overlayGuard && !runCatching { og.isAccessibilityEnabled(ctx) }.getOrDefault(false) -> app.vigil.security.core.A11y.open(ctx)
            else -> nav.go("more")
        }
        "Link scanning" -> when {
            needs(app.vigil.security.license.Licensing.Feature.LINK_SCREEN_SCAN) -> nav.go("license")
            Prefs.linkScanOnScreen && !runCatching { og.isAccessibilityEnabled(ctx) }.getOrDefault(false) -> app.vigil.security.core.A11y.open(ctx)
            else -> nav.go("more")
        }
        "Notification screening" ->
            if (Prefs.notifScreening && !runCatching { og.isNotificationListenerEnabled(ctx) }.getOrDefault(false))
                ctx.safeStart(android.content.Intent(android.provider.Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
            else nav.go("screening")
        "Call screening", "SMS screening" -> nav.go("screening")
        else -> nav.go("more")
    }
}



/** What Vigil's tools found together. Each finding names the alerts it is built on and what to do. */
@Composable
private fun InsightsCard(insights: List<app.vigil.security.core.Insights.Insight>) {
    var open by remember { mutableStateOf<String?>(null) }
    app.vigil.security.ui.SectionCard(title = "What ShieldLark sees across all your protection") {
        app.vigil.security.ui.PrivateDetails {
            insights.take(4).forEachIndexed { i, it ->
                if (i > 0) HorizontalDivider(Modifier.padding(vertical = 10.dp), color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.3f))
                Column(Modifier.fillMaxWidth().expands(open == it.id).clickable(role = Role.Button) { open = if (open == it.id) null else it.id }) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(it.title, Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.SemiBold)
                        Spacer(Modifier.width(8.dp))
                        app.vigil.security.ui.SeverityChip(it.severity)
                    }
                    Spacer(Modifier.height(4.dp))
                    Text(it.body, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    if (open == it.id) {
                        Spacer(Modifier.height(8.dp))
                        Text("What to do", style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.SemiBold)
                        Text(it.action, style = MaterialTheme.typography.bodyMedium)
                    }
                    Spacer(Modifier.height(6.dp))
                    Text("Based on ${it.basedOn}" + if (open == it.id) "" else ". Tap for what to do.", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
    }
}

@Composable
private fun EverydayActions(nav: NavHostController, tier: Tier, voiceCheck: () -> Unit) {
    val ctx = LocalContext.current
    val full = app.vigil.security.edition.Edition.FULL
    val chosen = preferredHomeFocus()
    val focus = remember(tier, full, chosen) { PlanCatalog.focus(tier, full, chosen) }
    val options = remember(tier, full) {
        val choices = PlanCatalog.choices(tier, full)
        val familyKeys = PlanCatalog.familySetups(full).map { it.key }
        if (tier == Tier.FAMILY) choices.sortedBy { if (it.key in familyKeys) 0 else 1 } else choices
    }
    var choosing by rememberSaveable { mutableStateOf(false) }
    var group by rememberSaveable(tier, focus.key) { mutableStateOf<String?>(null) }
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(if (focus.key == "basics") "Quick checks" else focus.title, Modifier.weight(1f).asHeading(), style = MaterialTheme.typography.titleMedium)
            TextButton({ choosing = true }) { Text("Edit shortcuts") }
        }
        val useTiles = !largeText() && androidx.compose.ui.platform.LocalConfiguration.current.screenWidthDp >= 360
        val shortcut: @Composable (String, Modifier) -> Unit = { route, size ->
            Portal(focus.labels[route] ?: shortcutLabel(route),
                if (route == "links" && focus.key == "basics") Icons.Outlined.Sms else shortcutIcon(route), size, tile = useTiles) {
                if (focus.tools(route).size == 1) nav.go(route) else group = route
            }
        }
        if (useTiles) {
            Row(Modifier.fillMaxWidth().height(IntrinsicSize.Min), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                for (route in focus.routes) shortcut(route, Modifier.weight(1f).fillMaxHeight())
            }
        } else {
            for (route in focus.routes) shortcut(route, Modifier.fillMaxWidth())
        }
        OutlinedButton({ nav.go("sos") }, Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
            Icon(Icons.Outlined.Support, null)
            Spacer(Modifier.width(8.dp))
            Text("Emergency SOS")
        }
    }

    group?.takeIf { it in focus.routes }?.let { route ->
        AlertDialog(
            onDismissRequest = { group = null },
            title = { Text(focus.labels[route] ?: shortcutLabel(route)) },
            text = {
                LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    items(focus.tools(route), key = { it }) { tool ->
                        Portal(shortcutLabel(tool), shortcutIcon(tool)) {
                            group = null
                            if (tool == "deepfake") voiceCheck() else nav.go(tool)
                        }
                    }
                }
            },
            confirmButton = { TextButton({ group = null }) { Text("Close") } }
        )
    }

    if (choosing) AlertDialog(
        onDismissRequest = { choosing = false },
        title = { Text("Choose daily shortcuts") },
        text = {
            LazyColumn(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                if (tier == Tier.FAMILY) item {
                    Text("Shortcuts only. Sharing, location and parental controls stay unchanged.",
                        style = MaterialTheme.typography.bodySmall)
                }
                items(options, key = { it.key }) { option ->
                    val selected = option.key == focus.key
                    Row(Modifier.fillMaxWidth().selectable(selected, role = Role.RadioButton) {
                        ctx.chooseHomeFocus(option.key)
                        choosing = false
                    }.padding(vertical = 10.dp), verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(selected, onClick = null)
                        Spacer(Modifier.width(12.dp))
                        Column(Modifier.weight(1f)) {
                            Text(option.title, style = MaterialTheme.typography.titleSmall)
                            Text(option.routes.joinToString(" · ") { tr(option.labels[it] ?: shortcutLabel(it)) },
                                style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
        },
        confirmButton = { TextButton({ choosing = false }) { Text("Close") } },
        dismissButton = { TextButton({
            ctx.chooseHomeFocus(null)
            choosing = false
        }) { Text("Use plan defaults") } }
    )
}

internal fun shortcutLabel(route: String) = when (route) {
    "deepfake" -> "Voice check"
    "incidents" -> "Conversation timeline"
    "links" -> "Check a link"
    "payment" -> "Verify payment"
    "screening" -> "Calls & SMS"
    "sos" -> "Emergency SOS"
    "family_location" -> "Family map"
    "family" -> "Family"
    "email" -> "Email protection"
    "vault_manager" -> "Secure vault"
    else -> protectionCenters.firstNotNullOf { center -> center.tools.firstOrNull { it.second == route }?.first }
}

internal fun shortcutIcon(route: String) = when (route) {
    "deepfake" -> Icons.Outlined.Mic
    "incidents" -> Icons.Outlined.Timeline
    "links" -> Icons.Outlined.Link
    "payment", "subscriptions" -> Icons.Outlined.CreditCard
    "screening" -> Icons.Outlined.Phone
    "sos" -> Icons.Outlined.Sos
    "parental" -> Icons.Outlined.FamilyRestroom
    "caregiver" -> Icons.Outlined.HealthAndSafety
    "filescan" -> Icons.Outlined.Folder
    "receipt" -> Icons.AutoMirrored.Outlined.ReceiptLong
    "callerid" -> Icons.Outlined.PersonSearch
    "email" -> Icons.Outlined.MailOutline
    "live_traffic" -> Icons.Outlined.SwapVert
    "privacy_activity" -> Icons.Outlined.History
    "app_notices" -> Icons.Outlined.PrivacyTip
    "browser" -> Icons.Outlined.Language
    "vault_manager" -> Icons.Outlined.Lock
    "breach" -> Icons.Outlined.Warning
    "identity" -> Icons.Outlined.Fingerprint
    "family_location", "family", "org" -> Icons.Outlined.Groups
    "codeword" -> Icons.Outlined.Key
    "remotehelp" -> Icons.Outlined.SupportAgent
    else -> Icons.Outlined.Shield
}
