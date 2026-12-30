package app.vigil.security.ui.screens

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
import app.vigil.security.license.Tier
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

    val now = System.currentTimeMillis()
    val weekAgo = now - 7 * 86_400_000L
    // Threats = real MEDIUM+ events recorded in the last 7 days (not capped by the list we display)
    val threatEvents = events.filter { it.ts > weekAgo && it.severity >= Severity.MEDIUM && it.isThreat }
    val recentThreats = threatEvents.take(8)
    val threats7d = events.count { it.ts > weekAgo && it.severity >= Severity.HIGH && it.isThreat }
    // What the tools found when their results are read together (see Insights): only proven alerts, at least two per finding.
    val insights = remember(events) { app.vigil.security.core.Insights.build(events) }
    // Score reflects what is ACTUALLY running (permissions / system services), not just the preference toggles
    val (score, factors) = remember(tick, threats7d) { SecurityScore.compute(ctx, threats7d) }
    val sev = SecurityScore.band(score)

    // Live status — every value comes from the real engine/store
    val vpnState by VigilVpnService.connectionState.collectAsState()
    val vpnConnected = vpnState == VpnState.CONNECTED
    val vaultUnlocked by VaultStore.unlocked.collectAsState()
    val vaultItems by VaultStore.items.collectAsState()
    val vaultValue = when {
        !VaultStore.exists() -> "Not set up"
        !vaultUnlocked -> "Locked"
        else -> "${vaultItems.size} items"
    }
    val familyMembers = if (app.vigil.security.edition.Edition.FULL) FamilyLocationStore.members.collectAsState().value else emptyList()
    val familyOthers = familyMembers.filter { !it.isSelf }
    // Latest-fix lookups hit SQLite, so they run off the main thread
    val familyOnline = if (!app.vigil.security.edition.Edition.FULL) 0 else produceState(0, familyOthers, tick) {
        value = withContext(Dispatchers.IO) {
            val cutoff = System.currentTimeMillis() - 15 * 60_000L
            runCatching { familyOthers.count { m -> (FamilyLocationStore.getLatestLocation(m.id)?.timestamp ?: 0L) > cutoff } }.getOrDefault(0)
        }
    }.value
    val familyValue = if (familyOthers.isEmpty()) "None added" else "$familyOnline of ${familyOthers.size} online"

    val voice = rememberVoiceTalk()

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        BrandMark()
                        Spacer(Modifier.width(10.dp))
                        Text(
                            "Vigil", modifier = Modifier.asHeading(),
                            style = MaterialTheme.typography.headlineMedium,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onBackground,
                        )
                        if (license != null && license!!.tier == Tier.ENTERPRISE) {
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
                    IconButton(onClick = { nav.go("log") }) { Icon(Icons.Outlined.Notifications,"Alerts") }
                    IconButton(onClick = { nav.go("more") }) { Icon(Icons.Outlined.AccountCircle,"Account and more") }
                    FilledTonalIconButton(
                        onClick = { nav.go("settings") },
                        colors = IconButtonDefaults.filledTonalIconButtonColors(
                            containerColor = MaterialTheme.colorScheme.surfaceVariant,
                        ),
                    ) {
                        Icon(Icons.Outlined.Settings, "Settings")
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = Color.Transparent,
                ),
            )
        },
    ) { pad ->
        LazyColumn(
            Modifier
                .fillMaxSize()
                .padding(pad),
            contentPadding = PaddingValues(horizontal = 20.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            // ---- A protection that stopped working (draws nothing when all is well) ----
            item { app.vigil.security.guardian.ProtectionWatchCard(onOpen = { nav.go("guardian") }) }

            // ---- What the detectors found and dates coming up (draws nothing when there is nothing) ----
            item { app.vigil.security.agent.AgentFindingsCard() }
            if (app.vigil.security.license.Licensing.has(app.vigil.security.license.Licensing.Feature.AI_ASSISTANT)) item { app.vigil.security.money.MoneyCard(onOpen = { nav.go("subscriptions") }) }

            // ---- An attack in progress comes before everything else on this screen ----
            if (attacks.isNotEmpty()) item { app.vigil.security.incident.AttackStoryBanner(onOpen = { nav.go("incidents") }) }

            // ---- Device-risk warning (rooted / instrumented phone) ----
            if (showDeviceRiskBanner() && !deviceRiskOff) item {
                DeviceRiskBanner(onDismiss = { Prefs.dismissedDeviceRisk = true; deviceRiskOff = true })
            }

            // ---- Update card (one tap: download, verify, install) ----
            if (showUpdateBanner(updateState, updatePutOff)) item {
                UpdateBanner(updateState) { vc -> Prefs.dismissedUpdateVersion = vc; updatePutOff = vc }
            }

            item {
                val assistant = Licensing.has(Licensing.Feature.AI_ASSISTANT)
                val hour = java.util.Calendar.getInstance().get(java.util.Calendar.HOUR_OF_DAY)
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text(when(hour) {
                        in 5..11 -> "Good morning"
                        in 12..17 -> "Good afternoon"
                        else -> "Good evening"
                    }, style = MaterialTheme.typography.displaySmall)
                    val device = androidx.compose.ui.platform.LocalConfiguration.current
                    val orbHeight = if (device.screenWidthDp > device.screenHeightDp) 126.dp
                        else ((device.screenWidthDp - 38) / 1.37f).coerceIn(145f, 290f).dp
                    HomeVoiceOrb(voice, orbHeight)
                    Portal(if(assistant) "Ask Vigil" else "Check a link", Icons.Outlined.GraphicEq) {
                        nav.go(if(assistant) "assistant" else "links")
                    }
                    val tools = listOf(
                        Dest("screening","Calls & SMS",Icons.Outlined.Phone,Icons.Outlined.Phone),
                        Dest("vpn","VPN Guard",Icons.Outlined.Shield,Icons.Outlined.Shield),
                        Dest("vault_hub","Vault",Icons.Outlined.Lock,Icons.Outlined.Lock),
                        Dest("sos","Emergency SOS",Icons.Outlined.Sos,Icons.Outlined.Sos)
                    )
                    tools.chunked(2).forEach { pair ->
                        val tile = !largeText()
                        SideBySide(spacing = 12.dp, pieces = pair.map<Dest, @Composable (Modifier) -> Unit> { d -> { m -> Portal(d.label,d.icon,m,tile) { nav.go(d.route) } } }.toTypedArray())
                    }
                }
            }
            // ---- Animated Security Score Ring ----
            item {
                key(tick) {
                    AnimatedSecurityScoreCard(score = score, severity = sev, factors = factors, onFix = { fixProtection(ctx, nav, it) })
                }
            }

            // ---- Quick Status Pills ----
            item {
                SideBySide(spacing = 8.dp, pieces = arrayOf<@Composable (Modifier) -> Unit>({
                    StatusPill(
                        label = "VPN",
                        value = when (vpnState) { VpnState.CONNECTED -> "Connected"; VpnState.CONNECTING -> "Connecting"; VpnState.ERROR -> "Error"; else -> "Off" },
                        color = if (vpnConnected) Color(0xFF4CAF50).readable() else MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = it,
                    )
                }, {
                    StatusPill(
                        label = "Threats",
                        value = "${threatEvents.size}",
                        color = if (threatEvents.isEmpty()) Color(0xFF4CAF50).readable() else Color(0xFFFF5252).readable(),
                        modifier = it,
                    )
                }, {
                    StatusPill(
                        label = "Vault",
                        value = vaultValue,
                        color = Mint,
                        modifier = it,
                    )
                }) + (if (!app.vigil.security.edition.Edition.FULL) emptyArray() else arrayOf<@Composable (Modifier) -> Unit>({
                    StatusPill(
                        label = "Family",
                        value = familyValue,
                        color = MaterialTheme.colorScheme.primary,
                        modifier = it,
                    )
                })))
            }

            // ---- The connected picture ----
            if (insights.isNotEmpty()) item { InsightsCard(insights) }

            // ---- Active Threat Cards ----
            if (uncertain>0) item {
                TextButton({ nav.go("log") }) { Text("Needs review · $uncertain older warnings") }
            }
            if (recentThreats.isNotEmpty()) {
                item {
                    Text(
                        "Threats in the last 7 days", modifier = Modifier.asHeading(),
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
                // Tap: open what it's about (the map for a tracker). Swipe it away or tap X to dismiss it.
                items(recentThreats.take(3), key = { it.id }) { e ->
                    ThreatCard(e, onOpen = { app.vigil.security.ui.openEvent(e) }, onDismiss = { Thread { runCatching { app.vigil.security.core.EventLog.dismiss(e.id) } }.start() })
                }
                if (threatEvents.size > 3) {
                    item {
                        TextButton(
                            onClick = { nav.go("log") },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text("View all ${threatEvents.size} threats")
                            Spacer(Modifier.width(4.dp))
                            Icon(Icons.Filled.ArrowForward, null, Modifier.size(16.dp))
                        }
                    }
                }
            } else {
                item {
                    SectionCard {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            Icon(Icons.Filled.CheckCircle, null, tint = Mint, modifier = Modifier.size(24.dp))
                            Text(
                                "No medium or high-risk events in the last 7 days.",
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }

            // Protection centers reuse existing licensed navigation destinations.
            item { Text("Protection centers", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold) }
            items(protectionCenters) { center ->
                var expanded by remember(center.title) { mutableStateOf(false) }
                SectionCard {
                    Column(Modifier.fillMaxWidth()) {
                        TextButton(onClick = { expanded = !expanded }, modifier = Modifier.fillMaxWidth().expands(expanded)) {
                            Text(center.title, modifier = Modifier.weight(1f))
                            Text(if (expanded) "−" else "+", Modifier.decorative())
                        }
                        if (expanded) {
                            center.tools.forEach { tool ->
                                TextButton(onClick = { nav.go(tool.second) }, modifier = Modifier.fillMaxWidth()) { Text(tool.first) }
                            }
                            if (center.title == "AI Shield") Text("Media indicators are experimental. Check the original source before acting.", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }

            // ---- Recent Activity Feed ----
            item {
                Text(
                    "Recent Activity",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.padding(top = 4.dp).asHeading(),
                )
            }
            val recentActivity = events.take(5)
            if (recentActivity.isEmpty()) {
                item {
                    Text(
                        "No recent activity recorded.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            items(recentActivity.size) { i ->
                SectionCard { EventRow(recentActivity[i]) }
            }

            // Bottom spacer for nav bar
            item { Spacer(Modifier.height(16.dp)) }
        }
    }
}

// ---- Animated Security Score Card ----
@Composable
private fun AnimatedSecurityScoreCard(
    score: Int,
    severity: Severity,
    factors: List<SecurityScore.Factor>,
    onFix: (String) -> Unit,
) {
    val animatedProgress by animateFloatAsState(
        targetValue = score / 100f,
        animationSpec = tween(durationMillis = 1200, easing = FastOutSlowInEasing),
        label = "scoreAnim",
    )

    val scoreColor by animateColorAsState(
        targetValue = when {
            score >= 80 -> Color(0xFF4CAF50).readable()
            score >= 50 -> Color(0xFFFFC107).readable()
            else -> Color(0xFFFF5252).readable()
        },
        animationSpec = tween(600),
        label = "scoreColor",
    )

    // Pulsing glow for the ring
    val infiniteTransition = rememberInfiniteTransition(label = "scoreGlow")
    val glowAlpha by infiniteTransition.animateFloat(
        initialValue = 0.15f,
        targetValue = 0.35f,
        animationSpec = infiniteRepeatable(
            animation = tween(2000, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse,
        ),
        label = "glowPulse",
    )

    SectionCard {
        Column(
            Modifier.fillMaxWidth(),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Spacer(Modifier.height(12.dp))

            // Canvas-based animated ring with glow
            val ring = if (largeText()) 250.dp else 180.dp   // the words inside it need the room
            Box(
                modifier = Modifier.size(ring).picture("Security Score, $score out of 100"),
                contentAlignment = Alignment.Center,
            ) {
                val trackColor = MaterialTheme.colorScheme.outlineVariant
                Canvas(Modifier.fillMaxSize().decorative()) {
                    val strokeW = 14.dp.toPx()
                    val glowStrokeW = 22.dp.toPx()
                    val padding = glowStrokeW / 2
                    val arcSize = Size(size.width - glowStrokeW, size.height - glowStrokeW)
                    val topLeft = Offset(padding, padding)

                    // Outer glow behind the arc
                    drawArc(
                        color = scoreColor.copy(alpha = glowAlpha),
                        startAngle = -90f,
                        sweepAngle = 360f * animatedProgress,
                        useCenter = false,
                        topLeft = topLeft,
                        size = arcSize,
                        style = Stroke(width = glowStrokeW, cap = StrokeCap.Round),
                    )

                    // Track
                    drawArc(
                        color = trackColor,
                        startAngle = -90f,
                        sweepAngle = 360f,
                        useCenter = false,
                        topLeft = topLeft,
                        size = arcSize,
                        style = Stroke(width = strokeW, cap = StrokeCap.Round),
                    )

                    // Animated fill
                    drawArc(
                        brush = Brush.sweepGradient(
                            listOf(scoreColor.copy(alpha = 0.4f), scoreColor),
                        ),
                        startAngle = -90f,
                        sweepAngle = 360f * animatedProgress,
                        useCenter = false,
                        topLeft = topLeft,
                        size = arcSize,
                        style = Stroke(width = strokeW, cap = StrokeCap.Round),
                    )
                }

                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Text(
                        "$score",
                        style = MaterialTheme.typography.displayLarge,
                        fontWeight = FontWeight.Bold,
                        color = scoreColor,
                        letterSpacing = (-2).sp,
                    )
                    Text(
                        "Security Score",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            Spacer(Modifier.height(12.dp))

            // Score label
            Text(
                when {
                    score >= 85 -> "Well protected"
                    score >= 65 -> "Good, a few gaps"
                    score >= 40 -> "Needs attention"
                    else -> "Significant gaps"
                },
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Medium,
                color = scoreColor,
            )

            // Protections that are not actually running right now — each one is a tappable fix
            val unmet = factors.filter { !it.ok && it.inPlan }
            if (unmet.isNotEmpty()) {
                Spacer(Modifier.height(8.dp))
                unmet.take(if (Prefs.expertMode) unmet.size else 3).forEach { f ->
                    TextButton(onClick = { onFix(f.label) }) {
                        Text("${f.label} is not active (-${f.weight}) — fix", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.labelMedium)
                    }
                }
            }

            Spacer(Modifier.height(8.dp))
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
private fun ThreatCardBody(event: app.vigil.security.core.SecurityEvent, onOpen: () -> Unit, onDismiss: () -> Unit) {
    val badgeColor = when (event.severity) {
        Severity.CRITICAL, Severity.HIGH -> Color(0xFFFF5252).readable()
        Severity.MEDIUM -> Color(0xFFFFC107).readable()
        else -> Color(0xFF4CAF50).readable()
    }
    Card(
        modifier = Modifier.fillMaxWidth().clickable(role = Role.Button, onClick = onOpen),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
        ),
    ) {
        Row(
            Modifier
                .fillMaxWidth()
                .padding(start = 16.dp, top = 16.dp, bottom = 16.dp, end = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(
                Modifier
                    .size(10.dp)
                    .clip(CircleShape)
                    .background(badgeColor),
            )
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                if (largeText()) Text(event.severity.name, style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold, color = badgeColor)
                Text(
                    event.title,
                    style = MaterialTheme.typography.bodyLarge,
                    fontWeight = FontWeight.Medium,
                    maxLines = roomyLines(1),
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    shownDetail(event),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = roomyLines(2),
                    overflow = TextOverflow.Ellipsis,
                )
            }
            if (!largeText()) Surface(
                shape = RoundedCornerShape(8.dp),
                color = badgeColor.copy(alpha = 0.15f),
            ) {
                Text(
                    event.severity.name,
                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                    style = MaterialTheme.typography.labelSmall,
                    fontWeight = FontWeight.Bold,
                    color = badgeColor,
                )
            }
            IconButton(onClick = onDismiss) { Icon(Icons.Filled.Close, contentDescription = "Dismiss", tint = MaterialTheme.colorScheme.onSurfaceVariant) }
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
    app.vigil.security.ui.SectionCard(title = "What Vigil sees across all your protection") {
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

