package app.vigil.security.ui.screens

import app.vigil.security.i18n.raw
import android.content.Context
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.semantics.*
import androidx.compose.ui.unit.dp
import androidx.navigation.NavHostController
import app.vigil.security.core.EventLog
import app.vigil.security.core.RadarPermissions
import app.vigil.security.core.Severity
import app.vigil.security.license.Licensing
import app.vigil.security.privacy.PermissionAuditor
import app.vigil.security.radar.BluetoothTracker
import app.vigil.security.radar.NetworkThreatDetector
import app.vigil.security.radar.StalkerwareScanner
import app.vigil.security.receipt.ReceiptScanner
import app.vigil.security.scamintel.ScamIntelligence
import app.vigil.security.ui.go
import app.vigil.security.ui.theme.Mint
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import java.text.DateFormat
import java.util.Date
import app.vigil.security.ui.theme.readable
import app.vigil.security.ui.roomyLines
import app.vigil.security.ui.announced
import app.vigil.security.ui.decorative
import app.vigil.security.ui.SideBySide
import app.vigil.security.ui.asHeading

// ============================================================================
// ScanHubScreen — Scan & Monitor Hub
// The full scan runs the real engines (StalkerwareScanner, PermissionAuditor, NetworkThreatDetector) and reports
// exactly what they found. Nothing on this screen is simulated.
// ============================================================================

private data class FullScanSummary(
    val finishedAt: Long,
    val appsChecked: Int,
    val stalkerThreats: List<StalkerwareScanner.AppThreat>,
    val highRiskApps: Int,
    val networkThreats: List<String>,
    val rootDetected: Boolean,
    val integrityIssues: List<String>,
    val btAlerts: Int,
    val btMonitoring: Boolean,
    val limitedByPermissions: Boolean,
    val error: String?,
)

// Scan state lives outside the composable so a running scan finishes (and its result is kept) if the user leaves the tab.
private val scanScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
private val scanRunning = MutableStateFlow(false)
private val scanProgress = MutableStateFlow(0f)
private val scanStage = MutableStateFlow("")
private val scanSummary = MutableStateFlow<FullScanSummary?>(null)

private fun startFullScan(ctx: Context, limitedByPermissions: Boolean) {
    if (scanRunning.value) return
    scanRunning.value = true
    scanProgress.value = 0f
    val appCtx = ctx.applicationContext
    scanScope.launch {
        try {
            scanStage.value = "Checking installed apps for stalkerware and spyware…"
            val progressJob = launch { StalkerwareScanner.progress.collect { scanProgress.value = it * 0.7f } }
            var error: String? = null
            val stalker = try { StalkerwareScanner.runFullScan(appCtx) } catch (e: Exception) { error = e.message ?: "App scan failed"; null }
            progressJob.cancel()
            scanProgress.value = 0.7f

            scanStage.value = "Auditing app permissions…"
            val audits = runCatching { PermissionAuditor.audit(appCtx) }.getOrDefault(emptyList())
            scanProgress.value = 0.85f

            scanStage.value = "Checking Wi-Fi and cellular networks…"
            val netThreats = runCatching { NetworkThreatDetector.scanNow(appCtx) }.getOrDefault(emptyList())
            val net = netThreats.map { it.title }.distinct()
            scanProgress.value = 1f

            scanSummary.value = FullScanSummary(
                finishedAt = System.currentTimeMillis(),
                appsChecked = stalker?.totalAppsScanned ?: audits.size,
                stalkerThreats = stalker?.threats ?: emptyList(),
                highRiskApps = audits.count { it.severity >= Severity.HIGH },
                networkThreats = net,
                rootDetected = stalker?.rootDetected ?: false,
                integrityIssues = stalker?.integrityIssues ?: emptyList(),
                btAlerts = BluetoothTracker.alerts.value.size,
                btMonitoring = BluetoothTracker.monitoring.value,
                limitedByPermissions = limitedByPermissions,
                error = error,
            )
        } finally {
            scanStage.value = ""
            scanRunning.value = false
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ScanHubScreen(nav: NavHostController) {
    val context = LocalContext.current
    val events = app.vigil.security.ui.screens.currentActivity()
    val scanning by scanRunning.collectAsState()
    val stage by scanStage.collectAsState()
    val summary by scanSummary.collectAsState()
    val rawProgress by scanProgress.collectAsState()
    val scamStats by ScamIntelligence.stats.collectAsState()
    val receiptStats by ReceiptScanner.stats.collectAsState()

    // Location / Bluetooth / nearby-Wi-Fi permissions are requested when the user starts a scan, not when the tab opens.
    val permLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) {
        startFullScan(context, RadarPermissions.missing(context).isNotEmpty())
    }

    val weekAgo = System.currentTimeMillis() - 7 * 86_400_000L
    val threats7d = events.count { it.ts > weekAgo && it.severity >= Severity.MEDIUM && with(app.vigil.security.core.EventLog) { it.isThreatEvent() } }

    val animatedScanProgress by animateFloatAsState(
        targetValue = rawProgress,
        animationSpec = tween(200),
        label = "scanProg",
    )

    Scaffold(
        topBar = {
            TopAppBar(
                navigationIcon = { Box(Modifier.padding(start=16.dp,end=8.dp)) { app.vigil.security.ui.BrandMark() } },
                title = {
                    Text(
                        "Scan & Monitor", modifier = Modifier.asHeading(),
                        style = MaterialTheme.typography.headlineMedium,
                        fontWeight = FontWeight.Bold,
                    )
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
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            // ---- Stats Row (all from real stores) ----
            item {
                SideBySide(spacing = 10.dp, pieces = arrayOf({
                    ScanStatCard(
                        value = "$threats7d",
                        label = "Threats (7 days)",
                        color = Color(0xFFFF5252).readable(),
                        modifier = it,
                    )
                }, {
                    ScanStatCard(
                        value = "${scamStats.totalDetected}",
                        label = "Scams Detected",
                        color = Color(0xFFFFC107).readable(),
                        modifier = it,
                    )
                }, {
                    ScanStatCard(
                        value = "${receiptStats.totalScanned}",
                        label = "Receipts Scanned",
                        color = Mint,
                        modifier = it,
                    )
                }))
            }

            item {
                ScanFeatureCard(
                    icon = Icons.Outlined.Visibility, title = "Sensor vision",
                    description = "Low light, motion, magnetic field and external thermal imaging", tint = Mint,
                ) { nav.go("sensor_vision") }
            }
            // ---- Full Scan Button ----
            item {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(20.dp),
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.primaryContainer,
                    ),
                ) {
                    Column(
                        Modifier
                            .fillMaxWidth()
                            .padding(24.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Box(
                            modifier = Modifier.sizeIn(minWidth = 120.dp, minHeight = 120.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            if (scanning) {
                                val infiniteTransition = rememberInfiniteTransition(label = "scanSpin")
                                val rotation by infiniteTransition.animateFloat(
                                    initialValue = 0f,
                                    targetValue = 360f,
                                    animationSpec = infiniteRepeatable(
                                        animation = tween(1500, easing = FastOutSlowInEasing),
                                        repeatMode = RepeatMode.Restart,
                                    ),
                                    label = "scanRotation",
                                )
                                val trackColor = MaterialTheme.colorScheme.onPrimaryContainer.copy(alpha = 0.15f)
                                val arcColor = MaterialTheme.colorScheme.onPrimaryContainer

                                Canvas(Modifier.size(120.dp).semantics { progressBarRangeInfo = ProgressBarRangeInfo(animatedScanProgress.coerceIn(0f, 1f), 0f..1f) }) {
                                    val strokeW = 6.dp.toPx()
                                    val pad2 = strokeW / 2
                                    val arcSz = Size(size.width - strokeW, size.height - strokeW)
                                    val tl = Offset(pad2, pad2)

                                    drawArc(trackColor, 0f, 360f, false, tl, arcSz, style = Stroke(strokeW, cap = StrokeCap.Round))
                                    drawArc(arcColor, rotation, (animatedScanProgress * 360f).coerceAtLeast(20f), false, tl, arcSz, style = Stroke(strokeW, cap = StrokeCap.Round))
                                }

                                Text(
                                    "${(animatedScanProgress * 100).toInt()}%",
                                    modifier = Modifier.decorative(),   // the ring says it
                                    style = MaterialTheme.typography.headlineMedium,
                                    fontWeight = FontWeight.Bold,
                                    color = MaterialTheme.colorScheme.onPrimaryContainer,
                                )
                            } else {
                                Icon(
                                    Icons.Outlined.Radar,
                                    contentDescription = null,
                                    modifier = Modifier.size(64.dp),
                                    tint = MaterialTheme.colorScheme.onPrimaryContainer,
                                )
                            }
                        }

                        Spacer(Modifier.height(16.dp))

                        Text(
                            if (scanning) "Scanning..." else "Full Security Scan",
                            modifier = Modifier.announced().asHeading(),
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onPrimaryContainer,
                        )

                        Spacer(Modifier.height(4.dp))
                        Text(
                            if (scanning) stage.ifBlank { "Working…" }
                            else "Stalkerware and spyware apps, risky permissions, rooting, Wi-Fi and cellular threats",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onPrimaryContainer,
                        )

                        Spacer(Modifier.height(16.dp))

                        Button(
                            onClick = {
                                val missing = RadarPermissions.missing(context)
                                if (missing.isNotEmpty()) {
                                    try { permLauncher.launch(missing) } catch (_: Exception) { startFullScan(context, true) }
                                } else startFullScan(context, false)
                            },
                            enabled = !scanning,
                            shape = RoundedCornerShape(14.dp),
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 52.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = MaterialTheme.colorScheme.onPrimaryContainer,
                                contentColor = MaterialTheme.colorScheme.primaryContainer,
                            ),
                        ) {
                            if (scanning) {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(20.dp),
                                    strokeWidth = 2.dp,
                                    color = MaterialTheme.colorScheme.primaryContainer,
                                )
                                Spacer(Modifier.width(8.dp))
                                Text("Scanning...", fontWeight = FontWeight.SemiBold)
                            } else {
                                Icon(Icons.Outlined.PlayArrow, null, Modifier.size(20.dp))
                                Spacer(Modifier.width(8.dp))
                                Text("Start Full Scan", fontWeight = FontWeight.SemiBold)
                            }
                        }
                    }
                }
            }

            // ---- Results of the last scan ----
            item {
                val r = summary
                if (r == null) {
                    Text(
                        "Not scanned yet. Run a full scan to see what Vigil finds on this device.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    // An app the person marked "I know this app" leaves this list right away.
                    val trusted by app.vigil.security.core.Prefs.trustedAppsFlow.collectAsState()
                    val shown = r.copy(stalkerThreats = r.stalkerThreats.filter { it.packageName !in trusted || it.category == "known_stalkerware" || it.category == "known_malware" })
                    ScanResultsCard(shown, onFix = { intent -> context.safeStart(intent) }, onOpen = { nav.go(it) })
                }
            }

            // ---- Scan Cards ----
            item {
                Text(
                    "Individual Scans",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.padding(top = 4.dp).asHeading(),
                )
            }

            item {
                ScanFeatureCard(
                    icon = Icons.Outlined.PhotoCamera,
                    title = "Look at this",
                    description = "Check a letter, sign, QR code or bill with the camera",
                    tint = Color(0xFF5C6BC0).readable(),
                ) { nav.go("look") }
            }
            item {
                ScanFeatureCard(
                    icon = Icons.Outlined.VisibilityOff,
                    title = "Safe to share",
                    description = "Cover card numbers, IDs, addresses and hidden location in a photo or PDF before you send it",
                    tint = Color(0xFF00838F).readable(),
                ) { nav.go("safe_share") }
            }
            item {
                ScanFeatureCard(
                    icon = Icons.Outlined.Description,
                    title = "Scan files & documents",
                    description = planPrefix(Licensing.Feature.FILE_SCAN) + "PDF, Word, Excel, pictures, ZIPs, apps: known harmful files, hidden programs, macros, scams",
                    tint = Color(0xFF7E57C2).readable(),
                ) { nav.go("filescan") }
            }
            item {
                ScanFeatureCard(
                    icon = Icons.Outlined.Apps,
                    title = "Check visible apps",
                    description = planPrefix(Licensing.Feature.FILE_SCAN) + "What the apps on this phone are built to do, and whether one hides something",
                    tint = Color(0xFF26A69A).readable(),
                ) { nav.go("app_check") }
            }
            item {
                ScanFeatureCard(
                    icon = Icons.Outlined.Radar,
                    title = "Threat Radar",
                    description = planPrefix(Licensing.Feature.THREAT_RADAR) + "Scan nearby networks and Bluetooth for threats",
                    tint = Color(0xFFEF5350).readable(),
                ) { nav.go("threat_radar") }
            }
            item {
                ScanFeatureCard(
                    icon = Icons.Outlined.Radar,
                    title = "Cell Guard",
                    description = "Alerts for fake cell towers (IMSI catchers) and forced 2G, from the status bar",
                    tint = Color(0xFF00897B).readable(),
                ) { nav.go("cell_guard") }
            }
            item {
                ScanFeatureCard(
                    icon = Icons.Outlined.Radar,
                    title = "Am I being followed?",
                    description = "Check for hidden trackers, spy apps and who can see your location",
                    tint = Color(0xFFC62828).readable(),
                ) { nav.go("followed") }
            }
            item {
                ScanFeatureCard(
                    icon = Icons.Outlined.Map,
                    title = "Satellite map",
                    description = "Search any place live, switch between satellite and street view, and save areas to use offline",
                    tint = Color(0xFF2E7D32).readable(),
                ) { nav.go("map") }
            }
            item {
                ScanFeatureCard(
                    icon = Icons.Outlined.Flight,
                    title = "Drone Watch",
                    description = "See drones flying near you, where the pilot is, and when one keeps coming back",
                    tint = Color(0xFF3949AB).readable(),
                ) { nav.go("drone_watch") }
            }
            item {
                ScanFeatureCard(
                    icon = Icons.Outlined.Receipt,
                    title = "Receipt Verifier",
                    description = planPrefix(Licensing.Feature.RECEIPT) + "Check receipts and payment screenshots for signs of forgery",
                    tint = Mint,
                ) { nav.go("receipt") }
            }
            item {
                ScanFeatureCard(
                    icon = Icons.Outlined.Psychology,
                    title = "Scam Intelligence",
                    description = planPrefix(Licensing.Feature.SCAM_INTEL) + "Check messages against known scam patterns",
                    tint = Color(0xFF7E57C2).readable(),
                ) { nav.go("scam_intel") }
            }
            item {
                ScanFeatureCard(
                    icon = Icons.Outlined.Link,
                    title = "Link Scanner",
                    description = "Check URLs for phishing, malware, and tracking",
                    tint = Color(0xFF42A5F5).readable(),
                ) { nav.go("links") }
            }
            item {
                ScanFeatureCard(
                    icon = Icons.Outlined.SecurityUpdate,
                    title = "Breach Monitor",
                    description = planPrefix(Licensing.Feature.BREACH_MONITOR) + "Check if credentials have appeared in data breaches",
                    tint = Color(0xFFFF7043).readable(),
                ) { nav.go("breach") }
            }

            // Bottom spacer
            item { Spacer(Modifier.height(16.dp)) }
        }
    }
}

@Composable
private fun ResultLine(label: String, value: String, bad: Boolean) {
    Row(Modifier.fillMaxWidth().semantics(mergeDescendants = true) { }, horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
        Text(label, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
        Text(
            value,
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = FontWeight.SemiBold,
            color = if (bad) Color(0xFFFF5252).readable() else Mint,
        )
    }
}

@Composable
private fun ScanResultsCard(r: FullScanSummary, onFix: (android.content.Intent) -> Unit, onOpen: (String) -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f)),
    ) {
        Column(Modifier.fillMaxWidth().announced().padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(
                "Last scan · ${DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(r.finishedAt))}",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
            )
            r.error?.let { Text("App scan failed: $it", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
            ResultLine("Apps checked", "${r.appsChecked}", false)
            ResultLine(
                "Stalkerware / suspicious apps",
                if (r.stalkerThreats.isEmpty()) "None found" else "${r.stalkerThreats.size} found",
                r.stalkerThreats.isNotEmpty(),
            )
            ResultLine("Apps with high-risk permissions", "${r.highRiskApps}", r.highRiskApps > 0)
            ResultLine("Wi-Fi / cellular threats", if (r.networkThreats.isEmpty()) "None found" else "${r.networkThreats.size} found", r.networkThreats.isNotEmpty())
            ResultLine("Root access", if (r.rootDetected) "Detected" else "Not detected", r.rootDetected)
            ResultLine(
                "Bluetooth trackers following you",
                if (!r.btMonitoring && r.btAlerts == 0) "Monitoring is off" else if (r.btAlerts == 0) "None" else "${r.btAlerts} alert(s)",
                r.btAlerts > 0,
            )
            if (r.limitedByPermissions) {
                Text(
                    "Location / Bluetooth / nearby-device permission was not granted, so Wi-Fi, cellular and Bluetooth checks were limited.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            r.networkThreats.take(3).forEach { Text("• $it", style = MaterialTheme.typography.bodySmall, color = Color(0xFFFF5252).readable()) }
            r.integrityIssues.take(4).forEach { Text("• $it", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
            r.stalkerThreats.take(5).forEach { t ->
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.4f))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(raw(t.appName), fontWeight = FontWeight.Medium, maxLines = roomyLines(1), overflow = TextOverflow.Ellipsis)
                        Text(
                            t.reasons.firstOrNull() ?: t.category,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = roomyLines(2),
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    var fixing by remember { mutableStateOf(false) }
                    TextButton(onClick = { fixing = true }) { Text("Fix") }
                    if (fixing) AppThreatFixSheet(t) { fixing = false }
                }
            }
            if (r.stalkerThreats.size > 5) Text("+ ${r.stalkerThreats.size - 5} more — see Threat Radar", style = MaterialTheme.typography.bodySmall)
            TextButton(onClick = { onOpen("privacy") }) { Text("Review app permissions") }
        }
    }
}

// ---- Stat Card ----
@Composable
private fun ScanStatCard(
    value: String,
    label: String,
    color: Color,
    modifier: Modifier = Modifier,
) {
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(14.dp),
        color = color.copy(alpha = 0.10f),
    ) {
        Column(
            Modifier.padding(horizontal = 12.dp, vertical = 14.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text(
                value,
                style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.Bold,
                color = color,
            )
            Spacer(Modifier.height(2.dp))
            Text(
                label,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = roomyLines(2),
                textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

// ---- Scan Feature Card ----
@Composable
private fun ScanFeatureCard(
    icon: ImageVector,
    title: String,
    description: String,
    tint: Color,
    onClick: () -> Unit,
) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 2.dp),
        shape = RoundedCornerShape(16.dp),
        onClick = onClick,
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.40f),
        ),
    ) {
        Row(
            Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(
                Modifier
                    .size(48.dp)
                    .clip(RoundedCornerShape(14.dp))
                    .background(tint.copy(alpha = 0.12f)),
                contentAlignment = Alignment.Center,
            ) {
                Icon(icon, null, modifier = Modifier.size(24.dp), tint = tint)
            }

            Spacer(Modifier.width(14.dp))

            Column(Modifier.weight(1f)) {
                Text(
                    title,
                    style = MaterialTheme.typography.bodyLarge,
                    fontWeight = FontWeight.Medium,
                )
                Text(
                    description,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            Spacer(Modifier.width(8.dp))

            FilledTonalIconButton(
                onClick = onClick,
                modifier = Modifier.size(48.dp),
                colors = IconButtonDefaults.filledTonalIconButtonColors(
                    containerColor = tint.copy(alpha = 0.12f),
                    contentColor = tint,
                ),
            ) {
                Icon(Icons.Filled.PlayArrow, "Start scan", Modifier.size(18.dp))
            }
        }
    }
}
