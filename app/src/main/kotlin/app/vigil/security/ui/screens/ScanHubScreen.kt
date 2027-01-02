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
    val highRiskApps: Int?,
    val networkThreats: List<String>,
    val networkNotes: List<String>?,
    val rootDetected: Boolean,
    val integrityIssues: List<String>,
    val btAlerts: Int,
    val btMonitoring: Boolean,
    val btLocated: Boolean,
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
            val audits = runCatching { PermissionAuditor.audit(appCtx) }.getOrNull()
            scanProgress.value = 0.85f

            scanStage.value = "Checking Wi-Fi and cellular networks…"
            val network = runCatching { NetworkThreatDetector.scanReport(appCtx) }.getOrNull()
            scanProgress.value = 1f

            scanSummary.value = FullScanSummary(
                finishedAt = System.currentTimeMillis(),
                appsChecked = stalker?.totalAppsScanned ?: audits.orEmpty().size,
                stalkerThreats = stalker?.threats ?: emptyList(),
                highRiskApps = audits?.count { it.severity >= Severity.HIGH },
                networkThreats = network?.findings.orEmpty().map { it.title }.distinct(),
                networkNotes = network?.limitations,
                rootDetected = stalker?.rootDetected ?: false,
                integrityIssues = stalker?.integrityIssues ?: emptyList(),
                btAlerts = BluetoothTracker.alerts.value.size,
                btMonitoring = BluetoothTracker.monitoring.value && BluetoothTracker.lastError.value == null,
                btLocated = BluetoothTracker.locationAvailable.value,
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
    val sections = rememberHubSections()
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
        topBar = { HubTopBar(sections, "Scan") },
    ) { pad ->
        HubList(
            sections,
            Modifier
                .fillMaxSize()
                .padding(pad),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            if (sections.atMenu) {
                // ---- Full Scan Button ----
                item {
                    app.vigil.security.ui.SecurityPanel {
                        app.vigil.security.ui.ScanDial(if (scanning) animatedScanProgress else null)
                        Text(
                            if (scanning) "Scanning…" else "Device security scan",
                            modifier = Modifier.announced().asHeading(),
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold,
                            color = Color.White,
                        )
                        Text(
                            if (scanning) stage.ifBlank { "Working…" }
                            else "Check apps, permissions, device integrity and networks",
                            style = MaterialTheme.typography.bodyMedium,
                            color = Color.White,
                        )
                        if (!scanning) Button(
                            onClick = {
                                val missing = RadarPermissions.missing(context)
                                if (missing.isNotEmpty()) {
                                    try { permLauncher.launch(missing) } catch (_: Exception) { startFullScan(context, true) }
                                } else startFullScan(context, false)
                            },
                            shape = RoundedCornerShape(14.dp),
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 52.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = app.vigil.security.ui.SignalBlue,
                                contentColor = Color.White,
                            ),
                        ) {
                            Icon(Icons.Outlined.CropFree, null, Modifier.size(20.dp))
                            Spacer(Modifier.width(8.dp))
                            Text("Start device scan", fontWeight = FontWeight.SemiBold)
                        }
                    }
                }

                // ---- Results of the last scan ----
                item {
                    val r = summary
                    if (r == null) {
                        Text(
                            "Choose a specific check below.",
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

                item { app.vigil.security.ui.FeatureCard(Icons.Outlined.Search, "ShieldLark Detective", "Check a request, screenshot or payment") { nav.go("detective") } }
            }
            hubGroup(sections, "Privacy and removal", "Data Broker Removal, app notices and ShieldLark activity") {
                item { app.vigil.security.ui.FeatureCard(Icons.Outlined.Lock, "Data Broker Removal", "Find your listings and track removal requests") { nav.go("brokers") } }
                item { app.vigil.security.ui.FeatureCard(Icons.Outlined.SwapVert, "Live traffic", "See what the phone and ShieldLark send and receive") { nav.go("live_traffic") } }
                item { app.vigil.security.ui.FeatureCard(Icons.Outlined.Lock, "ShieldLark privacy activity", "Review recent checks and pause optional monitoring") { nav.go("privacy_activity") } }
                item { app.vigil.security.ui.FeatureCard(Icons.Outlined.Search, "App privacy notices", "Check individual apps for data sales, sharing and opt-outs") { nav.go("app_notices") } }
            }
            hubGroup(sections, "Messages and payments", "Links, messages, camera and receipts") {
                item {
                    ScanFeatureCard(
                        icon = Icons.Outlined.Link,
                        title = "Link scanner",
                        description = "Check URLs for phishing, malware, and tracking",
                        tint = Color(0xFF42A5F5).readable(),
                    ) { nav.go("links") }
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
                        icon = Icons.Outlined.Receipt,
                        title = "Receipt verifier",
                        description = planPrefix(Licensing.Feature.RECEIPT) + "Check receipts and payment screenshots for signs of forgery",
                        tint = Mint,
                    ) { nav.go("receipt") }
                }
                item {
                    ScanFeatureCard(
                        icon = Icons.Outlined.Psychology,
                        title = "Scam intelligence",
                        description = planPrefix(Licensing.Feature.SCAM_INTEL) + "Check messages against known scam patterns",
                        tint = Color(0xFF7E57C2).readable(),
                    ) { nav.go("scam_intel") }
                }
            }
            hubGroup(sections, "Files and privacy", "Documents, installed apps and breaches") {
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
                        icon = Icons.Outlined.SecurityUpdate,
                        title = "Breach monitor",
                        description = planPrefix(Licensing.Feature.BREACH_MONITOR) + "Check if credentials have appeared in data breaches",
                        tint = Color(0xFFFF7043).readable(),
                    ) { nav.go("breach") }
                }
            }
            hubGroup(sections, "Device and surroundings", "Trackers, networks, maps, drones and sensors") {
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
                        icon = Icons.Outlined.Visibility, title = "Sensor vision",
                        description = "Low light, motion, magnetic field and external thermal imaging", tint = Mint,
                    ) { nav.go("sensor_vision") }
                }
            }
            hubGroup(sections, "Activity totals", "Threats, scams and receipts") {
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
                            label = "Scams detected",
                            color = Color(0xFFFFC107).readable(),
                            modifier = it,
                        )
                    }, {
                        ScanStatCard(
                            value = "${receiptStats.totalScanned}",
                            label = "Receipts scanned",
                            color = Mint,
                            modifier = it,
                        )
                    }))
                }
            }

            item { Spacer(Modifier.height(16.dp)) }
        }
    }
}

@Composable
private fun ResultLine(label: String, value: String, bad: Boolean, incomplete: Boolean = false) {
    Row(Modifier.fillMaxWidth().semantics(mergeDescendants = true) { }, horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
        Text(label, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
        Text(
            value,
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = FontWeight.SemiBold,
            color = when {
                bad -> Color(0xFFFF5252).readable()
                incomplete -> MaterialTheme.colorScheme.onSurfaceVariant
                else -> Mint
            },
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
            r.error?.let { problem ->
                Text("App scan failed", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                app.vigil.security.ui.PrivateDetails { Text(raw(problem), style = MaterialTheme.typography.bodySmall) }
            }
            val appsChecked = r.error == null && r.appsChecked > 0
            val networkLimited = r.limitedByPermissions || !r.networkNotes.isNullOrEmpty()
            ResultLine("Apps checked", "${r.appsChecked}", false, !appsChecked)
            ResultLine(
                "Stalkerware / suspicious apps",
                scanResultText(r.stalkerThreats.size, appsChecked),
                r.stalkerThreats.isNotEmpty(), !appsChecked
            )
            ResultLine("Apps with high-risk permissions", r.highRiskApps?.toString() ?: "Not checked", (r.highRiskApps ?: 0) > 0, r.highRiskApps == null)
            ResultLine("Wi-Fi / cellular threats", scanResultText(r.networkThreats.size, r.networkNotes != null, networkLimited),
                r.networkThreats.isNotEmpty(), networkLimited || r.networkNotes == null)
            ResultLine("Root access", when {
                r.rootDetected -> "Detected"
                !appsChecked -> "Not checked"
                else -> "Not detected"
            }, r.rootDetected, !appsChecked)
            ResultLine(
                "Bluetooth trackers following you",
                when {
                    r.btAlerts > 0 -> "${r.btAlerts} alert(s)"
                    !r.btMonitoring -> "Monitoring is off"
                    !r.btLocated -> "Limited check"
                    else -> "No alerts so far"
                }, r.btAlerts > 0, !r.btMonitoring || !r.btLocated,
            )
            if (r.limitedByPermissions) {
                Text(
                    "Location / Bluetooth / nearby-device permission was not granted, so Wi-Fi, cellular and Bluetooth checks were limited.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (!r.networkNotes.isNullOrEmpty()) {
                var showLimits by remember(r.finishedAt) { mutableStateOf(false) }
                TextButton({ showLimits = !showLimits }) { Text(if (showLimits) "Hide scan limits" else "What was skipped?") }
                if (showLimits) {
                    app.vigil.security.ui.PrivateContent()
                    r.networkNotes.forEach { Text(it, style = MaterialTheme.typography.bodySmall) }
                }
            }
            if (r.networkThreats.isNotEmpty() || r.integrityIssues.isNotEmpty() || r.stalkerThreats.isNotEmpty()) {
                app.vigil.security.ui.PrivateDetails {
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
                }
            }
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
            containerColor = MaterialTheme.colorScheme.surface,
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

            Icon(Icons.Filled.ChevronRight, null, Modifier.size(20.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}
