@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import app.vigil.security.i18n.tr
import app.vigil.security.i18n.raw
import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.Settings
import android.view.SurfaceHolder
import android.view.SurfaceView
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.*
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Fill
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.nativeCanvas
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.activity.compose.LocalOnBackPressedDispatcherOwner
import app.vigil.security.ai.live.LiveAiCard
import app.vigil.security.ai.live.LiveFacts
import app.vigil.security.ai.live.LiveKind
import app.vigil.security.ai.live.SignalTrend
import app.vigil.security.radar.BluetoothTracker
import app.vigil.security.radar.HiddenCameraDetector
import app.vigil.security.radar.SkimmerDetector
import app.vigil.security.radar.NetworkThreatDetector
import app.vigil.security.radar.StalkerwareScanner
import app.vigil.security.core.Severity
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlin.math.cos
import kotlin.math.pow
import kotlin.math.sin
import kotlin.math.sqrt
import app.vigil.security.ui.roomyLines
import androidx.compose.ui.semantics.*
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.Dialog
import app.vigil.security.ui.spoken
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.barTitleStyle
import app.vigil.security.ui.announced
import app.vigil.security.ui.picture
import app.vigil.security.ui.decorative
import app.vigil.security.ui.SideBySide
import app.vigil.security.ui.largeText

// ── Radar Color Palette ──────────────────────────────────────────────
private val RadarBackground = Color(0xFF0A1A0A)   // a11y-ok: panel
private val RadarDarkSurface = Color(0xFF0D1F0D)   // a11y-ok: panel
private val RadarCardSurface = Color(0xFF112211)   // a11y-ok: panel
private val RadarGreen = Color(0xFF00FF41)   // a11y-on: #112211
private val RadarGreenDim = Color(0xFF00CC33)   // a11y-on: #112211
private val RadarGreenFaint = Color(0xFF004D14)   // a11y-ok: lines and glow, not text
private val RadarGreenMuted = Color(0xFF62B874)   // a11y-on: #112211 quiet text; RadarGreenFaint is for lines only
private val RadarGreenGhost = Color(0xFF002A0B)   // a11y-ok: lines and glow, not text
private val SweepGreen = Color(0xFF00FF41)   // a11y-ok: lines and glow, not text
private val ThreatRed = Color(0xFFFF6B81)   // a11y-on: #112211
private val ThreatRedGlow = Color(0x80FF1744)   // a11y-ok: lines and glow, not text
private val WarningYellow = Color(0xFFFFD600)   // a11y-on: #112211
private val WarningYellowGlow = Color(0x80FFD600)   // a11y-ok: lines and glow, not text
private val SafeGreen = Color(0xFF00E676)   // a11y-on: #112211
private val SafeGreenGlow = Color(0x8000E676)   // a11y-ok: lines and glow, not text
private val CrosshairColor = Color(0xFF00FF41)   // a11y-ok: lines and glow, not text
private val GridLineColor = Color(0x3300FF41)   // a11y-ok: lines and glow, not text
private val SweepTrailColor = Color(0x1A00FF41)   // a11y-ok: lines and glow, not text
private val TextLabelColor = Color(0xBB00FF41)   // a11y-ok: lines and glow, not text

// ── Threat Level for Radar Blips ─────────────────────────────────────
private enum class BlipThreatLevel { SAFE, SUSPICIOUS, THREAT }

// ── Radar Blip Data ──────────────────────────────────────────────────
private data class RadarBlip(
    val id: String,
    val name: String,
    val type: String,
    val mac: String,
    val rssi: Int,
    val txPower: Int = -59,
    val angleDegrees: Float,
    val threatLevel: BlipThreatLevel,
    val firstSeen: String,
    val lastSeen: String,
    val locationCount: Int = 1,
    val category: ScanCategory,
    /** Distance estimated from RSSI (BLE only). Null for on-device findings, which have no signal. */
    val distanceM: Float? = null,
    val onDevice: Boolean = false,
    val reasons: List<String> = emptyList(),
    val packageName: String? = null,
    /** What kind of device (Bluetooth only), for the filter and the grouped list. */
    val kind: app.vigil.security.radar.DeviceKind? = null,
    /** Bluetooth keys this row stands for, closest first: look-alike signals are shown once, with the count. */
    val members: List<String> = emptyList()
)

// ── Scan Categories ──────────────────────────────────────────────────
private enum class ScanCategory(
    val label: String,
    val icon: ImageVector,
    val description: String
) {
    BLUETOOTH("Bluetooth Trackers", Icons.Default.BluetoothSearching, "AirTag, SmartTag, Tile"),
    CAMERA("Hidden Cameras", Icons.Default.CameraAlt, "IR + lens reflection"),
    SKIMMER("Card Skimmers", Icons.Default.CreditCard, "Skimmer radios + magnetometer"),
    NETWORK("Wi-Fi & Network", Icons.Default.Wifi, "Evil twin, rogue AP, IMSI"),
    STALKERWARE("Stalkerware", Icons.Default.VisibilityOff, "Spy app detection")
}

// ── Distance Estimation from RSSI ────────────────────────────────────
private fun rssiToDistance(rssi: Int, txPower: Int = -59, n: Float = 2.5f): Float {
    return 10f.pow((txPower - rssi) / (10f * n))
}

/** Distance for a blip: the tracker's own estimate when present, otherwise from RSSI. */
private fun blipDistance(blip: RadarBlip): Float = blip.distanceM ?: rssiToDistance(blip.rssi, blip.txPower)

private class DetailAction(val label: String, val icon: ImageVector, val color: Color, val onClick: () -> Unit)

private fun buildReportText(b: RadarBlip): String = buildString {
    appendLine("Vigil threat radar report")
    appendLine("Category: ${b.category.label}")
    appendLine("Name: ${b.name}")
    appendLine("Type: ${b.type}")
    if (b.onDevice) appendLine("Package: ${b.packageName ?: "unknown"}")
    else {
        appendLine("Address: ${b.mac}")
        appendLine("Signal: ${b.rssi} dBm (about ${"%.1f".format(blipDistance(b))} m)")
        appendLine("Places seen: ${b.locationCount}")
    }
    appendLine("First seen: ${b.firstSeen}")
    appendLine("Last seen: ${b.lastSeen}")
    b.reasons.forEach { appendLine("- $it") }
}

// ── Distance to Radar Radius Fraction (clamped to 0..1) ─────────────
private fun distanceToRadiusFraction(distanceMeters: Float, maxRange: Float = 100f): Float {
    return (distanceMeters / maxRange).coerceIn(0.05f, 0.95f)
}

// ── Main Screen ──────────────────────────────────────────────────────
@Composable
fun ThreatRadarScreen(onBack: (() -> Unit)? = null) = app.vigil.security.ui.theme.AlwaysDark { RadarScreen(onBack) }

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun RadarScreen(onBack: (() -> Unit)?) {
    val context = LocalContext.current
    val dispatcher = LocalOnBackPressedDispatcherOwner.current?.onBackPressedDispatcher
    val goBack: () -> Unit = onBack ?: { dispatcher?.onBackPressed() }

    val radarPermLauncher = androidx.activity.compose.rememberLauncherForActivityResult(
        androidx.activity.result.contract.ActivityResultContracts.RequestMultiplePermissions()
    ) { }
    LaunchedEffect(Unit) {
        // RadarPermissions covers location + Bluetooth + Wi-Fi + notifications; cell tower reads also need READ_PHONE_STATE.
        val missing = app.vigil.security.core.RadarPermissions.missing(context).toMutableList()
        if (ContextCompat.checkSelfPermission(context, Manifest.permission.READ_PHONE_STATE) != PackageManager.PERMISSION_GRANTED) {
            missing.add(Manifest.permission.READ_PHONE_STATE)
        }
        if (missing.isNotEmpty()) radarPermLauncher.launch(missing.toTypedArray())
    }
    val scope = rememberCoroutineScope()

    // ── Live scanner data ────────────────────────────────────────────
    val btDevices by BluetoothTracker.devices.collectAsState()
    val btMonitoring by BluetoothTracker.monitoring.collectAsState()
    val btError by BluetoothTracker.lastError.collectAsState()
    val stalkerwareScanning by StalkerwareScanner.scanning.collectAsState()
    val stalkerwareResult by StalkerwareScanner.lastResult.collectAsState()
    var fixThreat by remember { mutableStateOf<StalkerwareScanner.AppThreat?>(null) }
    fixThreat?.let { t -> AppThreatFixSheet(t) { fixThreat = null } }
    var findMac by remember { mutableStateOf<String?>(null) }
    findMac?.let { m -> FindTrackerDialog(m) { findMac = null } }
    val stalkerProgress by StalkerwareScanner.progress.collectAsState()
    val netScanning by NetworkThreatDetector.scanning.collectAsState()

    // ── UI state ─────────────────────────────────────────────────────
    var isScanning by remember { mutableStateOf(false) }
    var autoScanEnabled by remember { mutableStateOf(false) }
    // One category at a time (Bluetooth shows only Bluetooth, Wi-Fi only Wi-Fi...). Starts on Bluetooth trackers.
    var selectedCategory by remember { mutableStateOf<ScanCategory?>(ScanCategory.BLUETOOTH) }
    // One live AI card works at a time: the one over all of the radar, or the one of the open tab.
    var aiOnAll by remember { mutableStateOf(true) }
    // The quiet check's notice opens this screen, possibly with no result yet or with an older one that says all is well: show what it found.
    val quietCheck by app.vigil.security.files.AppWatch.status.collectAsState()
    LaunchedEffect(quietCheck?.at) {
        val shown = StalkerwareScanner.lastResult.value
        if (if (shown == null) app.vigil.security.files.AppWatch.hasOpenFinding(context) else app.vigil.security.files.AppWatch.newerThan(context, shown.timestampMs)) {
            selectedCategory = ScanCategory.STALKERWARE; aiOnAll = false
            try { StalkerwareScanner.runFullScan(context) } catch (_: Exception) {}
        }
    }
    var deviceKind by remember { mutableStateOf<app.vigil.security.radar.DeviceKind?>(null) }   // null = all kinds
    var selectedBlip by remember { mutableStateOf<RadarBlip?>(null) }
    var scanProgress by remember { mutableFloatStateOf(0f) }
    var lastFullScanMs by remember { mutableLongStateOf(0L) }
    var scanJob by remember { mutableStateOf<Job?>(null) }
    var scanMessage by remember { mutableStateOf<String?>(null) }

    // Stop every sensor this screen started when the user leaves it (no leaked scans, listeners or camera).
    DisposableEffect(Unit) {
        onDispose {
            // Tracker watch keeps running in its own service after you leave; only a one-off scan stops here.
            if (!app.vigil.security.core.Prefs.trackerWatch) runCatching { BluetoothTracker.stopMonitoring() }
            runCatching { SkimmerDetector.stopScan(context) }
            runCatching { HiddenCameraDetector.stopScan() }
        }
    }

    // ── Threat counts per category ───────────────────────────────────
    val bluetoothThreats = btDevices.count {
        !it.dismissed && (it.alertLevel == BluetoothTracker.AlertLevel.WARNING ||
            it.alertLevel == BluetoothTracker.AlertLevel.ALERT)
    }
    val stalkerwareThreats = stalkerwareResult?.threats?.size ?: 0

    // Live detector state: skimmer/network results only exist after a real scan; camera results come from the live preview
    val skimmerIndicators by SkimmerDetector.indicators.collectAsState()
    val netThreats by NetworkThreatDetector.threats.collectAsState()
    val cameraHistory by HiddenCameraDetector.history.collectAsState()
    // Only camera spots found in the last 30 minutes count: yesterday's hotel room isn't where you are now.
    val cameraThreats = cameraHistory.count { System.currentTimeMillis() - it.timestampMs < 30 * 60_000L }
    // A magnetic reading alone is not a skimmer (phone cases and speakers have magnets); only radio findings count.
    val skimmerThreats = skimmerIndicators.count { it.type != SkimmerDetector.IndicatorType.MAGNETIC_ANOMALY }
    val networkThreats = netThreats.count { it.severity != NetworkThreatDetector.ThreatSeverity.INFO }

    // ── Build radar blips from real scanner data ─────────────────────
    val radarBlips = remember(btDevices, stalkerwareResult) {
        val blips = mutableListOf<RadarBlip>()

        // Bluetooth blips: only devices that are in range now, are a known tracker type, or raised an alert.
        // Distance comes from RSSI. Bluetooth gives no direction, so the angle only spreads devices around the ring.
        btDevices
            // What's around you NOW, plus any tag that is following you. Devices from places you've left disappear.
            .filter { !it.dismissed && (it.inRange || it.alertLevel >= BluetoothTracker.AlertLevel.WARNING) }
            .sortedBy { it.estimatedDistanceM.let { d -> if (d.isNaN()) 999.0 else d } }
            // A phone, watch or pair of earbuds often sends several signals at once: one row each, closest first.
            .groupBy { BluetoothTracker.lookAlikeKey(it) }
            .values
            .take(30)
            .forEach { same ->
                val device = same.first()
                val threat = when (device.alertLevel) {
                    BluetoothTracker.AlertLevel.ALERT -> BlipThreatLevel.THREAT
                    BluetoothTracker.AlertLevel.WARNING -> BlipThreatLevel.SUSPICIOUS
                    else -> BlipThreatLevel.SAFE
                }
                val dist = device.estimatedDistanceM
                blips.add(
                    RadarBlip(
                        id = device.mac,
                        name = BluetoothTracker.labelFor(device),
                        type = device.type.name,
                        mac = device.mac,
                        rssi = device.lastRssi,
                        txPower = if (device.txPower == Int.MIN_VALUE) -59 else device.txPower,
                        angleDegrees = (BluetoothTracker.lookAlikeKey(device).hashCode() % 360).toFloat().let { if (it < 0) it + 360 else it },
                        threatLevel = threat,
                        firstSeen = formatTimestamp(device.firstSeenMs),
                        lastSeen = formatTimestamp(device.lastSeenMs),
                        locationCount = device.distinctLocations,
                        category = ScanCategory.BLUETOOTH,
                        kind = app.vigil.security.radar.DeviceKinds.of(device),
                        distanceM = if (dist.isNaN()) null else dist.toFloat(),
                        members = same.map { it.mac },
                        reasons = listOfNotNull(
                            ("Vigil hears ${same.size} signals that look like this. Phones, watches, earbuds and laptops often " +
                                "send more than one, so there may be fewer devices than signals.").takeIf { same.size > 1 },
                            BluetoothTracker.kindLine(device).takeIf { it.isNotBlank() },
                            device.identity?.let { "How Vigil knows: ${it.how}" },
                            device.reason.takeIf { it.isNotBlank() }
                        )
                    )
                )
            }

        // Stalkerware findings are on this phone, so they sit at the center and carry no signal data.
        stalkerwareResult?.threats?.forEach { threat ->
            blips.add(
                RadarBlip(
                    id = threat.packageName,
                    name = threat.appName,
                    type = threat.category,
                    mac = "ON-DEVICE",
                    rssi = 0,
                    angleDegrees = (threat.packageName.hashCode() % 360).toFloat()
                        .let { if (it < 0) it + 360 else it },
                    threatLevel = when (threat.threatLevel) {
                        StalkerwareScanner.ThreatLevel.CRITICAL,
                        StalkerwareScanner.ThreatLevel.STALKERWARE -> BlipThreatLevel.THREAT
                        StalkerwareScanner.ThreatLevel.SUSPICIOUS -> BlipThreatLevel.SUSPICIOUS
                        else -> BlipThreatLevel.SAFE
                    },
                    firstSeen = "On device",
                    lastSeen = "Now",
                    locationCount = 0,
                    category = ScanCategory.STALKERWARE,
                    onDevice = true,
                    reasons = threat.reasons,
                    packageName = threat.packageName
                )
            )
        }

        blips
    }

    // Filtered blips for selected category
    val categoryBlips = radarBlips.filter { it.category == (selectedCategory ?: ScanCategory.BLUETOOTH) }
    // The kind filter (Trackers, Computers, …) applies to Bluetooth devices, on the radar and in the list.
    val filteredBlips = categoryBlips.filter { deviceKind == null || it.category != ScanCategory.BLUETOOTH || (it.kind ?: app.vigil.security.radar.DeviceKind.OTHER) == deviceKind }

    val totalThreats = bluetoothThreats + cameraThreats + skimmerThreats + networkThreats + stalkerwareThreats
    val skimmerScannedFlag by RadarScanFlags.skimmer.collectAsState()
    val networkScannedFlag by RadarScanFlags.network.collectAsState()
    val everScanned = lastFullScanMs != 0L || btMonitoring || stalkerwareResult != null ||
        skimmerScannedFlag || networkScannedFlag

    // ── Sweep animation ──────────────────────────────────────────────
    // The beam only turns while something is actually scanning; otherwise the radar rests.
    val skimmerActive by SkimmerDetector.scanning.collectAsState()
    val sweepActive = isScanning || netScanning || stalkerwareScanning || skimmerActive || btMonitoring
    val sweepAnim = remember { Animatable(0f) }
    LaunchedEffect(sweepActive) {
        // With animations switched off in Android's settings the beam stays still instead of jumping around.
        if (sweepActive && android.animation.ValueAnimator.areAnimatorsEnabled()) {
            while (true) {
                val start = sweepAnim.value % 360f
                sweepAnim.snapTo(start)
                sweepAnim.animateTo(start + 360f, tween(durationMillis = 3000, easing = LinearEasing))
            }
        }
    }
    val sweepAngle = sweepAnim.value % 360f
    val infiniteTransition = rememberInfiniteTransition(label = "radarBlips")

    // Blip pulse animation
    val blipPulse by infiniteTransition.animateFloat(
        initialValue = 0.6f,
        targetValue = 1.0f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1200, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "blipPulse"
    )

    // Scan progress animation
    val scanProgressAnim by animateFloatAsState(
        targetValue = scanProgress,
        animationSpec = tween(300),
        label = "scanProgress"
    )

    fun hasBtPermission() = BluetoothTracker.hasScanPermission(context)

    /**
     * Full scan. Every stage runs the real engine and progress reflects real completion:
     * Bluetooth + skimmer listening window (time based, because radio listening is inherently a time window),
     * the network scan (awaited), then the app scan (progress reported by the scanner itself).
     */
    fun startFullScan(includeApps: Boolean = true) {
        if (isScanning) return
        scanJob = scope.launch {
            isScanning = true
            scanProgress = 0f
            scanMessage = null
            val btWasOn = BluetoothTracker.monitoring.value
            try {
                // 1. Bluetooth trackers + skimmer radios share the same listening window
                val btStarted = btWasOn || BluetoothTracker.startMonitoring(context)
                SkimmerDetector.startScan(context)
                val skimmerStarted = SkimmerDetector.scanning.value
                if (skimmerStarted) RadarScanFlags.noteSkimmerStarted()
                val windowMs = 8_000L
                val steps = 16
                for (i in 1..steps) {
                    delay(windowMs / steps)
                    scanProgress = 0.4f * i / steps
                }
                if (skimmerStarted) SkimmerDetector.stopScan(context)
                if (!btWasOn && btStarted) BluetoothTracker.stopMonitoring()
                val problems = listOfNotNull(
                    if (!btStarted) BluetoothTracker.lastError.value ?: "Bluetooth tracker scan could not start." else null,
                    if (!skimmerStarted) SkimmerDetector.lastError.value ?: "Skimmer scan could not start." else null
                )

                // 2. Network: Wi-Fi, cell towers, certificate tests (awaited)
                val netStart = NetworkThreatDetector.lastScanMs.value
                runCatching { NetworkThreatDetector.scanNow(context) }
                if (NetworkThreatDetector.lastScanMs.value != netStart) RadarScanFlags.network.value = true
                scanProgress = 0.7f

                // 3. Apps (progress comes from the scanner)
                if (includeApps) {
                    val progressJob = launch { StalkerwareScanner.progress.collect { scanProgress = 0.7f + it * 0.3f } }
                    try { StalkerwareScanner.runFullScan(context) } catch (_: Exception) {}
                    progressJob.cancel()
                }
                scanProgress = 1f
                lastFullScanMs = System.currentTimeMillis()
                scanMessage = problems.takeIf { it.isNotEmpty() }?.joinToString(" ")
            } finally {
                runCatching { SkimmerDetector.stopScan(context) }
                if (!btWasOn) runCatching { BluetoothTracker.stopMonitoring() }
                isScanning = false
                scanProgress = 0f
            }
        }
    }

    // Auto-scan loop (cancelled with the screen)
    LaunchedEffect(autoScanEnabled) {
        var first = true
        while (autoScanEnabled) {
            startFullScan(includeApps = first)
            first = false
            delay(60_000)
        }
    }

    // ── Scaffold ─────────────────────────────────────────────────────
    Scaffold(
        containerColor = RadarBackground,
        topBar = {
            TopAppBar(
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            "THREAT RADAR",
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            letterSpacing = if (largeText()) 0.sp else 2.sp,
                            style = barTitleStyle(),
                            color = RadarGreen,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f, fill = false)
                        )
                        if (isScanning) {
                            Spacer(Modifier.width(12.dp))
                            CircularProgressIndicator(
                                modifier = Modifier.size(16.dp),
                                color = RadarGreen,
                                strokeWidth = 2.dp
                            )
                        }
                    }
                },
                navigationIcon = {
                    IconButton(onClick = goBack) {
                        Icon(
                            Icons.AutoMirrored.Filled.ArrowBack,
                            contentDescription = "Back",
                            tint = RadarGreen
                        )
                    }
                },
                actions = {
                    // Auto-scan toggle
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.padding(end = 8.dp)
                    ) {
                        Text(
                            "AUTO",
                            Modifier.decorative(),   // the switch says it
                            fontSize = 12.sp,
                            fontFamily = FontFamily.Monospace,
                            color = if (autoScanEnabled) RadarGreen else RadarGreenMuted
                        )
                        Spacer(Modifier.width(4.dp))
                        Switch(
                            checked = autoScanEnabled,
                            onCheckedChange = { autoScanEnabled = it },
                            modifier = Modifier.spoken("Scan again every minute"),
                            colors = SwitchDefaults.colors(
                                checkedThumbColor = RadarGreen,
                                checkedTrackColor = RadarGreenGhost,
                                uncheckedThumbColor = RadarGreenMuted,
                                uncheckedBorderColor = RadarGreenMuted,
                                uncheckedTrackColor = RadarGreenGhost
                            )
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = RadarBackground
                )
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
        ) {
            // ── Threat Status Bar ────────────────────────────────────
            ThreatStatusBar(
                totalThreats = totalThreats,
                isScanning = isScanning || netScanning || stalkerwareScanning,
                lastScan = if (lastFullScanMs == 0L) "Never" else formatTimestamp(lastFullScanMs),
                everScanned = everScanned
            )

            scanMessage?.let {
                Text(
                    "Could not check: $it",
                    modifier = Modifier.announced().padding(horizontal = 16.dp, vertical = 2.dp),
                    fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = WarningYellow
                )
            }

            // ── The AI's view of everything at once ──────────────────
            LiveAiCard(LiveKind.THREATS, scene = {
                val near = BluetoothTracker.devices.value.filter { !it.dismissed }
                val heard = BluetoothTracker.monitoring.value || BluetoothTracker.lastScanResultMs.value != 0L
                val cameraRan = HiddenCameraDetector.framesAnalysed.value > 0 || HiddenCameraDetector.history.value.isNotEmpty()
                LiveFacts.radar(LiveFacts.Radar(
                    scanning = isScanning || NetworkThreatDetector.scanning.value || StalkerwareScanner.scanning.value,
                    watching = BluetoothTracker.monitoring.value,
                    inRange = near.count { it.inRange }, tags = near.count { it.inRange && BluetoothTracker.isTag(it.type) },
                    trackers = near.count { it.alertLevel >= BluetoothTracker.AlertLevel.WARNING }.takeIf { heard || it > 0 },
                    cameras = HiddenCameraDetector.history.value.count { System.currentTimeMillis() - it.timestampMs < 30 * 60_000L }.takeIf { cameraRan },
                    skimmers = SkimmerDetector.indicators.value.count { it.type != SkimmerDetector.IndicatorType.MAGNETIC_ANOMALY }.takeIf { RadarScanFlags.skimmer.value },
                    network = NetworkThreatDetector.threats.value.count { it.severity != NetworkThreatDetector.ThreatSeverity.INFO }.takeIf { RadarScanFlags.network.value || it > 0 },
                    apps = StalkerwareScanner.lastResult.value?.threats?.size))
            }, modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp), active = aiOnAll, onTakeOver = { aiOnAll = true })

            // ── Radar Display ────────────────────────────────────────
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .aspectRatio(1f)
                    .padding(horizontal = 12.dp, vertical = 8.dp)
            ) {
                RadarCanvas(
                    sweepAngle = sweepAngle,
                    blipPulse = blipPulse,
                    blips = filteredBlips,
                    onBlipTapped = { blip -> selectedBlip = blip }
                )

                // Compass labels
                CompassLabels()
            }
            Text(
                "Distance is estimated from Bluetooth signal strength (rough: bodies and walls distort it). " +
                    "Bluetooth does not reveal direction, so devices are spread around the ring.",
                modifier = Modifier.padding(horizontal = 16.dp),
                fontFamily = FontFamily.Monospace, fontSize = 14.sp, color = RadarGreenDim
            )
            if (selectedCategory == ScanCategory.BLUETOOTH) OutlinedButton(
                onClick = { app.vigil.security.ui.screens.TrackerMapFocus.mac.value = null; app.vigil.security.ui.EventNav.request.value = "tracker_map" },
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 6.dp)
            ) { Text("🗺 Live map: where each device is", fontFamily = FontFamily.Monospace, color = RadarGreen) }

            // ── Scan Progress Bar ────────────────────────────────────
            if (isScanning) {
                LinearProgressIndicator(
                    progress = { scanProgressAnim },
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp)
                        .height(3.dp),
                    color = RadarGreen,
                    trackColor = RadarGreenGhost
                )
                Spacer(Modifier.height(4.dp))
            }

            // ── Quick Action Buttons ─────────────────────────────────
            QuickActionButtons(
                isScanning = isScanning,
                btActive = btMonitoring,
                onFullScan = { aiOnAll = true; startFullScan() },
                onScanBluetooth = {
                    if (BluetoothTracker.monitoring.value) {
                        app.vigil.security.radar.TrackerWatchService.stop(context)
                    } else if (!hasBtPermission()) {
                        radarPermLauncher.launch(app.vigil.security.core.RadarPermissions.missing(context))
                    } else {
                        // Runs as a service so it keeps watching with the screen off and Vigil closed.
                        if (!app.vigil.security.radar.TrackerWatchService.start(context)) BluetoothTracker.startMonitoring(context)
                    }
                },
                onCheckNetwork = {
                    selectedCategory = ScanCategory.NETWORK; aiOnAll = false
                    if (!netScanning) scope.launch { runNetworkCheck(context) }
                }
            )

            if (btMonitoring) {
                val locOn by BluetoothTracker.locationAvailable.collectAsState()
                Text(
                    if (locOn) "Tracker watch ON. Location is on, so devices that follow you can be recognized."
                    else "Tracker watch ON, but there is no location fix, so following cannot be verified.",
                    modifier = Modifier.padding(horizontal = 16.dp),
                    fontFamily = FontFamily.Monospace, fontSize = 14.sp,
                    color = if (locOn) RadarGreenDim else WarningYellow
                )
            }
            btError?.let {
                Text(it, modifier = Modifier.padding(horizontal = 16.dp), fontFamily = FontFamily.Monospace, fontSize = 14.sp, color = WarningYellow)
            }

            Spacer(Modifier.height(12.dp))

            // ── Scan Category Tabs ───────────────────────────────────
            ScanCategoryTabs(
                selectedCategory = selectedCategory,
                onCategorySelected = { cat -> selectedCategory = cat; aiOnAll = false },
                threatCounts = mapOf(
                    ScanCategory.BLUETOOTH to bluetoothThreats,
                    ScanCategory.CAMERA to cameraThreats,
                    ScanCategory.SKIMMER to skimmerThreats,
                    ScanCategory.NETWORK to networkThreats,
                    ScanCategory.STALKERWARE to stalkerwareThreats
                )
            )

            Spacer(Modifier.height(8.dp))

            // ── Category Detail Panel ────────────────────────────────
            selectedCategory?.let { cat ->
                CategoryDetailPanel(
                    category = cat,
                    blips = radarBlips.filter { it.category == cat },
                    onBlipTapped = { selectedBlip = it },
                    btMonitoring = btMonitoring,
                    stalkerResult = stalkerwareResult,
                    stalkerScanning = stalkerwareScanning,
                    stalkerProgress = stalkerProgress,
                    onScanApps = {
                        scope.launch { try { StalkerwareScanner.runFullScan(context) } catch (_: Exception) {} }
                    }
                )
            }

            // ── The AI's view of the open tab, under the detector's own words ──
            selectedCategory?.let { cat -> RadarAiCard(cat, active = !aiOnAll) { aiOnAll = false } }

            // ── Devices in the selected category (stalkerware apps are already listed in their own panel) ──
            if (categoryBlips.isNotEmpty() && selectedCategory == ScanCategory.BLUETOOTH) {
                val kindOf = { b: RadarBlip -> b.kind ?: app.vigil.security.radar.DeviceKind.OTHER }
                DeviceKindChips(categoryBlips.groupingBy(kindOf).eachCount(), deviceKind, { deviceKind = it })
                // Grouped by kind (trackers first); one group when a filter is chosen.
                app.vigil.security.radar.DeviceKind.entries.forEach { k ->
                    val group = filteredBlips.filter { kindOf(it) == k }
                    if (group.isNotEmpty()) {
                        Text(
                            "${k.label.uppercase()} (${group.size})",
                            modifier = Modifier.asHeading().padding(horizontal = 16.dp, vertical = 8.dp),
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            fontSize = 12.sp,
                            letterSpacing = 1.sp,
                            color = RadarGreen
                        )
                        group.forEach { blip -> BlipListItem(blip = blip, onClick = { selectedBlip = blip }) }
                    }
                }
            }

            Spacer(Modifier.height(80.dp))
        }

        // ── Detail Card Overlay ──────────────────────────────────────
        AnimatedVisibility(
            visible = selectedBlip != null,
            enter = slideInVertically(initialOffsetY = { it }) + fadeIn(),
            exit = slideOutVertically(targetOffsetY = { it }) + fadeOut()
        ) {
            selectedBlip?.let { blip ->
                val report = {
                    runCatching {
                        val send = Intent(Intent.ACTION_SEND).apply {
                            type = "text/plain"
                            putExtra(Intent.EXTRA_SUBJECT, "Vigil threat radar report")
                            putExtra(Intent.EXTRA_TEXT, buildReportText(blip))
                        }
                        context.startActivity(Intent.createChooser(send, tr("Share report")))
                    }
                    Unit
                }
                val actions = when (blip.category) {
                    ScanCategory.STALKERWARE -> listOf(
                        DetailAction("Fix", Icons.Default.Build, SafeGreen) {
                            fixThreat = stalkerwareResult?.threats?.firstOrNull { it.packageName == blip.packageName }
                        },
                        DetailAction("Uninstall", Icons.Default.Delete, ThreatRed) {
                            val threat = stalkerwareResult?.threats?.firstOrNull { it.packageName == blip.packageName }
                            // Removing a spy app can alert the person who installed it, so its sheet, with that advice, comes first.
                            if (threat?.category == "known_stalkerware") fixThreat = threat
                            else blip.packageName?.let { pkg ->
                                runCatching { context.startActivity(StalkerwareScanner.uninstallIntent(pkg)) }
                            }
                        },
                        DetailAction("App info", Icons.Default.Info, WarningYellow) {
                            blip.packageName?.let { pkg ->
                                runCatching {
                                    context.startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$pkg")))
                                }
                            }
                        },
                        DetailAction("Report", Icons.Default.Share, SafeGreen) { report() }
                    )
                    ScanCategory.BLUETOOTH -> listOf(
                        DetailAction("Find it", Icons.Default.Search, ThreatRed) { findMac = blip.mac; selectedBlip = null },
                        DetailAction("Mine / safe", Icons.Default.CheckCircle, SafeGreen) {
                            BluetoothTracker.dismissDevices(blip.members.ifEmpty { listOf(blip.mac) }); selectedBlip = null
                        },
                        DetailAction("Report", Icons.Default.Share, WarningYellow) { report() }
                    )
                    else -> listOf(DetailAction("Report", Icons.Default.Share, WarningYellow) { report() })
                }
                BlipDetailCard(
                    blip = blip,
                    onDismiss = { selectedBlip = null },
                    actions = actions
                )
            }
        }
    }
}

// ═════════════════════════════════════════════════════════════════════
// ── Radar Canvas ─────────────────────────────────────────────────────
// ═════════════════════════════════════════════════════════════════════

@Composable
private fun RadarCanvas(
    sweepAngle: Float,
    blipPulse: Float,
    blips: List<RadarBlip>,
    onBlipTapped: (RadarBlip) -> Unit
) {
    val density = LocalDensity.current
    val textPaint = remember {
        android.graphics.Paint().apply {
            color = TextLabelColor.toArgb()
            textSize = with(density) { 12.sp.toPx() }
            typeface = android.graphics.Typeface.MONOSPACE
            isAntiAlias = true
            textAlign = android.graphics.Paint.Align.CENTER
        }
    }

    Canvas(
        modifier = Modifier
            .fillMaxSize()
            .clip(CircleShape)
            .background(RadarBackground)
            .picture(radarSummary(blips))
    ) {
        val center = Offset(size.width / 2f, size.height / 2f)
        val maxRadius = (size.minDimension / 2f) * 0.92f

        // ── Grid lines (concentric circles) ─────────────────────────
        val rangeLabels = listOf("5m" to 0.05f, "10m" to 0.1f, "25m" to 0.25f, "50m" to 0.5f, "100m" to 1.0f)
        rangeLabels.forEach { (label, fraction) ->
            val r = maxRadius * fraction
            drawCircle(
                color = GridLineColor,
                radius = r,
                center = center,
                style = Stroke(width = 1f)
            )
            // Range label
            drawContext.canvas.nativeCanvas.drawText(
                label,
                center.x + r * cos(Math.toRadians(-45.0)).toFloat() + 12f,
                center.y + r * sin(Math.toRadians(-45.0)).toFloat() - 4f,
                textPaint
            )
        }

        // ── Cross-hairs ─────────────────────────────────────────────
        // Horizontal line
        drawLine(
            color = GridLineColor,
            start = Offset(center.x - maxRadius, center.y),
            end = Offset(center.x + maxRadius, center.y),
            strokeWidth = 1f
        )
        // Vertical line
        drawLine(
            color = GridLineColor,
            start = Offset(center.x, center.y - maxRadius),
            end = Offset(center.x, center.y + maxRadius),
            strokeWidth = 1f
        )
        // Center dot
        drawCircle(
            color = CrosshairColor,
            radius = 4f,
            center = center,
            style = Fill
        )
        // Center crosshair inner ring
        drawCircle(
            color = CrosshairColor,
            radius = 8f,
            center = center,
            style = Stroke(width = 1.5f)
        )

        // ── Sweep trail (arc behind the sweep line) ─────────────────
        val trailSweepDegrees = 45f
        rotate(sweepAngle - trailSweepDegrees - 90f, pivot = center) {
            drawArc(
                brush = Brush.sweepGradient(
                    0f to Color.Transparent,
                    0.8f to SweepGreen.copy(alpha = 0.08f),
                    1f to SweepGreen.copy(alpha = 0.25f),
                    center = center
                ),
                startAngle = 0f,
                sweepAngle = trailSweepDegrees,
                useCenter = true,
                topLeft = Offset(center.x - maxRadius, center.y - maxRadius),
                size = Size(maxRadius * 2, maxRadius * 2)
            )
        }

        // ── Sweep line ──────────────────────────────────────────────
        val sweepRad = Math.toRadians(sweepAngle.toDouble() - 90.0)
        val sweepEnd = Offset(
            center.x + maxRadius * cos(sweepRad).toFloat(),
            center.y + maxRadius * sin(sweepRad).toFloat()
        )
        drawLine(
            brush = Brush.linearGradient(
                colors = listOf(SweepGreen.copy(alpha = 0.9f), SweepGreen.copy(alpha = 0.1f)),
                start = center,
                end = sweepEnd
            ),
            start = center,
            end = sweepEnd,
            strokeWidth = 2.5f,
            cap = StrokeCap.Round
        )

        // ── Radar blips ─────────────────────────────────────────────
        blips.forEach { blip ->
            val distance = blipDistance(blip)
            val fraction = if (blip.onDevice) 0.05f else distanceToRadiusFraction(distance)
            val angleRad = Math.toRadians(blip.angleDegrees.toDouble() - 90.0)

            val blipX = center.x + (maxRadius * fraction) * cos(angleRad).toFloat()
            val blipY = center.y + (maxRadius * fraction) * sin(angleRad).toFloat()
            val blipCenter = Offset(blipX, blipY)

            val (blipColor, glowColor) = when (blip.threatLevel) {
                BlipThreatLevel.THREAT -> ThreatRed to ThreatRedGlow
                BlipThreatLevel.SUSPICIOUS -> WarningYellow to WarningYellowGlow
                BlipThreatLevel.SAFE -> SafeGreen to SafeGreenGlow
            }

            // Signal strength determines blip size
            val baseRadius = when {
                blip.onDevice -> 9f
                blip.rssi > -50 -> 10f  // Strong signal
                blip.rssi > -70 -> 7f   // Medium signal
                else -> 5f              // Weak signal
            }

            // Outer glow (pulsing)
            drawCircle(
                color = glowColor.copy(alpha = 0.15f * blipPulse),
                radius = baseRadius * 3.5f * blipPulse,
                center = blipCenter
            )
            drawCircle(
                color = glowColor.copy(alpha = 0.3f * blipPulse),
                radius = baseRadius * 2f * blipPulse,
                center = blipCenter
            )
            // Core blip
            drawCircle(
                color = blipColor,
                radius = baseRadius,
                center = blipCenter
            )
            // Bright center
            drawCircle(
                color = Color.White.copy(alpha = 0.6f),
                radius = baseRadius * 0.4f,
                center = blipCenter
            )

            // Device name label
            val labelPaint = android.graphics.Paint().apply {
                color = blipColor.copy(alpha = 0.9f).toArgb()
                textSize = with(density) { 12.sp.toPx() }
                typeface = android.graphics.Typeface.MONOSPACE
                isAntiAlias = true
                textAlign = android.graphics.Paint.Align.CENTER
            }
            drawContext.canvas.nativeCanvas.drawText(
                blip.name.take(14),
                blipX,
                blipY - baseRadius * 2.5f,
                labelPaint
            )
        }

        // ── Outer ring ──────────────────────────────────────────────
        drawCircle(
            color = RadarGreen.copy(alpha = 0.6f),
            radius = maxRadius,
            center = center,
            style = Stroke(width = 2f)
        )
        // Second outer ring for depth
        drawCircle(
            color = RadarGreen.copy(alpha = 0.2f),
            radius = maxRadius + 3f,
            center = center,
            style = Stroke(width = 1f)
        )
    }
}

/** What the radar picture shows, in words. Every device on it is also in the list under it. */
private fun radarSummary(blips: List<RadarBlip>): String {
    if (blips.isEmpty()) return "Radar picture. Nothing on it."
    val threats = blips.count { it.threatLevel == BlipThreatLevel.THREAT }
    val suspicious = blips.count { it.threatLevel == BlipThreatLevel.SUSPICIOUS }
    return "Radar picture. ${blips.size} found, $threats marked as a threat, $suspicious suspicious. Details are in the list below."
}

// ── Compass Labels Overlay ───────────────────────────────────────────
@Composable
private fun CompassLabels() {
    Box(modifier = Modifier.fillMaxSize().decorative()) {
        val labels = listOf("N" to Alignment.TopCenter, "S" to Alignment.BottomCenter,
            "E" to Alignment.CenterEnd, "W" to Alignment.CenterStart)
        labels.forEach { (label, alignment) ->
            Text(
                text = label,
                modifier = Modifier
                    .align(alignment)
                    .padding(6.dp),
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                fontSize = 12.sp,
                color = RadarGreen
            )
        }
    }
}

// ═════════════════════════════════════════════════════════════════════
// ── Threat Status Bar ────────────────────────────────────────────────
// ═════════════════════════════════════════════════════════════════════

@Composable
private fun ThreatStatusBar(totalThreats: Int, isScanning: Boolean, lastScan: String, everScanned: Boolean) {
    val statusColor = when {
        totalThreats > 3 -> ThreatRed
        totalThreats > 0 -> WarningYellow
        !everScanned -> RadarGreenDim
        else -> SafeGreen
    }
    val statusText = when {
        isScanning -> "SCANNING..."
        totalThreats > 3 -> "CRITICAL: $totalThreats THREATS DETECTED"
        totalThreats > 0 -> "WARNING: $totalThreats THREAT${if (totalThreats > 1) "S" else ""} DETECTED"
        !everScanned -> "NO SCAN RUN YET"
        else -> "NOTHING FOUND IN CHECKED AREAS"
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .announced(danger = totalThreats > 3 && !isScanning)
            .padding(horizontal = 16.dp, vertical = 6.dp)
            .background(statusColor.copy(alpha = 0.1f), RoundedCornerShape(8.dp))
            .border(1.dp, statusColor.copy(alpha = 0.3f), RoundedCornerShape(8.dp))
            .padding(horizontal = 16.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Row(Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(8.dp)
                    .background(statusColor, CircleShape)
            )
            Spacer(Modifier.width(10.dp))
            Text(
                statusText,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                fontSize = 12.sp,
                letterSpacing = 1.sp,
                color = statusColor
            )
        }
        Text(
            "Last: $lastScan",
            fontFamily = FontFamily.Monospace,
            fontSize = 12.sp,
            color = RadarGreenDim
        )
    }
}

// ═════════════════════════════════════════════════════════════════════
// ── Quick Action Buttons ─────────────────────────────────────────────
// ═════════════════════════════════════════════════════════════════════

@Composable
private fun QuickActionButtons(
    isScanning: Boolean,
    btActive: Boolean,
    onFullScan: () -> Unit,
    onScanBluetooth: () -> Unit,
    onCheckNetwork: () -> Unit
) {
    SideBySide(Modifier.padding(horizontal = 16.dp, vertical = 8.dp), pieces = arrayOf({ m ->
        // Full Scan button
        Button(
            onClick = onFullScan,
            enabled = !isScanning,
            modifier = m,
            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = RadarGreen.copy(alpha = 0.15f),
                contentColor = RadarGreen,
                disabledContainerColor = RadarGreenGhost,
                disabledContentColor = RadarGreenFaint
            ),
            shape = RoundedCornerShape(8.dp),
            border = androidx.compose.foundation.BorderStroke(
                1.dp, if (isScanning) RadarGreenFaint else RadarGreen.copy(alpha = 0.4f)
            )
        ) {
            Icon(Icons.Default.RadarOutlined, contentDescription = null, modifier = Modifier.size(16.dp))
            Spacer(Modifier.width(6.dp))
            Text(
                if (isScanning) "SCANNING..." else "FULL SCAN",
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                fontSize = 12.sp,
                letterSpacing = 1.sp
            )
        }

    }, { m ->
        // Scan Bluetooth
        OutlinedButton(
            onClick = onScanBluetooth,
            enabled = !isScanning,
            modifier = m,
            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
            colors = ButtonDefaults.outlinedButtonColors(contentColor = RadarGreen),
            shape = RoundedCornerShape(8.dp),
            border = androidx.compose.foundation.BorderStroke(
                1.dp, if (isScanning) RadarGreenFaint else RadarGreen.copy(alpha = 0.3f)
            )
        ) {
            Icon(Icons.Default.Bluetooth, contentDescription = null, modifier = Modifier.size(14.dp))
            Spacer(Modifier.width(4.dp))
            Text(if (btActive) "BT STOP" else "BT WATCH", fontFamily = FontFamily.Monospace, fontSize = 12.sp, fontWeight = FontWeight.Bold)
        }

    }, { m ->
        // Check Network
        OutlinedButton(
            onClick = onCheckNetwork,
            enabled = !isScanning,
            modifier = m,
            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
            colors = ButtonDefaults.outlinedButtonColors(contentColor = RadarGreen),
            shape = RoundedCornerShape(8.dp),
            border = androidx.compose.foundation.BorderStroke(
                1.dp, if (isScanning) RadarGreenFaint else RadarGreen.copy(alpha = 0.3f)
            )
        ) {
            Icon(Icons.Default.Wifi, contentDescription = null, modifier = Modifier.size(14.dp))
            Spacer(Modifier.width(4.dp))
            Text("NET", Modifier.spoken("Check network"), fontFamily = FontFamily.Monospace, fontSize = 12.sp, fontWeight = FontWeight.Bold)
        }
    }))
}

// ═════════════════════════════════════════════════════════════════════
// ── Scan Category Tabs ───────────────────────────────────────────────
// ═════════════════════════════════════════════════════════════════════

@Composable
private fun ScanCategoryTabs(
    selectedCategory: ScanCategory?,
    onCategorySelected: (ScanCategory) -> Unit,
    threatCounts: Map<ScanCategory, Int>
) {
    LazyRow(
        modifier = Modifier.fillMaxWidth(),
        contentPadding = PaddingValues(horizontal = 16.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        items(ScanCategory.entries.toList()) { cat ->
            val isSelected = selectedCategory == cat
            val count = threatCounts[cat] ?: 0
            val hasThreats = count > 0

            FilterChip(
                selected = isSelected,
                onClick = { onCategorySelected(cat) },
                label = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(cat.icon, contentDescription = null, modifier = Modifier.size(14.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(
                            cat.label,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Bold
                        )
                        if (hasThreats) {
                            Spacer(Modifier.width(6.dp))
                            Badge(
                                containerColor = ThreatRed,
                                contentColor = Color.Black
                            ) {
                                Text(count.toString(), fontSize = 12.sp, fontWeight = FontWeight.Bold)
                            }
                        }
                    }
                },
                colors = FilterChipDefaults.filterChipColors(
                    containerColor = RadarCardSurface,
                    selectedContainerColor = RadarGreen.copy(alpha = 0.15f),
                    labelColor = RadarGreenDim,
                    selectedLabelColor = RadarGreen
                ),
                border = FilterChipDefaults.filterChipBorder(
                    enabled = true,
                    selected = isSelected,
                    borderColor = if (hasThreats) ThreatRed.copy(alpha = 0.4f) else RadarGreenFaint,
                    selectedBorderColor = RadarGreen.copy(alpha = 0.5f)
                )
            )
        }
    }
}

// ═════════════════════════════════════════════════════════════════════
// ── Category Detail Panel ────────────────────────────────────────────
// ═════════════════════════════════════════════════════════════════════

@Composable
private fun CategoryDetailPanel(
    category: ScanCategory,
    blips: List<RadarBlip>,
    onBlipTapped: (RadarBlip) -> Unit,
    btMonitoring: Boolean,
    stalkerResult: StalkerwareScanner.ScanResult?,
    stalkerScanning: Boolean,
    stalkerProgress: Float,
    onScanApps: () -> Unit
) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 4.dp),
        colors = CardDefaults.cardColors(containerColor = RadarCardSurface),
        shape = RoundedCornerShape(12.dp),
        border = androidx.compose.foundation.BorderStroke(1.dp, RadarGreenFaint)
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    category.icon,
                    contentDescription = null,
                    tint = RadarGreen,
                    modifier = Modifier.size(20.dp)
                )
                Spacer(Modifier.width(10.dp))
                Column {
                    Text(
                        category.label.uppercase(),
                        modifier = Modifier.asHeading(),
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold,
                        fontSize = 13.sp,
                        letterSpacing = 1.sp,
                        color = RadarGreen
                    )
                    Text(
                        category.description,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 14.sp,
                        color = RadarGreenDim
                    )
                }
            }

            HorizontalDivider(
                modifier = Modifier.padding(vertical = 12.dp),
                color = RadarGreenMuted
            )

            // Category-specific content
            when (category) {
                ScanCategory.BLUETOOTH -> BluetoothCategoryContent(blips, btMonitoring, onBlipTapped)
                ScanCategory.CAMERA -> CameraCategoryContent()
                ScanCategory.SKIMMER -> SkimmerCategoryContent()
                ScanCategory.NETWORK -> NetworkCategoryContent()
                ScanCategory.STALKERWARE -> StalkerwareCategoryContent(blips, stalkerResult, stalkerScanning, stalkerProgress, onScanApps, onBlipTapped)
            }
        }
    }
}

/** The live AI for one tab. It gets counts and Vigil's own words, never a device, network or app name (see [LiveFacts]). */
@Composable
private fun RadarAiCard(category: ScanCategory, active: Boolean, onTakeOver: () -> Unit) {
    val place = Modifier.padding(horizontal = 16.dp, vertical = 8.dp)
    key(category) {
        when (category) {
            ScanCategory.BLUETOOTH -> {
                val trend = remember { SignalTrend() }
                LiveAiCard(LiveKind.TRACKERS, scene = {
                    LiveFacts.trackers(BluetoothTracker.monitoring.value, BluetoothTracker.devices.value, BluetoothTracker.locationAvailable.value, System.currentTimeMillis(), trend)
                }, modifier = place, active = active, onTakeOver = onTakeOver)
            }
            ScanCategory.CAMERA -> {
                val mode by HiddenCameraDetector.currentMode.collectAsState()
                LiveAiCard(if (mode == HiddenCameraDetector.ScanMode.IR) LiveKind.CAMERA_IR else LiveKind.CAMERA_LENS, scene = {
                    LiveFacts.camera(HiddenCameraDetector.scanning.value, HiddenCameraDetector.currentMode.value, HiddenCameraDetector.status.value,
                        HiddenCameraDetector.framesAnalysed.value, HiddenCameraDetector.latestResult.value?.anomalies.orEmpty(), HiddenCameraDetector.history.value.size)
                }, frame = HiddenCameraDetector::snapshot, modifier = place, active = active, onTakeOver = onTakeOver)
            }
            ScanCategory.SKIMMER -> LiveAiCard(LiveKind.SKIMMER, scene = {
                LiveFacts.skimmer(SkimmerDetector.scanning.value, SkimmerDetector.bluetoothActive.value, SkimmerDetector.magnetometerActive.value, SkimmerDetector.devicesSeen.value,
                    SkimmerDetector.magneticReading.value, SkimmerDetector.indicators.value, SkimmerDetector.riskLevel.value)
            }, modifier = place, active = active, onTakeOver = onTakeOver)
            ScanCategory.NETWORK -> LiveAiCard(LiveKind.NETWORK, scene = {
                LiveFacts.network(NetworkThreatDetector.scanning.value, RadarScanFlags.network.value, NetworkThreatDetector.wifiAps.value.size, NetworkThreatDetector.cellTowers.value.size,
                    NetworkThreatDetector.knownTowerCount(), NetworkThreatDetector.notes.value.size, NetworkThreatDetector.threats.value)
            }, modifier = place, active = active, onTakeOver = onTakeOver)
            ScanCategory.STALKERWARE -> LiveAiCard(LiveKind.SPY_APPS, scene = {
                LiveFacts.spyApps(StalkerwareScanner.scanning.value, StalkerwareScanner.progress.value, StalkerwareScanner.lastResult.value)
            }, modifier = place, active = active, onTakeOver = onTakeOver)
        }
    }
}

@Composable
private fun BluetoothCategoryContent(blips: List<RadarBlip>, monitoring: Boolean, onBlipTapped: (RadarBlip) -> Unit) {
    // Tags first (a tag nearby is worth a look); then things that can't be hidden trackers, shown plainly.
    val trackerTypes = listOf(
        Triple("AirTag", listOf("AIRTAG"), Icons.Default.Apple),
        Triple("Find My tag", listOf("FIND_MY_TAG"), Icons.Default.Apple),
        Triple("SmartTag", listOf("SMARTTAG"), Icons.Default.Devices),
        Triple("Tile", listOf("TILE"), Icons.Default.GridView),
        Triple("Chipolo", listOf("CHIPOLO"), Icons.Default.GridView),
        Triple("Google Find My tag", listOf("GOOGLE_FIND_MY"), Icons.Default.GridView),
        Triple("AirPods (owner away)", listOf("AIRPODS"), Icons.Default.Devices),
        Triple("Phones, iPads, other", listOf("APPLE_DEVICE", "UNKNOWN"), Icons.Default.BluetoothSearching)
    )
    val tagTypes = setOf("AIRTAG", "FIND_MY_TAG", "SMARTTAG", "TILE", "CHIPOLO", "GOOGLE_FIND_MY")
    val lastResultMs by BluetoothTracker.lastScanResultMs.collectAsState()
    val heard = lastResultMs != 0L
    if (!monitoring && !heard) {
        Text(
            "Not scanned. Tap BT WATCH (or run a full scan) to listen for trackers.",
            fontFamily = FontFamily.Monospace, fontSize = 14.sp, color = RadarGreenMuted
        )
        Spacer(Modifier.height(6.dp))
    } else if (monitoring && !heard) {
        Text(
            "Listening... no Bluetooth advertisements received yet.",
            fontFamily = FontFamily.Monospace, fontSize = 14.sp, color = RadarGreenDim
        )
        Spacer(Modifier.height(6.dp))
    }
    trackerTypes.forEach { (name, typeNames, icon) ->
        val matching = blips.filter { it.type in typeNames }
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically) {
                Icon(icon, contentDescription = null, tint = RadarGreenDim, modifier = Modifier.size(14.dp))
                Spacer(Modifier.width(8.dp))
                Text(name, fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = RadarGreenDim)
            }
            val (txt, col) = when {
                matching.isNotEmpty() -> "${matching.size} nearby" to (if (typeNames.any { it in tagTypes }) WarningYellow else RadarGreenDim)
                !monitoring && !heard -> "Not scanned" to RadarGreenMuted
                else -> "None seen" to SafeGreen
            }
            Text(txt, fontFamily = FontFamily.Monospace, fontSize = 12.sp, fontWeight = FontWeight.Bold, color = col)
        }
    }

    // "Following You?" alert
    val followingDevices = blips.filter { it.locationCount >= 3 && it.threatLevel != BlipThreatLevel.SAFE }
    if (followingDevices.isNotEmpty()) {
        Spacer(Modifier.height(8.dp))
        Card(
            colors = CardDefaults.cardColors(containerColor = ThreatRed.copy(alpha = 0.1f)),
            shape = RoundedCornerShape(8.dp),
            border = androidx.compose.foundation.BorderStroke(1.dp, ThreatRed.copy(alpha = 0.4f))
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(12.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(Icons.Default.Warning, contentDescription = null, tint = ThreatRed, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(10.dp))
                Column {
                    Text(
                        "FOLLOWING YOU?",
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold,
                        fontSize = 12.sp,
                        color = ThreatRed
                    )
                    Text(
                        "${followingDevices.size} device(s) stayed close at 3+ places",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 14.sp,
                        color = ThreatRed
                    )
                }
            }
        }
    }
}

@Composable
private fun CameraCategoryContent() {
    val context = LocalContext.current
    val scanning by HiddenCameraDetector.scanning.collectAsState()
    val mode by HiddenCameraDetector.currentMode.collectAsState()
    val status by HiddenCameraDetector.status.collectAsState()
    val result by HiddenCameraDetector.latestResult.collectAsState()
    val history by HiddenCameraDetector.history.collectAsState()
    val frames by HiddenCameraDetector.framesAnalysed.collectAsState()
    var hasPerm by remember { mutableStateOf(HiddenCameraDetector.hasCameraPermission(context)) }
    var wantScan by remember { mutableStateOf(false) }
    var showSelfTest by remember { mutableStateOf(false) }
    val cfg = remember { HiddenCameraDetector.previewConfig(context) }
    val permLauncher = androidx.activity.compose.rememberLauncherForActivityResult(
        androidx.activity.result.contract.ActivityResultContracts.RequestPermission()
    ) { granted -> hasPerm = granted; if (granted) wantScan = true }

    // Leaving the panel destroys the SurfaceView (which stops the camera); this is the belt and braces.
    DisposableEffect(Unit) { onDispose { HiddenCameraDetector.stopScan() } }
    LaunchedEffect(status) {
        if (status.startsWith("Error") || status.startsWith("Camera permission")) wantScan = false
    }

    if (cfg == null) {
        Text("This phone has no rear camera, so hidden-camera detection is unavailable.",
            fontFamily = FontFamily.Monospace, fontSize = 14.sp, color = WarningYellow)
        return
    }

    // Mode selection (works before and during a scan)
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        HiddenCameraDetector.ScanMode.entries.forEach { m ->
            FilterChip(
                selected = mode == m,
                onClick = { HiddenCameraDetector.switchMode(m) },
                label = {
                    Text(if (m == HiddenCameraDetector.ScanMode.IR) "IR detection" else "Lens reflection",
                        fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                },
                colors = FilterChipDefaults.filterChipColors(
                    containerColor = RadarCardSurface,
                    selectedContainerColor = RadarGreen.copy(alpha = 0.15f),
                    labelColor = RadarGreenDim, selectedLabelColor = RadarGreen
                )
            )
        }
    }
    Spacer(Modifier.height(6.dp))
    val tips = if (mode == HiddenCameraDetector.ScanMode.IR) HiddenCameraDetector.irScanTips else HiddenCameraDetector.lensScanTips
    tips.forEach {
        Text("• $it", fontFamily = FontFamily.Monospace, fontSize = 14.sp, color = RadarGreenDim)
    }
    Spacer(Modifier.height(8.dp))

    Button(
        onClick = {
            if (wantScan || scanning) { wantScan = false; HiddenCameraDetector.stopScan() }
            else if (!hasPerm) permLauncher.launch(Manifest.permission.CAMERA)
            else wantScan = true
        },
        modifier = Modifier.fillMaxWidth(),
        colors = ButtonDefaults.buttonColors(containerColor = RadarGreen.copy(alpha = 0.15f), contentColor = RadarGreen),
        shape = RoundedCornerShape(8.dp)
    ) {
        Icon(if (wantScan) Icons.Default.Stop else Icons.Default.PlayArrow, contentDescription = null, modifier = Modifier.size(16.dp))
        Spacer(Modifier.width(6.dp))
        Text(
            when {
                wantScan -> "STOP CAMERA SCAN"
                !hasPerm -> "ALLOW CAMERA AND START"
                else -> "START CAMERA SCAN"
            },
            fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, fontSize = 12.sp
        )
    }

    if (wantScan) {
        Spacer(Modifier.height(8.dp))
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .aspectRatio(cfg.uprightAspect)
                .clip(RoundedCornerShape(8.dp))
                .border(1.dp, RadarGreenFaint, RoundedCornerShape(8.dp))
        ) {
            AndroidView(
                modifier = Modifier.fillMaxSize(),
                factory = { ctx ->
                    SurfaceView(ctx).apply {
                        holder.setFixedSize(cfg.bufferWidth, cfg.bufferHeight)
                        holder.addCallback(object : SurfaceHolder.Callback {
                            override fun surfaceCreated(h: SurfaceHolder) {
                                HiddenCameraDetector.startScan(ctx.applicationContext, HiddenCameraDetector.currentMode.value, h.surface)
                            }
                            override fun surfaceChanged(h: SurfaceHolder, format: Int, width: Int, height: Int) {}
                            override fun surfaceDestroyed(h: SurfaceHolder) { HiddenCameraDetector.stopScan() }
                        })
                    }
                }
            )
            // Circles over every confirmed anomaly, in the same upright coordinates as the preview
            val anomalies = result?.anomalies.orEmpty()
            Canvas(modifier = Modifier.fillMaxSize().picture(if (anomalies.isEmpty()) "Camera picture. No spot marked." else "Camera picture. ${anomalies.size} spots marked.")) {
                anomalies.forEach { a ->
                    val c = Offset(a.x * size.width, a.y * size.height)
                    val r = (a.radius * size.maxDimension).coerceIn(14f, 60f)
                    drawCircle(ThreatRed, radius = r, center = c, style = Stroke(width = 3f))
                    drawCircle(ThreatRed.copy(alpha = 0.25f), radius = r, center = c)
                }
            }
        }
        Spacer(Modifier.height(4.dp))
        Text(status, fontFamily = FontFamily.Monospace, fontSize = 14.sp,
            color = if (status.startsWith("Scene") || status.startsWith("Too many")) WarningYellow else RadarGreenDim)
        val confirmed = result?.anomalies.orEmpty()
        Text(
            if (scanning) "Frames analysed: $frames  |  Candidates confirmed now: ${confirmed.size}" else "Starting...",
            fontFamily = FontFamily.Monospace, fontSize = 14.sp,
            color = if (confirmed.isNotEmpty()) ThreatRed else RadarGreenDim
        )
    } else if (status.startsWith("Error") || status.startsWith("Camera permission")) {
        Spacer(Modifier.height(4.dp))
        Text(status, fontFamily = FontFamily.Monospace, fontSize = 14.sp, color = WarningYellow)
    }

    Spacer(Modifier.height(8.dp))
    FlowRow(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween, verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(
            if (history.isEmpty()) "No candidates confirmed this session" else "${history.size} candidate(s) confirmed this session",
            fontFamily = FontFamily.Monospace, fontSize = 14.sp,
            color = if (history.isEmpty()) RadarGreenDim else ThreatRed
        )
        if (history.isNotEmpty()) {
            TextButton(onClick = { HiddenCameraDetector.clearHistory() }) {
                Text("CLEAR", fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = RadarGreen)
            }
        }
    }
    history.take(5).forEach { r ->
        val a = r.anomalies.firstOrNull() ?: return@forEach
        Text(
            "${formatTimestamp(r.timestampMs)}: ${if (a.type == HiddenCameraDetector.AnomalyType.IR_SOURCE) "IR light" else "lens-like glint"} " +
                "at ${(a.x * 100).toInt()}%, ${(a.y * 100).toInt()}% of the view",
            fontFamily = FontFamily.Monospace, fontSize = 14.sp, color = WarningYellow
        )
    }
    Text(
        "A hit means \"inspect this spot\", not proof of a camera. Shiny screws and glass can glint like a lens. " +
            "An infrared hit only counts if you can't see that light with your own eyes: TV pictures, screens and keyboard lights are ignored.",
        fontFamily = FontFamily.Monospace, fontSize = 14.sp, color = RadarGreenMuted
    )

    TextButton(onClick = { showSelfTest = !showSelfTest }) {
        Text(if (showSelfTest) "HIDE IR SELF-TEST" else "CAN THIS PHONE SEE INFRARED? (SELF-TEST)",
            fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = RadarGreen)
    }
    if (showSelfTest) {
        Text(HiddenCameraDetector.irCapabilityNote, fontFamily = FontFamily.Monospace, fontSize = 14.sp, color = RadarGreenDim)
        Spacer(Modifier.height(4.dp))
        Text(HiddenCameraDetector.irSelfTestInstructions, fontFamily = FontFamily.Monospace, fontSize = 14.sp, color = RadarGreenDim)
    }
}

/** Set once a category has really been scanned this session; until then results read "Not scanned". */
private object RadarScanFlags {
    val skimmer = kotlinx.coroutines.flow.MutableStateFlow(false)
    val network = kotlinx.coroutines.flow.MutableStateFlow(false)
    /** Which skimmer sensors have really produced data this session (a row is "Not scanned" until its sensor ran). */
    val skimmerBt = kotlinx.coroutines.flow.MutableStateFlow(false)
    val skimmerMag = kotlinx.coroutines.flow.MutableStateFlow(false)

    /** Call right after SkimmerDetector.startScan succeeded. */
    fun noteSkimmerStarted() {
        skimmer.value = true
        if (SkimmerDetector.bluetoothActive.value) skimmerBt.value = true
        if (SkimmerDetector.magnetometerActive.value) skimmerMag.value = true
    }
}

@Composable
private fun CheckRow(title: String, desc: String, scanned: Boolean, hits: Int, clearText: String = "Clear") {
    Row(
        modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Column(Modifier.weight(1f)) {
            Text(title, fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = RadarGreenDim)
            Text(desc, fontFamily = FontFamily.Monospace, fontSize = 14.sp, color = RadarGreenMuted)
        }
        val (txt, col) = when {
            !scanned -> "Not scanned" to RadarGreenMuted
            hits > 0 -> "Detected ($hits)" to ThreatRed
            else -> clearText to SafeGreen
        }
        Text(txt, fontFamily = FontFamily.Monospace, fontSize = 12.sp, fontWeight = FontWeight.Bold, color = col)
    }
}

@Composable
private fun SkimmerCategoryContent() {
    val context = LocalContext.current
    val btScanned by RadarScanFlags.skimmerBt.collectAsState()
    val magScanned by RadarScanFlags.skimmerMag.collectAsState()
    val ind by SkimmerDetector.indicators.collectAsState()
    val active by SkimmerDetector.scanning.collectAsState()
    val seen by SkimmerDetector.devicesSeen.collectAsState()
    val mag by SkimmerDetector.magneticReading.collectAsState()
    val magActive by SkimmerDetector.magnetometerActive.collectAsState()
    val error by SkimmerDetector.lastError.collectAsState()
    val risk by SkimmerDetector.riskLevel.collectAsState()
    val permLauncher = androidx.activity.compose.rememberLauncherForActivityResult(
        androidx.activity.result.contract.ActivityResultContracts.RequestMultiplePermissions()
    ) { }

    Button(
        onClick = {
            if (active) {
                SkimmerDetector.stopScan(context)
            } else {
                SkimmerDetector.startScan(context)
                if (SkimmerDetector.scanning.value) RadarScanFlags.noteSkimmerStarted()
                else if (!SkimmerDetector.bluetoothActive.value) permLauncher.launch(app.vigil.security.core.RadarPermissions.missing(context))
            }
        },
        modifier = Modifier.fillMaxWidth(),
        colors = ButtonDefaults.buttonColors(containerColor = RadarGreen.copy(alpha = 0.15f), contentColor = RadarGreen),
        shape = RoundedCornerShape(8.dp)
    ) {
        Icon(if (active) Icons.Default.Stop else Icons.Default.PlayArrow, contentDescription = null, modifier = Modifier.size(16.dp))
        Spacer(Modifier.width(6.dp))
        Text(if (active) "STOP SKIMMER SCAN" else "START SKIMMER SCAN (stand near the reader)",
            fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, fontSize = 14.sp)
    }
    Spacer(Modifier.height(6.dp))
    if (active) {
        Text("Listening: $seen Bluetooth device(s) examined" + if (magActive) ", magnetic field ${mag.toInt()} µT" else "",
            fontFamily = FontFamily.Monospace, fontSize = 14.sp, color = RadarGreenDim)
    }
    error?.let { Text(it, modifier = Modifier.announced(), fontFamily = FontFamily.Monospace, fontSize = 14.sp, color = WarningYellow) }
    Spacer(Modifier.height(4.dp))

    SkimmerSignals(active)
    CheckRow("Bluetooth skimmer radios", "Modules found in real skimmers", btScanned, ind.count { it.type == SkimmerDetector.IndicatorType.BLUETOOTH_SKIMMER }, "None seen")
    // NFC is not monitored by this build, so it must never read "Clear".
    Row(
        modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Column(Modifier.weight(1f)) {
            Text("NFC Anomaly", fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = RadarGreenDim)
            Text("Android does not expose stray NFC fields to this app", fontFamily = FontFamily.Monospace, fontSize = 14.sp, color = RadarGreenMuted)
        }
        Text("Not monitored", fontFamily = FontFamily.Monospace, fontSize = 12.sp, fontWeight = FontWeight.Bold, color = RadarGreenMuted)
    }
    CheckRow("Magnetometer", "Magnetic field abnormalities", magScanned, ind.count { it.type == SkimmerDetector.IndicatorType.MAGNETIC_ANOMALY }, "None seen")

    if (ind.isNotEmpty()) {
        Spacer(Modifier.height(6.dp))
        Text("Risk: ${risk.name}", fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, fontSize = 12.sp, color = ThreatRed)
        ind.forEach {
            Text("• ${it.description}", fontFamily = FontFamily.Monospace, fontSize = 14.sp, color = WarningYellow)
        }
        TextButton(onClick = {
            runCatching {
                val send = Intent(Intent.ACTION_SEND).apply {
                    type = "text/plain"
                    putExtra(Intent.EXTRA_SUBJECT, "Vigil skimmer detection report")
                    putExtra(Intent.EXTRA_TEXT, SkimmerDetector.generateReport())
                }
                context.startActivity(Intent.createChooser(send, tr("Share report")))
            }
        }) {
            Icon(Icons.Default.Share, contentDescription = null, modifier = Modifier.size(14.dp), tint = RadarGreen)
            Spacer(Modifier.width(4.dp))
            Text("SHARE REPORT", fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = RadarGreen)
        }
    }
}

/** Runs the Wi-Fi / cell / certificate check and marks the Network tab as checked. Safe to call repeatedly. */
private suspend fun runNetworkCheck(ctx: android.content.Context) {
    if (NetworkThreatDetector.scanning.value) return
    val before = NetworkThreatDetector.lastScanMs.value
    runCatching { NetworkThreatDetector.scanNow(ctx) }
    if (NetworkThreatDetector.lastScanMs.value != before) RadarScanFlags.network.value = true
}

@Composable
private fun NetworkCategoryContent() {
    val scanned by RadarScanFlags.network.collectAsState()
    val th by NetworkThreatDetector.threats.collectAsState()
    val aps by NetworkThreatDetector.wifiAps.collectAsState()
    val towers by NetworkThreatDetector.cellTowers.collectAsState()
    val notes by NetworkThreatDetector.notes.collectAsState()
    val sslSkipped = notes.any { it.startsWith("Certificate tests") }
    val netScanning by NetworkThreatDetector.scanning.collectAsState()
    val lastScan by NetworkThreatDetector.lastScanMs.collectAsState()
    val ctx = androidx.compose.ui.platform.LocalContext.current
    val netScope = rememberCoroutineScope()
    Button(
        onClick = { netScope.launch { runNetworkCheck(ctx) } },
        enabled = !netScanning,
        modifier = Modifier.fillMaxWidth(),
        colors = ButtonDefaults.buttonColors(containerColor = RadarGreen.copy(alpha = 0.15f), contentColor = RadarGreen),
        shape = RoundedCornerShape(8.dp)
    ) {
        Text(if (netScanning) "CHECKING WI-FI & NETWORK..." else "CHECK WI-FI & NETWORK NOW",
            fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, fontSize = 12.sp)
    }
    Spacer(Modifier.height(6.dp))
    val summary = when {
        netScanning -> "Checking nearby Wi-Fi networks, cell towers and secure connections. This takes a few seconds."
        !scanned -> "Not checked yet. Tap the button (or NET) to check this network."
        th.isEmpty() -> "This network looks safe. No fake Wi-Fi, fake cell towers or connection tampering found" +
            (if (lastScan > 0) " (checked ${java.text.DateFormat.getTimeInstance(java.text.DateFormat.SHORT).format(java.util.Date(lastScan))})." else ".")
        else -> "${th.size} issue${if (th.size == 1) "" else "s"} found on this network. Details below."
    }
    Text(summary, fontFamily = FontFamily.Monospace, fontSize = 12.sp,
        color = if (scanned && th.isNotEmpty() && !netScanning) WarningYellow else RadarGreen)
    Spacer(Modifier.height(6.dp))
    CheckRow("Evil Twin AP", "Duplicate SSID detection", scanned && aps.isNotEmpty(), th.count { it.type == NetworkThreatDetector.ThreatType.EVIL_TWIN }, "None seen")
    CheckRow("Rogue AP", "Suspicious access points (${aps.size} networks seen)", scanned && aps.isNotEmpty(), th.count { it.type == NetworkThreatDetector.ThreatType.ROGUE_AP }, "None seen")
    CheckRow("SSL Stripping", "Certificate checks on 5 major sites", scanned && !sslSkipped, th.count { it.type == NetworkThreatDetector.ThreatType.SSL_STRIP }, "None seen")
    CheckRow("IMSI Catcher", "Stingray / fake cell tower (${towers.size} towers seen)", scanned && towers.isNotEmpty(),
        th.count { it.type == NetworkThreatDetector.ThreatType.IMSI_CATCHER || it.type == NetworkThreatDetector.ThreatType.ENCRYPTION_DOWNGRADE }, "None seen")
    if (scanned) {
        Text("Learned ${NetworkThreatDetector.knownTowerCount()} cell towers so far. Tower alerts start once a baseline exists.",
            fontFamily = FontFamily.Monospace, fontSize = 14.sp, color = RadarGreenMuted)
    }
    notes.forEach {
        Text("Could not check: $it", fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = WarningYellow)
    }
    th.forEach {
        Spacer(Modifier.height(6.dp))
        Text(it.title, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, fontSize = 14.sp,
            color = if (it.severity == NetworkThreatDetector.ThreatSeverity.CRITICAL) ThreatRed else WarningYellow)
        Text(it.description, fontFamily = FontFamily.Monospace, fontSize = 14.sp, color = RadarGreenDim)
    }
    if (th.isNotEmpty() && !netScanning) {
        val cell = th.any { it.type == NetworkThreatDetector.ThreatType.IMSI_CATCHER || it.type == NetworkThreatDetector.ThreatType.ENCRYPTION_DOWNGRADE }
        val wifi = th.any { it.type == NetworkThreatDetector.ThreatType.EVIL_TWIN || it.type == NetworkThreatDetector.ThreatType.ROGUE_AP || it.type == NetworkThreatDetector.ThreatType.SSL_STRIP }
        fun open(vararg actions: String) { for (a in actions) if (runCatching { ctx.startActivity(android.content.Intent(a).addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)); true }.getOrDefault(false)) return }
        Spacer(Modifier.height(8.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            if (wifi) OutlinedButton({ open(android.provider.Settings.ACTION_WIFI_SETTINGS) }, shape = RoundedCornerShape(8.dp)) {
                Text("LEAVE THIS WI-FI", fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = RadarGreen) }
            if (wifi) OutlinedButton({ app.vigil.security.ui.EventNav.request.value = "vpn" }, shape = RoundedCornerShape(8.dp)) {
                Text("TURN ON VPN", fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = RadarGreen) }
            if (cell) OutlinedButton({ open(android.provider.Settings.ACTION_NETWORK_OPERATOR_SETTINGS, android.provider.Settings.ACTION_DATA_ROAMING_SETTINGS, android.provider.Settings.ACTION_WIRELESS_SETTINGS) }, shape = RoundedCornerShape(8.dp)) {
                Text("TURN OFF 2G", fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = RadarGreen) }
        }
    }
}

@Composable
private fun StalkerwareCategoryContent(
    blips: List<RadarBlip>,
    result: StalkerwareScanner.ScanResult?,
    scanning: Boolean,
    progress: Float,
    onScan: () -> Unit,
    onBlipTapped: (RadarBlip) -> Unit
) {
    Button(
        onClick = onScan,
        enabled = !scanning,
        modifier = Modifier.fillMaxWidth(),
        colors = ButtonDefaults.buttonColors(containerColor = RadarGreen.copy(alpha = 0.15f), contentColor = RadarGreen),
        shape = RoundedCornerShape(8.dp)
    ) {
        Text(if (scanning) "SCANNING APPS ${(progress * 100).toInt()}%" else "SCAN INSTALLED APPS",
            fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, fontSize = 14.sp)
    }
    Spacer(Modifier.height(8.dp))
    if (result == null) {
        Text("Not scanned. The scan checks visible apps’ permissions, accessibility services, device-admin status, and compares its ID and signing certificate with a public stalkerware list.",
            fontFamily = FontFamily.Monospace, fontSize = 14.sp, color = RadarGreenMuted)
        return
    }
    Text("Checked ${result.totalAppsScanned} apps ${formatTimestamp(result.timestampMs)} in ${result.scanDurationMs / 1000.0}s",
        fontFamily = FontFamily.Monospace, fontSize = 14.sp, color = RadarGreenDim)
    result.integrityIssues.forEach {
        Text("• $it", fontFamily = FontFamily.Monospace, fontSize = 14.sp, color = WarningYellow)
    }
    result.monitoringApps.forEach {
        Text("• ${it.note}", fontFamily = FontFamily.Monospace, fontSize = 14.sp, color = RadarGreenDim)
    }
    if (result.listDate.isNotEmpty()) Text("Spy app names: Echap stalkerware indicators, ${result.listDate}, CC BY 4.0",
        fontFamily = FontFamily.Monospace, fontSize = 14.sp, color = RadarGreenMuted)
    Spacer(Modifier.height(6.dp))
    if (blips.isEmpty()) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.Center
        ) {
            Icon(Icons.Default.VerifiedUser, contentDescription = null, tint = SafeGreen, modifier = Modifier.size(16.dp))
            Spacer(Modifier.width(8.dp))
            Text(
                if (result.listDate.isEmpty()) "No suspicious behavior found. Names were not checked" else "No listed or suspicious apps found",
                fontFamily = FontFamily.Monospace,
                fontSize = 12.sp,
                color = SafeGreen
            )
        }
    } else {
        blips.forEach { blip ->
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable(role = Role.Button) { onBlipTapped(blip) }
                    .padding(vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(Modifier.weight(1f)) {
                    Text(raw(blip.name), fontFamily = FontFamily.Monospace, fontSize = 12.sp, fontWeight = FontWeight.Bold,
                        color = if (blip.threatLevel == BlipThreatLevel.THREAT) ThreatRed else WarningYellow)
                    Text(blip.reasons.firstOrNull() ?: blip.type.lowercase().replace('_', ' '), fontFamily = FontFamily.Monospace, fontSize = 12.sp,
                        color = RadarGreenDim)
                }
                Icon(Icons.Default.ChevronRight, contentDescription = null, tint = RadarGreenMuted, modifier = Modifier.size(16.dp))
            }
        }
    }
}

// ═════════════════════════════════════════════════════════════════════
// ── Blip List Item ───────────────────────────────────────────────────
// ═════════════════════════════════════════════════════════════════════

@Composable
private fun BlipListItem(blip: RadarBlip, onClick: () -> Unit) {
    val (indicatorColor, label) = when (blip.threatLevel) {
        BlipThreatLevel.THREAT -> ThreatRed to "THREAT"
        BlipThreatLevel.SUSPICIOUS -> WarningYellow to "SUSPICIOUS"
        BlipThreatLevel.SAFE -> SafeGreen to "NEARBY"
    }
    val distance = blipDistance(blip)
    val distanceText = when {
        blip.onDevice -> "On device"
        distance < 1f -> "< 1m"
        distance < 10f -> "%.1fm".format(distance)
        else -> "%.0fm".format(distance)
    }

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 3.dp)
            .clickable(role = Role.Button, onClick = onClick),
        colors = CardDefaults.cardColors(containerColor = RadarCardSurface),
        shape = RoundedCornerShape(8.dp),
        border = androidx.compose.foundation.BorderStroke(1.dp, indicatorColor.copy(alpha = 0.2f))
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            // Threat indicator dot
            Box(
                modifier = Modifier
                    .size(10.dp)
                    .background(indicatorColor, CircleShape)
            )
            Spacer(Modifier.width(12.dp))

            Column(modifier = Modifier.weight(1f)) {
                Text(
                    raw(blip.name),
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    fontSize = 12.sp,
                    color = Color.White,
                    maxLines = roomyLines(1),
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    when {
                        blip.onDevice -> "${blip.category.label} | ${blip.packageName ?: ""}"
                        blip.members.size > 1 -> "${blip.category.label} | ${blip.members.size} signals"
                        else -> "${blip.category.label} | ${blip.mac.take(8)}..."
                    },
                    fontFamily = FontFamily.Monospace,
                    fontSize = 14.sp,
                    color = RadarGreenDim
                )
            }

            Column(horizontalAlignment = Alignment.End) {
                Text(
                    distanceText,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    fontSize = 12.sp,
                    color = RadarGreen
                )
                if (!blip.onDevice) {
                    Text(
                        "${blip.rssi} dBm",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 12.sp,
                        color = RadarGreenDim
                    )
                }
            }

            Spacer(Modifier.width(8.dp))

            Text(
                label,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                fontSize = 12.sp,
                letterSpacing = 0.5.sp,
                color = indicatorColor,
                modifier = Modifier
                    .background(indicatorColor.copy(alpha = 0.1f), RoundedCornerShape(4.dp))
                    .border(1.dp, indicatorColor.copy(alpha = 0.3f), RoundedCornerShape(4.dp))
                    .padding(horizontal = 6.dp, vertical = 2.dp)
            )
        }
    }
}

// ═════════════════════════════════════════════════════════════════════
// ── Blip Detail Card (Bottom Sheet Overlay) ──────────────────────────
// ═════════════════════════════════════════════════════════════════════

@Composable
private fun BlipDetailCard(
    blip: RadarBlip,
    onDismiss: () -> Unit,
    actions: List<DetailAction>
) {
    val (headerColor, headerLabel) = when (blip.threatLevel) {
        BlipThreatLevel.THREAT -> ThreatRed to "THREAT DETECTED"
        BlipThreatLevel.SUSPICIOUS -> WarningYellow to "SUSPICIOUS DEVICE"
        BlipThreatLevel.SAFE -> SafeGreen to "DEVICE NEARBY"
    }

    val distance = blipDistance(blip)
    val distanceText = when {
        distance < 1f -> "< 1 meter"
        distance < 10f -> "%.1f meters".format(distance)
        else -> "%.0f meters".format(distance)
    }

    // A real dialog: screen readers announce it, stay inside it, and Back closes it.
    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) { Box(
        modifier = Modifier
            .fillMaxSize()
            .pointerInput(Unit) { detectTapGestures { onDismiss() } }
            .semantics { paneTitle = tr(headerLabel) },
        contentAlignment = Alignment.BottomCenter
    ) {
        Card(
            modifier = Modifier
                .fillMaxWidth()
                .pointerInput(Unit) { detectTapGestures { } }
                .padding(16.dp),
            colors = CardDefaults.cardColors(containerColor = RadarDarkSurface),
            shape = RoundedCornerShape(20.dp),
            border = androidx.compose.foundation.BorderStroke(1.dp, headerColor.copy(alpha = 0.3f))
        ) {
            Column(modifier = Modifier.verticalScroll(rememberScrollState()).padding(20.dp)) {
                // Header
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .size(12.dp)
                                .background(headerColor, CircleShape)
                        )
                        Spacer(Modifier.width(10.dp))
                        Text(
                            headerLabel,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            fontSize = 14.sp,
                            letterSpacing = 1.sp,
                            color = headerColor
                        )
                    }
                    IconButton(onClick = onDismiss) {
                        Icon(Icons.Default.Close, contentDescription = "Close", tint = RadarGreenDim, modifier = Modifier.size(18.dp))
                    }
                }

                HorizontalDivider(modifier = Modifier.padding(vertical = 12.dp), color = RadarGreenMuted)

                // Device Info Grid
                DetailRow("Device Name", blip.name)
                DetailRow("Type", blip.type)
                DetailRow(if (blip.onDevice) "Package" else "MAC Address", if (blip.onDevice) (blip.packageName ?: "") else maskMac(blip.mac))
                DetailRow("Category", blip.category.label)

                Spacer(Modifier.height(8.dp))
                HorizontalDivider(color = RadarGreenMuted)
                Spacer(Modifier.height(8.dp))

                // Signal Info (only for radio devices; on-device findings have no signal)
                if (!blip.onDevice) {
                    DetailRow("Signal Strength", "${blip.rssi} dBm")
                    DetailRow("Est. Distance", distanceText)
                    DetailRow("Places seen", blip.locationCount.toString())
                }
                DetailRow("First Seen", blip.firstSeen)
                DetailRow("Last Seen", blip.lastSeen)
                blip.reasons.forEach {
                    Text("• $it", fontFamily = FontFamily.Monospace, fontSize = 14.sp, color = WarningYellow)
                }

                // Following indicator
                if (!blip.onDevice && blip.locationCount >= 3 && blip.threatLevel != BlipThreatLevel.SAFE) {
                    Spacer(Modifier.height(12.dp))
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(ThreatRed.copy(alpha = 0.1f), RoundedCornerShape(8.dp))
                            .border(1.dp, ThreatRed.copy(alpha = 0.4f), RoundedCornerShape(8.dp))
                            .padding(12.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(Icons.Default.Warning, contentDescription = null, tint = ThreatRed, modifier = Modifier.size(20.dp))
                        Spacer(Modifier.width(10.dp))
                        Column {
                            Text(
                                "FOLLOWING YOU",
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.Bold,
                                fontSize = 12.sp,
                                color = ThreatRed
                            )
                            Text(
                                "This device stayed close at ${blip.locationCount} different places",
                                fontFamily = FontFamily.Monospace,
                                fontSize = 14.sp,
                                color = ThreatRed
                            )
                        }
                    }
                }

                Spacer(Modifier.height(16.dp))

                // Action Buttons (each does something real)
                SideBySide(pieces = actions.map<DetailAction, @Composable (Modifier) -> Unit> { act ->
                    { m ->
                        Button(
                            onClick = act.onClick,
                            modifier = m,
                            colors = ButtonDefaults.buttonColors(
                                containerColor = act.color.copy(alpha = 0.18f),
                                contentColor = act.color
                            ),
                            shape = RoundedCornerShape(8.dp),
                            border = androidx.compose.foundation.BorderStroke(1.dp, act.color.copy(alpha = 0.4f)),
                            contentPadding = PaddingValues(horizontal = 6.dp, vertical = 8.dp)
                        ) {
                            Icon(act.icon, contentDescription = null, modifier = Modifier.size(14.dp))
                            Spacer(Modifier.width(4.dp))
                            Text(act.label, fontFamily = FontFamily.Monospace, fontSize = 12.sp, fontWeight = FontWeight.Bold, maxLines = roomyLines(1))
                        }
                    }
                }.toTypedArray())
            }
        }
    } }
}

// ── Detail Row ───────────────────────────────────────────────────────
@Composable
private fun DetailRow(label: String, value: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .semantics(mergeDescendants = true) { }
            .padding(vertical = 3.dp),
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text(
            label,
            modifier = Modifier.weight(1f),
            fontFamily = FontFamily.Monospace,
            fontSize = 12.sp,
            color = RadarGreenDim
        )
        Text(
            value,
            modifier = Modifier.weight(1.4f),
            textAlign = androidx.compose.ui.text.style.TextAlign.End,
            fontFamily = FontFamily.Monospace,
            fontSize = 12.sp,
            fontWeight = FontWeight.Bold,
            color = Color.White
        )
    }
}

// ═════════════════════════════════════════════════════════════════════
// ── Utility Functions ────────────────────────────────────────────────
// ═════════════════════════════════════════════════════════════════════

private fun maskMac(mac: String): String {
    if (mac == "ON-DEVICE" || mac.length < 8) return mac
    return mac.take(8) + ":XX:XX"
}

private fun formatTimestamp(ms: Long): String {
    val now = System.currentTimeMillis()
    val diff = now - ms
    return when {
        diff < 60_000 -> "Just now"
        diff < 3_600_000 -> "${diff / 60_000} min ago"
        diff < 86_400_000 -> "${diff / 3_600_000} hr ago"
        else -> "${diff / 86_400_000} days ago"
    }
}

// ── Icon placeholders for material icons not in default set ──────────
// Using available icons as stand-ins where needed
private val Icons.Filled.Apple: ImageVector get() = Icons.Filled.PhoneIphone
private val Icons.Filled.RadarOutlined: ImageVector get() = Icons.Filled.MyLocation
