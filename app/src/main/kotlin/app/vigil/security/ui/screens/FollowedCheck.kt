@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import app.vigil.security.i18n.tr
import app.vigil.security.i18n.raw
import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import app.vigil.security.ai.live.LiveAiCard
import app.vigil.security.ai.live.LiveFacts
import app.vigil.security.ai.live.LiveKind
import app.vigil.security.ai.live.SignalTrend
import app.vigil.security.core.Prefs
import app.vigil.security.radar.BluetoothTracker
import app.vigil.security.radar.StalkerwareScanner
import app.vigil.security.radar.TrackerSound
import app.vigil.security.ui.EventNav
import app.vigil.security.ui.SectionCard
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.util.Date
import app.vigil.security.ui.theme.readable
import app.vigil.security.ui.roomyLines
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.announced

private val RED: Color @Composable @ReadOnlyComposable get() = Color(0xFFC62828).readable(); private val AMBER: Color @Composable @ReadOnlyComposable get() = Color(0xFFEF6C00).readable(); private val GREEN: Color @Composable @ReadOnlyComposable get() = Color(0xFF2E7D32).readable()

private fun go(ctx: Context, i: Intent) { runCatching { ctx.startActivity(i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) } }

/** Android's own unknown-tracker alerts (Safety & emergency). Falls back to Safety Center / Settings. */
fun openAndroidTrackerAlerts(ctx: Context) {
    val tries = listOfNotNull(
        Intent("com.google.android.gms.settings.ADS_UNWANTED_TRACKING_SETTINGS"),
        if (Build.VERSION.SDK_INT >= 33) Intent("android.settings.SAFETY_CENTER") else null,
        Intent(Settings.ACTION_SETTINGS),
    )
    for (i in tries) if (runCatching { ctx.startActivity(i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)); true }.getOrDefault(false)) return
}

/** A shareable record of a tracker that followed you: for the police or a support organization. */
fun trackerEvidence(d: BluetoothTracker.TrackedDevice): String {
    val f = DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT)
    return buildString {
        appendLine("ShieldLark tracker report")
        appendLine("Device: ${BluetoothTracker.labelFor(d)}${BluetoothTracker.kindLine(d).takeIf { it.isNotBlank() }?.let { " ($it)" } ?: ""}")
        d.identity?.let { appendLine("How ShieldLark knows: ${it.how}") }
        appendLine("Bluetooth address: ${d.mac}")
        appendLine("First seen: ${f.format(Date(d.firstSeenMs))}")
        appendLine("Last seen: ${f.format(Date(d.lastSeenMs))}")
        appendLine("Seen at ${d.distinctLocations} different places, ${d.sightings.size} times")
        if (d.reason.isNotBlank()) appendLine("Assessment: ${d.reason}")
        appendLine()
        appendLine("Sightings:")
        d.sightings.filter { it.latitude != 0.0 || it.longitude != 0.0 }.takeLast(60).forEach {
            appendLine("${f.format(Date(it.timestampMs))}  https://maps.google.com/?q=${"%.5f".format(it.latitude)},${"%.5f".format(it.longitude)}")
        }
        appendLine()
        appendLine("Recorded on this phone by ShieldLark. Times and places are when this phone detected the tag.")
    }
}

/**
 * "Find it": a full-screen hot/cold meter for one tracker, using its live Bluetooth signal, plus Play sound,
 * evidence and what-to-do steps.
 */
@Composable
fun FindTrackerDialog(mac: String, onClose: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val devices by BluetoothTracker.devices.collectAsState()
    val d = devices.firstOrNull { it.mac == mac } ?: BluetoothTracker.keyFor(mac).let { k -> devices.firstOrNull { it.mac == k } }
    var soundMsg by remember { mutableStateOf<String?>(null) }
    var playing by remember { mutableStateOf(false) }
    var trend by remember { mutableIntStateOf(0) }
    var lastRssi by remember { mutableIntStateOf(0) }
    LaunchedEffect(d?.lastRssi) {
        val r = d?.lastRssi ?: return@LaunchedEffect
        if (lastRssi != 0) trend = when { r > lastRssi + 2 -> 1; r < lastRssi - 2 -> -1; else -> 0 }
        lastRssi = r
    }
    // Keep scanning while searching.
    LaunchedEffect(Unit) { if (!BluetoothTracker.monitoring.value) BluetoothTracker.startMonitoring(ctx) }
    val connectPerm = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { ok ->
        if (!ok) soundMsg = "ShieldLark needs the Nearby devices permission to make the tag beep."
    }
    fun needConnect() = Build.VERSION.SDK_INT >= 31 &&
        ContextCompat.checkSelfPermission(ctx, Manifest.permission.BLUETOOTH_CONNECT) != PackageManager.PERMISSION_GRANTED

    AlertDialog(
        onDismissRequest = onClose,
        confirmButton = { TextButton(onClose) { Text("Close") } },
        title = { Text("Find the tracker", fontWeight = FontWeight.Bold) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                if (d == null) { Text("This tracker isn't in range right now. Walk around your car, bag or coat slowly."); return@Column }
                Text(BluetoothTracker.labelFor(d), fontWeight = FontWeight.Medium)
                BluetoothTracker.kindLine(d).takeIf { it.isNotBlank() }?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
                d.identity?.let { Text("How ShieldLark knows: ${it.how}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center) }
                val fresh = System.currentTimeMillis() - d.lastSeenMs < 15_000
                // -100 dBm (far) .. -40 dBm (on top of it)
                val heat = if (fresh) ((d.lastRssi + 100) / 60f).coerceIn(0f, 1f) else 0f
                val color = when { heat > 0.75f -> RED; heat > 0.45f -> AMBER; else -> Color(0xFF1565C0).readable() }
                Box(Modifier.size(170.dp).background(color.copy(alpha = 0.15f + 0.55f * heat), CircleShape), contentAlignment = Alignment.Center) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Text(when { !fresh -> "Searching…"; heat > 0.75f -> "Very close"; heat > 0.45f -> "Close"; heat > 0.2f -> "Nearby"; else -> "Far" },
                            fontSize = 22.sp, fontWeight = FontWeight.Bold, color = color)
                        if (fresh) Text("about ${app.vigil.security.core.Units.short(d.estimatedDistanceM)}", fontSize = 14.sp)
                    }
                }
                Text(when { !fresh -> "No signal yet. Move around slowly."; trend > 0 -> "🔥 Warmer: keep going this way"; trend < 0 -> "❄ Colder: turn back"; else -> "Move slowly and watch this change" },
                    fontWeight = FontWeight.SemiBold, textAlign = TextAlign.Center)
                LinearProgressIndicator(progress = { heat }, Modifier.fillMaxWidth(), color = color)
                Text("Distance is an estimate from signal strength. Check under seats, in the trunk, wheel wells, bag linings and coat pockets.",
                    style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)

                if (!BluetoothTracker.canTrack(d.type)) Text(
                    "This is not a tracker tag (${BluetoothTracker.labelFor(d)}), so there's nothing to make beep. " +
                        "It's listed only because ShieldLark can hear it.",
                    style = MaterialTheme.typography.bodySmall, textAlign = TextAlign.Center
                ) else Button(enabled = !playing, onClick = {
                    if (needConnect()) { connectPerm.launch(Manifest.permission.BLUETOOTH_CONNECT); return@Button }
                    playing = true; soundMsg = "Connecting to the tag…"
                    scope.launch {
                        val r = withContext(Dispatchers.IO) { TrackerSound.play(ctx, d.mac) }
                        playing = false
                        soundMsg = when (r) { is TrackerSound.Result.Played -> "🔊 Playing a sound on the tag now. Listen for it."; is TrackerSound.Result.Failed -> r.why }
                    }
                }, modifier = Modifier.fillMaxWidth()) { Text(if (playing) "Connecting…" else "🔊 Play sound on the tag") }
                soundMsg?.let { Text(it, modifier = Modifier.announced(), style = MaterialTheme.typography.bodySmall, textAlign = TextAlign.Center) }
                OutlinedButton({ TrackerMapFocus.mac.value = d.mac; EventNav.request.value = "tracker_map"; onClose() }, Modifier.fillMaxWidth()) { Text("🗺 Show it on the live map") }
                OutlinedButton({ openAndroidTrackerAlerts(ctx) }, Modifier.fillMaxWidth()) { Text("Also try Android's tracker alerts") }
                OutlinedButton({
                    go(ctx, Intent.createChooser(Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_SUBJECT, "Tracker report")
                        .putExtra(Intent.EXTRA_TEXT, trackerEvidence(d)), tr("Save or share the report")))
                }, Modifier.fillMaxWidth()) { Text("Save evidence (times and places)") }

                HorizontalDivider()
                Text("If you find it", fontWeight = FontWeight.SemiBold, modifier = Modifier.fillMaxWidth())
                Text("1. Don't throw it away. It's evidence.\n2. Photograph it and where it was hidden.\n3. Remove the battery to stop the tracking (AirTag: press and twist the back).\n4. Give it and the report above to the police. An AirTag's owner can be identified by Apple with a court order.\n5. If you feel unsafe, call your local emergency number.",
                    style = MaterialTheme.typography.bodySmall, modifier = Modifier.fillMaxWidth())
                TextButton({ BluetoothTracker.dismissDevice(d.mac); onClose() }) { Text("This is mine, stop alerting") }
            }
        }
    )
}

/** One place to answer "Am I being followed or tracked?": trackers, spy apps, and who can see your location. */
@Composable
fun FollowedCheckScreen() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val monitoring by BluetoothTracker.monitoring.collectAsState()
    val hasLocation by BluetoothTracker.locationAvailable.collectAsState()
    val trackerError by BluetoothTracker.lastError.collectAsState()
    val devices by BluetoothTracker.devices.collectAsState()
    val stalker by StalkerwareScanner.lastResult.collectAsState()
    val scanning by StalkerwareScanner.scanning.collectAsState()
    var findMac by remember { mutableStateOf<String?>(null) }
    var fixApp by remember { mutableStateOf<StalkerwareScanner.AppThreat?>(null) }
    var bgApps by remember { mutableStateOf<List<Pair<String, String>>?>(null) }
    var loadingApps by remember { mutableStateOf(true) }
    var checkedApps by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) {
        // A failed check must not opt the phone into background monitoring or
        // create a "Tracker Watch has stopped" alert on the Home screen.
        if (!monitoring && BluetoothTracker.startMonitoring(ctx)) {
            app.vigil.security.radar.TrackerWatchService.start(ctx)
        }
        launch {
            checkedApps = runCatching { StalkerwareScanner.runFullScan(ctx).totalAppsScanned > 0 }.getOrDefault(false)
            loadingApps = false
        }
        bgApps = withContext(Dispatchers.IO) { backgroundLocationApps(ctx) }
    }
    findMac?.let { FindTrackerDialog(it) { findMac = null } }
    fixApp?.let { AppThreatFixSheet(it) { fixApp = null } }

    val following = devices.filter { !it.dismissed && it.alertLevel >= BluetoothTracker.AlertLevel.WARNING }
    val nearbyTags = devices.filter { !it.dismissed && it.inRange && BluetoothTracker.isTag(it.type) && it !in following }
    val spy = stalker?.threats.orEmpty()
    val watching = monitoring && trackerError == null
    val verdict = trackerSummary(
        alert = following.isNotEmpty() || spy.any { it.threatLevel >= StalkerwareScanner.ThreatLevel.STALKERWARE },
        review = spy.isNotEmpty() || nearbyTags.isNotEmpty(), monitoring = watching, hasLocation = hasLocation,
        checking = scanning || loadingApps, appsChecked = checkedApps, locationAppsChecked = bgApps != null
    )
    val tint = when (verdict) {
        TrackerSummary.ALERT -> RED
        TrackerSummary.WATCHING -> GREEN
        TrackerSummary.CHECKING -> MaterialTheme.colorScheme.primary
        else -> AMBER
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Am I being followed?", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        Surface(color = tint.copy(alpha = 0.12f), shape = MaterialTheme.shapes.medium) {
            Column(Modifier.fillMaxWidth().padding(16.dp)) {
                Text(verdict.title, fontWeight = FontWeight.Bold, fontSize = 18.sp, color = tint)
                Text("ShieldLark checks for hidden tracker tags, spy apps and apps that can see where you are. It can't see a person following you without a device.",
                    style = MaterialTheme.typography.bodySmall)
            }
        }

        SectionCard("Hidden tracker tags (AirTag, Tile, SmartTag…)") {
            Text(when {
                !watching -> trackerError ?: "Tracker detection is off."
                !hasLocation -> "Waiting for location to check whether tags move with you."
                else -> "Watching for tags that move with you. A tag needs to be seen at several places before ShieldLark calls it a follower, so keep this on as you go about your day."
            }, modifier = Modifier.announced(), style = MaterialTheme.typography.bodySmall)
            if (!watching) Button({ EventNav.request.value = "threat_radar" }) { Text("Turn on in Threat Radar") }
            following.forEach { d ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("⚠ ${BluetoothTracker.trackerTypeLabel(d.type)} following you", fontWeight = FontWeight.SemiBold, color = RED)
                        Text("Seen at ${d.distinctLocations} places since ${DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(d.firstSeenMs))}", style = MaterialTheme.typography.bodySmall)
                    }
                    Button({ findMac = d.mac }) { Text("Find it") }
                }
            }
            nearbyTags.forEach { d ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    val away = d.estimatedDistanceM.let { m -> if (m.isNaN()) "" else ", about ${app.vigil.security.core.Units.short(m)} away" }
                    Text("${BluetoothTracker.trackerTypeLabel(d.type)} nearby$away", Modifier.weight(1f), style = MaterialTheme.typography.bodySmall)
                    TextButton({ findMac = d.mac }) { Text("Find") }
                }
            }
            if (monitoring) OutlinedButton({ TrackerMapFocus.mac.value = null; EventNav.request.value = "tracker_map" }) { Text("🗺 Live map of what's around you") }
            TextButton({ openAndroidTrackerAlerts(ctx) }) { Text("Android's own tracker alerts") }
        }

        SectionCard("Spy apps on this phone") {
            when {
                scanning || loadingApps -> Row(verticalAlignment = Alignment.CenterVertically) { CircularProgressIndicator(Modifier.size(18.dp)); Spacer(Modifier.width(8.dp)); Text("Scanning apps…") }
                !checkedApps && spy.isEmpty() -> Text("App check incomplete", color = AMBER)
                spy.isEmpty() -> Text("No spy apps found in the apps checked.", color = GREEN)
                else -> spy.forEach { t ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(raw(t.appName), fontWeight = FontWeight.SemiBold, color = if (t.threatLevel >= StalkerwareScanner.ThreatLevel.STALKERWARE) RED else AMBER)
                            Text(t.reasons.firstOrNull().orEmpty(), style = MaterialTheme.typography.bodySmall, maxLines = roomyLines(2))
                        }
                        Button({ fixApp = t }) { Text("Fix") }
                    }
                }
            }
        }

        SectionCard("Who can see your location") {
            if (app.vigil.security.edition.Edition.FULL && Prefs.familyLocationSharing) Text("• Your ShieldLark family can see you (you turned this on). Change it in Family location.", style = MaterialTheme.typography.bodySmall)
            val visibleApps = bgApps
            if (visibleApps == null) Text("Background location access unavailable", color = AMBER)
            else if (visibleApps.isEmpty()) Text("No background location access found in the apps checked.")
            else {
                Text("These apps can see your location even when you're not using them:", style = MaterialTheme.typography.bodySmall)
                visibleApps.forEach { (pkg, label) ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(label, Modifier.weight(1f))
                        TextButton({ go(ctx, Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$pkg"))) }) { Text("Turn off") }
                    }
                }
            }
            Text("Also check Google Maps → your picture → Location sharing, and Find My Device, for anyone you didn't add.", style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
        }

        val trend = remember { SignalTrend() }
        LiveAiCard(LiveKind.TRACKERS, scene = {
            val apps = StalkerwareScanner.lastResult.value?.threats
            LiveFacts.trackers(watching, BluetoothTracker.devices.value, BluetoothTracker.locationAvailable.value, System.currentTimeMillis(), trend,
                spyApps = apps?.size?.takeIf { checkedApps || it > 0 }, spyRisk = !apps.isNullOrEmpty(), locationApps = bgApps?.size)
        })

        SectionCard("If a person is following you") {
            Text("• Go somewhere public and busy, like a store or a gas station.\n• Don't go home. Drive to a police station.\n• Change direction a few times; someone who stays behind you is following.\n• Note the car, plate and what they look like.",
                style = MaterialTheme.typography.bodySmall)
            Text("If you are in danger, call your local emergency number.", style = MaterialTheme.typography.bodySmall)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Button({ runCatching { ctx.startActivity(Intent(Intent.ACTION_DIAL)) }.onFailure {
                    android.widget.Toast.makeText(ctx, tr("If you are in danger, call your local emergency number."), android.widget.Toast.LENGTH_LONG).show()
                } }, colors = ButtonDefaults.buttonColors(containerColor = RED)) { Text("Open the dialer") }
                OutlinedButton({ EventNav.request.value = "sos" }) { Text("SOS to family") }
            }
        }
    }
}

/** Apps (not Vigil) that hold "allow all the time" location. */
private fun backgroundLocationApps(ctx: Context): List<Pair<String, String>>? {
    if (Build.VERSION.SDK_INT < 29) return null
    val pm = ctx.packageManager
    return runCatching {
        @Suppress("DEPRECATION")
        pm.getInstalledPackages(PackageManager.GET_PERMISSIONS).filter { pi ->
            if (pi.packageName == ctx.packageName) return@filter false
            val sys = (pi.applicationInfo?.flags ?: 0) and android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0
            if (sys) return@filter false
            val req = pi.requestedPermissions ?: return@filter false
            val fl = pi.requestedPermissionsFlags ?: return@filter false
            req.indices.any { req[it] == Manifest.permission.ACCESS_BACKGROUND_LOCATION && (fl[it] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0 }
        }.map { it.packageName to (runCatching { pm.getApplicationLabel(pm.getApplicationInfo(it.packageName, 0)).toString() }.getOrDefault(it.packageName)) }
            .sortedBy { it.second.lowercase() }
    }.getOrNull()
}
