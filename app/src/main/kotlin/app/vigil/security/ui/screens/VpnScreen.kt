@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import app.vigil.security.i18n.tr
import app.vigil.security.i18n.raw
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.*
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.filled.*
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.activity.compose.LocalOnBackPressedDispatcherOwner
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import app.vigil.security.core.Prefs
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Fill
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.vigil.security.vpnguard.*
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import app.vigil.security.ui.theme.onFill
import app.vigil.security.ui.theme.readable
import androidx.compose.ui.semantics.*
import app.vigil.security.ui.toggleRow
import app.vigil.security.ui.roomyLines
import app.vigil.security.ui.choiceRow
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.announced

// ── colors ────────────────────────────────────────────────────────────
private val VpnGreen: Color @Composable @ReadOnlyComposable get() = Color(0xFF2ECC71).readable()
private val VpnOrange: Color @Composable @ReadOnlyComposable get() = Color(0xFFE67E22).readable()
private val VpnRed: Color @Composable @ReadOnlyComposable get() = Color(0xFFE74C3C).readable()
private val VpnGray: Color @Composable @ReadOnlyComposable get() = Color(0xFF7F8C8D).readable()
private val DownloadGreen: Color @Composable @ReadOnlyComposable get() = Color(0xFF27AE60).readable()
private val UploadBlue: Color @Composable @ReadOnlyComposable get() = Color(0xFF2980B9).readable()

private data class AppEntry(val pkg: String, val label: String)

private const val MAX_CONF_BYTES = 64 * 1024

private fun formatBytes(bytes: Long): String = when {
    bytes >= 1_073_741_824L -> "%.1f GB".format(bytes / 1_073_741_824.0)
    bytes >= 1_048_576L -> "%.1f MB".format(bytes / 1_048_576.0)
    bytes >= 1024L -> "%.0f KB".format(bytes / 1024.0)
    else -> "$bytes B"
}

private fun formatSpeed(bytesPerSec: Float): String = when {
    bytesPerSec >= 1_048_576f -> "%.1f MB/s".format(bytesPerSec / 1_048_576f)
    bytesPerSec >= 1024f -> "%.0f KB/s".format(bytesPerSec / 1024f)
    else -> "%.0f B/s".format(bytesPerSec)
}

/** Reads a small text file from a content URI off the main thread. Null if unreadable or too large. */
private suspend fun readConf(ctx: android.content.Context, uri: android.net.Uri): Pair<String, String>? = withContext(Dispatchers.IO) {
    try {
        var display = ""
        ctx.contentResolver.query(uri, arrayOf(android.provider.OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) display = c.getString(0) ?: ""
        }
        val bytes = ctx.contentResolver.openInputStream(uri)?.use { input ->
            val out = java.io.ByteArrayOutputStream(); val buf = ByteArray(8192); var total = 0
            while (true) {
                val n = input.read(buf); if (n < 0) break
                total += n; if (total > MAX_CONF_BYTES) return@use null
                out.write(buf, 0, n)
            }
            out.toByteArray()
        } ?: return@withContext null
        String(bytes, Charsets.UTF_8) to display.removeSuffix(".conf").removeSuffix(".CONF")
    } catch (_: Exception) { null }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun VpnScreen(onBack: (() -> Unit)? = null, setup: Boolean = false) {
    val scope = rememberCoroutineScope()
    val gate = app.vigil.security.guardian.rememberProtectionGate()
    val disclosure = app.vigil.security.edition.rememberVpnDisclosure()
    val lock = app.vigil.security.parental.rememberParentalLock()
    val context = LocalContext.current
    val backDispatcher = LocalOnBackPressedDispatcherOwner.current?.onBackPressedDispatcher
    val goBack: () -> Unit = onBack ?: { backDispatcher?.onBackPressed(); Unit }
    fun toast(msg: String) = android.widget.Toast.makeText(context, tr(msg), android.widget.Toast.LENGTH_LONG).show()

    // ── Live state from the stores and services (nothing here is local fiction) ──
    val allServers by VpnConfigStore.serversFlow.collectAsState()
    // Vigil VPN switched off by Vigil (admin console): its saved profile is hidden and can't be picked.
    val vigilVpnOn by app.vigil.security.core.ServiceFlags.vigilVpn.collectAsState()
    LaunchedEffect(Unit) { app.vigil.security.enterprise.EnterpriseClient.refreshServices() }
    val servers = if (vigilVpnOn) allServers else allServers.filter { it.name != "ShieldLark VPN" }
    val activeId by VpnConfigStore.activeServerIdFlow.collectAsState()
    val selectedServer = servers.firstOrNull { it.id == activeId } ?: servers.firstOrNull()
    // With Vigil VPN hidden, a saved Vigil profile can't stay the one Connect uses: switch to the server shown instead.
    LaunchedEffect(vigilVpnOn, selectedServer?.id) {
        if (!vigilVpnOn && selectedServer != null && VpnConfigStore.getActiveServer()?.name == "ShieldLark VPN") VpnConfigStore.setActiveServer(selectedServer.id)
    }
    val vpnState by VigilVpnService.connectionState.collectAsState()
    val connectedSince by VigilVpnService.connectedSince.collectAsState()
    val vpnError by VigilVpnService.lastError.collectAsState()
    val handshakeAt by VigilVpnService.lastHandshakeAt.collectAsState()
    val handshakeRtt by VigilVpnService.handshakeRttMs.collectAsState()
    val bytesUp by VigilVpnService.totalBytesUp.collectAsState()
    val bytesDown by VigilVpnService.totalBytesDown.collectAsState()
    val dnsBlocked by VigilVpnService.dnsQueriesBlocked.collectAsState()
    val guard by LocalVpnService.status.collectAsState()
    val guardError by LocalVpnService.lastError.collectAsState()
    val guardBlocked by LocalVpnService.blockedCount.collectAsState()

    val connectionState = when (vpnState) {
        VpnState.CONNECTED -> "connected"
        VpnState.CONNECTING, VpnState.RECONNECTING -> "connecting"
        else -> "disconnected"
    }
    val reconnecting = vpnState == VpnState.RECONNECTING

    // Settings mirror the persisted values
    var killSwitch by remember { mutableStateOf(VpnConfigStore.killSwitchEnabled) }
    var dnsBlocking by remember { mutableStateOf(VpnConfigStore.dnsBlockingEnabled) }
    var splitApps by remember { mutableStateOf(VpnConfigStore.getSplitTunnelApps()) }

    // ── Consent launchers (Android requires approval before any tunnel exists) ──
    val tunnelPermLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        if (r.resultCode == android.app.Activity.RESULT_OK) VigilVpnService.startVpn(context)
        else toast("VPN permission was not granted")
    }
    fun startGuard() {
        runCatching { LocalVpnService.start(context) }
            .onFailure { toast("Could not start Network Guard: ${it.message}") }
    }
    val guardPermLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        if (r.resultCode == android.app.Activity.RESULT_OK) startGuard()
        else toast("VPN permission was not granted")
    }

    fun connect() {
        if (servers.isEmpty()) {
            toast(if (vigilVpnOn) "Tap Get ShieldLark VPN, or import a WireGuard config (folder icon, top right). Network Guard below works without one."
                  else "Import a WireGuard config (folder icon, top right) to connect. Network Guard below works without one.")
            return
        }
        val prepareIntent = try { android.net.VpnService.prepare(context) } catch (e: Exception) { toast("VPN unavailable: ${e.message}"); return }
        val go = { if (prepareIntent != null) tunnelPermLauncher.launch(prepareIntent) else VigilVpnService.startVpn(context) }
        // The VPN takes Network Guard's place, and the web filter would end with it when that server goes away.
        disclosure.before(app.vigil.security.edition.VpnDisclosure.Kind.TUNNEL) { if (guard.on) lock.run("replace Network Guard with the VPN", go) else go() }
    }
    fun reconnectTo(id: String) {
        if (connectionState == "disconnected") { VpnConfigStore.setActiveServer(id); return }
        lock.run("switch the VPN server") { VpnConfigStore.setActiveServer(id); scope.launch {
            VigilVpnService.stopVpn(context)
            delay(600)
            VigilVpnService.startVpn(context)
        } }
    }

    // ── Import: file picker, paste dialog, QR ──
    var getting by remember { mutableStateOf(false) }
    var showPaste by remember { mutableStateOf(false) }
    var pasteText by remember { mutableStateOf("") }
    var pasteName by remember { mutableStateOf("") }
    fun importConf(text: String, name: String): Boolean {
        val label = name.trim().ifBlank { "WireGuard server ${VpnConfigStore.getServers().size + 1}" }
        val r = try { VpnConfigStore.parseWireGuardConf(text, label) } catch (e: Exception) { toast("Could not read config: ${e.message}"); return false }
        val profile = r.profile
        if (profile == null) { toast(r.error ?: "Invalid WireGuard config"); return false }
        VpnConfigStore.addServer(profile)
        VpnConfigStore.setActiveServer(profile.id)
        toast("Imported ${profile.name}")
        return true
    }
    val filePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) scope.launch {
            val res = readConf(context, uri)
            if (res == null) toast("Could not read that file (unreadable or larger than 64 KB)")
            else importConf(res.first, res.second)
        }
    }
    val qrScanner = rememberLauncherForActivityResult(ScanContract()) { res ->
        val c = res.contents
        if (!c.isNullOrBlank()) importConf(c, "QR import")
    }
    fun launchFilePicker() { try { filePicker.launch(arrayOf("*/*")) } catch (e: Exception) { toast("No file picker available: paste the config instead") } }
    fun launchQr() {
        try {
            qrScanner.launch(ScanOptions().setDesiredBarcodeFormats(ScanOptions.QR_CODE).setPrompt("Scan a WireGuard QR code").setBeepEnabled(false).setOrientationLocked(false))
        } catch (e: Exception) { toast("QR scanner unavailable: ${e.message}") }
    }

    // ── Delete confirmation ──
    var deleteTarget by remember { mutableStateOf<ServerProfile?>(null) }

    // ── Split tunnel picker ──
    var showSplit by remember { mutableStateOf(false) }

    // Timer + speed graph tick from the live flows
    var now by remember { mutableStateOf(System.currentTimeMillis()) }
    var downloadSpeeds by remember { mutableStateOf(List(30) { 0f }) }
    var uploadSpeeds by remember { mutableStateOf(List(30) { 0f }) }
    LaunchedEffect(connectionState) {
        if (connectionState == "connected") {
            while (true) {
                now = System.currentTimeMillis()
                downloadSpeeds = downloadSpeeds.drop(1) + VigilVpnService.downloadSpeed.value.toFloat()
                uploadSpeeds = uploadSpeeds.drop(1) + VigilVpnService.uploadSpeed.value.toFloat()
                delay(1000L)
            }
        } else {
            downloadSpeeds = List(30) { 0f }
            uploadSpeeds = List(30) { 0f }
        }
    }
    val elapsedSeconds = if (connectedSince > 0) ((now - connectedSince) / 1000).coerceAtLeast(0).toInt() else 0

    val infiniteTransition = rememberInfiniteTransition(label = "vpn_pulse")
    val pulseScale by infiniteTransition.animateFloat(1f, 1.35f, infiniteRepeatable(tween(1200, easing = EaseInOut), RepeatMode.Reverse), label = "pulse")
    val pulseAlpha by infiniteTransition.animateFloat(0.6f, 0f, infiniteRepeatable(tween(1200, easing = EaseInOut), RepeatMode.Reverse), label = "pulseAlpha")
    val buttonColor by animateColorAsState(
        when (connectionState) { "connected" -> VpnGreen; "connecting" -> VpnOrange; else -> VpnGray },
        tween(500), label = "btnColor",
    )

    // ── Dialogs ──
    if (showPaste) {
        AlertDialog(
            onDismissRequest = { showPaste = false },
            title = { Text("Paste WireGuard config") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(pasteName, { pasteName = it }, Modifier.fillMaxWidth(), singleLine = true, label = { Text("Name (optional)") })
                    OutlinedTextField(pasteText, { pasteText = it }, Modifier.fillMaxWidth().heightIn(min = 140.dp), label = { Text("[Interface] … [Peer] …") })
                }
            },
            confirmButton = {
                TextButton(enabled = pasteText.isNotBlank(), onClick = {
                    if (importConf(pasteText, pasteName)) { showPaste = false; pasteText = ""; pasteName = "" }
                }) { Text("Import") }
            },
            dismissButton = { TextButton({ showPaste = false }) { Text("Cancel") } },
        )
    }
    deleteTarget?.let { t ->
        AlertDialog(
            onDismissRequest = { deleteTarget = null },
            title = { Text("Delete ${t.name}?") },
            text = { Text("The server profile and its keys are removed from this device. This cannot be undone.") },
            confirmButton = {
                TextButton({
                    if (connectionState != "disconnected" && t.id == selectedServer?.id) toast("Disconnect before deleting the active server")
                    else lock.run("delete a VPN server") { VpnConfigStore.deleteServer(t.id) }
                    deleteTarget = null
                }) { Text("Delete", color = VpnRed) }
            },
            dismissButton = { TextButton({ deleteTarget = null }) { Text("Cancel") } },
        )
    }
    if (showSplit) {
        var apps by remember { mutableStateOf<List<AppEntry>?>(null) }
        var picked by remember { mutableStateOf(splitApps) }
        LaunchedEffect(Unit) {
            apps = withContext(Dispatchers.IO) {
                try {
                    val pm = context.packageManager
                    val launcher = android.content.Intent(android.content.Intent.ACTION_MAIN).addCategory(android.content.Intent.CATEGORY_LAUNCHER)
                    pm.queryIntentActivities(launcher, 0)
                        .map { AppEntry(it.activityInfo.packageName, it.loadLabel(pm).toString()) }
                        .filter { it.pkg != context.packageName }
                        .distinctBy { it.pkg }
                        .sortedBy { it.label.lowercase() }
                } catch (_: Exception) { emptyList() }
            }
        }
        AlertDialog(
            onDismissRequest = { showSplit = false },
            title = { Text("Apps that bypass the VPN") },
            text = {
                val list = apps
                if (list == null) Box(Modifier.fillMaxWidth().height(80.dp), contentAlignment = Alignment.Center) { CircularProgressIndicator() }
                else if (list.isEmpty()) Text("No launchable apps found.")
                else LazyColumn(Modifier.heightIn(max = 380.dp)) {
                    items(list, key = { it.pkg }) { a ->
                        Row(
                            Modifier.fillMaxWidth().toggleRow(a.pkg in picked, role = Role.Checkbox) { picked = if (it) picked + a.pkg else picked - a.pkg }.padding(vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Checkbox(a.pkg in picked, null, Modifier.padding(14.dp))
                            Column { Text(raw(a.label), maxLines = roomyLines(1), overflow = TextOverflow.Ellipsis); Text(raw(a.pkg), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = roomyLines(1), overflow = TextOverflow.Ellipsis) }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton({
                    // An app outside the VPN is also outside the web filter.
                    showSplit = false
                    val save = { VpnConfigStore.setSplitTunnelApps(picked); splitApps = picked; if (connectionState != "disconnected") toast("Split-tunnel changes apply the next time you connect") }
                    if (splitApps.containsAll(picked)) save() else lock.run("let apps bypass the VPN", save)
                }) { Text("Save") }
            },
            dismissButton = { TextButton({ showSplit = false }) { Text("Cancel") } },
        )
    }

    Scaffold(
        topBar = {
            if (!setup) TopAppBar(
                colors = app.vigil.security.ui.securityBarColors(),
                title = { Text("VPN Guard", modifier = Modifier.asHeading(), fontWeight = FontWeight.Bold) },
                navigationIcon = { IconButton(onClick = goBack) { Icon(Icons.Filled.ArrowBack, contentDescription = "Back") } },
                actions = {
                    IconButton(FeatureSetup.NETWORK::open) { Icon(androidx.compose.material.icons.Icons.Outlined.Settings, "Settings") }
                },
            )
        }
    ) { padding ->
        LazyColumn(
            modifier = Modifier.fillMaxSize().padding(padding),
            verticalArrangement = Arrangement.spacedBy(16.dp),
            contentPadding = PaddingValues(bottom = 32.dp),
        ) {
            if (!setup) {
                // ── NETWORK GUARD (works with no server) ──
                item {
                    Card(Modifier.fillMaxWidth().padding(horizontal = 16.dp), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
                        Column(Modifier.padding(16.dp)) {
                            Row(modifier = Modifier.toggleRow(guard.on) { on ->
                                        if (on) {
                                            if (connectionState != "disconnected") { toast("Disconnect the VPN first: it already screens DNS while connected"); return@toggleRow }
                                            val perm = try { android.net.VpnService.prepare(context) } catch (e: Exception) { toast("VPN unavailable: ${e.message}"); return@toggleRow }
                                            disclosure.before(app.vigil.security.edition.VpnDisclosure.Kind.GUARD) { if (perm != null) guardPermLauncher.launch(perm) else startGuard() }
                                        } else {
                                            gate.turnOff(app.vigil.security.guardian.GateItem.NETWORK) {
                                                Prefs.vpnGuardEnabled = false
                                                runCatching { context.startService(android.content.Intent(context, LocalVpnService::class.java).setAction(LocalVpnService.ACTION_STOP)) }
                                            }
                                        }
                                    }, verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                                Icon(Icons.Filled.Shield, null, tint = if (guard.active) VpnGreen else if (guard.on) VpnOrange else MaterialTheme.colorScheme.onSurfaceVariant)
                                Column(Modifier.weight(1f)) {
                                    Text("Network Guard", fontWeight = FontWeight.SemiBold)
                                    Text(
                                        if (guard.on) guard.line + if (guard.active) ". $guardBlocked blocked" else ""
                                        else "Blocks malicious sites, ads and trackers in every app by checking site lookups. No server needed.",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                Switch(checked = guard.on, onCheckedChange = null)
                            }
                            if (guard.detail.isNotBlank()) Text(guard.detail, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 8.dp))
                            if (guard.state == GuardState.PRIVATE_DNS) {
                                Text("To use Network Guard, open Android Settings, search for \"Private DNS\" and choose Automatic. Or keep your Private DNS: then its provider decides what is blocked, not ShieldLark.",
                                    style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 8.dp))
                                TextButton({
                                    if (!context.safeStart(android.content.Intent(android.provider.Settings.ACTION_WIRELESS_SETTINGS), android.content.Intent(android.provider.Settings.ACTION_SETTINGS))) toast("Could not open settings")
                                }) { Text("Open network settings") }
                            }
                            if (guard.state == GuardState.LOCKDOWN) TextButton({
                                if (!context.safeStart(android.content.Intent("android.net.vpn.SETTINGS"), android.content.Intent(android.provider.Settings.ACTION_WIRELESS_SETTINGS))) toast("Could not open VPN settings")
                            }) { Text("Open Android VPN settings") }
                            if (guard.state == GuardState.PAUSED || guard.state == GuardState.LOCKDOWN) TextButton({
                                runCatching { context.startService(android.content.Intent(context, LocalVpnService::class.java).setAction(LocalVpnService.ACTION_CHECK)) }
                            }) { Text("Try again now") }
                            if (guard.active) Text("A browser with its own \"secure DNS\" setting turned on goes around the guard.",
                                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 8.dp))
                            if (guardError.isNotBlank() && !guard.on) Text(guardError, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 8.dp).announced())
                        }
                    }
                }

                item { BlockingCard(dnsBlocking, lock) { on -> val set = { dnsBlocking = on; VpnConfigStore.dnsBlockingEnabled = on }; if (on) set() else lock.run("stop blocking malicious sites", set) } }

                // ── CONNECT BUTTON ──
                item {
                    Box(Modifier.fillMaxWidth().padding(vertical = 24.dp), contentAlignment = Alignment.Center) {
                        if (connectionState == "connected") {
                            val ring = VpnGreen
                            Canvas(Modifier.size((160 * pulseScale).dp)) {   // a11y-ok: decoration, the button says the state
                                drawCircle(ring.copy(alpha = pulseAlpha), size.minDimension / 2, style = Stroke(4.dp.toPx()))
                            }
                        }
                        Surface(
                            modifier = Modifier.sizeIn(minWidth = 140.dp, minHeight = 140.dp).clip(CircleShape).clickable(role = Role.Button) {
                                when (connectionState) {
                                    "disconnected" -> connect()
                                    "connected" -> lock.run("disconnect the VPN") { VigilVpnService.stopVpn(context) }
                                    else -> lock.run("stop the VPN") { VigilVpnService.stopVpn(context) }   // tap while connecting cancels the attempt
                                }
                            },
                            shape = CircleShape, color = buttonColor, tonalElevation = 8.dp, shadowElevation = 12.dp,
                        ) {
                            val onButton = buttonColor.onFill()
                            Box(contentAlignment = Alignment.Center) {
                                if (connectionState == "connecting") CircularProgressIndicator(Modifier.size(120.dp).clearAndSetSemantics { }, color = onButton.copy(alpha = 0.5f), strokeWidth = 3.dp)
                                Column(Modifier.padding(18.dp).semantics { liveRegion = LiveRegionMode.Polite }, horizontalAlignment = Alignment.CenterHorizontally) {
                                    Icon(
                                        when (connectionState) { "connected" -> Icons.Filled.Lock; "connecting" -> Icons.Filled.Sync; else -> Icons.Filled.PowerSettingsNew },
                                        null, Modifier.size(36.dp), tint = onButton,
                                    )
                                    Spacer(Modifier.height(4.dp))
                                    Text(
                                        when {
                                            reconnecting -> "RECONNECTING\nTAP TO CANCEL"
                                            connectionState == "connected" -> "CONNECTED\nTAP TO STOP"
                                            connectionState == "connecting" -> "CONNECTING...\nTAP TO CANCEL"
                                            else -> "TAP TO\nCONNECT"
                                        },
                                        color = onButton, fontSize = 12.sp, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center, lineHeight = 16.sp,
                                    )
                                }
                            }
                        }
                    }
                }

                if (connectionState == "disconnected" && vpnError.isNotBlank()) {
                    item {
                        Card(Modifier.fillMaxWidth().padding(horizontal = 16.dp), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer)) {
                            Row(Modifier.padding(16.dp), verticalAlignment = Alignment.Top, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                                Icon(Icons.Filled.ErrorOutline, null, tint = MaterialTheme.colorScheme.error)
                                Column {
                                    Text("Could not connect", fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.onErrorContainer)
                                    Text(vpnError, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onErrorContainer)
                                }
                            }
                        }
                    }
                }

                if (connectionState == "connected") {
                    item {
                        Text(
                            "%02d:%02d:%02d".format(elapsedSeconds / 3600, (elapsedSeconds % 3600) / 60, elapsedSeconds % 60),
                            style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold,
                            modifier = Modifier.fillMaxWidth(), textAlign = TextAlign.Center, color = VpnGreen,
                        )
                    }
                }

                // ── SELECTED SERVER ──
                item {
                    Card(
                        Modifier.fillMaxWidth().padding(horizontal = 16.dp),
                        colors = CardDefaults.cardColors(containerColor = if (connectionState == "connected") MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceVariant),
                    ) {
                        Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                            Icon(Icons.Outlined.Dns, null, Modifier.size(28.dp))
                            Column(Modifier.weight(1f)) {
                                Text(selectedServer?.name ?: "No server", fontWeight = FontWeight.Bold)
                                Text(selectedServer?.endpoint ?: "Import a WireGuard config to connect", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                            if (connectionState == "connected" && handshakeAt > 0) {
                                Column(horizontalAlignment = Alignment.End) {
                                    if (handshakeRtt >= 0) Text("handshake $handshakeRtt ms", style = MaterialTheme.typography.bodySmall)
                                    Text("keys ${((now - handshakeAt) / 1000).coerceAtLeast(0)} s old", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                            }
                        }
                    }
                }

                // ── SPEED GRAPH ──
                if (connectionState == "connected") {
                    item {
                        Card(Modifier.fillMaxWidth().padding(horizontal = 16.dp)) {
                            Column(Modifier.padding(16.dp)) {
                                Text("Speed Monitor", fontWeight = FontWeight.Bold, style = MaterialTheme.typography.titleSmall)
                                Spacer(Modifier.height(8.dp))
                                FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                        Box(Modifier.size(8.dp).background(DownloadGreen, CircleShape)); Spacer(Modifier.width(4.dp))
                                        Text("Down ${formatSpeed(downloadSpeeds.last())}", style = MaterialTheme.typography.labelSmall)
                                    }
                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                        Box(Modifier.size(8.dp).background(UploadBlue, CircleShape)); Spacer(Modifier.width(4.dp))
                                        Text("Up ${formatSpeed(uploadSpeeds.last())}", style = MaterialTheme.typography.labelSmall)
                                    }
                                }
                                Spacer(Modifier.height(8.dp))
                                // Scale to the observed peak so the graph is meaningful at any speed
                                val peak = maxOf(downloadSpeeds.max(), uploadSpeeds.max(), 1024f) * 1.15f
                                val downColor = DownloadGreen; val upColor = UploadBlue
                                Canvas(Modifier.fillMaxWidth().height(150.dp).semantics {
                                    role = Role.Image
                                    contentDescription = tr("Speed over the last 30 seconds. Down ${formatSpeed(downloadSpeeds.last())}, up ${formatSpeed(uploadSpeeds.last())}, peak ${formatSpeed(peak / 1.15f)}.")
                                }) {
                                    val w = size.width; val h = size.height; val stepX = w / 29f
                                    fun line(data: List<Float>, color: Color) {
                                        val path = Path().apply { data.forEachIndexed { i, v -> val x = i * stepX; val y = h - (v / peak * h); if (i == 0) moveTo(x, y) else lineTo(x, y) } }
                                        val fill = Path().apply { addPath(path); lineTo(w, h); lineTo(0f, h); close() }
                                        drawPath(fill, color.copy(alpha = 0.15f), style = Fill)
                                        drawPath(path, color, style = Stroke(2.dp.toPx(), cap = StrokeCap.Round))
                                    }
                                    line(downloadSpeeds, downColor); line(uploadSpeeds, upColor)
                                }
                                FlowRow(Modifier.fillMaxWidth().padding(top = 4.dp), horizontalArrangement = Arrangement.SpaceBetween, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    Text("30s ago", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                    Text("peak ${formatSpeed(peak / 1.15f)}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                    Text("Now", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                            }
                        }
                    }
                }

                // ── STATS ──
                item {
                    Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        VpnStatCard(Modifier.weight(1f), "Data Up", formatBytes(bytesUp), Icons.Filled.ArrowUpward, UploadBlue)
                        VpnStatCard(Modifier.weight(1f), "Data Down", formatBytes(bytesDown), Icons.Filled.ArrowDownward, DownloadGreen)
                        VpnStatCard(Modifier.weight(1f), "DNS Blocked", "$dnsBlocked", Icons.Filled.Block, VpnRed)
                    }
                }

                item {
                    OutlinedButton(FeatureSetup.NETWORK::open, Modifier.fillMaxWidth().padding(horizontal = 16.dp)) {
                        Text("Servers & VPN settings")
                    }
                }
            } else {
                // ── SERVER LIST ──
                item { Text("Servers", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold, modifier = Modifier.padding(horizontal = 16.dp).asHeading()) }
                // Vigil VPN's monthly data: each plan has an allowance, counted by the console.
                if (servers.any { it.name == "ShieldLark VPN" }) item {
                    val usage by app.vigil.security.enterprise.EnterpriseClient.vpnUsage.collectAsState()
                    LaunchedEffect(Unit) { app.vigil.security.enterprise.EnterpriseClient.vigilVpnUsage() }
                    usage?.let { u ->
                        val gb: (Long) -> String = { app.vigil.security.enterprise.EnterpriseClient.VpnUsage.gb(it) }
                        val line = when {
                            u.capped -> u.message ?: "This month's ShieldLark VPN data is used up. It comes back on ${u.resetsLabel}."
                            u.capBytes == null -> "ShieldLark VPN this month: ${gb(u.usedBytes)} (no limit)"
                            else -> "ShieldLark VPN this month: ${gb(u.usedBytes)} of ${gb(u.capBytes)}. Starts over on ${u.resetsLabel}."
                        }
                        Text(line, style = MaterialTheme.typography.bodySmall, color = if (u.capped) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp))
                    }
                }

                if (servers.isEmpty()) {
                    item {
                        Card(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
                            Column(Modifier.padding(20.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                                Icon(Icons.Outlined.CloudOff, null, Modifier.size(32.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
                                Spacer(Modifier.height(8.dp))
                                Text("No VPN servers configured", fontWeight = FontWeight.Medium)
                                Text("Import a WireGuard .conf file, paste one, or scan its QR code", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
                                Spacer(Modifier.height(12.dp))
                                if (vigilVpnOn) Button(onClick = {
                                    if (getting) return@Button
                                    getting = true
                                    scope.launch {
                                        app.vigil.security.enterprise.EnterpriseClient.getVigilVpn(context)
                                            .onSuccess { toast("ShieldLark VPN added — tap Connect") }
                                            .onFailure { toast(it.message ?: "Could not get ShieldLark VPN") }
                                        getting = false
                                    }
                                }, enabled = !getting) { Text(if (getting) "Getting your VPN…" else "Get ShieldLark VPN (included with your license)") }
                            }
                        }
                    }
                }
                items(servers, key = { it.id }) { server ->
                    val isSelected = server.id == selectedServer?.id
                    Card(
                        Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 2.dp).choiceRow(isSelected) { if (!isSelected) reconnectTo(server.id) },
                        colors = CardDefaults.cardColors(containerColor = if (isSelected) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surface),
                        border = if (isSelected) androidx.compose.foundation.BorderStroke(1.dp, MaterialTheme.colorScheme.primary) else null,
                    ) {
                        Row(Modifier.padding(start = 12.dp, top = 4.dp, bottom = 4.dp, end = 4.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                            Icon(if (isSelected) Icons.Filled.CheckCircle else Icons.Outlined.Dns, null, tint = if (isSelected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(22.dp))
                            Column(Modifier.weight(1f)) {
                                Text(raw(server.name), fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.bodyMedium, maxLines = roomyLines(1), overflow = TextOverflow.Ellipsis)
                                Text(raw(server.endpoint), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = roomyLines(1), overflow = TextOverflow.Ellipsis)
                                val last = buildString {
                                    if (server.lastConnected > 0) append("Last connected " + android.text.format.DateUtils.getRelativeTimeSpanString(server.lastConnected, System.currentTimeMillis(), android.text.format.DateUtils.MINUTE_IN_MILLIS))
                                    if (server.lastLatencyMs >= 0) { if (isNotEmpty()) append(" · "); append("handshake ${server.lastLatencyMs} ms") }
                                }
                                if (last.isNotEmpty()) Text(last, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                            IconButton({ deleteTarget = server }) { Icon(Icons.Outlined.Delete, contentDescription = "Delete ${server.name}") }
                        }
                    }
                }

                // ── SETTINGS ──
                item { Text("VPN Settings", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold, modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp).asHeading()) }
                item {
                    Card(Modifier.fillMaxWidth().padding(horizontal = 16.dp)) {
                        Column {
                            VpnSettingToggle(Icons.Filled.LinkOff, "Kill Switch",
                                "Keep traffic blocked while the tunnel reconnects. Off: a tunnel that stays down for 45 s is dropped so you are not left offline.",
                                killSwitch) { on -> val set = { killSwitch = on; VpnConfigStore.killSwitchEnabled = on; if (connectionState != "disconnected") toast("Applies the next time you connect") }; if (on) set() else lock.run("turn off the kill switch", set) }
                            HorizontalDivider(Modifier.padding(horizontal = 16.dp))
                            Row(Modifier.fillMaxWidth().clickable(role = Role.Button) { showSplit = true }.padding(horizontal = 16.dp, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                                Icon(Icons.Filled.CallSplit, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(24.dp))
                                Column(Modifier.weight(1f)) {
                                    Text("Split Tunneling", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
                                    Text(if (splitApps.isEmpty()) "No apps excluded. Tap to choose apps that bypass the VPN." else "${splitApps.size} app(s) bypass the VPN. Tap to edit.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                                Icon(Icons.Filled.ChevronRight, null)
                            }
                            HorizontalDivider(Modifier.padding(horizontal = 16.dp))
                            Row(Modifier.fillMaxWidth().clickable(role = Role.Button) {
                                if (!context.safeStart(android.content.Intent("android.net.vpn.SETTINGS"), android.content.Intent(android.provider.Settings.ACTION_WIRELESS_SETTINGS))) toast("Could not open VPN settings")
                            }.padding(horizontal = 16.dp, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                                Icon(Icons.Filled.Settings, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(24.dp))
                                Column(Modifier.weight(1f)) {
                                    Text("Android VPN settings", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
                                    Text("Turn on Always-on VPN and \"Block connections without VPN\" for a system-level kill switch. Only with the VPN above: with Network Guard alone, that setting cuts off your internet.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                                Icon(Icons.Filled.ChevronRight, null)
                            }
                        }
                    }
                }

                // ── BLOCKED AND ALLOWED SITES ──
                item { DnsListsCard() }

                // ── IMPORT ──
                item {
                    Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton({ launchFilePicker() }, Modifier.fillMaxWidth()) {
                            Icon(Icons.Filled.FileOpen, null, Modifier.size(18.dp)); Spacer(Modifier.width(8.dp)); Text("Import WireGuard config file")
                        }
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            OutlinedButton({ showPaste = true }, Modifier.weight(1f)) { Icon(Icons.Filled.ContentPaste, null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text("Paste") }
                            OutlinedButton({ launchQr() }, Modifier.weight(1f)) { Icon(Icons.Filled.QrCodeScanner, null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text("Scan QR") }
                        }
                    }
                }
            }
        }
    }
}

// ── Composable helpers ────────────────────────────────────────────────

@Composable
private fun VpnStatCard(
    modifier: Modifier = Modifier,
    label: String,
    value: String,
    icon: ImageVector,
    color: Color
) {
    Card(modifier = modifier) {
        Column(
            Modifier.padding(12.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Icon(icon, contentDescription = null, tint = color, modifier = Modifier.size(20.dp))
            Spacer(Modifier.height(4.dp))
            Text(value, fontWeight = FontWeight.Bold, style = MaterialTheme.typography.titleSmall)
            Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun VpnSettingToggle(
    icon: ImageVector,
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        Modifier
            .fillMaxWidth().toggleRow(checked, onChange = onCheckedChange)
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(24.dp))
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
            Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Switch(checked = checked, onCheckedChange = null)
    }
}

/** What gets blocked while Network Guard or the VPN is on, and how current the lists are. */
@Composable
private fun BlockingCard(malicious: Boolean, lock: app.vigil.security.parental.ParentalLock, onMalicious: (Boolean) -> Unit) {
    val context = LocalContext.current
    var ads by remember { mutableStateOf(DnsBlocker.adBlockingEnabled) }
    var mobile by remember { mutableStateOf(app.vigil.security.ml.PhishList.mobileDataAllowed(context)) }
    val live = app.vigil.security.license.Licensing.has(app.vigil.security.license.Licensing.Feature.LIVE_LINKS)
    // The list is measured before it may block anything; that takes a moment, so not on the screen's own thread.
    val list by produceState("Checking...") {
        while (true) {
            value = withContext(Dispatchers.Default) {
                val p = app.vigil.security.ml.PhishList
                when {
                    !live -> "The live phishing list is not part of your plan."
                    !p.ready -> "Live phishing list: not downloaded yet, so it isn't blocking anything."
                    !p.usableForBlocking() -> "Live phishing list: ${p.ageText().lowercase()}. Too old to block sites with until it updates."
                    else -> "Live phishing list: ${p.ageText().lowercase()}, %,d sites and links.".format(java.util.Locale.US, p.entries)
                }
            }
            delay(30_000)
        }
    }
    Card(Modifier.fillMaxWidth().padding(horizontal = 16.dp)) {
        Column {
            VpnSettingToggle(Icons.Filled.GppBad, "Block malicious sites",
                "Sites on the live phishing list and ShieldLark's signed threat list. $list", malicious, onMalicious)
            HorizontalDivider(Modifier.padding(horizontal = 16.dp))
            VpnSettingToggle(Icons.Filled.Block, "Block ads and trackers",
                (if (DnsBlocker.adListSize > 0) "%,d sites from the AdAway list, dated ${DnsBlocker.adListDate} (CC BY 3.0). ".format(java.util.Locale.US, DnsBlocker.adListSize) else "") +
                    "If an app stops working, allow its site below or turn this off.",
                ads) { on -> val set = { ads = on; DnsBlocker.adBlockingEnabled = on }; if (on) set() else lock.run("stop blocking ads and trackers", set) }
            if (live) {
                HorizontalDivider(Modifier.padding(horizontal = 16.dp))
                VpnSettingToggle(Icons.Filled.SignalCellularAlt, "Update the phishing list on mobile data",
                    "Only after 3 days without Wi-Fi, about 3 MB each time, never while roaming.",
                    mobile) { mobile = it; app.vigil.security.ml.PhishList.setMobileDataAllowed(context, it) }
            }
        }
    }
}

/** Turns a typed address ("https://Example.com/page") into a bare domain ("example.com"), or null if it isn't one. */
private fun cleanDomain(input: String): String? {
    val d = input.trim().lowercase().substringAfter("://").substringBefore('/').substringBefore('?').substringBefore(':').trimEnd('.').removePrefix("*.")
    return d.takeIf { Regex("""^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$""").matches(it) }
}

/**
 * What Vigil's DNS blocking refused recently, with one tap to allow a site that shouldn't be blocked, plus the
 * person's own allow and block lists. Applies while Network Guard or the VPN is on.
 */
@Composable
private fun DnsListsCard() {
    val lock = app.vigil.security.parental.rememberParentalLock()
    var tick by remember { mutableIntStateOf(0) }
    val recent = remember(tick) { DnsBlocker.recentBlocks(15) }
    val allowed = remember(tick) { DnsBlocker.getWhitelist().sorted() }
    val blocked = remember(tick) { DnsBlocker.getCustomBlocklist().sorted() }
    var input by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(Unit) { while (true) { kotlinx.coroutines.delay(5000); tick++ } }
    Card(Modifier.fillMaxWidth().padding(horizontal = 16.dp)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Blocked and allowed sites", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            Text("Lookups refused while Network Guard or the VPN is on. If a site you need stopped working, allow it here. A change can take a few minutes to reach apps that are already open.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (recent.isEmpty()) Text("Nothing blocked yet.", style = MaterialTheme.typography.bodySmall)
            recent.forEach { (domain, ts, reason) ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(raw(domain), style = MaterialTheme.typography.bodyMedium, maxLines = roomyLines(1))
                        Text(reason.label + " · " + java.text.SimpleDateFormat("h:mm a", java.util.Locale.US).format(java.util.Date(ts)), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    TextButton({ lock.run("allow a blocked site") { DnsBlocker.addToWhitelist(domain); tick++ } }) { Text("Allow") }
                }
            }
            HorizontalDivider()
            OutlinedTextField(input, { input = it; error = null }, label = { Text("Site, for example example.com") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            error?.let { Text(it, modifier = Modifier.announced(), color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                OutlinedButton({ val d = cleanDomain(input); if (d == null) error = "Enter a site name like example.com" else lock.run("allow a site") { DnsBlocker.addToWhitelist(d); input = ""; tick++ } }) { Text("Always allow") }
                OutlinedButton({ val d = cleanDomain(input); if (d == null) error = "Enter a site name like example.com" else { DnsBlocker.removeFromWhitelist(d); DnsBlocker.addToCustomBlocklist(d); input = ""; tick++ } }) { Text("Always block") }
            }
            if (allowed.isNotEmpty()) {
                Text("Always allowed", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold)
                allowed.forEach { d -> Row(verticalAlignment = Alignment.CenterVertically) { Text(d, Modifier.weight(1f), style = MaterialTheme.typography.bodySmall); TextButton({ DnsBlocker.removeFromWhitelist(d); tick++ }) { Text("Remove") } } }
            }
            if (blocked.isNotEmpty()) {
                Text("Always blocked", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold)
                blocked.forEach { d -> Row(verticalAlignment = Alignment.CenterVertically) { Text(d, Modifier.weight(1f), style = MaterialTheme.typography.bodySmall); TextButton({ lock.run("unblock a site") { DnsBlocker.removeFromCustomBlocklist(d); tick++ } }) { Text("Remove") } } }
            }
            Text("Parental website filtering has its own lists in Parental Controls and can't be bypassed here.", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}
