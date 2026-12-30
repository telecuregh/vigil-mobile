@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import app.vigil.security.ai.live.LiveAiCard
import app.vigil.security.ai.live.LiveFacts
import app.vigil.security.ai.live.LiveKind
import app.vigil.security.i18n.raw
import android.content.Intent
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.navigation.NavHostController
import app.vigil.security.BuildConfig
import app.vigil.security.core.*
import app.vigil.security.enterprise.EnterpriseClient
import app.vigil.security.honeypot.DecoyFolder
import app.vigil.security.honeypot.HoneypotManager
import app.vigil.security.iot.DiscoveredDevice
import app.vigil.security.iot.IotDiscovery
import app.vigil.security.ransomware.GuardRules
import app.vigil.security.ransomware.RansomwareGuard
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import app.vigil.security.overlay.OverlayGuard
import app.vigil.security.privacy.AppAudit
import app.vigil.security.privacy.PermissionAuditor
import app.vigil.security.ui.*
import app.vigil.security.ui.theme.color
import app.vigil.security.update.PhoneUpdates
import app.vigil.security.update.UpdateManager
import app.vigil.security.update.UpdateScheduler
import app.vigil.security.update.UpdateState
import app.vigil.security.vault.ItemType
import app.vigil.security.vault.VaultCrypto
import app.vigil.security.vault.VaultItem
import app.vigil.security.vault.VaultStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import app.vigil.security.ui.theme.readable

// ---------------- Feature 5: Privacy dashboard ----------------
@Composable
fun PrivacyScreen() {
    val ctx = LocalContext.current
    var apps by remember { mutableStateOf<List<AppAudit>>(emptyList()) }
    var includeSystem by remember { mutableStateOf(false) }
    var loading by remember { mutableStateOf(true) }
    var selected by remember { mutableStateOf<AppAudit?>(null) }
    var tick by remember { mutableIntStateOf(0) }
    rememberOnResume { tick++ }
    LaunchedEffect(includeSystem, tick) { loading = true; apps = withContext(Dispatchers.Default) { runCatching { PermissionAuditor.audit(ctx, includeSystem) }.getOrDefault(emptyList()) }; loading = false }
    selected?.let { a -> AppDetail(a) { selected = null }; return }
    val events = app.vigil.security.ui.screens.currentActivity()
    val honeypotPkgs = events.filter { it.kind == EventKind.HONEYPOT }.map { it.source }.toSet()
    val overlayPkgs = events.filter { it.kind == EventKind.OVERLAY }.map { it.source }.toSet()
    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item { Text("Privacy Dashboard", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(4.dp))
            Text("${apps.size} apps · ${apps.count { it.severity >= Severity.HIGH }} high-risk · ${apps.count { it.accessibility }} with accessibility · ${apps.count { it.overlay }} can draw overlays", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
        item { Row(verticalAlignment = Alignment.CenterVertically) { ToggleRow("Include system apps", includeSystem) { includeSystem = it } } }
        item { SectionCard("Device-wide switches") {
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.horizontalScroll(rememberScrollState())) {
                AssistChip({ ctx.safeStart(PermissionAuditor.accessibilitySettings()) }, { Text("Accessibility") })
                AssistChip({ ctx.safeStart(PermissionAuditor.notificationListenerSettings()) }, { Text("Notification access") })
                AssistChip({ ctx.safeStart(Intent(android.provider.Settings.ACTION_MANAGE_OVERLAY_PERMISSION)) }, { Text("Overlays") })
                AssistChip({ ctx.safeStart(PermissionAuditor.deviceAdminSettings()) }, { Text("Device admins") })
                AssistChip({ ctx.safeStart(Intent(android.provider.Settings.ACTION_PRIVACY_SETTINGS)) }, { Text("Privacy settings") }) } } }
        item { app.vigil.security.antitheft.FindHubCard() }
        if (loading) item { LinearProgressIndicator(Modifier.fillMaxWidth()) }
        items(apps.size) { i -> val a = apps[i]
            Card(onClick = { selected = a }, Modifier.fillMaxWidth(), shape = RoundedCornerShape(16.dp)) { Row(Modifier.padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) { Text(raw(a.label), fontWeight = FontWeight.Medium); Text((a.granted.map { it.label } + a.flags.take(1)).joinToString(" · ").ifBlank { "No sensitive permissions" }, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = roomyLines(2)) }
                if (a.pkg in honeypotPkgs) SeverityChip(Severity.CRITICAL, "honeypot") else if (a.pkg in overlayPkgs) SeverityChip(Severity.CRITICAL, "overlay") else SeverityChip(a.severity, "${a.riskScore}") } } }
    }
}

@Composable
private fun AppDetail(a: AppAudit, onClose: () -> Unit) {
    val ctx = LocalContext.current
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) { IconButton(onClose) { Icon(Icons.Filled.ArrowBack, "Back") }; Column(Modifier.weight(1f)) { Text(raw(a.label), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold); Text(raw(a.pkg), style = MaterialTheme.typography.labelSmall) }; SeverityChip(a.severity) }
        SectionCard("Risk factors") { if (a.flags.isEmpty()) Text("None beyond normal permissions.") else a.flags.forEach { Bullet(it, a.severity.color()) }
            Text("Installer: ${a.installer ?: "unknown / sideloaded"}", style = MaterialTheme.typography.bodySmall) }
        SectionCard("Granted permissions") { if (a.granted.isEmpty()) Text("None") else a.granted.forEach { Bullet(it.label) }
            if (a.requestedOnly.isNotEmpty()) Text("Requested but not granted: " + a.requestedOnly.joinToString { it.label }, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
        SectionCard("Revoke") {
            Text("Android only lets the system change another app's permissions; these buttons open the exact screen.", style = MaterialTheme.typography.bodySmall)
            Button({ ctx.safeStart(PermissionAuditor.appDetails(a.pkg)) }, Modifier.fillMaxWidth(), shape = RoundedCornerShape(14.dp)) { Text("App permissions") }
            if (a.overlay) OutlinedButton({ ctx.safeStart(PermissionAuditor.overlaySettings(a.pkg)) }, Modifier.fillMaxWidth(), shape = RoundedCornerShape(14.dp)) { Text("Remove 'draw over other apps'") }
            if (a.accessibility) OutlinedButton({ ctx.safeStart(PermissionAuditor.accessibilitySettings()) }, Modifier.fillMaxWidth(), shape = RoundedCornerShape(14.dp)) { Text("Disable accessibility service") }
            if (a.notifListener) OutlinedButton({ ctx.safeStart(PermissionAuditor.notificationListenerSettings()) }, Modifier.fillMaxWidth(), shape = RoundedCornerShape(14.dp)) { Text("Remove notification access") }
            if (a.deviceAdmin) OutlinedButton({ ctx.safeStart(PermissionAuditor.deviceAdminSettings()) }, Modifier.fillMaxWidth(), shape = RoundedCornerShape(14.dp)) { Text("Deactivate device admin") }
            if (a.usageStats) OutlinedButton({ ctx.safeStart(PermissionAuditor.usageAccessSettings(a.pkg)) }, Modifier.fillMaxWidth(), shape = RoundedCornerShape(14.dp)) { Text("Remove usage access") }
            if (!a.system) Button({ ctx.safeStart(PermissionAuditor.uninstall(a.pkg)) }, Modifier.fillMaxWidth(), shape = RoundedCornerShape(14.dp), colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)) { Text("Uninstall") }
        }
        SectionCard("Overlay guard") {
            var sensitive by remember { mutableStateOf(a.pkg in Prefs.sensitiveApps) }
            ToggleRow("Treat as sensitive (alert on overlays)", sensitive) { sensitive = it; Prefs.sensitiveApps = if (it) Prefs.sensitiveApps + a.pkg else Prefs.sensitiveApps - a.pkg }
        }
    }
}

// ---------------- Feature 8: Honeypot ----------------
@Composable
fun HoneypotScreen() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val events = app.vigil.security.ui.screens.currentActivity()
    var on by remember { mutableStateOf(Prefs.honeypotEnabled) }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
        Text("Digital Decoys", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        SectionCard {
            ToggleRow("Honeypot armed", on) { on = it; Prefs.honeypotEnabled = it; if (it) HoneypotManager.startWatching(ctx) else HoneypotManager.stop() }
            Text("Decoys are fake passwords that no app has a reason to open. They are an extra tripwire, not a protection, so they don't count in your security score.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        SectionCard("What this can and cannot see") {
            Bullet("Decoy password list inside Vigil: names the app that reads it and alerts you. Only an app that looks for this list by its exact address will ever find it, so most spyware will not.")
            Bullet("Decoy files in Downloads/Vigil Backup: Vigil notes when one is opened. Android doesn't say by which app, and it is usually a file manager or backup, so there is no alert.")
            Bullet("Android doesn't let Vigil see which files, passwords or other data an app reads. No trips does not mean no spyware.")
            Bullet("All decoy content is random. Your real data is never used.")
        }
        SectionCard("Decoy files") {
            Text("If you deleted the files in Downloads/Vigil Backup, you can make new ones. Vigil also does this each time it starts.", style = MaterialTheme.typography.bodySmall)
            OutlinedButton({ HoneypotManager.startWatching(ctx) }, enabled = on, shape = RoundedCornerShape(14.dp)) { Text("Make missing decoys") }
        }
        Text("Trips", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
        val trips = events.filter { it.kind == EventKind.HONEYPOT }
        if (trips.isEmpty()) Text("No decoy has been touched.", color = MaterialTheme.colorScheme.onSurfaceVariant)
        trips.forEach { SectionCard { EventRow(it) } }
    }
}

// ---------------- Settings & Feature 9: Updates ----------------
@Composable
fun SettingsScreen(nav: NavHostController) {
    // How Vigil behaves on this phone. The More tab holds the features, account and help.
    MoreScreen(nav, settings = true)
}

@Composable
fun UpdatesScreen() {
    val ctx = LocalContext.current; val scope = rememberCoroutineScope()
    val st by UpdateManager.state.collectAsState()
    var url by remember { mutableStateOf(Prefs.updateChannelUrl) }
    var auto by remember { mutableStateOf(Prefs.updateAutoDownload) }; var wifi by remember { mutableStateOf(Prefs.updateWifiOnly) }
    var fileMsg by remember { mutableStateOf("") }
    val apkPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { u -> u?.let { uri ->
        scope.launch(Dispatchers.IO) {
            // Copying and verifying an APK is heavy disk work: never on the main thread
            val dir = ctx.getExternalFilesDir("updates")
            if (dir == null) { fileMsg = "No storage available for the update file"; return@launch }
            val f = File(dir, "import.apk")
            val copied = try { ctx.contentResolver.openInputStream(uri)?.use { s -> f.outputStream().use { o -> s.copyTo(o) } } != null } catch (_: Exception) { false }
            if (!copied) { fileMsg = "Could not read the selected file"; f.delete(); return@launch }
            val err = UpdateManager.verifyApk(ctx, f, null)
            if (err == null) { fileMsg = "Verified: same signing certificate, newer version. Installing…"; UpdateManager.install(ctx, f.absolutePath) } else { fileMsg = "Rejected: $err"; f.delete() }
        } } }
    LaunchedEffect(Unit) { if (Prefs.pendingUpdatePath.isNotBlank() && File(Prefs.pendingUpdatePath).exists()) UpdateManager.state.value = UpdateState.Ready(Prefs.pendingUpdateVersion, Prefs.pendingUpdateNotes, Prefs.pendingUpdatePath) }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
        Text("Updates", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        SectionCard("Status") {
            when (val s = st) {
                UpdateState.Idle -> Text("Installed: ${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})")
                UpdateState.Checking -> Row { CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp); Text("  Checking…") }
                UpdateState.UpToDate -> Text("You're on the latest version (${BuildConfig.VERSION_NAME}).")
                is UpdateState.Available -> { Text("Version ${s.m.versionName} available"); Text(s.m.notes, style = MaterialTheme.typography.bodySmall); Button({ UpdateManager.updateNow(ctx, s.m) }, shape = RoundedCornerShape(14.dp)) { Text("Update (${"%.0f".format(java.util.Locale.US, s.m.size / 1_048_576.0)} MB)") } }
                is UpdateState.Downloading -> {
                    Text(if (s.progress >= 1f) "Checking the update is genuine…" else "Downloading ${s.m.versionName}… ${(s.progress * 100).toInt()}%  (${"%.1f".format(s.progress * s.m.size / 1_048_576.0)} of ${"%.0f".format(s.m.size / 1_048_576.0)} MB)")
                    if (s.progress > 0f) LinearProgressIndicator(progress = { s.progress }, modifier = Modifier.fillMaxWidth()) else LinearProgressIndicator(Modifier.fillMaxWidth())
                }
                is UpdateState.Ready -> { Text("Update ${s.versionCode} verified and ready", fontWeight = FontWeight.SemiBold); Text(s.notes, style = MaterialTheme.typography.bodySmall)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) { Button({ UpdateManager.install(ctx, s.path) }, shape = RoundedCornerShape(14.dp)) { Text("Install now") }; OutlinedButton({ UpdateManager.clearPending(ctx) }, shape = RoundedCornerShape(14.dp)) { Text("Discard") } } }
                is UpdateState.Error -> Text(s.msg, color = MaterialTheme.colorScheme.error)
                is UpdateState.NeedsPermission -> {
                    Text("Allow Vigil to install its updates", fontWeight = FontWeight.SemiBold)
                    Text("Android asks once. Turn on \"Allow from this source\" for Vigil, then come back: the update installs by itself.", style = MaterialTheme.typography.bodySmall)
                    Button({ UpdateManager.requestInstallPermission(ctx) }, shape = RoundedCornerShape(14.dp)) { Text("Allow and install") }
                }
                UpdateState.Installing -> Row { CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp); Text("  Installing… Vigil closes for a moment and is then up to date.") }
            }
            Button({ scope.launch { withContext(Dispatchers.IO) { UpdateManager.check(ctx, manual = true) } } }, enabled = st !is UpdateState.Checking, shape = RoundedCornerShape(14.dp)) { Text("Check now") }
        }
        var paired by remember { mutableStateOf(PhoneUpdates.paired(ctx)) }
        if (!BuildConfig.PLAY_BUILD) SectionCard("Private automatic updates") {
            var code by remember { mutableStateOf("") }
            var busy by remember { mutableStateOf(false) }
            var message by remember { mutableStateOf("") }
            if (paired) {
                Text("Paired · Checks on launch and roughly every 3 hours. Android may ask for confirmation.")
                if(!ctx.packageManager.canRequestPackageInstalls()) {
                    OutlinedButton({UpdateManager.requestInstallPermission(ctx)}) { Text("Allow Vigil to install updates") }
                }
                OutlinedButton({
                    PhoneUpdates.forget(ctx)
                    paired=false
                    message="Disconnected. Revoke the pairing in the admin console too."
                },enabled=st !is UpdateState.Downloading){Text("Disconnect phone")}
            } else {
                Text("Get a one-time code from the admin dashboard under Signed Android releases → Pair phone. Pairing replaces a custom update channel.")
                OutlinedTextField(code,{code=it.filter { c -> c in '0'..'9' }.take(12)},Modifier.fillMaxWidth(),
                    label={Text("12-digit pairing code")},singleLine=true,visualTransformation=PasswordVisualTransformation(),
                    keyboardOptions=KeyboardOptions(keyboardType=KeyboardType.NumberPassword))
                Button({
                    busy=true
                    val input=code
                    code=""
                    message=""
                    scope.launch {
                        val ok=withContext(Dispatchers.IO) { runCatching { PhoneUpdates.pair(ctx.applicationContext,input) }.isSuccess }
                        paired=PhoneUpdates.paired(ctx)
                        if(ok) url="" else message="Could not pair. Check connectivity or request a fresh code."
                        busy=false
                    }
                },enabled=code.length==12 && !busy){Text(if(busy)"Pairing…" else "Pair phone")}
            }
            if(message.isNotEmpty()) Text(message)
            ToggleRow("Download updates automatically", auto) { auto = it; Prefs.updateAutoDownload = it; Prefs.lastUpdateCheck=0; if(it) UpdateManager.checkIfDue(ctx) }
            ToggleRow("Unmetered networks only", wifi) { wifi = it; Prefs.updateWifiOnly = it; UpdateScheduler.ensureScheduled(ctx) }
            Text("Automatic downloads use the selected network policy. Tapping Update manually may use mobile data.",style=MaterialTheme.typography.bodySmall)
        }
        if(!paired && !BuildConfig.PLAY_BUILD) SectionCard("Custom signed channel") {
            Text("Optional HTTPS manifest signed by Vigil. Leave blank to stay offline until paired.",style=MaterialTheme.typography.bodySmall)
            OutlinedTextField(url, { url = it }, Modifier.fillMaxWidth(), label = { Text("https://…/update.json") }, singleLine = true, shape = RoundedCornerShape(14.dp))
            var channelMsg by remember { mutableStateOf("") }
            Button({
                val u = url.trim()
                if (u.isNotEmpty() && !u.startsWith("https://")) channelMsg = "The update channel must be an https:// URL"
                else { Prefs.updateChannelUrl = u; UpdateScheduler.ensureScheduled(ctx); channelMsg = if (u.isEmpty()) "Channel cleared — Vigil stays offline" else "Update channel saved" }
            }, shape = RoundedCornerShape(14.dp)) { Text("Save channel") }
            if (channelMsg.isNotEmpty()) Text(channelMsg, modifier = Modifier.announced(), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
            Text("Signing key: ${if (BuildConfig.UPDATE_PUBKEY_HEX.isBlank()) "none compiled in — online updates disabled" else BuildConfig.UPDATE_PUBKEY_HEX.take(16) + "…"}", style = MaterialTheme.typography.labelSmall)
        }
        SectionCard("Offline update from a file") {
            Text("For air-gapped use: install a newer Vigil APK from a file. Same certificate and version checks apply.", style = MaterialTheme.typography.bodySmall)
            OutlinedButton({ apkPicker.launch(arrayOf("application/vnd.android.package-archive", "*/*")) }, shape = RoundedCornerShape(14.dp)) { Text("Choose APK") }
            if (fileMsg.isNotEmpty()) Text(fileMsg, modifier = Modifier.announced(), style = MaterialTheme.typography.bodySmall)
            if (!ctx.packageManager.canRequestPackageInstalls()) OutlinedButton({ ctx.safeStart(Intent(android.provider.Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:${ctx.packageName}"))) }, shape = RoundedCornerShape(14.dp)) { Text("Allow Vigil to install updates") }
        }
    }
}


// ---------------- Ransomware guard ----------------
@Composable
fun RansomwareScreen() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val events = app.vigil.security.ui.screens.currentActivity()
    var on by remember { mutableStateOf(Prefs.ransomwareGuardEnabled) }
    var msg by remember { mutableStateOf("") }
    var tick by remember { mutableIntStateOf(0) }
    var testing by remember { mutableStateOf(false) }
    val live by DecoyFolder.live.collectAsState()
    val total = HoneypotManager.DECOY_NAMES.size
    // Read the decoys back from Downloads (off the main thread); -1 until that is done
    val decoys by produceState(-1, on, tick, live) { value = withContext(Dispatchers.IO) { runCatching { RansomwareGuard.intactDecoys(ctx) }.getOrDefault(0) } }
    val apps by produceState<List<String>?>(null, tick) { value = withContext(Dispatchers.IO) { RansomwareGuard.appsWithAccess(ctx) } }
    LaunchedEffect(Unit) { if (on && !live) RansomwareGuard.start(ctx) }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
        Text("Ransomware Guard", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        SectionCard {
            ToggleRow("Guard on", on) { v -> on = v; Prefs.ransomwareGuardEnabled = v; if (v) RansomwareGuard.start(ctx) else RansomwareGuard.stop() }
            val good = on && live && decoys >= total
            Text(
                when {
                    !on -> "Off. Nothing is being watched."
                    decoys < 0 -> "Checking the decoy files..."
                    decoys < GuardRules.MIN_FILES -> "Not watching: only $decoys of $total decoy files are in place. Make new ones."
                    !live -> "$decoys of $total decoy files are in place. Android doesn't let Vigil watch them live on this phone, so they are checked each time Vigil starts."
                    decoys < total -> "Watching, but only $decoys of $total decoy files are in place. Make new ones."
                    else -> "Watching $total decoy files in Downloads/Vigil Backup while Vigil is running."
                },
                style = MaterialTheme.typography.bodySmall,
                color = if (good) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (on && decoys in 0 until total) OutlinedButton({ scope.launch(Dispatchers.IO) { runCatching { DecoyFolder.replace(ctx) }; tick++ } }, enabled = !testing, shape = RoundedCornerShape(14.dp)) { Text("Make new decoys") }
        }
        SectionCard("What this can and cannot see") {
            Bullet("Android doesn't let Vigil watch other apps' files. Vigil keeps $total fake files in Downloads and alerts you when two or more are scrambled within seconds, or were scrambled while Vigil was closed.")
            Bullet("Only an app with ${DecoyFolder.accessNeeded()} can change those files, or yours. Vigil itself needs no extra permission for this.")
            Bullet("It can't stop the app or bring files back. Keep a backup somewhere else.")
            Bullet("It doesn't see malware that only locks the screen, or an app that deletes files instead of scrambling them.")
        }
        apps?.let { list ->
            SectionCard("Apps that can change your files") {
                Text(if (list.isEmpty()) "No app you installed has ${DecoyFolder.accessNeeded()}." else list.joinToString(), style = MaterialTheme.typography.bodySmall)
                if (list.isNotEmpty()) Text("Take this access away from any app that doesn't need it, in your phone's settings under Special app access.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        SectionCard("Self-test") {
            Text("Scrambles two decoy files the way ransomware would, waits for the alert, then puts them back. The alert is marked as a test. Your own files are not touched.", style = MaterialTheme.typography.bodySmall)
            OutlinedButton({
                testing = true; msg = "Testing. This takes a few seconds..."
                scope.launch {
                    msg = try { withContext(Dispatchers.IO) { RansomwareGuard.selfTest(ctx) } }
                    catch (e: kotlinx.coroutines.CancellationException) { throw e }
                    catch (e: Exception) { "The test could not run: ${e.message ?: e.javaClass.simpleName}" }
                    testing = false; tick++
                }
            }, enabled = on && !testing, shape = RoundedCornerShape(14.dp)) { Text("Run self-test") }
            if (msg.isNotEmpty()) Text(msg, modifier = Modifier.announced(), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
        }
        Text("Alerts", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
        val alerts = events.filter { it.kind == EventKind.RANSOMWARE }
        if (alerts.isEmpty()) Text("No ransomware activity detected.", color = MaterialTheme.colorScheme.onSurfaceVariant)
        alerts.take(30).forEach { SectionCard { EventRow(it) } }
    }
}

// ---------------- IoT / smart-device scanner ----------------
private fun describeJson(e: JsonElement): String = when (e) {
    is JsonPrimitive -> e.contentOrNull ?: ""
    is JsonObject -> e.entries.joinToString("\n") { (k, v) -> "$k: ${describeJson(v)}" }
    is JsonArray -> e.joinToString("\n") { describeJson(it) }
}

private data class IotFlag(val issue: String, val severity: String, val product: String, val description: String, val evidence: String)
private fun flagsFor(verdict: Result<JsonObject>?, id: String): List<IotFlag> {
    val arr = verdict?.getOrNull()?.get("devices") as? JsonArray ?: return emptyList()
    val d = arr.firstOrNull { (it as? JsonObject)?.get("id")?.jsonPrimitive?.contentOrNull == id } as? JsonObject ?: return emptyList()
    return (d["flags"] as? JsonArray).orEmpty().mapNotNull { f ->
        val o = f as? JsonObject ?: return@mapNotNull null
        IotFlag(o["issueType"]?.jsonPrimitive?.contentOrNull.orEmpty(), o["severity"]?.jsonPrimitive?.contentOrNull ?: "MEDIUM", o["product"]?.jsonPrimitive?.contentOrNull ?: o["vendor"]?.jsonPrimitive?.contentOrNull ?: "",
            o["description"]?.jsonPrimitive?.contentOrNull.orEmpty(), o["evidence"]?.jsonPrimitive?.contentOrNull.orEmpty())
    }
}
private data class IotInfo(val fwCurrent: String?, val fwLatest: String?, val fwDate: String?, val fwUrl: String?, val fwStatus: String, val defaultPw: String)
private fun infoFor(verdict: Result<JsonObject>?, id: String): IotInfo? {
    val arr = verdict?.getOrNull()?.get("devices") as? JsonArray ?: return null
    val d = arr.firstOrNull { (it as? JsonObject)?.get("id")?.jsonPrimitive?.contentOrNull == id } as? JsonObject ?: return null
    val fw = d["firmware"] as? JsonObject
    fun str(o: JsonObject?, k: String) = (o?.get(k) as? JsonPrimitive)?.contentOrNull
    return IotInfo(str(fw, "current"), str(fw, "latest"), str(fw, "releasedOn"), str(fw, "url"), str(fw, "status") ?: "not_reported", str(d, "defaultPassword") ?: "none_known")
}
private fun usDate(iso: String?): String? = iso?.let { runCatching {
    java.text.DateFormat.getDateInstance(java.text.DateFormat.MEDIUM, java.util.Locale.US).format(java.text.SimpleDateFormat("yyyy-MM-dd", java.util.Locale.US).parse(it)!!) }.getOrDefault(it) }

private fun issueLabel(t: String) = when (t) { "outdated_firmware" -> "Outdated firmware / software"; "known_default_creds" -> "Default or weak credentials"; "known_exploited" -> "Attackers are actively exploiting this"; else -> t }
@Composable @androidx.compose.runtime.ReadOnlyComposable
private fun sevColor(sv: String) = when (sv) { "CRITICAL", "HIGH" -> androidx.compose.ui.graphics.Color(0xFFE5484D).readable(); "MEDIUM" -> androidx.compose.ui.graphics.Color(0xFFF5A524).readable(); else -> androidx.compose.ui.graphics.Color(0xFF3E9B5F).readable() }

@Composable
fun IotScreen() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var devices by remember { mutableStateOf<List<DiscoveredDevice>?>(null) }
    var progress by remember { mutableStateOf("") }
    var scanning by remember { mutableStateOf(false) }
    var checking by remember { mutableStateOf(false) }
    var verdict by remember { mutableStateOf<Result<JsonObject>?>(null) }
    var known by remember { mutableStateOf<Result<JsonObject>?>(null) }
    var showKnown by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) { known = EnterpriseClient.iotKnownIssues() }

    fun runScan() {
        if (scanning) return
        scanning = true; verdict = null; progress = "Starting…"
        scope.launch {
            devices = try { withContext(Dispatchers.Default) { IotDiscovery.scan(ctx) { p -> progress = p } } }
            catch (e: Exception) { progress = "Scan failed: ${e.message}"; null }
            if (devices != null) progress = "Found ${devices!!.size} device(s)"
            scanning = false
            // Check every device right away: outdated firmware and default credentials are reported to YOU here
            // and to the admin console — nothing is hidden from the user.
            val found = devices
            if (!found.isNullOrEmpty()) {
                checking = true
                verdict = EnterpriseClient.checkIotDevices(found)
                checking = false
                val total = found.sumOf { flagsFor(verdict, it.id).size }
                if (total > 0) EventLog.add(EventKind.SECURITY, Severity.HIGH, "Smart-device scan: $total issue(s)", "Outdated firmware or default credentials found on your devices")
            }
        }
    }
    val permLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { runScan() }
    // Numbers only: what devices call themselves and what the server says about them stays out of the AI's view.
    fun counted(): LiveFacts.Devices? = devices?.let { list ->
        val v = verdict
        val flags = list.flatMap { flagsFor(v, it.id) }
        val infos = list.mapNotNull { infoFor(v, it.id) }
        LiveFacts.Devices(joined = list.count { it.onNetwork }, nearby = list.count { !it.onNetwork }, severe = flags.count { it.severity == "CRITICAL" || it.severity == "HIGH" },
            issues = flags.size, oldFirmware = infos.count { it.fwStatus == "outdated" }, defaultPassword = infos.count { it.defaultPw == "known_default" },
            setupMode = infos.count { it.defaultPw == "setup_mode" }, checked = v?.isSuccess == true)
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Smart-device scanner", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        // The risks Vigil checks for (managed on the console): visible here too, so you know what each scan looks for.
        SectionCard {
            val intel = known?.getOrNull()?.get("intel") as? JsonObject
            fun n(k: String) = (intel?.get(k) as? JsonPrimitive)?.contentOrNull?.toIntOrNull() ?: 0
            if (intel != null) Text("Vigil checks every device against ${"%,d".format(n("exploited"))} actively exploited flaws (CISA) and " +
                "${"%,d".format(n("defaultCreds"))} default or built-in password flaws covering ${"%,d".format(n("devicesWithDefaultCreds"))} device models (NIST). " +
                "It recognizes devices from their brand and model, even when they don't announce it, and never tries to log in.",
                style = MaterialTheme.typography.bodySmall)
            val issues = (known?.getOrNull()?.get("issues") as? JsonArray).orEmpty()
            val fws = (known?.getOrNull()?.get("firmware") as? JsonArray).orEmpty()
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("What Vigil checks your devices for", fontWeight = FontWeight.SemiBold)
                    Text(when {
                        known == null -> "Loading…"
                        known!!.isFailure -> "Couldn't load the list (${known!!.exceptionOrNull()?.message ?: "offline"}). It needs a Vigil license or enrollment."
                        else -> "${issues.size} known device risks · ${fws.size} latest-firmware entries"
                    }, style = MaterialTheme.typography.bodySmall)
                }
                if (issues.isNotEmpty() || fws.isNotEmpty()) TextButton({ showKnown = !showKnown }) { Text(if (showKnown) "Hide" else "Show") }
            }
            if (showKnown) {
                issues.forEach { e ->
                    val o = e as? JsonObject ?: return@forEach
                    fun f(k: String) = (o[k] as? JsonPrimitive)?.contentOrNull.orEmpty()
                    val sv = f("severity").ifBlank { "MEDIUM" }
                    Column(Modifier.padding(vertical = 4.dp)) {
                        Text(listOf(f("vendor"), f("product")).filter { it.isNotBlank() }.joinToString(" ").ifBlank { "Any device" } + " · " + issueLabel(f("issue_type")),
                            fontWeight = FontWeight.Medium, color = sevColor(sv), style = MaterialTheme.typography.bodySmall)
                        if (f("description").isNotBlank()) Text(f("description"), style = MaterialTheme.typography.labelSmall)
                    }
                }
                if (fws.isNotEmpty()) {
                    Text("Latest firmware Vigil knows about", fontWeight = FontWeight.Medium, style = MaterialTheme.typography.bodySmall)
                    fws.forEach { e ->
                        val o = e as? JsonObject ?: return@forEach
                        fun f(k: String) = (o[k] as? JsonPrimitive)?.contentOrNull.orEmpty()
                        Text("• ${listOf(f("vendor"), f("model_pattern")).filter { it.isNotBlank() }.joinToString(" ")}: ${f("latest_version")}" +
                            (usDate(f("released_on").ifBlank { null })?.let { " ($it)" } ?: ""), style = MaterialTheme.typography.labelSmall)
                    }
                }
                Text("Scan your network below to see if any of your devices match.", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        SectionCard {
            Text("Passively lists devices on your Wi-Fi (SSDP, mDNS and a port check of your local network) and nearby Bluetooth / setup-mode Wi-Fi names. It never logs in to anything.", style = MaterialTheme.typography.bodySmall)
            Button({
                val missing = RadarPermissions.missing(ctx)
                if (missing.isNotEmpty()) { try { permLauncher.launch(missing) } catch (_: Exception) { runScan() } } else runScan()
            }, enabled = !scanning, shape = RoundedCornerShape(14.dp)) {
                if (scanning) { CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp); Spacer(Modifier.width(8.dp)) }
                Text(if (scanning) "Scanning…" else "Scan now")
            }
            if (progress.isNotEmpty()) Text(progress, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        LiveAiCard(LiveKind.DEVICES, scene = { LiveFacts.devices(scanning, checking, counted()) })
        val found = devices
        if (found == null) {
            if (!scanning) Text("Not scanned yet.", color = MaterialTheme.colorScheme.onSurfaceVariant)
        } else {
            if (found.isEmpty()) Text("No devices responded. Make sure you are on Wi-Fi and the permissions were granted.", color = MaterialTheme.colorScheme.onSurfaceVariant)
            IotDiscovery.lastScanNotes.forEach { Text("Note: $it", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
            found.forEach { d ->
                SectionCard {
                    Text(raw(d.friendlyName ?: d.id), fontWeight = FontWeight.SemiBold)
                    Text(if (d.onNetwork) "On your network · ${d.id}" else "Nearby, not joined · ${d.id}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    val info = infoFor(verdict, d.id)
                    val mm = listOfNotNull(d.maker, d.model).joinToString(" ")
                    if (mm.isNotBlank()) Text("Device: $mm", style = MaterialTheme.typography.bodySmall)
                    // Firmware: what the device reports, the newest known version, and when it came out.
                    val fwNow = d.firmware ?: info?.fwCurrent
                    Text("Firmware: " + (fwNow ?: "not shared by the device"), style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Medium)
                    if (info != null) when (info.fwStatus) {
                        "up_to_date" -> Text("✓ Up to date (latest ${info.fwLatest}${usDate(info.fwDate)?.let { ", released $it" } ?: ""})", style = MaterialTheme.typography.bodySmall, color = sevColor("LOW"))
                        "outdated" -> Text("⚠ Update available: ${info.fwLatest}${usDate(info.fwDate)?.let { ", released $it" } ?: ""}. Update it in the device's app or web page.", style = MaterialTheme.typography.bodySmall, color = sevColor("HIGH"))
                        "unknown_latest" -> Text("Latest version: not in Vigil's list for this model yet. Check the maker's app for updates.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        else -> if (info.fwLatest != null) Text("Latest known version: ${info.fwLatest}${usDate(info.fwDate)?.let { " ($it)" } ?: ""}", style = MaterialTheme.typography.bodySmall)
                    }
                    info?.fwUrl?.let { url -> TextButton({ runCatching { ctx.startActivity(android.content.Intent(android.content.Intent.ACTION_VIEW, android.net.Uri.parse(url)).addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)) } }) { Text("Maker's update page") } }
                    // Default password: Vigil never logs in, so this is what is known about the model, said plainly.
                    if (info != null) when (info.defaultPw) {
                        "known_default" -> Text("⚠ Default password: this model is known to ship with a default password. If you never changed it, anyone on your Wi-Fi can get in. Change it in the device's app or web page.", style = MaterialTheme.typography.bodySmall, color = sevColor("HIGH"))
                        "setup_mode" -> Text("⚠ In setup mode: it's broadcasting an open setup network, so anyone nearby could set it up. Finish setup in its app or turn it off.", style = MaterialTheme.typography.bodySmall, color = sevColor("HIGH"))
                        else -> Text("Default password: no known issue for this model. Vigil doesn't try to log in, so make sure you set your own password when you installed it.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    var showTech by remember(d.id) { mutableStateOf(false) }
                    TextButton({ showTech = !showTech }) { Text(if (showTech) "Hide technical details" else "Technical details") }
                    if (showTech) d.fingerprints.distinct().take(10).forEach { Bullet("${it.matchType}: ${it.value}") }
                    val fl = flagsFor(verdict, d.id)
                    if (verdict?.isSuccess == true) {
                        if (fl.isEmpty()) Text("No known issues matched this device.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
                        fl.forEach { f ->
                            Text("${f.severity} · ${issueLabel(f.issue)}${if (f.product.isNotBlank()) " · ${f.product}" else ""}", fontWeight = FontWeight.SemiBold, color = sevColor(f.severity))
                            Text(f.description, style = MaterialTheme.typography.bodySmall)
                            if (f.evidence.isNotBlank()) Text("Seen: ${f.evidence}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            }
            if (found.isNotEmpty()) {
                SectionCard("Security check") {
                    if (checking) Text("Checking devices for outdated firmware and default credentials…", style = MaterialTheme.typography.bodySmall)
                    verdict?.let { r ->
                        r.onFailure { Text(it.message ?: "Check failed", color = MaterialTheme.colorScheme.error); Button({ checking = true; scope.launch { verdict = EnterpriseClient.checkIotDevices(found); checking = false } }, enabled = !checking) { Text("Retry check") } }
                        r.onSuccess {
                            val n = found.sumOf { d -> flagsFor(verdict, d.id).size }
                            Text(if (n == 0) "No known issues matched your devices." else "$n issue(s) found on your devices (listed under each device)." + (if (app.vigil.security.edition.Edition.FULL) " They are also visible to your administrator." else ""), color = if (n == 0) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error)
                        }
                    }
                    Text("Only device identifiers (server banners, open port numbers, advertised names) are sent for matching. Vigil never logs in to any device.", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
    }
}
