@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import app.vigil.security.i18n.tr
import app.vigil.security.i18n.raw
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import app.vigil.security.core.Prefs
import app.vigil.security.files.DownloadWatcher
import app.vigil.security.files.FileScanner
import app.vigil.security.ui.SectionCard
import app.vigil.security.ui.theme.VigilTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import app.vigil.security.ui.theme.readable
import app.vigil.security.ui.toggleRow
import app.vigil.security.ui.spoken
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.announced

private val RED: Color @Composable @ReadOnlyComposable get() = Color(0xFFC62828).readable(); private val AMBER: Color @Composable @ReadOnlyComposable get() = Color(0xFFEF6C00).readable(); private val GREEN: Color @Composable @ReadOnlyComposable get() = Color(0xFF2E7D32).readable()

@Composable
fun FileVerdictCard(v: FileScanner.Verdict, onDelete: (() -> Unit)? = null) {
    val ctx = LocalContext.current
    val color = when { v.level == FileScanner.Level.DANGEROUS -> RED; v.level == FileScanner.Level.SUSPICIOUS || v.weakReport -> AMBER; else -> GREEN }
    Surface(color = color.copy(alpha = 0.10f), shape = MaterialTheme.shapes.medium) {
        Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(when { v.level == FileScanner.Level.DANGEROUS -> "⚠ Dangerous"; v.level == FileScanner.Level.SUSPICIOUS -> "Be careful"; v.weakReport -> "No proof of a threat, but read this first"; else -> "No threats found" },
                color = color, fontWeight = FontWeight.Bold)
            Text(raw(v.name.substringAfterLast('/')), fontWeight = FontWeight.Medium)
            Text("${v.type} · ${"%.1f".format(v.size / 1_048_576.0)} MB", style = MaterialTheme.typography.bodySmall)
            v.findings.forEach { Text("• ${it.text}", style = MaterialTheme.typography.bodySmall) }
            if (v.level == FileScanner.Level.CLEAN) Text("Checked for disguised programs, macros, auto-run scripts, hidden files inside pictures, dangerous links and scam content. Finding nothing is not proof that a file is safe.",
                style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (v.level != FileScanner.Level.CLEAN) {
                Text(if (v.level == FileScanner.Level.DANGEROUS) "Don't open it. Delete it, and don't forward it to anyone." else "Only open it if you were expecting it from someone you know.",
                    style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Medium)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    onDelete?.let { Button(it, colors = ButtonDefaults.buttonColors(containerColor = RED)) { Text("Delete file") } }
                    OutlinedButton({
                        runCatching { ctx.startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).setType("text/plain")
                            .putExtra(Intent.EXTRA_TEXT, "Vigil file report\n${v.name}\n${v.type}, SHA-256 ${v.sha256}\n${v.summary}\n" + v.findings.joinToString("\n") { "- ${it.text}" }), tr("Share report")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
                    }) { Text("Share report") }
                }
            }
        }
    }
}

/** Deletes a scanned file: a real path (watched folders) or a document the user picked. */
private fun deleteTarget(ctx: android.content.Context, path: String?, uri: Uri?): Boolean = runCatching {
    when {
        path != null -> java.io.File(path).delete()
        uri != null -> android.provider.DocumentsContract.deleteDocument(ctx.contentResolver, uri)
        else -> false
    }
}.getOrDefault(false)

@Composable
fun FileScanScreen() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf<String?>(null) }
    var picked by remember { mutableStateOf<Pair<FileScanner.Verdict, Uri>?>(null) }
    var msg by remember { mutableStateOf<String?>(null) }
    val recent by DownloadWatcher.recent.collectAsState()
    var access by remember { mutableStateOf(DownloadWatcher.hasAccess()) }
    val gate = app.vigil.security.guardian.rememberProtectionGate()
    var watch by remember { mutableStateOf(Prefs.fileWatch) }
    val owner = LocalLifecycleOwner.current
    DisposableEffect(owner) {
        val o = LifecycleEventObserver { _, e -> if (e == Lifecycle.Event.ON_RESUME) { access = DownloadWatcher.hasAccess(); if (access && watch) DownloadWatcher.start(ctx) } }
        owner.lifecycle.addObserver(o); onDispose { owner.lifecycle.removeObserver(o) }
    }
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        busy = "Scanning…"; msg = null
        scope.launch {
            val r = withContext(Dispatchers.IO) { runCatching { FileScanner.scan(ctx, uri) } }
            r.onSuccess { picked = it to uri; DownloadWatcher.record(ctx, it, notify = false) }.onFailure { msg = "Couldn't read that file: ${it.message}" }
            busy = null
        }
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("File & document scanner", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        SectionCard("Scan a file") {
            Text("PDF, Word, Excel, PowerPoint, pictures, ZIP files, apps and more. Vigil looks inside for hidden programs, macros, auto-run scripts and scam content. The file never leaves your phone; only its fingerprint is checked against known-malware lists.",
                style = MaterialTheme.typography.bodySmall)
            Button({ pick.launch(arrayOf("*/*")) }, enabled = busy == null, modifier = Modifier.fillMaxWidth()) { Text("Choose a file to scan") }
            Text("Tip: you can also share any file to Vigil, or open an attachment with \"Scan with Vigil\".", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        busy?.let { Row(verticalAlignment = Alignment.CenterVertically) { CircularProgressIndicator(Modifier.size(18.dp)); Spacer(Modifier.width(8.dp)); Text(it, style = MaterialTheme.typography.bodySmall) } }
        msg?.let { Text(it, modifier = Modifier.announced(), color = MaterialTheme.colorScheme.error) }
        picked?.let { (v, uri) -> FileVerdictCard(v, onDelete = { if (deleteTarget(ctx, null, uri)) { msg = "Deleted."; picked = null } else msg = "Couldn't delete it here. Delete it in your Files app." }) }

        if (DownloadWatcher.supported()) SectionCard("Check downloads automatically") {
            Text("Every new file in Downloads, Documents and WhatsApp/Telegram documents is checked the moment it finishes saving. You only hear from Vigil if something is wrong.",
                style = MaterialTheme.typography.bodySmall)
            if (!access) {
                Text("Needs Android's \"All files access\" so Vigil can read new files.", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Medium)
                Button({ runCatching { ctx.startActivity(Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, Uri.parse("package:${ctx.packageName}")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
                    .onFailure { ctx.startActivity(Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) } }) { Text("Allow file access") }
            } else {
                Row(modifier = Modifier.toggleRow(watch) { gate.change(app.vigil.security.guardian.GateItem.DOWNLOADS, it) { v -> watch = v; Prefs.fileWatch = v; if (v) DownloadWatcher.start(ctx) else DownloadWatcher.stop() } }.spoken("Check downloads automatically"), verticalAlignment = Alignment.CenterVertically) {
                    Text(if (watch) "On" else "Off", Modifier.weight(1f), fontWeight = FontWeight.SemiBold)
                    Switch(checked = watch, onCheckedChange = null)
                }
                OutlinedButton({
                    busy = "Starting…"
                    scope.launch {
                        val res = withContext(Dispatchers.IO) { DownloadWatcher.scanFolders(ctx) { p -> busy = p } }
                        busy = null
                        val bad = res.count { it.level != FileScanner.Level.CLEAN }
                        msg = if (bad == 0) "Checked ${res.size} files from the last 30 days. No threats found." else "Checked ${res.size} files. $bad need your attention (below)."
                    }
                }, enabled = busy == null) { Text("Scan my downloads now") }
            }
        }

        SectionCard("Apps from outside a store") {
            val status by app.vigil.security.files.AppWatch.status.collectAsState()
            var online by remember { mutableStateOf(app.vigil.security.files.AppWatch.onlineLookup(ctx)) }
            Text("After each install and once a day, Vigil takes a fingerprint of every app that did not come from an app store and compares it with the threat list on this phone.",
                style = MaterialTheme.typography.bodySmall)
            Row(modifier = Modifier.toggleRow(online) { online = it; app.vigil.security.files.AppWatch.setOnlineLookup(ctx, it) }, verticalAlignment = Alignment.CenterVertically) {
                Text("Also check with Vigil's server", Modifier.weight(1f), fontWeight = FontWeight.Medium)
                Switch(checked = online, onCheckedChange = null)
            }
            Text("The server knows more harmful apps. It receives the fingerprints of those apps, which can show which apps are on this phone. It does not receive the apps themselves.",
                style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text("Vigil also looks at what each app you added is built to do. You can check all of them at any time.", style = MaterialTheme.typography.bodySmall)
            OutlinedButton({ app.vigil.security.ui.EventNav.request.value = "app_check" }) { Text("Check visible apps") }
            val s = status
            Text(when {
                s == null || s.at == 0L -> "The first check has not finished yet."
                else -> "Last check: ${java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.MEDIUM, java.text.DateFormat.SHORT).format(java.util.Date(s.at))}. " +
                    "Apps from outside a store: ${s.fingerprinted + s.unread}." +
                    (if (s.unread > 0) " Could not be read: ${s.unread}." else "") +
                    (if (s.online) " Answered by the server: ${s.answered}." else "")
            }, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }

        if (recent.isNotEmpty()) {
            Text("Recent results", fontWeight = FontWeight.SemiBold)
            val sorted = recent.sortedByDescending { it.level.ordinal }
            sorted.take(30).forEach { v ->
                val full = if (v.name.startsWith("/")) v.name else android.os.Environment.getExternalStorageDirectory().absolutePath + "/" + v.name
                if (v.level == FileScanner.Level.CLEAN && !v.weakReport) Text("✓ ${v.name.substringAfterLast('/')}", style = MaterialTheme.typography.bodySmall, color = GREEN)
                else FileVerdictCard(v, onDelete = if (java.io.File(full).exists()) ({
                    if (deleteTarget(ctx, full, null)) { DownloadWatcher.recent.value = DownloadWatcher.recent.value - v; msg = "Deleted ${v.name.substringAfterLast('/')}." } else msg = "Couldn't delete it."
                }) else null)
            }
        }
    }
}

/** "Scan with Vigil" from the share sheet or "Open with": scans the file and shows the result, then you're done. */
class ScanFileActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Any app can share anything here: an extra of the wrong kind must not close Vigil.
        val uri: Uri? = runCatching { when (intent?.action) {
            Intent.ACTION_SEND -> if (android.os.Build.VERSION.SDK_INT >= 33) intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java) else @Suppress("DEPRECATION") intent.getParcelableExtra(Intent.EXTRA_STREAM)
            Intent.ACTION_VIEW -> intent.data
            else -> null
        } }.getOrNull()
        setContent {
            VigilTheme {
                Surface(Modifier.fillMaxSize()) {
                    var v by remember { mutableStateOf<FileScanner.Verdict?>(null) }
                    var err by remember { mutableStateOf<String?>(null) }
                    LaunchedEffect(uri) {
                        if (uri == null) { err = "No file was shared."; return@LaunchedEffect }
                        withContext(Dispatchers.IO) { runCatching { FileScanner.scan(this@ScanFileActivity, uri) } }
                            .onSuccess { v = it; DownloadWatcher.record(this@ScanFileActivity, it, notify = false) }.onFailure { err = "Couldn't read that file: ${it.message}" }
                    }
                    Column(Modifier.fillMaxSize().padding(20.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
                        Text("Vigil file check", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
                        when {
                            err != null -> Text(err!!, color = MaterialTheme.colorScheme.error)
                            v == null -> Row(verticalAlignment = Alignment.CenterVertically) { CircularProgressIndicator(Modifier.size(20.dp)); Spacer(Modifier.width(10.dp)); Text("Scanning…") }
                            else -> FileVerdictCard(v!!)
                        }
                        Button({ finish() }, Modifier.fillMaxWidth()) { Text("Done") }
                    }
                }
            }
        }
    }
}
