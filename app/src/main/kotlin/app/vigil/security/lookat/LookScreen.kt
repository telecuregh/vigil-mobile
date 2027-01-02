@file:OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)

package app.vigil.security.lookat

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import app.vigil.security.ai.live.LiveAiCard
import app.vigil.security.ai.live.LiveFacts
import app.vigil.security.ai.live.LiveKind
import app.vigil.security.core.Severity
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.raw
import app.vigil.security.ui.Bullet
import app.vigil.security.ui.SectionCard
import app.vigil.security.ui.SideBySide
import app.vigil.security.ui.announced
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.expands
import app.vigil.security.ui.theme.color
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

private fun photoFile(ctx: Context) = File(ctx.cacheDir, "look/photo.jpg")

/** "Look at this": take or pick a picture of a letter, sign, code, bill or screen and see what Vigil's rules find. */
@Composable
fun LookAtThisScreen(onBack: () -> Unit = {}) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    var report by remember { mutableStateOf<LookReport?>(null) }
    var explanation by remember { mutableStateOf<String?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    // For the live AI: a small copy of the picture, in memory for as long as this screen is open.
    var small by remember { mutableStateOf<Bitmap?>(null) }
    var checked by remember { mutableIntStateOf(0) }

    // A photo left behind by a closed app is removed. A recent one may still be on its way back from the camera.
    LaunchedEffect(Unit) {
        val old = photoFile(ctx)
        if (old.exists() && System.currentTimeMillis() - old.lastModified() > 10 * 60_000L) old.delete()
    }

    fun look(uri: Uri, fromCamera: Boolean) {
        busy = true; report = null; explanation = null; error = null; small = null
        scope.launch {
            val result = withContext(Dispatchers.Default) {
                try {
                    val read = LookReader.read(ctx, uri)
                    val done = LookCheck.run(ctx.applicationContext, read, fromCamera)
                    small = runCatching { LookReader.small(read.bytes) }.getOrNull()
                    Result.success(done)
                } catch (e: Throwable) {
                    app.vigil.security.core.CrashReporter.recordCaught("LookAtThis", e)
                    Result.failure(e)
                } finally {
                    if (fromCamera) photoFile(ctx).delete()
                }
            }
            busy = false
            report = result.getOrNull()
            if (report != null) checked++
            if (report == null) error = "ShieldLark could not read that picture, so nothing was checked. Try another one."
            report?.let { r -> explanation = runCatching { LookExplain.explain(r) }.getOrNull() }
        }
    }

    val camera = rememberLauncherForActivityResult(ActivityResultContracts.TakePicture()) { taken ->
        if (taken) look(Uri.fromFile(photoFile(ctx)), true) else photoFile(ctx).delete()
    }
    fun openCamera() {
        try {
            val file = photoFile(ctx)
            file.parentFile?.mkdirs()
            file.delete()
            camera.launch(FileProvider.getUriForFile(ctx, "${ctx.packageName}.files", file))
        } catch (_: Exception) {
            error = "The camera could not be opened. Choose a picture instead."
        }
    }
    // Android refuses to open the camera app for an app that declares the camera permission but does not have it.
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) openCamera() else error = "ShieldLark does not have camera permission. Allow it in Settings, or choose a picture instead."
    }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.PickVisualMedia()) { uri ->
        if (uri != null) look(uri, false)
    }

    Scaffold(topBar = {
        TopAppBar(
            title = { Text("Look at this", modifier = Modifier.asHeading(), fontWeight = FontWeight.Bold) },
            navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.Filled.ArrowBack, contentDescription = "Back") } },
        )
    }) { padding ->
        Column(
            Modifier.fillMaxSize().padding(padding).verticalScroll(rememberScrollState()).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text("Point the camera at a letter, sign, QR code, parking sticker, bill or screen. The picture is read on this phone and is not sent anywhere.")
            SideBySide(pieces = arrayOf(
                { m -> Button(enabled = !busy, modifier = m, onClick = {
                    if (ContextCompat.checkSelfPermission(ctx, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) openCamera()
                    else permission.launch(Manifest.permission.CAMERA)
                }) { Text("Take a photo") } },
                { m -> OutlinedButton(enabled = !busy, modifier = m, onClick = {
                    try { picker.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)) }
                    catch (_: Exception) { error = "No picture picker is available on this phone." }
                }) { Text("Choose a picture") } },
            ))
            if (busy) {
                LinearProgressIndicator(Modifier.fillMaxWidth())
                Text("Reading the picture…", Modifier.announced())
            }
            error?.let { Text(it, Modifier.announced(), color = MaterialTheme.colorScheme.error) }
            report?.let { r -> small?.takeIf { r.marked.isNotEmpty() }?.let { app.vigil.security.ui.screens.MarkedPicture(it, r.marked) } }
            report?.let { Results(it, explanation) }
            LiveAiCard(LiveKind.LOOK, scene = { LiveFacts.picture(checked, busy, report) }, frame = { small?.copy(Bitmap.Config.ARGB_8888, false) }, moving = false)
        }
    }
}

@Composable
private fun Results(r: LookReport, explanation: String?) {
    val tone = when (r.level) {
        LookLevel.DANGER -> Severity.HIGH.color()
        LookLevel.CAUTION -> Severity.MEDIUM.color()
        else -> MaterialTheme.colorScheme.onSurface
    }
    Text(r.headline, Modifier.asHeading().announced(r.level == LookLevel.DANGER), color = tone,
        style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
    if (r.findings.isNotEmpty()) SectionCard(title = "What ShieldLark found") {
        r.findings.forEach { f ->
            Text(f.title, fontWeight = FontWeight.SemiBold)
            Text(f.why, style = MaterialTheme.typography.bodyMedium)
            if (f.quote.isNotBlank()) Text(raw(f.quote), style = MaterialTheme.typography.bodySmall)
            Spacer(Modifier.height(8.dp))
        }
    }
    r.proof?.let { app.vigil.security.ui.screens.ProofView(it) }
    if (r.todo.isNotEmpty()) SectionCard(title = "What to do") { r.todo.forEach { Bullet(it) } }
    explanation?.takeIf { it.isNotBlank() }?.let {
        SectionCard(title = "Explanation from the AI on this phone") {
            Text(raw(it))
            Text("The AI can be wrong. The warnings and advice above do not come from it.", style = MaterialTheme.typography.bodySmall)
        }
    }
    val shownCodes = r.codes.filter { it.shown.isNotBlank() }
    if (shownCodes.isNotEmpty()) SectionCard(title = "What the codes hold") { shownCodes.forEach { Text(raw(it.shown)) } }
    if (r.notChecked.isNotEmpty()) SectionCard(title = "Not checked") { r.notChecked.forEach { Bullet(it) } }
    if (r.text.isNotBlank()) {
        var open by remember(r) { mutableStateOf(false) }
        TextButton(onClick = { open = !open }, modifier = Modifier.expands(open)) { Text("Words ShieldLark read") }
        if (open) {
            Text("ShieldLark reads printed Latin letters and can misread them. Compare with the original.", style = MaterialTheme.typography.bodySmall)
            Text(raw(r.text), style = MaterialTheme.typography.bodySmall)
        }
    }
}
