@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import app.vigil.security.i18n.tr
import app.vigil.security.i18n.raw
import android.Manifest
import app.vigil.security.deepfake.CallAudioService
import android.annotation.SuppressLint
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.media.AudioFormat
import android.media.AudioRecord
import android.media.MediaMetadataRetriever
import android.media.MediaRecorder
import android.net.Uri
import android.provider.MediaStore
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.*
import androidx.compose.animation.core.*
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.*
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import app.vigil.security.deepfakeshield.*
import app.vigil.security.core.Prefs
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlin.math.abs
import app.vigil.security.ui.theme.readable
import app.vigil.security.ui.toggleRow
import androidx.compose.ui.semantics.Role
import app.vigil.security.ui.roomyLines
import app.vigil.security.ui.asHeading

// ── colors ────────────────────────────────────────────────────────────
private val VerifiedGreen: Color @Composable @ReadOnlyComposable get() = Color(0xFF2ECC71).readable()
private val SuspiciousOrange: Color @Composable @ReadOnlyComposable get() = Color(0xFFE67E22).readable()
private val DeepfakeRed: Color @Composable @ReadOnlyComposable get() = Color(0xFFE74C3C).readable()
private val ShieldBlue: Color @Composable @ReadOnlyComposable get() = Color(0xFF3498DB).readable()
private val ScanPurple: Color @Composable @ReadOnlyComposable get() = Color(0xFF9B59B6).readable()

@Composable
fun DeepfakeShieldScreen() {
    var selectedTab by remember { mutableIntStateOf(0) }
    val tabs = listOf("Dashboard", "Video", "Voice", "Images", "Liveness")

    Column(Modifier.fillMaxSize()) {
        // header
        Surface(tonalElevation = 2.dp) {
            Column(Modifier.padding(horizontal = 16.dp, vertical = 12.dp)) {
                Text("Deepfake Shield", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
                Text("Check a familiar face, voice or urgent request on this phone.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        ScrollableTabRow(selectedTabIndex = selectedTab, edgePadding = 0.dp) {
            tabs.forEachIndexed { i, title ->
                Tab(selected = selectedTab == i, onClick = { selectedTab = i }, text = { Text(title, maxLines = roomyLines(1)) })
            }
        }
        when (selectedTab) {
            0 -> DashboardTab { selectedTab = it }
            1 -> VideoShieldTab(onLiveness = { selectedTab = 4 })
            2 -> VoiceGuardTab()
            3 -> ImageScannerTab(onLiveness = { selectedTab = 4 })
            4 -> LivenessTab()
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════
// DASHBOARD
// ═══════════════════════════════════════════════════════════════════════

@Composable
private fun DashboardTab(open: (Int) -> Unit) {
    val voiceprints by VoiceAuthenticator.voiceprints.collectAsState()
    val lastVideoResult by DeepfakeVideoAnalyzer.lastResult.collectAsState()
    val livenessHistory by LivenessProver.history.collectAsState()

    LazyColumn(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        // overall protection status
        item {
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer), modifier = Modifier.fillMaxWidth()) {
                Row(Modifier.padding(20.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                    Icon(Icons.Filled.Shield, contentDescription = null, modifier = Modifier.size(48.dp), tint = MaterialTheme.colorScheme.primary)
                    Column(Modifier.weight(1f)) {
                        Text("Checks ready", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                        Text("Even a familiar voice can be copied. Verify urgent requests on a saved number.",
                            style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }

        // 4 protection cards
        item {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                ProtectionCard(Modifier.weight(1f).clickable(role = Role.Button) { open(1) }, "Video Shield", Icons.Filled.Videocam, ShieldBlue, if (lastVideoResult != null && lastVideoResult!!.framesAnalyzed > 0) "Last: ${originShort(lastVideoResult!!.provenance.origin)}" else "No video checked yet")
                ProtectionCard(Modifier.weight(1f).clickable(role = Role.Button) { open(2) }, "Voice Guard", Icons.Filled.Mic, VerifiedGreen, "Messages and calls")
            }
        }
        item {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                ProtectionCard(Modifier.weight(1f).clickable(role = Role.Button) { open(3) }, "Image Scanner", Icons.Filled.Image, ScanPurple, "Pick a picture to check")
                ProtectionCard(Modifier.weight(1f).clickable(role = Role.Button) { open(4) }, "Liveness", Icons.Filled.VerifiedUser, SuspiciousOrange, "${livenessHistory.generated.size} certs created")
            }
        }

        // recent activity
        item {
            Text("Recent Activity", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold, modifier = Modifier.padding(top = 8.dp).asHeading())
        }

        if (lastVideoResult != null && lastVideoResult!!.framesAnalyzed > 0) {
            item {
                val r = lastVideoResult!!
                val review = ImpersonationReview.video(r)
                ActivityCard(review.title, review.advice, ShieldBlue, "Video")
            }
        }

        val recentVerifications = livenessHistory.verified.takeLast(3).reversed()
        items(recentVerifications) { v ->
            val color = if (v.verdict == LivenessProver.VerifyVerdict.VALID) VerifiedGreen else DeepfakeRed
            ActivityCard("Liveness Verification", v.details.take(80), color, v.verdict.name)
        }

        if ((lastVideoResult == null || lastVideoResult!!.framesAnalyzed == 0) && recentVerifications.isEmpty()) {
            item {
                Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
                    Text("Choose a tab to check a file or request a live response.", Modifier.padding(20.dp), style = MaterialTheme.typography.bodyMedium, textAlign = TextAlign.Center)
                }
            }
        }

        item { Spacer(Modifier.height(80.dp)) }
    }
}

@Composable
private fun ProtectionCard(modifier: Modifier, title: String, icon: androidx.compose.ui.graphics.vector.ImageVector, color: Color, status: String) {
    Card(modifier.heightIn(min = 120.dp), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
        Column(Modifier.padding(14.dp).fillMaxWidth().heightIn(min = 92.dp), verticalArrangement = Arrangement.SpaceBetween) {
            Icon(icon, contentDescription = null, tint = color, modifier = Modifier.size(28.dp))
            Column {
                Text(title, style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Bold)
                Text(status, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = roomyLines(1), overflow = TextOverflow.Ellipsis)
            }
        }
    }
}

@Composable
private fun ActivityCard(title: String, detail: String, statusColor: Color, statusText: String) {
    Card(Modifier.fillMaxWidth()) {
        Row(Modifier.padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(8.dp).clip(CircleShape).background(statusColor))
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(title, style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Bold)
                Text(detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = roomyLines(2), overflow = TextOverflow.Ellipsis)
            }
            Surface(shape = RoundedCornerShape(12.dp), color = statusColor.copy(alpha = 0.15f)) {
                Text(statusText, Modifier.padding(horizontal = 10.dp, vertical = 4.dp), color = statusColor, style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold)
            }
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════
// VIDEO SHIELD
// ═══════════════════════════════════════════════════════════════════════

@Composable
private fun VideoShieldTab(onLiveness: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val analyzing by DeepfakeVideoAnalyzer.analyzing.collectAsState()
    val lastResult by DeepfakeVideoAnalyzer.lastResult.collectAsState()

    var videoError by remember { mutableStateOf<String?>(null) }
    var candidateVideo by remember { mutableStateOf<Uri?>(null) }
    var videoComparison by remember { mutableStateOf<DeepfakeVideoAnalyzer.VideoComparison?>(null) }
    var comparing by remember { mutableStateOf(false) }
    val originalPicker = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { original ->
        val selected = candidateVideo
        if (original != null && selected != null) {
            comparing = true; videoError = null; videoComparison = null
            scope.launch {
                try { videoComparison = DeepfakeVideoAnalyzer.compareVideos(ctx.applicationContext, original, selected) }
                catch (e: CancellationException) { throw e }
                catch (e: Exception) { videoError = e.message ?: "Video comparison failed" }
                finally { comparing = false }
            }
        }
    }

    val lipPicker = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        if (uri != null) scope.launch {
            val ok = withContext(Dispatchers.IO) { LipSyncModel.importModel(ctx.applicationContext, uri) }
            Toast.makeText(ctx, tr(if (ok) "Lip-sync file added. Check the video again to use it." else "That isn't a usable lip-sync model or settings file."), Toast.LENGTH_LONG).show()
        }
    }
    val voicePicker = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        if (uri != null) scope.launch {
            val ok = withContext(Dispatchers.IO) { AudioSpoofModel.importModel(ctx.applicationContext, uri) }
            Toast.makeText(ctx, tr(if (ok) "Voice-model file added. Check the video again to use it." else "That isn't a usable voice model or settings file."), Toast.LENGTH_LONG).show()
        }
    }

    val picker = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        if (uri != null) {
            videoError = null
            candidateVideo = uri
            videoComparison = null
            scope.launch {
                try {
                    DeepfakeVideoAnalyzer.analyzeVideo(ctx.applicationContext, uri)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    videoError = "Could not check that video: ${e.message ?: e.javaClass.simpleName}"
                }
            }
        }
    }

    LazyColumn(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            Text("Check a video", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
            Text("Checks frames, face changes, lip timing and up to two minutes of audio. English request checks depend on device support.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }

        // analyze button
        item {
            Button(
                onClick = { picker.launch("video/*") },
                modifier = Modifier.fillMaxWidth().heightIn(min = 56.dp),
                enabled = !analyzing
            ) {
                if (analyzing) {
                    CircularProgressIndicator(Modifier.size(24.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.onPrimary)
                    Spacer(Modifier.width(12.dp))
                    Text("Checking...")
                } else {
                    Icon(Icons.Filled.VideoFile, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text("Choose a video to check")
                }
            }
        }

        videoError?.let { msg ->
            item { Text(msg, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium) }
        }

        // nothing could be decoded: say so instead of showing a 0% "clean" score
        if (lastResult != null && lastResult!!.framesAnalyzed == 0) {
            item {
                Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer)) {
                    Text("That file could not be opened as a video, so nothing was checked. It may be damaged, copy-protected or in a format this phone can't play.",
                        Modifier.padding(16.dp), style = MaterialTheme.typography.bodyMedium)
                }
            }
        }

        // result
        if (lastResult != null && lastResult!!.framesAnalyzed > 0) {
            val r = lastResult!!
            item { ImpersonationCard(ImpersonationReview.video(r)) }
            item { OriginCard(r.provenance, isVideo = true) }
            item { ReencodeCard(r.reencode) }
            item { FrameChecklist(r) }
            item { AvModelsCard(r, onAddLipSync = { lipPicker.launch("*/*") }, onAddVoice = { voicePicker.launch("*/*") }) }
            item {
                OutlinedButton(onClick = { originalPicker.launch("video/*") }, enabled = !analyzing && !comparing) {
                    Text(if (comparing) "Comparing..." else "Compare with original video")
                }
                Text("Pick the original clip this one should match (same length and shape). Differences can come from AI, ordinary editing, trimming or compression.", style = MaterialTheme.typography.bodySmall)
            }
            videoComparison?.let { c -> item {
                Text("Video comparison: ${"%.1f".format(c.meanChangedPercent)}% of pixels differ on average across ${c.frames} moments")
                Text("Most different moment: ${"%.1f".format(c.perFrameChangedPercent.maxOrNull() ?: 0.0)}% · mean RGB difference ${"%.2f".format(c.meanAbsoluteDifference)} / 255")
                Text("Cause: inconclusive. A high number means the clip was changed or re-encoded; it does not say whether AI was used.", style = MaterialTheme.typography.bodySmall)
            } }
            if (r.showsFace) item { VerifyPersonCard(isVideo = true, onLiveness = onLiveness) }
        }

        item { HowOriginCheckWorks() }

        item { Spacer(Modifier.height(80.dp)) }
    }
}

// ═══════════════════════════════════════════════════════════════════════
// VOICE GUARD
// ═══════════════════════════════════════════════════════════════════════


/** Reads the words of a call for scam talk. */
@Composable
internal fun CallWordsControls() {
    val ctx = LocalContext.current
    val live by app.vigil.security.deepfake.CallWordsService.state.collectAsState()
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) app.vigil.security.deepfake.CallWordsService.start(ctx)
        else Toast.makeText(ctx, tr("Microphone access is required."), Toast.LENGTH_SHORT).show()
    }
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text("Listen for scam talk in a call", fontWeight = FontWeight.Bold)
        Text("Put the call on speaker, tell the other person, and tap Start. ShieldLark warns you when what is said sounds like a scam. The words stay on this phone and are not saved. Some phones block other apps from hearing calls; ShieldLark tells you when it hears nothing.", style = MaterialTheme.typography.bodySmall)
        Button(onClick = {
            if (live.active) app.vigil.security.deepfake.CallWordsService.stop(ctx)
            else permission.launch(Manifest.permission.RECORD_AUDIO)
        }) { Text(if (live.active) "Stop listening" else "Start listening for scam talk") }
        if (live.message.isNotBlank()) Text(live.message)
    }
}

@Composable
internal fun VoiceCheckControls() {
    val ctx = LocalContext.current
    val live by CallAudioService.state.collectAsState()
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) CallAudioService.start(ctx)
        else Toast.makeText(ctx, tr("Microphone access is required."), Toast.LENGTH_SHORT).show()
    }
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text("Live voice and request check", fontWeight = FontWeight.Bold)
        Text("With everyone’s consent, listen on speakerphone for up to 60 seconds. Checks speech and, where supported, English requests. Background voices may be heard. Android may block audio. Nothing is recorded to disk.", style = MaterialTheme.typography.bodySmall)
        Button(onClick = {
            if (live.active) CallAudioService.stop(ctx)
            else if (CallAudioService.readyForPermission(ctx)) permission.launch(Manifest.permission.RECORD_AUDIO)
        }) { Text(if (live.active) "Stop voice check" else "Start speakerphone check") }
        if (live.message.isNotBlank()) Text(live.message)
    }
}

@Composable
private fun ImpersonationCard(review: ImpersonationReview.Result) {
    val ctx = LocalContext.current
    val colors = MaterialTheme.colorScheme
    val background = when (review.level) {
        ImpersonationReview.Level.REQUEST -> colors.errorContainer
        ImpersonationReview.Level.REVIEW, ImpersonationReview.Level.ALTERATION -> colors.tertiaryContainer
        else -> colors.surfaceVariant
    }
    Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = background)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(review.title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
            review.evidence.forEach { Text(it, style = MaterialTheme.typography.bodyMedium) }
            if (review.limits.isNotEmpty()) Text(review.limits.joinToString(" "), style = MaterialTheme.typography.bodySmall)
            Text(review.advice, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
            OutlinedButton(onClick = {
                // No number from an incoming call or attachment can be used as the callback target.
                try { ctx.startActivity(Intent(Intent.ACTION_VIEW, android.provider.ContactsContract.Contacts.CONTENT_URI)) }
                catch (_: Exception) { Toast.makeText(ctx, tr("Open your contacts and use a saved number."), Toast.LENGTH_LONG).show() }
            }) { Text("Open contacts") }
        }
    }
}

@Composable
private fun VoiceMessageCheck() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<ImpersonationReview.Result?>(null) }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        if (uri != null && !busy) {
            result = null
            busy = true
            scope.launch {
                try {
                    result = withContext(Dispatchers.Default) {
                        ImpersonationReview.voice(AudioSpoofModel.review(ctx.applicationContext, uri, null))
                    }
                } catch (e: CancellationException) { throw e }
                catch (_: Exception) { result = ImpersonationReview.voice(VoiceEvidence(AvOutcome.NoAudio)) }
                finally { busy = false }
            }
        }
    }
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Button(enabled = !busy, onClick = { picker.launch("audio/*") }, modifier = Modifier.fillMaxWidth()) {
            Text(if (busy) "Checking on this phone…" else "Check a voice message")
        }
        Text("Samples up to two minutes. Checks English requests where supported.", style = MaterialTheme.typography.bodySmall)
        result?.let { ImpersonationCard(it) }
    }
}

@Composable
private fun VoiceGuardTab() {
    val voiceprints by VoiceAuthenticator.voiceprints.collectAsState()
    LazyColumn(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            Text("Voice Guard", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
            Text("A voice can be imitated. Verify requests independently.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        item { VoiceMessageCheck() }
        item { VoiceCheckControls() }
        if (app.vigil.security.edition.Edition.FULL) item { CallWordsControls() }
        item {
            Text("Agree on a family phrase in person. Never share it in the suspicious call or message.",
                style = MaterialTheme.typography.bodySmall)
        }
        if (voiceprints.isNotEmpty()) item {
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Saved voiceprints (${voiceprints.size})", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Bold)
                    Text("Voices you saved earlier for comparison are no longer used, because the comparison wasn't reliable. They are stored only on this phone; you can delete them.",
                        style = MaterialTheme.typography.bodySmall)
                    OutlinedButton(onClick = { voiceprints.map { it.contactId }.forEach { VoiceAuthenticator.removeVoiceprint(it) } }) { Text("Delete saved voiceprints") }
                }
            }
        }
        item { Spacer(Modifier.height(80.dp)) }
    }
}

@Composable
private fun ImageScannerTab(onLiveness: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var result by remember { mutableStateOf<AiImageDetector.ImageAnalysisResult?>(null) }
    var analyzing by remember { mutableStateOf(false) }
    var imageError by remember { mutableStateOf<String?>(null) }

    var candidate by remember { mutableStateOf<Uri?>(null) }
    var comparison by remember { mutableStateOf<PixelComparison.Result?>(null) }
    val referencePicker = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { original ->
        val selected = candidate
        if (original != null && selected != null) {
            analyzing = true; imageError = null; comparison = null
            scope.launch {
                try { comparison = AiImageDetector.compareImages(ctx.applicationContext, original, selected) }
                catch (e: CancellationException) { throw e }
                catch (e: Exception) { imageError = e.message ?: "Pixel comparison failed" }
                finally { analyzing = false }
            }
        }
    }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        if (uri != null) {
            candidate = uri
            comparison = null
            analyzing = true
            imageError = null
            result = null
            scope.launch {
                try {
                    val r = AiImageDetector.analyzeImage(ctx.applicationContext, uri)
                    if (r.error != null) imageError = r.error else result = r
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    imageError = "Could not check that picture: ${e.message ?: e.javaClass.simpleName}"
                } finally {
                    analyzing = false
                }
            }
        }
    }

    LazyColumn(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            Text("Where did this picture come from?", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
            Text("Reads file labels, checks the face against its surroundings, and can compare pixels with an original. Includes an experimental image classifier.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }

        item {
            Button(onClick = { picker.launch("image/*") }, Modifier.fillMaxWidth().heightIn(min = 56.dp), enabled = !analyzing) {
                if (analyzing) {
                    CircularProgressIndicator(Modifier.size(24.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.onPrimary)
                    Spacer(Modifier.width(12.dp)); Text("Checking...")
                } else {
                    Icon(Icons.Filled.ImageSearch, contentDescription = null); Spacer(Modifier.width(8.dp)); Text("Choose a picture to check")
                }
            }
        }

        imageError?.let { msg ->
            item { Text(msg, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium) }
        }

        if (result != null) {
            val r = result!!
            item { ImpersonationCard(ImpersonationReview.image(r)) }
            item { OriginCard(r.provenance, isVideo = false) }
            item { GlitchChecklist(isVideo = false, moments = emptyList()) }
            item {
                OutlinedButton(onClick = { referencePicker.launch("image/*") }, enabled = !analyzing) { Text("Compare with original photograph") }
                Text("Use the same framing and orientation. Differences can result from AI, ordinary editing or compression.", style = MaterialTheme.typography.bodySmall)
            }
            comparison?.let { c -> item {
                Text("Pixel comparison: ${c.changed} of ${c.pixels} sampled pixels differ")
                Text("Mean RGB difference: ${"%.2f".format(c.meanAbsoluteDifference)} / 255")
                Text("AI authorship: inconclusive. Pixel differences do not identify the editing tool.")
            } }
            if (r.showsFace) item { VerifyPersonCard(isVideo = false, onLiveness = onLiveness) }
        }

        item { HowOriginCheckWorks() }

        item { Spacer(Modifier.height(80.dp)) }
    }
}

// ═══════════════════════════════════════════════════════════════════════
// ORIGIN CHECK (shared by the Video and Images tabs)
// ═══════════════════════════════════════════════════════════════════════

private fun originShort(o: MediaProvenance.Origin) = when (o) {
    MediaProvenance.Origin.AI_LABELED -> "AI label found"
    MediaProvenance.Origin.CAMERA -> "Camera details"
    MediaProvenance.Origin.EDITED -> "Edited"
    MediaProvenance.Origin.UNKNOWN -> "Can't tell"
}

@Composable @ReadOnlyComposable
private fun originColor(o: MediaProvenance.Origin) = when (o) {
    MediaProvenance.Origin.AI_LABELED -> DeepfakeRed
    MediaProvenance.Origin.CAMERA -> ShieldBlue
    MediaProvenance.Origin.EDITED -> SuspiciousOrange
    MediaProvenance.Origin.UNKNOWN -> Color.Gray
}

/** The one answer for a photo or video: what the file itself says about where it came from. Never a guess. */
@Composable
private fun OriginCard(report: MediaProvenance.Report, isVideo: Boolean) {
    val thing = if (isVideo) "video" else "picture"
    val color = originColor(report.origin)
    val (icon, title) = when (report.origin) {
        MediaProvenance.Origin.AI_LABELED -> Icons.Filled.AutoAwesome to "Unverified AI label found"
        MediaProvenance.Origin.CAMERA -> Icons.Filled.PhotoCamera to "Camera metadata present"
        MediaProvenance.Origin.EDITED -> Icons.Filled.Edit to "Saved by editing software"
        MediaProvenance.Origin.UNKNOWN -> Icons.Filled.Help to "Can't tell from this file"
    }
    val meaning = when (report.origin) {
        MediaProvenance.Origin.AI_LABELED -> "The file contains an AI-related label or text. It is not authenticated and does not prove this $thing was generated or manipulated."
        MediaProvenance.Origin.CAMERA -> "Camera details can be copied. They do not prove authenticity."
        MediaProvenance.Origin.EDITED -> "Something was changed after it was taken. ShieldLark can't see what was changed."
        MediaProvenance.Origin.UNKNOWN -> "Missing labels are common after sharing. They cannot prove authenticity."
    }
    Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = color.copy(alpha = 0.1f))) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(icon, contentDescription = null, tint = color, modifier = Modifier.size(36.dp))
                Spacer(Modifier.width(12.dp))
                Text(title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold, color = color)
            }
            Text(meaning, style = MaterialTheme.typography.bodyMedium)
            if (report.facts.isNotEmpty()) {
                var expanded by remember(report) { mutableStateOf(false) }
                TextButton(onClick = { expanded = !expanded }) { Text(if (expanded) "Hide file details" else "Show file details") }
                if (expanded) report.facts.forEach { Text("• $it", style = MaterialTheme.typography.bodySmall) }
            }
        }
    }
}

/** Shown only when a face really was found: the reliable way to check a person is to check the person, not the file. */
@Composable
private fun GlitchChecklist(isVideo: Boolean, moments: List<Long>) {
    Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("Review checklist", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
            if (isVideo && moments.isNotEmpty()) {
                val times = moments.joinToString(", ") { "%d:%02d".format(it / 60000, (it / 1000) % 60) }
                Text("Pause near $times and look closely at the face edges. ShieldLark's checks found something odd there.", style = MaterialTheme.typography.bodyMedium)
            }
            val items = buildList {
                add("Edges of the face: a blurry, shimmering or color-shifted line at the jaw, hairline or ears")
                add("Eyes and teeth: smeared teeth, mismatched eye reflections, odd or missing blinking")
                add("Hands, jewelry, glasses and text: warped fingers, melting earrings, garbled letters")
                add("Light and shadows: a face lit from a different side than the rest of the scene")
                if (isVideo) {
                    add("Lips against sound: mouth shapes that don't match the words")
                    add("Flicker: the face or background popping or shifting between frames")
                }
            }
            items.forEach { Text("• $it", style = MaterialTheme.typography.bodySmall) }
            Text("Edits can go undetected. For important requests, call back on a number you know.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

private fun fmtTime(ms: Long) = "%d:%02d".format(ms / 60000, (ms / 1000) % 60)

/** What the file's structure says about how many times it was saved. Counts signs, never generations. */
@Composable
private fun ReencodeCard(rep: ReencodeHistory.Report) {
    val (color, title, meaning) = when (rep.level) {
        ReencodeHistory.Level.LIKELY -> Triple(SuspiciousOrange, "Saved again after it was recorded",
            "Several signs say this is not a straight camera original. Each save blurs the traces a fake leaves, so trust the pixels less and the source more.")
        ReencodeHistory.Level.SOME -> Triple(ShieldBlue, "Some signs it was saved again",
            "One or two signs it was exported, converted or shared. That is normal for anything that came through a messaging app or social media.")
        ReencodeHistory.Level.NONE_FOUND -> Triple(Color.Gray, "No saved-again signs found",
            "That does not make it an original: metadata is easy to strip, and a video can be saved twice with no trace.")
        ReencodeHistory.Level.UNREADABLE -> Triple(Color.Gray, "Couldn't read this file's history",
            "Only MP4, MOV and 3GP files can be read for this check.")
    }
    Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = color.copy(alpha = 0.1f))) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Filled.History, contentDescription = null, tint = color, modifier = Modifier.size(28.dp))
                Spacer(Modifier.width(10.dp))
                Text(title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold, color = color)
            }
            Text(meaning, style = MaterialTheme.typography.bodyMedium)
            rep.signs.forEach { Text("• $it", style = MaterialTheme.typography.bodySmall) }
            rep.avFacts.forEach { Text("• $it", style = MaterialTheme.typography.bodySmall) }
            rep.details.forEach { Text(it, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
        }
    }
}

@Composable
private fun ShotThumb(shot: DeepfakeVideoAnalyzer.FrameShot, onClick: () -> Unit) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Image(
            bitmap = shot.face.asImageBitmap(), contentDescription = tr("Face at ${fmtTime(shot.timeMs)}"),
            contentScale = ContentScale.Fit,
            modifier = Modifier.height(96.dp).clip(RoundedCornerShape(8.dp)).clickable(role = Role.Button, onClick = onClick),
        )
        Text(fmtTime(shot.timeMs), style = MaterialTheme.typography.labelSmall)
    }
}

/**
 * The "look for these yourself" list, with the frames Vigil flagged for each item. Tick items off as you check them.
 * Items Vigil can't measure (eyes, teeth, hands, light) show a spread of face frames to pause near instead.
 */
@Composable
private fun FrameChecklist(r: DeepfakeVideoAnalyzer.AnalysisResult) {
    var open by remember { mutableStateOf<DeepfakeVideoAnalyzer.FrameShot?>(null) }
    val done = remember { mutableStateMapOf<String, Boolean>() }
    val spread = remember(r) { r.shots.let { l -> if (l.size <= 4) l else List(4) { l[it * (l.size - 1) / 3] } } }

    @Composable
    fun Item(key: String, title: String, detail: String, shots: List<DeepfakeVideoAnalyzer.FrameShot>, flagged: Boolean?) {
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Row(modifier = Modifier.toggleRow(done[key] == true, role = Role.Checkbox) { done[key] = it }, verticalAlignment = Alignment.Top) {
                Checkbox(checked = done[key] == true, onCheckedChange = null, modifier = Modifier.padding(14.dp))
                Column(Modifier.padding(top = 12.dp)) {
                    Text(title, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
                    Text(detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    if (flagged == true) Text("ShieldLark flagged ${shots.size} of ${r.shots.size} frames here:", style = MaterialTheme.typography.labelMedium, color = SuspiciousOrange)
                    else if (flagged == false) Text("No flags. Review the frames for missed edits.", style = MaterialTheme.typography.labelSmall)
                    else if (shots.isNotEmpty()) Text("Good frames to pause near:", style = MaterialTheme.typography.labelMedium)
                }
            }
            if (shots.isNotEmpty()) Row(Modifier.padding(start = 48.dp).horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                shots.forEach { ShotThumb(it) { open = it } }
            }
        }
    }

    Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Review checklist", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
            if (r.shots.isEmpty()) {
                Text("No face detected in sampled frames. Review the video using the checklist.", style = MaterialTheme.typography.bodySmall)
            } else {
                Text("Pause at each time shown. Tap a frame to enlarge it, then check off each item.", style = MaterialTheme.typography.bodySmall)
            }
            DeepfakeVideoAnalyzer.Glitch.values().forEach { g ->
                val hits = r.shotsWith(g)
                if (r.shots.isNotEmpty() || g == DeepfakeVideoAnalyzer.Glitch.EDGE_SEAM) {
                    Item(g.name, g.title, g.lookFor, hits, if (r.shots.isEmpty()) null else hits.isNotEmpty())
                }
            }
            Item("eyes", "Eyes and teeth", "Smeared teeth, eye reflections that differ between the eyes, odd or missing blinking.", spread, null)
            Item("hands", "Hands, glasses, jewelry and text", "Warped fingers, melting earrings, glasses that merge into the face, garbled letters.", emptyList(), null)
            Item("light", "Light and shadows", "A face lit from a different side than the rest of the scene, or shadows that don't follow the head.", spread, null)
            Item("lips", "Lips against sound", "Mouth shapes that don't match the words, especially on 'm', 'b', 'p' (lips must close) and 'f', 'v'.", emptyList(), null)
            Text("Edits can go undetected. For important requests, call back on a number you know.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }

    open?.let { s ->
        AlertDialog(
            onDismissRequest = { open = null },
            confirmButton = { TextButton(onClick = { open = null }) { Text("Close") } },
            title = { Text("Frame at ${fmtTime(s.timeMs)}") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Image(bitmap = s.face.asImageBitmap(), contentDescription = tr("Face at ${fmtTime(s.timeMs)}"), contentScale = ContentScale.FillWidth, modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(8.dp)))
                    if (s.tags.isEmpty()) Text("Nothing odd was found in this frame.", style = MaterialTheme.typography.bodySmall)
                    s.tags.forEach { Text("• ${it.title}: ${it.lookFor}", style = MaterialTheme.typography.bodySmall) }
                }
            },
        )
    }
}

/** Lip-sync and synthetic-voice results, or the way to add the model that produces them. */
@Composable
private fun AvModelsCard(r: DeepfakeVideoAnalyzer.AnalysisResult, onAddLipSync: () -> Unit, onAddVoice: () -> Unit) {
    @Composable
    fun Row2(title: String, outcome: AvOutcome, addLabel: String, onAdd: () -> Unit) {
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(title, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
            when (outcome) {
                is AvOutcome.Done -> {
                    val hits = outcome.windows.filter { it.fakeProb in 0.9f..1f }
                    Text("Samples checked · ${outcome.windows.size}", style = MaterialTheme.typography.bodySmall)
                    if (hits.isNotEmpty()) Text("Review near ${hits.take(4).joinToString(", ") { fmtTime(it.timeMs) }}.", style = MaterialTheme.typography.bodySmall, color = SuspiciousOrange)
                }
                is AvOutcome.Timing -> {
                    val lag = outcome.delayMs
                    Text(when {
                        lag == null -> "No reliable mouth and sound timing estimate."
                        kotlin.math.abs(lag) <= 100 -> "No clear timing offset in the sampled segment."
                        lag > 0 -> "Sound appears about $lag ms behind mouth movement."
                        else -> "Sound appears about ${-lag} ms ahead of mouth movement."
                    }, style = MaterialTheme.typography.bodySmall)
                    Text("Based on mouth opening and volume in the first few seconds. Editing, music and dubbing can change timing. This cannot establish authenticity.", style = MaterialTheme.typography.labelSmall)
                    OutlinedButton(onClick = onAdd) { Text(addLabel) }
                }
                AvOutcome.NotInstalled -> {
                    Text("Needs a trained model, and none is installed, so nothing was checked.", style = MaterialTheme.typography.bodySmall)
                    OutlinedButton(onClick = onAdd) { Text(addLabel) }
                }
                AvOutcome.NoAudio -> Text("This video has no usable sound, so there was nothing to check.", style = MaterialTheme.typography.bodySmall)
                AvOutcome.NoFace -> Text("No face was found clearly enough in the sampled moments.", style = MaterialTheme.typography.bodySmall)
                is AvOutcome.Failed -> Text(outcome.why, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
            }
        }
    }
    Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text("Lip-sync and sound checks", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
            Row2("Do the lips match the sound?", r.lipSync, "Add lip-sync model", onAddLipSync)
            Row2("Is the voice synthetic?", r.audioCheck, "Add voice model", onAddVoice)
            OutlinedButton(onClick = onAddVoice) { Text("Import voice model or settings") }
            Text("Checks run on this phone. Only import compatible models and settings from trusted sources.", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun VerifyPersonCard(isVideo: Boolean, onLiveness: () -> Unit) {
    val thing = if (isVideo) "video" else "picture"
    Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("A person appears in this $thing", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
            Text("Ask for a fresh response. A live challenge alone cannot establish who they are.", style = MaterialTheme.typography.bodySmall)
            OutlinedButton(onClick = onLiveness) { Icon(Icons.Filled.VerifiedUser, contentDescription = null, modifier = Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text("Open live check") }
        }
    }
}

@Composable
private fun HowOriginCheckWorks() {
    Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
        Column(Modifier.padding(16.dp)) {
            Text("How this check works", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(6.dp))
            Text("Camera and AI labels can be missing or misleading. Compare the original in Images. Neither labels nor pixel differences prove AI use.", style = MaterialTheme.typography.bodySmall)
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════
// LIVENESS PROVER
// ═══════════════════════════════════════════════════════════════════════

private const val MAX_VIDEO_BYTES = 64 * 1024 * 1024

private fun readCapped(ctx: Context, uri: Uri): ByteArray {
    val input = ctx.contentResolver.openInputStream(uri) ?: throw IllegalStateException("Could not open the video.")
    input.use { ins ->
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(64 * 1024)
        var total = 0
        while (true) {
            val n = ins.read(buf)
            if (n < 0) break
            total += n
            if (total > MAX_VIDEO_BYTES) throw IllegalStateException("The video is larger than 64 MB. Record a shorter clip.")
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }
}

/** Grabs the frame from the middle of the recording; the liveness check inspects this real frame. */
private fun middleFrame(ctx: Context, uri: Uri): Bitmap? {
    val r = MediaMetadataRetriever()
    return try {
        r.setDataSource(ctx, uri)
        val durMs = r.extractMetadata(MediaMetadataRetriever.METADATA_KEY_DURATION)?.toLongOrNull() ?: 0L
        r.getFrameAtTime(durMs * 1000L / 2, MediaMetadataRetriever.OPTION_CLOSEST_SYNC)
    } catch (_: Exception) { null } finally {
        try { r.release() } catch (_: Exception) {}
    }
}

private fun qrBitmap(text: String, size: Int = 640): Bitmap? = try {
    val matrix = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, size, size, mapOf(EncodeHintType.MARGIN to 1))
    val pixels = IntArray(size * size)
    for (y in 0 until size) for (x in 0 until size) pixels[y * size + x] = if (matrix.get(x, y)) android.graphics.Color.BLACK else android.graphics.Color.WHITE
    Bitmap.createBitmap(pixels, size, size, Bitmap.Config.ARGB_8888)
} catch (_: Exception) { null }

@Composable
private fun LivenessTab() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val history by LivenessProver.history.collectAsState()
    var challenge by remember { mutableStateOf<String?>(null) }
    var selectedSubTab by remember { mutableIntStateOf(0) }
    var busy by remember { mutableStateOf(false) }
    var createError by remember { mutableStateOf<String?>(null) }
    var createdJson by remember { mutableStateOf<String?>(null) }
    var createdQrText by remember { mutableStateOf<String?>(null) }
    var createdQr by remember { mutableStateOf<Bitmap?>(null) }
    var createdVideoUri by remember { mutableStateOf<Uri?>(null) }

    var verifyInput by remember { mutableStateOf("") }
    var verifyVideoUri by remember { mutableStateOf<Uri?>(null) }
    var verifyError by remember { mutableStateOf<String?>(null) }
    var verifyResult by remember { mutableStateOf<LivenessProver.VerificationResult?>(null) }

    fun processRecording(uri: Uri) {
        val phrase = challenge ?: return
        scope.launch {
            busy = true; createError = null
            try {
                val cert = withContext(Dispatchers.Default) {
                    val bytes = readCapped(ctx, uri)
                    val frame = middleFrame(ctx, uri) ?: throw IllegalStateException("Could not read a frame from the recording.")
                    try { LivenessProver.createCertificate(phrase, bytes, frame) } finally { frame.recycle() }
                }
                if (cert == null) {
                    createError = "Liveness check failed: no face-like region was found in the recording, or it looks like a screen replay. " +
                        "Record again in good light with your face in view."
                } else {
                    val qrText = LivenessProver.serializeForQr(cert)
                    createdJson = LivenessProver.serializeCertificate(cert)
                    createdQrText = qrText
                    createdQr = withContext(Dispatchers.Default) { qrBitmap(qrText) }
                    createdVideoUri = uri
                    challenge = null
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                createError = e.message ?: "Could not create the certificate."
            } finally {
                busy = false
            }
        }
    }

    val videoCapture = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        if (res.resultCode == Activity.RESULT_OK) {
            val uri = res.data?.data
            if (uri != null) processRecording(uri)
            else createError = "The camera app did not return the recording. Try another camera app."
        }
    }
    fun launchCapture() {
        try {
            videoCapture.launch(
                Intent(MediaStore.ACTION_VIDEO_CAPTURE)
                    .putExtra(MediaStore.EXTRA_DURATION_LIMIT, 15)
                    .putExtra(MediaStore.EXTRA_VIDEO_QUALITY, 0)
            )
        } catch (e: Exception) {
            createError = "No camera app is available to record video."
        }
    }
    val cameraPermission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) launchCapture() else createError = "Allow camera access to record the challenge."
    }

    val qrScan = rememberLauncherForActivityResult(ScanContract()) { res ->
        val c = res.contents
        if (!c.isNullOrBlank()) { verifyInput = c; verifyError = null; verifyResult = null }
    }
    val videoPicker = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        if (uri != null) verifyVideoUri = uri
    }

    LazyColumn(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            Text("Live video challenge", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
            Text("Record and sign a random phrase. A signature alone cannot verify identity.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }

        item {
            FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                FilterChip(selectedSubTab == 0, onClick = { selectedSubTab = 0 }, label = { Text("Create Certificate") }, leadingIcon = { Icon(Icons.Filled.Add, contentDescription = null, Modifier.size(16.dp)) })
                FilterChip(selectedSubTab == 1, onClick = { selectedSubTab = 1 }, label = { Text("Verify Certificate") }, leadingIcon = { Icon(Icons.Filled.Verified, contentDescription = null, Modifier.size(16.dp)) })
            }
        }

        if (selectedSubTab == 0) {
            item {
                Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.5f))) {
                    Column(Modifier.padding(20.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                        if (challenge == null) {
                            Text("Generate a phrase, then record yourself saying it. ShieldLark hashes the video, checks the frame for a live face, and signs the result with this device's key.", style = MaterialTheme.typography.bodyMedium, textAlign = TextAlign.Center)
                            Spacer(Modifier.height(16.dp))
                            Button(onClick = { challenge = LivenessProver.generateChallenge(); createError = null; createdJson = null; createdQr = null; createdQrText = null }, enabled = !busy) {
                                Icon(Icons.Filled.Casino, contentDescription = null)
                                Spacer(Modifier.width(8.dp))
                                Text("Generate Challenge")
                            }
                        } else {
                            Text("Say this phrase clearly:", style = MaterialTheme.typography.labelMedium)
                            Spacer(Modifier.height(8.dp))
                            Surface(shape = RoundedCornerShape(12.dp), color = MaterialTheme.colorScheme.surface) {
                                Text(raw(challenge!!), Modifier.padding(16.dp), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center)
                            }
                            Spacer(Modifier.height(16.dp))
                            if (busy) {
                                CircularProgressIndicator(Modifier.size(28.dp), strokeWidth = 3.dp)
                                Spacer(Modifier.height(6.dp))
                                Text("Checking and signing...", style = MaterialTheme.typography.bodySmall)
                            } else {
                                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    OutlinedButton(onClick = { challenge = LivenessProver.generateChallenge() }) { Text("New Phrase") }
                                    Button(onClick = {
                                        createError = null
                                        if (ContextCompat.checkSelfPermission(ctx, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) launchCapture()
                                        else cameraPermission.launch(Manifest.permission.CAMERA)
                                    }) {
                                        Icon(Icons.Filled.Videocam, contentDescription = null)
                                        Spacer(Modifier.width(6.dp))
                                        Text("Record & Sign")
                                    }
                                }
                            }
                        }
                    }
                }
            }
            createError?.let { msg ->
                item { Text(msg, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium) }
            }
            item {
                Text("ShieldLark does not transcribe speech. Ask the recipient to watch the video and check the phrase. The signature cannot identify the speaker.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }

            val json = createdJson
            if (json != null) {
                item {
                    Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = VerifiedGreen.copy(alpha = 0.1f))) {
                        Column(Modifier.padding(16.dp)) {
                            Text("Certificate created", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold, color = VerifiedGreen)
                            Spacer(Modifier.height(8.dp))
                            createdQr?.let { bmp ->
                                Image(bmp.asImageBitmap(), contentDescription = tr("Certificate QR code"), modifier = Modifier.size(220.dp).align(Alignment.CenterHorizontally).background(Color.White))
                                Spacer(Modifier.height(8.dp))
                            }
                            Text(raw(json), style = MaterialTheme.typography.bodySmall, maxLines = 6, overflow = TextOverflow.Ellipsis)
                            Spacer(Modifier.height(8.dp))
                            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                OutlinedButton(onClick = {
                                    val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                    cm.setPrimaryClip(ClipData.newPlainText("ShieldLark liveness certificate", json))
                                    Toast.makeText(ctx, tr("Certificate copied"), Toast.LENGTH_SHORT).show()
                                }) { Text("Copy") }
                                OutlinedButton(onClick = {
                                    val send = Intent(Intent.ACTION_SEND).setType("text/plain")
                                        .putExtra(Intent.EXTRA_SUBJECT, "ShieldLark liveness certificate")
                                        .putExtra(Intent.EXTRA_TEXT, createdQrText ?: json)
                                    try { ctx.startActivity(Intent.createChooser(send, tr("Share certificate")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
                                    catch (_: Exception) { Toast.makeText(ctx, tr("Nothing can handle sharing"), Toast.LENGTH_SHORT).show() }
                                }) { Text("Share") }
                                createdVideoUri?.let { vu ->
                                    OutlinedButton(onClick = {
                                        val send = Intent(Intent.ACTION_SEND).setType("video/*")
                                            .putExtra(Intent.EXTRA_STREAM, vu)
                                            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                                        try { ctx.startActivity(Intent.createChooser(send, tr("Share video")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
                                        catch (_: Exception) { Toast.makeText(ctx, tr("Could not share the video"), Toast.LENGTH_SHORT).show() }
                                    }) { Text("Video") }
                                }
                            }
                            Text("Valid for 24 hours. The certificate only matches the exact video it was made from, so send both.",
                                style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 6.dp))
                        }
                    }
                }
            }
        } else {
            item {
                OutlinedTextField(verifyInput, { verifyInput = it; verifyError = null }, Modifier.fillMaxWidth(), label = { Text("Paste certificate JSON or VIGIL-LIVE code") }, minLines = 3, maxLines = 5)
            }
            item {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    OutlinedButton(onClick = {
                        try {
                            qrScan.launch(ScanOptions().setDesiredBarcodeFormats(ScanOptions.QR_CODE).setPrompt("Scan a ShieldLark certificate").setBeepEnabled(false).setOrientationLocked(false))
                        } catch (e: Exception) { verifyError = "QR scanner unavailable: ${e.message}" }
                    }) { Icon(Icons.Filled.QrCodeScanner, contentDescription = null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text("Scan QR") }
                    OutlinedButton(onClick = {
                        try { videoPicker.launch("video/*") } catch (e: Exception) { verifyError = "No video picker is available." }
                    }) { Icon(Icons.Filled.VideoFile, contentDescription = null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text(if (verifyVideoUri != null) "Video attached" else "Attach video") }
                }
                if (verifyVideoUri != null) {
                    TextButton(onClick = { verifyVideoUri = null }) { Text("Remove attached video") }
                }
            }
            item {
                Button(onClick = {
                    verifyError = null; verifyResult = null
                    val text = verifyInput.trim()
                    val vUri = verifyVideoUri
                    scope.launch {
                        busy = true
                        try {
                            val cert = withContext(Dispatchers.Default) {
                                if (text.startsWith("VIGIL-LIVE:")) LivenessProver.parseFromQr(text) else LivenessProver.parseCertificate(text)
                            }
                            if (cert == null) {
                                verifyError = "That is not a valid ShieldLark certificate."
                            } else {
                                val bytes = if (vUri != null) withContext(Dispatchers.IO) { readCapped(ctx, vUri) } else null
                                verifyResult = withContext(Dispatchers.Default) { LivenessProver.verifyCertificate(cert, bytes, null) }
                            }
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            verifyError = e.message ?: "Verification failed."
                        } finally {
                            busy = false
                        }
                    }
                }, Modifier.fillMaxWidth(), enabled = verifyInput.isNotBlank() && !busy) {
                    Icon(Icons.Filled.Verified, contentDescription = null); Spacer(Modifier.width(8.dp)); Text("Verify")
                }
                if (verifyVideoUri == null) {
                    Text("Without the video attached, only the signature and expiry are checked, not that the video matches.",
                        style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 4.dp))
                }
            }
            verifyError?.let { msg ->
                item { Text(msg, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium) }
            }

            if (verifyResult != null) {
                val vr = verifyResult!!
                item {
                    val color = if (vr.verdict == LivenessProver.VerifyVerdict.VALID) VerifiedGreen else DeepfakeRed
                    Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = color.copy(alpha = 0.1f))) {
                        Column(Modifier.padding(16.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(if (vr.verdict == LivenessProver.VerifyVerdict.VALID) Icons.Filled.CheckCircle else Icons.Filled.Cancel, contentDescription = null, tint = color, modifier = Modifier.size(32.dp))
                                Spacer(Modifier.width(12.dp))
                                Text(vr.verdict.name, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold, color = color)
                            }
                            Spacer(Modifier.height(8.dp))
                            Text("Challenge: \"${vr.challenge}\"", style = MaterialTheme.typography.bodySmall)
                            Text("From device: ${vr.senderDeviceId.take(12)}...", style = MaterialTheme.typography.bodySmall)
                            Text(vr.details, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            }
        }

        // history
        if (history.generated.isNotEmpty() || history.verified.isNotEmpty()) {
            item { Text("History", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold, modifier = Modifier.padding(top = 8.dp)) }

            items(history.generated.takeLast(5).reversed()) { cert ->
                Card(Modifier.fillMaxWidth()) {
                    Row(Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Filled.UploadFile, contentDescription = null, tint = ShieldBlue, modifier = Modifier.size(20.dp))
                        Spacer(Modifier.width(10.dp))
                        Column(Modifier.weight(1f)) {
                            Text("Created: \"${cert.challenge}\"", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold)
                            Text(java.text.SimpleDateFormat("MMM d, h:mm a", java.util.Locale.US).format(java.util.Date(cert.timestamp)), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        if (System.currentTimeMillis() < cert.expiresAt) {
                            Surface(shape = RoundedCornerShape(8.dp), color = VerifiedGreen.copy(alpha = 0.15f)) {
                                Text("Active", Modifier.padding(horizontal = 8.dp, vertical = 2.dp), color = VerifiedGreen, style = MaterialTheme.typography.labelSmall)
                            }
                        } else {
                            Surface(shape = RoundedCornerShape(8.dp), color = Color.Gray.copy(alpha = 0.15f)) {
                                Text("Expired", Modifier.padding(horizontal = 8.dp, vertical = 2.dp), color = Color.Gray, style = MaterialTheme.typography.labelSmall)
                            }
                        }
                    }
                }
            }

            items(history.verified.takeLast(5).reversed()) { v ->
                val color = if (v.verdict == LivenessProver.VerifyVerdict.VALID) VerifiedGreen else DeepfakeRed
                Card(Modifier.fillMaxWidth()) {
                    Row(Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Filled.DownloadDone, contentDescription = null, tint = color, modifier = Modifier.size(20.dp))
                        Spacer(Modifier.width(10.dp))
                        Column(Modifier.weight(1f)) {
                            Text("Verified: \"${v.challenge}\"", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold)
                            Text(v.verdict.name, style = MaterialTheme.typography.bodySmall, color = color)
                        }
                    }
                }
            }
        }

        item { Spacer(Modifier.height(80.dp)) }
    }
}
