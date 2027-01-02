package app.vigil.security.ui.screens

import android.content.Intent
import android.media.AudioManager
import android.media.AudioRecordingConfiguration
import android.os.SystemClock
import android.provider.Settings
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import app.vigil.security.core.SecurityScore
import app.vigil.security.deepfake.CallAudioService
import app.vigil.security.deepfake.CallWordsService
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.raw
import app.vigil.security.i18n.tr
import app.vigil.security.ui.largeText
import app.vigil.security.voice.*
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map

/** Only subscribe to system activity hints while Home is foreground. No audio or app identity. */
@Composable
private fun reportedMic(): Boolean {
    val ctx = LocalContext.current
    val owner = LocalLifecycleOwner.current
    var inUse by remember { mutableStateOf(false) }
    LaunchedEffect(owner, ctx) {
        owner.lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            val manager = ctx.getSystemService(AudioManager::class.java) ?: return@repeatOnLifecycle
            var observing = true
            val callback = object : AudioManager.AudioRecordingCallback() {
                override fun onRecordingConfigChanged(configs: List<AudioRecordingConfiguration>) {
                    if (observing) inUse = configs.any { !it.isClientSilenced }
                }
            }
            try {
                runCatching {
                    manager.registerAudioRecordingCallback(callback, android.os.Handler(ctx.mainLooper))
                    callback.onRecordingConfigChanged(manager.activeRecordingConfigurations)
                }
                awaitCancellation()
            } finally {
                observing = false
                inUse = false
                runCatching { manager.unregisterAudioRecordingCallback(callback) }
            }
        }
    }
    return inUse
}

@Composable
internal fun voiceCheckActive(): Boolean {
    val flow = remember { CallAudioService.state.map { it.active }.distinctUntilChanged() }
    return flow.collectAsState(initial = CallAudioService.state.value.active).value
}

@Composable
internal fun HomeScreening(factors: List<SecurityScore.Factor>, voice: VoiceTalk, active: Boolean,
                           check: () -> Unit, screening: () -> Unit) {
    val ctx = LocalContext.current
    val words by CallWordsService.state.collectAsState()
    val ear by BackgroundListening.ear.collectAsState()
    val background by BackgroundListening.running.collectAsState()
    val listening = voice.phase == Phase.LISTENING
    val reported = reportedMic()
    val userMic = active || words.active || listening || ear == EarState.HEARS
    var explain by remember { mutableStateOf(false) }
    val colors = MaterialTheme.colorScheme
    val stacked = largeText() || androidx.compose.ui.platform.LocalConfiguration.current.screenWidthDp < 360
    val controls: @Composable (Modifier) -> Unit = { size ->
        for (label in listOf("SMS screening", "Call screening")) {
            val on = factors.any { it.label == label && it.ok }
            Row(size.heightIn(min = 48.dp).clickable(role = Role.Button, onClick = screening),
                verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                Icon(if (on) Icons.Outlined.CheckCircle else Icons.Outlined.RemoveCircleOutline,
                    if (on) "On" else "Off", Modifier.size(16.dp), tint = if (on) colors.primary else colors.onSurfaceVariant)
                Text(if (on) label else if (label == "SMS screening") "SMS off" else "Calls off",
                    style = MaterialTheme.typography.labelLarge)
            }
        }
        Row(size.heightIn(min = 48.dp).clickable(role = Role.Button) {
            if (active) CallAudioService.stop(ctx)
            else if (userMic || background || reported) explain = true
            else check()
        }, verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp, Alignment.End)) {
            Icon(if (active) Icons.Outlined.Stop else Icons.Outlined.Mic, null, Modifier.size(18.dp),
                tint = if (active || reported && !userMic) colors.error else colors.primary)
            Text(when {
                active -> "Stop check"
                userMic -> "Mic active"
                reported -> "Mic in use"
                background -> "Mic paused"
                else -> "Voice check"
            }, style = MaterialTheme.typography.labelLarge, color = if (active || reported && !userMic) colors.error else colors.primary)
        }
    }
    if (stacked) Column(Modifier.fillMaxWidth()) { controls(Modifier.fillMaxWidth()) }
    else Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
        controls(Modifier.weight(1f, fill = false))
    }

    if (explain) AlertDialog(onDismissRequest = { explain = false }, title = { Text("Microphone activity") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                if (words.active) TextButton({ CallWordsService.stop(ctx) }) { Text("Stop scam talk check") }
                if (listening) TextButton({ voice.stop() }) { Text("Stop listening") }
                if (background) TextButton({ BackgroundListening.stop(ctx) }) { Text("Turn off background listening") }
                if (reported && !userMic) Text("Android reports microphone activity. Check which app has access in Privacy settings.")
                if (!reported && !userMic && !background) Text("No microphone activity reported.")
                TextButton({ ctx.safeStart(Intent(Settings.ACTION_PRIVACY_SETTINGS), Intent(Settings.ACTION_SETTINGS)) }) {
                    Text("Privacy settings")
                }
            }
        },
        confirmButton = { TextButton({ explain = false }) { Text("Close") } },
        dismissButton = { if (!userMic) TextButton({ explain = false; check() }) { Text("Voice check") } })
}

@Composable
internal fun HomeCheckDialog(close: () -> Unit, open: (String) -> Unit) {
    AlertDialog(onDismissRequest = close, title = { Text("Voice check") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                VoiceCheckControls()
                TextButton({ close(); open("codeword") }) { Text("Family code word") }
                TextButton({ close(); open("deepfake") }) { Text("Caller protection") }
            }
        }, confirmButton = { TextButton(close) { Text("Close") } })
}

@Composable
internal fun HomeVoiceSession() {
    val state by CallAudioService.state.collectAsState()
    val ctx = LocalContext.current
    if (state.active) VoiceMeter(state) { CallAudioService.stop(ctx) }
}

@Composable
internal fun VoiceMeter(state: CallAudioService.LiveState, stop: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    var now by remember { mutableLongStateOf(SystemClock.elapsedRealtime()) }
    LaunchedEffect(state.endsAt) {
        while (now < state.endsAt) {
            delay(250)
            now = SystemClock.elapsedRealtime()
        }
    }
    val seconds = ((state.endsAt - now + 999) / 1000).coerceIn(0L, 60L)
    Surface(shape = RoundedCornerShape(20.dp), color = colors.primaryContainer.copy(alpha = .45f),
        border = BorderStroke(1.dp, colors.primary.copy(alpha = .25f))) {
        Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Outlined.Mic, null, tint = colors.primary)
                Text("Speakerphone check", Modifier.weight(1f), style = MaterialTheme.typography.titleSmall, color = colors.primary)
                if (seconds > 0) Text(raw("$seconds " + tr("seconds left")), style = MaterialTheme.typography.labelMedium)
            }
            Text("Checking for scam signals", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            val input = if (state.levels.any { it > 0.05f }) "Audio input detected" else "Waiting for audio input"
            Canvas(Modifier.fillMaxWidth().height(32.dp).semantics { contentDescription = tr(input) }) {
                val step = size.width / 56
                state.levels.forEachIndexed { i, level ->
                    val x = (56 - state.levels.size + i + .5f) * step
                    val delta = level * (center.y - step / 4)
                    drawLine(colors.primary, Offset(x, center.y - delta), Offset(x, center.y + delta), step / 2, StrokeCap.Round)
                }
            }
            Text(state.message, style = MaterialTheme.typography.bodySmall)
            OutlinedButton(stop, Modifier.fillMaxWidth().heightIn(min = 48.dp),
                colors = ButtonDefaults.outlinedButtonColors(contentColor = colors.error)) {
                Icon(Icons.Outlined.Stop, null)
                Text("Stop voice check")
            }
        }
    }
}
