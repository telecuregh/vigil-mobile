package app.vigil.security.ui.screens

import android.Manifest
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.raw
import app.vigil.security.ui.EventNav
import app.vigil.security.ui.Filament
import app.vigil.security.ui.Pulse
import app.vigil.security.voice.*
import app.vigil.security.voice.neural.OwnVoice

/** Foreground only. Reuse chat history and action confirmations without submitting the typed draft. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun LiveConversation(session: AssistantSession, close: () -> Unit) {
    val ctx = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    val talk = remember(session) { VoiceTalk(ctx, session, scope) }
    var note by remember { mutableStateOf("") }
    val active = talk.phase != Phase.IDLE
    fun end() {
        if (talk.phase != Phase.IDLE) talk.stop()
        close()
    }
    DisposableEffect(talk) { onDispose { if (talk.phase != Phase.IDLE) talk.stop() } }
    LifecycleEventEffect(Lifecycle.Event.ON_STOP) { end() }
    fun begin() {
        note = ""
        if (session.busy || VoiceTalk.screenBusy) {
            note = "Finish the current conversation or recording first."
            return
        }
        talk.start(fromChat = true)
    }
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        if (it) begin() else note = "Microphone access is off. You can still type."
    }
    val phase = when (talk.phase) {
        Phase.IDLE -> "Talk to ShieldLark"
        Phase.LISTENING -> "Listening"
        Phase.THINKING -> "Thinking"
        Phase.SPEAKING -> "Speaking"
    }
    ModalBottomSheet(onDismissRequest = { end() }, sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)) {
        Column(Modifier.fillMaxWidth().navigationBarsPadding().padding(horizontal = 20.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(phase, style = MaterialTheme.typography.headlineSmall)
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (active) {
                    Button({ end() }, Modifier.weight(1f)) { Text("End talk") }
                    OutlinedButton({ talk.tapOrb() }, Modifier.weight(1f),
                        enabled = talk.phase != Phase.LISTENING || talk.heard.isNotBlank()) {
                        Text(if (talk.phase == Phase.LISTENING) "Done speaking" else "Interrupt")
                    }
                } else {
                    Button({
                        if (ContextCompat.checkSelfPermission(ctx, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED) begin()
                        else permission.launch(Manifest.permission.RECORD_AUDIO)
                    }, Modifier.weight(1f), enabled = !session.busy) { Text("Start listening") }
                    TextButton({ end() }) { Text("Back to chat") }
                }
            }
            if (note.isNotEmpty() || talk.notice.isNotEmpty()) Text(note.ifEmpty { talk.notice }, color = MaterialTheme.colorScheme.error)
            Column(Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Filament(Modifier.fillMaxWidth().height(96.dp), when (talk.phase) {
                    Phase.IDLE -> Pulse.Idle
                    Phase.LISTENING -> Pulse.Listening
                    Phase.THINKING -> Pulse.Thinking
                    Phase.SPEAKING -> Pulse.Speaking
                })
                if (talk.heard.isNotBlank()) {
                    Text("You", style = MaterialTheme.typography.labelLarge)
                    Text(raw(talk.heard))
                }
                if (talk.said.isNotBlank() || talk.written.isNotBlank()) {
                    Text("ShieldLark", style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.primary)
                    Text(raw(talk.written.ifBlank { talk.said }))
                }
                if (!active) {
                    Text(if (app.vigil.security.voice.VoicePrefs.continuous(ctx))
                        "ShieldLark listens again after each answer. Tap End talk to stop."
                    else "Tap Start listening for each question. ShieldLark stops listening after your turn.")
                    Text("Try “Check my phone and tell me what to fix first.”", style = MaterialTheme.typography.bodyMedium)
                    Text("Voice turns appear in this chat. Your unsent draft stays separate. Leaving this screen ends the talk.", style = MaterialTheme.typography.bodySmall)
                    if (OwnVoice.fits(ctx)) {
                        if (OwnVoice.active(ctx)) Text("Listen only to me is on.")
                        else TextButton({ end(); EventNav.request.value = "train" }) { Text("Teach ShieldLark my voice") }
                    }
                }
                if (talk.pending != null) TextButton({ end() }) { Text("Review request in chat") }
            }
        }
    }
}
