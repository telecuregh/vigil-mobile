package app.vigil.security.ui.screens

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.raw
import app.vigil.security.license.Licensing
import app.vigil.security.ui.Filament
import app.vigil.security.ui.Pulse
import app.vigil.security.ui.SectionCard
import app.vigil.security.ui.VoiceAura
import app.vigil.security.ui.spoken
import app.vigil.security.ui.toggleRow
import app.vigil.security.voice.AppOpens
import app.vigil.security.voice.Phase
import app.vigil.security.voice.VoicePrefs
import app.vigil.security.voice.VoiceTalk
import kotlinx.coroutines.delay

/** Holds the conversation at the level of the screen, so that scrolling does not end it and leaving the screen does. */
@Composable
internal fun rememberVoiceTalk(): VoiceTalk {
    val ctx = LocalContext.current.applicationContext
    val talk = remember { app.vigil.security.voice.HomeTalk.of(ctx) }
    remember { AppOpens.watch(ctx) }
    // With the microphone notice showing, the talk goes on over other apps and other screens. Otherwise leaving ends it.
    DisposableEffect(talk) { onDispose { app.vigil.security.voice.HomeTalk.left(ctx) } }
    LifecycleEventEffect(Lifecycle.Event.ON_STOP) { app.vigil.security.voice.HomeTalk.left(ctx) }
    LifecycleEventEffect(Lifecycle.Event.ON_START) { app.vigil.security.voice.HomeTalk.back(ctx) }
    val owner = LocalLifecycleOwner.current
    LaunchedEffect(owner, talk) {
        owner.lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            // A link or alert that opens another screen has left home by now, and the greeting waits for the next visit.
            if (AppOpens.asked) {
                AppOpens.asked = false; AppOpens.gate.take(); delay(150)
                talk.start(called = true); app.vigil.security.voice.HomeTalk.begun(ctx)
                return@repeatOnLifecycle
            }
            delay(700)
            if (VoicePrefs.greetOnOpen(ctx) && AppOpens.gate.take()) talk.greetOnOpen()
        }
    }
    return talk
}

/** The orb, which starts and stops the conversation, with its captions and a Stop button. */
@Composable
internal fun HomeVoiceOrb(talk: VoiceTalk, height: Dp) {
    val ctx = LocalContext.current
    val request = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { talk.start(); app.vigil.security.voice.HomeTalk.begun(ctx) }
    val active = talk.phase != Phase.IDLE
    fun tap() {
        if (active) talk.tapOrb()
        // Ask for the microphone only when there is something that would listen.
        else if (Build.VERSION.SDK_INT >= 31 && Licensing.has(Licensing.Feature.AI_ASSISTANT) && ContextCompat.checkSelfPermission(ctx, Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED)
            request.launch(Manifest.permission.RECORD_AUDIO)
        else { talk.start(); app.vigil.security.voice.HomeTalk.begun(ctx) }
    }
    val awake by app.vigil.security.voice.BackgroundListening.running.collectAsState()
    val blocked by app.vigil.security.voice.BackgroundListening.problem.collectAsState()
    val ear by app.vigil.security.voice.BackgroundListening.ear.collectAsState()
    val status = when (talk.phase) {
        // Only when it is true at this moment.
        Phase.IDLE -> if (awake && blocked.isEmpty() && ear == app.vigil.security.voice.EarState.HEARS) "Say \"Hey ShieldLark\" or tap the orb" else "Tap the orb to talk"
        Phase.SPEAKING -> if (VoicePrefs.talkOver(ctx)) "Just talk to interrupt" else "Tap the orb to interrupt"
        Phase.LISTENING -> "Listening"
        Phase.THINKING -> "Thinking"
    }
    Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Box(Modifier.fillMaxWidth().height(height)
            .clickable(role = Role.Button) { tap() }
            .spoken(when (talk.phase) {
                Phase.IDLE -> "Talk to ShieldLark"
                Phase.LISTENING -> "I am done talking"
                else -> "Interrupt and talk"
            })) {
            val pulse = when (talk.phase) {
                Phase.IDLE -> Pulse.Idle
                Phase.SPEAKING -> Pulse.Speaking
                Phase.LISTENING -> Pulse.Listening
                Phase.THINKING -> Pulse.Thinking
            }
            VoiceAura(Modifier.fillMaxSize(), pulse)
            Filament(Modifier.fillMaxSize(), pulse)
        }
        Text(status, style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.primary)
        // Read out by a screen reader only while the microphone and Vigil's own voice are off, or they would talk over each other.
        val captions = if (active) Modifier else Modifier.semantics { liveRegion = LiveRegionMode.Polite }
        Column(captions.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            // What the person said stays small; Vigil's words are the large ones, as in a talk rather than a log.
            if (talk.heard.isNotEmpty()) Text(raw(talk.heard), Modifier.fillMaxWidth(), style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
            if (talk.said.isNotEmpty()) Text(raw(talk.said), Modifier.fillMaxWidth(), style = MaterialTheme.typography.titleLarge, textAlign = TextAlign.Center)
            if (talk.written.isNotEmpty()) Text(raw(talk.written), style = MaterialTheme.typography.bodyMedium)
            talk.pending?.let { action ->
                // The answer above shows the app, the recipient and the text; this button is the person's own go-ahead.
                Button({ talk.stop(); talk.tapped(action)?.let { android.widget.Toast.makeText(ctx, app.vigil.security.i18n.tr(it), android.widget.Toast.LENGTH_LONG).show() } }) { Text(raw(action.label)) }
            }
            val why by app.vigil.security.voice.BackgroundListening.problem.collectAsState()
            if (active && why.isNotEmpty()) Text("This talk will end when you leave ShieldLark.", style = MaterialTheme.typography.bodySmall)
            if (active && why.isNotEmpty()) Text(why, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (!active && app.vigil.security.edition.Edition.FULL) WakeStatus()
            if (talk.notice.isNotEmpty()) Text(talk.notice, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        // A spoken request can start a task: its progress and its buttons are here too.
        val session = remember { app.vigil.security.voice.HomeTalk.session(ctx) }
        app.vigil.security.agent.AgentCard(canRun = !session.busy) { session.send(it) }
        if (active) Button(onClick = { talk.stop() }) { Text("Stop") }
    }
}

/** Settings: whether Vigil greets when opened, and what it calls the person. */
@Composable
internal fun VoiceGreetingSettings() {
    val ctx = LocalContext.current.applicationContext
    var on by remember { mutableStateOf(VoicePrefs.greetOnOpen(ctx)) }
    var name by remember { mutableStateOf(VoicePrefs.name(ctx)) }
    SectionCard("Voice greeting") {
        Row(Modifier.fillMaxWidth().toggleRow(on) { on = it; VoicePrefs.setGreetOnOpen(ctx, it) }, verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("Greet me when I open ShieldLark")
                Text("Says one short greeting, once each time you open the app. Stays quiet on silent, vibrate, Do Not Disturb and during calls. Then it listens for ten seconds for your answer, if the microphone is allowed.",
                    style = MaterialTheme.typography.bodySmall)
            }
            Switch(checked = on, onCheckedChange = null)
        }
        OutlinedTextField(name, { name = it.replace('\n', ' ').take(30); VoicePrefs.setName(ctx, name) }, Modifier.fillMaxWidth(),
            label = { Text("First name (optional)") }, singleLine = true)
        Text("Your name stays on this phone.", style = MaterialTheme.typography.bodySmall)
    }
}

/** Settings: Vigil's own notification sounds. */
@Composable
internal fun VigilSounds() {
    val ctx = LocalContext.current.applicationContext
    var open by remember { mutableStateOf(app.vigil.security.core.Quiet.whileOpen(ctx)) }
    var always by remember { mutableStateOf(app.vigil.security.core.Quiet.always(ctx)) }
    SectionCard("Sounds") {
        Row(Modifier.fillMaxWidth().toggleRow(open) { open = it; app.vigil.security.core.Quiet.setWhileOpen(ctx, it) }, verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("No notification sounds while ShieldLark is open")
                Text("The notices still appear.", style = MaterialTheme.typography.bodySmall)
            }
            Switch(checked = open, onCheckedChange = null)
        }
        Row(Modifier.fillMaxWidth().toggleRow(always) { always = it; app.vigil.security.core.Quiet.setAlways(ctx, it) }, verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("No notification sounds at all")
                Text("Scam warnings are silent too, so you may see them late. Emergencies still ring.", style = MaterialTheme.typography.bodySmall)
            }
            Switch(checked = always, onCheckedChange = null)
        }
    }
}
