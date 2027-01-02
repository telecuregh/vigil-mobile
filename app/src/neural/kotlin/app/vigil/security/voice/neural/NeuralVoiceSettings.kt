package app.vigil.security.voice.neural

import android.media.AudioAttributes
import android.media.AudioFocusRequest
import android.media.AudioManager
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.tr
import app.vigil.security.ui.SectionCard
import app.vigil.security.ui.choiceRow
import app.vigil.security.ui.toggleRow
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

/** Settings: getting the natural voice, choosing one, its speed, and how fast this phone makes it. */
@Composable
fun NeuralVoiceSettings() {
    val ctx = LocalContext.current.applicationContext
    val state by NeuralVoice.state.collectAsState()
    var on by remember { mutableStateOf(NeuralVoice.on(ctx)) }
    var speed by remember { mutableFloatStateOf(NeuralVoice.speed(ctx)) }
    var chosen by remember { mutableStateOf(NeuralVoice.voice(ctx)) }
    var use by remember { mutableStateOf<VoiceRules.Use?>(null) }
    var rtf by remember { mutableFloatStateOf(0f) }
    var note by remember { mutableStateOf("") }
    LaunchedEffect(Unit) { withContext(Dispatchers.IO) { NeuralVoice.refresh(ctx) } }
    LaunchedEffect(state, on) {
        delay(100)
        withContext(Dispatchers.IO) { use = NeuralVoice.use(ctx); rtf = NeuralVoice.measured(ctx) }
    }
    val audio = remember { ctx.getSystemService(AudioManager::class.java) }
    val attributes = remember { AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_ASSISTANT).setContentType(AudioAttributes.CONTENT_TYPE_SPEECH).build() }
    val focus = remember { AudioFocusRequest.Builder(AudioManager.AUDIOFOCUS_GAIN_TRANSIENT).setAudioAttributes(attributes).setOnAudioFocusChangeListener { if (it < 0) NeuralVoice.stop() }.build() }
    fun quiet() { NeuralVoice.stop(); audio.abandonAudioFocusRequest(focus) }
    DisposableEffect(Unit) { onDispose { quiet() } }
    LifecycleEventEffect(Lifecycle.Event.ON_STOP) { quiet() }

    SectionCard("Natural voice") {
        Text("A more human voice that runs on this phone, in US English and Spanish. What ShieldLark says is not sent anywhere. Without it, ShieldLark uses the phone's own voice.",
            style = MaterialTheme.typography.bodySmall)
        when (val s = state) {
            NeuralVoice.State.Unsupported -> Text("This phone does not have enough memory for the natural voice.")
            NeuralVoice.State.NotInstalled, is NeuralVoice.State.Failed -> {
                if (s is NeuralVoice.State.Failed) Text(s.why, color = MaterialTheme.colorScheme.error)
                if (NeuralVoice.installed(ctx)) Button({ NeuralVoice.test(ctx) }) { Text("Test again") }
                else {
                    Text("Download about 350 MB from GitHub. It takes about 360 MB of storage, and 1.2 GB must be free while it is set up.", style = MaterialTheme.typography.bodySmall)
                    Button({ NeuralVoice.download(ctx) }) { Text("Download on Wi-Fi") }
                    TextButton({ NeuralVoice.download(ctx, mobileData = true) }) { Text("Download now, mobile data allowed") }
                }
            }
            is NeuralVoice.State.Waiting -> {
                Text(if (s.wifi) "Waiting for Wi-Fi. ${s.pct}% downloaded." else "Paused. ${s.pct}% downloaded.")
                TextButton({ NeuralVoice.download(ctx, mobileData = true) }) { Text("Download now, mobile data allowed") }
                TextButton({ NeuralVoice.cancel(ctx) }) { Text("Cancel") }
            }
            is NeuralVoice.State.Downloading -> {
                Text("Downloading the voice: ${s.pct}%")
                LinearProgressIndicator(progress = { s.pct / 100f }, Modifier.fillMaxWidth())
                TextButton({ NeuralVoice.cancel(ctx) }) { Text("Cancel") }
            }
            NeuralVoice.State.Unpacking -> { Text("Unpacking the voice. This takes a few minutes."); LinearProgressIndicator(Modifier.fillMaxWidth()); TextButton({ NeuralVoice.cancel(ctx) }) { Text("Cancel") } }
            NeuralVoice.State.Testing -> { Text("Testing how fast this phone is."); LinearProgressIndicator(Modifier.fillMaxWidth()) }
            NeuralVoice.State.Ready -> Unit
        }
        if (NeuralVoice.installed(ctx)) {
            Row(Modifier.fillMaxWidth().toggleRow(on) { on = it; NeuralVoice.setOn(ctx, it) }, verticalAlignment = Alignment.CenterVertically) {
                Text("Use the natural voice", Modifier.weight(1f))
                Switch(checked = on, onCheckedChange = null)
            }
            val voices = KokoroVoices.of(NeuralVoice.language())
            if (voices.isEmpty()) Text("The natural voice does not speak your language. The phone's own voice is used.")
            voices.forEach { voice ->
                Row(Modifier.fillMaxWidth().choiceRow(chosen == voice, true) { chosen = voice; NeuralVoice.setVoice(ctx, voice) }, verticalAlignment = Alignment.CenterVertically) {
                    RadioButton(selected = chosen == voice, onClick = null)
                    Text(voice.label, Modifier.padding(start = 8.dp))
                }
            }
            if (voices.isNotEmpty()) {
                Text("Speed: ${"%.1f".format(speed)}×")
                Slider(speed, { speed = it }, valueRange = VoiceRules.MIN_SPEED..VoiceRules.MAX_SPEED, steps = 4, onValueChangeFinished = { NeuralVoice.setSpeed(ctx, speed) })
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button({
                        note = ""
                        if (audio.requestAudioFocus(focus) != AudioManager.AUDIOFOCUS_REQUEST_GRANTED) return@Button
                        val said = NeuralVoice.speak(ctx, tr("Hello. This is how I will sound when I read my answers to you."), attributes,
                            done = { audio.abandonAudioFocusRequest(focus) }, failed = { audio.abandonAudioFocusRequest(focus) }, preview = true)
                        if (!said) { audio.abandonAudioFocusRequest(focus); note = "The voice cannot play right now." }
                    }) { Text("Preview") }
                    TextButton({ quiet() }) { Text("Stop") }
                    TextButton({ NeuralVoice.test(ctx) }, enabled = state != NeuralVoice.State.Testing) { Text("Test speed") }
                }
            }
            if (note.isNotEmpty()) Text(note, style = MaterialTheme.typography.bodySmall)
            if (rtf > 0f) Text("Speed test: ${"%.2f".format(rtf)} seconds of work for each second of speech.", style = MaterialTheme.typography.bodySmall)
            when (use) {
                VoiceRules.Use.SLOW -> Text("This phone is too slow for it, so the phone's own voice is used.")
                VoiceRules.Use.MEMORY -> Text("Free memory is low right now, so the phone's own voice is used.")
                VoiceRules.Use.HEAT -> Text("The phone is hot, so the phone's own voice is used.")
                VoiceRules.Use.BROKEN -> Text("The voice did not start properly last time, so the phone's own voice is used. Tap Test speed to try it again.")
                VoiceRules.Use.UNTESTED -> Text("Not tested yet with this version. Tap Test speed.")
                else -> Unit
            }
            TextButton({ NeuralVoice.remove(ctx) }) { Text("Remove the voice") }
        }
        Text("Voice model Kokoro 82M and engine sherpa-onnx (Apache 2.0), with ONNX Runtime (MIT).", style = MaterialTheme.typography.bodySmall)
    }
}
