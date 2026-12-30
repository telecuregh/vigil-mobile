package app.vigil.security.ui.screens

import app.vigil.security.i18n.tr
import android.Manifest
import android.content.Intent
import android.media.AudioAttributes
import app.vigil.security.voice.neural.NeuralVoice
import android.os.Build
import android.os.Bundle
import android.speech.*
import android.speech.tts.TextToSpeech
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Mic
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.VolumeUp
import androidx.compose.material3.*
import app.vigil.security.i18n.Icon
import androidx.compose.runtime.*
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.Lifecycle
import java.util.Locale
import android.os.SystemClock
import app.vigil.security.voice.Dictation
import app.vigil.security.voice.VoiceTalk
import app.vigil.security.voice.VoicePrefs
import kotlinx.coroutines.delay

@Composable
internal fun Dictate(enabled: Boolean, preview: (String?) -> Unit, cancelRequest: Int, result: (String) -> Unit, error: (String) -> Unit) {
    val ctx = LocalContext.current
    val onText by rememberUpdatedState(result)
    val report by rememberUpdatedState(error)
    var recognizer by remember { mutableStateOf<SpeechRecognizer?>(null) }
    var ears by remember { mutableStateOf<app.vigil.security.voice.neural.Ears?>(null) }
    val show by rememberUpdatedState(preview)
    var draft by remember { mutableStateOf<Dictation?>(null) }
    var owner by remember { mutableStateOf<(() -> Unit)?>(null) }
    var finishing by remember { mutableStateOf(false) }
    fun stop() {
        draft = null
        finishing = false
        show(null)
        ears?.stop(); ears = null
        val current = recognizer
        recognizer = null
        current?.destroy()
        owner?.let { VoiceTalk.releaseDictation(it) }
        owner = null
    }
    fun finish() {
        val words = draft?.confirmed.orEmpty()
        stop()
        if (words.isNotBlank()) onText(words) else report("I couldn't make out the words. Try again.")
    }
    LaunchedEffect(enabled, cancelRequest) { if (!enabled || owner != null) stop() }
    LaunchedEffect(draft) {
        val session = draft ?: return@LaunchedEffect
        while (draft === session) {
            delay(100)
            if (draft === session && session.finished(SystemClock.elapsedRealtime())) { finish(); break }
        }
    }
    LaunchedEffect(finishing) {
        if (finishing) {
            delay(3000)
            if (finishing) finish()
        }
    }
    LifecycleEventEffect(Lifecycle.Event.ON_STOP) { stop() }
    DisposableEffect(Unit) { onDispose { stop() } }
    val request = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (!granted) { report("Microphone access is off. You can still type."); return@rememberLauncherForActivityResult }
        if (!enabled || owner != null) return@rememberLauncherForActivityResult
        val cancel: () -> Unit = { stop() }
        if (!VoiceTalk.claimDictation(cancel)) { report("Finish the live conversation first."); return@rememberLauncherForActivityResult }
        owner = cancel
        show("")
        if (app.vigil.security.voice.neural.Ears.supported(ctx)) {
            val buffer = Dictation(SystemClock.elapsedRealtime(), VoicePrefs.pauseMs(ctx))
            draft = buffer
            val mine = app.vigil.security.voice.neural.Ears(ctx.applicationContext, object : app.vigil.security.voice.neural.Hearing {
                override fun began() { buffer.voice(true, SystemClock.elapsedRealtime()) }
                override fun ended() { buffer.voice(false, SystemClock.elapsedRealtime()) }
                override fun partial(text: String) {
                    buffer.partial(text, SystemClock.elapsedRealtime())
                    show(buffer.caption)
                }
                override fun segment(text: String) {
                    buffer.segment(text, SystemClock.elapsedRealtime())
                    show(buffer.caption)
                    if (finishing) finish()
                }
                override fun other(text: String) { segment("") }
                override fun lost() { stop(); report("The microphone stopped. Try again.") }
            })
            if (mine.start()) ears = mine else { stop(); report("Another app is using the microphone. Try again when it has finished.") }
        }
        else if (app.vigil.security.voice.neural.Ears.fits()) { stop(); report(app.vigil.security.voice.BackgroundListening.EARS_FAILED) }
        else if (Build.VERSION.SDK_INT < 31 || !SpeechRecognizer.isOnDeviceRecognitionAvailable(ctx))
            { stop(); report("On-device dictation is unavailable. You can still type.") }
        else runCatching {
            val mic = SpeechRecognizer.createOnDeviceSpeechRecognizer(ctx)
            recognizer = mic
            mic.setRecognitionListener(object : RecognitionListener {
                override fun onResults(data: Bundle?) {
                    if (recognizer !== mic) return
                    stop()
                    val text = data?.getStringArrayList(SpeechRecognizer.RESULTS_RECOGNITION)?.firstOrNull()
                    if (!text.isNullOrBlank()) onText(text) else report("No speech recognized.")
                }
                override fun onError(code: Int) {
                    if (recognizer !== mic) return
                    stop()
                    // Use the captured callback rather than the listener's onError overload.
                    report("Could not transcribe locally. Check the installed speech language and try again.")
                }
                override fun onReadyForSpeech(params: Bundle?) {}
                override fun onBeginningOfSpeech() {}
                override fun onRmsChanged(rmsdB: Float) {}
                override fun onBufferReceived(buffer: ByteArray?) {}
                override fun onEndOfSpeech() {}
                override fun onPartialResults(partialResults: Bundle?) {
                    if (recognizer === mic) show(partialResults?.getStringArrayList(SpeechRecognizer.RESULTS_RECOGNITION)?.firstOrNull().orEmpty())
                }
                override fun onEvent(eventType: Int, params: Bundle?) {}
            })
            mic.startListening(Intent(RecognizerIntent.ACTION_RECOGNIZE_SPEECH)
                .putExtra(RecognizerIntent.EXTRA_LANGUAGE_MODEL, RecognizerIntent.LANGUAGE_MODEL_FREE_FORM)
                .putExtra(RecognizerIntent.EXTRA_LANGUAGE, app.vigil.security.i18n.I18n.locale().toLanguageTag())
                .putExtra(RecognizerIntent.EXTRA_PARTIAL_RESULTS, true)
                .putExtra(RecognizerIntent.EXTRA_PREFER_OFFLINE, true))
        }.onFailure { stop(); report("Could not start local dictation.") }
    }
    IconButton(onClick = {
        if (recognizer != null) { finishing = true; recognizer?.stopListening() }
        else if (ears != null) {
            finishing = true
            if (draft?.readyToFinish() == true) finish()
        }
        else if (app.vigil.security.voice.neural.Ears.supported(ctx)) request.launch(Manifest.permission.RECORD_AUDIO)
        else if (app.vigil.security.voice.neural.Ears.fits()) { stop(); report(app.vigil.security.voice.BackgroundListening.EARS_FAILED) }
        else if (Build.VERSION.SDK_INT < 31 || !SpeechRecognizer.isOnDeviceRecognitionAvailable(ctx))
            report("On-device dictation is unavailable on this phone.")
        else request.launch(Manifest.permission.RECORD_AUDIO)
    }, enabled = enabled && !finishing) {
        if (recognizer == null && ears == null) Icon(Icons.Default.Mic, "Dictate locally")
        else Icon(Icons.Default.Stop, "Finish dictation", tint = MaterialTheme.colorScheme.error)
    }
}

@Composable
internal fun rememberReadAloud(error: (String) -> Unit): (String) -> Unit {
    val ctx = LocalContext.current
    var engine by remember { mutableStateOf<TextToSpeech?>(null) }
    var generation by remember { mutableIntStateOf(0) }
    fun stop() {
        generation++
        NeuralVoice.stop()
        engine?.stop()
        engine?.shutdown()
        engine = null
    }
    DisposableEffect(Unit) { onDispose { stop() } }
    LifecycleEventEffect(Lifecycle.Event.ON_STOP) { stop() }
    /** The phone's own voice. */
    fun system(spoken: String) {
        val id = generation
        engine = TextToSpeech(ctx.applicationContext) { status ->
            android.os.Handler(android.os.Looper.getMainLooper()).post {
                if (id != generation) return@post
                val tts = engine ?: return@post
                val ok = runCatching {
                    val voice = tts.voices.orEmpty().firstOrNull {
                        !it.isNetworkConnectionRequired && it.locale.language == (if (app.vigil.security.i18n.I18n.code() == "en") Locale.getDefault().language else app.vigil.security.i18n.I18n.code()) &&
                            android.speech.tts.TextToSpeech.Engine.KEY_FEATURE_NOT_INSTALLED !in it.features.orEmpty()
                    }
                    status == TextToSpeech.SUCCESS && voice != null && tts.setVoice(voice) == TextToSpeech.SUCCESS &&
                        spoken.chunked(TextToSpeech.getMaxSpeechInputLength() - 1).all {
                            tts.speak(it, TextToSpeech.QUEUE_ADD, null, java.util.UUID.randomUUID().toString()) == TextToSpeech.SUCCESS
                        }
                }.getOrDefault(false)
                if (!ok) { stop(); error("Install an offline voice for your language to read replies aloud.") }
            }
        }
    }
    return read@{ text ->
        stop()
        if (text.isBlank()) return@read
        val spoken = tr(text)
        val id = generation
        val attributes = AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_ASSISTANT).setContentType(AudioAttributes.CONTENT_TYPE_SPEECH).build()
        val natural = NeuralVoice.speak(ctx, spoken, attributes, done = {},
            failed = { rest -> android.os.Handler(android.os.Looper.getMainLooper()).post { if (id == generation) system(rest) } })
        if (!natural) system(spoken)
    }
}
