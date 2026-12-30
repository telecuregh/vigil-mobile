package app.vigil.security.deepfake

import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.media.AudioDeviceInfo
import android.media.AudioManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.SystemClock
import android.speech.RecognitionListener
import android.speech.RecognizerIntent
import android.speech.SpeechRecognizer
import androidx.core.content.ContextCompat
import app.vigil.security.core.*
import app.vigil.security.ml.ScamAnalyzer
import kotlinx.coroutines.flow.MutableStateFlow
import java.util.concurrent.Executors

/**
 * Listens to a call on speakerphone and warns when what is said sounds like a scam. Started by hand for one call, ends with it.
 * The speech is turned into words by the phone itself (on-device recognition only) and dropped when the check ends:
 * no audio and no transcript is saved or sent.
 */
class CallWordsService : Service() {
    private val main = Handler(Looper.getMainLooper())
    private val reader = Executors.newSingleThreadExecutor()
    private lateinit var call: CallWords
    private var ear: SpeechRecognizer? = null
    private var ears: app.vigil.security.voice.neural.Ears? = null
    private var on = false
    private var until = 0L
    private var empty = 0

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (on) return START_NOT_STICKY
        try {
            val n = Notifier.serviceNotification(this, "Vigil is listening for scam talk", "This call only. The words stay on this phone and are not saved.")
            if (Build.VERSION.SDK_INT >= 30) startForeground(ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE) else startForeground(ID, n)
        } catch (_: Exception) {
            ForegroundStart.satisfy(this, ID) { Notifier.serviceNotification(this, "Vigil call check", "Android did not allow microphone access.") }
            end("Android did not allow microphone access."); return START_NOT_STICKY
        }
        on = true
        until = SystemClock.elapsedRealtime() + LIMIT
        call = CallWords { ScamAnalyzer.analyze(applicationContext, it) }
        state.value = State(true, "Listening. Keep the call on speaker.")
        listen()
        return START_NOT_STICKY
    }

    private fun listen() {
        if (!on) return
        if (!onSpeaker(this)) return end("Call check ended.")
        if (SystemClock.elapsedRealtime() > until) return end("Call check ended after 30 minutes.")
        if (app.vigil.security.voice.neural.Ears.supported(this)) return own()
        if (Build.VERSION.SDK_INT < 31 || app.vigil.security.voice.neural.Ears.fits()) return end(NO_SPEECH)
        close()
        runCatching {
            val r = SpeechRecognizer.createOnDeviceSpeechRecognizer(this)
            ear = r
            r.setRecognitionListener(object : RecognitionListener {
                override fun onResults(data: Bundle?) {
                    if (ear !== r) return
                    data?.getStringArrayList(SpeechRecognizer.RESULTS_RECOGNITION)?.firstOrNull()?.takeIf { it.isNotBlank() }?.let { empty = 0; read(it) } ?: run { empty++ }
                    again(80)
                }
                override fun onError(error: Int) {
                    if (ear !== r) return
                    when (error) {
                        SpeechRecognizer.ERROR_INSUFFICIENT_PERMISSIONS -> end("Microphone permission is required.")
                        SpeechRecognizer.ERROR_LANGUAGE_NOT_SUPPORTED, SpeechRecognizer.ERROR_LANGUAGE_UNAVAILABLE -> end(NO_SPEECH)
                        else -> {
                            // Many phones give other apps silence during a call. Saying "all clear" then would be a lie.
                            if (++empty >= 8 && call.heard == 0) state.value = State(true, "Vigil hears nothing. This phone may block other apps from hearing calls, so this call is not being checked.")
                            again(if (error == SpeechRecognizer.ERROR_RECOGNIZER_BUSY) 1200 else 250)
                        }
                    }
                }
                override fun onReadyForSpeech(p: Bundle?) {}
                override fun onPartialResults(p: Bundle?) {}
                override fun onBeginningOfSpeech() {}
                override fun onRmsChanged(v: Float) {}
                override fun onBufferReceived(b: ByteArray?) {}
                override fun onEndOfSpeech() {}
                override fun onEvent(t: Int, p: Bundle?) {}
            })
            r.startListening(Intent(RecognizerIntent.ACTION_RECOGNIZE_SPEECH)
                .putExtra(RecognizerIntent.EXTRA_LANGUAGE_MODEL, RecognizerIntent.LANGUAGE_MODEL_FREE_FORM)
                .putExtra(RecognizerIntent.EXTRA_PREFER_OFFLINE, true))
        }.onFailure { CrashReporter.recordCaught("CallWordsService.listen", it); again(1500) }
    }

    /** One session for the whole call, with Vigil's own ears. */
    private fun own() {
        if (ears == null) {
            val mine = app.vigil.security.voice.neural.Ears(this, object : app.vigil.security.voice.neural.Hearing {
                override fun segment(text: String) { empty = 0; read(text) }
                override fun lost() { ears = null }
            })
            if (mine.start()) ears = mine
        }
        // Many phones give other apps silence during a call. Saying "all clear" then would be a lie.
        if (++empty >= 6 && call.heard == 0) state.value = State(true, "Vigil hears nothing. This phone may block other apps from hearing calls, so this call is not being checked.")
        main.postDelayed({ listen() }, 5_000)
    }

    private fun again(ms: Long) { close(); main.postDelayed({ listen() }, ms) }

    private fun read(said: String) = reader.execute {
        val why = runCatching { call.add(said) }.onFailure { CrashReporter.recordCaught("CallWordsService.read", it) }.getOrNull()
        main.post {
            if (!on) return@post
            if (why == null) { state.value = State(true, "Listening: ${call.heard} words checked, nothing that sounds like a scam so far."); return@post }
            val line = "$why. Hang up. Then call the company or the person on a number you already have."
            val e = EventLog.add(EventKind.CALL, Severity.HIGH, "This call sounds like a scam", line, score = 0.9f, tags = listOf("call-words"))
            app.vigil.security.proof.ProofStore.save(this, e, app.vigil.security.proof.Proofs.plain(app.vigil.security.proof.Place.CALL, listOf(why), app.vigil.security.proof.Sure.STRONG, note = "The words of a call are never kept, so they cannot be shown here."))
            app.vigil.security.guardian.CallStoryWatch.note(this, app.vigil.security.guardian.Sign.SCAM_TALK)
            Notifier.alert(this, "This call sounds like a scam", line, Severity.HIGH, route = app.vigil.security.proof.ProofStore.route(e))
            state.value = State(true, "This call sounds like a scam. $line")
            call.clear()
            until = minOf(until, SystemClock.elapsedRealtime() + 5 * 60_000L)
        }
    }

    private fun close() { ears?.stop(); ears = null; ear?.let { e -> ear = null; runCatching { e.destroy() } } }

    private fun end(why: String) {
        on = false; main.removeCallbacksAndMessages(null); close()
        if (::call.isInitialized) reader.execute { call.clear() }
        state.value = State(false, why)
        stopSelf()
    }

    override fun onDestroy() { if (on) end("Call check stopped."); reader.shutdown(); super.onDestroy() }

    data class State(val active: Boolean = false, val message: String = "")

    companion object {
        private const val ID = app.vigil.security.core.NoticeIds.CALL_WORDS
        private const val LIMIT = 30 * 60_000L
        private const val NO_SPEECH = "This phone has no offline speech recognition for your language, so calls can't be checked by their words."
        val state = MutableStateFlow(State())

        private fun onSpeaker(ctx: Context): Boolean {
            val am = ctx.getSystemService(AudioManager::class.java) ?: return false
            if (am.mode != AudioManager.MODE_IN_CALL && am.mode != AudioManager.MODE_IN_COMMUNICATION) return false
            return if (Build.VERSION.SDK_INT >= 31) am.communicationDevice?.type == AudioDeviceInfo.TYPE_BUILTIN_SPEAKER
            else @Suppress("DEPRECATION") am.isSpeakerphoneOn
        }

        fun start(ctx: Context) {
            if (!app.vigil.security.edition.Edition.FULL) return
            state.value = when {
                !onSpeaker(ctx) -> State(false, "Start a call and switch to speakerphone first.")
                ContextCompat.checkSelfPermission(ctx, android.Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED -> State(false, "Microphone permission is required.")
                !app.vigil.security.voice.neural.Ears.supported(ctx) && (app.vigil.security.voice.neural.Ears.fits() || Build.VERSION.SDK_INT < 31 || !runCatching { SpeechRecognizer.isOnDeviceRecognitionAvailable(ctx) }.getOrDefault(false)) -> State(false, NO_SPEECH)
                CallAudioService.state.value.active -> State(false, "The voice check is using the microphone. Stop it first.")
                else -> { runCatching { ContextCompat.startForegroundService(ctx, Intent(ctx, CallWordsService::class.java)) }.fold({ State(true, "Starting…") }, { State(false, "Android refused the call check.") }) }
            }
        }
        fun stop(ctx: Context) { ctx.stopService(Intent(ctx, CallWordsService::class.java)) }
    }
}
