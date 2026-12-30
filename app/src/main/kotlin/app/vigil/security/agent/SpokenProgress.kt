package app.vigil.security.agent

import android.content.Context
import android.speech.tts.TextToSpeech
import app.vigil.security.core.CrashReporter
import app.vigil.security.i18n.I18n
import java.util.Locale

/**
 * Says how a screen task is going, with the phone's own voice, while the person is looking at another app. Only Vigil's
 * fixed sentences come here (already translated), never words from a screen, and only voices that work offline are used.
 */
internal object SpokenProgress {
    private var tts: TextToSpeech? = null
    private var ready = false
    private var pending: String? = null

    @Synchronized fun say(ctx: Context, line: String) {
        val engine = tts
        if (engine != null) { if (ready) speak(engine, line) else pending = line; return }
        pending = line
        runCatching {
            tts = TextToSpeech(ctx.applicationContext) { status -> started(status) }
        }.onFailure { CrashReporter.recordCaught("SpokenProgress", it) }
    }

    @Synchronized private fun started(status: Int) {
        val engine = tts ?: return
        if (status != TextToSpeech.SUCCESS) return
        runCatching {
            val locale = if (I18n.code() == "es") Locale("es", "US") else Locale.US
            engine.language = locale
            // A network voice would send the words away to be spoken.
            engine.voices?.firstOrNull { it.locale.language == locale.language && it.locale.country == locale.country && !it.isNetworkConnectionRequired }
                ?.let { engine.voice = it }
            ready = true
            pending?.let { speak(engine, it) }
            pending = null
        }.onFailure { CrashReporter.recordCaught("SpokenProgress", it) }
    }

    private fun speak(engine: TextToSpeech, line: String) {
        if (engine.voice?.isNetworkConnectionRequired == true) return
        runCatching { engine.speak(line, TextToSpeech.QUEUE_FLUSH, null, "vigil-task") }
    }

    @Synchronized fun stop() {
        pending = null
        ready = false
        runCatching { tts?.stop(); tts?.shutdown() }
        tts = null
    }
}
