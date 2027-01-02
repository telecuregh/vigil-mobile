package app.vigil.security.voice.neural

import android.content.Context
import android.media.AudioAttributes
import androidx.compose.runtime.Composable

/** The Google Play edition has no natural voice and none of its libraries: the phone's own voice reads everything. */
object NeuralVoice {
    fun speak(context: Context, text: String, attributes: AudioAttributes, done: () -> Unit, failed: (String) -> Unit): Boolean = false
    fun speak(context: Context, feed: app.vigil.security.voice.SpeechFeed, attributes: AudioAttributes, done: () -> Unit, failed: (String) -> Unit): Boolean = false
    fun stop() {}
    fun installed(ctx: Context) = false
    fun on(ctx: Context) = false
    fun setOn(ctx: Context, on: Boolean) {}
    val saidSoFar = ""
    var ducked = false
}

@Composable
fun NeuralVoiceSettings() {}

/** This edition has no wake word and no ears of its own. */
internal class Handed(val sure: Boolean, val confirmed: Boolean = false) { fun drop() {} }

internal class WakeEar(ctx: Context, onCalled: (Handed?) -> Unit, onLost: () -> Unit, onMuted: (Boolean) -> Unit = {}) {
    val lastFrame = 0L
    val zeroSince = 0L
    val session = 0
    fun start() = false
    fun stop(keep: Boolean = false) {}
    companion object { fun supported(ctx: Context) = false }
}

internal object Passing { fun drop() {} }

internal interface Hearing {
    fun partial(text: String) {}
    fun segment(text: String)
    fun began() {}
    fun ended() {}
    fun over(maybe: Boolean) {}
    fun surely() {}
    fun level(value: Float) {}
    fun other(text: String) {}
    fun ready() {}
    fun lost() {}
}

internal class Ears(ctx: Context, to: Hearing) {
    enum class Mode { LISTEN, OVER, DEAF }
    var mode = Mode.LISTEN
    val session = 0
    fun start() = false
    fun start(handed: Handed) = false
    fun fresh() {}
    fun stop(keep: Boolean = false) {}
    companion object { fun words(ctx: Context, x: FloatArray): String? = null; fun supported(ctx: Context) = false; fun fits() = false; fun again(ctx: Context) {}; fun warm(ctx: Context) {} }
}

internal object WakeTraining {
    class Result(val heard: Int, val before: Int, val of: Int)
    fun available(ctx: Context) = false
    fun trained(ctx: Context) = false
    fun forget(ctx: Context) {}
    fun learn(ctx: Context, clips: List<FloatArray>) = Result(0, 0, clips.size)
}

/** Following one voice needs the models this edition does not have. */
internal object OwnVoice {
    sealed class State { object Unsupported : State(); object Absent : State(); object Ready : State(); data class Getting(val pct: Int, val waiting: Boolean) : State(); data class Failed(val why: String) : State() }
    val state = kotlinx.coroutines.flow.MutableStateFlow<State>(State.Unsupported)
    fun fits(ctx: Context) = false
    fun known(ctx: Context) = false
    fun on(ctx: Context) = false
    fun setOn(ctx: Context, on: Boolean) {}
    fun slow(ctx: Context) = false
    fun active(ctx: Context) = false
    fun refresh(ctx: Context) {}
    fun forget(ctx: Context, all: Boolean = false) {}
    fun learn(ctx: Context, read: FloatArray) = false
    fun download(ctx: Context, mobileData: Boolean) {}
}
