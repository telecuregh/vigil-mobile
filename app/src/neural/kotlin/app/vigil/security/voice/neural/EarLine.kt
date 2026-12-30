package app.vigil.security.voice.neural

import app.vigil.security.voice.EchoCancel
import app.vigil.security.voice.EchoCancel.Companion.BLOCK
import app.vigil.security.voice.Loudness
import app.vigil.security.voice.OverTalk
import app.vigil.security.voice.PlayedSound
import app.vigil.security.voice.SpeechGate
import com.k2fsa.sherpa.onnx.OnlineRecognizer

/** What happens to each block of sound on its way to words. No microphone here, so it can be run on recordings. Not thread safe. */
internal class EarLine(private val model: OnlineRecognizer, private val cancel: EchoCancel, private val over: OverTalk, private val to: Hearing, private val tell: (() -> Unit) -> Unit,
                       /** Only one person is listened to; everybody else is taken out. */ private var own: OwnEar? = null) {
    private var stream = model.createStream("")
    private val near = Loudness()
    // OwnEar already runs speaker separation. Leave that model's input unchanged.
    private val room = app.vigil.security.voice.RoomFilter()
    private val dither = kotlin.random.Random(0)
    private val gate = SpeechGate()
    private val clean = FloatArray(BLOCK); private val ref = FloatArray(BLOCK); private val rest = FloatArray(BLOCK); private val echo = FloatArray(BLOCK)
    private val late = ArrayDeque<FloatArray>()
    private var pass = 0
    private var was = Ears.Mode.LISTEN
    private var text = ""
    private var said = false
    private val boundary = app.vigil.security.voice.SpeechBoundary()
    private var sinceWord = 0
    private var fed = 0
    private var talking = false
    private var maybe = 0
    private var since = 0
    private var hits = 0
    private var blocks = 0L
    private var refQuiet = EchoCancel.PARTS

    private fun work() { while (model.isReady(stream)) model.decode(stream) }
    private fun feed(x: FloatArray) {
        val o = own
        if (o == null) {
            // Some phones mute the input between words. Avoid long runs of identical
            // zero-energy frames in the recognizer with half a PCM16 step of dither.
            // Speech detection, echo rejection and speaker matching use the original signal.
            for (i in x.indices) x[i] += (dither.nextFloat() - .5f) / 32768f
            room.process(x)
            near.raise(x)
            stream.acceptWaveform(x, RATE)
            fed += x.size
            work()
        }
        else o.push(x) { y -> stream.acceptWaveform(y, RATE); fed += y.size; work(); clear = y }
    }
    /** The last block after everybody else was taken out. */
    private var clear = FloatArray(BLOCK)
    /** What was said, or with [own] what the person said. */
    private fun said(): String { val r = model.getResult(stream); return own?.turn?.words(r.tokens, r.timestamps) ?: tidy(r.text) }
    /** Goes on without the filter: this phone cannot keep up with it. */
    fun alone() { own?.close(); own = null; restart() }
    val load get() = own?.load ?: 0f
    fun restart() { room.reset(); boundary.reset(); own?.restart(); runCatching { stream.release() }; stream = model.createStream(""); text = ""; said = false; sinceWord = 0; fed = 0 }
    fun before(b: FloatArray) { for (i in 0..b.size - BLOCK step BLOCK) feed(b.copyOfRange(i, i + BLOCK)) }
    fun close() { room.reset(); own?.close(); own = null; clean.fill(0f); rest.fill(0f); late.forEach { it.fill(0f) }; runCatching { stream.release() } }

    private fun finish() {
        // The model gives the last word only when something follows it.
        stream.acceptWaveform(FloatArray(TAIL), RATE); work()
        own?.settle()
        val all = if (own?.turn?.somebodyElse == true) "" else said()
        val other = if (all.isEmpty() && own != null) tidy(model.getResult(stream).text) else ""
        restart()
        if (all.isNotEmpty()) tell { to.segment(all) } else if (other.isNotEmpty()) tell { to.other(other) }
    }

    /** One block from the microphone, recorded from [nano] on. */
    fun block(mic: FloatArray, nano: Long, mode: Ears.Mode) {
        blocks++
        if (mode != was) {
            // What was still waiting when Vigil stopped talking is the beginning of what the person says.
            if (was == Ears.Mode.OVER && mode == Ears.Mode.LISTEN) while (late.isNotEmpty()) { val x = late.removeFirst(); if (pass > 0) pass-- else x.fill(0f); feed(x) }
            late.clear(); pass = 0; maybe = 0
            if (mode == Ears.Mode.OVER) over.next()
            if (mode == Ears.Mode.DEAF) restart()
            was = mode
        }
        refQuiet = if (PlayedSound.at(nano, ref)) 0 else refQuiet + 1
        if (refQuiet < EchoCancel.PARTS) {
            for (i in 0 until BLOCK) clean[i] = mic[i] * EchoCancel.SCALE
            cancel.block(clean, ref, rest, echo)
            for (i in 0 until BLOCK) { rest[i] /= EchoCancel.SCALE; echo[i] /= EchoCancel.SCALE }
        } else { mic.copyInto(rest); echo.fill(0f) }

        // Not listening, but still learning how Vigil's voice travels from the speaker to the microphone.
        if (mode == Ears.Mode.DEAF) return
        if (mode == Ears.Mode.OVER) {
            val someone = over.block(rest, echo)
            // Only what is not Vigil goes on to be understood, with a little before and after so words stay whole.
            late.addLast(rest.copyOf())
            if (over.voice) pass = LATE + AFTER
            if (late.size > LATE) { val x = late.removeFirst(); if (pass > 0) pass-- else x.fill(0f); feed(x) }
            // A television is loud too: only the person makes Vigil lower its voice. Their words, not the noise, stop it.
            if (someone && maybe == 0 && (own == null || own?.turn?.loud == true)) { maybe = 1; since = 0; hits = 0; tell { to.over(true) } }
            // Vigil's voice drops within a few blocks. A voice that is still there then is not its own.
            if (maybe > 0 && since <= SETTLE + WATCH) { since++; if (since > SETTLE && over.hit) hits++; if (since == SETTLE + WATCH) { if (hits >= ENOUGH && own == null) tell { to.surely() } else { since = SETTLE; hits = 0 } } }
            if (maybe > 0) { if (someone) maybe = 1 else if (++maybe > 60) { maybe = 0; tell { to.over(false) } } }
        } else feed(rest.copyOf())

        // With one person listened to, their turn ends when they stop, whatever else goes on in the room.
        val loud = own?.let { gate.block(rest); it.turn.loud } ?: gate.block(rest)
        if (blocks % 3 == 0L && mode == Ears.Mode.LISTEN) { val v = own?.let { app.vigil.security.voice.VoiceLevel.ofSound(clear, 0, BLOCK) } ?: gate.level; tell { to.level(v) } }
        if (blocks % 4 == 0L) {
            // Not shown before it is clear who is talking.
            val now = own?.turn?.let { if (!it.told || it.somebodyElse) "" else said() } ?: said()
            if (now != text) { text = now; sinceWord = 0; if (now.isNotEmpty()) { said = true; tell { to.partial(now) } } } else sinceWord += 4
        }
        if (loud != talking) { talking = loud; if (mode == Ears.Mode.LISTEN) tell { if (loud) to.began() else to.ended() } }
        if (boundary.finish(loud, said, sinceWord)) finish()
        else if (!said && fed > RATE * 20 && !loud) restart()
    }

    companion object {
        private const val RATE = 16_000
        const val TAIL = 25_600
        private const val LATE = 16
        private const val AFTER = 20
        private const val SETTLE = 6
        private const val WATCH = 16
        private const val ENOUGH = 8
        fun tidy(s: String) = s.trim().trimStart(',', '.', '?', '!').trim()
    }
}
