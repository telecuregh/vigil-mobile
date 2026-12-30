package app.vigil.security.voice

import kotlin.math.sqrt

/**
 * Prepares a tenth of a second of microphone sound for the wake word model. A voice from across the room is brought up to the
 * level of one nearby. A silent room is not passed on at all, which saves most of the battery; the half second before a sound
 * is, so the "Hey" is not cut off.
 */
class WakeSound {
    private var gain = 1f
    // Start below quiet speech, including when the very first sample is already a voice.
    private var floor = 0.0003f
    private var quiet = 0
    private val before = ArrayDeque<FloatArray>()
    /** The last tenth of a second was louder than the room. */
    var loud = false
        private set

    fun next(raw: ShortArray): List<FloatArray> {
        val x = FloatArray(raw.size) { raw[it] / 32768f }
        var sum = 0.0
        for (v in x) sum += v * v
        val rms = sqrt(sum / x.size).toFloat()
        // The floor falls at once and rises slowly, so steady noise becomes the new silence and a voice does not.
        floor = if (rms < floor) rms else minOf(rms, floor * 1.02f + 0.000_01f)
        if (rms > SILENT) gain = 0.6f * gain + 0.4f * (LEVEL / rms).coerceIn(1f, 150f)
        for (i in x.indices) x[i] = (x[i] * gain).coerceIn(-1f, 1f)
        loud = rms > maxOf(SILENT, floor * 1.5f)
        quiet = if (loud) 0 else quiet + 1
        if (quiet > HANG) { before.addLast(x); while (before.size > BEFORE) before.removeFirst(); return emptyList() }
        if (before.isEmpty()) return listOf(x)
        return (before + listOf(x)).also { before.clear() }
    }

    fun clear() { before.forEach { it.fill(0f) }; before.clear() }

    private companion object {
        const val LEVEL = 0.08f
        /** A phone records talk near 0.004 of full scale, and from across a room near 0.001. */
        const val SILENT = 0.0002f
        /** Tenths of a second. */
        const val HANG = 12
        const val BEFORE = 5
    }
}

/** How loud the conversation is this instant, 0 to 1: Vigil's voice while it speaks, the person's while it listens. The orb moves with it. */
object VoiceLevel {
    @Volatile private var level = 0f
    @Volatile private var at = 0L
    private const val FADE_MS = 160.0

    fun set(value: Float, now: Long = System.nanoTime() / 1_000_000) { level = value.coerceIn(0f, 1f); at = now }
    /** Fades by itself, so the orb rests when nothing comes any more. */
    fun now(now: Long = System.nanoTime() / 1_000_000): Float = (level * Math.exp(-(now - at).coerceAtLeast(0) / FADE_MS)).toFloat()
    /** Speech sits near 0.05 to 0.2 of full scale. */
    fun ofSound(samples: FloatArray, from: Int, to: Int): Float {
        if (to <= from) return 0f
        var sum = 0.0
        for (i in from until to) sum += samples[i] * samples[i]
        return sqrt(sum / (to - from)).toFloat().let { (it / 0.16f).coerceIn(0f, 1f) }
    }
}
