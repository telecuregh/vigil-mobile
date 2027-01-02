package app.vigil.security.deepfakeshield

import android.content.Context
import app.vigil.security.deepfake.FamilyPressure
import app.vigil.security.voice.neural.Ears
import kotlin.math.abs

/** The only information retained after examining a recording. Never retain speech or an identity. */
internal data class VoiceEvidence(
    val audio: AvOutcome,
    val wordsChecked: Boolean = false,
    val request: String? = null
)

internal class RequestListener {
    private val recent = ArrayDeque<String>()
    var heard = false
        private set

    fun accept(words: String): String? {
        if (words.isBlank()) return null
        heard = true
        recent.addAll(words.trim().split(Regex("\\s+")))
        while (recent.size > FamilyPressure.LIMIT) recent.removeFirst()
        return FamilyPressure.reason(recent.joinToString(" "))
    }

    // This path only accepts samples already provided by the person. It never opens the microphone.
    fun inspect(ctx: Context, pcm: FloatArray): String? {
        if (!runCatching { Ears.supported(ctx) }.getOrDefault(false)) return null
        val block = 8 * 16000
        for (start in pcm.indices step block) {
            if (Thread.currentThread().isInterrupted) break
            val part = pcm.copyOfRange(start, minOf(start + block, pcm.size))
            try {
                if (!VoiceQuality.usable(part)) continue
                val words = runCatching { Ears.words(ctx, part) }.getOrNull() ?: continue
                accept(words)?.let { return it }
            } finally { part.fill(0f) }
        }
        return null
    }

    fun clear() { recent.clear(); heard = false }
}

/** Reject clipped, mostly silent, stationary or invalid audio before consulting a speech model.
 * This is an input quality gate. Passing it says nothing about the speaker or authenticity. */
internal object VoiceQuality {
    fun usable(x: FloatArray): Boolean {
        if (x.size < 16000) return false
        var clipping = 0
        var active = 0
        var low = Double.MAX_VALUE
        var high = 0.0
        for (start in 0..x.size - 320 step 320) {
            var sum = 0.0
            var power = 0.0
            for (i in start until start + 320) {
                val v = x[i]
                if (!v.isFinite()) return false
                if (abs(v) > 0.995f) clipping++
                sum += v
                power += v * v
            }
            val energy = (power - sum * sum / 320) / 320
            if (energy > 0.003 * 0.003) active++
            high = maxOf(high, energy)
            low = minOf(low, energy)
        }
        return clipping * 20 < x.size && active >= maxOf(20, x.size / 320 / 8) && high > 2 * low
    }
}
