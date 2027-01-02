package app.vigil.security.deepfake

import kotlin.math.sqrt

/** 100 ms RMS envelopes of newly read 16 kHz mono samples. No waveform or speech retained. */
internal class VoiceLevelMeter {
    private var count = 0
    private var energy = 0.0
    private var levels = emptyList<Float>()

    fun feed(samples: ShortArray, offset: Int, length: Int): List<Float>? {
        var changed = false
        for (i in offset until offset + length) {
            val value = samples[i] / 32768.0
            energy += value * value
            if (++count == 1600) {
                val rms = sqrt(energy / count)
                levels = (levels + sqrt(rms).toFloat()).takeLast(56)
                count = 0
                energy = 0.0
                changed = true
            }
        }
        return levels.takeIf { changed }
    }
}
