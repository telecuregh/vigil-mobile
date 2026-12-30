package app.vigil.security.deepfake

import kotlin.math.log10

/**
 * MIRROR of VOICE_FEATURE_NAMES in ml/features.py (order matters):
 * pitch_mean, pitch_std, jitter, shimmer, hnr, flatness_mean, flatness_std, centroid_std, hf_ratio,
 * silence_ratio, voiced_ratio, energy_cv, rolloff_std, zcr_std
 */
object VoiceFeaturizer {
    const val SR = 16000
    const val FRAME = 1024   // 64 ms
    const val HOP = 512
    private val window = Dsp.hann(FRAME)

    data class Stats(val features: FloatArray, val voicedFrames: Int, val totalFrames: Int)

    fun extract(pcm: FloatArray): Stats? {
        val n = (pcm.size - FRAME) / HOP
        if (n < 20) return null
        val energies = ArrayList<Float>(n); val pitches = ArrayList<Float>(); val periodic = ArrayList<Float>()
        val amps = ArrayList<Float>(); val flats = ArrayList<Float>(); val cents = ArrayList<Float>(); val rolls = ArrayList<Float>()
        val hfs = ArrayList<Float>(); val zcrs = ArrayList<Float>()
        val re = FloatArray(FRAME); val im = FloatArray(FRAME); val mag = FloatArray(FRAME / 2)
        var silence = 0
        // noise floor = 20th percentile of energy
        val allE = FloatArray(n) { Dsp.rms(pcm, it * HOP, FRAME) }
        val sorted = allE.copyOf().also { it.sort() }
        val floor = sorted[(n * 0.2).toInt()].coerceAtLeast(1e-4f)
        val gate = floor * 2.5f
        for (f in 0 until n) {
            val off = f * HOP
            val e = allE[f]
            energies += e
            if (e < gate) { silence++; continue }
            val (f0, per) = Dsp.pitch(pcm, off, FRAME, SR)
            zcrs += Dsp.zcr(pcm, off, FRAME)
            for (i in 0 until FRAME) { re[i] = pcm[off + i] * window[i]; im[i] = 0f }
            Dsp.fft(re, im)
            for (i in 0 until FRAME / 2) mag[i] = kotlin.math.sqrt(re[i] * re[i] + im[i] * im[i])
            val sp = Dsp.spectral(mag, SR, FRAME)
            flats += sp.flatness; cents += sp.centroid; rolls += sp.rolloff; hfs += sp.hfRatio
            if (per > 0.55f && f0 > 0f) { pitches += f0; periodic += per; amps += e }
        }
        val voiced = pitches.size
        if (voiced < 8) return null
        val speechE = energies.filter { it >= gate }
        val hnr = Dsp.mean(periodic.map { p -> 10f * log10((p / (1f - p + 1e-4f)).coerceAtLeast(1e-4f)) })
        val feats = floatArrayOf(
            Dsp.mean(pitches), Dsp.std(pitches), Dsp.relDiff(pitches), Dsp.relDiff(amps), hnr,
            Dsp.mean(flats), Dsp.std(flats), Dsp.std(cents), Dsp.mean(hfs),
            silence.toFloat() / n, voiced.toFloat() / (n - silence).coerceAtLeast(1),
            if (speechE.isEmpty()) 0f else Dsp.std(speechE) / Dsp.mean(speechE).coerceAtLeast(1e-6f),
            Dsp.std(rolls), Dsp.std(zcrs)
        )
        return Stats(feats, voiced, n)
    }
}
