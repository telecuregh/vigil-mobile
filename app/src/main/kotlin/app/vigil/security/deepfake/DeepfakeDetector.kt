package app.vigil.security.deepfake

import android.content.Context
import app.vigil.security.core.Severity
import app.vigil.security.ml.Models

data class VoiceVerdict(val score: Float, val severity: Severity, val reasons: List<String>, val windows: Int, val speechSeconds: Float)

/**
 * Feature 2. Scores a chunk of 16 kHz mono PCM for synthetic / cloned-voice characteristics.
 * Rolling fusion over windows: a single window is noisy (compression, speakerphone echo), so the
 * service reports the exponential moving average and only alerts after ≥3 consistent windows.
 */
object DeepfakeDetector {
    private val NAMES = listOf("pitch_mean", "pitch_std", "jitter", "shimmer", "hnr", "flatness_mean", "flatness_std", "centroid_std", "hf_ratio", "silence_ratio", "voiced_ratio", "energy_cv", "rolloff_std", "zcr_std")
    private val EXPLAIN = mapOf(
        "pitch_std" to "pitch is unnaturally steady", "jitter" to "almost no cycle-to-cycle pitch variation (jitter)", "shimmer" to "almost no amplitude micro-variation (shimmer)",
        "hnr" to "harmonics are cleaner than natural speech", "flatness_mean" to "vocoder-like flat high-frequency spectrum", "flatness_std" to "spectral texture barely changes between frames",
        "centroid_std" to "timbre is unusually constant", "hf_ratio" to "missing natural breath/fricative energy above 4 kHz", "silence_ratio" to "unnaturally few pauses/breaths",
        "energy_cv" to "loudness is unnaturally uniform", "rolloff_std" to "spectral roll-off barely moves", "zcr_std" to "noise texture is too regular", "voiced_ratio" to "too much of the signal is cleanly voiced")

    fun score(ctx: Context, pcm: FloatArray): VoiceVerdict? {
        val st = VoiceFeaturizer.extract(pcm) ?: return null
        val model = Models.voice(ctx)
        val p = model.scoreDense(st.features)
        val contrib = model.contributionsDense(st.features)
        val reasons = contrib.indices.sortedByDescending { contrib[it] }.filter { contrib[it] > 0.25f }.take(4).map { EXPLAIN[NAMES[it]] ?: NAMES[it] }
        return VoiceVerdict(p, severityFor(p), reasons.ifEmpty { listOf("acoustic micro-variation looks natural") }, 1, st.voicedFrames * VoiceFeaturizer.HOP / VoiceFeaturizer.SR.toFloat())
    }

    fun severityFor(p: Float) = when { p >= 0.9f -> Severity.CRITICAL; p >= 0.75f -> Severity.HIGH; p >= 0.55f -> Severity.MEDIUM; p >= 0.35f -> Severity.LOW; else -> Severity.INFO }

    /** Analyse a whole buffer (e.g. a recording or voice note) as overlapping 4 s windows. */
    fun scoreBuffer(ctx: Context, pcm: FloatArray): VoiceVerdict? {
        val win = VoiceFeaturizer.SR * 4; val hop = VoiceFeaturizer.SR * 2
        if (pcm.size < win) return score(ctx, pcm)
        val verdicts = ArrayList<VoiceVerdict>()
        var off = 0
        while (off + win <= pcm.size) { score(ctx, pcm.copyOfRange(off, off + win))?.let { verdicts += it }; off += hop }
        if (verdicts.isEmpty()) return null
        val avg = verdicts.map { it.score }.sorted().let { s -> s.drop(s.size / 5).dropLast(s.size / 5).ifEmpty { s } }.average().toFloat()
        val reasons = verdicts.flatMap { it.reasons }.groupingBy { it }.eachCount().entries.sortedByDescending { it.value }.take(4).map { it.key }
        return VoiceVerdict(avg, severityFor(avg), reasons, verdicts.size, verdicts.sumOf { it.speechSeconds.toDouble() }.toFloat())
    }
}
