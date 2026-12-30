package app.vigil.security.deepfakeshield

import android.content.Context
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.KeystoreCrypto
import app.vigil.security.core.Severity
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import kotlin.math.*

/**
 * Voice clone detection & voiceprint matching.
 *
 * Enrolled contacts have a stored voiceprint (128-dimensional embedding extracted from MFCC +
 * spectral features). During a call the incoming audio is continuously compared:
 *   - against the claimed contact's voiceprint (cosine similarity)
 *   - against a battery of AI-voice indicators (pitch consistency, breath detection, spectral
 *     flatness, phase coherence, room-reverb presence)
 *
 * Confidence levels: VERIFIED / UNVERIFIED / SUSPICIOUS / DEEPFAKE
 */
object VoiceAuthenticator {

    private const val SAMPLE_RATE = 16000
    private const val EMBED_DIM = 128
    private const val KEY_ALIAS = "vigil_voiceprint_key"

    enum class VoiceVerdict { VERIFIED, UNVERIFIED, SUSPICIOUS, DEEPFAKE }

    @Serializable
    data class Voiceprint(
        val contactName: String,
        val contactId: String,        // phone number or unique ID
        val embedding: List<Float>,   // 128-dim
        val enrolledAt: Long = System.currentTimeMillis()
    )

    data class VoiceAnalysisResult(
        val verdict: VoiceVerdict,
        val matchScore: Float,          // cosine similarity to claimed contact (-1 to 1)
        val syntheticScore: Float,      // 0-1 from the trained voice model (0 when there was too little speech)
        val matchedContact: String?,    // null if no match found
        val indicators: List<String>    // human-readable explanations
    )

    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
    private lateinit var storageFile: File
    private val _voiceprints = MutableStateFlow<List<Voiceprint>>(emptyList())
    val voiceprints: StateFlow<List<Voiceprint>> = _voiceprints

    private val _currentVerdict = MutableStateFlow<VoiceAnalysisResult?>(null)
    val currentVerdict: StateFlow<VoiceAnalysisResult?> = _currentVerdict

    private val _enrolling = MutableStateFlow(false)
    val enrolling: StateFlow<Boolean> = _enrolling


    fun init(ctx: Context) {
        storageFile = File(ctx.filesDir, "deepfake/voiceprints.vglt")
        storageFile.parentFile?.mkdirs()
        loadVoiceprints()
    }

    // ── Voiceprint enrollment ─────────────────────────────────────────────

    /**
     * Enroll a contact's voiceprint from 3 short audio recordings.
     * Each recording should be ~3-5 seconds of the person speaking naturally.
     * Returns true on success.
     */
    suspend fun enrollContact(name: String, contactId: String, recordings: List<ShortArray>): Boolean = withContext(Dispatchers.Default) {
        _enrolling.value = true
        try {
            if (recordings.size < 3) return@withContext false

            // extract embedding from each recording, average them for robustness
            val embeddings = recordings.map { extractEmbedding(it) }
            val averaged = FloatArray(EMBED_DIM) { dim ->
                embeddings.map { it[dim] }.average().toFloat()
            }
            // L2-normalize the final embedding
            val norm = sqrt(averaged.map { it * it }.sum())
            if (norm < 1e-6f) return@withContext false
            for (i in averaged.indices) averaged[i] /= norm

            val vp = Voiceprint(name, contactId, averaged.toList())

            // remove existing voiceprint for this contact if any
            val updated = _voiceprints.value.filter { it.contactId != contactId } + vp
            _voiceprints.value = updated
            saveVoiceprints()

            EventLog.add(EventKind.DEEPFAKE, Severity.INFO, "Voiceprint enrolled", "Contact: $name")
            true
        } finally {
            _enrolling.value = false
        }
    }

    fun removeVoiceprint(contactId: String) {
        _voiceprints.value = _voiceprints.value.filter { it.contactId != contactId }
        saveVoiceprints()
    }

    // ── Real-time call analysis ───────────────────────────────────────────

    /**
     * Analyze a chunk of call audio. Call repeatedly with 3-second windows.
     * [claimedContactId] is the phone number or contact ID of the caller (from caller ID).
     */
    fun analyzeCallAudio(audio: ShortArray, claimedContactId: String?, ctx: Context): VoiceAnalysisResult {
        val embedding = extractEmbedding(audio)
        val indicators = mutableListOf<String>()

        // 1. match against voiceprints
        var matchScore = 0f
        var matchedContact: String? = null
        if (claimedContactId != null) {
            val vp = _voiceprints.value.find { it.contactId == claimedContactId }
            if (vp != null) {
                matchScore = cosineSimilarity(embedding, vp.embedding.toFloatArray())
                if (matchScore > 0.75f) matchedContact = vp.contactName
            }
        }
        // also check all voiceprints to see if it matches someone else
        if (matchedContact == null) {
            for (vp in _voiceprints.value) {
                val sim = cosineSimilarity(embedding, vp.embedding.toFloatArray())
                if (sim > 0.75f) { matchedContact = vp.contactName; matchScore = sim; break }
            }
        }

        // 2. AI-voice check: the same trained model the live call monitor uses (one model, one answer everywhere)
        val model = app.vigil.security.deepfake.DeepfakeDetector.scoreBuffer(ctx, FloatArray(audio.size) { audio[it] / 32768f })
        val syntheticScore = model?.score ?: 0f
        if (model == null) indicators += "Not enough clear speech in this clip to judge whether the voice is AI-made."
        else if (syntheticScore >= 0.5f) indicators += model.reasons

        // 3. verdict. The saved-voice comparison is a real measurement; the AI check on a few seconds is a small sample.
        val claimedHasPrint = claimedContactId != null && _voiceprints.value.any { it.contactId == claimedContactId }
        val verdict = when {
            syntheticScore >= 0.75f -> VoiceVerdict.DEEPFAKE
            claimedHasPrint && matchScore < 0.5f -> {
                indicators += "This does not sound like the saved voice for that contact."
                VoiceVerdict.SUSPICIOUS
            }
            syntheticScore >= 0.55f -> VoiceVerdict.SUSPICIOUS
            matchedContact != null && matchScore > 0.75f -> VoiceVerdict.VERIFIED
            else -> VoiceVerdict.UNVERIFIED
        }

        val result = VoiceAnalysisResult(verdict, matchScore, syntheticScore, matchedContact, indicators)
        _currentVerdict.value = result
        // The person ran this test themselves and is looking at the answer, so no alarm or vibration: just a record.
        if (verdict == VoiceVerdict.DEEPFAKE) {
            EventLog.add(EventKind.DEEPFAKE, Severity.MEDIUM, "A voice clip you tested shows signs of an AI voice", indicators.take(3).joinToString("; "))
        }

        return result
    }

    // ── Embedding extraction ──────────────────────────────────────────────

    /**
     * Extract a 128-dimensional voice embedding from raw PCM audio.
     * Combines MFCC statistics, spectral features, and prosodic features.
     */
    private fun extractEmbedding(audio: ShortArray): FloatArray {
        val floatAudio = FloatArray(audio.size) { audio[it] / 32768f }
        val embedding = FloatArray(EMBED_DIM)
        var idx = 0

        // 1. MFCC statistics (13 coefficients × 4 stats = 52 dims)
        val frameLen = 512
        val frameShift = 160
        val numMfcc = 13
        val allMfcc = mutableListOf<FloatArray>()

        var pos = 0
        while (pos + frameLen <= floatAudio.size) {
            val frame = FloatArray(frameLen) { floatAudio[pos + it] * hammingWindow(it, frameLen) }
            val mfcc = computeMfcc(frame, SAMPLE_RATE, numMfcc)
            allMfcc += mfcc
            pos += frameShift
        }

        if (allMfcc.isEmpty()) return embedding

        for (c in 0 until numMfcc) {
            val vals = allMfcc.map { it[c] }
            val mean = vals.average().toFloat()
            val std = sqrt(vals.map { (it - mean).toDouble().pow(2) }.average()).toFloat()
            val skew = if (std > 1e-6f) (vals.map { ((it - mean) / std).toDouble().pow(3) }.average()).toFloat() else 0f
            val kurt = if (std > 1e-6f) (vals.map { ((it - mean) / std).toDouble().pow(4) }.average()).toFloat() - 3f else 0f
            if (idx < EMBED_DIM) embedding[idx++] = mean
            if (idx < EMBED_DIM) embedding[idx++] = std
            if (idx < EMBED_DIM) embedding[idx++] = skew
            if (idx < EMBED_DIM) embedding[idx++] = kurt
        }

        // 2. Spectral features (20 dims)
        val spectrum = fftMagnitude(floatAudio.copyOfRange(0, minOf(floatAudio.size, 8192)))
        val spectralCentroid = spectralCentroid(spectrum, SAMPLE_RATE)
        val spectralRolloff = spectralRolloff(spectrum, 0.85f)
        val spectralFlux = spectralFlux(floatAudio, frameLen, frameShift)
        val zcr = zeroCrossingRate(floatAudio)
        val spectralFlatness = spectralFlatness(spectrum)

        if (idx < EMBED_DIM) embedding[idx++] = spectralCentroid
        if (idx < EMBED_DIM) embedding[idx++] = spectralRolloff
        if (idx < EMBED_DIM) embedding[idx++] = spectralFlux
        if (idx < EMBED_DIM) embedding[idx++] = zcr
        if (idx < EMBED_DIM) embedding[idx++] = spectralFlatness

        // spectral band energies (15 bands)
        val bandEdges = intArrayOf(0, 100, 200, 300, 400, 500, 700, 1000, 1500, 2000, 2500, 3000, 4000, 5500, 7000, 8000)
        for (b in 0 until bandEdges.size - 1) {
            val lo = bandEdges[b] * spectrum.size / (SAMPLE_RATE / 2)
            val hi = (bandEdges[b + 1] * spectrum.size / (SAMPLE_RATE / 2)).coerceAtMost(spectrum.size)
            var energy = 0f
            for (i in lo until hi) energy += spectrum[i] * spectrum[i]
            if (idx < EMBED_DIM) embedding[idx++] = ln(energy.coerceAtLeast(1e-10f))
        }

        // 3. Prosodic features (remaining dims)
        val pitches = estimatePitches(floatAudio, SAMPLE_RATE)
        if (pitches.isNotEmpty()) {
            val meanPitch = pitches.average().toFloat()
            val stdPitch = sqrt(pitches.map { (it - meanPitch).toDouble().pow(2) }.average()).toFloat()
            val pitchRange = pitches.max() - pitches.min()
            if (idx < EMBED_DIM) embedding[idx++] = meanPitch / 300f  // normalize
            if (idx < EMBED_DIM) embedding[idx++] = stdPitch / 100f
            if (idx < EMBED_DIM) embedding[idx++] = pitchRange / 200f
        }

        // energy dynamics
        val rmsFrames = mutableListOf<Float>()
        pos = 0
        while (pos + frameLen <= floatAudio.size) {
            var sumSq = 0f
            for (i in pos until pos + frameLen) sumSq += floatAudio[i] * floatAudio[i]
            rmsFrames += sqrt(sumSq / frameLen)
            pos += frameShift
        }
        if (rmsFrames.isNotEmpty()) {
            val meanRms = rmsFrames.average().toFloat()
            val stdRms = sqrt(rmsFrames.map { (it - meanRms).toDouble().pow(2) }.average()).toFloat()
            if (idx < EMBED_DIM) embedding[idx++] = meanRms
            if (idx < EMBED_DIM) embedding[idx++] = stdRms
            // dynamic range
            if (idx < EMBED_DIM) embedding[idx++] = (rmsFrames.max() - rmsFrames.min())
        }

        // pad remaining with zeros (they're already 0)
        // L2-normalize
        val norm = sqrt(embedding.map { it * it }.sum())
        if (norm > 1e-6f) for (i in embedding.indices) embedding[i] /= norm

        return embedding
    }

    // ── DSP primitives ────────────────────────────────────────────────────

    private fun hammingWindow(n: Int, len: Int): Float =
        (0.54f - 0.46f * cos(2.0 * PI * n / (len - 1))).toFloat()

    private fun computeMfcc(frame: FloatArray, sr: Int, numCoeffs: Int): FloatArray {
        val n = frame.size
        // FFT
        val mag = fftMagnitude(frame)
        // Mel filterbank (26 filters)
        val numFilters = 26
        val melLow = hzToMel(0f)
        val melHigh = hzToMel(sr / 2f)
        val melPoints = FloatArray(numFilters + 2) { melLow + it * (melHigh - melLow) / (numFilters + 1) }
        val binPoints = IntArray(numFilters + 2) { ((melToHz(melPoints[it]) * n / sr).toInt()).coerceIn(0, mag.size - 1) }

        val filterEnergies = FloatArray(numFilters)
        for (m in 0 until numFilters) {
            for (k in binPoints[m]..binPoints[m + 2]) {
                if (k >= mag.size) break
                val weight = when {
                    k < binPoints[m + 1] -> (k - binPoints[m]).toFloat() / (binPoints[m + 1] - binPoints[m]).coerceAtLeast(1)
                    else -> (binPoints[m + 2] - k).toFloat() / (binPoints[m + 2] - binPoints[m + 1]).coerceAtLeast(1)
                }
                filterEnergies[m] += mag[k] * mag[k] * weight.coerceAtLeast(0f)
            }
            filterEnergies[m] = ln(filterEnergies[m].coerceAtLeast(1e-10f))
        }

        // DCT-II to get MFCCs
        val mfcc = FloatArray(numCoeffs)
        for (i in 0 until numCoeffs) {
            var sum = 0f
            for (j in 0 until numFilters) {
                sum += filterEnergies[j] * cos(PI * i * (j + 0.5) / numFilters).toFloat()
            }
            mfcc[i] = sum
        }
        return mfcc
    }

    private fun fftMagnitude(signal: FloatArray): FloatArray {
        // zero-pad to power of 2
        val n = Integer.highestOneBit(signal.size - 1) shl 1
        val re = FloatArray(n)
        val im = FloatArray(n)
        signal.copyInto(re, 0, 0, minOf(signal.size, n))
        fftInPlace(re, im)
        val mag = FloatArray(n / 2)
        for (i in mag.indices) mag[i] = sqrt(re[i] * re[i] + im[i] * im[i])
        return mag
    }

    private fun fftInPlace(re: FloatArray, im: FloatArray) {
        val n = re.size
        // bit-reversal
        var j = 0
        for (i in 0 until n - 1) {
            if (i < j) { val t = re[i]; re[i] = re[j]; re[j] = t; val ti = im[i]; im[i] = im[j]; im[j] = ti }
            var m = n / 2
            while (m >= 1 && j >= m) { j -= m; m /= 2 }
            j += m
        }
        // Cooley-Tukey
        var step = 1
        while (step < n) {
            val half = step
            step *= 2
            val wRe = cos(PI / half).toFloat()
            val wIm = -sin(PI / half).toFloat()
            var uRe = 1f; var uIm = 0f
            for (k in 0 until half) {
                for (i in k until n step step) {
                    val jj = i + half
                    val tRe = uRe * re[jj] - uIm * im[jj]
                    val tIm = uRe * im[jj] + uIm * re[jj]
                    re[jj] = re[i] - tRe; im[jj] = im[i] - tIm
                    re[i] += tRe; im[i] += tIm
                }
                val newURe = uRe * wRe - uIm * wIm
                uIm = uRe * wIm + uIm * wRe
                uRe = newURe
            }
        }
    }

    private fun hzToMel(hz: Float) = 2595f * log10(1f + hz / 700f)
    private fun melToHz(mel: Float) = 700f * (10f.pow(mel / 2595f) - 1f)

    private fun spectralCentroid(mag: FloatArray, sr: Int): Float {
        var num = 0.0; var den = 0.0
        for (i in mag.indices) { num += i * mag[i]; den += mag[i] }
        return if (den > 0) ((num / den) * sr / (2 * mag.size)).toFloat() else 0f
    }

    private fun spectralRolloff(mag: FloatArray, pct: Float): Float {
        val total = mag.sum()
        var cumul = 0f
        for (i in mag.indices) {
            cumul += mag[i]
            if (cumul >= total * pct) return i.toFloat() / mag.size
        }
        return 1f
    }

    private fun spectralFlux(audio: FloatArray, frameLen: Int, shift: Int): Float {
        var prevMag: FloatArray? = null
        var totalFlux = 0f; var count = 0
        var pos = 0
        while (pos + frameLen <= audio.size) {
            val frame = audio.copyOfRange(pos, pos + frameLen)
            val mag = fftMagnitude(frame)
            if (prevMag != null) {
                var flux = 0f
                for (i in mag.indices) { val d = mag[i] - prevMag!![i]; if (d > 0) flux += d * d }
                totalFlux += sqrt(flux); count++
            }
            prevMag = mag; pos += shift
        }
        return if (count > 0) totalFlux / count else 0f
    }

    private fun zeroCrossingRate(audio: FloatArray): Float {
        var crossings = 0
        for (i in 1 until audio.size) {
            if ((audio[i] >= 0 && audio[i - 1] < 0) || (audio[i] < 0 && audio[i - 1] >= 0)) crossings++
        }
        return crossings.toFloat() / audio.size
    }

    private fun spectralFlatness(mag: FloatArray): Float {
        if (mag.isEmpty()) return 0f
        val logMean = mag.map { ln(it.coerceAtLeast(1e-10f).toDouble()) }.average()
        val geoMean = exp(logMean)
        val arithMean = mag.average()
        return if (arithMean > 0) (geoMean / arithMean).toFloat().coerceIn(0f, 1f) else 0f
    }




    private fun autocorrelationLPC(frame: FloatArray, order: Int): FloatArray {
        val n = frame.size
        val r = FloatArray(order + 1)
        for (i in 0..order) {
            var sum = 0f
            for (j in 0 until n - i) sum += frame[j] * frame[j + i]
            r[i] = sum
        }
        // Levinson-Durbin
        val a = FloatArray(order + 1)
        val aPrev = FloatArray(order + 1)
        a[0] = 1f
        var err = r[0]
        for (i in 1..order) {
            var lambda = 0f
            for (j in 0 until i) lambda -= a[j] * r[i - j]
            lambda /= err.coerceAtLeast(1e-10f)
            System.arraycopy(a, 0, aPrev, 0, i)
            for (j in 0 until i) a[j] = aPrev[j] + lambda * aPrev[i - 1 - j]
            a[i] = lambda
            err *= (1 - lambda * lambda)
        }
        return a
    }

    private fun findFirstFormant(lpc: FloatArray, sr: Int): Float {
        // evaluate LPC spectrum, find first peak above 200 Hz
        val nPoints = 256
        var minFreq = 200f
        var maxMag = 0f; var formantFreq = 500f
        for (i in 0 until nPoints) {
            val freq = i * sr.toFloat() / (2 * nPoints)
            if (freq < minFreq) continue
            val w = 2.0 * PI * freq / sr
            var re = 0.0; var im = 0.0
            for (k in lpc.indices) {
                re += lpc[k] * cos(k * w)
                im -= lpc[k] * sin(k * w)
            }
            val mag = 1.0 / sqrt(re * re + im * im).coerceAtLeast(1e-10)
            if (mag > maxMag) { maxMag = mag.toFloat(); formantFreq = freq }
        }
        return formantFreq
    }

    private fun estimatePitches(audio: FloatArray, sr: Int): List<Float> {
        val frameLen = 1024; val shift = 512
        val pitches = mutableListOf<Float>()
        var pos = 0
        while (pos + frameLen <= audio.size) {
            val frame = audio.copyOfRange(pos, pos + frameLen)
            val pitch = estimatePitchAutocorrelation(frame, sr)
            if (pitch in 60f..600f) pitches += pitch
            pos += shift
        }
        return pitches
    }

    private fun estimatePitchAutocorrelation(frame: FloatArray, sr: Int): Float {
        val minLag = sr / 600  // max frequency 600 Hz
        val maxLag = sr / 60   // min frequency 60 Hz
        var bestCorr = 0f; var bestLag = minLag
        for (lag in minLag..minOf(maxLag, frame.size / 2)) {
            var corr = 0f
            for (i in 0 until frame.size - lag) corr += frame[i] * frame[i + lag]
            if (corr > bestCorr) { bestCorr = corr; bestLag = lag }
        }
        return sr.toFloat() / bestLag
    }

    private fun cosineSimilarity(a: FloatArray, b: FloatArray): Float {
        var dot = 0f; var na = 0f; var nb = 0f
        for (i in a.indices) {
            dot += a[i] * b[i]; na += a[i] * a[i]; nb += b[i] * b[i]
        }
        return if (na > 0 && nb > 0) dot / (sqrt(na) * sqrt(nb)) else 0f
    }

    // ── Persistence ───────────────────────────────────────────────────────

    private fun loadVoiceprints() {
        if (!storageFile.exists()) return
        try {
            val plain = KeystoreCrypto.open(KEY_ALIAS, storageFile.readBytes())
            _voiceprints.value = json.decodeFromString<List<Voiceprint>>(String(plain))
        } catch (_: Exception) {
            _voiceprints.value = emptyList()
        }
    }

    private fun saveVoiceprints() {
        try {
            val plain = json.encodeToString(_voiceprints.value).toByteArray()
            storageFile.writeBytes(KeystoreCrypto.seal(KEY_ALIAS, plain))
        } catch (e: Exception) {
            EventLog.add(EventKind.DEEPFAKE, Severity.LOW, "Failed to save voiceprints", e.message ?: "")
        }
    }
}
