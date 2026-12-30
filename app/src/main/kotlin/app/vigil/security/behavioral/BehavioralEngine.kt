package app.vigil.security.behavioral

import android.content.Context
import android.content.SharedPreferences
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Severity
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlin.math.abs
import kotlin.math.exp
import kotlin.math.ln
import kotlin.math.sqrt

/**
 * Continuous Behavioral Authentication Engine.
 *
 * Builds per-user behavioral profiles from touch dynamics, typing rhythm, motion
 * patterns and usage habits.  A lightweight Mahalanobis-distance classifier runs
 * every 5 seconds on the latest feature window and produces a trust score in
 * [0 .. 1] for every registered profile.  All processing is on-device; no data
 * ever leaves the phone.
 */
object BehavioralEngine {

    /* ── Feature vector layout ─────────────────────────────────────────────── */

    // 32-dimensional feature vector:
    //  0..7   touch dynamics   (8 features)
    //  8..15  typing dynamics  (8 features)
    // 16..23  motion / gait    (8 features)
    // 24..31  usage patterns   (8 features)
    const val FEATURE_DIM = 32
    private const val MIN_SAMPLES_RELIABLE = 200
    /** A profile needs at least this many real samples before it is compared against live behavior. */
    const val MIN_SAMPLES_CLASSIFY = 30
    /** New touch/typing events required between two samples, so idle time is never learned or scored. */
    private const val MIN_NEW_INTERACTIONS = 4
    /** Feature dimensions that are not user-specific (time of day, session length) and must not influence matching. */
    private val IGNORED_DIMS = setOf(24, 25, 31)
    private const val LEARNING_BATCH = 20        // samples before recalc stats
    private const val ADAPTIVE_ALPHA = 0.005     // slow drift factor
    private const val EVAL_INTERVAL_MS = 5_000L
    private const val WINDOW_TOUCH = 50          // last N touch events
    private const val WINDOW_MOTION_MS = 30_000L // last 30 s of IMU data

    /* ── State ─────────────────────────────────────────────────────────────── */

    private var appCtx: Context? = null
    private var prefs: SharedPreferences? = null
    private val scope = CoroutineScope(Dispatchers.Default + SupervisorJob())
    private var evalJob: Job? = null

    private val _trustScores = MutableStateFlow<Map<String, Float>>(emptyMap()) // profileId → score
    val trustScores: StateFlow<Map<String, Float>> get() = _trustScores

    private val _bestMatch = MutableStateFlow<MatchResult>(MatchResult("", 0f, MatchState.LEARNING))
    val bestMatch: StateFlow<MatchResult> get() = _bestMatch

    private val _running = MutableStateFlow(false)
    /** True while the evaluation loop is running. */
    val running: StateFlow<Boolean> get() = _running

    private val _lastEvalMs = MutableStateFlow(0L)
    /** Time of the last evaluation that had real input to look at. 0 if none yet. */
    val lastEvalMs: StateFlow<Long> get() = _lastEvalMs

    private val _trainingProfileId = MutableStateFlow<String?>(null)
    /** Profile currently being trained on purpose (every active window is added to it), or null. */
    val trainingProfileId: StateFlow<String?> get() = _trainingProfileId

    private val _sensitivity = MutableStateFlow(0.5f)
    /** 0 = forgiving, 1 = strict. Persisted. Moves the owner-match threshold between 0.40 and 0.70. */
    val sensitivity: StateFlow<Float> get() = _sensitivity

    private var lastInteraction = 0L

    data class MatchResult(val profileId: String, val score: Float, val state: MatchState)
    enum class MatchState { OWNER, TRUSTED, UNKNOWN, LEARNING }

    /* ── Init ──────────────────────────────────────────────────────────────── */

    @Synchronized
    fun init(context: Context) {
        if (appCtx != null) return
        appCtx = context.applicationContext
        prefs = appCtx!!.getSharedPreferences("vigil_behavioral_engine", Context.MODE_PRIVATE)
        _sensitivity.value = prefs!!.getFloat("sensitivity", 0.5f).coerceIn(0f, 1f)
    }

    fun setSensitivity(value: Float) {
        val v = value.coerceIn(0f, 1f)
        _sensitivity.value = v
        prefs?.edit()?.putFloat("sensitivity", v)?.apply()
    }

    private fun matchThreshold(): Float = 0.40f + 0.30f * _sensitivity.value

    @Synchronized
    fun start() {
        if (evalJob?.isActive == true) return
        lastInteraction = BehavioralCollector.interactions
        _running.value = true
        evalJob = scope.launch {
            while (isActive) {
                try { evaluate() } catch (e: CancellationException) { throw e } catch (_: Exception) {}
                delay(EVAL_INTERVAL_MS)
            }
        }
    }

    @Synchronized
    fun stop() {
        evalJob?.cancel(); evalJob = null
        _running.value = false
        _trainingProfileId.value = null
        ProfileStore.flush()
    }

    /** Learn from every active window into [profileId] (and score nothing else) until [stopTraining]. */
    fun startTraining(profileId: String) {
        _trainingProfileId.value = profileId
        lastInteraction = BehavioralCollector.interactions
    }

    fun stopTraining() {
        _trainingProfileId.value = null
        ProfileStore.flush()
    }

    /* ── Feature extraction ────────────────────────────────────────────────── */

    /**
     * Extracts a 32-d feature vector from the latest sensor windows held by
     * [BehavioralCollector].
     */
    fun extractFeatures(): DoubleArray {
        val f = DoubleArray(FEATURE_DIM)
        extractTouchFeatures(f, 0)
        extractTypingFeatures(f, 8)
        extractMotionFeatures(f, 16)
        extractUsageFeatures(f, 24)
        return f
    }

    /* -- Touch dynamics (features 0..7) ----------------------------------- */

    private fun extractTouchFeatures(f: DoubleArray, off: Int) {
        val events = BehavioralCollector.recentTouchEvents(WINDOW_TOUCH)
        if (events.size < 5) return // not enough data

        val pressures = events.map { it.pressure.toDouble() }
        val areas = events.map { it.touchArea.toDouble() }
        val velocities = events.mapNotNull { it.swipeVelocity?.toDouble() }
        val angles = events.mapNotNull { it.swipeAngle?.toDouble() }

        // Inter-tap intervals
        val intervals = mutableListOf<Double>()
        for (i in 1 until events.size) {
            val dt = (events[i].timestamp - events[i - 1].timestamp).toDouble()
            if (dt in 1.0..5000.0) intervals += dt
        }

        f[off + 0] = mean(pressures)
        f[off + 1] = stdDev(pressures)
        f[off + 2] = mean(areas)
        f[off + 3] = stdDev(areas)
        f[off + 4] = if (velocities.isNotEmpty()) mean(velocities) else 0.0
        f[off + 5] = if (angles.isNotEmpty()) mean(angles) else 0.0
        f[off + 6] = if (intervals.isNotEmpty()) mean(intervals) else 0.0
        f[off + 7] = if (intervals.isNotEmpty()) stdDev(intervals) else 0.0
    }

    /* -- Typing dynamics (features 8..15) --------------------------------- */

    private fun extractTypingFeatures(f: DoubleArray, off: Int) {
        val events = BehavioralCollector.recentTypingEvents(100)
        if (events.size < 5) return

        val durations = events.mapNotNull { it.keyPressDurationMs?.toDouble() }
        val flights = mutableListOf<Double>()
        for (i in 1 until events.size) {
            val ft = (events[i].timestamp - events[i - 1].timestamp).toDouble()
            if (ft in 0.0..3000.0) flights += ft
        }
        // Digraph timings — pairs of consecutive keys
        val digraphTimes = mutableListOf<Double>()
        for (i in 1 until events.size) {
            if (events[i].isDigraph) {
                digraphTimes += (events[i].timestamp - events[i - 1].timestamp).toDouble()
            }
        }
        val errorRate = events.count { it.isDelete }.toDouble() / events.size.coerceAtLeast(1)
        val wordsPerMin = if (flights.isNotEmpty()) {
            val totalTimeS = flights.sum() / 1000.0
            val chars = events.size.toDouble()
            if (totalTimeS > 0) (chars / 5.0) / (totalTimeS / 60.0) else 0.0
        } else 0.0

        f[off + 0] = if (durations.isNotEmpty()) mean(durations) else 0.0
        f[off + 1] = if (durations.isNotEmpty()) stdDev(durations) else 0.0
        f[off + 2] = if (flights.isNotEmpty()) mean(flights) else 0.0
        f[off + 3] = if (flights.isNotEmpty()) stdDev(flights) else 0.0
        f[off + 4] = if (digraphTimes.isNotEmpty()) mean(digraphTimes) else 0.0
        f[off + 5] = if (digraphTimes.isNotEmpty()) stdDev(digraphTimes) else 0.0
        f[off + 6] = errorRate
        f[off + 7] = wordsPerMin
    }

    /* -- Motion / gait (features 16..23) ---------------------------------- */

    private fun extractMotionFeatures(f: DoubleArray, off: Int) {
        val accel = BehavioralCollector.recentAccelData(WINDOW_MOTION_MS)
        val gyro = BehavioralCollector.recentGyroData(WINDOW_MOTION_MS)

        if (accel.size < 10) return

        // Accelerometer magnitude statistics
        val accelMag = accel.map { sqrt(it.x * it.x + it.y * it.y + it.z * it.z).toDouble() }
        f[off + 0] = mean(accelMag)
        f[off + 1] = stdDev(accelMag)

        // Dominant axis ratio — how the phone is held
        val avgX = accel.map { abs(it.x).toDouble() }.average()
        val avgY = accel.map { abs(it.y).toDouble() }.average()
        val avgZ = accel.map { abs(it.z).toDouble() }.average()
        val total = (avgX + avgY + avgZ).coerceAtLeast(0.001)
        f[off + 2] = avgX / total  // x-axis ratio (landscape vs portrait)
        f[off + 3] = avgY / total  // y-axis ratio (tilt)

        // Gait cadence via zero-crossing rate of accel Y
        val yCentered = accel.map { it.y.toDouble() - avgY }
        var zeroCrossings = 0
        for (i in 1 until yCentered.size) {
            if (yCentered[i - 1] * yCentered[i] < 0) zeroCrossings++
        }
        val durationS = if (accel.size >= 2) (accel.last().timestamp - accel.first().timestamp) / 1000.0 else 1.0
        f[off + 4] = if (durationS > 0) zeroCrossings / durationS else 0.0  // steps/sec proxy

        // Gyroscope — rotation patterns
        if (gyro.size >= 10) {
            val gyroMag = gyro.map { sqrt(it.x * it.x + it.y * it.y + it.z * it.z).toDouble() }
            f[off + 5] = mean(gyroMag)
            f[off + 6] = stdDev(gyroMag)
        }

        // Grip angle — average tilt from vertical
        val tiltAngles = accel.map {
            val mag = sqrt(it.x * it.x + it.y * it.y + it.z * it.z).toDouble().coerceAtLeast(0.001)
            Math.toDegrees(Math.acos((it.y.toDouble() / mag).coerceIn(-1.0, 1.0)))
        }
        f[off + 7] = mean(tiltAngles)
    }

    /* -- Usage patterns (features 24..31) --------------------------------- */

    private fun extractUsageFeatures(f: DoubleArray, off: Int) {
        val usage = BehavioralCollector.recentUsageEvents()
        val scrolls = BehavioralCollector.recentScrollEvents(50)

        // Time-of-day encoding (sin/cos for circular feature)
        val hour = java.util.Calendar.getInstance().get(java.util.Calendar.HOUR_OF_DAY)
        val minute = java.util.Calendar.getInstance().get(java.util.Calendar.MINUTE)
        val dayFrac = (hour * 60 + minute) / 1440.0
        f[off + 0] = Math.sin(2 * Math.PI * dayFrac)
        f[off + 1] = Math.cos(2 * Math.PI * dayFrac)

        // App switch frequency (transitions per minute)
        if (usage.size >= 2) {
            val spanMs = (usage.last().timestamp - usage.first().timestamp).coerceAtLeast(1)
            f[off + 2] = usage.size.toDouble() / (spanMs / 60_000.0).coerceAtLeast(0.001)
        }

        // App category diversity — Shannon entropy of visited categories
        val catCounts = mutableMapOf<String, Int>()
        usage.forEach { catCounts[it.category] = (catCounts[it.category] ?: 0) + 1 }
        val totalCat = catCounts.values.sum().toDouble().coerceAtLeast(1.0)
        var entropy = 0.0
        catCounts.values.forEach { c ->
            val p = c / totalCat
            if (p > 0) entropy -= p * ln(p)
        }
        f[off + 3] = entropy

        // Scroll behavior
        if (scrolls.isNotEmpty()) {
            val scrollSpeeds = scrolls.map { abs(it.velocityY).toDouble() }
            f[off + 4] = mean(scrollSpeeds)
            f[off + 5] = stdDev(scrollSpeeds)

            // Pause-scroll ratio
            val pauses = scrolls.count { abs(it.velocityY) < 10f }
            f[off + 6] = pauses.toDouble() / scrolls.size
        }

        // Session duration so far (minutes since screen on)
        f[off + 7] = BehavioralCollector.sessionDurationMinutes()
    }

    /* ── Classification ────────────────────────────────────────────────────── */

    /**
     * Per-dimension z-score distance between a live feature window and a profile's stored samples, averaged over the
     * dimensions the profile actually observed. A genuine window scores about 1; a different person scores higher.
     * Returns null when the profile has too little data to compare.
     */
    fun distanceToProfile(features: DoubleArray, samples: List<DoubleArray>): Double? {
        if (samples.size < MIN_SAMPLES_CLASSIFY) return null
        var sumSq = 0.0
        var used = 0
        for (d in 0 until FEATURE_DIM) {
            if (d in IGNORED_DIMS) continue
            var sum = 0.0
            var nonZero = 0
            for (s in samples) { sum += s[d]; if (s[d] != 0.0) nonZero++ }
            if (nonZero < samples.size / 2) continue // feature mostly not observed for this person
            val mean = sum / samples.size
            var varSum = 0.0
            for (s in samples) { val x = s[d] - mean; varSum += x * x }
            val std = sqrt(varSum / (samples.size - 1))
            // Floor on the spread: overlapping windows make the raw std too small, which would reject the real owner
            val sigma = maxOf(std, 0.25 * abs(mean), 1e-6)
            val z = (features[d] - mean) / sigma
            sumSq += z * z
            used++
        }
        if (used < 4) return null
        return sqrt(sumSq / used)
    }

    private fun scoreFromDistance(d: Double): Float = (1.0 / (1.0 + exp((d - 2.0) * 1.5))).toFloat().coerceIn(0f, 1f)

    /**
     * Runs every [EVAL_INTERVAL_MS]. Skips idle windows: nothing is scored or learned unless the user has really
     * touched or typed since the previous window.
     */
    private fun evaluate() {
        val serial = BehavioralCollector.interactions
        if (serial - lastInteraction < MIN_NEW_INTERACTIONS) return // no real activity since the last window
        lastInteraction = serial

        val features = extractFeatures()
        // Need real touch or typing signal in this window (time-of-day features are never zero, so they cannot count)
        val hasInput = (0..15).any { features[it] != 0.0 }
        if (!hasInput) return

        val profiles = ProfileStore.allProfiles()
        _lastEvalMs.value = System.currentTimeMillis()

        // Deliberate training: add to the chosen profile only
        val trainId = _trainingProfileId.value
        if (trainId != null) {
            ProfileStore.addSample(trainId, features)
            return
        }

        if (profiles.isEmpty()) {
            _bestMatch.value = MatchResult("", 0f, MatchState.LEARNING)
            return
        }

        val scores = mutableMapOf<String, Float>()
        var bestId = ""
        var bestScore = -1f
        for (profile in profiles) {
            val dist = distanceToProfile(features, ProfileStore.getSamples(profile.id))
            if (dist == null) continue
            val score = scoreFromDistance(dist)
            scores[profile.id] = score
            if (score > bestScore) { bestScore = score; bestId = profile.id }
        }
        _trustScores.value = scores

        val ownerProfile = profiles.firstOrNull { it.type == ProfileType.OWNER }
        val ownerScore = ownerProfile?.let { scores[it.id] }
        val threshold = matchThreshold()

        // Until the owner profile is reliable every window is treated as enrollment: nothing is flagged as unknown.
        val enrolling = ownerProfile != null && !ownerProfile.isReliable
        val state = when {
            ownerProfile == null -> MatchState.LEARNING
            enrolling -> MatchState.LEARNING
            ownerScore == null -> MatchState.LEARNING
            ownerScore >= threshold -> MatchState.OWNER
            bestScore >= threshold && profiles.firstOrNull { it.id == bestId }?.type == ProfileType.TRUSTED -> MatchState.TRUSTED
            else -> MatchState.UNKNOWN
        }
        _bestMatch.value = MatchResult(
            if (ownerProfile != null && (state == MatchState.OWNER || state == MatchState.LEARNING)) ownerProfile.id else bestId,
            if (state == MatchState.OWNER || state == MatchState.LEARNING) (ownerScore ?: 0f) else maxOf(bestScore, 0f),
            state
        )

        // Learning policy: the owner profile learns freely while enrolling. Afterwards only windows that match strongly
        // are folded in, so an impostor's behavior never drifts the profile.
        when {
            enrolling && ownerProfile != null -> ProfileStore.addSample(ownerProfile.id, features)
            state == MatchState.OWNER && ownerProfile != null && (ownerScore ?: 0f) >= 0.7f ->
                ProfileStore.addSample(ownerProfile.id, features)
            state == MatchState.TRUSTED && bestScore >= 0.7f -> ProfileStore.addSample(bestId, features)
        }
    }

    /**
     * Mahalanobis distance: d = sqrt( (x-μ)ᵀ Σ⁻¹ (x-μ) )
     * Uses the pre-computed inverse covariance matrix from the profile.
     * Falls back to normalized Euclidean if inverse covariance is not yet available.
     */
    fun mahalanobisDistance(
        x: DoubleArray,
        centroid: DoubleArray,
        invCov: Array<DoubleArray>?
    ): Double {
        require(x.size == centroid.size) { "Dimension mismatch" }
        val n = x.size
        val diff = DoubleArray(n) { x[it] - centroid[it] }

        if (invCov == null || invCov.size != n) {
            // Fallback: normalized Euclidean (identity covariance)
            var sum = 0.0
            for (i in 0 until n) sum += diff[i] * diff[i]
            return sqrt(sum)
        }

        // Σ⁻¹ (x-μ)
        val tmp = DoubleArray(n)
        for (i in 0 until n) {
            var s = 0.0
            for (j in 0 until n) s += invCov[i][j] * diff[j]
            tmp[i] = s
        }
        // (x-μ)ᵀ · tmp
        var dist = 0.0
        for (i in 0 until n) dist += diff[i] * tmp[i]
        return sqrt(abs(dist))  // abs guards against tiny numerical negatives
    }

    /**
     * Recompute the centroid and inverse covariance for a profile from its
     * stored sample history.  Called by [ProfileStore] after adding samples.
     */
    fun recomputeStats(samples: List<DoubleArray>): Pair<DoubleArray, Array<DoubleArray>?> {
        val n = FEATURE_DIM
        if (samples.size < 2) {
            val centroid = if (samples.isNotEmpty()) samples[0].copyOf() else DoubleArray(n)
            return centroid to null
        }

        // Centroid (mean)
        val centroid = DoubleArray(n)
        for (s in samples) for (i in 0 until n) centroid[i] += s[i]
        for (i in 0 until n) centroid[i] /= samples.size

        if (samples.size < n + 2) {
            // Not enough samples for a full covariance matrix — use diagonal
            return centroid to diagonalInvCovariance(samples, centroid)
        }

        // Covariance matrix with regularization
        val cov = Array(n) { DoubleArray(n) }
        for (s in samples) {
            val d = DoubleArray(n) { s[it] - centroid[it] }
            for (i in 0 until n) for (j in 0 until n) cov[i][j] += d[i] * d[j]
        }
        val m = samples.size - 1.0
        for (i in 0 until n) for (j in 0 until n) cov[i][j] /= m

        // Tikhonov regularization: Σ' = Σ + λI (prevents singularity)
        val lambda = 0.01
        for (i in 0 until n) cov[i][i] += lambda

        // Invert via Cholesky decomposition
        val inv = invertSymmetricPositiveDefinite(cov) ?: diagonalInvCovariance(samples, centroid)
        return centroid to inv
    }

    /** Diagonal-only inverse covariance (assumes features are independent). */
    private fun diagonalInvCovariance(samples: List<DoubleArray>, centroid: DoubleArray): Array<DoubleArray> {
        val n = FEATURE_DIM
        val inv = Array(n) { DoubleArray(n) }
        for (i in 0 until n) {
            var variance = 0.0
            for (s in samples) {
                val d = s[i] - centroid[i]
                variance += d * d
            }
            variance /= (samples.size - 1).coerceAtLeast(1).toDouble()
            inv[i][i] = if (variance > 1e-10) 1.0 / variance else 1.0
        }
        return inv
    }

    /**
     * Cholesky decomposition + forward/backward substitution to invert a
     * symmetric positive-definite matrix.  Returns null if decomposition fails
     * (matrix is not positive-definite despite regularization).
     */
    private fun invertSymmetricPositiveDefinite(a: Array<DoubleArray>): Array<DoubleArray>? {
        val n = a.size
        // Cholesky: A = L Lᵀ
        val L = Array(n) { DoubleArray(n) }
        for (i in 0 until n) {
            for (j in 0..i) {
                var sum = 0.0
                for (k in 0 until j) sum += L[i][k] * L[j][k]
                if (i == j) {
                    val diag = a[i][i] - sum
                    if (diag <= 0) return null
                    L[i][j] = sqrt(diag)
                } else {
                    L[i][j] = (a[i][j] - sum) / L[j][j]
                }
            }
        }

        // Invert L (lower triangular)
        val Linv = Array(n) { DoubleArray(n) }
        for (i in 0 until n) {
            Linv[i][i] = 1.0 / L[i][i]
            for (j in i + 1 until n) {
                var sum = 0.0
                for (k in i until j) sum += L[j][k] * Linv[k][i]
                Linv[j][i] = -sum / L[j][j]
            }
        }

        // A⁻¹ = (Lᵀ)⁻¹ L⁻¹ = Linvᵀ Linv
        val inv = Array(n) { DoubleArray(n) }
        for (i in 0 until n) {
            for (j in 0 until n) {
                var sum = 0.0
                for (k in maxOf(i, j) until n) sum += Linv[k][i] * Linv[k][j]
                inv[i][j] = sum
            }
        }
        return inv
    }

    /* ── Adaptive learning ─────────────────────────────────────────────────── */

    /**
     * Gently shifts a profile's centroid toward the new sample to accommodate
     * natural behavioral drift (aging, mood, fatigue, etc.).
     * Uses exponential moving average: μ' = (1-α)μ + α·x
     */
    fun adaptCentroid(current: DoubleArray, sample: DoubleArray): DoubleArray {
        return DoubleArray(current.size) { i ->
            (1.0 - ADAPTIVE_ALPHA) * current[i] + ADAPTIVE_ALPHA * sample[i]
        }
    }

    /* ── Utility ───────────────────────────────────────────────────────────── */

    private fun mean(v: List<Double>): Double = if (v.isEmpty()) 0.0 else v.average()

    private fun stdDev(v: List<Double>): Double {
        if (v.size < 2) return 0.0
        val m = v.average()
        return sqrt(v.sumOf { (it - m) * (it - m) } / (v.size - 1))
    }
}
