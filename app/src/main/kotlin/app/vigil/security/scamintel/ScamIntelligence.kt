package app.vigil.security.scamintel

import android.content.Context
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Notifier
import app.vigil.security.core.Prefs
import app.vigil.security.core.Severity
import app.vigil.security.scamintel.ScamPatternDatabase.CategoryDef
import app.vigil.security.scamintel.ScamPatternDatabase.ScamCategory
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File

/**
 * Master scam detection engine. Analyzes text against 15+ scam categories
 * with 200+ patterns, combo multipliers, and confidence-gated alerting.
 *
 * Design principles:
 * 1. Multi-signal: requires at least 2 distinct pattern matches (per category) to flag
 * 2. Confidence-gated: only alerts above 0.7 confidence to prevent false positives
 * 3. Context-aware: combo multipliers boost score when signal types co-occur
 * 4. Whitelist-aware: suppresses alerts that match known legitimate notifications
 * 5. Feedback loop: user can mark false positives/negatives to adjust scoring
 */
object ScamIntelligence {

    data class ScamVerdict(
        val category: ScamCategory,
        val confidence: Float,       // 0.0–1.0
        val severity: Severity,
        val summary: String,
        val findings: List<Finding>,
        val advice: ScamAdvice.AdviceEntry,
        val rawScore: Float,
    )

    data class Finding(
        val patternDescription: String,
        val matchedText: String,
        val signalType: String,
        val weight: Float
    )

    @Serializable
    data class DetectionRecord(
        val timestamp: Long = System.currentTimeMillis(),
        val category: String,
        val severity: String,
        val confidence: Float,
        val summary: String,
        val senderInfo: String = "",
        val messageExcerpt: String = "",
        val userFeedback: Int = 0, // 0 = none, 1 = confirmed scam, -1 = false positive
    )

    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
    private lateinit var historyFile: File
    private val _history = MutableStateFlow<List<DetectionRecord>>(emptyList())
    val history: StateFlow<List<DetectionRecord>> get() = _history
    private val _stats = MutableStateFlow(Stats())
    val stats: StateFlow<Stats> get() = _stats

    /** All numbers are real counters: messages actually analysed and detections actually recorded. */
    data class Stats(
        val totalScanned: Int = 0,
        val totalDetected: Int = 0,
        val byCategory: Map<String, Int> = emptyMap(),
    )

    // Per-category user feedback adjustments (persisted across sessions)
    private val feedbackAdjustments = java.util.concurrent.ConcurrentHashMap<ScamCategory, Float>() // positive = more sensitive, negative = less
    private val disabled = java.util.concurrent.ConcurrentHashMap.newKeySet<ScamCategory>()
    @Volatile private var scannedCount = 0
    private lateinit var appCtx: Context

    private fun prefs() = appCtx.getSharedPreferences("scam_intel_feedback", Context.MODE_PRIVATE)

    fun init(ctx: Context) {
        appCtx = ctx.applicationContext
        historyFile = File(appCtx.filesDir, "scam_intel_history.json")
        loadHistory()
        loadFeedbackAdjustments(appCtx)
        scannedCount = prefs().getInt("scanned_count", 0)
        prefs().getStringSet("disabled_categories", emptySet())?.forEach { n -> ScamCategory.entries.firstOrNull { it.name == n }?.let { disabled += it } }
        updateStats()
    }

    fun isCategoryEnabled(cat: ScamCategory) = cat !in disabled

    /** User toggle from the settings tab: a disabled category is skipped by the engine. */
    fun setCategoryEnabled(cat: ScamCategory, enabled: Boolean) {
        if (enabled) disabled -= cat else disabled += cat
        if (::appCtx.isInitialized) prefs().edit().putStringSet("disabled_categories", disabled.map { it.name }.toSet()).apply()
    }

    @Synchronized private fun bumpScanned() {
        scannedCount++
        if (::appCtx.isInitialized && scannedCount % 5 == 0) prefs().edit().putInt("scanned_count", scannedCount).apply()
        updateStats()
    }

    /**
     * Analyze a message against all scam categories.
     * Returns null if no scam detected, or the highest-confidence ScamVerdict.
     */
    fun analyze(textIn: String): ScamVerdict? {
        if (textIn.isBlank() || textIn.length < 15) return null
        val text = textIn.take(20_000)   // bound regex work on pathological input

        // Whitelist check: if the message matches a known legitimate pattern, skip
        if (ScamPatternDatabase.WHITELIST_PATTERNS.any { it.containsMatchIn(text) }) return null

        val textLower = text.lowercase()
        val verdicts = mutableListOf<ScamVerdict>()

        for (catDef in ScamPatternDatabase.ALL_CATEGORIES) {
            if (catDef.category in disabled) continue
            val verdict = try { analyzeCategory(text, textLower, catDef) } catch (e: Exception) { null }
            if (verdict != null && verdict.findings.all { it.signalType in setOf("keyword","phrase","urgency") } &&
                app.vigil.security.ml.PromotionContext.ordinary(textIn)) continue
            if (verdict != null) verdicts.add(verdict)
        }

        // Also check universal patterns and boost matching category scores
        for (uniPat in ScamPatternDatabase.EXTRA_UNIVERSAL_PATTERNS) {
            val uniMatch = uniPat.regex.find(text) ?: uniPat.regex.find(textLower)
            if (uniMatch != null) {
                // Boost all verdicts that have matching signal types
                verdicts.replaceAll { v ->
                    if (v.findings.any { it.signalType == uniPat.signalType }) {
                        v.copy(confidence = (v.confidence + 0.05f).coerceAtMost(0.99f))
                    } else v
                }
            }
        }

        // Return the highest-confidence verdict
        return verdicts.maxByOrNull { it.confidence }
    }

    /**
     * Analyze against a single scam category.
     */
    private fun analyzeCategory(text: String, textLower: String, catDef: CategoryDef): ScamVerdict? {
        val findings = mutableListOf<Finding>()
        val matchedSignalTypes = mutableSetOf<String>()
        var rawScore = 0f

        for (pattern in catDef.patterns) {
            val match = pattern.regex.find(text) ?: pattern.regex.find(textLower)
            if (match != null) {
                findings.add(Finding(
                    patternDescription = pattern.description,
                    matchedText = match.value.take(80),
                    signalType = pattern.signalType,
                    weight = pattern.weight
                ))
                matchedSignalTypes.add(pattern.signalType)
                rawScore += pattern.weight
            }
        }

        // Must meet minimum signal count
        if (findings.size < catDef.minSignals) return null

        // Apply combo multipliers
        var comboMultiplier = 1f
        for (combo in catDef.combos) {
            if (matchedSignalTypes.containsAll(combo.requiredTypes)) {
                comboMultiplier = maxOf(comboMultiplier, combo.multiplier)
            }
        }
        val adjustedScore = rawScore * comboMultiplier

        // Apply user feedback adjustment
        val feedbackAdj = feedbackAdjustments[catDef.category] ?: 0f
        val finalScore = adjustedScore + feedbackAdj

        // Must meet threshold
        if (finalScore < catDef.baseThreshold) return null

        // Calculate confidence (sigmoid-like mapping of score to 0–1)
        val confidence = (finalScore / (finalScore + 1.0f)).coerceIn(0f, 0.99f)

        // Must meet confidence gate
        if (confidence < 0.35f) return null

        // Determine severity based on score and category risk
        val severity = when {
            confidence >= 0.8f || catDef.category.riskTier == "CRITICAL" && confidence >= 0.6f -> Severity.CRITICAL
            confidence >= 0.6f || catDef.category.riskTier == "HIGH" && confidence >= 0.45f -> Severity.HIGH
            confidence >= 0.4f -> Severity.MEDIUM
            else -> Severity.LOW
        }

        // Build summary
        val topFindings = findings.sortedByDescending { it.weight }.take(3)
        val summary = "${catDef.category.label}: ${topFindings.joinToString("; ") { it.patternDescription }}"

        return ScamVerdict(
            category = catDef.category,
            confidence = confidence,
            severity = severity,
            summary = summary,
            findings = findings,
            advice = ScamAdvice.getAdvice(catDef.category),
            rawScore = finalScore
        )
    }

    /**
     * Called by MessageScreener for every screened message: counts it, and when the category engine
     * reaches a confident verdict records it in the detection history (the alert itself is raised by
     * MessageScreener, so there is exactly one notification per message).
     */
    fun observe(sender: String, text: String) {
        try {
            bumpScanned()
            val v = analyze(text) ?: return
            if (v.confidence < 0.7f) return
            addToHistory(DetectionRecord(
                category = v.category.name, severity = v.severity.name, confidence = v.confidence,
                summary = v.summary, senderInfo = sender, messageExcerpt = text.take(200),
            ))
        } catch (e: Throwable) {
            runCatching { app.vigil.security.core.CrashReporter.recordCaught("ScamIntelligence.observe", e) }
        }
    }


    /**
     * Manual check: user pastes a message to verify. Counted as scanned; a confident hit is
     * saved to the history with sender "Manual check" so the user can find it again.
     */
    fun manualCheck(text: String): ScamVerdict? {
        bumpScanned()
        val v = analyze(text) ?: return null
        if (v.confidence >= 0.5f) addToHistory(DetectionRecord(
            category = v.category.name, severity = v.severity.name, confidence = v.confidence,
            summary = v.summary, senderInfo = "Manual check", messageExcerpt = text.take(200),
        ))
        return v
    }

    /**
     * User feedback on a stored detection: confirmed scam (true) or false positive (false).
     * Adjusts that category's sensitivity, persists it, and marks the history record.
     */
    fun submitFeedback(record: DetectionRecord, isScam: Boolean) {
        val cat = ScamCategory.entries.firstOrNull { it.name == record.category }
        if (cat != null) submitFeedback(cat, isScam)
        synchronized(this) {
            _history.value = _history.value.map { if (it.timestamp == record.timestamp && it.category == record.category) it.copy(userFeedback = if (isScam) 1 else -1) else it }
            saveHistory(); updateStats()
        }
    }

    fun submitFeedback(category: ScamCategory, isScam: Boolean) {
        val adj = feedbackAdjustments.getOrDefault(category, 0f)
        feedbackAdjustments[category] = if (isScam) {
            (adj + 0.05f).coerceAtMost(0.3f) // Slightly increase sensitivity
        } else {
            (adj - 0.1f).coerceAtLeast(-0.5f) // Decrease sensitivity more aggressively for FPs
        }
        if (::appCtx.isInitialized) saveFeedbackAdjustments(appCtx)
    }

    /** Remove one detection from the history. */
    @Synchronized fun deleteRecord(record: DetectionRecord) {
        _history.value = _history.value.filterNot { it.timestamp == record.timestamp && it.category == record.category }
        saveHistory(); updateStats()
    }

    @Synchronized fun clearHistory() {
        _history.value = emptyList(); saveHistory(); updateStats()
    }

    // --- History management ---

    @Synchronized
    private fun addToHistory(record: DetectionRecord) {
        val current = _history.value.toMutableList()
        current.add(0, record)
        if (current.size > 500) current.subList(500, current.size).clear()
        _history.value = current
        saveHistory()
        updateStats()
    }

    private fun updateStats() {
        val all = _history.value
        _stats.value = Stats(
            totalScanned = maxOf(scannedCount, all.size),
            totalDetected = all.count { it.userFeedback >= 0 },   // confirmed false positives don't count as catches
            byCategory = all.filter { it.userFeedback >= 0 }.groupBy { it.category }.mapValues { it.value.size },
        )
    }

    private fun loadHistory() {
        if (!::historyFile.isInitialized || !historyFile.exists()) return
        runCatching {
            _history.value = json.decodeFromString<List<DetectionRecord>>(historyFile.readText())
            updateStats()
        }
    }

    private fun saveHistory() {
        if (!::historyFile.isInitialized) return
        runCatching {
            historyFile.writeText(json.encodeToString(_history.value))
        }
    }

    private fun loadFeedbackAdjustments(ctx: Context) {
        val sp = ctx.getSharedPreferences("scam_intel_feedback", Context.MODE_PRIVATE)
        for (cat in ScamCategory.entries) {
            val adj = sp.getFloat("adj_${cat.name}", 0f)
            if (adj != 0f) feedbackAdjustments[cat] = adj
        }
    }

    fun saveFeedbackAdjustments(ctx: Context) {
        val sp = ctx.getSharedPreferences("scam_intel_feedback", Context.MODE_PRIVATE)
        sp.edit().apply {
            feedbackAdjustments.forEach { (cat, adj) -> putFloat("adj_${cat.name}", adj) }
            apply()
        }
    }
}
