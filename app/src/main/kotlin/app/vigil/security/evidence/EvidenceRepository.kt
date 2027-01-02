package app.vigil.security.evidence

import android.content.Context
import app.vigil.security.core.PrivateRecords
import android.util.Log
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/**
 * Evidence-first repository with integrity verification and chain-of-custody.
 *
 * - Preserves original events, timestamps, indicators, sources, hashes,
 *   analysis results, confidence, device context and response history
 * - Tamper-evident audit history (hash chain)
 * - Controlled export
 * - Distinguishes OBSERVED / SUSPECTED / CORROBORATED / CONFIRMED
 * - AI predictions are never treated as forensic proof
 */
object EvidenceRepository {

    private const val TAG = "EvidenceRepo"
    private val mutex = Mutex()
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }

    private lateinit var storeFile: PrivateRecords
    val storageError: Boolean get() = ::storeFile.isInitialized && storeFile.error
    private lateinit var chainFile: File
    private val records = ConcurrentHashMap<String, EvidenceRecord>()
    private var lastChainHash: String = "GENESIS"
    /** Where custody entries of removed records were: previous hash to last hash of each removed run. */
    private val pruned = HashMap<String, String>()
    @Volatile private var loading: CountDownLatch? = null
    /** Above this, the oldest routine records are removed. See [prune]. */
    internal const val MAX_RECORDS = 2000

    enum class FindingStrength {
        OBSERVED,       // Raw sensor / log observation
        SUSPECTED,      // Heuristic or low-confidence model
        CORROBORATED,   // Multiple independent signals agree
        CONFIRMED       // Human analyst or cryptographic proof
    }

    @Serializable
    data class EvidenceRecord(
        val id: String,
        val createdAt: Long,
        val kind: String,                       // mirrors EventKind or custom
        val title: String,
        val originalPayload: String,            // redacted if necessary
        val payloadHash: String,                // SHA-256 of originalPayload
        val indicators: List<String>,
        val sources: List<String>,
        val analysisResults: List<AnalysisResult>,
        val confidence: Float,
        val strength: FindingStrength,
        val deviceContext: Map<String, String>,
        val incidentId: String? = null,
        val responseHistory: List<ResponseEntry> = emptyList(),
        val chainOfCustody: List<CustodyEntry> = emptyList(),
        val retentionUntil: Long? = null
    )

    @Serializable
    data class AnalysisResult(
        val engine: String,
        val ts: Long,
        val result: String,
        val score: Float? = null,
        val isAiPrediction: Boolean = false     // AI output is never forensic proof
    )

    @Serializable
    data class ResponseEntry(
        val ts: Long,
        val action: String,
        val outcome: String,
        val actor: String
    )

    @Serializable
    data class CustodyEntry(
        val ts: Long,
        val actor: String,
        val action: String,                     // "created", "viewed", "exported", "sealed"
        val prevHash: String,
        val entryHash: String
    )

    @Serializable
    data class IntegrityReport(
        val valid: Boolean,
        val totalRecords: Int,
        val brokenLinks: List<String>,
        val lastHash: String
    )

    fun init(ctx: Context) {
        storeFile = PrivateRecords(File(ctx.filesDir, "evidence.vjson"))
        chainFile = File(ctx.filesDir, "evidence.chain")
        // Read off the caller's thread. The lock is taken before this returns, so nothing can be saved over an unread file.
        if (!mutex.tryLock()) return
        val latch = CountDownLatch(1)
        loading = latch
        thread(name = "vigil-evidence") {
            try {
                load()
                Log.i(TAG, "EvidenceRepository ready (${records.size} records)")
            } finally { latch.countDown(); mutex.unlock() }
        }
    }

    /** Blocks until the stored records have been read. */
    fun awaitLoaded() { runCatching { loading?.await(30, TimeUnit.SECONDS) } }

    /**
     * Store a new evidence record. Payload is hashed; chain-of-custody entry is appended.
     */
    suspend fun store(
        kind: String,
        title: String,
        originalPayload: String,
        indicators: List<String> = emptyList(),
        sources: List<String> = emptyList(),
        analysis: List<AnalysisResult> = emptyList(),
        confidence: Float = 0.5f,
        strength: FindingStrength = FindingStrength.OBSERVED,
        deviceContext: Map<String, String> = emptyMap(),
        incidentId: String? = null,
        actor: String = "system"
    ): EvidenceRecord = mutex.withLock {
        val now = System.currentTimeMillis()
        val id = "ev-${UUID.randomUUID().toString().take(12)}"
        val payloadHash = sha256(originalPayload)

        val custody = appendCustody(actor, "created", id)

        val record = EvidenceRecord(
            id = id,
            createdAt = now,
            kind = kind,
            title = title,
            originalPayload = originalPayload,
            payloadHash = payloadHash,
            indicators = indicators,
            sources = sources,
            analysisResults = analysis,
            confidence = confidence.coerceIn(0f, 1f),
            strength = if (strength == FindingStrength.CORROBORATED &&
                (sources.filter { it.isNotBlank() }.distinct().size < 2 ||
                    analysis.filterNot { it.isAiPrediction }.map { it.engine }.distinct().size < 2))
                FindingStrength.SUSPECTED else strength,
            deviceContext = deviceContext,
            incidentId = incidentId,
            chainOfCustody = listOf(custody)
        )
        records[id] = record
        prune(keep = id)
        persist()
        record
    }

    /**
     * Append an analysis result. AI predictions are flagged and cannot raise strength to CONFIRMED.
     */
    suspend fun addAnalysis(
        id: String,
        engine: String,
        result: String,
        score: Float? = null,
        isAiPrediction: Boolean = false,
        actor: String = "system"
    ): EvidenceRecord? = mutex.withLock {
        val existing = records[id] ?: return null
        val ar = AnalysisResult(engine, System.currentTimeMillis(), result, score, isAiPrediction)
        val newStrength = when {
            isAiPrediction -> existing.strength   // AI cannot elevate to CONFIRMED
            existing.strength == FindingStrength.OBSERVED -> FindingStrength.SUSPECTED
            // A second analysis cannot establish independent observations.
            existing.strength == FindingStrength.SUSPECTED -> FindingStrength.SUSPECTED
            else -> existing.strength
        }
        val custody = appendCustody(actor, "analysis:$engine", id)
        val updated = existing.copy(
            analysisResults = existing.analysisResults + ar,
            strength = newStrength,
            chainOfCustody = existing.chainOfCustody + custody
        )
        records[id] = updated
        persist()
        updated
    }

    /**
     * Record a response action against this evidence.
     */
    suspend fun recordResponse(
        id: String,
        action: String,
        outcome: String,
        actor: String = "system"
    ): EvidenceRecord? = mutex.withLock {
        val existing = records[id] ?: return null
        val entry = ResponseEntry(System.currentTimeMillis(), action, outcome, actor)
        val custody = appendCustody(actor, "response:$action", id)
        val updated = existing.copy(
            responseHistory = existing.responseHistory + entry,
            chainOfCustody = existing.chainOfCustody + custody
        )
        records[id] = updated
        persist()
        updated
    }

    /**
     * Verify integrity of the hash chain and payload hashes.
     */
    suspend fun reviewedSnapshot(): Pair<List<EvidenceRecord>, IntegrityReport> = mutex.withLock {
        check(loading?.count == 0L) { "Evidence is not loaded" }
        all() to verifyIntegrity()
    }

    fun verifyIntegrity(): IntegrityReport {
        awaitLoaded()
        val broken = mutableListOf<String>()
        if (storageError) broken += "Evidence storage unavailable. The previous file was preserved."
        var prev = "GENESIS"
        // Multiple actions can have identical timestamps. Follow the recorded links in order.
        val remaining = records.values.flatMap { it.chainOfCustody }.groupBy { it.prevHash }.toMutableMap()
        val gaps = HashMap(pruned)
        while (true) {
            val next = remaining.remove(prev)
            if (next == null) { prev = gaps.remove(prev) ?: break; continue }
            if (next.size != 1) {
                broken += "Multiple custody entries after $prev"
                break
            }
            val c = next.single()
            val recomputed = sha256("${c.ts}|${c.actor}|${c.action}|${c.prevHash}")
            if (recomputed != c.entryHash) {
                broken += "hash-mismatch at ${c.entryHash}"
            }
            prev = c.entryHash
        }
        if (remaining.isNotEmpty() || prev != lastChainHash) broken += "Incomplete custody chain"
        // Also verify payload hashes
        for (r in records.values) {
            if (sha256(r.originalPayload) != r.payloadHash) {
                broken += "payload-tamper ${r.id}"
            }
        }
        return IntegrityReport(
            valid = broken.isEmpty(),
            totalRecords = records.size,
            brokenLinks = broken,
            lastHash = lastChainHash
        )
    }

    fun get(id: String): EvidenceRecord? { awaitLoaded(); return records[id] }
    fun all(): List<EvidenceRecord> { awaitLoaded(); return records.values.sortedByDescending { it.createdAt } }
    fun forIncident(incidentId: String): List<EvidenceRecord> =
        all().filter { it.incidentId == incidentId }

    /**
     * Controlled export — returns JSON of selected records with custody intact.
     * Does not remove the original records.
     */
    suspend fun export(ids: List<String>, actor: String = "analyst"): String = mutex.withLock {
        val selected = ids.distinct().mapNotNull { records[it] }
        for (r in selected) {
            val custody = appendCustody(actor, "exported", r.id)
            records[r.id] = r.copy(chainOfCustody = r.chainOfCustody + custody)
        }
        persist()
        json.encodeToString(selected.map { records.getValue(it.id) })
    }

    // ── Internal ────────────────────────────────────────────────────────────

    private fun appendCustody(actor: String, action: String, ref: String): CustodyEntry {
        val now = System.currentTimeMillis()
        val recordedAction = "$action:$ref"
        val entryHash = sha256("$now|$actor|$recordedAction|$lastChainHash")
        val entry = CustodyEntry(now, actor, recordedAction, lastChainHash, entryHash)
        lastChainHash = entryHash

        return entry
    }

    /**
     * Only routine records go: seen once, part of no incident, never acted on, analysed further or exported. Anything
     * else stays however old it is. The custody chain keeps a note of each gap, so it can still be checked.
     */
    private fun prune(keep: String) {
        val over = records.size - MAX_RECORDS
        if (over <= 0) return
        records.values.asSequence()
            .filter { it.id != keep && it.strength == FindingStrength.OBSERVED && it.incidentId == null && it.responseHistory.isEmpty() && it.chainOfCustody.size == 1 }
            .sortedBy { it.createdAt }.take(over).toList()
            .forEach { r ->
                records.remove(r.id)
                val c = r.chainOfCustody.single()
                // Join with a gap just before or after, so the list of gaps stays short.
                val from = pruned.entries.firstOrNull { it.value == c.prevHash }?.key ?: c.prevHash
                val to = pruned.remove(c.entryHash) ?: c.entryHash
                pruned[from] = to
            }
    }

    @Serializable private data class Snapshot(val tip: String, val entries: List<EvidenceRecord>, val pruned: Map<String, String> = emptyMap())

    private fun load() {
        if (!::storeFile.isInitialized) return
        runCatching {
            val snapshot = storeFile.read { text ->
                if (text.trimStart().startsWith("[")) {
                    val tip = if (chainFile.exists()) chainFile.readText().trim() else "GENESIS"
                    Snapshot(tip, json.decodeFromString<List<EvidenceRecord>>(text))
                } else json.decodeFromString<Snapshot>(text)
            } ?: return
            lastChainHash = snapshot.tip
            records.clear()
            pruned.clear()
            pruned.putAll(snapshot.pruned)
            snapshot.entries.forEach { records[it.id] = it }
            if (chainFile.exists()) persist()
        }.onFailure { Log.w(TAG, "Failed to load evidence") }
    }

    private fun persist() {
        if (!::storeFile.isInitialized) return
        runCatching {
            storeFile.write(json.encodeToString(Snapshot(lastChainHash, records.values.toList(), pruned.toMap())))
            if (chainFile.exists()) chainFile.delete()
        }.onFailure { Log.w(TAG, "Failed to persist evidence") }
    }

    private fun sha256(s: String): String {
        val md = MessageDigest.getInstance("SHA-256")
        return md.digest(s.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
    }
}
