package app.vigil.security.threatintel

import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.util.concurrent.ConcurrentHashMap

/** One source's statement kept on the phone. */
@Serializable
data class LocalSource(
    val name: String,
    /** 0 to 100 as stated by the source. */
    val conf: Int,
    /** When it was first recorded or last changed. */
    val at: Long,
    /** Unix ms after which this statement no longer counts; 0 means no expiry. */
    val exp: Long = 0,
    val ref: String = "",
)

/** One indicator recorded on this phone (not from the signed pack), with every source that named it. */
@Serializable
data class LocalRecord(
    val kind: IntelKind,
    val key: String,
    val sources: List<LocalSource>,
    val first: Long,
    val last: Long,
    val tags: List<String> = emptyList(),
    val note: String = "",
) {
    val id: String get() = kind.name + "|" + key
    fun live(now: Long): List<LocalSource> = sources.filter { it.exp == 0L || it.exp > now }
    /** What this record is worth with the caps applied. */
    fun score(now: Long): Int = IntelFusion.score(live(now).map { IntelFusion.weight(it.conf, IntelFusion.classOfLocal(it.name)) })
}

/** Named blobs of text kept safe by the caller. On the phone each is one encrypted file; in tests it is a map. */
interface IntelBlobs {
    /** The stored text, or null if nothing is stored. Throws if what is stored cannot be read. */
    fun read(name: String): String?
    fun write(name: String, text: String)
    /** Forgets the blob, including one that could not be read, so the name can be written again. */
    fun delete(name: String)
}

/** One entry of a complete third-party list handed to [LocalIntelStore.replaceSource]. */
data class SourceEntry(val kind: IntelKind, val value: String, val conf: Int, val exp: Long = 0, val note: String = "", val ref: String = "")

/**
 * Indicators recorded on this phone: the person's own reports, an optional public list, and anything kept from an
 * older version. Indicators of the signed pack are NOT stored here; the pack client keeps the verified pack and hands
 * it to the engine at every start.
 *
 * Saving is incremental. The full set lives in a base blob; a change is appended to a small journal blob, so a single
 * report rewrites a few hundred bytes, not the whole store. When the journal has grown past [journalMax] changes the
 * base is rewritten once and the journal emptied. Base and journal carry a generation number and a journal is only
 * replayed over the base it was written for, so a crash between the two writes can neither lose nor undo a change.
 */
class LocalIntelStore(
    private val blobs: IntelBlobs?,
    private val clock: () -> Long = System::currentTimeMillis,
    val maxRecords: Int = 20_000,
    private val journalMax: Int = 64,
) {
    @Serializable private data class Base(val v: Int = 1, val gen: Long = 0, val records: List<LocalRecord> = emptyList())
    @Serializable private data class Op(val put: LocalRecord? = null, val del: String? = null)
    @Serializable private data class Journal(val v: Int = 1, val gen: Long = 0, val ops: List<Op> = emptyList())

    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = false }
    private val byKind: Array<ConcurrentHashMap<String, LocalRecord>> = Array(IntelKind.entries.size) { ConcurrentHashMap() }
    private val journal = ArrayList<Op>()
    /** Generation of the saved base. A journal belongs to exactly one generation. */
    private var gen = 0L
    /** Set when a base rewrite failed: the next change tries the rewrite again instead of journaling past it. */
    private var needsCompact = false
    /** True once the saved store has been read. Until then, and if it cannot be read, changes stay in memory only. */
    @Volatile private var canSave = false

    /** Plain-words description of the last storage problem, or null. */
    @Volatile var problem: String? = null
        private set

    /** Total writes since start, for tests that check saving is incremental. */
    var baseWrites = 0; private set
    var journalWrites = 0; private set

    val size: Int get() = byKind.sumOf { it.size }
    fun size(kind: IntelKind): Int = byKind[kind.ordinal].size
    fun get(kind: IntelKind, key: String): LocalRecord? = byKind[kind.ordinal].let { if (it.isEmpty()) null else it[key] }
    fun all(): List<LocalRecord> = byKind.flatMap { it.values }
    fun all(kind: IntelKind): List<LocalRecord> = byKind[kind.ordinal].values.toList()

    /**
     * Loads the saved store. Returns false when the base could not be read; the store then works from memory only
     * until [reset] is called. A journal that cannot be read is dropped (it holds at most [journalMax] recent changes).
     * Anything recorded before this call (the app was still starting) is merged in and saved with the rest.
     */
    @Synchronized fun open(): Boolean {
        val b = blobs ?: return true
        val early = all()
        val base = try { b.read(BASE)?.let { json.decodeFromString<Base>(it) } } catch (t: Throwable) {
            canSave = false
            problem = "ShieldLark could not open the threat details saved on this phone."
            return false
        }
        byKind.forEach { it.clear() }
        gen = base?.gen ?: 0L
        base?.records?.forEach { byKind[it.kind.ordinal][it.key] = it }
        val saved = try { b.read(JOURNAL)?.let { json.decodeFromString<Journal>(it) } } catch (t: Throwable) {
            runCatching { b.delete(JOURNAL) }
            null
        }
        journal.clear()
        // A journal from an older generation was already folded into this base; replaying it would undo newer changes.
        if (saved != null && saved.gen == gen) { saved.ops.forEach { apply(it) }; journal.addAll(saved.ops) }
        canSave = true
        problem = null
        val ops = ArrayList<Op>(dropExpired())
        for (rec in early) {
            val old = byKind[rec.kind.ordinal][rec.key]
            val merged = if (old == null) rec else old.copy(
                sources = (old.sources.filter { o -> rec.sources.none { it.name.equals(o.name, ignoreCase = true) } } + rec.sources).takeLast(MAX_SOURCES),
                last = maxOf(old.last, rec.last), note = rec.note.ifBlank { old.note })
            byKind[rec.kind.ordinal][rec.key] = merged
            ops += Op(put = merged)
        }
        if (size > maxRecords) { evictOver(); compact() } else if (ops.isNotEmpty()) commit(ops)
        return true
    }

    /**
     * Throws away the saved files (after they proved unreadable twice) so that saving works again. What was recorded
     * in memory during this run is kept and becomes the new saved store.
     */
    @Synchronized fun reset() {
        journal.clear()
        gen = 0L
        needsCompact = false
        blobs?.let { b -> runCatching { b.delete(BASE) }; runCatching { b.delete(JOURNAL) } }
        canSave = true
        problem = null
        if (size > 0) compact()
    }

    /**
     * Records that [sourceName] named an indicator. The same source naming it again updates that source's entry rather
     * than adding a second one. Returns the stored record, or null when the value is not a valid indicator of [kind].
     */
    @Synchronized fun put(
        kind: IntelKind, rawValue: String, sourceName: String, confidence: Int,
        expiresAt: Long = 0, reference: String = "", tags: List<String> = emptyList(), note: String = "",
    ): LocalRecord? {
        val key = IntelNorm.key(kind, rawValue) ?: return null
        val name = IntelFusion.cleanName(sourceName).ifEmpty { return null }
        val now = clock()
        val src = LocalSource(name, confidence.coerceIn(1, 100), now, maxOf(expiresAt, 0), reference.take(200))
        val old = byKind[kind.ordinal][key]
        val rec = if (old == null) LocalRecord(kind, key, listOf(src), now, now, tags.take(8), note.take(MAX_NOTE))
        else old.copy(
            sources = (old.sources.filterNot { it.name.equals(name, ignoreCase = true) } + src).takeLast(MAX_SOURCES),
            last = now,
            tags = (old.tags + tags).distinct().take(8),
            note = note.take(MAX_NOTE).ifBlank { old.note },
        )
        byKind[kind.ordinal][key] = rec
        val ops = arrayListOf(Op(put = rec))
        if (size > maxRecords) { evictOver(keep = rec.id); compact() } else commit(ops)
        return rec
    }

    /**
     * Makes this store hold exactly [entries] for the complete list published by [sourceName]: new entries are added,
     * changed ones updated, and entries the list no longer contains lose this source (and go, if it was their only one).
     * Only real differences are saved, so refreshing an unchanged list writes nothing. Returns how many records changed.
     */
    @Synchronized fun replaceSource(sourceName: String, entries: List<SourceEntry>): Int {
        val name = IntelFusion.cleanName(sourceName).ifEmpty { return 0 }
        val now = clock()
        val wanted = HashMap<String, Pair<IntelKind, SourceEntry>>()
        for (e in entries) { val k = IntelNorm.key(e.kind, e.value) ?: continue; wanted[e.kind.name + "|" + k] = e.kind to e.copy(value = k) }
        val ops = ArrayList<Op>()
        for (rec in all()) {
            val mine = rec.sources.firstOrNull { it.name.equals(name, ignoreCase = true) } ?: continue
            if (wanted.containsKey(rec.id)) continue
            val rest = rec.sources - mine
            if (rest.isEmpty()) { byKind[rec.kind.ordinal].remove(rec.key); ops += Op(del = rec.id) }
            else rec.copy(sources = rest, last = now).also { byKind[rec.kind.ordinal][rec.key] = it; ops += Op(put = it) }
        }
        for ((_, pair) in wanted) {
            val (kind, e) = pair
            val conf = e.conf.coerceIn(1, 100); val exp = maxOf(e.exp, 0); val note = e.note.take(MAX_NOTE); val ref = e.ref.take(200)
            val old = byKind[kind.ordinal][e.value]
            val mine = old?.sources?.firstOrNull { it.name.equals(name, ignoreCase = true) }
            if (old != null && mine != null && mine.conf == conf && mine.exp == exp && mine.ref == ref && (note.isBlank() || old.note == note)) continue
            val src = LocalSource(name, conf, now, exp, ref)
            val rec = if (old == null) LocalRecord(kind, e.value, listOf(src), now, now, note = note)
            else old.copy(sources = (old.sources.filterNot { it.name.equals(name, ignoreCase = true) } + src).takeLast(MAX_SOURCES), last = now, note = note.ifBlank { old.note })
            byKind[kind.ordinal][e.value] = rec
            ops += Op(put = rec)
        }
        if (ops.isEmpty()) return 0
        if (size > maxRecords) { evictOver(); compact() } else commit(ops)
        return ops.size
    }

    /** Removes everything [sourceName] contributed (the person switched that list off). Returns how many records changed. */
    @Synchronized fun removeSource(sourceName: String): Int = replaceSource(sourceName, emptyList())

    /** Drops statements that have expired, and records left with none. Returns how many records changed. */
    @Synchronized fun prune(): Int {
        val ops = dropExpired()
        if (ops.isNotEmpty()) commit(ops)
        return ops.size
    }

    private fun dropExpired(): List<Op> {
        val now = clock()
        val ops = ArrayList<Op>()
        for (rec in all()) {
            val live = rec.live(now)
            if (live.size == rec.sources.size) continue
            if (live.isEmpty()) { byKind[rec.kind.ordinal].remove(rec.key); ops += Op(del = rec.id) }
            else rec.copy(sources = live).also { byKind[rec.kind.ordinal][rec.key] = it; ops += Op(put = it) }
        }
        return ops
    }

    /**
     * Takes over the plaintext store written by versions up to 2.1.84. Left behind on purpose: the built-in sample
     * entries ("local-seed": malware.test, phishing.test, c2.test), anything already expired, entries that said nothing
     * bad, and sources [keepSource] turns down. Returns how many records were taken over. Throws if the text is not
     * the old format, so the caller can tell a damaged file from an empty one.
     */
    @Synchronized fun importLegacy(plaintext: String, keepSource: (String) -> Boolean = { true }): Int {
        val old = json.decodeFromString<List<LegacyIndicator>>(plaintext)
        val now = clock()
        var taken = 0
        val ops = ArrayList<Op>()
        for (li in old) {
            if (li.verdict != "MALICIOUS" && li.verdict != "SUSPICIOUS") continue
            if (li.sources.any { it.name == LEGACY_SEED } || "seed" in li.tags) continue
            val exp = li.expiresAt ?: 0L
            if (exp in 1..now) continue
            val kind = IntelKind.entries.firstOrNull { it.name == li.type } ?: continue
            val key = IntelNorm.key(kind, li.value) ?: continue
            val sources = li.sources.filter { it.name.isNotBlank() && keepSource(it.name) }
                .map { LocalSource(IntelFusion.cleanName(it.name), Math.round(it.confidence * 100f).coerceIn(1, 100), it.observedAt, exp, it.reference.take(200)) }
                .filter { it.name.isNotEmpty() }.distinctBy { it.name.lowercase() }
            if (sources.isEmpty()) continue
            val existing = byKind[kind.ordinal][key]
            val merged = if (existing == null) LocalRecord(kind, key, sources.takeLast(MAX_SOURCES), li.firstSeen, li.lastSeen, li.tags.take(8), li.notes.take(MAX_NOTE))
            else existing.copy(sources = (sources.filter { s -> existing.sources.none { it.name.equals(s.name, ignoreCase = true) } } + existing.sources).takeLast(MAX_SOURCES))
            if (merged != existing) { byKind[kind.ordinal][key] = merged; ops += Op(put = merged) }
            taken++
        }
        if (ops.isNotEmpty()) { evictOver(); compact() }
        return taken
    }

    /** True when what is in memory is also being saved (or there is nowhere to save, as in tests). */
    val healthy: Boolean get() = blobs == null || (canSave && problem == null)

    private fun apply(op: Op) {
        op.put?.let { byKind[it.kind.ordinal][it.key] = it }
        op.del?.let { id -> val kind = IntelKind.entries.firstOrNull { it.name == id.substringBefore('|') } ?: return; byKind[kind.ordinal].remove(id.substringAfter('|')) }
    }

    /** Over the limit: expired entries go first, then the least certain, then the oldest. [keep] is never evicted. */
    private fun evictOver(keep: String? = null) {
        if (size <= maxRecords) return
        val now = clock()
        val order = all().filter { it.id != keep }.sortedWith(compareBy<LocalRecord> { it.score(now) }.thenBy { it.last }.thenBy { it.id })
        var over = size - maxRecords
        for (rec in order) { if (over <= 0) break; byKind[rec.kind.ordinal].remove(rec.key); over-- }
    }

    private fun commit(ops: List<Op>) {
        val b = blobs ?: return
        if (!canSave) return
        if (needsCompact || journal.size + ops.size > journalMax) { compact(); return }
        // The changes join the in-memory journal first, so a failed write is carried by the next one.
        journal.addAll(ops)
        try { b.write(JOURNAL, json.encodeToString(Journal(gen = gen, ops = journal))); journalWrites++; problem = null }
        catch (t: Throwable) { problem = SAVE_PROBLEM }
    }

    private fun compact() {
        val b = blobs ?: return
        if (!canSave) return
        try {
            b.write(BASE, json.encodeToString(Base(gen = gen + 1, records = all().sortedBy { it.id }))); baseWrites++
            gen++
            journal.clear()
            needsCompact = false
            problem = null
        } catch (t: Throwable) { needsCompact = true; problem = SAVE_PROBLEM; return }
        // If this second write fails, the journal still on disk belongs to the previous generation and is ignored.
        try { b.write(JOURNAL, json.encodeToString(Journal(gen = gen))); journalWrites++ } catch (t: Throwable) { problem = SAVE_PROBLEM }
    }

    @Serializable private data class LegacySource(val name: String = "", val confidence: Float = 0f, val observedAt: Long = 0, val reference: String = "")
    @Serializable private data class LegacyIndicator(
        val type: String = "", val value: String = "", val verdict: String = "UNKNOWN",
        val sources: List<LegacySource> = emptyList(), val firstSeen: Long = 0, val lastSeen: Long = 0,
        val expiresAt: Long? = null, val tags: List<String> = emptyList(), val notes: String = "",
    )

    companion object {
        const val BASE = "threat_intel_local.vjson"
        const val JOURNAL = "threat_intel_journal.vjson"
        const val LEGACY_SEED = "local-seed"
        private const val MAX_SOURCES = 8
        private const val MAX_NOTE = 200
        private const val SAVE_PROBLEM = "ShieldLark could not save threat details on this phone. They are kept until the app closes and saving is tried again at the next change."
    }
}
