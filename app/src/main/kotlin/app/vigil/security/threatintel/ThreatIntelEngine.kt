package app.vigil.security.threatintel

import android.content.Context
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.PrivateRecords
import app.vigil.security.knowledge.PackIndicator
import app.vigil.security.ml.UrlFeaturizer
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import java.io.File
import java.security.MessageDigest
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Vigil's threat intelligence, as the rest of the app uses it.
 *
 * Where the knowledge comes from:
 *  - The signed knowledge pack from Vigil's server (the normal path). The pack client verifies it and hands its
 *    indicators to [applyPack] at every start and after every download; they are held in memory in a compact index.
 *  - What this phone records itself: the person's own reports and, if switched on, CISA's public list of exploited
 *    flaws. These are kept in encrypted files and saved incrementally.
 *
 * What it does with it: every source's confidence is fused into one 0-100 score with a source count, and the link
 * checker, file scanner, DNS Guard and number screening ask it through the fast check functions below. The rules
 * (see IntelBand) are: unknown is never malicious, one weak source is a hint, and only the signed list can prove.
 *
 * All decision logic is in the pure classes of this package (IntelCore and friends); this object adds Android storage.
 */
object ThreatIntelEngine {

    enum class IndicatorType {
        URL, DOMAIN, IP, FILE_HASH, APK_HASH, CERT_FP, PHISHING, MALWARE, C2, VULNERABILITY, CAMPAIGN, PHONE
    }

    enum class Verdict {
        UNKNOWN,        // No evidence: never treated as clean or as malicious
        SUSPICIOUS,     // Listed, but short of proof (a hint or a likely threat)
        MALICIOUS,      // Proof: fused score 80 or more, backed by the signed list
        BENIGN          // Kept so older code compiles. Nothing in threat intelligence can mark something safe.
    }

    @Serializable
    data class Indicator(
        val id: String,                     // type:normalized_value
        val type: IndicatorType,
        val value: String,
        val verdict: Verdict,
        val reputation: Float,              // -1.0 (malicious) … +1.0 (benign)
        val confidence: Float,              // 0.0 – 1.0 (the fused score / 100)
        val sources: List<SourceAttribution>,
        val firstSeen: Long,
        val lastSeen: Long,
        val expiresAt: Long? = null,
        val tags: List<String> = emptyList(),
        val notes: String = "",
        val history: List<HistoryEntry> = emptyList()
    )

    @Serializable
    data class SourceAttribution(
        val name: String,
        val confidence: Float,
        val observedAt: Long,
        val reference: String = ""
    )

    @Serializable
    data class HistoryEntry(
        val ts: Long,
        val action: String,
        val detail: String
    )

    @Serializable
    data class LookupResult(
        val indicator: Indicator?,
        val verdict: Verdict,
        val reputation: Float,
        val confidence: Float,
        val offline: Boolean,
        val explanation: String,
        /** The fused score, 0 to 100. */
        val score: Int = 0,
        /** How many distinct sources list it. */
        val sourceCount: Int = 0,
        val sources: List<String> = emptyList()
    )

    private const val PREFS = "threat_intel_state"
    private const val KEY_STRIKES = "store_strikes"
    private const val KEY_PACK_VERSION = "pack_version"
    private const val KEY_PACK_SINCE = "pack_since"
    private const val KEY_SEED_SINCE = "seed_since"
    private const val LEGACY_FILE = "threat_intel.vjson"

    /** Encrypted files in the app's private folder, one per name, through PrivateRecords (one Keystore key each). */
    private object Blobs : IntelBlobs {
        @Volatile var dir: File? = null
        private val open = HashMap<String, PrivateRecords>()
        private fun records(name: String): PrivateRecords = synchronized(open) {
            open.getOrPut(name) { PrivateRecords(File(checkNotNull(dir) { "storage is not ready" }, name)) }
        }
        override fun read(name: String): String? = records(name).read { it }
        override fun write(name: String, text: String) = records(name).write(text)
        override fun delete(name: String) {
            val d = dir ?: return
            synchronized(open) {
                File(d, name).delete()
                // PrivateRecords only writes after a successful read; reading the now-missing file makes it writable.
                open[name] = PrivateRecords(File(d, name)).also { it.read { text -> text } }
            }
        }
    }

    /** Whole-site listings Vigil refuses to act on: the built-in well-known sites and shared hosting platforms. */
    private fun isProtectedSite(domain: String): Boolean =
        domain in UrlFeaturizer.SHARED_HOSTS || UrlFeaturizer.isAllowlisted(UrlFeaturizer.parse(domain))

    private fun newCore() = IntelCore(blobs = Blobs, protectedDomain = ::isProtectedSite)

    @Volatile private var core: IntelCore = newCore()
    @Volatile private var appCtx: Context? = null

    // One background thread does all file and Keystore work, in order, so screening and app start never wait for it.
    private val io = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "vigil-threat-intel").apply { isDaemon = true } }
    private val ioDispatcher = io.asCoroutineDispatcher()
    private val started = AtomicBoolean(false)
    private val flushPending = AtomicBoolean(false)
    private val failureReported = AtomicBoolean(false)

    private val _revision = MutableStateFlow(0L)
    /** Changes whenever the list, the stored records or the match history change, so a screen knows to refresh. */
    val revision: StateFlow<Long> get() = _revision
    private fun changed() { _revision.value = _revision.value + 1 }

    @Volatile private var packProblem: String? = null
    @Volatile private var packProblemAt = 0L
    @Volatile private var packSince = 0L

    /**
     * Safe to call once from VigilApp.onCreate: it only notes where the files live and returns. Opening the encrypted
     * store, taking over the old plaintext file and loading the match history happen on the background thread.
     */
    fun init(ctx: Context) {
        if (!started.compareAndSet(false, true)) return
        val app = ctx.applicationContext
        appCtx = app
        Blobs.dir = app.filesDir
        io.execute {
            safely("report snapshot") { ReportSnapshot.load(app) }
            safely("open") { openStore(app) }
        }
    }

    private fun openStore(app: Context) {
        val prefs = app.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val legacy = File(app.filesDir, LEGACY_FILE)
        val host = object : IntelHost {
            override fun strikes(): Int = prefs.getInt(KEY_STRIKES, 0)
            override fun setStrikes(n: Int) { if (n == 0) prefs.edit().remove(KEY_STRIKES).apply() else prefs.edit().putInt(KEY_STRIKES, n).apply() }
            override fun readLegacy(): String? = if (legacy.exists()) legacy.readText() else null
            override fun deleteLegacy() { legacy.delete() }
        }
        // A switched-off list's old entries are not carried over: they would never be refreshed.
        val kevOn = ThreatFeedClient.isCisaKevEnabled(app)
        val c = core
        c.start(host) { source -> source != IntelFusion.KEV_SOURCE || kevOn }
        recordPackSince(app, c.pack.version)
        changed()
    }

    // ---------------------------------------------------------------------------------------------
    // Signed pack (contract with the knowledge pack client)
    // ---------------------------------------------------------------------------------------------

    /**
     * Replaces all pack-sourced indicators with [indicators], atomically; indicators from other sources are untouched.
     * Call it from a background thread at start-up (from the stored, verified pack or the seed) and after every
     * download. It never throws and works before or after [init]. Pack indicators are not written to disk here: the
     * pack client already keeps the verified pack, and a second copy would only cost time and storage.
     * [issuedAt] is optional; when given, the screen can show when the list was published.
     */
    fun applyPack(indicators: List<PackIndicator>, packVersion: Int, issuedAt: Long = 0L) {
        try {
            core.applyPack(indicators, packVersion, issuedAt)
            packProblem = null
            appCtx?.let { recordPackSince(it, packVersion) }
            changed()
        } catch (t: Throwable) {
            CrashReporter.recordCaught("ThreatIntelEngine.applyPack", t)
        }
    }

    /** The plan no longer includes knowledge updates: the pack's entries stop counting. What this phone recorded itself stays. */
    fun clearPack() {
        if (core.pack.version < 0) return
        safely("clearPack") { core.applyPack(emptyList(), -1); packSince = 0L; packProblem = null; changed() }
    }

    /**
     * Optional hook for the pack client: say in plain words why the latest update could not be used ("No connection",
     * "The update did not pass its signature check"). Shown on the Threat intelligence screen until a pack is applied.
     */
    fun reportPackProblem(plainReason: String) {
        packProblem = plainReason.trim().take(200).ifEmpty { null }
        packProblemAt = System.currentTimeMillis()
        changed()
    }

    /**
     * Remembers when this version of the list first reached this phone, so the screen can say how old it is. The list
     * built into the app (version 0) has its own entry: at start the pack client may hand over the built-in list and
     * then the downloaded one, and that must not make the downloaded one look brand new every time.
     */
    private fun recordPackSince(app: Context, version: Int) {
        if (version < 0) return
        val prefs = app.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val now = System.currentTimeMillis()
        if (version == 0) {
            if (prefs.getLong(KEY_SEED_SINCE, 0L) == 0L) prefs.edit().putLong(KEY_SEED_SINCE, now).apply()
            packSince = prefs.getLong(KEY_SEED_SINCE, now)
        } else if (prefs.getInt(KEY_PACK_VERSION, -1) != version || prefs.getLong(KEY_PACK_SINCE, 0L) == 0L) {
            prefs.edit().putInt(KEY_PACK_VERSION, version).putLong(KEY_PACK_SINCE, now).apply()
            packSince = now
        } else packSince = prefs.getLong(KEY_PACK_SINCE, 0L)
    }

    // ---------------------------------------------------------------------------------------------
    // Fast checks for the detectors. None of them blocks, uses the network or throws.
    // ---------------------------------------------------------------------------------------------

    /** Link checker: the listing for this site or exact page, or null. */
    internal fun senderHost(host: String): IntelFinding? = safely("senderHost") { core.findHost(host) ?: ReportSnapshot.check(host,true) }

    fun checkLink(host: String, url: String): IntelCore.LinkHit? = safely("checkLink") { core.checkLink(host, url, record = !HistoricalCheck.active)?.also { if (!HistoricalCheck.active) matched() }
        ?: ReportSnapshot.check(host,false)?.let { IntelCore.LinkHit(it,false) } }

    /** File scanner: the listing for this exact file, or null. */
    fun checkFile(sha256: String): IntelFinding? = safely("checkFile") { core.checkFile(sha256) }?.also { matched() }

    /** Call and text screening: the listing for this exact number, or null. */
    fun checkPhone(number: String): IntelFinding? = safely("checkPhone") { core.checkPhone(number, record = !HistoricalCheck.active) }?.also { if (!HistoricalCheck.active) matched() }

    /** DNS Guard: non-null only when the name is proven malicious (signed list, high confidence). */
    fun blocksDomain(domain: String): IntelFinding? = safely("blocksDomain") { core.dnsBlock(domain) }?.also { matched() }

    private fun matched() {
        changed()
        // Saving the history is batched: a blocked name can be retried many times a minute.
        if (appCtx != null && flushPending.compareAndSet(false, true)) {
            io.schedule({ flushPending.set(false); safely("saveMatches") { core.saveMatches() } }, 15, TimeUnit.SECONDS)
        }
    }

    private inline fun <T> safely(what: String, block: () -> T?): T? = try { block() } catch (t: Throwable) {
        // One report is enough: a fault on a hot path would otherwise be recorded thousands of times.
        if (failureReported.compareAndSet(false, true)) CrashReporter.recordCaught("ThreatIntelEngine.$what", t)
        null
    }

    // ---------------------------------------------------------------------------------------------
    // Lookups and records (the API older code already calls)
    // ---------------------------------------------------------------------------------------------

    /**
     * Looks up an indicator in what the phone holds. Never uses the network ([offlineOnly] is kept for older callers)
     * and never counts as a match on this phone. A site is matched through its parent domains; a link is matched as
     * the exact page or as its site. Returns UNKNOWN when nothing lists it.
     */
    suspend fun lookup(
        type: IndicatorType,
        rawValue: String,
        @Suppress("UNUSED_PARAMETER") offlineOnly: Boolean = true
    ): LookupResult = toResult(core.lookup(kindOf(type), rawValue))

    /** The lookup box: works out whether [input] is a link, site, file fingerprint, phone number or CVE number. */
    fun lookupAny(input: String): IntelCore.Answer? = safely("lookupAny") { core.lookupAny(input) }

    /**
     * Records that [sourceName] named an indicator, on this phone only. Sources recorded here are not signed by Vigil,
     * so however sure they claim to be they can support other evidence but never prove anything alone. A verdict of
     * UNKNOWN or BENIGN records nothing: threat intelligence only ever adds evidence of harm.
     */
    suspend fun ingest(
        type: IndicatorType,
        rawValue: String,
        verdict: Verdict,
        @Suppress("UNUSED_PARAMETER") reputation: Float,
        confidence: Float,
        sourceName: String,
        tags: List<String> = emptyList(),
        notes: String = "",
        expiresInMs: Long? = null,
        reference: String = ""
    ): Indicator = withContext(ioDispatcher) {
        val kind = kindOf(type)
        val c = core
        if (verdict == Verdict.MALICIOUS || verdict == Verdict.SUSPICIOUS) {
            val expiresAt = expiresInMs?.takeIf { it > 0 }?.let { System.currentTimeMillis() + it } ?: 0L
            c.local.put(kind, rawValue, sourceName, Math.round(confidence.coerceIn(0f, 1f) * 100f), expiresAt, reference, tags, notes)
            changed()
        }
        val answer = c.lookup(kind, rawValue)
        answer.finding?.let { toIndicator(it) } ?: unknownIndicator(type, answer.query)
    }

    /** The person says something looked wrong (or did not). Their own report is a hint: low confidence by design. */
    suspend fun reportUserObservation(
        type: IndicatorType,
        rawValue: String,
        suspectedMalicious: Boolean,
        note: String = ""
    ): Indicator = ingest(
        type = type,
        rawValue = rawValue,
        verdict = if (suspectedMalicious) Verdict.SUSPICIOUS else Verdict.UNKNOWN,
        reputation = if (suspectedMalicious) -0.3f else 0f,
        confidence = 0.25f,
        sourceName = IntelFusion.USER_SOURCE,
        notes = note
    )

    /** Replaces everything a complete third-party list said with [entries]. Returns how many records changed. */
    internal suspend fun replaceSource(sourceName: String, entries: List<SourceEntry>): Int = withContext(ioDispatcher) {
        core.local.replaceSource(sourceName, entries).also { if (it > 0) changed() }
    }

    /** Removes everything a list said (it was switched off). */
    internal suspend fun removeSource(sourceName: String): Int = withContext(ioDispatcher) {
        core.local.removeSource(sourceName).also { if (it > 0) changed() }
    }

    /**
     * How many indicators of one type this phone has recorded itself. It runs on the storage thread, so it waits for
     * the saved store to be open instead of reporting "none" during the first moments after start.
     */
    internal suspend fun recordedCount(type: IndicatorType): Int = withContext(ioDispatcher) { core.local.size(kindOf(type)) }

    /**
     * The indicators recorded on this phone, fused. The signed list is not included: it can hold 200,000 entries and
     * is not expanded into objects; use [stats], [status] and [lookup] for it.
     */
    fun allIndicators(): List<Indicator> = safely("allIndicators") { core.localFindings().map(::toIndicator) } ?: emptyList()

    /** Real counts: "total", then how many are proven ("MALICIOUS") and how many are listed short of proof ("SUSPICIOUS"). */
    fun stats(): Map<String, Int> {
        val s = status().list
        return mapOf("total" to s.total, Verdict.MALICIOUS.name to s.strong, Verdict.SUSPICIOUS.name to (s.total - s.strong).coerceAtLeast(0))
    }

    /** What the Threat intelligence screen shows. */
    data class EngineStatus(
        val list: IntelCore.Status,
        /** When the current version of the signed list first reached this phone; 0 if unknown. */
        val packSince: Long,
        /** Why the latest update could not be used, in plain words, if the pack client reported it. */
        val packProblem: String?,
        val packProblemAt: Long,
    )

    fun status(): EngineStatus = EngineStatus(core.status(), packSince, packProblem, packProblemAt)

    /** True while a signed list with at least one entry is loaded, which is when the checks have something to ask. */
    fun hasList(): Boolean = core.pack.let { it.version >= 0 && !it.isEmpty }

    /**
     * One line for status lists (the feature health screen). It reads two numbers and counts nothing, so it is safe on
     * the main thread; entries that have expired since the list arrived are still in this figure.
     */
    fun healthLine(updatesAllowed: Boolean = true): String =
        core.pack.let { IntelListText.healthLine(it.version, it.total, core.local.size, updatesAllowed) }

    /** Entries on the loaded list itself (not the ones recorded on this phone). */
    fun packEntries(): Int = core.pack.total

    /** Newest first. */
    fun recentMatches(): List<IntelMatch> = core.matches.list()

    fun sha256Hex(data: ByteArray): String {
        val md = MessageDigest.getInstance("SHA-256")
        return md.digest(data).joinToString("") { "%02x".format(it) }
    }

    /** Tests only: a clean engine that keeps nothing on disk. */
    internal fun resetForTest() {
        core = newCore()
        packProblem = null; packSince = 0L
        changed()
    }

    // ---------------------------------------------------------------------------------------------
    // Mapping between the pure types and the public ones
    // ---------------------------------------------------------------------------------------------

    private fun kindOf(type: IndicatorType): IntelKind = IntelKind.valueOf(type.name)
    private fun typeOf(kind: IntelKind): IndicatorType = IndicatorType.valueOf(kind.name)

    private fun verdictOf(band: IntelBand): Verdict = when (band) {
        IntelBand.PROOF -> Verdict.MALICIOUS
        IntelBand.SUPPORT, IntelBand.HINT -> Verdict.SUSPICIOUS
        IntelBand.NONE -> Verdict.UNKNOWN
    }

    private fun toIndicator(f: IntelFinding): Indicator {
        val type = typeOf(f.kind)
        return Indicator(
            id = "${type.name}:${f.value}",
            type = type,
            value = f.value,
            verdict = verdictOf(f.band),
            reputation = -f.score / 100f,
            confidence = f.score / 100f,
            sources = f.evidence.map { SourceAttribution(it.source, it.confidence / 100f, it.observedAt, it.reference) },
            firstSeen = f.firstSeen,
            lastSeen = f.lastSeen,
            expiresAt = f.expiresAt.takeIf { it > 0 },
            notes = f.why
        )
    }

    private fun unknownIndicator(type: IndicatorType, value: String): Indicator {
        val now = System.currentTimeMillis()
        return Indicator("${type.name}:$value", type, value, Verdict.UNKNOWN, 0f, 0f, emptyList(), now, now)
    }

    private fun toResult(a: IntelCore.Answer): LookupResult {
        val f = a.finding ?: return LookupResult(
            indicator = null, verdict = Verdict.UNKNOWN, reputation = 0f, confidence = 0f, offline = true,
            explanation = "Not on any threat list ShieldLark has. That is not proof it is safe."
        )
        val qualifier = when (f.band) {
            IntelBand.PROOF -> ""
            IntelBand.SUPPORT -> " (medium confidence)"
            else -> " (low confidence, a hint only)"
        }
        val what = if (f.why.isBlank()) "" else " Reported as: ${f.why.trimEnd('.')}."
        return LookupResult(
            indicator = toIndicator(f), verdict = verdictOf(f.band), reputation = -f.score / 100f, confidence = f.score / 100f, offline = true,
            explanation = "${f.listedText()}$qualifier.$what ${IntelConsult.advice(f.band, f.kind)}",
            score = f.score, sourceCount = f.sourceCount, sources = f.sources
        )
    }
}

/** Synchronous detector calls only. A review cannot add a second sighting to threat history. */
internal object HistoricalCheck {
    private val flag = ThreadLocal<Boolean>()
    val active get() = flag.get() == true

    fun <T> read(block: () -> T): T {
        if (active) return block()
        flag.set(true)
        return try { block() } finally { flag.remove() }
    }
}
