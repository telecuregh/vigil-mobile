package app.vigil.security.knowledge

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/** One answer from Vigil's server: the HTTP status and the body bytes. */
class Reply(val code: Int, val body: ByteArray = ByteArray(0))

/** The two requests a sync makes. The app's version talks HTTPS; tests answer from memory. Both may throw on a network error. */
interface PackTransport {
    fun manifest(): Reply
    /** [etag] is the SHA-256 of the pack already installed ("" for none); the read stops after [maxBytes]. */
    fun pack(version: Int, etag: String, maxBytes: Long): Reply
}

enum class SyncOutcome { UPDATED, UP_TO_DATE, NOTHING_PUBLISHED, NOT_IN_PLAN, WAITS_FOR_WIFI, OFFLINE, SERVER_ERROR, REFUSED }

/**
 * What one check ended with. [plain] is shown on the Knowledge screen as it is. [refusal] is set when a pack or
 * manifest was turned down, with [detail] for the report log.
 */
data class SyncResult(val outcome: SyncOutcome, val plain: String, val version: Int = 0, val refusal: Refusal? = null, val detail: String = "") {
    /** The server was reached and this phone has the newest knowledge it may have. */
    val ok: Boolean get() = outcome == SyncOutcome.UPDATED || outcome == SyncOutcome.UP_TO_DATE || outcome == SyncOutcome.NOTHING_PUBLISHED
    /** Worth another try soon (no connection, or the server had a problem), as opposed to waiting for the next daily check. */
    val retry: Boolean get() = outcome == SyncOutcome.OFFLINE || outcome == SyncOutcome.SERVER_ERROR
}

/**
 * The way out for a phone that never sees Wi-Fi. The list of hacked companies is urgent, so after three days without a
 * successful check a small update may use mobile data. Never while roaming (the job's own condition), and not for a
 * person who switched this off.
 */
object MobileRule {
    private const val DAY = 86_400_000L
    const val AFTER_MS = 3 * DAY
    /** Room for several times the knowledge that ships in the app plus a full list of hacked companies. */
    const val MAX_BYTES = 2L * 1024 * 1024

    /** [everyDay]: "also update on mobile data" is on, and the daily job does it. [lastOk]: the last successful check, [firstSeen]: when this phone first wanted one (0 = unknown). */
    fun due(allowed: Boolean, everyDay: Boolean, now: Long, lastOk: Long, firstSeen: Long): Boolean {
        if (!allowed || everyDay) return false
        val since = if (lastOk > 0) lastOk else firstSeen
        // A clock that was far ahead must not block updates forever.
        return since > 0 && (since > now + DAY || now - since >= AFTER_MS)
    }
}

/**
 * One check for newer knowledge: ask for the manifest, verify it, download the pack only if it is newer, verify the
 * bytes and install them. Every way this can go wrong ends in a [SyncResult] with plain words and leaves the knowledge
 * already on the phone untouched. Pure Kotlin, so each path is unit-tested with a stand-in server.
 */
object PackSync {
    /** [maxBytes]: a newer pack larger than this is not downloaded now (mobile data, see [MobileRule]). */
    fun run(store: PackStore, verifier: PackVerifier, transport: PackTransport, maxBytes: Long = PackLimits.MAX_BYTES): SyncResult {
        val current = store.active()
        val manifestReply = try { transport.manifest() } catch (_: Exception) { return offline() }
        when (manifestReply.code) {
            200 -> Unit
            404 -> return SyncResult(SyncOutcome.NOTHING_PUBLISHED, "No update has been published yet. ShieldLark is using its built-in knowledge.", current.version)
            401, 402, 403 -> return SyncResult(SyncOutcome.NOT_IN_PLAN, "Knowledge updates are not included for this phone right now. The knowledge already on the phone keeps working.", current.version)
            else -> return serverError(manifestReply.code, current.version)
        }
        val manifest = verifier.parseManifest(manifestReply.body)
            ?: return refused(PackCheck.Refused(Refusal.UNREADABLE, "manifest"), current.version)
        if (manifest.version == current.version && manifest.sha256 == current.sha256)
            return SyncResult(SyncOutcome.UP_TO_DATE, "This phone already has the newest knowledge (version ${current.version}).", current.version)
        (verifier.checkManifest(manifest, current.version) ?: store.tooOld(manifest))?.let { return refused(it, current.version) }
        if (manifest.size > maxBytes) return SyncResult(SyncOutcome.WAITS_FOR_WIFI, "A newer update is ready, but it is too large for mobile data (${(manifest.size + 1_048_575) / 1_048_576} MB). Connect to Wi-Fi, or tap Check now to use mobile data.", current.version)

        val packReply = try { transport.pack(manifest.version, current.sha256, manifest.size) } catch (_: Exception) { return offline() }
        when (packReply.code) {
            200 -> Unit
            304 -> return SyncResult(SyncOutcome.UP_TO_DATE, "This phone already has the newest knowledge (version ${current.version}).", current.version)
            401, 402, 403 -> return SyncResult(SyncOutcome.NOT_IN_PLAN, "Knowledge updates are not included for this phone right now. The knowledge already on the phone keeps working.", current.version)
            else -> return serverError(packReply.code, current.version)
        }
        return when (val check = store.install(manifest, packReply.body)) {
            is PackCheck.Accepted -> SyncResult(SyncOutcome.UPDATED, "Updated to version ${manifest.version}.", manifest.version)
            is PackCheck.Refused -> refused(check, current.version)
        }
    }

    private fun offline() = SyncResult(SyncOutcome.OFFLINE, "Could not reach ShieldLark's server. The knowledge already on the phone keeps working; ShieldLark will try again later.")
    private fun serverError(code: Int, version: Int) =
        SyncResult(SyncOutcome.SERVER_ERROR, "ShieldLark's server had a problem (error $code). ShieldLark will try again later.", version, detail = "HTTP $code")
    private fun refused(r: PackCheck.Refused, version: Int) =
        SyncResult(SyncOutcome.REFUSED, r.reason.plain + " The knowledge already on the phone keeps working.", version, r.reason, r.detail)
}

/**
 * The only thing "Help improve detection" ever sends: for each pack pattern, how many messages matched it and how many
 * of those the person marked "not a scam". No message text, sender, time or phone detail is counted or stored here.
 */
class PatternCounts(initial: Map<String, IntArray> = emptyMap()) {
    private val counts = HashMap<String, IntArray>().apply { for ((k, v) in initial) if (ID.matches(k) && v.size == 2) put(k, intArrayOf(v[0].coerceAtLeast(0), v[1].coerceAtLeast(0))) }

    @Synchronized fun matched(ids: Collection<String>) { for (id in ids) slot(id)?.let { it[0] = (it[0] + 1).coerceAtMost(MAX_COUNT) } }
    @Synchronized fun notScam(ids: Collection<String>) { for (id in ids) slot(id)?.let { it[1] = (it[1] + 1).coerceAtMost(MAX_COUNT) } }
    @Synchronized fun isEmpty() = counts.isEmpty()
    @Synchronized fun snapshot(): Map<String, IntArray> = counts.mapValues { it.value.copyOf() }
    @Synchronized fun clear() = counts.clear()

    /** After the server accepted [sent], take those numbers off, keeping anything counted while the upload ran. */
    @Synchronized fun subtract(sent: Map<String, IntArray>) {
        for ((id, s) in sent) {
            val now = counts[id] ?: continue
            now[0] = (now[0] - s[0]).coerceAtLeast(0)
            now[1] = (now[1] - s[1]).coerceAtLeast(0)
            if (now[0] == 0 && now[1] == 0) counts.remove(id)
        }
    }

    private fun slot(id: String): IntArray? {
        if (!ID.matches(id)) return null
        counts[id]?.let { return it }
        if (counts.size >= MAX_PATTERNS_TRACKED) return null
        return IntArray(2).also { counts[id] = it }
    }

    /** The saved form: one "id matches notScam" line per pattern. */
    @Synchronized fun encode(): String = counts.entries.joinToString("\n") { "${it.key} ${it.value[0]} ${it.value[1]}" }

    companion object {
        private val ID = Regex("[a-z0-9][a-z0-9._-]{0,79}")
        private const val MAX_COUNT = 1_000_000
        const val MAX_PATTERNS_TRACKED = PackLimits.MAX_PATTERNS
        /** The most patterns reported in one upload; the server caps request bodies. */
        const val MAX_PER_UPLOAD = 500

        fun decode(text: String): PatternCounts = PatternCounts(text.lineSequence().mapNotNull { line ->
            val p = line.trim().split(' ')
            if (p.size != 3) null else p[0] to intArrayOf(p[1].toIntOrNull() ?: return@mapNotNull null, p[2].toIntOrNull() ?: return@mapNotNull null)
        }.toMap())

        /** The request body for POST /api/knowledge/feedback: `{"patterns":[{"id":..,"matches":..,"notScam":..}]}` and nothing else. */
        fun body(sent: Map<String, IntArray>): String = JsonObject(mapOf("patterns" to JsonArray(sent.entries.map { (id, v) ->
            JsonObject(mapOf("id" to JsonPrimitive(id), "matches" to JsonPrimitive(v[0]), "notScam" to JsonPrimitive(v[1])))
        }))).toString()

        /** What to send now: at most [MAX_PER_UPLOAD] patterns that have something to report. */
        fun batch(all: Map<String, IntArray>): Map<String, IntArray> =
            all.entries.filter { it.value[0] > 0 || it.value[1] > 0 }.sortedBy { it.key }.take(MAX_PER_UPLOAD).associate { it.key to it.value }
    }
}
