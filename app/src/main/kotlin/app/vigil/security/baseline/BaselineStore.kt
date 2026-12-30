package app.vigil.security.baseline

import android.content.Context
import app.vigil.security.core.PrivateRecords
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File

/**
 * Keeps the learned baseline, the drift list and the locked lists in one sealed file (Keystore AES-GCM through
 * [PrivateRecords]). Nothing here throws to its caller: a failure is remembered in [error] and reported by the screen.
 *
 * If the file exists but cannot be opened, it is left untouched and nothing is written over it: the baseline then
 * lives in memory until the app restarts (a passing Keystore problem heals by itself) or the person chooses Re-learn,
 * which starts a fresh file.
 */
internal class BaselineStore(ctx: Context) {
    private val file = File(ctx.filesDir, FILE)
    private val prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = false }
    private var records = PrivateRecords(file)
    private var saved: BaselineState? = null
    private var savedAt = 0L

    /** The stored file exists but could not be opened. Nothing is written over it while this is true. */
    @Volatile var error: Boolean = false
        private set

    /** The last attempt to write the file failed. The next save tries again. */
    @Volatile var saveFailed: Boolean = false
        private set

    @Synchronized fun load(): BaselineState {
        val state = try {
            (records.read { json.decodeFromString<BaselineState>(it) } ?: BaselineState()).also {
                error = false
                saved = material(it); savedAt = System.currentTimeMillis()
            }
        } catch (_: Throwable) {
            error = true
            BaselineState()
        }
        // The time of the last check is also kept outside the sealed file, so a check that changed nothing costs no rewrite.
        val last = runCatching { prefs.getLong(KEY_LAST_AT, 0L) }.getOrDefault(0L)
        return if (last > state.lastCheckAt) state.copy(lastCheckAt = last, lastReason = runCatching { prefs.getString(KEY_LAST_REASON, "") }.getOrNull().orEmpty()) else state
    }

    /** Saves when something that matters changed, or when the stored copy is getting old. Returns false when it could not. */
    @Synchronized fun save(state: BaselineState, now: Long = System.currentTimeMillis()): Boolean {
        runCatching { prefs.edit().putLong(KEY_LAST_AT, state.lastCheckAt).putString(KEY_LAST_REASON, state.lastReason).apply() }
        if (error) return false
        val core = material(state)
        if (core == saved && now - savedAt < MAX_STALE_MS) return true
        return try {
            val text = json.encodeToString(state)
            check(text.length <= MAX_CHARS) { "baseline too large" }
            records.write(text)
            saved = core; savedAt = now
            saveFailed = false
            true
        } catch (_: Throwable) {
            // A failed write leaves the previous file in place (PrivateRecords replaces it atomically), so nothing is lost.
            saveFailed = true
            false
        }
    }

    /** Throws away the stored file and starts an empty one. Only called when the person chooses Re-learn. */
    @Synchronized fun reset(): Boolean = try {
        if (file.exists()) check(file.delete()) { "could not delete" }
        records = PrivateRecords(file)
        records.read { it }
        saved = null; savedAt = 0L
        error = false; saveFailed = false
        true
    } catch (_: Throwable) { false }

    /**
     * The state without the counters that tick on every check, so "nothing changed" can be recognized. The number of
     * checks only matters until a learning facet has enough of them, so it is compared up to that point.
     */
    private fun material(s: BaselineState): BaselineState = s.copy(
        lastCheckAt = 0L, lastReason = "",
        facets = s.facets.mapValues { (_, f) ->
            f.copy(lastAt = 0L, observations = if (f.status == FacetStatus.ESTABLISHED) 0 else minOf(f.observations, Policy.LEARN_MIN_OBSERVATIONS))
        },
    )

    companion object {
        /** When the phone was last checked, without opening the sealed file; 0 when never. Cheap enough for start-up. */
        fun lastCheckAt(ctx: Context): Long =
            runCatching { ctx.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getLong(KEY_LAST_AT, 0L) }.getOrDefault(0L)

        /** One Keystore key per file name, so this name must stay unique in the app. */
        private const val FILE = "baseline.vjson"
        private const val PREFS = "vigil_baseline"
        private const val KEY_LAST_AT = "last_check_at"
        private const val KEY_LAST_REASON = "last_check_reason"
        private const val MAX_STALE_MS = 6L * 3600_000
        /** Far above any real phone (a few hundred kilobytes); a file this large means something is wrong. */
        private const val MAX_CHARS = 8_000_000
    }
}
