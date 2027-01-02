package app.vigil.security.email

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

/** Local screening status, independent of the optional mail-memory index and sign-in state. */
@Serializable
internal data class MailStatus(
    val attempted: Long = 0,
    val completed: Long = 0,
    val pending: Int = 0,
    val failed: Boolean = false,
    val running: Boolean = false,
    val gapAt: Long = 0,
) {
    fun finish(end: MailCursor.End?, now: Long): MailStatus {
        if (end == null) return copy(failed = true, running = false)
        val gap = end.givenUp > 0 || end.unavailable > 0 || end.skippedOlder
        val complete = !end.interrupted && end.waiting == 0 && !gap
        return copy(completed = if (complete) now else completed, pending = end.waiting,
            failed = end.interrupted, running = false, gapAt = if (gap) now else gapAt)
    }
    val retry get() = failed || pending > 0
}

/** A stale job cannot write back its cursor or state after disconnect or a new grant. */
internal object MailHealth {
    val changes = MutableStateFlow(0)
    private val active = mutableMapOf<String, Attempt>()
    private fun prefs(ctx: Context) = ctx.applicationContext.getSharedPreferences("vigil_email_sync", Context.MODE_PRIVATE)
    private fun status(key: String) = "screening_$key"

    class Attempt(val key: String, val before: MailStatus) {
        fun current() = synchronized(MailHealth) { active[key] === this }
    }

    fun read(ctx: Context, key: String): MailStatus {
        val text = prefs(ctx).getString(status(key), null) ?: return MailStatus()
        return runCatching { Json.decodeFromString<MailStatus>(text) }.getOrDefault(MailStatus(failed = true))
    }

    @Synchronized fun clear(ctx: Context, key: String) {
        active.remove(key)
        prefs(ctx).edit().remove(key).remove(status(key)).apply()
        changes.value++
    }

    @Synchronized fun begin(ctx: Context, key: String): Attempt {
        val state = read(ctx, key).copy(attempted = System.currentTimeMillis(), running = true)
        prefs(ctx).edit().putString(status(key), Json.encodeToString(state)).apply()
        changes.value++
        return Attempt(key, state).also { active[key] = it }
    }

    /** Commit progress and its visible status together, including on an interrupted listing. */
    @Synchronized fun finish(ctx: Context, job: Attempt, end: MailCursor.End?): Boolean {
        if (!job.current()) return false
        val state = job.before.finish(end, System.currentTimeMillis())
        val edit = prefs(ctx).edit().putString(status(job.key), Json.encodeToString(state))
        if (end != null) edit.putString(job.key, end.next.text())
        edit.apply()
        active.remove(job.key)
        changes.value++
        return state.retry
    }
}
