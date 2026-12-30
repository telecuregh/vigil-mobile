package app.vigil.security.agent

import android.content.Context
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.EventLog
import app.vigil.security.core.PrivateRecords
import app.vigil.security.core.Severity
import app.vigil.security.core.isThreat
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File

/** [Learning] kept sealed on this phone (Keystore AES-GCM). Switched off, it records nothing and uses nothing. */
object LearningStore {
    private const val THREAT_MS = 30 * 60_000L
    private val json = Json { ignoreUnknownKeys = true }
    private var records: PrivateRecords? = null
    private var state: Learned? = null
    val changes = MutableStateFlow(0)

    private fun prefs(ctx: Context) = ctx.getSharedPreferences("vigil_agent", Context.MODE_PRIVATE)
    fun enabled(ctx: Context) = prefs(ctx).getBoolean("learning", true)
    fun setEnabled(ctx: Context, on: Boolean) { prefs(ctx).edit().putBoolean("learning", on).apply(); changes.value++ }

    /** A file that cannot be opened is left as it is and read again next time. */
    @Synchronized fun all(ctx: Context): Learned {
        state?.let { return Learning.settle(it, System.currentTimeMillis()) }
        val r = records ?: PrivateRecords(File(ctx.filesDir, "agent_learning.sealed")).also { records = it }
        return runCatching { r.read { json.decodeFromString<Learned>(it) } ?: Learned() }
            .onSuccess { state = it }
            .onFailure { CrashReporter.recordCaught("LearningStore.read", it) }
            .getOrDefault(Learned())
    }

    @Synchronized private fun change(ctx: Context, by: (Learned) -> Learned) {
        val before = all(ctx)
        val after = by(before)
        if (after == state || state == null) return
        state = after
        runCatching { records!!.write(json.encodeToString(after)) }.onFailure { CrashReporter.recordCaught("LearningStore.write", it) }
        changes.value++
    }

    /** A warning about a scam, link or attack in the last half hour: nothing done now is taken as normal. */
    private fun risky(now: Long) = EventLog.events.value.any { it.isThreat && it.severity >= Severity.MEDIUM && now - it.ts < THREAT_MS }

    fun asked(ctx: Context, requests: List<Request>) { if (enabled(ctx)) change(ctx) { Learning.asked(it, requests, System.currentTimeMillis()) } }

    fun success(ctx: Context, requests: List<Request>) {
        val now = System.currentTimeMillis()
        if (enabled(ctx) && !risky(now)) change(ctx) { Learning.success(it, requests, now) }
    }

    fun mistake(ctx: Context, said: String, requests: List<Request>) {
        if (enabled(ctx)) change(ctx) { Learning.mistake(it, said, requests, System.currentTimeMillis()) }
    }

    fun avoided(ctx: Context, said: String, requests: List<Request>): Mistake? =
        if (enabled(ctx)) Learning.avoided(all(ctx), said, requests, System.currentTimeMillis()) else null

    fun forPlanner(ctx: Context, max: Int) = if (enabled(ctx)) Learning.forPlanner(all(ctx), max) else ""

    fun delete(ctx: Context, habit: Habit) = change(ctx) { s -> s.copy(habits = s.habits.filterNot { it.plan == habit.plan }, pending = s.pending.filterNot { it.plan == habit.plan }) }
    fun delete(ctx: Context, mistake: Mistake) = change(ctx) { s -> s.copy(mistakes = s.mistakes - mistake) }
    fun clear(ctx: Context) = change(ctx) { Learned() }
}
