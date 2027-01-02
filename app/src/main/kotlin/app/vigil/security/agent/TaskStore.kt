package app.vigil.security.agent

import android.content.Context
import androidx.work.*
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.Notifier
import app.vigil.security.core.Severity
import app.vigil.security.i18n.tr
import app.vigil.security.license.Licensing
import kotlinx.coroutines.CancellationException
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import java.time.ZonedDateTime
import java.util.concurrent.TimeUnit

/** What the person asked Vigil to remember, in this app's private file. */
object FactStore {
    private fun prefs(ctx: Context) = ctx.getSharedPreferences("vigil_agent", Context.MODE_PRIVATE)
    private val list = ListSerializer(Fact.serializer())
    val changes = kotlinx.coroutines.flow.MutableStateFlow(0)

    @Synchronized fun all(ctx: Context): List<Fact> =
        runCatching { Json.decodeFromString(list, prefs(ctx).getString("facts", "[]")!!) }.getOrDefault(emptyList())

    @Synchronized fun save(ctx: Context, facts: List<Fact>) {
        prefs(ctx).edit().putString("facts", Json.encodeToString(list, facts)).apply()
        changes.value++
    }
}

/** Saved and scheduled tasks, in this app's private file. */
object TaskStore {
    private const val MAX = 30
    private fun prefs(ctx: Context) = ctx.getSharedPreferences("vigil_agent", Context.MODE_PRIVATE)
    private val json = Json { ignoreUnknownKeys = true }
    private val list = ListSerializer(SavedTask.serializer())
    private fun job(id: Long) = "vigil.agent.task.$id"

    /** Bumped on every change, so the screen reads again. */
    val changes = kotlinx.coroutines.flow.MutableStateFlow(0)

    @Synchronized fun all(ctx: Context): List<SavedTask> =
        runCatching { json.decodeFromString(list, prefs(ctx).getString("tasks", "[]")!!) }.getOrDefault(emptyList())

    @Synchronized private fun write(ctx: Context, tasks: List<SavedTask>) {
        prefs(ctx).edit().putString("tasks", json.encodeToString(list, tasks)).apply()
        changes.value++
    }

    fun find(ctx: Context, name: String) = all(ctx).firstOrNull { it.name.equals(name.trim(), true) || it.text.equals(name.trim(), true) }

    @Synchronized fun add(ctx: Context, name: String, text: String, time: When?): SavedTask? {
        val others = all(ctx).filterNot { it.name.equals(name, true) }
        if (others.size >= MAX) return null
        val now = ZonedDateTime.now()
        val task = SavedTask(System.currentTimeMillis(), name.take(40), text.take(500),
            daily = (time as? When.Daily)?.minuteOfDay ?: -1,
            at = if (time != null && time !is When.Daily) Schedule.next(time, now) else 0)
        all(ctx).filter { it.name.equals(name, true) }.forEach { cancel(ctx, it.id) }
        write(ctx, others + task)
        schedule(ctx, task)
        return task
    }

    @Synchronized fun remove(ctx: Context, id: Long) {
        cancel(ctx, id)
        write(ctx, all(ctx).filterNot { it.id == id })
    }

    @Synchronized fun setWaiting(ctx: Context, id: Long, waiting: Boolean) =
        write(ctx, all(ctx).map { if (it.id == id) it.copy(waiting = waiting) else it })

    private fun cancel(ctx: Context, id: Long) { runCatching { WorkManager.getInstance(ctx).cancelUniqueWork(job(id)) } }

    /** One piece of work for the next time; a daily task asks for the one after when it runs, so it does not drift. */
    fun schedule(ctx: Context, task: SavedTask, append: Boolean = false) {
        val at = Schedule.next(task, ZonedDateTime.now()) ?: return
        val request = OneTimeWorkRequestBuilder<AgentTaskWorker>()
            .setInitialDelay((at - System.currentTimeMillis()).coerceAtLeast(0), TimeUnit.MILLISECONDS)
            .setInputData(workDataOf("id" to task.id)).build()
        WorkManager.getInstance(ctx).enqueueUniqueWork(job(task.id),
            if (append) ExistingWorkPolicy.APPEND_OR_REPLACE else ExistingWorkPolicy.REPLACE, request)
    }
}

/**
 * A task's time has come. Android may run this late. Only switches and levels the person asked for run by themselves, on an
 * unlocked phone, with the Stop button up; everything else waits for their tap.
 */
class AgentTaskWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result {
        val ctx = applicationContext
        return try {
            val id = inputData.getLong("id", 0)
            val task = TaskStore.all(ctx).firstOrNull { it.id == id } ?: return Result.success()
            if (task.daily >= 0) TaskStore.schedule(ctx, task, append = true)
            if (!Licensing.has(Licensing.Feature.AI_ASSISTANT)) return Result.success()
            val requests = Understand.parse(task.text, AgentFlow.apps(ctx))
            var note = ""
            var waits = true
            if (requests != null && Schedule.unattended(requests) && LearningStore.avoided(ctx, task.text, requests) == null && AgentRunner.unavailable(ctx) == null && !AgentRunner.locked(ctx) && !AgentRunner.active) {
                val steps = requests.map { (it as Request.Act).step }
                val result = AgentRunner.run(ctx, task.text, ScriptedPlanner(steps), scripted = true, Limits.SMALL, minutes = 3)
                if (AgentRunner.refused) LearningStore.mistake(ctx, task.text, requests)
                waits = result.end != End.DONE
                note = result.message
            }
            if (waits) TaskStore.setWaiting(ctx, id, true) else if (task.daily < 0) TaskStore.setWaiting(ctx, id, false)
            // The notification names the task only; nothing read from the phone goes on it.
            Notifier.alert(ctx, "ShieldLark task", if (waits) tr("Ready. Tap to run it:") + " " + task.name else task.name + ": " + note,
                Severity.LOW, "assistant")
            Result.success()
        } catch (e: CancellationException) { throw e }
        catch (e: Exception) { CrashReporter.recordCaught("AgentTaskWorker", e); Result.failure() }
    }
}
