package app.vigil.security.agent

import android.app.KeyguardManager
import android.content.Context
import android.content.Intent
import android.os.PowerManager
import android.os.SystemClock
import app.vigil.security.agent.AgentText.t
import app.vigil.security.ai.Companion
import app.vigil.security.ai.LocalLlm
import app.vigil.security.core.CrashReporter
import app.vigil.security.edition.Edition
import app.vigil.security.i18n.tr
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import java.text.SimpleDateFormat
import java.util.Date

/** The plain record of every step, kept on this phone only. */
object AgentLog {
    private const val MAX = 200
    private fun prefs(ctx: Context) = ctx.getSharedPreferences("vigil_agent", Context.MODE_PRIVATE)
    @Synchronized fun add(ctx: Context, line: String) {
        val stamp = SimpleDateFormat("MMM d HH:mm:ss", java.util.Locale.US).format(Date())
        val all = (all(ctx) + "$stamp  ${line.replace('\n', ' ').take(300)}").takeLast(MAX)
        prefs(ctx).edit().putString("log", all.joinToString("\n")).apply()
    }
    fun all(ctx: Context): List<String> = prefs(ctx).getString("log", "").orEmpty().split('\n').filter { it.isNotBlank() }
    fun clear(ctx: Context) = prefs(ctx).edit().remove("log").apply()
}

/** One task at a time, on its own scope, so it goes on while the person is in another app. */
object AgentRunner {
    data class Status(
        val running: Boolean = false, val title: String = "", val lines: List<String> = emptyList(),
        val plan: List<SubTask> = emptyList(), val approval: String? = null,
    )

    val status = MutableStateFlow(Status())
    val active: Boolean get() = status.value.running

    private const val APPROVAL_MS = 120_000L
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default + CoroutineExceptionHandler { _, e -> CrashReporter.recordCaught("AgentRunner", e) })
    @Volatile private var job: Deferred<LoopResult>? = null
    @Volatile private var stopAsked = false
    @Volatile private var waiting: CompletableDeferred<Boolean>? = null
    /** The owner pressed Stop or Cancel. A tap that never came is not that. */
    @Volatile var refused = false

    fun locked(ctx: Context) = ctx.getSystemService(KeyguardManager::class.java).isKeyguardLocked ||
        !ctx.getSystemService(PowerManager::class.java).isInteractive

    /** Why the screen cannot be controlled right now, or null when it can. */
    fun unavailable(ctx: Context): String? = when {
        !Edition.FULL -> t("This edition of ShieldLark from Google Play cannot control the phone.")
        !ControlWiring.connect(ctx) -> t("Phone control is off. Turn on \"Let ShieldLark do things on this phone\" under Assistant tasks.")
        AgentHub.driver?.ready() != true -> t("Screen control is off. Turn on ShieldLark under Accessibility in Android settings.")
        AgentHub.surface == null -> t("I cannot show a Stop button right now, so I did not start. Turn ShieldLark's accessibility access off and on again.")
        else -> null
    }

    /** The person's tap. Nothing else may call this: a typed or spoken "yes" is not a tap. */
    fun approve(yes: Boolean) { if (!yes && waiting != null) refused = true; waiting?.complete(yes) }

    fun stop() {
        if (!active) return
        stopAsked = true
        refused = true
        waiting?.complete(false)
        LocalLlm.stop()
        SpokenProgress.stop()
        job?.cancel()
        AgentHub.surface?.let { s -> scope.launch(Dispatchers.Main) { s.hide() } }
    }

    private fun draw() {
        val s = status.value
        val surface = AgentHub.surface ?: return
        scope.launch(Dispatchers.Main) {
            if (!status.value.running || stopAsked) return@launch
            surface.show(s.lines.lastOrNull() ?: s.title, s.approval, { approve(true) }, { approve(false) }, ::stop)
        }
    }

    private class Host(val ctx: Context) : LoopHost {
        var approvalMs = 0L
        override fun locked(): Boolean = AgentRunner.locked(ctx)
        override fun stopped() = stopAsked || AgentHub.gate?.running == false
        override suspend fun approve(text: String): Boolean {
            val answer = CompletableDeferred<Boolean>()
            waiting = answer
            status.update { it.copy(approval = text) }
            draw()
            val since = SystemClock.elapsedRealtime()
            return try { withTimeoutOrNull(APPROVAL_MS) { answer.await() } == true && !stopAsked }
            finally { approvalMs += SystemClock.elapsedRealtime() - since; waiting = null; status.update { it.copy(approval = null) }; draw() }
        }
        override fun log(line: String) {
            AgentLog.add(ctx, line)
            status.update { it.copy(lines = (it.lines + line).takeLast(40)) }
            draw()
        }
        override fun progress(memory: Memory) = status.update { it.copy(plan = memory.plan) }
        // Only in a spoken conversation: a typed task stays quiet.
        override fun tell(line: String) { if (Companion.spoken && !stopAsked) SpokenProgress.say(ctx, line) }
        // Long enough for an app to draw what a step changed; the overlay has time to redraw too.
        override suspend fun settle() = delay(900)
    }

    /**
     * Runs [block] as the one task: Stop button up, log, time limit. Cancelling the caller does not stop the task; only
     * [stop], the lock screen, or its own end does.
     */
    suspend fun task(ctx: Context, title: String, minutes: Int, block: suspend (ScreenDriver, LoopHost) -> LoopResult): LoopResult {
        init()
        Asks.load(ctx)
        unavailable(ctx)?.let { return LoopResult(End.NOT_ALLOWED, it) }
        val app = ctx.applicationContext
        val work = synchronized(this) {
            if (active) return LoopResult(End.NOT_ALLOWED, t("Another task is still running. Stop it first."))
            stopAsked = false
            refused = false
            status.value = Status(running = true, title = title)
            scope.async(start = CoroutineStart.LAZY) {
                val host = Host(app)
                val driver = checkNotNull(AgentHub.driver)
                host.log(t("Task:") + " " + title)
                val shown = withContext(Dispatchers.Main) { AgentHub.surface?.show(title, null, {}, {}, ::stop) == true }
                if (!shown) return@async LoopResult(End.NOT_ALLOWED, t("I cannot show a Stop button right now, so I did not start. Turn ShieldLark's accessibility access off and on again."))
                // The title is the person's own request, which is what a task may start from.
                val gate = AgentHub.gate
                if (gate?.startTask(title) == false) return@async LoopResult(End.NOT_ALLOWED, t("I could not start. Unlock the phone and check that phone control is on."))
                val started = SystemClock.elapsedRealtime()
                coroutineScope {
                    val running = async { block(driver, host) }
                    // Time spent waiting for the person's tap does not count against the task.
                    while (!running.isCompleted && gate?.running != false && SystemClock.elapsedRealtime() - started - host.approvalMs < minutes * 60_000L) delay(300)
                    if (running.isCompleted) running.await() else if (gate?.running == false) {
                        stopAsked = true
                        waiting?.complete(false)
                        LocalLlm.stop()
                        running.cancel()
                        LoopResult(End.STOPPED, t(gate.endedBecause)).also { host.log(it.message) }
                    } else {
                        running.cancel()
                        LoopResult(End.LIMIT, t("This was taking too long, so I stopped.")).also { host.log(it.message) }
                    }
                }
            }.also { job = it }
        }
        work.invokeOnCompletion {
            SpokenProgress.stop()
            AgentHub.gate?.endTask(status.value.lines.lastOrNull().orEmpty())
            status.update { s -> s.copy(running = false, approval = null) }
            scope.launch(Dispatchers.Main) { AgentHub.surface?.hide() }
        }
        work.start()
        return try { work.await() }
        catch (e: CancellationException) {
            currentCoroutineContext().ensureActive()   // the caller itself was cancelled
            LoopResult(End.STOPPED, t("Stopped."))
        } catch (e: Exception) {
            CrashReporter.recordCaught("AgentRunner.task", e)
            LoopResult(End.FAILED, t("That did not work. Nothing was confirmed."))
        }
    }

    /** Leaves Vigil's own screen, which the assistant never presses, before a task starts. */
    suspend fun leaveVigil(ctx: Context, driver: ScreenDriver) {
        val screen = driver.read() ?: return
        // Going home from a banking or password screen touches nothing on it, and a switch asked for can then be flipped.
        if (!screen.pkg.startsWith("app.vigil.security") && !screen.sensitive) return
        ctx.startActivity(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        delay(900)
    }

    suspend fun run(ctx: Context, goal: String, planner: Planner, scripted: Boolean, limits: Limits, minutes: Int, start: String? = null): LoopResult =
        task(ctx, goal, minutes) { driver, host ->
            leaveVigil(ctx, driver)
            // The page the rules chose from the person's words, so the planner begins on real results.
            if (start != null && AgentSafety.safeUrl(start)) {
                if (!host.approve(t("Open") + " " + start) || host.locked() || host.stopped())
                    return@task LoopResult(End.DENIED,t("I did not open that page."))
                ctx.startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse(start)).addCategory(Intent.CATEGORY_BROWSABLE).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                delay(3500)
            }
            AgentLoop(driver, planner, host, Edition.FULL, scripted, limits, reviewSteps = true).run(goal)
        }

    fun init() { AgentText.tr = { tr(it) } }
}
