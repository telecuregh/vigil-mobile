package app.vigil.security.agent

/**
 * One task started by the owner. No step runs without one; Stop, a locked screen, the step limit or a long silence
 * end it, and nothing but the owner starting a new task brings it back.
 */
class ControlSession(private val now: () -> Long, val limit: Int = 30, private val idleMs: Long = 300_000L) {
    var running = false; private set
    var steps = 0; private set
    var endedBecause: String = NONE; private set
    private var last = 0L
    /** Goes up with every task, so work begun for an earlier one can see that it is over. */
    var number = 0; private set

    @Synchronized fun start() { running = true; steps = 0; endedBecause = NONE; last = now(); number++ }
    @Synchronized fun end(why: String) { if (running) { running = false; endedBecause = why } }

    /** Null when the task may go on, else why not. */
    @Synchronized fun blocked(locked: Boolean): String? {
        if (running && locked) end(LOCKED)
        if (running && now() - last > idleMs) end(IDLE)
        return if (running) null else endedBecause
    }

    /** Counts one step. Null = go ahead. */
    @Synchronized fun step(locked: Boolean): String? {
        blocked(locked)?.let { return it }
        if (steps >= limit) { end(LIMIT); return LIMIT }
        steps++; last = now()
        return null
    }

    companion object {
        const val NONE = "No task is running."
        const val STOPPED = "You pressed Stop."
        const val LOCKED = "The screen was locked, so the task stopped."
        const val LIMIT = "The task reached its step limit and stopped."
        const val IDLE = "The task was idle too long and stopped."
        const val FINISHED = "The task is finished."
    }
}
