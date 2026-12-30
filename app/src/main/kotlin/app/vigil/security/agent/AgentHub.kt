package app.vigil.security.agent

/**
 * The Stop button and the approval buttons that stay on top of other apps while a task runs. Without one, no screen task
 * starts: the person must always be able to stop it.
 */
interface AgentSurface {
    /** Main thread. [approval] non-null shows it with Approve and Cancel. False when it cannot be drawn. */
    fun show(status: String, approval: String?, approve: () -> Unit, cancel: () -> Unit, stop: () -> Unit): Boolean
    fun hide()
}

/** The screen-control side of one task: it may only act between [startTask] and [endTask], and may end it itself. */
interface TaskGate {
    /** [words] are the owner's own request. False when a task may not start now. */
    fun startTask(words: String): Boolean
    fun endTask(summary: String)
    /** False after the Stop button, a locked screen, the step limit or a long silence. */
    val running: Boolean
    val endedBecause: String
}

/** Set by the screen-control side while its accessibility service is connected, and cleared when it goes away. */
object AgentHub {
    @Volatile var driver: ScreenDriver? = null
    @Volatile var surface: AgentSurface? = null
    @Volatile var gate: TaskGate? = null
}
