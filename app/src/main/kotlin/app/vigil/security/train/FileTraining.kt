package app.vigil.security.train

import android.content.Context
import android.net.Uri
import app.vigil.security.ai.LocalLlm
import app.vigil.security.core.CrashReporter
import app.vigil.security.i18n.tr
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/** Learning from files. It goes on when the person leaves the screen, and the screen shows where it is when they come back. */
internal object FileTraining {
    /** [done]: one line per file, newest first. [waiting]: files that need one answer from the person first. */
    data class State(val reading: String = "", val page: Int = 0, val pages: Int = 0, val waiting: List<Found> = emptyList(), val done: List<Line> = emptyList(), val learning: String = "") { val busy get() = reading.isNotEmpty() }
    data class Line(val name: String, val text: String, val good: Boolean)

    private val _state = MutableStateFlow(State())
    val state: StateFlow<State> = _state
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val one = Mutex()
    private var job: Job? = null

    fun start(context: Context, files: List<Uri>) {
        val ctx = context.applicationContext
        if (files.isEmpty() || _state.value.busy) return
        _state.update { it.copy(done = emptyList(), reading = "…") }
        job = scope.launch {
            try {
                for (uri in files.take(20)) {
                    val name = FileReader.name(ctx, uri)
                    _state.update { it.copy(reading = name, page = 0, pages = 0) }
                    attempt(name) {
                        val found = FileReader.read(ctx, uri, name, { !isActive }) { p, of -> _state.update { it.copy(page = p, pages = of) } }
                        // Marked messages, and questions with answers, say themselves what they are for. Anything else is asked once.
                        if (found.examples.isNotEmpty() || found.mostlyReplies) learn(ctx, found, Library.As.KNOW)
                        else _state.update { it.copy(waiting = it.waiting + found) }
                    }
                }
                if (files.size > 20) line("", tr("I took the first 20 files. Choose the others next."), false)
            } finally { _state.update { it.copy(reading = "", page = 0, pages = 0) } }
        }
    }

    fun choose(context: Context, f: Found, how: Library.As?) {
        val ctx = context.applicationContext
        _state.update { it.copy(waiting = it.waiting - f) }
        if (how != null) scope.launch { attempt(f.name) { learn(ctx, f, how) } }
    }

    fun stop() { job?.cancel() }
    fun forget(context: Context, l: LessonInfo) { val ctx = context.applicationContext; scope.launch { attempt(l.name) { Library.forget(ctx, listOf(l)); LocalLlm.forget() } } }

    private suspend fun learn(ctx: Context, f: Found, how: Library.As) = one.withLock {
        kotlin.coroutines.coroutineContext.ensureActive()
        _state.update { it.copy(learning = f.name) }
        try {
            val l = Library.add(ctx, f, how)
            Library.warm(ctx)
            // A conversation that already said "I don't know that" starts over.
            LocalLlm.forget()
            line(l.name, told(l), true)
        } finally { _state.update { it.copy(learning = "") } }
    }

    /** What was learned, in one line. */
    fun told(l: LessonInfo): String = (listOf(when {
        l.scams + l.reals > 0 -> tr("Learned: ${l.scams} scam messages and ${l.reals} real ones.")
        l.replies > 0 -> tr("Learned: ${l.replies} answers. Ask me any of the questions.")
        else -> tr("Learned: ${l.parts} passages. Ask me about it.")
    }) + l.note.ifEmpty { null }?.let { app.vigil.security.i18n.I18n.trWhole(it) }).filterNotNull().joinToString(" ")

    private fun line(name: String, text: String, good: Boolean) = _state.update { it.copy(done = listOf(Line(name, text, good)) + it.done) }

    private suspend fun attempt(name: String, work: suspend () -> Unit) {
        try { work() }
        catch (e: CancellationException) { line(name, tr("Stopped. Nothing was learned from it."), false); throw e }
        catch (e: Unreadable) { line(name, tr(e.message.orEmpty()), false) }
        catch (_: OutOfMemoryError) { line(name, tr("This file is too large for me to read."), false) }
        catch (e: Exception) { CrashReporter.recordCaught("FileTraining", e); line(name, tr("I could not learn from this file. Try it again."), false) }
    }
}
