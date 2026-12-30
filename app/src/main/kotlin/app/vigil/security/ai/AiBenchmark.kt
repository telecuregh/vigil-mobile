package app.vigil.security.ai

import android.content.Context
import android.os.Build
import app.vigil.security.core.CrashReporter

/** One timed run on this phone. Times in milliseconds. */
data class SpeedRun(val firstMs: Long, val totalMs: Long, val words: Int, val tokens: Int)

/** The numbers a person can read out. Pure arithmetic, tested. */
data class SpeedResult(val loadMs: Long, val primeMs: Long, val first: Long, val followUp: Long, val wordsPerSecond: Double, val tokensPerSecond: Double) {
    companion object {
        fun words(text: String): Int = Regex("[\\p{L}\\p{N}]+(?:['’-][\\p{L}\\p{N}]+)*").findAll(text).count()

        /** Speed is counted from the first word on: the wait before it is reported by itself. Null when nothing useful was measured. */
        fun of(loadMs: Long, primeMs: Long, fresh: List<SpeedRun>, followUps: List<SpeedRun>): SpeedResult? {
            val runs = (fresh + followUps).filter { it.words > 1 && it.totalMs > it.firstMs }
            if (fresh.isEmpty() || runs.isEmpty()) return null
            val writing = runs.sumOf { it.totalMs - it.firstMs } / 1000.0
            return SpeedResult(loadMs, primeMs, median(fresh.map { it.firstMs }), median(followUps.map { it.firstMs }.ifEmpty { fresh.map { it.firstMs } }),
                runs.sumOf { it.words - 1 } / writing, runs.sumOf { (it.tokens - 1).coerceAtLeast(0) } / writing)
        }

        fun median(values: List<Long>): Long = values.sorted().let { if (it.isEmpty()) 0 else if (it.size % 2 == 1) it[it.size / 2] else (it[it.size / 2 - 1] + it[it.size / 2]) / 2 }
    }
}

/**
 * The speed test in AI settings: fixed questions, the real model, this phone. The engine is started fresh, so the first
 * number is what a person waits after not using the assistant for a while.
 */
internal object AiBenchmark {
    data class Report(val model: AiModel, val backend: String, val result: SpeedResult, val heatBefore: Int, val heatAfter: Int, val at: Long = System.currentTimeMillis()) {
        fun text(): String = buildString {
            appendLine("${Build.MANUFACTURER} ${Build.MODEL} · Android ${Build.VERSION.RELEASE}")
            appendLine("${model.name} · ${if (backend == BackendMemory.GPU) "graphics chip" else "processor"}")
            appendLine("Start: ${seconds(result.loadMs)} · Reading the instructions: ${seconds(result.primeMs)}")
            appendLine("First word: ${seconds(result.first)} · Follow-up first word: ${seconds(result.followUp)}")
            appendLine("Speed: ${"%.0f".format(java.util.Locale.US, result.wordsPerSecond)} words a second (${"%.0f".format(java.util.Locale.US, result.tokensPerSecond)} tokens)")
            append("Heat level: $heatBefore before, $heatAfter after (0 is cool, 3 is hot)")
        }
        private fun seconds(ms: Long) = "%.1f s".format(java.util.Locale.US, ms / 1000.0)
    }

    private val QUESTIONS = listOf("How do I make a strong password I can remember?" to "Can I use the same one on two sites?", "What should I do if my phone is stolen?" to "Which accounts do I secure first?")

    /** Blocking, up to a minute or two. Null when the model could not run; [LocalLlm.state] then says why. */
    fun run(ctx: Context): Report? = try {
        val before = LocalLlm.heat(ctx)
        LocalLlm.measured(ctx, fresh = true) { engine, model, loadMs ->
            val t = System.nanoTime()
            val base = engine.open(ChatSetup(if (model.legacy) ChatPrompt.GROUNDED_SYSTEM else AssistantPrompt.SYSTEM, maxOutput = 120))
            val primeMs = (System.nanoTime() - t) / 1_000_000
            val fresh = ArrayList<SpeedRun>()
            val more = ArrayList<SpeedRun>()
            base.use {
                for ((first, second) in QUESTIONS) {
                    val chat = base.fork() ?: engine.open(ChatSetup(AssistantPrompt.SYSTEM, maxOutput = 120))
                    chat.use { fresh += timed(it, first); more += timed(it, second) }
                }
            }
            SpeedResult.of(loadMs, primeMs, fresh, more)?.let { Report(model, engine.backend, it, before, LocalLlm.heat(ctx)) }
        }
    } catch (t: Throwable) { CrashReporter.recordCaught("AiBenchmark", t); null }

    private fun timed(chat: LlmChat, question: String): SpeedRun {
        val start = System.nanoTime()
        var first = 0L
        var pieces = 0
        val reply = chat.send(question) { if (first == 0L) first = System.nanoTime() - start; pieces++ }
        // The engine hands over one piece per token, so the pieces count the tokens without the engine's own benchmark mode.
        return SpeedRun(first / 1_000_000, (System.nanoTime() - start) / 1_000_000, SpeedResult.words(reply.text), pieces)
    }
}
