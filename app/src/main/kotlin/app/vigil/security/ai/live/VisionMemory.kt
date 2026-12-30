package app.vigil.security.ai.live

import app.vigil.security.ai.AiModel
import app.vigil.security.ai.BackendMemory

/**
 * Remembers whether the model can read pictures on this phone, and on which chip, for one version of the app and Android.
 * A plain error on the graphics chip leads to the processor, one there switches pictures off. When the app itself ended
 * while the picture part was loading or looking, the note is still there at the next start and pictures are off at once:
 * live screens stay open for minutes, and nobody should see Vigil close twice. The readings are still explained then.
 */
class VisionMemory(private val read: (String) -> String?, private val write: (String, String?) -> Unit) {
    /** The note on disk was written by this run of the app, so it says nothing about a crash. */
    @Volatile private var mine = false

    private fun key(model: AiModel, build: String) = "vision:${model.id}:$build"
    private fun busy(model: AiModel, build: String) = "vision-busy:${model.id}:$build"

    /** The chips to try, best first; empty when pictures are off. [gpu]: the words part runs on the graphics chip. */
    fun order(model: AiModel, build: String, gpu: Boolean): List<String> {
        if (read(busy(model, build)) != null && !mine) return emptyList()
        return when (read(key(model, build))) {
            OFF -> emptyList()
            BackendMemory.CPU -> listOf(BackendMemory.CPU)
            else -> if (gpu && model.gpu) listOf(BackendMemory.GPU, BackendMemory.CPU) else listOf(BackendMemory.CPU)
        }
    }

    fun trying(model: AiModel, build: String, backend: String) { mine = true; write(busy(model, build), backend) }
    fun looking(model: AiModel, build: String, on: Boolean) { mine = on; write(busy(model, build), if (on) "look" else null) }
    fun works(model: AiModel, build: String, backend: String) { done(model, build); write(key(model, build), backend) }
    fun failed(model: AiModel, build: String, backend: String) { done(model, build); write(key(model, build), if (backend == BackendMemory.GPU) BackendMemory.CPU else OFF) }
    fun off(model: AiModel, build: String) { done(model, build); write(key(model, build), OFF) }
    /** Read a test picture correctly on this chip before. */
    fun proven(model: AiModel, build: String, backend: String) = read(key(model, build)) == backend && read(TESTED + key(model, build)) == backend
    fun tested(model: AiModel, build: String, backend: String) = write(TESTED + key(model, build), backend)
    /** Android says the last run was ended by the person, so the note proves nothing. */
    fun notCrashed(model: AiModel, build: String) = done(model, build)

    private fun done(model: AiModel, build: String) { mine = false; if (read(busy(model, build)) != null) write(busy(model, build), null) }

    companion object {
        const val OFF = "off"
        private const val TESTED = "tested-"
        const val TEST_QUESTION = "What color is this picture? Answer with one word."
        fun sensible(reply: String) = reply.length <= 200 && Regex("\\bred\\b", RegexOption.IGNORE_CASE).containsMatchIn(reply)
    }
}
