package app.vigil.security.ai

/**
 * One language model file Vigil can run on the phone. [bytes] and [sha256] pin the exact file: anything else is refused.
 * Sizes, checksums and licenses were read from the publisher's page on December 23, 2026 (docs/ASSISTANT-AI.md).
 */
data class AiModel(
    val id: String,
    /** Shown to the person, with the publisher's name because the license asks for credit. */
    val name: String,
    val file: String,
    val bytes: Long,
    val sha256: String,
    val license: String,
    val source: String,
    /** The phone's total memory, as Android reports it, that this model needs to run beside other apps. */
    val needsRamMb: Int,
    /** Free memory needed at the moment it is loaded. */
    val needsFreeMb: Int,
    /** Tokens the conversation may hold: instructions, guides, questions and answers together. */
    val context: Int,
    /** Understands tool calls well enough to be given Vigil's read-only tools (measured, see docs/ASSISTANT-AI.md). */
    val tools: Boolean,
    /** May run on the graphics chip. False when the file is only proven on the processor. */
    val gpu: Boolean,
    /** Carries a small helper model that guesses several words ahead (multi-token prediction). */
    val drafts: Boolean,
    /** What the engine writes beside the model to start faster next time (measured on the processor; the graphics chip keeps less). */
    val workBytes: Long,
    /** Read by the retired engine. Kept working only until a newer model is ready. */
    val legacy: Boolean = false,
) {
    val sizeMb: Int get() = (bytes / 1_000_000L).toInt()
    /** "2.5 GB" or "490 MB", the way Android's own storage screen counts. */
    val sizeText: String get() = text(bytes)
    /** What it takes up once it has been used. */
    val roomText: String get() = text(bytes + workBytes)

    companion object {
        fun text(bytes: Long): String = if (bytes >= 1_000_000_000L) "%.1f GB".format(java.util.Locale.US, bytes / 1e9) else "${(bytes / 1_000_000L + 5) / 10 * 10} MB"
    }
}

object AiModels {
    /**
     * The largest model, for 12 GB phones. File, size and checksum read from the publisher's page on December 23, 2026
     * (repository commit b36a480; the file changed on December 14 and needs LiteRT-LM 0.19.0 or later). [workBytes] measured with the picture part.
     */
    val MAX = AiModel(
        id = "gemma-4-e4b", name = "Gemma 4 E4B (Google)", file = "gemma-4-E4B-it.litertlm", bytes = 3_486_040_064L,
        sha256 = "5fe10535721076d52470ace26f54952b1648fbbaf5e56f707e5432a74dc5bd1d", license = "Apache 2.0",
        source = "https://huggingface.co/litert-community/gemma-4-E4B-it-litert-lm", needsRamMb = 10_500, needsFreeMb = 3_000,
        context = 4096, tools = true, gpu = true, drafts = true, workBytes = 2_440_000_000L,
    )
    val SMART = AiModel(
        id = "gemma-4-e2b", name = "Gemma 4 E2B (Google)", file = "gemma-4-E2B-it.litertlm", bytes = 2_481_831_936L,
        sha256 = "3bbd6af6e175fec302cf1a0ebbbf13a0dd15a446215e20abec980042d9f27415", license = "Apache 2.0",
        source = "https://huggingface.co/litert-community/gemma-4-E2B-it-litert-lm", needsRamMb = 7_000, needsFreeMb = 1_900,
        context = 4096, tools = true, gpu = true, drafts = true, workBytes = 1_020_000_000L,
    )
    val FAST = AiModel(
        id = "qwen3-0.6b", name = "ShieldLark brain (standard)", file = "Qwen3-0.6B_dynamic_wi4b32_afp32.litertlm", bytes = 343_490_560L,
        sha256 = "bf1aba9ce8d963124407353c6aa4cbf72eba78db21ae133de983eac672ce83e0", license = "Apache 2.0",
        source = "https://huggingface.co/litert-community/Qwen3-0.6B", needsRamMb = 3_400, needsFreeMb = 1_000,
        context = 2048, tools = false, gpu = false, drafts = false, workBytes = 1_000_000L,
    )
    /** The model of version 2.3 and before. Not offered any more; used until the new one is on the phone and works. */
    val OLD = AiModel(
        id = "qwen2.5-0.5b", name = "ShieldLark brain (small)", file = "vigil-llm.task", bytes = 546_660_344L,
        sha256 = "e608953f169aeb1bd7b9155fec2559825e08453fc209b84eda3a781ed0452fd2", license = "Apache 2.0",
        source = "https://huggingface.co/litert-community/Qwen2.5-0.5B-Instruct", needsRamMb = 3_400, needsFreeMb = 1_600,
        context = 1280, tools = false, gpu = false, drafts = false, workBytes = 0L, legacy = true,
    )
    val ALL = listOf(MAX, SMART, FAST, OLD)
    /** Good enough to plan longer tasks on the screen. */
    val STRONG = listOf(MAX, SMART)
    /** The ones a person can choose and download. */
    val OFFERED = ALL.filterNot { it.legacy }
    fun byId(id: String?): AiModel? = ALL.firstOrNull { it.id == id }
}

/** What the person picked in AI settings. */
enum class AiChoice { MAX, SMART, FAST, OFF }

/** The lasting facts about a phone. [ramMb] is the total Android reports, a little less than the box says. */
data class PhoneSpecs(val arm64: Boolean, val ramMb: Long, val lowRam: Boolean = false)

/** How the phone is doing right now. [thermal] is Android's status, 0 (cool) to 6 (shutting down). [battery] is a percentage, or -1. */
data class PhoneNow(
    val freeMb: Long, val lowMemory: Boolean, val thermal: Int, val battery: Int = -1, val charging: Boolean = false, val saver: Boolean = false,
)

/** Which model a phone gets, and whether it may be started at this moment. Pure rules over real readings, so they are tested. */
object AiTier {
    enum class Hold { NONE, MEMORY, HEAT, BATTERY }

    /** Android's THERMAL_STATUS_SEVERE: the phone is already slowing itself down. */
    const val HOT = 3
    const val LOW_BATTERY = 10
    /** Room left for the rest of the phone after a download. */
    const val SPARE_BYTES = 500_000_000L

    fun runs(model: AiModel, phone: PhoneSpecs): Boolean = phone.arm64 && !phone.lowRam && phone.ramMb >= model.needsRamMb

    /** A 12 GB phone. Android reports less than the box says. */
    const val ROOMY_RAM_MB = 10_500

    /** How long a conversation the engine is started for: longer for the strong models where there is memory for it. */
    fun context(model: AiModel, ramMb: Long): Int = if (model in AiModels.STRONG && ramMb >= ROOMY_RAM_MB) 8192 else model.context

    /** What to try when [model] does not fit the free memory or does not work: only smaller ones, best first. */
    fun smaller(model: AiModel): List<AiModel> = when (model) {
        AiModels.MAX -> listOf(AiModels.SMART, AiModels.FAST, AiModels.OLD)
        AiModels.SMART -> listOf(AiModels.FAST, AiModels.OLD)
        AiModels.FAST -> listOf(AiModels.OLD)
        else -> emptyList()
    }

    /** The best choice this phone can hold without being asked. MAX is never picked for the person. OFF when it can hold none; the guides and checks do not need a model. */
    fun recommended(phone: PhoneSpecs): AiChoice = when {
        runs(AiModels.SMART, phone) -> AiChoice.SMART
        runs(AiModels.FAST, phone) -> AiChoice.FAST
        else -> AiChoice.OFF
    }

    /** Whether the default model is fetched without being asked for. [stopped]: the person paused or removed it. */
    fun fetchByItself(choice: AiChoice, phone: PhoneSpecs, installed: Set<String>, stopped: Boolean): Boolean =
        choice == AiChoice.SMART && !stopped && modelFor(choice, phone) == AiModels.SMART && AiModels.SMART.id !in installed

    /** The model for a choice on this phone. A choice the phone cannot hold falls to the next smaller one, never to a bigger one. */
    fun modelFor(choice: AiChoice, phone: PhoneSpecs): AiModel? = when (choice) {
        AiChoice.OFF -> null
        AiChoice.MAX -> listOf(AiModels.MAX, AiModels.SMART, AiModels.FAST).firstOrNull { runs(it, phone) }
        AiChoice.SMART -> listOf(AiModels.SMART, AiModels.FAST).firstOrNull { runs(it, phone) }
        AiChoice.FAST -> AiModels.FAST.takeIf { runs(it, phone) }
    }

    /**
     * The model to use now: the chosen one once it is here, otherwise another one already on the phone, so nobody is left
     * without an answer while a download runs. [broken] are models that failed to start in this version of the app.
     */
    fun active(choice: AiChoice, phone: PhoneSpecs, installed: Set<String>, broken: Set<String> = emptySet()): AiModel? {
        if (choice == AiChoice.OFF || !phone.arm64) return null
        val wanted = modelFor(choice, phone)
        if (wanted != null && wanted.id in installed && wanted.id !in broken) return wanted
        return AiModels.ALL.filter { it.id in installed && it.id !in broken }
            .filter { it.legacy || runs(it, phone) }
            .minByOrNull {
                when {
                    it.legacy -> 9
                    // Max falls to Smart first, then to the small one. For any other choice Max is the last resort.
                    choice == AiChoice.MAX -> if (it == AiModels.SMART) 0 else 1
                    it == AiModels.FAST -> 0
                    it == AiModels.SMART -> 1
                    else -> 2
                }
            }
    }

    /**
     * Whether a model may be loaded now. A question the person is waiting for is refused only for memory or heat. Work the
     * person did not ask for ([background]) also waits for the battery.
     */
    fun hold(model: AiModel, now: PhoneNow, background: Boolean): Hold = when {
        now.lowMemory || now.freeMb < model.needsFreeMb -> Hold.MEMORY
        now.thermal >= HOT -> Hold.HEAT
        background && !now.charging && (now.battery in 0..LOW_BATTERY) -> Hold.BATTERY
        else -> Hold.NONE
    }

    /** Bytes that must be free to download [model] when [have] bytes of it are already here. */
    fun spaceNeeded(model: AiModel, have: Long): Long = (model.bytes - have).coerceAtLeast(0) + model.workBytes + SPARE_BYTES
}

/**
 * Remembers which chip runs a model properly on this phone. A graphics driver can end the whole app instead of reporting an
 * error, so a note is written before the first try and taken away after a correct answer. If the note is still there at the
 * next start, the try ended badly and the processor is used from then on.
 */
class BackendMemory(private val read: (String) -> String?, private val write: (String, String?) -> Unit) {
    /** [build] changes with the app version and Android build: a new driver or engine deserves a new try. */
    private fun key(model: AiModel, build: String) = "backend:${model.id}:$build"

    /** The chips to try, best first. */
    fun order(model: AiModel, build: String): List<String> = when {
        !model.gpu -> listOf(CPU)
        // Still marked as writing: the app ended in the middle of an answer on the graphics chip.
        read(busy(model, build)) != null -> listOf(CPU)
        else -> when (read(key(model, build))) {
            TRYING, FAILED -> listOf(CPU)
            else -> listOf(GPU, CPU)
        }
    }

    private fun busy(model: AiModel, build: String) = "busy:${model.id}:$build"
    fun writing(model: AiModel, build: String, on: Boolean) = write(busy(model, build), if (on) GPU else null)

    /** The app ended in the middle of an answer. */
    fun interrupted(model: AiModel, build: String): Boolean = read(busy(model, build)) != null

    fun trying(model: AiModel, build: String, backend: String) { if (backend == GPU && read(key(model, build)) != GPU) write(key(model, build), TRYING) }
    fun works(model: AiModel, build: String, backend: String) { if (backend == GPU) write(key(model, build), GPU) }
    fun failed(model: AiModel, build: String, backend: String) { if (backend == GPU) write(key(model, build), FAILED) }
    /** Already answered correctly on this chip, so no test question is needed at the next start. */
    fun proven(model: AiModel, build: String, backend: String): Boolean = read(key(model, build)) == backend
    fun forget(model: AiModel, build: String) { write(key(model, build), null); write(busy(model, build), null) }
    fun gaveUpOnGpu(model: AiModel, build: String) = model.gpu && order(model, build) == listOf(CPU)

    companion object {
        const val GPU = "GPU"
        const val CPU = "CPU"
        const val TRYING = "trying"
        const val FAILED = "failed"
        /** A chip can also run a model without any error and write nonsense, so the first answer is checked. */
        const val TEST_QUESTION = "What is the capital of France? Answer with one word."
        fun sensible(reply: String): Boolean = reply.length <= 200 && Regex("\\bparis\\b", RegexOption.IGNORE_CASE).containsMatchIn(reply)
    }
}
