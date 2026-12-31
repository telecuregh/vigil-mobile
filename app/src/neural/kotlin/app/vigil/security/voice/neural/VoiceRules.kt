package app.vigil.security.voice.neural

import app.vigil.security.ai.AiModel

/** One voice inside the pack. [id] is the number the engine knows it by (its order in voices.bin). */
data class KokoroVoice(val key: String, val id: Int, val label: String, val language: String)

object KokoroVoices {
    val ALL = listOf(
        KokoroVoice("af_heart", 3, "Heart (US woman)", "en"),
        KokoroVoice("af_bella", 2, "Bella (US woman)", "en"),
        KokoroVoice("af_nicole", 6, "Nicole (US woman, soft)", "en"),
        KokoroVoice("af_sarah", 9, "Sarah (US woman)", "en"),
        KokoroVoice("am_michael", 16, "Michael (US man)", "en"),
        KokoroVoice("am_fenrir", 14, "Fenrir (US man)", "en"),
        KokoroVoice("am_puck", 18, "Puck (US man)", "en"),
        KokoroVoice("ef_dora", 28, "Dora (Spanish, woman)", "es"),
        KokoroVoice("em_alex", 29, "Alex (Spanish, man)", "es"),
        KokoroVoice("em_santa", 53, "Santa (Spanish, man)", "es"),
    )
    fun of(language: String) = ALL.filter { it.language == language }
    /** The chosen voice when it speaks [language], otherwise that language's first. Null for a language with no voice here. */
    fun pick(language: String, chosen: String?): KokoroVoice? = of(language).let { list -> list.firstOrNull { it.key == chosen } ?: list.firstOrNull() }
}

object VoiceRules {
    /** The total memory Android reports; a "6 GB" phone reports about this. */
    const val MIN_TOTAL_MB = 5_000L
    /** Free memory wanted before the voice is loaded. It measured about 0.9 GB in use on a computer; see docs/RELEASE-2.7.0.md. */
    const val NEEDS_FREE_MB = 1_300L
    /** Seconds of work for each second of speech. Above this, sentences would arrive with gaps between them. */
    const val MAX_RTF = 0.8f
    const val MIN_SPEED = 0.8f
    const val MAX_SPEED = 1.3f
    private const val HOT = 3

    enum class Use { NATURAL, OFF, NOT_INSTALLED, UNSUPPORTED, LANGUAGE, BROKEN, UNTESTED, SLOW, MEMORY, HEAT }

    data class Facts(
        val arm64: Boolean, val lowRam: Boolean, val totalMb: Long, val freeMb: Long, val lowMemory: Boolean, val thermal: Int,
        val installed: Boolean, val on: Boolean, val broken: Boolean, val rtf: Float, val loaded: Boolean, val language: String,
    )

    fun phoneCanRun(arm64: Boolean, lowRam: Boolean, totalMb: Long) = arm64 && !lowRam && totalMb >= MIN_TOTAL_MB

    /** Anything but NATURAL means the phone's own voice reads it. */
    fun use(f: Facts): Use = when {
        !f.on -> Use.OFF
        !f.installed -> Use.NOT_INSTALLED
        !phoneCanRun(f.arm64, f.lowRam, f.totalMb) -> Use.UNSUPPORTED
        KokoroVoices.of(f.language).isEmpty() -> Use.LANGUAGE
        f.broken -> Use.BROKEN
        f.rtf <= 0f -> Use.UNTESTED
        f.rtf > MAX_RTF -> Use.SLOW
        f.thermal >= HOT -> Use.HEAT
        f.lowMemory || (!f.loaded && f.freeMb < NEEDS_FREE_MB) -> Use.MEMORY
        else -> Use.NATURAL
    }
}

/** The files of the voice, pinned one by one. Read from the k2-fsa release on December 23, 2026 (docs/RELEASE-2.7.0.md). */
object VoicePack {
    data class Part(val name: String, val bytes: Long, val sha256: String)

    const val FOLDER = "kokoro-multi-lang-v1_0"
    const val URL = "https://github.com/k2-fsa/sherpa-onnx/releases/download/tts-models/kokoro-multi-lang-v1_0.tar.bz2"
    const val OWN_LIST = "vigil-list.txt"
    /** fp32 on purpose: the int8 builds could return silence or noise on ARM (sherpa-onnx issue 4086). */
    val PARTS = listOf(
        Part("model.onnx", 325_560_556L, "b40f62b166ac8164b0627ef48a0b358eda0985e272fb03ef5252e7206305da11"),
        Part("voices.bin", 28_200_960L, "1c5a5b983d3d50d8586d437a51f3faa2da7919ce76a013c081e65671a3447c29"),
        Part("tokens.txt", 687L, "6ebb6bb288f20f3ae8d004d3c2ca27697da27c037d75e81a60e2a6a663f95425"),
        Part("lexicon-us-en.txt", 5_956_885L, "7daaab53a181be9885b853a8582bf1838186317e5dadacbcef9c426d6fa0da14"),
        Part("LICENSE", 11_358L, "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"),
    )
    val ARCHIVE = AiModel(
        id = "kokoro-v1_0", name = "Kokoro 82M", file = "$FOLDER.tar.bz2", bytes = 349_894_751L, sha256 = "554078e536e7f426be00f3bda601307dbc26b3baa3607af962abe61fe167c25c",
        license = "Apache 2.0", source = "https://huggingface.co/hexgrad/Kokoro-82M", needsRamMb = VoiceRules.MIN_TOTAL_MB.toInt(),
        needsFreeMb = VoiceRules.NEEDS_FREE_MB.toInt(), context = 0, tools = false, gpu = false, drafts = false,
        workBytes = PARTS.sumOf { it.bytes },
    )
}
