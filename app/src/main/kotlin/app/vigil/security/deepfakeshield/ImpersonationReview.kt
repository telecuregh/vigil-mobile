package app.vigil.security.deepfakeshield

/**
 * No biometric identity claim. A genuine recording can be replayed to make a fraudulent demand.
 * Conversely, synthetic speech, AI edits, compression and dubbing can all be legitimate.
 */
internal object ImpersonationReview {
    enum class Level { INCOMPLETE, UNVERIFIED, REVIEW, ALTERATION, REQUEST }

    data class Result(val level: Level, val title: String, val evidence: List<String>, val limits: List<String>) {
        val advice: String get() = when (level) {
            Level.REQUEST -> "Pause. Don’t send money or codes. Call your relative on a saved number."
            Level.INCOMPLETE -> "Try a clearer file or call the person on a saved number."
            Level.UNVERIFIED -> "No strong signals in the samples. A replay or clone can still pass. Call a saved number."
            else -> "Identity unverified. Call a saved number before acting on a request."
        }
        fun summary() = (evidence + limits + advice).joinToString("\n")
    }

    fun image(r: AiImageDetector.ImageAnalysisResult) = assess(
        photo = true, face = r.showsFace, labeled = r.provenance.origin == MediaProvenance.Origin.AI_LABELED,
        frames = r.modelScore?.let { listOf(AvWindow(0, it)) }.orEmpty(),
        readable = r.error == null
    )

    fun video(r: DeepfakeVideoAnalyzer.AnalysisResult) = assess(
        face = r.showsFace, labeled = r.provenance.origin == MediaProvenance.Origin.AI_LABELED,
        readable = r.framesAnalyzed > 0, frames = r.frameSignals,
        faceArtifacts = r.shots.filter { shot -> shot.tags.any {
            it == DeepfakeVideoAnalyzer.Glitch.EDGE_SEAM || it == DeepfakeVideoAnalyzer.Glitch.FLICKER
        } }.map { it.timeMs },
        voice = VoiceEvidence(r.audioCheck, r.wordsChecked, r.requestReason), lip = r.lipSync
    )

    fun voice(v: VoiceEvidence) = assess(audioOnly = true, voice = v)

    private fun List<AvWindow>.strong() = filter { it.timeMs >= 0 && it.fakeProb in 0.9f..1f }.map { it.timeMs }
    private fun List<Long>.repeated(ms: Long) = size >= 2 && max() - min() >= ms

    internal fun assess(
        photo: Boolean = false, audioOnly: Boolean = false, face: Boolean = false,
        labeled: Boolean = false, readable: Boolean = true,
        frames: List<AvWindow> = emptyList(), faceArtifacts: List<Long> = emptyList(),
        voice: VoiceEvidence? = null, lip: AvOutcome? = null
    ): Result {
        if (!readable) return Result(Level.INCOMPLETE, "File could not be checked", emptyList(), emptyList())
        val evidence = mutableListOf<String>()
        val limits = mutableListOf<String>()
        val sound = (voice?.audio as? AvOutcome.Done)?.windows.orEmpty().filter { it.fakeProb in 0f..1f }
        val picture = frames.filter { it.fakeProb in 0f..1f }
        val mouth = (lip as? AvOutcome.Done)?.windows.orEmpty()
        val voiceFlags = sound.strong()
        val frameFlags = picture.strong()
        val speech = voiceFlags.repeated(4000)
        val visual = !photo && frameFlags.repeated(500)
        val mismatch = face && mouth.strong().repeated(1000)
        val lag = (lip as? AvOutcome.Timing)?.delayMs
        val timing = face && lag != null && kotlin.math.abs(lag) >= 250
        val edges = face && faceArtifacts.repeated(500)
        if (voice?.request != null) evidence += voice.request + "."
        if (labeled) evidence += "The file carries an AI label."
        if (speech) evidence += "Several voice samples show signs of synthetic speech."
        else if (voiceFlags.isNotEmpty()) evidence += "A voice sample needs review. Too little repeated evidence."
        if (visual) evidence += "Different frames show signs of generated imagery."
        else if (frameFlags.isNotEmpty()) evidence += if (photo) "The image model flagged possible AI editing." else "An isolated image signal needs review."
        if (edges) evidence += "Face edges or sharpness change repeatedly. Compression can do this."
        if (mismatch || timing) evidence += "The mouth and sound appear out of sync. Dubbing can do this."
        if (!audioOnly && !face) limits += "No face detected."
        if (voice != null && sound.isEmpty()) limits += "Voice could not be assessed."
        if (voice != null && !voice.wordsChecked && voice.audio != AvOutcome.NoAudio) limits += "English words could not be assessed."
        if (!audioOnly && picture.isEmpty()) limits += "Image model unavailable."
        val level = when {
            voice?.request != null -> Level.REQUEST
            labeled || speech || visual || (mismatch && edges) -> Level.ALTERATION
            evidence.isNotEmpty() -> Level.REVIEW
            picture.isEmpty() && sound.isEmpty() -> Level.INCOMPLETE
            else -> Level.UNVERIFIED
        }
        val title = when (level) {
            Level.REQUEST -> "Possible family impersonation"
            Level.ALTERATION -> if (labeled) "AI label found" else "Possible media manipulation"
            Level.REVIEW -> "Check before trusting this"
            Level.INCOMPLETE -> "Not enough evidence"
            Level.UNVERIFIED -> "Identity still unverified"
        }
        return Result(level, title, evidence, limits)
    }
}
