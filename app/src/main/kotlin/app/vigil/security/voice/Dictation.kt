package app.vigil.security.voice

/** Tap-to-dictate captures literal words, including "stop" and "go ahead". Never execute the draft. */
internal class Dictation(start: Long, pauseMs: Long) {
    private val pause = pauseMs.coerceIn(2300L, 8000L)
    private val parts = mutableListOf<String>()
    private var interim = ""
    private var active = false
    private var last = start
    val caption get() = (parts + interim).filter { it.isNotBlank() }.joinToString(" ")
    val confirmed get() = parts.joinToString(" ")

    fun voice(on: Boolean, now: Long) { active = on; last = now }
    fun partial(text: String, now: Long) { interim = text.trim(); last = now }
    fun segment(text: String, now: Long) {
        interim = ""
        if (text.isNotBlank()) parts += text.trim()
        voice(false, now)
    }
    fun readyToFinish() = !active && interim.isEmpty() && parts.isNotEmpty()
    fun finished(now: Long): Boolean {
        if (now - last >= 30_000L) return true
        if (active || interim.isNotEmpty()) return false
        if (parts.isEmpty()) return now - last >= 15_000L
        val end = spokenWords(parts.last()).lastOrNull()
        val wait = if (end in setOf("and","but","um","uh","so","the","my","to","about","because","from","for","if","actually","meant")) maxOf(5000L,pause) else pause
        return now - last >= wait
    }
}
