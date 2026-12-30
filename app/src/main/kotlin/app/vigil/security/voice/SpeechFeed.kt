package app.vigil.security.voice

import java.util.concurrent.LinkedBlockingDeque
import java.util.concurrent.TimeUnit

/** Sentences on their way to the voice. More may be added while the first are already being said. */
class SpeechFeed {
    private val queue = LinkedBlockingDeque<String>()
    @Volatile var closed = false
        private set

    fun add(text: String) { if (!closed && text.isNotBlank()) queue.add(text.trim()) }
    /** What another voice could not finish: said before everything that is still waiting. */
    fun putBack(text: String) { if (text.isNotBlank()) queue.addFirst(text.trim()) }
    /** Nothing more will come. */
    fun close() { closed = true }
    /** Waits for the next one. Null when all has been said, or when [go] says to give up. */
    fun take(go: () -> Boolean = { true }): String? {
        while (go()) {
            val last = closed
            queue.poll(40, TimeUnit.MILLISECONDS)?.let { return it }
            if (last && queue.isEmpty()) return null
        }
        return null
    }

    companion object { fun of(text: String) = SpeechFeed().apply { add(text); close() } }
}

/** Cuts a reply that is still being written into sentences that can already be said. */
class SentenceStream {
    private val said = ArrayList<String>()
    val begun get() = said.isNotEmpty()

    /** The sentences finished since the last call. The last one counts only when something follows it: it may go on. */
    fun update(soFar: String): List<String> {
        val all = split(soFar)
        return fresh(if (all.isEmpty()) all else all.dropLast(1))
    }

    /** The whole reply is there: everything not said yet. */
    fun finish(text: String): List<String> = fresh(split(text))

    private fun fresh(all: List<String>): List<String> {
        // Written differently from what was already said (a tool answered in between): only what is new is said.
        val same = all.size >= said.size && all.subList(0, said.size) == said
        val new = if (same) all.drop(said.size) else all.filter { it !in said }
        said += new
        return new
    }

    companion object {
        private val END = Regex("""(?<=[.!?…]["”')\]]?)\s+|\n+""")
        private val NOT_END = Regex("""(?i)(?:^|[\s(])(?:mr|mrs|ms|dr|st|vs|etc|e\.g|i\.e|no|a\.m|p\.m|u\.s|[a-z]|\d{1,2})\.$""")
        fun split(text: String): List<String> {
            val out = ArrayList<String>()
            for (p in text.trim().split(END)) {
                if (p.isBlank()) continue
                if (out.isNotEmpty() && NOT_END.containsMatchIn(out.last())) out[out.lastIndex] = out.last() + " " + p else out += p
            }
            return out
        }
    }
}
