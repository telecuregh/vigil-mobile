package app.vigil.security.voice

import java.text.Normalizer
import java.util.Locale

/* How long to wait for the person, when they may be talking over Vigil, and what was heard of a reply. No Android here. */

/** Lower case, without accents or punctuation, one list of words. */
fun spokenWordsOf(text: String) = spokenWords(text).joinToString(" ")
internal fun spokenWords(text: String): List<String> = Normalizer.normalize(text.lowercase(Locale.ROOT), Normalizer.Form.NFD)
    .replace(Regex("\\p{Mn}+|['’]"), "").split(Regex("[^\\p{L}\\p{N}]+")).filter { it.isNotEmpty() }

/**
 * Puts one turn together from the pieces the recognizer returns. Android's recognizer closes a session at a short pause,
 * so a turn is over only after [pauseMs] with nothing more heard, or when the person says so.
 */
class TurnAssembler(private val pauseMs: Long = DEFAULT_PAUSE_MS, private val idleMs: Long = IDLE_MS, private val interrupted: Boolean = false) {
    sealed interface Verdict {
        data object Keep : Verdict
        data class Turn(val text: String) : Verdict
        /** Nothing has been said for a long time. */
        data object Idle : Verdict
    }

    private val pieces = ArrayList<String>()
    private var partial = ""
    private var inSpeech = false
    private var lastVoice = 0L
    /** When the words last changed. Sound without new words is a fan, music or a television, and does not hold the turn. */
    private var lastWords = 0L
    /** When the recognizer said the person had stopped. Its words come later, and that wait is not the person's silence. */
    private var endedAt = 0L
    private var holding = false
    var requestedQuiet = false
        private set
    /** When Vigil began to wait for words, and when the first of them came. */
    private var opened = 0L
    var wordsAt = 0L
        private set
    fun waiting(now:Long) = holding && now-lastVoice < minOf(10_000L,idleMs)
    fun hasSpeech(now: Long) = !onlySound(now) && spoken(now)
    private fun onlySound(now: Long) = pieces.isNotEmpty() && lastWords != 0L && now - lastWords >= patience(caption) + SOUND_MS
    private fun spoken(now: Long) = (inSpeech && now - lastVoice < STALL_MS) ||
        (endedAt != 0L && now - endedAt < FINAL_WAIT_MS)

    /** Nothing has been finished in this turn yet. */
    val empty: Boolean get() = pieces.isEmpty()
    /** Nothing said, and nothing being said. */
    val quiet: Boolean get() = caption.isEmpty() && !inSpeech
    val caption: String get() = (pieces + partial).filter { it.isNotBlank() }.joinToString(" ")

    fun start(now: Long) { opened = now; wordsAt = 0L; holding = false; requestedQuiet = false; pieces.clear(); partial = ""; inSpeech = false; lastVoice = now; lastWords = 0L; endedAt = 0L }
    /** Nothing usable came for [wait]. Noise that begins and ends for ever gets [LATE_MS] more, enough for the words of somebody who just began. */
    fun lapsed(now: Long, wait: Long = idleMs) = caption.isEmpty() && !waiting(now) && now - opened > wait && (!hasSpeech(now) || now - opened > wait + LATE_MS)
    /** The wait for words begins anew. */
    fun again(now: Long) { opened = now }
    fun speechBegan(now: Long) { inSpeech = true; lastVoice = now; endedAt = 0L }
    fun speechEnded(now: Long) { inSpeech = false; lastVoice = now; endedAt = now }
    fun partial(text: String, now: Long) { if (text.isNotBlank() && text.trim() != partial) { if (caption.isEmpty()) wordsAt = now; partial = text.trim(); lastWords = now; if (endedAt == 0L) { inSpeech = true; lastVoice = now } } }

    /** The recognizer's session ended without a result: what it had shown of the words is kept. */
    fun sessionEnded() { endedAt = 0L; if (partial.isNotBlank()) pieces += partial; partial = ""; inSpeech = false }

    /** A speaker check can reject a draft after it has already appeared in the captions. */
    fun discardPartial() { partial = ""; inSpeech = false; endedAt = 0L }

    /** A final wake-only transcript supersedes an incomplete "hey" partial. Never erase a question in progress. */
    fun wakeOnly(raw: String, remaining: String, now: Long): Boolean {
        if (!empty || raw.isBlank() || remaining.isNotBlank()) return false
        start(now)
        return true
    }

    /** One finished piece from the recognizer. */
    fun segment(text: String, now: Long): Verdict {
        var t = text.trim()
        inSpeech = false
        if (t.isEmpty()) { sessionEnded(); return Verdict.Keep }
        if (caption.isEmpty()) wordsAt = now
        if (t != partial || lastWords == 0L) lastWords = now
        partial = ""
        lastVoice = if (endedAt in 1..now) endedAt else now
        endedAt = 0L
        val whole = spokenWords(t).filter { it !in FILLER }.joinToString(" ")
        // "Go ahead" after something was said ends the turn. With nothing said it is passed on, as a yes to a waiting question.
        if (whole in CUES) return if (pieces.isEmpty()) Verdict.Turn(t) else turn()
        if (whole in HOLD) { holding = true; requestedQuiet = true; lastVoice=now; opened=now; return Verdict.Keep }
        if (interrupted && pieces.isEmpty() && whole in HUSH) { requestedQuiet=true; return Verdict.Keep }
        holding = false
        if (Conversation.isGoodbye(t) && (pieces.isEmpty() || whole in SURE_GOODBYE)) { pieces.clear(); return Verdict.Turn(t) }
        TRAILING.find(t)?.let { m ->
            t = t.substring(0, m.range.first).trim()
            if (t.isNotEmpty()) pieces += t
            return if (pieces.isEmpty()) Verdict.Turn(text.trim()) else turn()
        }
        pieces += t
        return if (caption.length >= MAX_CHARS) turn() else Verdict.Keep
    }

    /** Called a few times a second. */
    fun tick(now: Long): Verdict {
        val quiet = now - lastVoice
        // On and on with sound and not one word: a fan or a television, not somebody who is about to ask.
        if (now - opened > idleMs + LATE_MS && lapsed(now)) return Verdict.Idle
        // A recognizer that reported speech and then nothing does not hold the turn for ever.
        if (hasSpeech(now) || waiting(now)) return Verdict.Keep
        return when {
            caption.isNotEmpty() -> if (quiet >= patience(caption) || onlySound(now)) turn() else Verdict.Keep
            quiet >= idleMs -> Verdict.Idle
            else -> Verdict.Keep
        }
    }

    /** "And then I..." is not finished: more time for that than after a whole sentence. */
    private fun patience(said: String): Long {
        val words = spokenWords(said)
        val end = words.takeLast(2).joinToString(" ")
        val tail = words.takeLast(3).joinToString(" ")
        return when {
            words.lastOrNull() in setOf("um","uh","umm","uhm","erm","hmm","eh") -> maxOf(5_500L, pauseMs)
            end in setOf("i said", "i mean", "you know", "sorry no", "no actually", "hang on", "one second") ||
                tail in setOf("i was saying", "i didnt mean", "what i meant", "can you please", "i wanted to", "what i said", "i meant to") ||
                words.lastOrNull() in setOf("actually","well","sorry","ummm","hmmm") -> maxOf(pauseMs, OPEN_MS)
            tail in setOf("they asked me","they want me","i was wondering","the message says","the email says","the text says","i meant the","what if i","what if they","let me think") ||
                end in setOf("it said","they asked","they want","it wants","i already","i just","i clicked","i sent","they told","it asks") -> maxOf(pauseMs,OPEN_MS)
            words.lastOrNull() in OPEN || end in setOf("i meant","i mean","let me","i was","what about","it says","they said","it reads","me dijo","quiero decir") ->
                maxOf(pauseMs * 5 / 2, OPEN_MS)
            pauseMs == DEFAULT_PAUSE_MS && (words.size >= 3 && words.first() in
                setOf("did","what","where","when","why","who","how","can","could","is","are","was","should") ||
                end in setOf("yes","no","why","what next","what now")) -> 850L
            else -> pauseMs
        }
    }

    /** The person tapped to say they are done. Null when nothing was said. */
    fun done(): String? = caption.takeIf { it.isNotEmpty() }?.also { pieces.clear(); partial = "" }

    private fun turn(): Verdict {
        val all = caption
        pieces.clear(); partial = ""
        return Verdict.Turn(all)
    }

    companion object {
        const val DEFAULT_PAUSE_MS = 1_300L
        const val MIN_PAUSE_MS = 800L
        const val MAX_PAUSE_MS = 8_000L
        const val IDLE_MS = 60_000L
        private const val FINAL_WAIT_MS = 2_200L
        /** Beyond the usual pause: how long sound may go on without a new word. */
        private const val SOUND_MS = 1_700L
        private const val LATE_MS = 5_000L
        private const val STALL_MS = 15_000L
        private const val MAX_CHARS = 3_500
        private const val OPEN_MS = 3_500L
        private val OPEN = setOf("and", "but", "or", "so", "because", "cause", "if", "when", "while", "the", "a", "an", "to", "of", "with", "for", "from", "my", "his", "her", "their", "your",
            "um", "uh", "y", "pero", "o", "porque", "si", "cuando", "que", "el", "la", "los", "las", "un", "una", "de", "con", "mi", "su", "este", "eh")
        private val FILLER = setOf("ok", "okay", "vigil", "please", "now", "por", "favor", "vale")
        private val CUES = setOf("go ahead", "you can go ahead", "you can answer", "thats all", "that is all", "im done", "i am done",
            "your turn", "over to you", "adelante", "ya puedes", "ya puedes responder", "eso es todo", "ya termine", "te toca")
        private val HOLD = setOf("let me finish", "i wasnt finished", "im still talking", "dont interrupt", "just listen", "give me a moment", "wait", "hold on", "hang on", "one moment", "give me a second", "let me think", "espera", "espere", "un momento", "dejame pensar")
        private val HUSH = setOf("stop", "stop talking", "shut up", "quiet", "enough", "para", "parar", "detente", "alto", "basta", "callate", "silencio")
        private val SURE_GOODBYE = setOf("goodbye", "good bye", "bye", "bye bye", "stop listening", "adios", "deja de escuchar", "chao")
        private val TRAILING = Regex("(?i)[,.]?\\s+(?:that['’]?s all|that is all|vigil,? go ahead|over to you|eso es todo)[.!]*$")
    }
}

/**
 * Whether someone is talking while Vigil talks, from the loudness of the microphone alone: nothing is transcribed or kept.
 * The first half second sets how loud Vigil's own voice comes back; a voice must stand clearly above that for a while.
 */
class BargeDetector(private val headset: Boolean, private val frameMs: Int = 20) {
    private val first = ArrayList<Double>()
    private var floor = -90.0
    private var recent = 0L

    /** One frame's level in dB below full scale. True once a voice is clearly there. */
    fun frame(db: Double): Boolean {
        if (first.size < CALIBRATE_MS / frameMs) {
            first += db
            if (first.size == CALIBRATE_MS / frameMs) floor = first.sorted()[first.size * 9 / 10]
            return false
        }
        val window = WINDOW_MS / frameMs
        val loud = db > maxOf(if (headset) -40.0 else -32.0, floor + if (headset) 10.0 else 12.0)
        // The echo gets louder and softer with the reply; quiet frames keep the floor up to date.
        if (!loud) floor = maxOf(db, floor - 0.05)
        recent = ((recent shl 1) or (if (loud) 1L else 0L)) and ((1L shl window) - 1)
        return java.lang.Long.bitCount(recent) >= window * 3 / 4
    }

    companion object {
        const val CALIBRATE_MS = 500
        private const val WINDOW_MS = 320
    }
}

object Echo {
    private val INTERRUPTING = setOf("stop", "wait", "no", "vigil", "actually", "sorry", "hold", "on", "para", "espera", "perdon")

    /** True when what the microphone "heard" is Vigil's own reply coming back from the speaker, or nothing at all. */
    fun isEcho(heard: String, reply: String): Boolean {
        val words = spokenWords(heard)
        if (words.isEmpty()) return true
        if (words.all { it in INTERRUPTING }) return false
        val own = spokenWords(reply).toHashSet()
        return words.count { it in own } >= Math.ceil(words.size * 0.75)
    }

    /** [reply] up to about [chars] characters, ending on a whole word. */
    fun upTo(reply: String, chars: Int): String = when {
        chars <= 0 -> ""
        chars >= reply.length -> reply
        else -> reply.substring(0, reply.indexOf(' ', chars).let { if (it < 0) reply.length else it }).trim()
    }

    /** What is still to be said, from the start of the sentence that was cut. */
    fun rest(reply: String, chars: Int): String {
        val cut = chars.coerceIn(0, reply.length)
        val end = Regex("[.!?]\\s+").findAll(reply).map { it.range.last + 1 }.lastOrNull { it <= cut } ?: 0
        return reply.substring(end).trim()
    }
}
