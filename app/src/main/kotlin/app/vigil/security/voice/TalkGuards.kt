package app.vigil.security.voice

/* Small decisions that keep Vigil from cutting itself off or answering itself. No Android here, so they can be tested. */

/** Whether words heard while Vigil talks are somebody stopping it, and not its own voice coming back, half understood. */
object TalkOver {
    private val STOP = setOf("stop", "wait", "shieldlark", "vigil", "no", "hold", "cancel", "enough", "quiet", "actually", "para", "espera", "basta")
    /** The filter that takes Vigil's voice out needs a moment in every reply. */
    const val SETTLE_MS = 900L
    private const val OPEN_WORDS = 4

    private val short = setOf("why","how","when","where","what","who","which","really","repeat","again","explain","continue","slower","que","como","cuando","donde","repite","sigue")
    private val addressed = short + setOf("please","can","could","would","should","did","does","is","are","do","tell","show","check","call","open","read","close","set","play","pause","resume","go","say","change","turn","scan","help","remind","and","instead","por","dime","abre","lee","llama","muestra")
    private val backchannel = setOf("uh huh","mm hmm","mhm","i see","oh okay","all right","got it","okay okay","ah vale")
    /** [open]: the person is on Vigil's screen, so a whole new sentence of theirs may stop it, however it begins. */
    fun stops(heard: String, reply: String, sinceMs: Long, final: Boolean = true, open: Boolean = false): Boolean {
        val words = spokenWords(heard)
        if (words.isEmpty()) return false
        val own = spokenWords(reply).toHashSet()
        val first = words.first()
        val phrase = words.joinToString(" ")
        if (phrase in backchannel) return false
        if (phrase.removePrefix("please ") in setOf("let me finish","i wasnt finished","im still talking",
                "dont interrupt","just listen","youre not listening","you are not listening","thats not what i asked",
                "that was rude","stop being rude","give me a moment") && !Echo.isEcho(heard,reply)) return true
        val command = if (first == "please") words.getOrNull(1) else first
        if (command != null && command in STOP && command !in own) {
            if (command !in setOf("hold","no","actually") || words.size == 1 ||
                phrase in setOf("no no","hold on","no wait","no stop") || phrase.startsWith("no i meant")) return true
        }
        if (Echo.isEcho(heard,reply)) return false
        // A specific correction can interrupt before a complete transcript arrives.
        if (sinceMs >= 350L && words.size >= 3 &&
            (phrase.startsWith("i meant ") || phrase.startsWith("i said ") ||
                phrase.startsWith("no i meant ") || phrase.startsWith("actually i meant ")) &&
            words.filter { it !in own && it.length > 1 }.distinct().size >= 2) return true
        // A clearly different question can interrupt early. Stray speech cannot.
        if (sinceMs < SETTLE_MS) return sinceMs >= 400 && words.size >= 3 &&
            first in setOf("did","can","what","where","why","how","was","is") &&
            words.filter { it !in own && it.length > 1 }.distinct().size >= 2
        if (words.size == 1) return final && first in short && first !in own
        // In conversation people do not start with a command word: "I think that's wrong, it was Friday".
        if (open && final && phrase.startsWith("i think thats wrong") && words.filter { it !in own && it.length > 1 }.distinct().size >= OPEN_WORDS) return true
        // Don't cut off a reply for a changing partial transcript or a couple of stray words.
        if (first !in addressed && first !in STOP && phrase !in setOf("i meant","go on","one second") &&
            !phrase.startsWith("i meant ") && !phrase.startsWith("i said ") &&
            !phrase.startsWith("hey shieldlark") && !phrase.startsWith("hey vigil") && !phrase.startsWith("please ") &&
            !phrase.startsWith("i already ") && !phrase.startsWith("i didnt ") &&
            !phrase.startsWith("i paid") && !phrase.startsWith("i shared ")) return false
        if (!final && (words.size < 3 || first !in addressed)) return false
        return words.filter { it !in own && it.length > 1 }.distinct().size >= 2 ||
            (final && first in short && first !in own)
    }
}

/** The end of Vigil's own sentence, still in the room when it begins to listen, is not an answer. */
class OwnTail(private val said: String, private val endedAt: Long) {
    private var tail = false
    private var decided = false
    /** True for words to leave out. [now] is when they came. */
    fun drop(text: String, now: Long): Boolean {
        val words = spokenWords(text)
        if (words.isEmpty()) return false
        if (!decided) { decided = true; tail = now - endedAt < WINDOW_MS }
        if (!tail) return false
        if ((words.size == 1 && words.first() in ANSWERS) || !Echo.isEcho(text, said)) { tail = false; return false }
        return true
    }
    /** The sentence is over; the next one is judged anew only as somebody's own. */
    fun over() { tail = false; decided = true }
    companion object {
        /** Words show up to half a second after they were heard. */
        const val WINDOW_MS = 1_100L
        private val ANSWERS = setOf("yes", "yeah", "yep", "no", "nope", "ok", "okay", "sure", "si", "stop", "cancel")
    }
}

/**
 * Remembers calls after which nobody said anything. A noise or the television can sound like "Hey Vigil"; answering it again and again
 * is worse than missing it once. After [MANY] of them the speech model has to have heard the words too before Vigil makes a sound.
 */
object CallGuard {
    /** Repeated sounds cannot substitute for a second recognition of the wake phrase. */
    fun needsConfirmation(sure: Boolean, confirmed: Boolean, now: Long): Boolean =
        !confirmed || (!sure && careful(now))

    const val MANY = 2
    private const val WITHIN_MS = 5 * 60_000L
    private val empty = ArrayDeque<Long>()
    @Synchronized fun nobody(now: Long) { empty.addLast(now); while (empty.size > 8) empty.removeFirst() }
    @Synchronized fun somebody() { empty.clear() }
    @Synchronized fun careful(now: Long): Boolean { while (empty.isNotEmpty() && now - empty.first() > WITHIN_MS) empty.removeFirst(); return empty.size >= MANY }
}

/**
 * After an answer Vigil goes on listening for a while, so the person need not say "Hey Vigil" again. A television or a talk with somebody
 * else in the room must not count as the next question. No Android here and nothing is stored.
 */
internal object FollowUp {
    private val ASKS = ("what whats who whos whose where wheres when why how hows which can could would should will do does did is are am was were cant isnt didnt doesnt shouldnt " +
        "tell show open close call read check find search send block delete remove add make start list change mute lock report remember forget " +
        "play pause resume stop set turn scan write give help remind repeat explain summarize describe compare translate calculate " +
        "que quien donde cuando como cual por puedes puedo debo deberia dime es esta hay abre cierra llama lee busca envia pon para bloquea borra escanea repite explica recuerda ayudame").split(' ').toSet()
    /** Small words in front of a question that say nothing themselves. */
    private val FILLERS = setOf("so", "well", "um", "uh", "umm", "oh", "hey", "and", "but", "or", "then", "now", "actually", "y", "o", "pero", "pues", "bueno", "entonces", "eh")
    /** An answer by themselves. In front of a long sentence they are anybody's: "no, I told her on Friday". */
    private val REPLIES = setOf("please", "thanks", "thank", "ok", "okay", "yes", "yeah", "yep", "no", "nope", "sure", "cancel", "wait", "again", "more", "next", "si", "claro", "vale", "gracias", "cancela", "espera")
    private val OWN = setOf("i", "im", "ive", "my", "yo", "mi")
    private val THINGS = setOf("it", "its", "that", "thats", "and", "but", "so", "pero", "y")
    private val SUBJECTS = setOf("i", "we", "he", "she", "they", "you", "it", "the")
    private val NEEDS = Regex("""^i (?:need help|need you|want you|would like you|have (?:a|another|one more) question|dont (?:understand|get it))\b""")
    private val PROMPT = Regex("""\b(?:tell me|which one|give me|dime)\b|\blet me know (?:which|what|who|where|when|how)\b|\bgo ahead\W*$|(?:^|[.!?,:;]\s*|\bor |\band |\bthen )(?:say|di)\b""")
    private val PLAIN = setOf("that", "this", "with", "your", "from", "have", "they", "them", "what", "will", "been", "were", "when", "then", "also", "just", "like", "some", "very", "want", "into", "does", "dont", "here", "more", "most", "make", "take", "over", "time", "looks", "look", "know", "need", "good", "about", "there", "their", "these", "those", "would", "could", "should", "where", "which", "think", "other", "after", "before", "again", "today", "every", "being", "still", "never", "always", "really", "people", "phone")
    /** On screen the person is with Vigil, and one sentence that is no question is still taken as theirs. */
    const val NEAR_MS = 15_000L
    /** Vigil asked something and the person is looking at it: they may think for a while. */
    private const val ASKED_MS = 30_000L
    /** After this many stretches of talk that were not for Vigil, the talk ends without a word. */
    const val ENOUGH = 2

    /** "When I was a kid", "what a day": begins like a question and is none. */
    private fun told(w: List<String>) = w.size > 2 && ((w[0] == "when" || w[0] == "where") && w[1] in SUBJECTS || w[0] == "what" && (w[1] == "a" || w[1] == "an"))

    /** [previous] is what Vigil just said, [sinceMs] when the first word came, [left] how many stretches in a row were already taken without being sure. */
    fun forVigil(text: String, previous: String, onScreen: Boolean, sinceMs: Long, left: Int): Boolean {
        val all = spokenWords(text)
        if (all.isEmpty()) return false
        // By name. "A candlelight vigil" on the news is not a name.
        if (all.first() == "shieldlark" || all.last() == "shieldlark" || all.first() == "vigil" || all.last() == "vigil" && all.getOrNull(all.size - 2) !in setOf("a", "the", "candlelight", "prayer", "night") || Conversation.isGoodbye(text)) return true
        if (sinceMs > (if (onScreen) ASKED_MS else NEAR_MS)) return false
        val asks = text.trimEnd().endsWith("?")
        val words = all.dropWhile { it in FILLERS }
        if (words.isEmpty()) return false
        if (words.size <= 4 && words.first() in REPLIES) return true
        val core = words.dropWhile { it in REPLIES || it in FILLERS }
        if (core.isEmpty()) return true
        if (core.first() in ASKS && (asks || core.size <= 25 && !told(core))) return true
        // Vigil asked something, so what comes next is the answer.
        if ((previous.trimEnd().endsWith("?") || PROMPT.containsMatchIn(previous.takeLast(120).lowercase())) && sinceMs <= (if (onScreen) ASKED_MS else NEAR_MS)) return true
        if (NEEDS.containsMatchIn(core.joinToString(" "))) return true
        if (SpokenContext.follows(text, previous) && (all.size <= 4 || all.size <= 12 && (core.first() in OWN || all.first() in OWN) ||
                all.size <= (if (onScreen) 12 else 6) && (core.first() in THINGS || all.first() in THINGS))) return true
        // About the same thing: "the number in that message was from Ohio".
        val said = spokenWords(previous).filter { it.length >= 4 && it !in PLAIN }.toSet()
        if (all.size <= 40 && all.distinct().count { it in said } >= 2) return true
        // On screen, soon after an answer, a plain remark is part of the conversation. Only one in a row, or a television would go on for ever.
        return onScreen && sinceMs <= NEAR_MS && left == 0 && all.size in 2..30 &&
            core.firstOrNull() in OWN && core.any { it in setOf("bank","message","text","payment","account","password","momo","wallet","email","link","scam") }
    }
}

/** Only the question at hand should steer a spoken answer. No content is stored here. */
internal object SpokenContext {
    private val reference = Regex("""\b(it|its|that|those|these|they|them|he|she|him|her|there|instead|again|already|the other one|the first one|the second one)\b""")
    private val continuation = Regex("""^(what about|how about|what if|and then|tell me more|go on|continue|i mean|i meant|no i|yes i|i did|i didnt|you said|explain more|what else|what next|then what|why not)\b""")
    private val independent = Regex("""^(who is|who was|where is|what is|what are|how do|how does|how many|why is|why does|tell me about|write|translate|calculate|open|call|search|show me|check my|new question|change the subject)\b""")

    fun follows(question: String, previous: String): Boolean {
        val q = spokenWordsOf(question).replaceFirst(Regex("""^(?:(?:okay|ok|um+|uh+|so|well|hey shield ?lark|hey vigil) )+"""),"")
        if (q.isBlank() || previous.isBlank()) return false
        if (q in setOf("shorter","keep it short","plain english","say it simply","i dont get it","i dont understand","simplify it",
                "i tried that","still nothing","same problem","next","next step","one more","can you go deeper",
                "yesterday","today","and yesterday","and today","say more","keep going","why is that","can you explain",
                "explain that","go deeper","in simple terms","give me an example","give me another example","what do you mean","the other one","the second one")) return true
        if (continuation.containsMatchIn(q) || q in setOf("why","how","where","when","which one","yes","no","more","go ahead","what now")) return true
        if (q.startsWith("new question") || q.startsWith("change the subject")) return false
        if (reference.containsMatchIn(q)) return true
        return !independent.containsMatchIn(q) && previous.trimEnd().endsWith("?") &&
            q.split(' ').size <= 18 && !question.trimEnd().endsWith("?")
    }

    fun noise(text: String): Boolean {
        val words = spokenWords(text)
        return words.isEmpty() || words.all { it in setOf("uh","um","umm","hmm","erm","mm","ah","uhm","mmm","huh","shh") } ||
            words.joinToString(" ") in setOf("thank you for watching","thanks for watching","like and subscribe","background music","applause","background noise","music","silence","inaudible","unintelligible","laughter","static","background speech","indistinct chatter")
    }

    fun fresh(at: Long, start: Long, now: Long) = at >= start && now-at in 0L..300_000L
}
