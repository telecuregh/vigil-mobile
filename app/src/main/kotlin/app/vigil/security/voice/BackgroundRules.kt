package app.vigil.security.voice

/* The rules of "Keep listening in the background", with nothing from Android in them, so they can be tested. */

/** "Hey Vigil" at the very start of what was heard, also as recognizers commonly mis-write it. */
object WakePhrase {
    /** [rest] is what was said after the phrase, in the person's own spelling. Blank when they only called. */
    data class Match(val rest: String)

    private val CALLS = setOf("hey", "hay", "hei", "ey", "oye", "hi", "hello", "ok", "okay", "hola", "a", "he", "they", "hate")
    /** Calls that are ordinary words too, so the name after them has to be heard exactly. */
    private val WEAK = setOf("a", "he", "they", "hate")
    private val NAMES = setOf("shieldlark", "vigil", "vigils", "vigile", "vigel", "vigal", "vijil", "vigial", "virgil", "vergil", "visual", "vigo", "bigil", "bijil", "vegil", "vidgel",
        "village", "vijay", "vigilant", "vigilante", "virgin", "vidal", "vitual", "virtual", "fidgel", "fijil", "figil", "widgel", "wigil", "vijal", "vegel", "vigilia")
    private val EXACT = setOf("shieldlark", "vigil", "vigils", "vijil", "vigel", "vigal", "virgil", "bigil")
    /** The name heard as two words. */
    private val SPLIT = setOf("vi gil", "vi jil", "vee jil", "vee jill", "vig il", "v gil", "vi jill", "v jill", "the jill", "be jill", "vi gill", "vid jill", "vigi l")
    private val JOINED = setOf("heyvigil", "hayvigil", "heyvirgil", "heyvisual")
    private val WORD = Regex("[\\p{L}\\p{M}\\p{N}'’]+")
    /** Up to this many words may come before the call: the recognizer often keeps the end of what was said before. */
    private const val BEFORE = 6

    private fun plain(s: String) = spokenWords(s).joinToString("")

    /** One or two sounds off, as an accent or a noisy room makes it: starts like Vigil, and has its middle and end. */
    private fun near(w: String): Boolean = w.length in 4..8 && w[0] in "vbfw" && w.drop(1).any { it in "gj" } && w.last() in "ltow" && distance(w, "vigil") <= 2

    private fun distance(a: String, b: String): Int {
        var row = IntArray(b.length + 1) { it }
        for (i in 1..a.length) {
            val next = IntArray(b.length + 1)
            next[0] = i
            for (j in 1..b.length) next[j] = minOf(row[j] + 1, next[j - 1] + 1, row[j - 1] + if (a[i - 1] == b[j - 1]) 0 else 1)
            row = next
        }
        return row[b.length]
    }

    /** What may be taught as the person's own way of saying it: short, and not an everyday word by itself. */
    fun teachable(heard: String): String? = spokenWords(heard).joinToString(" ").takeIf { t -> t.length in 5..30 && t.split(' ').size in 1..4 && t !in setOf("hello", "thank you", "thanks", "okay", "good morning") }

    // How the speech model writes "Hey Vigil" for people who say it differently: "hey vicho", "heavy joe", "vijo". Measured with 60 voices of many
    // accents (docs/RELEASE-2.21.0.md): none of these came up in two hours of ordinary speech.
    private val CLEAR = setOf("hey", "hay", "hei", "ey", "hi", "pay", "kay")
    private val OPEN = CLEAR + setOf("ha", "hee", "hail", "he", "a", "ay", "eh", "here", "her")
    private val LIKE = Regex("^[vbfp][aeiou]{1,3}[drt]?(?:g|j|ch|sh|s|z|c|k)[a-z]{0,4}$")
    private val TIGHT = Regex("^v[aeiou]{1,2}[dr]?(?:g|j|sh|ch)[a-z]{0,3}$|^visu[a-z]{0,3}$|^rege?l$|^regia$")
    private val GLUED = Regex("^(?:h[aeiy]{1,2}|e|p[ae]|d[ae])v[aeiou]{0,2}[dr]?(?:j|g|sh|s)(?:o|a|il+|al|el|ia|ill)$|^vi(?:j|g|dg)(?:o|a|il|al|el)$")
    private val HEAVY = setOf("heavy", "every", "happy", "have"); private val JOE = setOf("joe", "jo", "jail", "jill", "gel", "job", "show", "joel", "joke", "jokes", "gil", "jim", "jewel", "chill")
    private val MIDDLE = setOf("the", "v", "vee", "vi", "be", "vid"); private val SHORT = setOf("vid", "vill", "vido", "video", "videos", "viol", "vitol")
    private val EVERYDAY = ("voice voices base boss vase visit visits visited vision five fish fetch beach big badge budget bench face faces voyage vicar vice vicious busy basic because besides beside before back " +
        "book books boys bag bags bed focus fact facts fix fox fig figs fake pick pack page pages past pass peace piece pieces police push patch peach bus bush bike beg begin begins began beige business physical " +
        "physics virtue virtues various vague vocal vehicle box basket bacon biscuit baker bigger pigs pig pocket posh poses position possible poor vast vest visitor visitors fashion").split(' ').toSet()
    /** What a request begins with. After a doubtful "Hey Vigil" one of these has to follow, or nothing. */
    private val ASKS = ("what whats what's can could how is are who whos who's where when why tell open check read call play turn show set will do did please find search send my scan write give stop help predict forecast").split(' ').toSet()

    /** Words that do not go on a sentence like "every job is ...". */
    private val QUESTION = setOf("what", "whats", "what's", "can", "could", "how", "where", "when", "why", "tell", "open", "please")

    private fun sound(words: List<String>): Int {
        if (words.isEmpty()) return 0
        val (a, b, c) = Triple(words[0], words.getOrElse(1) { "" }, words.getOrElse(2) { "" })
        if (GLUED.matches(a) && (b.isEmpty() || b in ASKS)) return 1
        if (b.isEmpty()) return 0
        val then = c.isEmpty() || c in ASKS; val surely = c.isEmpty() || c in QUESTION
        return when {
            a in CLEAR && b !in EVERYDAY && LIKE.matches(b) -> 2
            a in OPEN && TIGHT.matches(b) && then -> 2
            a in HEAVY && b in JOE && (if (a == "have") c.isEmpty() else surely) -> 2
            a in CLEAR && b in SHORT && then -> 2
            a in CLEAR && b in MIDDLE && c in JOE -> 3
            else -> 0
        }
    }

    private val DIRECT = (ASKS - "my") + setOf("cancel", "wait", "pause", "resume", "volume", "mute",
        "repeat", "continue", "weather", "time", "hello", "thanks", "yes", "no", "goodbye", "para", "ayuda")

    // These are also ordinary nouns. Wait for the next word before accepting a partial.
    private val ambiguous = setOf("village", "visual", "virtual", "vigilant", "vigilante", "virgin")
    private fun ordinary(words:List<String>) = words.size >= 3 && words[0] in CALLS &&
        words[1] in ambiguous && words[2] !in DIRECT && words[2] != "my"
    /** "A vigil for the victims", "held a vigil": the news, and nobody calling. "A vigil" alone or before a request is still a call. */
    private fun noun(words: List<String>, at: Int) = words[at] == "a" && words.getOrNull(at + 1) in EXACT &&
        (at > 0 || words.size > 2 && words[2] !in DIRECT && words[2] != "my")

    // Measured split transcriptions of an isolated greeting. Only accept after
    // the speaker pauses, never as a prefix of conversation or a command.
    private fun splitGreeting(words: List<String>) = words.size == 3 && words[0] == "hey" &&
        ((words[1] == "real" && words[2] == "yell") ||
            (words[1] == "every" && (words[2] == "jail" || words[2] == "yale")))

    fun partialCall(text:String,taught:Set<String>):Boolean {
        val words=spokenWords(text)
        if (splitGreeting(words) || (words.size==2 && words[1] in ambiguous)) return false
        return called(text,taught)!=null
    }

    private val OTHERS = ("guys man there everyone everybody mom mommy dad daddy you siri google alexa bixby baby babe buddy bro dude girl boy sir folks look listen what why how whats its im i we the that this good well welcome wait will with would where were give forget whatever big").split(' ').toSet()
    /** The small ear was sure, and the speech model wrote "hey" and one or two words it could not make out. Two hints together are a call. */
    fun likely(heard: String): Boolean {
        val w = spokenWords(heard)
        // The name alone: the "hey" was swallowed.
        if (w.size == 1) return w[0] in EXACT || near(w[0])
        return w.size in 2..3 && w[0] in CLEAR && w[1] !in OTHERS && w[1] !in EVERYDAY && w[1].length >= 4 && w[1].any { it in "vbgjwf" }
    }

    /** The same, but the name was swallowed and a plain request came through: "what time is it". */
    fun request(heard: String): Boolean = request(spokenWords(heard))
    private fun request(w: List<String>) = w.size in 2..15 && w[0] in DIRECT && w[0] !in LOOSE
    /** Said to anybody all the time, so no sign of a request to Vigil. */
    private val LOOSE = setOf("yes", "no", "hello", "thanks", "goodbye", "time", "wait")

    /** Not enough to answer, but enough to listen harder: a few words, or a request after a word or two that may have been the name. */
    fun maybe(heard: String): Boolean {
        val w = spokenWords(heard)
        if (w.isEmpty() || w.size > 1 && w[0] in CLEAR && w[1] in OTHERS) return false
        return w.size <= 3 || request(w.drop(1)) || request(w.drop(2))
    }

    // Applied only to the replay immediately after a strong detector hit. These are not wake words.
    fun afterDetection(text: String, taught: Set<String>, strong: Boolean): String {
        val found = match(text, taught) ?: called(text, taught)
        if (found != null) return found.rest
        if (!strong) return text
        // With a real wake hit but no recognized name, one or two words may be
        // a mistranscribed name or a clipped request. Acknowledge instead of guessing.
        val words = spokenWords(text)
        if (words.size <= 2 && words.firstOrNull() !in DIRECT && !Conversation.isGoodbye(text)) return ""
        return text
    }

    /**
     * Whether somebody who just began to talk called Vigil: at the very start, by sound rather than by spelling. For the speech model's words
     * only. [taught] phrases may be a letter or two off, because the model does not write the same thing every time.
     */
    fun called(heard: String, taught: Set<String> = emptySet()): Match? {
        val found = WORD.findAll(heard).take(12).toList()
        val words = found.map { plain(it.value) }.filter { it.isNotEmpty() }
        if (words.isEmpty() || words.size != found.size || ordinary(words) || noun(words, 0)) return null
        fun rest(used: Int) = Match(heard.substring(found[used - 1].range.last + 1).trimStart(' ', ',', '.', '!', '?', ':', ';', '-').trim())
        if (splitGreeting(words)) return Match("")
        // Accept only deliberate calls to the new name. Keep trained legacy phrases intact.
        if (words[0] == "heyshieldlark") return rest(1)
        if (words[0] in CALLS && words[0] !in WEAK) {
            if (words.getOrNull(1) == "shieldlark") return rest(2)
            if (words.getOrNull(1) == "shield" && words.getOrNull(2) == "lark") return rest(3)
        }
        if (words[0] in JOINED) return rest(1)
        if (words.size >= 3 && words[0] == "hey" && words[1] == "videl" && words[2] in ASKS) return rest(2)
        if (words.size > 1 && words[0] in CALLS && (words[1] in EXACT || words[0] !in WEAK && (words[1] in NAMES || near(words[1])))) return rest(2)
        if (words.size > 2 && words[0] in CALLS && words[0] !in WEAK && words[1] + " " + words[2] in SPLIT) return rest(3)
        for (t in taught) {
            val want = t.replace(" ", ""); if (want.length < 5) continue
            for (n in 1..minOf(4, words.size)) {
                val got = words.subList(0, n).joinToString("")
                val next = words.getOrElse(n) { "" }
                if (got == want || (got.length >= 6 && got[0] == want[0] && distance(got, want) <= (if (want.length >= 8) 2 else 1) && (next.isEmpty() || next in ASKS))) return rest(n)
            }
        }
        return sound(words).takeIf { it > 0 }?.let(::rest)
    }

    /** [taught]: phrases the person confirmed as their "Hey Vigil", from [teachable]. */
    fun match(heard: String, taught: Set<String> = emptySet()): Match? {
        val found = WORD.findAll(heard).take(BEFORE + 4).toList()
        val words = found.map { plain(it.value) }
        if (ordinary(words)) return null
        if (splitGreeting(words)) return Match("")
        fun rest(used: Int) = Match(heard.substring(found[used - 1].range.last + 1).trimStart(' ', ',', '.', '!', '?', ':', ';', '-').trim())
        for (at in 0..minOf(BEFORE, words.size - 1)) {
            for (t in taught) {
                val parts = t.split(' ')
                // A taught phrase counts only at the start, where it was taught.
                if (at == 0 && words.size >= parts.size && words.subList(0, parts.size) == parts) return rest(parts.size)
            }
            if (words[at] in JOINED) return rest(at + 1)
            // The bare name, clearly heard, at the very start.
            if (at == 0 && words[0] in setOf("shieldlark", "vigil", "vijil") && words.size in 2..BEFORE + 3 && words[1] !in CALLS) return rest(1)
            if (words[at] !in CALLS || at + 1 >= words.size || noun(words, at)) continue
            val name = words[at + 1]
            val weak = words[at] in WEAK
            // Later in a sentence, or after a weak call, only a clear name counts.
            if (name in EXACT || (!weak && at == 0 && (name in NAMES || near(name)))) return rest(at + 2)
            if (!weak && at == 0 && words.size > 2 && name + " " + words[2] in SPLIT) return rest(3)
        }
        return null
    }
}

/**
 * What may be answered while the screen is locked. Nothing here reaches the commands, the memory, the alerts or the
 * chat: [Reply.Ask] goes to the model alone, with no tools and nothing about the person in front of it.
 */
object LockedGate {
    enum class Reply { TIME, DATE, HELLO, THANKS, WHO_MADE, ABILITIES, ASK, REFUSE }

    private val TIME = Regex("(?:what(?: is|s)? (?:the )?time(?: is it)?(?: now)?|what time is it(?: now)?|que hora es|dime la hora)")
    private val DATE = Regex("(?:what(?: is|s)? (?:the )?(?:date|day)(?: is it)?(?: today)?|what (?:date|day) is (?:it|today)|what(?: is|s) todays date|que (?:dia|fecha) es(?: hoy)?)")
    private val HELLO = Regex("(?:hi|hello|hey|good morning|good afternoon|good evening|how are you|hola|buenos dias|buenas tardes|buenas noches|como estas)(?: (?:shield ?lark|vigil))?")
    private val THANKS = Regex("(?:thanks|thank you|gracias|muchas gracias)(?: (?:shield ?lark|vigil))?")
    private val MADE = Regex("(?:who (?:made|created|built) (?:you|shield ?lark|vigil)|quien te (?:creo|hizo))")
    private val CAN = Regex("(?:what can you do|que puedes hacer)")

    /** Words that point at the person's own things. */
    private val PRIVATE = Regex("\\b(?:my|mine|message|messages|text|texts|sms|whatsapp|email|emails|mail|inbox|notification|notifications|alert|alerts|" +
        "remember|remembered|memory|told|said|contact|contacts|password|passwords|vault|passkey|bank|account|calendar|appointment|reminder|reminders|" +
        "photo|photos|file|files|history|briefing|status|location|calls|called|voicemail|subscription|subscriptions|payments?|bills?|renewals?|predictions?|forecast|scan|latest|last|recent|" +
        "mi|mis|mensaje|mensajes|correo|correos|notificacion|notificaciones|alerta|alertas|recuerdas|recuerda|memoria|dije|contacto|contactos|" +
        "contrasena|contrasenas|boveda|banco|cuenta|calendario|cita|recordatorio|foto|fotos|archivo|archivos|historial|estado|ubicacion|llamadas|ultimo|ultima)\\b")
    /** Words that ask for something to be done. */
    private val ACTION = Regex("^(?:(?:please|can you|could you|will you|would you|por favor|puedes) )*(?:open|close|call|dial|send|reply|read|show|set|turn|switch|start|stop|play|pause|" +
        "delete|erase|remove|buy|pay|order|install|uninstall|lock|unlock|share|add|create|make a|remind|navigate|take|search|scan|check|block|forget|go to|" +
        "abre|cierra|llama|envia|manda|responde|lee|muestra|pon|enciende|apaga|activa|desactiva|borra|elimina|compra|paga|instala|bloquea|desbloquea|comparte|anade|crea|recuerdame|busca|escanea|revisa|olvida)\\b")

    /** [command]: the phone's own command rules understood it as something to do. */
    private val general = Regex("""(?:what (?:is|are)|how (?:does|do)|explain|how can i (?:spot|recognize|avoid|prevent)) (?:a |an |the )?(?:email|sms|text message|bank|payment|password|account|subscription|location|phone|notification) (?:security|protection|fraud|scams?|hijacking|phishing|spoofing|encryption|privacy|managers?|theft)(?: work)?""")
    fun classify(said: String, command: Boolean = false): Reply {
        val words = spokenWords(said).filter { it != "please" }.joinToString(" ")
        return when {
            words.isEmpty() -> Reply.REFUSE
            TIME.matches(words) -> Reply.TIME
            DATE.matches(words) -> Reply.DATE
            HELLO.matches(words) -> Reply.HELLO
            THANKS.matches(words) -> Reply.THANKS
            MADE.matches(words) -> Reply.WHO_MADE
            CAN.matches(words) -> Reply.ABILITIES
            !command && said.length<=150 && general.matches(words) -> Reply.ASK
            command || said.length > 300 || PRIVATE.containsMatchIn(words) || ACTION.containsMatchIn(words) -> Reply.REFUSE
            else -> Reply.ASK
        }
    }
}

/** How soon the recognizer is started again. It never loops tightly, and gives up after errors that do not stop. */
class RestartPolicy {
    private var errors = 0
    private var short = 0

    /** A session ended with nothing said after [lastedMs]. One that ends at once is treated as a fault. */
    fun quiet(lastedMs: Long): Long {
        if (lastedMs >= SHORT_MS) { errors = 0; short = 0; return PAUSE_MS }
        short = minOf(short + 1, 7)
        return minOf(PAUSE_MS shl short, MAX_QUIET_MS)
    }

    /** A session failed. Null: stop trying. */
    fun error(): Long? = if (++errors > MAX_ERRORS) null else minOf(1_000L shl (errors - 1), MAX_MS)

    fun heard() { errors = 0; short = 0 }

    companion object {
        const val PAUSE_MS = 500L
        const val SHORT_MS = 1_000L
        const val MAX_MS = 60_000L
        /** A quiet room is not a fault: Vigil is never deaf for longer than this between two sessions. */
        const val MAX_QUIET_MS = 3_000L
        const val MAX_ERRORS = 8
    }
}
