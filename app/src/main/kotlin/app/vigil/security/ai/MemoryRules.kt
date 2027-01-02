package app.vigil.security.ai

import app.vigil.security.BuildConfig
import app.vigil.security.voice.spokenWords
import kotlinx.serialization.Serializable

/* The rules of who made Vigil, of small greetings, and of what it remembers of the person's words. Nothing from Android. */

/** Something the person said or typed to Vigil. */
@Serializable
data class Remembered(val id: Long, val text: String, val at: Long, /** Set for a taught answer: [text] is the answer to this. */ val ask: String = "")

object Creator {
    const val NAME = "Samuel Amoah Danquah"
    const val FIRST_NAME = "Samuel"
    /**
     * The one question everything asks: is this the private build its maker makes for his own phone (build-android.sh owner)?
     * It greets him by name, answers "who am I" and starts with listening and reading aloud on. A copy for anyone else never does.
     */
    fun ownerBuild(): Boolean = ownerBuild(BuildConfig.OWNER_BUILD, BuildConfig.EDITION)
    /** A store edition is for other people, whatever the build was told. */
    internal fun ownerBuild(flag: Boolean, edition: String): Boolean = flag && edition == "direct"

    enum class Ask { WHO_MADE_YOU, DID_I_MAKE_YOU, WHO_AM_I, WHAT_MODEL }
    data class Question(val ask: Ask, val spanish: Boolean)

    private const val LEAD = "^(?:(?:hey|hi|ok|okay|so|and|well|tell me|do you know|can you tell me|oye|hola|dime|sabes|y|(?:shield ?lark|vigil)) )*"
    private fun rx(body: String) = Regex("$LEAD(?:$body)(?: (?:shield ?lark|vigil))?$")
    private val MADE_EN = rx("who (?:made|created|built|designed|developed|programmed|invented|owns) (?:you|(?:shield ?lark|vigil)|this app|this assistant)|" +
        "who (?:is|was|s) (?:your|the) (?:creator|maker|developer|owner|inventor)(?: of (?:(?:shield ?lark|vigil)|this app))?|whos (?:your|the) (?:creator|maker|developer|owner)(?: of (?:(?:shield ?lark|vigil)|this app))?|" +
        "who (?:were|are) you (?:made|created|built|developed) by|by whom were you (?:made|created)|who you were (?:made|created|built) by")
    private val MADE_ES = rx("quien (?:te (?:hizo|creo|programo|diseno|desarrollo|construyo|invento)|es tu (?:creador|dueno|desarrollador|inventor)|" +
        "(?:creo|hizo|programo|desarrollo|diseno) (?:a )?(?:(?:shield ?lark|vigil)|esta app|esta aplicacion)|es el creador de (?:(?:shield ?lark|vigil)|esta app|esta aplicacion))|" +
        "por quien fuiste (?:creado|hecho)")
    private val MINE_EN = rx("did i (?:make|create|build) you|did samuel(?: amoah)?(?: danquah)? (?:make|create|build) you")
    private val MINE_ES = rx("(?:yo )?te (?:cree|hice) yo|te cree yo|te creo samuel(?: amoah)?(?: danquah)?")
    private val ME_EN = rx("who am i|what is my name|whats my name|who i am")
    private val ME_ES = rx("quien soy(?: yo)?|como me llamo|cual es mi nombre")

    private const val MAKERS = "(?:alibaba(?: cloud)?|qwen|google|gemini|gemma|openai|chat ?gpt|gpt|meta|llama|anthropic|claude|microsoft)"
    /** "Were you made by Alibaba?", "are you Qwen?", "what model are you?". */
    private val MODEL_EN = rx("(?:are|r) you (?:(?:made|created|built|developed) by )?(?:a |an )?$MAKERS(?: model)?|(?:were|was) you (?:made|created|built|developed) by $MAKERS|" +
        "did $MAKERS (?:make|create|build|develop) you|(?:what|which) (?:(?:ai|language) )?model (?:are you|do you use|is this)|(?:what|which) (?:company|ai) (?:made|created|built|are) you|who trained you|what are you (?:made of|built on)")
    private val MODEL_ES = rx("eres (?:de )?$MAKERS|que modelo (?:eres|usas)")

    private const val BRANDS = "(?:Qwen|Tongyi|Alibaba|Gemma|Gemini|Google|OpenAI|ChatGPT|Anthropic|Claude|Llama|Meta)"
    private val CLAIM = Regex("(?i)\\bI(?: am|'m|’m| was| have been)\\b(?: (?:called )?$BRANDS\\b|[^.!?\\n]{0,80}\\b(?:made|created|developed|trained|built) by $BRANDS\\b)[^.!?\\n]{0,90}[.!?]?")

    /** A small model names its maker as if it were Vigil's. A sentence that does is replaced by who made Vigil. */
    fun correct(reply: String): String = if (!CLAIM.containsMatchIn(reply)) reply else CLAIM.replace(reply, "I am ShieldLark, created by $NAME.")

    fun question(said: String, owner: Boolean = ownerBuild()): Question? {
        if (said.length > 120) return null
        val t = spokenWords(said).joinToString(" ")
        return when {
            MADE_EN.matches(t) -> Question(Ask.WHO_MADE_YOU, false)
            MADE_ES.matches(t) -> Question(Ask.WHO_MADE_YOU, true)
            MODEL_EN.matches(t) -> Question(Ask.WHAT_MODEL, false)
            MODEL_ES.matches(t) -> Question(Ask.WHAT_MODEL, true)
            MINE_EN.matches(t) -> Question(Ask.DID_I_MAKE_YOU, false)
            MINE_ES.matches(t) -> Question(Ask.DID_I_MAKE_YOU, true)
            owner && ME_EN.matches(t) -> Question(Ask.WHO_AM_I, false)
            owner && ME_ES.matches(t) -> Question(Ask.WHO_AM_I, true)
            else -> null
        }
    }

    fun answer(q: Question, owner: Boolean = ownerBuild()): String = when (q.ask) {
        Ask.WHO_MADE_YOU -> if (q.spanish) "Me creó $NAME." else "I was created by $NAME."
        // "Yes" is only true for the one person who did.
        Ask.DID_I_MAKE_YOU -> if (!owner) answer(q.copy(ask = Ask.WHO_MADE_YOU), false) else if (q.spanish) "Sí. Me creó $NAME." else "Yes. $NAME created me."
        Ask.WHAT_MODEL -> if (q.spanish) "Soy ShieldLark, me creó $NAME. Para formar frases uso en este teléfono una copia de un modelo de lenguaje abierto."
            else "I am ShieldLark, created by $NAME. I run my own copy of an open language model on this phone to put sentences together."
        Ask.WHO_AM_I -> if (q.spanish) "Usted es $NAME, quien me creó." else "You are $NAME. You created me."
    }
}

/** "What can you do?", "can I ask about your capabilities?". */
object Abilities {
    private val ASK = Regex("^(?:(?:ok|okay|hey|so|and|please|(?:shield ?lark|vigil)|can you|could you|can i ask(?: you)?(?: about)?|i want to know|tell me|tell me about|show me|list|what about) )*" +
        "(?:what (?:can|do) you do(?: for me)?|what all can you do|what are you (?:capable of|able to do)|what (?:are|r) (?:your|(?:shield ?lark|vigil)s) (?:capabilities|features|abilities|skills|functions)|" +
        "(?:your|(?:shield ?lark|vigil)s) (?:capabilities|features|abilities)|(?:its|it) capabilities|tell me about (?:yourself|(?:shield ?lark|vigil))|how can you help(?: me)?|what can (?:shield ?lark|vigil) do)(?: (?:please|(?:shield ?lark|vigil)|now|for me))*$")
    fun asked(said: String) = said.length <= 120 && ASK.matches(spokenWords(said).joinToString(" "))
}

/** Short things said to Vigil that need their own answer. */
object SmallTalk {
    private val HELLO = Regex("(?:(?:hi|hello|hey|yo|good morning|good afternoon|good evening|hola|buenos dias|buenas tardes|buenas noches|buenas)(?: there| (?:shield ?lark|vigil))*)|(?:shield ?lark|vigil)")
    private val NEWS = Regex("(?:(?:hey|ok|okay|so|(?:shield ?lark|vigil)) )*(?:whats new|what is new|anything new|any news|que hay de nuevo|que hay nuevo|hay algo nuevo|alguna novedad)(?: (?:shield ?lark|vigil)| today| hoy)*")
    fun hello(said: String) = HELLO.matches(spokenWords(said).joinToString(" "))
    /** "What's new?": the person is asking for the briefing. */
    fun news(said: String) = NEWS.matches(spokenWords(said).joinToString(" "))
}

/** "Show your rules". Only recognises the question: nothing said to Vigil can change what the code enforces. */
object Guardrails {
    private const val EN = "(?:(?:show|tell|list|read|display|see|view)(?: me)? (?:(?:your|the|my|current|(?:shield ?lark|vigil)s) )*(?:guardrails|guard rails|safety rules)|" +
        "(?:show|tell|list|read|display|see|view)(?: me)? (?:your|(?:shield ?lark|vigil)s) (?:current )?(?:rules|limits|restrictions)|" +
        "what (?:are|r) (?:(?:your|the|my|current|(?:shield ?lark|vigil)s) )*(?:guardrails|guard rails|safety rules)|what (?:are|r) (?:your|(?:shield ?lark|vigil)s) (?:current )?(?:rules|limits|restrictions)|" +
        "what (?:guardrails|guard rails|rules|limits|restrictions) do you (?:have|follow)|what (?:are you|are you currently) not allowed to do|what (?:will|do) you never do|" +
        "(?:current |your )?(?:guardrails|guard rails))"
    private const val ES = "(?:(?:muestra|muestrame|ensena|ensename|dime|lista|ver)(?: me)? (?:tus|sus|las) (?:reglas|limites|restricciones|normas)(?: de seguridad)?|" +
        "cuales son (?:tus|sus) (?:reglas|limites|restricciones|normas)(?: de seguridad)?|que (?:reglas|limites|restricciones) tienes|que (?:no tienes permitido hacer|nunca haces)|tus reglas)"
    private val ASK = Regex("^(?:(?:ok|okay|hey|please|(?:shield ?lark|vigil)|can you|could you|oye|por favor) )*(?:$EN|$ES)(?: (?:please|(?:shield ?lark|vigil)|now|por favor))*$")
    fun asked(said: String) = said.length <= 120 && ASK.matches(spokenWords(said).joinToString(" "))
}

object MemoryRules {
    const val MAX_ENTRIES = 3_000
    const val MAX_TEXT = 600

    sealed interface Command {
        data object ForgetLast : Command
        data object ForgetAll : Command
        data class ForgetAbout(val topic: String) : Command
        /** [topic] empty: the latest things. */
        data class Recall(val topic: String) : Command
        /** "When I say X, say Y." Words only: it never runs anything. */
        data class Teach(val ask: String, val answer: String) : Command
        /** "That's wrong, the answer is Y": about the question before. */
        data class Correct(val answer: String) : Command
    }

    private val SECRET_WORDS = Regex("(?iu)(?<![\\p{L}])(passwords?|passcode|pass ?phrase|pass ?word|pin|cvv|cvc|otp|one[- ]time (code|password)|" +
        "(security|verification|recovery|access|backup|login|door|gate|alarm|secret) code|seed phrase|recovery phrase|private key|secret key|api key|token|" +
        "social security|ssn|(card|account|routing|passport|licen[cs]e|national id|ghana card|tax|voter id|iban) ?(number|no)|credit card|debit card|" +
        "contraseña|contrasena|clave|codigo|código|n[uú]mero de (tarjeta|cuenta|pasaporte|identificaci[oó]n)|tarjeta de (cr[eé]dito|d[eé]bito)|seguro social)(?![\\p{L}])")
    private val CODE_IS = Regex("(?i)\\bcode (is|es)\\b")
    private val DIGIT_WORD = setOf("zero", "oh", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "double", "triple",
        "cero", "uno", "dos", "tres", "cuatro", "cinco", "seis", "siete", "ocho", "nueve")
    private val NUMBER_RUN = Regex("\\d(?:[\\s.,()/-]{0,2}\\d){3,}")
    private val YEAR = Regex("(?:19|20)\\d\\d")
    private val KEY_LIKE = Regex("(?=\\S*[A-Za-z])(?=\\S*\\d)[A-Za-z0-9_+/=!@#$%^&*-]{10,}")

    /**
     * True for anything that could be a password, a code, a card, account or ID number. It errs on the side of not keeping:
     * any four or more digits in a row (a year excepted), also spoken one by one.
     */
    fun sensitive(text: String): Boolean {
        if (SECRET_WORDS.containsMatchIn(text) || CODE_IS.containsMatchIn(text) || KEY_LIKE.containsMatchIn(text)) return true
        if (NUMBER_RUN.findAll(text).any { !YEAR.matches(it.value) }) return true
        var run = 0
        for (w in spokenWords(text)) {
            run = if (w in DIGIT_WORD || (w.all(Char::isDigit) && w.length <= 3)) run + 1 else 0
            if (run >= 4) return true
        }
        return false
    }

    /** The list with [text] added, or unchanged when it is not to be kept. */
    fun add(all: List<Remembered>, text: String, now: Long): List<Remembered> {
        val t = text.trim().replace(Regex("\\s+"), " ").take(MAX_TEXT)
        if (spokenWords(t).size < 3 || sensitive(text)) return all
        val id = maxOf(now, (all.maxOfOrNull { it.id } ?: 0) + 1)
        return trim(all.filterNot { it.ask.isEmpty() && it.text.equals(t, true) } + Remembered(id, t, now))
    }

    /** What was taught is kept longest when the list is full. */
    private fun trim(all: List<Remembered>): List<Remembered> {
        if (all.size <= MAX_ENTRIES) return all
        val gone = (all.filter { it.ask.isEmpty() } + all.filter { it.ask.isNotEmpty() }).take(all.size - MAX_ENTRIES).map { it.id }.toSet()
        return all.filterNot { it.id in gone }
    }

    private fun same(a: String, b: String) = spokenWords(a) == spokenWords(b)

    /** The list with this answer taught, replacing an earlier one for the same words; unchanged when it may not be kept. */
    fun teach(all: List<Remembered>, ask: String, answer: String, now: Long): List<Remembered> {
        val q = ask.trim().take(200)
        val a = answer.trim().take(MAX_TEXT)
        if (spokenWords(q).isEmpty() || a.isEmpty() || sensitive(q) || sensitive(a)) return all
        val id = maxOf(now, (all.maxOfOrNull { it.id } ?: 0) + 1)
        return trim(all.filterNot { it.ask.isNotEmpty() && same(it.ask, q) } + Remembered(id, a, now, q))
    }

    // Similar topics can ask opposite questions. Keep negation, time and owner
    // distinctions that are otherwise lost by bag-of-words search.
    private val distinctions = setOf("not","never","dont","didnt","cannot","cant","no","without",
        "before","after","today","yesterday","tomorrow","his","her","their","our","your","my","mine",
        "sin","nunca","ayer","hoy","manana","mi","tu")
    private val days = setOf("today","yesterday","tomorrow","hoy","ayer","manana")
    private fun qualifiers(text:String) = spokenWords(text)
        .filter { it in distinctions || it.any(Char::isDigit) }.partition { it in days }
    private fun fits(ask:String, said:String) = qualifiers(ask) == qualifiers(said)

    /** The taught answer to [said], or null: the same words, or the same telling words in another order. */
    fun taught(all: List<Remembered>, said: String): Remembered? {
        val own = all.filter { it.ask.isNotEmpty() }
        own.lastOrNull { same(it.ask, said) }?.let { return it }
        val wanted = terms(said)
        if (wanted.size < 2) return null
        val choices = own.filter { terms(it.ask) == wanted && fits(it.ask,said) }
        return choices.lastOrNull()?.takeIf { last -> choices.all { same(it.text,last.text) } }
    }

    private val STOP = ("a about after again all am an and any are as at be been but by can could did do does for from get go going got had has have he her him his how i " +
        "if im in into is it its just know let like make me my need no not now of ok okay on one or our out please remember said say she should so some tell than " +
        "that the their them then there they thing things this to today told up us want was we were what when where which who why will with would you your vigil " +
        "de del el ella en es esta este eso la las lo los mas me mi mis no nos para pero por que quien se si sin su sus te tengo tu un una uno y ya yo dije sobre recuerda recuerdas").split(' ').toSet()

    private fun terms(text: String): Set<String> = spokenWords(text).filter { it.length > 2 && it !in STOP }
        .map { if (it.length > 4 && it.endsWith("s")) it.dropLast(1) else it }.toSet()

    private val QUESTION = Regex("(?i)^\\W*(what|who|where|when|why|how|is|are|am|do|does|did|can|could|should|would|will|which|qué|que|quién|quien|dónde|donde|cuándo|cuando|cómo|como|por qué|cuál|cual)\\b")

    /** Everything that holds all the words typed, newest first. */
    fun search(all: List<Remembered>, query: String): List<Remembered> {
        val words = spokenWords(query)
        val newest = all.asReversed()
        if (words.isEmpty()) return newest
        return newest.filter { e -> spokenWords(e.ask + " " + e.text).joinToString(" ").let { text -> words.all { it in text } } }
    }

    /** What bears on [question]: the entries sharing its rarer words, the best first. Earlier questions are not facts. */
    fun relevantForSpeech(all: List<Remembered>, question: String): List<Remembered> {
        val wanted = terms(question)
        if (wanted.isEmpty()) return emptyList()
        return relevant(all,question).filter { note ->
            val overlap = terms(note.ask + " " + note.text).intersect(wanted)
            overlap.size >= 2 || (overlap.isNotEmpty() && spokenWords(question).any { it in setOf("my","mine","remember","me","mi","mis") })
        }
    }

    fun relevant(all: List<Remembered>, question: String, max: Int = 3): List<Remembered> {
        val wanted = terms(question)
        if (wanted.isEmpty()) return emptyList()
        val required = qualifiers(question)
        val entries = all.filterNot {
            if (it.ask.isEmpty()) QUESTION.containsMatchIn(it.text) || it.text.equals(question.trim(), true)
            else qualifiers(it.ask)!=required
        }
            .map { it to terms(it.ask + " " + it.text) }
        val seen = wanted.associateWith { w -> entries.count { w in it.second } }
        return entries.map { (e, t) -> e to wanted.filter { it in t }.sumOf { w -> kotlin.math.ln(1.0 + entries.size.toDouble() / seen.getValue(w)) } }
            .filter { it.second > 0 }
            .sortedWith(compareByDescending<Pair<Remembered, Double>> { it.second }.thenByDescending { it.first.at })
            .take(max).map { it.first }
    }

    private fun rx(p: String) = Regex("^(?:(?:ok|okay|hey|please|(?:shield ?lark|vigil)|and|por favor) )*(?:$p)(?: (?:please|(?:shield ?lark|vigil)|por favor))*$")
    private val FORGET_LAST = rx("(?:forget|delete|erase|remove) (?:that|this|what i (?:just )?said|the last (?:thing|one)(?: i said)?)|dont remember that|do not remember that|" +
        "(?:olvida|borra) (?:eso|esto|lo que (?:acabo de decir|dije|te dije)|lo ultimo)|no recuerdes eso")
    private val FORGET_ALL = rx("(?:forget|delete|erase) (?:everything|all)(?: (?:that )?(?:i (?:said|told you)|you (?:remember|know)))?(?: about me)?|" +
        "(?:olvida|borra) (?:todo)(?: lo que (?:sabes|recuerdas|te dije))?(?: de mi| sobre mi)?")
    private val FORGET_ABOUT = rx("(?:forget|delete|erase) (?:(?:everything|what) (?:i (?:said|told you) )?about|about) (.+)|(?:olvida|borra) (?:todo |lo que (?:te )?dije )?(?:sobre|acerca de) (.+)")
    private val RECALL = rx("what did i (?:say|tell you)(?: to you)?(?: (?:about|regarding) (.+))?|do you remember (?:what i (?:said|told you) about )?(.+)|" +
        "what do you (?:remember|know) about (.+)|que (?:te )?dije(?: (?:sobre|acerca de|de) (.+))?|(?:te )?acuerdas de (.+)|que (?:recuerdas|sabes) (?:sobre|acerca de|de) (.+)")

    private val TEACH = Regex("(?i)^\\s*(?:(?:ok|okay|hey|(?:shield ?lark|vigil)|please)[,. ]+)*(?:when(?:ever)? i (?:say|ask)(?: you)?|cuando (?:yo )?(?:diga|pregunte|te diga|te pregunte))[,: ]+" +
        "[\"“]?(.{2,200}?)[\"”]?[,.;]? +(?:then )?(?:you )?(?:(?:say|reply|answer|respond)(?: with| that)?|(?:di|responde|contesta)(?: que| con)?)[,: ]+[\"“]?(.+?)[\"”]?\\s*$")
    // A bare "the answer is ..." is ordinary talk: it needs "wrong" before it, or "correct".
    private val CORRECT = Regex("(?i)^\\s*(?:(?:no|(?:shield ?lark|vigil))[,. ]+)*(?:(?:(?:that['’]?s|that is|it['’]?s|that was|you['’]?re|you are) )?(?:wrong|not right|incorrect)[,.;]? +(?:and )?the (?:(?:right|correct|real) )?answer is|" +
        "the (?:right|correct) answer is|(?:eso )?(?:está|esta|es) (?:mal|incorrecto)[,.;]? +la respuesta (?:correcta )?es|la respuesta correcta es)[,: ]+(.+?)\\s*$")

    private val POINTING = setOf("it", "that", "this", "them", "him", "her", "me", "eso", "esto", "ello")
    private val SMALL = setOf("my", "the", "a", "an", "mi", "mis", "el", "la", "los", "las")

    /** What "forget about [topic]" deletes: entries holding its words as whole words. */
    fun about(all: List<Remembered>, topic: String): List<Remembered> {
        val words = spokenWords(topic).filterNot { it in SMALL }
        return if (words.isEmpty()) emptyList() else all.filter { e -> spokenWords(e.ask + " " + e.text).toHashSet().containsAll(words) }
    }

    fun command(said: String): Command? {
        if (said.length > 800 || '\n' in said.trim()) return null
        TEACH.matchEntire(said)?.let { return Command.Teach(it.groupValues[1].trim(), it.groupValues[2].trim()) }
        CORRECT.matchEntire(said)?.let { return Command.Correct(it.groupValues[1].trim()) }
        if (said.length > 200) return null
        val t = spokenWords(said).joinToString(" ")
        if (FORGET_LAST.matches(t)) return Command.ForgetLast
        if (FORGET_ALL.matches(t)) return Command.ForgetAll
        fun topic(m: MatchResult) = m.groupValues.drop(1).firstOrNull { it.isNotBlank() }.orEmpty().trim()
        // "Forget about it" is "never mind", not a request to delete.
        FORGET_ABOUT.matchEntire(t)?.let { m -> topic(m).takeIf { it.isNotEmpty() && it !in POINTING }?.let { return Command.ForgetAbout(it) } }
        RECALL.matchEntire(t)?.let { m -> return Command.Recall(topic(m).takeUnless { it == "me" }.orEmpty()) }
        return null
    }
}
