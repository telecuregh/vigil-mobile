package app.vigil.security.agent

import app.vigil.security.ai.phone.PhoneCommand
import app.vigil.security.ai.phone.PhoneCommands
import kotlinx.serialization.Serializable

/** Something the person asked Vigil to remember. [key] is empty for a plain note. */
@Serializable
data class Fact(val key: String, val value: String)

/** Preferences the person stated in their own words. Nothing is ever learned from screens, mail or messages. */
object Facts {
    const val MAX = 40

    private val REMEMBER = Regex("^remember(?: that|:)? (?!to\\b)(.+)$", RegexOption.IGNORE_CASE)
    private val PAIR = Regex("^my ([\\p{L}\\p{N}' -]{2,30}?) (?:is|are) (.+)$", RegexOption.IGNORE_CASE)
    private val SECRET = Regex("(?i)\\b(password|passcode|pass ?phrase|pin|cvv|cvc|otp|one[- ]time code|security code|recovery code|seed phrase|private key|" +
        "social security|ssn|card number|account number|routing number|contraseña|clave)\\b")

    fun secret(text: String) = SECRET.containsMatchIn(text) || AgentSafety.looksSecret(text)

    /** "remember that ..." read into a fact, or null when the sentence asks for no such thing. */
    fun read(t: String): Fact? {
        val body = REMEMBER.matchEntire(t)?.groupValues?.get(1)?.trim() ?: return null
        val pair = PAIR.matchEntire(body) ?: return Fact("", body.take(200))
        return Fact(pair.groupValues[1].lowercase().trim(), pair.groupValues[2].trim().take(200))
    }

    /** A new value replaces the old one for the same key. */
    fun add(all: List<Fact>, fact: Fact): List<Fact> =
        (all.filterNot { if (fact.key.isEmpty()) it == fact else it.key == fact.key } + fact).takeLast(MAX)

    fun show(fact: Fact) = if (fact.key.isEmpty()) fact.value else "my ${fact.key} is ${fact.value}"

    /** For the planner, as background the person gave. */
    fun forPlanner(all: List<Fact>, max: Int): String = all.joinToString("; ", transform = ::show).take(max)
}

/**
 * What "it", "him", "the address" and "again" mean, taken only from what the person said or typed earlier in this
 * conversation and what they asked Vigil to remember. When that is not enough it asks one short question.
 */
class Followups(private val now: () -> Long = System::currentTimeMillis) {
    sealed interface Result {
        /** [words] to act on; [changed] when they differ from what was said, so the person can be told. */
        data class Say(val words: String, val changed: Boolean = false) : Result
        data class Ask(val question: String) : Result
    }

    private var last: String? = null
    private var person: String? = null
    private var place: String? = null
    private var setting: String? = null
    /** A sentence waiting for one missing piece, marked by [GAP]. */
    private var pending: String? = null
    private var at = 0L

    fun clear() { last = null; person = null; place = null; setting = null; pending = null }

    fun resolve(said: String, facts: List<Fact>, apps: Set<String> = emptySet()): Result {
        if (said.length > 500 || '\n' in said.trim()) { pending = null; return Result.Say(said) }
        if (now() - at > KEEP_MS) clear()
        at = now()
        val t = Understand.clean(said)
        val waiting = pending
        pending = null
        if (waiting != null) {
            if (NEVER_MIND.matches(t)) return Result.Ask("Okay, never mind.")
            // A short reply that is not itself a request fills the gap.
            if (t.isNotEmpty() && t.split(' ').size <= 6 && Understand.parse(t, apps) == null && PhoneCommands.parse(t) == null)
                return Result.Say(waiting.replace(GAP, t), true)
        }
        if (AGAIN.matches(t)) return last?.let { Result.Say(it, true) } ?: Result.Ask("What should I do again? Tell me the task.")

        SWITCH_IT.matchEntire(t)?.let { m ->
            val state = (m.groupValues[1] + m.groupValues[2]).lowercase()
            return setting?.let { Result.Say("turn $state $it", true) }
                ?: ask("turn $state $GAP", "Turn $state what? For example Wi-Fi or Bluetooth.")
        }
        PRONOUN.matchEntire(t)?.let { m ->
            val (verb, rest) = m.destructured
            val who = person
            val sentence = "$verb ${who ?: GAP}" + rest
            if (who == null) return ask(sentence, "Who do you mean?")
            return Result.Say(address(sentence, facts) ?: sentence, true)
        }
        MY_PERSON.matchEntire(t)?.let { m ->
            val (verb, key, rest) = m.destructured
            val name = fact(facts, key)
            if (name != null) { val s = "$verb $name$rest"; return Result.Say(address(s, facts) ?: s, true) }
        }
        if (GO_THERE.matches(t)) return place?.let { Result.Say("directions to $it", true) } ?: ask("directions to $GAP", "Where to?")
        address(t, facts)?.let { return Result.Say(it, true) }
        if (ADDRESS.matches(t)) return ask(ADDRESS.matchEntire(t)!!.groupValues[1] + " saying $GAP", "Which address? Say it, or ask me to remember it.")
        return Result.Say(said)
    }

    /** "text Sam the address" with the address filled in, or null when this is not that or it is not known. */
    private fun address(t: String, facts: List<Fact>): String? {
        SEND_MY.matchEntire(t)?.let { m ->
            val (start, key) = m.destructured
            fact(facts, key)?.let { return "$start saying $it" }
        }
        val start = ADDRESS.matchEntire(t)?.groupValues?.get(1) ?: return null
        val known = place ?: facts.filter { "address" in it.key }.singleOrNull()?.value ?: return null
        return "$start saying $known"
    }

    private fun ask(sentence: String, question: String): Result { pending = sentence; return Result.Ask(question) }

    private fun fact(facts: List<Fact>, key: String) = facts.firstOrNull { it.key.equals(key.trim(), true) }?.value

    /** Keeps what a later sentence may point back to. [words] are the person's own, after [resolve]. */
    fun note(words: String, apps: Set<String> = emptySet()) {
        if (words.length > 500 || '\n' in words.trim()) return
        val t = Understand.clean(words)
        if (t.isEmpty() || NEVER_MIND.matches(t)) return
        val parsed = Understand.parse(words, apps)
        val unclear = parsed?.singleOrNull() as? Request.Unclear
        if (unclear != null) {
            // "What level?" is answered by a number alone.
            if (unclear.question.startsWith("What level")) {
                val kind = if ("bright" in t.lowercase()) "brightness" else if (Regex("(?i)\\bring").containsMatchIn(t)) "ring volume" else "volume"
                pending = "set $kind to $GAP"
            }
            return
        }
        last = words
        when (val c = PhoneCommands.parse(words)) {
            is PhoneCommand.Dial -> who(c.who)
            is PhoneCommand.Draft -> who(c.to)
            is PhoneCommand.ReadMessages -> who(c.from)
            is PhoneCommand.ReadMail -> who(c.from)
            is PhoneCommand.Maps -> place = c.place
            is PhoneCommand.Flashlight -> setting = "flashlight"
            else -> Unit
        }
        parsed?.forEach { r ->
            val step = (r as? Request.Act)?.step
            if (step is AgentStep.Toggle) setting = if (step.setting == "airplane") "airplane mode" else step.setting.replace('_', ' ')
            if (r is Request.Phone && r.command is PhoneCommand.Flashlight) setting = "flashlight"
        }
    }

    private fun who(name: String) {
        if (name.isNotBlank() && name.lowercase() !in setOf("him", "her", "them", "me")) person = name.trim()
    }

    private companion object {
        const val GAP = "\u0001"
        const val KEEP_MS = 600_000L
        fun rx(p: String) = Regex("^(?:$p)$", RegexOption.IGNORE_CASE)
        val AGAIN = rx("(?:do (?:that|it|this)(?: one)? again|again|repeat (?:that|it)|one more time|same again|h[aá]zlo otra vez)")
        val NEVER_MIND = rx("(?:never ?mind|cancel|forget it|nothing|stop|no)")
        val SWITCH_IT = rx("(?:turn|switch|put) (?:it|that)(?: back)? (on|off)|(?:turn|switch) (on|off) (?:it|that)(?: again)?")
        val PRONOUN = rx("(text|message|sms|whatsapp|email|call|dial|send (?:a )?(?:text|message|email) to|reply to) (?:him|her|them)\\b(.*)")
        val MY_PERSON = rx("(text|message|sms|whatsapp|email|call|dial) my ([\\p{L}' -]{2,30}?)((?: (?:saying|that|about|the|my) .+)?)")
        val GO_THERE = rx("(?:navigate|drive me|take me|go|get (?:me )?directions|directions|how do i get) (?:to )?there")
        val ADDRESS = rx("((?:text|message|sms|whatsapp|email) [\\p{L}\\p{N} .'+-]{1,40}?) (?:the|that) address")
        val SEND_MY = rx("((?:text|message|sms|whatsapp|email) [\\p{L}\\p{N} .'+-]{1,40}?) my ([\\p{L}' -]{2,30})")
    }
}
