package app.vigil.security.ai.phone

/*
 * What the person asked the assistant to do with their phone, read from their own words by fixed rules. No model is
 * involved, and nothing from an email or a message is ever given to these rules: only what was typed or said.
 */

enum class Channel(val pkg: String?) {
    SMS(null), EMAIL(null), WHATSAPP("com.whatsapp"), TELEGRAM("org.telegram.messenger"), SIGNAL("org.thoughtcrime.securesms")
}

sealed interface PhoneCommand {
    data class ReadMail(val from: String = "", val about: String = "", val unread: Boolean = false, val today: Boolean = false) : PhoneCommand
    data class ReadMessages(val from: String = "", val about: String = "", val today: Boolean = false) : PhoneCommand
    /** [strict]: said with "open" or "launch", so an unknown name gets "no such app" and not another answer. */
    data class Open(val name: String, val strict: Boolean = true) : PhoneCommand
    data class Maps(val place: String) : PhoneCommand
    data class WebSearch(val query: String) : PhoneCommand
    data class Dial(val who: String) : PhoneCommand
    data class Alarm(val hour: Int, val minute: Int) : PhoneCommand
    data class Timer(val seconds: Int) : PhoneCommand
    data object ShowAlarms : PhoneCommand
    data object ShowCalendar : PhoneCommand
    data class NewEvent(val title: String) : PhoneCommand
    data class Flashlight(val on: Boolean) : PhoneCommand
    data object LockVault : PhoneCommand
    /** [key] is a protection of Protection watch. Turning one off is only ever offered as a screen for the person's own tap. */
    data class Protect(val key: String, val on: Boolean) : PhoneCommand
    /** [phrase] is the assistant's own words for the check, which then runs as it always has. */
    data class Scan(val phrase: String) : PhoneCommand
    /** Deleting and paying are never done by the assistant. */
    data class Yours(val paying: Boolean) : PhoneCommand
    data class Draft(val channel: Channel, val to: String, val body: String = "", val subject: String = "", val reply: Boolean = false) : PhoneCommand
}

object PhoneCommands {
    private fun rx(p: String) = Regex("^(?:$p)$", RegexOption.IGNORE_CASE)

    private val LEAD = Regex("^(?:(?:hey|hi|ok|okay)[, ]+)?(?:vigil[, ]+)?(?:please[, ]+)?(?:(?:can|could|will|would) you (?:please )?|i (?:want|need) you to |por favor[, ]+)?", RegexOption.IGNORE_CASE)
    private val TAIL = Regex("(?:[, ]+(?:please|for me|por favor))?[.?!]*$", RegexOption.IGNORE_CASE)

    private const val SAY = "(?:\\s*:\\s*|\\s+(?:saying|that says|and say|and tell (?:him|her|them)|that|diciendo|que diga|que)\\s+)"
    private const val DET = "(?:(?:my|the|any|new|unread|latest|recent|last|all|of|mis|los|el|nuevos?|[uú]ltimos?)\\s+)*"
    private const val MAILS = "(?:e-?mails?|mail|inbox|correos?)"
    private const val TEXTS = "(?:(?:text |sms |chat |whatsapp )?messages?|texts?|sms|whatsapps?|chats|mensajes|textos)"
    private const val VERB = "(?:check|read|show(?: me)?|search|find|look (?:through|thru|in|at)|go (?:through|thru|tru|over)|summari[sz]e|sum up|list|any|do i have|what are|what's in|revisa|lee|mu[eé]strame|muestra|busca en|resume|tengo)"

    private fun reading(noun: String) = rx("(?:$VERB\\s+)?$DET$noun(\\s+(?:from|de)\\s+(.+?))?(?:\\s+(?:about|for|mentioning|with|regarding|sobre)\\s+(.+?))?(\\s+(?:today|hoy))?")
    private val READ_MAIL = reading(MAILS)
    private val READ_TEXTS = reading(TEXTS)
    private val WHAT_DID_I_GET = rx("what (?:new )?($MAILS|$TEXTS) (?:did i get|have i got|do i have|came in)(?:\\s+from\\s+(.+?))?(\\s+today)?")
    private val DID_THEY = rx("(?:did|has) (.+?) (e-?mail|text|message)(?:ed|d)? me(?: (today))?")

    private val REPLY = rx("(?:reply|respond|write back|answer|responde|contesta)(?:\\s+(?:to|a))?\\s+(?:the\\s+(?:last\\s+)?(e-?mail|text|message)\\s+(?:from\\s+)?)?(.+?)(?:\\s+(?:on|by|via)\\s+(whatsapp|telegram|signal|text|sms|e-?mail))?$SAY(.+)")
    private val SEND = rx("(?:send|write|draft|compose|env[ií]a|manda|escribe)\\s+(?:(?:a|an|the|un|una)\\s+)?(?:new\\s+)?(text|sms|message|whatsapp|telegram|signal|e-?mail|mail|mensaje|texto|correo)(?:\\s+message)?\\s+(?:to|a)\\s+(.+?)(?:\\s+(?:about|with (?:the )?subject|subject|asunto)\\s+(.+?))?(?:$SAY(.+))?")
    private val SHORT_SEND = rx("(text|sms|message|whatsapp|telegram|signal|e-?mail)\\s+(.+?)(?:\\s+(?:about|with (?:the )?subject)\\s+(.+?))?(?:$SAY(.+))?")

    private val DIAL = rx("(?:call|dial|llama(?: a)?|marca)\\s+(.+)")
    private val OPEN = rx("(open|launch|start|go to|take me to|abre|abrir)\\s+(?:(?:the|my|la|el|mi)\\s+)?(.+?)(?:\\s+app)?")
    private val MAPS = rx("(?:navigate to|navigation to|(?:get |give me |show me )?directions to|drive me to|map of|show (?:me )?on the map|c[oó]mo llegar a|navega a)\\s+(.+)|(?:show|find) (.+?) on (?:the |google )?maps?")
    private val WEB = rx("(?:search (?:the (?:web|internet) |online |google |the net )for|(?:web|google) search(?: for)?|google|look up online|search online|busca en (?:internet|google|la web))\\s+(.+)")
    private val ALARM = rx("(?:(?:set|create|make|add)\\s+(?:(?:an|the|my)\\s+)?alarm\\s+(?:for|at)|alarm (?:for|at)|wake me(?: up)? at|(?:pon|crea) (?:una )?alarma (?:a|para) las)\\s+(\\d{1,2})(?:[:.h](\\d{2}))?\\s*(a\\.?m\\.?|p\\.?m\\.?|in the morning|in the evening|at night|tonight|de la ma[ñn]ana|de la tarde|de la noche)?")
    private val TIMER = rx("(?:(?:set|start|create)\\s+(?:a\\s+)?|(?:pon|crea) (?:un )?)?(?:(?:timer|temporizador)\\s+(?:for|de|por)\\s+(.+)|(.+?)[ -](?:timer|temporizador))")
    private val DURATION = Regex("(\\d{1,4})[ -]?(hours?|hrs?|horas?|minutes?|mins?|minutos?|seconds?|secs?|segundos?)", RegexOption.IGNORE_CASE)
    private val ALARMS = rx("(?:show|open|check)(?: me)? (?:my )?alarms?")
    private val CALENDAR = rx("(?:what's|what is|show me what's) (?:on )?(?:in )?my (?:calendar|schedule)(?: today)?|(?:show|check|open)(?: me)? (?:my |the )?(?:calendar|schedule)")
    private val EVENT = rx("(?:add|put) (.+?) (?:to|on|in) my calendar|(?:create|add|new|schedule) (?:a |an )?(?:calendar )?(?:event|meeting|appointment)(?: (?:called|named|for|about))? (.+)")

    private val FLASH = rx("(?:(?:turn|switch) (on|off) (?:the |my )?(?:flashlight|flash light|torch)|(?:(?:turn|switch) )?(?:the |my )?(?:flashlight|flash light|torch) (on|off)|(enciende|prende|apaga) (?:la )?linterna)")
    private val LOCK = rx("(?:lock (?:the |my )?(?:password )?vault|bloquea (?:la |mi )?b[oó]veda)")
    private val SWITCH = rx("(turn on|switch on|enable|activate|start|activa|enciende|turn off|switch off|disable|deactivate|stop|desactiva|apaga) (?:(?:the|my|vigil's|vigil|la|el) )?(.+)")
    private val PROTECTIONS = linkedMapOf(
        "calls" to "call screening|call protection", "texts" to "(?:text|sms)(?: message)? (?:screening|protection)",
        "chats" to "(?:chat|notification)(?: and email)? (?:screening|protection)", "screen" to "screen protection|overlay guard",
        "network" to "vpn|vpn guard|network guard|dns guard", "cell" to "cell guard", "trackers" to "tracker watch",
        "drives" to "drive safety|drive detection", "downloads" to "download (?:checks?|scanning)", "alerts" to "vigil(?:'s)? alerts|security alerts",
    ).mapValues { rx(it.value) }
    private val SCANS = listOf(
        "full audit" to rx("(?:(?:run|start|do) (?:a )?(?:full |security )?(?:scan|audit)(?: of (?:my|this) phone)?|scan (?:my |this )?phone)"),
        "scan for stalkerware" to rx("(?:(?:run|start|do) (?:a )?)?(?:stalkerware scan|scan for stalkerware)"),
        "password health" to rx("(?:(?:run|start|do) (?:a )?password (?:check|scan)|scan my passwords)"),
    )
    private val ERASE = rx("(?:delete|erase|wipe|uninstall|borra|elimina) .+|remove (?:my|the|this|that|all) .*(?:e-?mail|message|text|contact|file|photo|app)s?.*")
    private val PAY = rx("(?:pay(?! attention)|send money|transfer money|buy|paga|compra) .+")

    /** Names that are Vigil's own features, so "call screening" or "email scanner" are never taken as a person. */
    private val NOT_A_PERSON = Regex("^(?:screening|recording|protection|protections|guard|scanner|scan|security|check|log|history|settings|block|blocking|filter|strength|me\\b|it\\b|that\\b|this\\b)", RegexOption.IGNORE_CASE)

    internal fun clean(said: String): String {
        val s = said.trim().replace('’', '\'').replace(Regex("\\s+"), " ")
        return TAIL.replace(LEAD.replace(s, ""), "").trim()
    }

    private fun channel(word: String): Channel = when (word.lowercase().replace("-", "")) {
        "email", "mail", "correo" -> Channel.EMAIL
        "whatsapp" -> Channel.WHATSAPP
        "telegram" -> Channel.TELEGRAM
        "signal" -> Channel.SIGNAL
        else -> Channel.SMS
    }

    private fun person(who: String): String? = who.trim().trim(',', '"')
        .takeIf { it.length in 1..60 && it.split(' ').size <= 5 && !NOT_A_PERSON.containsMatchIn(it) }

    /** The command in the person's words, or null when the words are not one of these, so the assistant answers as before. */
    fun parse(said: String): PhoneCommand? {
        // A pasted message has line breaks or is long. Its words must never be read as a command.
        if (said.length > 500 || '\n' in said.trim()) return null
        val t = clean(said)
        if (t.isEmpty()) return null

        // Drafts first: their text may hold any of the words below.
        REPLY.matchEntire(t)?.let { m ->
            val (kind, who, via, body) = m.destructured
            val to = person(who) ?: return null
            return PhoneCommand.Draft(channel(via.ifEmpty { kind.ifEmpty { "text" } }), to, body.trim(), reply = true)
        }
        SEND.matchEntire(t)?.let { m ->
            val (kind, who, subject, body) = m.destructured
            val to = person(who) ?: return null
            return PhoneCommand.Draft(channel(kind), to, body.trim(), subject.trim())
        }
        FLASH.matchEntire(t)?.let { m ->
            val word = m.groupValues.drop(1).first { it.isNotEmpty() }.lowercase()
            return PhoneCommand.Flashlight(word == "on" || word == "enciende" || word == "prende")
        }
        if (LOCK.matches(t)) return PhoneCommand.LockVault
        SWITCH.matchEntire(t)?.let { m ->
            val verb = m.groupValues[1].lowercase()
            val name = m.groupValues[2].trim()
            PROTECTIONS.entries.firstOrNull { it.value.matches(name) }?.let {
                return PhoneCommand.Protect(it.key, verb !in setOf("turn off", "switch off", "disable", "deactivate", "stop", "desactiva", "apaga"))
            }
        }
        SCANS.firstOrNull { it.second.matches(t) }?.let { return PhoneCommand.Scan(it.first) }
        if (ERASE.matches(t)) return PhoneCommand.Yours(paying = false)
        if (PAY.matches(t)) return PhoneCommand.Yours(paying = true)
        READ_MAIL.matchEntire(t)?.let { m -> if (' ' in t || t.equals("inbox", true))
            return PhoneCommand.ReadMail(m.groupValues[2].trim(), m.groupValues[3].trim(), Regex("\\bunread\\b", RegexOption.IGNORE_CASE).containsMatchIn(t), m.groupValues[4].isNotEmpty()) }
        READ_TEXTS.matchEntire(t.replaceFirst(Regex("(?i)^compare "), "show "))?.let { m -> if (' ' in t)
            return PhoneCommand.ReadMessages(m.groupValues[2].trim(), m.groupValues[3].trim(), m.groupValues[4].isNotEmpty()) }
        WHAT_DID_I_GET.matchEntire(t)?.let { m ->
            val (noun, from, today) = m.destructured
            return if (noun.lowercase().contains("mail") || noun.lowercase().startsWith("correo")) PhoneCommand.ReadMail(from, today = today.isNotEmpty())
            else PhoneCommand.ReadMessages(from, today = today.isNotEmpty())
        }
        DID_THEY.matchEntire(t)?.let { m ->
            val who = person(m.groupValues[1]) ?: return null
            val today = m.groupValues[3].isNotEmpty()
            return if (m.groupValues[2].lowercase().contains("mail")) PhoneCommand.ReadMail(who, today = today) else PhoneCommand.ReadMessages(who, today = today)
        }
        SHORT_SEND.matchEntire(t)?.let { m ->
            val (kind, who, subject, body) = m.destructured
            val to = person(who) ?: return@let
            // Without words to send, only a short name is taken as a person.
            if (body.isEmpty() && (to.split(' ').size > 3 || kind.equals("signal", true))) return@let
            return PhoneCommand.Draft(channel(kind), to, body.trim(), subject.trim())
        }

        ALARM.matchEntire(t)?.let { m ->
            var hour = m.groupValues[1].toInt()
            val minute = m.groupValues[2].ifEmpty { "0" }.toInt()
            val half = m.groupValues[3].lowercase().replace(".", "")
            val pm = half == "pm" || half.endsWith("evening") || half.endsWith("night") || half.endsWith("tarde") || half.endsWith("noche")
            val am = half == "am" || half.endsWith("morning") || half.endsWith("mañana") || half.endsWith("manana")
            if (hour > 23 || minute > 59 || ((am || pm) && hour !in 1..12)) return null
            if (pm && hour < 12) hour += 12
            if (am && hour == 12) hour = 0
            return PhoneCommand.Alarm(hour, minute)
        }
        TIMER.matchEntire(t)?.let { m ->
            val words = m.groupValues[1].ifEmpty { m.groupValues[2] }
            val parts = DURATION.findAll(words).toList()
            // Every word must be part of the length, so "how do I set a timer" is not a command.
            if (parts.isEmpty() || DURATION.replace(words, "").replace(Regex("\\b(?:and|y|a|an)\\b|[, ]", RegexOption.IGNORE_CASE), "").isNotEmpty()) return@let
            val seconds = parts.sumOf { p -> p.groupValues[1].toInt() * when (p.groupValues[2].lowercase().first()) { 'h' -> 3600; 'm' -> 60; else -> 1 } }
            return if (seconds in 1..86_400) PhoneCommand.Timer(seconds) else null
        }
        if (ALARMS.matches(t)) return PhoneCommand.ShowAlarms
        if (CALENDAR.matches(t)) return PhoneCommand.ShowCalendar
        EVENT.matchEntire(t)?.let { m -> return PhoneCommand.NewEvent(m.groupValues[1].ifEmpty { m.groupValues[2] }.trim()) }
        WEB.matchEntire(t)?.let { return PhoneCommand.WebSearch(it.groupValues[1].trim()) }
        MAPS.matchEntire(t)?.let { m -> return PhoneCommand.Maps(m.groupValues[1].ifEmpty { m.groupValues[2] }.trim()) }
        DIAL.matchEntire(t)?.let { m -> return person(m.groupValues[1])?.let { PhoneCommand.Dial(it) } }
        OPEN.matchEntire(t)?.let { m ->
            val name = m.groupValues[2].trim()
            // "open incidents" is one of the assistant's own questions.
            if (name.length !in 1..40 || name.split(' ').size > 4 || name.equals("incidents", true)) return null
            return PhoneCommand.Open(name, strict = m.groupValues[1].lowercase() in setOf("open", "launch", "abre", "abrir"))
        }
        return null
    }
}
