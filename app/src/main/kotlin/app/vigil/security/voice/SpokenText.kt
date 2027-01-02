package app.vigil.security.voice

/* What Vigil says out loud. Pure, so the promises about it can be tested. */

/** The protections the greeting reports on: the ones that watch by themselves. Ids from FeatureHealth. */
val WATCHING = listOf("call_screening", "sms_screening", "notif_screening", "vpn", "app_watch", "guardian")

/**
 * The greeting, one sentence per entry so that each can be translated. [on] holds only protections that are fully
 * active, [off] the others the plan includes. It never says the phone is safe: it says what is running.
 * [on] and [off] are null when the status could not be read.
 */
fun greeting(hour: Int, name: String, on: List<String>?, off: List<String>?, attacks: Int, alerts: Int): List<String> {
    // Each greeting is written out whole, so that each can be translated.
    val hello = when (hour) {
        in 5..11 -> if (name.isBlank()) "Good morning." else "Good morning, $name."
        in 12..17 -> if (name.isBlank()) "Good afternoon." else "Good afternoon, $name."
        else -> if (name.isBlank()) "Good evening." else "Good evening, $name."
    }
    val out = mutableListOf(hello)
    if (attacks == 1) out += "1 attack is in progress. Open Cases now."
    if (attacks > 1) out += "$attacks attacks are in progress. Open Cases now."
    if (on == null || off == null) out += "I could not check your protections just now."
    else {
        if (on.isEmpty()) out += "None of your main protections is fully on."
        else out += "On now: ${on.joinToString(", ")}."
        if (off.isNotEmpty()) out += "Not fully on: ${off.take(3).joinToString(", ")}."
        if (off.size > 3) out += "More that are not fully on: ${off.size - 3}."
    }
    if (alerts == 1) out += "1 warning was recorded in the last day."
    if (alerts > 1) out += "$alerts warnings were recorded in the last day."
    return out
}

/** Words put in place of what is not read aloud, in the language being spoken. */
data class Masks(
    val number: String = "a number shown on screen",
    val link: String = "a link shown on screen",
    val address: String = "an email address shown on screen",
    val secret: String = "shown on screen",
    val more: String = "The rest is on your screen.",
)

private val LINK = Regex("""(?i)\b(?:https?://|www\.)\S*[^\s.,;:!?)]""")
private val EMAIL = Regex("""[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}""")
private val SECRET = Regex("""(?i)\b(password|passcode|passphrase|pin|otp|code|contraseña|clave|código)(\s+(?:is|es)\b\s*|\s*[:=]\s*)("[^"\n]*"|\S*[^\s.,;!?])""")
/** Four or more digits, also when written in groups: codes, card, account and phone numbers. */
private val DIGITS = Regex("""\+?\(?\d(?:[\s().-]{0,2}\d){3,}""")
private val YEAR = Regex("""(?:19|20)\d\d""")
private val SECRET_WORD = Regex("""(?i)\b(password|passcode|pin|otp|code|contraseña|clave|código)\b""")

/** [text] as it may be read aloud: no passwords, codes, long numbers or addresses, and not for minutes on end. */
fun speakable(text: String, masks: Masks = Masks(), limit: Int = 600): String {
    var s = text.replace(Regex("""(?m)^\s*(?:[•*#>-]+|\d{1,2}\.)\s+"""), "").replace("**", "").replace('·', ',')
        // The number of a guide is for the eye.
        .replace(Regex(""" ?\[\d{1,2}(?:, ?\d{1,2})*]"""), "")
    s = LINK.replace(s) { masks.link }
    s = EMAIL.replace(s) { masks.address }
    // Only a value that looks like one: "a code: hang up" is advice and is read as it stands.
    s = SECRET.replace(s) { m -> if (m.groupValues[3].any { it.isDigit() || it in "!@#$%^&*_\"" }) "${m.groupValues[1]}${m.groupValues[2]}${masks.secret}" else m.value }
    // A year is read as a year, unless the text is about a code, where it could be the code.
    val codes = SECRET_WORD.containsMatchIn(s)
    s = DIGITS.replace(s) { if (!codes && YEAR.matches(it.value)) it.value else masks.number }
    s = s.replace(Regex("""\s*\n+\s*"""), " ").replace(Regex(" {2,}"), " ").trim()
    if (s.length <= limit) return s
    val cut = s.take(limit)
    val end = cut.indexOfLast { it == '.' || it == '?' || it == '!' }
    return (if (end > limit / 3) cut.take(end + 1) else cut.substringBeforeLast(' ') + ".") + " " + masks.more
}

/** How an answer is voiced. */
enum class Voicing {
    /** Read the answer. */
    ANSWER,
    /** Say the current status instead: the written briefing quotes alert titles. */
    STATUS,
    /** Leave it on the screen: it may hold other people's words or private check results. */
    SCREEN,
}

/**
 * Only sources that are Vigil's own words are read. Alerts, message checks, scans, the vault and subscriptions stay on
 * the screen, and so does a model reply that had someone else's text in front of it. Anything new is silent by default.
 */
fun voicing(source: String, quoted: Boolean, smallTalk: Boolean): Voicing = when {
    quoted -> Voicing.SCREEN
    source in setOf("ShieldLark", "Memory", "On-device AI", "ShieldLark knowledge", "ShieldLark guide", "Protection status", "Access", "Offline AI") -> Voicing.ANSWER
    source == "24-hour briefing" -> Voicing.STATUS
    source == "ShieldLark local checks" && smallTalk -> Voicing.ANSWER
    else -> Voicing.SCREEN
}

/**
 * What may be read aloud when the person switched that on: other people's words and check results they asked for. Never the
 * vault, and not a task's or a page's answer, which already brings its own words to say.
 */
fun readable(source: String, quoted: Boolean, hasSpoken: Boolean): Boolean = source != "Vault" &&
    (source in readSources || (!hasSpoken && voicing(source, quoted, false) == Voicing.SCREEN))

/** "Once per app open": a new open is a first start, a closed window, or a long time away. Not a change of tab. */
class GreetGate(private val awayMs: Long = 5 * 60_000L) {
    private var greeted = false
    private var hiddenAt = -1L
    fun hidden(now: Long) { hiddenAt = now }
    fun closed() { greeted = false; hiddenAt = -1L }
    fun shown(now: Long) {
        if (hiddenAt >= 0 && now - hiddenAt >= awayMs) greeted = false
        hiddenAt = -1L
    }
    /** True once for each open. */
    fun take(): Boolean = !greeted.also { greeted = true }
}

/** Speaking unasked is only for a phone that is not asking for quiet and is not busy. */
fun mayGreetAloud(inCall: Boolean, ringerNormal: Boolean, doNotDisturb: Boolean, volume: Int, otherAudio: Boolean, screenReader: Boolean): Boolean =
    !inCall && ringerNormal && !doNotDisturb && volume > 0 && !otherAudio && !screenReader

/** A spoken read request is for this turn only. Never infer consent from the reply text. */
internal fun requestedReading(question: String, source: String): Boolean {
    if (source !in readSources &&
        !source.startsWith("Event log")) return false
    val q = app.vigil.security.ai.phone.PhoneCommands.clean(question).lowercase()
    return q.startsWith("read ") || q.startsWith("tell me ") || q.endsWith(" aloud") || q.endsWith(" out loud") ||
        (source in inboxSources && q.startsWith("what ") && q.endsWith(" say"))
}

internal enum class ReadingGroup(val label: String) {
    EMAIL("Emails"), SMS("SMS and chat messages"), ALERTS("Alerts"), RESULTS("Other check results")
}
internal val inboxSources = setOf("Your inbox", "Your email inbox", "Your SMS inbox")
private val readSources = inboxSources + setOf("Your notifications", "Your alerts", "Your briefing", "Your email", "Your messages")

/** Mixed results need every included category enabled. Never infer scope from message text. */
internal fun automaticReading(source: String, enabled: (ReadingGroup) -> Boolean) = when (source) {
    "Your email inbox", "Your email" -> enabled(ReadingGroup.EMAIL)
    "Your SMS inbox", "Your messages" -> enabled(ReadingGroup.SMS)
    "Your inbox" -> enabled(ReadingGroup.EMAIL) && enabled(ReadingGroup.SMS)
    "Your notifications", "Your briefing", "24-hour briefing" -> ReadingGroup.entries.all(enabled)
    "Your alerts" -> enabled(ReadingGroup.ALERTS)
    "Vault" -> false
    else -> enabled(if (source.startsWith("Event log")) ReadingGroup.ALERTS else ReadingGroup.RESULTS)
}
