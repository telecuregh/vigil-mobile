package app.vigil.security.ai.phone

/* The rules around the commands: when an action may start by itself, what may be shown of a message, and which app a name means. */

/** Something that opens another app or screen. Nothing here can send, delete, buy, pay or change a setting. */
enum class ActionKind { OPEN_APP, OPEN_SCREEN, MAPS, WEB, DIAL, ALARM, TIMER, ALARMS, CALENDAR, EVENT, SMS_DRAFT, EMAIL_DRAFT, CHAT_DRAFT, APP_SETTINGS, SMS_SEND, CALL, FLASHLIGHT, TURN_ON, LOCK_VAULT, OWN_TAP, SIGN_IN_PAGE, A11Y_SETTINGS, AUTOFILL_SETTINGS, FEATURE_ON }

/**
 * @property app the package or Vigil route to open
 * @property target the number, address, place or words, exactly as they will be handed to the other app
 * @property label the words on the button
 * @property details what the person sees next to the button: the app, the recipient and the text
 */
data class PhoneAction(
    val kind: ActionKind, val label: String, val details: String = "", val app: String = "", val target: String = "",
    val text: String = "", val subject: String = "", val number: Int = 0,
)

object ActionGate {
    /** Kinds that only show something and put nobody's name on anything. */
    private val DIRECT = setOf(ActionKind.OPEN_APP, ActionKind.OPEN_SCREEN, ActionKind.MAPS, ActionKind.WEB, ActionKind.ALARM,
        ActionKind.TIMER, ActionKind.ALARMS, ActionKind.CALENDAR, ActionKind.EVENT, ActionKind.FLASHLIGHT, ActionKind.TURN_ON, ActionKind.LOCK_VAULT, ActionKind.SIGN_IN_PAGE)

    /** Whether a typed or spoken "yes" may stand for the tap. Switching protection off and changing settings never. */
    fun yesAllowed(kind: ActionKind): Boolean = kind != ActionKind.OWN_TAP && kind != ActionKind.APP_SETTINGS &&
        kind != ActionKind.A11Y_SETTINGS && kind != ActionKind.AUTOFILL_SETTINGS

    /** Kinds whose button works once, and only while it is the action waiting. */
    fun once(kind: ActionKind): Boolean = kind == ActionKind.SMS_SEND || kind == ActionKind.CALL

    /**
     * Whether an action may start as soon as the person asked, or waits for their tap on the button. A call or a draft
     * always waits. So does everything once an email or a message has been part of the chat ([tainted]).
     */
    fun runsAtOnce(kind: ActionKind, tainted: Boolean): Boolean = !tainted && kind in DIRECT

    /** The same by the owner's own choice: what they said themselves is done, also after an email was read out. */
    fun runsAtOnce(kind: ActionKind, tainted: Boolean, asks: app.vigil.security.agent.Asks): Boolean = runsAtOnce(kind, tainted && asks.everyday) ||
        (kind == ActionKind.SMS_SEND && !asks.send) || (kind == ActionKind.CALL && !asks.call)
}

object Privately {
    private val SECRET = Regex("(?i)\\b(?:pass ?code|password|passwd|otp|one[- ]time|verification|security code|login code|log-in code|sign[- ]?in code|2fa|pin|cvv|cvc|c[oó]digo|contrase[ñn]a|clave)\\b|\\b(?:code|codes)\\b")
    private val BARE_CODE = Regex("^\\W*(?:[A-Z]{1,3}-)?\\d{3}[- ]?\\d{1,5}\\b.{0,20}$")
    private val LINK = Regex("(?i)\\b(?:https?://|www\\.)\\S+")

    fun holdsSecret(text: String): Boolean = SECRET.containsMatchIn(text) && text.any { it.isDigit() || it == ':' } ||
        Regex("(?i)\\b(?:password|contrase[ñn]a)\\b").containsMatchIn(text) || BARE_CODE.matches(text.trim())

    /** A short piece of a message for the screen. A message with a code or password in it is not quoted at all. */
    fun snippet(text: String, max: Int = 140, hidden: String): String {
        if (holdsSecret(text)) return hidden
        // Characters that cannot be seen (direction overrides, zero-width) are dropped, so nothing reads differently than it is.
        val visible = text.filter { it == '\n' || it == '\t' || (!it.isISOControl() && Character.getType(it) != Character.FORMAT.toInt()) }
        val one = LINK.replace(visible, "[link]").replace(Regex("\\s+"), " ").trim()
        return if (one.length <= max) one else one.take(max).trimEnd() + "…"
    }
}

/** One email or message that was found. */
data class Found(val from: String, val subject: String, val body: String, val at: Long, val where: String, val address: String = "", val unread: Boolean = false, val risk: Int = 0, val bulk: Boolean = false, val history: String = "", val savedContact: Boolean? = null)

object Matching {
    private fun words(s: String) = s.lowercase().split(Regex("[^\\p{L}\\p{N}@.]+")).filter { it.isNotEmpty() }

    /** [from] against the sender, [about] against everything. Every word asked for must be there. */
    fun filter(items: List<Found>, from: String, about: String, unread: Boolean, since: Long): List<Found> {
        val f = words(from)
        val a = words(about)
        return items.filter { m ->
            val sender = (m.from + " " + m.address).lowercase()
            val all = (sender + " " + m.subject + " " + m.body).lowercase()
            f.all { it in sender } && a.all { it in all } && (!unread || m.unread) && m.at >= since
        }.sortedByDescending { it.at }
    }

    data class App(val label: String, val pkg: String)

    private fun key(s: String) = s.lowercase().filter { it.isLetterOrDigit() }

    /** The apps a spoken name means: exact name first, then a name that starts with it, then one that has it as a word. */
    fun apps(name: String, installed: List<App>): List<App> {
        val k = key(name)
        if (k.length < 2) return emptyList()
        val tiers = listOf<(App) -> Boolean>(
            { key(it.label) == k },
            { key(it.label).startsWith(k) },
            { a -> words(a.label).any { key(it) == k } },
            { k.length >= 4 && k in key(it.label) },
        )
        for (t in tiers) installed.filter(t).distinctBy { it.pkg }.let { if (it.isNotEmpty()) return it }
        return emptyList()
    }

    /** A typed phone number, or null when the words are a name. */
    fun number(who: String): String? = who.filter { it !in " -().\t" }.takeIf { Regex("\\+?\\d{3,15}").matches(it) }

    /**
     * Whether Vigil may itself call or text this. Short codes, emergency numbers, US premium numbers and codes with * or #
     * go to the dialer or a draft, where the person sends them.
     */
    fun direct(value: String): Boolean {
        val n = number(value)?.removePrefix("+") ?: return false
        return n.length >= 7 && !Regex("1?(?:900|976)\\d{7}").matches(n)
    }

    /** Every word of [who] is a whole word of the sender's name or address, so "al" is not "paypal". */
    fun isSender(who: String, m: Found): Boolean = words(who).let { asked ->
        val have = (m.from + " " + m.address).lowercase().split(Regex("[^\\p{L}\\p{N}]+")).toSet()
        asked.isNotEmpty() && asked.all { w -> w == m.address.lowercase() || w in have }
    }

    fun address(who: String): String? = who.trim().takeIf { Regex("[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\\.){1,6}[A-Za-z]{2,24}").matches(it) }
}
