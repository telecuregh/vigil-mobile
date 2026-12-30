package app.vigil.security.ai.phone

/*
 * "Check this screen" and "sign in to ...", read from the person's own words by fixed rules, in English and Spanish.
 * Like [PhoneCommands], nothing from an email, a message or a screen is ever given to these rules.
 */

sealed interface ScreenCommand {
    data object Access : ScreenCommand
    data object CheckScreen : ScreenCommand
    /** [what] is the service or site as the person named it; "email" for their mail in general. [app]: they asked to open their mail, not to sign in. */
    data class SignIn(val what: String, val app: Boolean = false) : ScreenCommand
}

object ScreenCommands {
    private fun rx(p: String) = Regex("^(?:$p)$", RegexOption.IGNORE_CASE)
    private val LEAD = Regex("^(?:(?:hey|hi|ok|okay|oye)[, ]+)?(?:vigil[, ]+)?(?:please[, ]+|por favor[, ]+)?(?:(?:can|could|will|would) you (?:please )?|i (?:want|need) you to |(?:puedes|podr[ií]as) )?", RegexOption.IGNORE_CASE)
    private val TAIL = Regex("(?:[, ]+(?:please|for me|now|por favor|ahora))*[.?!]*$", RegexOption.IGNORE_CASE)

    private val ACCESS = rx(
        "(?:(?:do you|are you able to|why (?:can't|cant|can not|cannot|don't|dont) you|are you) )?" +
        "(?:see|seeing|view|viewing|access) (?:my|this|the) (?:phone |phones |phone's )?(?:screen|display)(?: right)?|" +
        "(?:do you |why don't you )?have (?:screen access|access to (?:my|this|the) screen)|" +
        "is (?:your )?screen access (?:on|enabled|working)|(?:why )?(?:cant|can't|cannot) you see my screen|" +
        "ver mi pantalla|ves mi pantalla")

    private val CHECK = rx(
        "(?:check|scan|analy[sz]e|look at|review) (?:this|the|my) screen(?: for (?:a )?(?:scam|fraud)s?)?|" +
        "(?:check|scan) (?:what's|what is) on (?:this|the|my) screen|read my screens?(?: for (?:scam|fraud)s?)?|" +
        "is (?:this|the|my) screen (?:safe|a scam|a fraud)|" +
        "(?:revisa|revisar|revise|analiza|analizar|verifica|verificar|escanea) (?:esta|la|mi) pantalla|" +
        "revisar pantalla|lee mi pantalla|(?:es segura|es una estafa) (?:esta|la) pantalla")

    private const val BROWSER = "(?:(?:open (?:up )?(?:the |my )?(?:web )?(?:browser|chrome)(?: and|,)? (?:then )?)|(?:abre (?:el |mi )?(?:navegador|chrome) y ))?"
    private val SIGN_IN = rx(BROWSER +
        "(?:(?:sign|log) ?(?:me )?(?:in ?to|in|on ?to|on)|login(?: to| into)?|inicia(?:r)? (?:la )?sesi[oó]n(?: en| de)?|entra(?:r)? (?:en|a))\\s+" +
        "(?:(?:to|into) )?(?:(?:my|the|mi|mis|la|el) )?(.{2,40}?)(?: account| cuenta)?(?: (?:in|on|using) (?:the |my )?(?:browser|chrome))?")
    private val MAIL_WORD = "(?:e-?mails?|mail|inbox|correos?(?: electr[oó]nico)?)"
    private val OPEN_MAIL = rx("(?:open|abre|abrir) (?:up )?(?:my|mi|mis) $MAIL_WORD")
    private val BROWSE_MAIL = rx("(?:open (?:up )?(?:the |my )?(?:browser|chrome)(?: and|,)? (?:then )?(?:open |go to )?|abre (?:el |mi )?(?:navegador|chrome) y (?:abre |entra (?:en|a) )?)(?:my |mi |mis )?($MAIL_WORD|gmail|outlook|yahoo(?: mail)?)")

    private val ENTRA = Regex("(?i)^(?:(?:abre .*? y )?)entra(?:r)? (?:en|a) (?!mi |mis |$MAIL_WORD|gmail|outlook)")
    private val NOT_A_PLACE = setOf("it", "this", "that", "there", "vigil", "here", "screen", "the screen")

    fun parse(said: String): ScreenCommand? {
        if (said.length > 200 || '\n' in said.trim()) return null
        val t = TAIL.replace(LEAD.replace(said.trim().replace('’', '\'').replace(Regex("\\s+"), " "), ""), "").trim()
        if (ACCESS.matches(t)) return ScreenCommand.Access
        if (CHECK.matches(t)) return ScreenCommand.CheckScreen
        BROWSE_MAIL.matchEntire(t)?.let { return ScreenCommand.SignIn(service(it.groupValues[1])) }
        if (OPEN_MAIL.matches(t)) return ScreenCommand.SignIn("email", app = true)
        // "entra a la casa" is not a sign-in; "entra a mi Amazon" is.
        if (ENTRA.containsMatchIn(t)) return null
        SIGN_IN.matchEntire(t)?.let {
            val what = it.groupValues[1].trim()
            if (what.split(' ').size > 4 || Regex("(?i)\\b(and|then|y|luego)\\b").containsMatchIn(what) || what.lowercase() in NOT_A_PLACE) return null
            return ScreenCommand.SignIn(service(what))
        }
        return null
    }

    private fun service(word: String): String {
        val w = word.lowercase().trim()
        return if (w.matches(Regex(MAIL_WORD))) "email" else w.removeSuffix(" mail").removeSuffix(" email").let { if (it == "google") "gmail" else it }
    }
}
