package app.vigil.security.agent

import app.vigil.security.agent.AgentText.t
import app.vigil.security.ai.phone.Privately

/**
 * The rules every step passes before it is done, whoever proposed it. [refusal] is a hard no. [confirm] means the person
 * must tap first; a typed or spoken "yes" never counts for a step. When unsure, it asks. Only the person's own words
 * (the goal) can make a step need no tap; nothing the planner or a screen says can.
 */
object AgentSafety {
    private const val OWN = "app.vigil.security"

    private val RISKY = Regex("(?i)\\b(send|post|publish|tweet|pay|buy|purchase|order|checkout|check out|book|reserve|delete|remove|erase|clear|discard|trash|uninstall|install|" +
        "allow|grant|permit|while using|only this time|share|sign ?in|log ?in|sign ?up|register|accept|agree|consent|call|dial|confirm|submit|transfer|donate|subscribe|unsubscribe|" +
        "bid|place|apply|reset|format|wipe|block|report|save|update|turn off|disable|deactivate|sign out|log ?out|redeem|withdraw|deposit|trade|sell|" +
        "cancel (?:my |the |this )?(?:subscription|membership|order|plan|booking|reservation|trip|ride)|end (?:my |the )?(?:subscription|membership)|renew|upgrade|rent|free trial|start (?:my )?(?:free )?trial|try (?:it )?(?:for )?free|join now|pledge|leave|move to (?:the )?bin|" +
        "enviar|publicar|pagar|comprar|pedir|reservar|eliminar|borrar|desinstalar|instalar|permitir|compartir|iniciar sesi[oó]n|aceptar|llamar|confirmar|transferir|suscribir(?:se)?)\\b")
    /** Plain agreeing words, risky only on a screen that is about money, deleting or permissions. */
    private val ASSENT = Regex("(?i)^(ok|okay|yes|continue|next|done|proceed|got it|i understand|finish|go|s[ií]|continuar|siguiente|aceptar)$")
    private val RISKY_SCREEN = Regex("(?i)(\\$\\s?\\d|€\\s?\\d|£\\s?\\d|GH[S₵]\\s?\\d|₵\\s?\\d|\\btotal\\b|payment|billing|subscription|delete|erase|permanently|permission|terms of|privacy policy|uninstall)")
    private val SECRET_FIELD = Regex("(?i)(pass ?word|pass ?code|passphrase|\\bpin\\b|\\botp\\b|\\bcvv\\b|\\bcvc\\b|(verification|security|login|sign.?in|2fa|authentication|one.time) ?code|\\bcode\\b.{0,20}(sent|sms|text)|enter (the )?code|card ?number|expir|\\bmm ?/ ?yy|social security|\\bssn\\b|routing|account number|\\biban\\b|recovery phrase|seed phrase|contrase[ñn]a|\\bclave\\b|tarjeta)")
    private val PROTECTION_SCREEN = Regex("(?i)(accessibility|device admin|admin apps|notification access|notification read|play protect|screen lock|lock screen|biometrics|find my (mobile|device)|\\bvigil\\b|special (app )?access|install unknown|unknown sources|developer options|usb debugging|factory (data )?reset)")
    private val SYSTEM_PKG = Regex("(?i)^(com\\.android\\.settings|com\\.samsung\\.accessibility|com\\.samsung\\.android\\.(settings|biometrics|lool|sm)|com\\.(google\\.)?android\\.(permissioncontroller|packageinstaller)|com\\.samsung\\.android\\.packageinstaller|com\\.android\\.vending|com\\.google\\.android\\.gms|com\\.samsung\\.android\\.permissioncontroller).*")

    private val SENSITIVE_APP = Regex("(?i)(bank|wallet|\\bpay\\b|pay\\.|paypal|venmo|cashapp|squareup\\.cash|zelle|momo|chase|wellsfargo|bofa|capitalone|citi\\.|amex|fidelity|schwab|vanguard|robinhood|coinbase|binance|crypto|metamask|password|passwd|lastpass|1password|onepassword|bitwarden|dashlane|keepass|keeper|authenticator|authy|\\botp\\b|2fa)")

    /** An app whose screen is never read or touched, also when the driver did not mark it. */
    fun sensitiveApp(pkg: String, label: String = ""): Boolean = SENSITIVE_APP.containsMatchIn(pkg) || SENSITIVE_APP.containsMatchIn(label)

    fun sensitive(state: ScreenState?): Boolean = state != null && (state.sensitive || sensitiveApp(state.pkg, state.app))

    private fun node(state: ScreenState?, id: Int) = state?.nodes?.firstOrNull { it.id == id }
    private fun all(state: ScreenState) = state.nodes.joinToString(" ") { it.text }

    private fun words(s: String) = s.lowercase().split(Regex("[^\\p{L}\\p{N}]+")).filter { it.isNotEmpty() }
    /** [part] appears in [goal] as the person wrote it. */
    private fun saidBy(goal: String, part: String): Boolean {
        val w = words(part)
        return w.isNotEmpty() && " ${words(goal).joinToString(" ")} ".contains(" ${w.joinToString(" ")} ")
    }

    private fun luhn(digits: String): Boolean = digits.reversed().mapIndexed { i, c ->
        val d = c - '0'
        if (i % 2 == 1) (d * 2).let { if (it > 9) it - 9 else it } else d
    }.sum() % 10 == 0

    fun looksSecret(text: String): Boolean =
        Privately.holdsSecret(text) || Regex("\\b\\d{3}-\\d{2}-\\d{4}\\b").containsMatchIn(text) ||
            Regex("(?:\\d[ -]?){13,19}").findAll(text).any { m -> m.value.filter { it.isDigit() }.let { it.length >= 13 && luhn(it) } }

    private val PAY = Regex("(?i)\\b(?:pay now|order now|pedir ahora|place (?:your |my |the |an? )?(?:order|bid)|buy (?:it )?now|buy with|send money|confirm (?:and |& )?(?:pay|payment|purchase|order|transfer|bid)|" +
        "(?:complete|submit|authori[sz]e) (?:my |your |the |this )?(?:purchase|order|payment|transfer)|pagar ahora|realizar (?:el )?pedido|comprar ahora|enviar dinero|confirmar (?:el )?(?:pago|pedido|compra))\\b|" +
        "^(?:pay|pagar)\\b(?!.*\\b(?:history|methods?|options?|settings|stubs?)\\b)")
    /** One word that takes money when an amount is on the page, and is harmless on others ("Subscribe" to a free channel). */
    private val PAYS_HERE = Regex("(?i)^(?:buy|subscribe|upgrade|renew|rent|donate|bid|book|reserve|transfer|withdraw|confirm|submit|(?:start |try )?(?:my |your )?free trial|top up|settle up|comprar|suscribirse|donar|transferir|confirmar|recargar|realizar pedido)$")
    private val AMOUNT = Regex("(?i)(?:[$€£₵]\\s?\\d|\\d\\s?(?:usd|eur|gbp|ghs)\\b)")
    private val LOG_IN = Regex("(?i)^(?:sign ?in|log ?in|log ?on|login|iniciar sesi[oó]n)\\b|^continue with (?:google|apple|facebook|microsoft|amazon|passkey|a passkey)\\b")
    private val SIGN = Regex("(?i)^(?:e-?sign|sign|firmar)$|\\b(?:sign (?:here|now|document|(?:the |this |and )\\S+)|adopt and sign|finish signing|apply signature|firmar (?:aqu[ií]|documento))\\b")
    private val GRANTS_PKG = Regex("(?i)^com\\.(?:google\\.|samsung\\.)?android\\.(?:permissioncontroller|packageinstaller)$")
    private val GRANT = Regex("(?i)^(?:allow|always allow|while using|only this time|install|update|continue|permitir|instalar|mientras|solo esta vez)\\b")

    /**
     * Steps the person does with their own finger, also when they would approve them here: paying, signing in, signing, and
     * Android's own permission and install questions. [labels]: every word the tap answers to. Refusing or closing stays possible.
     */
    fun personOnly(labels: List<String>, page: String, pkg: String): Boolean = labels.map { it.trim().replace(Regex("\\s+"), " ").trimEnd('.', '!') }.any { l ->
        // A long row is a message or an article that talks about paying, not a button.
        l.length <= 60 && (PAY.containsMatchIn(l) || (PAYS_HERE.matches(l) && AMOUNT.containsMatchIn(page)) || LOG_IN.containsMatchIn(l) || SIGN.containsMatchIn(l) ||
            (GRANTS_PKG.matches(pkg) && GRANT.containsMatchIn(l)))
    }
    const val YOURS = "Paying, signing in, signing and giving permission are yours to do. Tap it yourself, then ask me to go on."

    /** Null when the step may go on to [confirm]. Ask and Done are words only and are always allowed. */
    fun refusal(step: AgentStep, state: ScreenState?): String? {
        if (step is AgentStep.Ask || step is AgentStep.Done) return null
        if (sensitive(state)) return t("This is a banking, payment, password or security screen. I do not act there.")
        return when (step) {
            is AgentStep.Tap, is AgentStep.Type -> {
                val id = if (step is AgentStep.Tap) step.id else (step as AgentStep.Type).id
                val n = node(state, id)
                when {
                    state == null || n == null -> t("That item is not on the screen.")
                    state.pkg.startsWith(OWN) -> t("I do not press anything inside ShieldLark.")
                    SYSTEM_PKG.matches(state.pkg) && PROTECTION_SCREEN.containsMatchIn(all(state)) ->
                        t("This screen controls your phone's protections. Do that yourself.")
                    all(state).contains("play protect", true) -> t("This screen controls your phone's protections. Do that yourself.")
                    step is AgentStep.Tap && (personOnly(listOf(n.text), all(state), state.pkg) || OwnHands.paysWith(n.text, all(state)) || !n.editable &&
                        OwnHands.yours(listOf(n.text), OwnHands.kind(state.nodes.map { PageItem(it.text, it.clickable, it.editable, it.role.contains("password", true)) }, state.pkg, state.app))) -> t(YOURS)
                    step is AgentStep.Type && !n.editable -> t("That item is not a text box.")
                    step is AgentStep.Type && (SECRET_FIELD.containsMatchIn(n.text) || n.role.contains("password", true) ||
                        state.nodes.filter { kotlin.math.abs(it.id - n.id) <= 2 && !it.clickable }.any { SECRET_FIELD.containsMatchIn(it.text) }) ->
                        t("I never type passwords, codes or card numbers.")
                    step is AgentStep.Type && looksSecret(step.text) -> t("I never type passwords, codes or card numbers.")
                    else -> null
                }
            }
            is AgentStep.OpenUrl -> if (safeUrl(step.url)) null else t("I only open normal web addresses.")
            else -> null
        }
    }

    private val URL = Regex("(?i)^https?://([a-z0-9-]+(?:\\.[a-z0-9-]+)+)(?::\\d{1,5})?(?:[/?#]\\S*)?$")
    fun safeUrl(url: String): Boolean = url.length <= 2000 && URL.matches(url)

    const val SEARCH_BASE = "https://www.google.com/search?q="
    fun searchUrl(query: String) = SEARCH_BASE + java.net.URLEncoder.encode(query, "UTF-8")

    /** An address is the person's own when they named the site, or it is a search for their own words. */
    private fun ownUrl(url: String, goal: String): Boolean {
        if (url.startsWith(SEARCH_BASE)) {
            val q = url.removePrefix(SEARCH_BASE)
            if ('&' in q) return false
            val asked = runCatching { java.net.URLDecoder.decode(q, "UTF-8") }.getOrNull() ?: return false
            val goalWords = words(goal).toSet()
            return words(asked).all { it in goalWords }
        }
        val host = URL.matchEntire(url)?.groupValues?.get(1)?.lowercase()?.removePrefix("www.") ?: return false
        val rest = url.substringAfter("://").substringAfter('/', "")
        val g = goal.lowercase()
        // The whole host as a word of its own: "bank.com" is not named by "mybank.com".
        return Regex("(?<![a-z0-9.-])(?:www\\.)?${Regex.escape(host)}(?![a-z0-9-]|\\.[a-z0-9])").containsMatchIn(g) && (rest.isEmpty() || rest.lowercase() in g)
    }

    private val SETTING_WORDS = mapOf(
        "wifi" to "wi.?fi|wireless|internet|network", "bluetooth" to "blue ?tooth", "mobile_data" to "data|cellular|datos",
        "airplane" to "air ?plane|aeroplane|flight|avi[oó]n", "location" to "location|gps|ubicaci", "hotspot" to "hot ?spot|tether|punto de acceso",
        "flashlight" to "flash|torch|linterna", "dnd" to "disturb|dnd|molestar|quiet|silen", "auto_rotate" to "rotat|giro",
        "dark_mode" to "dark|night|oscuro", "battery_saver" to "batter|power|bater")
    val SETTING_NAMES: Set<String> get() = SETTING_WORDS.keys
    val LEVEL_KINDS = setOf("media", "ring", "brightness")

    /** What the person is told before the step, when they must tap to allow it. Null: it may be done. */
    fun confirm(step: AgentStep, state: ScreenState?, goal: String): String? {
        val where = state?.app?.takeIf { it.isNotBlank() }?.let { " " + t("in") + " " + it } ?: ""
        fun q(s: String) = "“" + s.take(80) + "”"
        return when (step) {
            is AgentStep.Tap -> {
                val n = node(state, step.id) ?: return t("Tap an item that cannot be named") + where
                val label = n.text.trim()
                when {
                    label.isEmpty() -> t("Tap a button with no name") + where
                    RISKY.containsMatchIn(label) -> t("Tap") + " " + q(label) + where
                    ASSENT.matches(label) && state != null && RISKY_SCREEN.containsMatchIn(all(state)) -> t("Tap") + " " + q(label) + where
                    else -> null
                }
            }
            // The whole text is shown: what is typed is what would be sent.
            is AgentStep.Type -> if (saidBy(goal, step.text) && '\n' !in step.text) null else t("Type") + " “" + step.text + "”" + where
            is AgentStep.OpenUrl -> if (ownUrl(step.url, goal)) null else t("Open this address:") + " " + step.url
            is AgentStep.Toggle -> if (asked(step, goal)) null
                else t(if (step.on) "Turn on" else "Turn off") + " " + t(step.setting.replace('_', ' '))
            is AgentStep.Level -> if (Regex("(?i)volum|sound|mute|silen|loud|quiet|bright|dim|brillo|volumen").containsMatchIn(goal)) null
                else t("Change the level:") + " " + t(step.kind) + " " + step.percent + "%"
            is AgentStep.OpenApp -> if (sensitiveApp("", step.name) && !saidBy(goal, step.name)) t("Open") + " " + step.name else null
            else -> null
        }
    }

    private val ON_WORDS = Regex("(?i)\\b(on|enable|activate|start|activa|enciende|prende)\\b")
    private val OFF_WORDS = Regex("(?i)\\b(off|disable|deactivate|kill|cut|shut|stop|desactiva|apaga)\\b")

    /** The person asked for this switch in this direction: naming it alone ("check my data") does not flip it. */
    private fun asked(step: AgentStep.Toggle, goal: String): Boolean {
        if (Understand.parse(goal)?.any { it is Request.Act && it.step == step } == true) return true
        val named = SETTING_WORDS[step.setting]?.let { Regex("(?i)$it").containsMatchIn(goal) } == true
        return named && (if (step.on) ON_WORDS else OFF_WORDS).containsMatchIn(goal)
    }

    /** The same screen gives the same number. */
    fun fingerprint(state: ScreenState?): Int = state?.let { s -> (s.pkg + s.nodes.joinToString { "${it.role}|${it.text}|${it.checked}" }).hashCode() } ?: 0
}
