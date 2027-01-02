package app.vigil.security.agent

/**
 * What needs the owner's tap before it happens, and what is never done. Only the step and what is on screen decide;
 * words on the screen can raise the bar (ask first) and can never lower it.
 */
object ControlRules {
    private val SEARCH_BOX = Regex("\\b(search|buscar|b[uú]squeda|find)\\b", RegexOption.IGNORE_CASE)
    private val WRITES_TO_SOMEONE = Regex("message|comment|reply|post|chat|compose|send|mensaje|coment|respon|subject|\\bto\\b", RegexOption.IGNORE_CASE)
    private val ADDRESS_BARS = listOf("url_bar", "location_bar_edit_text", "url_field", "omnibartextinput", "mozac_browser_toolbar_url_view", "mozac_browser_toolbar_edit_url_view")

    /** A box where Enter only looks something up: a search box or a browser's address bar. */
    fun searchBox(n: UiNode): Boolean {
        if (!n.editable || n.password) return false
        val id = n.viewId.substringAfter('/').lowercase()
        if (id in ADDRESS_BARS) return true
        // A long label is what is written in the box, not its name.
        val name = "${n.hint} ${n.label.takeIf { it.length <= 40 }.orEmpty()} ${id.replace('_', ' ')}"
        return SEARCH_BOX.containsMatchIn(name) && !WRITES_TO_SOMEONE.containsMatchIn(name)
    }

    private val RISKY = Regex("\\b(send|resend|post|publish|tweet|repost|share|forward|pay|payment|payments|buy|purchase|order|book|reserve|checkout|check out|subscribe|donate|transfer|withdraw|bid|" +
        "delete|remove|trash|discard|erase|wipe|clear|reset|uninstall|install|allow|grant|permit|accept|agree|sign in|log in|login|sign up|register|continue with|sign out|log out|" +
        "call|dial|redial|submit|confirm|unsubscribe|cancel (?:my |the |this )?(?:subscription|membership|order|plan|booking|reservation|trip|ride)|end (?:my |the )?(?:subscription|membership)|renew|upgrade|rent|free trial|start (?:my )?(?:free )?trial|try (?:it )?(?:for )?free|join now|pledge|place|leave|move to (?:the )?bin|block|report|apply|empty|deactivate|disconnect|unpair|forget|turn off|" +
        "enviar|envía|publicar|compartir|reenviar|pagar|comprar|pedir|reservar|suscribir(se|me)?|donar|transferir|eliminar|borrar|quitar|instalar|desinstalar|permitir|aceptar|acepto|iniciar sesión|registrarse|llamar|confirmar|cerrar sesión|bloquear)\\b")
    private val PRICE = Regex("([$€£]\\s?\\d)|(\\d\\s?(usd|eur|gbp)\\b)")
    private val TAP_ONLY = Regex("\\b(pay|payment|payments|buy|purchase|order|checkout|check out|subscribe|donate|transfer|withdraw|bid|book|reserve|renew|upgrade|rent|pledge|free trial|start (?:my )?(?:free )?trial|try (?:it )?(?:for )?free|cancel (?:my |the |this )?(?:subscription|membership|order|plan|booking|reservation|trip|ride)|move to (?:the )?bin|delete|remove|trash|discard|erase|wipe|reset|uninstall|empty|" +
        "pagar|comprar|pedir|reservar|transferir|eliminar|borrar|desinstalar)\\b")
    private val PLAIN_YES = setOf("ok", "okay", "yes", "continue", "next", "done", "got it", "sí", "si", "continuar", "siguiente", "aceptar", "listo")
    private val PROTECTED_ROW = Regex("\\b(accessibility|device admin|admin apps?|screen lock|lock screen|play protect|notification access|factory (data )?reset|erase all data|developer options|install unknown apps|special (app )?access|auto blocker|security|passwords?|" +
        "accesibilidad|bloqueo de pantalla|acceso a notificaciones|opciones de desarrollador|seguridad|vigil)\\b")
    private val SETTINGS_PKGS = setOf("com.android.settings", "com.samsung.accessibility", "com.google.android.permissioncontroller", "com.android.permissioncontroller", "com.samsung.android.permissioncontroller")

    private fun norm(s: String) = s.lowercase().replace(Regex("[_\\s]+"), " ").trim()

    /** The words a button answers to: its own, and those of the things inside it. */
    fun labelOf(state: ScreenState?, id: Int): String? = state?.nodes?.firstOrNull { it.id == id }?.text

    /** Non-null = the owner must tap to approve; the text says what will happen. */
    fun confirm(step: AgentStep, state: ScreenState?): String? = when (step) {
        is AgentStep.Tap -> {
            val node = state?.nodes?.firstOrNull { it.id == step.id }
            val app = state?.app.orEmpty()
            val label = node?.text?.let(::norm).orEmpty()
            // A long row is a message or an article: its opening words say what it is.
            val head = if (label.length > 80) label.take(30) else label
            when {
                node == null -> "Tap something ShieldLark cannot identify."
                label.none { it.isLetterOrDigit() } -> "Tap a button with no name in $app."
                RISKY.containsMatchIn(head) || (label.length <= 80 && PRICE.containsMatchIn(label)) -> "Tap “${node.text.take(60)}” in $app."
                label.trimEnd('.', '!') in PLAIN_YES && state.nodes.any { val t = norm(it.text); RISKY.containsMatchIn(t) || PRICE.containsMatchIn(t) } ->
                    "Tap “${node.text.take(60)}” in $app, on a page about something that may not be undone."
                else -> null
            }
        }
        is AgentStep.OpenUrl -> {
            val url = step.url
            val query = url.substringAfter('?', "")
            val path = url.substringAfter("://").substringAfter('/', "").substringBefore('?').lowercase().replace(Regex("[^a-z]+"), " ")
            if (query.length > 100 || '@' in url.substringAfter("://") || Regex("\\d{7,}").containsMatchIn(url) || RISKY.containsMatchIn(path)) "Open this address: ${url.take(200)}" else null
        }
        // These cut Vigil or the owner off (family location, find my phone, calls) or share the connection.
        is AgentStep.Toggle -> when {
            step.setting == "location" && !step.on -> "Turn location off."
            step.setting == "airplane" && step.on -> "Turn airplane mode on. Calls and internet stop."
            step.setting == "hotspot" && step.on -> "Turn the hotspot on, sharing this phone's internet."
            else -> null
        }
        else -> null
    }

    /**
     * Words a tap on [id] also presses: a tap on something that is not clickable itself goes to the clickable thing around
     * it, so that thing and its other short words are judged too. Words of other buttons inside it are theirs alone.
     */
    fun alsoPressed(nodes: List<UiNode>, id: Int): List<String> {
        var c = id
        var d = 0
        while (c >= 0 && d++ < 5 && nodes.getOrNull(c)?.clickable == false) c = nodes[c].parent
        if (nodes.getOrNull(c)?.clickable != true) return emptyList()
        fun pressedBy(n: UiNode): Boolean {
            var i = n.id
            var depth = 0
            while (i >= 0 && depth++ < 40) {
                if (i == c) return true
                if (nodes.getOrNull(i)?.clickable != false) return false
                i = nodes[i].parent
            }
            return false
        }
        return nodes.filter { it.id != id && it.label.isNotBlank() && it.label.length <= 40 && pressedBy(it) }.map { it.label }
    }

    /** [confirm], also over the words in [alsoPressed]. */
    fun confirmPress(step: AgentStep, state: ScreenState?, nodes: List<UiNode>): String? {
        confirm(step, state)?.let { return it }
        if (step !is AgentStep.Tap || state == null) return null
        return alsoPressed(nodes, step.id).filter { words -> words.any { it.isLetterOrDigit() } }.firstNotNullOfOrNull { words ->
            confirm(step, state.copy(nodes = state.nodes.map { if (it.id == step.id) it.copy(text = words) else it }))
        }
    }

    /** True when a spoken or typed "yes" must not count: payments, purchases and deletes (and anything unnamed). */
    fun tapOnly(step: AgentStep, state: ScreenState?): Boolean {
        if (step !is AgentStep.Tap) return false
        val label = labelOf(state, step.id)?.let(::norm).orEmpty()
        if (label.isEmpty() || TAP_ONLY.containsMatchIn(label) || PRICE.containsMatchIn(label)) return true
        return label.trimEnd('.', '!') in PLAIN_YES && state!!.nodes.any { val t = norm(it.text); TAP_ONLY.containsMatchIn(t) || PRICE.containsMatchIn(t) }
    }

    /** What is inside a button is part of the button, not a heading of the page. */
    private fun items(nodes: List<UiNode>): List<PageItem> {
        fun pressable(n: UiNode): Boolean { var i = n.id; var d = 0; while (d++ < 6) { val c = nodes.getOrNull(i) ?: return false; if (c.clickable) return true; i = c.parent }; return false }
        return nodes.map { PageItem(it.label, pressable(it), it.editable, it.password, "${it.label.takeIf { l -> l.length <= 40 }.orEmpty()} ${it.hint} ${it.viewId.substringAfter('/').replace('_', ' ')}") }
    }

    /** Never done, with or without approval. */
    fun refusal(step: AgentStep, screen: UiScreen?, ownPkg: String): String? {
        val acts = step is AgentStep.Tap || step is AgentStep.Type || step is AgentStep.Scroll || step is AgentStep.Back
        if (acts && screen?.pkg == ownPkg) return "ShieldLark does not press its own buttons."
        if (step is AgentStep.OpenUrl && webUrl(step.url) == null) return "ShieldLark only opens web addresses."
        if (step is AgentStep.Tap && screen != null) {
            val n = screen.nodes.firstOrNull { it.id == step.id } ?: return "That item is not on the screen any more."
            if (screen.pkg in SETTINGS_PKGS && (alsoPressed(screen.nodes, step.id) + n.label).any { PROTECTED_ROW.containsMatchIn(norm(it)) }) return "This page guards your phone's security. Only you can change it."
            // Judged again on the live screen, with the words of whatever the tap really lands on.
            val labels = alsoPressed(screen.nodes, step.id) + n.label
            val page = screen.nodes.joinToString(" ") { it.label }
            if (AgentSafety.personOnly(labels, page, screen.pkg) || labels.any { OwnHands.paysWith(it, page) }) return AgentSafety.YOURS
            if (!n.editable && OwnHands.yours(labels, OwnHands.kind(items(screen.nodes), screen.pkg, screen.app))) return AgentSafety.YOURS
        }
        if (step is AgentStep.Type) {
            val n = screen?.nodes?.firstOrNull { it.id == step.id } ?: return "That item is not on the screen any more."
            if (n.password) return "ShieldLark never types passwords, codes or card numbers."
            if (!n.editable) return "That is not a text box."
            if (Regex("(?<!\\d)(?:\\d[ -]?){13,19}(?!\\d)").containsMatchIn(step.text)) return "ShieldLark never types passwords, codes or card numbers."
        }
        return null
    }

    /** [url] as an http(s) address, or null for anything else (tel:, sms:, market:, intent:, file:...). */
    fun webUrl(url: String): String? {
        val u = url.trim()
        if (u.isEmpty() || u.any { it.isWhitespace() }) return null
        val low = u.lowercase()
        if (low.startsWith("https://") || low.startsWith("http://")) return u.takeIf { it.substringAfter("://").isNotEmpty() }
        if (Regex("^[a-z][a-z0-9+.-]*:(?!\\d)").containsMatchIn(low)) return null
        return if ('.' in u.substringBefore('/')) "https://$u" else null
    }
}
