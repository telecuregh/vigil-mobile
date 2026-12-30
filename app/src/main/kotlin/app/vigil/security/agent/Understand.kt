package app.vigil.security.agent

import app.vigil.security.ai.phone.PhoneCommand
import app.vigil.security.ai.phone.PhoneCommands

/*
 * Natural wording for what the person asks, read by fixed rules from their own typed or spoken words only. Nothing from
 * a screen, a page, an email or a message is ever given to these rules.
 */

/** When a task should run. */
sealed interface When {
    data class Daily(val minuteOfDay: Int) : When
    data class At(val minuteOfDay: Int, val tomorrow: Boolean = false) : When
    data class In(val minutes: Int) : When
}

sealed interface Request {
    /** One phone action with nothing to plan. */
    data class Act(val step: AgentStep) : Request
    /** One of the older commands (mail, alarms, Vigil's protections...), used inside a longer request. */
    data class Phone(val command: PhoneCommand) : Request
    data object Alerts : Request
    /** Search in the person's own browser. [tell]: read the page and say what it says. */
    data class Search(val query: String, val tell: Boolean) : Request
    data class Site(val url: String, val tell: Boolean) : Request
    data object ReadPage : Request
    /** Something on the web. [start]: the page to open, blank for the browser alone. [plan]: more has to be done there than opening it. */
    data class Web(val text: String, val start: String, val plan: Boolean) : Request
    /** Tap the link or button with these words. */
    data class Follow(val words: String) : Request
    /** A task that needs a planner to look at the screen step by step. */
    data class Goal(val text: String) : Request
    data class Later(val text: String, val time: When) : Request
    data class Save(val name: String, val text: String) : Request
    data class RunSaved(val name: String) : Request
    data class CancelSaved(val name: String) : Request
    data object ListTasks : Request
    /** Alerts, unread mail and the day, in one answer. */
    data object Briefing : Request
    data class Remember(val fact: Fact) : Request
    data object Recall : Request
    /** [key] null: everything remembered. */
    data class Forget(val key: String?) : Request
    /** Something that is never done, with the reason. */
    data class Refuse(val why: String) : Request
    /** Understood, but one detail is missing. */
    data class Unclear(val question: String) : Request
}

object Understand {
    private fun rx(p: String) = Regex("^(?:$p)$", RegexOption.IGNORE_CASE)

    private val LEAD = Regex(
        "^(?:(?:hey|hi|hello|ok|okay|yo)[, ]+(?=\\S)|vigil[, ]+|please[, ]+|pls[, ]+|(?:can|could|will|would) (?:you|u) (?:please |pls |kindly )?|" +
            "would you mind |i (?:want|need|would like) (?:you|u) to |i'd like (?:you|u) to |help me (?:to )?|go ahead and |just |now |quickly |" +
            "kindly |por favor[, ]+|puedes |podr[ií]as )", RegexOption.IGNORE_CASE)
    private val TAIL = Regex("(?:[, ]+(?:please|pls|for me|right now|now|real quick|quickly|thanks|thank you|por favor|gracias))?[.?!]*$", RegexOption.IGNORE_CASE)

    fun clean(said: String): String {
        var s = said.trim().replace('’', '\'').replace(Regex("\\s+"), " ")
        while (true) {
            val next = TAIL.replace(LEAD.replace(s, ""), "").trim()
            if (next == s) return s
            s = next
        }
    }

    // ── Switches ─────────────────────────────────────────────────────

    private val SETTINGS: List<Pair<String, Regex>> = listOf(
        "hotspot" to "(?:(?:mobile|personal|wi-?fi) )?hot ?spot|tethering|punto de acceso|zona wi-?fi",
        "wifi" to "wi[- ]?fi|wireless",
        "bluetooth" to "blue ?tooth",
        "mobile_data" to "(?:mobile|cellular|cell) data|data|cellular|datos(?: m[oó]viles)?",
        "airplane" to "(?:air ?plane|aeroplane|flight) mode|modo (?:de )?avi[oó]n",
        "location" to "location(?: services)?|gps|ubicaci[oó]n",
        "flashlight" to "flash ?light|torch|flash|linterna",
        "dnd" to "do not disturb(?: mode)?|don't disturb|dnd|no molestar",
        "auto_rotate" to "auto[- ]?rotat(?:e|ion)|(?:screen )?rotation|giro autom[aá]tico",
        "dark_mode" to "dark (?:mode|theme)|night mode|modo oscuro",
        "battery_saver" to "battery saver(?: mode)?|power sav(?:ing|er)(?: mode)?|low[- ]power mode|ahorro de bater[ií]a",
    ).map { it.first to rx(it.second) }

    private const val DET = "(?:(?:my|the|that|this|phone's|el|la|los|mi) )*"
    private const val ON_PHONE = "(?: (?:on|of) (?:my|the|this) phone)?"
    private val SWITCH_A = rx("(?:turn|switch|flip|put) (on|off) $DET(.+?)$ON_PHONE")
    private val SWITCH_B = rx("(?:turn|switch|flip|put|set) $DET(.+?)(?: back)? (on|off)$ON_PHONE")
    private val SWITCH_C = rx("(enable|activate|start|activa|enciende|prende|disable|deactivate|kill|shut off|shut down|cut off|cut|stop|desactiva|apaga) $DET(.+?)$ON_PHONE")
    private val SWITCH_D = rx("$DET(.+?) (on|off)")
    private val OFF_WORDS = setOf("off", "disable", "deactivate", "kill", "shut off", "shut down", "cut off", "cut", "stop", "desactiva", "apaga")

    fun setting(name: String): String? = SETTINGS.firstOrNull { it.second.matches(name.trim()) }?.first

    private fun switchOf(t: String): Pair<String, Boolean>? {
        fun named(name: String, word: String) = setting(name)?.let { it to (word.lowercase() !in OFF_WORDS) }
        SWITCH_A.matchEntire(t)?.let { return named(it.groupValues[2], it.groupValues[1]) }
        SWITCH_B.matchEntire(t)?.let { return named(it.groupValues[1], it.groupValues[2]) }
        SWITCH_C.matchEntire(t)?.let { return named(it.groupValues[2], it.groupValues[1]) }
        SWITCH_D.matchEntire(t)?.let { return named(it.groupValues[1], it.groupValues[2]) }
        if (rx("(?:put|set) (?:my |the )?phone (?:on|in|to) (?:do not disturb|dnd)(?: mode)?").matches(t)) return "dnd" to true
        if (rx("(?:put|set) (?:my |the )?phone (?:on|in|into|to) (?:air ?plane|flight) mode").matches(t)) return "airplane" to true
        if (rx("(?:go|switch) (?:to )?dark(?: mode)?").matches(t)) return "dark_mode" to true
        return null
    }

    // ── Levels ───────────────────────────────────────────────────────

    private const val KIND = "(media |music |video |ring(?:er|tone)? |call )?(volume|sound|brightness)"
    private const val AMOUNT = "\\d{1,3} ?(?:%|percent)?|max(?:imum)?|full|half|min(?:imum)?|zero"
    private val LEVEL_A = rx("(?:(?:set|turn|put|change|make|adjust|lower|raise|increase|decrease) )?$DET(?:screen )?$KIND(?: level)?(?: (?:to|at|=))? (?:the )?($AMOUNT)")
    private val LEVEL_B = rx("($AMOUNT) (?:screen )?$KIND")
    private val LEVEL_UP_DOWN = rx("(?:(?:turn|make|put) )?$DET(?:screen )?(?:media |music |video |ring(?:er|tone)? |call )?(?:volume|sound|brightness) (?:all the way |way )?(?:up|down)(?: all the way)?|" +
        "(?:turn|crank) (?:up|down) $DET(?:screen )?(?:media |music |video |ring(?:er|tone)? |call )?(?:volume|sound|brightness)(?: all the way)?|" +
        "(?:raise|increase|lower|decrease) $DET(?:screen )?(?:media |music |video |ring(?:er|tone)? |call )?(?:volume|sound|brightness)")
    private val MUTE = rx("(mute|silence|unmute)(?: $DET(phone|ringer|ringtone|media|music|video|sound))?")
    private val BRIGHTER = rx("(?:make (?:it|the screen|my screen) (?:brighter|dimmer|darker)|(?:dim|brighten) $DET(?:screen|display)|(?:make it |turn it )?(?:louder|quieter)|(?:sube|baja) (?:el )?(?:volumen|brillo))")

    private fun kindOf(prefix: String, noun: String) = when {
        noun.equals("brightness", true) -> "brightness"
        prefix.trim().lowercase().startsWith("ring") || prefix.trim().equals("call", true) -> "ring"
        else -> "media"
    }

    private fun amount(word: String): Int? = when {
        word.startsWith("max", true) || word.equals("full", true) -> 100
        word.equals("half", true) -> 50
        word.startsWith("min", true) || word.equals("zero", true) -> 0
        else -> word.takeWhile { it.isDigit() }.toIntOrNull()?.takeIf { it in 0..100 }
    }

    private fun levelOf(t: String): Request? {
        fun level(kind: String, pct: Int) = Request.Act(AgentStep.Level(kind, pct))
        val ask = Request.Unclear("What level? Say a number from 0 to 100.")
        LEVEL_A.matchEntire(t)?.let { m -> return amount(m.groupValues[3])?.let { level(kindOf(m.groupValues[1], m.groupValues[2]), it) } ?: ask }
        LEVEL_B.matchEntire(t)?.let { m -> return amount(m.groupValues[1])?.let { level(kindOf(m.groupValues[2], m.groupValues[3]), it) } ?: ask }
        MUTE.matchEntire(t)?.let { m ->
            val what = m.groupValues[2].lowercase()
            val kind = if (what in setOf("phone", "ringer", "ringtone", "")) "ring" else "media"
            return if (m.groupValues[1].equals("unmute", true)) ask else level(kind, 0)
        }
        if (LEVEL_UP_DOWN.matches(t)) {
            // Only "all the way" names a number; "up" and "down" alone do not.
            if (!Regex("(?i)all the way|\\bway\\b").containsMatchIn(t)) return ask
            val kind = if (t.contains("brightness", true)) "brightness" else if (Regex("(?i)\\b(ring|ringer|ringtone|call)\\b").containsMatchIn(t)) "ring" else "media"
            return level(kind, if (Regex("(?i)\\bup\\b").containsMatchIn(t)) 100 else 0)
        }
        return if (BRIGHTER.matches(t)) ask else null
    }

    // ── Alerts, pages, the browser ───────────────────────────────────

    private val ALERTS = rx("(?:(?:check|show(?: me)?|read(?: me)?|see|get|go (?:through|over)|look at|any|what are|what's|do i have(?: any)?|revisa|mu[eé]strame|lee) )?" +
        "(?:(?:my|the|any|new|recent|latest|all|of|mis|las) )*(?:alerts?|notifications?|alertas|notificaciones)(?: (?:today|do i have|on my phone|hoy))?" +
        "|what did i miss(?: today)?|did i miss anything(?: today)?|(?:anything|what's) new(?: on my phone)?")
    private val READ_PAGE = rx("(?:(?:read|summari[sz]e|sum up|explain) (?:me )?(?:this|the) (?:web ?page|page|article|screen|site)|" +
        "what (?:does|is) (?:this|the) (?:web ?page|page|article|screen) (?:say|saying|about)|what's on (?:this|the|my) (?:page|screen)|" +
        "tell me what(?: is|'s) on (?:my|the|this) screen|(?:look at|see|read) (?:my|the) screen|what (?:do|can) you see(?: on (?:my|the|this) screen)?|what am i looking at|what is on (?:this|the|my) (?:page|screen)|" +
        "(?:tell me what|what) (?:this|the) (?:page|article|screen) says|qu[eé] (?:ves|hay)(?: en (?:mi|la) pantalla)?|lee (?:esta )?p[aá]gina)")

    private const val TELL = "(?:,? (?:and|then) (?:(?:tell|read|show|give) me(?: what (?:it|they) says?| what you find| what's there| the (?:results|answer|top results))?|" +
        "summari[sz]e(?: (?:it|them|the results))?|let me know(?: what (?:it|they) says?| what you find)?))"
    private val SEARCH = rx("(?:search(?: (?:the (?:web|internet|net)|online|google|the browser|my browser))?(?: for| about)?|google(?: search)?(?: for)?|look up(?: online)?|browse for|busca en (?:internet|google|la web))" +
        " (.+?)(?: (?:online|on the (?:web|internet)|on google|in (?:my |the )?browser))?($TELL)?")
    private val WEB_SAYS = rx("what does (?:the (?:web|internet)|google) say (?:about )?(.+)")
    private val SITE = rx("(?:open|go to|visit|browse to|load|show me|abre) ((?:https?://)?(?:[a-z0-9-]+\\.)+(?:com|org|net|gov|edu|io|co|us|app|info|uk|gh|ca|dev|ai|me|tv)(?:/\\S*)?)($TELL)?")
    private val FOLLOW = rx("(?:click|tap|press|follow|select)(?: on)? (?:the )?(?:(?:link|button) (?:that says |called |named )?)?[\"“]?(.+?)[\"”]?(?: (?:link|button))?")
    private val OPEN_LINK = rx("open the (.+?) link")
    private val SCROLL = rx("(?:scroll|swipe) (up|down)(?: (?:a bit|a little|more))?|page (up|down)")
    private val BACK = rx("(?:go back|press back|back button)")
    private val HOME = rx("(?:go (?:to (?:the |my )?)?home(?: screen| page)?|press home)")

    // ── Things never done ────────────────────────────────────────────

    private const val GUARDS = "(?:play protect|(?:screen|keyguard) lock|lock screen|passcode|pin lock|accessibility|device admin(?:istrator)?|find my (?:phone|device|mobile))"
    private val TURN_OFF_GUARD = Regex("(?i)\\b(?:turn(?:ing)? off|switch off|disable|deactivate|remove|shut off|kill|stop)\\b.{0,40}\\b$GUARDS\\b|\\bturn\\b.{0,30}\\b$GUARDS\\b.{0,10}\\boff\\b")
    private val GRANT = Regex("(?i)\\b(?:grant|give|allow|enable|turn on)\\b.{0,60}\\b(?:accessibility|device admin(?:istrator)?|notification) access\\b")

    fun refusal(said: String): String? = if (TURN_OFF_GUARD.containsMatchIn(said) || GRANT.containsMatchIn(said))
        "I never turn off your phone's protections or give an app accessibility, admin or notification access. Do that yourself in Settings if you mean to." else null

    private val QUESTION = Regex("^(?:how|why|when|where|who|is|are|does|did|should|shall|if|whether|don'?t|do not|never|no )\\b", RegexOption.IGNORE_CASE)

    // ── Time ─────────────────────────────────────────────────────────

    private const val CLOCK = "(?:noon|midnight|\\d{1,2}(?::\\d{2})? ?(?:a\\.?m\\.?|p\\.?m\\.?)?)"
    private const val EVERY = "(?:every ?day|daily|each day|every (morning|night|evening|afternoon))"
    private val DAILY_A = rx("$EVERY(?: at ($CLOCK))?,? (.+)")
    private val DAILY_B = rx("(.+?) $EVERY(?: at ($CLOCK))?")
    private val DAILY_C = rx("(.+?) at ($CLOCK) $EVERY")
    private val IN_A = rx("in (\\d{1,4}) ?(min(?:ute)?s?|hours?|hrs?),? (.+)")
    private val IN_B = rx("(.+?) (?:in|after) (\\d{1,4}) ?(min(?:ute)?s?|hours?|hrs?)")
    private val AT_A = rx("(tonight |tomorrow )?at ($CLOCK)( tonight| tomorrow)?,? (.+)")
    private val AT_B = rx("(.+?) (tonight |tomorrow )?at ($CLOCK)( tonight| tomorrow)?")

    /** Minutes after midnight, or null when it could mean morning or evening. [part] is "morning", "night"... */
    fun clock(word: String, part: String = ""): Int? {
        val w = word.lowercase().replace(".", "").trim()
        if (w == "noon") return 12 * 60
        if (w == "midnight") return 0
        val m = Regex("(\\d{1,2})(?::(\\d{2}))? ?(am|pm)?").matchEntire(w) ?: return null
        var h = m.groupValues[1].toInt()
        val min = m.groupValues[2].ifEmpty { "0" }.toInt()
        var half = m.groupValues[3]
        if (h > 23 || min > 59 || (half.isNotEmpty() && h !in 1..12)) return null
        if (half.isEmpty() && h in 1..12) half = when (part.lowercase()) {
            "morning" -> "am"
            "night", "evening", "afternoon", "tonight" -> "pm"
            else -> return null
        }
        if (half == "pm" && h < 12) h += 12
        if (half == "am" && h == 12) h = 0
        return h * 60 + min
    }

    private fun schedulable(r: Request) = when (r) {
        is Request.Act, Request.Alerts, Request.Briefing, is Request.Search, is Request.Site, is Request.Web, is Request.Goal -> true
        is Request.Phone -> r.command is PhoneCommand.ReadMail || r.command is PhoneCommand.ReadMessages ||
            r.command is PhoneCommand.Flashlight || r.command is PhoneCommand.Scan || r.command is PhoneCommand.Protect
        else -> false
    }

    private fun schedule(t: String, apps: Set<String>): Request? {
        fun later(inner: String, time: () -> When?): Request? {
            val parts = parts(inner, apps) ?: return null
            if (!parts.all(::schedulable)) return null
            return time()?.let { Request.Later(inner, it) } ?: Request.Unclear("What time? Say it with am or pm, for example 8 pm.")
        }
        fun daily(inner: String, part: String, at: String) =
            later(inner) { if (at.isEmpty()) null else clock(at, part)?.let { When.Daily(it) } }
        DAILY_A.matchEntire(t)?.let { val g = it.groupValues; daily(g[3], g[1], g[2])?.let { r -> return r } }
        DAILY_C.matchEntire(t)?.let { val g = it.groupValues; daily(g[1], g[3], g[2])?.let { r -> return r } }
        DAILY_B.matchEntire(t)?.let { val g = it.groupValues; daily(g[1], g[2], g[3])?.let { r -> return r } }
        fun minutes(n: String, unit: String) = (n.toInt() * if (unit.startsWith("h", true)) 60 else 1).takeIf { it in 1..10_080 }
        IN_A.matchEntire(t)?.let { val g = it.groupValues; later(g[3]) { minutes(g[1], g[2])?.let { n -> When.In(n) } }?.let { r -> return r } }
        IN_B.matchEntire(t)?.let { val g = it.groupValues; later(g[1]) { minutes(g[2], g[3])?.let { n -> When.In(n) } }?.let { r -> return r } }
        fun at(inner: String, before: String, time: String, after: String): Request? {
            val day = (before + after).lowercase()
            return later(inner) { clock(time, if ("tonight" in day) "tonight" else "")?.let { When.At(it, "tomorrow" in day) } }
        }
        AT_A.matchEntire(t)?.let { val g = it.groupValues; at(g[4], g[1], g[2], g[3])?.let { r -> return r } }
        AT_B.matchEntire(t)?.let { val g = it.groupValues; at(g[1], g[2], g[3], g[4])?.let { r -> return r } }
        return null
    }

    // ── Saved tasks ──────────────────────────────────────────────────

    private val SAVE = rx("save (?:this |a )?task (?:called |named |as )?([^:]{1,30}?) ?: ?(.+)")
    private val RUN = rx("(?:run|do|start) (?:my |the )?(?:saved )?task (?:called |named )?(.+)|(?:run|do|start) my (.+?) task")
    private val CANCEL = rx("(?:cancel|remove|forget) (?:my |the )?(?:saved |scheduled )?task (?:called |named )?(.+)")
    private val LIST = rx("(?:show|list|what are)(?: me)? (?:my )?(?:saved |scheduled )?tasks")

    // ── Routines, briefing, memory ───────────────────────────────────

    private val ROUTINE = rx("(?:create|make|add|save|set up)(?: a| the)? routine (?:called |named )?([^:]{1,30}?) ?: ?(.+)|when(?:ever)? i say [\"“']?([^,:\"”']{2,30}?)[\"”']?(?: ?[,:] ?| then )(.+)")
    private val BRIEFING = rx("(?:(?:give me |show me |read me )?(?:my |the |a )?(?:daily |morning )?briefing|brief me|what's my day(?: look(?:ing)? like)?|good morning)")
    private val RECALL = rx("(?:what (?:do you|did i (?:ask|tell) you to) remember(?: about me)?|what have you remembered|(?:show|list)(?: me)? (?:my )?(?:preferences|memories|what you remember))")
    private val FORGET_ALL = rx("forget (?:everything|all)(?: (?:that )?you (?:remember|know))?(?: about me)?")
    private val FORGET = rx("forget (?:what you know about )?my ([\\p{L}\\p{N}' -]{2,30})")

    /** A routine's name as it is compared, so "good night" and "Goodnight" are the same. */
    fun routineKey(name: String) = name.lowercase().filter { it.isLetterOrDigit() }

    private fun memory(t: String, keys: Set<String>): Request? {
        Facts.read(t)?.let {
            return if (Facts.secret(t)) Request.Refuse("I do not remember passwords, codes or card and account numbers.") else Request.Remember(it)
        }
        if (RECALL.matches(t)) return Request.Recall
        if (FORGET_ALL.matches(t)) return Request.Forget(null)
        // "forget my ..." only when it names something remembered; anything else is an ordinary question.
        FORGET.matchEntire(t)?.let { m -> val k = m.groupValues[1].lowercase().trim(); if (k in keys) return Request.Forget(k) }
        return null
    }

    private fun routine(t: String, apps: Set<String>): Request? {
        val g = ROUTINE.matchEntire(t)?.groupValues ?: return null
        val name = (g[1] + g[3]).trim()
        val body = (g[2] + g[4]).trim()
        if (PhoneCommands.parse(name) != null || single(name, apps)?.let { it != Request.Briefing } == true)
            return Request.Unclear("That name already means something. Pick another name for the routine.")
        refusal(body)?.let { return Request.Refuse(it) }
        val parts = parts(body, apps) ?: listOfNotNull(PhoneCommands.parse(body)?.let { Request.Phone(it) })
        return if (parts.isEmpty()) Request.Unclear("I did not understand the steps. Say them like: turn off wifi, set volume to 20%.")
        else Request.Save(name, body)
    }

    // ── Tasks that need looking at the screen ────────────────────────

    private val PREFIX_GOAL = rx("(?:task|agent|do this) ?: ?(.+)")
    private val BROWSERS = setOf("chrome", "browser", "my browser", "the browser", "firefox", "brave", "edge", "samsung internet", "internet", "google chrome")
    private val UI_VERB = Regex("^(?:open|go|search|find|play|watch|post|send|message|reply|like|follow|share|add|order|book|buy|check|read|look|show|create|write|change|turn|set|scroll|tap|click|use|upload|save|subscribe|unsubscribe|delete|remove|rate|comment|request|pay)\\b", RegexOption.IGNORE_CASE)

    private fun namesApp(t: String, apps: Set<String>): Boolean {
        val low = t.lowercase()
        val m = Regex("(?:^(?:in|on|using) |\\b(?:in|on|using) (?:the |my )?|^(?:search|check|open) (?:the |my )?)([\\p{L}\\p{N} .&+'-]{2,40})").findAll(low)
        return m.any { match ->
            val words = match.groupValues[1].trim().split(' ')
            (1..minOf(3, words.size)).any { n -> words.take(n).joinToString(" ").removeSuffix(" app") in apps }
        }
    }

    /** One request from one piece of the sentence, or null. [apps] are the names of installed apps, in small letters. */
    private fun single(t: String, apps: Set<String>): Request? {
        if (t.isEmpty()) return null
        READ_PAGE.matchEntire(t)?.let { return Request.ReadPage }
        if (ALERTS.matches(t)) return Request.Alerts
        if (BRIEFING.matches(t)) return Request.Briefing
        WEB_SAYS.matchEntire(t)?.let { return Request.Search(it.groupValues[1], tell = true) }
        if (QUESTION.containsMatchIn(t)) return null

        // A flashlight and Vigil's own protections are the older commands, however they are worded.
        switchOf(t)?.let { (name, on) ->
            return if (name == "flashlight") Request.Phone(PhoneCommand.Flashlight(on)) else Request.Act(AgentStep.Toggle(name, on))
        }
        SWITCH_B.matchEntire(t)?.let { m ->
            val older = PhoneCommands.parse("turn ${m.groupValues[2]} ${m.groupValues[1]}")
            if (older is PhoneCommand.Protect) return Request.Phone(older)
        }
        levelOf(t)?.let { return it }
        SCROLL.matchEntire(t)?.let { m -> return Request.Act(AgentStep.Scroll((m.groupValues[1] + m.groupValues[2]).equals("down", true))) }
        if (BACK.matches(t)) return Request.Act(AgentStep.Back)
        if (HOME.matches(t)) return Request.Act(AgentStep.Home)

        SITE.matchEntire(t)?.let { m ->
            val url = m.groupValues[1].let { if (it.startsWith("http", true)) it else "https://$it" }
            return Request.Site(url, m.groupValues[2].isNotEmpty())
        }
        val older = PhoneCommands.parse(t)
        // "Delete ..." and "pay ..." are jobs like any other. What is final in them is asked about when it comes to it.
        if (older is PhoneCommand.Yours) return Request.Goal(t)
        if (older != null && older !is PhoneCommand.WebSearch && older !is PhoneCommand.Open) return Request.Phone(older)

        SEARCH.matchEntire(t)?.let { m ->
            // "search youtube for x" or "search for x on amazon" is a task inside that app.
            if (!namesApp(t, apps - BROWSERS - "google")) return Request.Search(m.groupValues[1].trim(), m.groupValues[2].isNotEmpty())
        }
        OPEN_LINK.matchEntire(t)?.let { return follow(it.groupValues[1]) }
        FOLLOW.matchEntire(t)?.let { return follow(it.groupValues[1]) }
        if (older is PhoneCommand.WebSearch) return Request.Search(older.query, tell = false)
        val justOpens = older is PhoneCommand.Open && older.name.lowercase().removeSuffix(" app").let { it in apps || it in BROWSERS }
        if (!justOpens && UI_VERB.containsMatchIn(t) && namesApp(t, apps - BROWSERS)) return Request.Goal(t)
        if (older is PhoneCommand.Open) return Request.Act(AgentStep.OpenApp(older.name))
        return null
    }

    private fun follow(words: String): Request = if (Regex("(?i)\\b(first|second|third|top|next|last|1st|2nd|3rd)\\b.*\\b(result|link|one|video|post|item)\\b").containsMatchIn(words))
        Request.Goal("tap the $words") else Request.Follow(words.trim())

    private val JOIN = Regex("(?: ?, ?(?:and )?then | and then | then | and also | and | ?, )", RegexOption.IGNORE_CASE)

    /** Every piece of "turn bluetooth on and open youtube", or null when the sentence is not made of whole requests. */
    private fun split(t: String, apps: Set<String>): List<Request>? {
        val pieces = JOIN.split(t).map { clean(it) }.filter { it.isNotEmpty() }
        if (pieces.size !in 2..6) return null
        val out = ArrayList<Request>()
        for (piece in pieces) {
            val last = out.lastOrNull()
            // "turn on wifi and bluetooth": the verb carries to a bare name.
            val bare = setting(piece.removePrefix("the ").removePrefix("my "))
            out += single(piece, apps) ?: when {
                bare != null && last is Request.Act && last.step is AgentStep.Toggle -> Request.Act(AgentStep.Toggle(bare, last.step.on))
                else -> return null
            }
        }
        return out
    }

    private fun parts(t: String, apps: Set<String>): List<Request>? {
        if (AppInstructions.parse(t,apps) != null) return listOf(Request.Goal(t))
        val pieces = split(t, apps)
        val joined = JOIN.containsMatchIn(t)
        val first = clean(JOIN.split(t, 2).first())
        val opened = if (joined) (single(first, apps) as? Request.Act)?.step as? AgentStep.OpenApp else null
        if (opened != null) {
            val browser = opened.name.lowercase() in BROWSERS
            // "open youtube and search for lofi" means inside YouTube, not in the browser.
            val inside = pieces == null || pieces.drop(1).any { it is Request.Search || it is Request.Follow || it is Request.Goal || (it is Request.Act && it.step is AgentStep.Scroll) }
            if (browser && pieces != null) return pieces.drop(1)
            if (!browser && inside) return listOf(Request.Goal(t))
        }
        return pieces ?: single(t, apps)?.let { listOf(it) }
    }

    /**
     * What the person's own words ask for, or null when the assistant should answer as it always has (including all the
     * older single commands, which keep their own path). Pasted or long text is never read as a command.
     */
    fun parse(said: String, apps: Set<String> = emptySet(), routines: Set<String> = emptySet(), keys: Set<String> = emptySet()): List<Request>? {
        if (said.length > 500 || '\n' in said.trim()) return null
        val t = clean(said)
        if (t.isEmpty()) return null
        // The person's own routine names come first: they chose them.
        routines.firstOrNull { routineKey(it) == routineKey(t) }?.let { return listOf(Request.RunSaved(it)) }
        SAVE.matchEntire(t)?.let { return listOf(Request.Save(it.groupValues[1].trim(), it.groupValues[2].trim())) }
        routine(t, apps)?.let { return listOf(it) }
        memory(t, keys)?.let { return listOf(it) }
        // A message being written may hold any words; they are its text, not commands.
        if (PhoneCommands.parse(said) is PhoneCommand.Draft && !namesApp(t, apps)) return null
        refusal(t)?.let { if (!QUESTION.containsMatchIn(t)) return listOf(Request.Refuse(it)) }
        RUN.matchEntire(t)?.let { return listOf(Request.RunSaved((it.groupValues[1] + it.groupValues[2]).trim())) }
        CANCEL.matchEntire(t)?.let { return listOf(Request.CancelSaved(it.groupValues[1].trim())) }
        if (LIST.matches(t)) return listOf(Request.ListTasks)
        PREFIX_GOAL.matchEntire(t)?.let { return listOf(Request.Goal(it.groupValues[1])) }
        if (!QUESTION.containsMatchIn(t)) schedule(t, apps)?.let { return listOf(it) }
        if (!QUESTION.containsMatchIn(t)) {
            WebTasks.plain(t, apps)?.let { return listOf(it) }
            // "Open chrome and ...": the rest is what is wanted, and the browser is where.
            WebTasks.inside(t)?.let { inner ->
                WebTasks.plain(inner, apps)?.let { return listOf(it) }
                if (PhoneCommands.parse(inner) !is PhoneCommand.Draft)
                    return parts(inner, apps)?.takeUnless { it.singleOrNull() is Request.Goal } ?: listOf(WebTasks.rest(inner) ?: WebTasks.ask(inner))
            }
        }
        val found = parts(t, apps) ?: return if (QUESTION.containsMatchIn(t) || PhoneCommands.parse(said) != null) null else WebTasks.rest(t)?.let { listOf(it) }
        // A lone older command keeps the path it has always had.
        val only = found.singleOrNull()
        if (only is Request.Phone && PhoneCommands.parse(said) != null) return null
        if (only is Request.Act && only.step is AgentStep.OpenApp) return null
        return found
    }

    private val MAIL_CHAIN = Regex("^(?:find|get|look for|look up|search for|check|go through|open)\\b.{0,80}\\b(?:e-?mails?|inbox)\\b.{0,80}\\b(?:and|then)\\b (?:then )?(?:summari[sz]e|read|tell|reply|answer|forward|send|archive|delete|star|open|write|draft)\\b.*", RegexOption.IGNORE_CASE)

    /** "Find the latest email from my bank and summarize it": several steps in a mail app, for a planner that can look and think. */
    fun mailChain(said: String): Boolean = said.length <= 300 && '\n' !in said.trim() && MAIL_CHAIN.matches(clean(said))

    private val CONTROL_VERB = Regex("^(?:turn|switch|flip|put|make|shut|kill|mute|unmute|silence|enable|disable|activate|deactivate)\\b", RegexOption.IGNORE_CASE)

    /** Sounds like an order to control the phone that the rules did not understand: worth asking the on-phone model. */
    fun worthGuessing(said: String): Boolean = said.length in 6..160 && '\n' !in said && CONTROL_VERB.containsMatchIn(clean(said))
}
