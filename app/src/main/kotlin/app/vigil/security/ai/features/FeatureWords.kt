package app.vigil.security.ai.features

/** Reads "turn on snatch lock", "is the honeypot working", "run a tracker scan" from the person's own words only. Nothing from Android. */
object FeatureWords {
    enum class Verb { ON, OFF, RUN, STATUS }
    data class Ask(val verb: Verb, val route: String, val key: String = "")
    data class Name(val words: String, val route: String, val key: String, val kind: Kind)
    enum class Kind { FEATURE, SWITCH, ACTION }

    private val LEAD = Regex("^(?:(?:hey|hi|ok|okay|so|and)[, ]+)?(?:vigil[, ]+)?(?:please[, ]+)?(?:(?:can|could|will|would) you (?:please )?|i (?:want|need) (?:you|vigil) to |go ahead and )?")
    private val TAIL = Regex("(?:[, ]+(?:please|for me|now|right now))*[.?!]*$")
    private fun clean(s: String) = TAIL.replace(LEAD.replace(s.trim().lowercase().replace('’', '\'').replace('-', ' ').replace(Regex("\\s+"), " "), ""), "").trim()
    private val ARTICLE = Regex("^(?:(?:the|my|vigil's|vigil|a|an|any|all|for) )+")
    fun key(s: String) = ARTICLE.replace(s.trim().lowercase().replace('-', ' ').replace(Regex("\\s+"), " "), "").trim()

    private val ON = listOf(Regex("(?:turn on|switch on|enable|activate|start|start up) (.+)"), Regex("(?:turn|switch) (.+) on"))
    private val OFF = listOf(Regex("(?:turn off|switch off|disable|deactivate|stop) (.+)"), Regex("(?:turn|switch) (.+) off"))
    private val RUN = listOf(Regex("(?:run|do|start|perform|launch)(?: a| an| the| my)? (.+)"))
    private val STATUS = listOf(Regex("(?:is|are) (.+?) (?:on|off|working|running|active|enabled|protecting me|ok|okay)"), Regex("(?:what(?:'s| is) the )?status of (.+)"),
        Regex("(?:show(?: me)? |check |what(?:'s| is) )?(.+) status"), Regex("how(?:'s| is| are) (.+?)(?: doing| going| working)?"),
        Regex("what (?:did|has) (.+?) (?:find|found|catch|caught|block|blocked|detect|detected|see|seen)(?: today| lately| so far)?"), Regex("anything (?:new )?(?:in|on|from) (.+)"), Regex("what's happening with (.+)"))

    /** Words that also mean the person's own mail, people and places: only "is it on or working" and "status" are about the feature. */
    private val EVERYDAY = setOf("email", "family", "subscriptions", "map", "links", "look", "log", "scan", "payment", "driving")
    private val ABOUT_FEATURE = Regex("^(?:is|are) .*(?:on|off|working|running|active|enabled)$|\\bstatus\\b")

    fun parse(said: String, names: List<Name>): Ask? {
        if (said.length > 160 || '\n' in said.trim()) return null
        val t = clean(said)
        if (t.isEmpty()) return null
        fun find(words: String, vararg kinds: Kind): Name? { val k = key(words); return kinds.firstNotNullOfOrNull { kind -> names.firstOrNull { it.kind == kind && it.words == k } } }
        // The whole sentence can be a job's own name: "scan for trackers", "check for updates".
        find(t, Kind.ACTION)?.let { return Ask(Verb.RUN, it.route, it.key) }
        OFF.firstNotNullOfOrNull { r -> r.matchEntire(t)?.let { find(it.groupValues[1], Kind.SWITCH) } }?.let { return Ask(Verb.OFF, it.route, it.key) }
        ON.firstNotNullOfOrNull { r -> r.matchEntire(t)?.let { find(it.groupValues[1], Kind.SWITCH) } }?.let { return Ask(Verb.ON, it.route, it.key) }
        RUN.firstNotNullOfOrNull { r -> r.matchEntire(t)?.let { find(it.groupValues[1], Kind.ACTION) } }?.let { return Ask(Verb.RUN, it.route, it.key) }
        STATUS.firstNotNullOfOrNull { r -> r.matchEntire(t)?.let { find(it.groupValues[1], Kind.FEATURE, Kind.SWITCH) } }
            ?.takeIf { it.route !in EVERYDAY || ABOUT_FEATURE.containsMatchIn(t) }?.let { return Ask(Verb.STATUS, it.route, it.key) }
        return null
    }

    private val COMMON = setOf("the", "my", "a", "an", "to", "for", "of", "on", "off", "in", "and", "vigil", "please", "turn", "start", "stop", "run", "check", "show", "me", "you", "can", "is", "it", "this", "that", "phone", "app", "when", "with")
    private fun stems(s: String) = s.lowercase().split(Regex("[^a-z0-9]+")).filter { it.length > 2 && it !in COMMON }.map { it.removeSuffix("s").removeSuffix("ing").take(7) }.toSet()
    private val ORDER = Regex("^(?:turn|switch|enable|disable|activate|deactivate|start|stop|run|scan|check|show|open|protect|block|watch|guard|alert|warn|make sure|set up|look for|keep|let me know|notify|tell me (?:if|when)|is|are)\\b")

    /** The names most like an order the fixed rules did not know, best first. Empty when it is not one, so ordinary chat never waits for this. */
    fun candidates(said: String, names: List<Name>, max: Int = 14): List<Name> {
        val t = clean(said)
        if (t.length !in 6..160 || '\n' in said || !ORDER.containsMatchIn(t)) return emptyList()
        val want = stems(t)
        return names.groupBy { Triple(it.route, it.key, it.kind) }.map { (_, same) -> same.first() to same.maxOf { n -> (stems(n.words) intersect want).size } }
            .filter { it.second > 0 }.sortedByDescending { it.second }.take(max).map { it.first }
    }
}
