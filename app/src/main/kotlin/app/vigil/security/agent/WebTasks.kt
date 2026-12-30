package app.vigil.security.agent

import java.net.URLEncoder

/**
 * Everyday wording for things done on the web, read by fixed rules from the person's own words only. Opening the browser and
 * searching a well-known site need no AI at all. Longer jobs start on a real results page, which a planner then works from;
 * with no planner the page itself is still opened.
 */
object WebTasks {
    private class Place(val home: String, val search: String? = null)

    private val PLACES: Map<String, Place> = mapOf(
        "amazon" to Place("https://www.amazon.com/", "https://www.amazon.com/s?k="),
        "youtube" to Place("https://www.youtube.com/", "https://www.youtube.com/results?search_query="),
        "ebay" to Place("https://www.ebay.com/", "https://www.ebay.com/sch/i.html?_nkw="),
        "walmart" to Place("https://www.walmart.com/", "https://www.walmart.com/search?q="),
        "target" to Place("https://www.target.com/", "https://www.target.com/s?searchTerm="),
        "best buy" to Place("https://www.bestbuy.com/", "https://www.bestbuy.com/site/searchpage.jsp?st="),
        "etsy" to Place("https://www.etsy.com/", "https://www.etsy.com/search?q="),
        "indeed" to Place("https://www.indeed.com/", "https://www.indeed.com/jobs?q="),
        "linkedin" to Place("https://www.linkedin.com/", "https://www.linkedin.com/search/results/all/?keywords="),
        "wikipedia" to Place("https://www.wikipedia.org/", "https://en.wikipedia.org/w/index.php?search="),
        "reddit" to Place("https://www.reddit.com/", "https://www.reddit.com/search/?q="),
        "cnn" to Place("https://www.cnn.com/", "https://www.cnn.com/search?q="),
        "google" to Place("https://www.google.com/", AgentSafety.SEARCH_BASE),
        "facebook" to Place("https://www.facebook.com/"), "instagram" to Place("https://www.instagram.com/"),
        "netflix" to Place("https://www.netflix.com/"), "expedia" to Place("https://www.expedia.com/"),
        "upwork" to Place("https://www.upwork.com/"), "github" to Place("https://github.com/"),
    )
    private val NAMES = PLACES.keys.sortedByDescending { it.length }.joinToString("|") { Regex.escape(it) }

    private fun rx(p: String) = Regex("^(?:$p)$", RegexOption.IGNORE_CASE)
    private const val GO = "(?:go (?:on|to|onto)|get on|open(?: up)?|visit|launch|pull up|bring up|start|use|show me|load|abre)"
    private const val BROWSER = "(?:(?:the |my |a |an |el |mi )?(?:(?:web|internet|default) )?(?:browser|navegador)|the (?:web|internet)|(?:google )?chrome)"

    private val OPEN_BROWSER = rx("$GO (?:(?:the |my |a |el |mi )?(?:(?:web|internet|default) )?(?:browser|navegador)|(?:the |a )?(?:web|internet)|(?:a )?new (?:browser )?tab)|browse(?: the)? (?:web|internet)|go online")
    /** "Open chrome and ...", "use my browser to ...": what follows is the request. */
    private val IN_BROWSER = rx("(?:$GO|using|in|on|with) (?:$BROWSER|google)(?: and then| and| to|,| then) (?:then )?(.+)")
    private val AFTER = rx("(.+?) (?:in|on|using|with) (?:my |the )?(?:web )?browser")

    private const val SEEK = "(?:search(?: up)?(?: for)?|look(?: up| for)?|find(?: me)?|do a search for|shop for|browse(?: for)?|check for|busca)"
    private val ON_SITE = rx("$SEEK (.+?) (?:on|in|at|from|en) (?:the )?($NAMES)(?:\\.com|\\.org)?(?: (?:app|website|site))?")
    private val SITE_FOR = rx("(?:search|check|browse|look (?:on|in|at)) (?:the )?($NAMES)(?:\\.com|\\.org)? for (.+)")
    private val SITE_THEN = rx("$GO (?:the )?($NAMES)(?:\\.com|\\.org)?(?: (?:app|website|site))?(?: and then| and|,| then) (?:then )?$SEEK (.+)")
    private val SITE_ONLY = rx("($GO) (?:the )?($NAMES)(?:\\.com|\\.org)?( (?:website|site|page|web ?page))?")
    private val SOME_SITE = rx("$GO (?:the )?(.{2,40}?) (?:website|web ?site|web ?page|home ?page)")
    private val DOMAIN_THEN = rx("$GO ((?:https://)?(?:[a-z0-9-]+\\.)+[a-z]{2,8})(?: and then| and|,| then) (?:then )?(.+)")

    /** A job that has to be looked for and worked through on the web. */
    private val JOB = rx("(?:book|reserve)(?: me)? (?:a|an|the|my|some|two|\\d+) .{3,}|order (?!of\\b|by\\b)(?:me )?.{3,}|find me .{3,}|shop (?:around )?for .{3,}|" +
        "(?:surf|browse|search|look on|check)(?: on)? the (?:web|internet|net) (?:for|to find) .{3,}|browse for .{3,}|look for .{3,}|" +
        "(?:find|get)(?: me)? (?:the )?(?:cheap|cheapest|best|good|nearest|closest|a|an|some|jobs?|flights?|hotels?|tickets?|apartments?|deals?)\\b.{3,}|" +
        "(?:compare|research|check) (?:the )?(?:prices?|reviews?|flights?|hotels?) .{3,}|sign (?:me )?up for .{3,}|fill (?:out|in) (?:the |a )?.{3,} (?:online|application|form)")
    /** Things on the phone or in Vigil, which other rules and the assistant answer. */
    private val NOT_WEB = Regex("(?i)\\b(e-?mails?|inbox|messages?|texts?|sms|voicemails?|notifications?|alerts?|contacts?|photos?|pictures?|files?|folders?|vault|passwords?|passcodes?|" +
        "threats?|scams?|trackers?|spyware|malware|virus(?:es)?|hidden cameras?|settings?|vigil|alarms?|reminders?|calendar|my phone|this phone|subscriptions?|apps?)\\b")
    /** With mail, "log in and ..." means the mail app, where the person already is signed in. */
    private val MAIL_THEN = rx("(?:(?:sign|log) ?(?:me )?in(?: ?to)?|login(?: to)?|$GO) (?:my |the )?(?:e-?mails?|gmail|outlook|inbox)(?: account)?(?: and then| and|,| then) (?:then )?(.+)")

    private fun enc(s: String) = URLEncoder.encode(s.trim(), "UTF-8")
    private fun open(text: String, url: String) = Request.Web(text, url, plan = false)
    /** What to look up for a job: the thing itself, without "find me a". */
    private val ASKING = Regex("^(?:find|get|look|browse|shop|search|surf|check)(?: me)?(?: around)?(?: on)?(?: the (?:web|internet|net))?(?: (?:for|to find))?(?: (?:a|an|the|some))? ", RegexOption.IGNORE_CASE)
    private fun job(text: String, url: String = AgentSafety.searchUrl(ASKING.replace(text, ""))) = Request.Web(text, url, plan = true)
    private fun onSite(t: String, site: String, words: String): Request.Web? = PLACES[site.lowercase()]?.search?.let { open(t, it + enc(words)) }
    /** A search followed by more work ("... and buy the cheapest") is a job, not only a search. */
    private val MORE = Regex("(?i)(?: and then | and | then |, )(?=(?:open|tap|click|pick|choose|select|add|buy|order|book|send|tell|read|play|compare|save|apply|sort|show|summari[sz]e)\\b)")

    private fun site(t: String, name: String, words: String): Request.Web? {
        val cut = MORE.find(words) ?: return onSite(t, name, words)
        return PLACES[name.lowercase()]?.search?.let { job(t, it + enc(words.take(cut.range.first))) }
    }

    /** Asked first: wording that has one plain meaning on the web. [t] is already cleaned. [apps]: installed, in small letters. */
    fun plain(t: String, apps: Set<String>): Request.Web? {
        if (OPEN_BROWSER.matches(t) && apps.none { it == t.substringAfter(' ').lowercase() }) return open(t, "")
        ON_SITE.matchEntire(t)?.let { m -> site(t, m.groupValues[2], m.groupValues[1])?.let { return it } }
        SITE_FOR.matchEntire(t)?.let { m -> site(t, m.groupValues[1], m.groupValues[2])?.let { return it } }
        SITE_THEN.matchEntire(t)?.let { m -> site(t, m.groupValues[1], m.groupValues[2])?.let { return it } }
        SITE_ONLY.matchEntire(t)?.let { m ->
            val name = m.groupValues[2].lowercase()
            val web = m.groupValues[3].isNotEmpty() || m.groupValues[1].equals("visit", true)
            if (web || apps.none { a -> a == name || a.startsWith("$name ") }) return PLACES[name]?.let { open(t, it.home) }
        }
        SOME_SITE.matchEntire(t)?.let { m -> if (!NOT_WEB.containsMatchIn(t)) return open(t, AgentSafety.searchUrl(m.groupValues[1])) }
        return null
    }

    /** What comes after "open chrome and", or null when the sentence does not start that way. */
    fun inside(t: String): String? = (IN_BROWSER.matchEntire(t) ?: AFTER.matchEntire(t))?.groupValues?.get(1)?.trim()

    /** Asked last, when no other rule understood the words. */
    fun rest(t: String): Request? {
        MAIL_THEN.matchEntire(t)?.let { return Request.Goal("open the email app and " + it.groupValues[1]) }
        DOMAIN_THEN.matchEntire(t)?.let { m ->
            val url = m.groupValues[1].let { if (it.startsWith("https://", true)) it else "https://$it" }
            return if (AgentSafety.safeUrl(url)) job(t, url) else null
        }
        if (JOB.matches(t) && !NOT_WEB.containsMatchIn(t)) return job(t)
        return null
    }

    fun ask(words: String): Request = job(words)
}
