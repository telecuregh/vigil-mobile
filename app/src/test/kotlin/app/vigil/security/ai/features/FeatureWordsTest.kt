package app.vigil.security.ai.features

import app.vigil.security.ai.FeatureGuide
import app.vigil.security.edition.Edition
import org.junit.Assert.*
import org.junit.Test

class FeatureWordsTest {
    private val names = listOf(
        FeatureWords.Name("honeypot", "honeypot", "", FeatureWords.Kind.FEATURE), FeatureWords.Name("snatch lock", "motion", "snatch", FeatureWords.Kind.SWITCH),
        FeatureWords.Name("scan for trackers", "followed", "scan", FeatureWords.Kind.ACTION), FeatureWords.Name("tracker scan", "followed", "scan", FeatureWords.Kind.ACTION))
    private fun p(s: String) = FeatureWords.parse(s, names)

    @Test fun reads() {
        assertEquals(FeatureWords.Ask(FeatureWords.Verb.ON, "motion", "snatch"), p("Hey Vigil, turn on the snatch lock please"))
        assertEquals(FeatureWords.Ask(FeatureWords.Verb.OFF, "motion", "snatch"), p("turn snatch lock off"))
        assertEquals(FeatureWords.Verb.RUN, p("run a tracker scan")?.verb)
        assertEquals(FeatureWords.Verb.RUN, p("scan for trackers")?.verb)
        assertEquals(FeatureWords.Verb.STATUS, p("is my honeypot working?")?.verb)
        assertEquals(FeatureWords.Verb.STATUS, p("what did the honeypot catch")?.verb)
        for (s in listOf("turn on the tv", "is bread healthy", "tell me a joke", "what is a honeypot")) assertNull(s, p(s))
    }

    @Test fun chatIsNeverGuessed() {
        assertTrue(FeatureWords.candidates("tell me about the history of honey", names).isEmpty())
        assertTrue(FeatureWords.candidates("lock my phone when someone snatches it", names).isEmpty())
        assertEquals("motion", FeatureWords.candidates("protect me from snatching", names).first().route)
    }

    @Test fun ordinaryWordsKeepTheirMeaning() {
        for (s in listOf("turn on wifi", "open chrome", "check my email", "what's in my email", "anything in my email", "how is my family", "call mom", "show me the map",
            "show me my subscriptions", "tell me about ransomware", "tell me about vpn", "scan my phone", "check this screen", "start a timer", "stop", "how is mom doing", "lock the vault"))
            assertNull(s, FeatureBrain.ask(s))
        for (s in listOf("is email working", "is my honeypot working", "status of vpn", "turn on snatch lock", "scan for trackers", "check for spy apps", "what did cell guard find"))
            assertNotNull(s, FeatureBrain.ask(s))
        if (Edition.FULL) assertNotNull(FeatureBrain.ask("check for updates"))
        else assertNull(FeatureBrain.ask("check for updates"))
    }

    // ── What every connected feature must keep to ────────────────────

    /** Words that mean Android's own switches, which the phone commands handle. */
    private val android = setOf("wifi", "bluetooth", "location", "gps", "hotspot", "airplane mode", "mobile data", "data", "dark mode", "do not disturb", "flashlight", "battery saver", "auto rotate", "notifications", "alarm", "timer")

    @Test fun linksAreSound() {
        val routes = FeatureGuide.tools.map { it.route }.toSet()
        val all = FeatureLinks.all
        assertEquals("one link per feature", all.size, all.map { it.route }.distinct().size)
        all.forEach { f ->
            assertTrue("${f.route} is not a screen", f.route in routes)
            assertEquals(f.route, (f.switches.map { it.key } + f.actions.map { it.key }).size, (f.switches.map { it.key } + f.actions.map { it.key }).distinct().size)
        }
        val said = all.flatMap { f -> f.switches.flatMap { s -> (s.names + s.label).map { FeatureWords.key(it) to "${f.route}:${s.key}" } } }
        said.groupBy({ it.first }, { it.second }).forEach { (w, who) -> assertEquals("\"$w\" names two switches", 1, who.distinct().size); assertFalse("\"$w\" is Android's", w in android) }
        val jobs = all.flatMap { f -> f.actions.flatMap { a -> (a.names + a.label).map { FeatureWords.key(it) to "${f.route}:${a.key}" } } }
        jobs.groupBy({ it.first }, { it.second }).forEach { (w, who) -> assertEquals("\"$w\" names two jobs", 1, who.distinct().size) }
    }

    @Test fun everyFeatureIsConnected() {
        val done = FeatureLinks.all.map { it.route }.toSet()
        if (done.isEmpty()) return
        assertEquals(emptyList<String>(), FeatureGuide.tools.map { it.route }.filter { it !in done && it !in setOf("home", "assistant", "more", app.vigil.security.edition.EditionRules.ROUTE) })
    }
}
