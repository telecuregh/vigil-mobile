package app.vigil.security.edition

import org.junit.Assert.*
import org.junit.Test

class EditionRulesTest {
    private fun source(path: String) = listOf(path, "app/$path").map { java.io.File(it) }.first { it.exists() }.readText()
    private val nav = source("src/main/kotlin/app/vigil/security/ui/MainActivity.kt")

    @Test fun `full editions open every screen as asked`() {
        for (r in EditionRules.leftOutRoutes + listOf("home", "family", "parental")) assertEquals(r, EditionRules.destination(r, full = true))
    }

    @Test fun `play edition never opens a left-out screen, and always opens one that exists`() {
        val registered = Regex("""composable\("([^"]+)"\)""").findAll(nav).map { it.groupValues[1] }.toSet() + EditionRules.ROUTE
        for (r in EditionRules.leftOutRoutes) {
            val to = EditionRules.destination(r, full = false)
            assertFalse(r, to in EditionRules.leftOutRoutes)
            assertTrue("$r leads to $to", to in registered)
        }
        for (r in listOf("family", "remotehelp", "sos", "driving", "parental", "links")) assertEquals(r, EditionRules.destination(r, full = false))
    }

    @Test fun `every left-out screen is registered behind the constant, and nothing else is`() {
        val gated = Regex("""if \(Edition\.FULL\) composable\("([^"]+)"\)""").findAll(nav).map { it.groupValues[1] }.toSet()
        assertEquals(EditionRules.leftOutRoutes, gated)
    }

    @Test fun `a server can't start live location or console commands on the play edition`() {
        assertTrue(EditionRules.acceptsPush("live", full = true)); assertFalse(EditionRules.acceptsPush("live", full = false))
        assertTrue(EditionRules.acceptsPush("sync", full = true)); assertFalse(EditionRules.acceptsPush("sync", full = false))
        for (full in listOf(true, false)) {
            assertTrue(EditionRules.acceptsPush("remote", full)); assertTrue(EditionRules.acceptsPush("poll", full)); assertTrue(EditionRules.acceptsPush("lessons", full))
            assertFalse(EditionRules.acceptsPush("something", full)); assertFalse(EditionRules.acceptsPush(null, full))
        }
    }

    @Test fun `a screen is opened without asking only by full editions`() {
        assertTrue(EditionRules.mayConnect(unattended = true, full = true))
        assertFalse(EditionRules.mayConnect(unattended = true, full = false))
        assertTrue(EditionRules.mayConnect(unattended = false, full = false))
        assertFalse(EditionRules.keepsEnrollCode(full = false)); assertTrue(EditionRules.keepsEnrollCode(full = true))
    }

    /** Google's monitoring rule also covers pointing people to a copy outside Google Play that has the left-out parts. */
    @Test fun `the page says what is missing and points nowhere else`() {
        val all = (EditionRules.NOT_INCLUDED + EditionRules.INCLUDED + listOf(EditionRules.INTRO, EditionRules.MIXED_FAMILY)).joinToString("\n").lowercase()
        for (w in listOf("http", "download", "website", "getonthejob", "sideload", "antivirus")) assertFalse(w, w in all)
        for (w in listOf("location", "scam", "parent", "organization", "drive", "remote access")) assertTrue(w, w in all)
    }
}
