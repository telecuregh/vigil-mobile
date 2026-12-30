package app.vigil.security.agent

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class FindingsTest {
    private val now = 10_000_000_000L
    private fun event(title: String, age: Long, serious: Boolean = true) = Findings.Event(title, now - age, serious, "links")

    @Test fun `only serious recent unseen findings, grouped`() {
        val events = listOf(event("Bad link", 1000), event("Bad link", 2000), event("Weak sign", 500, false), event("Old", 90_000_000L))
        assertEquals(listOf(Findings.Finding("Bad link", 2, "", "links")), Findings.pick(events, emptyList(), 0, emptySet(), now))
        assertTrue(Findings.pick(events, emptyList(), now - 500, emptySet(), now).isEmpty())
    }

    @Test fun `a dismissed date stays away`() {
        val due = listOf(Findings.Due("Music", "2026-12-28"))
        assertEquals(1, Findings.pick(emptyList(), due, now, emptySet(), now).size)
        assertTrue(Findings.pick(emptyList(), due, 0, setOf(Findings.key("Music", "2026-12-28")), now).isEmpty())
    }
}
